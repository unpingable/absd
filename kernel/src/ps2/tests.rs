extern crate std;
use super::*;
use std::collections::VecDeque;
use std::vec;
use std::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Op {
    Command(u8),
    Data(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Answer {
    Ack,
    Silent,
    /// RESEND this many times, then ACK.
    Resend(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Diagnose {
    /// Answer AA with this byte at once.
    Now(u8),
    /// Answer AA with 55 this many milliseconds of delay later.
    After(u32),
    Silent,
}

/// A scripted i8042: enough of the controller to answer the bring-up, with
/// one switch per failure the contract names.
struct Fake {
    config: u8,
    output: VecDeque<(u8, u8)>,
    log: Vec<Op>,
    awaiting_config: bool,
    absent: bool,
    input_stuck: bool,
    output_stuck: bool,
    config_silent: bool,
    translate_sticks: bool,
    /// Port 1 is clocked whatever the written byte says.
    inhibit_ignored: bool,
    /// The aux clock-off bit of the written byte does not stick.
    aux_clock_drops: bool,
    /// Configuration reads after this many (from 1) go unanswered.
    config_silent_after: Option<u32>,
    answer: Answer,
    /// Scancodes a held key delivers ahead of the answer to F4.
    held: Vec<u8>,
    clock: bool,
    delays: u32,
    data_reads: u32,
    /// Configuration reads answered so far.
    config_reads: u32,
    /// `(n, byte, flags)`: put `byte` with status `flags` in the output
    /// buffer ahead of the answer to configuration read `n` (from 1).
    ahead: Vec<(u32, u8, u8)>,
    diagnose: Diagnose,
    /// The configuration byte AA leaves, for controllers that reset it.
    diagnose_resets: Option<u8>,
    /// `(due, byte)`: enters the output buffer once `delays` reaches `due`.
    scheduled: Vec<(u32, u8)>,
    /// `(n, byte)`: a scanning keyboard sends `byte` just ahead of the
    /// answer to configuration read `n`. While port 1 is inhibited the
    /// keyboard holds it, and sends it once AE clocks the port.
    scanning: Vec<(u32, u8)>,
    /// Keyboard bytes held while port 1 was inhibited.
    inhibited: Vec<u8>,
    /// When present, the reset and identify transactions answer for port 1.
    keyboard_id: Option<(u8, u8)>,
}

impl Fake {
    fn new(config: u8) -> Self {
        Self {
            config,
            output: VecDeque::new(),
            log: Vec::new(),
            awaiting_config: false,
            absent: false,
            input_stuck: false,
            output_stuck: false,
            config_silent: false,
            translate_sticks: true,
            inhibit_ignored: false,
            aux_clock_drops: false,
            config_silent_after: None,
            answer: Answer::Ack,
            held: Vec::new(),
            clock: true,
            delays: 0,
            data_reads: 0,
            config_reads: 0,
            ahead: Vec::new(),
            diagnose: Diagnose::Now(SELF_TEST_PASSED),
            diagnose_resets: None,
            scheduled: Vec::new(),
            scanning: Vec::new(),
            inhibited: Vec::new(),
            keyboard_id: None,
        }
    }

    fn commands(&self) -> Vec<u8> {
        self.log
            .iter()
            .filter_map(|&op| match op {
                Op::Command(value) => Some(value),
                Op::Data(_) => None,
            })
            .collect()
    }
}

impl Port for Fake {
    fn status(&mut self) -> u8 {
        if self.absent {
            return STATUS_ABSENT;
        }
        let delays = self.delays;
        let (due, later): (Vec<_>, Vec<_>) =
            self.scheduled.iter().partition(|&&(at, _)| at <= delays);
        self.scheduled = later;
        for (_, byte) in due {
            self.output.push_back((byte, 0));
        }
        let mut status = 0x04;
        if self.input_stuck {
            status |= STATUS_INPUT_FULL;
        }
        if self.output_stuck {
            status |= STATUS_OUTPUT_FULL;
        } else if let Some(&(_, flags)) = self.output.front() {
            status |= STATUS_OUTPUT_FULL | flags;
        }
        status
    }

    fn data(&mut self) -> u8 {
        self.data_reads += 1;
        self.output.pop_front().map_or(0, |(byte, _)| byte)
    }

    fn command(&mut self, value: u8) {
        assert!(
            !self.input_stuck,
            "command written into a full input buffer"
        );
        self.log.push(Op::Command(value));
        match value {
            COMMAND_READ_CONFIG => {
                self.config_reads += 1;
                for &(n, byte, flags) in &self.ahead {
                    if n == self.config_reads {
                        self.output.push_back((byte, flags));
                    }
                }
                for &(n, byte) in &self.scanning {
                    if n != self.config_reads {
                    } else if self.config & CONFIG_KEYBOARD_CLOCK_OFF == 0 {
                        self.output.push_back((byte, 0));
                    } else {
                        self.inhibited.push(byte);
                    }
                }
                let silent_now = self
                    .config_silent_after
                    .is_some_and(|after| self.config_reads > after);
                if !self.config_silent && !silent_now {
                    self.output.push_back((self.config, 0));
                }
            }
            COMMAND_WRITE_CONFIG => self.awaiting_config = true,
            COMMAND_DISABLE_KEYBOARD => self.config |= CONFIG_KEYBOARD_CLOCK_OFF,
            COMMAND_ENABLE_KEYBOARD => {
                self.config &= !CONFIG_KEYBOARD_CLOCK_OFF;
                for byte in core::mem::take(&mut self.inhibited) {
                    self.output.push_back((byte, 0));
                }
            }
            COMMAND_DISABLE_AUX => self.config |= CONFIG_AUX_CLOCK_OFF,
            COMMAND_SELF_TEST => {
                if let Some(config) = self.diagnose_resets {
                    self.config = config;
                }
                match self.diagnose {
                    Diagnose::Now(byte) => self.output.push_back((byte, 0)),
                    Diagnose::After(ms) => {
                        self.scheduled.push((self.delays + ms, SELF_TEST_PASSED))
                    }
                    Diagnose::Silent => {}
                }
            }
            _ => {}
        }
    }

    fn write_data(&mut self, value: u8) {
        assert!(!self.input_stuck, "data written into a full input buffer");
        self.log.push(Op::Data(value));
        if core::mem::take(&mut self.awaiting_config) {
            self.config = if self.translate_sticks {
                value
            } else {
                value & !CONFIG_TRANSLATE
            };
            if self.inhibit_ignored {
                self.config &= !CONFIG_KEYBOARD_CLOCK_OFF;
            }
            if self.aux_clock_drops {
                self.config &= !CONFIG_AUX_CLOCK_OFF;
            }
            return;
        }
        if value != DEVICE_ENABLE_SCANNING {
            self.output.push_back((DEVICE_ACK, 0));
            match value {
                DEVICE_RESET if self.keyboard_id.is_some() => {
                    self.output.push_back((DEVICE_BAT_PASSED, 0));
                }
                DEVICE_IDENTIFY => {
                    if let Some((first, second)) = self.keyboard_id {
                        self.output.extend([(first, 0), (second, 0)]);
                    }
                }
                DEVICE_RESET | DEVICE_DISABLE_SCANNING => {}
                _ => panic!("unexpected device command"),
            }
            return;
        }
        for &code in &self.held {
            self.output.push_back((code, 0));
        }
        match self.answer {
            Answer::Ack => self.output.push_back((DEVICE_ACK, 0)),
            Answer::Silent => {}
            Answer::Resend(0) => self.output.push_back((DEVICE_ACK, 0)),
            Answer::Resend(left) => {
                self.answer = Answer::Resend(left - 1);
                self.output.push_back((DEVICE_RESEND, 0));
            }
        }
    }

    fn delay_ms(&mut self, ms: u32) -> bool {
        self.delays += ms;
        self.clock
    }
}

#[test]
fn installer_requires_a_reset_and_keyboard_id_on_port_one() {
    let mut controller_only = Fake::new(0x04);
    assert!(bring_up(&mut controller_only).is_ok());
    assert_eq!(
        bring_up_installer(&mut Fake::new(0x04))
            .unwrap_err()
            .refusal,
        Refusal::KeyboardHandshake
    );
    let mut other_device = Fake::new(0x04);
    other_device.keyboard_id = Some((0, 0));
    assert_eq!(
        bring_up_installer(&mut other_device).unwrap_err().refusal,
        Refusal::KeyboardHandshake
    );
    assert_eq!(
        other_device.log.last(),
        Some(&Op::Command(COMMAND_DISABLE_KEYBOARD))
    );
    for id in [0x83, 0x41, 0xc1] {
        let mut keyboard = Fake::new(0x04);
        keyboard.keyboard_id = Some((0xab, id));
        assert!(bring_up_installer(&mut keyboard).is_ok());
        assert_eq!(keyboard.log.last(), Some(&Op::Data(DEVICE_ENABLE_SCANNING)));
    }
}

const SUCCESS: [Op; 11] = [
    Op::Command(0xad),
    Op::Command(0xa7),
    Op::Command(0x20),
    Op::Command(0xaa),
    Op::Command(0x60),
    Op::Data(0x75),
    Op::Command(0xa7),
    Op::Command(0x20),
    Op::Command(0x20),
    Op::Command(0xae),
    Op::Data(0xf4),
];

/// Delays a bring-up costs when every answer is immediate: the three
/// drains' quiet windows.
const QUIET: u32 = DRAIN_QUIET_MS + 2 * DRAIN_SHORT_QUIET_MS;

#[test]
fn success_issues_exactly_the_reference_sequence() {
    // A usual firmware byte: both interrupts, system flag, translation.
    let mut fake = Fake::new(0x47);
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(fake.log, SUCCESS);
    // Read after AD/A7, so both clock-off bits were set by the disables.
    assert_eq!(ready.firmware_config, 0x77);
    assert_eq!(ready.readback, [Some(0x75), Some(0x75)]);
    assert_eq!(ready.translation, Translation::On);
    assert_eq!(ready.self_test, SelfTest::Answer(0x55));
    assert_eq!(ready.discarded, 0);
    assert_eq!(fake.delays, QUIET);
    // Port 1 is clocked (AE) and the output buffer empty for the
    // interrupt path.
    assert_eq!(fake.config & CONFIG_KEYBOARD_CLOCK_OFF, 0);
    assert_eq!(fake.status() & STATUS_OUTPUT_FULL, 0);
    // The device is never reset.
    assert!(!fake.log.contains(&Op::Data(0xff)));
}

#[test]
fn self_test_follows_the_saved_firmware_byte_and_precedes_the_write() {
    // A controller that resets its configuration byte on AA: the byte
    // written is still derived from firmware's, read before AA.
    let mut fake = Fake::new(0x47);
    fake.diagnose_resets = Some(0x00);
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(fake.log, SUCCESS);
    assert_eq!(ready.firmware_config, 0x77);
    assert_eq!(ready.readback, [Some(0x75), Some(0x75)]);
}

#[test]
fn self_test_answer_is_reported_and_does_not_decide_admission() {
    for (diagnose, expected) in [
        (Diagnose::Now(0xfc), SelfTest::Answer(0xfc)),
        (Diagnose::Silent, SelfTest::Silent),
    ] {
        let mut fake = Fake::new(0x47);
        fake.diagnose = diagnose;
        let ready = bring_up(&mut fake).unwrap();
        assert_eq!(ready.self_test, expected);
        assert_eq!(fake.log, SUCCESS);
    }
    // Silent costs exactly its bound.
    let mut fake = Fake::new(0x47);
    fake.diagnose = Diagnose::Silent;
    bring_up(&mut fake).unwrap();
    assert_eq!(fake.delays, QUIET + SELF_TEST_POLLS);
    // A refusal after the self-test carries its answer.
    let mut fake = Fake::new(0x47);
    fake.answer = Answer::Silent;
    fake.diagnose = Diagnose::Now(0xfc);
    assert_eq!(
        bring_up(&mut fake).unwrap_err().self_test,
        Some(SelfTest::Answer(0xfc))
    );
}

#[test]
fn translation_that_does_not_stick_is_reported_and_the_keyboard_runs() {
    // FreeBSD does not read the byte back at all; here the read-backs only
    // decide what the line says.
    let mut fake = Fake::new(0x47);
    fake.translate_sticks = false;
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(ready.readback, [Some(0x35), Some(0x35)]);
    assert_eq!(ready.translation, Translation::Unverified);
    assert_eq!(fake.log, SUCCESS);
}

#[test]
fn translation_is_on_only_for_two_agreeing_answers_with_both_bits() {
    let on = Some(0x45);
    assert_eq!(translation([on, on]), Translation::On);
    for readback in [
        [on, None],
        [None, on],
        [None, None],
        [on, Some(0x47)],
        [Some(0x05), Some(0x05)],
        [Some(0x44), Some(0x44)],
    ] {
        assert_eq!(
            translation(readback),
            Translation::Unverified,
            "{readback:?}"
        );
    }
    // A read-back nothing answers is reported, not refused.
    let mut fake = Fake::new(0x47);
    fake.config_silent_after = Some(1);
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(ready.readback, [None, None]);
    assert_eq!(ready.translation, Translation::Unverified);
}

#[test]
fn a_late_self_test_answer_is_drained_or_reported() {
    // Just after the wait's last poll: the drain takes it.
    let mut fake = Fake::new(0x47);
    fake.translate_sticks = false;
    fake.diagnose = Diagnose::After(SELF_TEST_POLLS);
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(ready.self_test, SelfTest::Silent);
    assert_eq!(ready.readback, [Some(0x35), Some(0x35)]);
    // Later than the drain: it stands in front of one read-back, and the
    // line says unverified rather than on.
    let mut fake = Fake::new(0x47);
    fake.translate_sticks = false;
    fake.diagnose = Diagnose::After(SELF_TEST_POLLS + DRAIN_SHORT_QUIET_MS);
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(ready.readback, [Some(0x55), Some(0x35)]);
    assert_eq!(ready.translation, Translation::Unverified);
}

#[test]
fn flagged_self_test_answer_is_not_taken() {
    let mut fake = Fake::new(0x47);
    fake.diagnose = Diagnose::Silent;
    let mut wrapped = FlagAfterDiagnose(fake);
    let ready = bring_up(&mut wrapped).unwrap();
    assert_eq!(ready.self_test, SelfTest::Silent);
    assert_eq!(ready.discarded, 1);
}

/// Puts a parity-flagged 55 in the output buffer when AA is written.
struct FlagAfterDiagnose(Fake);

impl Port for FlagAfterDiagnose {
    fn status(&mut self) -> u8 {
        self.0.status()
    }
    fn data(&mut self) -> u8 {
        self.0.data()
    }
    fn command(&mut self, value: u8) {
        self.0.command(value);
        if value == COMMAND_SELF_TEST {
            self.0.output.push_back((SELF_TEST_PASSED, STATUS_PARITY));
        }
    }
    fn write_data(&mut self, value: u8) {
        self.0.write_data(value)
    }
    fn delay_ms(&mut self, ms: u32) -> bool {
        self.0.delay_ms(ms)
    }
}

#[test]
fn configuration_byte_sets_and_clears_exactly_the_named_bits() {
    for firmware in 0..=255u8 {
        let config = configuration(firmware);
        assert_ne!(config & CONFIG_KEYBOARD_INTERRUPT, 0);
        assert_eq!(config & CONFIG_AUX_INTERRUPT, 0);
        assert_ne!(config & CONFIG_KEYBOARD_CLOCK_OFF, 0);
        assert_ne!(config & CONFIG_AUX_CLOCK_OFF, 0);
        assert_ne!(config & CONFIG_TRANSLATE, 0);
        // System flag and the two reserved bits are firmware's.
        assert_eq!(config & 0x8c, firmware & 0x8c);
    }
    assert_eq!(configuration(0x00), 0x71);
    assert_eq!(configuration(0xff), 0xfd);
    // Translation off and both ports clocked off: still the same result.
    let mut fake = Fake::new(0x34);
    assert_eq!(bring_up(&mut fake).unwrap().readback[0], Some(0x75));
    assert_eq!(fake.log[5], Op::Data(0x75));
}

#[test]
fn aux_port_is_disabled_again_after_the_write() {
    // AA resets the byte to 0, and the write's aux clock-off bit does not
    // stick: the A7 after the write still leaves the aux port off.
    let mut fake = Fake::new(0x47);
    fake.diagnose_resets = Some(0x00);
    fake.aux_clock_drops = true;
    bring_up(&mut fake).unwrap();
    assert_ne!(fake.config & CONFIG_AUX_CLOCK_OFF, 0);
    assert_eq!(fake.log, SUCCESS);
}

#[test]
fn floating_bus_is_absent_and_nothing_is_written() {
    let mut fake = Fake::new(0x47);
    fake.absent = true;
    assert_eq!(
        bring_up(&mut fake),
        Err(Failure {
            refusal: Refusal::Absent,
            firmware_config: None,
            self_test: None,
            readback: None,
        })
    );
    assert!(fake.log.is_empty());
    assert_eq!(fake.data_reads, 0);
    assert_eq!(fake.delays, 0);
}

#[test]
fn stuck_input_buffer_refuses_within_its_bound_without_writing() {
    let mut fake = Fake::new(0x47);
    fake.input_stuck = true;
    assert_eq!(
        bring_up(&mut fake).unwrap_err().refusal,
        Refusal::InputStuck
    );
    assert!(fake.log.is_empty());
    assert_eq!(fake.delays, INPUT_POLLS);
}

#[test]
fn garbage_before_start_is_drained_and_not_taken_for_the_configuration() {
    let mut fake = Fake::new(0x47);
    for byte in [0x1e, 0x9e, 0xfa, 0x00, 0x65] {
        fake.output.push_back((byte, 0));
    }
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(ready.discarded, 5);
    assert_eq!(ready.firmware_config, 0x77);
    assert_eq!(fake.log, SUCCESS);
}

#[test]
fn output_buffer_that_never_empties_is_bounded() {
    let mut fake = Fake::new(0x47);
    fake.output_stuck = true;
    fake.answer = Answer::Silent;
    assert_eq!(bring_up(&mut fake).unwrap_err().refusal, Refusal::NoAck);
    // Each drain stops at its limit; each F4 attempt at its poll count.
    assert_eq!(fake.delays, 3 * DRAIN_LIMIT_MS);
    assert_eq!(
        fake.data_reads,
        3 * DRAIN_LIMIT_MS + 4 + ENABLE_ATTEMPTS * ACK_POLLS
    );
}

#[test]
fn a_key_held_through_the_first_drain_ends_it_at_its_limit() {
    // One make every millisecond for longer than the limit: the drain
    // gives up as FreeBSD's does and the bring-up continues.
    let mut fake = Fake::new(0x47);
    fake.scheduled = (0..DRAIN_LIMIT_MS + 50).map(|ms| (ms, 0x1e)).collect();
    let _ = bring_up(&mut fake);
    assert!(fake.data_reads >= DRAIN_LIMIT_MS);
    // Bytes still arriving after the limit are read as answers, as in the
    // reference; the bring-up is bounded either way.
    assert!(fake.delays <= 3 * DRAIN_LIMIT_MS + SELF_TEST_POLLS + ENABLE_ATTEMPTS * ACK_POLLS);
}

#[test]
fn missing_configuration_byte_refuses() {
    let mut fake = Fake::new(0x47);
    fake.config_silent = true;
    assert_eq!(
        bring_up(&mut fake).unwrap_err().refusal,
        Refusal::ConfigTimeout
    );
    assert_eq!(fake.commands(), [0xad, 0xa7, 0x20]);
    assert_eq!(fake.delays, DRAIN_QUIET_MS + RESPONSE_POLLS);
}

#[test]
fn flagged_or_aux_byte_is_not_taken_for_the_configuration_read_back() {
    // A byte with both bits, from the aux port or failed in transfer, ahead
    // of the read-back of a byte whose translation did not stick: the line
    // must not say `on` on its account.
    for flags in [STATUS_AUX, STATUS_TIMEOUT, STATUS_PARITY] {
        let mut fake = Fake::new(0x47);
        fake.translate_sticks = false;
        fake.ahead = vec![(2, 0x51, flags), (3, 0x51, flags)];
        let ready = bring_up(&mut fake).unwrap();
        assert_eq!(ready.readback, [Some(0x35), Some(0x35)], "flags={flags:#x}");
        assert_eq!(ready.translation, Translation::Unverified);
    }
}

#[test]
fn flagged_or_aux_byte_is_not_taken_for_the_firmware_configuration() {
    for flags in [STATUS_AUX, STATUS_TIMEOUT, STATUS_PARITY] {
        let mut fake = Fake::new(0x47);
        fake.ahead = vec![(1, 0x00, flags)];
        let ready = bring_up(&mut fake).unwrap();
        assert_eq!(ready.firmware_config, 0x77, "flags={flags:#x}");
        assert_eq!(ready.readback[0], Some(0x75), "flags={flags:#x}");
        assert_eq!(ready.discarded, 1, "flags={flags:#x}");
    }
}

#[test]
fn only_flagged_bytes_within_the_bound_is_a_configuration_timeout() {
    let mut fake = Fake::new(0x47);
    fake.config_silent = true;
    fake.ahead = (0..2 * RESPONSE_POLLS)
        .map(|_| (1, 0x45, STATUS_PARITY))
        .collect();
    assert_eq!(
        bring_up(&mut fake).unwrap_err().refusal,
        Refusal::ConfigTimeout
    );
    // One flagged byte per poll, and no more polls than the bound.
    assert_eq!(fake.data_reads, RESPONSE_POLLS);
}

#[test]
fn controller_that_shows_port_one_clocked_is_still_run() {
    // Not refused: whether the inhibit held cannot change whether a
    // working keyboard types.
    let mut fake = Fake::new(0x47);
    fake.inhibit_ignored = true;
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(ready.readback, [Some(0x65), Some(0x65)]);
    assert_eq!(ready.translation, Translation::On);
}

#[test]
fn keyboard_bytes_held_while_inhibited_are_drained_before_f4() {
    // A scanning keyboard: with port 1 inhibited the read-backs are the
    // controller's, and what the keyboard held arrives after AE.
    let mut fake = Fake::new(0x47);
    fake.scanning = vec![(2, 0x1e), (3, 0x9e)];
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(ready.readback, [Some(0x75), Some(0x75)]);
    assert_eq!(ready.discarded, 2);
    assert_eq!(fake.log, SUCCESS);
    // A held FA is not taken for the answer to F4.
    let mut fake = Fake::new(0x47);
    fake.scanning = vec![(3, DEVICE_ACK)];
    fake.answer = Answer::Silent;
    assert_eq!(bring_up(&mut fake).unwrap_err().refusal, Refusal::NoAck);
}

#[test]
fn no_ack_retries_as_the_reference_then_refuses_and_disables_the_port() {
    let mut fake = Fake::new(0x47);
    fake.answer = Answer::Silent;
    assert_eq!(
        bring_up(&mut fake),
        Err(Failure {
            refusal: Refusal::NoAck,
            firmware_config: Some(0x77),
            self_test: Some(SelfTest::Answer(0x55)),
            readback: Some([Some(0x75), Some(0x75)]),
        })
    );
    let mut expected = SUCCESS.to_vec();
    expected.extend([Op::Data(0xf4), Op::Data(0xf4), Op::Command(0xad)]);
    assert_eq!(fake.log, expected);
    assert_eq!(fake.delays, QUIET + ENABLE_ATTEMPTS * ACK_POLLS);
}

#[test]
fn resend_then_ack_succeeds_with_a_second_attempt() {
    let mut fake = Fake::new(0x47);
    fake.answer = Answer::Resend(1);
    bring_up(&mut fake).unwrap();
    let mut expected = SUCCESS.to_vec();
    expected.push(Op::Data(0xf4));
    assert_eq!(fake.log, expected);
}

#[test]
fn resend_forever_stops_at_the_attempt_limit() {
    let mut fake = Fake::new(0x47);
    fake.answer = Answer::Resend(u32::MAX);
    assert_eq!(
        bring_up(&mut fake).unwrap_err().refusal,
        Refusal::ResendLimit
    );
    let sent = fake.log.iter().filter(|op| **op == Op::Data(0xf4)).count();
    assert_eq!(sent as u32, ENABLE_ATTEMPTS);
    assert_eq!(fake.log.last(), Some(&Op::Command(0xad)));
}

#[test]
fn held_key_scancodes_during_the_ack_wait_are_discarded() {
    let mut fake = Fake::new(0x47);
    fake.held = vec![0x1e, 0x1e, 0xe0, 0x48];
    let ready = bring_up(&mut fake).unwrap();
    assert_eq!(ready.discarded, 4);
    assert_eq!(fake.log, SUCCESS);
    // A key that never stops cannot extend the wait past its bound.
    let mut fake = Fake::new(0x47);
    fake.answer = Answer::Silent;
    fake.held = vec![0x1e; 1000];
    assert_eq!(bring_up(&mut fake).unwrap_err().refusal, Refusal::NoAck);
    // The firmware byte, the self-test answer and two read-backs, then one
    // byte per poll of each attempt's ACK wait.
    assert_eq!(fake.data_reads, 4 + ENABLE_ATTEMPTS * ACK_POLLS);
}

#[test]
fn stalled_clock_refuses_without_another_command() {
    let mut fake = Fake::new(0x47);
    fake.clock = false;
    assert_eq!(
        bring_up(&mut fake).unwrap_err().refusal,
        Refusal::ClockStalled
    );
    assert_eq!(fake.commands(), [0xad, 0xa7]);
    // After the configuration write there is no disable either: no bound
    // can be measured for it.
    let mut fake = Fake::new(0x47);
    fake.answer = Answer::Silent;
    struct StallLate(Fake);
    impl Port for StallLate {
        fn status(&mut self) -> u8 {
            self.0.status()
        }
        fn data(&mut self) -> u8 {
            self.0.data()
        }
        fn command(&mut self, value: u8) {
            self.0.command(value)
        }
        fn write_data(&mut self, value: u8) {
            self.0.write_data(value)
        }
        fn delay_ms(&mut self, ms: u32) -> bool {
            self.0.delays += ms;
            !self.0.log.contains(&Op::Data(0xf4))
        }
    }
    let mut late = StallLate(fake);
    assert_eq!(
        bring_up(&mut late).unwrap_err().refusal,
        Refusal::ClockStalled
    );
    assert_eq!(late.0.log, SUCCESS);
}

#[test]
fn every_refusal_has_a_distinct_printable_name() {
    let all = [
        Refusal::Absent,
        Refusal::InputStuck,
        Refusal::ConfigTimeout,
        Refusal::NoAck,
        Refusal::ResendLimit,
        Refusal::ClockStalled,
    ];
    for (n, refusal) in all.iter().enumerate() {
        let name = refusal.name();
        assert!(!name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
        assert!(all[..n].iter().all(|other| other.name() != name));
    }
    assert_eq!(Translation::On.name(), "on");
    assert_eq!(Translation::Unverified.name(), "unverified");
}

fn serviced(bytes: &[(u8, u8)]) -> (Vec<u8>, ServiceCounters, Fake) {
    let mut fake = Fake::new(0x65);
    fake.output.extend(bytes.iter().copied());
    let mut ring = Ring::<64>::new();
    let mut counters = ServiceCounters::default();
    service(&mut fake, &mut ring, &mut counters);
    let mut queued = Vec::new();
    while let Some(byte) = ring.pop() {
        queued.push(byte);
    }
    (queued, counters, fake)
}

#[test]
fn service_reads_data_only_when_the_output_buffer_is_full() {
    let (queued, counters, fake) = serviced(&[]);
    assert!(queued.is_empty());
    assert_eq!(fake.data_reads, 0);
    assert_eq!(counters, ServiceCounters::default());
    let (queued, counters, fake) = serviced(&[(0x1e, 0), (0x9e, 0)]);
    assert_eq!(queued, [0x1e, 0x9e]);
    assert_eq!(fake.data_reads, 2);
    assert_eq!(counters.accepted, 2);
}

#[test]
fn service_discards_aux_bytes_and_marks_flagged_bytes_as_loss() {
    let (queued, counters, fake) = serviced(&[
        (0x1e, 0),
        (0x08, STATUS_AUX),
        (0x9e, STATUS_PARITY),
        (0x1f, STATUS_TIMEOUT),
        (0x20, STATUS_AUX | STATUS_PARITY),
        (0x21, 0),
    ]);
    // The aux bytes are gone; each flagged port-1 byte is the overrun code.
    assert_eq!(queued, [0x1e, 0xff, 0xff, 0x21]);
    assert_eq!(counters.accepted, 2);
    assert_eq!(counters.flagged, 2);
    assert_eq!(counters.aux, 2);
    assert_eq!(fake.data_reads, 6);
}

#[test]
fn service_never_reads_a_floating_bus_and_is_bounded() {
    let mut fake = Fake::new(0x65);
    fake.absent = true;
    let mut ring = Ring::<64>::new();
    let mut counters = ServiceCounters::default();
    service(&mut fake, &mut ring, &mut counters);
    assert_eq!(fake.data_reads, 0);
    assert_eq!(counters.absent, 1);
    assert_eq!(ring.pop(), None);
    // A controller that is always full costs one bounded pass.
    let mut fake = Fake::new(0x65);
    fake.output_stuck = true;
    service(&mut fake, &mut ring, &mut counters);
    assert_eq!(fake.data_reads as usize, SERVICE_BYTES);
}

#[test]
fn full_ring_keeps_its_bytes_and_reports_the_loss_once() {
    let mut ring = Ring::<4>::new();
    for byte in 1..=4 {
        assert!(ring.push(byte));
    }
    assert!(!ring.push(5));
    assert_eq!(ring.pop(), Some(1));
    assert!(ring.push(6));
    let mut drained = Vec::new();
    while let Some(byte) = ring.pop() {
        drained.push(byte);
    }
    assert_eq!(drained, [2, 3, 4, 6]);
    assert!(ring.overflowed());
    assert!(ring.overflowed());
    assert!(ring.take_overflow());
    assert!(!ring.take_overflow());
    // The service path counts what the ring refused.
    let mut fake = Fake::new(0x65);
    fake.output.extend((0..6).map(|n| (0x10 + n, 0)));
    let mut small = Ring::<4>::new();
    let mut counters = ServiceCounters::default();
    service(&mut fake, &mut small, &mut counters);
    assert_eq!(counters.dropped, 2);
    assert!(small.take_overflow());
}

#[test]
fn boot_word_combinations() {
    assert_eq!(admit(BootLine::default()), Ok(()));
    assert_eq!(
        admit(BootLine {
            usb_keyboard: true,
            ..BootLine::default()
        }),
        Err(BootRefusal::UsbKeyboard)
    );
    for line in [
        BootLine {
            application_processor: true,
            ..BootLine::default()
        },
        BootLine {
            qualification_mode: true,
            ..BootLine::default()
        },
    ] {
        assert_eq!(admit(line), Err(BootRefusal::ApOrTest));
    }
    // The USB conflict is named first when both apply.
    assert_eq!(
        admit(BootLine {
            usb_keyboard: true,
            application_processor: true,
            qualification_mode: true,
        }),
        Err(BootRefusal::UsbKeyboard)
    );
    assert_eq!(BootRefusal::UsbKeyboard.name(), "usb-keyboard");
    assert_eq!(BootRefusal::ApOrTest.name(), "ap-or-test");
}

/// The word's promise for every other boot: one guarded call brings the
/// controller up, and both runtime entry points do nothing until it has.
#[test]
fn ports_require_the_explicit_word_or_a_local_console_with_i8042() {
    let main = include_str!("../main.rs");
    assert_eq!(main.matches("ps2_keyboard::initialize(").count(), 1);
    assert!(main.contains(
        "    if ps2_keyboard\n        || ((local_input || (installed_root.is_some() && console_profile.is_some()))\n            && bind::facts().is_some_and(|f| f.platform.i8042 == Some(true)))\n    {\n        ps2_keyboard::initialize(ps2_pointer);\n    } else if installed_root.is_some()\n        && console_profile.is_some()\n        && xhci::installer_keyboards_ready() == 0\n        && bind::facts().is_some_and(|f| f.platform.legacy_keyboard_probe())\n    {\n        ps2_keyboard::initialize_installer();\n    }\n"
    ));
    assert!(main.contains("absd_kernel::ps2::admit("));
    let runtime = include_str!("../ps2_keyboard.rs");
    for entry in [
        "pub extern \"C\" fn ps2_keyboard_interrupt() {\n    if !LIVE.load(Ordering::Acquire) {\n        return;\n",
        "pub fn progress() -> bool {\n    if !LIVE.load(Ordering::Acquire) {\n        return false;\n",
    ] {
        assert!(runtime.contains(entry), "{entry}");
    }
    // Liveness is set in one place, on success, before IRQ1 is unmasked.
    assert_eq!(runtime.matches("LIVE.store(").count(), 1);
    let ready = runtime.find("Ok(ready) => {").unwrap();
    let live = runtime.find("LIVE.store(true").unwrap();
    // Spelled in two parts: dma_policy's port-output tripwire reads this
    // file as well and would take the needle for an output.
    let output = ["serial::out", "b("].concat();
    let unmask = runtime
        .find(&[&output, "PIC_MASTER_MASK"].concat())
        .unwrap();
    let refused = runtime.find("Err(failure) => {").unwrap();
    assert!(ready < live && live < unmask && unmask < refused);
    // The sole runtime PIC operation is a balanced IRQ1 mask around the
    // opt-in auxiliary transactions, reached from the guarded BSP pump.
    let retry = runtime
        .split_once("    fn retry_aux(&mut self, tick: u64)")
        .unwrap()
        .1;
    let retry = retry.split_once("    fn publish(").unwrap().0;
    let mask = retry.find("PIC_MASTER_MASK, mask | IRQ1").unwrap();
    let enable = retry.find("ps2::reenable_aux(").unwrap();
    let reprobe = retry.find("ps2::bring_up_aux(").unwrap();
    let restore = retry.find("PIC_MASTER_MASK, mask)").unwrap();
    let format = retry.find("aux.reset_format(wheel)").unwrap();
    assert!(mask < enable && enable < restore && restore < format);
    assert!(mask < reprobe && reprobe < restore);
    assert_eq!(runtime.matches("ps2::bring_up_aux(").count(), 2);
    assert_eq!(runtime.matches("runtime.retry_aux(now);").count(), 1);
    let progress = runtime.split_once("pub fn progress() -> bool").unwrap().1;
    assert!(progress.contains(concat!(
        "if pointer_status() {\n",
        "        let generation = crate::syscalls::display::pointer_generation();\n",
        "        runtime.drain_aux(generation, now);\n",
        "        runtime.retry_aux(now);\n",
        "    }",
    )));
    assert_eq!(runtime.matches("PIC_MASTER_MASK").count(), 6);
    assert_eq!(runtime.matches("serial::inb(").count(), 4);
    assert_eq!(runtime.matches("Ports.status()").count(), 4);
    let stopped = runtime.split_once("pub fn take_stopped_byte(").unwrap().1;
    assert!(stopped.find("if !live()").unwrap() < stopped.find("Ports.status()").unwrap());
    assert_eq!(runtime.matches(&output).count(), 5);
    let scheduler = include_str!("../sched.rs");
    assert!(scheduler.contains(
        "if !crate::ps2_keyboard::progress()\n                || crate::xhci::pointer_runtime()\n                || crate::xhci::keyboard_installed()\n            {\n                crate::xhci::keyboard_progress();\n            }"
    ));
}
