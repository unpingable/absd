//! i8042 keyboard-controller rules for the opt-in `ps2-keyboard` boot word:
//! bounded bring-up of port 1, the interrupt-side byte filter, the byte ring
//! between interrupt and scheduler pump, and boot-word admission. Pure over
//! the [`Port`] seam; `src/ps2_keyboard.rs` supplies the real ports.
//!
//! Configuration is best-effort, as FreeBSD's atkbd/atkbdc do it
//! (`sys/dev/atkbdc/atkbd.c` `probe_keyboard` and `init_keyboard`,
//! `atkbdc.c` `test_controller`, `empty_both_buffers`,
//! `set_controller_command_byte`, `send_kbd_command`). The i8042 cannot
//! say which source put a byte in its output buffer, so no step can prove
//! that a byte read was the controller's answer. Nothing is refused for
//! that reason: the configuration read-back and the self-test answer are
//! reported (`translation=on|unverified`, `selftest=`), and only a
//! controller that does not answer the first configuration read, or a
//! device that does not acknowledge F4, is refused, as in the reference.
//! The protections that cost no function are kept: flagged and aux bytes
//! are never taken as answers, port 1 is inhibited while the byte written
//! is read back, the byte written is derived from the saved firmware byte,
//! and the aux port is disabled again after the write. The opt-in runtime
//! preserves firmware's keyboard state. The installer requires a device
//! reset and identification before advertising a command prompt.

pub const STATUS_OUTPUT_FULL: u8 = 0x01;
pub const STATUS_INPUT_FULL: u8 = 0x02;
pub const STATUS_AUX: u8 = 0x20;
pub const STATUS_TIMEOUT: u8 = 0x40;
pub const STATUS_PARITY: u8 = 0x80;
/// A byte read with any of these bits is not an answer to this driver: it
/// came from the aux port or failed its transfer.
pub const STATUS_NOT_AN_ANSWER: u8 = STATUS_AUX | STATUS_TIMEOUT | STATUS_PARITY;
/// No controller decodes the port: the bus floats high.
pub const STATUS_ABSENT: u8 = 0xff;

pub const COMMAND_READ_CONFIG: u8 = 0x20;
pub const COMMAND_WRITE_CONFIG: u8 = 0x60;
pub const COMMAND_DISABLE_AUX: u8 = 0xa7;
pub const COMMAND_SELF_TEST: u8 = 0xaa;
pub const COMMAND_DISABLE_KEYBOARD: u8 = 0xad;
pub const COMMAND_ENABLE_KEYBOARD: u8 = 0xae;
pub const SELF_TEST_PASSED: u8 = 0x55;
pub const DEVICE_ENABLE_SCANNING: u8 = 0xf4;
const DEVICE_DISABLE_SCANNING: u8 = 0xf5;
const DEVICE_IDENTIFY: u8 = 0xf2;
const DEVICE_RESET: u8 = 0xff;
const DEVICE_BAT_PASSED: u8 = 0xaa;
pub const DEVICE_ACK: u8 = 0xfa;
pub const DEVICE_RESEND: u8 = 0xfe;

pub const CONFIG_KEYBOARD_INTERRUPT: u8 = 0x01;
pub const CONFIG_AUX_INTERRUPT: u8 = 0x02;
pub const CONFIG_KEYBOARD_CLOCK_OFF: u8 = 0x10;
pub const CONFIG_AUX_CLOCK_OFF: u8 = 0x20;
pub const CONFIG_TRANSLATE: u8 = 0x40;

/// One-millisecond polls allowed for the input buffer to empty: FreeBSD's
/// `wait_while_controller_busy`, "100msec at most" (atkbdc.c:435).
pub const INPUT_POLLS: u32 = 100;
/// Quiet milliseconds that end the first drain: FreeBSD's
/// `empty_both_buffers(kbdc, 100)` in `probe_keyboard` (atkbd.c:1310).
pub const DRAIN_QUIET_MS: u32 = 100;
/// Quiet milliseconds that end the later drains: the 10 FreeBSD's
/// `test_controller` passes (atkbdc.c:1067).
pub const DRAIN_SHORT_QUIET_MS: u32 = 10;
/// A drain ends after this long even if bytes keep arriving (a held key):
/// FreeBSD's `empty_both_buffers` gives up after two seconds
/// (atkbdc.c:948-955) and the probe continues.
pub const DRAIN_LIMIT_MS: u32 = 2000;
/// One-millisecond polls allowed for a controller command's response byte:
/// FreeBSD's `wait_for_data`, "200msec at most" (atkbdc.c:463).
pub const RESPONSE_POLLS: u32 = 200;
/// One-millisecond polls allowed for the self-test answer: FreeBSD's
/// `test_controller` waits up to `KBD_MAXWAIT` (5) times `KBD_RESETDELAY`
/// (200 ms).
pub const SELF_TEST_POLLS: u32 = 1000;
/// One-millisecond polls allowed for the device to answer F4, per attempt:
/// FreeBSD's `wait_for_kbd_ack`, "200msec at most" (atkbdc.c:510).
pub const ACK_POLLS: u32 = 200;
/// Times F4 is sent when the answer is not ACK: FreeBSD's
/// `send_kbd_command`, `KBD_MAXRETRY` (atkbdc.c:633-646, atkbdcreg.h:155).
pub const ENABLE_ATTEMPTS: u32 = 3;
/// Bytes one interrupt may take; the controller holds one at a time.
pub const SERVICE_BYTES: usize = 16;

/// The four i8042 register accesses and a bounded delay.
pub trait Port {
    fn status(&mut self) -> u8;
    fn data(&mut self) -> u8;
    fn command(&mut self, value: u8);
    fn write_data(&mut self, value: u8);
    /// False when the clock that measures the delay has stalled.
    fn delay_ms(&mut self, ms: u32) -> bool;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Status reads FF: nothing decodes port 0x64.
    Absent,
    /// The input buffer never emptied, so no command could be written.
    InputStuck,
    /// The firmware configuration byte was not returned as an unflagged
    /// port-1 byte within the bound. FreeBSD's probe fails here too
    /// (atkbd.c:1314-1319).
    ConfigTimeout,
    /// The device did not acknowledge enable-scanning in any attempt.
    NoAck,
    /// Port 1 did not return the keyboard's reset and identity sequence.
    KeyboardHandshake,
    /// The device answered RESEND to every attempt.
    ResendLimit,
    /// The delay clock stalled; no bound could be measured.
    ClockStalled,
}

impl Refusal {
    pub fn name(self) -> &'static str {
        match self {
            Refusal::Absent => "absent",
            Refusal::InputStuck => "input-stuck",
            Refusal::ConfigTimeout => "config-timeout",
            Refusal::NoAck => "no-ack",
            Refusal::KeyboardHandshake => "keyboard-handshake",
            Refusal::ResendLimit => "resend-limit",
            Refusal::ClockStalled => "clock-stalled",
        }
    }
}

/// What the controller answered to its self-test (AA).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelfTest {
    /// The answer byte: 55 is a pass, FC (or anything else) a failure.
    Answer(u8),
    /// No unflagged port-1 byte within [`SELF_TEST_POLLS`].
    Silent,
}

/// Whether the read-backs showed scancode translation on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Translation {
    /// Both read-backs answered, agreed, and had the port-1 interrupt and
    /// translation bits.
    On,
    /// Anything else. The keyboard is still run: the read-backs may not
    /// have been the controller's bytes, and the controller may still
    /// translate. If it does not, keys decode wrongly; this is what the
    /// line tells the user.
    Unverified,
}

impl Translation {
    pub fn name(self) -> &'static str {
        match self {
            Translation::On => "on",
            Translation::Unverified => "unverified",
        }
    }
}

/// The bits a read-back must show for `translation=on`.
pub const CONFIG_TRANSLATION_ON: u8 = CONFIG_KEYBOARD_INTERRUPT | CONFIG_TRANSLATE;

/// What the two read-backs report. Neither can be attributed with
/// certainty: see the module comment.
pub fn translation(readback: [Option<u8>; 2]) -> Translation {
    match readback {
        [Some(first), Some(second)]
            if first == second && first & CONFIG_TRANSLATION_ON == CONFIG_TRANSLATION_ON =>
        {
            Translation::On
        }
        _ => Translation::Unverified,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ready {
    /// The configuration byte firmware left.
    pub firmware_config: u8,
    /// The self-test answer. Reported, not required: see the module comment.
    pub self_test: SelfTest,
    /// The two read-backs of the byte written, `None` where nothing answered.
    pub readback: [Option<u8>; 2],
    /// What the read-backs say about translation.
    pub translation: Translation,
    /// Bytes discarded while draining and while waiting for ACK.
    pub discarded: u32,
}

/// The configuration byte this driver writes: port-1 interrupt on,
/// translation on, aux interrupt off, both clocks off. Port 1 stays
/// inhibited through the read-backs and is clocked by AE after them. The
/// system flag and the reserved bits keep firmware's values. FreeBSD keeps
/// firmware's translation bit instead (atkbd.c:1491-1494); this driver's
/// decoder takes set 1 only, so it asks for translation.
pub const fn configuration(firmware: u8) -> u8 {
    (firmware
        | CONFIG_KEYBOARD_INTERRUPT
        | CONFIG_TRANSLATE
        | CONFIG_KEYBOARD_CLOCK_OFF
        | CONFIG_AUX_CLOCK_OFF)
        & !CONFIG_AUX_INTERRUPT
}

fn pause(port: &mut impl Port) -> Result<(), Refusal> {
    if port.delay_ms(1) {
        Ok(())
    } else {
        Err(Refusal::ClockStalled)
    }
}

fn input_empty(port: &mut impl Port) -> Result<(), Refusal> {
    for _ in 0..INPUT_POLLS {
        if port.status() & STATUS_INPUT_FULL == 0 {
            return Ok(());
        }
        pause(port)?;
    }
    Err(Refusal::InputStuck)
}

fn command(port: &mut impl Port, value: u8) -> Result<(), Refusal> {
    input_empty(port)?;
    port.command(value);
    Ok(())
}

/// The controller's answer to a command: the first unflagged port-1 byte
/// within `polls` one-millisecond polls. An aux byte, or one flagged for
/// parity or timeout, is read, counted in `discarded` and not taken.
fn response(port: &mut impl Port, polls: u32, discarded: &mut u32) -> Result<Option<u8>, Refusal> {
    for _ in 0..polls {
        let status = port.status();
        if status & STATUS_OUTPUT_FULL != 0 {
            let byte = port.data();
            if status & STATUS_NOT_AN_ANSWER == 0 {
                return Ok(Some(byte));
            }
            *discarded += 1;
        }
        pause(port)?;
    }
    Ok(None)
}

/// Empty the output buffer as FreeBSD's `empty_both_buffers` does
/// (atkbdc.c:922-966): read until `quiet` milliseconds pass with nothing
/// arriving, and stop after [`DRAIN_LIMIT_MS`] in any case. Never a
/// refusal: a key held through bring-up only makes the drain end at its
/// limit.
fn drain(port: &mut impl Port, quiet: u32, discarded: &mut u32) -> Result<(), Refusal> {
    let mut empty = 0;
    let mut elapsed = 0;
    while empty < quiet && elapsed < DRAIN_LIMIT_MS {
        if port.status() & STATUS_OUTPUT_FULL != 0 {
            let _ = port.data();
            *discarded += 1;
            empty = 0;
        } else {
            empty += 1;
        }
        pause(port)?;
        elapsed += 1;
    }
    Ok(())
}

fn read_configuration(port: &mut impl Port, discarded: &mut u32) -> Result<u8, Refusal> {
    command(port, COMMAND_READ_CONFIG)?;
    response(port, RESPONSE_POLLS, discarded)?.ok_or(Refusal::ConfigTimeout)
}

/// Send a device command and await its ACK, as FreeBSD's `send_kbd_command`.
fn device_command(port: &mut impl Port, value: u8, discarded: &mut u32) -> Result<(), Refusal> {
    let mut resend = false;
    for _ in 0..ENABLE_ATTEMPTS {
        input_empty(port)?;
        port.write_data(value);
        resend = false;
        for _ in 0..ACK_POLLS {
            let status = port.status();
            if status & STATUS_OUTPUT_FULL == 0 {
                pause(port)?;
                continue;
            }
            let byte = port.data();
            if status & STATUS_NOT_AN_ANSWER != 0 {
                *discarded += 1;
                continue;
            }
            match byte {
                DEVICE_ACK => return Ok(()),
                DEVICE_RESEND => {
                    resend = true;
                    break;
                }
                // A held key keeps sending while the answer is awaited.
                _ => *discarded += 1,
            }
        }
    }
    Err(if resend {
        Refusal::ResendLimit
    } else {
        Refusal::NoAck
    })
}

fn identify_keyboard(port: &mut impl Port, discarded: &mut u32) -> Result<(), Refusal> {
    device_command(port, DEVICE_RESET, discarded)?;
    if response(port, SELF_TEST_POLLS, discarded)? != Some(DEVICE_BAT_PASSED) {
        return Err(Refusal::KeyboardHandshake);
    }
    device_command(port, DEVICE_DISABLE_SCANNING, discarded)?;
    device_command(port, DEVICE_IDENTIFY, discarded)?;
    // MF2 keyboard IDs. An i8042 translating set 2 may translate 83 to
    // 41 or C1. In particular, a mouse's reset BAT and ACK cannot qualify.
    if response(port, RESPONSE_POLLS, discarded)? != Some(0xab)
        || !matches!(
            response(port, RESPONSE_POLLS, discarded)?,
            Some(0x83 | 0x41 | 0xc1)
        )
    {
        return Err(Refusal::KeyboardHandshake);
    }
    Ok(())
}

/// A refusal with what the controller had shown by then, for the one line
/// a screen photograph will carry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failure {
    pub refusal: Refusal,
    /// The configuration byte firmware left, once it was read.
    pub firmware_config: Option<u8>,
    /// The self-test answer, once the self-test was sent.
    pub self_test: Option<SelfTest>,
    /// The read-backs after the rewrite, once they were taken.
    pub readback: Option<[Option<u8>; 2]>,
}

fn enable(
    port: &mut impl Port,
    failure: &mut Failure,
    discarded: &mut u32,
    verify_keyboard: bool,
) -> Result<(u8, SelfTest, [Option<u8>; 2]), Refusal> {
    // atkbd.c:1306-1310: block the keyboard, flush. A7 as well: this
    // driver never runs the aux port.
    command(port, COMMAND_DISABLE_KEYBOARD)?;
    command(port, COMMAND_DISABLE_AUX)?;
    drain(port, DRAIN_QUIET_MS, discarded)?;
    // atkbd.c:1312-1320: save the command byte; no answer is a failure.
    let firmware_config = read_configuration(port, discarded)?;
    failure.firmware_config = Some(firmware_config);
    // atkbd.c:1322-1329: AA after the save, "as some controllers seem to
    // set the command byte to particular values", result not acted on.
    command(port, COMMAND_SELF_TEST)?;
    let self_test =
        response(port, SELF_TEST_POLLS, discarded)?.map_or(SelfTest::Silent, SelfTest::Answer);
    failure.self_test = Some(self_test);
    // Cheap: a late self-test answer is less likely to be read back.
    drain(port, DRAIN_SHORT_QUIET_MS, discarded)?;
    // atkbdc.c:1166-1187 writes the byte and does not read it back. Here
    // it keeps port 1 inhibited, so a scanning keyboard is held off the
    // read-backs, and they are taken only to report.
    command(port, COMMAND_WRITE_CONFIG)?;
    input_empty(port)?;
    port.write_data(configuration(firmware_config));
    // AA may have reset the byte and the write may not have stuck: A7
    // sets the aux clock-off bit whatever was read.
    command(port, COMMAND_DISABLE_AUX)?;
    let mut readback = [None, None];
    for slot in &mut readback {
        command(port, COMMAND_READ_CONFIG)?;
        *slot = response(port, RESPONSE_POLLS, discarded)?;
    }
    failure.readback = Some(readback);
    // atkbd.c:1490-1494: enable the port. What the keyboard held while
    // inhibited arrives now; none of it is an answer to F4.
    command(port, COMMAND_ENABLE_KEYBOARD)?;
    drain(port, DRAIN_SHORT_QUIET_MS, discarded)?;
    if verify_keyboard {
        identify_keyboard(port, discarded)?;
    }
    device_command(port, DEVICE_ENABLE_SCANNING, discarded)?;
    Ok((firmware_config, self_test, readback))
}

/// Bring port 1 up for interrupt-driven set-1 input. On success the caller
/// may unmask IRQ1. On a failure after the configuration byte was read,
/// port 1 is disabled again when the controller will still take the command
/// and a delay can still be measured.
pub fn bring_up(port: &mut impl Port) -> Result<Ready, Failure> {
    bring_up_port(port, false)
}

/// Start listening after a keyboard handshake. Firmware can emulate the replies.
pub fn bring_up_installer(port: &mut impl Port) -> Result<Ready, Failure> {
    bring_up_port(port, true)
}

fn bring_up_port(port: &mut impl Port, verify_keyboard: bool) -> Result<Ready, Failure> {
    let mut failure = Failure {
        refusal: Refusal::Absent,
        firmware_config: None,
        self_test: None,
        readback: None,
    };
    if port.status() == STATUS_ABSENT {
        return Err(failure);
    }
    let mut discarded = 0;
    match enable(port, &mut failure, &mut discarded, verify_keyboard) {
        Ok((firmware_config, self_test, readback)) => Ok(Ready {
            firmware_config,
            self_test,
            readback,
            translation: translation(readback),
            discarded,
        }),
        Err(refusal) => {
            failure.refusal = refusal;
            if failure.firmware_config.is_some() && refusal != Refusal::ClockStalled {
                let _ = command(port, COMMAND_DISABLE_KEYBOARD);
            }
            Err(failure)
        }
    }
}

/// Bytes between the interrupt and the scheduler pump. Both run on the BSP
/// with interrupts disabled, which is the only serialization this needs.
pub struct Ring<const N: usize = 64> {
    bytes: [u8; N],
    head: usize,
    len: usize,
    overflowed: bool,
}

impl<const N: usize> Default for Ring<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Ring<N> {
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            head: 0,
            len: 0,
            overflowed: false,
        }
    }

    /// A full ring keeps what it has and remembers that bytes were lost.
    pub fn push(&mut self, byte: u8) -> bool {
        if self.len == N {
            self.overflowed = true;
            return false;
        }
        self.bytes[(self.head + self.len) % N] = byte;
        self.len += 1;
        true
    }

    pub fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let byte = self.bytes[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(byte)
    }

    /// Inspect pending loss without acknowledging it on the decoder's behalf.
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// Whether bytes were dropped since the last call. The loss is newer
    /// than every byte still queued, so take it after draining them.
    pub fn take_overflow(&mut self) -> bool {
        core::mem::take(&mut self.overflowed)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServiceCounters {
    /// Port-1 bytes queued for decoding.
    pub accepted: u64,
    /// Bytes read with the parity or timeout flag; queued as an overrun.
    pub flagged: u64,
    /// Aux-port bytes read so they cannot block port 1.
    pub aux: u64,
    /// Bytes the full ring refused.
    pub dropped: u64,
    /// Passes that found the status register floating at FF.
    pub absent: u64,
}

/// The interrupt's work: move what the controller holds into `ring`. Data is
/// read only when the output buffer is full; only an unflagged port-1 byte
/// is queued as itself. A flagged byte is queued as FF, the overrun code, so
/// the decoder resynchronises. Bounded by [`SERVICE_BYTES`].
pub fn service<const N: usize>(
    port: &mut impl Port,
    ring: &mut Ring<N>,
    counters: &mut ServiceCounters,
) {
    service_with_aux(port, ring, counters, |_| {});
}

/// The auxiliary consumer receives checked bytes or a framing-loss notice.
pub fn service_with_aux<const N: usize>(
    port: &mut impl Port,
    ring: &mut Ring<N>,
    counters: &mut ServiceCounters,
    mut aux: impl FnMut(Option<u8>),
) {
    for _ in 0..SERVICE_BYTES {
        let status = port.status();
        if status == STATUS_ABSENT {
            counters.absent += 1;
            return;
        }
        if status & STATUS_OUTPUT_FULL == 0 {
            return;
        }
        let byte = port.data();
        let queued = if status & STATUS_AUX != 0 {
            counters.aux += 1;
            aux((status & (STATUS_TIMEOUT | STATUS_PARITY) == 0).then_some(byte));
            continue;
        } else if status & (STATUS_TIMEOUT | STATUS_PARITY) != 0 {
            counters.flagged += 1;
            0xff
        } else {
            counters.accepted += 1;
            byte
        };
        if !ring.push(queued) {
            counters.dropped += 1;
        }
    }
}

// The keyboard bring-up leaves aux interrupts masked. Route only device
// writes with D4 and require an AUX-tagged reply; preserve keyboard bytes.
pub fn bring_up_aux<const N: usize>(
    port: &mut impl Port,
    keyboard: &mut Ring<N>,
) -> Result<bool, Refusal> {
    command(port, 0xa8)?;
    let ready = (|| {
        aux_command(port, keyboard, 0xf5)?; // Disable streaming.
        aux_command(port, keyboard, 0xf6)?; // Start from device defaults.
        for rate in [200, 100, 80] {
            aux_command(port, keyboard, 0xf3)?;
            aux_command(port, keyboard, rate)?;
        }
        aux_command(port, keyboard, 0xf2)?;
        let wheel = match aux_reply(port, keyboard)? {
            0 => false,
            3 => true,
            _ => return Err(Refusal::NoAck),
        };
        aux_command(port, keyboard, DEVICE_ENABLE_SCANNING)?;
        Ok(wheel)
    })();
    if ready.is_err() {
        let _ = command(port, COMMAND_DISABLE_AUX);
    }
    ready
}

/// Re-enable an already-probed auxiliary device without changing its
/// negotiated report format. The caller owns both controller ports.
pub fn reenable_aux<const N: usize>(
    port: &mut impl Port,
    keyboard: &mut Ring<N>,
) -> Result<(), Refusal> {
    aux_command(port, keyboard, DEVICE_ENABLE_SCANNING)
}

fn aux_command<const N: usize>(
    port: &mut impl Port,
    keyboard: &mut Ring<N>,
    value: u8,
) -> Result<(), Refusal> {
    for _ in 0..ENABLE_ATTEMPTS {
        command(port, 0xd4)?;
        input_empty(port)?;
        port.write_data(value);
        match aux_reply(port, keyboard)? {
            DEVICE_ACK => return Ok(()),
            DEVICE_RESEND => {}
            _ => return Err(Refusal::NoAck),
        }
    }
    Err(Refusal::ResendLimit)
}

fn aux_reply<const N: usize>(port: &mut impl Port, keyboard: &mut Ring<N>) -> Result<u8, Refusal> {
    for _ in 0..ACK_POLLS {
        let status = port.status();
        if status == STATUS_ABSENT {
            return Err(Refusal::Absent);
        }
        if status & STATUS_OUTPUT_FULL != 0 {
            let byte = port.data();
            let clean = status & (STATUS_TIMEOUT | STATUS_PARITY) == 0;
            if status & STATUS_AUX != 0 {
                if clean {
                    return Ok(byte);
                }
            } else {
                keyboard.push(if clean { byte } else { 0xff });
            }
        }
        pause(port)?;
    }
    Err(Refusal::NoAck)
}

/// What else the boot line selected, as src/main.rs has already resolved it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BootLine {
    pub usb_keyboard: bool,
    /// An AP fixture. Operator SMP starts later with the PIC on the BSP.
    pub application_processor: bool,
    /// The kernel test, pressure and startup-pressure modes.
    pub qualification_mode: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootRefusal {
    /// One seat, one translator and one Console keyboard source.
    UsbKeyboard,
    /// The keyboard pump and IRQ1 are BSP-only on the 8259; nothing has
    /// qualified them inside an AP fixture or qualification mode.
    ApOrTest,
}

impl BootRefusal {
    pub fn name(self) -> &'static str {
        match self {
            BootRefusal::UsbKeyboard => "usb-keyboard",
            BootRefusal::ApOrTest => "ap-or-test",
        }
    }
}

/// Whether `ps2-keyboard` may run with the rest of the boot line.
pub fn admit(line: BootLine) -> Result<(), BootRefusal> {
    if line.usb_keyboard {
        Err(BootRefusal::UsbKeyboard)
    } else if line.application_processor || line.qualification_mode {
        Err(BootRefusal::ApOrTest)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
