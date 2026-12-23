//! Scancode set 1 (the i8042's translated form) to the USB HID boot-report
//! representation the existing keyboard path consumes. Pure and host-tested.
//!
//! A PS/2 keyboard reports edges, never state. This module tracks the keys it
//! has seen go down and not yet come up, and renders that set as the 8-byte
//! boot report `usb_keyboard::Reports` already validates, so the keymap,
//! modifier, Caps, Ctrl and event-seat rules stay in one place.

use crate::usb_keyboard::{Error, ObservedReport, Reports};

/// One HID boot report: modifier bitmap, reserved zero, six usages.
pub type Report = [u8; 8];

/// The HID ErrorRollOver report. `Reports` refuses it and breaks continuity,
/// which is what a lost PS/2 edge requires.
pub const LOSS: Report = [0, 0, 1, 1, 1, 1, 1, 1];
/// The tracked set after a loss: nothing known to be down.
pub const EMPTY: Report = [0; 8];

const LEFT_SHIFT: u8 = 0xe1;

/// HID usage for a set-1 make code without prefix; 0 is unassigned.
const BASE: [u8; 0x59] = [
    0x00, 0x29, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, // 00: -, Esc, 1..6
    0x24, 0x25, 0x26, 0x27, 0x2d, 0x2e, 0x2a, 0x2b, // 08: 7..0, -, =, Backspace, Tab
    0x14, 0x1a, 0x08, 0x15, 0x17, 0x1c, 0x18, 0x0c, // 10: q w e r t y u i
    0x12, 0x13, 0x2f, 0x30, 0x28, 0xe0, 0x04, 0x16, // 18: o p [ ] Enter LCtrl a s
    0x07, 0x09, 0x0a, 0x0b, 0x0d, 0x0e, 0x0f, 0x33, // 20: d f g h j k l ;
    0x34, 0x35, 0xe1, 0x31, 0x1d, 0x1b, 0x06, 0x19, // 28: ' ` LShift \ z x c v
    0x05, 0x11, 0x10, 0x36, 0x37, 0x38, 0xe5, 0x55, // 30: b n m , . / RShift KP*
    0xe2, 0x2c, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, // 38: LAlt Space Caps F1..F5
    0x3f, 0x40, 0x41, 0x42, 0x43, 0x53, 0x47, 0x5f, // 40: F6..F10 Num Scroll KP7
    0x60, 0x61, 0x56, 0x5c, 0x5d, 0x5e, 0x57, 0x59, // 48: KP8 KP9 KP- KP4 KP5 KP6 KP+ KP1
    0x5a, 0x5b, 0x62, 0x63, 0x00, 0x00, 0x64, 0x44, // 50: KP2 KP3 KP0 KP. - - 102nd F11
    0x45, // 58: F12
];

/// HID usage for a make code after E0; 0 is unassigned. The fake shifts
/// (E0 2A, E0 36) are unassigned on purpose.
const fn extended(code: u8) -> u8 {
    match code {
        0x1c => 0x58, // keypad Enter
        0x1d => 0xe4, // right Ctrl
        0x35 => 0x54, // keypad /
        0x37 => 0x46, // Print Screen
        0x38 => 0xe6, // right Alt
        0x47 => 0x4a, // Home
        0x48 => 0x52, // Up
        0x49 => 0x4b, // Page Up
        0x4b => 0x50, // Left
        0x4d => 0x4f, // Right
        0x4f => 0x4d, // End
        0x50 => 0x51, // Down
        0x51 => 0x4e, // Page Down
        0x52 => 0x49, // Insert
        0x53 => 0x4c, // Delete
        0x5b => 0xe3, // left GUI
        0x5c => 0xe7, // right GUI
        0x5d => 0x65, // Application
        _ => 0,
    }
}

/// The usage a set-1 code names, with its E0 prefix state; None for an
/// unassigned code. `code` has the break bit already removed.
pub const fn usage(code: u8, prefixed: bool) -> Option<u8> {
    let usage = if prefixed {
        extended(code)
    } else if (code as usize) < BASE.len() {
        BASE[code as usize]
    } else {
        0
    };
    if usage == 0 { None } else { Some(usage) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Prefix, protocol byte, typematic repeat, unmatched break, unassigned
    /// code or part of Pause: the tracked set is unchanged.
    Nothing,
    /// The tracked set changed; this is its boot report (ErrorRollOver when
    /// more than six ordinary keys are down, as a boot keyboard would send).
    Report(Report),
    /// Edges were lost. The tracked set is now empty: publish [`LOSS`], then
    /// [`EMPTY`] so text suppression for previously held keys is released.
    Lost,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    /// Make codes for a key already down (device typematic repeat).
    pub typematic: u64,
    /// Break codes for a key not tracked as down.
    pub unmatched_breaks: u64,
    /// ACK, RESEND and ECHO outside bring-up.
    pub protocol: u64,
    /// Overrun (00, FF), BAT completion, and caller-reported loss.
    pub lost: u64,
    /// Codes with no usage, fake shifts, and Pause/Break sequences.
    pub ignored: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Prefix {
    None,
    E0,
    /// Remaining bytes of an E1 sequence (E1 1D 45, E1 9D C5).
    Pause(u8),
}

/// Decoder and tracked key set for one keyboard.
#[derive(Clone, Debug)]
pub struct Translator {
    prefix: Prefix,
    modifiers: u8,
    /// One bit per HID usage 0x00..=0xff below the modifier range.
    down: [u64; 4],
    pub counters: Counters,
}

impl Default for Translator {
    fn default() -> Self {
        Self::new()
    }
}

impl Translator {
    pub const fn new() -> Self {
        Self {
            prefix: Prefix::None,
            modifiers: 0,
            down: [0; 4],
            counters: Counters {
                typematic: 0,
                unmatched_breaks: 0,
                protocol: 0,
                lost: 0,
                ignored: 0,
            },
        }
    }

    fn is_down(&self, usage: u8) -> bool {
        if usage >= 0xe0 {
            self.modifiers & (1 << (usage - 0xe0)) != 0
        } else {
            self.down[usize::from(usage >> 6)] & (1 << (usage & 63)) != 0
        }
    }

    fn set(&mut self, usage: u8, pressed: bool) {
        if usage >= 0xe0 {
            let bit = 1 << (usage - 0xe0);
            self.modifiers = if pressed {
                self.modifiers | bit
            } else {
                self.modifiers & !bit
            };
        } else {
            let (word, bit) = (usize::from(usage >> 6), 1 << (usage & 63));
            if pressed {
                self.down[word] |= bit;
            } else {
                self.down[word] &= !bit;
            }
        }
    }

    /// The tracked set as a boot report, usages ascending.
    pub fn report(&self) -> Report {
        let count: u32 = self.down.iter().map(|word| word.count_ones()).sum();
        if count > 6 {
            let mut report = LOSS;
            report[0] = self.modifiers;
            return report;
        }
        let mut report = [0; 8];
        report[0] = self.modifiers;
        let mut at = 2;
        for usage in 0..=0xdfu8 {
            if self.is_down(usage) {
                report[at] = usage;
                at += 1;
            }
        }
        report
    }

    /// The caller lost bytes before they reached this decoder (controller
    /// parity/timeout flag, software ring overflow).
    pub fn lose(&mut self) -> Step {
        self.prefix = Prefix::None;
        self.modifiers = 0;
        self.down = [0; 4];
        self.counters.lost += 1;
        Step::Lost
    }

    /// One byte from port 1 with translation on, in arrival order.
    pub fn feed(&mut self, byte: u8) -> Step {
        if let Prefix::Pause(left) = self.prefix {
            // Pause has no break and its bytes alias Ctrl/NumLock codes.
            self.prefix = if left > 1 {
                Prefix::Pause(left - 1)
            } else {
                Prefix::None
            };
            if left == 1 {
                self.counters.ignored += 1;
            }
            return Step::Nothing;
        }
        let prefixed = self.prefix == Prefix::E0;
        self.prefix = Prefix::None;
        match byte {
            0xe0 => {
                self.prefix = Prefix::E0;
                return Step::Nothing;
            }
            0xe1 => {
                self.prefix = Prefix::Pause(2);
                return Step::Nothing;
            }
            // Key detection error or internal buffer overrun.
            0x00 | 0xff => return self.lose(),
            // ACK, RESEND, ECHO: nothing was asked after bring-up.
            0xfa | 0xfe | 0xee => {
                self.counters.protocol += 1;
                return Step::Nothing;
            }
            // In set 1 this byte is both left-Shift break and the device's
            // self-test completion. It is the break only while that key is
            // tracked down; otherwise the device has reset and forgotten
            // every held key.
            0xaa if !prefixed && !self.is_down(LEFT_SHIFT) => return self.lose(),
            _ => {}
        }
        let pressed = byte & 0x80 == 0;
        let Some(usage) = usage(byte & 0x7f, prefixed) else {
            self.counters.ignored += 1;
            return Step::Nothing;
        };
        if self.is_down(usage) == pressed {
            if pressed {
                self.counters.typematic += 1;
            } else {
                self.counters.unmatched_breaks += 1;
            }
            return Step::Nothing;
        }
        self.set(usage, pressed);
        Step::Report(self.report())
    }
}

/// Publish one decoder step exactly as the USB runtime publishes one
/// interrupt report (src/xhci_keyboard.rs): `observe` is the event seat's
/// verdict on the observation and returns whether this report takes the
/// Console text route; `text` receives the bytes for the Console FIFO.
/// Physical and Caps state progress in `reports` on either route.
pub fn publish(
    step: Step,
    reports: &mut Reports,
    mut observe: impl FnMut(Result<ObservedReport, Error>) -> bool,
    mut text: impl FnMut(&[u8]),
) {
    let (sequence, count): ([Report; 2], usize) = match step {
        Step::Nothing => ([EMPTY; 2], 0),
        Step::Report(report) => ([report, EMPTY], 1),
        Step::Lost => ([LOSS, EMPTY], 2),
    };
    for bytes in &sequence[..count] {
        let observation = reports.observe(bytes);
        let text_route = observe(observation);
        let presses = match observation {
            Ok(report) => Ok(report.text),
            Err(_) if text_route => reports.translate(bytes),
            Err(error) => Err(error),
        };
        if let Ok(presses) = presses
            && text_route
        {
            text(presses.bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::keyboard::{Lease, LossReason};
    use crate::keyboard_control::Authority;
    use absd_abi::keyboard::{Baseline, Event, Record};
    use std::vec;
    use std::vec::Vec;

    /// The bytes the Console receives when `codes` pass through the decoder
    /// and the unchanged USB translator, as the native runtime wires them.
    fn typed(translator: &mut Translator, reports: &mut Reports, codes: &[u8]) -> Vec<u8> {
        let mut text = Vec::new();
        for &code in codes {
            let step = translator.feed(code);
            // No event seat: every valid observation takes the text route.
            publish(
                step,
                reports,
                |observation| observation.is_ok(),
                |bytes| text.extend_from_slice(bytes),
            );
        }
        text
    }

    fn text(codes: &[u8]) -> Vec<u8> {
        typed(&mut Translator::new(), &mut Reports::new(), codes)
    }

    /// Make then break of each code.
    fn taps(codes: &[u8]) -> Vec<u8> {
        codes.iter().flat_map(|&c| [c, c | 0x80]).collect()
    }

    #[test]
    fn every_printable_key_reaches_the_existing_us_keymap() {
        // The four typing rows in scancode order, then Space.
        let rows: &[u8] = &[
            0x29, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x10,
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x2b, 0x1e, 0x1f,
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
            0x31, 0x32, 0x33, 0x34, 0x35, 0x39,
        ];
        assert_eq!(
            text(&taps(rows)),
            b"`1234567890-=qwertyuiop[]\\asdfghjkl;'zxcvbnm,./ "
        );
        let mut shifted = vec![0x2a];
        shifted.extend(taps(rows));
        shifted.push(0xaa);
        assert_eq!(
            text(&shifted),
            b"~!@#$%^&*()_+QWERTYUIOP{}|ASDFGHJKL:\"ZXCVBNM<>? "
        );
        // Enter, Esc, Backspace, Tab.
        assert_eq!(text(&taps(&[0x1c, 0x01, 0x0e, 0x0f])), b"\n\x1b\x7f\t");
    }

    #[test]
    fn base_table_assigns_each_usage_once_inside_the_boot_range() {
        let mut seen = [false; 256];
        for code in 0..0x80u8 {
            for prefixed in [false, true] {
                let Some(usage) = usage(code, prefixed) else {
                    continue;
                };
                assert!(
                    (0x04..=0xa4).contains(&usage) || (0xe0..=0xe7).contains(&usage),
                    "code {code:#x} prefixed={prefixed} usage {usage:#x}"
                );
                assert!(!seen[usize::from(usage)], "usage {usage:#x} twice");
                seen[usize::from(usage)] = true;
            }
        }
        // Letters, digits, the 16 punctuation/control keys of the typing
        // block, F1..F12 and all eight modifiers are reachable.
        // 0x32 (non-US #) shares its set-1 code with backslash.
        for usage in (0x04..=0x45).filter(|&u| u != 0x32).chain(0xe0..=0xe7) {
            assert!(seen[usage], "usage {usage:#x} unreachable");
        }
        assert_eq!(usage(0x54, false), None);
        assert_eq!(usage(0x59, false), None);
        assert_eq!(usage(0x7f, false), None);
    }

    #[test]
    fn modifiers_set_their_bit_and_produce_no_text() {
        let keys: [(&[u8], &[u8], u8); 8] = [
            (&[0x1d], &[0x9d], 0x01),
            (&[0x2a], &[0xaa], 0x02),
            (&[0x38], &[0xb8], 0x04),
            (&[0xe0, 0x5b], &[0xe0, 0xdb], 0x08),
            (&[0xe0, 0x1d], &[0xe0, 0x9d], 0x10),
            (&[0x36], &[0xb6], 0x20),
            (&[0xe0, 0x38], &[0xe0, 0xb8], 0x40),
            (&[0xe0, 0x5c], &[0xe0, 0xdc], 0x80),
        ];
        for (make, release, bit) in keys {
            let mut translator = Translator::new();
            let mut reports = Reports::new();
            assert!(typed(&mut translator, &mut reports, make).is_empty());
            assert_eq!(translator.report(), [bit, 0, 0, 0, 0, 0, 0, 0]);
            assert!(typed(&mut translator, &mut reports, release).is_empty());
            assert_eq!(translator.report(), EMPTY);
        }
    }

    #[test]
    fn control_caps_and_right_modifiers_use_the_existing_rules() {
        // Ctrl-C, Ctrl-] (the local console prefix), right Ctrl-D.
        assert_eq!(text(&[0x1d, 0x2e, 0xae, 0x1b, 0x9b, 0x9d]), &[3, 0x1d]);
        assert_eq!(text(&[0xe0, 0x1d, 0x20, 0xa0, 0xe0, 0x9d]), &[4]);
        // Right Shift.
        assert_eq!(text(&[0x36, 0x1e, 0x9e, 0xb6, 0x1e, 0x9e]), b"Aa");
        // Caps toggles on its make only; Shift inverts it.
        assert_eq!(
            text(&[
                0x3a, 0xba, 0x1e, 0x9e, 0x2a, 0x1e, 0x9e, 0xaa, 0x3a, 0xba, 0x1e
            ]),
            b"Aaa"
        );
        // Alt suppresses text, as on the USB path.
        assert_eq!(text(&[0x38, 0x1e, 0x9e, 0xb8]), b"");
    }

    #[test]
    fn extended_keys_map_to_their_usages() {
        let keys: [(u8, u8); 18] = [
            (0x1c, 0x58),
            (0x1d, 0xe4),
            (0x35, 0x54),
            (0x37, 0x46),
            (0x38, 0xe6),
            (0x47, 0x4a),
            (0x48, 0x52),
            (0x49, 0x4b),
            (0x4b, 0x50),
            (0x4d, 0x4f),
            (0x4f, 0x4d),
            (0x50, 0x51),
            (0x51, 0x4e),
            (0x52, 0x49),
            (0x53, 0x4c),
            (0x5b, 0xe3),
            (0x5c, 0xe7),
            (0x5d, 0x65),
        ];
        for (code, usage) in keys {
            let mut translator = Translator::new();
            assert_eq!(translator.feed(0xe0), Step::Nothing);
            let Step::Report(report) = translator.feed(code) else {
                panic!("E0 {code:#x} made no report");
            };
            if usage >= 0xe0 {
                assert_eq!(report, [1 << (usage - 0xe0), 0, 0, 0, 0, 0, 0, 0]);
            } else {
                assert_eq!(report, [0, 0, usage, 0, 0, 0, 0, 0]);
            }
            assert_eq!(translator.feed(0xe0), Step::Nothing);
            assert_eq!(translator.feed(code | 0x80), Step::Report(EMPTY));
        }
        // The prefix applies to one byte: E0 48 then 48 are Up and keypad 8.
        let mut translator = Translator::new();
        translator.feed(0xe0);
        translator.feed(0x48);
        assert_eq!(
            translator.feed(0x48),
            Step::Report([0, 0, 0x52, 0x60, 0, 0, 0, 0])
        );
        // Physical navigation and keypad Enter have terminal encodings.
        assert_eq!(
            text(&[0xe0, 0x48, 0xe0, 0xc8, 0xe0, 0x1c, 0xe0, 0x9c]),
            b"\x1b[A\r"
        );
    }

    #[test]
    fn fake_shifts_and_pause_change_nothing() {
        let mut translator = Translator::new();
        // Shifted navigation: E0 2A/E0 AA and E0 36/E0 B6 wrap the key.
        for code in [0xe0, 0x2a, 0xe0, 0xaa, 0xe0, 0x36, 0xe0, 0xb6] {
            assert_eq!(translator.feed(code), Step::Nothing, "{code:#x}");
        }
        assert_eq!(translator.report(), EMPTY);
        assert_eq!(translator.counters.ignored, 4);
        assert_eq!(translator.counters.lost, 0);
        // Pause: E1 1D 45 E1 9D C5. Neither Ctrl nor NumLock moves.
        for code in [0xe1, 0x1d, 0x45, 0xe1, 0x9d, 0xc5] {
            assert_eq!(translator.feed(code), Step::Nothing, "{code:#x}");
        }
        assert_eq!(translator.report(), EMPTY);
        // Ctrl-Break (E0 46 E0 C6) is unassigned.
        for code in [0xe0, 0x46, 0xe0, 0xc6] {
            assert_eq!(translator.feed(code), Step::Nothing);
        }
        // The decoder is back in step: a plain key follows.
        assert_eq!(
            translator.feed(0x1e),
            Step::Report([0, 0, 4, 0, 0, 0, 0, 0])
        );
        // A real left Shift held around a fake shift stays down.
        let mut translator = Translator::new();
        translator.feed(0x2a);
        for code in [0xe0, 0xaa, 0xe0, 0x47, 0xe0, 0xc7, 0xe0, 0x2a] {
            translator.feed(code);
        }
        assert_eq!(translator.report(), [0x02, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn typematic_repeat_is_one_press_as_on_the_usb_path() {
        let mut translator = Translator::new();
        let mut reports = Reports::new();
        assert_eq!(
            typed(
                &mut translator,
                &mut reports,
                &[0x1e, 0x1e, 0x1e, 0x1e, 0x9e]
            ),
            b"a"
        );
        assert_eq!(translator.counters.typematic, 3);
        // A repeating modifier does not toggle.
        assert_eq!(
            typed(
                &mut translator,
                &mut reports,
                &[0x2a, 0x2a, 0x2a, 0x1e, 0x9e, 0xaa]
            ),
            b"A"
        );
        assert_eq!(translator.counters.typematic, 5);
        assert_eq!(translator.report(), EMPTY);
    }

    #[test]
    fn break_without_make_is_counted_and_ignored() {
        let mut translator = Translator::new();
        assert_eq!(translator.feed(0x9e), Step::Nothing);
        assert_eq!(translator.feed(0xe0), Step::Nothing);
        assert_eq!(translator.feed(0xc8), Step::Nothing);
        assert_eq!(translator.feed(0x9d), Step::Nothing);
        assert_eq!(translator.counters.unmatched_breaks, 3);
        assert_eq!(translator.report(), EMPTY);
        assert_eq!(
            translator.feed(0x1e),
            Step::Report([0, 0, 4, 0, 0, 0, 0, 0])
        );
    }

    #[test]
    fn overrun_clears_the_tracked_set_and_releases_text_suppression() {
        for overrun in [0x00, 0xff] {
            let mut translator = Translator::new();
            let mut reports = Reports::new();
            // Ctrl and `a` held; their breaks are lost with the overrun.
            assert!(typed(&mut translator, &mut reports, &[0x1d]).is_empty());
            assert_eq!(typed(&mut translator, &mut reports, &[0x1e]), &[1]);
            assert_eq!(translator.feed(overrun), Step::Lost);
            assert_eq!(translator.report(), EMPTY);
            assert_eq!(translator.counters.lost, 1);
            assert_eq!(reports.observe(&LOSS), Err(Error::ReportError));
            let resync = reports.observe(&EMPTY).unwrap();
            assert_eq!(resync.before, None);
            // No stuck Ctrl, and the next `a` press types again.
            assert_eq!(typed(&mut translator, &mut reports, &[0x1e, 0x9e]), b"a");
        }
        // An overrun inside a prefix also drops the prefix.
        let mut translator = Translator::new();
        translator.feed(0xe0);
        assert_eq!(translator.feed(0xff), Step::Lost);
        assert_eq!(
            translator.feed(0x48),
            Step::Report([0, 0, 0x60, 0, 0, 0, 0, 0])
        );
    }

    #[test]
    fn protocol_bytes_are_never_keys() {
        let mut translator = Translator::new();
        for byte in [0xfa, 0xfe, 0xee] {
            assert_eq!(translator.feed(byte), Step::Nothing, "{byte:#x}");
        }
        assert_eq!(translator.counters.protocol, 3);
        assert_eq!(translator.report(), EMPTY);
        // BAT completion with left Shift up: a device reset, not a break.
        translator.feed(0x1e);
        assert_eq!(translator.feed(0xaa), Step::Lost);
        assert_eq!(translator.report(), EMPTY);
        assert_eq!(translator.counters.unmatched_breaks, 0);
        // The same byte with left Shift down is its break.
        translator.feed(0x2a);
        assert_eq!(translator.feed(0xaa), Step::Report(EMPTY));
        assert_eq!(translator.counters.lost, 1);
        // A protocol byte after E0 consumes the prefix.
        translator.feed(0xe0);
        assert_eq!(translator.feed(0xfa), Step::Nothing);
        assert_eq!(
            translator.feed(0x48),
            Step::Report([0, 0, 0x60, 0, 0, 0, 0, 0])
        );
    }

    #[test]
    fn seventh_key_reports_rollover_like_a_boot_keyboard() {
        let mut translator = Translator::new();
        let mut reports = Reports::new();
        // a s d f g h, with left Shift.
        let six = [0x2a, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23];
        assert_eq!(typed(&mut translator, &mut reports, &six), b"ASDFGH");
        assert_eq!(translator.report(), [0x02, 0, 4, 7, 9, 10, 11, 22]);
        assert_eq!(
            translator.feed(0x24),
            Step::Report([0x02, 0, 1, 1, 1, 1, 1, 1])
        );
        assert_eq!(
            reports.observe(&translator.report()),
            Err(Error::ReportError)
        );
        // Releasing one returns to an ordinary report.
        assert_eq!(
            translator.feed(0x9e),
            Step::Report([0x02, 0, 7, 9, 10, 11, 13, 22])
        );
    }

    #[test]
    fn caller_loss_matches_overrun() {
        let mut translator = Translator::new();
        translator.feed(0x1d);
        translator.feed(0xe0);
        assert_eq!(translator.lose(), Step::Lost);
        assert_eq!(translator.report(), EMPTY);
        assert_eq!(
            translator.feed(0x1c),
            Step::Report([0, 0, 0x28, 0, 0, 0, 0, 0])
        );
    }

    const INIT: u64 = 0x100_000001;

    /// Codes through the decoder into the real seat authority, with the
    /// Console bytes that the text route produced.
    fn seated(
        authority: &mut Authority,
        translator: &mut Translator,
        reports: &mut Reports,
        codes: &[u8],
        tick: u64,
    ) -> Vec<u8> {
        let mut text = Vec::new();
        for &code in codes {
            let step = translator.feed(code);
            publish(
                step,
                reports,
                |observation| authority.observe(observation, tick),
                |bytes| text.extend_from_slice(bytes),
            );
        }
        text
    }

    fn events(authority: &mut Authority, lease: Lease) -> Vec<Event> {
        let mut out = Vec::new();
        while let Some(bytes) = authority.seat.read(INIT, lease).unwrap() {
            out.push(Record::from_bytes(bytes).unwrap().event());
        }
        out
    }

    fn baseline(modifiers: u8, keys: &[u8]) -> Baseline {
        let mut all = [0; 6];
        all[..keys.len()].copy_from_slice(keys);
        Baseline {
            modifiers,
            keys: all,
            key_count: keys.len() as u8,
        }
    }

    #[test]
    fn event_seat_sees_edges_sync_and_loss_and_takes_text_focus() {
        let mut authority = Authority::new(INIT);
        let mut translator = Translator::new();
        let mut reports = Reports::new();
        let seat = &mut authority.seat;
        let designation = seat.prepare_designation(INIT, INIT).unwrap();
        seat.commit_designation(INIT, designation).unwrap();
        // Bring-up observes no key state: there is no baseline to claim.
        assert_eq!(
            seat.prepare_claim(INIT, designation),
            Err(crate::keyboard::Error::NotReady)
        );
        // Without a lease the keys are Console text.
        assert_eq!(
            seated(
                &mut authority,
                &mut translator,
                &mut reports,
                &[0x1e, 0x9e],
                5
            ),
            b"a"
        );
        let seat = &mut authority.seat;
        let lease = seat.prepare_claim(INIT, designation).unwrap();
        seat.commit_claim(INIT, lease).unwrap();
        assert_eq!(
            events(&mut authority, lease),
            [Event::Sync(baseline(0, &[]))]
        );
        // With a lease: edges, including typematic and an unmatched break
        // that add nothing, and no Console text.
        let codes = [
            0x2a, 0x1e, 0x1e, 0x1e, 0x9e, 0x9f, 0xe0, 0x48, 0xe0, 0xc8, 0xaa,
        ];
        assert!(seated(&mut authority, &mut translator, &mut reports, &codes, 6).is_empty());
        assert_eq!(
            events(&mut authority, lease),
            [
                Event::Press {
                    usage: 0xe1,
                    modifiers: 0x02
                },
                Event::Press {
                    usage: 0x04,
                    modifiers: 0x02
                },
                Event::Release {
                    usage: 0x04,
                    modifiers: 0x02
                },
                Event::Press {
                    usage: 0x52,
                    modifiers: 0x02
                },
                Event::Release {
                    usage: 0x52,
                    modifiers: 0x02
                },
                Event::Release {
                    usage: 0xe1,
                    modifiers: 0
                },
            ]
        );
        // Overrun with Ctrl held: LOST, then a resynchronised empty set;
        // the lost release is never invented as an edge.
        assert!(
            seated(
                &mut authority,
                &mut translator,
                &mut reports,
                &[0x1d, 0xff],
                7
            )
            .is_empty()
        );
        assert_eq!(
            events(&mut authority, lease),
            [
                Event::Press {
                    usage: 0xe0,
                    modifiers: 0x01
                },
                Event::Lost {
                    baseline: None,
                    reason: LossReason::Rollover,
                    omitted: 0
                },
                Event::Sync(baseline(0, &[])),
            ]
        );
        // The attachment is the boot attachment; nothing fenced the source.
        assert!(authority.seat.source_live());
        assert_eq!(lease.designation.attachment, 1);
    }
}
