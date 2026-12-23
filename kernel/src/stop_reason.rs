//! What the screen says when the kernel ends a boot. The machine may have no
//! serial port, and ordinary kernel records are not drawn, so the last one
//! is kept here and shown with the final restart advice.

/// Longer records are cut. The reason words come early in a record.
pub const CAPACITY: usize = 160;

/// The platform installer writes this menu entry beside the ordinary one.
pub const PROCESSOR_FAILED: &str = "A processor stopped working. If this happens again, restart the computer and choose \"ABSD with one processor\".\n";

/// The last record that was not drawn on the screen.
pub struct Hidden {
    bytes: [u8; CAPACITY],
    len: usize,
    ended: bool,
    held: bool,
}

impl Hidden {
    pub const EMPTY: Self = Self {
        bytes: [0; CAPACITY],
        len: 0,
        ended: false,
        held: false,
    };

    pub fn push(&mut self, byte: u8) {
        if self.held {
            return;
        }
        if byte == b'\n' {
            self.ended = true;
            return;
        }
        if self.ended {
            self.ended = false;
            self.len = 0;
        }
        if let Some(slot) = self.bytes.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        }
    }

    /// The screen already shows the latest message.
    pub fn shown(&mut self) {
        if !self.held {
            self.len = 0;
        }
    }

    /// The boot is ending: later shutdown records must not replace this one.
    pub fn hold(&mut self) {
        self.held = true;
    }

    pub fn held(&self) -> Option<&[u8]> {
        self.bytes
            .get(..self.len)
            .filter(|text| self.held && !text.is_empty())
    }
}

/// The sentence to draw for a held record, and the label before the record
/// itself. `menu` says this boot came from the installed disk's boot menu.
pub fn explain(record: &[u8], menu: bool) -> [&'static str; 2] {
    if record.starts_with(b"The startup settings are invalid.") {
        return ["", ""];
    }
    let starts = |words: &[&str]| words.iter().any(|w| record.starts_with(w.as_bytes()));
    let sentence = if starts(&["SMP RETIREMENT REFUSED"]) && record.ends_with(b"reason=missing-ack")
    {
        if menu {
            "A processor stopped working. Restart the computer and choose \"ABSD with one processor\".\n"
        } else {
            "A processor stopped working.\n"
        }
    } else if starts(&[
        "SMP OPERATOR REFUSED reason=startup-timeout",
        "SMP OPERATOR REFUSED reason=interrupted-start",
        "SMP OPERATOR REFUSED reason=timer-ready-timeout",
    ]) {
        if menu {
            "A processor did not start. Restart the computer and choose \"ABSD with one processor\".\n"
        } else {
            "A processor did not start.\n"
        }
    } else if starts(&["BLOCK DEVICE FAILED", "BLOCK PARTITION REFUSED"]) {
        "ABSD could not use its disk.\n"
    } else if starts(&["TIMER FAILED"]) {
        "This computer's timer did not work.\n"
    } else if starts(&["DMA CONTAIN", "DMAR CONTAIN"])
        && record.windows(9).any(|w| w == b" REFUSED ")
    {
        "ABSD could not set up memory protection for devices.\n"
    } else if starts(&["memory-map:"]) {
        "ABSD could not use this computer's memory.\n"
    } else if starts(&["MULTIBOOT INFO REFUSED", "BOOT INFO REFUSED"]) {
        "ABSD could not read the information from the boot menu.\n"
    } else {
        return ["ABSD stopped.\n", "Last message: "];
    };
    [sentence, "Reason: "]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(hidden: &mut Hidden, text: &str) {
        text.bytes().for_each(|b| hidden.push(b));
    }

    #[test]
    fn holds_the_last_whole_record_across_shutdown_records() {
        let mut h = Hidden::EMPTY;
        feed(&mut h, "BLOCK BACKEND ahci\nBLOCK DEVICE FAILED: Device\n");
        assert_eq!(h.held(), None, "a boot that goes on explains nothing");
        h.hold();
        feed(&mut h, "AHCI STOP done\n");
        assert_eq!(h.held(), Some(&b"BLOCK DEVICE FAILED: Device"[..]));
        h.hold();
        assert_eq!(h.held(), Some(&b"BLOCK DEVICE FAILED: Device"[..]));
    }

    #[test]
    fn a_message_already_on_the_screen_is_not_repeated() {
        let mut h = Hidden::EMPTY;
        feed(&mut h, "older record\n");
        h.shown();
        h.hold();
        assert_eq!(h.held(), None);
        feed(&mut h, "later record\n");
        assert_eq!(h.held(), None);
    }

    #[test]
    fn blank_lines_do_not_replace_a_record_and_long_ones_are_cut() {
        let mut h = Hidden::EMPTY;
        feed(&mut h, "TIMER FAILED ticks=0\n\n");
        h.hold();
        assert_eq!(h.held(), Some(&b"TIMER FAILED ticks=0"[..]));
        let mut h = Hidden::EMPTY;
        (0..CAPACITY + 9).for_each(|_| h.push(b'x'));
        h.hold();
        assert_eq!(h.held(), Some(&[b'x'; CAPACITY][..]));
    }

    #[test]
    fn processor_failures_name_the_menu_entry_only_where_it_exists() {
        for reason in [
            "startup-timeout",
            "interrupted-start",
            "timer-ready-timeout",
        ] {
            let record = std::format!("SMP OPERATOR REFUSED reason={reason}");
            assert_eq!(
                explain(record.as_bytes(), true),
                [
                    "A processor did not start. Restart the computer and choose \"ABSD with one processor\".\n",
                    "Reason: ",
                ]
            );
            assert_eq!(
                explain(record.as_bytes(), false),
                ["A processor did not start.\n", "Reason: "]
            );
        }
        assert_eq!(
            explain(b"SMP RETIREMENT REFUSED cpu=3 reason=missing-ack", true),
            [
                "A processor stopped working. Restart the computer and choose \"ABSD with one processor\".\n",
                "Reason: ",
            ]
        );
        assert_eq!(
            explain(b"SMP RETIREMENT REFUSED cpu=3 reason=missing-ack", false),
            ["A processor stopped working.\n", "Reason: "]
        );
        assert_eq!(
            explain(b"SMP OPERATOR REFUSED reason=option", true),
            ["ABSD stopped.\n", "Last message: "]
        );
    }

    #[test]
    fn known_failures_get_a_plain_sentence() {
        for (record, sentence) in [
            (
                "BLOCK DEVICE FAILED: Device",
                "ABSD could not use its disk.\n",
            ),
            (
                "BLOCK PARTITION REFUSED NVMe declaration mismatch",
                "ABSD could not use its disk.\n",
            ),
            (
                "TIMER FAILED ticks=0 (no PIT interrupts through the 8259 within the TSC bound)",
                "This computer's timer did not work.\n",
            ),
            (
                "DMA CONTAIN WORD REFUSED reason=beyond-plan",
                "ABSD could not set up memory protection for devices.\n",
            ),
            (
                "DMAR CONTAIN REFUSED stage=backend reason=ivrs-and-dmar registers=unwritten",
                "ABSD could not set up memory protection for devices.\n",
            ),
            (
                "memory-map: malformed or unavailable",
                "ABSD could not use this computer's memory.\n",
            ),
            (
                "MULTIBOOT INFO REFUSED at=0x0 bytes=unread reason=x",
                "ABSD could not read the information from the boot menu.\n",
            ),
            (
                "BOOT INFO REFUSED reason=malformed-boot-info",
                "ABSD could not read the information from the boot menu.\n",
            ),
        ] {
            assert_eq!(
                explain(record.as_bytes(), true),
                [sentence, "Reason: "],
                "{record}"
            );
        }
        // Not known to be the cause: say only what is certain.
        assert_eq!(
            explain(
                b"DMA CONTAIN TAKEN pci=01:00.0 driver=ahci inherited=no scope=ok",
                true
            ),
            ["ABSD stopped.\n", "Last message: "]
        );
        assert_eq!(
            explain(b"MACHINE STOP code=70", true),
            ["ABSD stopped.\n", "Last message: "]
        );
        // Already a plain sentence.
        assert_eq!(
            explain(
                b"The startup settings are invalid. Restart and select the original boot entry.",
                true
            ),
            ["", ""]
        );
    }
}
