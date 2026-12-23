//! The disk controllers this boot could not use, each with the first reason
//! given. The installer shows them: its user may have no serial port.
use crate::dma_contain::Bdf;
use core::fmt::{self, Write};

/// More controllers than any boot binds; the rest are only counted.
const CAPACITY: usize = 8;

#[derive(Clone, Copy)]
struct Refusal {
    at: Bdf,
    family: &'static str,
    reason: [u8; 48],
    len: usize,
}

pub struct Refusals {
    list: [Option<Refusal>; CAPACITY],
    more: bool,
}

impl Refusals {
    pub const EMPTY: Self = Self {
        list: [None; CAPACITY],
        more: false,
    };

    /// `owner` is the driver that would have used the controller, if any.
    pub fn note(&mut self, at: Bdf, owner: Option<&str>, reason: fmt::Arguments<'_>) {
        let family = match owner {
            Some("ahci") => "SATA disk",
            Some("nvme") => "NVMe disk",
            None => "disk",
            Some(_) => return,
        };
        if self.list.iter().flatten().any(|r| r.at == at) {
            return;
        }
        let Some(slot) = self.list.iter_mut().find(|r| r.is_none()) else {
            self.more = true;
            return;
        };
        let entry = slot.insert(Refusal {
            at,
            family,
            reason: [0; 48],
            len: 0,
        });
        let _ = entry.write_fmt(reason);
    }
}

impl Write for Refusal {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            // `len` runs one past the buffer when the reason was cut.
            if let Some(slot) = self.reason.get_mut(self.len) {
                *slot = byte;
            }
            self.len = (self.len + 1).min(self.reason.len() + 1);
        }
        Ok(())
    }
}

impl fmt::Display for Refusals {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for r in self.list.iter().flatten() {
            let kept = r.reason.get(..r.len);
            let text = core::str::from_utf8(kept.unwrap_or(&r.reason)).unwrap_or("unknown");
            writeln!(
                out,
                "Cannot use the {} controller at {:02x}:{:02x}.{:x}. Reason: {text}{}",
                r.family,
                r.at.bus,
                r.at.device,
                r.at.function,
                if kept.is_some() { "." } else { "..." }
            )?;
        }
        if self.more {
            out.write_str("Other disk controllers could not be used either.\n")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn at(device: u8, function: u8) -> Bdf {
        Bdf {
            bus: 0x1a,
            device,
            function,
        }
    }

    #[test]
    fn each_controller_gets_one_line_with_its_first_reason() {
        let mut r = Refusals::EMPTY;
        assert_eq!(r.to_string(), "");
        r.note(
            at(0x1f, 2),
            Some("ahci"),
            format_args!("sibling-extended-unreadable"),
        );
        r.note(
            at(0x1f, 2),
            Some("ahci"),
            format_args!("contain: not taken"),
        );
        r.note(at(3, 0), Some("nvme"), format_args!("peer-routing"));
        r.note(at(4, 0), None, format_args!("unsupported-controller"));
        assert_eq!(
            r.to_string(),
            "Cannot use the SATA disk controller at 1a:1f.2. Reason: sibling-extended-unreadable.\n\
             Cannot use the NVMe disk controller at 1a:03.0. Reason: peer-routing.\n\
             Cannot use the disk controller at 1a:04.0. Reason: unsupported-controller.\n"
        );
    }

    #[test]
    fn overflow_and_long_reasons_stay_truthful() {
        let mut r = Refusals::EMPTY;
        for n in 0..CAPACITY as u8 {
            r.note(at(n, 0), Some("ahci"), format_args!("{}", "x".repeat(60)));
        }
        let text = r.to_string();
        assert_eq!(text.lines().count(), CAPACITY);
        assert!(
            text.lines()
                .all(|l| l.ends_with(&std::format!(" {}...", "x".repeat(48)))),
            "{text}"
        );
        r.note(at(20, 0), Some("ahci"), format_args!("y"));
        assert!(
            r.to_string()
                .ends_with("\nOther disk controllers could not be used either.\n")
        );
    }

    #[test]
    fn other_devices_are_not_disk_controllers() {
        let mut r = Refusals::EMPTY;
        r.note(at(1, 0), Some("xhci"), format_args!("firmware-busy"));
        assert_eq!(r.to_string(), "");
    }
}
