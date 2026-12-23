//! Plain-text NIC link reporting: which line, if any, a link reading calls for.

use crate::nic::{NIC_BACKEND_E1000, NIC_BACKEND_I219, NIC_BACKEND_RTL8125, NicInfo};

/// The x86 boot's selected NIC driver (`src/nic_device.rs` dispatches on it).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    Legacy,
    I219,
    Rtl8125,
}

impl Backend {
    /// The number `nic_info` and the NIC observation record report for
    /// this driver (`NIC_BACKEND_*`).
    pub const fn tag(self) -> u8 {
        match self {
            Backend::Legacy => NIC_BACKEND_E1000,
            Backend::I219 => NIC_BACKEND_I219,
            Backend::Rtl8125 => NIC_BACKEND_RTL8125,
        }
    }

    /// The driver's record as `nic_info` returns it: the tag is this
    /// driver's whatever the driver itself left there.
    pub const fn stamp(self, info: NicInfo) -> NicInfo {
        NicInfo {
            backend: self.tag(),
            ..info
        }
    }
}

pub const LINK_UNSEEN: u8 = 0;
pub const LINK_DOWN: u8 = 1;
pub const LINK_UP: u8 = 2;

/// The line to print for a link reading, when it differs from the last one.
pub fn link_line(last: u8, up: bool) -> Option<&'static str> {
    match (last, up) {
        (LINK_UP, true) | (LINK_DOWN, false) => None,
        (_, true) => Some("NIC LINK up\n"),
        (_, false) => Some("NIC LINK down\n"),
    }
}

/// One synchronous TX ring can have at most one held descriptor. Poll
/// for a late completion, even with no carrier or timer interrupts.
pub fn try_drain(
    mut pending: impl FnMut() -> bool,
    mut cycles: impl FnMut() -> u64,
    budget: u64,
) -> bool {
    let start = cycles();
    while pending() {
        if cycles().wrapping_sub(start) >= budget {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

#[test]
fn late_completion_and_permanently_held_tx_are_bounded() {
    let mut calls = 0;
    assert!(try_drain(
        || {
            calls += 1;
            calls < 5000
        },
        || 1,
        10
    ));
    assert_eq!(calls, 5000);
    let mut clock = u64::MAX - 5;
    assert!(!try_drain(
        || true,
        || {
            clock = clock.wrapping_add(5);
            clock
        },
        10
    ));
    assert_eq!(clock, 9);
    assert!(!try_drain(|| true, || 0, 0));
    assert!(try_drain(|| false, || 0, 0));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spelled as numbers: an RTL8125 reported as another driver would be
    /// given that driver's receive policy by a protocol stack.
    #[test]
    fn each_driver_reports_its_own_tag() {
        assert_eq!(
            [
                Backend::Legacy.tag(),
                Backend::I219.tag(),
                Backend::Rtl8125.tag()
            ],
            [1, 2, 3]
        );
    }

    #[test]
    fn the_stamp_sets_the_tag_and_nothing_else() {
        let driver = NicInfo {
            mac: [2, 0, 0, 1, 2, 3],
            flags: crate::nic::NIC_FLAG_LINK_UP,
            rx_frames: 1,
            rx_refused: 2,
            rx_missed: 3,
            tx_frames: 4,
            tx_refused: 5,
            tx_errors: 6,
            backend: crate::nic::NIC_BACKEND_UNKNOWN,
        };
        for (backend, tag) in [
            (Backend::Legacy, 1),
            (Backend::I219, 2),
            (Backend::Rtl8125, 3),
        ] {
            let stamped = backend.stamp(driver);
            assert_eq!(stamped.backend, tag);
            assert_eq!(stamped.to_bytes()[crate::nic::NIC_INFO_BACKEND], tag);
            assert_eq!(
                NicInfo {
                    backend: 0,
                    ..stamped
                },
                driver
            );
            // A driver's own value never survives the stamp.
            let other = NicInfo {
                backend: 0xff,
                ..driver
            };
            assert_eq!(backend.stamp(other).backend, tag);
        }
    }

    #[test]
    fn link_lines_report_the_first_reading_and_each_change_only() {
        assert_eq!(link_line(LINK_UNSEEN, false), Some("NIC LINK down\n"));
        assert_eq!(link_line(LINK_UNSEEN, true), Some("NIC LINK up\n"));
        assert_eq!(link_line(LINK_DOWN, true), Some("NIC LINK up\n"));
        assert_eq!(link_line(LINK_UP, false), Some("NIC LINK down\n"));
        assert_eq!(link_line(LINK_UP, true), None);
        assert_eq!(link_line(LINK_DOWN, false), None);
    }
}
