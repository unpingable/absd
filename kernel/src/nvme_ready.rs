//! Pure NVMe readiness rules; register observations remain the driver's job.

pub const CC_ENABLE: u32 = 1;
pub const CC_CRIME: u32 = 1 << 24;
pub const CSTS_READY: u32 = 1;
const VERSION_2: u32 = 0x0002_0000;
const CRWMS: u64 = 1 << 59;
const CRIMS: u64 = 1 << 60;

/// CRTO fields are reserved for legacy readiness; do not consume them there.
pub fn uses_crto(version: u32, capabilities: u64) -> bool {
    version >= VERSION_2 && capabilities & CRWMS != 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timeouts {
    pub with_media: u64,
    independent: u64,
    disable: u64,
}

impl Timeouts {
    /// Controller-reported 500 ms units, converted to the existing PIT ticks.
    /// Keep the CAP.TO floor even if a newer field reports a smaller bound.
    pub fn from_registers(version: u32, capabilities: u64, crto: Option<u32>) -> Self {
        let disable = ((capabilities >> 24) & 0xff) * 500;
        let legacy = disable.max(500);
        let mut limits = Self {
            with_media: legacy,
            independent: legacy,
            disable,
        };
        if uses_crto(version, capabilities)
            && let Some(value) = crto
        {
            limits.with_media = limits.with_media.max(u64::from(value & 0xffff) * 500);
            if capabilities & CRIMS != 0 {
                limits.independent = limits.independent.max(u64::from(value >> 16) * 500);
                // With-media readiness includes independent readiness. A
                // contradictory report must not make the wait shorter.
                limits.with_media = limits.with_media.max(limits.independent);
            } else {
                limits.independent = limits.with_media;
            }
        }
        limits
    }

    pub fn for_configuration(self, configuration: u32) -> u64 {
        if configuration & CC_CRIME != 0 {
            self.independent
        } else {
            self.with_media
        }
    }
}

/// Clearing EN is defined only after an enabled controller reports RDY=1.
pub fn may_clear_enable(configuration: u32, status: u32) -> bool {
    configuration & CC_ENABLE != 0 && status & CSTS_READY != 0
}

/// Identity copied out before the next Identify overwrites the DMA page.
/// NSZE is the accessible LBA range. NCAP may differ on thin provisioned media.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Media {
    pub serial: [u8; 20],
    pub model: [u8; 40],
    pub nsid: u32,
    pub sectors: u64,
    pub capacity: u64,
    pub format: u8,
    pub single: bool,
    pub sharing: Option<&'static str>,
}

/// A controller reset cannot retire work through another controller.
pub fn sharing(cmic: u8, nmic: u8) -> Option<&'static str> {
    if cmic & 2 != 0 {
        Some("multiple controllers")
    } else if nmic & 1 != 0 {
        Some("shared namespace")
    } else {
        None
    }
}

impl Media {
    pub fn matches(&self, other: &Self) -> bool {
        self.serial == other.serial
            && self.model == other.model
            && self.nsid == other.nsid
            && self.sectors == other.sectors
            && self.capacity == other.capacity
            && self.format == other.format
            && self.single == other.single
    }
}

const CFS: u32 = 2;

pub fn online(cc: u32, status: u32) -> bool {
    may_clear_enable(cc, status) && status & CFS == 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reset {
    Checked,
    Plain,
    Failed,
}

/// Each Some(en) orders one CC.EN write followed by a sample. None
/// samples without writing. Elapsed cycles include the write and the read.
/// A missing sample means clock, path or register access failed.
pub fn reset(
    quiet: bool,
    limits: Timeouts,
    cycles_per_ms: u64,
    mut sample: impl FnMut(Option<bool>) -> Option<(u32, u32, u64)>,
) -> Reset {
    if !quiet || !sample(None).is_some_and(|(cc, s, _)| online(cc, s)) {
        return Reset::Failed;
    }
    // CC.CRIME stays clear. Validate both deadlines before touching EN.
    let budget = |reported: u64| {
        let milliseconds = reported.checked_add(500)?;
        Some((milliseconds, milliseconds.checked_mul(cycles_per_ms)?))
    };
    let Some((off, on)) = budget(limits.disable).zip(budget(limits.with_media)) else {
        return Reset::Plain;
    };
    if limits.disable == 0 || cycles_per_ms == 0 {
        return Reset::Plain;
    }
    let mut outcome = Reset::Checked;
    for (enable, (milliseconds, limit)) in [(false, off), (true, on)] {
        let mut action = Some(enable);
        // A late transition can still settle for ordinary use. Allow
        // one more bounded wait, never another EN write or fence attempt.
        let mut remaining = 2 * milliseconds;
        loop {
            let Some((cc, status, elapsed)) = sample(action.take()) else {
                return Reset::Failed;
            };
            if status & CFS != 0 || (cc & CC_ENABLE != 0) != enable {
                return Reset::Failed;
            }
            if elapsed > limit || remaining < milliseconds {
                outcome = Reset::Plain;
            }
            if (status & CSTS_READY != 0) == enable {
                break;
            }
            if remaining == 0 {
                return Reset::Failed;
            }
            remaining -= 1;
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_and_reserved_crto_values_do_not_extend_the_wait() {
        let capabilities = 7 << 24;
        for version in [0x0001_0400, VERSION_2] {
            let limits = Timeouts::from_registers(version, capabilities, Some(u32::MAX));
            assert_eq!(limits.with_media, 3_500);
            assert_eq!(limits.for_configuration(CC_CRIME), 3_500);
        }
        assert!(!uses_crto(0x0001_0400, CRWMS | CRIMS));
        assert!(!uses_crto(VERSION_2, CRIMS));
        assert_eq!(Timeouts::from_registers(0, 0, None).with_media, 500);
    }

    #[test]
    fn version_two_modes_use_the_larger_applicable_report() {
        let capabilities = CRWMS | CRIMS | (2 << 24);
        let limits = Timeouts::from_registers(VERSION_2, capabilities, Some((6 << 16) | 300));
        assert_eq!(limits.with_media, 150_000);
        assert_eq!(limits.for_configuration(CC_CRIME | CC_ENABLE), 3_000);
        let shorter = Timeouts::from_registers(VERSION_2, capabilities, Some((1 << 16) | 1));
        assert_eq!(shorter.with_media, 1_000);
        assert_eq!(shorter.for_configuration(CC_CRIME), 1_000);
    }

    #[test]
    fn unsupported_independent_mode_and_full_field_bounds_are_explicit() {
        let media_only = Timeouts::from_registers(VERSION_2, CRWMS, Some(0xffff_000a));
        assert_eq!(media_only.with_media, 5_000);
        assert_eq!(media_only.for_configuration(CC_CRIME), 5_000);
        let maximum = Timeouts::from_registers(VERSION_2, CRWMS | CRIMS, Some(u32::MAX));
        assert_eq!(maximum.with_media, 32_767_500);
        assert_eq!(maximum.for_configuration(CC_CRIME), 32_767_500);
        let contradictory =
            Timeouts::from_registers(VERSION_2, CRWMS | CRIMS, Some((20 << 16) | 1));
        assert_eq!(contradictory.with_media, 10_000);
    }

    #[test]
    fn enabling_and_disabling_states_never_authorize_an_early_clear() {
        for enabled in [false, true] {
            for ready in [false, true] {
                let configuration = u32::from(enabled) * CC_ENABLE;
                let status = u32::from(ready) * CSTS_READY;
                assert_eq!(may_clear_enable(configuration, status), enabled && ready);
            }
        }
        assert!(!may_clear_enable(CC_ENABLE, 0));
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn installed_nvme_trace() {
        // CC.EN, CSTS, elapsed TSC since the respective write.
        let qemu = [(1, 1, 0), (0, 0, 1), (1, 1, 1)];
        let run = |events: &[(u32, u32, u64)], quiet, clock| {
            let mut trace = events.iter().copied();
            let mut actions = [None; 2];
            let mut writes = actions.iter_mut();
            let ok = reset(
                quiet,
                Timeouts::from_registers(0, 2 << 24, None),
                clock,
                |action| {
                    if let Some(enable) = action {
                        *writes.next().unwrap() = Some(enable);
                    }
                    trace.next()
                },
            ) == Reset::Checked;
            if ok {
                assert_eq!(actions, [Some(false), Some(true)]);
            }
            ok
        };
        assert!(run(&qemu, true, 3));
        assert!(run(
            &[
                (1, 1, 0),
                (0, 1, 100),
                (0, 0, 4500),
                (1, 0, 3),
                (1, 1, 4500)
            ],
            true,
            3
        ));
        assert!(!run(&qemu, false, 3));
        assert!(!run(&qemu, true, 0));
        assert!(!run(&[(1, 1, 0), (0, 0, 0), (1, 1, 0)], true, 0));
        assert!(!run(&[(1, 1, 0), (0, 1, 1), (1, 1, 1)], true, 3));
        assert!(!run(&[(1, 1, 0), (0, 1, 1), (0, 1, 4501)], true, 3));
        for (i, sample) in [
            (0, (0, 1, 0)),
            (0, (1, 0, 0)),
            (0, (1, 3, 0)),
            (1, (1, 0, 1)),
            (1, (0, 2, 1)),
            (1, (0, 0, 4501)),
            (2, (0, 1, 1)),
            (2, (1, 0, 1)),
            (2, (1, 3, 1)),
            (2, (1, 1, 4501)),
        ] {
            let mut bad = qemu;
            bad[i] = sample;
            assert!(!run(&bad, true, 3), "{bad:?}");
        }
    }

    #[test]
    fn installed_nvme_crto_only_extends_enable() {
        let cap = CRWMS | (2 << 24);
        for (version, crto, disable, enable, expected) in [
            (VERSION_2, Some(300), 1500, 150_500, Reset::Checked),
            (VERSION_2, Some(300), 1501, 1500, Reset::Plain),
            (VERSION_2, Some(300), 1500, 150_501, Reset::Plain),
            (VERSION_2, Some(1), 1500, 1500, Reset::Checked),
            (VERSION_2, None, 1500, 1501, Reset::Plain),
            (0x0001_0400, Some(300), 1500, 1501, Reset::Plain),
        ] {
            let limits = Timeouts::from_registers(version, cap, crto);
            let mut trace = [(1, 1, 0), (0, 0, disable), (1, 1, enable)].into_iter();
            assert_eq!(reset(true, limits, 1, |_| trace.next()), expected);
        }
    }

    #[test]
    fn installed_nvme_plain_reprobe() {
        for (cap, clock, events, expected) in [
            (
                1,
                1,
                &[(0, 1, 1001), (0, 0, 1002), (1, 1, 1)][..],
                Reset::Plain,
            ),
            (1, 1, &[(0, 0, 1), (1, 0, 1001), (1, 1, 1002)], Reset::Plain),
            (1, 1, &[(0, 1, 1001), (0, 2, 1002)], Reset::Failed),
            (1, 1, &[(0, 0, 1), (1, 3, 1001)], Reset::Failed),
            (1, 0, &[], Reset::Plain),
            (0, 1, &[], Reset::Plain),
            (1, u64::MAX, &[], Reset::Plain),
        ] {
            let mut trace = core::iter::once((1, 1, 0)).chain(events.iter().copied());
            assert_eq!(
                reset(
                    true,
                    Timeouts::from_registers(0, cap << 24, None),
                    clock,
                    |_| trace.next()
                ),
                expected
            );
            assert_eq!(trace.next(), None);
        }
    }

    #[test]
    fn installed_nvme_requires_private_media() {
        assert_eq!(sharing(0, 0), None);
        assert_eq!(sharing(!2, !1), None);
        assert_eq!(sharing(2, 0), Some("multiple controllers"));
        assert_eq!(sharing(0, 1), Some("shared namespace"));
        assert!(sharing(2, 1).is_some());
    }

    #[test]
    fn installed_nvme_stalled_clock_bounds_each_leg() {
        let limits = Timeouts::from_registers(0, 1 << 24, None);
        for stuck in [false, true] {
            let mut leg = None;
            let mut polls = 0;
            let outcome = reset(true, limits, 1, |action| {
                if action.is_some() {
                    leg = action;
                }
                match leg {
                    None => Some((1, 1, 0)),
                    Some(en) if en == stuck => {
                        polls += 1;
                        assert!(polls <= 2001, "exceeded both poll budgets");
                        Some((en as u32, !en as u32, 0))
                    }
                    Some(_) => Some((0, 0, 0)),
                }
            });
            assert_eq!(outcome, Reset::Failed);
            assert_eq!(polls, 2001);
        }
    }

    #[test]
    fn installed_nvme_identity() {
        let first = Media {
            serial: [1; 20],
            model: [2; 40],
            nsid: 19,
            sectors: 91,
            capacity: 81,
            format: 0,
            single: true,
            sharing: None,
        };
        assert!(first.matches(&first));
        for changed in [
            Media {
                serial: [9; 20],
                ..first
            },
            Media {
                model: [9; 40],
                ..first
            },
            Media { nsid: 20, ..first },
            Media {
                single: false,
                ..first
            },
            Media { format: 1, ..first },
            Media {
                sectors: 92,
                ..first
            },
            Media {
                capacity: 82,
                ..first
            },
        ] {
            assert!(!first.matches(&changed));
        }
    }
}
