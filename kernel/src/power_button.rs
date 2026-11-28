//! Fixed-feature ACPI button only. No AML, GPE, or interrupt routing.
use crate::acpi::{self, Fadt, Gas};
use crate::poll_gate::PollGate;

pub const BIT: u16 = 1 << 8;
pub const SOURCE: &[u8] = b"acpi.button";
pub const REQUEST: &[u8] = b"fixed-power-button halt";
pub const STOP_TICKS: u64 = 90_000;
const OFFER_TICKS: u64 = 250;

pub trait Io {
    fn read(&mut self, port: u16) -> u16;
    fn write(&mut self, port: u16, value: u16);
    fn enable_acpi(&mut self, port: u16, value: u8);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ControlMethod,
    Layout,
    AcpiMode,
    Enable,
}

/// Only four-byte System-I/O PM1 event blocks (16-bit STS then EN).
/// Reject ambiguous extended addresses and overlapping registers before I/O.
fn ports(f: &Fadt) -> Result<(u16, Option<u16>, u16, Option<u16>), Error> {
    if f.flags & (1 << 4) != 0 {
        return Err(Error::ControlMethod);
    }
    let (cnt_a, cnt_b) = acpi::pm1_ports(f).map_err(|_| Error::Layout)?;
    if [f.x_pm1a_cnt, f.x_pm1b_cnt]
        .into_iter()
        .flatten()
        .any(|g| g.access != 0 && g.access != 2)
        || cnt_a % 2 != 0
        || cnt_b.is_some_and(|b| b % 2 != 0 || b == cnt_a)
    {
        return Err(Error::Layout);
    }
    if f.pm1_evt_len != 4 {
        return Err(Error::Layout);
    }
    let pick = |legacy: u32, x: Option<Gas>| {
        let address = match x {
            Some(g)
                if g.space == acpi::SPACE_IO
                    && (g.width == 0 || g.width == 32)
                    && g.offset == 0
                    && (g.access == 0 || g.access == 2) =>
            {
                if legacy != 0 && u64::from(legacy) != g.address {
                    return Err(Error::Layout);
                }
                g.address
            }
            Some(_) => return Err(Error::Layout),
            None => u64::from(legacy),
        };
        if address == 0 {
            return Ok(None);
        }
        u16::try_from(address)
            .ok()
            .filter(|p| *p <= 0xfffc && *p % 2 == 0)
            .map(Some)
            .ok_or(Error::Layout)
    };
    let a = pick(f.pm1a_evt, f.x_pm1a_evt)?.ok_or(Error::Layout)?;
    let b = pick(f.pm1b_evt, f.x_pm1b_evt)?;
    let overlap = |a: u16, n: u32, b: u16, m: u32| {
        u32::from(a) < u32::from(b) + m && u32::from(b) < u32::from(a) + n
    };
    for evt in [Some(a), b].into_iter().flatten() {
        for cnt in [Some(cnt_a), cnt_b].into_iter().flatten() {
            if overlap(evt, 4, cnt, 2) {
                return Err(Error::Layout);
            }
        }
    }
    if b.is_some_and(|b| overlap(a, 4, b, 4)) {
        return Err(Error::Layout);
    }
    Ok((a, b, cnt_a, cnt_b))
}

pub struct Button {
    a: u16,
    b: Option<u16>,
    requested: Option<u64>,
    offered: Option<u64>,
    gate: PollGate,
}

#[derive(Default, Debug, Eq, PartialEq)]
pub struct Progress {
    pub first: bool,
    pub offer: bool,
    pub expired: bool,
}

impl Button {
    /// Firmware handoff to ACPI mode, stale-status W1C, then enable only
    /// PWRBTN_EN preserving other enables. All loops are bounded.
    pub fn arm(f: &Fadt, io: &mut impl Io) -> Result<Self, Error> {
        let (a, b, cnt_a, cnt_b) = ports(f)?;
        let control = io.read(cnt_a);
        if control == u16::MAX
            || [Some(a), b]
                .into_iter()
                .flatten()
                .any(|p| io.read(p) == u16::MAX || io.read(p + 2) == u16::MAX)
        {
            return Err(Error::Layout);
        }
        if control & 1 == 0 {
            let smi = u16::try_from(f.smi_cmd)
                .ok()
                .filter(|p| *p != 0)
                .filter(|p| {
                    ![Some(a), b]
                        .into_iter()
                        .flatten()
                        .any(|e| *p >= e && u32::from(*p) < u32::from(e) + 4)
                })
                .filter(|p| {
                    ![Some(cnt_a), cnt_b]
                        .into_iter()
                        .flatten()
                        .any(|c| *p >= c && u32::from(*p) < u32::from(c) + 2)
                })
                .ok_or(Error::AcpiMode)?;
            if f.acpi_enable == 0 {
                return Err(Error::AcpiMode);
            }
            io.enable_acpi(smi, f.acpi_enable);
            for _ in 0..100_000 {
                if io.read(cnt_a) & 1 != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            let control = io.read(cnt_a);
            if control == u16::MAX || control & 1 == 0 {
                return Err(Error::AcpiMode);
            }
        }
        let blocks = [Some(a), b];
        let old = [io.read(a + 2), b.map_or(0, |p| io.read(p + 2))];
        for (i, evt) in blocks
            .into_iter()
            .enumerate()
            .filter_map(|(i, p)| p.map(|p| (i, p)))
        {
            io.write(evt, BIT); // Never echo other W1C status bits.
            io.write(evt + 2, old[i] | BIT);
            if io.read(evt + 2) & BIT == 0 {
                for (i, p) in blocks
                    .into_iter()
                    .enumerate()
                    .filter_map(|(i, p)| p.map(|p| (i, p)))
                {
                    io.write(p + 2, old[i]);
                }
                return Err(Error::Enable);
            }
        }
        Ok(Self {
            a,
            b,
            requested: None,
            offered: None,
            gate: PollGate::new(),
        })
    }

    /// The scheduler-pass entry: `poll` at most once per tick, and by the
    /// `poll_gate` fallbacks (cycles since the last poll, or a pass count)
    /// while the tick does not advance, so a stalled timer cannot hide a
    /// press from a CPU that still runs passes. A skipped pass loses
    /// nothing: the status bit is sticky until `poll` clears it, and the
    /// offer and the expiry are functions of `now`, which has not changed.
    pub fn pass(&mut self, io: &mut impl Io, now: u64, cycles: u64) -> Progress {
        if !self.gate.due(now, cycles) {
            return Progress::default();
        }
        self.poll(io, now)
    }

    /// BSP only, serialized by the existing kernel lock. Bounce/repeats
    /// acknowledge status but never reset the latch or extend the deadline.
    pub fn poll(&mut self, io: &mut impl Io, now: u64) -> Progress {
        let mut pressed = false;
        for evt in [Some(self.a), self.b].into_iter().flatten() {
            let status = io.read(evt);
            let enabled = io.read(evt + 2);
            // Reserved-zero bits make all ones an unsupported/floating read.
            if status == u16::MAX || enabled == u16::MAX {
                continue;
            }
            pressed |= status & enabled & BIT != 0;
            if status & BIT != 0 {
                io.write(evt, BIT);
            }
        }
        let first = pressed && self.requested.is_none();
        if first {
            self.requested = Some(now);
        }
        let expired = self
            .requested
            .is_some_and(|at| now.saturating_sub(at) >= STOP_TICKS);
        // Level offer through existing read-only diagnostics; retry a lost or
        // overwritten record, while the lifecycle owner consumes only once.
        let offer = self.requested.is_some()
            && !expired
            && self
                .offered
                .is_none_or(|at| now.saturating_sub(at) >= OFFER_TICKS);
        if offer {
            self.offered = Some(now);
        }
        Progress {
            first,
            offer,
            expired,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, vec::Vec};

    #[derive(Default)]
    struct Hardware {
        regs: BTreeMap<u16, u16>,
        writes: Vec<(u16, u16)>,
        reads: usize,
        enable: bool,
        refused: bool,
        refuse_b: bool,
    }
    impl Io for Hardware {
        fn read(&mut self, p: u16) -> u16 {
            self.reads += 1;
            *self.regs.get(&p).unwrap_or(&0)
        }
        fn write(&mut self, p: u16, v: u16) {
            self.writes.push((p, v));
            if p == 0x600 || p == 0x700 {
                *self.regs.entry(p).or_default() &= !v;
            } else if !(self.refused || self.refuse_b && p == 0x702) {
                self.regs.insert(p, v);
            }
        }
        fn enable_acpi(&mut self, p: u16, v: u8) {
            self.writes.push((p, u16::from(v)));
            if self.enable {
                self.regs.insert(0x604, 1);
            }
        }
    }
    fn fadt() -> Fadt {
        let mut bytes = [0u8; 244];
        bytes[..4].copy_from_slice(b"FACP");
        bytes[46..48].copy_from_slice(&9u16.to_le_bytes());
        bytes[48..52].copy_from_slice(&0xb2u32.to_le_bytes());
        bytes[52] = 0xa0;
        bytes[56..60].copy_from_slice(&0x600u32.to_le_bytes());
        bytes[64..68].copy_from_slice(&0x604u32.to_le_bytes());
        bytes[88] = 4;
        bytes[89] = 2;
        acpi::parse_fadt(&bytes).unwrap()
    }
    fn hardware() -> Hardware {
        let mut h = Hardware::default();
        h.regs.insert(0x604, 1);
        h.regs.insert(0x602, 1 << 10);
        h
    }
    #[test]
    fn decode_fadt_and_extended_layouts_before_io() {
        let mut f = fadt();
        assert_eq!(ports(&f), Ok((0x600, None, 0x604, None)));
        f.x_pm1a_evt = Some(Gas {
            space: acpi::SPACE_IO,
            width: 32,
            offset: 0,
            access: 2,
            address: 0x600,
        });
        assert!(ports(&f).is_ok());
        let mut variants = Vec::new();
        let good = f;
        for (space, width, offset, access, address) in [
            (0, 32, 0, 2, 0x600),
            (1, 16, 0, 2, 0x600),
            (1, 32, 1, 2, 0x600),
            (1, 32, 0, 3, 0x600),
            (1, 32, 0, 2, 0x700),
        ] {
            f = good;
            f.x_pm1a_evt = Some(Gas {
                space,
                width,
                offset,
                access,
                address,
            });
            variants.push(f);
        }
        for (address, len) in [
            (0, 4),
            (0xffff, 4),
            (0xfffe, 4),
            (0x601, 4),
            (0x604, 4),
            (0x600, 2),
            (0x600, 8),
        ] {
            f = fadt();
            f.pm1a_evt = address;
            f.pm1_evt_len = len;
            variants.push(f);
        }
        f = fadt();
        f.flags = acpi::FADT_HW_REDUCED;
        variants.push(f);
        f = fadt();
        f.flags = 1 << 4;
        variants.push(f);
        f = fadt();
        f.pm1b_evt = 0x602;
        variants.push(f);
        for bad in variants {
            let mut h = hardware();
            assert!(Button::arm(&bad, &mut h).is_err(), "{bad:?}");
            assert!(h.writes.is_empty());
        }
    }
    #[test]
    fn arm_clears_stale_status_and_preserves_other_enables() {
        let mut h = hardware();
        h.regs.insert(0x600, BIT | 1 << 10);
        let mut b = Button::arm(&fadt(), &mut h).unwrap();
        assert_eq!(h.writes, [(0x600, BIT), (0x602, BIT | 1 << 10)]);
        assert_eq!(h.read(0x600), 1 << 10);
        assert_eq!(b.poll(&mut h, 0), Progress::default());
    }
    #[test]
    fn handshake_and_enable_fail_closed() {
        let mut h = hardware();
        h.regs.insert(0x604, 0);
        assert_eq!(Button::arm(&fadt(), &mut h).err(), Some(Error::AcpiMode));
        assert_eq!(h.writes, [(0xb2, 0xa0)]);
        h.writes.clear();
        h.enable = true;
        assert!(Button::arm(&fadt(), &mut h).is_ok());
        assert_eq!(h.writes[0], (0xb2, 0xa0));
        let mut h = hardware();
        h.refused = true;
        assert_eq!(Button::arm(&fadt(), &mut h).err(), Some(Error::Enable));
    }
    #[test]
    fn fixed_decode_latches_once_and_repeat_never_extends_deadline() {
        let mut f = fadt();
        f.pm1b_evt = 0x700;
        let mut h = hardware();
        let mut b = Button::arm(&f, &mut h).unwrap();
        h.regs.insert(0x600, 1 << 10); // unrelated RTC event
        assert_eq!(b.poll(&mut h, 10), Progress::default());
        h.regs.insert(0x702, 0);
        h.regs.insert(0x700, BIT); // disabled button
        assert_eq!(b.poll(&mut h, 11), Progress::default());
        h.regs.insert(0x702, BIT);
        h.regs.insert(0x700, BIT);
        assert_eq!(
            b.poll(&mut h, 12),
            Progress {
                first: true,
                offer: true,
                expired: false
            }
        );
        let mut requests = 1;
        for tick in 13..12 + STOP_TICKS {
            h.regs.insert(0x600, BIT | 1 << 10);
            let p = b.poll(&mut h, tick);
            requests += usize::from(p.first);
            assert!(!p.expired);
            assert_eq!(h.read(0x600), 1 << 10);
        }
        assert_eq!(requests, 1);
        assert!(b.poll(&mut h, 12 + STOP_TICKS).expired);
        assert!(!b.poll(&mut h, 12 + STOP_TICKS).offer);
    }

    #[test]
    fn partial_enable_failure_restores_original_enables() {
        let mut f = fadt();
        f.pm1b_evt = 0x700;
        let mut h = hardware();
        h.regs.insert(0x702, 1 << 10);
        h.refuse_b = true;
        assert_eq!(Button::arm(&f, &mut h).err(), Some(Error::Enable));
        assert_eq!(h.read(0x602), 1 << 10);
        assert_eq!(h.read(0x702), 1 << 10);
    }
    #[test]
    fn pending_delivery_retries_after_loss_without_another_press() {
        let mut h = hardware();
        let mut b = Button::arm(&fadt(), &mut h).unwrap();
        h.regs.insert(0x600, BIT);
        assert!(b.poll(&mut h, 1).offer);
        assert!(!b.poll(&mut h, 250).offer);
        let p = b.poll(&mut h, 251);
        assert!(p.offer && !p.first && !p.expired);
    }
    #[test]
    fn expiry_tick_does_not_offer_even_when_retry_is_due() {
        let mut h = hardware();
        let mut b = Button::arm(&fadt(), &mut h).unwrap();
        h.regs.insert(0x600, BIT);
        assert!(b.poll(&mut h, 12).offer);
        // Observe expiry once: a second poll could hide an erroneous offer
        // by advancing the retry timestamp on the first expiry poll.
        assert_eq!(
            b.poll(&mut h, 12 + STOP_TICKS),
            Progress {
                first: false,
                offer: false,
                expired: true,
            }
        );
    }
    #[test]
    fn overlapping_event_blocks_are_refused_without_control_overlap() {
        for b in [0x600, 0x602] {
            let mut f = fadt();
            f.pm1a_cnt = 0x800;
            f.pm1b_evt = b;
            let mut h = hardware();
            h.regs.insert(0x800, 1);
            assert_eq!(Button::arm(&f, &mut h).err(), Some(Error::Layout));
            assert!(h.writes.is_empty());
        }
    }
    #[test]
    fn zero_acpi_enable_is_refused_before_handshake() {
        let mut f = fadt();
        f.acpi_enable = 0;
        let mut h = hardware();
        h.regs.insert(0x604, 0);
        h.enable = true;
        assert_eq!(Button::arm(&f, &mut h).err(), Some(Error::AcpiMode));
        assert!(h.writes.is_empty());
    }
    #[test]
    fn smi_command_aliasing_any_pm1_byte_is_refused() {
        for port in [
            0x600, 0x601, 0x602, 0x603, 0x604, 0x605, 0x700, 0x701, 0x702, 0x703, 0x704, 0x705,
        ] {
            let mut f = fadt();
            f.pm1b_evt = 0x700;
            f.pm1b_cnt = 0x704;
            f.smi_cmd = port;
            let mut h = hardware();
            h.regs.insert(0x604, 0);
            h.enable = true;
            assert_eq!(
                Button::arm(&f, &mut h).err(),
                Some(Error::AcpiMode),
                "SMI_CMD={port:x}"
            );
            assert!(h.writes.is_empty());
        }
    }
    /// Scheduler passes per tick as an idle served guest produces them
    /// (lane idle-guest-cpu-20261111: mostly 1, 3 and 4, rarely up to 43).
    const PASSES: [u32; 8] = [1, 3, 4, 3, 5, 1, 43, 4];
    const FIRST: Progress = Progress {
        first: true,
        offer: true,
        expired: false,
    };

    #[test]
    fn scheduler_passes_read_pm1_once_per_tick() {
        let total: u32 = PASSES.iter().sum();
        // Before: `poll` on every pass reads status and enable each time.
        let mut h = hardware();
        let mut b = Button::arm(&fadt(), &mut h).unwrap();
        h.reads = 0;
        for (tick, passes) in PASSES.iter().enumerate() {
            for _ in 0..*passes {
                b.poll(&mut h, tick as u64);
            }
        }
        assert_eq!(h.reads, 2 * total as usize);
        // After: `pass` reads them once per tick, whatever the pass count.
        let mut h = hardware();
        let mut b = Button::arm(&fadt(), &mut h).unwrap();
        for (tick, passes) in PASSES.iter().enumerate() {
            h.reads = 0;
            for _ in 0..*passes {
                assert_eq!(b.pass(&mut h, tick as u64, 0), Progress::default());
            }
            assert_eq!(h.reads, 2, "tick {tick}");
        }
        // A second event block doubles the registers, not the polls.
        let mut f = fadt();
        f.pm1b_evt = 0x700;
        let mut h = hardware();
        let mut b = Button::arm(&f, &mut h).unwrap();
        h.reads = 0;
        for (tick, passes) in PASSES.iter().enumerate() {
            for _ in 0..*passes {
                b.pass(&mut h, tick as u64, 0);
            }
        }
        assert_eq!(h.reads, 4 * PASSES.len());
    }

    #[test]
    fn a_press_after_the_ticks_poll_is_latched_on_the_next_tick() {
        let mut h = hardware();
        let mut b = Button::arm(&fadt(), &mut h).unwrap();
        assert_eq!(b.pass(&mut h, 5, 0), Progress::default());
        h.regs.insert(0x600, BIT);
        for _ in 0..3 {
            assert_eq!(b.pass(&mut h, 5, 0), Progress::default());
        }
        // Sticky: nothing acknowledged it in between.
        assert_eq!(h.regs[&0x600], BIT);
        assert_eq!(b.pass(&mut h, 6, 0), FIRST);
        assert_eq!(h.regs[&0x600], 0);
        assert_eq!(b.pass(&mut h, 6, 0), Progress::default());
        assert_eq!(b.pass(&mut h, 7, 0), Progress::default());
    }

    #[test]
    fn a_stalled_tick_cannot_hide_a_press() {
        use crate::poll_gate::{STALL_CYCLES, STALL_PASSES};
        // The tick never advances, including one that never started (0).
        for now in [0, 41_000] {
            // The cycle counter runs: the first pass after the bound polls,
            // however few passes there are (one per keystroke, say).
            let mut h = hardware();
            let mut b = Button::arm(&fadt(), &mut h).unwrap();
            assert_eq!(b.pass(&mut h, now, 500), Progress::default());
            h.regs.insert(0x600, BIT);
            assert_eq!(b.pass(&mut h, now, 600), Progress::default());
            assert_eq!(b.pass(&mut h, now, 501 + STALL_CYCLES), FIRST, "now={now}");
            assert_eq!(h.regs[&0x600], 0);
            // The cycle counter is stuck too: the pass count still gets there.
            let mut h = hardware();
            let mut b = Button::arm(&fadt(), &mut h).unwrap();
            assert_eq!(b.pass(&mut h, now, 0), Progress::default());
            h.regs.insert(0x600, BIT);
            h.reads = 0;
            let seen = (1..=STALL_PASSES).find(|_| b.pass(&mut h, now, 0) == FIRST);
            assert_eq!(seen, Some(STALL_PASSES), "now={now}");
            // Bounded cost while stalled: one poll in those passes.
            assert_eq!(h.reads, 2);
            assert_eq!(h.regs[&0x600], 0);
            // And it keeps looking: a bounce is acknowledged, never re-latched.
            h.regs.insert(0x600, BIT);
            let again = (0..STALL_PASSES)
                .map(|_| b.pass(&mut h, now, 0))
                .filter(|p| *p != Progress::default())
                .count();
            assert_eq!(again, 0);
            assert_eq!(h.regs[&0x600], 0);
        }
    }

    #[test]
    fn throttled_passes_keep_the_tick_deadlines() {
        let mut h = hardware();
        let mut b = Button::arm(&fadt(), &mut h).unwrap();
        h.regs.insert(0x600, BIT);
        assert_eq!(b.pass(&mut h, 12, 0), FIRST);
        // The offer retry and the expiry land on the same ticks as `poll`'s.
        for tick in 13..12 + OFFER_TICKS {
            for _ in 0..3 {
                assert_eq!(b.pass(&mut h, tick, 0), Progress::default(), "tick {tick}");
            }
        }
        let retry = b.pass(&mut h, 12 + OFFER_TICKS, 0);
        assert!(retry.offer && !retry.first && !retry.expired);
        assert!(!b.pass(&mut h, 11 + STOP_TICKS, 0).expired);
        assert_eq!(
            b.pass(&mut h, 12 + STOP_TICKS, 0),
            Progress {
                first: false,
                offer: false,
                expired: true,
            }
        );
    }

    #[test]
    fn floating_io_cannot_arm_or_synthesize_a_press() {
        for port in [0x604, 0x600, 0x602] {
            let mut h = hardware();
            h.regs.insert(port, u16::MAX);
            assert!(Button::arm(&fadt(), &mut h).is_err(), "port={port:x}");
            assert!(h.writes.is_empty());
        }
        for port in [0x600, 0x602] {
            let mut h = hardware();
            let mut b = Button::arm(&fadt(), &mut h).unwrap();
            h.writes.clear();
            h.regs.insert(0x600, BIT);
            h.regs.insert(port, u16::MAX);
            assert_eq!(b.poll(&mut h, 1), Progress::default());
            assert!(h.writes.is_empty());
        }
    }
}
