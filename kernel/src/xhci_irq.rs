//! Bounded IRQ accounting and MSI-X register separation for stage 1.
//! Only BSP foreground code arms/retires a generation with IF clear. The
//! ISR records delivery; it cannot establish which transfer completed.
use crate::{
    pci_interrupt::{self, Msix},
    xhci_ring::Layout,
};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const INTERRUPT_BUDGET: u64 = 64;

/// Register operations implemented by the hardware route and by ordering
/// fixtures. The caller has already acquired the function and validated
/// the complete table mapping. No BAR or ownership discovery happens here.
pub trait MsixAccess {
    fn config_read(&mut self, offset: u8) -> u32;
    fn config_write(&mut self, offset: u8, value: u32);
    fn entry_read(&mut self, index: u16, word: u8) -> u32;
    fn entry_write(&mut self, index: u16, word: u8, value: u32);
}

fn control(access: &mut impl MsixAccess, capability: u8, enable: bool, masked: bool) {
    let before = access.config_read(capability);
    access.config_write(
        capability,
        (before & !0xc000_0000) | ((enable as u32) << 31) | ((masked as u32) << 30),
    );
}

pub fn configure_msix(
    access: &mut impl MsixAccess,
    msix: Msix,
    msi: Option<u8>,
    destination: u8,
    vector: u8,
) -> Result<(), Error> {
    control(access, msix.capability, false, true);
    if access.config_read(msix.capability) & 0xc000_0000 != 0x4000_0000 {
        return Err(Error::Readback);
    }
    if let Some(at) = msi {
        let before = access.config_read(at);
        access.config_write(at, before & !(1 << 16));
        if access.config_read(at) & (1 << 16) != 0 {
            return Err(Error::Readback);
        }
    }
    for n in 0..msix.vectors {
        let before = access.entry_read(n, 3);
        access.entry_write(n, 3, before | 1);
        if access.entry_read(n, 3) & 1 == 0 {
            return Err(Error::Readback);
        }
    }
    let message = 0xfee0_0000 | (u32::from(destination) << 12);
    access.entry_write(0, 0, message);
    access.entry_write(0, 1, 0);
    access.entry_write(0, 2, u32::from(vector));
    if access.entry_read(0, 0) != message
        || access.entry_read(0, 1) != 0
        || access.entry_read(0, 2) != u32::from(vector)
    {
        return Err(Error::Readback);
    }
    Ok(())
}

pub fn enable_msix(access: &mut impl MsixAccess, msix: Msix, masked: bool) -> Result<(), Error> {
    control(access, msix.capability, true, false);
    if !masked {
        access.entry_write(0, 3, 0);
    }
    if access.config_read(msix.capability) & 0xc000_0000 != 0x8000_0000
        || access.entry_read(0, 3) & 1 != u32::from(masked)
    {
        return Err(Error::Readback);
    }
    Ok(())
}

pub fn disable_msix(access: &mut impl MsixAccess, msix: Msix) -> Result<(), Error> {
    let before = access.entry_read(0, 3);
    access.entry_write(0, 3, before | 1);
    let masked = access.entry_read(0, 3) & 1 != 0;
    control(access, msix.capability, false, true);
    let disabled = access.config_read(msix.capability) & 0xc000_0000 == 0x4000_0000;
    if masked && disabled {
        Ok(())
    } else {
        Err(Error::Readback)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Capabilities(pci_interrupt::Error),
    MissingMsix,
    OtherBar,
    Interrupters { vectors: u16, max: u16 },
    RegisterOverlap,
    Apic,
    Map,
    Readback,
    InterruptStorm,
    CompletedWithoutInterrupt,
    Drain,
}

/// Extended-capability span is the conservative minimum/maximum of all
/// words read during traversal, including the legacy register pair.
pub fn validate(
    msix: Msix,
    layout: Layout,
    max_intrs: u16,
    extended: (u64, u64),
) -> Result<(), Error> {
    if max_intrs == 0 || max_intrs > 1024 || msix.vectors != max_intrs {
        return Err(Error::Interrupters {
            vectors: msix.vectors,
            max: max_intrs,
        });
    }
    if msix.table.bar != 0 || msix.pending.bar != 0 {
        return Err(Error::OtherBar);
    }
    msix.validate_regions([Some(layout.bar_bytes), None, None, None, None, None])
        .map_err(Error::Capabilities)?;
    let blocks = [
        (0, layout.operational),
        (
            layout.operational,
            layout.operational + 0x400 + 16 * u64::from(layout.max_ports),
        ),
        (
            layout.runtime,
            layout.runtime + 0x20 + 32 * u64::from(max_intrs),
        ),
        (
            layout.doorbells,
            layout.doorbells + 4 * (u64::from(layout.max_slots) + 1),
        ),
        extended,
    ];
    for region in [msix.table, msix.pending] {
        for (start, end) in blocks {
            if start < end && region.offset < end && start < region.offset + region.bytes {
                return Err(Error::RegisterOverlap);
            }
        }
    }
    Ok(())
}

pub struct State {
    generation: AtomicU64,
    armed: AtomicBool,
    count: AtomicU64,
    late: AtomicU64,
    since_ack: AtomicU64,
    acknowledged: AtomicU64,
    storm: AtomicBool,
    credit_claimed: AtomicBool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub generation: u64,
    count: u64,
    pub late: u64,
    pub storm: bool,
}

impl Snapshot {
    /// For reports only; see `Delivered`.
    pub fn delivered(&self) -> Delivered {
        Delivered(self.count)
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}
impl State {
    pub const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            armed: AtomicBool::new(false),
            count: AtomicU64::new(0),
            late: AtomicU64::new(0),
            since_ack: AtomicU64::new(0),
            acknowledged: AtomicU64::new(0),
            storm: AtomicBool::new(false),
            credit_claimed: AtomicBool::new(false),
        }
    }
    /// The one `Credit` for this delivery state. Only the first call gets
    /// it; the event-ring module claims it, and no other code can construct,
    /// copy or default one, so acknowledgement happens only through that
    /// module's consumption.
    pub fn claim_credit(&self) -> Option<Credit> {
        if self.credit_claimed.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(Credit::new())
        }
    }
    /// Requires transport masked, previous IRQ drain established, and IF clear.
    pub fn arm(&self, generation: u64) {
        assert!(!self.armed.load(Ordering::Acquire));
        assert!(generation > self.generation.load(Ordering::Acquire));
        self.count.store(0, Ordering::Relaxed);
        self.since_ack.store(0, Ordering::Relaxed);
        self.acknowledged.store(0, Ordering::Relaxed);
        self.storm.store(false, Ordering::Relaxed);
        self.generation.store(generation, Ordering::Release);
        self.armed.store(true, Ordering::Release);
    }
    pub fn retire(&self) {
        self.armed.store(false, Ordering::Release);
    }
    /// Credit starts at the last event-ring acknowledgement, not at the
    /// next wait: an IRQ may arrive during a port-reset or observation wait.
    fn credit_baseline(&self) -> u64 {
        self.acknowledged.load(Ordering::Acquire)
    }
    /// True means the runtime ISR must mask the physical MSI-X entry.
    pub fn interrupt(&self) -> bool {
        if !self.armed.load(Ordering::Acquire) {
            self.late.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        if self.since_ack.fetch_add(1, Ordering::Relaxed) >= INTERRUPT_BUDGET {
            self.storm.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }
    pub fn check(&self) -> Result<(), Error> {
        if self.storm.load(Ordering::Acquire) {
            Err(Error::InterruptStorm)
        } else {
            Ok(())
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            generation: self.generation.load(Ordering::Acquire),
            count: self.count.load(Ordering::Acquire),
            late: self.late.load(Ordering::Acquire),
            storm: self.storm.load(Ordering::Acquire),
        }
    }
    /// IF is clear. Record delivery before writing ERDP/EHB, which permits
    /// the controller to raise the next interrupt. Reset the delivery
    /// budget at the same boundary, including IRQs outside event waits.
    fn acknowledge(&self) {
        self.acknowledged
            .store(self.count.load(Ordering::Acquire), Ordering::Release);
        self.since_ack.store(0, Ordering::Relaxed);
    }
}

/// What the consumer may do with the event-ring dequeue position now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate {
    /// No valid TRB at the dequeue position.
    Empty,
    /// Consume the valid TRB there, then re-arm through `Credit::rearm`.
    Consume,
    /// A valid TRB awaits interrupt credit, within the bound.
    Wait,
}

/// Interrupt credit for every event-ring consumer of one controller: the
/// initialization wait, the runtime report pump and the recovery poll.
/// The delivery count and acknowledgement baseline are private to this
/// module: a consumer can neither read the count nor acknowledge except
/// through `gate` and `rearm`, which fix the order below in code.
///
/// An interrupt edge announces that the ring changed; it is not a per-TRB
/// token. The interrupter may assert once for several events, and an event
/// written between the IMAN acknowledgement and the EHB-clearing ERDP write
/// need not raise another edge. So:
///
/// * `rearm` snapshots the delivery count into the baseline and only then
///   runs the caller's ERDP/EHB write: a delivery the write provokes is
///   credit for the next event; an earlier one cannot be;
/// * `gate` samples count and baseline before it calls `available`, so a
///   delivery between the two reads only adds credit;
/// * the first `gate` after an admitted consumption (the rescan right after
///   its ERDP re-arm) consumes a valid TRB without a new edge;
/// * any other valid TRB waits at most `limit` ticks for credit;
/// * route proof: only an event consumed with credit proves that this
///   generation's route delivers. Until then a timed-out uncredited event is
///   `CompletedWithoutInterrupt`, and since no gated consumption can happen
///   before the first admission, an unproven (masked, dead) route admits no
///   event at all, queued or not. (The uncredited port-change drain is the
///   one deliberate exception; it can consume nothing else.) `proven` is set
///   at credited admission, immediately before the consumer takes the TRB;
///   a failed take fails the controller. A new generation must prove its
///   route again;
/// * on a proven route the gate call after the bound is a final rescan that
///   consumes the event. There is no demonstrated bound on interrupt latency
///   or coalescing (KVM scheduling, moderation, real controllers), so late
///   or lost edges on a route that has delivered degrade latency to the
///   bound and are reported (`streak`), never refused.
///
/// Neither `Clone`, `Copy` nor `Default`, and `new` is private: the only
/// instance is `State::claim_credit`'s.
#[derive(Debug, Eq, PartialEq)]
pub struct Credit {
    generation: u64,
    rearmed: bool,
    since: Option<u64>,
    streak: u32,
    proven: bool,
    #[cfg(absd_mutant_xhci_credit_stale_baseline)]
    fixed: Option<u64>,
}

impl Credit {
    const fn new() -> Self {
        Self {
            generation: 0,
            rearmed: false,
            since: None,
            streak: 0,
            proven: false,
            #[cfg(absd_mutant_xhci_credit_stale_baseline)]
            fixed: None,
        }
    }

    /// `available` reads the TRB at the dequeue position; it runs after the
    /// count and baseline are sampled.
    pub fn gate(
        &mut self,
        state: &State,
        available: impl FnOnce() -> bool,
        now: u64,
        limit: u64,
    ) -> Result<Gate, Error> {
        let seen = state.snapshot();
        let acknowledged = state.credit_baseline();
        let available = available();
        if seen.generation != self.generation {
            if cfg!(absd_mutant_xhci_credit_keep_generation) && self.generation != 0 {
                self.generation = seen.generation;
            } else {
                *self = Self::new();
                self.generation = seen.generation;
            }
        }
        if !available {
            self.rearmed = false;
            self.since = None;
            return Ok(Gate::Empty);
        }
        #[cfg(absd_mutant_xhci_credit_stale_baseline)]
        let acknowledged = *self.fixed.get_or_insert(acknowledged);
        if seen.count != acknowledged {
            self.streak = 0;
            self.proven = true;
            self.since = None;
            return Ok(Gate::Consume);
        }
        if self.rearmed && !cfg!(absd_mutant_xhci_credit_no_rearm_bypass) {
            self.since = None;
            return Ok(Gate::Consume);
        }
        let start = *self.since.get_or_insert(now);
        if now.wrapping_sub(start) <= limit {
            return Ok(Gate::Wait);
        }
        if cfg!(absd_mutant_xhci_credit_no_final_rescan)
            || (!self.proven && !cfg!(absd_mutant_xhci_credit_excuse_unproven))
            || (cfg!(absd_mutant_xhci_credit_streak_refusal) && self.streak >= 2)
        {
            return Err(Error::CompletedWithoutInterrupt);
        }
        self.streak = self.streak.saturating_add(1);
        self.since = None;
        Ok(Gate::Consume)
    }

    /// The consumer has advanced its dequeue past a TRB. Snapshot the
    /// delivery count (and reset the storm budget) before `erdp` writes
    /// ERDP with EHB clear-by-write. `admitted` is true when `gate` admitted
    /// that TRB; only then does the next rescan get the re-arm bypass.
    /// Uncredited port-event drains pass false.
    pub fn rearm<R>(&mut self, state: &State, admitted: bool, erdp: impl FnOnce() -> R) -> R {
        if cfg!(absd_mutant_xhci_credit_ack_after_erdp) {
            let result = erdp();
            state.acknowledge();
            self.rearmed |= admitted;
            return result;
        }
        state.acknowledge();
        let result = erdp();
        self.rearmed |= admitted;
        result
    }

    /// Uncredited events consumed by the final rescan since the last
    /// credited one, on a proven route.
    pub fn streak(&self) -> u32 {
        self.streak
    }

    /// Proof that this generation's route delivers: at least one event was
    /// consumed with interrupt credit. Required before a device is declared
    /// ready, whether at initialization or after recovery.
    pub fn require_proven(&self, state: &State) -> Result<(), Error> {
        if (self.proven && self.generation == state.snapshot().generation)
            || cfg!(absd_mutant_xhci_credit_ready_unproven)
        {
            Ok(())
        } else {
            Err(Error::CompletedWithoutInterrupt)
        }
    }
}

/// A delivery count for diagnostic output only: it can be printed but not
/// compared, so no consumer can build its own interrupt-credit check.
pub struct Delivered(u64);

impl core::fmt::Display for Delivered {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::pci_interrupt::BarRegion;
    use std::vec::Vec;

    struct Registers {
        config: [u32; 64],
        table: [[u32; 4]; 16],
        writes: Vec<(u8, u16, u8, u32)>,
        stuck: bool,
    }
    impl Registers {
        fn new() -> Self {
            Self {
                config: [0; 64],
                table: [[0; 4]; 16],
                writes: Vec::new(),
                stuck: false,
            }
        }
    }
    impl MsixAccess for Registers {
        fn config_read(&mut self, offset: u8) -> u32 {
            self.config[usize::from(offset / 4)]
        }
        fn config_write(&mut self, offset: u8, value: u32) {
            self.writes.push((0, u16::from(offset), 0, value));
            if !self.stuck {
                self.config[usize::from(offset / 4)] = value;
            }
        }
        fn entry_read(&mut self, index: u16, word: u8) -> u32 {
            self.table[usize::from(index)][usize::from(word)]
        }
        fn entry_write(&mut self, index: u16, word: u8, value: u32) {
            self.writes.push((1, index, word, value));
            self.table[usize::from(index)][usize::from(word)] = value;
        }
    }
    #[test]
    fn actual_transport_protocol_masks_before_programming_and_unmasks_last() {
        let (msix, _) = fixture();
        let mut r = Registers::new();
        r.config[0x70 / 4] = 1 << 16;
        assert_eq!(configure_msix(&mut r, msix, Some(0x70), 3, 0xd0), Ok(()));
        assert_eq!(r.writes[0], (0, 0x90, 0, 0x4000_0000));
        assert_eq!(r.writes[1], (0, 0x70, 0, 0));
        for n in 0..16 {
            assert_eq!(r.writes[n + 2], (1, n as u16, 3, 1));
        }
        assert_eq!(r.table[0], [0xfee0_3000, 0, 0xd0, 1]);
        assert_eq!(enable_msix(&mut r, msix, false), Ok(()));
        assert_eq!(r.writes[r.writes.len() - 2], (0, 0x90, 0, 0x8000_0000));
        assert_eq!(r.writes[r.writes.len() - 1], (1, 0, 3, 0));
        let start = r.writes.len();
        assert_eq!(disable_msix(&mut r, msix), Ok(()));
        assert_eq!(r.writes[start], (1, 0, 3, 1));
        assert_eq!(r.writes[start + 1], (0, 0x90, 0, 0x4000_0000));
    }
    #[test]
    fn rejected_function_mask_never_programs_a_table() {
        let (msix, _) = fixture();
        let mut r = Registers::new();
        r.stuck = true;
        assert_eq!(
            configure_msix(&mut r, msix, None, 0, 0xd0),
            Err(Error::Readback)
        );
        assert_eq!(r.writes.len(), 1);
        assert_eq!(r.table, [[0; 4]; 16]);
    }
    #[test]
    fn masked_vector_control_keeps_entry_zero_masked() {
        let (msix, _) = fixture();
        let mut r = Registers::new();
        configure_msix(&mut r, msix, None, 0, 0xd0).unwrap();
        enable_msix(&mut r, msix, true).unwrap();
        assert_eq!(r.table[0][3], 1);
        assert_eq!(r.writes.last().unwrap(), &(0, 0x90, 0, 0x8000_0000));
    }
    fn fixture() -> (Msix, Layout) {
        (
            Msix {
                capability: 0x90,
                enabled: false,
                function_masked: false,
                vectors: 16,
                table: BarRegion {
                    bar: 0,
                    offset: 0x3000,
                    bytes: 256,
                },
                pending: BarRegion {
                    bar: 0,
                    offset: 0x3800,
                    bytes: 8,
                },
            },
            crate::xhci_ring::layout(0x40, (8 << 24) | (16 << 8) | 64, 1, 0x2000, 0x1000, 0x4000)
                .unwrap(),
        )
    }
    #[test]
    fn regions_exclude_every_register_block_and_extended_words() {
        let (mut m, l) = fixture();
        assert_eq!(validate(m, l, 16, (0x800, 0x820)), Ok(()));
        for offset in [0, 0x40, 0x440, 0x800, 0x1000, 0x1200, 0x2000, 0x2100] {
            m.pending.offset = offset;
            assert_eq!(
                validate(m, l, 16, (0x800, 0x820)),
                Err(Error::RegisterOverlap)
            );
        }
    }
    #[test]
    fn different_bar_and_interrupter_mismatch_refuse() {
        let (mut m, l) = fixture();
        for max in [0, 1, 15, 17, 1025] {
            assert!(matches!(
                validate(m, l, max, (0, 0)),
                Err(Error::Interrupters { .. })
            ));
        }
        m.pending.bar = 2;
        assert_eq!(validate(m, l, 16, (0, 0)), Err(Error::OtherBar));
    }
    const LIMIT: u64 = 20;

    /// A single-segment event ring as the controller writes it: `queue`
    /// writes the next event with the producer cycle, and `consume` is the
    /// driver's shared consumer (Credit gate, Consumer advance, rearm).
    struct Ring {
        control: [u32; 4],
        producer: crate::xhci_ring::Consumer,
        consumer: crate::xhci_ring::Consumer,
        credit: Credit,
        consumed: usize,
    }
    impl Ring {
        fn new() -> Self {
            Self {
                control: [0; 4],
                producer: crate::xhci_ring::Consumer::new(4),
                consumer: crate::xhci_ring::Consumer::new(4),
                credit: Credit::new(),
                consumed: 0,
            }
        }
        fn queue(&mut self) {
            let cycle = self.producer.cycle() as u32;
            self.control[self.producer.dequeue()] = cycle;
            self.producer.advance();
        }
        /// One gate call; on Consume, take the TRB and re-arm. `edge` runs
        /// inside the ERDP write (a delivery the re-arm provokes).
        fn step(&mut self, s: &State, now: u64, edge: bool) -> Result<Gate, Error> {
            let (control, consumer) = (self.control, self.consumer);
            let at = consumer.dequeue();
            let gate = self
                .credit
                .gate(s, || consumer.owned(control[at]), now, LIMIT)?;
            if gate == Gate::Consume {
                self.consumer.advance();
                self.consumed += 1;
                self.credit.rearm(s, true, || {
                    if edge {
                        assert!(!s.interrupt());
                    }
                });
            }
            Ok(gate)
        }
        /// Polls once per tick from `from` until the ring is empty or the
        /// gate refuses; returns the tick it stopped.
        fn pump(&mut self, s: &State, from: u64) -> Result<u64, Error> {
            for now in from..from + 1000 {
                loop {
                    match self.step(s, now, false)? {
                        Gate::Consume => continue,
                        Gate::Empty => return Ok(now),
                        Gate::Wait => break,
                    }
                }
            }
            panic!("pump did not settle");
        }
    }

    fn armed() -> State {
        let s = State::new();
        s.arm(1);
        s
    }

    /// One credited event proves the route.
    fn proven_ring(s: &State) -> Ring {
        let mut r = Ring::new();
        r.queue();
        assert!(!s.interrupt());
        r.pump(s, 0).unwrap();
        assert_eq!(r.credit.require_proven(s), Ok(()));
        r
    }

    #[test]
    fn credit_is_claimed_once() {
        let s = State::new();
        assert!(s.claim_credit().is_some());
        assert!(s.claim_credit().is_none());
    }

    #[test]
    fn credit_after_rearm_consumes_without_a_new_edge() {
        let s = armed();
        let mut r = proven_ring(&s);
        // Two events, one edge: the second is valid at the rescan after the
        // first one's ERDP write and needs no edge of its own.
        r.queue();
        r.queue();
        assert!(!s.interrupt());
        assert_eq!(r.step(&s, 1, false), Ok(Gate::Consume));
        assert_eq!(r.step(&s, 1, false), Ok(Gate::Consume));
        assert_eq!(r.step(&s, 1, false), Ok(Gate::Empty));
        // Later, outside the rescan, a new event needs credit again.
        r.queue();
        assert_eq!(r.step(&s, 2, false), Ok(Gate::Wait));
        assert!(!s.interrupt());
        assert_eq!(r.step(&s, 3, false), Ok(Gate::Consume));
        assert_eq!(r.consumed, 4);
    }

    #[test]
    fn a_delivery_provoked_by_the_erdp_write_credits_the_next_event() {
        let s = armed();
        let mut r = proven_ring(&s);
        r.queue();
        assert!(!s.interrupt());
        // The ERDP write itself raises the edge for the next event.
        assert_eq!(r.step(&s, 1, true), Ok(Gate::Consume));
        assert_eq!(r.step(&s, 1, false), Ok(Gate::Empty));
        r.queue();
        assert_eq!(r.step(&s, 2, false), Ok(Gate::Consume));
    }

    #[test]
    fn a_delivery_before_the_last_rearm_cannot_credit_a_later_event() {
        let s = armed();
        let mut r = proven_ring(&s);
        assert!(!s.interrupt()); // stale: before the next consumption's re-arm
        r.queue();
        assert_eq!(r.step(&s, 1, false), Ok(Gate::Consume));
        assert_eq!(r.step(&s, 1, false), Ok(Gate::Empty));
        r.queue();
        assert_eq!(r.step(&s, 2, false), Ok(Gate::Wait));
    }

    #[test]
    fn a_masked_route_consumes_nothing_spaced_queued_or_continuous() {
        // Spaced: one event, no edge.
        let s = armed();
        let mut r = Ring::new();
        r.queue();
        assert_eq!(r.pump(&s, 0), Err(Error::CompletedWithoutInterrupt));
        assert_eq!(r.consumed, 0);
        // Queued (Kimi #4): three events already on the ring, no Empty
        // between them, no edge.
        let s = armed();
        let mut r = Ring::new();
        for _ in 0..3 {
            r.queue();
        }
        assert_eq!(r.pump(&s, 0), Err(Error::CompletedWithoutInterrupt));
        assert_eq!(r.consumed, 0);
        assert_eq!(
            r.credit.require_proven(&s),
            Err(Error::CompletedWithoutInterrupt)
        );
        // Continuously nonempty: the controller refills before every pass.
        let s = armed();
        let mut r = Ring::new();
        r.queue();
        let mut refused = None;
        for now in 0..200 {
            match r.step(&s, now, false) {
                Ok(_) => {}
                Err(e) => {
                    refused = Some((e, now));
                    break;
                }
            }
            if r.consumed > 0 {
                r.queue();
            }
        }
        assert_eq!(refused, Some((Error::CompletedWithoutInterrupt, LIMIT + 1)));
        assert_eq!(r.consumed, 0);
    }

    #[test]
    fn a_proven_route_excuses_repeated_late_and_lost_edges() {
        let s = armed();
        let mut r = proven_ring(&s);
        let mut now = 10;
        // Ten spaced events whose edges are all delayed past every one of
        // them (moderation or host latency): each is consumed at the bound.
        for n in 1..=10 {
            r.queue();
            now = r.pump(&s, now).unwrap() + 1;
            assert_eq!(r.credit.streak(), n);
        }
        // The delayed edges arrive; the next event is credited.
        for _ in 0..10 {
            assert!(!s.interrupt());
        }
        r.queue();
        assert_eq!(r.step(&s, now, false), Ok(Gate::Consume));
        assert_eq!(r.credit.streak(), 0);
        assert_eq!(r.step(&s, now, false), Ok(Gate::Empty));
        // Lost edges forever: progress at the bound, never refusal.
        for _ in 0..10 {
            r.queue();
            now = r.pump(&s, now + 1).unwrap() + 1;
        }
        assert_eq!(r.credit.streak(), 10);
        assert_eq!(r.consumed, 22);
    }

    #[test]
    fn segment_wraps_with_coalesced_and_late_events() {
        let s = armed();
        let mut r = proven_ring(&s);
        let mut now = 1;
        // Batches of three straddle the four-entry segment end repeatedly:
        // one edge per batch, the rest admitted by the re-arm rescan.
        for _ in 0..8 {
            for _ in 0..3 {
                r.queue();
            }
            assert!(!s.interrupt());
            now = r.pump(&s, now).unwrap() + 1;
        }
        // Late edges across the wrap.
        for _ in 0..6 {
            r.queue();
            now = r.pump(&s, now).unwrap() + 1;
        }
        assert_eq!(r.consumed, 1 + 24 + 6);
        assert!(r.consumer.wraps() >= 7);
        assert_eq!(r.consumer.dequeue(), r.producer.dequeue());
    }

    #[test]
    fn a_new_generation_must_prove_its_route_again() {
        let s = armed();
        let mut r = proven_ring(&s);
        r.queue();
        r.pump(&s, 1).unwrap();
        assert_eq!(r.credit.streak(), 1);
        // Recovery re-arms the route; its first event has no edge.
        s.retire();
        s.arm(2);
        assert_eq!(
            r.credit.require_proven(&s),
            Err(Error::CompletedWithoutInterrupt)
        );
        r.queue();
        assert_eq!(r.pump(&s, 100), Err(Error::CompletedWithoutInterrupt));
        // With an edge, the new generation is proven.
        assert!(!s.interrupt());
        assert_eq!(r.pump(&s, 200), Ok(200));
        assert_eq!(r.credit.require_proven(&s), Ok(()));
        assert_eq!(r.credit.streak(), 0);
    }

    #[test]
    fn retirement_and_rearm_do_not_credit_late_delivery() {
        let s = State::new();
        s.arm(1);
        let before = s.credit_baseline();
        assert_eq!(before, 0);
        assert!(!s.interrupt());
        s.retire();
        assert!(!s.interrupt());
        assert_eq!(
            s.snapshot(),
            Snapshot {
                generation: 1,
                count: 1,
                late: 1,
                storm: false
            }
        );
        s.arm(2);
        assert_eq!(s.snapshot().count, 0);
        assert_eq!(s.snapshot().late, 1);
        assert!(!s.interrupt());
        assert_eq!(s.snapshot().generation, 2);
    }
    #[test]
    fn storm_is_sticky_and_crosses_on_the_first_excess_irq() {
        let s = State::new();
        s.arm(1);
        for _ in 0..INTERRUPT_BUDGET {
            assert!(!s.interrupt());
        }
        assert!(s.interrupt());
        assert_eq!(s.check(), Err(Error::InterruptStorm));
        s.acknowledge();
        assert_eq!(s.check(), Err(Error::InterruptStorm));
        s.retire();
        s.arm(2);
        assert_eq!(s.check(), Ok(()));
    }
    #[test]
    fn delivery_before_an_event_wait_retains_credit_until_acknowledgement() {
        let s = State::new();
        s.arm(1);
        // Delivery during port reset, before the next wait starts.
        assert!(!s.interrupt());
        assert!(s.snapshot().count > s.credit_baseline());
        s.acknowledge();
        assert_eq!(s.snapshot().count, s.credit_baseline());
        // A new event without a new IRQ cannot use the old delivery.
        assert_eq!(s.credit_baseline(), 1);
        assert!(!s.interrupt());
        assert!(s.snapshot().count > s.credit_baseline());
    }
    #[test]
    fn storm_budget_spans_non_event_waits_and_resets_only_on_ack() {
        let s = State::new();
        s.arm(1);
        for _ in 0..INTERRUPT_BUDGET {
            assert!(!s.interrupt());
            let _ = s.credit_baseline(); // Starting a wait grants no budget.
        }
        s.acknowledge();
        for _ in 0..INTERRUPT_BUDGET {
            assert!(!s.interrupt());
        }
        assert!(s.interrupt());
    }
}
