//! Bounded IRQ accounting and MSI-X/MSI register separation for stage 1.
//! Only BSP foreground code arms/retires a generation with IF clear. The
//! ISR records delivery; it cannot establish which transfer completed.
//!
//! One transport per controller, chosen by `select`: MSI-X when the
//! capability is present and its layout validates, otherwise MSI. INTx is
//! never used: it needs IOAPIC or 8259 routing and shared-line handling
//! this kernel does not have.
use crate::{
    pci_interrupt::{self, Capabilities, Msi, Msix},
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
    if destination == u8::MAX {
        return Err(Error::Apic);
    }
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

/// The operator's R1 (and the terminal transition's) for an MSI-X route:
/// configuration space only, no table access (audit #6): MSI-X Enable off
/// and Function Mask on, read back. Before, R1 only retired the software
/// state, after which the ISR no longer fenced a storm.
pub fn close_msix(access: &mut impl MsixAccess, msix: Msix) -> bool {
    // Mutant: R1 leaves the route enabled (the state at 6cb1e9d0).
    if cfg!(absd_mutant_xhci_close_leaves_msix) {
        return false;
    }
    control(access, msix.capability, false, true);
    access.config_read(msix.capability) & 0xc000_0000 == 0x4000_0000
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

/// Configuration-space operations of the MSI route: aligned dword reads
/// and writes of the one function the caller owns.
pub trait MsiAccess {
    fn read(&mut self, offset: u8) -> u32;
    fn write(&mut self, offset: u8, value: u32);
}

/// PCI command register dword; bit 10 is Interrupt Disable (INTx).
const PCI_COMMAND: u8 = 0x04;
const COMMAND_INTX_DISABLE: u32 = 1 << 10;
/// Message Control is the upper word of the capability's first dword
/// (PCI Local Bus 3.0 §6.8.1.3): MSI Enable, Multiple Message Capable,
/// Multiple Message Enable, and (PCIe 4.0 §7.7.1.2) Extended Message Data
/// Enable, which is reserved-zero on older functions.
const MSI_ENABLE: u32 = 1 << 16;
/// Multiple Message Capable, as it sits in the capability's first dword.
pub const MSI_CAPABLE_SHIFT: u32 = 17;
const MSI_MULTIPLE_ENABLE: u32 = 7 << 20;
const MSI_EXTENDED_DATA_ENABLE: u32 = 1 << 26;
const MSIX_CONTROL: u32 = 0xc000_0000;
const MSIX_FUNCTION_MASK: u32 = 0x4000_0000;

/// A validated MSI capability: where its registers are and how many
/// messages the function could request. Exactly one is ever enabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsiRoute {
    pub capability: u8,
    pub address64: bool,
    pub per_vector_mask: bool,
    /// Messages the function is capable of (1, 2, 4, 8, 16 or 32).
    pub capable: u8,
}

impl MsiRoute {
    /// Message Data follows the 32-bit or 64-bit Message Address.
    fn data(&self) -> u8 {
        self.capability + if self.address64 { 12 } else { 8 }
    }
    /// Mask Bits, present only with per-vector masking.
    fn mask(&self) -> Option<u8> {
        self.per_vector_mask
            .then(|| self.capability + if self.address64 { 16 } else { 12 })
    }
    /// One mask bit per message the function is capable of.
    fn mask_bits(&self) -> u32 {
        u32::MAX >> (32 - u32::from(self.capable))
    }
}

/// `control` is the capability's first dword, read by the caller after the
/// complete capability walk. With one message only interrupter 0 can be
/// serviced, so MaxIntrs may be anything the register layout admits; the
/// other interrupters stay as HCRST leaves them (IMAN.IE = 0, xHCI 1.2
/// §5.5.2.1) and no TRB names an Interrupter Target other than 0.
pub fn validate_msi(msi: Msi, control: u32, max_intrs: u16) -> Result<MsiRoute, Error> {
    if max_intrs == 0 || max_intrs > 1024 {
        return Err(Error::Interrupters {
            vectors: 1,
            max: max_intrs,
        });
    }
    // The planner's rule (`msi_capable`): encodings 6 and 7 are reserved.
    let capable = msi_capable(control)?;
    Ok(MsiRoute {
        capability: msi.capability,
        address64: msi.address64,
        per_vector_mask: msi.per_vector_mask,
        capable: capable as u8,
    })
}

/// The transport `select` chose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selected {
    /// MSI-X, with the MSI capability (if any) to keep disabled.
    Msix { msix: Msix, msi: Option<u8> },
    /// MSI, with the MSI-X capability (if any) to keep disabled and
    /// function-masked, and why MSI-X was not used when it was present.
    Msi {
        msi: MsiRoute,
        msix: Option<u8>,
        msix_refusal: Option<Error>,
    },
}

/// MSI-X when present and valid for this controller (the unchanged stage 1
/// rule set, `validate`); otherwise MSI when the capability is present;
/// otherwise the MSI-X refusal if there was one, else `MissingMsi`.
/// `msi_control` is the MSI capability's first dword, when there is one.
pub fn select(
    caps: Capabilities,
    msi_control: Option<u32>,
    layout: Layout,
    max_intrs: u16,
    extended: (u64, u64),
) -> Result<Selected, Error> {
    let msix_refusal = match caps.msix {
        Some(msix) => match validate(msix, layout, max_intrs, extended) {
            Ok(()) => {
                return Ok(Selected::Msix {
                    msix,
                    msi: caps.msi.map(|msi| msi.capability),
                });
            }
            Err(error) => Some(error),
        },
        None => None,
    };
    let (Some(msi), Some(control)) = (caps.msi, msi_control) else {
        return Err(msix_refusal.unwrap_or(Error::MissingMsi));
    };
    Ok(Selected::Msi {
        msi: validate_msi(msi, control, max_intrs)?,
        msix: caps.msix.map(|msix| msix.capability),
        msix_refusal,
    })
}

/// The complete capability walk, then `select`. A malformed capability
/// list refuses before anything is chosen.
pub fn discover_and_select(
    config: &mut impl pci_interrupt::ConfigSpace,
    layout: Layout,
    max_intrs: u16,
    extended: (u64, u64),
) -> Result<Selected, Error> {
    let caps = pci_interrupt::discover(config).map_err(Error::Capabilities)?;
    let msi_control = caps.msi.map(|msi| config.read32(msi.capability));
    select(caps, msi_control, layout, max_intrs, extended)
}

/// INTx must stay disabled: with MSI Enable clear the function would
/// otherwise signal on its pin. The status half of the dword is RW1C, so
/// it is written as zero.
fn intx_disabled(access: &mut impl MsiAccess) -> bool {
    let command = access.read(PCI_COMMAND);
    if command & COMMAND_INTX_DISABLE != 0 {
        return true;
    }
    access.write(PCI_COMMAND, (command & 0xffff) | COMMAND_INTX_DISABLE);
    access.read(PCI_COMMAND) & COMMAND_INTX_DISABLE != 0
}

/// Programs the one message with MSI Enable clear (PCI Local Bus 3.0
/// §6.8.1: system software initializes the address and data before it sets
/// MSI Enable). Order: MSI Enable, Multiple Message Enable and Extended
/// Message Data Enable cleared and read back; MSI-X (if present) disabled
/// and function-masked; INTx disabled; every implemented mask bit set;
/// then address and data, read back. Nothing is enabled here.
pub fn configure_msi(
    access: &mut impl MsiAccess,
    msi: MsiRoute,
    msix: Option<u8>,
    destination: u8,
    vector: u8,
) -> Result<(), Error> {
    if destination == u8::MAX {
        return Err(Error::Apic);
    }
    let off = MSI_ENABLE | MSI_MULTIPLE_ENABLE | MSI_EXTENDED_DATA_ENABLE;
    let before = access.read(msi.capability);
    access.write(msi.capability, before & !off);
    if access.read(msi.capability) & off != 0 {
        return Err(Error::Readback);
    }
    if let Some(at) = msix {
        let before = access.read(at);
        access.write(at, (before & !MSIX_CONTROL) | MSIX_FUNCTION_MASK);
        if access.read(at) & MSIX_CONTROL != MSIX_FUNCTION_MASK {
            return Err(Error::Readback);
        }
    }
    if !intx_disabled(access) {
        return Err(Error::Readback);
    }
    if let Some(mask) = msi.mask() {
        let before = access.read(mask);
        access.write(mask, before | msi.mask_bits());
        if access.read(mask) & 1 == 0 {
            return Err(Error::Readback);
        }
    }
    // xAPIC physical destination, fixed delivery, edge: the same message
    // as the MSI-X entry.
    let message = 0xfee0_0000 | (u32::from(destination) << 12);
    access.write(msi.capability + 4, message);
    if msi.address64 {
        access.write(msi.capability + 8, 0);
    }
    // Message Data is 16 bits; the upper word is not ours.
    let data = access.read(msi.data());
    access.write(msi.data(), (data & 0xffff_0000) | u32::from(vector));
    if access.read(msi.capability + 4) != message
        || (msi.address64 && access.read(msi.capability + 8) != 0)
        || access.read(msi.data()) & 0xffff != u32::from(vector)
    {
        return Err(Error::Readback);
    }
    Ok(())
}

/// Sets MSI Enable with Multiple Message Enable = 0 (one message), then
/// unmasks message 0 last. A masked route (qualification builds only)
/// keeps mask bit 0 set, or, without mask bits, leaves MSI Enable clear:
/// either way no message can be sent, and INTx stays disabled.
pub fn enable_msi(access: &mut impl MsiAccess, msi: MsiRoute, masked: bool) -> Result<(), Error> {
    let enable = msi.mask().is_some() || !masked;
    if enable {
        let before = access.read(msi.capability);
        access.write(msi.capability, (before & !MSI_MULTIPLE_ENABLE) | MSI_ENABLE);
    }
    if let Some(mask) = msi.mask() {
        if !masked {
            let before = access.read(mask);
            access.write(mask, before & !1);
        }
        if access.read(mask) & 1 != u32::from(masked) {
            return Err(Error::Readback);
        }
    }
    let expected = if enable { MSI_ENABLE } else { 0 };
    if access.read(msi.capability) & (MSI_ENABLE | MSI_MULTIPLE_ENABLE) != expected {
        return Err(Error::Readback);
    }
    Ok(())
}

/// The mirror of `disable_msix`: mask first (when there are mask bits),
/// then clear MSI Enable, each read back. INTx is confirmed disabled
/// before MSI Enable is cleared, so the function has no interrupt left.
pub fn disable_msi(access: &mut impl MsiAccess, msi: MsiRoute) -> Result<(), Error> {
    let masked = match msi.mask() {
        Some(mask) => {
            let before = access.read(mask);
            access.write(mask, before | msi.mask_bits());
            access.read(mask) & 1 != 0
        }
        None => true,
    };
    let intx_off = intx_disabled(access);
    let before = access.read(msi.capability);
    access.write(msi.capability, before & !(MSI_ENABLE | MSI_MULTIPLE_ENABLE));
    let disabled = access.read(msi.capability) & MSI_ENABLE == 0;
    if masked && intx_off && disabled {
        Ok(())
    } else {
        Err(Error::Readback)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Capabilities(pci_interrupt::Error),
    /// Neither MSI-X nor MSI: the controller offers only INTx.
    MissingMsi,
    /// Reserved Multiple Message Capable encoding (6 or 7).
    MultipleMessage(u8),
    OtherBar,
    Interrupters {
        vectors: u16,
        max: u16,
    },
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

/// The vectors an MSI capability offers, from its first dword; the reserved
/// encodings 6 and 7 are refused. The driver's `validate_msi` (lane
/// xhci-msi-20261203) and the binding plan both call this one rule.
pub fn msi_capable(control: u32) -> Result<u16, Error> {
    let encoding = ((control >> MSI_CAPABLE_SHIFT) & 7) as u8;
    if encoding > 5 {
        return Err(Error::MultipleMessage(encoding));
    }
    Ok(1 << encoding)
}

/// Which transport [`transport`] chose, carrying the caller's values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport<X, M> {
    Msix(X),
    /// MSI, and why MSI-X was not used when it was present.
    Msi {
        msi: M,
        msix_refusal: Option<Error>,
    },
}

/// The order the driver's interrupt selection applies, as a pure rule over
/// what was found: MSI-X when present and its validation passed; otherwise
/// MSI when the capability is present; otherwise the MSI-X refusal if there
/// was one, else the missing-capability error. INTx is never a transport.
/// The binding planner (`bind_plan`) asks this same function.
///
/// `select` applies the same order with the validated values; its error
/// for neither capability is `MissingMsi`, and so is this one's.
pub fn transport<X, M>(
    msix: Option<Result<X, Error>>,
    msi: Option<M>,
) -> Result<Transport<X, M>, Error> {
    let msix_refusal = match msix {
        Some(Ok(msix)) => return Ok(Transport::Msix(msix)),
        Some(Err(error)) => Some(error),
        None => None,
    };
    match msi {
        Some(msi) => Ok(Transport::Msi { msi, msix_refusal }),
        None => Err(msix_refusal.unwrap_or(Error::MissingMsi)),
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
    /// Audit #6: the operator's R1 turns the MSI-X route off in
    /// configuration space and touches no table entry. At 6cb1e9d0 R1 only
    /// retired the software state (`close_msix` does not exist there).
    #[test]
    fn the_operators_close_disables_msix_in_configuration_space_only() {
        let (msix, _) = fixture();
        let mut r = Registers::new();
        r.config[0x70 / 4] = 1 << 16;
        assert_eq!(configure_msix(&mut r, msix, Some(0x70), 3, 0xd0), Ok(()));
        assert_eq!(enable_msix(&mut r, msix, false), Ok(()));
        let start = r.writes.len();
        assert!(close_msix(&mut r, msix));
        assert!(r.writes[start..].iter().all(|w| w.0 == 0), "a table write");
        assert_eq!(
            r.config[usize::from(msix.capability / 4)] & 0xc000_0000,
            0x4000_0000
        );
    }

    #[test]
    fn usb_destination_rejects_broadcast_before_programming() {
        let mut r = Registers::new();
        let mut f = pch();
        let msi = f.msi();
        let x = configure_msix(&mut r, fixture().0, None, 255, 0xd0);
        let m = configure_msi(&mut f, msi, None, 255, 0xd0);
        assert_eq!((x, m), (Err(Error::Apic), Err(Error::Apic)));
        assert!(r.writes.is_empty() && f.writes.is_empty());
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
    /// A type-0 function's configuration space. `sticky` bits of a dword
    /// ignore writes; every write is logged as (offset, value).
    struct Function {
        config: [u32; 64],
        sticky: [u32; 64],
        writes: Vec<(u8, u32)>,
    }
    impl Function {
        /// Interrupt Disable already set, as `mask_intx` leaves it.
        fn new() -> Self {
            let mut config = [0; 64];
            config[0] = 0x9d2f_8086;
            config[1] = (1 << 20) | (1 << 10) | 2;
            Self {
                config,
                sticky: [0; 64],
                writes: Vec::new(),
            }
        }
        fn cap(&mut self, at: u8, kind: u8, next: u8, control: u16) {
            if self.config[0x34 / 4] == 0 {
                self.config[0x34 / 4] = u32::from(at);
            }
            self.config[usize::from(at / 4)] =
                u32::from(kind) | (u32::from(next) << 8) | (u32::from(control) << 16);
        }
        fn word(&self, offset: u8) -> u32 {
            self.config[usize::from(offset / 4)]
        }
        fn route(&mut self, max_intrs: u16) -> Result<Selected, Error> {
            let (_, layout) = fixture();
            discover_and_select(self, layout, max_intrs, (0x800, 0x820))
        }
        fn msi(&mut self) -> MsiRoute {
            match self.route(8) {
                Ok(Selected::Msi { msi, .. }) => msi,
                other => panic!("not an MSI route: {other:?}"),
            }
        }
    }
    impl pci_interrupt::ConfigSpace for Function {
        fn read32(&mut self, offset: u8) -> u32 {
            assert_eq!(offset & 3, 0);
            self.word(offset)
        }
    }
    impl MsiAccess for Function {
        fn read(&mut self, offset: u8) -> u32 {
            assert_eq!(offset & 3, 0);
            self.word(offset)
        }
        fn write(&mut self, offset: u8, value: u32) {
            assert_eq!(offset & 3, 0);
            self.writes.push((offset, value));
            let at = usize::from(offset / 4);
            self.config[at] = (self.config[at] & self.sticky[at]) | (value & !self.sticky[at]);
        }
    }
    const MSI: u8 = 0x05;
    const MSIX: u8 = 0x11;
    /// Message Control bits as the capability word (not the dword).
    const A64: u16 = 1 << 7;
    const PVM: u16 = 1 << 8;
    /// The Intel PCH shape: MSI at 0x80, 64-bit, eight messages, no mask.
    fn pch() -> Function {
        let mut f = Function::new();
        f.cap(0x70, 0x01, 0x80, 0);
        f.cap(0x80, MSI, 0, A64 | (3 << 1));
        f
    }
    fn qemu_msix(f: &mut Function, at: u8, next: u8, vectors: u16) {
        f.cap(at, MSIX, next, vectors - 1);
        f.config[usize::from(at / 4) + 1] = 0x3000;
        f.config[usize::from(at / 4) + 2] = 0x3800;
    }

    #[test]
    fn msi_capability_shapes_decode_their_register_offsets() {
        for (control, a64, pvm, data, mask) in [
            (0, false, false, 0x88, None),
            (A64, true, false, 0x8c, None),
            (PVM, false, true, 0x88, Some(0x8c)),
            (A64 | PVM, true, true, 0x8c, Some(0x90)),
        ] {
            for encoding in 0..=5u16 {
                let mut f = Function::new();
                f.cap(0x80, MSI, 0, control | (encoding << 1));
                let msi = f.msi();
                assert_eq!(
                    msi,
                    MsiRoute {
                        capability: 0x80,
                        address64: a64,
                        per_vector_mask: pvm,
                        capable: 1 << encoding,
                    }
                );
                assert_eq!((msi.data(), msi.mask()), (data, mask));
                assert_eq!(msi.mask_bits().count_ones(), 1 << encoding);
                assert_eq!(msi.mask_bits() & 1, 1);
            }
            for reserved in [6u16, 7] {
                let mut f = Function::new();
                f.cap(0x80, MSI, 0, control | (reserved << 1));
                assert_eq!(f.route(8), Err(Error::MultipleMessage(reserved as u8)));
            }
        }
    }

    #[test]
    fn selection_prefers_valid_msix_then_msi_then_refuses() {
        // MSI-X only: the stage 1 route, unchanged.
        let mut f = Function::new();
        qemu_msix(&mut f, 0x90, 0, 16);
        assert!(matches!(
            f.route(16),
            Ok(Selected::Msix { msix, msi: None }) if msix.capability == 0x90 && msix.vectors == 16
        ));
        // Both, in either list order: MSI-X, with MSI named to keep off.
        for msi_first in [false, true] {
            let mut f = Function::new();
            if msi_first {
                f.cap(0x70, MSI, 0x90, A64 | (4 << 1));
                qemu_msix(&mut f, 0x90, 0, 16);
            } else {
                qemu_msix(&mut f, 0x90, 0x70, 16);
                f.cap(0x70, MSI, 0, A64 | (4 << 1));
            }
            assert!(matches!(
                f.route(16),
                Ok(Selected::Msix { msix, msi: Some(0x70) }) if msix.capability == 0x90
            ));
        }
        // MSI only.
        assert!(matches!(
            pch().route(8),
            Ok(Selected::Msi { msi, msix: None, msix_refusal: None }) if msi.capability == 0x80
        ));
        // Neither: INTx only.
        let mut f = Function::new();
        f.cap(0x70, 0x01, 0, 0);
        assert_eq!(f.route(8), Err(Error::MissingMsi));
        assert_eq!(Function::new().route(8), Err(Error::MissingMsi));
        assert_eq!(f.writes, []);
    }

    #[test]
    fn unusable_msix_falls_back_to_msi_and_keeps_its_refusal_without_msi() {
        // Eight MSI-X vectors on a sixteen-interrupter controller.
        let mut f = Function::new();
        qemu_msix(&mut f, 0x90, 0, 8);
        let refusal = Error::Interrupters {
            vectors: 8,
            max: 16,
        };
        assert_eq!(f.route(16), Err(refusal));
        f.cap(0x90, MSIX, 0x70, 7);
        f.cap(0x70, MSI, 0, A64);
        assert_eq!(
            f.route(16),
            Ok(Selected::Msi {
                msi: MsiRoute {
                    capability: 0x70,
                    address64: true,
                    per_vector_mask: false,
                    capable: 1,
                },
                msix: Some(0x90),
                msix_refusal: Some(refusal),
            })
        );
        // Table in another BAR: the same fallback.
        f.config[0x94 / 4] = 0x3002;
        assert!(matches!(
            f.route(8),
            Ok(Selected::Msi {
                msix_refusal: Some(Error::OtherBar),
                ..
            })
        ));
    }

    #[test]
    fn one_message_serves_any_interrupter_count_the_layout_admits() {
        for max in [1u16, 2, 8, 16, 1024] {
            assert!(matches!(pch().route(max), Ok(Selected::Msi { .. })));
        }
        for max in [0u16, 1025] {
            assert_eq!(
                pch().route(max),
                Err(Error::Interrupters { vectors: 1, max })
            );
        }
    }

    #[test]
    fn malformed_capability_lists_select_nothing() {
        use pci_interrupt::Error as Pci;
        // Misaligned pointer, pointer into the header, a cycle through the
        // MSI capability, an MSI body cut off by the end of configuration
        // space, a header inside the MSI body, and two MSI capabilities.
        let mut f = pch();
        f.config[0x34 / 4] = 0x72;
        assert_eq!(f.route(8), Err(Error::Capabilities(Pci::Pointer(0x72))));
        let mut f = pch();
        f.config[0x34 / 4] = 0x3c;
        assert_eq!(f.route(8), Err(Error::Capabilities(Pci::Pointer(0x3c))));
        let mut f = pch();
        f.cap(0x80, MSI, 0x70, A64);
        assert_eq!(f.route(8), Err(Error::Capabilities(Pci::Cycle(0x70))));
        let mut f = Function::new();
        f.cap(0xec, MSI, 0, A64 | PVM);
        assert_eq!(f.route(8), Err(Error::Capabilities(Pci::Truncated(0xec))));
        let mut f = Function::new();
        f.cap(0x80, MSI, 0x88, A64);
        f.cap(0x88, 0x09, 0, 0);
        assert_eq!(f.route(8), Err(Error::Capabilities(Pci::Overlap(0x88))));
        let mut f = Function::new();
        f.cap(0x80, MSI, 0xa0, A64);
        f.cap(0xa0, MSI, 0, 0);
        assert_eq!(f.route(8), Err(Error::Capabilities(Pci::Duplicate(MSI))));
        // A capabilities-list status bit that is clear hides the list.
        let mut f = pch();
        f.config[1] &= !(1 << 20);
        assert_eq!(f.route(8), Err(Error::MissingMsi));
    }

    /// Enable, teardown and re-arm of the Intel PCH shape (64-bit, eight
    /// messages capable, no mask bits), inherited enabled with four
    /// messages and extended data from firmware.
    #[test]
    fn msi_64bit_unmasked_shape_write_sequence_enable_teardown_rearm() {
        let mut f = pch();
        let msi = f.msi();
        let header = 0x0086_0005; // 64-bit, capable 8, next 0, ID 5.
        f.config[0x80 / 4] = header | (1 << 16) | (2 << 20) | (1 << 26);
        f.config[0x84 / 4] = 0xfee0_1000;
        f.config[0x8c / 4] = 0xabcd_0041;
        assert_eq!(configure_msi(&mut f, msi, None, 3, 0xd0), Ok(()));
        assert_eq!(
            f.writes,
            [
                (0x80, header),
                (0x84, 0xfee0_3000),
                (0x88, 0),
                (0x8c, 0xabcd_00d0)
            ]
        );
        assert_eq!(enable_msi(&mut f, msi, false), Ok(()));
        assert_eq!(f.writes[4..], [(0x80, header | (1 << 16))]);
        assert_eq!(disable_msi(&mut f, msi), Ok(()));
        assert_eq!(f.writes[5..], [(0x80, header)]);
        // Recovery re-arm: the same sequence from the torn-down state.
        let first = core::mem::take(&mut f.writes);
        assert_eq!(configure_msi(&mut f, msi, None, 3, 0xd0), Ok(()));
        assert_eq!(enable_msi(&mut f, msi, false), Ok(()));
        assert_eq!(f.writes, first[..5]);
        assert_eq!(f.word(0x80), header | (1 << 16));
        assert_eq!(disable_msi(&mut f, msi), Ok(()));
        assert_eq!(f.word(0x80), header);
        // INTx stayed disabled and the command register was never written.
        assert_eq!(f.word(4) & (1 << 10), 1 << 10);
        assert!(f.writes.iter().all(|&(offset, _)| offset != 4));
    }

    #[test]
    fn msi_32bit_masked_shape_masks_before_programming_and_unmasks_last() {
        let mut f = Function::new();
        f.cap(0x50, MSI, 0, PVM | (2 << 1));
        let msi = f.msi();
        let header = 0x0104_0005;
        assert_eq!(configure_msi(&mut f, msi, None, 0, 0xd0), Ok(()));
        assert_eq!(
            f.writes,
            [
                (0x50, header),
                (0x5c, 0xf),
                (0x54, 0xfee0_0000),
                (0x58, 0xd0)
            ]
        );
        assert_eq!(enable_msi(&mut f, msi, false), Ok(()));
        assert_eq!(f.writes[4..], [(0x50, header | (1 << 16)), (0x5c, 0xe)]);
        assert_eq!(disable_msi(&mut f, msi), Ok(()));
        assert_eq!(f.writes[6..], [(0x5c, 0xf), (0x50, header)]);
    }

    #[test]
    fn msi_64bit_masked_shape_uses_the_shifted_mask_register() {
        let mut f = Function::new();
        f.cap(0x50, MSI, 0, A64 | PVM | (5 << 1));
        let msi = f.msi();
        let header = 0x018a_0005;
        configure_msi(&mut f, msi, None, 0, 0xd0).unwrap();
        assert_eq!(
            f.writes,
            [
                (0x50, header),
                (0x60, 0xffff_ffff),
                (0x54, 0xfee0_0000),
                (0x58, 0),
                (0x5c, 0xd0)
            ]
        );
        enable_msi(&mut f, msi, false).unwrap();
        assert_eq!(
            f.writes[5..],
            [(0x50, header | (1 << 16)), (0x60, 0xffff_fffe)]
        );
    }

    #[test]
    fn msi_32bit_unmasked_shape_programs_address_then_data() {
        let mut f = Function::new();
        f.cap(0x50, MSI, 0, 0);
        let msi = f.msi();
        configure_msi(&mut f, msi, None, 0xfe, 0xd0).unwrap();
        assert_eq!(
            f.writes,
            [(0x50, 0x0000_0005), (0x54, 0xfeef_e000), (0x58, 0xd0)]
        );
    }

    #[test]
    fn a_stuck_msi_enable_or_multiple_message_enable_programs_nothing() {
        for stuck in [1u32 << 16, 1 << 20] {
            let mut f = pch();
            let msi = f.msi();
            f.config[0x80 / 4] |= stuck;
            f.sticky[0x80 / 4] = stuck;
            assert_eq!(
                configure_msi(&mut f, msi, None, 0, 0xd0),
                Err(Error::Readback)
            );
            assert_eq!(f.writes.len(), 1);
            assert_eq!((f.word(0x84), f.word(0x8c)), (0, 0));
        }
        // Teardown reports an Enable bit it could not clear.
        let mut f = pch();
        let msi = f.msi();
        configure_msi(&mut f, msi, None, 0, 0xd0).unwrap();
        enable_msi(&mut f, msi, false).unwrap();
        f.sticky[0x80 / 4] = 1 << 16;
        assert_eq!(disable_msi(&mut f, msi), Err(Error::Readback));
    }

    #[test]
    fn intx_is_disabled_before_the_message_is_programmed_and_at_teardown() {
        let mut f = pch();
        let msi = f.msi();
        // RW1C status bits set; they must be written as zero.
        f.config[1] = 0xf900_0000 | (1 << 20) | 6;
        configure_msi(&mut f, msi, None, 0, 0xd0).unwrap();
        assert_eq!(f.writes[1], (4, (1 << 10) | 6));
        assert!(f.writes[2..].iter().all(|&(offset, _)| offset >= 0x84));
        // Something re-enabled INTx behind the driver: teardown closes it
        // before MSI Enable is cleared.
        enable_msi(&mut f, msi, false).unwrap();
        f.config[1] &= !(1 << 10);
        let start = f.writes.len();
        assert_eq!(disable_msi(&mut f, msi), Ok(()));
        assert_eq!(f.writes[start].0, 4);
        assert_eq!(f.writes[start + 1].0, 0x80);
        // An Interrupt Disable bit that will not set refuses both.
        let mut f = pch();
        let msi = f.msi();
        f.config[1] &= !(1 << 10);
        f.sticky[1] = 1 << 10;
        assert_eq!(
            configure_msi(&mut f, msi, None, 0, 0xd0),
            Err(Error::Readback)
        );
        assert_eq!(f.word(0x84), 0);
        assert_eq!(disable_msi(&mut f, msi), Err(Error::Readback));
    }

    #[test]
    fn msi_fallback_disables_and_function_masks_the_unused_msix() {
        let mut f = Function::new();
        f.cap(0x70, MSI, 0x90, A64);
        qemu_msix(&mut f, 0x90, 0, 8);
        f.config[0x90 / 4] |= 0x8000_0000; // inherited MSI-X Enable
        let Ok(Selected::Msi { msi, msix, .. }) = f.route(16) else {
            panic!("no fallback");
        };
        configure_msi(&mut f, msi, msix, 0, 0xd0).unwrap();
        assert_eq!(f.writes[0].0, 0x70);
        assert_eq!(f.writes[1], (0x90, 0x4007_0011));
        assert_eq!(f.writes[2].0, 0x74);
        // An MSI-X Enable that will not clear refuses before the message.
        let mut f = Function::new();
        f.cap(0x70, MSI, 0x90, A64);
        qemu_msix(&mut f, 0x90, 0, 8);
        f.config[0x90 / 4] |= 0x8000_0000;
        f.sticky[0x90 / 4] = 0x8000_0000;
        assert_eq!(
            configure_msi(&mut f, msi, msix, 0, 0xd0),
            Err(Error::Readback)
        );
        assert_eq!(f.word(0x74), 0);
    }

    #[test]
    fn a_masked_msi_route_cannot_send_with_or_without_mask_bits() {
        // No mask bits: MSI Enable is never set, and nothing is written.
        let mut f = pch();
        let msi = f.msi();
        configure_msi(&mut f, msi, None, 0, 0xd0).unwrap();
        let start = f.writes.len();
        assert_eq!(enable_msi(&mut f, msi, true), Ok(()));
        assert_eq!(f.writes.len(), start);
        assert_eq!(f.word(0x80) & (1 << 16), 0);
        // Mask bits: enabled, message 0 still masked.
        let mut f = Function::new();
        f.cap(0x50, MSI, 0, A64 | PVM);
        let msi = f.msi();
        configure_msi(&mut f, msi, None, 0, 0xd0).unwrap();
        assert_eq!(enable_msi(&mut f, msi, true), Ok(()));
        assert_eq!(f.word(0x50) & (1 << 16), 1 << 16);
        assert_eq!(f.word(0x60) & 1, 1);
        assert_eq!(f.writes.last().unwrap().0, 0x50);
        // A mask bit that will not set, or will not clear, is a refusal.
        let mut f = Function::new();
        f.cap(0x50, MSI, 0, A64 | PVM);
        f.sticky[0x60 / 4] = 1;
        assert_eq!(
            configure_msi(&mut f, msi, None, 0, 0xd0),
            Err(Error::Readback)
        );
        assert_eq!(f.word(0x54), 0);
        f.config[0x60 / 4] = 1;
        assert_eq!(enable_msi(&mut f, msi, false), Err(Error::Readback));
        assert_eq!(disable_msi(&mut f, msi), Ok(()));
    }

    #[test]
    fn enabling_msi_never_requests_more_than_one_message() {
        let mut f = pch();
        let msi = f.msi();
        configure_msi(&mut f, msi, None, 0, 0xd0).unwrap();
        // Multiple Message Enable reappears between configure and enable.
        f.config[0x80 / 4] |= 3 << 20;
        enable_msi(&mut f, msi, false).unwrap();
        assert_eq!(f.word(0x80) & (7 << 20), 0);
        f.config[0x80 / 4] |= 3 << 20;
        disable_msi(&mut f, msi).unwrap();
        assert_eq!(f.word(0x80) & ((7 << 20) | (1 << 16)), 0);
    }

    #[test]
    fn a_message_that_does_not_read_back_is_refused() {
        for (offset, sticky) in [(0x84u8, 0x0000_f000u32), (0x88, 1), (0x8c, 0xff)] {
            let mut f = pch();
            let msi = f.msi();
            f.sticky[usize::from(offset / 4)] = sticky;
            f.config[usize::from(offset / 4)] = if offset == 0x84 { 0 } else { sticky & 1 };
            let result = configure_msi(&mut f, msi, None, 5, 0xd0);
            assert_eq!(result, Err(Error::Readback), "offset {offset:#x}");
            assert_eq!(f.word(0x80) & (1 << 16), 0);
        }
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
