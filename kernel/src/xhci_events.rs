//! The xHCI event ring's only consumer, and a leaf module: nothing
//! descends from it, so its private items are unnameable elsewhere.
//!
//! Private here: the event-ring and segment-table roles, the dequeue
//! state (`Consumer`), raw TRB consumption (`take`)
//! and the process's one interrupt `Credit` (claimed from
//! `xhci_interrupt::STATE`; `xhci_irq::Credit` cannot be constructed,
//! copied or defaulted anywhere else). The lib keeps the delivery count,
//! baseline and acknowledgement private to `Credit`. A wait site can reach
//! the ring only through `next` (credited) or `drain_port_change` (port
//! events only). No address of the ring or segment table leaves this
//! module: page clearing and the DMA-ownership check happen here, and the
//! event-ring registers (ERSTSZ, ERSTBA, ERDP) are named only here and
//! refused by `Controller::read32`/`write32`, so only this module's
//! `ring_write32` reaches them. A bypass through those paths does not
//! compile (naming) or panics (a literal register offset). The limit is
//! raw `unsafe` MMIO from the register base, which privacy cannot stop.
use super::*;
use absd_kernel::xhci_ring::Consumer;

/// Interrupter 0 event-ring registers, relative to `interrupter0`.
const IR_ERSTSZ: u64 = 0x08;
const IR_ERSTBA: u64 = 0x10;
const IR_ERDP: u64 = 0x18;

pub(super) const DMA_PAGES: usize = 2;
/// BSP-only, IF clear, like every xHCI driver path.
static mut CREDIT: Option<xhci_irq::Credit> = None;

fn credit() -> &'static mut xhci_irq::Credit {
    let slot = unsafe { &mut *core::ptr::addr_of_mut!(CREDIT) };
    slot.get_or_insert_with(|| {
        xhci_interrupt::STATE
            .claim_credit()
            .expect("xHCI interrupt credit claimed outside the event ring")
    })
}

pub(super) struct EventRing {
    consumer: Consumer,
    seen: u64,
    trace: bool,
}

impl EventRing {
    pub(super) const fn new() -> Self {
        Self {
            consumer: Consumer::new(EVENT_RING_TRBS),
            seen: 0,
            trace: false,
        }
    }

    pub(super) fn set_trace(&mut self, enabled: bool) {
        self.trace = enabled;
    }

    /// A fresh ring after reset: dequeue 0, cycle 1. Interrupt credit is
    /// per route generation and restarts when the route is re-armed.
    pub(super) fn reset(&mut self) {
        self.consumer = Consumer::new(EVENT_RING_TRBS);
    }

    pub(super) fn wraps(&self) -> u64 {
        self.consumer.wraps()
    }

    /// Events consumed, credited or not.
    pub(super) fn seen(&self) -> u64 {
        self.seen
    }
}

/// One of this module's DMA pages, by opaque handle: callers can clear it
/// or check its ownership, never obtain its address.
#[derive(Clone, Copy)]
pub(super) struct RingPage(bool);

pub(super) const RING: RingPage = RingPage(false);
pub(super) const SEGMENT_TABLE: RingPage = RingPage(true);

#[derive(Clone, Copy)]
pub(super) struct SetPage {
    page: RingPage,
    set: DmaSet,
}

impl RingPage {
    pub(super) fn in_set(self, set: DmaSet) -> SetPage {
        SetPage { page: self, set }
    }
}

impl SetPage {
    fn pointer(self) -> *mut Page {
        let index = DRIVER_PAGES + usize::from(self.page.0);
        (self.set.base + index as u64 * scratch::PAGE_BYTES) as *mut Page
    }

    pub(super) fn clear(self) {
        zero(self.pointer());
    }

    /// The page's physical address, for the IOMMU grant only
    /// (src/xhci_grant.rs): the domain must map exactly this page.
    pub(super) fn grant_address(self) -> u64 {
        page(self.pointer())
    }

    pub(super) fn check(
        self,
        index: u32,
        owned: (u64, u64),
        addresses_64: bool,
    ) -> Result<(), scratch::AddressError> {
        scratch::check_page(index, page(self.pointer()), 4096, 4096, owned, addresses_64)
    }
}

/// Whether `offset` is one of interrupter 0's event-ring registers, which
/// only this module may read or write.
/// `rules::layout` and the capability walk refuse any controller whose
/// other registers alias this range, so this guard is defence in depth.
pub(super) fn ring_register(c: &Controller, offset: u64) -> bool {
    let (start, end) = c.layout.event_ring_registers();
    debug_assert_eq!(
        (start, end),
        (c.interrupter0(IR_ERSTSZ), c.interrupter0(IR_ERDP) + 8)
    );
    (start..end).contains(&offset)
}

impl Controller {
    /// The event-ring registers' only writer (`write32` refuses them).
    fn ring_write32(&self, offset: u64, value: u32) {
        assert!(ring_register(self, offset));
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.layout.bar_bytes);
        if crate::xhci::probe_fenced_at(self.bank) || self.model_write(offset, value) {
            return;
        }
        self.changing("mmio write", offset);
        crate::device_mmio::write32(self.function, self.registers + offset, value);
    }

    fn ring_write64(&self, offset: u64, value: u64) {
        self.ring_write32(offset, value as u32);
        self.ring_write32(offset + 4, (value >> 32) as u32);
    }
}

/// ERST entry 0 = {ring base, EVENT_RING_TRBS}: one segment. Event rings
/// have no link TRB; the controller wraps at the segment size. Written and
/// fenced where the caller's start sequence requires the table in memory.
pub(super) fn write_segment_table(c: &Controller) {
    let events = page(RING.in_set(c.set()).pointer());
    let erst = SEGMENT_TABLE.in_set(c.set()).pointer();
    unsafe {
        core::ptr::write_volatile(word(erst, 0), events as u32);
        core::ptr::write_volatile(word(erst, 4), (events >> 32) as u32);
        core::ptr::write_volatile(word(erst, 8), EVENT_RING_TRBS as u32);
    }
    fence(Ordering::SeqCst);
}

/// After `write_segment_table`, IMAN and IMOD: ERSTSZ=1, ERDP = ring base
/// (dequeue 0), then ERSTBA, which the xHCI spec requires last.
pub(super) fn program_registers(c: &Controller) {
    c.ring_write32(c.interrupter0(IR_ERSTSZ), 1);
    c.ring_write64(
        c.interrupter0(IR_ERDP),
        page(RING.in_set(c.set()).pointer()),
    );
    c.ring_write64(
        c.interrupter0(IR_ERSTBA),
        page(SEGMENT_TABLE.in_set(c.set()).pointer()),
    );
}

/// Whether the controller has written the TRB at the dequeue position.
/// Observation only; it consumes nothing.
pub(super) fn available(c: &Controller) -> bool {
    let ring = RING.in_set(c.set()).pointer();
    c.events.consumer.owned(unsafe {
        core::ptr::read_volatile(word(
            ring,
            c.events.consumer.dequeue() as u64 * rules::TRB_BYTES + 12,
        ))
    })
}

fn trace_event(trb: [u32; 4]) {
    let pointer = u64::from(trb[0]) | (u64::from(trb[1]) << 32);
    let _ = writeln!(
        serial::Serial,
        "XHCI EVENT type={} slot={} dci={} trb={pointer:#x} code={}",
        rules::trb_type(trb[3]),
        trb[3] >> 24,
        (trb[3] >> 16) & 0x1f,
        (trb[2] >> 24) as u8,
    );
}

/// Consumes and decodes the event at the dequeue position, if the
/// controller has written one, and re-arms the interrupter. A TRB that is
/// not an event fails the controller. Private: every consumer goes
/// through `next` or `drain_port_change`.
fn take(c: &mut Controller, admitted: bool, stopped: bool) -> Result<Option<Event>, XhciError> {
    let ring = RING.in_set(c.set()).pointer();
    let base = c.events.consumer.dequeue() as u64 * rules::TRB_BYTES;
    let control = unsafe { core::ptr::read_volatile(word(ring, base + 12)) };
    if !c.events.consumer.owned(control) {
        return Ok(None);
    }
    // The cycle bit is read first; the rest is read after it.
    fence(Ordering::SeqCst);
    let mut trb = [0u32; 4];
    for (at, value) in trb.iter_mut().take(3).enumerate() {
        *value = unsafe { core::ptr::read_volatile(word(ring, base + 4 * at as u64)) };
    }
    trb[3] = control;
    #[cfg(feature = "test-init")]
    if let Some(substitute) = c.substitute.take() {
        trb = [
            substitute[0],
            substitute[1],
            substitute[2],
            with_cycle(substitute[3], control & rules::TRB_CYCLE != 0),
        ];
    }
    // Single-segment ring (ERSTSZ=1, no link TRB): advancing past the
    // last entry returns to entry 0 and toggles the consumer cycle.
    c.events.consumer.advance();
    let next = page(ring) + c.events.consumer.dequeue() as u64 * rules::TRB_BYTES;
    if stopped {
        // The halted, DMA-fenced controller will not use ERDP again.
        // Keep the disabled interrupter and the retired route untouched.
    } else if let Some(iman) = c.interrupt.as_ref().map(|route| route.interrupter_rearm()) {
        c.write32(c.operational(OP_USBSTS), USBSTS_EINT);
        // IP is cleared explicitly here whichever transport is in use. A
        // controller clears IP itself when it sends an MSI or MSI-X message
        // (xHCI 1.2 §4.17.5, §5.5.2.1), so this RW1C write is redundant for
        // both and required for neither; it is harmless and keeps the
        // sequence IP, then ERDP with EHB (§4.17.5, §5.5.2.3.3) uniform.
        c.write32(c.interrupter0(IR_IMAN), iman);
        let erdp = c.interrupter0(IR_ERDP);
        // Credit::rearm snapshots the delivery count before this write.
        credit().rearm(&xhci_interrupt::STATE, admitted, || {
            c.ring_write64(erdp, next | ERDP_EHB)
        });
    } else {
        c.ring_write64(c.interrupter0(IR_ERDP), next | ERDP_EHB);
    }
    c.events.seen += 1;
    if c.events.trace {
        trace_event(trb);
    }
    let event = match rules::decode(trb) {
        Ok(event) => event,
        Err(malformed) => return c.fail(XhciError::Malformed(malformed)),
    };
    if let Event::Transfer { slot, endpoint, .. } = event
        && !c.transfer_routed(slot, endpoint, stopped)
    {
        c.quarantine_slots();
        return Err(XhciError::TransferRoute(event));
    }
    Ok(Some(event))
}

/// The only interrupt-credited path to the event ring: the initialization
/// wait, the runtime report pump and the recovery poll all consume through
/// it. A controller without an interrupt route (polled bring-up) consumes
/// directly.
pub(super) fn next(c: &mut Controller) -> Result<Next, XhciError> {
    if c.interrupt.is_none() {
        return Ok(take(c, false, false)?.map_or(Next::Empty, Next::Event));
    }
    let streak = credit().streak();
    let gate = credit().gate(
        &xhci_interrupt::STATE,
        || available(c),
        ticks(),
        IRQ_WAIT_TICKS,
    );
    match gate.map_err(XhciError::Interrupt)? {
        xhci_irq::Gate::Empty => Ok(Next::Empty),
        xhci_irq::Gate::Wait => Ok(Next::Uncredited),
        xhci_irq::Gate::Consume => {
            if credit().streak() > streak {
                serial::write("XHCI EVENT UNCREDITED final-rescan streak=");
                serial::decimal(u64::from(credit().streak()));
                serial::write(" generation=");
                serial::decimal(xhci_interrupt::STATE.snapshot().generation);
                serial::write("\n");
            }
            Ok(take(c, true, false)?.map_or(Next::Empty, Next::Event))
        }
    }
}

/// Uncredited consumption of a port status change, only where nothing is
/// outstanding (pre-transfer drain, recovery port watch). Any other event
/// fails here instead of being consumed without credit.
pub(super) fn drain_port_change(c: &mut Controller) -> Result<Option<u8>, XhciError> {
    match take(c, false, false)? {
        None => Ok(None),
        Some(Event::PortStatusChange { port }) => Ok(Some(port)),
        Some(event) => c.fail(XhciError::Unexpected(event)),
    }
}

/// One shot after halt and bus-master withdrawal. There is no next pump
/// before controller selection. Validate at most one entire retired ring.
pub(super) fn drain_handoff(c: &mut Controller) -> Result<bool, XhciError> {
    drain_stopped(c, EVENT_RING_TRBS)
}

/// Discard completions from every stopped endpoint within the shared
/// per-pump budget. A completion for an unknown slot or DCI still faults.
pub(super) fn drain_stopped(c: &mut Controller, budget: usize) -> Result<bool, XhciError> {
    for _ in 0..budget {
        match take(c, false, true)? {
            None => return Ok(true),
            Some(Event::PortStatusChange { port }) if (1..=c.layout.max_ports).contains(&port) => {}
            Some(Event::Transfer {
                slot,
                endpoint,
                event_data: false,
                ..
            }) if c.slots.stopped_endpoint(slot, endpoint) => {}
            // An in-flight command can finish as the controller stops.
            // Discard the event from this retired ring without crediting a command.
            Some(Event::CommandCompletion { command, slot, .. })
                if slot <= c.slots.limit()
                    && command
                        .checked_sub(page(c.dma_page(DmaPage::CommandRing)))
                        .is_some_and(|offset| {
                            offset.is_multiple_of(rules::TRB_BYTES)
                                && offset < c.command.link_index() as u64 * rules::TRB_BYTES
                        }) => {}
            Some(event) => return c.fail(XhciError::Unexpected(event)),
        }
    }
    Ok(!available(c))
}

/// Refuses to declare a device ready on a route no credited interrupt has
/// proven in this generation. A polled controller has no route.
pub(super) fn route_proven(c: &Controller) -> Result<(), XhciError> {
    if c.interrupt.is_none() {
        return Ok(());
    }
    credit()
        .require_proven(&xhci_interrupt::STATE)
        .map_err(XhciError::Interrupt)
}
