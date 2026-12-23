//! Deferred, single-generation reconstruction after a verified clean retirement.
use super::*;
#[path = "xhci_discovery.rs"]
mod discovery;
use discovery::{Scan, Stage};

pub(super) fn power_refused(port: u8) {
    let _ = writeln!(
        serial::Serial,
        "USB KEYBOARD PORT POWER REFUSED port={port} attempts={} window_ms={} until=decay",
        rules::PortPowerRetry::MAX_FAILURES,
        rules::PortPowerRetry::DECAY_TICKS
    );
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Reset,
    ResetWait,
    Clear(usize),
    Scratch(u32),
    Program,
    Power(u8),
    PowerWait,
    Route,
    RunWait,
    Scan(u8),
    PortPowerWait(u8),
    PortWait,
    Enabled,
    Addressed,
    Prefix,
    Evaluated,
    Device,
    Header,
    Configuration,
    Local(Stage),
    Configured,
    SetConfiguration,
    SetProtocol,
    GetProtocol,
    SetIdle,
    StoppedEndpoint,
    Disabled,
    Watch(u8),
    WatchPowerWait(u8),
}

struct Pending {
    wait: Wait,
    kind: u32,
    length: u16,
    short: Option<u32>,
    tick: u64,
    tsc: u64,
}

pub(super) struct Recovery {
    step: Step,
    scan: Scan,
    pending: Option<Pending>,
    retirement: Option<slots::Retirement>,
    retired: xhci_irq::Snapshot,
    port: u8,
    speed: u8,
    length: u16,
    packet: u16,
    ports: [u16; 256],
    cursor: u8,
    deferred: [bool; 256],
    page_bytes: u64,
    fixture_reported: bool,
    enumeration_hold: Option<u64>,
    power_retry: Option<u8>,
}

/// The clean predecessor remains fenced throughout the delay. The BSP
/// holds exclusive access and may be on its 16 KiB exit stack.
pub(super) fn poll_successor(runtime: &mut Runtime, now: u64) {
    assert_eq!(runtime.phase, Phase::Clean);
    assert!(runtime.recover && !runtime.shutdown && runtime.cleanable);
    let clock = runtime.successors.observe(now);
    if runtime.successors.full() {
        let _ = writeln!(
            serial::Serial,
            "USB KEYBOARD RECOVERY REFUSED budget={} statics=reserved",
            XHCI.limit
        );
        runtime.recover = false;
        return;
    }
    let delay = backoff(runtime.successors.used() as u32 + 1);
    let Some(due) = runtime.successor_due.or_else(|| clock.checked_add(delay)) else {
        serial::write("USB KEYBOARD RECOVERY REFUSED clock_range statics=reserved\n");
        runtime.recover = false;
        return;
    };
    runtime.successor_due = Some(due);
    if now < due {
        return;
    }
    if runtime.controller.round == u32::MAX {
        serial::write("USB KEYBOARD RECOVERY REFUSED round_range statics=reserved\n");
        runtime.recover = false;
        return;
    }
    if !runtime.controller.dma_granted && DMA_BUDGET.remaining() == 0 {
        serial::write(
            "USB KEYBOARD RECOVERY REFUSED reason=dma-retained-budget-exhausted remaining=0 statics=retained\n",
        );
        runtime.recover = false;
        serial::hardware_notice(format_args!(
            "USB restart unavailable. Old buffers must stay reserved and no fresh memory remains. Use another input device or cold boot.\n"
        ));
        runtime.successor_due = None;
        return;
    }
    runtime.successors.charge(now);
    runtime.successor_due = None;
    start_successor(runtime);
}

fn start_successor(runtime: &mut Runtime) {
    let retired = runtime.quiet.unwrap().1;
    let previous = runtime.generation;
    runtime.controller.round += 1;
    runtime.controller.failed = false;
    runtime.controller.armed_this_round = false;
    runtime.watch_power.advance(ticks());
    if let Some(port) = runtime.watch_power.successor() {
        power_refused(port);
    }
    if let Some(inputs) = &mut runtime.local {
        inputs.reset();
    }
    runtime.keyboard = None;
    runtime.port = 0;
    runtime.slot = None;
    runtime.mouse = None;
    runtime.audio = None;
    runtime.slot_command = None;
    runtime.ring = Producer::new(TRANSFER_RING_TRBS);
    runtime.outstanding = None;
    runtime.reports = Reports::new();
    runtime.pointer_reports = UsbReports::new();
    runtime.pointer_generation = 0;
    runtime.phase = Phase::Recovering;
    runtime.phase_tick = ticks();
    runtime.phase_tsc = unsafe { core::arch::x86_64::_rdtsc() };
    runtime.generation = previous.checked_add(1).expect("bounded generations");
    runtime.quiet = None;
    runtime.accepted_reports = 0;
    runtime.max_events = 0;
    runtime.test_race = false;
    runtime.race_deadline = None;
    runtime.race_done = false;
    runtime.last_report_tick = ticks();
    runtime.idle_reported = false;
    // A recovery is not a shutdown: the successor asks XhciShutdown
    // afresh if it is later shut down.
    runtime.shutdown_permit = absd_kernel::xhci_contain::Shutdown::new();
    runtime.recovery = Some(Recovery::new(Step::Reset, retired));

    let _ = writeln!(
        serial::Serial,
        "USB KEYBOARD SUCCESSOR retired={previous} generation={} attempt={}",
        runtime.generation,
        runtime.controller.round - 1
    );
    runtime.set_phase(Phase::Recovering);
}

/// Boot has exclusive access before the BKL. Drive exactly the same
/// nonblocking state machine used by the tick pump after a verified stop.
#[inline(never)]
pub(super) fn discover(r: &mut Runtime) -> Result<(), XhciError> {
    let mut scan = Recovery::new(Step::Scan(1), xhci_interrupt::STATE.snapshot());
    r.phase = Phase::Recovering;
    while r.phase == Phase::Recovering {
        scan.progress(r)?;
        if r.phase == Phase::Recovering {
            wait_tick()?;
        }
    }
    r.recovery = Some(scan);
    Ok(())
}

impl Recovery {
    fn new(step: Step, retired: xhci_irq::Snapshot) -> Self {
        Self {
            step,
            scan: Scan::default(),
            pending: None,
            retirement: None,
            retired,
            port: 0,
            speed: 0,
            length: 0,
            packet: 0,
            ports: [0; 256],
            cursor: 1,
            deferred: [false; 256],
            page_bytes: 0,
            fixture_reported: false,
            enumeration_hold: None,
            power_retry: None,
        }
    }

    /// The selected enumeration candidate, including before r.port is bound.
    /// Scan/power/watch phases have no current candidate or slot to charge.
    pub(super) fn current_port(&self) -> u8 {
        match self.step {
            Step::PortWait
            | Step::Enabled
            | Step::Addressed
            | Step::Prefix
            | Step::Evaluated
            | Step::Device
            | Step::Header
            | Step::Local(_)
            | Step::Configuration
            | Step::Configured
            | Step::SetConfiguration
            | Step::SetProtocol
            | Step::GetProtocol
            | Step::SetIdle
            | Step::StoppedEndpoint
            | Step::Disabled => self.port,
            Step::Reset
            | Step::ResetWait
            | Step::Clear(_)
            | Step::Scratch(_)
            | Step::Program
            | Step::Power(_)
            | Step::PowerWait
            | Step::Route
            | Step::RunWait
            | Step::Scan(_)
            | Step::PortPowerWait(_)
            | Step::Watch(_)
            | Step::WatchPowerWait(_) => 0,
        }
    }

    fn watching(&mut self, r: &mut Runtime) {
        if let Some(port) = r.watch_power.unbound() {
            power_refused(port);
        }
        if r.phase != Phase::Watching {
            r.set_phase(Phase::Watching);
        }
        self.advance(r, Step::Watch(1));
    }

    pub(super) fn report_stop(&self, generation: u64) {
        let _ = writeln!(
            serial::Serial,
            "USB KEYBOARD RECOVERY STOP generation={generation} interrupted={:?}",
            self.step
        );
    }

    /// Also checked by the pump when its per-tick work is throttled.
    pub(super) fn clock_stalled(&self, phase_tsc: u64) -> bool {
        if matches!(self.step, Step::Watch(_)) {
            return false;
        }
        let start = self.pending.as_ref().map_or(phase_tsc, |p| p.tsc);
        unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) > STOP_TSC
    }

    fn advance(&mut self, r: &mut Runtime, step: Step) {
        self.step = step;
        r.phase_tick = ticks();
        r.phase_tsc = unsafe { core::arch::x86_64::_rdtsc() };
        if r.observe && r.local.is_none() {
            let _ = writeln!(
                serial::Serial,
                "USB KEYBOARD RECOVERY generation={} step={step:?}",
                r.generation
            );
        }
    }

    fn command(&mut self, r: &mut Runtime, trb: [u32; 4], next: Step) -> Result<(), XhciError> {
        assert!(self.pending.is_none());
        let c = &mut r.controller;
        c.ownership_holds()?;
        let ring = c.dma_page(DmaPage::CommandRing);
        let claim = c.command.claim();
        write_trb(
            ring,
            claim.index,
            [trb[0], trb[1], trb[2], with_cycle(trb[3], claim.cycle)],
        );
        if let Some(cycle) = claim.link {
            write_trb(ring, c.command.link_index(), link_trb(ring, cycle));
        }
        let pointer = page(ring) + claim.index as u64 * rules::TRB_BYTES;
        self.pending = Some(Pending {
            wait: Wait::Command { trb: pointer },
            kind: rules::trb_type(trb[3]),
            length: 0,
            short: None,
            tick: ticks(),
            tsc: unsafe { core::arch::x86_64::_rdtsc() },
        });
        c.ownership_holds()?;
        c.doorbell(0, 0);
        self.advance(r, next);
        Ok(())
    }

    fn control(
        &mut self,
        r: &mut Runtime,
        setup: u64,
        length: u16,
        next: Step,
    ) -> Result<(), XhciError> {
        assert!(self.pending.is_none());
        let handle = r.slot_handle()?;
        let c = &mut r.controller;
        self.pending = Some(Pending {
            wait: read_control(c, handle, setup, length)?,
            kind: 0,
            length,
            short: None,
            tick: ticks(),
            tsc: unsafe { core::arch::x86_64::_rdtsc() },
        });
        self.advance(r, next);
        Ok(())
    }

    fn poll(&mut self, r: &mut Runtime) -> Result<Option<u8>, XhciError> {
        let p = self.pending.as_mut().unwrap();
        let c = &mut r.controller;
        c.ownership_holds()?;
        xhci_interrupt::STATE
            .check()
            .map_err(XhciError::Interrupt)?;
        if xhci_interrupt::STATE.snapshot().generation != r.generation {
            return Err(XhciError::Interrupt(xhci_irq::Error::Drain));
        }
        // Credit is Controller::next_event's, shared with every consumer.
        let bounds = c.transfer_bounds(p.wait);
        let limit = if p.kind == 0 {
            TRANSFER_TICKS
        } else {
            COMMAND_TICKS
        };
        for _ in 0..PUMP_EVENTS {
            if ticks().wrapping_sub(p.tick) > limit
                || unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(p.tsc) > STOP_TSC
            {
                return Err(XhciError::Timeout("keyboard recovery transaction"));
            }
            c.ownership_holds()?;
            let Next::Event(event) = c.next_event()? else {
                return Ok(None);
            };
            if let Some(inputs) = &mut r.local {
                match event {
                    // PORTSC stays latched until its own scan. Do not
                    // acknowledge another port's disconnect in a setup wait.
                    Event::PortStatusChange { port }
                        if (1..=c.layout.max_ports).contains(&port) =>
                    {
                        continue;
                    }
                    Event::Transfer {
                        slot,
                        endpoint,
                        event_data: false,
                        ..
                    } if !matches!(p.wait,Wait::Transfer{slot:s,endpoint:d,..} if s==slot && d==endpoint) =>
                    {
                        // next_event already checked the live slot and DCI.
                        // Disable Slot orders all events on this route. Until
                        // then the departing device cannot publish anything.
                        if self.retirement.is_some() && r.slot.is_some_and(|h| h.id() == slot) {
                            continue;
                        }
                        let reports = inputs.event(c, r.observe, &mut r.reports, event)?;
                        r.accepted_reports = r.accepted_reports.saturating_add(reports);
                        continue;
                    }
                    _ => {}
                }
            }
            match rules::judge(event, p.wait, bounds) {
                Verdict::Complete {
                    code,
                    slot,
                    residual,
                } => {
                    if matches!(p.wait, Wait::Command { .. })
                        && !matches!(self.step, Step::Enabled)
                        && r.slot.is_none_or(|handle| slot != handle.id())
                    {
                        return Err(XhciError::SlotId(slot));
                    }
                    // An endpoint can halt between submission and Stop.
                    // Check the matching output context before treating a
                    // Context State Error as a stopped endpoint. Disable
                    // Slot is still required before reusing any storage.
                    let mut halted = false;
                    if code == rules::COMPLETION_CONTEXT_STATE_ERROR
                        && p.kind == rules::TRB_STOP_ENDPOINT
                        && r.local.is_some()
                        && let Some(slots::Command::Stop(dci)) = self
                            .retirement
                            .as_ref()
                            .and_then(slots::Retirement::command)
                    {
                        let output = c.slot_pages(r.slot.ok_or(XhciError::SlotId(slot))?)?.output;
                        fence(Ordering::SeqCst);
                        // SAFETY: the checked live slot owns this output page
                        // and the DCI came from its enabled endpoint mask.
                        let state =
                            unsafe { core::ptr::read_volatile(c.context(output, dci.into(), 0)) }
                                & 7;
                        halted = matches!(state, 2 | 3);
                    }
                    if code != rules::COMPLETION_SUCCESS && !halted {
                        return Err(if p.kind != 0 {
                            XhciError::Command { kind: p.kind, code }
                        } else {
                            XhciError::Transfer { code }
                        });
                    }
                    let residual = p.short.unwrap_or(residual);
                    if residual != 0 {
                        return Err(XhciError::Short {
                            expected: p.length,
                            got: u32::from(p.length).saturating_sub(residual),
                        });
                    }
                    self.pending = None;
                    return Ok(Some(slot));
                }
                Verdict::PortChange { port } if port != 0 && port <= c.layout.max_ports => {
                    let value = c.read32(c.portsc(port));
                    let previous = self.ports[usize::from(port)];
                    let current_changed = port == self.port
                        && rules::port_observation_changed(
                            previous,
                            value,
                            c.layout.port_power_control,
                        );
                    let earlier_changed = port < self.port
                        && !r.watch_power.blocked(port)
                        && rules::port_watch_changed(previous, value, c.layout.port_power_control);
                    if current_changed || earlier_changed {
                        let restored = port < self.port
                            && rules::port_watch_restored(
                                previous,
                                value,
                                c.layout.port_power_control,
                            );
                        if !restored || r.watch_power.reconstruct(port) {
                            let _ = writeln!(
                                serial::Serial,
                                "USB KEYBOARD ENUMERATION CHANGE port={port} scanned_through={}",
                                self.port
                            );
                            if port == self.port
                                && !rules::port_power_ready(value, c.layout.port_power_control)
                            {
                                r.fence_power(port, "scan port changed");
                            } else {
                                r.fence_input("scan port changed");
                            }
                            return Ok(None);
                        }
                    }
                    c.write32(
                        c.portsc(port),
                        rules::portsc_neutral(value) | (value & rules::PORTSC_CHANGES),
                    );
                    self.ports[usize::from(port)] =
                        rules::port_observation(value, c.layout.port_power_control);
                }
                Verdict::Short { residual } => p.short = Some(residual),
                _ => return Err(XhciError::Unexpected(event)),
            }
        }
        Ok(None)
    }

    fn bytes(&self, r: &Runtime, length: usize) -> Result<[u8; hid::CONFIG_BYTES], XhciError> {
        assert!(length <= hid::CONFIG_BYTES);
        fence(Ordering::SeqCst);
        let data = page(r.controller.slot_pages(r.slot_handle()?)?.data) as *const u8;
        let mut bytes = [0; hid::CONFIG_BYTES];
        for (n, byte) in bytes[..length].iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile(data.add(n)) };
        }
        Ok(bytes)
    }

    fn context_command(&mut self, r: &mut Runtime, kind: u32, next: Step) -> Result<(), XhciError> {
        let input = page(r.controller.dma_page(DmaPage::InputContext));
        self.command(
            r,
            [
                input as u32,
                (input >> 32) as u32,
                0,
                rules::control(kind) | (u32::from(r.slot_handle()?.id()) << 24),
            ],
            next,
        )
    }

    fn device(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        self.control(r, rules::get_descriptor_setup(1, 0, 18), 18, Step::Device)
    }

    fn reset_failed(&self, r: &mut Runtime) {
        let c = &r.controller;
        let at = c.portsc(self.port);
        let v = c.read32(at);
        let kind = if v & (rules::PORTSC_CCS | rules::PORTSC_CSC) == rules::PORTSC_CCS {
            c.write32(at, rules::portsc_neutral(v) | rules::PORTSC_PED);
            "device reset failed"
        } else {
            "device removed during reset"
        };
        r.local
            .as_mut()
            .unwrap()
            .notice(self.port, 0, kind, "skipped");
    }

    fn disable(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        let handle = r.slot_handle()?;
        if r.local.is_some() {
            self.scan.failed = true;
            if self.scan.parent.is_some_and(|p| p.handle == handle) {
                self.scan.route = Default::default();
            }
            if self.scan.route.port == 0 {
                let c = &r.controller;
                let at = c.portsc(self.port);
                let v = c.read32(at);
                if v & (rules::PORTSC_CCS | rules::PORTSC_CSC) == rules::PORTSC_CCS {
                    // PED is RW1C. Retain port power and connection changes.
                    c.write32(at, rules::portsc_neutral(v) | rules::PORTSC_PED);
                }
                if r.local.as_ref().unwrap().slot_at(self.port, None).is_some() {
                    return self.detach(r, Step::Watch(self.cursor));
                }
            }
            self.scan.resume = Some(Step::Watch(self.cursor));
            return self.retire(r);
        }
        self.retirement = Some(r.controller.idle_ep0_retirement(handle)?);
        self.retirement_command(r, handle)
    }

    fn finish_binding(&self, r: &mut Runtime) -> Result<(), XhciError> {
        let handle = r.slot_handle()?;
        if !r.controller.slots.bind(
            handle,
            primary_class(r.input),
            Some(if r.input == Input::Keyboard {
                slots::Consumer::Keyboard
            } else {
                slots::Consumer::Pointer
            }),
        ) {
            return Err(XhciError::StaleSlot(handle.id()));
        }
        r.controller.route_proven()?;
        r.set_phase(Phase::Running);
        r.post()?;
        if r.phase == Phase::Running {
            if let Some(port) = r.watch_power.bound(r.port) {
                power_refused(port);
            }
            if r.observe {
                report_irq("running", xhci_interrupt::STATE.snapshot());
            }
            let source = if r.input == Input::Keyboard {
                "KEYBOARD"
            } else {
                POINTER_LIVE.store(true, Ordering::Relaxed);
                "POINTER"
            };
            let _ = writeln!(
                serial::Serial,
                "USB {source} REBOUND generation={} port={} slot={}",
                r.generation,
                r.port,
                handle.id()
            );
        }
        Ok(())
    }

    fn retirement_command(&mut self, r: &mut Runtime, handle: SlotHandle) -> Result<(), XhciError> {
        let command = self
            .retirement
            .as_ref()
            .and_then(slots::Retirement::command)
            .ok_or(XhciError::SlotRetirement(handle.id()))?;
        let step = match command {
            slots::Command::Stop(_) | slots::Command::Reset(_) => Step::StoppedEndpoint,
            slots::Command::Disable => Step::Disabled,
        };
        self.command(r, slot_command(handle, command), step)
    }

    pub(super) fn retiring(&self) -> bool {
        self.retirement.is_some() || matches!(self.step, Step::StoppedEndpoint | Step::Disabled)
    }

    pub(super) fn progress(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        r.controller.check_dma_custody()?;
        r.controller.ownership_holds()?;
        if r.recovery_test.active() == KeyboardRecoveryTest::EnumerationHold
            && matches!(self.step, Step::Disabled)
        {
            if !self.fixture_reported {
                self.fixture_reported = true;
                self.enumeration_hold = Some(ticks());
                let _ = writeln!(
                    serial::Serial,
                    "USB KEYBOARD RECOVERY FIXTURE enumeration-held port={} source=completion-defer",
                    self.port
                );
            }
            if let Some(start) = self.enumeration_hold {
                if ticks().wrapping_sub(start) < 200 {
                    return Ok(());
                }
                self.enumeration_hold = None;
                serial::write("USB KEYBOARD RECOVERY FIXTURE enumeration-released\n");
            }
        }
        if !matches!(self.step, Step::Reset | Step::ResetWait) {
            let status = r.controller.status();
            if status & (USBSTS_HOST_SYSTEM_ERROR | USBSTS_HOST_CONTROLLER_ERROR) != 0 {
                return Err(XhciError::ControllerError(status));
            }
        }
        if let Some(inputs) = &mut r.local
            && matches!(r.phase, Phase::Running | Phase::Watching)
        {
            let c = &mut r.controller;
            if c.halted() {
                return Err(XhciError::ControllerError(c.status()));
            }
            xhci_interrupt::STATE
                .check()
                .map_err(XhciError::Interrupt)?;
            if self.pending.is_none() {
                for _ in 0..PUMP_EVENTS {
                    let Next::Event(e) = c.next_event()? else {
                        break;
                    };
                    if let Event::PortStatusChange { port } = e
                        && (1..=c.layout.max_ports).contains(&port)
                    {
                        continue;
                    }
                    let reports = inputs.event(c, r.observe, &mut r.reports, e)?;
                    r.accepted_reports = r.accepted_reports.saturating_add(reports);
                }
            }
        }
        let done = if self.pending.is_some() {
            match self.poll(r) {
                Ok(Some(slot)) => Some(slot),
                Ok(None) => return Ok(()),
                Err(
                    e @ (XhciError::Short { .. }
                    | XhciError::Transfer { code: 3 | 4 | 6 }
                    | XhciError::Timeout(_)),
                ) if r.local.is_some() && self.pending.as_ref().is_some_and(|p| p.kind == 0) => {
                    return self.reject_control(r, e);
                }
                Err(XhciError::Command {
                    kind:
                        rules::TRB_ADDRESS_DEVICE
                        | rules::TRB_CONFIGURE_ENDPOINT
                        | rules::TRB_EVALUATE_CONTEXT,
                    code: 4 | 7 | 8 | 12 | 17 | 35,
                }) if r.local.is_some() => {
                    self.pending = None;
                    self.scan.kind = Some("device setup failed");
                    return self.disable(r);
                }
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        if done.is_none()
            && !matches!(
                self.step,
                Step::Reset
                    | Step::ResetWait
                    | Step::Clear(_)
                    | Step::Scratch(_)
                    | Step::Program
                    | Step::Power(_)
                    | Step::PowerWait
                    | Step::Route
                    | Step::Watch(_)
                    | Step::WatchPowerWait(_)
            )
            && (ticks().wrapping_sub(r.phase_tick)
                > if matches!(self.step, Step::Local(Stage::Settle)) {
                    1000
                } else if matches!(self.step, Step::PortWait) {
                    PORT_RESET_TICKS
                } else {
                    HALT_TICKS
                }
                || unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(r.phase_tsc) > STOP_TSC)
        {
            if r.local.is_some() && matches!(self.step, Step::PortWait) {
                self.reset_failed(r);
                return self.next_root(r);
            }
            return Err(XhciError::Timeout("keyboard recovery phase"));
        }
        match self.step {
            Step::Reset => {
                if r.controller.round == 2
                    && r.recovery_test.active() == KeyboardRecoveryTest::LateEntry
                {
                    serial::write(
                        "USB KEYBOARD RECOVERY FIXTURE late-entry source=software-entry\n",
                    );
                    #[cfg(feature = "fault-qualification")]
                    xhci_interrupt::inject_late_entry();
                }
                let c = &mut r.controller;
                if !c.halted()
                    || pci::bus_master(c.function)
                    || c.interrupt.as_ref().unwrap().pending()
                    || xhci_interrupt::STATE.snapshot() != self.retired
                {
                    return Err(XhciError::Keyboard(hid::Error::RetirementUncertain));
                }
                c.write32(c.operational(OP_USBCMD), USBCMD_RESET);
                self.advance(r, Step::ResetWait);
            }
            Step::ResetWait => {
                let substitute = r.controller.round == 2
                    && r.recovery_test.active() == KeyboardRecoveryTest::ResetTimeout;
                if substitute && !self.fixture_reported {
                    serial::write(
                        "USB KEYBOARD RECOVERY FIXTURE reset-pending source=observation-substitution\n",
                    );
                    self.fixture_reported = true;
                }
                let c = &mut r.controller;
                if c.read32(c.operational(OP_USBCMD)) & USBCMD_RESET != 0
                    || c.status() & USBSTS_NOT_READY != 0
                    || substitute
                {
                    if ticks().wrapping_sub(r.phase_tick) > READY_TICKS
                        || unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(r.phase_tsc)
                            > STOP_TSC
                    {
                        return Err(XhciError::Keyboard(hid::Error::ResetTimeout));
                    }
                    return Ok(());
                }
                if !c.halted()
                    || pci::bus_master(c.function)
                    || c.interrupt.as_ref().unwrap().pending()
                    || xhci_interrupt::STATE.snapshot() != self.retired
                {
                    return Err(XhciError::Keyboard(hid::Error::RetirementUncertain));
                }
                let page_size = c.read32(c.operational(OP_PAGESIZE));
                self.page_bytes =
                    scratch::page_bytes(page_size, c.scratchpads).map_err(|_| XhciError::Failed)?;
                if matches!(c.pool.state(), PoolState::Prepared { .. }) {
                    c.pool.abandon().map_err(|_| XhciError::Failed)?;
                }
                let memory = c.begin_dma_generation(true)?;
                if c.scratchpads != 0 {
                    c.pool
                        .prepare(c.scratchpads)
                        .map_err(|_| XhciError::Failed)?;
                }
                c.slots.reset_confirmed();
                let generation = r.generation;
                match memory {
                    GenerationMemory::Fresh { old, new } => {
                        let _ = writeln!(
                            serial::Serial,
                            "USB KEYBOARD DMA generation={generation} stop=device-reported old=retained old-set={old} pool=fresh set={new} remaining={} reset=1 halted=1 bme-readback=clear",
                            DMA_BUDGET.remaining()
                        );
                    }
                    GenerationMemory::Reclaimed { set } => {
                        let _ = writeln!(
                            serial::Serial,
                            "USB KEYBOARD RECLAIM generation={generation} stop=enforced r3=confirmed set={set} reset=1 halted=1 bme-readback=clear"
                        );
                    }
                    GenerationMemory::Initial => unreachable!("recovery requires a successor set"),
                }
                self.advance(r, Step::Clear(0));
            }
            Step::Clear(index) => {
                pages(r.controller.set())
                    .nth(index)
                    .expect("fixed DMA page")
                    .clear();
                if index + 1 < FIXED {
                    self.advance(r, Step::Clear(index + 1));
                } else {
                    self.advance(r, Step::Scratch(0));
                }
            }
            Step::Scratch(index) => {
                let c = &mut r.controller;
                if index < c.scratchpads {
                    let buffer = scratchpad(c.set(), index as usize);
                    scratch::check_page(
                        index,
                        page(buffer),
                        self.page_bytes,
                        self.page_bytes,
                        c.set().range(),
                        c.layout.addresses_64,
                    )
                    .map_err(|error| XhciError::Refused(Refusal::Address(error)))?;
                    zero(buffer);
                    unsafe {
                        core::ptr::write_volatile(
                            (page(c.dma_page(DmaPage::ScratchpadArray)) + 8 * u64::from(index))
                                as *mut u64,
                            page(buffer),
                        )
                    };
                    self.advance(r, Step::Scratch(index + 1));
                } else {
                    self.advance(r, Step::Program);
                }
            }
            Step::Program => {
                let c = &mut r.controller;
                // HCRST cleared old pointers and every successor page is now
                // initialized. Like the boot path, enable DMA before publishing
                // ERSTBA: a halted controller may fetch that table immediately.
                // The route remains disabled and Run clear until validation.
                if !c.halted() || xhci_interrupt::STATE.snapshot() != self.retired {
                    return Err(XhciError::Keyboard(hid::Error::RetirementUncertain));
                }
                c.command = Producer::new(COMMAND_RING_TRBS);
                c.events.reset();
                c.ep0 = [Producer::new(TRANSFER_RING_TRBS); SLOTS];
                let ring = c.dma_page(DmaPage::CommandRing);
                write_trb(ring, c.command.link_index(), link_trb(ring, false));
                let dcbaa = page(c.dma_page(DmaPage::Dcbaa));
                if c.scratchpads != 0 {
                    unsafe {
                        core::ptr::write_volatile(
                            dcbaa as *mut u64,
                            page(c.dma_page(DmaPage::ScratchpadArray)),
                        )
                    };
                }
                events::write_segment_table(c);
                if r.direct_console {
                    if pci::bus_master(c.function) || !crate::bind::trust_console(c.function) {
                        return Err(XhciError::Refused(Refusal::Contain("console-regrant")));
                    }
                    serial::write("USB KEYBOARD FRESH GRANT after verified stop\n");
                }
                let armed = c.bus_master_on();
                if r.direct_console {
                    crate::bind::revoke_console();
                }
                armed?;
                c.armed_this_round = true;
                if c.scratchpads != 0 {
                    c.pool.install().map_err(|_| XhciError::Failed)?;
                }
                c.program_slot_limit()?;
                c.write64(c.operational(OP_DCBAAP), dcbaa);
                c.write64(c.operational(OP_CRCR), page(ring) | 1);
                c.write32(c.interrupter0(IR_IMAN), 1);
                c.write32(c.interrupter0(IR_IMOD), 0);
                events::program_registers(c);
                self.advance(r, Step::Power(1));
            }
            Step::Power(port) => {
                let c = &mut r.controller;
                let value = c.read32(c.portsc(port));
                if r.watch_power
                    .initial_request(ticks(), port, value, c.layout.port_power_control)
                {
                    c.write32(
                        c.portsc(port),
                        rules::portsc_neutral(value) | rules::PORTSC_PP,
                    );
                }
                if port < c.layout.max_ports {
                    self.advance(r, Step::Power(port + 1));
                } else {
                    self.advance(r, Step::PowerWait);
                }
            }
            Step::PowerWait => {
                if r.expired() {
                    return Err(XhciError::Timeout("keyboard recovery power"));
                }
                if ticks().wrapping_sub(r.phase_tick) >= PORT_POWER_TICKS {
                    self.advance(r, Step::Route);
                }
            }
            Step::Route => {
                let c = &mut r.controller;
                if xhci_interrupt::STATE.snapshot() != self.retired {
                    return Err(XhciError::Keyboard(hid::Error::RetirementUncertain));
                }
                c.interrupt
                    .as_mut()
                    .unwrap()
                    .runtime_rearm(r.generation)
                    .map_err(XhciError::Interrupt)?;
                c.ownership_holds()?;
                c.interrupt
                    .as_mut()
                    .unwrap()
                    .enable(false)
                    .map_err(XhciError::Interrupt)?;
                c.ownership_holds()?;
                c.write32(c.operational(OP_USBSTS), USBSTS_EINT);
                c.write32(c.interrupter0(IR_IMAN), 3);
                if c.read32(c.interrupter0(IR_IMAN)) & 2 == 0 {
                    return Err(XhciError::Interrupt(xhci_irq::Error::Readback));
                }
                c.write32(c.operational(OP_USBCMD), USBCMD_RUN | USBCMD_INTE);
                self.advance(r, Step::RunWait);
            }
            Step::RunWait => {
                if !r.controller.halted() {
                    self.advance(r, Step::Scan(1));
                }
            }
            Step::Scan(port) => {
                self.port = port;
                self.scan.reset_for_root();
                let c = &mut r.controller;
                let value = c.read32(c.portsc(port));
                if !rules::port_power_ready(value, c.layout.port_power_control) {
                    r.watch_power.observe_unavailable(port);
                }
                // The condition may have cleared since Power. One fresh
                // attempt here covers that interval without a reset loop.
                if self.power_retry != Some(port)
                    && r.watch_power
                        .request(ticks(), port, value, c.layout.port_power_control)
                {
                    c.write32(
                        c.portsc(port),
                        rules::portsc_neutral(value) | rules::PORTSC_PP,
                    );
                    self.power_retry = Some(port);
                    self.advance(r, Step::PortPowerWait(port));
                    return Ok(());
                }
                self.ports[usize::from(port)] =
                    rules::port_observation(value, c.layout.port_power_control);
                let changes = value & rules::PORTSC_CHANGES;
                if changes != 0 {
                    c.write32(c.portsc(port), rules::portsc_neutral(value) | changes);
                }
                let connected = value & rules::PORTSC_CCS != 0;
                self.deferred[usize::from(port)] = false;
                if let Some(inputs) = &mut r.local
                    && connected
                {
                    let full = c.slots.available() == 0;
                    if full
                        || !matches!(
                            rules::port_speed(value),
                            rules::SPEED_LOW | rules::SPEED_FULL | rules::SPEED_HIGH
                        )
                    {
                        self.deferred[usize::from(port)] = full;
                        inputs.notice(
                            port,
                            0,
                            "device",
                            if full {
                                "skipped, no free slots"
                            } else {
                                "unsupported speed"
                            },
                        );
                        return self.next_root(r);
                    }
                }
                let refused = r.watch_power.blocked(port);
                let powered =
                    !refused && rules::port_power_ready(value, c.layout.port_power_control);
                if !powered {
                    if let Some(inputs) = &mut r.local
                        && connected
                    {
                        inputs.notice(port, 0, "device", "skipped, power unavailable");
                    }
                    let reason = if refused { "refused" } else { "port-power" };
                    let _ = writeln!(
                        serial::Serial,
                        "USB KEYBOARD UNSUPPORTED port={port} reason={reason} portsc={value:08x}"
                    );
                }
                self.speed = rules::port_speed(value);
                if powered
                    && connected
                    && matches!(
                        self.speed,
                        rules::SPEED_LOW | rules::SPEED_FULL | rules::SPEED_HIGH
                    )
                {
                    self.port = port;
                    if value & rules::PORTSC_PED == 0 {
                        c.write32(
                            c.portsc(port),
                            rules::portsc_neutral(value) | rules::PORTSC_PR,
                        );
                        self.advance(r, Step::PortWait);
                    } else {
                        self.command(
                            r,
                            [0, 0, 0, rules::control(rules::TRB_ENABLE_SLOT)],
                            Step::Enabled,
                        )?;
                    }
                } else {
                    self.next_root(r)?;
                }
            }
            Step::PortPowerWait(port) => {
                if r.expired() {
                    return Err(XhciError::Timeout("keyboard recovery port power"));
                }
                if ticks().wrapping_sub(r.phase_tick) >= PORT_POWER_TICKS {
                    self.advance(r, Step::Scan(port));
                }
            }
            Step::PortWait => {
                let c = &mut r.controller;
                let value = c.read32(c.portsc(self.port));
                if !rules::port_power_ready(value, c.layout.port_power_control) {
                    if r.local.is_some() {
                        self.reset_failed(r);
                        return self.next_root(r);
                    }
                    r.fence_power(self.port, "port power unavailable");
                    return Ok(());
                }
                if value & rules::PORTSC_PRC != 0 {
                    c.write32(
                        c.portsc(self.port),
                        rules::portsc_neutral(value) | rules::PORTSC_PRC,
                    );
                    if value & (rules::PORTSC_CCS | rules::PORTSC_PED)
                        != rules::PORTSC_CCS | rules::PORTSC_PED
                    {
                        if r.local.is_some() {
                            self.reset_failed(r);
                            return self.next_root(r);
                        }
                        return Err(XhciError::PortNotEnabled(value));
                    }
                    self.command(
                        r,
                        [0, 0, 0, rules::control(rules::TRB_ENABLE_SLOT)],
                        Step::Enabled,
                    )?;
                }
            }
            Step::Enabled => {
                let handle = r.controller.claim_slot(done.unwrap())?;
                r.slot = Some(handle);
                self.packet = rules::initial_max_packet(self.speed)
                    .ok_or(XhciError::UnsupportedSpeed(self.speed))?;
                let c = &mut r.controller;
                let input = c.dma_page(DmaPage::InputContext);
                let pages = c.slot_pages(handle)?;
                let output = pages.output;
                let ring = pages.ep0;
                zero(input);
                zero(output);
                zero(ring);
                let producer = &mut c.ep0[usize::from(handle.id() - 1)];
                *producer = Producer::new(TRANSFER_RING_TRBS);
                write_trb(ring, producer.link_index(), link_trb(ring, false));
                let dequeue = page(ring) | 1;
                unsafe {
                    core::ptr::write_volatile(c.context(input, 0, 1), 3);
                    for (n, v) in self
                        .scan
                        .route
                        .context(self.port, self.speed, 1)
                        .into_iter()
                        .enumerate()
                    {
                        core::ptr::write_volatile(c.context(input, 1, n as u64), v);
                    }
                    for (n, value) in [
                        0,
                        (u32::from(self.packet) << 16) | (4 << 3) | (3 << 1),
                        dequeue as u32,
                        (dequeue >> 32) as u32,
                        8,
                    ]
                    .iter()
                    .enumerate()
                    {
                        core::ptr::write_volatile(c.context(input, 2, n as u64), *value);
                    }
                    core::ptr::write_volatile(
                        (page(c.dma_page(DmaPage::Dcbaa)) + 8 * u64::from(handle.id())) as *mut u64,
                        page(output),
                    );
                }
                self.context_command(r, rules::TRB_ADDRESS_DEVICE, Step::Addressed)?;
            }
            Step::Addressed => {
                let handle = r.slot_handle()?;
                let c = &mut r.controller;
                let state = unsafe {
                    core::ptr::read_volatile(c.context(c.slot_pages(handle)?.output, 0, 3))
                };
                if state >> 27 != SLOT_STATE_ADDRESSED || state & 0xff == 0 {
                    return Err(XhciError::NotAddressed(state));
                }
                c.enable_endpoint(handle, EP0)?;
                self.control(r, rules::get_descriptor_setup(1, 0, 8), 8, Step::Prefix)?;
            }
            Step::Prefix => {
                let bytes = self.bytes(r, 8)?;
                let Ok(packet) = rules::max_packet0(&bytes[..8]) else {
                    return self.disable(r);
                };
                if packet != self.packet {
                    let c = &mut r.controller;
                    let input = c.dma_page(DmaPage::InputContext);
                    zero(input);
                    unsafe {
                        core::ptr::write_volatile(c.context(input, 0, 1), 2);
                        core::ptr::write_volatile(
                            c.context(input, 2, 1),
                            (u32::from(packet) << 16) | (4 << 3) | (3 << 1),
                        );
                    }
                    self.context_command(r, rules::TRB_EVALUATE_CONTEXT, Step::Evaluated)?;
                } else {
                    self.device(r)?;
                }
            }
            Step::Evaluated => self.device(r)?,
            Step::Device => {
                match rules::device_descriptor(&self.bytes(r, 18)?[..18]) {
                    Ok(descriptor) if r.local.is_some() && descriptor.class == 9 => {
                        return self.begin_hub(r);
                    }
                    Ok(descriptor) if r.input.accepts_device(descriptor) => {}
                    _ => return self.disable(r),
                }
                self.control(r, rules::get_descriptor_setup(2, 0, 9), 9, Step::Header)?;
            }
            Step::Header => {
                let bytes = self.bytes(r, 9)?;
                self.length = u16::from_le_bytes([bytes[2], bytes[3]]);
                if !(9..=hid::CONFIG_BYTES as u16).contains(&self.length) {
                    self.disable(r)?;
                } else {
                    self.control(
                        r,
                        rules::get_descriptor_setup(2, 0, self.length),
                        self.length,
                        Step::Configuration,
                    )?;
                }
            }
            Step::Local(stage) => self.local_step(r, stage)?,
            Step::Configuration => {
                if r.local.is_some() {
                    return self.begin_interfaces(r);
                }
                let bytes = self.bytes(r, usize::from(self.length))?;
                let Ok(Some(keyboard)) =
                    hid::select_input(&bytes[..usize::from(self.length)], self.speed, r.input)
                else {
                    return self.disable(r);
                };
                r.keyboard = Some(keyboard);
                r.port = self.port;
                let c = &mut r.controller;
                let input = c.dma_page(DmaPage::InputContext);
                let pages = c.slot_pages(r.slot.expect("addressed slot"))?;
                let ring = pages.endpoint_ring;
                zero(input);
                zero(ring);
                zero(pages.endpoint_buffer);
                write_trb(ring, TRANSFER_RING_TRBS - 1, link_trb(ring, false));
                let dci = keyboard.endpoint.dci();
                unsafe {
                    core::ptr::write_volatile(c.context(input, 0, 1), 1 | (1 << dci));
                    core::ptr::write_volatile(
                        c.context(input, 1, 0),
                        (u32::from(dci) << 27) | (u32::from(self.speed) << 20),
                    );
                    core::ptr::write_volatile(c.context(input, 1, 1), u32::from(self.port) << 16);
                    for (n, value) in keyboard
                        .endpoint
                        .context_for(page(ring), r.input.transfer_bytes(keyboard.endpoint))
                        .iter()
                        .enumerate()
                    {
                        core::ptr::write_volatile(
                            c.context(input, u64::from(dci) + 1, n as u64),
                            *value,
                        );
                    }
                }
                self.context_command(r, rules::TRB_CONFIGURE_ENDPOINT, Step::Configured)?;
            }
            Step::Configured => {
                let handle = r.slot_handle()?;
                r.controller
                    .enable_endpoint(handle, r.keyboard.unwrap().endpoint.dci())?;
                self.control(
                    r,
                    hid::setup(0, 9, u16::from(r.keyboard.unwrap().configuration), 0, 0),
                    0,
                    Step::SetConfiguration,
                )?;
            }
            Step::SetConfiguration => {
                if r.input == Input::QemuTablet {
                    self.finish_binding(r)?;
                } else {
                    self.control(
                        r,
                        hid::setup(0x21, 0x0b, 0, u16::from(r.keyboard.unwrap().interface), 0),
                        0,
                        Step::SetProtocol,
                    )?;
                }
            }
            Step::SetProtocol => self.control(
                r,
                hid::setup(0xa1, 3, 0, u16::from(r.keyboard.unwrap().interface), 1),
                1,
                Step::GetProtocol,
            )?,
            Step::GetProtocol => {
                if self.bytes(r, 1)?[0] != 0 {
                    return Err(XhciError::Keyboard(hid::Error::Hid));
                }
                self.control(
                    r,
                    hid::setup(0x21, 0x0a, 0, u16::from(r.keyboard.unwrap().interface), 0),
                    0,
                    Step::SetIdle,
                )?;
            }
            Step::SetIdle => self.finish_binding(r)?,
            Step::StoppedEndpoint => {
                let handle = r.slot_handle()?;
                self.retirement.as_mut().expect("retirement").confirm();
                self.retirement_command(r, handle)?;
            }
            Step::Disabled => {
                let handle = r.slot_handle()?;
                let mut retirement = self.retirement.take().expect("retirement");
                retirement.confirm();
                r.controller.finish_retirement(handle, &retirement)?;
                if let Some(inputs) = &mut r.local {
                    inputs.discard(handle);
                    if self.scan.parent.is_some_and(|p| p.handle == handle) {
                        self.scan.parent = None;
                    }
                    r.slot = self.scan.parent.map(|p| p.handle);
                    if let Some(step) = self.scan.resume.take() {
                        return self.detach(r, step);
                    }
                }
                let _ = writeln!(
                    serial::Serial,
                    "USB KEYBOARD UNSUPPORTED port={}",
                    self.port
                );
                r.slot = None;
                self.next_device(r)?;
            }
            Step::Watch(port) => {
                if r.local.is_some() {
                    return self.watch_local(r, port);
                }
                let c = &mut r.controller;
                xhci_interrupt::STATE
                    .check()
                    .map_err(XhciError::Interrupt)?;
                if c.status()
                    & (USBSTS_HOST_SYSTEM_ERROR | USBSTS_HOST_CONTROLLER_ERROR | USBSTS_HALTED)
                    != 0
                {
                    return Err(XhciError::Failed);
                }
                let value = c.read32(c.portsc(port));
                if !rules::port_power_ready(value, c.layout.port_power_control) {
                    r.watch_power.observe_unavailable(port);
                }
                if !r.watch_power.blocked(port)
                    && rules::port_watch_changed(
                        self.ports[usize::from(port)],
                        value,
                        c.layout.port_power_control,
                    )
                {
                    let restored = rules::port_watch_restored(
                        self.ports[usize::from(port)],
                        value,
                        c.layout.port_power_control,
                    );
                    if !restored || r.watch_power.reconstruct(port) {
                        r.fence_input("port changed");
                        return Ok(());
                    }
                }
                self.ports[usize::from(port)] =
                    rules::port_observation(value, c.layout.port_power_control);
                let changes = value & rules::PORTSC_CHANGES;
                if r.watch_power
                    .request(ticks(), port, value, c.layout.port_power_control)
                {
                    c.write32(
                        c.portsc(port),
                        rules::portsc_neutral(value) | changes | rules::PORTSC_PP,
                    );
                    self.advance(r, Step::WatchPowerWait(port));
                    return Ok(());
                }
                if changes != 0 {
                    c.write32(c.portsc(port), rules::portsc_neutral(value) | changes);
                }
                // Acknowledge at most eight accumulated port changes per pass.
                for _ in 0..PUMP_EVENTS {
                    let Some(port) = events::drain_port_change(c)? else {
                        break;
                    };
                    {
                        if port == 0 || port > c.layout.max_ports {
                            return Err(XhciError::Unexpected(Event::PortStatusChange { port }));
                        }
                        let value = c.read32(c.portsc(port));
                        if !rules::port_power_ready(value, c.layout.port_power_control) {
                            r.watch_power.observe_unavailable(port);
                        }
                        if !r.watch_power.blocked(port)
                            && rules::port_watch_changed(
                                self.ports[usize::from(port)],
                                value,
                                c.layout.port_power_control,
                            )
                        {
                            let restored = rules::port_watch_restored(
                                self.ports[usize::from(port)],
                                value,
                                c.layout.port_power_control,
                            );
                            if !restored || r.watch_power.reconstruct(port) {
                                r.fence_input("port changed");
                                return Ok(());
                            }
                        }
                        self.ports[usize::from(port)] =
                            rules::port_observation(value, c.layout.port_power_control);
                        c.write32(
                            c.portsc(port),
                            rules::portsc_neutral(value) | (value & rules::PORTSC_CHANGES),
                        );
                    }
                }
                self.step = Step::Watch(if port < c.layout.max_ports {
                    port + 1
                } else {
                    1
                });
            }
            Step::WatchPowerWait(port) => {
                // Let PP settle before interpreting a momentary readback as
                // restoration. Like Watch, this requires advancing PIT ticks.
                if r.expired() {
                    return Err(XhciError::Timeout("keyboard watch port power"));
                }
                if ticks().wrapping_sub(r.phase_tick) >= PORT_POWER_TICKS {
                    self.advance(r, Step::Watch(port));
                }
            }
        }
        Ok(())
    }
}

// Submit exactly one control request on an idle EP0. The caller retains
// the matching Wait and owns the slot buffer until terminal completion.
pub(super) fn read_control(
    c: &mut Controller,
    handle: SlotHandle,
    setup: u64,
    length: u16,
) -> Result<Wait, XhciError> {
    c.ownership_holds()?;
    let data = c.slot_pages(handle)?.data;
    let buffer = page(data);
    zero(data);
    let (first, owned) = c.push_ep0(
        handle,
        [
            setup as u32,
            (setup >> 32) as u32,
            8,
            rules::control(rules::TRB_SETUP)
                | rules::TRB_IDT
                | if length != 0 { rules::SETUP_IN_DATA } else { 0 },
        ],
        true,
    )?;
    let data = if length != 0 {
        c.push_ep0(
            handle,
            [
                buffer as u32,
                (buffer >> 32) as u32,
                u32::from(length),
                rules::control(rules::TRB_DATA) | rules::DIRECTION_IN | rules::TRB_ISP,
            ],
            false,
        )?
        .0
    } else {
        first
    };
    let (last, _) = c.push_ep0(
        handle,
        [
            0,
            0,
            0,
            rules::control(rules::TRB_STATUS)
                | rules::TRB_IOC
                | if length == 0 { rules::DIRECTION_IN } else { 0 },
        ],
        false,
    )?;
    c.ownership_holds()?;
    fence(Ordering::SeqCst);
    unsafe { core::ptr::write_volatile((first + 12) as *mut u32, owned) };
    c.doorbell(handle.id(), u32::from(EP0));
    Ok(Wait::Transfer {
        first,
        data,
        last,
        slot: handle.id(),
        endpoint: EP0,
    })
}
