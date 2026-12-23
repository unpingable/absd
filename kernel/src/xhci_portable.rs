//! Polled installer and installed consoles. One owner per admitted requester.
use super::*;
use absd_kernel::usb_keyboard::{self as hid, Keyboard};

#[path = "xhci_hub.rs"]
mod hub;
#[path = "xhci_inputs.rs"]
mod inputs;

const PUMP_EVENTS: usize = 8;
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Running,
    Watching,
    Fenced,
    Quarantined,
}
struct Runtime {
    controller: Controller,
    last_tick: Option<u64>,
    phase: Phase,
}
// BSP-only, IF clear. No reference escapes a pump call or enters the ISR.
static mut RUNTIME: [Option<Runtime>; INSTALLER_CONTROLLERS] =
    [const { None }; INSTALLER_CONTROLLERS];

fn runtime_at(set: usize) -> &'static mut Option<Runtime> {
    unsafe { &mut (*core::ptr::addr_of_mut!(RUNTIME))[set] }
}

pub(super) fn owns(bank: usize) -> bool {
    runtime_at(bank).is_some()
}

impl Controller {
    pub(super) fn portable_pages(&self) -> SlotPointers {
        assert!(self.polled_console);
        SlotPointers::of(self.set(), 1)
    }
    fn input_context(&self) -> *mut Page {
        self.dma_page(DmaPage::InputContext)
    }
    fn input_ring(&self) -> *mut Page {
        self.portable_pages().endpoint_ring
    }
    fn input_report(&self) -> *mut Page {
        self.portable_pages().endpoint_buffer
    }
    // One eight-TRB EP0 ring per validated slot. Slot zero occurs
    // before the first Enable Slot, when waiting for commands only.
    pub(super) fn slot_offset(&self) -> u64 {
        u64::from(self.active_slot.saturating_sub(1)) * TRANSFER_RING_TRBS as u64 * rules::TRB_BYTES
    }

    fn output_context(&self, slot: u8) -> (*mut Page, u64, u64) {
        assert!(slot <= self.slots());
        let (id, offset, size) =
            absd_kernel::xhci_grant::packed_context(slot, self.layout.context_bytes);
        (SlotPointers::of(self.set(), id).output, offset, size)
    }
    fn ep0_link(&self, ring: *mut Page, cycle: bool) {
        let mut link = link_trb(ring, cycle);
        link[0] |= self.slot_offset() as u32;
        let index =
            (self.slot_offset() / rules::TRB_BYTES) as usize + self.portable_ep0.link_index();
        write_trb(ring, index, link);
    }

    /// Writes one TRB on the endpoint-zero ring; returns its bus address
    /// and the control word that hands it to the controller. With `hold`
    /// the TRB is written with the inverted cycle bit, so the controller
    /// does not own it until the caller writes that control word.
    fn portable_push_ep0(&mut self, trb: [u32; 4], hold: bool) -> (u64, u32) {
        let ring = self.portable_pages().ep0;
        let slot = self.portable_ep0.claim();
        let owned = with_cycle(trb[3], slot.cycle);
        let written = if hold {
            with_cycle(trb[3], !slot.cycle)
        } else {
            owned
        };
        let index = slot.index + (self.slot_offset() / rules::TRB_BYTES) as usize;
        write_trb(ring, index, [trb[0], trb[1], trb[2], written]);
        if let Some(cycle) = slot.link {
            self.ep0_link(ring, cycle);
        }
        (page(ring) + index as u64 * rules::TRB_BYTES, owned)
    }

    fn control_data(&self) -> *mut Page {
        self.portable_pages().data
    }

    /// One control transfer with an IN data stage of `length` bytes into
    /// the DATA page. A device-local transfer error retires only that slot;
    /// other errors fail the controller because endpoint recovery is absent.
    fn portable_control_in(
        &mut self,
        slot_id: u8,
        setup: u64,
        length: u16,
    ) -> Result<(), XhciError> {
        if self.failed {
            return Err(XhciError::Failed);
        }
        let data = self.control_data();
        assert!(length <= 2048);
        for i in (0..u64::from(length)).step_by(4) {
            unsafe { core::ptr::write_volatile(word(data, i), 0) }
        }
        let buffer = page(data);
        // The Setup TRB is held (inverted cycle) until the whole transfer is
        // written, then handed over in one store before the doorbell.
        let (first, setup_control) = self.portable_push_ep0(
            [
                setup as u32,
                (setup >> 32) as u32,
                8,
                rules::control(rules::TRB_SETUP) | rules::TRB_IDT | rules::SETUP_IN_DATA,
            ],
            true,
        );
        let (data_trb, _) = self.portable_push_ep0(
            [
                buffer as u32,
                (buffer >> 32) as u32,
                u32::from(length),
                rules::control(rules::TRB_DATA) | rules::DIRECTION_IN | rules::TRB_ISP,
            ],
            false,
        );
        // Status stage OUT (direction bit clear) after an IN data stage.
        let (last, _) = self.portable_push_ep0(
            [0, 0, 0, rules::control(rules::TRB_STATUS) | rules::TRB_IOC],
            false,
        );
        fence(Ordering::SeqCst);
        unsafe { core::ptr::write_volatile((first + 12) as *mut u32, setup_control) };
        self.short = None;
        self.doorbell(slot_id, u32::from(EP0));
        let wait = Wait::Transfer {
            first,
            data: data_trb,
            last,
            slot: slot_id,
            endpoint: EP0,
        };
        let (code, _) = self.wait_event(wait, TRANSFER_TICKS, "transfer")?;
        if code != rules::COMPLETION_SUCCESS {
            let error = XhciError::Transfer { code };
            if Self::device_failure(&error) {
                return Err(error);
            }
            return self.fail(error);
        }
        let got = self.short.take().map_or(u32::from(length), |residual| {
            u32::from(length).saturating_sub(residual)
        });
        if got != u32::from(length) {
            // The transfer itself completed; the ring is consistent, so
            // this is a refusal of the data, not a controller failure.
            return Err(XhciError::Short {
                expected: length,
                got,
            });
        }
        self.transfers += 1;
        Ok(())
    }

    fn portable_read_descriptor(
        &mut self,
        slot_id: u8,
        length: u16,
    ) -> Result<[u8; 18], XhciError> {
        self.portable_control_in(
            slot_id,
            rules::get_descriptor_setup(rules::DESCRIPTOR_DEVICE, 0, length),
            length,
        )?;
        let mut bytes = [0u8; 18];
        let data = self.control_data().cast::<u8>();
        for (index, byte) in bytes.iter_mut().enumerate().take(usize::from(length)) {
            *byte = unsafe { core::ptr::read_volatile(data.add(index)) };
        }
        Ok(bytes)
    }

    fn address(
        &mut self,
        port: u8,
        speed: u8,
        route: Route,
    ) -> Result<(u8, u32, DeviceDescriptor), XhciError> {
        self.route = route;
        let initial = rules::initial_max_packet(speed).ok_or(XhciError::UnsupportedSpeed(speed))?;
        self.stage("enable slot");
        let slot_id = self.command([0, 0, 0, rules::control(rules::TRB_ENABLE_SLOT)], true)?;
        if slot_id == 0 || slot_id > self.slots() || self.occupied & (1 << slot_id) != 0 {
            return self.fail(XhciError::SlotId(slot_id));
        }
        self.occupied |= 1 << slot_id;
        self.active_slot = slot_id;
        let input = self.input_context();
        let (output, offset, size) = self.output_context(self.active_slot);
        let ring = self.portable_pages().ep0;
        zero(input);
        for byte in (offset..offset + size).step_by(4) {
            unsafe { core::ptr::write_volatile(word(output, byte), 0) }
        }
        let base = self.slot_offset();
        for byte in (base..base + TRANSFER_RING_TRBS as u64 * rules::TRB_BYTES).step_by(4) {
            unsafe {
                core::ptr::write_volatile(word(ring, byte), 0);
            }
        }
        self.portable_ep0 = Producer::new(TRANSFER_RING_TRBS);
        self.ep0_link(ring, false);
        let ep0 = |max_packet: u16| -> [u32; 5] {
            let dequeue = (page(ring) + base) | 1;
            [
                0,
                // Max Packet Size, EP Type 4 (control), CErr 3.
                (u32::from(max_packet) << 16) | (4 << 3) | (3 << 1),
                dequeue as u32,
                (dequeue >> 32) as u32,
                // Average TRB Length.
                8,
            ]
        };
        unsafe {
            // Input Control Context: add the slot and endpoint zero.
            core::ptr::write_volatile(self.context(input, 0, 1), 0b11);
            for (i, v) in route.context(port, speed, 1).into_iter().enumerate() {
                core::ptr::write_volatile(self.context(input, 1, i as u64), v);
            }
            for (dword, value) in ep0(initial).iter().enumerate() {
                core::ptr::write_volatile(self.context(input, 2, dword as u64), *value);
            }
            let entry = page(self.dma_page(DmaPage::Dcbaa)) + 8 * u64::from(slot_id);
            core::ptr::write_volatile(entry as *mut u64, page(output) + offset);
        }
        fence(Ordering::SeqCst);
        let address_device = |slot: u8| {
            [
                page(input) as u32,
                (page(input) >> 32) as u32,
                0,
                rules::control(rules::TRB_ADDRESS_DEVICE) | (u32::from(slot) << 24),
            ]
        };
        self.stage("address device");
        self.command(address_device(slot_id), true)?;
        let state = unsafe { core::ptr::read_volatile(word(output, offset + 12)) };
        if state >> 27 != SLOT_STATE_ADDRESSED || state & 0xff == 0 {
            return self.fail(XhciError::NotAddressed(state));
        }
        let address = state & 0xff;

        self.stage("device descriptor");
        let prefix = self.portable_read_descriptor(slot_id, 8)?;
        let max_packet = rules::max_packet0(&prefix).map_err(XhciError::Descriptor)?;
        if max_packet != initial {
            // Full speed: endpoint zero's real packet size, by Evaluate
            // Context with only endpoint zero's add flag.
            zero(input);
            unsafe {
                core::ptr::write_volatile(self.context(input, 0, 1), 0b10);
                for (dword, value) in ep0(max_packet).iter().enumerate().take(2) {
                    core::ptr::write_volatile(self.context(input, 2, dword as u64), *value);
                }
            }
            fence(Ordering::SeqCst);
            let mut evaluate = address_device(slot_id);
            evaluate[3] = rules::control(rules::TRB_EVALUATE_CONTEXT) | (u32::from(slot_id) << 24);
            self.command(evaluate, true)?;
            serial::write("XHCI EP0 PACKET UPDATED from=");
            serial::decimal(u64::from(initial));
            serial::write(" to=");
            serial::decimal(u64::from(max_packet));
            serial::write("\n");
        }
        #[cfg(feature = "test-init")]
        if self.fault == Fault::ShortRead {
            serial::write("XHCI FAULT INJECTED short-read\n");
            let setup = rules::get_descriptor_setup(rules::DESCRIPTOR_DEVICE, 0, 64);
            match self.portable_control_in(slot_id, setup, 64) {
                Err(XhciError::Short { expected, got }) => {
                    serial::write("XHCI SHORT REFUSED expected=");
                    serial::decimal(u64::from(expected));
                    serial::write(" got=");
                    serial::decimal(u64::from(got));
                    serial::write("\n");
                }
                Ok(()) => serial::write("XHCI SHORT ACCEPTED\n"),
                Err(other) => return Err(other),
            }
        }
        let bytes = self.portable_read_descriptor(slot_id, rules::DEVICE_DESCRIPTOR_BYTES)?;
        let descriptor = rules::device_descriptor(&bytes).map_err(XhciError::Descriptor)?;
        for _ in 0..REREADS {
            if self.portable_read_descriptor(slot_id, rules::DEVICE_DESCRIPTOR_BYTES)? != bytes {
                return self.fail(XhciError::DescriptorChanged);
            }
        }
        display::update(self.function, |r| {
            r.class = Some([descriptor.class, descriptor.subclass, descriptor.protocol]);
            r.hub |= descriptor.class == 9;
        });
        Ok((slot_id, address, descriptor))
    }

    fn portable_disable_slot(&mut self, slot_id: u8) -> Result<(), XhciError> {
        self.command(
            [
                0,
                0,
                0,
                rules::control(rules::TRB_DISABLE_SLOT) | (u32::from(slot_id) << 24),
            ],
            true,
        )?;
        let entry = page(self.dma_page(DmaPage::Dcbaa)) + 8 * u64::from(slot_id);
        unsafe { core::ptr::write_volatile(entry as *mut u64, 0) };
        self.occupied &= !(1 << slot_id);
        Ok(())
    }

    pub(super) fn device_failure(error: &XhciError) -> bool {
        matches!(
            error,
            XhciError::Short { .. }
                | XhciError::Descriptor(_)
                | XhciError::Transfer { code: 3 | 4 | 6 }
                | XhciError::Command {
                    kind: rules::TRB_ADDRESS_DEVICE
                        | rules::TRB_CONFIGURE_ENDPOINT
                        | rules::TRB_EVALUATE_CONTEXT,
                    code: 4 | 7 | 8 | 12 | 17 | 35,
                }
        )
    }

    fn retire_failed_device(&mut self, error: XhciError) -> Result<(), XhciError> {
        self.ownership_holds()?;
        self.capture_error(error);
        if self.active_slot != 0 && self.occupied & (1 << self.active_slot) != 0 {
            if let Some(hub) = self.hubs[usize::from(self.active_slot - 1)] {
                self.retire_inputs(hub.root, None)?;
                self.hubs[usize::from(self.active_slot - 1)] = None;
            }
            self.portable_disable_slot(self.active_slot)?;
        }
        self.stage("device refused");
        Ok(())
    }

    fn select_keyboard(&mut self) -> Result<Option<(u8, u8, Keyboard)>, XhciError> {
        self.ownership_holds()?;
        self.capture_registers();
        display::update(self.function, |r| {
            r.stage = "scan";
            r.port = 0;
            r.error = None;
            r.class = None;
            r.nonboot = false;
            r.hub = false;
            r.child = 0;
        });
        for n in 1..=self.layout.max_ports {
            self.observe_port(n, self.read32(self.portsc(n)));
        }
        for port in 1..=self.layout.max_ports {
            self.ownership_holds()?;
            if !self.polled_console {
                self.drain()?;
            }
            let value = self.read32(self.portsc(port));
            if self.polled_console {
                let changed = value & rules::PORTSC_CSC != 0;
                if changed {
                    self.write32(
                        self.portsc(port),
                        rules::portsc_neutral(value) | rules::PORTSC_CSC,
                    );
                }
                let disconnected = value & rules::PORTSC_CCS == 0;
                let probe = self.addressed.probe(port, changed || disconnected);
                if changed || disconnected {
                    self.retire_inputs(port, None)?;
                }
                if let Some(h) = self.hubs.iter().flatten().find(|h| h.root == port).copied() {
                    if changed || disconnected {
                        self.portable_disable_slot(h.slot)?;
                        self.hubs[usize::from(h.slot - 1)] = None;
                    } else if rules::port_power_ready(value, self.layout.port_power_control) {
                        self.poll_hub(h)?;
                    }
                }
                if !probe || self.retirement_pending() {
                    continue;
                }
            }
            if !rules::port_power_ready(value, self.layout.port_power_control) {
                continue;
            }
            if value & rules::PORTSC_CCS == 0
                && !(self.protocol(port) == "usb3" && matches!((value >> 5) & 15, 6 | 10))
            {
                continue;
            }
            if self.occupied.count_ones() >= u32::from(self.slots()) {
                self.stage("slot limit");
                continue;
            }
            display::update(self.function, |r| {
                r.port = port;
                r.child = 0;
                r.error = None;
                r.stage = "port reset";
            });
            let value = match self.reset_port(port) {
                Ok(v) => v,
                Err(e @ (XhciError::PortNotEnabled(_) | XhciError::Timeout("port reset"))) => {
                    self.capture_error(e);
                    continue;
                }
                Err(e) => return Err(e),
            };
            if self.polled_console && self.protocol(port) != "usb3" {
                // USB 2 reset recovery before the first default-pipe request.
                hub::delay(10)?;
                self.ownership_holds()?;
            }
            let speed = rules::port_speed(value);
            let word = usize::from(port / 64);
            let bit = 1 << (port % 64);
            if self.ports.custom[word] & bit != 0
                && (!(1..=4).contains(&speed)
                    || self.ports.standard[usize::from(speed - 1)][word] & bit == 0)
            {
                self.stage("custom speed table");
                continue;
            }
            if !matches!(
                speed,
                rules::SPEED_LOW | rules::SPEED_FULL | rules::SPEED_HIGH
            ) && !(speed == rules::SPEED_SUPER && self.slots() > 1)
            {
                self.stage("unsupported speed");
                continue;
            }
            self.active_slot = 0;
            let (slot, _, device) = match self.address(port, speed, Route::default()) {
                Ok(found) => found,
                Err(error) if Self::device_failure(&error) => {
                    self.retire_failed_device(error)?;
                    self.addressed.record(port);
                    continue;
                }
                Err(error) => return Err(error),
            };
            self.addressed.record(port);
            self.stage("configuration descriptor");
            if self.polled_console {
                display::device(self.function, port, 0, speed, device);
                let configured = if device.class == 9 && self.slots() > 1 {
                    self.scan_hub(slot, port, speed)
                        .map(|_| self.hubs[usize::from(slot - 1)].is_some())
                } else {
                    self.configure_inputs(slot, port, speed)
                };
                match configured {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(error) if Self::device_failure(&error) => {
                        self.retire_failed_device(error)?;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            if device.class != 9 {
                self.stage("no keyboard interface");
            }
            self.ownership_holds()?;
            self.portable_disable_slot(slot)?;
        }
        if self.polled_console {
            self.route_proven()?;
            return Ok(self.first_input());
        }
        Ok(None)
    }

    fn keyboard_control_none(&mut self, slot: u8, setup: u64) -> Result<(), XhciError> {
        let (first, control) = self.portable_push_ep0(
            [
                setup as u32,
                (setup >> 32) as u32,
                8,
                rules::control(rules::TRB_SETUP) | rules::TRB_IDT,
            ],
            true,
        );
        let (last, _) = self.portable_push_ep0(
            [
                0,
                0,
                0,
                rules::control(rules::TRB_STATUS) | rules::DIRECTION_IN | rules::TRB_IOC,
            ],
            false,
        );
        self.ownership_holds()?;
        fence(Ordering::SeqCst);
        unsafe { core::ptr::write_volatile((first + 12) as *mut u32, control) };
        self.doorbell(slot, u32::from(EP0));
        let (code, _) = self.wait_event(
            Wait::Transfer {
                first,
                data: first,
                last,
                slot,
                endpoint: EP0,
            },
            TRANSFER_TICKS,
            "keyboard control",
        )?;
        if code != rules::COMPLETION_SUCCESS {
            let error = XhciError::Transfer { code };
            if Self::device_failure(&error) {
                return Err(error);
            }
            return self.fail(error);
        }
        Ok(())
    }

    fn report_input(
        &self,
        port: u8,
        slot: u8,
        keyboard: Keyboard,
        start: usize,
        report_start: usize,
    ) {
        let dci = keyboard.endpoint.dci();
        let (output, offset, _) = self.output_context(slot);
        let ring = self.input_ring();
        let report = self.input_report();
        serial::write("USB KEYBOARD ENDPOINT slot=");
        serial::decimal(u64::from(slot));
        serial::write(" port=");
        serial::decimal(u64::from(port));
        serial::write(" dci=");
        serial::decimal(u64::from(dci));
        serial::write(" packet=");
        serial::decimal(u64::from(keyboard.endpoint.packet));
        serial::write(" interval=");
        serial::decimal(u64::from(keyboard.endpoint.interval));
        serial::write(" ring=");
        serial::hex(page(ring) + start as u64);
        serial::write(" context=");
        serial::hex(page(output) + offset + self.layout.context_bytes * u64::from(dci));
        serial::write(" report=");
        serial::hex(page(report) + report_start as u64);
        serial::write("\n");
    }
}

impl Runtime {
    fn quarantine_for_operator(&mut self) {
        self.phase = Phase::Quarantined;
        if crate::kernel_lock::active() {
            serial::purge_installer_input(absd_kernel::console_input::Source::controller_bits(
                self.controller.bank,
            ));
        }
        serial::write("USB KEYBOARD QUARANTINED statics=reserved\n");
    }
    fn quarantine(&mut self) {
        self.quarantine_for_operator();
        crate::contain::retire_xhci(self.controller.function);
    }
}
pub(super) fn initialize(function: pci::Function, set: usize) -> Result<(), XhciError> {
    let controller = Ok(Some(function));
    let installer_set = Some(set);
    crate::debug_assert_interrupts_disabled();
    assert!(!crate::kernel_lock::active());
    assert!(runtime_at(set).is_none());
    let plan = Plan {
        controller,
        interrupts: false,
        rounds: 1,
        fault: Fault::None,
        hotplug: false,
        #[cfg(feature = "test-init")]
        firmware: None,
        #[cfg(feature = "test-init")]
        scratchpads: None,
        #[cfg(feature = "test-init")]
        pagesize: None,
        observe: false,
    };
    let mut c = match probe(plan, installer_set) {
        Ok(c) => c,
        Err(failure) => {
            report("USB KEYBOARD REFUSED ", failure.error);
            serial::write("USB KEYBOARD STATE Refused\n");
            if let Some(function) = failure.function {
                match failure.custody {
                    Custody::Released => report_dma(function),
                    Custody::Abandoned => report_abandoned(function, failure.usbcmd),
                    Custody::Preserved(owner) => {
                        if failure.restore_decode {
                            pci::disable_memory_decode(function);
                            serial::write("XHCI MEMORY DECODE RESTORED off\n");
                        }
                        report_preserved(function, owner, failure.usbcmd, failure.legacy);
                    }
                }
            }
            return Err(failure.error);
        }
    };
    c.round = 1;
    let selection = c
        .start_with_port_policy(plan.fault, true)
        .and_then(|()| c.select_keyboard());
    let chosen = match selection {
        Ok(value) => value,
        Err(error) => {
            c.capture_error(error);
            report("USB KEYBOARD INITIALIZATION FAILED ", error);
            None
        }
    };
    let watching =
        chosen.is_none() && selection.is_ok() && crate::contain::keyboard_holds(c.function);
    if chosen.is_none() && !watching {
        // An empty controller's pages were exposed and remain reserved.
        // Stop it now so it can be held while a sibling is admitted.
        release(&mut c, XhciError::Absent);
        serial::write("USB KEYBOARD UNAVAILABLE serial_fallback=1\n");
        return selection.map(|_| ());
    }

    let mut runtime = Runtime {
        controller: c,
        last_tick: None,
        phase: if watching {
            Phase::Watching
        } else {
            Phase::Running
        },
    };
    // Revoked while the probe held it (src/xhci_contain.rs): the runtime
    // starts quarantined and is never posted, serviced or recovered.
    if contain_to_runtime(set) {
        runtime.quarantine_for_operator();
    }
    let result = if runtime.phase == Phase::Watching {
        selection.map(|_| ())
    } else if runtime.phase == Phase::Running {
        runtime.controller.stage("posting IN");
        if let Err(error) = runtime.controller.post_inputs() {
            report("USB KEYBOARD INITIALIZATION FAILED ", error);
            runtime.controller.capture_error(error);
            runtime.quarantine();
            Err(error)
        } else {
            serial::write("INSTALL USB WAITING pci=");
            report_bdf(runtime.controller.function);
            serial::write("\n");
            Ok(())
        }
    } else {
        serial::write("USB KEYBOARD UNAVAILABLE serial_fallback=1\n");
        Err(XhciError::Failed)
    };
    *runtime_at(set) = Some(runtime);
    result
}
pub(super) fn watching() -> bool {
    (0..INSTALLER_CONTROLLERS).any(|set| {
        runtime_at(set).as_ref().is_some_and(|r| {
            r.controller.polled_console
                && matches!(r.phase, Phase::Watching | Phase::Running)
                && crate::contain::keyboard_holds(r.controller.function)
        })
    })
}

pub(super) fn retained(set: usize) -> bool {
    runtime_at(set)
        .as_ref()
        .is_some_and(|r| matches!(r.phase, Phase::Watching | Phase::Running))
}

// Rescan only a healthy bank. A controller-wide restart needs fresh
// backing. The portable static banks have no spare successor grant.
fn retry(r: &mut Runtime) -> Result<(), XhciError> {
    let c = &mut r.controller;
    if !crate::contain::keyboard_holds(c.function) {
        return Err(XhciError::Refused(Refusal::Contain("hold lost")));
    }
    c.ownership_holds()?;
    let status = c.status();
    if c.failed
        || status & (USBSTS_HOST_SYSTEM_ERROR | USBSTS_HOST_CONTROLLER_ERROR | USBSTS_HALTED) != 0
    {
        return Err(XhciError::ControllerError(status));
    }
    if c.select_keyboard()?.is_some() {
        c.post_inputs()?;
        r.phase = Phase::Running;
    } else {
        r.phase = Phase::Watching;
    }
    Ok(())
}

pub(super) fn rescan() {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    for set in 0..INSTALLER_CONTROLLERS {
        let Some(r) = runtime_at(set).as_mut() else {
            continue;
        };
        if !r.controller.polled_console || !matches!(r.phase, Phase::Watching | Phase::Running) {
            continue;
        }
        if let Err(error) = retry(r) {
            r.controller.capture_error(error);
            report("USB KEYBOARD FAILED ", error);
            r.quarantine();
        }
    }
}

pub(super) fn ready_mask() -> u64 {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    let mut mask = 0;
    for set in 0..INSTALLER_CONTROLLERS {
        if let Some(runtime) = runtime_at(set).as_mut()
            && runtime.controller.polled_console
            && matches!(runtime.phase, Phase::Running | Phase::Watching)
        {
            let retired = runtime.controller.retirement_pending();
            let active = runtime.controller.armed_mask();
            if retired && crate::kernel_lock::active() {
                // Includes channels that came and went within one pass.
                serial::purge_installer_input(
                    !active & absd_kernel::console_input::Source::controller_bits(set),
                );
            }
            // The installer also checks permission at the command boundary.
            // Installed polling already checks it before receiving reports.
            if !protected_installer() || crate::contain::keyboard_holds(runtime.controller.function)
            {
                mask |= active;
            }
        }
    }
    // This sampling pass released the retired FIFO tags. Fence their
    // event leases before any following pass can reassign those tags.
    if crate::xhci::installed_console() {
        crate::syscalls::keyboard::reconcile_installed(mask);
    }
    mask
}

pub(super) fn progress() {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    for set in 0..INSTALLER_CONTROLLERS {
        let stop = {
            let storage = runtime_at(set);
            if storage.is_none() && set != 0 {
                continue;
            }
            progress_one(storage);
            storage
                .as_ref()
                .filter(|r| r.controller.polled_console && r.phase == Phase::Fenced)
                .map(|r| r.controller.function)
        };
        // R1/R4 revisit the runtime, so do not hold a borrow across end.
        if let Some(function) = stop {
            if crate::contain::enforced(function) {
                crate::contain::end_function(
                    absd_kernel::dma_contain::Name::Xhci,
                    function,
                    crate::contain::End::Revoke,
                );
            } else {
                stop_bare(set, function);
            }
        }
    }
}

// Polled runtimes have no interrupt route to drain. On a bare boot the
// operator has no target to end, so stop these through the ordinary token.
fn stop_bare(set: usize, function: pci::Function) {
    contain_close(set);
    if let Ok(token) = crate::contain::stop(Path::XhciShutdown, function) {
        crate::contain::run_owned(token, function, || contain_stop(set));
    }
}

pub(super) fn exit_bare() {
    for set in 0..INSTALLER_CONTROLLERS {
        if let Some(function) = runtime_at(set)
            .as_ref()
            .filter(|r| {
                r.controller.polled_console
                    && matches!(r.phase, Phase::Running | Phase::Fenced | Phase::Watching)
            })
            .map(|r| r.controller.function)
        {
            stop_bare(set, function);
        }
    }
}

fn progress_one(storage: &mut Option<Runtime>) {
    let Some(r) = storage.as_mut() else { return };
    if r.phase != Phase::Running || !rules::poll_due(r.last_tick, ticks(), true) {
        return;
    }
    if !crate::contain::keyboard_holds(r.controller.function) {
        r.phase = Phase::Fenced;
        return;
    }
    if let Err(error) = r
        .controller
        .ownership_holds()
        .and_then(|()| r.pump_inputs())
    {
        r.controller.capture_error(error);
        report("USB KEYBOARD FAILED ", error);
        r.quarantine();
    }
    r.last_tick = Some(ticks());
}
pub(super) fn stop_before_finish() -> bool {
    // An orderly restart bypasses exit_qemu. End both polled slots
    // synchronously here, even if only the second probe succeeded. Drop
    // the runtime borrow first, as R1 and R4 revisit it. ENDED and the
    // bare runtime phase prevent a second stop on ordinary exit.
    if (0..INSTALLER_CONTROLLERS).any(|set| {
        runtime_at(set)
            .as_ref()
            .is_some_and(|r| r.controller.polled_console)
    }) {
        if crate::contain::unit_up() {
            crate::contain::poll();
            crate::contain::end(
                absd_kernel::dma_contain::Name::Xhci,
                crate::contain::End::Exit,
            );
        } else {
            exit_bare();
        }
        return false;
    }
    false
}
pub(super) fn contain_close(set: usize) {
    if let Some(runtime) = runtime_at(set).as_mut()
        && runtime.phase != Phase::Quarantined
    {
        runtime.quarantine_for_operator();
    }
}

/// R4 of a revocation, and the operator's terminal driver stop: with
/// ownership still held, Run/Stop cleared and HCHalted awaited (bounded,
/// `xhci_quiesce::halt`). The controller is left halted; its pages stay
/// reserved for the boot.
/// R4 through the runtime's controller, called only with the stop
/// authority's token (src/xhci.rs `contain_stop`): `None` when ownership is
/// lost (nothing more may be written), else whether HCHalted was read.
pub(super) fn contain_stop(set: usize) -> Option<bool> {
    let runtime = runtime_at(set).as_mut()?;
    let c = &mut runtime.controller;
    if c.ownership_holds().is_err() {
        return None;
    }
    let halted = c.halted() || c.halt();
    c.ownership_holds().ok()?;
    let _ = writeln!(
        serial::Serial,
        "XHCI CONTAIN STOPPED holder=runtime halted={} bus_master={}",
        if halted { "yes" } else { "no" },
        u8::from(pci::bus_master(c.function))
    );
    Some(halted)
}

fn observe_hold(source: absd_kernel::console_input::Source, key: Option<(u8, u8)>, fresh: bool) {
    let key = absd_kernel::console_input::repeat_key(crate::xhci::installed_console(), key);
    if let Some(now) = crate::shutdown_milliseconds() {
        serial::observe_hold(source, key, fresh, now);
    } else {
        serial::observe_hold(source, None, false, 0);
    }
}

fn terminal_modes() -> Option<(bool, bool)> {
    crate::xhci::installed_console().then(crate::framebuffer::key_modes)
}

fn route_text(
    source: absd_kernel::console_input::Source,
    raw: Option<&mut hid::Reports>,
    packet: &[u8],
) -> bool {
    // The installer has no process seat. In the installed OS, keep
    // descriptor-only keyboards as text sources outside event focus.
    if !crate::xhci::installed_console() {
        true
    } else if let Some(raw) = raw {
        crate::syscalls::keyboard::installed_report(source, raw.observe(packet), ticks())
    } else {
        crate::syscalls::keyboard::alternate_text()
    }
}
