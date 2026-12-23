//! Installed HID keyboards and legacy boot input on a root port or below one hub. A child of xhci so its controller
//! ownership and static DMA implementation remain private to that driver.

use super::*;
use absd_abi::program::restart_budget::{Window, XHCI, backoff};
use absd_kernel::display::pointer_reports::{UsbReports, mouse_report};
use absd_kernel::usb_keyboard::{self as hid, BootHid, Input, Keyboard, Reports};

#[path = "xhci_iso_out.rs"]
pub(super) mod iso_out;

#[path = "xhci_keyboard_recovery.rs"]
mod recovery;

#[path = "xhci_local.rs"]
mod local;

#[path = "xhci_console_hub.rs"]
mod hub;

const PUMP_EVENTS: usize = 8;
use absd_kernel::counter_deadline::PollDeadline;

const STOP_TSC: u64 = 1 << 34;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Running,
    Fenced,
    Halting,
    Draining,
    Clean,
    Quarantined,
    Recovering,
    Watching,
}

struct Runtime {
    controller: Controller,
    direct_console: bool,
    local: Option<&'static mut local::Inputs>,
    keyboard: Option<Keyboard>,
    input: Input,
    pointer_reports: UsbReports,
    pointer_generation: u64,
    port: u8,
    slot: Option<SlotHandle>,
    mouse: Option<Mouse>,
    audio: Option<iso_out::IsoOut>,
    slot_command: Option<PendingSlotCommand>,
    ring: Producer,
    outstanding: Option<u64>,
    reports: Reports,
    phase: Phase,
    last_tick: Option<u64>,
    phase_tick: u64,
    phase_tsc: u64,
    stop_deadline: Option<PollDeadline>,
    generation: u64,
    quiet: Option<(u64, xhci_irq::Snapshot)>,
    cleanable: bool,
    /// The shutdown's stop permit, asked for before the halt is written
    /// and consumed by R4 (Codex review r1 #3).
    shutdown_permit: absd_kernel::xhci_contain::Shutdown,
    observe: bool,
    accepted_reports: u64,
    max_events: usize,
    test_race: bool,
    race_deadline: Option<u64>,
    race_done: bool,
    last_report_tick: u64,
    idle_reported: bool,
    recover: bool,
    shutdown: bool,
    successors: Window<{ XHCI.limit as usize }>,
    successor_due: Option<u64>,
    watch_power: &'static mut rules::PortPowerRetry,
    recovery: Option<recovery::Recovery>,
    recovery_test: KeyboardRecoveryTest,
}

struct Mouse {
    port: u8,
    handle: SlotHandle,
    endpoint: hid::Endpoint,
    ring: Producer,
    td: Option<(u64, u64)>,
    /// The DCI the device halted on the outstanding TD. No TD is posted
    /// again; the slot waits for its retirement, which resets this
    /// endpoint, stops the others and disables the slot, each by receipt.
    halted: Option<u8>,
    /// The DCI whose accepted Stopped transfer event settled the endpoint
    /// while its Stop command was in flight.
    stopped: Option<u8>,
}

impl Mouse {
    fn packet(&self) -> u8 {
        self.endpoint.packet.min(4) as u8
    }

    fn target(&self) -> Auxiliary {
        Auxiliary {
            port: self.port,
            handle: self.handle,
            class: slots::Class::Mouse,
        }
    }

    fn post(&mut self, c: &mut Controller) -> Result<(), XhciError> {
        c.ownership_holds()?;
        if self.td.is_some() || self.halted.is_some() || !self.target().connected(c) {
            return Ok(());
        }
        let pages = c.slot_pages(self.handle)?;
        let generation = crate::syscalls::display::pointer_generation();
        self.td = Some((
            post_interrupt_in(
                self.handle,
                self.endpoint.dci(),
                self.packet(),
                &mut self.ring,
                pages,
                c,
            )?,
            generation,
        ));
        Ok(())
    }

    /// `Ok(Some(code))` is a device-reported halt on the outstanding TD,
    /// which consumes that TD. The caller quarantines this live slot on any
    /// other event-identity failure; ownership loss remains controller-wide.
    fn complete(
        &mut self,
        c: &Controller,
        event: Event,
        retiring: bool,
    ) -> Result<Option<u8>, XhciError> {
        let stopped = matches!(event, Event::Transfer { code: 26..=28, .. });
        let length = match hid::mouse_outcome(
            event,
            self.td.map(|(pointer, _)| pointer),
            self.handle.id(),
            self.endpoint.dci(),
            self.packet(),
            retiring,
        ) {
            hid::MouseOutcome::Completed(length) => length,
            hid::MouseOutcome::Halted(code) => {
                self.td = None;
                return Ok(Some(code));
            }
            hid::MouseOutcome::Controller(_) => return Err(XhciError::TransferRoute(event)),
        };
        let (_, generation) = self.td.take().expect("matched outstanding mouse TD");
        if stopped {
            self.stopped = Some(self.endpoint.dci());
        }
        c.ownership_holds()?;
        if let Some(length) = length
            && self.target().connected(c)
        {
            let data = page(c.slot_pages(self.handle)?.endpoint_buffer) as *const u8;
            let mut bytes = [0; 4];
            fence(Ordering::SeqCst);
            for (n, byte) in bytes[..length].iter_mut().enumerate() {
                *byte = unsafe { core::ptr::read_volatile(data.add(n)) };
            }
            crate::syscalls::display::pointer_report(generation, mouse_report(bytes));
        }
        Ok(None)
    }
}

#[derive(Clone, Copy)]
struct Auxiliary {
    port: u8,
    handle: SlotHandle,
    class: slots::Class,
}

impl Auxiliary {
    fn connected(self, c: &Controller) -> bool {
        let value = c.read32(c.portsc(self.port));
        let connected = rules::PORTSC_CCS | rules::PORTSC_PED;
        value & connected == connected
            && rules::port_power_ready(value, c.layout.port_power_control)
    }
}

enum SlotOperation {
    Retire(slots::Retirement),
    StopPcm,
    ResetPcmDequeue,
}

struct PendingSlotCommand {
    target: Auxiliary,
    operation: SlotOperation,
    pointer: u64,
    kind: u32,
    tick: u64,
    tsc: u64,
}

#[derive(Default)]
struct Bindings {
    keyboard: Option<(u8, SlotHandle, Keyboard)>,
    mouse: Option<Mouse>,
    audio: Option<iso_out::IsoOut>,
}

// BSP-only, IF clear. No reference escapes a pump call or enters the ISR.
static mut RUNTIME: Option<Runtime> = None;

enum Binding {
    Keyboard(Keyboard),
    Mouse(BootHid),
    IsoOut(IsoSelection),
}

// The BSP vector handler owns these counters. The expected generation is
// included so the oracle can exclude interrupt activity during enumeration.
fn report_irq(stage: &str, seen: xhci_irq::Snapshot) {
    let _ = writeln!(
        serial::Serial,
        "USB KEYBOARD IRQ {stage} generation={} delivered={} late={}",
        seen.generation,
        seen.delivered(),
        seen.late,
    );
}

impl Controller {
    fn control_none(&mut self, handle: SlotHandle, setup: u64) -> Result<(), XhciError> {
        let (first, control) = self.push_ep0(
            handle,
            [
                setup as u32,
                (setup >> 32) as u32,
                8,
                rules::control(rules::TRB_SETUP) | rules::TRB_IDT,
            ],
            true,
        )?;
        let (last, _) = self.push_ep0(
            handle,
            [
                0,
                0,
                0,
                rules::control(rules::TRB_STATUS) | rules::DIRECTION_IN | rules::TRB_IOC,
            ],
            false,
        )?;
        self.ownership_holds()?;
        fence(Ordering::SeqCst);
        unsafe { core::ptr::write_volatile((first + 12) as *mut u32, control) };
        self.doorbell(handle.id(), u32::from(EP0));
        let (code, _) = self.wait_event(
            Wait::Transfer {
                first,
                data: first,
                last,
                slot: handle.id(),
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

    fn device_binding(
        &mut self,
        handle: SlotHandle,
        speed: u8,
        primary: Option<Input>,
        mouse_available: bool,
        iso_selector: Option<IsoSelector>,
    ) -> Result<Option<Binding>, XhciError> {
        self.ownership_holds()?;
        self.control_in(handle, rules::get_descriptor_setup(2, 0, 9), 9)?;
        let data = page(self.slot_pages(handle)?.data) as *const u8;
        let length = unsafe {
            u16::from_le_bytes([
                core::ptr::read_volatile(data.add(2)),
                core::ptr::read_volatile(data.add(3)),
            ])
        };
        let max = if iso_selector.is_some() {
            4096
        } else {
            hid::CONFIG_BYTES as u16
        };
        if !(9..=max).contains(&length) {
            return Ok(None);
        }
        self.ownership_holds()?;
        self.control_in(handle, rules::get_descriptor_setup(2, 0, length), length)?;
        // BSP boot-only parsing scratch, outside the DMA grant. EP0 has
        // completed before the copy and the selector borrows only these bytes.
        static mut CONFIGURATION: [u8; 4096] = [0; 4096];
        let parser_bytes = core::ptr::addr_of_mut!(CONFIGURATION).cast::<u8>();
        for n in 0..usize::from(length) {
            unsafe {
                parser_bytes
                    .add(n)
                    .write(core::ptr::read_volatile(data.add(n)))
            };
        }
        // A complete but unsupported configuration rejects this device only.
        // Device-local control errors return for slot retirement; ownership,
        // timeout, command-ring and controller errors stay controller-wide.
        let descriptors = unsafe { core::slice::from_raw_parts(parser_bytes, usize::from(length)) };
        if let Some(primary) = primary
            && let Ok(Some(keyboard)) = hid::select_input(descriptors, speed, primary)
        {
            return Ok(Some(Binding::Keyboard(keyboard)));
        }
        if mouse_available && let Some(mouse) = hid::mouse_configuration(descriptors, speed) {
            return Ok(Some(Binding::Mouse(mouse)));
        }
        if let Some(select) = iso_selector
            && let Some(selection) = select(descriptors)
        {
            return Ok(Some(Binding::IsoOut(selection)));
        }
        Ok(None)
    }

    fn configure_endpoint(
        &mut self,
        handle: SlotHandle,
        port: u8,
        speed: u8,
        dci: u8,
        context: [u32; 5],
    ) -> Result<(), XhciError> {
        self.ownership_holds()?;
        let pages = self.slot_pages(handle)?;
        let input = self.dma_page(DmaPage::InputContext);
        zero(input);
        zero(pages.endpoint_ring);
        zero(pages.endpoint_buffer);

        unsafe {
            core::ptr::write_volatile(self.context(input, 0, 1), 1 | (1 << dci));
            // Preserve the route and transaction translator already
            // validated for this slot during Address Device.
            for (index, value) in self.routes[usize::from(handle.id() - 1)]
                .context(port, speed, dci)
                .into_iter()
                .enumerate()
            {
                core::ptr::write_volatile(self.context(input, 1, index as u64), value);
            }
            for (n, value) in context.into_iter().enumerate() {
                core::ptr::write_volatile(self.context(input, u64::from(dci) + 1, n as u64), value);
            }
        }
        self.ownership_holds()?;
        self.command(
            [
                page(input) as u32,
                (page(input) >> 32) as u32,
                0,
                rules::control(rules::TRB_CONFIGURE_ENDPOINT) | (u32::from(handle.id()) << 24),
            ],
            true,
        )?;
        self.enable_endpoint(handle, dci)
    }

    fn boot_hid_configure(
        &mut self,
        handle: SlotHandle,
        port: u8,
        speed: u8,
        device: BootHid,
        input: Input,
    ) -> Result<(), XhciError> {
        let slot = handle.id();
        let pages = self.slot_pages(handle)?;
        let ring = pages.endpoint_ring;
        let dci = device.endpoint.dci();
        let context = device
            .endpoint
            .context_for(page(ring), input.transfer_bytes(device.endpoint));
        self.configure_endpoint(handle, port, speed, dci, context)?;
        self.control_none(
            handle,
            hid::setup(0, 9, u16::from(device.configuration), 0, 0),
        )?;
        if input == Input::QemuTablet {
            return self.drain();
        }
        self.control_none(
            handle,
            hid::setup(0x21, 0x0b, 0, u16::from(device.interface), 0),
        )?;
        self.ownership_holds()?;
        self.control_in(
            handle,
            hid::setup(0xa1, 3, 0, u16::from(device.interface), 1),
            1,
        )?;
        if unsafe { core::ptr::read_volatile(page(pages.data) as *const u8) } != 0 {
            return Err(XhciError::Keyboard(hid::Error::Hid));
        }
        self.control_none(
            handle,
            hid::setup(0x21, 0x0a, 0, u16::from(device.interface), 0),
        )?;
        self.drain()?;
        serial::write(if input == Input::BootMouse {
            "USB MOUSE ENDPOINT slot="
        } else {
            "USB KEYBOARD ENDPOINT slot="
        });
        serial::decimal(u64::from(slot));
        serial::write(" port=");
        serial::decimal(u64::from(port));
        serial::write(" dci=");
        serial::decimal(u64::from(dci));
        serial::write(" packet=");
        serial::decimal(u64::from(device.endpoint.packet));
        serial::write(" interval=");
        serial::decimal(u64::from(device.endpoint.interval));
        serial::write(" ring=");
        serial::hex(page(ring));
        serial::write(" context=");
        serial::hex(page(pages.output) + self.layout.context_bytes * u64::from(dci));
        serial::write(" report=");
        serial::hex(page(pages.endpoint_buffer));
        serial::write("\n");
        Ok(())
    }
    fn bind_slot(
        &mut self,
        handle: SlotHandle,
        port: u8,
        address: u32,
        class: slots::Class,
    ) -> Result<(), XhciError> {
        let (consumer, name) = match class {
            slots::Class::Keyboard => (Some(slots::Consumer::Keyboard), "keyboard"),
            slots::Class::Mouse => (Some(slots::Consumer::Pointer), "mouse"),
            slots::Class::IsoOut => (Some(slots::Consumer::Pcm), "iso-out"),
        };
        if !self.slots.bind(handle, class, consumer) {
            return self.fail(XhciError::StaleSlot(handle.id()));
        }
        let _ = writeln!(
            serial::Serial,
            "XHCI SLOT BOUND slot={} port={port} address={address} class={name}",
            handle.id()
        );
        Ok(())
    }
}

impl Runtime {
    fn submit_slot_command(
        &mut self,
        target: Auxiliary,
        operation: SlotOperation,
        trb: [u32; 4],
    ) -> Result<(), XhciError> {
        assert!(self.slot_command.is_none());
        self.controller.ownership_holds()?;
        let pointer = self.controller.submit_command(trb, true);
        self.slot_command = Some(PendingSlotCommand {
            target,
            operation,
            pointer,
            kind: rules::trb_type(trb[3]),
            tick: ticks(),
            tsc: unsafe { core::arch::x86_64::_rdtsc() },
        });
        Ok(())
    }

    fn retirement_step(
        &mut self,
        target: Auxiliary,
        plan: slots::Retirement,
    ) -> Result<(), XhciError> {
        if let Some(command) = plan.command() {
            let trb = slot_command(target.handle, command);
            self.submit_slot_command(target, SlotOperation::Retire(plan), trb)?;
        } else {
            let c = &mut self.controller;
            c.ownership_holds()?;
            c.finish_retirement(target.handle, &plan)?;
            let class = match target.class {
                slots::Class::Mouse => {
                    self.mouse = None;
                    "mouse"
                }
                slots::Class::IsoOut => {
                    self.audio
                        .take()
                        .expect("retiring ISO OUT binding")
                        .report_device_completion(c.function, "disable");
                    "iso-out"
                }
                slots::Class::Keyboard => unreachable!("secondary slot"),
            };
            let _ = writeln!(
                serial::Serial,
                "XHCI SLOT RETIRED slot={} port={} class={class}",
                target.handle.id(),
                target.port
            );
        }
        Ok(())
    }

    fn complete_slot_command(&mut self, event: Event) -> Result<(), XhciError> {
        let Some(pending) = self.slot_command.as_ref() else {
            return Err(XhciError::Unexpected(event));
        };
        let wait = Wait::Command {
            trb: pending.pointer,
        };
        let Verdict::Complete { code, slot, .. } = rules::judge(event, wait, (0, 0)) else {
            return Err(XhciError::Unexpected(event));
        };
        let confirmation = self.controller.confirm_command(
            pending.pointer,
            pending.kind,
            pending.target.handle.id(),
            code,
            slot,
        );
        if let Err(error) = confirmation {
            let target = pending.target;
            let command = match &pending.operation {
                SlotOperation::Retire(plan) => plan.command(),
                SlotOperation::StopPcm | SlotOperation::ResetPcmDequeue => None,
            };
            let slot_local = matches!(error, XhciError::Command { .. })
                && slot == pending.target.handle.id()
                && pending.kind == rules::TRB_STOP_ENDPOINT
                && target.class == slots::Class::Mouse
                && command.is_some_and(|command| {
                    self.mouse
                        .as_ref()
                        .filter(|mouse| mouse.handle == target.handle)
                        .is_some_and(|mouse| {
                            self.controller.slots.command_fault(
                                target.handle,
                                command,
                                code,
                                mouse.stopped,
                                mouse.halted,
                            ) == slots::FaultScope::Slot(target.handle)
                        })
                });
            if slot_local {
                self.slot_command.take();
                return self.quarantine_mouse(target, "command-completion");
            }
            return Err(error);
        }
        let pending = self.slot_command.take().unwrap();
        match pending.operation {
            SlotOperation::Retire(mut plan) => {
                if pending.target.class == slots::Class::Mouse
                    && let Some(mouse) = self.mouse.as_mut()
                    && plan.command() == Some(slots::Command::Stop(mouse.endpoint.dci()))
                    && let Some((pointer, _)) = mouse.td.take()
                {
                    let endpoint = mouse.endpoint.dci();
                    if !self
                        .controller
                        .slots
                        .retire_transfer(mouse.handle, endpoint, pointer)
                    {
                        return Err(XhciError::SlotRetirement(mouse.handle.id()));
                    }
                    let _ = writeln!(
                        serial::Serial,
                        "XHCI TD RETIRED slot={} dci={endpoint} trb={pointer:#x} generation={}",
                        mouse.handle.id(),
                        mouse.handle.generation(),
                    );
                }
                if pending.target.class == slots::Class::IsoOut {
                    let outstanding = self
                        .audio
                        .as_ref()
                        .is_some_and(|audio| !audio.reinitialized());
                    if !plan.confirm_drained(outstanding) {
                        return Err(XhciError::SlotRetirement(pending.target.handle.id()));
                    }
                } else {
                    plan.confirm();
                }
                self.retirement_step(pending.target, plan)?;
            }
            SlotOperation::StopPcm => {
                let audio = self.audio.as_mut().expect("settling PCM binding");
                let trb = audio.reset_dequeue(&self.controller)?;
                self.submit_slot_command(pending.target, SlotOperation::ResetPcmDequeue, trb)?;
            }
            SlotOperation::ResetPcmDequeue => {
                let audio = self.audio.as_mut().expect("settling PCM binding");
                audio.dequeue_confirmed(&self.controller)?;
            }
        }
        Ok(())
    }

    fn quarantine_mouse(&mut self, target: Auxiliary, reason: &str) -> Result<(), XhciError> {
        self.controller.ownership_holds()?;
        if target.class != slots::Class::Mouse
            || !self
                .controller
                .slots
                .quarantine_slot(target.handle, notify_slot_closed)
        {
            return Err(XhciError::StaleSlot(target.handle.id()));
        }
        self.mouse = None;
        let _ = writeln!(
            serial::Serial,
            "XHCI SLOT QUARANTINED slot={} class=mouse reason={reason} statics=reserved",
            target.handle.id(),
        );
        Ok(())
    }

    fn begin_retirement(
        &mut self,
        target: Auxiliary,
        stopped: Option<u8>,
        halted: Option<u8>,
    ) -> Result<(), XhciError> {
        let handle = target.handle;
        let mut plan = self.controller.idle_ep0_retirement(handle)?;
        if let Some(endpoint) = stopped {
            plan.endpoint_already_stopped(endpoint);
        }
        if let Some(endpoint) = halted
            && !plan.endpoint_halted(endpoint)
        {
            self.controller.quarantine_slots();
            return Err(XhciError::SlotRetirement(handle.id()));
        }
        if !self
            .controller
            .slots
            .fence_consumer(handle, notify_slot_closed)
        {
            return Err(XhciError::StaleSlot(handle.id()));
        }
        if let Err(error) = self.retirement_step(target, plan) {
            self.controller.quarantine_slots();
            return Err(error);
        }
        Ok(())
    }

    fn slot_handle(&self) -> Result<SlotHandle, XhciError> {
        self.slot
            .filter(|&handle| self.controller.slots.live(handle))
            .ok_or(XhciError::StaleSlot(self.slot.map_or(0, SlotHandle::id)))
    }

    fn set_phase(&mut self, phase: Phase) {
        if self.direct_console && matches!(phase, Phase::Fenced | Phase::Quarantined | Phase::Clean)
        {
            crate::bind::revoke_console();
        }
        self.phase = phase;
        self.phase_tick = ticks();
        self.phase_tsc = unsafe { core::arch::x86_64::_rdtsc() };
        if phase == Phase::Fenced {
            // Preserve the three existing phase caps and include the time
            // between phases in a single retirement window.
            self.stop_deadline = Some(PollDeadline::new(
                self.phase_tick,
                self.phase_tsc,
                3 * (HALT_TICKS + 1),
                3 * (STOP_TSC + 1),
            ));
        }
        let _ = writeln!(serial::Serial, "USB KEYBOARD STATE {phase:?}");
    }

    fn fence_input(&mut self, reason: &str) {
        if !matches!(
            self.phase,
            Phase::Running | Phase::Recovering | Phase::Watching
        ) {
            return;
        }
        if !self.shutdown && reason != "processes finished" {
            serial::write(if self.recover {
                "USB input interrupted. Reconnect directly to the same controller. Wait for keyboard detection.\n"
            } else {
                "USB input interrupted. Automatic restart unavailable. Try PS/2 or restart.\n"
            });
        }
        serial::write("USB KEYBOARD FENCED reason=");
        serial::write(reason);
        serial::write("\n");
        if self.input == Input::Keyboard {
            crate::syscalls::keyboard::source_live(false);
        }
        self.reports.fence();
        self.controller.fail_slots();
        self.set_phase(Phase::Fenced);
    }

    fn fence_power(&mut self, port: u8, reason: &str) {
        if !matches!(
            self.phase,
            Phase::Running | Phase::Recovering | Phase::Watching
        ) {
            return;
        }
        self.watch_power.advance(ticks());
        if let Some(port) = self.watch_power.unavailable(port) {
            recovery::power_refused(port);
        }
        self.fence_input(reason);
    }

    fn quarantine(&mut self) {
        // No register/configuration access: ownership may already be lost.
        xhci_interrupt::STATE.retire();
        if self.input == Input::Keyboard {
            crate::syscalls::keyboard::source_live(false);
        }
        self.reports.fence();
        self.controller.quarantine_slots();
        self.set_phase(Phase::Quarantined);
        serial::write(
            "USB input stopped. Unable to confirm controller shutdown. Restart required.\nUSB KEYBOARD QUARANTINED statics=reserved stop=unconfirmed bme-readback=unobserved\n",
        );
        self.retire_if(absd_kernel::xhci_contain::By::Driver);
    }

    /// A contained controller's surface ends with a quarantine the driver
    /// started: the registration is dropped (every later arm refused) and
    /// the next operator poll blocks its DTE. Owner ruling 2026-12-04 (P4):
    /// Bus Master Enable is cleared only after legitimate ownership and a
    /// confirmed `xhci_quiesce` `Quiesced`; this quarantine makes no
    /// register access, confirms neither, and leaves the bit behind the
    /// blocked DTE (formerly HOLES H-QUARANTINE-BME, where the retire
    /// cleared it). The operator's own R1 does not retire here: R2 is its
    /// next step.
    fn retire_if(&self, by: absd_kernel::xhci_contain::By) {
        if crate::contain::active() && absd_kernel::xhci_contain::quarantine_retires(by) {
            crate::contain::retire_xhci(self.controller.function);
            // Never from this quarantine, which confirms no quiescence; and
            // then only through the stop authority's token.
            if absd_kernel::xhci_contain::quarantine_clears_bus_master(by, false)
                && let Ok(token) = crate::contain::stop(
                    absd_kernel::stop_authority::Path::XhciQuarantine,
                    self.controller.function,
                )
            {
                crate::contain::run(token, self.controller.function, || true);
            }
        }
    }

    /// [`Self::quarantine`] without the retirement: the operator's R1,
    /// which also turns the interrupt route off in configuration space
    /// (audit #6), so no storm outlives the ISR's retired fence.
    /// Codex review r3 #2: the route is closed in configuration space only
    /// while the device may be touched (`xhci_contain::interrupt_teardown`);
    /// after a loss or a terminal end the ISR's retired state alone fences
    /// it, on the kernel's side.
    fn quarantine_for_operator(&mut self) {
        use absd_kernel::xhci_contain::{Teardown, interrupt_teardown};
        let teardown = interrupt_teardown(crate::contain::device_touch_allowed(
            self.controller.function,
        ));
        if teardown == Teardown::Device
            && let Some(route) = self.controller.interrupt.as_mut()
        {
            route.close();
        }
        xhci_interrupt::STATE.retire();
        if self.input == Input::Keyboard {
            crate::syscalls::keyboard::source_live(false);
        }
        self.reports.fence();
        self.controller.quarantine_slots();
        self.set_phase(Phase::Quarantined);
        serial::write(
            "USB KEYBOARD QUARANTINED statics=reserved stop=unconfirmed bme-readback=unobserved by=operator\n",
        );
        if teardown == Teardown::Kernel {
            serial::write("USB KEYBOARD INTERRUPT route=kernel-retired device=untouched\n");
        }
        self.retire_if(absd_kernel::xhci_contain::By::Operator);
    }

    fn expired(&self) -> bool {
        ticks().wrapping_sub(self.phase_tick) > HALT_TICKS
            || unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(self.phase_tsc) > STOP_TSC
    }

    fn stop_expired(&self) -> bool {
        self.expired()
            || self.stop_deadline.is_some_and(|deadline| {
                deadline.expired(ticks(), unsafe { core::arch::x86_64::_rdtsc() })
            })
    }

    fn post(&mut self) -> Result<(), XhciError> {
        if let Some(inputs) = &mut self.local {
            return inputs.post(&mut self.controller);
        }
        assert_eq!(self.phase, Phase::Running);
        assert!(self.outstanding.is_none());
        let keyboard = self.keyboard.unwrap();
        let handle = self.slot_handle()?;
        let c = &mut self.controller;
        c.ownership_holds()?;
        let port = c.read32(c.portsc(self.port));
        if !rules::port_power_ready(port, c.layout.port_power_control) {
            self.fence_power(self.port, "port power unavailable");
            return Ok(());
        }
        if port & (rules::PORTSC_CCS | rules::PORTSC_PED) != rules::PORTSC_CCS | rules::PORTSC_PED {
            self.fence_input("disconnected");
            return Ok(());
        }
        let pages = c.slot_pages(handle)?;
        if self.input != Input::Keyboard {
            self.pointer_generation = crate::syscalls::display::pointer_generation();
        }
        self.outstanding = Some(post_interrupt_in(
            handle,
            keyboard.endpoint.dci(),
            self.input.transfer_bytes(keyboard.endpoint) as u8,
            &mut self.ring,
            pages,
            c,
        )?);
        Ok(())
    }

    fn running(&mut self) -> Result<(), XhciError> {
        let handle = self.slot_handle()?;
        self.controller.ownership_holds()?;
        if let Some(pending) = &self.slot_command
            && (ticks().wrapping_sub(pending.tick) > COMMAND_TICKS
                || unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(pending.tsc) > STOP_TSC)
        {
            return Err(XhciError::Timeout("secondary slot command"));
        }
        let port = self.controller.read32(self.controller.portsc(self.port));
        if !rules::port_power_ready(port, self.controller.layout.port_power_control) {
            self.fence_power(self.port, "port power unavailable");
            return Ok(());
        }
        if port & (rules::PORTSC_CCS | rules::PORTSC_PED) != rules::PORTSC_CCS | rules::PORTSC_PED {
            self.fence_input("disconnected");
            return Ok(());
        }
        let status = self.controller.status();
        if status & (USBSTS_HOST_SYSTEM_ERROR | USBSTS_HOST_CONTROLLER_ERROR | USBSTS_HALTED) != 0 {
            return Err(XhciError::ControllerError(status));
        }
        xhci_interrupt::STATE
            .check()
            .map_err(XhciError::Interrupt)?;
        if xhci_interrupt::STATE.snapshot().generation != self.generation {
            return Err(XhciError::Interrupt(xhci_irq::Error::Drain));
        }
        if self.slot_command.is_none() {
            if let Some(mouse) = self.mouse.as_ref()
                && (mouse.halted.is_some() || !mouse.target().connected(&self.controller))
            {
                let (target, halted) = (mouse.target(), mouse.halted);
                let idle = (halted.is_none() && mouse.td.is_none()).then_some(mouse.endpoint.dci());
                self.begin_retirement(target, idle, halted)?;
            } else if let Some(audio) = self.audio.as_mut() {
                let target = audio.target();
                if audio.closing() || !target.connected(&self.controller) {
                    audio.close();
                    let endpoint = audio.endpoint();
                    if audio.reinitialized() {
                        self.begin_retirement(target, Some(endpoint), None)?;
                    } else {
                        let trb = slot_command(target.handle, slots::Command::Stop(endpoint));
                        self.submit_slot_command(target, SlotOperation::StopPcm, trb)?;
                    }
                } else if audio.settling() {
                    let trb = slot_command(target.handle, slots::Command::Stop(audio.endpoint()));
                    self.submit_slot_command(target, SlotOperation::StopPcm, trb)?;
                }
            }
        }
        if self.observe
            && !self.idle_reported
            && self.outstanding.is_some()
            && !self.controller.event_available()
            && ticks().wrapping_sub(self.last_report_tick) >= 250
        {
            serial::write("USB KEYBOARD IDLE ticks=");
            serial::decimal(ticks().wrapping_sub(self.last_report_tick));
            serial::write(" outstanding=1 acknowledged=");
            serial::decimal(self.controller.events.seen());
            serial::write("\n");
            self.idle_reported = true;
        }
        if cfg!(feature = "fault-qualification")
            && self.test_race
            && !self.race_done
            && self.controller.event_available()
        {
            if self.race_deadline.is_none() {
                self.race_deadline = crate::syscalls::usb_keyboard_test_deadline();
                if let Some(deadline) = self.race_deadline {
                    serial::write("USB KEYBOARD TEST RACE HELD deadline=");
                    serial::decimal(deadline);
                    serial::write("\n");
                }
            }
            if let Some(deadline) = self.race_deadline {
                if ticks() < deadline {
                    return Ok(());
                }
                self.race_done = true;
                serial::write("USB KEYBOARD TEST RACE RELEASED tick=");
                serial::decimal(ticks());
                serial::write("\n");
            }
        }
        // Interrupt credit, the post-re-arm rescan and the bounded final
        // rescan are Controller::next_event's, shared with every consumer.
        let mut consumed = 0;
        for _ in 0..PUMP_EVENTS {
            self.controller.ownership_holds()?;
            let Next::Event(event) = self.controller.next_event()? else {
                break;
            };
            consumed += 1;
            match event {
                Event::PortStatusChange { port }
                    if port != 0 && port <= self.controller.layout.max_ports =>
                {
                    let at = self.controller.portsc(port);
                    let value = self.controller.read32(at);
                    self.controller.write32(
                        at,
                        rules::portsc_neutral(value) | (value & rules::PORTSC_CHANGES),
                    );
                    if port == self.port
                        && !rules::port_power_ready(
                            value,
                            self.controller.layout.port_power_control,
                        )
                    {
                        self.fence_power(port, "port power unavailable");
                        break;
                    }
                    if port == self.port && value & rules::PORTSC_CCS == 0 {
                        self.fence_input("disconnected");
                        break;
                    }
                }
                completion @ Event::CommandCompletion { .. } => {
                    if let Err(error) = self.complete_slot_command(completion) {
                        self.controller.quarantine_slots();
                        return Err(error);
                    }
                }
                transfer @ Event::Transfer {
                    slot,
                    endpoint,
                    trb,
                    code,
                    event_data,
                    ..
                } => {
                    if !event_data
                        && let Some(retired) = self
                            .controller
                            .slots
                            .take_stale_transfer(slot, endpoint, trb, code)
                    {
                        let _ = writeln!(
                            serial::Serial,
                            "XHCI TD STALE slot={slot} dci={endpoint} trb={trb:#x} generation={} code={code}",
                            retired.generation(),
                        );
                        continue;
                    }
                    let route = self.controller.slots.route(slot, endpoint);
                    if let Some(mouse) = self.mouse.as_mut()
                        && route == Some(mouse.handle)
                        && endpoint == mouse.endpoint.dci()
                    {
                        let retiring = self
                            .slot_command
                            .as_ref()
                            .is_some_and(|pending| pending.target.handle == mouse.handle);
                        // A device-reported halt retires the slot: Reset
                        // Endpoint for the halted DCI, Stop for the rest, then
                        // Disable Slot, each by receipt. Any other unmatched
                        // completion quarantines this live slot. Allowed late
                        // events for a retired TD were consumed above; an
                        // unrouted event after release quarantines the controller.
                        let completed = mouse.complete(&self.controller, transfer, retiring);
                        if completed.is_err() {
                            let target = mouse.target();
                            self.quarantine_mouse(target, "transfer-event")?;
                            continue;
                        }
                        let Some(code) = completed.unwrap() else {
                            continue;
                        };
                        let dci = mouse.endpoint.dci();
                        let confined =
                            self.controller
                                .slots
                                .transfer_fault(slot, endpoint, mouse.handle, dci)
                                == slots::FaultScope::Slot(mouse.handle)
                                && mouse.halted.is_none()
                                && match self.slot_command.as_mut() {
                                    // Keep an issued Stop intact and record
                                    // the halt for its completion. A future
                                    // Stop for this DCI becomes a Reset.
                                    Some(PendingSlotCommand {
                                        target,
                                        operation: SlotOperation::Retire(plan),
                                        ..
                                    }) if target.handle == mouse.handle => {
                                        plan.observe_halt_during_command(dci)
                                    }
                                    Some(pending) => pending.target.handle != mouse.handle,
                                    None => true,
                                };
                        if !confined {
                            return Err(XhciError::TransferRoute(transfer));
                        }
                        let _ = writeln!(
                            serial::Serial,
                            "USB MOUSE SLOT FAILED {:?} {transfer:?}",
                            hid::Error::CompletionCode(code)
                        );
                        mouse.halted = Some(dci);
                        continue;
                    }
                    if let Some(audio) = self.audio.as_mut()
                        && route == Some(audio.target().handle)
                        && endpoint == audio.endpoint()
                    {
                        // Slot and DCI alone do not identify a TD. Any event
                        // the ISO queue cannot attribute is controller-wide.
                        if let Err(error) = audio.complete(&self.controller, transfer) {
                            let _ = writeln!(
                                serial::Serial,
                                "USB ISO OUT SLOT FAILED {error:?} {transfer:?}"
                            );
                            return Err(XhciError::TransferRoute(transfer));
                        }
                        continue;
                    }
                    if route != Some(handle) || endpoint != self.keyboard.unwrap().endpoint.dci() {
                        return Err(XhciError::TransferRoute(transfer));
                    }
                    let pages = self.controller.slot_pages(handle)?;
                    let expected = self
                        .outstanding
                        .ok_or(XhciError::Keyboard(hid::Error::CompletionIdentity))?;
                    let device = self.keyboard.unwrap();
                    let length = if self.input == Input::Keyboard {
                        hid::completion(transfer, expected, handle.id(), endpoint)
                            .map_err(XhciError::Keyboard)?;
                        hid::REPORT_BYTES
                    } else {
                        hid::mouse_completion(
                            transfer,
                            expected,
                            handle.id(),
                            endpoint,
                            self.input.transfer_bytes(device.endpoint) as u8,
                            false,
                        )
                        .map_err(XhciError::Keyboard)?
                        .unwrap_or(0)
                    };
                    self.outstanding = None;
                    self.last_report_tick = ticks();
                    self.idle_reported = false;
                    self.controller.ownership_holds()?;
                    let value = self.controller.read32(self.controller.portsc(self.port));
                    if !rules::port_power_ready(value, self.controller.layout.port_power_control) {
                        self.fence_power(self.port, "port power unavailable");
                        break;
                    }
                    if value & (rules::PORTSC_CCS | rules::PORTSC_PED)
                        != rules::PORTSC_CCS | rules::PORTSC_PED
                    {
                        self.fence_input("disconnected");
                        break;
                    }
                    let mut bytes = [0; hid::REPORT_BYTES];
                    fence(Ordering::SeqCst);
                    let data = page(pages.endpoint_buffer) as *const u8;
                    for (n, byte) in bytes[..length].iter_mut().enumerate() {
                        *byte = unsafe { core::ptr::read_volatile(data.add(n)) };
                    }
                    if self.input != Input::Keyboard {
                        let generation = self.pointer_generation;
                        let event = match self.input {
                            Input::Keyboard => unreachable!(),
                            Input::BootMouse => self.pointer_reports.mouse(&bytes[..length]),
                            Input::QemuTablet => crate::framebuffer::summary().and_then(|screen| {
                                self.pointer_reports.tablet(
                                    generation,
                                    (screen.geometry.width as u32, screen.geometry.height as u32),
                                    &bytes[..length],
                                )
                            }),
                        };
                        if let Some(event) = event {
                            crate::syscalls::display::pointer_report(generation, event);
                        }
                        continue;
                    }
                    let (cursor, keypad) = crate::framebuffer::key_modes();
                    self.reports.set_terminal_modes(cursor, keypad);
                    let observation = self.reports.observe(&bytes);
                    let text_route = crate::syscalls::keyboard::observe(observation, ticks());
                    let text = match observation {
                        Ok(report) => Ok(report.text),
                        Err(_) if text_route => self.reports.translate(&bytes),
                        Err(error) => Err(error),
                    };
                    if let Ok(text) = text {
                        let accepted = if text_route {
                            serial::keyboard_input(text.bytes())
                        } else {
                            0
                        };
                        self.accepted_reports = self.accepted_reports.saturating_add(1);
                        if self.observe && accepted != 0 {
                            serial::write("USB KEYBOARD ENQUEUED bytes=");
                            serial::decimal(accepted as u64);
                            let (total, dropped) =
                                serial::input_counts(absd_kernel::console_input::Source::Keyboard);
                            serial::write(" total=");
                            serial::decimal(total);
                            serial::write(" dropped=");
                            serial::decimal(dropped);
                            serial::write("\n");
                        }
                    }
                }
                other => return Err(XhciError::Unexpected(other)),
            }
        }
        if let Some(audio) = self.audio.as_mut()
            && !audio.closing()
            && !audio.settling()
            && audio.timed_out()
        {
            self.controller.quarantine_slots();
            return Err(XhciError::Timeout("ISO OUT completion watchdog"));
        }
        self.max_events = self.max_events.max(consumed);
        if self.observe && consumed != 0 {
            serial::write("USB KEYBOARD PROGRESS tick=");
            serial::decimal(ticks());
            serial::write(" events=");
            serial::decimal(consumed as u64);
            serial::write(" acknowledged=");
            serial::decimal(self.controller.events.seen());
            serial::write("\n");
        }
        if self.phase == Phase::Running {
            if self.outstanding.is_none() {
                self.post()?;
            }
            if self.phase == Phase::Running
                && let Some(mouse) = self.mouse.as_mut()
                && !self
                    .slot_command
                    .as_ref()
                    .is_some_and(|pending| pending.target.handle == mouse.handle)
            {
                mouse.post(&mut self.controller)?;
            }
        }
        Ok(())
    }

    fn stop_step(&mut self) -> Result<(), XhciError> {
        let expired = self.stop_expired();
        let c = &mut self.controller;
        match self.phase {
            Phase::Fenced => {
                if expired {
                    self.quarantine();
                    return Ok(());
                }
                c.ownership_holds()?;
                let substitute = self.shutdown
                    && c.round == 2
                    && self.recovery_test.active() == KeyboardRecoveryTest::ResetTimeout;
                if substitute {
                    serial::write(
                        "USB KEYBOARD RECOVERY STOP RESET WAIT source=observation-substitution\n",
                    );
                    self.recovery_test = KeyboardRecoveryTest::None;
                }
                // A process-suite stop may arrive during asynchronous HCRST.
                // Wait across ticks for reset to finish before requesting halt.
                if c.read32(c.operational(OP_USBCMD)) & USBCMD_RESET != 0
                    || c.status() & USBSTS_NOT_READY != 0
                    || substitute
                {
                    return Ok(());
                }
                // Codex review r1 #3: the stop authority first. Refused,
                // nothing is written: the runtime quarantines with the
                // controller as it is.
                let decided = if c.dma_granted && self.recover && !self.shutdown {
                    c.recovery_stop()
                } else {
                    crate::contain::stop(Path::XhciShutdown, c.function)
                };
                if !self.shutdown_permit.authorized(decided) {
                    self.quarantine();
                    return Ok(());
                }
                c.write32(c.interrupter0(IR_IMAN), 1);
                self.cleanable &= c.read32(c.interrupter0(IR_IMAN)) & 2 == 0;
                let command = c.read32(c.operational(OP_USBCMD));
                c.write32(c.operational(OP_USBCMD), command & !USBCMD_INTE);
                self.cleanable &= c.read32(c.operational(OP_USBCMD)) & USBCMD_INTE == 0;
                c.ownership_holds()?;
                self.cleanable &= c.interrupt.as_mut().unwrap().disable().is_ok();
                c.ownership_holds()?;
                c.write32(
                    c.operational(OP_USBCMD),
                    command & !(USBCMD_INTE | USBCMD_RUN),
                );
                self.set_phase(Phase::Halting);
            }
            Phase::Halting => {
                c.ownership_holds()?;
                let halted = !expired && c.halted();
                if !halted && !expired {
                    return Ok(());
                }
                c.ownership_holds()?;
                // R4 with the permit taken before the halt was written.
                if let Some(token) = self.shutdown_permit.take() {
                    c.recovery_reclaim = crate::contain::run(token, c.function, || halted).1;
                }
                let dma_off = !pci::bus_master(c.function);
                let _ = c.status();
                if !halted || !dma_off || !self.cleanable {
                    self.quarantine();
                    return Ok(());
                }
                serial::write("USB KEYBOARD HALTED stop=device-reported bme-readback=clear\n");
                self.set_phase(Phase::Draining);
            }
            Phase::Draining => {
                let seen = xhci_interrupt::STATE.snapshot();
                let pending = c.interrupt.as_ref().unwrap().pending();
                if expired {
                    self.quarantine();
                    return Ok(());
                }
                c.ownership_holds()?;
                if !c.halted() || pci::bus_master(c.function) {
                    self.quarantine();
                    return Ok(());
                }
                let before = c.events.seen();
                if !events::drain_stopped(c, PUMP_EVENTS)? {
                    self.quiet = None;
                    return Ok(());
                }
                if before != c.events.seen() {
                    self.quiet = None;
                }
                if pending || self.quiet.is_some_and(|(_, before)| before != seen) {
                    self.quiet = None;
                }
                if !pending {
                    let (start, _) = *self.quiet.get_or_insert((ticks(), seen));
                    if ticks().wrapping_sub(start) >= 20 {
                        self.set_phase(Phase::Clean);
                        if self.observe {
                            report_irq("quiet", seen);
                        }
                        serial::write("USB KEYBOARD QUIET late=");
                        serial::decimal(seen.late);
                        serial::write(" max_events=");
                        serial::decimal(self.max_events as u64);
                        serial::write(" reports=");
                        serial::decimal(self.accepted_reports);
                        serial::write("\n");
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

pub(super) fn initialize(
    controller: Result<Option<pci::Function>, pci_selection::Error>,
    observe: bool,
    masked: bool,
    test_race: bool,
    recover: bool,
    recovery_test: KeyboardRecoveryTest,
    extra: ExtraDevices,
) {
    crate::debug_assert_interrupts_disabled();
    assert!(!crate::kernel_lock::active());
    assert!(unsafe { (*core::ptr::addr_of!(RUNTIME)).is_none() });
    if extra.direct_console {
        crate::bind::revoke_console();
        let Ok(request) = controller else {
            serial::write("Invalid USB controller selection. No substitute was selected.\n");
            return;
        };
        let Some(facts) = crate::bind::facts() else {
            return;
        };
        let mut candidates = facts
            .functions
            .iter()
            .filter(|f| {
                f.class == 0x0c0330
                    && request.is_none_or(|at| at == f.at)
                    && !facts
                        .request
                        .selected
                        .iter()
                        .any(|s| s.driver == "xhci" && s.at != f.at)
            })
            .peekable();
        while let Some(f) = candidates.next() {
            let at = f.at;
            let _ = writeln!(
                serial::Serial,
                "Checking USB controller {:02x}:{:02x}.{}",
                at.bus,
                at.device,
                at.function
            );
            if !crate::bind::trust_console(at) {
                serial::write(
                    "USB unavailable here. Cannot verify direct memory addresses or a supported interrupt route.\n",
                );
                continue;
            }
            serial::write(
                "USB devices are trusted with memory access on this computer.\nDevices may share access. Interrupts are not filtered. Independent reset is not guaranteed.\n",
            );
            // Only relinquish the quiescer's own claim after its stop.
            if !pci::bus_master(at) {
                pci::hand_over(at, "xhci-unbound");
            }
            let next = attempt(
                Ok(Some(at)),
                observe,
                masked,
                test_race,
                recover,
                recovery_test,
                extra,
                candidates.peek().is_some(),
            );
            crate::bind::revoke_console();
            if !next {
                return;
            }
        }
        serial::write(
            "No usable USB controller. Try PS/2 or restart after checking the keyboard connection.\n",
        );
        return;
    }
    attempt(
        controller,
        observe,
        masked,
        test_race,
        recover,
        recovery_test,
        extra,
        false,
    );
}

/// True only when the single interrupt route is available for another
/// controller. Probe errors precede route programming.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn attempt(
    controller: Result<Option<pci::Function>, pci_selection::Error>,
    observe: bool,
    masked: bool,
    test_race: bool,
    recover: bool,
    recovery_test: KeyboardRecoveryTest,
    extra: ExtraDevices,
    more: bool,
) -> bool {
    let plan = Plan {
        controller,
        interrupts: true,
        rounds: 1,
        fault: if masked {
            Fault::MaskedVector
        } else {
            Fault::None
        },
        hotplug: false,
        #[cfg(feature = "test-init")]
        firmware: None,
        #[cfg(feature = "test-init")]
        scratchpads: None,
        #[cfg(feature = "test-init")]
        pagesize: None,
        observe: false,
    };
    let mut c = match probe(plan, None) {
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
            serial::write(
                "USB controller could not start. Check firmware ownership and interrupt support.\n",
            );
            return true;
        }
    };
    c.events.set_trace(observe);
    let contained = crate::contain::active();
    let recover = if recover && !c.interrupt.as_ref().unwrap().runtime_capable() {
        serial::write(
            "USB KEYBOARD RECOVERY REFUSED reason=msix-vector-count stop_only=1\nAutomatic USB restart unavailable. Reboot after disconnect.\n",
        );
        false
    } else {
        recover
    };
    // Each retired controller consumes a distinct interrupt generation.
    c.round = xhci_interrupt::STATE.snapshot().generation as u32 + 1;
    if extra.local_hid {
        let start = c.start_with_port_policy(plan.fault, true);
        if let Err(error) = start {
            report("USB KEYBOARD INITIALIZATION FAILED ", error);
            c.quarantine_slots();
        }
        return install_runtime(
            c,
            Bindings::default(),
            extra,
            observe,
            test_race,
            recover,
            recovery_test,
            more,
        );
    }
    let select_mouse = extra.mouse || (cfg!(feature = "contain-qemu-fixture") && contained);
    let selection = (|| -> Result<Bindings, XhciError> {
        let mut bound = Bindings::default();
        c.start_with_port_policy(plan.fault, true)?;
        for port in 1..=c.layout.max_ports {
            c.drain()?;
            let value = c.read32(c.portsc(port));
            if !rules::port_power_ready(value, c.layout.port_power_control) {
                let _ = writeln!(
                    serial::Serial,
                    "USB KEYBOARD UNSUPPORTED port={port} reason=port-power portsc={value:08x}"
                );
                continue;
            }
            let speed = rules::port_speed(value);
            if value & rules::PORTSC_CCS == 0
                || !matches!(
                    speed,
                    rules::SPEED_LOW | rules::SPEED_FULL | rules::SPEED_HIGH
                )
            {
                continue;
            }
            let (handle, address, descriptor) = match c.enumerate(port) {
                Ok(device) => device,
                Err(error) if Controller::device_failure(&error) => {
                    report("USB KEYBOARD UNSUPPORTED descriptor=", error);
                    continue;
                }
                Err(error) => return Err(error),
            };
            if descriptor.class == 9
                && extra.primary == Input::Keyboard
                && bound.keyboard.is_none()
                && !select_mouse
                && extra.iso.is_none()
                && c.slots.limit() >= 2
            {
                match c.console_scan_hub(handle, port, speed) {
                    Ok(Some(child)) => {
                        bound.keyboard = Some(child);
                        break;
                    }
                    Ok(None) => {
                        c.disable_slot(handle)?;
                        continue;
                    }
                    Err(error) if Controller::device_failure(&error) => {
                        c.disable_slot(handle)?;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            let mouse_available = select_mouse && bound.mouse.is_none();
            let iso_selector = if bound.audio.is_none() && speed == rules::SPEED_FULL {
                extra.iso
            } else {
                None
            };
            match c.device_binding(
                handle,
                speed,
                (bound.keyboard.is_none() && extra.primary.accepts_device(descriptor))
                    .then_some(extra.primary),
                mouse_available,
                iso_selector,
            ) {
                Ok(Some(Binding::Keyboard(device))) => {
                    if let Err(error) = c
                        .boot_hid_configure(handle, port, speed, device, extra.primary)
                        .and_then(|_| {
                            c.bind_slot(handle, port, address, primary_class(extra.primary))
                        })
                    {
                        if Controller::device_failure(&error) {
                            c.disable_slot(handle)?;
                            continue;
                        }
                        return Err(error);
                    }
                    bound.keyboard = Some((port, handle, device));
                }
                Ok(Some(Binding::Mouse(device))) => {
                    if let Err(error) = c
                        .boot_hid_configure(handle, port, speed, device, Input::BootMouse)
                        .and_then(|_| c.bind_slot(handle, port, address, slots::Class::Mouse))
                    {
                        if Controller::device_failure(&error) {
                            c.disable_slot(handle)?;
                            continue;
                        }
                        return Err(error);
                    }
                    bound.mouse = Some(Mouse {
                        port,
                        handle,
                        endpoint: device.endpoint,
                        ring: Producer::new(TRANSFER_RING_TRBS),
                        td: None,
                        halted: None,
                        stopped: None,
                    });
                }
                Ok(Some(Binding::IsoOut(selection))) => {
                    match c.bind_iso_out(handle, port, address, selection) {
                        Ok(audio) => bound.audio = audio,
                        Err(error) if Controller::device_failure(&error) => {
                            c.disable_slot(handle)?;
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok(None) => {
                    serial::write("USB KEYBOARD UNSUPPORTED port=");
                    serial::decimal(u64::from(port));
                    serial::write(
                        "
",
                    );
                    c.disable_slot(handle)?;
                }
                Err(error) if Controller::device_failure(&error) => {
                    report("USB KEYBOARD UNSUPPORTED descriptor=", error);
                    c.disable_slot(handle)?;
                }
                Err(error) => return Err(error),
            }
            let occupied = u8::from(bound.keyboard.is_some())
                + u8::from(bound.mouse.is_some())
                + u8::from(bound.audio.is_some());
            if occupied == c.slots.limit()
                || (bound.keyboard.is_some()
                    && (!select_mouse || bound.mouse.is_some())
                    && (extra.iso.is_none() || bound.audio.is_some()))
            {
                break;
            }
        }
        if bound.keyboard.is_some() {
            c.route_proven()?;
        }
        Ok(bound)
    })();
    let chosen = match selection {
        Ok(value) => value,
        Err(error) => {
            report("USB KEYBOARD INITIALIZATION FAILED ", error);
            if c.slots.quarantined() || matches!(error, XhciError::TransferRoute(_)) || contained {
                c.quarantine_slots();
            }
            Bindings::default()
        }
    };
    install_runtime(
        c,
        chosen,
        extra,
        observe,
        test_race,
        recover,
        recovery_test,
        false,
    )
}

/// Keep runtime construction in a separate BSP boot frame from enumeration.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn install_runtime(
    controller: Controller,
    bound: Bindings,
    extra: ExtraDevices,
    observe: bool,
    test_race: bool,
    recover: bool,
    recovery_test: KeyboardRecoveryTest,
    more: bool,
) -> bool {
    let input = extra.primary;
    let (port, slot, keyboard) = bound
        .keyboard
        .map_or((0, None, None), |(p, s, k)| (p, Some(s), Some(k)));
    let mut runtime = Runtime {
        controller,
        direct_console: extra.direct_console,
        local: extra.local_hid.then(|| {
            // SAFETY: BSP, IF clear. The only preceding user was a candidate
            // dropped after verified retirement. CPU metadata only, never DMA.
            static mut INPUTS: local::Inputs = local::Inputs::EMPTY;
            let inputs = unsafe { &mut *core::ptr::addr_of_mut!(INPUTS) };
            inputs.reset();
            inputs
        }),
        keyboard,
        input,
        pointer_reports: UsbReports::new(),
        pointer_generation: 0,
        port,
        slot,
        mouse: bound.mouse,
        audio: bound.audio,
        slot_command: None,
        ring: Producer::new(TRANSFER_RING_TRBS),
        outstanding: None,
        reports: Reports::new(),
        phase: if bound.keyboard.is_some() {
            Phase::Running
        } else {
            Phase::Fenced
        },
        last_tick: None,
        phase_tick: ticks(),
        phase_tsc: unsafe { core::arch::x86_64::_rdtsc() },
        stop_deadline: None,
        generation: xhci_interrupt::STATE.snapshot().generation,
        quiet: None,
        cleanable: true,
        shutdown_permit: absd_kernel::xhci_contain::Shutdown::new(),
        observe,
        accepted_reports: 0,
        max_events: 0,
        test_race,
        race_deadline: None,
        race_done: false,
        last_report_tick: ticks(),
        idle_reported: false,
        recover,
        shutdown: false,
        successors: Window::new(XHCI),
        successor_due: None,
        watch_power: {
            // SAFETY: initialize runs once on the BSP with interrupts off
            // and RUNTIME empty. Only this runtime (including successors)
            // ever borrows this CPU-only table. Reset it off the boot stack.
            static mut POWER: rules::PortPowerRetry = rules::PortPowerRetry::new(0);
            let power = unsafe { &mut *core::ptr::addr_of_mut!(POWER) };
            power.reset(ticks());
            power
        },
        recovery: None,
        recovery_test,
    };
    if start_runtime(&mut runtime, extra.local_hid, more) {
        return true;
    }
    POINTER_RUNTIME.store(input != Input::Keyboard, Ordering::Relaxed);
    unsafe { *core::ptr::addr_of_mut!(RUNTIME) = Some(runtime) };
    false
}

// Keep discovery and posting temporaries out of the frame holding Runtime.
// True means this controller was stopped and enumeration can continue.
#[inline(never)]
fn start_runtime(runtime: &mut Runtime, local_hid: bool, more: bool) -> bool {
    // Revoked while the probe held it (src/xhci_contain.rs): the runtime
    // starts quarantined and is never posted, serviced or recovered.
    if contain_to_runtime(0) {
        runtime.quarantine_for_operator();
    } else if runtime.controller.slots.quarantined() {
        runtime.quarantine();
    } else if local_hid {
        match recovery::discover(runtime) {
            Err(error) => {
                report("USB KEYBOARD INITIALIZATION FAILED ", error);
                runtime.quarantine();
            }
            Ok(()) if runtime.phase != Phase::Running && more => {
                runtime.local.as_ref().unwrap().display();
                runtime.controller.fail_slots();
                let c = &mut runtime.controller;
                if matches!(c.shutdown_interrupts(), Ok(true))
                    && !pci::bus_master(c.function)
                    && matches!(events::drain_handoff(c), Ok(true))
                    && c.irq_quiet()
                    && c.ownership_holds().is_ok()
                    && c.halted()
                    && !pci::bus_master(c.function)
                    && !c.event_available()
                {
                    serial::write(
                        "No keyboard on this USB controller. Controller stopped, buffers retained. Trying the next one.\n",
                    );
                    return true;
                }
                serial::write(
                    "USB controller stop unconfirmed. Cannot reuse its interrupt. Restart required.\n",
                );
                runtime.quarantine();
            }
            Ok(()) => {}
        }
    } else if runtime.phase == Phase::Fenced {
        runtime.controller.fail_slots();
    }
    if runtime.phase == Phase::Running {
        if let Err(error) = runtime.post() {
            report("USB KEYBOARD INITIALIZATION FAILED ", error);
            if crate::contain::active() {
                runtime.quarantine();
            } else {
                runtime.fence_input("initial post");
            }
        } else {
            if runtime.observe {
                report_irq("running", xhci_interrupt::STATE.snapshot());
            }
            if runtime.input == Input::Keyboard {
                serial::write("USB KEYBOARD READY\n");
                if runtime.controller.dma_granted {
                    serial::write(
                        "USB memory access restricted. Interrupt delivery alone does not verify filtering.\n",
                    );
                }
            } else if runtime.phase == Phase::Running {
                POINTER_LIVE.store(true, Ordering::Relaxed);
                serial::write("USB POINTER READY\n");
            }
            if let Some(mouse) = runtime.mouse.as_mut() {
                match mouse.post(&mut runtime.controller) {
                    Ok(()) if mouse.td.is_some() => {
                        POINTER_LIVE.store(true, Ordering::Relaxed);
                        serial::write("USB MOUSE READY\n");
                    }
                    Ok(()) => {}
                    Err(error) => {
                        report("USB MOUSE INITIALIZATION FAILED ", error);
                        runtime.quarantine();
                    }
                }
            }
        }
    } else {
        serial::write(if runtime.recover && runtime.phase != Phase::Quarantined {
            "USB KEYBOARD UNAVAILABLE. Trying again. Connect a keyboard directly to this controller.\n"
        } else {
            "USB KEYBOARD UNAVAILABLE. Try another input or restart with a connected keyboard.\n"
        });
    }
    false
}

fn primary_class(input: Input) -> slots::Class {
    if input == Input::Keyboard {
        slots::Class::Keyboard
    } else {
        slots::Class::Mouse
    }
}

static POINTER_RUNTIME: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(super) fn pointer_runtime() -> bool {
    POINTER_RUNTIME.load(Ordering::Relaxed)
}

static POINTER_LIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(super) fn pointer_status() -> bool {
    POINTER_LIVE.load(Ordering::Relaxed)
}

pub(super) fn pointer_lost() {
    if POINTER_LIVE.swap(false, Ordering::Relaxed) {
        crate::syscalls::display::pointer_lost();
    }
}

fn post_interrupt_in(
    handle: SlotHandle,
    dci: u8,
    length: u8,
    producer: &mut Producer,
    pages: SlotPointers,
    c: &Controller,
) -> Result<u64, XhciError> {
    let ring = pages.endpoint_ring;
    let claim = producer.claim();
    zero(pages.endpoint_buffer);
    let data = page(pages.endpoint_buffer);
    // Initialize link before publishing the last TD's cycle bit.
    if let Some(cycle) = claim.link {
        write_trb(ring, producer.link_index(), link_trb(ring, cycle));
    }
    write_trb(
        ring,
        claim.index,
        [
            data as u32,
            (data >> 32) as u32,
            u32::from(length),
            with_cycle(
                rules::control(rules::TRB_NORMAL) | rules::TRB_IOC | rules::TRB_ISP,
                claim.cycle,
            ),
        ],
    );
    c.ownership_holds()?;
    c.doorbell(handle.id(), u32::from(dci));
    Ok(page(ring) + claim.index as u64 * rules::TRB_BYTES)
}

/// The boot log may have scrolled off the display during process setup.
/// Snapshot only CPU state on the BSP before the first user instruction.
/// Do not re-enter the hardware to explain why it failed.
pub(super) fn console_handoff(requires_grant: bool) {
    crate::kernel_lock::assert_bsp_device_access();
    crate::debug_assert_interrupts_disabled();
    let Some(runtime) = (unsafe { &*core::ptr::addr_of!(RUNTIME) }).as_ref() else {
        if requires_grant {
            serial::write(
                "USB input unavailable. The requested memory isolation is not in place or the controller could not start.\n",
            );
        } else if crate::bind::facts()
            .is_some_and(|f| f.request.selected.iter().any(|s| s.driver == "xhci"))
        {
            serial::write(
                "Selected USB input unavailable. No other controller will be selected.\n",
            );
        } else {
            serial::write(
                "No usable USB controller. Check firmware ownership, memory addressing and interrupt support.\n",
            );
        }
        serial::write("Try PS/2 or restart with a working keyboard.\n");
        return;
    };
    let c = &runtime.controller;
    serial::write("USB controller ");
    report_bdf(c.function);
    if c.dma_granted && crate::amdvi_hw::contain::console_peers(c.function) {
        serial::write(
            " uses restricted DMA. Neighboring devices are trusted. Independent isolation and reset are unavailable.\n",
        );
    } else if !c.dma_granted {
        serial::write(
            " shares memory access. Interrupt filtering and independent reset are not guaranteed.\nUSB devices are trusted with memory access on this computer.\n",
        );
    } else {
        serial::write(
            " requested restricted memory access. Interrupt filtering is not verified by typing.\n",
        );
    }
    if let Some(inputs) = &runtime.local {
        inputs.display();
    }
    match runtime.phase {
        Phase::Running => {
            let _ = writeln!(
                serial::Serial,
                "USB keyboard on port {}. Waiting for input. Interrupts received={}",
                runtime.port,
                xhci_interrupt::STATE.snapshot().delivered()
            );
        }
        Phase::Quarantined => {
            serial::write("USB stopped. Controller shutdown unconfirmed. Restart required.\n")
        }
        _ if runtime.recover => serial::write(
            "USB keyboard not ready. Trying again. Connect directly to this controller.\n",
        ),
        _ => {
            serial::write("USB input unavailable. Try PS/2 or restart with a keyboard connected.\n")
        }
    }
}

/// Snapshot once before SIPI, after the probe has released its borrow.
pub(super) fn console() -> Option<absd_kernel::operator_policy::UsbConsole> {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    // SAFETY: still single-CPU with interrupts disabled, outside the pump.
    let r = unsafe { &*core::ptr::addr_of!(RUNTIME) }.as_ref()?;
    let c = &r.controller;
    Some(absd_kernel::operator_policy::UsbConsole {
        destination: c
            .interrupt
            .as_ref()
            .expect("keyboard interrupt route")
            .destination(),
        remapped: c.dma_granted.then(crate::amdvi_hw::bsp_apic_id),
        local_recovery: r.local.is_some()
            && r.recover
            && r.recovery.is_some()
            && matches!(r.phase, Phase::Running | Phase::Watching),
    })
}

pub(super) fn installed() -> bool {
    crate::kernel_lock::assert_bsp_device_access();
    // BSP scheduler, IF clear and no outstanding runtime borrow.
    unsafe { (*core::ptr::addr_of!(RUNTIME)).is_some() }
}

pub(super) fn progress() {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    let storage = unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) };
    let Some(runtime) = storage.as_mut() else {
        crate::syscalls::keyboard::source_live(false);
        return;
    };
    assert!(crate::kernel_lock::active());
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    if runtime.phase == Phase::Clean && runtime.recover && !runtime.shutdown {
        recovery::poll_successor(runtime, ticks());
    }
    if runtime.input == Input::Keyboard {
        if let Some(inputs) = &runtime.local {
            crate::syscalls::keyboard::local_attachment(
                runtime.phase == Phase::Running && inputs.boot_live(),
            );
        } else {
            crate::syscalls::keyboard::source_live(runtime.phase == Phase::Running);
        }
    }
    if matches!(runtime.phase, Phase::Clean | Phase::Quarantined) {
        return;
    }
    let now = ticks();
    if runtime.last_tick == Some(now) {
        if matches!(
            runtime.phase,
            Phase::Fenced | Phase::Halting | Phase::Draining
        ) && runtime.expired()
        {
            serial::write("USB stop clock stalled. Retaining controller memory.\n");
            runtime.quarantine();
            return;
        }
        if matches!(
            runtime.phase,
            Phase::Running | Phase::Recovering | Phase::Watching
        ) && runtime
            .recovery
            .as_ref()
            .is_some_and(|recovery| recovery.clock_stalled(runtime.phase_tsc))
        {
            // A stalled PIT cannot pace another recovery or stop phase.
            // Preserve the existing quarantine rule for active DMA storage.
            report(
                "USB KEYBOARD FAILED ",
                XhciError::Timeout("keyboard recovery clock stalled"),
            );
            runtime.quarantine();
            return;
        }
        // A repeated PIT tick must not strand a secondary slot's Stop
        // Endpoint, Disable Slot or PCM settlement command: its TSC
        // deadline still applies, with the same quarantine as running().
        if runtime.phase == Phase::Running
            && let Some(pending) = &runtime.slot_command
            && unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(pending.tsc) > STOP_TSC
        {
            report(
                "USB KEYBOARD FAILED ",
                XhciError::Timeout("secondary slot command clock stalled"),
            );
            runtime.quarantine();
        }
        if !matches!(
            runtime.phase,
            Phase::Fenced | Phase::Halting | Phase::Draining
        ) || !runtime.stop_expired()
        {
            return;
        }
        // Service expiry without waiting for the next PIT interrupt. In
        // Halting, stop_step settles the outstanding permit as unconfirmed.
    }
    runtime.last_tick = Some(now);
    runtime.watch_power.advance(now);
    // One pass per tick, <=8 events with fixed register operations, or one
    // stop phase. Secondary slot retirement shares this budget and never blocks.
    let result = match runtime.phase {
        Phase::Running if runtime.local.is_none() => runtime.running(),
        Phase::Running | Phase::Recovering | Phase::Watching => {
            let mut recovery = runtime.recovery.take().unwrap();
            let before = runtime.controller.events.seen();
            let result = recovery.progress(runtime).and_then(|()| {
                if runtime.phase == Phase::Running
                    && let Some(inputs) = &mut runtime.local
                {
                    inputs.service(&mut runtime.controller)?;
                }
                Ok(())
            });
            if result.is_err() && recovery.retiring() {
                runtime.controller.quarantine_slots();
            }
            let events = runtime.controller.events.seen() - before;
            assert!(events <= PUMP_EVENTS as u64);
            if runtime.local.is_none() && runtime.observe && events != 0 {
                let _ = writeln!(
                    serial::Serial,
                    "USB KEYBOARD RECOVERY PROGRESS tick={} events={events} acknowledged={}",
                    ticks(),
                    runtime.controller.events.seen()
                );
            }
            runtime.max_events = runtime.max_events.max(events as usize);
            if matches!(runtime.phase, Phase::Recovering | Phase::Watching)
                || (runtime.local.is_some() && runtime.phase == Phase::Running)
            {
                runtime.recovery = Some(recovery);
            }
            result
        }
        _ => runtime.stop_step(),
    };
    if let Err(error) = result {
        report("USB KEYBOARD FAILED ", error);
        if crate::contain::active()
            || runtime.slot_command.is_some()
            || matches!(error, XhciError::Keyboard(hid::Error::CompletionCode(code))
                if runtime.phase != Phase::Running || runtime.input != Input::Keyboard || !hid::keyboard_restart(code))
            || runtime.controller.slots.quarantined()
            || matches!(
                error,
                XhciError::TransferRoute(_)
                    | XhciError::ControllerError(_)
                    | XhciError::Malformed(_)
                    | XhciError::Timeout(_)
                    | XhciError::Unexpected(_)
                    | XhciError::EventStorm
                    | XhciError::StaleSlot(_)
                    | XhciError::OwnershipLost(_)
                    | XhciError::Keyboard(
                        hid::Error::RetirementUncertain
                            | hid::Error::ResetTimeout
                            | hid::Error::CompletionIdentity
                            | hid::Error::CompletionResidual(_)
                    )
                    | XhciError::Interrupt(
                        xhci_irq::Error::Drain
                            | xhci_irq::Error::Readback
                            | xhci_irq::Error::Interrupters { .. }
                    )
                    | XhciError::Refused(_)
                    | XhciError::UnsupportedSpeed(_)
            )
            || !matches!(
                runtime.phase,
                Phase::Running | Phase::Recovering | Phase::Watching
            )
        {
            runtime.quarantine();
        } else {
            // Descriptor failures precede assignment of the bound port.
            // Watching has no current candidate to charge for a power loss.
            let port = match runtime.phase {
                Phase::Running => runtime.port,
                Phase::Recovering => runtime
                    .recovery
                    .as_ref()
                    .map_or(0, |recovery| recovery.current_port()),
                _ => 0,
            };
            if port != 0
                && port <= runtime.controller.layout.max_ports
                && runtime.controller.ownership_holds().is_ok()
                && !rules::port_power_ready(
                    runtime.controller.read32(runtime.controller.portsc(port)),
                    runtime.controller.layout.port_power_control,
                )
            {
                runtime.fence_power(port, "port power unavailable");
            } else {
                runtime.fence_input("runtime fault");
            }
        }
    }
}

pub(super) fn stop_before_finish() -> bool {
    crate::kernel_lock::assert_bsp_device_access();
    let Some(runtime) = (unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }).as_mut() else {
        return false;
    };
    runtime.shutdown = true;
    if matches!(
        runtime.phase,
        Phase::Recovering | Phase::Running | Phase::Watching
    ) && let Some(recovery) = runtime.recovery.as_ref()
    {
        recovery.report_stop(runtime.generation);
        if recovery.retiring() {
            runtime.quarantine();
            return false;
        }
    }
    if matches!(
        runtime.phase,
        Phase::Running | Phase::Recovering | Phase::Watching
    ) {
        runtime.fence_input("processes finished");
    }
    let pending = matches!(
        runtime.phase,
        Phase::Fenced | Phase::Halting | Phase::Draining | Phase::Recovering
    );
    if !pending && runtime.observe {
        report_irq("final", xhci_interrupt::STATE.snapshot());
    }
    pending
}

/// After scheduler withdrawal, on the BSP, no successor may start. A
/// completed halt by itself is insufficient until the final event drain.
pub(super) fn quiet_at_exit() -> bool {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe { &*core::ptr::addr_of!(RUNTIME) }
        .as_ref()
        .is_none_or(|runtime| runtime.shutdown && runtime.phase == Phase::Clean)
}

/// R1 of a contained controller's revocation: the runtime is quarantined
/// (no register access), so nothing services, posts or recovers again.
pub(super) fn contain_close() {
    crate::kernel_lock::assert_bsp_device_access();
    if let Some(runtime) = (unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }).as_mut()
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
pub(super) fn contain_stop() -> Option<bool> {
    crate::kernel_lock::assert_bsp_device_access();
    let runtime = (unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }).as_mut()?;
    let c = &mut runtime.controller;
    if c.ownership_holds().is_err() {
        return None;
    }
    let halted = c.halted() || c.halt();
    let _ = writeln!(
        serial::Serial,
        "XHCI CONTAIN STOPPED holder=runtime halted={} bus_master={}",
        if halted { "yes" } else { "no" },
        u8::from(pci::bus_master(c.function))
    );
    Some(halted)
}
