//! Installed console discovery, shared by boot and verified successors.
//! Each transition submits at most one command or EP0 transfer. A hub
//! remains addressed in its own slot during child enumeration and watch.
use super::*;
use absd_kernel::usb_hub::{Hub, Route};
use local::Parent;

#[derive(Default)]
pub(super) struct Scan {
    pub route: Route,
    pub parent: Option<Parent>,
    child: u8,
    polls: u8,
    next: u8,
    watch: bool,
    pub kind: Option<&'static str>,
    pub resume: Option<Step>,
    pub failed: bool,
    timeout: Option<SlotHandle>,
    pub composite: bool,
}

impl Scan {
    pub(super) fn reset_for_root(&mut self) {
        *self = Self {
            watch: self.watch,
            ..Self::default()
        };
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Stage {
    Configured,
    Report(Keyboard, bool, u16),
    Protocol,
    Idle,
    Endpoints,
    HubHeader,
    HubConfigured,
    HubDescriptor,
    HubContext,
    Power,
    SetPower,
    Settle,
    Status,
    ClearReset,
    ClearChange,
    Reset,
    Poll,
    Check,
    Acknowledge,
    Resume,
    Ready,
    ChildDisabled,
    Recheck,
}

impl Recovery {
    pub(super) fn next_root(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        if !self.scan.watch
            && self.port < r.controller.layout.max_ports
            && (r.local.is_some() || r.controller.slots.available() > 0)
        {
            self.advance(r, Step::Scan(self.port + 1));
            return Ok(());
        }
        self.scan = Scan::default();
        r.slot = None;
        if let Some(ch) = r
            .local
            .as_ref()
            .and_then(|inputs| inputs.channels.iter().flatten().find(|ch| ch.live))
        {
            r.slot = Some(ch.slot);
            r.port = ch.port;
            r.keyboard = Some(ch.k);
            if r.phase != Phase::Running {
                r.controller.route_proven()?;
                r.set_phase(Phase::Running);
                if let Some(port) = r.watch_power.bound(r.port) {
                    power_refused(port);
                }
                if crate::kernel_lock::active() {
                    let _ = writeln!(
                        serial::Serial,
                        "USB KEYBOARD REBOUND generation={} port={} slot={}",
                        r.generation,
                        r.port,
                        r.slot_handle()?.id()
                    );
                }
            }
            self.step = Step::Watch(self.cursor);
        } else {
            self.watching(r);
            self.step = Step::Watch(self.cursor);
        }
        Ok(())
    }

    pub(super) fn next_device(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        self.scan.route = Route::default();
        self.scan.next = 0;
        self.scan.composite = false;
        self.scan.kind = None;
        if let Some(parent) = self.scan.parent
            && self.scan.child < parent.hub.ports
        {
            self.scan.child += 1;
            return self.status_request(r, Stage::Status);
        }
        self.next_root(r)
    }

    pub(super) fn reject_control(
        &mut self,
        r: &mut Runtime,
        error: XhciError,
    ) -> Result<(), XhciError> {
        let _ = writeln!(
            serial::Serial,
            "USB device on port {} skipped. Control request failed: {error:?}",
            self.port
        );
        self.pending = None;
        self.scan.timeout = matches!(error, XhciError::Timeout(_)).then_some(r.slot_handle()?);
        self.scan.kind = Some(match error {
            XhciError::Short { .. } => "invalid descriptor length",
            XhciError::Timeout(_) => "device not responding (timeout)",
            XhciError::Transfer { code: 6 } => "transfer failed (stall)",
            _ => "device transfer failed",
        });
        self.disable(r)
    }

    // A single issued command at a time. Children retire before their hub.
    // The enabled endpoint mask and route remain live through Disable Slot.
    pub(super) fn detach(&mut self, r: &mut Runtime, resume: Step) -> Result<(), XhciError> {
        let child = self.scan.route.port;
        let inputs = r.local.as_mut().unwrap();
        if let Some(slot) = inputs.slot_at(self.port, (child != 0).then_some(child)) {
            r.slot = Some(slot);
            self.scan.resume = Some(resume);
            return self.retire(r);
        }
        if self.scan.failed {
            serial::record_only(|| {
                let _ = writeln!(
                    serial::Serial,
                    "USB KEYBOARD UNSUPPORTED port={}",
                    self.port
                );
            });
            let reason = self.scan.kind.unwrap_or("invalid descriptor");
            let c = &r.controller;
            let v = c.read32(c.portsc(self.port));
            let removed = v & (rules::PORTSC_CCS | rules::PORTSC_CSC) != rules::PORTSC_CCS;
            let outcome =
                if child == 0 && !removed && c.read32(c.portsc(self.port)) & rules::PORTSC_PED == 0
                {
                    "disabled"
                } else {
                    "isolated"
                };
            inputs.notice(
                self.port,
                child,
                if removed {
                    "device removed during setup"
                } else {
                    reason
                },
                outcome,
            );
            self.scan.failed = false;
            self.scan.timeout = None;
            if child != 0 && !removed {
                r.slot = self.scan.parent.map(|p| p.handle);
                return self.feature(r, 1, false, Stage::ChildDisabled);
            }
            return self.next_device(r);
        }
        inputs.notice(self.port, child, "device disconnected", "removed");
        self.scan.route = Route::default();
        self.advance(r, resume);
        Ok(())
    }

    pub(super) fn retire(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        let handle = r.slot_handle()?;
        let inputs = r.local.as_mut().unwrap();
        inputs.fence(handle, &mut r.reports);
        let mut plan = if inputs.has_output(handle) || self.scan.timeout == Some(handle) {
            r.controller
                .slots
                .retirement(handle)
                .ok_or(XhciError::StaleSlot(handle.id()))?
        } else {
            r.controller.idle_ep0_retirement(handle)?
        };
        // Unposted endpoints do not have a TD to stop. A halted IN can
        // also go straight to Disable Slot.
        for ch in inputs
            .channels
            .iter()
            .flatten()
            .filter(|ch| ch.slot == handle && ch.posted.is_none())
        {
            plan.endpoint_already_stopped(ch.k.endpoint.dci());
        }
        self.retirement = Some(plan);
        self.retirement_command(r, handle)
    }

    pub(super) fn watch_local(&mut self, r: &mut Runtime, port: u8) -> Result<(), XhciError> {
        let c = &r.controller;
        let value = c.read32(c.portsc(port));
        let controlled = c.layout.port_power_control;
        let i = usize::from(port);
        let inputs = r.local.as_ref().unwrap();
        let changed = rules::port_observation_changed(self.ports[i], value, controlled)
            || (inputs.slot_at(port, None).is_some() && value & rules::PORTSC_PED == 0);
        self.cursor = if port == c.layout.max_ports {
            1
        } else {
            port + 1
        };
        if changed || (self.deferred[i] && c.slots.available() > 0) {
            self.port = port;
            self.scan = Scan {
                watch: true,
                ..Scan::default()
            };
            if inputs.slot_at(port, None).is_some() {
                return self.detach(r, Step::Scan(port));
            }
            self.advance(r, Step::Scan(port));
            return Ok(());
        }
        if let Some(ch) = inputs.channels.iter().flatten().find(|ch| {
            ch.port == port
                && !ch.live
                && !inputs
                    .channels
                    .iter()
                    .flatten()
                    .any(|other| other.slot == ch.slot && other.live)
        }) {
            self.port = port;
            self.scan = Scan {
                watch: true,
                ..Scan::default()
            };
            self.scan.route.port = ch.child;
            self.scan.parent = inputs
                .hubs
                .iter()
                .flatten()
                .find(|p| p.root == port)
                .copied();
            self.scan.kind = Some("keyboard transfer failed");
            r.slot = Some(ch.slot);
            return self.disable(r);
        }
        if r.watch_power.request(ticks(), port, value, controlled) {
            c.write32(
                c.portsc(port),
                rules::portsc_neutral(value) | rules::PORTSC_PP,
            );
            self.advance(r, Step::WatchPowerWait(port));
            return Ok(());
        }
        if value & rules::PORTSC_CHANGES != 0 {
            c.write32(
                c.portsc(port),
                rules::portsc_neutral(value) | (value & rules::PORTSC_CHANGES),
            );
        }
        if port == c.layout.max_ports && self.poll_hub(r)? {
            return Ok(());
        }
        self.step = Step::Watch(self.cursor);
        Ok(())
    }

    pub(super) fn begin_interfaces(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        let n = usize::from(self.length);
        let bytes = self.bytes(r, n)?;
        self.scan.composite = bytes[4] > 1;
        let Some(k) =
            (0..bytes[4]).find_map(|i| hid::candidate(&bytes[..n], self.speed, i).map(|t| t.0))
        else {
            if bytes
                .get(9..15)
                .is_some_and(|d| d[0] >= 9 && d[1] == 4 && d[5] == 255)
            {
                self.scan.kind = Some("vendor device");
            } else {
                self.scan.kind = Some("unsupported device or invalid descriptor");
            }
            return self.disable(r);
        };
        r.local.as_mut().unwrap().config = bytes;
        self.scan.next = 0;
        self.control(
            r,
            hid::setup(0, 9, k.configuration.into(), 0, 0),
            0,
            Step::Local(Stage::Configured),
        )
    }

    fn next_interface(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        let handle = r.slot_handle()?;
        let inputs = r.local.as_ref().unwrap();
        let bytes = &inputs.config[..usize::from(self.length)];
        while self.scan.next < bytes[4] {
            let i = self.scan.next;
            self.scan.next += 1;
            if let Some((k, len, boot)) = hid::candidate(bytes, self.speed, i) {
                return self.control(
                    r,
                    hid::setup(0x81, 6, 0x2200, i.into(), len),
                    len,
                    Step::Local(Stage::Report(k, boot, len)),
                );
            }
        }
        let c = &r.controller;
        let (mask, entries) = inputs.configure(c, handle)?;
        if mask == 1 {
            return self.disable(r);
        }
        let input = c.dma_page(DmaPage::InputContext);
        unsafe {
            core::ptr::write_volatile(c.context(input, 0, 1), mask);
            for (n, v) in self
                .scan
                .route
                .context(self.port, self.speed, entries)
                .into_iter()
                .enumerate()
            {
                core::ptr::write_volatile(c.context(input, 1, n as u64), v);
            }
        }
        self.context_command(
            r,
            rules::TRB_CONFIGURE_ENDPOINT,
            Step::Local(Stage::Endpoints),
        )
    }

    #[inline(never)]
    fn report_descriptor(
        &mut self,
        r: &mut Runtime,
        k: Keyboard,
        boot: bool,
        len: u16,
    ) -> Result<(), XhciError> {
        let bytes = self.bytes(r, usize::from(len))?;
        let (layout, kind) = hid::Layout::inspect(&bytes[..usize::from(len)]);
        let Some(mut layout) = layout else {
            self.scan.kind = Some(kind.unwrap_or("invalid HID report"));

            return self.next_interface(r);
        };
        if boot {
            layout.use_boot();
        }
        let slot = r.slot_handle()?;
        if !r
            .local
            .as_mut()
            .unwrap()
            .add(slot, self.port, self.scan.route.port, k, layout, boot)
        {
            self.scan.kind = Some("keyboard exceeds interface or report limits");
        } else if boot {
            return self.control(
                r,
                hid::setup(0x21, 11, 0, k.interface.into(), 0),
                0,
                Step::Local(Stage::Protocol),
            );
        }
        self.next_interface(r)
    }

    pub(super) fn begin_hub(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        self.scan.kind = Some("unsupported hub");
        if self.scan.parent.is_some() || r.controller.slots.available() == 0 {
            return self.disable(r);
        }
        self.control(
            r,
            rules::get_descriptor_setup(2, 0, 9),
            9,
            Step::Local(Stage::HubHeader),
        )
    }

    fn status_request(&mut self, r: &mut Runtime, next: Stage) -> Result<(), XhciError> {
        r.slot = Some(self.scan.parent.unwrap().handle);
        self.control(
            r,
            hid::setup(0xa3, 0, 0, self.scan.child.into(), 4),
            4,
            Step::Local(next),
        )
    }

    fn feature(
        &mut self,
        r: &mut Runtime,
        feature: u16,
        set: bool,
        next: Stage,
    ) -> Result<(), XhciError> {
        self.control(
            r,
            hid::setup(
                0x23,
                if set { 3 } else { 1 },
                feature,
                self.scan.child.into(),
                0,
            ),
            0,
            Step::Local(next),
        )
    }

    fn status_word(&self, r: &Runtime) -> Result<u32, XhciError> {
        Ok(u32::from_le_bytes(
            self.bytes(r, 4)?[..4].try_into().unwrap(),
        ))
    }

    pub(super) fn poll_hub(&mut self, r: &mut Runtime) -> Result<bool, XhciError> {
        let Some(inputs) = &mut r.local else {
            return Ok(false);
        };
        if ticks() < inputs.due {
            return Ok(false);
        }
        inputs.due = ticks().saturating_add(250);
        for _ in 0..SLOTS {
            let i = inputs.next_hub;
            inputs.next_hub = (i + 1) % SLOTS;
            if let Some(parent) = inputs.hubs[i] {
                self.scan = Scan {
                    parent: Some(parent),
                    watch: true,
                    ..Scan::default()
                };
                self.port = parent.root;

                self.next_device(r)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn local_step(&mut self, r: &mut Runtime, stage: Stage) -> Result<(), XhciError> {
        use Stage::*;
        let handle = r.slot_handle()?;
        match stage {
            Recheck => self.status_request(r, Status)?,
            ChildDisabled => self.next_device(r)?,
            Configured | Idle => self.next_interface(r)?,
            Report(k, boot, len) => self.report_descriptor(r, k, boot, len)?,
            Protocol => self.control(
                r,
                hid::setup(0x21, 10, 0, (self.scan.next - 1).into(), 0),
                0,
                Step::Local(Idle),
            )?,
            Endpoints => {
                let c = &mut r.controller;
                let inputs = r.local.as_mut().unwrap();
                for ch in inputs
                    .channels
                    .iter_mut()
                    .flatten()
                    .filter(|ch| ch.slot == handle)
                {
                    ch.live = true;
                    c.enable_endpoint(handle, ch.k.endpoint.dci())?;
                    let _ = writeln!(
                        serial::Serial,
                        "USB keyboard slot={} interface={} boot={} bytes={}",
                        handle.id(),
                        ch.k.interface,
                        ch.boot,
                        ch.layout.length()
                    );
                    if ch.child != 0 {
                        let _ = writeln!(
                            serial::Serial,
                            "USB keyboard on hub root={} child={}",
                            ch.port,
                            ch.child
                        );
                    }
                }
                if !c.slots.bind(
                    handle,
                    slots::Class::Keyboard,
                    Some(slots::Consumer::Keyboard),
                ) {
                    return Err(XhciError::StaleSlot(handle.id()));
                }
                let (kind, outcome) = if self.scan.composite && self.scan.kind.is_some() {
                    (
                        "composite keyboard attached",
                        "non-keyboard interfaces ignored",
                    )
                } else {
                    ("keyboard", "attached")
                };
                inputs.notice(self.port, self.scan.route.port, kind, outcome);
                self.next_device(r)?;
            }
            HubHeader => {
                let cfg = self.bytes(r, 9)?;
                if cfg[0] != 9 || cfg[1] != 2 || cfg[5] == 0 || cfg[4] == 0 {
                    return self.disable(r);
                }
                self.control(
                    r,
                    hid::setup(0, 9, cfg[5].into(), 0, 0),
                    0,
                    Step::Local(HubConfigured),
                )?;
            }
            HubConfigured => self.control(
                r,
                hid::setup(0xa0, 6, 0x2900, 0, 7),
                7,
                Step::Local(HubDescriptor),
            )?,
            HubDescriptor => {
                let Some(hub) = Hub::parse(self.speed, &self.bytes(r, 7)?[..7]) else {
                    return self.disable(r);
                };
                let parent = Parent {
                    handle,
                    hub,
                    root: self.port,
                };
                self.scan.parent = Some(parent);
                let c = &r.controller;
                let input = c.dma_page(DmaPage::InputContext);
                zero(input);
                unsafe {
                    core::ptr::write_volatile(c.context(input, 0, 1), 1);
                    for (n, v) in hub.context(self.port, self.speed).into_iter().enumerate() {
                        core::ptr::write_volatile(c.context(input, 1, n as u64), v);
                    }
                }
                self.context_command(r, rules::TRB_CONFIGURE_ENDPOINT, Step::Local(HubContext))?;
            }
            HubContext => {
                r.local.as_mut().unwrap().hubs[usize::from(handle.id() - 1)] = self.scan.parent;
                r.local
                    .as_mut()
                    .unwrap()
                    .notice(self.port, 0, "hub", "attached");
                self.scan.child = 1;
                self.status_request(r, Power)?;
            }
            Power if self.status_word(r)? & 0x108 == 0 => self.feature(r, 8, true, SetPower)?,
            Power | SetPower => {
                if self.scan.child < self.scan.parent.unwrap().hub.ports {
                    self.scan.child += 1;
                    self.status_request(r, Power)?;
                } else {
                    self.advance(r, Step::Local(Settle));
                }
            }
            Settle => {
                if ticks().wrapping_sub(r.phase_tick)
                    >= self.scan.parent.unwrap().hub.power_ms + 100
                {
                    self.scan.child = 0;
                    self.next_device(r)?;
                }
            }
            Status => {
                let status = self.status_word(r)?;
                let inputs = r.local.as_mut().unwrap();
                if inputs.slot_at(self.port, Some(self.scan.child)).is_some() {
                    if status & 0x1000b == 3 {
                        return self.next_device(r);
                    }
                    serial::user_line("USB keyboard hub child changed.\n");
                    self.scan.route.port = self.scan.child;
                    return self.detach(r, Step::Local(Stage::Recheck));
                }
                if status & 9 != 1 {
                    if !self.scan.watch
                        && self.scan.child == self.scan.parent.unwrap().hub.ports
                        && !inputs
                            .channels
                            .iter()
                            .flatten()
                            .any(|ch| ch.port == self.port)
                    {
                        inputs.notice(
                            self.port,
                            0,
                            "hub",
                            "no keyboard attached, not used for input",
                        );
                    }
                    self.next_device(r)?;
                } else if status & (1 << 16) == 0 && self.scan.watch {
                    self.next_device(r)?;
                } else if r.controller.slots.available() == 0 {
                    inputs.notice(
                        self.port,
                        self.scan.child,
                        "device",
                        "skipped, no free slots",
                    );
                    self.next_device(r)?;
                } else if status & (1 << 20) != 0 {
                    self.feature(r, 20, false, ClearReset)?;
                } else if status & (1 << 16) != 0 {
                    self.feature(r, 16, false, ClearChange)?;
                } else {
                    self.feature(r, 4, true, Reset)?;
                }
            }
            ClearReset => self.feature(r, 16, false, ClearChange)?,
            ClearChange => self.feature(r, 4, true, Reset)?,
            Reset => {
                self.scan.polls = 0;
                self.advance(r, Step::Local(Poll));
            }
            Poll if ticks().wrapping_sub(r.phase_tick) >= 10 => self.status_request(r, Check)?,
            Check => {
                let status = self.status_word(r)?;
                self.scan.polls += 1;
                if status & 9 != 1 {
                    self.next_device(r)?;
                } else if status & (1 << 20) != 0 && status & 16 == 0 {
                    self.feature(r, 20, false, Acknowledge)?;
                } else if self.scan.polls >= 50 {
                    serial::user_line("USB hub port reset timed out. Skipped.\n");
                    self.next_device(r)?;
                } else {
                    self.advance(r, Step::Local(Poll));
                }
            }
            Acknowledge => self.advance(r, Step::Local(Resume)),
            Resume if ticks().wrapping_sub(r.phase_tick) >= 10 => self.status_request(r, Ready)?,
            Resume | Poll => {}
            Ready => {
                let parent = self.scan.parent.unwrap();
                let Some(speed) = parent.hub.speed(self.status_word(r)? as u16) else {
                    return self.next_device(r);
                };
                let Some(route) = parent.hub.child(handle.id(), self.scan.child, speed) else {
                    return self.next_device(r);
                };
                self.scan.route = route;
                self.speed = speed;
                self.command(
                    r,
                    [0, 0, 0, rules::control(rules::TRB_ENABLE_SLOT)],
                    Step::Enabled,
                )?;
            }
        }
        Ok(())
    }
}
