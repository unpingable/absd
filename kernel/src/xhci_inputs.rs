//! Portable installer and installed console. One live IN per interface. No interrupt route.
//! Retain EP0 by slot (all interfaces share it) for lock LED output.
use super::*;

use absd_kernel::console_input::{Source, USB_INTERFACES as COUNT};
const STRIDE: usize = 128;
// Disable Slot orders previous events. Also alternate ring halves so
// a late TD from the immediately preceding slot cannot match the new IN.
fn ring_start(index: usize, generation: u64) -> usize {
    (index + (generation as usize & 1) * COUNT) * STRIDE
}
const _: () = assert!(COUNT <= u16::BITS as usize); // Inputs::retired
const _: () = assert!(2 * COUNT * STRIDE <= 4096 && TRANSFER_RING_TRBS * 16 <= STRIDE);
struct Input {
    generation: u64,
    port: u8,
    child: u8,
    slot: u8,
    k: Keyboard,
    layout: hid::Layout,
    raw: Option<hid::Reports>,
    ring: Producer,
    posted: Option<u64>,
    leds: Option<(u8, [u8; 8], usize)>,
    // A stopped TD is no longer outstanding. Keep its identity for one
    // matching late event until Disable Slot orders the old events away.
    retired_td: Option<u64>,
    stopping: bool,
    halted: bool,
}
struct Inputs {
    generations: [u64; 8],
    channels: [Option<Input>; COUNT],
    // Do not assign an old FIFO tag again until the consumer has seen
    // its absence and can purge the old incarnation.
    retired: u16,
    // EP0 is shared. Do not submit another output request to a stalled
    // control pipe, even through another interface on the same slot.
    led_refused: u8,
    control: [Producer; 8],
}
// BSP-only, like RUNTIME. Keep the descriptor plans off the boot stack.
// References are tied to the unique controller and never span device waits.
static mut INPUTS: [Inputs; INSTALLER_CONTROLLERS] = [const {
    Inputs {
        generations: [0; 8],
        channels: [const { None }; COUNT],
        retired: 0,
        led_refused: 0,
        control: [Producer::new(TRANSFER_RING_TRBS); 8],
    }
}; INSTALLER_CONTROLLERS];

impl Controller {
    pub(in super::super) fn slots(&self) -> u8 {
        self.layout
            .max_slots
            .min(absd_kernel::xhci_grant::packed_slots(
                self.layout.context_bytes,
            ))
    }

    fn inputs(&self) -> &Inputs {
        unsafe { &(*core::ptr::addr_of!(INPUTS))[self.bank] }
    }
    fn inputs_mut(&mut self) -> &mut Inputs {
        unsafe { &mut (*core::ptr::addr_of_mut!(INPUTS))[self.bank] }
    }
    pub(in super::super) fn reset_inputs(&mut self) {
        for i in &mut self.inputs_mut().channels {
            *i = None;
        }
        self.inputs_mut().generations = [0; 8];
        self.inputs_mut().retired = 0;
        self.inputs_mut().led_refused = 0;
        display::reset_devices(self.function);
    }
    pub(super) fn first_input(&self) -> Option<(u8, u8, Keyboard)> {
        self.inputs()
            .channels
            .iter()
            .flatten()
            .next()
            .map(|i| (i.port, i.slot, i.k))
    }
    #[cfg(test)]
    pub(super) fn input_count(&self) -> usize {
        self.inputs().channels.iter().flatten().count()
    }

    pub(super) fn retirement_pending(&self) -> bool {
        self.inputs().retired != 0
    }

    pub(super) fn armed_mask(&mut self) -> u64 {
        self.inputs_mut().retired = 0;
        let mut mask = 0;
        for (i, channel) in self.inputs().channels.iter().enumerate() {
            // A completed TD awaiting repost during another slot's
            // control wait is still a live source.
            if channel.as_ref().is_some_and(|c| !c.halted && !c.stopping) {
                mask |= Source::usb(self.bank, i).usb_bit();
            }
        }
        mask
    }

    fn read_config(
        &mut self,
        slot: u8,
        bytes: &mut [u8; hid::CONFIG_BYTES],
    ) -> Result<usize, XhciError> {
        let header = self.hub_read::<9>(slot, rules::get_descriptor_setup(2, 0, 9))?;
        let n = u16::from_le_bytes([header[2], header[3]]);
        if !(9..=hid::CONFIG_BYTES as u16).contains(&n) {
            return Ok(0);
        }
        self.ownership_holds()?;
        self.portable_control_in(slot, rules::get_descriptor_setup(2, 0, n), n)?;
        let data = self.control_data().cast::<u8>();
        for (j, b) in bytes[..usize::from(n)].iter_mut().enumerate() {
            *b = unsafe { core::ptr::read_volatile(data.add(j)) };
        }
        Ok(usize::from(n))
    }

    fn read_layout(
        &mut self,
        slot: u8,
        interface: u8,
        n: u16,
    ) -> Result<Option<hid::Layout>, XhciError> {
        self.ownership_holds()?;
        self.portable_control_in(
            slot,
            hid::setup(0x81, 6, 0x2200, u16::from(interface), n),
            n,
        )?;
        let mut bytes = [0; hid::CONFIG_BYTES];
        let desc = &mut bytes[..usize::from(n)];
        let data = self.control_data().cast::<u8>();
        for (j, b) in desc.iter_mut().enumerate() {
            *b = unsafe { core::ptr::read_volatile(data.add(j)) };
        }
        Ok(hid::Layout::parse(desc))
    }

    // A completed short descriptor or STALL rejects this device. No IN
    // has been published for it. The caller must confirm Disable Slot
    // before recycling its context, halted EP0 or any provisional rings.
    pub(super) fn configure_inputs(
        &mut self,
        slot: u8,
        port: u8,
        speed: u8,
    ) -> Result<bool, XhciError> {
        match self.configure_device(slot, port, speed) {
            Err(XhciError::Short { .. } | XhciError::Transfer { code: 6 }) => {
                for entry in &mut self.inputs_mut().channels {
                    if entry.as_ref().is_some_and(|i| i.slot == slot) {
                        assert!(entry.as_ref().unwrap().posted.is_none());
                        *entry = None;
                    }
                }
                self.failed = false;
                self.stage("HID request refused");
                Ok(false)
            }
            result => result,
        }
    }

    fn configure_device(&mut self, slot: u8, port: u8, speed: u8) -> Result<bool, XhciError> {
        let mut bytes = [0; hid::CONFIG_BYTES];
        let n = self.read_config(slot, &mut bytes)?;
        if n == 0 {
            return Ok(false);
        }
        let config = &bytes[..n];
        let child = self.route.port;
        let mut tail = config;
        while tail.len() >= 2 {
            let len = usize::from(tail[0]);
            if len < 2 || len > tail.len() {
                return Ok(false);
            }
            if tail[1] == 4 && len >= 9 && tail[3] == 0 {
                let class = [tail[5], tail[6], tail[7]];
                display::interface(self.function, port, child, class);
            }
            tail = &tail[len..];
        }

        let input = self.input_context();
        let ring = self.input_ring();
        zero(input);
        let mut configured = false;
        let mut add = 1u32;
        let mut entries = 1;
        for number in 0..bytes[4] {
            let Some((k, len, boot)) = hid::candidate(config, speed, number) else {
                continue;
            };
            if !configured {
                self.stage("HID configuration");
                self.keyboard_control_none(slot, hid::setup(0, 9, k.configuration.into(), 0, 0))?;
                configured = true;
            }
            self.stage("HID report descriptor");
            let Some(mut layout) = (match self.read_layout(slot, number, len) {
                Err(XhciError::Short { .. }) => None,
                result => result?,
            }) else {
                continue;
            };
            let Some(i) = (0..COUNT).find(|&i| {
                self.inputs().channels[i].is_none() && self.inputs().retired & (1 << i) == 0
            }) else {
                self.stage("interface limit");
                break;
            };
            if boot {
                self.stage("boot protocol");
                self.keyboard_control_none(slot, hid::setup(0x21, 11, 0, number.into(), 0))?;
                self.stage("set idle");
                self.keyboard_control_none(slot, hid::setup(0x21, 10, 0, number.into(), 0))?;
                layout.use_boot();
            }
            let length = layout.length();
            if usize::from(length) > STRIDE || length > k.endpoint.packet {
                continue;
            }
            let dci = k.endpoint.dci();
            entries = entries.max(dci);
            add |= 1 << dci;
            let generation = self.inputs().generations[usize::from(slot - 1)];
            let start = ring_start(i, generation);
            for byte in (start..start + STRIDE).step_by(4) {
                unsafe { core::ptr::write_volatile(word(ring, byte as u64), 0) };
            }
            let mut link = link_trb(ring, false);
            link[0] |= start as u32;
            write_trb(ring, start / 16 + TRANSFER_RING_TRBS - 1, link);
            let mut context = k.endpoint.context(page(ring) + start as u64);
            context[4] = (context[4] & 0xffff0000) | u32::from(length);
            for (j, v) in context.into_iter().enumerate() {
                unsafe {
                    core::ptr::write_volatile(self.context(input, u64::from(dci) + 1, j as u64), v);
                }
            }
            self.inputs_mut().channels[i] = Some(Input {
                generation,
                port,
                child,
                slot,
                k,
                layout,
                raw: boot.then(hid::Reports::new),
                ring: Producer::new(TRANSFER_RING_TRBS),
                posted: None,
                leds: None,
                retired_td: None,
                stopping: false,
                halted: false,
            });
        }
        if add == 1 {
            return Ok(false);
        }
        self.inputs_mut().control[usize::from(slot - 1)] = self.portable_ep0;
        unsafe {
            core::ptr::write_volatile(self.context(input, 0, 1), add);
            for (j, v) in self
                .route
                .context(port, speed, entries)
                .into_iter()
                .enumerate()
            {
                core::ptr::write_volatile(self.context(input, 1, j as u64), v);
            }
        }
        self.stage("configure endpoint");
        self.ownership_holds()?;
        self.command(
            [
                page(input) as u32,
                (page(input) >> 32) as u32,
                0,
                rules::control(rules::TRB_CONFIGURE_ENDPOINT) | (u32::from(slot) << 24),
            ],
            true,
        )?;
        for (i, channel) in self.inputs().channels.iter().enumerate() {
            if let Some(c) = channel
                && c.slot == slot
            {
                self.report_input(port, slot, c.k, ring_start(i, c.generation), i * STRIDE);
            }
        }
        Ok(true)
    }

    pub(super) fn post_inputs(&mut self) -> Result<(), XhciError> {
        self.ownership_holds()?;
        let ring = self.input_ring();
        let report = self.input_report();
        for i in 0..COUNT {
            let Some(channel) = &self.inputs().channels[i] else {
                continue;
            };
            if channel.posted.is_some() || channel.halted || channel.stopping {
                continue;
            }
            let (slot, port, child, k, len) = (
                channel.slot,
                channel.port,
                channel.child,
                channel.k,
                channel.layout.length(),
            );
            let value = self.read32(self.portsc(port));
            if !connected(self, value) {
                self.addressed.probe(port, true);
                self.retire_inputs(port, None)?;
                continue;
            }
            let start = i * STRIDE;
            let data = page(report) + start as u64;
            for j in (start..start + usize::from(len)).step_by(4) {
                unsafe { core::ptr::write_volatile(word(report, j as u64), 0) };
            }
            let channel = self.inputs_mut().channels[i].as_mut().unwrap();
            let start = ring_start(i, channel.generation);
            let claim = channel.ring.claim();
            let index = start / 16 + claim.index;
            write_trb(
                ring,
                index,
                [
                    data as u32,
                    (data >> 32) as u32,
                    len.into(),
                    with_cycle(
                        rules::control(rules::TRB_NORMAL) | rules::TRB_IOC | rules::TRB_ISP,
                        claim.cycle,
                    ),
                ],
            );
            if let Some(cycle) = claim.link {
                let mut link = link_trb(ring, cycle);
                link[0] |= start as u32;
                write_trb(ring, start / 16 + channel.ring.link_index(), link);
            }
            channel.posted = Some(page(ring) + index as u64 * 16);
            self.ownership_holds()?;
            self.doorbell(slot, k.endpoint.dci().into());
            self.stage("IN posted");
            display::posted(self.function, port, child, slot, k, len);
        }
        Ok(())
    }

    fn input_channel(&self, slot: u8, endpoint: u8) -> Option<usize> {
        self.inputs().channels.iter().position(|c| {
            c.as_ref()
                .is_some_and(|c| c.slot == slot && c.k.endpoint.dci() == endpoint)
        })
    }

    // The polled console claims packed slots in occupied, never in the
    // IRQ table. This checks ownership only. The wait or input consumer
    // must still match the transfer to its outstanding TD.
    pub(in super::super) fn transfer_routed(&self, slot: u8, endpoint: u8, stopped: bool) -> bool {
        if stopped {
            return self.slots.stopped_endpoint(slot, endpoint);
        }
        if !self.polled_console {
            return self.slots.route(slot, endpoint).is_some();
        }
        if !(1..=self.slots()).contains(&slot) || self.occupied & (1 << slot) == 0 {
            return false;
        }
        if endpoint == EP0 {
            self.active_slot == slot
        } else {
            self.input_channel(slot, endpoint).is_some()
        }
    }

    // A command or EP0 wait may observe another keyboard. Commit its
    // text to the BSP FIFO immediately. Only LED traffic and reposting
    // wait for the pump, so neither channel nor controller index sorts it.
    pub(in super::super) fn accept_input(&mut self, event: Event) -> Result<bool, XhciError> {
        let Event::Transfer { slot, endpoint, .. } = event else {
            return Ok(false);
        };
        if endpoint == EP0 {
            return Ok(false);
        }
        // Retirement clears every channel as it advances the generation.
        // Events carry no generation. Check the posted TD in the selected
        // ring half below, including completions during Disable Slot.
        let Some(i) = self.input_channel(slot, endpoint) else {
            return self.fail(XhciError::Unexpected(event));
        };
        let source = Source::usb(self.bank, i);
        let channel = self.inputs_mut().channels[i].as_mut().unwrap();
        let Some(td) = channel.posted.or(channel.retired_td.take()) else {
            return self.fail(XhciError::Unexpected(event));
        };
        let (port, k) = (channel.port, channel.k);
        let length = match hid::input_length(event, td, slot, endpoint, channel.layout.length()) {
            Ok(n) => n,
            // Identity was checked first. Babble, transaction error or stall
            // halts just this endpoint. No data from that TD is accepted.
            Err(hid::Error::CompletionCode(3 | 4 | 6)) if matches!(event, Event::Transfer { residual, .. } if residual <= u32::from(channel.layout.length())) =>
            {
                channel.posted = None;
                channel.halted = true;
                observe_hold(source, None, false);
                return Ok(true);
            }
            Err(hid::Error::CompletionCode(26..=28)) if channel.stopping => {
                channel.posted = None;
                observe_hold(source, None, false);
                return Ok(true);
            }
            Err(error) => return self.fail(XhciError::Keyboard(error)),
        };
        channel.posted = None;
        if channel.stopping {
            observe_hold(source, None, false);
            return Ok(true);
        }
        let c = self;
        c.ownership_holds()?;
        if !connected(c, c.read32(c.portsc(port))) {
            observe_hold(source, None, false);
            return Ok(true);
        }
        let mut packet = [0; STRIDE];
        let buffer = c.input_report().cast::<u8>();
        fence(Ordering::SeqCst);
        for (j, b) in packet[..length].iter_mut().enumerate() {
            *b = unsafe { core::ptr::read_volatile(buffer.add(i * STRIDE + j)) };
        }

        let channel = c.inputs_mut().channels[i].as_mut().unwrap();
        let decoded = channel
            .layout
            .decode_with_modes(&packet[..length], terminal_modes());
        let text = route_text(source, channel.raw.as_mut(), &packet[..length]);
        let mut accepted = 0;
        if let Some(report) = &decoded {
            if text {
                accepted = serial::keyboard_input_from(source, report.text());
            }
            channel.leds = report.leds;
        }
        let held = decoded
            .as_ref()
            .filter(|_| text)
            .and_then(|_| channel.layout.held_text());
        let fresh = accepted == 1
            && held.is_some_and(|(_, b)| decoded.as_ref().is_some_and(|d| d.text() == [b]));
        observe_hold(source, held, fresh);
        display::event(
            c.function,
            slot,
            k,
            decoded.as_ref().map(|d| d.pressed),
            accepted,
        );
        Ok(true)
    }

    // Read the device context belonging to this slot, not the slot most
    // recently used for EP0. DCI indexes the output context directly.
    fn input_state(&self, slot: u8, dci: u8) -> Result<u32, XhciError> {
        self.ownership_holds()?;
        let (output, offset, _) = self.output_context(slot);
        let state = word(output, offset + u64::from(dci) * self.layout.context_bytes);
        fence(Ordering::SeqCst);
        Ok(unsafe { core::ptr::read_volatile(state) } & 7)
    }

    fn stop_input(&mut self, slot: u8, dci: u8, target: u32) -> Result<(), XhciError> {
        const RUNNING: u32 = 1;
        const HALTED: u32 = 2;
        match self.input_state(slot, dci)? {
            RUNNING => {
                let stop = rules::control(rules::TRB_STOP_ENDPOINT) | target;
                match self.command([0, 0, 0, stop], true) {
                    Ok(_) => return Ok(()),
                    // A transfer can halt after the context read. Retry
                    // exactly once as Reset only on a confirmed halt.
                    Err(XhciError::Command {
                        kind: rules::TRB_STOP_ENDPOINT,
                        code: 19,
                    }) if self.input_state(slot, dci)? == HALTED => {}
                    Err(error) => return Err(error),
                }
            }
            HALTED => {}
            _ => return self.fail(XhciError::Failed),
        }
        let reset = rules::control(rules::TRB_RESET_ENDPOINT) | target;
        self.command([0, 0, 0, reset], true)?;
        Ok(())
    }

    // A root loss includes all of its children. A child loss includes
    // every interface on that device, never a different hub port.
    pub(super) fn retire_inputs(&mut self, port: u8, child: Option<u8>) -> Result<(), XhciError> {
        for i in 0..COUNT {
            let Some(channel) = &self.inputs().channels[i] else {
                continue;
            };
            if channel.port != port || child.is_some_and(|n| n != channel.child) {
                continue;
            }
            let slot = channel.slot;
            for j in 0..COUNT {
                let Some(input) = self.inputs_mut().channels[j].as_mut() else {
                    continue;
                };
                if input.slot != slot {
                    continue;
                }
                // Never publish another TD while draining this endpoint.
                // Skip the abandoned TD, including any Link and cycle turn.
                input.stopping = true;
                let dci = input.k.endpoint.dci();
                let target = (u32::from(slot) << 24) | (u32::from(dci) << 16);
                let next = ring_start(j, input.generation) + input.ring.enqueue() * 16;
                let cycle = u64::from(input.ring.cycle());
                self.stop_input(slot, dci, target)?;
                let ring = self.input_ring();
                let dequeue = (page(ring) + next as u64) | cycle;
                self.ownership_holds()?;
                self.command(
                    [
                        dequeue as u32,
                        (dequeue >> 32) as u32,
                        0,
                        rules::control(rules::TRB_SET_TR_DEQUEUE) | target,
                    ],
                    true,
                )?;
                let input = self.inputs_mut().channels[j].as_mut().unwrap();
                input.retired_td = input.posted.take();
            }
            self.ownership_holds()?;
            self.portable_disable_slot(slot)?;
            let inputs = self.inputs_mut();
            let generation = &mut inputs.generations[usize::from(slot - 1)];
            *generation = generation.checked_add(1).ok_or(XhciError::Failed)?;
            for (j, entry) in inputs.channels.iter_mut().enumerate() {
                if entry.as_ref().is_some_and(|c| c.slot == slot) {
                    *entry = None;
                    inputs.retired |= 1 << j;
                }
            }
            inputs.led_refused &= !(1 << (slot - 1));
            inputs.control[usize::from(slot - 1)] = Producer::new(TRANSFER_RING_TRBS);
            serial::write("USB KEYBOARD SLOT RETIRED DEVICE-REPORTED pool=reserved\n");
        }
        display::forget(self.function, port, child);
        Ok(())
    }

    fn set_leds(&mut self, slot: u8, interface: u8, id: u8, bytes: &[u8]) -> Result<(), XhciError> {
        self.ownership_holds()?;
        self.active_slot = slot;
        self.portable_ep0 = self.inputs().control[usize::from(slot - 1)];
        let length = bytes.len() as u16;
        let setup = hid::setup(0x21, 9, 0x200 | u16::from(id), interface.into(), length);
        let buffer = self.control_data().cast::<u8>();
        for (n, &b) in bytes.iter().enumerate() {
            unsafe { core::ptr::write_volatile(buffer.add(n), b) };
        }
        let (first, control) = self.portable_push_ep0(
            [
                setup as u32,
                (setup >> 32) as u32,
                8,
                rules::control(rules::TRB_SETUP) | rules::TRB_IDT | (2 << 16),
            ],
            true,
        );
        let (data, _) = self.portable_push_ep0(
            [
                buffer as u32,
                (buffer as u64 >> 32) as u32,
                length.into(),
                rules::control(rules::TRB_DATA),
            ],
            false,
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
        self.inputs_mut().control[usize::from(slot - 1)] = self.portable_ep0;
        fence(Ordering::SeqCst);
        unsafe { core::ptr::write_volatile((first + 12) as *mut u32, control) };
        self.doorbell(slot, EP0.into());
        let (code, _) = self.wait_event(
            Wait::Transfer {
                first,
                data,
                last,
                slot,
                endpoint: EP0,
            },
            TRANSFER_TICKS,
            "keyboard LEDs",
        )?;
        if code != rules::COMPLETION_SUCCESS {
            return self.fail(XhciError::Transfer { code });
        }
        Ok(())
    }
}

fn connected(c: &Controller, v: u32) -> bool {
    rules::port_power_ready(v, c.layout.port_power_control)
        && v & (rules::PORTSC_CCS | rules::PORTSC_PED | rules::PORTSC_CSC)
            == rules::PORTSC_CCS | rules::PORTSC_PED
}

impl Runtime {
    pub(super) fn pump_inputs(&mut self) -> Result<(), XhciError> {
        let c = &mut self.controller;
        let status = c.status();
        if status & (USBSTS_HOST_SYSTEM_ERROR | USBSTS_HOST_CONTROLLER_ERROR | USBSTS_HALTED) != 0 {
            return Err(XhciError::ControllerError(status));
        }
        for _ in 0..PUMP_EVENTS {
            let Next::Event(event) = c.next_event()? else {
                break;
            };
            if c.accept_input(event)? {
                continue;
            }
            match event {
                Event::PortStatusChange { port } if port != 0 && port <= c.layout.max_ports => {
                    let at = c.portsc(port);
                    let value = c.read32(at);
                    // Keep CSC latched until the scanner examines the port.
                    c.write32(
                        at,
                        rules::portsc_neutral(value)
                            | (value & rules::PORTSC_CHANGES & !rules::PORTSC_CSC),
                    );
                }
                _ => return Err(XhciError::Unexpected(event)),
            }
        }
        for i in 0..COUNT {
            let Some(channel) = c.inputs_mut().channels[i].as_mut() else {
                continue;
            };
            let (slot, port, child, k, halted, leds) = (
                channel.slot,
                channel.port,
                channel.child,
                channel.k,
                channel.halted,
                channel.leds.take(),
            );
            if !connected(c, c.read32(c.portsc(port))) {
                c.retire_inputs(port, None)?;
                c.addressed.probe(port, true);
            } else if halted {
                c.retire_inputs(port, Some(child))?;
            } else if let Some((id, bytes, n)) = leds
                && c.inputs().led_refused & (1 << (slot - 1)) == 0
            {
                match c.set_leds(slot, k.interface, id, &bytes[..n]) {
                    Ok(()) => {
                        display::led(c.function, slot, k);
                    }
                    Err(XhciError::Transfer { code: 6 }) => {
                        c.failed = false;
                        c.inputs_mut().led_refused |= 1 << (slot - 1);
                        serial::write("USB keyboard LEDs unavailable. Input remains enabled.\n");
                    }
                    Err(XhciError::Transfer { code: 3 | 4 }) => {
                        // The matching EP0 completion ends this control TD.
                        c.failed = false;
                        c.retire_inputs(port, Some(child))?;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        c.post_inputs()
    }
}
