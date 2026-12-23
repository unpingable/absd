//! Installed console. One outstanding normal IN per selected interface.
//! Each slot keeps its existing grant. Partition its IN ring and buffer
//! into aligned, non-overlapping regions, with EP0 separate for LEDs.
use super::*;
use absd_kernel::usb_hub::Hub;
pub(super) const COUNT: usize = 16;
const STRIDE: usize = 128;
const _: () = assert!(COUNT * STRIDE <= 4096 && TRANSFER_RING_TRBS * 16 <= STRIDE);

pub(super) struct Channel {
    pub port: u8,
    pub child: u8,
    pub slot: SlotHandle,
    pub k: Keyboard,
    pub layout: hid::Layout,
    pub boot: bool,
    ring: Producer,
    pub posted: Option<u64>,
    pub live: bool,
    leds: Option<(u8, [u8; 8], usize)>,
}

#[derive(Clone, Copy)]
pub(super) struct Parent {
    pub handle: SlotHandle,
    pub root: u8,
    pub hub: Hub,
}

#[derive(Clone, Copy)]
struct Notice {
    pub root: u8,
    pub child: u8,
    kind: &'static str,
    outcome: &'static str,
}

impl Notice {
    fn show(self) {
        let Self {
            root,
            child,
            kind,
            outcome,
        } = self;
        if child == 0 {
            let _ = writeln!(serial::Serial, "USB port {root} - {kind}, {outcome}.");
        } else {
            let _ = writeln!(
                serial::Serial,
                "USB port {root}.{child} - {kind}, {outcome}."
            );
        }
    }
}

pub(super) struct Inputs {
    // Keep outcomes until handoff. Early boot output may have scrolled off.
    notices: [Option<Notice>; 255 + 15 * SLOTS],
    pub channels: [Option<Channel>; COUNT],
    pub config: [u8; hid::CONFIG_BYTES],
    pub hubs: [Option<Parent>; SLOTS],
    pub next_hub: usize,
    pub due: u64,
    output: [Option<(Wait, u64)>; SLOTS],
    disabled: [bool; SLOTS],
}

fn link(ring: *mut Page, i: usize, cycle: bool) -> [u32; 4] {
    let mut trb = link_trb(ring, cycle);
    trb[0] |= (i * STRIDE) as u32;
    trb
}

impl Inputs {
    pub const EMPTY: Self = Self {
        notices: [None; 255 + 15 * SLOTS],
        channels: [const { None }; COUNT],
        config: [0; hid::CONFIG_BYTES],
        hubs: [None; SLOTS],
        next_hub: 0,
        due: 0,
        output: [None; SLOTS],
        disabled: [false; SLOTS],
    };
    pub fn reset(&mut self) {
        for i in &mut self.channels {
            *i = None;
        }
        self.hubs.fill(None);
        self.output.fill(None);
        self.disabled.fill(false);
        self.notices.fill(None);
        self.next_hub = 0;
        self.due = 0;
    }
    pub fn notice(&mut self, root: u8, child: u8, kind: &'static str, outcome: &'static str) {
        let notice = Notice {
            root,
            child,
            kind,
            outcome,
        };
        if crate::kernel_lock::active() {
            notice.show();
            return;
        }
        if let Some(entry) = self
            .notices
            .iter_mut()
            .find(|entry| entry.is_none_or(|n| (n.root, n.child) == (root, child)))
        {
            *entry = Some(notice);
        }
    }

    pub fn display(&self) {
        for n in self.notices.iter().flatten() {
            n.show();
        }
    }

    pub fn slot_at(&self, root: u8, child: Option<u8>) -> Option<SlotHandle> {
        self.channels
            .iter()
            .flatten()
            .find(|ch| ch.port == root && child.is_none_or(|v| ch.child == v))
            .map(|ch| ch.slot)
            .or_else(|| {
                self.hubs
                    .iter()
                    .flatten()
                    .find(|p| p.root == root && child.is_none_or(|v| v == 0))
                    .map(|p| p.handle)
            })
    }

    pub fn has_output(&self, slot: SlotHandle) -> bool {
        self.output[usize::from(slot.id() - 1)].is_some()
    }

    pub fn fence(&mut self, slot: SlotHandle, reports: &mut Reports) {
        for (i, entry) in self.channels.iter_mut().enumerate() {
            if let Some(ch) = entry.as_mut().filter(|ch| ch.slot == slot) {
                ch.live = false;
                if i == 0 && ch.boot {
                    reports.fence();
                    crate::syscalls::keyboard::local_attachment(false);
                }
            }
        }
    }

    // Only after Disable Slot. A reused ID inherits neither pending EP0
    // output nor any layout, modifier, lock state or posted TD.
    pub fn discard(&mut self, slot: SlotHandle) {
        for entry in &mut self.channels {
            if entry.as_ref().is_some_and(|ch| ch.slot == slot) {
                *entry = None;
            }
        }
        let n = usize::from(slot.id() - 1);
        self.hubs[n] = None;
        self.output[n] = None;
        self.disabled[n] = false;
    }

    pub fn add(
        &mut self,
        slot: SlotHandle,
        port: u8,
        child: u8,
        k: Keyboard,
        layout: hid::Layout,
        boot: bool,
    ) -> bool {
        if layout.length() > k.endpoint.packet || usize::from(layout.length()) > STRIDE {
            return false;
        }
        let Some(entry) = self.channels.iter_mut().find(|v| v.is_none()) else {
            return false;
        };
        *entry = Some(Channel {
            port,
            child,
            slot,
            k,
            layout,
            boot,
            ring: Producer::new(TRANSFER_RING_TRBS),
            posted: None,
            live: false,
            leds: None,
        });
        true
    }

    pub fn configure(&self, c: &Controller, handle: SlotHandle) -> Result<(u32, u8), XhciError> {
        let input = c.dma_page(DmaPage::InputContext);
        let pages = c.slot_pages(handle)?;
        let ring = pages.endpoint_ring;
        zero(input);
        zero(ring);
        zero(pages.endpoint_buffer);
        let mut mask = 1u32;
        let mut highest = 1;
        for (i, channel) in self.channels.iter().enumerate() {
            let Some(ch) = channel.as_ref().filter(|ch| ch.slot == handle) else {
                continue;
            };
            let dci = ch.k.endpoint.dci();
            mask |= 1 << dci;
            highest = highest.max(dci);
            let start = i * STRIDE;
            write_trb(
                ring,
                start / 16 + ch.ring.link_index(),
                link(ring, i, false),
            );
            let context =
                ch.k.endpoint
                    .context_for(page(ring) + start as u64, ch.layout.length());
            for (j, v) in context.into_iter().enumerate() {
                unsafe {
                    core::ptr::write_volatile(c.context(input, u64::from(dci) + 1, j as u64), v);
                }
            }
        }
        Ok((mask, highest))
    }

    pub fn post(&mut self, c: &mut Controller) -> Result<(), XhciError> {
        for (i, channel) in self.channels.iter_mut().enumerate() {
            let Some(ch) = channel.as_mut().filter(|ch| ch.live && ch.posted.is_none()) else {
                continue;
            };
            c.ownership_holds()?;
            let pages = c.slot_pages(ch.slot)?;
            let ring = pages.endpoint_ring;
            let claim = ch.ring.claim();
            let start = i * STRIDE;
            let data = page(pages.endpoint_buffer) + start as u64;
            if let Some(cycle) = claim.link {
                write_trb(
                    ring,
                    start / 16 + ch.ring.link_index(),
                    link(ring, i, cycle),
                );
            }
            let idx = start / 16 + claim.index;
            write_trb(
                ring,
                idx,
                [
                    data as u32,
                    (data >> 32) as u32,
                    ch.layout.length().into(),
                    with_cycle(
                        rules::control(rules::TRB_NORMAL) | rules::TRB_IOC | rules::TRB_ISP,
                        claim.cycle,
                    ),
                ],
            );
            ch.posted = Some(page(ring) + idx as u64 * 16);
            c.doorbell(ch.slot.id(), ch.k.endpoint.dci().into());
        }
        Ok(())
    }

    // One EP0 TD per slot. Failure leaves the ring and buffer alone for
    // the rest of this generation. LEDs must never stall interrupt input.
    fn leds(&mut self, c: &mut Controller) -> Result<(), XhciError> {
        for ch in self.channels.iter_mut().flatten().filter(|ch| ch.live) {
            let slot = ch.slot;
            let n = usize::from(slot.id() - 1);
            if self.disabled[n] {
                continue;
            }
            if let Some((_, start)) = self.output[n] {
                if ticks().wrapping_sub(start) > TRANSFER_TICKS {
                    self.disabled[n] = true;
                    serial::write("Keyboard LED update timed out. Typing remains available.\n");
                }
                continue;
            }
            let Some((id, bytes, len)) = ch.leds.take() else {
                continue;
            };
            c.ownership_holds()?;
            let setup = hid::setup(
                0x21,
                9,
                0x200 | u16::from(id),
                ch.k.interface.into(),
                len as u16,
            );
            let buf = page(c.slot_pages(slot)?.data);
            for (j, b) in bytes[..len].iter().enumerate() {
                unsafe {
                    core::ptr::write_volatile((buf as *mut u8).add(j), *b);
                }
            }
            let (first, control) = c.push_ep0(
                slot,
                [
                    setup as u32,
                    (setup >> 32) as u32,
                    8,
                    rules::control(rules::TRB_SETUP) | rules::TRB_IDT | (2 << 16),
                ],
                true,
            )?;
            let (data, _) = c.push_ep0(
                slot,
                [
                    buf as u32,
                    (buf >> 32) as u32,
                    len as u32,
                    rules::control(rules::TRB_DATA),
                ],
                false,
            )?;
            let (last, _) = c.push_ep0(
                slot,
                [
                    0,
                    0,
                    0,
                    rules::control(rules::TRB_STATUS) | rules::DIRECTION_IN | rules::TRB_IOC,
                ],
                false,
            )?;
            self.output[n] = Some((
                Wait::Transfer {
                    first,
                    data,
                    last,
                    slot: slot.id(),
                    endpoint: EP0,
                },
                ticks(),
            ));
            fence(Ordering::SeqCst);
            unsafe {
                core::ptr::write_volatile((first + 12) as *mut u32, control);
            }
            c.doorbell(slot.id(), EP0.into());
        }
        Ok(())
    }

    pub fn boot_live(&self) -> bool {
        self.channels[0]
            .as_ref()
            .is_some_and(|ch| ch.boot && ch.live)
    }

    pub fn service(&mut self, c: &mut Controller) -> Result<(), XhciError> {
        self.leds(c)?;
        self.post(c)
    }

    // Shared by idle watch and in-flight discovery. Never consume a
    // sibling's event as the response to a command or control request.
    pub fn event(
        &mut self,
        c: &mut Controller,
        observe: bool,
        primary: &mut Reports,
        e: Event,
    ) -> Result<u64, XhciError> {
        let Event::Transfer { slot, endpoint, .. } = e else {
            return Err(XhciError::Unexpected(e));
        };
        let handle = c
            .slots
            .route(slot, endpoint)
            .ok_or(XhciError::TransferRoute(e))?;
        if endpoint == EP0 {
            let n = usize::from(slot - 1);
            let (wait, _) = self.output[n].ok_or(XhciError::TransferRoute(e))?;
            let Verdict::Complete { code, residual, .. } =
                rules::judge(e, wait, c.transfer_bounds(wait))
            else {
                return Err(XhciError::TransferRoute(e));
            };
            self.output[n] = None;
            if code != rules::COMPLETION_SUCCESS || residual != 0 {
                self.disabled[n] = true;
                serial::write("Keyboard LEDs unavailable. Typing remains available.\n");
            } else {
                serial::write("USB keyboard LEDs updated.\n");
            }
            return Ok(0);
        }
        let (i, ch) = self
            .channels
            .iter_mut()
            .enumerate()
            .filter_map(|(i, ch)| Some((i, ch.as_mut()?)))
            .find(|(_, ch)| ch.slot == handle && ch.k.endpoint.dci() == endpoint)
            .ok_or(XhciError::TransferRoute(e))?;
        let expected = ch.posted.take().ok_or(XhciError::TransferRoute(e))?;
        let length = match hid::input_length(e, expected, slot, endpoint, ch.layout.length()) {
            Ok(n) => n,
            Err(hid::Error::CompletionCode(3 | 4 | 6)) => {
                ch.live = false;
                serial::write("USB input endpoint stopped. Checking other keyboards.\n");
                return Ok(0);
            }
            Err(error) => return Err(XhciError::Keyboard(error)),
        };
        if !ch.live {
            return Ok(0);
        }
        c.ownership_holds()?;
        let v = c.read32(c.portsc(ch.port));
        if v & (rules::PORTSC_CCS | rules::PORTSC_PED | rules::PORTSC_CSC)
            != rules::PORTSC_CCS | rules::PORTSC_PED
            || !rules::port_power_ready(v, c.layout.port_power_control)
        {
            ch.live = false;
            return Ok(0);
        }
        let mut bytes = [0; STRIDE];
        fence(Ordering::SeqCst);
        let data = page(c.slot_pages(handle)?.endpoint_buffer) as *const u8;
        for (j, b) in bytes[..length].iter_mut().enumerate() {
            *b = unsafe { core::ptr::read_volatile(data.add(i * STRIDE + j)) };
        }
        let packet = &bytes[..length];
        let Some(decoded) = ch
            .layout
            .decode_with_modes(packet, Some(crate::framebuffer::key_modes()))
        else {
            return Ok(0);
        };

        if decoded.leds.is_some() {
            ch.leds = decoded.leds;
        }
        let text_route = if i == 0 && ch.boot {
            crate::syscalls::keyboard::observe(primary.observe(packet), ticks())
        } else {
            crate::syscalls::keyboard::alternate_text()
        };
        if text_route {
            let accepted = serial::local_keyboard(i as u8, decoded.text());
            if observe && accepted != 0 {
                let _ = writeln!(
                    serial::Serial,
                    "USB KEYBOARD ENQUEUED bytes={accepted} slot={slot} interface={}",
                    ch.k.interface
                );
            }
        }
        Ok(1)
    }
}
