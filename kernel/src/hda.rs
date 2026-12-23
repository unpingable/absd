//! Polled HDA output for the shared foreground PCM capability. The only
//! DMA addresses here are the identity IOVAs of dedicated boot-owned pages.

use crate::{bind, contain, device_mmio, dma, mmio, pci, serial};
use absd_kernel::amdvi::{Perm, scope::Driver};
use absd_kernel::dma_contain::Name;
use absd_kernel::dma_policy::HDA;
use absd_kernel::hda_codec::{self, Graph, Observation, Ring, RingError, Route, Widget};
use absd_kernel::stop_authority::{Outcome, Stop};
use core::fmt::Write;
use core::ptr::{addr_of, addr_of_mut, read_volatile};
use core::sync::atomic::{Ordering, fence};

const PAGE: usize = 4096;
const PCM_PAGES: usize = hda_codec::RING_BYTES / PAGE;
const FORMAT: u16 = 0x0011; // 48 kHz base, multiplier/divisor 1, S16, two channels.
const TAG: u8 = 1;

const GCAP: u64 = 0x00;
const GCTL: u64 = 0x08;
const WAKEEN: u64 = 0x0c;
const STATESTS: u64 = 0x0e;
const INTCTL: u64 = 0x20;
const CORBBASE: u64 = 0x40;
const CORBWP: u64 = 0x48;
const CORBRP: u64 = 0x4a;
const CORBCTL: u64 = 0x4c;
const CORBSTS: u64 = 0x4d;
const CORBSIZE: u64 = 0x4e;
const RIRBBASE: u64 = 0x50;
const RIRBWP: u64 = 0x58;
const RINTCNT: u64 = 0x5a;
const RIRBCTL: u64 = 0x5c;
const RIRBSTS: u64 = 0x5d;
const RIRBSIZE: u64 = 0x5e;
const DPLBASE: u64 = 0x70;
const SD_BASE: u64 = 0x80;
const SD_STRIDE: u64 = 0x20;
const SD_CTL: u64 = 0;
const SD_TAG: u64 = 2;
const SD_STS: u64 = 3;
const SD_LPIB: u64 = 4;
const SD_CBL: u64 = 8;
const SD_LVI: u64 = 0x0c;
const SD_FIFOS: u64 = 0x10;
const SD_FMT: u64 = 0x12;
const SD_BDL: u64 = 0x18;
const SD_RUN: u8 = 2;
const SD_RST: u8 = 1;
const SD_ERRORS: u8 = 0x18;
// Each boot calibration interval spans about 4–5 ms. The gap limit
// allows about 200–250 ms before a 299 ms half-lap makes LPIB ambiguous.
const OBSERVATION_INTERVALS: u64 = 50;
const STALL_INTERVALS: u64 = 50;

use absd_kernel::pcm_output::{Backend, Error, Retirement};

fn ring_error(error: RingError) -> Error {
    match error {
        RingError::Full => Error::Full,
        RingError::Invalid => Error::Invalid,
        RingError::Position => Error::Device,
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Descriptor {
    address: u64,
    bytes: u32,
    flags: u32,
}

/// Each independently permissioned region occupies full pages. No
/// software state, stack, user memory or unrelated payload shares them.
#[repr(C, align(4096))]
struct Dma {
    corb: [u32; PAGE / 4],
    rirb: [u64; PAGE / 8],
    bdl: [Descriptor; PAGE / 16],
    pcm: [u8; hda_codec::RING_BYTES],
}

const _: () = assert!(size_of::<Dma>() == hda_codec::DMA_PAGES * PAGE);
const _: () = assert!(hda_codec::DMA_PAGES <= absd_kernel::amdvi::MAX_GRANT);

static mut DMA: Dma = Dma {
    corb: [0; PAGE / 4],
    rirb: [0; PAGE / 8],
    bdl: [Descriptor {
        address: 0,
        bytes: 0,
        flags: 0,
    }; PAGE / 16],
    pcm: [0; hda_codec::RING_BYTES],
};

fn pages() -> [(u64, Perm); hda_codec::DMA_PAGES] {
    let base = (&raw const DMA) as u64;
    core::array::from_fn(|i| {
        let perm = if i == 1 { Perm::WRITE } else { Perm::READ };
        (base + (i * PAGE) as u64, perm)
    })
}

fn pcm() -> *mut u8 {
    unsafe { addr_of_mut!(DMA.pcm).cast::<u8>() }
}

fn tsc_interval() -> u64 {
    unsafe { read_volatile(addr_of!(crate::TIMER_TSC_CYCLES)) }
}

fn bounded(mut ready: impl FnMut() -> Result<bool, Error>) -> Result<(), Error> {
    let clock = tsc_interval();
    if clock == 0 {
        return Err(Error::Timeout);
    }
    let start = crate::tsc_ordered();
    for _ in 0..5_000_000 {
        if ready()? {
            return Ok(());
        }
        if crate::tsc_ordered().wrapping_sub(start) >= clock.saturating_mul(20) {
            break;
        }
        core::hint::spin_loop();
    }
    Err(Error::Timeout)
}

fn link_delay() -> Result<(), Error> {
    // The boot calibration observes five PIT interrupts (~4–5 ms).
    // One calibration interval exceeds both HDA link-reset minima.
    let minimum = tsc_interval();
    let start = crate::tsc_ordered();
    bounded(|| Ok(crate::tsc_ordered().wrapping_sub(start) >= minimum))
}

#[derive(Clone, Copy)]
struct Registers {
    function: pci::Function,
    base: u64,
}

impl Registers {
    // Fixed aligned registers within the checked BAR. Reads here have no
    // read-to-clear behavior. Apply the touch gate to reads as well.
    fn r8(self, offset: u64) -> Result<u8, Error> {
        if !contain::device_touch_allowed(self.function) {
            return Err(Error::Device);
        }
        Ok(unsafe { read_volatile((self.base + offset) as *const u8) })
    }

    fn r16(self, offset: u64) -> Result<u16, Error> {
        if !contain::device_touch_allowed(self.function) {
            return Err(Error::Device);
        }
        Ok(unsafe { read_volatile((self.base + offset) as *const u16) })
    }

    fn r32(self, offset: u64) -> Result<u32, Error> {
        device_mmio::read32_touching(self.function, self.base + offset).ok_or(Error::Device)
    }

    fn w8(self, offset: u64, value: u8) -> Result<(), Error> {
        device_mmio::write8(self.function, self.base + offset, value)
            .then_some(())
            .ok_or(Error::Device)
    }

    fn w16(self, offset: u64, value: u16) -> Result<(), Error> {
        device_mmio::write16(self.function, self.base + offset, value)
            .then_some(())
            .ok_or(Error::Device)
    }

    fn w32(self, offset: u64, value: u32) -> Result<(), Error> {
        device_mmio::write32(self.function, self.base + offset, value)
            .then_some(())
            .ok_or(Error::Device)
    }

    fn address(self, offset: u64, address: u64) -> Result<(), Error> {
        self.w32(offset, address as u32)?;
        self.w32(offset + 4, (address >> 32) as u32)
    }

    fn reset(self) -> Result<(), Error> {
        self.w32(GCTL, 0)?;
        bounded(|| Ok(self.r32(GCTL)? & 1 == 0))?;
        link_delay()?;
        self.w32(GCTL, 1)?;
        bounded(|| Ok(self.r32(GCTL)? & 1 != 0))?;
        link_delay()?;
        self.w32(INTCTL, 0)?;
        self.w16(WAKEEN, 0)?;
        self.address(DPLBASE, 0) // LPIB only. No position-buffer grant.
    }
}

struct Verbs {
    regs: Registers,
    corb: u8,
    rirb: u8,
    corb_mask: u8,
    rirb_mask: u8,
    started: u64,
}

impl Verbs {
    fn ring_size(regs: Registers, offset: u64) -> Result<u8, Error> {
        let caps = regs.r8(offset)?;
        let code = (0..=2)
            .rev()
            .find(|i| caps & (0x10 << i) != 0)
            .ok_or(Error::Unsupported)?;
        regs.w8(offset, code)?;
        if regs.r8(offset)? & 3 != code {
            return Err(Error::Device);
        }
        Ok([1, 15, 255][usize::from(code)])
    }

    fn configure(regs: Registers) -> Result<Self, Error> {
        regs.w8(CORBCTL, 0)?;
        regs.w8(RIRBCTL, 0)?;
        bounded(|| Ok((regs.r8(CORBCTL)? | regs.r8(RIRBCTL)?) & 2 == 0))?;
        let corb_mask = Self::ring_size(regs, CORBSIZE)?;
        let rirb_mask = Self::ring_size(regs, RIRBSIZE)?;
        regs.address(CORBBASE, unsafe { addr_of!(DMA.corb) as u64 })?;
        regs.address(RIRBBASE, unsafe { addr_of!(DMA.rirb) as u64 })?;
        regs.w16(CORBWP, 0)?;
        regs.w16(CORBRP, 0x8000)?;
        bounded(|| Ok(regs.r16(CORBRP)? & 0x8000 != 0))?;
        regs.w16(CORBRP, 0)?;
        bounded(|| Ok(regs.r16(CORBRP)? == 0))?;
        regs.w16(RIRBWP, 0x8000)?;
        bounded(|| Ok(regs.r16(RIRBWP)? & 0xff == 0))?;
        regs.w8(CORBSTS, 1)?;
        regs.w8(RIRBSTS, 5)?;
        regs.w16(RINTCNT, 1)?;
        Ok(Self {
            regs,
            corb: 0,
            rirb: 0,
            corb_mask,
            rirb_mask,
            started: crate::tsc_ordered(),
        })
    }

    fn start(&self) -> Result<(), Error> {
        // Enable the response and overrun status latches. INTCTL and PCI
        // INTx stay masked, so completions are polled.
        self.regs.w8(RIRBCTL, 7)?;
        self.regs.w8(CORBCTL, 3)?;
        bounded(|| Ok(self.regs.r8(RIRBCTL)? & self.regs.r8(CORBCTL)? & 2 != 0))
    }

    fn disable(&self) -> Result<(), Error> {
        self.regs.w8(CORBCTL, 0)?;
        self.regs.w8(RIRBCTL, 0)?;
        bounded(|| Ok((self.regs.r8(CORBCTL)? | self.regs.r8(RIRBCTL)?) & 2 == 0))
    }

    fn command(&mut self, codec: u8, node: u8, verb: u32) -> Result<u32, Error> {
        if crate::tsc_ordered().wrapping_sub(self.started) >= tsc_interval().saturating_mul(400) {
            return Err(Error::Timeout);
        }
        let regs = self.regs;
        let corb = self.corb.wrapping_add(1) & self.corb_mask;
        let rirb = self.rirb.wrapping_add(1) & self.rirb_mask;
        let command = (u32::from(codec) << 28) | (u32::from(node) << 20) | verb;
        unsafe { core::ptr::write_volatile(addr_of_mut!(DMA.corb[usize::from(corb)]), command) };
        fence(Ordering::SeqCst);
        regs.w16(CORBWP, u16::from(corb))?;
        bounded(|| {
            if regs.r8(CORBSTS)? & 1 != 0 || regs.r8(RIRBSTS)? & 4 != 0 {
                return Err(Error::Device);
            }
            Ok(regs.r8(RIRBSTS)? & 1 != 0)
        })?;
        if regs.r16(RIRBWP)? & 0xff != u16::from(rirb)
            || regs.r16(CORBRP)? & 0xff != u16::from(corb)
        {
            return Err(Error::Device);
        }
        fence(Ordering::SeqCst);
        let response = unsafe { read_volatile(addr_of!(DMA.rirb[usize::from(rirb)])) };
        if (response >> 32) & 0x1f != u64::from(codec) {
            return Err(Error::Device);
        }
        regs.w8(RIRBSTS, 1)?;
        self.corb = corb;
        self.rirb = rirb;
        Ok(response as u32)
    }

    fn verb(&mut self, codec: u8, node: u8, id: u32, payload: u8) -> Result<u32, Error> {
        self.command(codec, node, id << 8 | u32::from(payload))
    }

    fn param(&mut self, codec: u8, node: u8, param: u8) -> Result<u32, Error> {
        self.verb(codec, node, 0xf00, param)
    }
}

fn children(value: u32) -> Result<core::ops::Range<u8>, Error> {
    let start = (value >> 16) as u8;
    let count = value as u8;
    let end = start
        .checked_add(count)
        .filter(|&n| n <= 128)
        .ok_or(Error::Unsupported)?;
    if count != 0 && start == 0 {
        return Err(Error::Unsupported);
    }
    Ok(start..end)
}

fn read_graph(transport: &mut Verbs, codec: u8, afg: u8, graph: &mut Graph) -> Result<(), Error> {
    let range = children(transport.param(codec, afg, 4)?)?;
    graph.nodes.fill(Widget::EMPTY);
    let default_rate = transport.param(codec, afg, 0x0a)?;
    let default_format = transport.param(codec, afg, 0x0b)?;
    for node in range {
        let mut widget = Widget {
            caps: transport.param(codec, node, 9)?,
            ..Widget::EMPTY
        };
        match widget.kind() {
            0 => {
                let (rates, formats) = if widget.caps & (1 << 4) != 0 {
                    (
                        transport.param(codec, node, 0x0a)?,
                        transport.param(codec, node, 0x0b)?,
                    )
                } else {
                    (default_rate, default_format)
                };
                widget.pcm = rates & 0x2_0040 == 0x2_0040 && formats & 1 != 0;
            }
            4 => {
                widget.pin = transport.param(codec, node, 0x0c)?;
                widget.config = transport.verb(codec, node, 0xf1c, 0)?;
            }
            _ => {}
        }
        if widget.caps & (1 << 8) != 0 {
            let length = transport.param(codec, node, 0x0e)? as u8;
            let bits = if length & 0x80 == 0 { 8 } else { 16 };
            let stride = 32 / bits;
            let entries = length & 0x7f;
            let end_flag = 1 << (bits - 1);
            for first in (0..entries).step_by(stride) {
                let mut word = transport.verb(codec, node, 0xf02, first)?;
                for _ in first..entries.min(first + stride as u8) {
                    widget
                        .connections
                        .push((word & (end_flag - 1)) as u16, word & end_flag != 0)
                        .map_err(|_| Error::Unsupported)?;
                    word >>= bits;
                }
            }
        }
        graph.nodes[usize::from(node)] = widget;
    }
    Ok(())
}

fn power_up(transport: &mut Verbs, codec: u8, node: u8) -> Result<(), Error> {
    transport.verb(codec, node, 0x705, 0)?;
    bounded(|| Ok(transport.verb(codec, node, 0xf05, 0)? & 0x1ff == 0))
}

fn enable_amp(
    transport: &mut Verbs,
    codec: u8,
    node: u8,
    parameter_node: u8,
    output: bool,
    index: u8,
) -> Result<(), Error> {
    if index > 15 {
        return Err(Error::Unsupported);
    }
    let caps = transport.param(codec, parameter_node, if output { 0x12 } else { 0x0d })?;
    let offset = caps & 0x7f;
    let steps = (caps >> 8) & 0x7f;
    let quarter_db = ((caps >> 16) & 0x7f) + 1;
    let gain = offset.min(steps).saturating_sub(48u32.div_ceil(quarter_db));
    let direction = if output { 0x8000 } else { 0x4000 };
    transport.command(
        codec,
        node,
        0x3_0000 | direction | 0x3000 | (u32::from(index) << 8) | gain,
    )?;
    for channel in [0, 0x2000] {
        let get = if output { 0x8000 } else { u32::from(index) };
        if transport.command(codec, node, 0xb_0000 | get | channel)? & 0xff != gain {
            return Err(Error::Device);
        }
    }
    Ok(())
}

fn configure_route(
    transport: &mut Verbs,
    codec: u8,
    afg: u8,
    graph: &Graph,
    route: Route,
) -> Result<(), Error> {
    for &(node, index) in route.steps().iter().rev() {
        let widget = graph.nodes[usize::from(node)];
        if widget.caps & (1 << 10) != 0 {
            power_up(transport, codec, node)?;
        }
        if widget.kind() != 2 && widget.connections.nodes().len() > 1 {
            transport.verb(codec, node, 0x701, index)?;
            if transport.verb(codec, node, 0xf01, 0)? & 0xff != u32::from(index) {
                return Err(Error::Device);
            }
        }
        let parameter_node = if widget.caps & (1 << 3) != 0 {
            node
        } else {
            afg
        };
        if widget.caps & (1 << 1) != 0 && widget.kind() != 4 {
            enable_amp(transport, codec, node, parameter_node, false, index)?;
        }
        if widget.caps & (1 << 2) != 0 {
            enable_amp(transport, codec, node, parameter_node, true, 0)?;
        }
    }
    let dac = route.dac();
    transport.command(codec, dac, 0x2_0000 | u32::from(FORMAT))?;
    transport.verb(codec, dac, 0x706, TAG << 4)?;
    if transport.command(codec, dac, 0xa_0000)? as u16 != FORMAT
        || transport.verb(codec, dac, 0xf06, 0)? as u8 != TAG << 4
    {
        return Err(Error::Device);
    }
    let _ = writeln!(
        serial::Serial,
        "HDA DAC codec={codec} nid={dac:02x} format={FORMAT:04x} tag={TAG}"
    );

    let pin = route.pin();
    let widget = graph.nodes[usize::from(pin)];
    let pinctl = if widget.config >> 20 & 0xf == 2 && widget.pin & 8 != 0 {
        0xc0
    } else {
        0x40
    };
    transport.verb(codec, pin, 0x707, pinctl)?;
    if transport.verb(codec, pin, 0xf07, 0)? as u8 != pinctl {
        return Err(Error::Device);
    }
    let _ = writeln!(
        serial::Serial,
        "HDA PIN codec={codec} nid={pin:02x} ctl={pinctl:02x}"
    );
    if widget.pin & (1 << 16) != 0 {
        let eapd = (transport.verb(codec, pin, 0xf0c, 0)? as u8 & 7) | 2;
        transport.verb(codec, pin, 0x70c, eapd)?;
        if transport.verb(codec, pin, 0xf0c, 0)? as u8 & 2 == 0 {
            return Err(Error::Device);
        }
        let _ = writeln!(
            serial::Serial,
            "HDA AMP codec={codec} pin={pin:02x} eapd=enabled"
        );
    }
    Ok(())
}

// Enumeration is serialized on the BSP before the PCM backend is ready.
// This scratch graph is outside the DMA grant and the boot stack.
static mut CODEC_GRAPH: Graph = Graph::new();

fn configure_codec(verbs: &mut Verbs, present: u16) -> Result<(), Error> {
    for codec in 0..15 {
        if present & (1 << codec) == 0 {
            continue;
        }
        let vendor = verbs.param(codec, 0, 0)?;
        for afg in children(verbs.param(codec, 0, 4)?)? {
            if verbs.param(codec, afg, 5)? & 0xff != 1 {
                continue;
            }
            power_up(verbs, codec, afg)?;
            let graph = unsafe { &mut *addr_of_mut!(CODEC_GRAPH) };
            read_graph(verbs, codec, afg, graph)?;
            let routes = graph.routes();
            if routes.iter().all(Option::is_none) {
                continue;
            }
            let gpio = verbs.param(codec, afg, 0x11)? & 0xff;
            let speaker = if routes[1].is_some() {
                "declared"
            } else {
                "absent"
            };
            let _ = writeln!(
                serial::Serial,
                "HDA CODEC addr={codec} id={vendor:08x} afg={afg:02x} speaker={speaker} gpio-count={gpio}"
            );
            for route in routes.into_iter().flatten() {
                configure_route(verbs, codec, afg, graph, route)?;
            }
            return Ok(());
        }
    }
    Err(Error::Unsupported)
}

#[derive(Clone, Copy)]
struct Stream {
    regs: Registers,
    offset: u64,
}

impl Stream {
    fn discover(regs: Registers) -> Result<Self, Error> {
        let caps = regs.r16(GCAP)?;
        let inputs = u64::from((caps >> 8) & 0xf);
        let outputs = (caps >> 12) & 0xf;
        if outputs == 0
            || (caps & 1 == 0
                && pages()
                    .iter()
                    .any(|(address, _)| *address > u32::MAX as u64))
        {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            regs,
            offset: SD_BASE + inputs * SD_STRIDE,
        })
    }

    fn halt(self) -> Result<(), Error> {
        self.regs.w8(self.offset + SD_CTL, 0)?;
        bounded(|| Ok(self.regs.r8(self.offset + SD_CTL)? & SD_RUN == 0))
    }

    fn reset(self) -> Result<(), Error> {
        self.halt()?;
        self.regs.w8(self.offset + SD_CTL, SD_RST)?;
        bounded(|| Ok(self.regs.r8(self.offset + SD_CTL)? & SD_RST != 0))?;
        self.regs.w8(self.offset + SD_CTL, 0)?;
        bounded(|| Ok(self.regs.r8(self.offset + SD_CTL)? & SD_RST == 0))?;
        self.regs.w8(self.offset + SD_STS, 0x1c)
    }

    fn configure(self) -> Result<(), Error> {
        let regs = self.regs;
        let sd = self.offset;
        self.reset()?;
        regs.w8(sd + SD_TAG, TAG << 4)?;
        regs.w16(sd + SD_FMT, FORMAT)?;
        regs.w32(sd + SD_CBL, hda_codec::RING_BYTES as u32)?;
        regs.w16(sd + SD_LVI, PCM_PAGES as u16 - 1)?;
        regs.address(sd + SD_BDL, unsafe { addr_of!(DMA.bdl) as u64 })?;
        if usize::from(regs.r16(sd + SD_FIFOS)?) + 1 > hda_codec::LEAD_BYTES {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    fn start(self) -> Result<(), Error> {
        fence(Ordering::SeqCst);
        self.regs.w8(self.offset + SD_CTL, SD_RUN)?;
        bounded(|| Ok(self.regs.r8(self.offset + SD_CTL)? & SD_RUN != 0))
    }

    fn position(self) -> Result<usize, Error> {
        if self.regs.r8(self.offset + SD_CTL)? & (SD_RUN | SD_RST) != SD_RUN
            || self.regs.r8(self.offset + SD_STS)? & SD_ERRORS != 0
        {
            return Err(Error::Device);
        }
        Ok(self.regs.r32(self.offset + SD_LPIB)? as usize)
    }
}

struct Playback {
    stream: Option<Stream>,
    generation: Option<u64>,
    retirement: Retirement,
    ring: Ring,
    submitted: u64,
    underruns: u64,
    observed: u64,
    advanced: u64,
    reported_progress: bool,
    deferred_failure: Option<Error>,
    failed: bool,
}

static mut PLAYBACK: Playback = Playback {
    stream: None,
    generation: None,
    retirement: Retirement::new(),
    ring: Ring::new(),
    submitted: 0,
    underruns: 0,
    observed: 0,
    advanced: 0,
    reported_progress: false,
    deferred_failure: None,
    failed: false,
};

// Contains no shared mutable DMA data. Only serialized BSP entry points may
// borrow this state. Never call the operator while holding the borrow, since
// its poll and terminal paths can synchronously close this service.
fn playback() -> &'static mut Playback {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe { &mut *addr_of_mut!(PLAYBACK) }
}

impl Playback {
    fn ready(&self) -> Result<Stream, Error> {
        if self.failed {
            return Err(Error::Device);
        }
        let stream = self.stream.ok_or(Error::Absent)?;
        let function = stream.regs.function;
        if !contain::device_touch_allowed(function)
            || dma::domain_for(function, HDA.owner).is_none()
            || !pci::bus_master(function)
        {
            return Err(Error::Device);
        }
        Ok(stream)
    }

    fn observe(&mut self, stream: Stream) -> Result<(), Error> {
        let now = crate::tsc_ordered();
        let clock = tsc_interval();
        let late = now.wrapping_sub(self.observed) >= clock.saturating_mul(OBSERVATION_INTERVALS);
        let Observation::Progress {
            from,
            bytes: consumed,
            underrun,
        } = self
            .ring
            .observe(stream.position()?, late)
            .map_err(ring_error)?
        else {
            // The old modulo cursor cannot authorize a live write. Stop
            // DMA and flush the FIFO before restoring a known silent ring.
            stream.configure()?;
            clear_pcm();
            stream.start()?;
            self.observed = crate::tsc_ordered();
            self.advanced = self.observed;
            self.underruns = self
                .underruns
                .saturating_add(u64::from(self.ring.restart_on_silence()));
            return Ok(());
        };
        self.observed = now;
        if consumed == 0 {
            if now.wrapping_sub(self.advanced) >= clock.saturating_mul(STALL_INTERVALS) {
                serial::write("HDA POLL TIMEOUT reason=position-stalled\n");
                return Err(Error::Timeout);
            }
            return Ok(());
        }
        self.advanced = now;
        self.underruns = self.underruns.saturating_add(u64::from(underrun));
        let first = consumed.min(hda_codec::RING_BYTES - from);
        // LPIB has passed these bytes. Keep them silent for the next lap.
        unsafe {
            core::ptr::write_bytes(pcm().add(from), 0, first);
            core::ptr::write_bytes(pcm(), 0, consumed - first);
        }
        fence(Ordering::SeqCst);
        if !self.reported_progress {
            let _ = writeln!(serial::Serial, "HDA DMA PROGRESS bytes={consumed}");
            self.reported_progress = true;
        }
        Ok(())
    }

    fn submit(&mut self, generation: u64, bytes: &[u8]) -> Result<(), Error> {
        self.retirement.check(generation)?;
        let stream = self.ready()?;
        if self.generation.is_some_and(|current| current != generation) {
            return Err(Error::Retired);
        }
        if self.ring.running {
            self.observe(stream)?;
        }
        let at = self.ring.reserve(bytes.len()).map_err(ring_error)?;
        let (head, tail) = bytes.split_at(bytes.len().min(hda_codec::RING_BYTES - at));
        unsafe {
            core::ptr::copy_nonoverlapping(head.as_ptr(), pcm().add(at), head.len());
            core::ptr::copy_nonoverlapping(tail.as_ptr(), pcm(), tail.len());
        }
        fence(Ordering::SeqCst);
        if !self.ring.running {
            self.observed = crate::tsc_ordered();
            self.advanced = self.observed;
            stream.start()?;
            self.ring.running = true;
            self.generation = Some(generation);
            let _ = writeln!(serial::Serial, "HDA STREAM ACTIVE generation={generation}");
        }
        self.submitted += bytes.len() as u64 / 4;
        Ok(())
    }

    fn withdraw(&mut self, generation: u64, forced: bool) -> Result<(), Error> {
        self.retirement.retire(generation);
        if self.generation != Some(generation) {
            return Ok(());
        }
        // The writer is invalidated by the foreground controller first.
        // Stop and reset the output FIFO before clearing or reusing pages.
        self.generation = None;
        let stream = self.ready()?;
        stream.configure()?;
        clear_pcm();
        self.ring = Ring::new();
        self.reported_progress = false;
        let reason = if forced { "revoked" } else { "lease-ended" };
        let _ = writeln!(
            serial::Serial,
            "HDA STREAM IDLE generation={generation} reason={reason} submitted_frames={}",
            self.submitted
        );
        self.submitted = 0;
        Ok(())
    }
}

/// The descriptor is stopped and reset before either caller erases the ring.
fn clear_pcm() {
    unsafe { core::ptr::write_bytes(pcm(), 0, hda_codec::RING_BYTES) };
    fence(Ordering::SeqCst);
}

/// Registers are in a 4-KiB BAR window or larger. Largest SD offset used
/// is the first dedicated output after at most fifteen input descriptors.
fn map_registers(function: pci::Function) -> Result<Registers, Error> {
    let bar = pci::memory_bar0(function).map_err(|_| Error::Device)?;
    let bytes = pci::memory_bar_size(function, 0).map_err(|_| Error::Device)?;
    if bytes < PAGE as u64 || !bar.is_multiple_of(PAGE as u64) {
        return Err(Error::Unsupported);
    }
    let base = mmio::map(bar, PAGE as u64, mmio::Cache::Uncached).map_err(|_| Error::Device)?;
    pci::enable_memory(function);
    if !pci::memory_enabled(function) || pci::bus_master(function) {
        return Err(Error::Device);
    }
    Ok(Registers { function, base })
}

static mut REGISTERS: Option<Registers> = None;

fn initialize(function: pci::Function) -> Result<(), Error> {
    let regs = map_registers(function)?;
    unsafe { *addr_of_mut!(REGISTERS) = Some(regs) };
    regs.reset()?;
    let state = regs.r16(STATESTS)? & 0x7fff;
    regs.w16(STATESTS, state)?;
    if state == 0 {
        return Err(Error::Unsupported);
    }
    let stream = Stream::discover(regs)?;
    let mut verbs = Verbs::configure(regs)?;
    for index in 0..PCM_PAGES {
        unsafe {
            core::ptr::write_volatile(
                addr_of_mut!(DMA.bdl[index]),
                Descriptor {
                    address: pcm().add(index * PAGE) as u64,
                    bytes: PAGE as u32,
                    flags: 0,
                },
            );
        }
    }
    stream.configure()?;
    fence(Ordering::SeqCst);
    if !contain::expose(Driver::Hda, function, &pages()) || !contain::admit(Driver::Hda, function) {
        return Err(Error::Device);
    }
    dma::arm(function, &HDA).map_err(|_| Error::Device)?;
    if !pci::bus_master(function) {
        return Err(Error::Device);
    }
    verbs.start()?;
    configure_codec(&mut verbs, state)?;
    verbs.disable()?;
    contain::poll();
    if dma::domain_for(function, HDA.owner).is_none() || !pci::bus_master(function) {
        return Err(Error::Device);
    }
    playback().stream = Some(stream);
    Ok(())
}

pub(crate) static BACKEND: Backend = Backend {
    init,
    ready,
    underruns: || Some(playback().underruns),
    submit_foreground,
    retire_foreground,
};

fn init(function: pci::Function) -> Result<(), Error> {
    crate::kernel_lock::assert_bsp_device_access();
    if !bind::binds(HDA.owner, function)
        || !contain::claim_admits(Driver::Hda, function)
        || pci::claim(function, HDA.owner).is_err()
    {
        serial::write("HDA UNAVAILABLE reason=claim\n");
        return Err(Error::Device);
    }
    if !contain::take(Driver::Hda, function) {
        pci::hand_over(function, HDA.owner);
        serial::write("HDA UNAVAILABLE reason=scope\n");
        return Err(Error::Device);
    }
    match initialize(function) {
        Ok(()) => {
            serial::write("HDA DEVICE READY s16 stereo 48000 position=lpib\n");
            Ok(())
        }
        Err(error) => {
            let _ = writeln!(serial::Serial, "HDA UNAVAILABLE reason={error:?}");
            if contain::exposed(Driver::Hda) {
                // An incompatible codec is an activation refusal. The
                // already exposed DMA pages still require settlement.
                if error == Error::Unsupported {
                    contain::end(Name::Hda, contain::End::Revoke);
                } else {
                    quarantine(error);
                }
            } else {
                contain::abandon(Driver::Hda, function);
                pci::hand_over(function, HDA.owner);
            }
            Err(error)
        }
    }
}

fn quarantine(error: Error) {
    if !playback().failed {
        let _ = writeln!(serial::Serial, "HDA QUARANTINED reason={error:?}");
        contain::end(Name::Hda, contain::End::Revoke);
    }
}

pub(crate) fn contain_close() {
    let playback = playback();
    playback.failed = true;
    playback.generation = None;
}

/// Controller-wide withdrawal after the operator blocks the DTE. Keep
/// every boot-owned page in place even if the controller cannot be stopped.
pub(crate) fn contain_stop(decided: Result<Stop, Outcome>) {
    let Ok(stop) = decided else {
        return;
    };
    let Some(regs) = (unsafe { *addr_of!(REGISTERS) }) else {
        return;
    };
    contain::run(stop, regs.function, || {
        (|| -> Result<(), Error> {
            regs.w32(GCTL, 0)?;
            bounded(|| Ok(regs.r32(GCTL)? & 1 == 0))
        })()
        .is_ok()
    });
}

fn ready() -> Result<(), Error> {
    playback().ready().map(|_| ())
}

fn submit_foreground(generation: u64, bytes: &[u8]) -> Result<(), Error> {
    contain::poll();
    let result = playback().submit(generation, bytes);
    if let Err(error @ (Error::Device | Error::Timeout | Error::Unsupported)) = result {
        quarantine(error);
    }
    result
}

fn retire_foreground(generation: u64, forced: bool) {
    contain::poll();
    if let Err(error) = playback().withdraw(generation, forced) {
        quarantine(error);
    }
}

/// Poll from a storage continuation after the BSP has reacquired the lock.
/// Settlement can end other contained devices, including the controller
/// whose command still owns the storage continuation.
pub(crate) fn service_block_wait() {
    let player = playback();
    if player.generation.is_some() && player.deferred_failure.is_none() {
        player.deferred_failure = player
            .ready()
            .and_then(|stream| player.observe(stream))
            .err();
    }
}

/// Called after the BSP scheduler or a completed block command services
/// the IOMMU, with no in-flight device borrow.
pub(crate) fn service() {
    let player = playback();
    if let Some(error) = player.deferred_failure.take() {
        quarantine(error);
        return;
    }
    if player.generation.is_some()
        && let Err(error) = player.ready().and_then(|stream| player.observe(stream))
    {
        quarantine(error);
    }
}
