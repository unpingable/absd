//! Native full-speed isochronous OUT transport. Class discovery and PCM
//! session policy enter through the selector and the generation-checked API.

use super::*;
use absd_kernel::xhci_iso::{self as iso, Completion, Endpoint, Queue, Schedule, Start};

const WATCHDOG_TICKS: u64 = 250;
const CONTIGUOUS_FRAME_ID: u32 = 1 << 11;

pub(super) struct IsoOut {
    target: Auxiliary,
    endpoint: Endpoint,
    queue: Queue,
    schedule: Schedule,
    last_progress: u64,
    completed: u64,
    missed: u64,
    underruns: u64,
    phase: PlaybackPhase,
    /// A confirmed dequeue reset and no doorbell since.
    reinitialized: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PlaybackPhase {
    Running,
    Settling,
    Idle,
    Closing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IsoError {
    Unavailable,
    PacketLength,
    Transport,
}

#[derive(Clone, Copy, Debug)]
pub struct IsoStatus {
    pub controller: pci::Function,
    pub handle: SlotHandle,
    pub room: usize,
    pub completed_packets: u64,
    pub missed_packets: u64,
    pub underruns: u64,
}

impl Controller {
    pub(super) fn bind_iso_out(
        &mut self,
        handle: SlotHandle,
        port: u8,
        address: u32,
        selection: IsoSelection,
    ) -> Result<Option<IsoOut>, XhciError> {
        self.ownership_holds()?;
        let endpoint = selection.endpoint;
        let ring = page(self.slot_pages(handle)?.endpoint_ring);
        self.control_none(handle, selection.set_configuration)?;
        if let Err(error) = self.configure_endpoint(
            handle,
            port,
            rules::SPEED_FULL,
            endpoint.dci(),
            endpoint.context(ring),
        ) {
            // The rejected Configure Endpoint made no new endpoint live.
            if matches!(
                error,
                XhciError::Command {
                    kind: rules::TRB_CONFIGURE_ENDPOINT,
                    code: 7 | 8
                }
            ) {
                self.disable_slot(handle)?;
                let _ = writeln!(
                    serial::Serial,
                    "USB ISO OUT BIND REFUSED slot={} {error:?}",
                    handle.id()
                );
                return Ok(None);
            }
            return Err(error);
        }
        self.control_none(handle, selection.set_interface)?;
        if let Some((setup, sample_rate)) = selection.set_sampling_frequency {
            self.control_out(handle, setup, &sample_rate)?;
        }
        self.bind_slot(handle, port, address, slots::Class::IsoOut)?;
        let schedule = Schedule::new(
            self.read32(CAP_HCCPARAMS1) & CONTIGUOUS_FRAME_ID != 0,
            (self.read32(CAP_HCSPARAMS2) & 15) as u8,
        );
        let _ = writeln!(
            serial::Serial,
            "USB ISO OUT READY slot={} dci={}",
            handle.id(),
            endpoint.dci()
        );
        Ok(Some(IsoOut {
            target: Auxiliary {
                port,
                handle,
                class: slots::Class::IsoOut,
            },
            endpoint,
            queue: Queue::new(),
            schedule,
            last_progress: 0,
            completed: 0,
            missed: 0,
            underruns: 0,
            phase: PlaybackPhase::Running,
            reinitialized: false,
        }))
    }

    fn control_out(
        &mut self,
        handle: SlotHandle,
        setup: u64,
        bytes: &[u8],
    ) -> Result<(), XhciError> {
        if setup & 0x80 != 0
            || (setup >> 48) as usize != bytes.len()
            || !(1..=4096).contains(&bytes.len())
        {
            return Err(XhciError::ControlSetup);
        }
        self.ownership_holds()?;
        let buffer = page(self.slot_pages(handle)?.data);
        // The addressed slot owns its EP0 data page through the status
        // completion. Publish no pointer to the caller's storage.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer as *mut u8, bytes.len()) };
        let (first, setup_control) = self.push_ep0(
            handle,
            [
                setup as u32,
                (setup >> 32) as u32,
                8,
                rules::control(rules::TRB_SETUP) | rules::TRB_IDT | (2 << 16),
            ],
            true,
        )?;
        let (data, _) = self.push_ep0(
            handle,
            [
                buffer as u32,
                (buffer >> 32) as u32,
                bytes.len() as u32,
                rules::control(rules::TRB_DATA) | rules::TRB_ISP,
            ],
            false,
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
        unsafe { core::ptr::write_volatile((first + 12) as *mut u32, setup_control) };
        self.short = None;
        self.doorbell(handle.id(), u32::from(EP0));
        let (code, _) = self.wait_event(
            Wait::Transfer {
                first,
                data,
                last,
                slot: handle.id(),
                endpoint: EP0,
            },
            TRANSFER_TICKS,
            "isochronous control OUT",
        )?;
        let residual = self.short.take();
        if code != rules::COMPLETION_SUCCESS || residual.is_some() {
            let error = if code == rules::COMPLETION_SUCCESS {
                XhciError::Short {
                    expected: bytes.len() as u16,
                    got: (bytes.len() as u32).saturating_sub(residual.unwrap_or(0)),
                }
            } else {
                XhciError::Transfer { code }
            };
            if Self::device_failure(&error) {
                return Err(error);
            }
            return self.fail(error);
        }
        Ok(())
    }
}

impl IsoOut {
    pub(super) fn target(&self) -> Auxiliary {
        self.target
    }

    pub(super) fn endpoint(&self) -> u8 {
        self.endpoint.dci()
    }

    fn status(&self, controller: pci::Function) -> IsoStatus {
        IsoStatus {
            controller,
            handle: self.target.handle,
            room: self.queue.room(),
            completed_packets: self.completed,
            missed_packets: self.missed,
            underruns: self.underruns,
        }
    }

    pub(super) fn report_device_completion(&self, controller: pci::Function, boundary: &str) {
        let status = self.status(controller);
        let _ = writeln!(
            serial::Serial,
            "USB PCM DEVICE-REPORTED assumption=DEVICE-TRUST boundary={boundary} slot={} completed_packets={} missed_packets={} underruns={} pending_packets={}",
            status.handle.id(),
            status.completed_packets,
            status.missed_packets,
            status.underruns,
            self.queue.pending()
        );
    }

    pub(super) fn closing(&self) -> bool {
        self.phase == PlaybackPhase::Closing
    }

    pub(super) fn close(&mut self) {
        self.phase = PlaybackPhase::Closing;
    }

    pub(super) fn reinitialized(&self) -> bool {
        self.reinitialized
    }

    pub(super) fn settling(&self) -> bool {
        self.phase == PlaybackPhase::Settling
    }

    fn accepts_packets(&self) -> bool {
        matches!(self.phase, PlaybackPhase::Running | PlaybackPhase::Idle)
    }

    pub(super) fn reset_dequeue(&self, c: &Controller) -> Result<[u32; 4], XhciError> {
        assert!(self.settling() || self.closing());
        c.ownership_holds()?;
        let handle = self.target.handle;
        let ring = c.slot_pages(handle)?.endpoint_ring;
        // Stop completion permits the dequeue command. Ring and payload
        // writes wait for its matched completion with doorbells still fenced.
        let base = page(ring);
        Ok([
            base as u32 | 1,
            (base >> 32) as u32,
            0,
            rules::control(rules::TRB_SET_TR_DEQUEUE)
                | (u32::from(self.endpoint()) << 16)
                | (u32::from(handle.id()) << 24),
        ])
    }

    pub(super) fn dequeue_confirmed(&mut self, c: &Controller) -> Result<(), XhciError> {
        assert!(self.settling() || self.closing());
        c.ownership_holds()?;
        let pages = c.slot_pages(self.target.handle)?;
        self.report_device_completion(c.function, "set-tr-dequeue");
        self.queue = Queue::new();
        zero(pages.endpoint_ring);
        for payload in [
            pages.endpoint_buffer,
            pages.endpoint_buffer_1,
            pages.endpoint_buffer_2,
            pages.endpoint_buffer_3,
        ] {
            zero(payload);
        }
        self.reinitialized = true;
        if self.closing() {
            return Ok(());
        }
        self.schedule.restart();
        self.completed = 0;
        self.missed = 0;
        self.underruns = 0;
        self.phase = PlaybackPhase::Idle;
        let _ = writeln!(
            serial::Serial,
            "USB PCM IDLE slot={} dci={}",
            self.target.handle.id(),
            self.endpoint()
        );
        Ok(())
    }

    pub(super) fn timed_out(&self) -> bool {
        self.queue.pending() != 0 && ticks().wrapping_sub(self.last_progress) > WATCHDOG_TICKS
    }

    pub(super) fn complete(&mut self, c: &Controller, transfer: Event) -> Result<(), iso::Error> {
        if self.reinitialized {
            return Err(iso::Error::Identity);
        }
        let handle = self.target.handle;
        let ring = page(
            c.slot_pages(handle)
                .map_err(|_| iso::Error::Identity)?
                .endpoint_ring,
        );
        let endpoint = self.endpoint();
        let retiring = !self.accepts_packets();
        match self
            .queue
            .complete(transfer, ring, handle.id(), endpoint, retiring)?
        {
            Completion::Delivered(count) => {
                self.completed = self.completed.saturating_add(count as u64);
                self.last_progress = ticks();
            }
            Completion::Missed(count) => {
                // The preceding non-IOC TDs have completed in order.
                self.completed = self.completed.saturating_add(count as u64 - 1);
                self.missed = self.missed.saturating_add(1);
                self.last_progress = ticks();
            }
            Completion::Skipped => self.missed = self.missed.saturating_add(1),
            Completion::Underrun => self.underruns = self.underruns.saturating_add(1),
            Completion::Stopped => {}
        }
        debug_assert!(c.slots.live(handle));
        Ok(())
    }

    fn post(&mut self, c: &Controller, bytes: &[u8]) -> Result<usize, XhciError> {
        c.ownership_holds()?;
        if !self.target.connected(c) {
            return Ok(0);
        }
        let count = self.queue.room().min(bytes.len() / iso::PACKET_BYTES);
        if count == 0 {
            return Ok(0);
        }
        if self.queue.take_restart() {
            self.schedule.restart();
        }
        let before = self.queue;
        let pages = c.slot_pages(self.target.handle)?;
        let ring = pages.endpoint_ring;
        let mfindex = c.read32(c.layout.runtime) as u16;
        let mut schedule = self.schedule;
        let mut first = None;
        let mut first_frame = None;
        let (packets, _) = bytes.as_chunks::<{ iso::PACKET_BYTES }>();
        for (index, packet) in packets[..count].iter().enumerate() {
            let Some(start) = schedule.next(mfindex) else {
                self.abandon_unpublished(ring, before, index);
                return Ok(0);
            };
            if let Start::Frame(frame) = start {
                first_frame.get_or_insert(frame);
            }
            let ioc = (index + 1) % iso::IOC_EVERY == 0 || index + 1 == count;
            let position = self.queue.push(ioc).expect("reserved isochronous TD");
            let buffer = pages.payload(position.index);
            // The confirmed completion prefix has returned this payload to
            // CPU ownership. DMA sees it only when the TD cycle is published.
            unsafe {
                core::ptr::copy_nonoverlapping(packet.as_ptr(), buffer as *mut u8, packet.len())
            };
            let mut td = iso::trb(buffer, start, ioc, position.cycle);
            if index == 0 {
                first = Some((position.index, td[3]));
                td[3] ^= rules::TRB_CYCLE;
            }
            if let Some(cycle) = position.link {
                write_trb(ring, iso::DEPTH, link_trb(ring, cycle));
            }
            write_trb(ring, position.index, td);
        }
        // The controller cannot reach this batch while its first cycle is
        // inverted. Recheck IST against the clock after staging the batch.
        c.ownership_holds()?;
        if first_frame
            .is_some_and(|frame| !schedule.in_window(frame, c.read32(c.layout.runtime) as u16))
        {
            self.abandon_unpublished(ring, before, count);
            return Ok(0);
        }
        let (index, control) = first.expect("nonempty isochronous batch");
        fence(Ordering::SeqCst);
        unsafe {
            core::ptr::write_volatile(word(ring, index as u64 * rules::TRB_BYTES + 12), control)
        };
        c.doorbell(self.target.handle.id(), u32::from(self.endpoint()));
        self.reinitialized = false;
        self.phase = PlaybackPhase::Running;
        self.schedule = schedule;
        if before.pending() == 0 {
            self.last_progress = ticks();
        }
        Ok(count)
    }

    fn abandon_unpublished(&mut self, ring: *mut Page, before: Queue, count: usize) {
        let mut staged = before;
        // Invalidate every prepared TD so a later, shorter replacement
        // batch cannot accidentally publish the tail. The head is still held.
        for _ in 0..count {
            let position = staged.push(false).expect("previously staged TD");
            let at = position.index as u64 * rules::TRB_BYTES + 12;
            unsafe { core::ptr::write_volatile(word(ring, at), u32::from(!position.cycle)) };
        }
        self.queue = before;
        self.queue.wait_for_restart();
    }
}

fn live_runtime() -> Option<&'static mut Runtime> {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    let runtime = unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }.as_mut()?;
    (runtime.phase == Phase::Running).then_some(runtime)
}

/// The audio class owns foreground authorization. These operations are for
/// BSP kernel callers with interrupts disabled and the kernel lock held.
/// Status reports only the currently live binding.
pub fn iso_out_status() -> Option<IsoStatus> {
    let runtime = live_runtime()?;
    let audio = runtime.audio.as_ref()?;
    (audio.accepts_packets() && runtime.controller.slots.live(audio.target.handle))
        .then(|| audio.status(runtime.controller.function))
}

/// Copy whole milliseconds of interleaved signed 16-bit little-endian PCM.
/// Returns the number of packets published. A zero count is backpressure.
/// The caller retries the unaccepted suffix after controller progress.
pub fn submit_iso_out(handle: SlotHandle, bytes: &[u8]) -> Result<usize, IsoError> {
    if !bytes.len().is_multiple_of(iso::PACKET_BYTES) {
        return Err(IsoError::PacketLength);
    }
    let runtime = live_runtime().ok_or(IsoError::Unavailable)?;
    let audio = runtime.audio.as_mut().ok_or(IsoError::Unavailable)?;
    if !audio.accepts_packets()
        || audio.target.handle != handle
        || !runtime.controller.slots.live(handle)
    {
        return Err(IsoError::Unavailable);
    }
    match audio.post(&runtime.controller, bytes) {
        Ok(count) => Ok(count),
        Err(error) => {
            report("USB ISO OUT TRANSPORT FAILED ", error);
            runtime.quarantine();
            Err(IsoError::Transport)
        }
    }
}

/// Fence further submissions immediately. The asynchronous controller pump
/// confirms Stop Endpoint and Set TR Dequeue Pointer before reuse.
pub fn close_iso_out(handle: SlotHandle) -> Result<(), IsoError> {
    let runtime = live_runtime().ok_or(IsoError::Unavailable)?;
    let audio = runtime.audio.as_mut().ok_or(IsoError::Unavailable)?;
    if audio.target.handle != handle || !runtime.controller.slots.live(handle) || audio.closing() {
        return Err(IsoError::Unavailable);
    }
    if audio.phase == PlaybackPhase::Running {
        audio.phase = PlaybackPhase::Settling;
    }
    Ok(())
}
