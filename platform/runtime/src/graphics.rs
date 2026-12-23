//! Bounded presentation for a child explicitly granted a foreground display.
//! Use `Session` to acquire input and presentation together and distinguish
//! display revocation from an application or transport failure.
use crate::foreground::{Client, RawKey};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

const INFO: u64 = 0x7fd1;
const PRESENT: u64 = 0x7fd2;
const CONTROL: u64 = 0x7fd5;
const POINTER: u64 = 0x7fd6;
const MAX_PIXELS: usize = 16_384;
const STALE: i64 = -116;

static DISPLAY: AtomicU64 = AtomicU64::new(0);
static SESSION_WRITER: AtomicU64 = AtomicU64::new(0);
static PHYSICAL_REQUESTS: AtomicU64 = AtomicU64::new(0);
static PHYSICAL_EVENTS: AtomicU64 = AtomicU64::new(0);
static NEXT_DISPLAY: AtomicU64 = AtomicU64::new(0);
static NEXT_RIGHTS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn install(display: u64, requests: u64, events: u64) {
    DISPLAY.store(display, Relaxed);
    PHYSICAL_REQUESTS.store(requests, Relaxed);
    PHYSICAL_EVENTS.store(events, Relaxed);
}

pub(crate) fn startup_handle() -> u64 {
    DISPLAY.load(Relaxed)
}

pub(crate) fn session_writer() -> u64 {
    SESSION_WRITER.load(Relaxed)
}

#[doc(hidden)]
pub fn physical_channel() -> Option<(u64, u64)> {
    let requests = PHYSICAL_REQUESTS.load(Relaxed);
    let events = PHYSICAL_EVENTS.load(Relaxed);
    (requests != 0 && events != 0).then_some((requests, events))
}

#[doc(hidden)]
pub fn grant_next_supervisor() {
    arm(DISPLAY.load(Relaxed), crate::RIGHT_WRITE);
}

fn arm(handle: u64, rights: u64) {
    NEXT_RIGHTS.store(rights, Relaxed);
    NEXT_DISPLAY.store(handle, Relaxed);
}

pub(crate) fn take_next_display() -> Option<(u64, u32)> {
    let handle = NEXT_DISPLAY.swap(0, Relaxed);
    (handle != 0).then(|| (handle, NEXT_RIGHTS.load(Relaxed) as u32))
}

#[doc(hidden)]
pub fn cancel_next_grant() {
    take_next_display();
}

fn call(number: u64, a: u64, b: u64, c: u64) -> Result<u64, i64> {
    let value = unsafe { crate::syscall3(number, a, b, c) };
    if value < 0 {
        Err(value)
    } else {
        Ok(value as u64)
    }
}

#[doc(hidden)]
pub struct Reservation {
    controller: u64,
    writer: u64,
}

impl Reservation {
    pub fn reserve() -> Result<Self, i64> {
        let permit = DISPLAY.load(Relaxed);
        if permit == 0 {
            return Err(-1);
        }
        let controller = call(CONTROL, permit, 1, 0)?;
        let mut reservation = Self {
            controller,
            writer: 0,
        };
        reservation.writer = call(CONTROL, controller, 2, 0)?;
        Ok(reservation)
    }

    pub fn grant_next_child(&self) {
        arm(self.writer, crate::RIGHT_READ | crate::RIGHT_WRITE);
    }

    /// End presentation before the terminal producer is asked to restore.
    pub fn revoke(mut self) -> Result<(), i64> {
        crate::close(self.controller)?;
        self.controller = 0;
        Ok(())
    }

    /// Retire the display and close the sole foreground events writer in
    /// one kernel operation, discarding input still queued for the child.
    #[doc(hidden)]
    pub fn revoke_with_input(mut self, events: u64) -> Result<(), i64> {
        call(CONTROL, self.controller, 4, events)?;
        self.controller = 0;
        Ok(())
    }

    pub fn activate(&self, child: u64) -> Result<(), i64> {
        if child == 0 {
            return Err(-22);
        }
        call(CONTROL, self.controller, 3, child).map(|_| ())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.controller != 0 {
            let _ = crate::close(self.controller);
        }
        if self.writer != 0 {
            let _ = crate::close(self.writer);
        }
    }
}

/// An active, spawn-granted XRGB8888 display. Use one instance per lease.
pub struct Display {
    handle: u64,
    generation: u64,
    sequence: u64,
    pub width: u32,
    pub height: u32,
}

impl Display {
    pub fn current() -> Result<Self, i64> {
        let handle = DISPLAY.load(Relaxed);
        if handle == 0 {
            return Err(-1);
        }
        let info = Self::info(handle)?;
        Ok(Self {
            handle,
            generation: u64::from_le_bytes(info[24..32].try_into().unwrap()),
            sequence: u64::from_le_bytes(info[32..40].try_into().unwrap()),
            width: u32::from_le_bytes(info[..4].try_into().unwrap()),
            height: u32::from_le_bytes(info[4..8].try_into().unwrap()),
        })
    }

    fn info(handle: u64) -> Result<[u8; 48], i64> {
        let mut info = [0; 48];
        call(INFO, handle, info.as_mut_ptr() as u64, 0)?;
        Ok(info)
    }

    /// Present a tightly packed rectangle of at most 16,384 pixels.
    pub fn present(
        &mut self,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        pixels: &[u32],
    ) -> Result<(), i64> {
        let count = u64::from(width) * u64::from(height);
        if count == 0 || count > MAX_PIXELS as u64 || count != pixels.len() as u64 {
            return Err(-22);
        }
        let sequence = self.sequence.checked_add(1).ok_or(STALE)?;
        let mut request = [0u8; 48];
        request[..8].copy_from_slice(&sequence.to_le_bytes());
        for (field, value) in
            request[8..32]
                .chunks_exact_mut(4)
                .zip([x, y, width, height, width * 4, 1 | (32 << 8)])
        {
            field.copy_from_slice(&value.to_le_bytes());
        }
        request[32..40].copy_from_slice(&(count * 4).to_le_bytes());
        request[40..].copy_from_slice(&self.generation.to_le_bytes());
        call(
            PRESENT,
            self.handle,
            request.as_ptr() as u64,
            pixels.as_ptr() as u64,
        )?;
        self.sequence = sequence;
        Ok(())
    }
}

/// How a graphical operation ended the client session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The kernel confirmed that the activated display grant is stale.
    Revoked,
    /// The operation failed without confirmation of grant revocation.
    Failed,
}

impl Stop {
    /// The process exit code. A voluntary quit returns zero.
    /// A caller should report a diagnostic for Failed and exit quietly for Revoked.
    pub const fn status(self) -> i32 {
        match self {
            Self::Revoked => 130,
            Self::Failed => 2,
        }
    }
}

/// Relative mouse counts or tablet display pixels. Right, down and wheel
/// up are positive. Button bits 0, 1 and 2 mean left, right and middle.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerEvent {
    pub dx: i16,
    pub dy: i16,
    pub wheel: i16,
    pub buttons: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerPoll {
    Empty,
    Event(PointerEvent),
    Unavailable,
}

#[doc(hidden)]
pub fn pointer_source() -> Option<&'static str> {
    match call(POINTER, 0, 0, 1) {
        Ok(0) => Some("none"),
        Ok(1) => Some("ps2-aux"),
        Ok(2) => Some("usb-hid"),
        _ => None,
    }
}

/// Completed auxiliary packet resynchronizations since PS/2 pointer probe.
#[doc(hidden)]
pub fn ps2_resyncs() -> Option<u64> {
    call(POINTER, 0, 0, 2).ok()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScaleMode {
    Native,
    #[default]
    IntegerFit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Viewport {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    scale: u32,
}

impl Viewport {
    fn fit(screen: (u32, u32), source: (u32, u32), mode: ScaleMode) -> Result<Self, Stop> {
        let (sw, sh) = screen;
        let (w, h) = source;
        if w == 0 || h == 0 || w > sw || h > sh {
            return Err(Stop::Failed);
        }
        let scale = match mode {
            ScaleMode::Native => 1,
            ScaleMode::IntegerFit => (sw / w).min(sh / h),
        };
        let width = w * scale;
        let height = h * scale;
        Ok(Self {
            x: (sw - width) / 2,
            y: (sh - height) / 2,
            width,
            height,
            scale,
        })
    }
}

/// A foreground graphical client with one activated input and display grant.
pub struct Session {
    input: Client,
    display: Display,
    scale_mode: ScaleMode,
    viewport: Option<Viewport>,
    tile: Vec<u32>,
}

impl Session {
    pub fn connect() -> Result<Self, Stop> {
        let mut input = Client::connect().map_err(|_| Stop::Failed)?;
        input.acquire_graphics().map_err(|_| Stop::Failed)?;
        // Ready follows display activation. A stale INFO now names the
        // grant that was activated for this child.
        let display = Display::current().map_err(|code| {
            if code == STALE {
                Stop::Revoked
            } else {
                Stop::Failed
            }
        })?;
        SESSION_WRITER.store(display.handle, Relaxed);
        Ok(Self {
            input,
            display,
            scale_mode: ScaleMode::default(),
            viewport: None,
            tile: Vec::new(),
        })
    }

    pub fn size(&self) -> (u32, u32) {
        (self.display.width, self.display.height)
    }

    /// Poll one key. An empty live queue yields None.
    pub fn try_key(&mut self) -> Result<Option<RawKey>, Stop> {
        match self.input.try_raw_key() {
            Ok(key) if self.input.lease().is_some() => Ok(key),
            _ => Err(self.check_revocation()),
        }
    }

    /// Poll from the activated PID. An empty queue or absent device yields None.
    pub fn try_pointer(&mut self) -> Result<Option<PointerEvent>, Stop> {
        match self.poll_pointer()? {
            PointerPoll::Event(event) => Ok(Some(event)),
            PointerPoll::Empty | PointerPoll::Unavailable => Ok(None),
        }
    }

    /// Poll from the activated PID and distinguish device loss from an empty queue.
    /// Keep the Session and poll again for events after the device reattaches.
    pub fn poll_pointer(&mut self) -> Result<PointerPoll, Stop> {
        if self.input.lease().is_none() {
            return Err(self.check_revocation());
        }
        let mut event = [0u8; 8];
        match call(POINTER, self.display.handle, event.as_mut_ptr() as u64, 0) {
            Ok(0) => Ok(PointerPoll::Empty),
            Ok(1) => Ok(PointerPoll::Event(PointerEvent {
                dx: i16::from_le_bytes([event[0], event[1]]),
                dy: i16::from_le_bytes([event[2], event[3]]),
                wheel: i16::from_le_bytes([event[4], event[5]]),
                buttons: event[6],
            })),
            Ok(2) => Ok(PointerPoll::Unavailable),
            Err(STALE) => Err(Stop::Revoked),
            _ => Err(Stop::Failed),
        }
    }

    pub fn set_scale_mode(&mut self, mode: ScaleMode) {
        self.scale_mode = mode;
    }

    /// Present a complete packed logical frame using centred integer scaling.
    /// This submits bounded display rectangles and shares the display sequence.
    pub fn present_frame(&mut self, width: u32, height: u32, pixels: &[u32]) -> Result<(), Stop> {
        let viewport = Viewport::fit(self.size(), (width, height), self.scale_mode)?;
        if u64::from(width) * u64::from(height) != pixels.len() as u64 {
            return Err(Stop::Failed);
        }
        if self.tile.is_empty() {
            self.tile
                .try_reserve_exact(MAX_PIXELS)
                .map_err(|_| Stop::Failed)?;
            self.tile.resize(MAX_PIXELS, 0);
        }
        if self.viewport != Some(viewport) {
            self.viewport = None;
            let (sw, sh) = self.size();
            let right = viewport.x + viewport.width;
            let bottom = viewport.y + viewport.height;
            for (x, y, w, h) in [
                (0, 0, sw, viewport.y),
                (0, bottom, sw, sh - bottom),
                (0, viewport.y, viewport.x, viewport.height),
                (right, viewport.y, sw - right, viewport.height),
            ] {
                self.present_tiles(x, y, w, h, |_, _| 0)?;
            }
        }
        self.present_tiles(
            viewport.x,
            viewport.y,
            viewport.width,
            viewport.height,
            |x, y| {
                pixels
                    [(y / viewport.scale) as usize * width as usize + (x / viewport.scale) as usize]
            },
        )?;
        self.viewport = Some(viewport);
        Ok(())
    }

    fn present_tiles(
        &mut self,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        pixel: impl Fn(u32, u32) -> u32,
    ) -> Result<(), Stop> {
        if height == 0 {
            return Ok(());
        }
        for left in (0..width).step_by(MAX_PIXELS) {
            let columns = (width - left).min(MAX_PIXELS as u32);
            let rows_per_tile = MAX_PIXELS / columns as usize;
            for top in (0..height).step_by(rows_per_tile) {
                let rows = (height - top).min(rows_per_tile as u32);
                let tile = &mut self.tile[..(columns * rows) as usize];
                for (row, values) in tile.chunks_exact_mut(columns as usize).enumerate() {
                    for (column, value) in values.iter_mut().enumerate() {
                        *value = pixel(left + column as u32, top + row as u32);
                    }
                }
                let result = self.display.present(x + left, y + top, columns, rows, tile);
                self.present_result(result)?;
            }
        }
        Ok(())
    }

    /// Present a tightly packed XRGB8888 rectangle of at most 16,384 pixels.
    pub fn present(
        &mut self,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        pixels: &[u32],
    ) -> Result<(), Stop> {
        let result = self.display.present(x, y, width, height, pixels);
        self.viewport = None;
        self.present_result(result)
    }

    fn present_result(&self, result: Result<(), i64>) -> Result<(), Stop> {
        match result {
            Ok(()) => Ok(()),
            // A stale sequence can also refuse present. Query the same grant.
            Err(STALE) => Err(self.check_revocation()),
            Err(_) => Err(Stop::Failed),
        }
    }

    /// Return the active display and input lease to the shell and wait for
    /// its restoration acknowledgement. This ends the graphical Session.
    pub fn release(&mut self) -> Result<(), Stop> {
        self.input.release().map_err(|_| self.check_revocation())
    }

    fn check_revocation(&self) -> Stop {
        match Display::info(self.display.handle) {
            Err(STALE) => Stop::Revoked,
            _ => Stop::Failed,
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Disable in-process playback before Client closes its input channels.
        SESSION_WRITER.store(0, Relaxed);
    }
}
