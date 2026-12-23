pub mod pointer_reports;

#[cfg(test)]
use std::vec::Vec;

#[cfg(test)]
use crate::handle::MAX_HANDLES;
use crate::handle::{HandleError, HandleTable, Object, RIGHT_READ, RIGHT_WRITE};
use crate::syscall::{
    ERROR_AGAIN, ERROR_BAD_HANDLE, ERROR_FAULT, ERROR_INVALID, ERROR_IO, ERROR_RIGHTS, ERROR_STALE,
    ERROR_TOO_MANY_HANDLES,
};
use crate::user_memory::UserMemoryError;
use absd_fbcon::{Channel, Geometry};

#[cfg(not(test))]
static mut MIRROR_SUPPRESSED: bool = false;
#[cfg(not(test))]
static mut EMERGENCY: bool = false;
#[cfg(test)]
std::thread_local! {
    static MIRROR_SUPPRESSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EMERGENCY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn set_presentation_owned(owned: bool) {
    #[cfg(test)]
    MIRROR_SUPPRESSED.with(|flag| flag.set(owned));
    #[cfg(not(test))]
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(MIRROR_SUPPRESSED), owned);
    }
}

pub fn mirror_suppressed() -> bool {
    #[cfg(test)]
    return MIRROR_SUPPRESSED.with(std::cell::Cell::get);
    #[cfg(not(test))]
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(MIRROR_SUPPRESSED))
    }
}

pub fn emergency_active() -> bool {
    #[cfg(test)]
    return EMERGENCY.with(std::cell::Cell::get);
    #[cfg(not(test))]
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(EMERGENCY))
    }
}

pub fn set_emergency() {
    #[cfg(test)]
    EMERGENCY.with(|flag| flag.set(true));
    #[cfg(not(test))]
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(EMERGENCY), true);
    }
}

/// Relative mouse counts or tablet display pixels (down and right positive).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PointerEvent {
    pub dx: i16,
    pub dy: i16,
    pub wheel: i16,
    pub buttons: u8,
}

impl PointerEvent {
    pub fn encode(self) -> [u8; 8] {
        let [xl, xh] = self.dx.to_le_bytes();
        let [yl, yh] = self.dy.to_le_bytes();
        let [wl, wh] = self.wheel.to_le_bytes();
        [xl, xh, yl, yh, wl, wh, self.buttons, 0]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum PointerPoll {
    Empty = 0,
    Event = 1,
    Unavailable = 2,
}

const POINTER_CAPACITY: usize = 128;
const EMPTY_POINTER: PointerEvent = PointerEvent {
    dx: 0,
    dy: 0,
    wheel: 0,
    buttons: 0,
};

#[derive(Clone, Debug, Eq, PartialEq)]
struct PointerQueue {
    holder: u64,
    events: [PointerEvent; POINTER_CAPACITY],
    first: usize,
    count: usize,
    buttons: u8,
    delivered_buttons: u8,
    observed_buttons: u8,
    suppressed_buttons: u8,
    loss_pending: bool,
    coalesced: Option<[i64; 3]>,
}

impl PointerQueue {
    const fn new() -> Self {
        Self {
            holder: 0,
            events: [EMPTY_POINTER; POINTER_CAPACITY],
            first: 0,
            count: 0,
            buttons: 0,
            delivered_buttons: 0,
            observed_buttons: 0,
            suppressed_buttons: 0,
            loss_pending: false,
            coalesced: None,
        }
    }

    fn reset(&mut self, holder: u64) {
        self.holder = holder;
        self.discard_unread();
        self.delivered_buttons = 0;
        self.suppressed_buttons = self.observed_buttons;
        self.loss_pending = false;
    }

    fn discard_unread(&mut self) {
        self.first = 0;
        self.count = 0;
        self.buttons = 0;
        self.coalesced = None;
    }

    fn push(&mut self, event: PointerEvent) {
        if event.dx == 0 && event.dy == 0 && event.wheel == 0 && event.buttons == self.buttons {
            return;
        }
        self.buttons = event.buttons;
        // Once the queue fills, compact the unread samples and accumulate
        // into the same sum until the holder drains it.
        if self.count == POINTER_CAPACITY {
            let mut sum = [0; 3];
            for &unread in &self.events {
                Self::accumulate(&mut sum, unread);
            }
            self.coalesced = Some(sum);
            self.count = 0;
        }
        if let Some(sum) = &mut self.coalesced {
            Self::accumulate(sum, event);
        } else {
            self.events[(self.first + self.count) % POINTER_CAPACITY] = event;
            self.count += 1;
        }
    }

    fn accumulate(sum: &mut [i64; 3], event: PointerEvent) {
        for (axis, delta) in sum.iter_mut().zip([event.dx, event.dy, event.wheel]) {
            *axis = axis.saturating_add(i64::from(delta));
        }
    }

    fn read(
        &mut self,
        source_available: bool,
        copy: impl FnOnce(&[u8; 8]) -> bool,
    ) -> Result<PointerPoll, i64> {
        // A holder that saw a press must see its release even if the device
        // reattaches before the next poll. The loss notice precedes new input.
        if self.loss_pending {
            if self.delivered_buttons != 0 {
                if !copy(&EMPTY_POINTER.encode()) {
                    return Err(ERROR_FAULT);
                }
                self.delivered_buttons = 0;
                return Ok(PointerPoll::Event);
            }
            self.loss_pending = false;
            return Ok(PointerPoll::Unavailable);
        }
        if !source_available {
            return Ok(PointerPoll::Unavailable);
        }

        let event = if let Some(sum) = self.coalesced {
            let [dx, dy, wheel] =
                sum.map(|axis| axis.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16);
            PointerEvent {
                dx,
                dy,
                wheel,
                buttons: self.buttons,
            }
        } else if self.count != 0 {
            self.events[self.first]
        } else {
            return Ok(PointerPoll::Empty);
        };
        if !copy(&event.encode()) {
            return Err(ERROR_FAULT);
        }

        self.delivered_buttons = event.buttons;
        if let Some(mut sum) = self.coalesced {
            for (axis, delta) in sum.iter_mut().zip([event.dx, event.dy, event.wheel]) {
                *axis -= i64::from(delta);
            }
            self.coalesced = (sum != [0; 3]).then_some(sum);
        } else {
            self.first = (self.first + 1) % POINTER_CAPACITY;
            self.count -= 1;
        }
        Ok(PointerPoll::Event)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisplayState {
    pub writers: u32,
    pub generation: u64,
    pub next_generation: u64,
    pub high_water: u64,
    pub masked: bool,
    pub active: bool,
    scoped: bool,
    pointer: PointerQueue,
    pub geometry: Option<Geometry>,
    #[cfg(test)]
    pub pixels: Vec<u8>,
}

#[cfg(test)]
static TEST_STAGING_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static mut STAGING: [u8; 65536] = [0; 65536];

impl Default for DisplayState {
    fn default() -> Self {
        Self::new()
    }
}

impl DisplayState {
    pub const fn new_const() -> Self {
        Self {
            writers: 0,
            generation: 0,
            next_generation: 1,
            high_water: 0,
            masked: false,
            active: false,
            scoped: false,
            pointer: PointerQueue::new(),
            geometry: None,
            #[cfg(test)]
            pixels: Vec::new(),
        }
    }

    pub fn new() -> Self {
        let state = Self::new_const();
        #[cfg(test)]
        let state = {
            let mut state = state;
            state.pixels = vec![0; default_geometry().bytes()];
            state
        };
        state
    }

    pub fn open(
        &mut self,
        table: &mut HandleTable,
        pid: u64,
        framebuffer_ready: bool,
    ) -> Result<u64, i64> {
        if pid != 1 {
            return Err(ERROR_RIGHTS);
        }
        if !framebuffer_ready {
            return Err(ERROR_IO);
        }
        if self.scoped || self.writers != 0 || self.next_generation == u64::MAX {
            return Err(ERROR_AGAIN);
        }
        let generation = self.next_generation;
        let handle = table
            .insert(Object::Display(generation), RIGHT_READ | RIGHT_WRITE)
            .map_err(handle_error)?;
        self.next_generation += 1;
        self.generation = generation;
        self.high_water = 0;
        self.masked = false;
        self.active = true;
        self.geometry = Some(default_geometry());
        self.clear_buffer();
        self.masked = false;
        self.retain(RIGHT_WRITE);
        set_presentation_owned(true);
        Ok(handle)
    }

    pub fn reserve(
        &mut self,
        table: &mut HandleTable,
        permit: u64,
        geometry: Option<Geometry>,
    ) -> Result<u64, i64> {
        let grant = table.lookup(permit).map_err(handle_error)?;
        if grant.object != Object::DisplayPermit {
            return Err(ERROR_BAD_HANDLE);
        }
        grant.require(RIGHT_WRITE).map_err(handle_error)?;
        let geometry = geometry
            .filter(|g| {
                g.bytes_per_pixel == 4
                    && g.red == (Channel { shift: 16, bits: 8 })
                    && g.green == (Channel { shift: 8, bits: 8 })
                    && g.blue == (Channel { shift: 0, bits: 8 })
            })
            .ok_or(ERROR_IO)?;
        if self.scoped || self.writers != 0 || self.next_generation == u64::MAX {
            return Err(ERROR_AGAIN);
        }
        let generation = self.next_generation;
        let controller = table
            .insert(Object::DisplayController(generation), RIGHT_WRITE)
            .map_err(handle_error)?;
        self.next_generation += 1;
        self.generation = generation;
        self.high_water = 0;
        self.scoped = true;
        self.active = false;
        self.geometry = Some(geometry);
        Ok(controller)
    }

    pub fn control(&self, table: &HandleTable, controller: u64) -> Result<u64, i64> {
        let grant = table.lookup(controller).map_err(handle_error)?;
        let Object::DisplayController(generation) = grant.object else {
            return Err(ERROR_BAD_HANDLE);
        };
        grant.require(RIGHT_WRITE).map_err(handle_error)?;
        if !self.scoped || generation != self.generation {
            return Err(ERROR_STALE);
        }
        Ok(generation)
    }

    pub fn grant_writer(&mut self, table: &mut HandleTable, controller: u64) -> Result<u64, i64> {
        let generation = self.control(table, controller)?;
        self.writer(table, generation)
    }

    fn writer(&mut self, table: &mut HandleTable, generation: u64) -> Result<u64, i64> {
        let writer = table
            .insert(Object::Display(generation), RIGHT_READ | RIGHT_WRITE)
            .map_err(handle_error)?;
        self.retain(RIGHT_WRITE);
        Ok(writer)
    }

    pub fn activate(&mut self, table: &HandleTable, controller: u64) -> Result<(), i64> {
        self.activate_for(table, controller, 0)
    }

    pub fn activate_for(
        &mut self,
        table: &HandleTable,
        controller: u64,
        holder: u64,
    ) -> Result<(), i64> {
        self.control(table, controller)?;
        if self.active || self.writers == 0 {
            return Err(ERROR_AGAIN);
        }
        self.pointer.reset(holder);
        self.active = true;
        self.masked = false;
        set_presentation_owned(true);
        Ok(())
    }

    /// Zero identifies acquisition outside an active Session.
    pub fn pointer_generation(&self) -> u64 {
        if self.active && self.pointer.holder != 0 {
            self.generation
        } else {
            0
        }
    }

    pub fn pointer_report(&mut self, generation: u64, mut event: PointerEvent) {
        let active = self.pointer_generation();
        let queue = &mut self.pointer;
        queue.observed_buttons = event.buttons;
        queue.suppressed_buttons &= event.buttons;
        if generation == 0 || generation != active {
            // An old descriptor can complete after activation. Observe its
            // button state for suppression, without publishing its motion.
            queue.suppressed_buttons |= event.buttons;
            return;
        }
        event.buttons &= !queue.suppressed_buttons;
        queue.push(event);
    }

    /// The decoder has tentative motion with no reliable button observation.
    pub fn pointer_motion(&mut self, generation: u64, mut event: PointerEvent) {
        if generation == 0 || generation != self.pointer_generation() {
            return;
        }
        event.buttons = self.pointer.buttons;
        self.pointer.push(event);
    }

    pub fn pointer_lost(&mut self) {
        if self.pointer_generation() != 0 {
            let queue = &mut self.pointer;
            queue.discard_unread();
            queue.suppressed_buttons = queue.observed_buttons;
            queue.loss_pending = true;
        }
    }

    pub fn try_pointer(
        &mut self,
        table: &HandleTable,
        handle: u64,
        pid: u64,
        source_available: bool,
        copy: impl FnOnce(&[u8; 8]) -> bool,
    ) -> Result<PointerPoll, i64> {
        self.check(table, handle, self.generation, RIGHT_READ)?;
        let queue = &mut self.pointer;
        if !self.scoped || pid == 0 || queue.holder != pid {
            return Err(ERROR_RIGHTS);
        }
        queue.read(source_available, copy)
    }

    /// A matching reservation retired. The result records whether active
    /// pixels and the console cursor need clearing.
    pub fn retire(&mut self, generation: u64) -> Option<bool> {
        if !self.scoped || generation != self.generation {
            return None;
        }
        self.scoped = false;
        self.pointer.reset(0);
        self.writers = 0;
        let clear = core::mem::take(&mut self.active);
        if clear {
            set_presentation_owned(false);
        }
        Some(clear)
    }

    pub fn retain_writer(&mut self, generation: u64, rights: u32) {
        if generation == self.generation && (self.scoped || self.active) {
            self.retain(rights);
        }
    }

    pub fn release_writer(&mut self, generation: u64, rights: u32) -> bool {
        if generation != self.generation || rights & RIGHT_WRITE == 0 || self.writers == 0 {
            return false;
        }
        if self.scoped {
            self.writers -= 1;
            return false;
        }
        self.release(rights);
        self.writers == 0
    }

    pub fn retain(&mut self, rights: u32) {
        if rights & RIGHT_WRITE != 0 {
            self.writers += 1;
        }
    }

    pub fn release(&mut self, rights: u32) {
        if rights & RIGHT_WRITE != 0 {
            assert!(self.writers > 0);
            self.writers -= 1;
            if self.writers == 0 {
                self.active = false;
                self.masked = true;
                self.clear_buffer();
            }
        }
    }

    pub fn check(
        &self,
        table: &HandleTable,
        handle: u64,
        generation: u64,
        rights: u32,
    ) -> Result<(), i64> {
        let found = table.lookup(handle).map_err(handle_error)?;
        let Object::Display(open_generation) = found.object else {
            return Err(ERROR_BAD_HANDLE);
        };
        if !self.active || open_generation != generation || generation != self.generation {
            return Err(ERROR_STALE);
        }
        found.require(rights).map_err(handle_error)
    }

    /// PCM uses the scoped foreground writer. The private MWM writer does
    /// not grant audio, even while it can present.
    pub fn playback_generation(&self, table: &HandleTable, writer: u64) -> Result<u64, i64> {
        self.check(table, writer, self.generation, RIGHT_WRITE)?;
        if !self.scoped {
            return Err(ERROR_STALE);
        }
        Ok(self.generation)
    }

    pub fn info(&self, table: &HandleTable, handle: u64) -> Result<[u8; 48], i64> {
        let found = table.lookup(handle).map_err(handle_error)?;
        let Object::Display(open_generation) = found.object else {
            return Err(ERROR_BAD_HANDLE);
        };
        if !self.active || open_generation != self.generation {
            return Err(ERROR_STALE);
        }
        found.require(RIGHT_READ).map_err(handle_error)?;
        let geometry = self.geometry.ok_or(ERROR_IO)?;
        let mut record = [0u8; 48];
        put_u32(&mut record, 0, geometry.width as u32);
        put_u32(&mut record, 4, geometry.height as u32);
        put_u32(&mut record, 8, geometry.pitch as u32);
        record[12] = 32;
        record[13] = 1;
        for (offset, channel) in [
            (16, geometry.red),
            (18, geometry.green),
            (20, geometry.blue),
        ] {
            record[offset] = channel.shift;
            record[offset + 1] = channel.bits;
        }
        put_u64(&mut record, 24, self.generation);
        put_u64(&mut record, 32, self.high_water);
        put_u64(&mut record, 40, 65536);
        Ok(record)
    }

    pub fn present(
        &mut self,
        table: &HandleTable,
        handle: u64,
        request: [u8; 48],
        write: impl FnOnce(Geometry, u32, u32, u32, u32, u32, &[u8]) -> Result<(), i64>,
        validate: impl FnOnce(usize) -> Result<(), UserMemoryError>,
        mut copy: impl FnMut(&mut [u8]) -> Result<(), UserMemoryError>,
    ) -> Result<(), i64> {
        let sequence = u64_at(&request, 0);
        let x = u32_at(&request, 8);
        let y = u32_at(&request, 12);
        let width = u32_at(&request, 16);
        let height = u32_at(&request, 20);
        let pitch = u32_at(&request, 24);
        let format = u32_at(&request, 28);
        let payload_length = u64_at(&request, 32);
        let generation = u64_at(&request, 40);
        self.check(table, handle, generation, RIGHT_WRITE)?;
        if sequence == 0 || sequence <= self.high_water || self.high_water == u64::MAX {
            return Err(ERROR_STALE);
        }
        let geometry = self.geometry.ok_or(ERROR_IO)?;
        if format != 1 | (32 << 8) {
            return Err(ERROR_INVALID);
        }
        let payload_length = usize::try_from(payload_length).map_err(|_| ERROR_INVALID)?;
        validate_rectangle(geometry, x, y, width, height, pitch, payload_length)?;
        validate(payload_length).map_err(|_| ERROR_FAULT)?;
        #[cfg(test)]
        let _guard = TEST_STAGING_LOCK.lock().unwrap();
        let staging = unsafe { &mut *core::ptr::addr_of_mut!(STAGING) };
        copy(&mut staging[..payload_length]).map_err(|_| ERROR_FAULT)?;
        write_rect_to_buffer(
            self,
            geometry,
            x,
            y,
            width,
            height,
            pitch,
            &staging[..payload_length],
            write,
        )?;
        self.high_water = sequence;
        self.masked = false;
        Ok(())
    }

    pub fn mask(
        &mut self,
        table: &HandleTable,
        handle: u64,
        sequence: u64,
        generation: u64,
    ) -> Result<(), i64> {
        self.check(table, handle, generation, RIGHT_WRITE)?;
        if sequence == 0 || sequence <= self.high_water || self.high_water == u64::MAX {
            return Err(ERROR_STALE);
        }
        self.clear_buffer();
        self.masked = true;
        self.high_water = sequence;
        Ok(())
    }

    pub fn console_restore(
        &mut self,
        table: &HandleTable,
        handle: u64,
        sequence: u64,
        generation: u64,
    ) -> Result<(), i64> {
        if self.scoped {
            return Err(ERROR_RIGHTS);
        }
        self.check(table, handle, generation, RIGHT_WRITE)?;
        if sequence == 0 || sequence <= self.high_water || self.high_water == u64::MAX {
            return Err(ERROR_STALE);
        }
        set_presentation_owned(false);
        self.high_water = sequence;
        Ok(())
    }

    pub fn fault_fixture(
        &self,
        table: &HandleTable,
        handle: u64,
        generation: u64,
        fault_boot: bool,
        quiescent: bool,
    ) -> Result<(), i64> {
        if self.scoped {
            return Err(ERROR_RIGHTS);
        }
        self.check(table, handle, generation, RIGHT_WRITE)?;
        if !fault_boot || !quiescent {
            return Err(ERROR_INVALID);
        }
        Ok(())
    }

    #[cfg(test)]
    fn clear_buffer(&mut self) {
        let geometry = self.geometry.expect("geometry");
        for y in 0..geometry.height {
            for x in 0..geometry.width {
                let index = y * geometry.pitch + x * geometry.bytes_per_pixel;
                let value = 0x102040u32.to_le_bytes();
                self.pixels[index..index + geometry.bytes_per_pixel]
                    .copy_from_slice(&value[..geometry.bytes_per_pixel]);
            }
        }
    }

    #[cfg(not(test))]
    fn clear_buffer(&mut self) {}
}

pub fn boot_init_word(
    feature_enabled: bool,
    demo: bool,
    fault: bool,
    incompatible_smp: bool,
) -> Result<Option<u64>, i64> {
    if fault && !demo || incompatible_smp && (demo || fault) {
        return Err(crate::syscall::ERROR_INVALID);
    }
    if !feature_enabled {
        return if demo || fault {
            Err(crate::syscall::ERROR_NOT_IMPLEMENTED)
        } else {
            Ok(None)
        };
    }
    Ok(demo.then_some(0x4d57))
}

pub fn default_geometry() -> Geometry {
    Geometry::direct(
        1024,
        768,
        4096,
        32,
        Channel { shift: 16, bits: 8 },
        Channel { shift: 8, bits: 8 },
        Channel { shift: 0, bits: 8 },
    )
    .unwrap()
}

fn put_u32(record: &mut [u8; 48], offset: usize, value: u32) {
    record[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(record: &mut [u8; 48], offset: usize, value: u64) {
    record[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn u32_at(request: &[u8; 48], offset: usize) -> u32 {
    u32::from_le_bytes(request[offset..offset + 4].try_into().unwrap())
}

fn u64_at(request: &[u8; 48], offset: usize) -> u64 {
    u64::from_le_bytes(request[offset..offset + 8].try_into().unwrap())
}

pub fn request_snapshot(bytes: &[u8]) -> Result<[u8; 48], i64> {
    bytes.try_into().map_err(|_| ERROR_FAULT)
}

pub fn validate_rectangle(
    geometry: Geometry,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    pitch: u32,
    payload_length: usize,
) -> Result<(), i64> {
    if width == 0 || height == 0 || pitch == 0 || payload_length == 0 {
        return Err(ERROR_INVALID);
    }
    let row_bytes = width
        .checked_mul(geometry.bytes_per_pixel as u32)
        .ok_or(ERROR_INVALID)?;
    if pitch < row_bytes {
        return Err(ERROR_INVALID);
    }
    if x.checked_add(width)
        .is_none_or(|end| end > geometry.width as u32)
        || y.checked_add(height)
            .is_none_or(|end| end > geometry.height as u32)
    {
        return Err(ERROR_INVALID);
    }
    let expected = (pitch as usize)
        .checked_mul(height as usize)
        .ok_or(ERROR_INVALID)?;
    if expected != payload_length || payload_length > 65536 {
        return Err(ERROR_INVALID);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_rect_to_buffer(
    state: &mut DisplayState,
    geometry: Geometry,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    pitch: u32,
    payload: &[u8],
    write: impl FnOnce(Geometry, u32, u32, u32, u32, u32, &[u8]) -> Result<(), i64>,
) -> Result<(), i64> {
    validate_rectangle(geometry, x, y, width, height, pitch, payload.len())?;
    write(geometry, x, y, width, height, pitch, payload)?;
    #[cfg(test)]
    {
        for row in 0..height as usize {
            let destination =
                (y as usize + row) * geometry.pitch + x as usize * geometry.bytes_per_pixel;
            let source = row * pitch as usize;
            let count = width as usize * geometry.bytes_per_pixel;
            state.pixels[destination..destination + count]
                .copy_from_slice(&payload[source..source + count]);
        }
    }
    #[cfg(not(test))]
    let _ = state;
    Ok(())
}

fn handle_error(error: HandleError) -> i64 {
    match error {
        HandleError::Invalid => ERROR_BAD_HANDLE,
        HandleError::Rights => ERROR_RIGHTS,
        HandleError::Full => ERROR_TOO_MANY_HANDLES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_write(_: Geometry, _: u32, _: u32, _: u32, _: u32, _: u32, _: &[u8]) -> Result<(), i64> {
        Ok(())
    }

    fn open_fixture() -> (DisplayState, HandleTable, u64) {
        let mut state = DisplayState::new();
        let mut table = HandleTable::new(1);
        let handle = state.open(&mut table, 1, true).unwrap();
        (state, table, handle)
    }

    #[test]
    fn playback_requires_a_live_foreground_writer() {
        let (mut state, mut owner, legacy) = open_fixture();
        assert_eq!(state.playback_generation(&owner, legacy), Err(ERROR_STALE));
        state.release(RIGHT_WRITE);

        let permit = owner.insert(Object::DisplayPermit, RIGHT_WRITE).unwrap();
        let controller = state
            .reserve(&mut owner, permit, Some(default_geometry()))
            .unwrap();
        let writer = state.grant_writer(&mut owner, controller).unwrap();
        let reader = owner
            .insert(Object::Display(state.generation), RIGHT_READ)
            .unwrap();
        assert_eq!(
            state.playback_generation(&owner, permit),
            Err(ERROR_BAD_HANDLE)
        );
        assert_eq!(
            state.playback_generation(&owner, controller),
            Err(ERROR_BAD_HANDLE)
        );
        assert_eq!(state.playback_generation(&owner, writer), Err(ERROR_STALE));

        state.activate(&owner, controller).unwrap();
        let generation = state.playback_generation(&owner, writer).unwrap();
        assert_eq!(state.playback_generation(&owner, reader), Err(ERROR_RIGHTS));
        assert_eq!(state.retire(generation), Some(true));
        assert_eq!(state.playback_generation(&owner, writer), Err(ERROR_STALE));

        let successor = state
            .reserve(&mut owner, permit, Some(default_geometry()))
            .unwrap();
        let fresh_writer = state.grant_writer(&mut owner, successor).unwrap();
        state.activate(&owner, successor).unwrap();
        assert_ne!(
            state.playback_generation(&owner, fresh_writer).unwrap(),
            generation
        );
        assert_eq!(state.playback_generation(&owner, writer), Err(ERROR_STALE));
        assert_eq!(state.retire(generation), None);
        assert!(state.playback_generation(&owner, fresh_writer).is_ok());
    }

    #[test]
    fn revoked_foreground_alias_cannot_draw_into_the_successor() {
        let mut state = DisplayState::new();
        let mut owner = HandleTable::new(2);
        let mut child = HandleTable::new(3);
        let permit = owner.insert(Object::DisplayPermit, RIGHT_WRITE).unwrap();
        let controller = state
            .reserve(&mut owner, permit, Some(default_geometry()))
            .unwrap();
        let writer = state.writer(&mut child, state.generation).unwrap();
        let first = state.generation;
        assert_eq!(
            state.check(&child, writer, first, RIGHT_WRITE),
            Err(ERROR_STALE)
        );
        state.activate(&owner, controller).unwrap();
        assert_eq!(state.check(&child, writer, first, RIGHT_WRITE), Ok(()));
        assert!(mirror_suppressed());

        assert_eq!(state.retire(first), Some(true));
        assert!(!mirror_suppressed());
        let successor = state
            .reserve(&mut owner, permit, Some(default_geometry()))
            .unwrap();
        let _successor_writer = state.grant_writer(&mut owner, successor).unwrap();
        state.activate(&owner, successor).unwrap();
        assert_eq!(state.retire(first), None);
        state.release_writer(first, RIGHT_WRITE);
        assert_eq!(
            state.check(&child, writer, first, RIGHT_WRITE),
            Err(ERROR_STALE)
        );
        assert!(mirror_suppressed());
    }

    #[test]
    fn open_requires_pid1_and_one_writer_generation() {
        let mut state = DisplayState::new();
        let mut table = HandleTable::new(1);
        let handle = state.open(&mut table, 1, true).unwrap();
        assert_eq!(state.generation, 1);
        assert_eq!(state.writers, 1);
        assert_eq!(state.open(&mut table, 1, true), Err(ERROR_AGAIN));
        assert_eq!(state.open(&mut table, 2, true), Err(ERROR_RIGHTS));
        assert_eq!(
            state.check(&table, handle, 1, RIGHT_READ | RIGHT_WRITE),
            Ok(())
        );
    }

    #[test]
    fn duplicate_and_release_balance_writers_and_mask_only_on_last_close() {
        let (mut state, mut table, _handle) = open_fixture();
        state.retain(RIGHT_WRITE);
        assert_eq!(state.writers, 2);
        state.release(RIGHT_WRITE);
        assert!(!state.masked);
        state.release(RIGHT_WRITE);
        assert!(state.masked);
        let _successor = state.open(&mut table, 1, true).unwrap();
        assert_eq!(state.generation, 2);
        assert_eq!(state.high_water, 0);
    }

    #[test]
    fn failed_open_preserves_pixels_mirroring_generation_and_high_water() {
        let (mut state, mut table, _handle) = open_fixture();
        state.release(RIGHT_WRITE);
        let before = state.clone();
        for _ in 1..MAX_HANDLES {
            table.insert(Object::Console, RIGHT_READ).unwrap();
        }
        assert_eq!(state.open(&mut table, 1, true), Err(ERROR_TOO_MANY_HANDLES));
        assert_eq!(state, before);
    }

    #[test]
    fn old_read_only_reference_is_stale_after_reopen() {
        let (mut state, mut table, handle) = open_fixture();
        let (observer, _object) = table.duplicate(handle, RIGHT_READ).unwrap();
        state.release(RIGHT_WRITE);
        state.open(&mut table, 1, true).unwrap();
        assert_eq!(
            state.check(&table, observer, 2, RIGHT_READ),
            Err(ERROR_STALE)
        );
    }

    #[test]
    fn generation_exhaustion_preserves_state() {
        let (mut state, mut table, _handle) = open_fixture();
        state.release(RIGHT_WRITE);
        state.next_generation = u64::MAX;
        let before = state.clone();
        assert_eq!(state.open(&mut table, 1, true), Err(ERROR_AGAIN));
        assert_eq!(state, before);
    }

    #[test]
    fn mirroring_yields_only_to_explicit_restore_and_emergency_is_independent() {
        set_presentation_owned(true);
        assert!(mirror_suppressed());
        assert!(!emergency_active());
        set_emergency();
        assert!(emergency_active());
        set_presentation_owned(false);
        assert!(!mirror_suppressed());
        assert!(emergency_active());
    }

    const RGB32: u32 = 1 | (32 << 8);

    #[derive(Clone, Copy)]
    struct Rectangle {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        color: u32,
    }

    impl Rectangle {
        fn new(x: u32, y: u32, width: u32, height: u32, color: u32) -> Self {
            Self {
                x,
                y,
                width,
                height,
                color,
            }
        }
    }

    fn expected_screen(rectangles: &[Rectangle]) -> Vec<u8> {
        let mut pixels = [0x40, 0x20, 0x10, 0x00].repeat(1024 * 768);
        for rectangle in rectangles {
            let color = rectangle.color.to_le_bytes();
            for y in rectangle.y..rectangle.y + rectangle.height {
                for x in rectangle.x..rectangle.x + rectangle.width {
                    let index = (y * 1024 + x) as usize * 4;
                    pixels[index..index + 4].copy_from_slice(&color);
                }
            }
        }
        pixels
    }

    #[allow(clippy::too_many_arguments)]
    fn request(
        sequence: u64,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        pitch: u32,
        format: u32,
        payload_length: u64,
        generation: u64,
    ) -> [u8; 48] {
        let mut request = [0u8; 48];
        request[0..8].copy_from_slice(&sequence.to_le_bytes());
        request[8..12].copy_from_slice(&x.to_le_bytes());
        request[12..16].copy_from_slice(&y.to_le_bytes());
        request[16..20].copy_from_slice(&width.to_le_bytes());
        request[20..24].copy_from_slice(&height.to_le_bytes());
        request[24..28].copy_from_slice(&pitch.to_le_bytes());
        request[28..32].copy_from_slice(&format.to_le_bytes());
        request[32..40].copy_from_slice(&payload_length.to_le_bytes());
        request[40..48].copy_from_slice(&generation.to_le_bytes());
        request
    }

    fn valid_payload() -> Vec<u8> {
        0x20c080u32.to_le_bytes().repeat(64 * 64)
    }

    #[test]
    fn present_copies_a_complete_rectangle_before_advancing() {
        let (mut state, table, handle) = open_fixture();
        let payload = valid_payload();
        let request = request(1, 16, 16, 64, 64, 256, RGB32, payload.len() as u64, 1);
        state
            .present(
                &table,
                handle,
                request,
                no_write,
                |_| Ok(()),
                |destination| {
                    destination.copy_from_slice(&payload);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            state.pixels,
            expected_screen(&[Rectangle::new(16, 16, 64, 64, 0x20c080)])
        );
        assert_eq!(state.high_water, 1);
    }

    #[test]
    fn later_page_copy_failure_has_no_effect() {
        let (mut state, table, handle) = open_fixture();
        let before = state.clone();
        let payload = valid_payload();
        let request = request(1, 16, 16, 64, 64, 256, RGB32, payload.len() as u64, 1);
        let result = state.present(
            &table,
            handle,
            request,
            no_write,
            |_| Ok(()),
            |destination| {
                destination[..256].copy_from_slice(&payload[..256]);
                Err(UserMemoryError::Unmapped)
            },
        );
        assert_eq!(result, Err(ERROR_FAULT));
        assert_eq!(state, before);
    }

    #[test]
    fn present_rejects_wrong_format_without_effects() {
        let (mut state, table, handle) = open_fixture();
        let before = state.clone();
        let payload = valid_payload();
        let request = request(1, 16, 16, 64, 64, 256, 0, payload.len() as u64, 1);
        assert_eq!(
            state.present(&table, handle, request, no_write, |_| Ok(()), |_| Ok(())),
            Err(ERROR_INVALID)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn present_rejects_out_of_frame_rectangle_without_effects() {
        let (mut state, table, handle) = open_fixture();
        let before = state.clone();
        let payload = valid_payload();
        let request = request(1, 1000, 16, 64, 64, 256, RGB32, payload.len() as u64, 1);
        assert_eq!(
            state.present(&table, handle, request, no_write, |_| Ok(()), |_| Ok(())),
            Err(ERROR_INVALID)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn present_rejects_oversized_payload_without_effects() {
        let (mut state, table, handle) = open_fixture();
        let before = state.clone();
        let payload = vec![0u8; 65537];
        let request = request(1, 0, 0, 1, 1, 65536, RGB32, payload.len() as u64, 1);
        assert_eq!(
            state.present(&table, handle, request, no_write, |_| Ok(()), |_| Ok(())),
            Err(ERROR_INVALID)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn present_rejects_wrong_generation_without_effects() {
        let (mut state, table, handle) = open_fixture();
        let before = state.clone();
        let payload = valid_payload();
        let request = request(1, 16, 16, 64, 64, 256, RGB32, payload.len() as u64, 2);
        assert_eq!(
            state.present(&table, handle, request, no_write, |_| Ok(()), |_| Ok(())),
            Err(ERROR_STALE)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn present_rejects_nonincreasing_sequence_without_effects() {
        let (mut state, table, handle) = open_fixture();
        let before = state.clone();
        let payload = valid_payload();
        let request = request(0, 16, 16, 64, 64, 256, RGB32, payload.len() as u64, 1);
        assert_eq!(
            state.present(&table, handle, request, no_write, |_| Ok(()), |_| Ok(())),
            Err(ERROR_STALE)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn read_only_and_missing_handles_cannot_mutate_display() {
        let (mut state, mut table, handle) = open_fixture();
        let before = state.clone();
        let (observer, _object) = table.duplicate(handle, RIGHT_READ).unwrap();
        let payload = valid_payload();
        let request = request(1, 16, 16, 64, 64, 256, RGB32, payload.len() as u64, 1);
        assert_eq!(
            state.present(&table, observer, request, no_write, |_| Ok(()), |_| Ok(())),
            Err(ERROR_RIGHTS)
        );
        assert_eq!(state.mask(&table, observer, 1, 1), Err(ERROR_RIGHTS));
        assert_eq!(
            state.console_restore(&table, observer, 1, 1),
            Err(ERROR_RIGHTS)
        );
        assert_eq!(
            state.fault_fixture(&table, observer, 1, true, true),
            Err(ERROR_RIGHTS)
        );
        assert_eq!(state.mask(&table, handle + 1, 1, 1), Err(ERROR_BAD_HANDLE));
        assert_eq!(state, before);
    }

    #[test]
    fn present_rejects_wrong_object_without_effects() {
        let (mut state, mut table, _handle) = open_fixture();
        let wrong = table
            .insert(Object::Console, RIGHT_READ | RIGHT_WRITE)
            .unwrap();
        let before = state.clone();
        let request = request(1, 16, 16, 64, 64, 256, RGB32, 16384, 1);
        assert_eq!(
            state.present(&table, wrong, request, no_write, |_| Ok(()), |_| Ok(())),
            Err(ERROR_BAD_HANDLE)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn present_rejects_closed_handle_without_effects() {
        let (mut state, mut table, handle) = open_fixture();
        let before = state.clone();
        table.close(handle).unwrap();
        let request = request(1, 16, 16, 64, 64, 256, RGB32, 16384, 1);
        assert_eq!(
            state.present(&table, handle, request, no_write, |_| Ok(()), |_| Ok(())),
            Err(ERROR_BAD_HANDLE)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn mask_and_console_restore_follow_sequence() {
        let (mut state, table, handle) = open_fixture();
        let payload = valid_payload();
        let request = request(1, 16, 16, 64, 64, 256, RGB32, payload.len() as u64, 1);
        state
            .present(
                &table,
                handle,
                request,
                no_write,
                |_| Ok(()),
                |destination| {
                    destination.copy_from_slice(&payload);
                    Ok(())
                },
            )
            .unwrap();
        state.mask(&table, handle, 2, 1).unwrap();
        assert_eq!(state.pixels, expected_screen(&[]));
        assert_eq!(state.high_water, 2);
        assert!(mirror_suppressed());
        let before = state.clone();
        assert_eq!(
            state.console_restore(&table, handle, 3, 2),
            Err(ERROR_STALE)
        );
        assert_eq!(
            state.console_restore(&table, handle, 2, 1),
            Err(ERROR_STALE)
        );
        assert!(mirror_suppressed());
        assert_eq!(state, before);
        state.console_restore(&table, handle, 3, 1).unwrap();
        assert_eq!(state.high_water, 3);
        assert!(!mirror_suppressed());
        assert_eq!(state.mask(&table, handle, 2, 1), Err(ERROR_STALE));
    }

    #[test]
    fn fault_requires_current_writer_boot_gate_and_quiescence() {
        let (state, table, handle) = open_fixture();
        assert_eq!(state.fault_fixture(&table, handle, 1, true, true), Ok(()));
        assert_eq!(
            state.fault_fixture(&table, handle, 1, false, true),
            Err(ERROR_INVALID)
        );
        assert_eq!(
            state.fault_fixture(&table, handle, 1, true, false),
            Err(ERROR_INVALID)
        );
        assert_eq!(
            state.fault_fixture(&table, handle, 2, true, true),
            Err(ERROR_STALE)
        );
        assert_eq!(
            state.fault_fixture(&table, handle + 1, 1, true, true),
            Err(ERROR_BAD_HANDLE)
        );
    }

    #[test]
    fn info_uses_handle_generation_and_exposes_no_physical_address() {
        let (mut state, mut table, handle) = open_fixture();
        let record = state.info(&table, handle).unwrap();
        assert_eq!(&record[0..4], &1024u32.to_le_bytes());
        assert_eq!(&record[4..8], &768u32.to_le_bytes());
        assert_eq!(&record[8..12], &4096u32.to_le_bytes());
        assert_eq!(record[12], 32);
        assert_eq!(record[13], 1);
        assert_eq!(&record[14..16], &[0, 0]);
        assert_eq!(&record[16..22], &[16, 8, 8, 8, 0, 8]);
        assert_eq!(&record[22..24], &[0, 0]);
        assert_eq!(&record[24..32], &1u64.to_le_bytes());
        assert_eq!(&record[32..40], &0u64.to_le_bytes());
        assert_eq!(&record[40..48], &65536u64.to_le_bytes());
        let (observer, _) = table.duplicate(handle, RIGHT_READ).unwrap();
        state.release(RIGHT_WRITE);
        let before = state.clone();
        assert_eq!(state.info(&table, observer), Err(ERROR_STALE));
        assert_eq!(state, before);
    }

    #[test]
    fn request_snapshot_rejects_wrong_length() {
        assert_eq!(request_snapshot(&[0u8; 47]), Err(ERROR_FAULT));
        assert_eq!(request_snapshot(&[0u8; 49]), Err(ERROR_FAULT));
    }

    #[test]
    fn malformed_present_requests_never_validate_or_copy_user_payload() {
        let (mut state, table, handle) = open_fixture();
        let cases = [
            (
                request(1, 16, 16, 0, 64, 256, RGB32, 16384, 1),
                ERROR_INVALID,
            ),
            (request(1, 16, 16, 64, 0, 256, RGB32, 0, 1), ERROR_INVALID),
            (
                request(1, 16, 16, 64, 64, 255, RGB32, 16384, 1),
                ERROR_INVALID,
            ),
            (
                request(1, u32::MAX, 16, 64, 64, 256, RGB32, 16384, 1),
                ERROR_INVALID,
            ),
            (
                request(1, 16, 16, 64, 64, 256, RGB32, u64::MAX, 1),
                ERROR_INVALID,
            ),
            (
                request(1, 16, 16, 64, 64, 256, RGB32, 16384, 0),
                ERROR_STALE,
            ),
        ];
        for (request, expected) in cases {
            let before = state.clone();
            let result = state.present(
                &table,
                handle,
                request,
                no_write,
                |_| panic!("range validated"),
                |_| panic!("payload copied"),
            );
            assert_eq!(result, Err(expected));
            assert_eq!(state, before);
        }
    }

    #[test]
    fn payload_range_failure_happens_before_staging_copy() {
        let (mut state, table, handle) = open_fixture();
        let before = state.clone();
        let request = request(1, 16, 16, 64, 64, 256, RGB32, 16384, 1);
        let result = state.present(
            &table,
            handle,
            request,
            no_write,
            |length| {
                assert_eq!(length, 16384);
                Err(UserMemoryError::Unmapped)
            },
            |_| panic!("payload copied"),
        );
        assert_eq!(result, Err(ERROR_FAULT));
        assert_eq!(state, before);
    }

    #[test]
    fn nonincreasing_and_exhausted_sequences_preserve_all_mutations() {
        let (mut state, table, handle) = open_fixture();
        let payload = valid_payload();
        let initial = request(1, 16, 16, 64, 64, 256, RGB32, 16384, 1);
        state
            .present(
                &table,
                handle,
                initial,
                no_write,
                |_| Ok(()),
                |destination| {
                    destination.copy_from_slice(&payload);
                    Ok(())
                },
            )
            .unwrap();
        for sequence in [0, 1, u64::MAX] {
            state.high_water = if sequence == u64::MAX { u64::MAX } else { 1 };
            let before = state.clone();
            assert_eq!(state.mask(&table, handle, sequence, 1), Err(ERROR_STALE));
            assert_eq!(state, before);
            assert_eq!(
                state.present(
                    &table,
                    handle,
                    request(sequence, 16, 16, 64, 64, 256, RGB32, 16384, 1),
                    no_write,
                    |_| Ok(()),
                    |_| Ok(())
                ),
                Err(ERROR_STALE)
            );
            assert_eq!(state, before);
        }
    }

    #[test]
    fn boot_routing_refuses_unsupported_or_incompatible_modes() {
        use crate::syscall::ERROR_NOT_IMPLEMENTED;
        assert_eq!(boot_init_word(true, false, false, false), Ok(None));
        assert_eq!(boot_init_word(true, true, false, false), Ok(Some(0x4d57)));
        assert_eq!(boot_init_word(true, true, true, false), Ok(Some(0x4d57)));
        assert_eq!(boot_init_word(true, false, true, false), Err(ERROR_INVALID));
        assert_eq!(boot_init_word(true, true, false, true), Err(ERROR_INVALID));
        assert_eq!(
            boot_init_word(false, true, false, false),
            Err(ERROR_NOT_IMPLEMENTED)
        );
        assert_eq!(boot_init_word(false, false, false, false), Ok(None));
    }
}

#[cfg(test)]
mod pointer_tests {
    use super::*;

    fn active_pointer() -> (DisplayState, HandleTable, u64, u64) {
        let mut state = DisplayState::new_const();
        let mut owner = HandleTable::new(47);
        let permit = owner.insert(Object::DisplayPermit, RIGHT_WRITE).unwrap();
        let control = state
            .reserve(&mut owner, permit, Some(default_geometry()))
            .unwrap();
        let writer = state.grant_writer(&mut owner, control).unwrap();
        state.activate_for(&owner, control, 17).unwrap();
        let generation = state.pointer_generation();
        (state, owner, writer, generation)
    }

    #[test]
    fn pointer_burst_coalesces_unread_motion_wheel_and_latest_buttons() {
        let (mut state, owner, writer, generation) = active_pointer();
        for i in 0..10_000 {
            state.pointer_report(
                generation,
                PointerEvent {
                    dx: 3,
                    dy: -2,
                    wheel: 1,
                    buttons: if i == 9_999 { 2 } else { 1 },
                },
            );
        }
        assert_eq!(
            state.try_pointer(&owner, writer, 17, true, |_| false),
            Err(ERROR_FAULT)
        );
        assert_eq!(
            state.try_pointer(&owner, writer, 17, true, |bytes| {
                assert_eq!(*bytes, [0x30, 0x75, 0xe0, 0xb1, 0x10, 0x27, 2, 0]);
                true
            }),
            Ok(PointerPoll::Event)
        );
        assert_eq!(
            state.try_pointer(&owner, writer, 17, true, |_| panic!("unexpected sample")),
            Ok(PointerPoll::Empty)
        );
    }

    #[test]
    fn pointer_large_sum_drains_in_wire_sized_chunks() {
        let (mut state, owner, writer, generation) = active_pointer();
        for _ in 0..1_000 {
            state.pointer_report(
                generation,
                PointerEvent {
                    dx: 100,
                    dy: -90,
                    wheel: 1,
                    buttons: 1,
                },
            );
        }
        let mut total = (0, 0, 0);
        for _ in 0..4 {
            assert_eq!(
                state.try_pointer(&owner, writer, 17, true, |bytes| {
                    total.0 += i32::from(i16::from_le_bytes([bytes[0], bytes[1]]));
                    total.1 += i32::from(i16::from_le_bytes([bytes[2], bytes[3]]));
                    total.2 += i32::from(i16::from_le_bytes([bytes[4], bytes[5]]));
                    assert_eq!(bytes[6], 1);
                    true
                }),
                Ok(PointerPoll::Event)
            );
        }
        assert_eq!(total, (100_000, -90_000, 1_000));
        assert_eq!(
            state.try_pointer(&owner, writer, 17, true, |_| panic!("unexpected sample")),
            Ok(PointerPoll::Empty)
        );
    }

    #[test]
    fn pointer_loss_releases_buttons_and_keeps_the_holder_across_reattach() {
        let (mut state, owner, writer, generation) = active_pointer();
        let held = PointerEvent {
            buttons: 1,
            dx: 5,
            ..PointerEvent::default()
        };
        state.pointer_report(generation, held);
        assert_eq!(
            state.try_pointer(&owner, writer, 17, true, |bytes| *bytes == held.encode()),
            Ok(PointerPoll::Event)
        );

        state.pointer_report(generation, held);
        state.pointer_lost();
        assert_eq!(
            state.try_pointer(&owner, writer, 18, false, |_| panic!(
                "wrong PID during loss"
            )),
            Err(ERROR_RIGHTS)
        );
        assert_eq!(
            state.try_pointer(&owner, writer, 17, false, |bytes| *bytes == [0; 8]),
            Ok(PointerPoll::Event)
        );
        for available in [false, false, true] {
            let expected = if available {
                PointerPoll::Empty
            } else {
                PointerPoll::Unavailable
            };
            assert_eq!(
                state.try_pointer(&owner, writer, 17, available, |_| panic!("lost motion")),
                Ok(expected)
            );
        }

        let fresh = PointerEvent {
            dx: -9,
            dy: 6,
            ..PointerEvent::default()
        };
        state.pointer_report(generation, fresh);
        assert_eq!(
            state.try_pointer(&owner, writer, 17, true, |bytes| *bytes == fresh.encode()),
            Ok(PointerPoll::Event)
        );
    }

    #[test]
    fn pointer_reattach_before_poll_preserves_the_loss_notice_and_new_input() {
        let (mut state, owner, writer, generation) = active_pointer();
        state.pointer_lost();
        let fresh = PointerEvent {
            dx: 8,
            ..PointerEvent::default()
        };
        state.pointer_report(generation, fresh);
        assert_eq!(
            state.try_pointer(&owner, writer, 17, true, |_| panic!(
                "notice must precede resumed events"
            )),
            Ok(PointerPoll::Unavailable)
        );
        assert_eq!(
            state.try_pointer(&owner, writer, 17, true, |bytes| *bytes == fresh.encode()),
            Ok(PointerPoll::Event)
        );
    }

    #[test]
    fn pointer_authority_expires_and_discards_pending_input() {
        let mut state = DisplayState::new_const();
        let mut owner = HandleTable::new(47);
        let permit = owner.insert(Object::DisplayPermit, RIGHT_WRITE).unwrap();
        let control = state
            .reserve(&mut owner, permit, Some(default_geometry()))
            .unwrap();
        let stale = state.grant_writer(&mut owner, control).unwrap();
        state.activate_for(&owner, control, 17).unwrap();
        let generation = state.pointer_generation();
        let sample = PointerEvent {
            dx: 42,
            dy: -8,
            buttons: 1,
            wheel: 1,
        };
        state.pointer_report(generation, sample);
        assert_eq!(
            state.try_pointer(&owner, stale, 18, true, |_| panic!("wrong PID")),
            Err(ERROR_RIGHTS)
        );
        assert_eq!(
            state.try_pointer(&owner, stale, 17, true, |_| false),
            Err(ERROR_FAULT)
        );
        assert_eq!(
            state.try_pointer(&owner, stale, 17, true, |bytes| *bytes == sample.encode()),
            Ok(PointerPoll::Event)
        );
        state.pointer_report(generation, sample);
        assert_eq!(state.retire(state.generation), Some(true));
        assert_eq!(
            state.try_pointer(&owner, stale, 17, true, |_| panic!("stale")),
            Err(ERROR_STALE)
        );
        let control = state
            .reserve(&mut owner, permit, Some(default_geometry()))
            .unwrap();
        let writer = state.grant_writer(&mut owner, control).unwrap();
        state.activate_for(&owner, control, 19).unwrap();
        state.pointer_report(generation, sample);
        assert_eq!(
            state.try_pointer(&owner, writer, 19, true, |_| panic!("previous input")),
            Ok(PointerPoll::Empty)
        );
        state.pointer_report(state.pointer_generation(), sample);
        let motion_only = PointerEvent {
            buttons: 0,
            ..sample
        };
        assert_eq!(
            state.try_pointer(&owner, writer, 19, true, |bytes| *bytes
                == motion_only.encode()),
            Ok(PointerPoll::Event)
        );
        state.pointer_report(state.pointer_generation(), PointerEvent::default());
        state.pointer_report(state.pointer_generation(), sample);
        assert_eq!(
            state.try_pointer(&owner, writer, 19, true, |bytes| *bytes == sample.encode()),
            Ok(PointerPoll::Event)
        );
    }

    #[test]
    fn unconfirmed_ps2_motion_cannot_clear_held_button_suppression() {
        let mut state = DisplayState::new_const();
        let mut owner = HandleTable::new(47);
        let permit = owner.insert(Object::DisplayPermit, RIGHT_WRITE).unwrap();
        let control = state
            .reserve(&mut owner, permit, Some(default_geometry()))
            .unwrap();
        let writer = state.grant_writer(&mut owner, control).unwrap();
        state.activate_for(&owner, control, 19).unwrap();
        let generation = state.pointer_generation();
        let held = PointerEvent {
            buttons: 1,
            ..PointerEvent::default()
        };
        let motion = PointerEvent {
            dx: 5,
            ..PointerEvent::default()
        };
        state.pointer_report(generation, held);
        assert_eq!(
            state.try_pointer(&owner, writer, 19, true, |_| true),
            Ok(PointerPoll::Event)
        );
        state.pointer_lost();
        state.pointer_motion(generation, motion);
        assert_eq!(
            state.try_pointer(&owner, writer, 19, true, |bytes| *bytes
                == PointerEvent::default().encode()),
            Ok(PointerPoll::Event)
        );
        assert_eq!(
            state.try_pointer(&owner, writer, 19, true, |_| false),
            Ok(PointerPoll::Unavailable)
        );
        assert_eq!(
            state.try_pointer(&owner, writer, 19, true, |bytes| *bytes == motion.encode()),
            Ok(PointerPoll::Event)
        );
        state.pointer_report(generation, held);
        assert_eq!(
            state.try_pointer(&owner, writer, 19, true, |_| false),
            Ok(PointerPoll::Empty)
        );
        state.pointer_report(generation, PointerEvent::default());
        state.pointer_report(generation, held);
        assert_eq!(
            state.try_pointer(&owner, writer, 19, true, |bytes| *bytes == held.encode()),
            Ok(PointerPoll::Event)
        );
    }
}

#[cfg(test)]
mod pointer_report_tests {
    use super::PointerEvent;
    use super::pointer_reports::{AuxIdle, AuxPackets, AuxStep, UsbReports};

    #[test]
    fn usb_pointer_formats_preserve_motion_and_rebase_tablet_at_generation_change() {
        let mut usb = UsbReports::new();
        assert_eq!(
            usb.mouse(&[3, 0x80, 4]),
            Some(PointerEvent {
                dx: -128,
                dy: 4,
                wheel: 0,
                buttons: 3,
            })
        );
        assert_eq!(usb.mouse(&[0, 0, 0, 0xff]).unwrap().wheel, -1);
        assert_eq!(
            usb.tablet(1, (32768, 32768), &[0, 8, 0, 12, 0, 0])
                .unwrap()
                .dx,
            0
        );
        assert_eq!(
            usb.tablet(1, (32768, 32768), &[4, 4, 0, 15, 0, 1]),
            Some(PointerEvent {
                dx: -4,
                dy: 3,
                wheel: 1,
                buttons: 4,
            })
        );
        assert_eq!(
            usb.tablet(2, (32768, 32768), &[0, 64, 0, 64, 0, 0])
                .unwrap()
                .dx,
            0
        );
        assert_eq!(
            usb.tablet(2, (32768, 32768), &[0, 64, 0x80, 64, 0, 0]),
            None
        );
    }

    #[test]
    fn tablet_maps_to_pixels_without_discarding_subpixel_movement() {
        let mut tablet = UsbReports::new();
        assert_eq!(
            tablet
                .tablet(4, (1024, 768), &[0, 0, 0, 0, 0, 0])
                .unwrap()
                .dx,
            0
        );
        for x in 1..32 {
            assert_eq!(
                tablet
                    .tablet(4, (1024, 768), &[0, x, 0, 0, 0, 0])
                    .unwrap()
                    .dx,
                0
            );
        }
        assert_eq!(
            tablet.tablet(4, (1024, 768), &[2, 32, 0, 0, 64, 0xff]),
            Some(PointerEvent {
                dx: 1,
                dy: 384,
                wheel: -1,
                buttons: 2
            })
        );
        assert_eq!(
            tablet.tablet(4, (1024, 768), &[0, 0xff, 0x7f, 0xff, 0x7f, 0]),
            Some(PointerEvent {
                dx: 1022,
                dy: 383,
                wheel: 0,
                buttons: 0
            })
        );
        assert_eq!(
            tablet.tablet(4, (1024, 768), &[0; 6]),
            Some(PointerEvent {
                dx: -1023,
                dy: -767,
                wheel: 0,
                buttons: 0
            })
        );
    }

    #[test]
    fn ps2_garbage_prefix_recovers_motion() {
        for wheel in [false, true] {
            let mut aux = AuxPackets::new(wheel);
            assert_eq!(aux.feed(Some(0), 1), AuxStep::Lost);
            for byte in [0x40, 0x48, 0x88, 0xfa, 0xc8] {
                assert_eq!(aux.feed(Some(byte), 1), AuxStep::Pending);
            }
            let packet = [0x28, 12, 0xfc, 0xff];
            let (last, rest) = packet[..if wheel { 4 } else { 3 }].split_last().unwrap();
            for &byte in rest {
                assert_eq!(aux.feed(Some(byte), 2), AuxStep::Pending);
            }
            assert_eq!(
                aux.feed(Some(*last), 2),
                AuxStep::Resynced(Some(PointerEvent {
                    dx: 12,
                    dy: 4,
                    wheel: i16::from(wheel),
                    buttons: 0,
                }))
            );
        }
    }

    #[test]
    fn ps2_transport_gap_discards_partial_and_resumes_motion() {
        let mut aux = AuxPackets::new(true);
        assert_eq!(aux.feed(Some(0x09), 1), AuxStep::Pending);
        assert_eq!(aux.feed(Some(5), 1), AuxStep::Pending);
        assert_eq!(aux.feed(None, 1), AuxStep::Lost);
        for byte in [0, 0xfe, 0x08, 18, 3] {
            assert_eq!(aux.feed(Some(byte), 2), AuxStep::Pending);
        }
        let motion = PointerEvent {
            dx: 18,
            dy: -3,
            wheel: 0,
            buttons: 0,
        };
        assert_eq!(aux.feed(Some(0), 2), AuxStep::Resynced(Some(motion)));
        for byte in [0x08, 18, 3] {
            assert_eq!(aux.feed(Some(byte), 3), AuxStep::Pending);
        }
        assert_eq!(aux.feed(Some(0), 3), AuxStep::Unconfirmed(motion));
    }

    #[test]
    fn ps2_failed_scans_fence_only_inside_the_window() {
        use crate::ps2::SERVICE_BYTES;
        let mut aux = AuxPackets::new(false);
        assert_eq!(aux.feed(None, 0), AuxStep::Lost);
        let bad_batch = |aux: &mut AuxPackets, tick| {
            for _ in 1..SERVICE_BYTES {
                assert_eq!(aux.feed(Some(0xc8), tick), AuxStep::Pending);
            }
            aux.feed(Some(0xc8), tick)
        };
        assert_eq!(bad_batch(&mut aux, 0), AuxStep::Retry);
        assert_eq!(bad_batch(&mut aux, 1000), AuxStep::Retry);
        assert_eq!(bad_batch(&mut aux, 1001), AuxStep::Retry);
        assert_eq!(bad_batch(&mut aux, 2000), AuxStep::Fenced);
        for byte in [0x08, 18, 3] {
            assert_eq!(aux.feed(Some(byte), 2001), AuxStep::Pending);
        }
    }

    #[test]
    fn ps2_completed_hunt_clears_failed_attempts() {
        let mut aux = AuxPackets::new(false);
        assert_eq!(aux.feed(None, 0), AuxStep::Lost);
        assert_eq!(aux.feed(None, 1), AuxStep::Retry);
        assert_eq!(aux.feed(None, 2), AuxStep::Retry);
        for byte in [0x08, 18] {
            assert_eq!(aux.feed(Some(byte), 3), AuxStep::Pending);
        }
        aux.discard_partial();
        // Establish phase while suppressing motion from the old generation.
        assert_eq!(aux.feed(Some(3), 3), AuxStep::Resynced(None));
        assert_eq!(aux.feed(None, 4), AuxStep::Lost);
        assert_eq!(aux.feed(None, 5), AuxStep::Retry);
        assert_eq!(aux.feed(None, 6), AuxStep::Retry);
        assert_eq!(aux.feed(None, 7), AuxStep::Fenced);
    }

    fn aux_packet(aux: &mut AuxPackets, bytes: &[u8], tick: u64) -> AuxStep {
        let (last, prefix) = bytes.split_last().unwrap();
        for &byte in prefix {
            assert_eq!(aux.feed(Some(byte), tick), AuxStep::Pending);
        }
        aux.feed(Some(*last), tick)
    }

    #[test]
    fn ps2_mismatched_stream_fences_without_phantom_buttons() {
        // Opus's r3 replay: a reset device streams three-byte reports to
        // a wheel decoder. There are no buttons in any real header.
        let mut aux = AuxPackets::new(true);
        let mut seed = 12345u32;
        let mut phantom = 0;
        let mut fences = 0;
        for report in 0..1000 {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            let dx = ((seed >> 16) % 21) as i8 - 10;
            let dy = ((seed >> 8) % 21) as i8 - 10;
            let flags = 8 | (u8::from(dx < 0) << 4) | (u8::from(dy < 0) << 5);
            for byte in [flags, dx as u8, dy as u8] {
                match aux.feed(Some(byte), report * 10) {
                    AuxStep::Packet(event)
                    | AuxStep::Unconfirmed(event)
                    | AuxStep::Resynced(Some(event)) => {
                        phantom += usize::from(event.buttons != 0);
                    }
                    AuxStep::Fenced => fences += 1,
                    _ => {}
                }
            }
        }
        assert_eq!((fences, phantom), (1, 0));
    }

    #[test]
    fn ps2_resync_cycles_fence_at_the_rolling_window_edge() {
        let mut aux = AuxPackets::new(false);
        for tick in [0, 1000, 1001] {
            assert_eq!(aux.feed(None, tick), AuxStep::Lost);
            assert!(matches!(
                aux_packet(&mut aux, &[8, 18, 3], tick),
                AuxStep::Resynced(Some(_))
            ));
        }
        assert_eq!(aux.feed(None, 2000), AuxStep::Lost);
        assert_eq!(aux_packet(&mut aux, &[8, 18, 3], 2000), AuxStep::Fenced);
        assert_eq!(aux.feed(Some(8), 2001), AuxStep::Pending);
    }

    #[test]
    fn ps2_post_hunt_buttons_wait_for_a_clean_predecessor() {
        let mut aux = AuxPackets::new(false);
        assert_eq!(aux.feed(None, 0), AuxStep::Lost);
        let pressed = [9, 18, 3];
        let neutral = PointerEvent {
            dx: 18,
            dy: -3,
            ..PointerEvent::default()
        };
        assert_eq!(
            aux_packet(&mut aux, &pressed, 1),
            AuxStep::Resynced(Some(neutral))
        );
        assert_eq!(
            aux_packet(&mut aux, &pressed, 2),
            AuxStep::Unconfirmed(neutral)
        );
        assert_eq!(
            aux_packet(&mut aux, &pressed, 3),
            AuxStep::Packet(PointerEvent {
                buttons: 1,
                ..neutral
            })
        );
    }

    #[test]
    fn ps2_quiet_bat_restarts_with_negotiated_width() {
        let mut aux = AuxPackets::new(true);
        // An orphaned byte cannot consume a later BAT.
        assert_eq!(aux.feed(Some(8), 0), AuxStep::Pending);
        assert_eq!(aux.idle(20), AuxIdle::Lost);
        assert_eq!(aux.feed(Some(0xaa), 300), AuxStep::Pending);
        assert_eq!(aux.feed(Some(0), 301), AuxStep::Pending);
        assert_eq!(aux.idle(320), AuxIdle::Pending);
        assert_eq!(aux.idle(321), AuxIdle::Reset);
        assert_eq!(aux.idle(322), AuxIdle::Pending);
        aux.reset_format(false);
        let motion = PointerEvent {
            dx: 18,
            dy: -3,
            ..PointerEvent::default()
        };
        assert_eq!(
            aux_packet(&mut aux, &[9, 18, 3], 330),
            AuxStep::Unconfirmed(motion)
        );
        assert_eq!(
            aux_packet(&mut aux, &[9, 18, 3], 340),
            AuxStep::Packet(PointerEvent {
                buttons: 1,
                ..motion
            })
        );
    }

    #[test]
    fn ps2_overflow_prefix_is_motion_and_repeated_bat_fences() {
        let mut aux = AuxPackets::new(true);
        assert_eq!(aux.feed(Some(0xaa), 0), AuxStep::Pending);
        assert_eq!(aux.feed(Some(0), 1), AuxStep::Pending);
        assert_eq!(aux.idle(3), AuxIdle::Pending);
        assert_eq!(
            aux_packet(&mut aux, &[0, 0], 4),
            AuxStep::Packet(PointerEvent {
                dx: 0,
                dy: 256,
                buttons: 2,
                wheel: 0,
            })
        );
        assert_eq!(aux.idle(30), AuxIdle::Pending);
        for tick in [100, 200] {
            assert_eq!(aux_packet(&mut aux, &[0xaa, 0], tick), AuxStep::Pending);
            assert_eq!(aux.idle(tick + 20), AuxIdle::Reset);
            aux.reset_format(true);
        }
        assert_eq!(aux_packet(&mut aux, &[0xaa, 0], 300), AuxStep::Pending);
        assert_eq!(aux.idle(320), AuxIdle::Fenced);
        assert_eq!(aux.feed(Some(8), 321), AuxStep::Pending);
    }

    #[test]
    fn ps2_sign_extension_wheel_and_boundary_discard() {
        let mut aux = AuxPackets::new(true);
        for byte in [0x39, 0, 0xff] {
            assert_eq!(aux.feed(Some(byte), 0), AuxStep::Pending);
        }
        assert_eq!(
            aux.feed(Some(0xff), 0),
            AuxStep::Packet(PointerEvent {
                dx: -256,
                dy: 1,
                wheel: 1,
                buttons: 1,
            })
        );
        assert_eq!(aux.feed(Some(0x08), 0), AuxStep::Pending);
        aux.discard_partial();
        // Complete the orphan rather than treating its payload as sync.
        for byte in [0x08, 0x08, 0x08] {
            assert_eq!(aux.feed(Some(byte), 0), AuxStep::Pending);
        }
        for byte in [0x08, 5, 4] {
            assert_eq!(aux.feed(Some(byte), 0), AuxStep::Pending);
        }
        assert_eq!(
            aux.feed(Some(0), 0),
            AuxStep::Packet(PointerEvent {
                dx: 5,
                dy: -4,
                wheel: 0,
                buttons: 0,
            })
        );
    }
}
