//! The firmware framebuffer as a second console sink.
//!
//! GRUB sets a linear framebuffer because the Multiboot2 header asks for
//! one, and describes it in boot-information tag 8. Once `init` accepts it,
//! every byte written to COM1 is also drawn here (`serial::byte_out`), so
//! boot markers, process output, panics, and kernel fault reports reach the
//! screen on a machine without a serial port. Serial output is unchanged.

use absd_fbcon::terminal::Terminal;
use absd_fbcon::{self as fbcon, Cell, Channel, Geometry, TextConsole, write_row};
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering, compiler_fence};

use super::{debug_assert_interrupts_disabled, kernel_lock, mmio};
#[cfg(test)]
use crate::display;
#[cfg(not(test))]
use absd_kernel::display;

const TAG_FRAMEBUFFER: u32 = 8;
const TYPE_DIRECT_COLOR: u8 = 1;

/// Every printable ASCII character, drawn once at boot and read back.
pub const PROBE_TEXT: &[u8] = b"FRAMEBUFFER PROBE !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unavailable {
    /// The boot information carries no framebuffer tag.
    NoTag,
    /// The tag is shorter than its fields.
    Malformed,
    /// Indexed-colour or EGA text framebuffers are not drawn.
    NotDirectColor(u8),
    Geometry(fbcon::Refusal),
    Map(mmio::MapError),
}

struct State {
    console: TextConsole<'static>,
    /// Kernel virtual address of the mapping, and the firmware's physical one.
    address: u64,
    physical: u64,
    bytes: usize,
}

impl State {
    fn drawing_parts(&mut self) -> (&mut TextConsole<'static>, &mut [u8]) {
        // The mapping is live and the caller owns drawing for the duration.
        let pixels =
            unsafe { core::slice::from_raw_parts_mut(self.address as *mut u8, self.bytes) };
        (&mut self.console, pixels)
    }
}

static mut STATE: Option<State> = None;
// Accessed only under the same drawing ownership as STATE.
static mut TERMINAL: Terminal = Terminal::new();
static mut MANAGED_TERMINAL: bool = false;
/// Backing storage acquired at framebuffer init, before other CPUs draw.
static mut HISTORY: [Cell; fbcon::HISTORY_CELLS] = [Cell::EMPTY; fbcon::HISTORY_CELLS];

#[derive(Clone, Copy, PartialEq, Eq)]
enum DrawStatus {
    Idle,
    Drawing,
    Failed,
}

// Access follows the existing boot/BSP or kernel-lock ownership. IRQ
// re-entry on that owner can observe the status without borrowing STATE.
static mut DRAW_STATUS: DrawStatus = DrawStatus::Idle;

fn mirror_suppressed() -> bool {
    display::mirror_suppressed()
}

fn emergency_active() -> bool {
    display::emergency_active()
}

fn draw_status() -> DrawStatus {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(DRAW_STATUS)) }
}

fn set_draw_status(status: DrawStatus) {
    if status == DrawStatus::Failed {
        KEY_MODES.store(0, Ordering::Relaxed);
    }
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(DRAW_STATUS), status) };
}

fn state() -> Option<&'static State> {
    if draw_status() != DrawStatus::Idle {
        return None;
    }
    unsafe { (*core::ptr::addr_of!(STATE)).as_ref() }
}

fn with_drawing(draw: impl FnOnce(&mut TextConsole<'static>, &mut [u8])) -> Option<()> {
    match draw_status() {
        DrawStatus::Failed => return None,
        DrawStatus::Drawing => {
            set_draw_status(DrawStatus::Failed);
            return None;
        }
        DrawStatus::Idle => {}
    }
    set_draw_status(DrawStatus::Drawing);
    // Keep the published status around the memory accesses that can fault.
    compiler_fence(Ordering::SeqCst);
    let result = unsafe { (*core::ptr::addr_of_mut!(STATE)).as_mut() }.map(|state| {
        let (console, pixels) = state.drawing_parts();
        draw(console, pixels);
        // Drain WC stores before releasing ownership or returning with Failed latched.
        unsafe { core::arch::asm!("sfence", options(nostack, preserves_flags)) };
    });
    compiler_fence(Ordering::SeqCst);
    if draw_status() == DrawStatus::Drawing {
        set_draw_status(DrawStatus::Idle);
    }
    result
}

/// A terminal fault interrupted drawing and will never return to its owner.
pub fn abandon_draw() {
    if draw_status() == DrawStatus::Drawing {
        set_draw_status(DrawStatus::Failed);
    }
}

pub fn terminal_size() -> Option<(u16, u16)> {
    let raster = &state()?.console;
    Terminal::fits(raster).then_some((raster.columns() as u16, raster.rows() as u16))
}

// One coherent snapshot for PS/2 and xHCI. IRQs never borrow TERMINAL.
static KEY_MODES: AtomicU8 = AtomicU8::new(0);
pub const MEASURE_MANAGED_DRAWING: bool = option_env!("ABSD_TERMINAL_TIMING").is_some();
static MANAGED_IRQ_CYCLES: AtomicU64 = AtomicU64::new(0);
// Read by the native probe from the instrumented kernel's symbol address.
static MANAGED_DRAW_CYCLES: AtomicU64 = AtomicU64::new(0);

pub fn key_modes() -> (bool, bool) {
    let bits = KEY_MODES.load(Ordering::Relaxed);
    (bits & 1 != 0, bits & 2 != 0)
}

fn publish_key_modes(terminal: &Terminal) {
    if draw_status() != DrawStatus::Drawing {
        return;
    }
    let (cursor, keypad) = terminal.key_modes();
    KEY_MODES.store(
        u8::from(cursor) | (u8::from(keypad) << 1),
        Ordering::Relaxed,
    );
}

fn measured_draw(
    trailing_window: bool,
    mut draw: impl FnMut(&mut TextConsole<'static>, &mut [u8], &mut dyn FnMut()),
) {
    if !MEASURE_MANAGED_DRAWING {
        with_drawing(|console, pixels| draw(console, pixels, &mut display_irq_window));
        if trailing_window {
            display_irq_window();
        }
        return;
    }
    let mut start = crate::tsc_ordered();
    let mut maximum = 0;
    let mut total = 0;
    with_drawing(|console, pixels| {
        draw(console, pixels, &mut || {
            let cycles = crate::tsc_ordered().wrapping_sub(start);
            maximum = maximum.max(cycles);
            total += cycles;
            display_irq_window();
            start = crate::tsc_ordered();
        });
    });
    let cycles = crate::tsc_ordered().wrapping_sub(start);
    maximum = maximum.max(cycles);
    total += cycles;
    MANAGED_IRQ_CYCLES.fetch_max(maximum, Ordering::Relaxed);
    MANAGED_DRAW_CYCLES.fetch_add(total, Ordering::Relaxed);
    if trailing_window {
        display_irq_window();
    }
}

pub fn draw_failed() -> bool {
    draw_status() == DrawStatus::Failed
}

pub fn managed_irq_cycles() -> u64 {
    MANAGED_IRQ_CYCLES.load(Ordering::Relaxed)
}

pub fn managed_draw_cycles() -> u64 {
    MANAGED_DRAW_CYCLES.load(Ordering::Relaxed)
}

/// Only the managed renderer services interrupts during long draws.
pub fn managed_drawing() -> bool {
    !emergency_active() && unsafe { MANAGED_TERMINAL }
}

pub fn managed_terminal(enabled: bool) {
    KEY_MODES.store(0, Ordering::Relaxed);
    with_drawing(|console, pixels| {
        let enabled = enabled && Terminal::fits(console);
        let previous =
            unsafe { core::ptr::replace(core::ptr::addr_of_mut!(MANAGED_TERMINAL), enabled) };
        let terminal = unsafe { &mut *core::ptr::addr_of_mut!(TERMINAL) };
        if enabled && !previous {
            terminal.reset_cells(console.rows());
            console.clear_batched(pixels, 16, |_| display_irq_window());
            console.invalidate_frame();
        } else if previous && !enabled {
            terminal.leave(console, pixels);
            console.invalidate_frame();
        }
    });
}

pub fn terminal_foreground(active: bool) {
    KEY_MODES.store(0, Ordering::Relaxed);
    if unsafe { MANAGED_TERMINAL } {
        measured_draw(true, |console, pixels, between| {
            let terminal = unsafe { &mut *core::ptr::addr_of_mut!(TERMINAL) };
            terminal.foreground(console, pixels, active, between);
        });
    }
}

/// Finds, validates, maps, and clears the framebuffer. Draws nothing else.
pub fn init(info: *const u8, total_size: usize) -> Result<(), Unavailable> {
    let tag = find_tag(info, total_size).ok_or(Unavailable::NoTag)?;
    let (physical, geometry) = parse(tag)?;
    let address = mmio::map(
        physical,
        geometry.bytes() as u64,
        mmio::Cache::WriteCombining,
    )
    .map_err(Unavailable::Map)?;
    let state = State {
        // Init runs once. All later console access is serialized by the
        // existing boot/BSP or kernel-lock drawing ownership.
        console: TextConsole::new(geometry, unsafe { &mut *core::ptr::addr_of_mut!(HISTORY) }),
        address,
        physical,
        bytes: geometry.bytes(),
    };
    // Boot owns the console exclusively here. Publish the state so the
    // initial clear can use the same draw ownership and drain as later clears.
    unsafe {
        *core::ptr::addr_of_mut!(STATE) = Some(state);
    }
    clear();
    Ok(())
}

fn find_tag(info: *const u8, total_size: usize) -> Option<&'static [u8]> {
    let mut offset = 8usize;
    while offset.checked_add(8).is_some_and(|end| end <= total_size) {
        let tag = unsafe { info.add(offset) };
        let kind = unsafe { core::ptr::read_unaligned(tag.cast::<u32>()) };
        let size = unsafe { core::ptr::read_unaligned(tag.add(4).cast::<u32>()) } as usize;
        if kind == 0 || size < 8 || offset.checked_add(size).is_none_or(|end| end > total_size) {
            return None;
        }
        if kind == TAG_FRAMEBUFFER {
            return Some(unsafe { core::slice::from_raw_parts(tag, size) });
        }
        offset += (size + 7) & !7;
    }
    None
}

/// Tag 8: address, pitch, width, height, bpp, type, then for direct colour
/// the red/green/blue field positions and mask sizes at offset 32.
fn parse(tag: &[u8]) -> Result<(u64, Geometry), Unavailable> {
    if tag.len() < 38 {
        return Err(Unavailable::Malformed);
    }
    let u32_at = |at: usize| u32::from_le_bytes([tag[at], tag[at + 1], tag[at + 2], tag[at + 3]]);
    let address = u64::from(u32_at(8)) | (u64::from(u32_at(12)) << 32);
    let pitch = u32_at(16);
    let width = u32_at(20);
    let height = u32_at(24);
    let bpp = tag[28];
    let kind = tag[29];
    if kind != TYPE_DIRECT_COLOR {
        return Err(Unavailable::NotDirectColor(kind));
    }
    let channel = |at: usize| Channel {
        shift: tag[at],
        bits: tag[at + 1],
    };
    let geometry = Geometry::direct(
        width,
        height,
        pitch,
        bpp,
        channel(32),
        channel(34),
        channel(36),
    )
    .map_err(Unavailable::Geometry)?;
    Ok((address, geometry))
}

/// Draws one console byte, if the framebuffer is active.
pub fn put(byte: u8) {
    write(core::slice::from_ref(&byte), false);
}

/// Managed output draws on the BSP continuation. The renderer opens IRQ
/// windows during long draws, including scrolls triggered by a single byte.
/// Paced bursts also open a window after returning drawing ownership.
pub fn write(bytes: &[u8], paced: bool) {
    if mirror_suppressed() && !emergency_active() {
        return;
    }
    if !emergency_active() && unsafe { MANAGED_TERMINAL } {
        measured_draw(paced, |console, pixels, between| {
            let terminal = unsafe { &mut *core::ptr::addr_of_mut!(TERMINAL) };
            terminal.write(console, pixels, bytes, between);
            publish_key_modes(terminal);
        });
    } else {
        with_drawing(|console, pixels| console.write_bytes(pixels, bytes));
    }
}

/// Later text is drawn in the failure colours if the console is idle.
pub fn fault_colors() {
    display::set_emergency();
    if draw_status() == DrawStatus::Idle
        && let Some(state) = unsafe { (*core::ptr::addr_of_mut!(STATE)).as_mut() }
    {
        state
            .console
            .set_colors(fbcon::FAULT_FOREGROUND, fbcon::FAULT_BACKGROUND);
    }
}

pub fn clear() {
    with_drawing(|console, pixels| {
        invalidate_managed_frame();
        console.clear(pixels);
    });
}

// Called under with_drawing, before replacing pixels outside the terminal.
fn invalidate_managed_frame() {
    if unsafe { MANAGED_TERMINAL } {
        unsafe { (*core::ptr::addr_of_mut!(TERMINAL)).invalidate_frame() };
    }
}

/// Clear under the BSP kernel lock, with an interrupt opportunity between
/// batches of 16 rows (64 KiB in the MWM geometry). Ring-0 IRQ handlers
/// acknowledge or record progress and return to this continuation. They
/// neither schedule nor draw. Finish the clear and cursor reset before
/// returning to the caller.
pub fn clear_display() {
    kernel_lock::assert_bsp_device_access();
    kernel_lock::assert_held(kernel_lock::BSP);
    debug_assert_interrupts_disabled();
    with_drawing(|console, pixels| {
        if unsafe { MANAGED_TERMINAL } {
            unsafe { (*core::ptr::addr_of_mut!(TERMINAL)).reset_cells(console.rows()) };
            KEY_MODES.store(0, Ordering::Relaxed);
        }
        console.clear_batched(pixels, 16, |_| display_irq_window());
    });
}

/// The library that fills the rows is built with a red zone. Open IF
/// only in this out-of-line, no-red-zone kernel function. NOP gives a
/// pending IRQ an instruction boundary after the STI interrupt shadow.
#[cfg(not(test))]
#[inline(never)]
fn display_irq_window() {
    core::sync::atomic::fence(Ordering::SeqCst);
    unsafe { core::arch::asm!("sti", "nop", "cli", options(nostack, preserves_flags)) };
}

#[cfg(test)]
use super::display_irq_window;

pub fn write_rect(
    geometry: Geometry,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    pitch: u32,
    payload: &[u8],
) -> Result<(), i64> {
    display::validate_rectangle(geometry, x, y, width, height, pitch, payload.len())?;
    with_drawing(|console, frame| {
        console.invalidate_frame();
        invalidate_managed_frame();
        for row in 0..height as usize {
            let destination =
                (y as usize + row) * geometry.pitch + x as usize * geometry.bytes_per_pixel;
            let source = row * pitch as usize;
            let count = width as usize * geometry.bytes_per_pixel;
            write_row(
                &mut frame[destination..destination + count],
                &payload[source..source + count],
            );
        }
    })
    .ok_or(-5)
}

#[cfg(feature = "mwm-experiment")]
pub fn drawing_active() -> bool {
    draw_status() == DrawStatus::Drawing
}

/// Draw terminal text in the current colours and drain its stores before
/// returning. False means there was no drawable framebuffer.
pub fn terminal_text(text: &str) -> bool {
    with_drawing(|console, pixels| console.write_bytes(pixels, text.as_bytes())).is_some()
}

/// Draw a terminal message even if userspace owns normal presentation.
/// The BSP calls this with interrupts disabled and exclusive drawing authority.
pub fn terminal_notice(text: &str) {
    with_drawing(|console, pixels| {
        console.set_colors(fbcon::FAULT_FOREGROUND, fbcon::FAULT_BACKGROUND);
        console.write_bytes(pixels, text.as_bytes());
    });
}

/// A line only the screen shows: serial logs stay byte-for-byte unchanged.
pub fn notice(text: &str, value: u64) {
    for byte in text.bytes() {
        put(byte);
    }
    let mut digits = [0u8; 20];
    let mut count = 0;
    let mut rest = value;
    loop {
        digits[count] = b'0' + (rest % 10) as u8;
        count += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    for index in (0..count).rev() {
        put(digits[index]);
    }
    put(b'\n');
}

pub struct Summary {
    pub geometry: Geometry,
    pub columns: usize,
    pub rows: usize,
    pub scale: usize,
    pub address: u64,
}

pub fn summary() -> Option<Summary> {
    state().map(|state| Summary {
        geometry: state.console.geometry(),
        columns: state.console.columns(),
        rows: state.console.rows(),
        scale: state.console.scale(),
        address: state.physical,
    })
}

/// The framebuffer's physical extent, first and last byte.
pub fn extent() -> Option<(u64, u64)> {
    state().map(|state| (state.physical, state.physical + state.bytes as u64 - 1))
}

/// The next cell the console will draw.
pub fn position() -> Option<(usize, usize)> {
    state().map(|state| state.console.position())
}

pub fn probe_cell(text: &[u8]) -> Result<usize, (usize, usize)> {
    let mut result = Err((0, 0));
    with_drawing(|console, pixels| {
        result = console.probe_cell(pixels, text, || {
            // Order framebuffer stores before each sample's loads.
            unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags)) };
        });
    });
    result
}

pub fn fatal_text(bytes: &[u8]) {
    with_drawing(|console, pixels| {
        console.set_colors(fbcon::FAULT_FOREGROUND, fbcon::FAULT_BACKGROUND);
        console.write_bytes(pixels, bytes);
    });
}

/// Reads back the probe after its terminating newline. Adjust its original
/// cursor position for any scrolling while writing the text and newline.
pub fn verify(start: (usize, usize), text: &[u8]) -> Result<usize, (usize, usize)> {
    let state = state().ok_or((0, 0))?;
    let console = &state.console;
    let advances = (start.0 + text.len()).saturating_sub(1) / console.columns() + 1;
    let scrolls = (start.1 + advances).saturating_sub(console.rows() - 1);
    let row = start.1.checked_sub(scrolls).ok_or(start)?;
    // The caller holds console serialization. Order prior stores before
    // the probe's loads as well.
    unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags)) };
    let pixels = unsafe { core::slice::from_raw_parts(state.address as *const u8, state.bytes) };
    console.verify_text(pixels, (start.0, row), text, console.colors())
}

#[cfg(test)]
#[path = "../tests/fixtures/framebuffer-reentry.rs"]
mod tests;
