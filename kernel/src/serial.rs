//! COM1, retained records, and the local framebuffer presentation.

use absd_kernel::console_input::{Input, Source};
use absd_kernel::console_presentation::Output;
use absd_kernel::serial_tx::{CAPACITY as TX_CAPACITY, Ending, Tx, Uart};
use core::arch::asm;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const COM1: u16 = 0x3f8;
/// How the boot is ending and what serial may still wait for, with the stall
/// limit, the boot-wide fatal budget and the separate orderly budget
/// (`serial_tx::{STALL_POLLS, FATAL_POLLS, ORDERLY_POLLS}`), shared with the
/// aarch64 kernel. RUNNING never waits; FATAL is never lowered.
static ENDING: Ending = Ending::new();
// Ordinary output never waits for the UART while it holds kernel
// serialization: it queues in this bounded boot-local FIFO and hands bytes to
// COM1 only while the line status says ready at that instant; the BSP
// scheduler pumps it again (`pump`). Current ordinary nonfatal paths serialize
// the FIFO. BSP/BKL owner checks alone do not exclude same-CPU terminal
// reentry; fatal raw output is independent of the FIFO and digest.
static mut TX: Tx = Tx::new();
/// Bytes `fatal_raw` could not hand to the UART. Atomic: an AP may still hold
/// the BKL when the BSP writes its last refusal.
static FATAL_DROPPED: AtomicU64 = AtomicU64::new(0);
/// Bytes one empty-transmitter observation may write: 16 once `init` has seen
/// a 16550A FIFO enabled (IIR bits 7:6 set), else 1. THRE then means the whole
/// transmit FIFO is empty, so 16 writes cannot overrun it.
static TX_BURST: AtomicUsize = AtomicUsize::new(1);

struct Com1;

impl Uart for Com1 {
    fn room(&mut self) -> usize {
        if unsafe { inb(COM1 + 5) } & 0x20 != 0 {
            TX_BURST.load(Ordering::Relaxed)
        } else {
            0
        }
    }
    fn put(&mut self, byte: u8) {
        unsafe { outb(COM1, byte) }
    }
}

fn tx() -> &'static mut Tx {
    unsafe { &mut *core::ptr::addr_of_mut!(TX) }
}

// Set by the BSP before framebuffer initialization and AP startup.
static CONSOLE_DIAG: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_diagnostics_visible(enabled: bool) {
    CONSOLE_DIAG.store(enabled, Ordering::Relaxed);
}

/// Set by the BSP while it parses an installed disk's boot line.
static INSTALLED_MENU: AtomicBool = AtomicBool::new(false);

/// This boot came from the installed disk's own boot menu.
pub(crate) fn note_installed_menu() {
    INSTALLED_MENU.store(true, Ordering::Relaxed);
}

/// Serialized like `TX`. Written before and during a fatal end; every
/// access stays within the fixed record.
static mut HIDDEN: absd_kernel::stop_reason::Hidden = absd_kernel::stop_reason::Hidden::EMPTY;

fn hidden() -> &'static mut absd_kernel::stop_reason::Hidden {
    unsafe { &mut *core::ptr::addr_of_mut!(HIDDEN) }
}

/// A failed boot is ending. Keep the record that says why, ahead of the
/// records device shutdown is about to write.
pub(crate) fn hold_stop_reason() {
    hidden().hold();
}

/// The screen already explains the stop.
pub(crate) fn stop_reason_shown() {
    hidden().shown();
}

pub(crate) fn diagnostics_visible() -> bool {
    CONSOLE_DIAG.load(Ordering::Relaxed)
}

// Only root init can request managed ownership. Retention remains independent.
static MANAGED_PRESENTATION: AtomicBool = AtomicBool::new(false);

pub(crate) fn presentation_request(
    pid: u64,
    parent: u64,
    program: usize,
    handles: &absd_kernel::handle::HandleTable,
    console: u64,
    mode: u64,
    reserved: u64,
) -> Result<(), absd_kernel::console_presentation::RequestError> {
    use absd_kernel::console_presentation::Request;
    let request = absd_kernel::console_presentation::request(
        pid, parent, program, handles, console, mode, reserved,
    )?;
    let was = MANAGED_PRESENTATION.load(Ordering::Acquire);
    let Request::Managed(managed) = request else {
        if let Request::Foreground(active) = request
            && was
        {
            // Init decoded a control from the dedicated local presenter.
            // Render the preceding spell before applying the lease cut.
            screen_queue().pump(&mut Screen);
            purge_keyboard_input();
            crate::framebuffer::terminal_foreground(active);
        }
        return Ok(());
    };
    if managed && !was {
        // Old queued diagnostics stay ahead of the UI's bytes in the same
        // FIFO. A request for the current mode changes nothing, so it cannot
        // drain paced output outside the pacing balance.
        finish_output();
    }
    if !managed && was {
        abandon_screen_backlog();
        crate::framebuffer::terminal_foreground(false);
    }
    if managed != was {
        pacing_transition();
        crate::framebuffer::managed_terminal(managed);
    }
    MANAGED_PRESENTATION.store(managed, Ordering::Release);
    if !managed && was && crate::framebuffer::MEASURE_MANAGED_DRAWING {
        record_only(|| {
            write("TERMINAL MANAGED cache=");
            write(if crate::mmio::framebuffer_wc_active() {
                "wc"
            } else {
                "uc-"
            });
            write(" max_irq_cycles=");
            decimal(crate::framebuffer::managed_irq_cycles());
            write(" total_draw_cycles=");
            decimal(crate::framebuffer::managed_draw_cycles());
            write("\n");
        });
    }
    Ok(())
}

/// A managed-mode transition (release, reclaim, emergency): whatever busy
/// interval COM1 had belongs to the earlier spell, so the next paced pump
/// starts a fresh one. Without this a release and reclaim between pumps
/// would keep an expired interval and could reach the stall rule at once.
fn pacing_transition() {
    unsafe { WAS_PACING = false };
    stall().enter();
}

/// Terminal kernel paths restore detailed fatal output, never normal UI work.
/// Drops any paced screen backlog first, so no queued UI byte is drawn
/// ahead of, or in the middle of, the terminal record that follows.
pub(crate) fn emergency_presentation() {
    abandon_screen_backlog();
    pacing_transition();
    crate::framebuffer::managed_terminal(false);
    MANAGED_PRESENTATION.store(false, Ordering::Release);
}

/// A terminal record that must be visible even after managed presentation
/// (the ACPI power-button fallback): presentation is restored, and any
/// paced screen backlog dropped, before its first byte.
pub(crate) fn emergency_line(text: &str) {
    emergency_presentation();
    user_line(text);
}

pub(crate) fn presenter_ended(pid: u64, parent: u64, program: usize) {
    if absd_kernel::kernel_log::root_init_role(pid, parent, program) {
        emergency_presentation();
    }
}

/// Bytes never handed to COM1: refused by the full pending FIFO, still pending
/// when a terminal [`finish_output`] gave up on them, or lost by [`fatal_raw`].
/// Not attempts, not delays, not bytes still queued. Not verified UART
/// acceptance either: an absent UART reads the line status as 0xff (THRE set),
/// so its bytes count as sent. The `EVIDENCE DIGEST` line reports this as
/// `tx-dropped`, and the kernel log ring receives a `serial-tx` record when it
/// changes.
pub fn tx_dropped() -> u64 {
    tx().lost() + FATAL_DROPPED.load(Ordering::Relaxed)
}

fn assert_tx_owner() {
    if crate::smp_user::enabled() {
        crate::kernel_lock::assert_current_owner();
    } else {
        crate::kernel_lock::assert_bsp_device_access();
    }
}

/// An orderly end (exit, power-off, reset) after AP retirement: serial may
/// wait within the short orderly budget. Does not lower a fatal end.
pub(crate) fn enter_orderly() {
    ENDING.enter_orderly();
}

/// A fatal end (panic, kernel fault): serial may wait within the boot-wide
/// fatal budget. Idempotent.
pub(crate) fn enter_fatal() {
    ENDING.enter_fatal();
}

/// Waits for the UART to finish shifting (TEMT) before power-off or reset,
/// charging the current ending's budget: no wait while running, the short
/// orderly budget in an orderly end, the shared fatal budget in a fatal one.
pub(crate) fn settle_line() {
    ENDING.settle(|| unsafe { inb(COM1 + 5) } & 0x40 != 0);
}

/// In a terminal path, waits for pending bytes within the boot-wide budget
/// and the stall limit. Ordinary paths never wait.
fn terminal_wait() {
    ENDING.wait(tx(), &mut Com1);
}

/// Non-waiting drain from the BSP scheduler (each pass of the idle loop and
/// each context switch, about once per timer tick): hands queued bytes to
/// COM1 while it has room right now, so a burst leaves at line rate without
/// further output, and publishes a changed loss count.
pub(crate) fn pump() {
    assert_tx_owner();
    paced_pump();
    report_loss();
}

// Console pacing (B3), while the local console UI owns the presentation
// ([`pacing`]). Every byte to COM1 is a port write, and every byte drawn is
// a glyph written to the framebuffer; under KVM these cost about 40 to 150 us
// and 110 us a byte, and the console wrote and drew each 256-byte write
// synchronously with interrupts off: 37 ms on average, up to 358 ms, half
// the machine during a flood, which starved fsd and sshd. While paced, a
// console write only queues its bytes (COM1 queue and screen queue), and
// pumps render bursts (COM1 up to 16, plain screen text up to 256), charged
// to a TSC balance that allows console rendering `serial_pace::SHARE` (3/4)
// of the time (`absd_kernel::serial_pace::render`). A real 16550A takes a
// 16-byte burst in a few microseconds, so this never limits its line rate.
static mut PACE: absd_kernel::serial_pace::Balance = absd_kernel::serial_pace::Balance::new();
/// COM1's no-progress clock for the stall rule.
static mut STALL: absd_kernel::serial_pace::StallClock =
    absd_kernel::serial_pace::StallClock::new();
/// Console bytes waiting to be drawn, in order, while paced.
static mut SCREEN: Tx = Tx::new();

fn pace() -> &'static mut absd_kernel::serial_pace::Balance {
    unsafe { &mut *core::ptr::addr_of_mut!(PACE) }
}

fn stall() -> &'static mut absd_kernel::serial_pace::StallClock {
    unsafe { &mut *core::ptr::addr_of_mut!(STALL) }
}

fn screen_queue() -> &'static mut Tx {
    unsafe { &mut *core::ptr::addr_of_mut!(SCREEN) }
}

/// The framebuffer as a transmitter: always room for a 16-byte burst.
struct Screen;

impl Uart for Screen {
    fn burst_room(&mut self, pending: &[u8]) -> usize {
        if crate::framebuffer::managed_drawing() {
            absd_kernel::serial_tx::screen_burst(pending)
        } else {
            self.room()
        }
    }

    fn room(&mut self) -> usize {
        16
    }
    fn put(&mut self, byte: u8) {
        screen(byte);
    }

    fn put_slice(&mut self, bytes: &[u8]) {
        if unsafe { SCREEN_MUTED || SCREEN_DEFERRED } {
            for &byte in bytes {
                self.put(byte);
            }
        } else {
            crate::framebuffer::write(bytes, true);
        }
    }
}

fn tsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Whether output is paced: calibrated, running, and the local console UI
/// owns the presentation (managed presentation; init claims it only on a
/// served boot with the local console). That is where a console flood meets
/// the services. Other boots (durable workloads, imports, the kernel deck)
/// write their console and evidence lines unpaced, as before, so their
/// workload deadlines are unchanged.
fn pacing() -> bool {
    ENDING.running() && pace().calibrated() && MANAGED_PRESENTATION.load(Ordering::Acquire)
}

/// Drops a paced screen backlog: once output is not paced (presentation
/// released, an emergency, a terminal path) COM1 goes first and queued UI
/// bytes are never drawn behind or inside newer records. The screen backlog
/// does not contribute to COM1 loss accounting.
fn abandon_screen_backlog() {
    // A fault in the renderer can leave the screen burst borrowing the
    // queue on the abandoned stack. Fatal output uses COM1 directly.
    if !(ENDING.fatal() && crate::framebuffer::draw_failed()) {
        screen_queue().abandon();
    }
}

/// Whether the last pump was paced, to reset COM1's stall clock on entry.
static mut WAS_PACING: bool = false;

/// Renders queued console output: paced, a burst of each queue at a time
/// while the balance lasts, all charged (`serial_pace::render`), with COM1's
/// stall clock reset on entry to pacing; unpaced, all of COM1, as before,
/// and any screen backlog dropped. Returns the COM1 bytes sent.
fn paced_pump() -> usize {
    let tick = crate::sched::now();
    pace().observe(tick, tsc());
    let paced = pacing();
    if paced && !core::mem::replace(unsafe { &mut *core::ptr::addr_of_mut!(WAS_PACING) }, true) {
        // A backlog left by unpaced output has no busy interval yet.
        stall().enter();
    }
    if !paced {
        unsafe { WAS_PACING = false };
    }
    if paced {
        let done = absd_kernel::serial_pace::render(
            pace(),
            tsc,
            tx(),
            &mut Com1,
            screen_queue(),
            &mut Screen,
        );
        stall().rendered(done, tick);
        done.com1_sent
    } else {
        let sent = tx().pump(&mut Com1);
        abandon_screen_backlog();
        sent
    }
}

/// One console `write` of `bytes` (at most 256), whole or not at all, so a
/// line its caller writes in one call stays one line. Paced: the bytes are
/// queued for COM1 and the screen, and pumps render them within the balance.
/// `None` when either queue has no room for them (`serial_pace::admit`): the
/// caller is to wait a tick and write the same bytes again, which is
/// backpressure instead of loss or a long stretch here. If COM1 has been
/// observed busy for `serial_pace::STALL_TICKS` with bytes pending, its
/// queue no longer holds writes back, and bytes it cannot hold are refused
/// and counted, as before. Unpaced (early boot, other boots, terminal
/// paths): every byte through [`publish_byte`], as before.
pub fn console_write(bytes: &[u8], diagnostic: bool) -> Option<usize> {
    use absd_kernel::serial_pace::{Admit, admit};
    // Hex receipts were already excluded even on the legacy screen.
    let draw = !(absd_kernel::console_presentation::receipt(bytes)
        || diagnostic && !diagnostics_visible());
    if !pacing() {
        if ENDING.running() && MANAGED_PRESENTATION.load(Ordering::Acquire) {
            // Init can claim the framebuffer before the pacing clock has
            // calibrated. Keep COM1 ordering and draw the complete write
            // under one framebuffer guard and WC fence.
            for &byte in bytes {
                begin_display_byte(byte);
                unpaced_com1(byte);
            }
            if draw {
                Screen.put_slice(bytes);
            }
        } else {
            for &byte in bytes {
                publish_byte(byte, draw);
            }
        }
        return Some(bytes.len());
    }
    assert_tx_owner();
    paced_pump();
    let stalled = stall().stalled(tx().pending(), crate::sched::now());
    let screen_pending = if draw { screen_queue().pending() } else { 0 };
    if admit(tx().pending(), screen_pending, bytes.len(), stalled) == Admit::Retry {
        report_loss();
        return None;
    }
    for &byte in bytes {
        digest(byte);
        tx().enqueue(byte);
        if draw {
            screen_queue().enqueue(byte);
        }
    }
    report_loss();
    Some(bytes.len())
}

fn digest(byte: u8) {
    DIGEST.store(
        (DIGEST.load(Ordering::Relaxed) ^ u64::from(byte)).wrapping_mul(FNV_PRIME),
        Ordering::Relaxed,
    );
    DIGEST_BYTES.fetch_add(1, Ordering::Relaxed);
}

fn screen(byte: u8) {
    if unsafe { core::ptr::read_volatile(core::ptr::addr_of!(SCREEN_DEFERRED)) } {
        unsafe { (*core::ptr::addr_of_mut!(DEFERRED)).push(byte) };
    } else {
        crate::framebuffer::put(byte);
    }
}

/// Outside a terminal path: an immediate drain; pending bytes stay queued, in
/// order, ahead of later output, and are not loss. In a terminal path: a
/// bounded wait, then every byte still pending is counted lost, so no queue
/// survives the end of the boot.
pub fn finish_output() {
    assert_tx_owner();
    ENDING.finish(tx(), &mut Com1);
    report_loss();
    // COM1 first; a paced screen backlog left behind is dropped.
    if !pacing() {
        abandon_screen_backlog();
    }
}

fn report_loss() {
    tx().report_loss(crate::sched::now(), &absd_kernel::kernel_log::LOG);
}

/// No-UART evidence (docs/hardware/NO-UART-EVIDENCE.md): a running
/// FNV-1a-64 digest and count of bytes passed to [`publish_byte`], in
/// order, from the first byte of the boot. Retained-only diagnostics during
/// managed presentation are excluded; userspace display bytes are included.
/// A host recomputes it over the captured serial log; a screen photograph of the line that prints it
/// names that log. A byte counts whether or not it reached COM1
/// ([`tx_dropped`]).
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
static DIGEST: AtomicU64 = AtomicU64::new(FNV_OFFSET);
static DIGEST_BYTES: AtomicU64 = AtomicU64::new(0);

/// `(bytes, FNV-1a-64)` of the console stream so far.
pub fn evidence() -> (u64, u64) {
    // Pending prefix bytes stay queued ahead of the digest line that
    // describes them, so the line still follows its prefix on the wire.
    finish_output();
    (
        DIGEST_BYTES.load(Ordering::Relaxed),
        DIGEST.load(Ordering::Relaxed),
    )
}

pub fn init() {
    unsafe {
        // Select the receive buffer (DLAB clear) and bank a byte that may
        // already be waiting from before the kernel ran, before the FIFO
        // reset below would discard it. No UART at all reads as 0xff.
        outb(COM1 + 3, 0x03);
        if inb(COM1 + 5) != 0xff {
            drain_input();
        }
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x80);
        outb(COM1, 0x03);
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03);
        outb(COM1 + 2, 0xc7);
        outb(COM1 + 4, 0x0b);
        // A 16550A reports its enabled FIFO in IIR bits 7:6; an 8250/16450
        // (one-byte holding register) does not. An absent UART reads 0xff;
        // its writes go nowhere either way.
        if inb(COM1 + 2) & 0xc0 == 0xc0 {
            TX_BURST.store(16, Ordering::Relaxed);
        }
    }
}

/// Whether a UART answers at COM1: one read of the line status register,
/// which reads 0xff when nothing decodes the port (as `init` relies on).
pub fn uart_present() -> bool {
    unsafe { inb(COM1 + 5) != 0xff }
}

/// One byte polled straight from COM1 once the kernel has stopped
/// (interrupts off, so the IRQ4 drain no longer runs); None when no UART
/// answers or nothing waits.
pub fn take_stopped_byte() -> Option<u8> {
    unsafe {
        let status = inb(COM1 + 5);
        (status != 0xff && status & 0x01 != 0).then(|| inb(COM1))
    }
}

/// Turns on the receive-data interrupt (IRQ4). Call once the IDT and PIC
/// are ready; bytes that arrived earlier wait in the UART FIFO.
pub fn enable_input() {
    unsafe {
        outb(COM1 + 1, 0x01);
    }
}

/// The Console stream, filled by COM1 IRQ or the BSP keyboard pump and
/// drained by Console reads, always with IF clear on the BSP.
static mut INPUT: Input = Input::new();
// AP readiness checks must not borrow the BSP-owned FIFO, which a BSP IRQ
// may update while that AP owns kernel serialization. Only the level crosses
// CPUs; consuming input remains the existing BSP Console operation.
static INPUT_READABLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn input_readable() -> bool {
    INPUT_READABLE.load(core::sync::atomic::Ordering::Acquire)
}

/// Moves every byte the UART holds into the input ring. Called from the
/// COM1 interrupt stub; bytes beyond the ring's capacity are dropped and
/// counted rather than blocking the interrupt. The loop is bounded by the
/// UART's 16-byte FIFO so a stuck status line cannot hang the kernel.
pub unsafe fn drain_input() {
    unsafe {
        let ring = &mut *core::ptr::addr_of_mut!(INPUT);
        for _ in 0..16 {
            let status = inb(COM1 + 5);
            if status == 0xff || status & 0x01 == 0 {
                break;
            }
            let byte = inb(COM1);
            ring.push(Source::Serial, byte);
        }
        INPUT_READABLE.store(ring.available() != 0, core::sync::atomic::Ordering::Release);
    }
}

/// Takes up to `buffer.len()` received bytes in arrival order.
pub fn take_input(buffer: &mut [u8]) -> usize {
    unsafe {
        let ring = &mut *core::ptr::addr_of_mut!(INPUT);
        ring.report_loss(crate::sched::now(), &absd_kernel::kernel_log::LOG);
        let count = ring.take(buffer);
        INPUT_READABLE.store(ring.available() != 0, core::sync::atomic::Ordering::Release);
        count
    }
}

pub fn take_installer_input() -> Option<(Source, u8)> {
    unsafe {
        let ring = &mut *core::ptr::addr_of_mut!(INPUT);
        ring.report_loss(crate::sched::now(), &absd_kernel::kernel_log::LOG);
        let item = ring.take_one();
        INPUT_READABLE.store(ring.available() != 0, core::sync::atomic::Ordering::Release);
        item
    }
}

pub fn input_available() -> usize {
    unsafe { (*core::ptr::addr_of!(INPUT)).available() }
}

/// Evidence that COM1 has delivered a byte, including discarded typeahead.
/// Like the installer FIFO, this is sampled on the BSP with IF clear.
pub fn installer_serial_received() -> bool {
    unsafe { (*core::ptr::addr_of!(INPUT)).accepted(Source::Serial) != 0 }
}

/// Bytes discarded because the ring was full.
pub fn input_dropped() -> u64 {
    unsafe { (*core::ptr::addr_of!(INPUT)).total_dropped() }
}

/// One report's translated bytes. The small ISR never enters this path.
pub fn keyboard_input(bytes: &[u8]) -> usize {
    keyboard_from(Source::Keyboard, bytes)
}

static LOCAL_SOURCES: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
pub fn separate_commands() {
    LOCAL_SOURCES.store(1, Ordering::Relaxed);
    crate::debug_assert_interrupts_disabled();
    unsafe { (*core::ptr::addr_of_mut!(INPUT)).separate_commands() };
}

pub fn keyboard_input_from(source: Source, bytes: &[u8]) -> usize {
    crate::debug_assert_interrupts_disabled();
    // Setting up one keyboard can consume a peer's report in a command
    // wait. Nothing typed before the console starts may reach it.
    if !crate::kernel_lock::active() {
        return 0;
    }
    crate::kernel_lock::assert_bsp_device_access();
    // The BSP owns the input FIFO while interrupts are disabled.
    unsafe {
        let ring = &mut *core::ptr::addr_of_mut!(INPUT);
        let count = ring.push_report(source, bytes);
        INPUT_READABLE.store(ring.available() != 0, Ordering::Release);
        count
    }
}
pub(crate) fn observe_hold(source: Source, key: Option<(u8, u8)>, fresh: bool, now: u64) {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    unsafe {
        (*core::ptr::addr_of_mut!(INPUT)).observe_hold(source, key, fresh, now);
    }
}

pub(crate) fn repeat_held(now: u64, ready: u64) {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    if unsafe { (*core::ptr::addr_of_mut!(INPUT)).repeat_due(now, ready) } {
        INPUT_READABLE.store(true, Ordering::Release);
    }
}

pub fn keyboard_from(source: Source, bytes: &[u8]) -> usize {
    keyboard_channel(source, 0, bytes)
}

pub fn local_keyboard(channel: u8, bytes: &[u8]) -> usize {
    keyboard_channel(Source::Keyboard, channel, bytes)
}

fn keyboard_channel(source: Source, _channel: u8, bytes: &[u8]) -> usize {
    crate::debug_assert_interrupts_disabled();
    // USB command waits can consume peer events during initial posting.
    // The PS/2 BSP pump also runs on boots that never activate the lock.
    if source != Source::Ps2 && !crate::kernel_lock::active() {
        return 0;
    }
    crate::kernel_lock::assert_bsp_device_access();
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    assert!(bytes.len() <= 128);
    let count = unsafe {
        let ring = &mut *core::ptr::addr_of_mut!(INPUT);
        // A short enqueue would turn a cursor key into a partial escape.
        let count = ring.push_report(source, bytes);
        INPUT_READABLE.store(ring.available() != 0, core::sync::atomic::Ordering::Release);
        count
    };
    let bit = if source == Source::Ps2 { 4 } else { 2 };
    if count != 0
        && LOCAL_SOURCES.load(Ordering::Relaxed) != 0
        && LOCAL_SOURCES.fetch_or(bit, Ordering::Relaxed) & bit == 0
    {
        user_line(if source == Source::Ps2 {
            "Input received from PS/2 keyboard.\n"
        } else {
            "Input received from USB keyboard.\n"
        });
    }
    count
}

/// Remove pending keyboard text at an event-routing focus cut. UART bytes
/// and overflow/loss bookkeeping survive. Already delivered bytes cannot be
/// recalled. This bounded FIFO pass performs no MMIO or logger operation.
pub fn purge_keyboard_input() -> usize {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    unsafe {
        let ring = &mut *core::ptr::addr_of_mut!(INPUT);
        ring.purge_keyboard_and_publish(&INPUT_READABLE)
    }
}

pub fn purge_installer_input(lost: u64) {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    unsafe {
        let ring = &mut *core::ptr::addr_of_mut!(INPUT);
        ring.purge_usb(lost);
        INPUT_READABLE.store(ring.available() != 0, core::sync::atomic::Ordering::Release);
    }
}

pub fn input_counts(source: Source) -> (u64, u64) {
    unsafe {
        let ring = &*core::ptr::addr_of!(INPUT);
        (ring.accepted(source), ring.dropped(source))
    }
}

// These fixed notices are operator UI even after init claims the terminal.
// Retain once, then use the same paced display path as Console writes if
// byte_out suppressed physical presentation. Never replay diagnostic text.
fn keyboard_notice(line: &'static str) {
    user_line(line);
    if MANAGED_PRESENTATION.load(Ordering::Acquire) {
        line.bytes()
            .for_each(|byte| display_byte_out(byte, Output::User));
    }
}

pub fn report_keyboard_loss(ready: u64) {
    keyboard_notice(if ready == 0 {
        "\nUSB keyboard input stopped responding. Restart the computer if the keyboard does not come back.\n"
    } else {
        "\nA USB keyboard stopped responding. Another USB keyboard is available. Keep using it. Restart the computer if the keyboard that stopped does not come back.\n"
    });
}

pub fn report_keyboard_gain() {
    keyboard_notice("\nUSB keyboard input is available.\n");
}

pub fn write(s: &str) {
    for byte in s.bytes() {
        byte_out(byte);
    }
}

/// A whole record line for the kernel log only: the same `inferred` entry
/// [`write`] makes (source from its first word), but never on COM1, the
/// screen or the console digest. `SPAWN BINDING` goes here: its evidence
/// channel is the kernel log (docs/OPERATOR-OBSERVATIONS.md), and every boot
/// writes one per spawn. No boot word puts it back on the console.
pub fn log_only(s: &str) {
    for byte in s.bytes() {
        absd_kernel::kernel_log::LOG.byte(
            byte,
            absd_kernel::kernel_log::timestamp(crate::sched::now()),
        );
    }
}

/// Last-resort BSP refusal. UART and logging do not acquire the kernel
/// lock. The screen uses its own nonblocking ownership guard.
pub(crate) fn fatal_raw(bytes: &[u8]) {
    fatal_uart(bytes);
    crate::framebuffer::fatal_text(&bytes[..bytes.len().min(1024)]);
}

/// Raw UART and emergency log for a failed CPU, including an AP that
/// cannot safely access the write-combining framebuffer. Bypasses the pending
/// FIFO, whose older bytes can follow this report or be lost at final drain.
/// Waits are bounded by the boot-wide terminal budget and stall limit.
pub(crate) fn fatal_uart(bytes: &[u8]) {
    enter_fatal();
    absd_kernel::kernel_log::LOG.emit(b"fatal", 2, None, bytes, absd_kernel::kernel_log::EMERGENCY);
    // Absolute per-call work bound, including a failed UART.
    for &byte in bytes.iter().take(1024) {
        if !ENDING.raw_byte(&mut Com1, byte) {
            FATAL_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Set while a serial-only record is written (`record_only`).
static mut SCREEN_MUTED: bool = false;

/// Kernel record fragments go through the same log and COM1 paths.
pub fn byte_out(byte: u8) {
    byte_out_with(byte, Output::Diagnostic);
}

pub(crate) fn user_line(text: &str) {
    for byte in text.bytes() {
        user_byte(byte);
    }
}

pub(crate) fn user_byte(byte: u8) {
    byte_out_with(byte, Output::User);
}

fn byte_out_with(byte: u8, output: Output) {
    match output {
        Output::User => hidden().shown(),
        Output::Diagnostic => hidden().push(byte),
    }
    absd_kernel::kernel_log::LOG.byte(
        byte,
        absd_kernel::kernel_log::timestamp(crate::sched::now()),
    );
    if !MANAGED_PRESENTATION.load(Ordering::Acquire) {
        display_byte_out(byte, output);
    }
}

/// E24 and lab observer diagnostics: the line reaches COM1
/// even while userspace manages the console presentation (the kernel log
/// keeps it too).
#[cfg(any(
    feature = "e24-init-census",
    feature = "e24-headroom",
    feature = "regions-measurement"
))]
pub fn com1_write(s: &str) {
    for byte in s.bytes() {
        byte_out(byte);
        if MANAGED_PRESENTATION.load(Ordering::Acquire) {
            display_byte_out(byte, Output::Diagnostic);
        }
    }
}

fn display_byte_out(byte: u8, output: Output) {
    let muted = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(SCREEN_MUTED)) };
    publish_byte(byte, !muted && output.visible(diagnostics_visible()));
}

fn publish_byte(byte: u8, draw: bool) {
    // Qualification TX shares the BKL; RX IRQ ownership remains BSP.
    assert_tx_owner();
    // The load/store relies on ordinary nonfatal caller serialization,
    // as does the FIFO; complete NMI, kernel-fault and panic traces are not promised.
    digest(byte);
    if tx().pending() == TX_CAPACITY {
        terminal_wait();
    }
    // Never waits outside a terminal path: a stalled consumer costs one
    // line-status read here, and a full FIFO refuses (and counts) the byte.
    // While paced, both queues drain within the pacing balance.
    if pacing() {
        tx().enqueue(byte);
        if draw {
            screen_queue().enqueue(byte);
        }
        paced_pump();
        report_loss();
        return;
    }
    unpaced_com1(byte);
    if draw {
        screen(byte);
    }
}

fn begin_display_byte(byte: u8) {
    // Qualification TX shares the BKL; RX IRQ ownership remains BSP.
    assert_tx_owner();
    // The load/store relies on ordinary nonfatal caller serialization,
    // as does the FIFO; complete NMI, kernel-fault and panic traces are not promised.
    digest(byte);
    if tx().pending() == TX_CAPACITY {
        terminal_wait();
    }
}

fn unpaced_com1(byte: u8) {
    // COM1 first, as before; a paced screen backlog never delays it.
    tx().push(byte, &mut Com1);
    terminal_wait();
    report_loss();
    abandon_screen_backlog();
}

/// While set, screen bytes wait in [`DEFERRED`]. Set before the IOMMU comes up in
/// a `dma-contain` boot, so drawing does not lengthen the uncontained window.
static mut SCREEN_DEFERRED: bool = false;
static mut DEFERRED: absd_kernel::defer_log::DeferLog<32768> =
    absd_kernel::defer_log::DeferLog::EMPTY;

pub fn defer_screen() {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(SCREEN_DEFERRED), true) };
}

/// Draws what was held back and goes back to drawing as bytes arrive. Also the
/// fatal paths' way to show the log, so a crash before the sweep is not silent.
pub fn flush_screen() {
    unsafe {
        if !core::ptr::read_volatile(core::ptr::addr_of!(SCREEN_DEFERRED)) {
            return;
        }
        core::ptr::write_volatile(core::ptr::addr_of_mut!(SCREEN_DEFERRED), false);
        (*core::ptr::addr_of_mut!(DEFERRED)).drain(crate::framebuffer::put);
        let dropped = (*core::ptr::addr_of!(DEFERRED)).dropped();
        if dropped != 0 {
            // Serial and the digest have these bytes; the screen does not.
            let _ = core::fmt::Write::write_fmt(
                &mut Serial,
                format_args!("CONSOLE SCREEN-DROPPED bytes={dropped}\n"),
            );
        }
    }
}

/// A record whose legacy screen mirror precedes the deferred framebuffer
/// backlog (for example, the PCI selection made before device containment).
pub fn write_now(args: core::fmt::Arguments<'_>) {
    immediate(args, false, Output::Diagnostic);
}

/// Plain operator output that must appear before deferred screen output.
pub fn user_line_now(args: core::fmt::Arguments<'_>) {
    immediate(args, false, Output::User);
}

/// A screen-only explanation for a diagnostic that retains its exact COM1
/// and log bytes. It never changes managed ownership or serial accounting.
pub fn quiet_notice(text: &str) {
    quiet_notice_fmt(format_args!("{text}"));
}

pub(crate) const RESTART_AFTER_ERROR: &str =
    "The system stopped after an error. Restart the computer.\n";

/// A processor failed, while starting or later. Its record is already drawn.
pub(crate) fn fatal_processor_advice() {
    if INSTALLED_MENU.load(Ordering::Relaxed) {
        crate::framebuffer::fatal_text(absd_kernel::stop_reason::PROCESSOR_FAILED.as_bytes());
    }
}

pub(crate) fn fatal_restart_advice() {
    let menu = INSTALLED_MENU.load(Ordering::Relaxed);
    if (menu || !diagnostics_visible())
        && let Some(record) = hidden().held()
    {
        let [sentence, label] = absd_kernel::stop_reason::explain(record, menu);
        for text in [sentence.as_bytes(), label.as_bytes(), record, b"\n"] {
            crate::framebuffer::fatal_text(text);
        }
    }
    crate::framebuffer::fatal_text(RESTART_AFTER_ERROR.as_bytes());
}

pub fn quiet_notice_fmt(args: fmt::Arguments<'_>) {
    if !diagnostics_visible() {
        let _ = fmt::Write::write_fmt(&mut ScreenText, args);
        stop_reason_shown();
    }
}

/// A hardware failure can itself prevent the session from presenting its
/// journal. Draw this notice without waiting for a session or changing
/// ownership of subsequent console output.
pub fn hardware_notice(args: core::fmt::Arguments<'_>) {
    immediate(args, true, Output::User);
}

pub fn hardware_diagnostic(args: fmt::Arguments<'_>, notice: &str) {
    immediate(args, true, Output::Diagnostic);
    quiet_notice(notice);
}

/// A quiet boot milestone is neither a diagnostic nor a stop reason.
/// Only advance when the boot thread reaches the next stage.
pub(crate) fn boot_step(stage: &str) {
    if !diagnostics_visible() {
        let _ = fmt::Write::write_fmt(&mut ScreenText, format_args!("{stage}\n"));
    }
}

struct ScreenText;

impl fmt::Write for ScreenText {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.bytes().for_each(crate::framebuffer::put);
        Ok(())
    }
}

fn immediate(args: core::fmt::Arguments<'_>, required: bool, output: Output) {
    record_only(|| {
        let _ = core::fmt::Write::write_fmt(&mut Serial, args);
    });
    if output.visible(diagnostics_visible())
        && (required || !MANAGED_PRESENTATION.load(Ordering::Acquire))
    {
        let _ = core::fmt::Write::write_fmt(&mut ScreenText, args);
        if matches!(output, Output::User) {
            stop_reason_shown();
        }
    }
}

/// Runs `write` with the framebuffer muted: its bytes reach COM1 only.
/// Used for whole `RECORD ...` lines, which the screen oracles skip.
pub fn record_only(write: impl FnOnce()) {
    let previous = unsafe { core::ptr::replace(core::ptr::addr_of_mut!(SCREEN_MUTED), true) };
    write();
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(SCREEN_MUTED), previous) };
}

pub fn hex(value: u64) {
    write("0x");
    for shift in (0..16).rev() {
        let digit = ((value >> (shift * 4)) & 0xf) as u8;
        byte_out(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
    }
}

/// The low `digits` hex digits of `value`, without a prefix.
pub fn hex_digits(value: u64, digits: u32) {
    for shift in (0..digits).rev() {
        let digit = ((value >> (shift * 4)) & 0xf) as u8;
        byte_out(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
    }
}

pub fn decimal(value: u64) {
    if value >= 10 {
        decimal(value / 10);
    }
    byte_out(b'0' + (value % 10) as u8);
}

pub fn signed(value: i32) {
    if value < 0 {
        byte_out(b'-');
        decimal(value.unsigned_abs() as u64);
    } else {
        decimal(value as u64);
    }
}

/// Formatted operator output uses the same log and COM1 path as diagnostics,
/// and remains visible on a quiet framebuffer unless inside `record_only`.
pub(crate) struct UserText;

impl fmt::Write for UserText {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        user_line(s);
        Ok(())
    }
}

/// `core::fmt` sink, used for panic messages and other rare formatted output.
pub struct Serial;

impl fmt::Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write(s);
        Ok(())
    }
}

pub unsafe fn outb(port: u16, value: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    }
    value
}
