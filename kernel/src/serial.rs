//! COM1 diagnostics, mirrored to the framebuffer console when one exists.

use absd_kernel::console_input::{Input, Source};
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
    let managed = absd_kernel::console_presentation::request(
        pid, parent, program, handles, console, mode, reserved,
    )?;
    // Old queued diagnostics stay ahead of the UI's bytes in the same FIFO.
    if managed {
        finish_output();
    }
    MANAGED_PRESENTATION.store(managed, Ordering::Release);
    Ok(())
}

/// Terminal kernel paths restore detailed fatal output, never normal UI work.
pub(crate) fn emergency_presentation() {
    MANAGED_PRESENTATION.store(false, Ordering::Release);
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
    tx().pump(&mut Com1);
    report_loss();
}

/// Outside a terminal path: an immediate drain; pending bytes stay queued, in
/// order, ahead of later output, and are not loss. In a terminal path: a
/// bounded wait, then every byte still pending is counted lost, so no queue
/// survives the end of the boot.
pub fn finish_output() {
    assert_tx_owner();
    ENDING.finish(tx(), &mut Com1);
    report_loss();
}

fn report_loss() {
    tx().report_loss(crate::sched::now(), &absd_kernel::kernel_log::LOG);
}

/// No-UART evidence (docs/hardware/NO-UART-EVIDENCE.md): a running
/// FNV-1a-64 digest and count of bytes passed to [`display_byte_out`], in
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

pub fn input_available() -> usize {
    unsafe { (*core::ptr::addr_of!(INPUT)).available() }
}

/// Bytes discarded because the ring was full.
pub fn input_dropped() -> u64 {
    unsafe { (*core::ptr::addr_of!(INPUT)).total_dropped() }
}

/// One report's translated bytes. The small ISR never enters this path.
pub fn keyboard_input(bytes: &[u8]) -> usize {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    assert!(bytes.len() <= 6);
    unsafe {
        let ring = &mut *core::ptr::addr_of_mut!(INPUT);
        let count = bytes
            .iter()
            .filter(|&&byte| ring.push(Source::Keyboard, byte))
            .count();
        INPUT_READABLE.store(ring.available() != 0, core::sync::atomic::Ordering::Release);
        count
    }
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

pub fn input_counts(source: Source) -> (u64, u64) {
    unsafe {
        let ring = &*core::ptr::addr_of!(INPUT);
        (ring.accepted(source), ring.dropped(source))
    }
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

/// Last-resort operator refusal only: caller is the BSP with IF clear and
/// must halt afterward. BKL may be retained by a failed AP. No ownership
/// assertions, framebuffer, digest state, allocation or unbounded UART wait.
/// Busy reads spend the boot-wide terminal budget; a stall of
/// `serial_tx::STALL_POLLS` or an empty budget leaves one readiness check per byte.
/// It bypasses the pending FIFO (another CPU may own it), so bytes queued
/// before the fault can appear after this text, or be counted lost by the
/// final drain.
pub(crate) fn fatal_raw(bytes: &[u8]) {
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

/// One console byte: COM1 first, then the framebuffer console when one is
/// active. A machine without a UART reads the line status as 0xff, so the
/// wait falls through and only the framebuffer shows the byte.
pub fn byte_out(byte: u8) {
    absd_kernel::kernel_log::LOG.byte(
        byte,
        absd_kernel::kernel_log::timestamp(crate::sched::now()),
    );
    if !MANAGED_PRESENTATION.load(Ordering::Acquire) {
        display_byte_out(byte);
    }
}

/// E24 only (census lines, reservation exhaustion): the line reaches COM1
/// even while userspace manages the console presentation (the kernel log
/// keeps it too).
#[cfg(any(feature = "e24-init-census", feature = "e24-headroom"))]
pub fn com1_write(s: &str) {
    for byte in s.bytes() {
        byte_out(byte);
        if MANAGED_PRESENTATION.load(Ordering::Acquire) {
            display_byte_out(byte);
        }
    }
}

/// Console userspace output is a display consumer, never a kernel producer.
pub fn display_byte_out(byte: u8) {
    // Qualification TX shares the BKL; RX IRQ ownership remains BSP.
    assert_tx_owner();
    // The load/store relies on ordinary nonfatal caller serialization,
    // as does the FIFO; complete NMI, kernel-fault and panic traces are not promised.
    DIGEST.store(
        (DIGEST.load(Ordering::Relaxed) ^ u64::from(byte)).wrapping_mul(FNV_PRIME),
        Ordering::Relaxed,
    );
    DIGEST_BYTES.fetch_add(1, Ordering::Relaxed);
    if tx().pending() == TX_CAPACITY {
        terminal_wait();
    }
    // Never waits outside a terminal path: a stalled consumer costs one
    // line-status read here, and a full FIFO refuses (and counts) the byte.
    tx().push(byte, &mut Com1);
    terminal_wait();
    report_loss();
    if !unsafe { core::ptr::read_volatile(core::ptr::addr_of!(SCREEN_MUTED)) } {
        if unsafe { core::ptr::read_volatile(core::ptr::addr_of!(SCREEN_DEFERRED)) } {
            unsafe { (*core::ptr::addr_of_mut!(DEFERRED)).push(byte) };
        } else {
            crate::framebuffer::put(byte);
        }
    }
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

/// Runs `write` with the framebuffer muted: its bytes reach COM1 only.
/// Used for whole `RECORD ...` lines, which the screen oracles skip.
pub fn record_only(write: impl FnOnce()) {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(SCREEN_MUTED), true) };
    write();
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(SCREEN_MUTED), false) };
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
