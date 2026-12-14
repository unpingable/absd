use absd_kernel::serial_tx::{CAPACITY, Ending, Tx, Uart};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

// ARM has no physical-input/presentation owner yet. Validate the shared
// request, then refuse it explicitly instead of pretending to claim the UART.
pub(crate) fn presentation_request(
    pid: u64,
    parent: u64,
    program: usize,
    handles: &absd_kernel::handle::HandleTable,
    console: u64,
    mode: u64,
    reserved: u64,
) -> Result<(), absd_kernel::console_presentation::RequestError> {
    absd_kernel::console_presentation::request(
        pid, parent, program, handles, console, mode, reserved,
    )?;
    Err(absd_kernel::console_presentation::RequestError::Unsupported)
}

pub(crate) fn presenter_ended(_: u64, _: u64, _: usize) {
    // No request can acquire presentation ownership on this backend.
}

pub fn write(s: &str) {
    for b in s.bytes() {
        byte_out(b);
    }
}
// With translation off, RAM has Device attributes. The log lock's exclusive
// accesses can fault there (including under HVF). Only the boot CPU runs,
// with interrupts masked. Keep sending UART bytes immediately, then replay
// the banner, at most four bank lines and the frame count to the log once.
const EARLY_CAPACITY: usize = 512;
static mut EARLY_LOG: [u8; EARLY_CAPACITY] = [0; EARLY_CAPACITY];
static mut EARLY_LEN: usize = 0;

pub(super) fn record_boot_output() {
    unsafe {
        // The BSP has finished early output and no other CPU is active.
        let log = &*core::ptr::addr_of!(EARLY_LOG);
        for &byte in &log[..EARLY_LEN] {
            absd_kernel::kernel_log::LOG.byte(byte, None);
        }
        EARLY_LEN = 0;
    }
}

pub fn byte_out(b: u8) {
    if unsafe { crate::BOOT_ROOT == 0 } {
        unsafe {
            // A long pre-MMU panic still goes to the UART.
            if EARLY_LEN < EARLY_CAPACITY {
                EARLY_LOG[EARLY_LEN] = b;
                EARLY_LEN += 1;
            }
        }
        tx().push(b, &mut Console);
        return;
    }
    absd_kernel::kernel_log::LOG.byte(b, absd_kernel::kernel_log::timestamp(crate::sched::now()));
    display_byte_out(b);
}

/// A whole record line for the kernel log only (`SPAWN BINDING`): the same
/// `inferred` entry [`write`] makes, never on the UART or the screen. The
/// x86_64 writer of the same name has the reason.
pub fn log_only(s: &str) {
    for byte in s.bytes() {
        absd_kernel::kernel_log::LOG.byte(
            byte,
            absd_kernel::kernel_log::timestamp(crate::sched::now()),
        );
    }
}

// Console transmit, the x86 COM1 policy on the board's UART (PL011 or DW-APB
// 16550, `crate::uart_ready`): ordinary output never waits. It queues in the
// shared bounded FIFO and reaches the UART only while one status read says
// there is room now; the BSP scheduler pumps it again (`pump`). Only an
// ending waits, within the shared `Ending` budgets. Ordinary output is
// serialized as before: boot on the BSP, then the kernel lock.
static mut TX: Tx = Tx::new();
static ENDING: Ending = Ending::new();
/// Bytes `fatal_raw` could not hand to the UART.
static FATAL_DROPPED: AtomicU64 = AtomicU64::new(0);
/// Set by the first panic: a panic raised while reporting one uses only the
/// raw path, so a fault inside the queue cannot recurse through it.
static PANICKING: AtomicBool = AtomicBool::new(false);

struct Console;

impl Uart for Console {
    /// One byte per status read: the kernel does not program the FIFO enable
    /// bits (PL011 LCR_H.FEN, 16550 FCR), so it cannot rely on a FIFO's depth.
    fn room(&mut self) -> usize {
        usize::from(crate::uart_ready())
    }
    fn put(&mut self, byte: u8) {
        crate::uart_write(byte)
    }
}

fn tx() -> &'static mut Tx {
    unsafe { &mut *core::ptr::addr_of_mut!(TX) }
}

/// This CPU may use the pending FIFO: it holds the kernel lock, or the lock
/// is not active yet and this is the boot CPU.
fn owns_tx() -> bool {
    match crate::kernel_lock::owner() {
        Some(cpu) => cpu == crate::cpu::id(),
        None => !crate::kernel_lock::active() && crate::cpu::is_bootstrap_processor(),
    }
}

pub fn display_byte_out(b: u8) {
    if tx().pending() == CAPACITY {
        ENDING.wait(tx(), &mut Console);
    }
    // Never waits outside an ending: a stalled consumer costs one status
    // read here, and a full FIFO refuses (and counts) the byte.
    tx().push(b, &mut Console);
    ENDING.wait(tx(), &mut Console);
    report_loss();
}

/// One console `write`: every byte, as before. The x86 kernel paces its
/// port-written UART and may ask the caller to retry (`None`); this one never
/// does.
pub fn console_write(bytes: &[u8]) -> Option<usize> {
    for &b in bytes {
        display_byte_out(b);
    }
    Some(bytes.len())
}

fn report_loss() {
    tx().report_loss(crate::sched::now(), &absd_kernel::kernel_log::LOG);
}

/// Bytes never handed to the UART: refused by the full FIFO, abandoned by an
/// ending's bounded drain, or missed by [`fatal_raw`]. Not delays, not bytes
/// still queued.
pub fn tx_dropped() -> u64 {
    tx().lost() + FATAL_DROPPED.load(Ordering::Relaxed)
}

/// Non-waiting drain from the BSP scheduler (idle loop, context switch):
/// queued bytes leave at line rate between writes, and a changed loss count
/// is published to the kernel log ring.
pub(crate) fn pump() {
    #[cfg(feature = "arm64-shell")]
    rx::poll();
    tx().pump(&mut Console);
    report_loss();
}

/// An orderly end (PSCI power-off, PSCI reset): serial waits only within the
/// short orderly budget. Does not lower a fatal end.
pub(crate) fn enter_orderly() {
    ENDING.enter_orderly();
}

/// A fatal end (panic): serial waits within the boot-wide fatal budget.
pub(crate) fn enter_fatal() {
    ENDING.enter_fatal();
}

/// Outside an ending: an immediate drain that keeps pending bytes. In an
/// ending: a bounded wait, then every byte still pending is counted lost. A
/// CPU that does not own the FIFO leaves it alone.
pub fn finish_output() {
    if !owns_tx() {
        return;
    }
    ENDING.finish(tx(), &mut Console);
    report_loss();
}

/// The last serial work before PSCI power-off or reset: the bounded drain,
/// the final loss count to the ring (`serial-tx`), then, if any byte was
/// lost, a final `ARM SERIAL TX LOST bytes=` line (the count before that
/// line; the line itself is lost too while the consumer is still stalled),
/// drained the same way.
pub(crate) fn end_output() {
    if !owns_tx() {
        return;
    }
    ENDING.enter_orderly();
    finish_output();
    tx().report_final(crate::sched::now(), &absd_kernel::kernel_log::LOG);
    let lost = tx_dropped();
    if lost != 0 {
        write("ARM SERIAL TX LOST bytes=");
        crate::number(lost);
        write("\n");
        finish_output();
    }
}

/// Waits, without an ending, until the queue has left (the first-light timer
/// mark measures line time). Bounded per byte by the stall limit and in total
/// by its own count of busy reads (`serial_tx::FATAL_POLLS`).
pub(crate) fn drain_line() {
    let mut left = absd_kernel::serial_tx::FATAL_POLLS;
    let mut spend = || {
        left = left.saturating_sub(1);
        left != 0
    };
    let _ = tx().wait(
        &mut Console,
        absd_kernel::serial_tx::WaitLimit {
            spend: &mut spend,
            stall: absd_kernel::serial_tx::STALL_POLLS,
        },
    );
}

/// Panic text: through the queue, in order, when this CPU owns it; otherwise
/// (another CPU holds the kernel lock, or a panic while reporting a panic)
/// straight to the UART, bypassing the queue, so queued bytes may follow it.
/// Enters the fatal ending either way.
pub(crate) fn panic_writer() -> PanicSerial {
    enter_fatal();
    let raw = PANICKING.swap(true, Ordering::AcqRel) || !owns_tx();
    if !raw {
        finish_output();
    }
    PanicSerial { raw }
}

pub(crate) struct PanicSerial {
    raw: bool,
}

impl core::fmt::Write for PanicSerial {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.raw {
            fatal_raw(s.as_bytes());
        } else {
            write(s);
        }
        Ok(())
    }
}

/// Raw fatal output: bypasses the FIFO and charges the fatal budget per busy
/// read; once a stall is seen, one readiness check per byte. The ring keeps
/// the text.
pub(crate) fn fatal_raw(bytes: &[u8]) {
    enter_fatal();
    absd_kernel::kernel_log::LOG.emit(b"fatal", 2, None, bytes, absd_kernel::kernel_log::EMERGENCY);
    for &byte in bytes.iter().take(1024) {
        if !ENDING.raw_byte(&mut Console, byte) {
            FATAL_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}
pub fn decimal(v: u64) {
    crate::number(v)
}
pub fn signed(v: i32) {
    if v < 0 {
        write("-");
    }
    decimal(v.unsigned_abs() as u64)
}
pub fn hex(v: u64) {
    write("0x");
    hex_digits(v, 16);
}
pub fn hex_digits(v: u64, n: u32) {
    for shift in (0..n).rev() {
        byte_out(b"0123456789abcdef"[((v >> (shift * 4)) & 15) as usize]);
    }
}
// Only the single-CPU shell receives input. The scheduler calls pump()
// before scanning blocked readers, including after each idle timer wake.
#[cfg(feature = "arm64-shell")]
mod rx {
    use absd_kernel::console_input::{Input, Source};

    static mut INPUT: Input = Input::new();
    static mut ERRORS: crate::pl011::Errors = crate::pl011::Errors::new();

    pub fn input_errors() -> crate::pl011::Errors {
        crate::kernel_lock::assert_current_owner();
        unsafe { ERRORS }
    }

    fn with_input<T>(f: impl FnOnce(&mut Input) -> T) -> T {
        crate::kernel_lock::assert_current_owner();
        // No UART ISR or second CPU accesses this queue.
        unsafe { f(&mut *core::ptr::addr_of_mut!(INPUT)) }
    }

    pub(super) fn poll() {
        with_input(|input| {
            // Bound work per scheduler pass even with continuous host input.
            for _ in 0..64 {
                let Some(word) = crate::uart_receive() else {
                    break;
                };
                // Same BSP and lock as INPUT. No interrupt handler reads DR.
                let errors = unsafe { &mut *core::ptr::addr_of_mut!(ERRORS) };
                if let Some(byte) = errors.receive(word) {
                    input.push(Source::Serial, byte);
                }
            }
        });
    }

    pub fn input_available() -> usize {
        with_input(|input| input.available())
    }
    pub fn input_dropped() -> u64 {
        with_input(|input| input.total_dropped())
    }
    pub fn take_input(out: &mut [u8]) -> usize {
        with_input(|input| {
            input.report_loss(crate::sched::now(), &absd_kernel::kernel_log::LOG);
            input.take(out)
        })
    }
}
#[cfg(feature = "arm64-shell")]
pub use rx::{input_available, input_dropped, input_errors, take_input};

#[cfg(not(feature = "arm64-shell"))]
pub fn input_available() -> usize {
    0
}
pub fn input_readable() -> bool {
    input_available() != 0
}
#[cfg(not(feature = "arm64-shell"))]
pub fn input_dropped() -> u64 {
    0
}
/// Only serial input can be pending. Keyboard focus changes leave it alone.
pub fn purge_keyboard_input() -> usize {
    0
}
#[cfg(not(feature = "arm64-shell"))]
pub fn take_input(_: &mut [u8]) -> usize {
    0
}
pub fn record_only(f: impl FnOnce()) {
    f();
}
