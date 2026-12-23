//! COM1 transmit policy: a bounded pending FIFO and an immediate readiness
//! check. Ordinary output never waits for the UART. A stalled consumer costs one
//! line-status read per call, not a spin per byte under kernel serialization.
//! Pending bytes are pumped again from the scheduler (see `serial::pump`), so a
//! burst drains at line rate between writes. Serial is a delivery path; the
//! kernel log ring is the record.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

/// One UART, observed without waiting.
pub trait Uart {
    /// One line-status read: how many bytes may be written now without
    /// overrunning the transmitter (0 when it is busy).
    fn room(&mut self) -> usize;
    fn put(&mut self, byte: u8);

    /// The hardware UART always uses its measured room. A renderer may
    /// instead size its draw from the next contiguous bytes.
    fn burst_room(&mut self, _pending: &[u8]) -> usize {
        self.room()
    }

    fn put_slice(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.put(byte);
        }
    }
}

/// Group plain log lines for the framebuffer only. Limit lookahead to one
/// console write. Leave control sequences on the original short path.
pub fn screen_burst(pending: &[u8]) -> usize {
    let mut lines = 0;
    for (i, byte) in pending.iter().take(256).enumerate() {
        match byte {
            b'\n' => lines += 1,
            b'\r' | b' '..=b'~' => {}
            _ => return if lines >= 2 { i.max(16) } else { 16 },
        }
        if lines == 4 {
            return (i + 1).max(16);
        }
    }
    if lines >= 2 {
        pending.len().clamp(16, 256)
    } else {
        16
    }
}

#[test]
fn screen_lookahead_stops_at_controls_and_limits_work() {
    assert_eq!(screen_burst(b"\x1b[H\x1b[J"), 16);
    assert_eq!(screen_burst(&[b'x'; 600]), 16);
    assert_eq!(screen_burst(b"123456789012345\n\n\x1b[H"), 17);
    assert_eq!(screen_burst(b"one\r\ntwo\r\nthree\r\nfour\r\nfive"), 23);
}

/// Pending bytes. Sized from boot volume: a served boot emits about 4.7 KB of
/// kernel output before the first process runs (the stretch with no scheduler
/// pump) and 5.5 KB up to `FSD READY` (test host run3, 2026-11-10). 16 KiB holds
/// that whole prefix about 3x over, so a boot at any baud rate loses nothing
/// even if no byte leaves before userspace starts.
pub const CAPACITY: usize = 16 * 1024;
/// Minimum ticks between two loss records in the kernel log ring.
pub const REPORT_TICKS: u64 = 1000;
/// While any loss has occurred, the unchanged total is published again once
/// this many other records have entered the kernel ring after it. The ring
/// (128 records) and the persisted journal are bounded and evict their oldest
/// records; in the merge42 smoke, SSH traffic evicted all 11 records of a 9.5 s
/// loss episode from both within 20 s, leaving the loss visible only in the
/// exit status. Re-publishing keeps the current total among the newest half of
/// the ring, and so in any journal that retains at least that many records,
/// at a cost of at most one record per this many others, and none while idle.
pub const REMIND_RECORDS: u64 = crate::kernel_log::CAPACITY as u64 / 2;

/// A terminal wait's limits. `spend` charges one busy status read to a budget
/// the caller owns (in the kernel, one atomic shared by every terminal wait of
/// the boot) and returns false once it is spent; `stall` ends one wait after
/// that many consecutive busy reads.
pub struct WaitLimit<'a> {
    pub spend: &'a mut dyn FnMut() -> bool,
    pub stall: usize,
}

pub struct Tx {
    bytes: [u8; CAPACITY],
    head: usize,
    len: usize,
    /// Bytes never handed to the UART: refused by a full FIFO, or still
    /// pending when a terminal drain gave up. Not attempts, not delays.
    lost: u64,
    reported: u64,
    report_tick: Option<u64>,
    /// Ring sequence just after the last published record.
    report_end: u64,
}

impl Default for Tx {
    fn default() -> Self {
        Self::new()
    }
}

impl Tx {
    pub const fn new() -> Self {
        Self {
            bytes: [0; CAPACITY],
            head: 0,
            len: 0,
            lost: 0,
            reported: 0,
            report_tick: None,
            report_end: 0,
        }
    }

    pub fn pending(&self) -> usize {
        self.len
    }

    pub fn lost(&self) -> u64 {
        self.lost
    }

    /// Hands pending bytes to the UART, in order, while it reports room at
    /// this instant. The first busy status ends the call: every status read
    /// either sends at least one byte or is the last read.
    pub fn pump(&mut self, uart: &mut impl Uart) -> usize {
        self.pump_while(uart, || true)
    }

    /// [`pump`](Self::pump) that asks `more` before each line-status read
    /// and stops when it says no. Each byte costs a port write, which a
    /// virtual UART can make slow even when it always reports room: the
    /// caller bounds the time spent here, and the rest stays queued, in
    /// order, for a later pump.
    pub fn pump_while(&mut self, uart: &mut impl Uart, mut more: impl FnMut() -> bool) -> usize {
        let mut sent = 0;
        while self.len != 0 && more() {
            let room = uart
                .burst_room(&self.bytes[self.head..self.head + self.len.min(CAPACITY - self.head)]);
            if room == 0 {
                break;
            }
            let count = room.min(self.len);
            let first = count.min(CAPACITY - self.head);
            uart.put_slice(&self.bytes[self.head..self.head + first]);
            if first < count {
                uart.put_slice(&self.bytes[..count - first]);
            }
            self.head = (self.head + count) % CAPACITY;
            self.len -= count;
            sent += count;
        }
        sent
    }

    /// Queues one byte behind any pending ones without pumping. A full FIFO
    /// refuses the byte and counts it lost; queued bytes are never evicted.
    pub fn enqueue(&mut self, byte: u8) -> bool {
        if self.len == CAPACITY {
            self.lost += 1;
            return false;
        }
        self.bytes[(self.head + self.len) % CAPACITY] = byte;
        self.len += 1;
        true
    }

    /// Queues one byte behind any pending ones and pumps. A full FIFO refuses
    /// the new byte and counts it lost; queued bytes are never evicted.
    pub fn push(&mut self, byte: u8, uart: &mut impl Uart) -> bool {
        self.pump(uart);
        if self.len == CAPACITY {
            self.lost += 1;
            return false;
        }
        self.bytes[(self.head + self.len) % CAPACITY] = byte;
        self.len += 1;
        self.pump(uart);
        true
    }

    /// Terminal paths only: waits for the pending bytes. Every busy read is
    /// charged through `limit.spend`; a refused charge, or a run of
    /// `limit.stall` consecutive busy reads (no progress), ends the wait.
    /// Returns true when no byte remains, false when a limit ran out.
    pub fn wait(&mut self, uart: &mut impl Uart, limit: WaitLimit<'_>) -> bool {
        let mut idle = 0;
        while self.len != 0 {
            if idle == limit.stall {
                return false;
            }
            let room = uart.room();
            if room == 0 {
                if !(limit.spend)() {
                    return false;
                }
                idle += 1;
                core::hint::spin_loop();
                continue;
            }
            idle = 0;
            for _ in 0..room.min(self.len) {
                self.send_one(uart);
            }
        }
        true
    }

    /// Counts every still-pending byte as lost and empties the FIFO. Returns
    /// the number abandoned.
    pub fn abandon(&mut self) -> usize {
        let count = self.len;
        self.lost += count as u64;
        self.len = 0;
        self.head = 0;
        count
    }

    fn send_one(&mut self, uart: &mut impl Uart) {
        uart.put(self.bytes[self.head]);
        self.head = (self.head + 1) % CAPACITY;
        self.len -= 1;
    }

    /// Publishes the loss count to the kernel log ring: a changed count at most
    /// once per [`REPORT_TICKS`], and an unchanged nonzero count again once
    /// [`REMIND_RECORDS`] other records followed it. A failed publication is
    /// retried on a later call.
    /// The record never contains the lost bytes and never reaches serial.
    pub fn report_loss(&mut self, now: u64, log: &crate::kernel_log::Log) -> bool {
        let since = self
            .report_tick
            .map_or(u64::MAX, |last| now.saturating_sub(last));
        let due = if self.lost != self.reported {
            since >= REPORT_TICKS
        } else {
            self.lost != 0
                && log
                    .end()
                    .is_some_and(|end| end.saturating_sub(self.report_end) >= REMIND_RECORDS)
        };
        if !due {
            return false;
        }
        self.report_tick = Some(now);
        let mut message = [0u8; 64];
        let mut len = 0;
        for &b in b"serial transmit loss bytes=" {
            message[len] = b;
            len += 1;
        }
        len += decimal(self.lost, &mut message[len..]);
        if log.emit(b"serial-tx", 4, Some(now), &message[..len], 0) {
            self.reported = self.lost;
            if let Some(end) = log.end() {
                self.report_end = end;
            }
            true
        } else {
            false
        }
    }

    /// An ending's last publication: a changed count is published now,
    /// without waiting out [`REPORT_TICKS`], since nothing later would publish
    /// it (a boot shorter than the interval otherwise ends with only its first
    /// loss record, which ring churn may already have evicted).
    pub fn report_final(&mut self, now: u64, log: &crate::kernel_log::Log) -> bool {
        if self.lost == self.reported {
            return false;
        }
        self.report_tick = None;
        self.report_loss(now, log)
    }
}

/// A terminal wait ends after this many consecutive busy status reads: the
/// consumer is stalled. Polls, not wall time.
pub const STALL_POLLS: usize = 100_000;
/// A finite cumulative polling budget for every fatal-path wait of one boot
/// (panic, kernel fault, raw fatal output), calibrated to about 10 s on the
/// tested x86 hardware (a port read of about 1 us); not a wall-clock maximum.
/// Pure read counting with no timer, tick or interrupt, so it terminates with
/// the scheduler and interrupts gone. Shared by every CPU and every fatal
/// path, never refilled: concurrent fatal paths split it.
pub const FATAL_POLLS: usize = 10_000_000;
/// Busy status reads an orderly end (exit, power-off, reset) may spend
/// together, charged separately from the fatal budget (tens of milliseconds
/// on x86; enough for a 16-byte FIFO and shift register at 38400 baud), so an
/// orderly shutdown with a stalled consumer does not inherit the fatal delay.
pub const ORDERLY_POLLS: usize = 20_000;
const RUNNING: u8 = 0;
const ORDERLY: u8 = 1;
const FATAL: u8 = 2;

/// How the boot is ending, and what serial may still wait for. RUNNING: no
/// serial wait at all. ORDERLY (exit, power-off, reset): waits charge the
/// orderly budget. FATAL (panic, kernel fault): waits charge the fatal budget.
/// The state only rises. Arch-neutral: each kernel keeps one in a static and
/// supplies its UART through [`Uart`].
pub struct Ending {
    state: AtomicU8,
    fatal: AtomicUsize,
    orderly: AtomicUsize,
    /// Set when a terminal wait saw a stall or its budget ran out. Later
    /// terminal output only checks readiness once.
    stalled: AtomicBool,
}

impl Default for Ending {
    fn default() -> Self {
        Self::new()
    }
}

impl Ending {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(RUNNING),
            fatal: AtomicUsize::new(FATAL_POLLS),
            orderly: AtomicUsize::new(ORDERLY_POLLS),
            stalled: AtomicBool::new(false),
        }
    }

    /// An orderly end: serial may wait within the short orderly budget. Does
    /// not lower a fatal end.
    pub fn enter_orderly(&self) {
        self.state.fetch_max(ORDERLY, Ordering::AcqRel);
    }

    /// A fatal end: serial may wait within the boot-wide fatal budget.
    /// Idempotent.
    pub fn enter_fatal(&self) {
        self.state.store(FATAL, Ordering::Release);
    }

    pub fn running(&self) -> bool {
        self.state.load(Ordering::Acquire) == RUNNING
    }

    pub fn fatal(&self) -> bool {
        self.state.load(Ordering::Acquire) == FATAL
    }

    pub fn stalled(&self) -> bool {
        self.stalled.load(Ordering::Acquire)
    }

    pub fn mark_stalled(&self) {
        self.stalled.store(true, Ordering::Release);
    }

    /// Charges one busy read to the budget of the current ending, with one
    /// atomic read-modify-write (a decrement that stops at zero, so it never
    /// wraps); false when running (no waits) or when that budget is spent.
    pub fn take_poll(&self) -> bool {
        let budget = match self.state.load(Ordering::Acquire) {
            FATAL => &self.fatal,
            ORDERLY => &self.orderly,
            _ => return false,
        };
        budget
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }

    /// In a terminal path, waits for pending bytes within the current
    /// ending's budget and the stall limit. Ordinary paths never wait.
    pub fn wait(&self, tx: &mut Tx, uart: &mut impl Uart) {
        if self.running() || self.stalled() {
            return;
        }
        let mut spend = || self.take_poll();
        let done = tx.wait(
            uart,
            WaitLimit {
                spend: &mut spend,
                stall: STALL_POLLS,
            },
        );
        if !done {
            self.mark_stalled();
        }
    }

    /// Outside a terminal path: an immediate drain; pending bytes stay
    /// queued, in order, and are not loss. In a terminal path: a bounded
    /// wait, then every byte still pending is counted lost.
    pub fn finish(&self, tx: &mut Tx, uart: &mut impl Uart) {
        if !self.running() {
            self.wait(tx, uart);
            tx.pump(uart);
            tx.abandon();
        } else {
            tx.pump(uart);
        }
    }

    /// Waits until `settled` (the transmitter has shifted out its last byte)
    /// before power-off or reset, charging the current ending's budget: no
    /// wait while running.
    pub fn settle(&self, mut settled: impl FnMut() -> bool) {
        loop {
            if settled() || self.stalled() || !self.take_poll() {
                return;
            }
            core::hint::spin_loop();
        }
    }

    /// One byte that bypasses the pending FIFO (raw fatal output): written
    /// once the UART has room, else false after a stall of [`STALL_POLLS`],
    /// an empty budget, or at once if a stall was already seen. Every busy
    /// read is charged.
    pub fn raw_byte(&self, uart: &mut impl Uart, byte: u8) -> bool {
        let mut idle = 0;
        loop {
            if uart.room() != 0 {
                uart.put(byte);
                return true;
            }
            if self.stalled() || idle == STALL_POLLS || !self.take_poll() {
                self.mark_stalled();
                return false;
            }
            idle += 1;
            core::hint::spin_loop();
        }
    }
}

/// What an ending does about serial loss before it powers off.
#[derive(Debug, PartialEq, Eq)]
pub struct ExitPlan {
    /// Report this code on the QEMU debug-exit port first. A QEMU
    /// qualification run with the device ends there, so its exit status still
    /// shows the loss; without the device the write has no effect.
    pub report_first: Option<u32>,
    /// Attempt the armed ACPI S5 power-off.
    pub power_off: bool,
}

/// The stop authority can downgrade a proposed clean ending. Never mask
/// an earlier nonzero status, including a possibly incomplete write.
pub fn stopped_exit_code(code: u32, stopped: bool) -> u32 {
    if code == 0 && !stopped { 3 } else { code }
}

/// An orderly ending (`code` 0) powers off whether or not serial lost bytes:
/// serial is a delivery path, and a shutdown must not depend on it. Loss is
/// reported first through the debug-exit status (code 1), then the power-off
/// proceeds. Any other code is a failure and never powers off.
pub fn exit_plan(code: u32, serial_lost: bool) -> ExitPlan {
    ExitPlan {
        report_first: (code == 0 && serial_lost).then_some(1),
        power_off: code == 0,
    }
}

/// Writes `value` in decimal; a u64 needs at most 20 digits.
fn decimal(mut value: u64, out: &mut [u8]) -> usize {
    let mut digits = [0u8; 20];
    let mut count = 0;
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        count += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    for (index, digit) in digits[..count].iter().rev().enumerate() {
        out[index] = *digit;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;
    use std::vec::Vec;

    /// A UART whose consumer may stall. Every status read is counted.
    struct Port {
        stalled: bool,
        room: usize,
        reads: usize,
        wire: Vec<u8>,
    }

    impl Port {
        fn new() -> Self {
            Self {
                stalled: false,
                room: 1,
                reads: 0,
                wire: Vec::new(),
            }
        }
    }

    impl Uart for Port {
        fn room(&mut self) -> usize {
            self.reads += 1;
            if self.stalled { 0 } else { self.room }
        }
        fn put(&mut self, byte: u8) {
            assert!(!self.stalled, "byte written while the UART was not ready");
            self.wire.push(byte);
        }
    }

    /// A 16550A-like transmitter: a 16-byte FIFO that a line empties by `rate`
    /// bytes per status read (time passing). Room is offered only when empty,
    /// as THRE reports. Writing into a full FIFO is an overrun.
    struct Line {
        fifo: usize,
        rate: usize,
        wire: Vec<u8>,
    }

    impl Uart for Line {
        fn room(&mut self) -> usize {
            self.fifo = self.fifo.saturating_sub(self.rate);
            if self.fifo == 0 { 16 } else { 0 }
        }
        fn put(&mut self, byte: u8) {
            assert!(self.fifo < 16, "transmitter overrun");
            self.fifo += 1;
            self.wire.push(byte);
        }
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
    }

    fn tx() -> Box<Tx> {
        Box::new(Tx::new())
    }

    /// A shared budget, as the kernel's boot-wide atomic: each charge takes one.
    fn charge(budget: &core::cell::Cell<usize>) -> bool {
        let left = budget.get();
        left != 0 && {
            budget.set(left - 1);
            true
        }
    }

    #[test]
    fn healthy_uart_receives_every_byte_in_order() {
        let mut tx = tx();
        let mut port = Port::new();
        let bytes = payload(10_000);
        for &b in &bytes {
            assert!(tx.push(b, &mut port));
        }
        assert_eq!(port.wire, bytes);
        assert_eq!(tx.lost(), 0);
        assert_eq!(tx.pending(), 0);
    }

    #[test]
    fn stalled_uart_costs_a_bounded_number_of_reads_per_byte() {
        let mut tx = tx();
        let mut port = Port::new();
        port.stalled = true;
        let bytes = payload(CAPACITY + 5_000);
        for &b in &bytes {
            let before = port.reads;
            tx.push(b, &mut port);
            // At most a pre-push read and a post-push read: never a spin.
            assert!(port.reads - before <= 2, "{} reads", port.reads - before);
        }
        assert!(port.reads <= 2 * bytes.len());
        assert_eq!(tx.pending(), CAPACITY);
        assert_eq!(tx.lost(), 5_000);
        assert!(port.wire.is_empty());
    }

    #[test]
    fn a_boot_burst_drains_at_line_rate_through_periodic_pumps_without_loss() {
        // 5.5 KB written back to back (no time passes between pushes), then
        // the scheduler pumps once per tick; each tick the line moves 4 bytes.
        let mut tx = tx();
        let mut line = Line {
            fifo: 0,
            rate: 0,
            wire: Vec::new(),
        };
        let bytes = payload(5_551);
        for &b in &bytes {
            assert!(tx.push(b, &mut line));
        }
        assert!(tx.pending() > 5_000, "a busy line leaves the burst queued");
        line.rate = 4;
        let mut ticks = 0;
        while tx.pending() != 0 {
            tx.pump(&mut line);
            ticks += 1;
            assert!(ticks < 10_000);
        }
        assert_eq!(line.wire, bytes);
        assert_eq!(tx.lost(), 0);
    }

    #[test]
    fn room_is_used_whole_and_never_exceeded() {
        let mut tx = tx();
        let mut port = Port::new();
        port.stalled = true;
        for &b in &payload(40) {
            tx.push(b, &mut port);
        }
        port.stalled = false;
        port.room = 16;
        let before = port.reads;
        assert_eq!(tx.pump(&mut port), 40);
        assert_eq!(port.reads - before, 3, "16 + 16 + 8 bytes per read");
    }

    #[test]
    fn loss_counts_bytes_not_transmitted_and_recovery_keeps_order() {
        let mut tx = tx();
        let mut port = Port::new();
        let first = payload(100);
        for &b in &first {
            tx.push(b, &mut port);
        }
        port.stalled = true;
        let stalled = payload(CAPACITY + 37);
        for &b in &stalled {
            tx.push(b, &mut port);
        }
        port.stalled = false;
        let after = b"after";
        for &b in after {
            tx.push(b, &mut port);
        }
        // Loss equals exactly the bytes absent from the wire.
        let sent = first.len() + stalled.len() + after.len();
        assert_eq!(tx.lost(), (sent - port.wire.len()) as u64);
        assert_eq!(tx.lost(), 37);
        let mut expected = first.clone();
        expected.extend_from_slice(&stalled[..CAPACITY]);
        expected.extend_from_slice(after);
        assert_eq!(port.wire, expected);
    }

    #[test]
    fn terminal_wait_stops_after_a_stall_and_abandon_counts_pending() {
        let mut tx = tx();
        let mut port = Port::new();
        port.stalled = true;
        for &b in &payload(300) {
            tx.push(b, &mut port);
        }
        let budget = core::cell::Cell::new(1_000_000);
        let before = port.reads;
        assert!(!tx.wait(
            &mut port,
            WaitLimit {
                spend: &mut || charge(&budget),
                stall: 1000
            }
        ));
        assert_eq!(port.reads - before, 1000);
        assert_eq!(budget.get(), 999_000);
        assert_eq!(tx.abandon(), 300);
        assert_eq!(tx.lost(), 300);
        assert_eq!(tx.pending(), 0);
        port.stalled = false;
        tx.push(b'x', &mut port);
        assert_eq!(port.wire, b"x");
    }

    #[test]
    fn terminal_budget_is_shared_by_every_wait_of_the_boot() {
        // A slow but working line never trips the stall limit; the shared
        // budget still bounds the total busy reads across waits.
        let mut tx = tx();
        let mut line = Line {
            fifo: 0,
            rate: 0,
            wire: Vec::new(),
        };
        for &b in &payload(4_000) {
            tx.push(b, &mut line);
        }
        line.rate = 1;
        let budget = core::cell::Cell::new(500);
        assert!(!tx.wait(
            &mut line,
            WaitLimit {
                spend: &mut || charge(&budget),
                stall: 100
            }
        ));
        assert_eq!(budget.get(), 0);
        let left = tx.pending();
        assert!(left > 0 && line.wire.len() > 500);
        // A later terminal wait finds the budget spent: it ends at its first
        // busy read, so at most one burst more leaves.
        assert!(!tx.wait(
            &mut line,
            WaitLimit {
                spend: &mut || charge(&budget),
                stall: 100
            }
        ));
        assert!(left - tx.pending() <= 16);
    }

    #[test]
    fn terminal_wait_delivers_pending_bytes_from_a_slow_line() {
        let mut tx = tx();
        let mut line = Line {
            fifo: 0,
            rate: 0,
            wire: Vec::new(),
        };
        let bytes = payload(3_000);
        for &b in &bytes {
            tx.push(b, &mut line);
        }
        line.rate = 1;
        let budget = core::cell::Cell::new(1_000_000);
        assert!(tx.wait(
            &mut line,
            WaitLimit {
                spend: &mut || charge(&budget),
                stall: 100
            }
        ));
        assert_eq!(line.wire, bytes);
        assert_eq!(tx.lost(), 0);
    }

    #[test]
    fn loss_reaches_the_ring_coalesced_without_the_lost_bytes() {
        let log = crate::kernel_log::Log::new();
        let mut tx = tx();
        let mut port = Port::new();
        assert!(!tx.report_loss(0, &log));
        port.stalled = true;
        for _ in 0..CAPACITY + 3 {
            tx.push(b'Q', &mut port);
        }
        assert!(tx.report_loss(10, &log));
        let first = log.read(0).unwrap();
        let record = first.record.unwrap();
        assert_eq!(record.source(), b"serial-tx");
        assert_eq!(record.text(), b"serial transmit loss bytes=3");
        assert!(!record.text().contains(&b'Q'));
        tx.push(b'Q', &mut port);
        assert!(!tx.report_loss(500, &log)); // Coalesced.
        assert!(tx.report_loss(1010, &log));
        let second = log.read(first.next).unwrap().record.unwrap();
        assert_eq!(second.text(), b"serial transmit loss bytes=4");
        assert!(!tx.report_loss(5000, &log)); // Unchanged count, no record.
    }

    #[test]
    fn a_loss_record_survives_later_ring_churn() {
        // merge42 smoke shape: a 9.5 s loss episode, then 30 s of unrelated
        // records and the scheduler pump every tick. Whoever reads the bounded ring at the end must still find the
        // final total.
        let log = crate::kernel_log::Log::new();
        let mut tx = tx();
        let mut port = Port::new();
        port.stalled = true;
        for tick in 0..40_000u64 {
            if tick < 9_500 {
                for _ in 0..48 {
                    tx.push(b'f', &mut port);
                }
            }
            // About 66 records per second, as ~200 SSH execs in 30 s produced.
            if tick % 15 == 0 {
                log.emit(b"service.sshd", 6, Some(tick), b"sshd: conn: exec", 0);
            }
            tx.report_loss(tick, &log);
        }
        let lost = tx.lost();
        assert!(lost > 0);
        let expected = std::format!("serial transmit loss bytes={lost}");
        let mut cursor = 0;
        let mut found = false;
        loop {
            let read = log.read(cursor).unwrap();
            let Some(record) = read.record else { break };
            found |= record.source() == b"serial-tx" && record.text() == expected.as_bytes();
            cursor = read.next;
        }
        assert!(found, "the final loss total was evicted from the ring");
    }

    #[test]
    fn reminders_cost_at_most_one_record_per_half_ring() {
        let log = crate::kernel_log::Log::new();
        let mut tx = tx();
        let mut port = Port::new();
        port.stalled = true;
        for _ in 0..CAPACITY + 1 {
            tx.push(b'r', &mut port);
        }
        let mut reports = 0;
        for tick in 0..10_000u64 {
            if tx.report_loss(tick, &log) {
                reports += 1;
            }
        }
        assert_eq!(reports, 1, "an idle ring needs no reminder");
        for tick in 10_000..20_000u64 {
            log.emit(b"other", 6, Some(tick), b"x", 0);
            if tx.report_loss(tick, &log) {
                reports += 1;
            }
        }
        assert!(
            reports <= 1 + 10_000 / REMIND_RECORDS as usize + 1,
            "{reports}"
        );
    }

    #[test]
    fn no_reminder_without_loss() {
        let log = crate::kernel_log::Log::new();
        let mut tx = tx();
        for tick in (0..100_000).step_by(1000) {
            assert!(!tx.report_loss(tick, &log));
        }
        assert!(log.read(0).unwrap().record.is_none());
    }

    #[test]
    fn busy_ring_retains_the_loss_report_for_a_later_call() {
        let log = crate::kernel_log::Log::new();
        let mut tx = tx();
        let mut port = Port::new();
        port.stalled = true;
        for _ in 0..CAPACITY + 1 {
            tx.push(b'z', &mut port);
        }
        log.test_while_locked(|| assert!(!tx.report_loss(0, &log)));
        assert!(tx.report_loss(1000, &log));
        assert_eq!(
            log.read(0).unwrap().record.unwrap().text(),
            b"serial transmit loss bytes=1"
        );
    }

    #[test]
    fn serial_loss_never_blocks_an_orderly_power_off() {
        // merge43: a clean shutdown after a stalled-consumer loss skipped S5
        // and halted, so a machine without QEMU's debug-exit never powered off.
        assert_eq!(
            exit_plan(0, true),
            ExitPlan {
                report_first: Some(1),
                power_off: true
            }
        );
        assert_eq!(
            exit_plan(0, false),
            ExitPlan {
                report_first: None,
                power_off: true
            }
        );
        for code in [1, 2, 7] {
            for lost in [false, true] {
                assert_eq!(
                    exit_plan(code, lost),
                    ExitPlan {
                        report_first: None,
                        power_off: false
                    }
                );
            }
        }
    }

    fn stalled_queue(bytes: usize) -> (Box<Tx>, Port) {
        let mut tx = tx();
        let mut port = Port::new();
        port.stalled = true;
        for &b in &payload(bytes) {
            tx.push(b, &mut port);
        }
        port.reads = 0;
        (tx, port)
    }

    #[test]
    fn a_running_ending_never_waits() {
        let ending = Ending::new();
        let (mut tx, mut port) = stalled_queue(10);
        ending.finish(&mut tx, &mut port);
        ending.settle(|| false);
        assert_eq!(port.reads, 1, "one immediate pump, no wait");
        assert_eq!(tx.pending(), 10, "an ordinary flush keeps pending bytes");
        assert_eq!(tx.lost(), 0);
    }

    #[test]
    fn an_orderly_end_spends_only_the_orderly_budget() {
        let ending = Ending::new();
        let (mut tx, mut port) = stalled_queue(10);
        ending.enter_orderly();
        ending.finish(&mut tx, &mut port);
        let mut settles = 0;
        ending.settle(|| {
            settles += 1;
            false
        });
        assert!(port.reads <= ORDERLY_POLLS + 2, "{} reads", port.reads);
        assert!(port.reads >= ORDERLY_POLLS, "the drain was attempted");
        assert!(settles <= 2, "a stalled end does not settle again");
        assert_eq!(tx.lost(), 10, "undelivered bytes are counted");
        assert!(ending.stalled());
    }

    #[test]
    fn a_fatal_end_is_never_lowered_and_one_stall_ends_its_waits() {
        let ending = Ending::new();
        let (mut tx, mut port) = stalled_queue(10);
        ending.enter_fatal();
        ending.enter_orderly();
        ending.finish(&mut tx, &mut port);
        assert_eq!(
            port.reads,
            STALL_POLLS + 1,
            "fatal stall limit, then one pump"
        );
        for &b in b"late" {
            tx.push(b, &mut port);
        }
        port.reads = 0;
        ending.finish(&mut tx, &mut port);
        assert_eq!(port.reads, 1, "a seen stall is not waited for again");
        assert_eq!(tx.lost(), 14);
    }

    #[test]
    fn raw_fatal_bytes_share_the_budget_and_stop_waiting_after_a_stall() {
        let ending = Ending::new();
        let mut port = Port::new();
        port.stalled = true;
        ending.enter_fatal();
        assert!(!ending.raw_byte(&mut port, b'x'));
        assert_eq!(port.reads, STALL_POLLS + 1);
        assert!(!ending.raw_byte(&mut port, b'y'));
        assert_eq!(
            port.reads,
            STALL_POLLS + 2,
            "one readiness check once stalled"
        );
        port.stalled = false;
        assert!(ending.raw_byte(&mut port, b'z'));
        assert_eq!(port.wire, b"z");
    }

    #[test]
    fn the_orderly_budget_is_separate_from_the_fatal_one() {
        let ending = Ending::new();
        ending.enter_orderly();
        let mut taken = 0;
        while ending.take_poll() {
            taken += 1;
        }
        assert_eq!(taken, ORDERLY_POLLS);
        ending.enter_fatal();
        assert!(
            ending.take_poll(),
            "the fatal budget is untouched by an orderly end"
        );
    }

    #[test]
    fn an_ending_publishes_the_final_count_inside_the_coalescing_interval() {
        let log = crate::kernel_log::Log::new();
        let mut tx = tx();
        let mut port = Port::new();
        port.stalled = true;
        for _ in 0..CAPACITY + 1 {
            tx.push(b'e', &mut port);
        }
        assert!(tx.report_loss(10, &log));
        for _ in 0..9 {
            tx.push(b'e', &mut port);
        }
        assert!(!tx.report_loss(20, &log), "coalesced");
        assert!(tx.report_final(20, &log));
        let first = log.read(0).unwrap();
        let last = log.read(first.next).unwrap().record.unwrap();
        assert_eq!(last.text(), b"serial transmit loss bytes=10");
        assert!(
            !tx.report_final(21, &log),
            "an unchanged count is not repeated"
        );
    }

    #[test]
    fn pump_while_stops_when_asked_and_keeps_order() {
        let mut tx = tx();
        let mut port = Port::new();
        port.room = 16;
        let bytes = payload(500);
        for &b in &bytes {
            assert!(tx.enqueue(b));
        }
        let mut asks = 0;
        // Three line-status observations, then no.
        let sent = tx.pump_while(&mut port, || {
            asks += 1;
            asks <= 3
        });
        assert_eq!((sent, port.reads, asks), (48, 3, 4));
        assert_eq!(port.wire, bytes[..48]);
        port.stalled = true;
        assert_eq!(
            tx.pump_while(&mut port, || true),
            0,
            "a busy UART ends the call"
        );
        port.stalled = false;
        assert_eq!(tx.pump_while(&mut port, || true), 452);
        assert_eq!(port.wire, bytes);
    }

    #[test]
    fn enqueue_refuses_and_counts_once_full() {
        let mut tx = tx();
        for _ in 0..CAPACITY {
            assert!(tx.enqueue(b'a'));
        }
        assert!(!tx.enqueue(b'b'));
        assert_eq!((tx.pending(), tx.lost()), (CAPACITY, 1));
    }

    #[test]
    fn decimal_renders_the_full_range() {
        let mut out = [0u8; 20];
        let len = decimal(0, &mut out);
        assert_eq!(&out[..len], b"0");
        let len = decimal(u64::MAX, &mut out);
        assert_eq!(&out[..len], b"18446744073709551615");
    }
}
