//! Console pacing (B3): the TSC balance that meters console rendering (COM1
//! port writes and framebuffer drawing) while the local console UI owns the
//! presentation, and the console-write admission decision. Pure arithmetic,
//! shared by the x86 kernel's `serial.rs` and host tests.

/// Console rendering may use at most `SHARE.0 / SHARE.1` of the elapsed TSC
/// time. Measured on the census flood (B3 lane, raw/job38): with no limit
/// (bursts only) session starts time out again; at 1/2 they pass but the
/// console drains slowly enough (2.2 to 3.4 KiB/s) for init's 4 KiB output
/// pass to exceed its 2 s liveness judgment; at 3/4 both hold.
pub const SHARE: (u64, u64) = (3, 4);
/// Ticks over which the TSC rate is measured before pacing can start.
pub const CALIBRATE_TICKS: u64 = 256;
/// Console writes queue only while this many bytes are pending at most, in
/// either queue (COM1, screen). More adds nothing to throughput, which the
/// balance sets, but delays what follows an interrupt (Ctrl-C), and the rest
/// of the 16 KiB COM1 queue stays free for kernel lines.
pub const CONSOLE_QUEUE: usize = 2048;
/// COM1 counts as stalled once it has taken nothing for this many ticks with
/// bytes pending; console writes then stop waiting for its queue room.
pub const STALL_TICKS: u64 = 100;
/// Bound one write's total backpressure, including a continuously
/// draining queue whose small progress can keep its stall timer live.
const WRITE_RETRY_TICKS: u64 = 1_000;

pub fn write_deadline(now: u64, timeout: u64, pending: Option<u64>) -> u64 {
    pending.unwrap_or_else(|| {
        let ticks = if timeout == 0 {
            WRITE_RETRY_TICKS
        } else {
            timeout.saturating_add(1).min(WRITE_RETRY_TICKS)
        };
        now.saturating_add(ticks)
    })
}

/// The pacing balance in TSC cycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Balance {
    origin: Option<(u64, u64)>,
    cycles_per_tick: u64,
    balance: i64,
    last: u64,
}

impl Balance {
    pub const fn new() -> Self {
        Self {
            origin: None,
            cycles_per_tick: 0,
            balance: 0,
            last: 0,
        }
    }

    /// Measures the TSC cycles per tick once, over the first
    /// [`CALIBRATE_TICKS`] ticks after the first observation.
    pub fn observe(&mut self, tick: u64, now: u64) {
        if self.cycles_per_tick != 0 {
            return;
        }
        match self.origin {
            None => self.origin = Some((tick, now)),
            Some((t0, c0)) if tick >= t0 + CALIBRATE_TICKS => {
                self.cycles_per_tick = (now.saturating_sub(c0) / (tick - t0)).max(1);
                self.last = now;
            }
            Some(_) => {}
        }
    }

    pub fn calibrated(&self) -> bool {
        self.cycles_per_tick != 0
    }

    /// Credits `SHARE` of the cycles elapsed since the last refill. A debt is
    /// repaid at that full rate; only savings are capped, at `SHARE` of a
    /// tick. Returns the balance.
    pub fn refill(&mut self, now: u64) -> i64 {
        let cap = share(self.cycles_per_tick);
        let earned = share(now.saturating_sub(self.last));
        self.balance = self.balance.saturating_add(earned).min(cap);
        self.last = now;
        self.balance
    }

    /// Charges cycles rendering took; an overrun leaves a debt.
    pub fn charge(&mut self, cycles: u64) {
        self.balance = self
            .balance
            .saturating_sub(cycles.min(i64::MAX as u64) as i64);
    }

    pub fn available(&self) -> i64 {
        self.balance
    }
}

/// `SHARE` of `cycles`, without overflow.
fn share(cycles: u64) -> i64 {
    let scaled = u128::from(cycles) * u128::from(SHARE.0) / u128::from(SHARE.1);
    scaled.min(i64::MAX as u128) as i64
}

impl Default for Balance {
    fn default() -> Self {
        Self::new()
    }
}

/// What a paced console write of `len` bytes does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Queue it whole.
    Take,
    /// Queue it whole although COM1's queue is over the limit: COM1 is
    /// stalled, so bytes it cannot hold are refused and counted, as before.
    TakeStalled,
    /// Queue nothing; the writer waits a tick and issues the same write.
    Retry,
}

/// The admission decision. The screen queue always drains (within the
/// balance), so it never takes the stalled path.
pub fn admit(com1_pending: usize, screen_pending: usize, len: usize, com1_stalled: bool) -> Admit {
    if screen_pending + len > CONSOLE_QUEUE {
        Admit::Retry
    } else if com1_pending + len <= CONSOLE_QUEUE {
        Admit::Take
    } else if com1_stalled {
        Admit::TakeStalled
    } else {
        Admit::Retry
    }
}

/// The COM1 no-progress clock behind the stall rule. An interval starts at
/// the first pump that tries COM1 and finds it busy, and lasts while every
/// later pump does the same. Any byte COM1 takes, a pump that does not try
/// COM1 (pacing deferred it, or nothing was pending), and entry to pacing
/// end it. Only an interval longer than [`STALL_TICKS`] makes COM1 stalled,
/// so a backlog never inherits an old timestamp, whether it was queued
/// unpaced before pacing began or after an idle spell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StallClock {
    busy_since: Option<u64>,
}

impl StallClock {
    pub const fn new() -> Self {
        Self { busy_since: None }
    }

    /// Output became paced: whatever came before is not a busy interval.
    pub fn enter(&mut self) {
        self.busy_since = None;
    }

    /// A pump finished: what it did to COM1.
    pub fn rendered(&mut self, rendered: Rendered, now: u64) {
        if rendered.com1_sent > 0 || !rendered.com1_tried {
            self.busy_since = None;
        } else if self.busy_since.is_none() {
            self.busy_since = Some(now);
        }
    }

    /// Whether COM1 counts as stalled: bytes pending, and pumps have found
    /// it busy, with no byte taken, for more than [`STALL_TICKS`].
    pub fn stalled(&self, pending: usize, now: u64) -> bool {
        pending != 0
            && self
                .busy_since
                .is_some_and(|since| now.saturating_sub(since) > STALL_TICKS)
    }
}

/// What one paced pump did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rendered {
    /// Bytes COM1 took.
    pub com1_sent: usize,
    /// Bytes drawn on the screen.
    pub drawn: usize,
    /// Whether the pump observed COM1's line status at least once.
    pub com1_tried: bool,
}

/// One burst: what one room observation allows (at most 16 bytes for COM1).
fn burst(queue: &mut crate::serial_tx::Tx, uart: &mut impl crate::serial_tx::Uart) -> usize {
    let mut once = true;
    queue.pump_while(uart, || core::mem::take(&mut once))
}

/// One paced pump: renders the COM1 and screen queues a burst each, in turn,
/// while the balance lasts, and charges the balance with all the time it
/// took, read from `clock` (TSC cycles). Nothing renders outside the
/// balance. The last burst may overrun; the overrun is a debt.
pub fn render(
    balance: &mut Balance,
    mut clock: impl FnMut() -> u64,
    com1: &mut crate::serial_tx::Tx,
    com1_uart: &mut impl crate::serial_tx::Uart,
    screen: &mut crate::serial_tx::Tx,
    screen_uart: &mut impl crate::serial_tx::Uart,
) -> Rendered {
    let start = clock();
    let available = balance.refill(start);
    let mut done = Rendered::default();
    while (com1.pending() != 0 || screen.pending() != 0)
        && available > clock().wrapping_sub(start).min(i64::MAX as u64) as i64
    {
        let mut sent = 0;
        if com1.pending() != 0 {
            done.com1_tried = true;
            sent = burst(com1, com1_uart);
            done.com1_sent += sent;
        }
        let drawn = burst(screen, screen_uart);
        done.drawn += drawn;
        if sent == 0 && drawn == 0 {
            break;
        }
    }
    balance.charge(clock().wrapping_sub(start));
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calibrated(cycles_per_tick: u64) -> Balance {
        let mut b = Balance::new();
        b.observe(10, 1_000);
        assert!(!b.calibrated());
        b.observe(10 + CALIBRATE_TICKS - 1, 2_000);
        assert!(!b.calibrated(), "calibration waits for the whole window");
        b.observe(
            10 + CALIBRATE_TICKS,
            1_000 + CALIBRATE_TICKS * cycles_per_tick,
        );
        assert!(b.calibrated());
        b
    }

    #[test]
    fn calibration_measures_cycles_per_tick_once() {
        let mut b = calibrated(3_000);
        assert_eq!(b.cycles_per_tick, 3_000);
        b.observe(10_000, u64::MAX / 2);
        assert_eq!(b.cycles_per_tick, 3_000, "measured once");
    }

    #[test]
    fn refill_earns_the_share_of_elapsed_time_and_caps_savings() {
        let mut b = calibrated(1_000);
        let t = b.last;
        assert_eq!(b.refill(t + 400), 300);
        assert_eq!(
            b.refill(t + 100_000),
            750,
            "savings cap: the share of a tick"
        );
    }

    #[test]
    fn a_debt_is_repaid_at_the_full_rate_before_rendering_resumes() {
        let mut b = calibrated(1_000);
        let t = b.last;
        b.refill(t + 1_000);
        // Rendering far beyond the allowance.
        b.charge(30_750);
        assert_eq!(b.available(), 750 - 30_750);
        // Not capped while in debt: 4/3 x 30_000 cycles repay it.
        assert_eq!(b.refill(t + 1_000 + 40_000), 0);
        assert!(b.refill(t + 1_000 + 40_002) > 0);
    }

    #[test]
    fn the_long_run_share_holds_whatever_the_burst_size() {
        let mut b = calibrated(1_000);
        let (mut now, mut spent) = (b.last, 0u64);
        for burst in [1u64, 7, 400, 3_000, 50] {
            for _ in 0..200 {
                now += 10;
                if b.refill(now) > 0 {
                    b.charge(burst);
                    spent += burst;
                    now += burst;
                }
            }
        }
        let elapsed = now - calibrated(1_000).last;
        assert!(
            spent * SHARE.1 <= elapsed * SHARE.0 + 2 * 3_000 * SHARE.1,
            "spent {spent} of {elapsed}"
        );
    }

    #[test]
    fn admission_takes_whole_writes_that_fit_and_retries_otherwise() {
        assert_eq!(admit(0, 0, 256, false), Admit::Take);
        assert_eq!(
            admit(CONSOLE_QUEUE - 256, CONSOLE_QUEUE - 256, 256, false),
            Admit::Take
        );
        assert_eq!(admit(CONSOLE_QUEUE - 255, 0, 256, false), Admit::Retry);
        assert_eq!(admit(0, CONSOLE_QUEUE - 255, 256, false), Admit::Retry);
    }

    #[test]
    fn a_stalled_com1_no_longer_holds_writes_but_the_screen_still_does() {
        assert_eq!(admit(16 * 1024, 0, 256, true), Admit::TakeStalled);
        assert_eq!(admit(16 * 1024, CONSOLE_QUEUE, 256, true), Admit::Retry);
    }

    use crate::serial_tx::{Tx, Uart};
    use std::boxed::Box;
    use std::cell::Cell;
    use std::rc::Rc;

    /// A UART on a fake TSC: every byte costs `cost` cycles; `busy` reports
    /// no room.
    struct Port {
        clock: Rc<Cell<u64>>,
        cost: u64,
        busy: bool,
        out: usize,
    }
    impl Uart for Port {
        fn room(&mut self) -> usize {
            if self.busy { 0 } else { 16 }
        }
        fn put(&mut self, _: u8) {
            self.clock.set(self.clock.get() + self.cost);
            self.out += 1;
        }
    }
    fn port(clock: &Rc<Cell<u64>>, cost: u64) -> Port {
        Port {
            clock: clock.clone(),
            cost,
            busy: false,
            out: 0,
        }
    }
    fn queue(len: usize) -> Box<Tx> {
        let mut q = Box::new(Tx::new());
        for i in 0..len {
            q.enqueue(i as u8);
        }
        q
    }

    #[test]
    fn rendering_never_exceeds_the_share_whatever_else_happens() {
        // A flood keeps both queues full; between pumps other tasks run, or
        // an interrupt completion makes one runnable, or nothing does. The
        // renderer sees none of that: every burst is charged.
        let clock = Rc::new(Cell::new(0u64));
        let mut b = Balance::new();
        b.observe(0, 0);
        b.observe(CALIBRATE_TICKS, CALIBRATE_TICKS * 1_000);
        clock.set(CALIBRATE_TICKS * 1_000);
        let (mut com1, mut screen) = (queue(16 * 1024 - 1), queue(16 * 1024 - 1));
        let (mut c, mut d) = (port(&clock, 40), port(&clock, 110));
        let start = clock.get();
        let mut rendering = 0;
        for gap in [0u64, 1, 0, 500, 0, 3, 0, 0, 2_000, 0]
            .iter()
            .cycle()
            .take(2_000)
        {
            clock.set(clock.get() + gap);
            let before = clock.get();
            render(
                &mut b,
                || clock.get(),
                &mut com1,
                &mut c,
                &mut screen,
                &mut d,
            );
            rendering += clock.get() - before;
        }
        let elapsed = clock.get() - start;
        // At most the share of the time, plus the savings cap and one
        // overrunning burst of each queue.
        let slack = 1_000 * SHARE.0 / SHARE.1 + 16 * (40 + 110);
        assert!(
            rendering * SHARE.1 <= elapsed * SHARE.0 + slack * SHARE.1,
            "rendered {rendering} of {elapsed}"
        );
        assert!(
            rendering * SHARE.1 >= elapsed * SHARE.0 / 2,
            "work-starved: {rendering}"
        );
    }

    const BUSY: Rendered = Rendered {
        com1_sent: 0,
        drawn: 16,
        com1_tried: true,
    };
    const SENT: Rendered = Rendered {
        com1_sent: 16,
        drawn: 16,
        com1_tried: true,
    };
    const DEFERRED: Rendered = Rendered {
        com1_sent: 0,
        drawn: 0,
        com1_tried: false,
    };

    #[test]
    fn a_backlog_queued_before_pacing_is_not_stalled_on_entry() {
        // An earlier paced spell left a busy interval behind; unpaced output
        // then queued a backlog that a busy COM1 has not taken.
        let mut stall = StallClock::new();
        stall.rendered(BUSY, 0);
        assert!(
            stall.stalled(3_000, 5_000),
            "the stale interval, before the fix's reset"
        );
        stall.enter();
        assert!(!stall.stalled(3_000, 5_000));
        // The first busy observation starts the interval; backpressure holds
        // until it has lasted the whole limit.
        stall.rendered(BUSY, 5_000);
        for now in (5_010..=5_000 + STALL_TICKS).step_by(10) {
            stall.rendered(BUSY, now);
            assert!(!stall.stalled(3_000, now), "stalled early at {now}");
        }
        assert!(stall.stalled(3_000, 5_001 + STALL_TICKS));
    }

    #[test]
    fn a_new_backlog_after_idle_is_not_stalled_while_com1_takes_bytes() {
        let mut stall = StallClock::new();
        // A ready UART, then a long idle spell (nothing to try), then a backlog.
        stall.rendered(SENT, 100);
        stall.rendered(DEFERRED, 9_000);
        assert!(!stall.stalled(256, 10_000));
        // Pumps deferred by pacing do not count against COM1.
        stall.rendered(BUSY, 10_000);
        stall.rendered(DEFERRED, 10_050);
        stall.rendered(BUSY, 10_090);
        assert!(
            !stall.stalled(256, 10_150),
            "a deferred pump ends the interval"
        );
        // A byte taken ends it too.
        stall.rendered(SENT, 10_160);
        assert!(!stall.stalled(240, 10_300));
    }

    #[test]
    fn com1_is_stalled_only_after_the_limit_of_observed_busy_pumps() {
        let mut stall = StallClock::new();
        for now in (10_000..=10_000 + STALL_TICKS).step_by(10) {
            stall.rendered(BUSY, now);
            assert!(!stall.stalled(256, now), "stalled early at {now}");
        }
        assert!(stall.stalled(256, 10_001 + STALL_TICKS));
        assert!(!stall.stalled(0, 20_000), "an empty queue is never stalled");
    }

    #[test]
    fn a_stalled_com1_still_lets_the_screen_drain_within_the_balance() {
        let clock = Rc::new(Cell::new(0u64));
        let mut b = Balance::new();
        b.observe(0, 0);
        b.observe(CALIBRATE_TICKS, CALIBRATE_TICKS * 1_000);
        clock.set(CALIBRATE_TICKS * 1_000 + 10_000);
        let (mut com1, mut screen) = (queue(64), queue(64));
        let (mut c, mut d) = (port(&clock, 40), port(&clock, 10));
        c.busy = true;
        let r = render(
            &mut b,
            || clock.get(),
            &mut com1,
            &mut c,
            &mut screen,
            &mut d,
        );
        assert!(r.com1_tried && r.com1_sent == 0 && r.drawn > 0);
        assert_eq!(com1.pending(), 64, "nothing lost while busy");
    }
}
