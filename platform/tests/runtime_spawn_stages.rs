//! #234: the resumable accounted construction against a scripted channel
//! and kernel. Nothing here waits: every reply is released explicitly.
extern crate alloc;
#[path = "../runtime/src/spawn_stages.rs"]
#[allow(dead_code)]
mod spawn_stages;
use spawn_stages::{Construction, Delivery, Exchange, Ops, Poll, Request, Retirement};
use std::collections::VecDeque;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event { Begin(Request), Construct(u64), Load(u64, usize), Commit, Published, Delivered, Identify, Abort, Retain(i64) }

/// One scripted reply per request, released by the test. A request with
/// no released reply is Idle until its own deadline, then times out.
struct Fake {
    now: u64,
    events: Vec<Event>,
    flight: Option<(Request, u64)>,
    timed_out: bool,
    released: VecDeque<Result<(i64, Vec<u8>), i64>>,
    hold: bool,
    hold_on: Option<Request>,
    deliver_room: bool,
    image: Vec<u8>,
    /// Ticks each released reply takes to arrive (one per step).
    lag: u64,
    /// Ticks one kernel LOAD takes.
    load_cost: u64,
    steps: usize,
    /// Ticks each clock read advances (a clock that moves between reads).
    tick_per_read: u64,
    /// The value the last `now()` read returned.
    last_read: u64,
    /// A child with no filesystem: commit without RESERVE.
    nofs: bool,
    /// Startup-record writes still needed, and ticks the last one / identify take.
    record_units: usize,
    deliver_cost: u64,
    identify_cost: u64,
    /// The channel fences (a malformed reply) on this request.
    fence_on: Option<Request>,
    blocked: bool,
    closes_attempted: usize,
    // Kernel and file-server state, modelled from K 8e3e1d69
    // (sched_staged.rs Unpublished::drop -> fsd_escrow cancel_target).
    staged: bool,
    row: Option<Row>,
    handles: Vec<u64>,
    /// LEASE_CUSTODY answers that still list token 77 (lane fsd-release).
    custody_left: usize,
    /// What a CONTROL rebind settled the unreconciled request as.
    rebound: Option<Result<(i64, Vec<u8>), i64>>,
    /// LEASE_CUSTODY answers that are malformed.
    custody_garbled: usize,
    /// LEASE_CUSTODY answers refused with an error status (and no rows).
    custody_error: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row { Ready, Committed, CancelledTargetAborted }
impl Fake {
    fn new(length: usize) -> Self {
        Fake { now: 1000, events: vec![], flight: None, timed_out: false, released: VecDeque::new(), hold: false, hold_on: None, deliver_room: true,
            image: (0..length).map(|n| (n % 251) as u8).collect(), lag: 0, load_cost: 0, steps: 0,
            tick_per_read: 0, last_read: 0, nofs: false, record_units: 1, deliver_cost: 0, identify_cost: 0, fence_on: None, blocked: false, closes_attempted: 0,
            staged: false, row: None, handles: vec![], custody_left: 0, rebound: None, custody_garbled: 0, custody_error: 0 }
    }
    fn settle(&mut self, request: Request, reply: &Result<(i64, Vec<u8>), i64>) {
        match (request, reply) {
            (Request::Open, Ok((handle, _))) if *handle >= 0 => self.handles.push(*handle as u64),
            (Request::Close(handle), Ok(_)) => self.handles.retain(|h| *h != handle),
            _ => {}
        }
    }
    /// Nothing charged survives: no staging, no live row, no open handle.
    fn clean(&self) -> bool { !self.staged && matches!(self.row, None | Some(Row::Committed | Row::CancelledTargetAborted)) && self.handles.is_empty() }
    fn begins(&self) -> Vec<Request> { self.events.iter().filter_map(|e| if let Event::Begin(r) = e { Some(*r) } else { None }).collect() }
    fn count(&self, event: &Event) -> usize { self.events.iter().filter(|e| *e == event).count() }
    fn answer(&self, request: Request) -> Result<(i64, Vec<u8>), i64> {
        match request {
            Request::Open => Ok((40, vec![])),
            Request::Fstat(_) => { let mut attr = vec![0u8; 48]; attr[0] = 1; attr[8..16].copy_from_slice(&(self.image.len() as u64).to_le_bytes()); Ok((0, attr)) }
            Request::ReadAt { offset, length, .. } => {
                let end = (offset as usize + length as usize).min(self.image.len());
                let data = self.image[offset as usize..end].to_vec(); Ok((data.len() as i64, data))
            }
            Request::Reserve(_) => Ok((0, vec![1])),
            Request::Close(_) => Ok((0, vec![])),
            // Garbled answers: one too short for its count, one with a count but a truncated row.
            Request::Custody(_) if self.custody_error > 0 => Ok((-5, vec![0, 0])),
            Request::Custody(_) if self.custody_garbled > 0 => Ok((0, if self.custody_garbled % 2 == 0 { vec![7] } else { vec![1, 0, 7] })),
            Request::Custody(_) => {
                let listed = self.custody_left > 0;
                let mut rows = (listed as u16).to_le_bytes().to_vec();
                if listed { rows.extend_from_slice(&77u64.to_le_bytes()); rows.extend_from_slice(&0u64.to_le_bytes()); rows.push(2); }
                Ok((0, rows))
            }
        }
    }
}
impl Ops for Fake {
    fn now(&mut self) -> u64 { let now = self.now; self.now += self.tick_per_read; self.last_read = now; now }
    fn begin(&mut self, request: Request, deadline: u64) -> Result<(), i64> {
        assert!(self.flight.is_none(), "a second request was stamped over one in flight");
        if let Request::Close(_) = request { self.closes_attempted += 1; }
        if self.blocked { return Err(-116); }
        assert!(deadline > self.last_read, "a request was begun with a deadline its own clock read had passed");
        // The server prepares and finishes the lease row as RESERVE arrives.
        if let Request::Reserve(_) = request && self.staged { self.row = Some(Row::Ready); }
        self.events.push(Event::Begin(request)); self.flight = Some((request, deadline)); self.timed_out = false; Ok(())
    }
    fn step(&mut self) -> Exchange {
        let (request, deadline) = self.flight.expect("step without a request");
        self.steps += 1;
        if self.timed_out { return Exchange::Done(Err(-116)); }
        if self.fence_on == Some(request) { self.flight = None; self.blocked = true; return Exchange::Done(Err(-74)); }
        let hold = self.hold || self.hold_on == Some(request);
        if !hold && self.released.is_empty() { let answer = self.answer(request); self.released.push_back(answer); }
        if hold || self.now + self.lag >= deadline {
            if self.now >= deadline || self.now + self.lag >= deadline { self.now = self.now.max(deadline); self.timed_out = true; return Exchange::Done(Err(-110)); }
            return Exchange::Idle;
        }
        self.now += self.lag;
        let reply = self.released.pop_front().unwrap(); self.flight = None; self.settle(request, &reply);
        if let Request::Custody(_) = request {
            if self.custody_error > 0 { self.custody_error -= 1; } else if self.custody_garbled > 0 { self.custody_garbled -= 1; } else { self.custody_left = self.custody_left.saturating_sub(1); }
        }
        Exchange::Done(reply)
    }
    fn reconcile(&mut self) -> Exchange {
        assert!(self.timed_out, "reconcile of a live request");
        if let Some(outcome) = self.rebound.take() {
            let (request, _) = self.flight.take().unwrap(); self.timed_out = false;
            self.settle(request, &outcome); return Exchange::Done(outcome);
        }
        if self.hold { return Exchange::Idle; }
        let (request, _) = self.flight.take().unwrap(); self.timed_out = false;
        let reply = self.answer(request); self.settle(request, &reply); Exchange::Done(reply)
    }
    fn construct(&mut self, header: &[u8], length: u64) -> Result<u64, i64> {
        assert_eq!(header, &self.image[..header.len()]); self.events.push(Event::Construct(length)); self.staged = true; Ok(77)
    }
    fn load(&mut self, token: u64, offset: u64, bytes: &[u8]) -> Result<(), i64> {
        assert_eq!(token, 77); assert_eq!(bytes, &self.image[offset as usize..offset as usize + bytes.len()]);
        self.events.push(Event::Load(offset, bytes.len())); self.now += self.load_cost; Ok(())
    }
    fn commit(&mut self, token: u64, _: &[u8]) -> Result<u64, i64> {
        assert_eq!(token, 77); assert!(self.staged, "commit of an aborted staging");
        assert_eq!(self.row.is_some(), !self.nofs, "commit without (or, NoFs, with) a reserved row");
        self.events.push(Event::Commit); self.staged = false; if self.row.is_some() { self.row = Some(Row::Committed); } Ok(9)
    }
    fn reserves(&self) -> bool { !self.nofs }
    fn abort(&mut self, token: u64) {
        assert_eq!(token, 77); assert!(self.staged, "abort without a live staging"); self.events.push(Event::Abort); self.staged = false;
        // Kernel: dropping the Unpublished cancels every Preparing/Ready row of its target.
        if self.row == Some(Row::Ready) { self.row = Some(Row::CancelledTargetAborted); }
    }
    fn published(&mut self, child: u64) { assert_eq!(child, 9); self.events.push(Event::Published); }
    fn deliver(&mut self) -> Result<Delivery, i64> {
        if !self.deliver_room { return Ok(Delivery::Idle); }
        self.events.push(Event::Delivered); self.record_units -= 1;
        if self.record_units == 0 { self.now += self.deliver_cost; Ok(Delivery::Done) } else { Ok(Delivery::Moved) }
    }
    fn identify(&mut self, child: u64) -> Result<[u64; 5], i64> { self.events.push(Event::Identify); self.now += self.identify_cost; Ok([child, 5, 1, 2, 3]) }
    fn retain_failed(&mut self, _: u64, error: i64) { self.events.push(Event::Retain(error)); }
}

fn run(job: &mut Construction, ops: &mut Fake, passes: usize) -> Poll {
    let mut last = Poll::Pending { moved: false };
    for _ in 0..passes { last = job.poll(ops); if !matches!(last, Poll::Pending { .. }) { break; } }
    last
}
fn until(job: &mut Construction, ops: &mut Fake, wanted: Request) {
    ops.hold_on = Some(wanted);
    for _ in 0..1000 {
        if ops.flight.is_some_and(|(r, _)| r == wanted) { ops.hold_on = None; return; }
        assert!(matches!(job.poll(ops), Poll::Pending { .. }));
    }
    panic!("{wanted:?} never started");
}

#[test]
fn synchronous_order_of_exchanges_and_staging_calls_is_kept() {
    let length = (64 << 10) * 2 + 100;
    let mut ops = Fake::new(length); let mut job = Construction::new(ops.now, 10_000);
    assert_eq!(run(&mut job, &mut ops, 100), Poll::Ready);
    assert_eq!(job.complete(), Ok([9, 5, 1, 2, 3]));
    let chunk = 64 << 10;
    assert_eq!(ops.events, vec![
        Event::Begin(Request::Open), Event::Begin(Request::Fstat(40)),
        Event::Begin(Request::ReadAt { handle: 40, offset: 0, length: chunk as u32 }), Event::Construct(length as u64),
        Event::Load(0, chunk), Event::Begin(Request::ReadAt { handle: 40, offset: chunk as u64, length: chunk as u32 }),
        Event::Load(chunk as u64, chunk), Event::Begin(Request::ReadAt { handle: 40, offset: 2 * chunk as u64, length: 100 }),
        Event::Load(2 * chunk as u64, 100), Event::Begin(Request::Reserve(77)), Event::Commit, Event::Published,
        Event::Begin(Request::Close(40)), Event::Delivered, Event::Identify,
    ]);
    assert_eq!(job.retirement(), None);
}

#[test]
fn withheld_reply_returns_from_every_poll_without_advancing_time() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::ReadAt { handle: 40, offset: 0, length: 4096 });
    ops.hold = true; let before = ops.now;
    for _ in 0..1000 { let before = ops.steps; assert_eq!(job.poll(&mut ops), Poll::Pending { moved: false }); assert_eq!(ops.steps - before, 1, "an idle request was spun"); }
    assert_eq!(ops.now, before, "a poll waited");
    ops.hold = false; assert_eq!(run(&mut job, &mut ops, 100), Poll::Ready);
}

#[test]
fn cancel_before_any_request_retires_nothing_started() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    job.cancel(&mut ops); job.cancel(&mut ops);
    assert!(ops.events.is_empty()); assert_eq!(job.retirement(), Some(Retirement::NothingStarted)); assert!(job.settled());
    assert_eq!(job.complete(), Err(-125));
}

#[test]
fn cancel_mid_open_closes_the_handle_its_late_reply_names() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    ops.hold = true; job.poll(&mut ops); assert_eq!(ops.begins(), vec![Request::Open]);
    job.cancel(&mut ops); assert_eq!(job.retirement(), Some(Retirement::Retiring)); assert!(!job.settled());
    ops.hold = false; for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(ops.begins(), vec![Request::Open, Request::Close(40)]);
    assert_eq!(job.retirement(), Some(Retirement::Aborted)); assert_eq!(ops.count(&Event::Abort), 0);
}

#[test]
fn unanswered_open_past_its_deadline_is_named_unreconciled_until_the_reply_arrives() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    ops.hold = true; job.poll(&mut ops); job.cancel(&mut ops);
    ops.now += 20_000; for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::AbortedFsdUnreconciled)); assert!(!job.settled());
    assert_eq!(ops.begins(), vec![Request::Open], "nothing was stamped over the saved request");
    ops.hold = false; for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(ops.begins(), vec![Request::Open, Request::Close(40)]); assert_eq!(job.retirement(), Some(Retirement::Aborted));
}

#[test]
fn cancel_mid_load_aborts_once_then_closes() {
    let length = (64 << 10) * 3;
    let mut ops = Fake::new(length); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::ReadAt { handle: 40, offset: 64 << 10, length: 64 << 10 });
    ops.hold = true; job.poll(&mut ops);
    job.cancel(&mut ops); job.cancel(&mut ops); ops.hold = false; for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(ops.count(&Event::Abort), 1); assert_eq!(ops.count(&Event::Commit), 0);
    assert_eq!(ops.begins().last(), Some(&Request::Close(40))); assert_eq!(job.retirement(), Some(Retirement::Aborted));
}

#[test]
fn cancel_mid_reserve_never_commits_and_learns_the_reply() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::Reserve(77)); ops.hold = true; job.poll(&mut ops);
    job.cancel(&mut ops); assert_eq!(ops.count(&Event::Abort), 1, "abort at once");
    assert_eq!(job.retirement(), Some(Retirement::Retiring));
    ops.hold = false; for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(ops.count(&Event::Commit), 0); assert_eq!(ops.count(&Event::Abort), 1);
    // The executed RESERVE may leave a row: retirement asks custody once it is closed (lane fsd-release I7).
    let begins = ops.begins(); assert_eq!(&begins[begins.len() - 3..], &[Request::Reserve(77), Request::Close(40), Request::Custody(77)]);
    assert_eq!(job.retirement(), Some(Retirement::Aborted));
}

#[test]
fn delivery_stalled_past_the_deadline_leaves_a_published_failed_start() {
    let mut ops = Fake::new(4096); ops.deliver_room = false; let mut job = Construction::new(ops.now, 10_000);
    for _ in 0..50 { assert!(matches!(job.poll(&mut ops), Poll::Pending { .. })); }
    assert_eq!(ops.count(&Event::Published), 1);
    ops.now += 10_000; assert_eq!(job.poll(&mut ops), Poll::Failed(-110));
    assert_eq!(ops.count(&Event::Retain(-110)), 1); assert_eq!(ops.count(&Event::Abort), 0);
    assert_eq!(job.retirement(), Some(Retirement::PublishedFailedStart)); assert!(job.settled());
    assert_eq!(job.complete(), Err(-110)); assert_eq!(job.complete(), Err(-110));
    for _ in 0..5 { assert!(matches!(job.poll(&mut ops), Poll::Pending { .. })); }
    assert_eq!(ops.count(&Event::Retain(-110)), 1);
}

#[test]
fn exchanges_each_inside_their_budget_still_end_at_the_construction_deadline() {
    // Each reply takes 900 ticks: every exchange is inside its own 5 000,
    // the whole construction (twenty chunks) is not inside 10 000.
    let mut ops = Fake::new((64 << 10) * 20); ops.lag = 900; let start = ops.now; let mut job = Construction::new(start, 10_000);
    let result = run(&mut job, &mut ops, 10_000);
    assert_eq!(result, Poll::Failed(-110)); assert!(ops.now <= start + 10_000 + 900);
    assert_eq!(ops.count(&Event::Abort), 1); assert_eq!(ops.count(&Event::Commit), 0);
}

#[test]
fn a_failed_open_retires_without_staging() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    ops.released.push_back(Ok((-2, vec![])));
    assert_eq!(run(&mut job, &mut ops, 10), Poll::Failed(-2));
    assert_eq!(ops.begins(), vec![Request::Open]); assert_eq!(job.retirement(), Some(Retirement::Aborted));
}

#[test]
fn a_ready_child_cancelled_before_it_is_taken_goes_to_failed_start_custody() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    assert_eq!(run(&mut job, &mut ops, 100), Poll::Ready);
    job.cancel(&mut ops);
    assert_eq!(ops.count(&Event::Retain(-125)), 1); assert_eq!(job.retirement(), Some(Retirement::PublishedFailedStart));
    assert!(job.complete().is_err(), "a cancelled child must not be handed out");
    let mut taken = Construction::new(ops.now, 10_000); let mut fresh = Fake::new(4096);
    assert_eq!(run(&mut taken, &mut fresh, 100), Poll::Ready); assert!(taken.complete().is_ok());
    taken.cancel(&mut fresh); assert_eq!(fresh.count(&Event::Retain(-125)), 0, "a taken child is the caller's");
}

#[test]
fn no_request_is_begun_after_the_construction_deadline() {
    // Kernel loads alone outlast the deadline: the start fails before
    // RESERVE rather than writing a request that cannot be answered in time.
    let mut ops = Fake::new((64 << 10) * 2); ops.load_cost = 6_000; let mut job = Construction::new(ops.now, 10_000);
    assert_eq!(run(&mut job, &mut ops, 100), Poll::Failed(-110));
    assert!(!ops.begins().contains(&Request::Reserve(77)), "{:?}", ops.begins());
    assert_eq!(ops.count(&Event::Abort), 1);
}

#[test]
fn a_request_begun_late_still_ends_at_the_construction_deadline() {
    let mut ops = Fake::new((64 << 10) * 2); ops.load_cost = 8_000; let start = ops.now; let mut job = Construction::new(start, 10_000);
    until(&mut job, &mut ops, Request::ReadAt { handle: 40, offset: 64 << 10, length: 64 << 10 });
    ops.hold = true; assert!(matches!(job.poll(&mut ops), Poll::Pending { .. }));
    ops.now = start + 10_500;
    assert_eq!(job.poll(&mut ops), Poll::Failed(-110), "the request outlived the construction deadline");
}


// ---- Review rec-1 (Kimi): deadline, bounded polls, honest retirement ----

#[test]
fn a_nofs_child_is_never_published_after_the_deadline() {
    let mut ops = Fake::new(4096); ops.nofs = true; ops.load_cost = 11_000; let mut job = Construction::new(ops.now, 10_000);
    assert_eq!(run(&mut job, &mut ops, 100), Poll::Failed(-110));
    assert_eq!(ops.count(&Event::Commit), 0, "committed after the deadline"); assert_eq!(ops.count(&Event::Abort), 1);
    assert!(ops.clean(), "staging or handle left charged");
}

#[test]
fn delivery_or_identify_crossing_the_deadline_is_a_failed_start_not_ready() {
    for (deliver_cost, identify_cost) in [(11_000, 0), (0, 11_000)] {
        let mut ops = Fake::new(4096); ops.deliver_cost = deliver_cost; ops.identify_cost = identify_cost;
        let mut job = Construction::new(ops.now, 10_000);
        assert_eq!(run(&mut job, &mut ops, 100), Poll::Failed(-110), "deliver={deliver_cost} identify={identify_cost}");
        assert_eq!(ops.count(&Event::Retain(-110)), 1); assert!(job.complete().is_err());
        assert_eq!(job.retirement(), Some(Retirement::PublishedFailedStart));
    }
}

#[test]
fn a_request_deadline_comes_from_the_same_clock_read_as_its_check() {
    // The fake asserts on every begin that the deadline is after the read
    // the decision used; a second read can land on the deadline itself.
    for ticks in 2..60 {
        let mut ops = Fake::new((64 << 10) * 3); ops.tick_per_read = 1; ops.now = 0;
        let mut job = Construction::new(0, ticks);
        let _ = run(&mut job, &mut ops, 100);
    }
}

#[test]
fn one_poll_writes_at_most_one_startup_unit() {
    let mut ops = Fake::new(4096); ops.record_units = 16; let mut job = Construction::new(ops.now, 10_000);
    let mut polls = 0;
    loop {
        let before = ops.count(&Event::Delivered);
        let result = job.poll(&mut ops); polls += 1;
        assert!(ops.count(&Event::Delivered) - before <= 1, "a poll wrote several startup units");
        if result == Poll::Ready { break; }
        assert!(polls < 100);
    }
    assert_eq!(ops.count(&Event::Delivered), 16);
}

#[test]
fn a_fenced_channel_never_reports_aborted() {
    // OPEN fenced in flight: the server may hold a handle nobody can close.
    let mut ops = Fake::new(4096); ops.fence_on = Some(Request::Open); let mut job = Construction::new(ops.now, 10_000);
    assert_eq!(run(&mut job, &mut ops, 10), Poll::Failed(-74));
    assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed)); assert!(!job.settled(), "held for an in-place rebind");
    // A handle open when the channel fences, including during retirement's CLOSE.
    for fence in [Request::ReadAt { handle: 40, offset: 0, length: 4096 }, Request::Close(40)] {
        let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
        until(&mut job, &mut ops, Request::ReadAt { handle: 40, offset: 0, length: 4096 });
        ops.hold = true; job.poll(&mut ops); ops.fence_on = Some(fence);
        if let Request::Close(_) = fence { ops.hold = false; ops.hold_on = Some(Request::ReadAt { handle: 40, offset: 0, length: 4096 }); }
        job.cancel(&mut ops); ops.hold = false; ops.hold_on = None; for _ in 0..10 { job.poll(&mut ops); }
        assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed), "{fence:?}");
        assert_eq!(ops.handles, vec![40], "the model still holds the unclosed handle");
        assert_eq!(job.unclosed(), Some(40));
    }
    // A retirement CLOSE the exact client refuses outright.
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::ReadAt { handle: 40, offset: 0, length: 4096 });
    ops.hold = true; job.poll(&mut ops); job.cancel(&mut ops);
    ops.hold = false; ops.blocked = true; let closes_before = ops.closes_attempted;
    for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed)); assert!(!job.settled()); assert_eq!(ops.handles, vec![40]);
    assert_eq!(ops.closes_attempted - closes_before, 1, "a refused CLOSE was retried");
    assert_eq!(job.unclosed(), Some(40), "the unclosed handle is not recorded");
}

#[test]
fn accounting_state_after_every_outcome() {
    // Success: committed row, no staging, handle closed.
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    assert_eq!(run(&mut job, &mut ops, 100), Poll::Ready); assert!(job.complete().is_ok());
    assert_eq!(ops.row, Some(Row::Committed)); assert!(ops.clean());
    // A refused first request: nothing charged.
    let mut ops = Fake::new(4096); ops.released.push_back(Ok((-2, vec![]))); let mut job = Construction::new(ops.now, 10_000);
    assert_eq!(run(&mut job, &mut ops, 10), Poll::Failed(-2)); assert_eq!(ops.row, None); assert!(ops.clean());
    // Timeout mid-load: staging aborted, no row, handle closed after reconciliation.
    let mut ops = Fake::new((64 << 10) * 2); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::ReadAt { handle: 40, offset: 64 << 10, length: 64 << 10 }); ops.hold = true; job.poll(&mut ops);
    ops.now += 20_000; assert_eq!(job.poll(&mut ops), Poll::Failed(-110)); ops.hold = false; for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Aborted)); assert_eq!(ops.row, None); assert!(ops.clean());
    // Cancel with a late successful RESERVE: the kernel cancelled the row at abort.
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::Reserve(77)); ops.hold = true; job.poll(&mut ops);
    assert_eq!(ops.row, Some(Row::Ready)); job.cancel(&mut ops);
    assert_eq!(ops.row, Some(Row::CancelledTargetAborted), "abort must revoke the reserved row");
    ops.hold = false; for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Aborted)); assert_eq!(ops.count(&Event::Commit), 0); assert!(ops.clean());
    // Cancel before anything, mid-open (late reply), and after publication.
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000); job.cancel(&mut ops); assert!(ops.clean());
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    ops.hold = true; job.poll(&mut ops); job.cancel(&mut ops); ops.hold = false; for _ in 0..10 { job.poll(&mut ops); } assert!(ops.clean());
    let mut ops = Fake::new(4096); ops.deliver_room = false; let mut job = Construction::new(ops.now, 10_000);
    for _ in 0..20 { job.poll(&mut ops); } job.cancel(&mut ops);
    assert_eq!(job.retirement(), Some(Retirement::PublishedFailedStart)); assert_eq!(ops.count(&Event::Retain(-125)), 1); assert!(ops.clean());
    // Unanswered request: unreconciled and still charged until its reply.
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    ops.hold = true; job.poll(&mut ops); job.cancel(&mut ops); ops.now += 20_000; for _ in 0..5 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::AbortedFsdUnreconciled)); assert!(!job.settled());
    ops.hold = false; for _ in 0..10 { job.poll(&mut ops); } assert_eq!(job.retirement(), Some(Retirement::Aborted)); assert!(ops.clean());
}

// lane fsd-release-20261120 (RELEASE-CONTRACT.md 2.3, I3/I7): an in-place
// CONTROL rebind settles the unreconciled request exactly.
#[test]
fn an_unreconciled_reserve_settled_not_executed_retires_with_no_custody_wait() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::Reserve(77)); ops.hold = true; job.poll(&mut ops);
    job.cancel(&mut ops); ops.now += 20_000; for _ in 0..5 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::AbortedFsdUnreconciled));
    ops.rebound = Some(Err(spawn_stages::NOT_EXECUTED)); ops.hold = false; ops.custody_left = 3;
    for _ in 0..10 { job.poll(&mut ops); }
    assert!(!ops.begins().contains(&Request::Custody(77)), "a RESERVE that never ran left no row to wait for");
    assert_eq!(ops.begins().last(), Some(&Request::Close(40)));
    assert_eq!(job.retirement(), Some(Retirement::Aborted)); assert!(job.settled());
}
#[test]
fn an_executed_reserve_is_retired_only_once_custody_no_longer_lists_its_token() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::Reserve(77)); ops.hold = true; job.poll(&mut ops);
    job.cancel(&mut ops); ops.now += 20_000; for _ in 0..5 { job.poll(&mut ops); }
    ops.rebound = Some(Ok((0, vec![1]))); ops.hold = false; ops.custody_left = 2;
    for _ in 0..2 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Retiring), "settling: the server still holds the row");
    assert!(!job.settled());
    for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(ops.begins().iter().filter(|r| **r == Request::Custody(77)).count(), 3, "one query per poll until the token is gone");
    assert_eq!(job.retirement(), Some(Retirement::Aborted)); assert!(job.settled());
}
#[test]
fn an_unreconciled_close_settled_not_executed_is_closed_again() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    ops.deliver_room = false;
    until(&mut job, &mut ops, Request::Close(40)); ops.hold = true; job.poll(&mut ops);
    job.cancel(&mut ops); ops.now += 20_000; for _ in 0..5 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::AbortedFsdUnreconciled));
    ops.rebound = Some(Err(spawn_stages::NOT_EXECUTED)); ops.hold = false;
    for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(ops.begins().iter().filter(|r| **r == Request::Close(40)).count(), 2, "the CLOSE that never ran is sent again");
    assert!(ops.handles.is_empty());
}
#[test]
fn a_malformed_custody_answer_never_counts_as_released() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::Reserve(77)); ops.hold = true; job.poll(&mut ops);
    job.cancel(&mut ops); ops.now += 20_000; for _ in 0..5 { job.poll(&mut ops); }
    ops.rebound = Some(Ok((0, vec![1]))); ops.hold = false; ops.custody_garbled = 2;
    for _ in 0..2 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Retiring), "garbled answers keep custody");
    for _ in 0..5 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Aborted));
}

// Kimi r2 (sshd 1): a fenced retirement is settled by the rebind, end to end
// on the real stage machine: what was cut off is settled from the record,
// what was never sent is sent again on the new channel.
#[test]
fn a_fenced_custody_query_is_resumed_after_rebind() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::Reserve(77)); ops.hold = true; job.poll(&mut ops);
    job.cancel(&mut ops); ops.hold = false;
    // The RESERVE's reply arrives (an executed reservation), then the channel refuses everything.
    ops.custody_left = 1; job.poll(&mut ops);
    ops.blocked = true; for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed)); assert!(!job.settled());
    // REBIND: nothing was in flight; the custody query is simply asked again.
    ops.blocked = false; job.rebound(None);
    for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Aborted)); assert!(job.settled());
    assert!(ops.begins().iter().filter(|r| **r == Request::Custody(77)).count() >= 2);
}
#[test]
fn a_fenced_open_is_settled_by_the_rebinds_record() {
    for (outcome, closes) in [(Some(Ok((40, vec![]))), 1usize), (Some(Err(spawn_stages::NOT_EXECUTED)), 0), (None, 0)] {
        let mut ops = Fake::new(4096); ops.fence_on = Some(Request::Open); let mut job = Construction::new(ops.now, 10_000);
        assert_eq!(run(&mut job, &mut ops, 10), Poll::Failed(-74));
        assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed));
        ops.fence_on = None; ops.blocked = false;
        let settled = outcome.is_some();
        if let Some(Ok(_)) = outcome { ops.handles.push(40); }
        job.rebound(outcome);
        for _ in 0..10 { job.poll(&mut ops); }
        assert_eq!(ops.begins().iter().filter(|r| matches!(r, Request::Close(_))).count(), closes);
        if settled {
            assert_eq!(job.retirement(), Some(Retirement::Aborted)); assert!(ops.handles.is_empty());
        } else {
            assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed), "an unsettled request stays unconfirmed");
        }
    }
}
#[test]
fn a_refused_close_is_sent_again_after_rebind() {
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::ReadAt { handle: 40, offset: 0, length: 4096 });
    ops.hold = true; job.poll(&mut ops); job.cancel(&mut ops);
    ops.hold = false; ops.blocked = true; for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed));
    assert_eq!(job.server_handles(), vec![40]);
    ops.blocked = false; job.rebound(None); for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Aborted)); assert!(ops.handles.is_empty());
}

// Kimi r3: a reconciled error status never settles a fenced retirement.
#[test]
fn a_reconciled_close_error_keeps_the_handle_unconfirmed() {
    for (code, settled) in [(-5i64, false), (-16, false), (0, true), (-9, true)] {
        let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
        until(&mut job, &mut ops, Request::ReadAt { handle: 40, offset: 0, length: 4096 });
        ops.hold = true; job.poll(&mut ops); ops.fence_on = Some(Request::Close(40));
        ops.hold = false; ops.hold_on = Some(Request::ReadAt { handle: 40, offset: 0, length: 4096 });
        job.cancel(&mut ops); ops.hold_on = None; for _ in 0..10 { job.poll(&mut ops); }
        assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed));
        ops.fence_on = None; ops.blocked = false;
        if settled { ops.handles.clear(); }
        job.rebound(Some(Ok((code, vec![]))));
        for _ in 0..10 { job.poll(&mut ops); }
        if settled {
            assert_eq!(job.retirement(), Some(Retirement::Aborted), "status {code} confirms the close");
        } else {
            assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed), "status {code} leaves the handle unconfirmed");
            assert_eq!(job.unclosed(), Some(40));
        }
    }
}
#[test]
fn a_custody_error_reply_never_releases_custody() {
    // Fenced with a custody query in flight; the record says it answered with an error and no rows.
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::Reserve(77)); ops.hold = true; job.poll(&mut ops);
    job.cancel(&mut ops); ops.hold = false; ops.custody_left = 5; job.poll(&mut ops);
    ops.fence_on = Some(Request::Custody(77)); for _ in 0..5 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::FencedUnconfirmed));
    ops.fence_on = None; ops.blocked = false; ops.custody_left = 1;
    job.rebound(Some(Ok((-5, vec![0, 0]))));
    job.poll(&mut ops);
    assert_eq!(job.retirement(), Some(Retirement::Retiring), "the error reply released nothing; custody is asked again");
    for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Aborted), "a later successful answer releases it");
    // In live retirement too: an error answer with an empty list is asked again.
    let mut ops = Fake::new(4096); let mut job = Construction::new(ops.now, 10_000);
    until(&mut job, &mut ops, Request::Reserve(77)); ops.hold = true; job.poll(&mut ops);
    job.cancel(&mut ops); ops.hold = false; ops.custody_error = 2;
    for _ in 0..2 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Retiring), "error answers keep custody");
    for _ in 0..10 { job.poll(&mut ops); }
    assert_eq!(job.retirement(), Some(Retirement::Aborted));
}
