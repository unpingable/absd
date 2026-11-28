//! #234: one resumable accounted construction. The filesystem exchanges
//! and kernel staging calls are those of the synchronous accounted path
//! (`process.rs` `spawn`), in its order: OPEN, FSTAT, prefix READ_AT,
//! construct and attach, LOAD and READ_AT per 64 KiB chunk, RESERVE and
//! commit, CLOSE, startup delivery, identify. `poll` does work only until
//! the next operation would wait, so the caller's event loop keeps running.
//!
//! Cancellation initiates retirement; it never means "reclaimed". Before
//! publication the staged child is aborted exactly once and the image
//! handle is closed only after the server's OPEN reply names it. An
//! exchange in flight is driven to its own reply and never replaced. After
//! publication the child goes to the caller's failed-start custody.
//! Dependency-free (alloc only) so tests/runtime_spawn_stages.rs includes
//! it as is.
use alloc::vec::Vec;

pub(crate) const CHUNK_BYTES: usize = 64 << 10;
pub(crate) const MAX_IMAGE_BYTES: u64 = 60 << 20;
/// The owner's construction deadline (#234, 2026-11-16).
pub const CONSTRUCTION_TICKS: u64 = 10_000;
/// One exchange's own budget, as `fsd.rs` PRIVATE_EXCHANGE_TICKS.
pub(crate) const EXCHANGE_TICKS: u64 = 5_000;
/// Units one poll may perform: bounded work, never a wait.
const UNITS_PER_POLL: usize = 32;
const TIMEOUT: i64 = -110;
const CANCELLED: i64 = -125;
/// A request settled by an in-place CONTROL rebind as never executed
/// (absd_fsd::control::NOT_EXECUTED): it had no effect and never will.
pub(crate) const NOT_EXECUTED: i64 = -140;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Request {
    Open,
    Fstat(u64),
    ReadAt { handle: u64, offset: u64, length: u32 },
    Reserve(u64),
    Close(u64),
    /// Root reservations still in the file server's custody
    /// (`op::LEASE_CUSTODY`); retirement waits until this token is gone.
    Custody(u64),
}

/// One startup-record write: none possible, one made, or the record is complete.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Delivery { Idle, Moved, Done }

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Exchange {
    Moved,
    Idle,
    Done(Result<(i64, Vec<u8>), i64>),
}

/// What a construction needs from the runtime. Every method returns
/// without waiting: `step` and `deliver` move only bytes the channel has
/// room or data for.
pub(crate) trait Ops {
    fn now(&mut self) -> u64;
    /// Start one request on the private channel (no I/O).
    fn begin(&mut self, request: Request, deadline: u64) -> Result<(), i64>;
    /// One bounded unit toward the started request's own deadline.
    fn step(&mut self) -> Exchange;
    /// One unit of a request whose deadline passed: only its saved reply.
    fn reconcile(&mut self) -> Exchange;
    /// Created, pipes, intents and the startup record, then attach.
    /// Atomic: on refusal it has aborted anything it made.
    fn construct(&mut self, header: &[u8], length: u64) -> Result<u64, i64>;
    fn load(&mut self, token: u64, offset: u64, bytes: &[u8]) -> Result<(), i64>;
    fn commit(&mut self, token: u64, reserve: &[u8]) -> Result<u64, i64>;
    /// Whether commit needs the file server's RESERVE (an escrow plan);
    /// a child with no filesystem commits directly.
    fn reserves(&self) -> bool { true }
    fn abort(&mut self, token: u64);
    /// After commit: the child's own copies are released here.
    fn published(&mut self, child: u64);
    /// At most one write of the startup record, only when the pipe has room.
    fn deliver(&mut self) -> Result<Delivery, i64>;
    fn identify(&mut self, child: u64) -> Result<[u64; 5], i64>;
    /// A published child that will not be returned.
    fn retain_failed(&mut self, child: u64, error: i64);
}

/// How a cancelled or failed construction was retired. Only these
/// states, and only from the evidence named, allow reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retirement {
    /// Retirement is under way: a request is still in flight.
    Retiring,
    /// No request was written and no staging existed.
    NothingStarted,
    /// The staging was aborted, any opened image handle closed and the
    /// conversation is idle.
    Aborted,
    /// A request outlived its deadline unanswered. New construction stays
    /// refused; it is polled and clears when the reply arrives.
    AbortedFsdUnreconciled,
    /// The child exists and is in failed-start custody.
    PublishedFailedStart,
    /// The channel was fenced (refused for good) while the server might
    /// still hold an image handle or the effect of a request in flight.
    /// Nothing more can be sent; neither release nor leak is confirmed.
    FencedUnconfirmed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Poll {
    Pending { moved: bool },
    Ready,
    Failed(i64),
}

enum Stage {
    Unstarted,
    Open,
    Fstat { handle: u64 },
    Prefix { handle: u64, length: u64, buffer: Vec<u8>, filled: usize },
    Load { handle: u64, length: u64, token: u64, offset: u64, buffer: Vec<u8> },
    Read { handle: u64, length: u64, token: u64, offset: u64, buffer: Vec<u8>, filled: usize },
    Reserve { handle: u64, token: u64 },
    Close { child: u64, handle: u64 },
    Deliver { child: u64 },
    Ready { child: u64, ends: [u64; 5] },
    Failed(i64),
}

/// Retirement work left after a cancel or a failure.
#[derive(Default)]
struct Cleanup {
    /// A request in flight whose reply must still be read.
    flight: Option<Request>,
    /// An image handle the server opened that is not yet closed.
    handle: Option<u64>,
    published: Option<u64>,
    started: bool,
    unreconciled: bool,
    /// The channel fenced while a handle or a request's effect was possibly
    /// held by the server: release cannot be confirmed. Terminal: nothing
    /// is retried once it is set.
    unconfirmed: bool,
    /// The image handle that could not be closed, kept for the record.
    unclosed: Option<u64>,
    /// An executed RESERVE whose row the server may still hold: retirement
    /// is not complete until LEASE_CUSTODY no longer lists this token.
    custody: Option<u64>,
    /// The request whose reply the fence cut off, if any: an in-place rebind
    /// settles exactly this one (`Construction::rebound`).
    fenced_request: Option<Request>,
}

pub(crate) struct Construction {
    stage: Stage,
    deadline: u64,
    /// The request in flight in the stage, if any.
    flight: Option<Request>,
    cleanup: Option<Cleanup>,
    reported: bool,
    /// The request in flight passed its own deadline unanswered.
    timed_out: bool,
    /// `complete` handed the child to the caller.
    completed: bool,
    /// The request whose reply fenced the channel for good.
    fenced: Option<Request>,
}

impl Construction {
    pub(crate) fn new(now: u64, ticks: u64) -> Self {
        Self { stage: Stage::Unstarted, deadline: now.saturating_add(ticks), flight: None, cleanup: None, reported: false, timed_out: false, completed: false, fenced: None }
    }

    fn request(&mut self, ops: &mut impl Ops, request: Request) -> Result<(), i64> {
        // Kernel work since the last check may have spent the deadline: a
        // request that cannot be answered in time is never written.
        // One clock read decides both the refusal and the request's deadline.
        let now = ops.now();
        if now >= self.deadline { return Err(TIMEOUT); }
        let deadline = now.saturating_add(EXCHANGE_TICKS).min(self.deadline);
        ops.begin(request, deadline)?;
        self.flight = Some(request);
        Ok(())
    }

    /// Advance until the next operation would wait or the per-poll budget
    /// is spent. A failure starts retirement at once.
    pub(crate) fn poll(&mut self, ops: &mut impl Ops) -> Poll {
        if self.cleanup.is_some() {
            let moved = self.retire_step(ops);
            return match self.stage {
                Stage::Failed(code) if !self.reported => { self.reported = true; Poll::Failed(code) }
                _ => Poll::Pending { moved },
            };
        }
        let mut moved = false;
        // Before publication the deadline is enforced by `request` and by
        // each request's own deadline, which never exceeds it.
        for _ in 0..UNITS_PER_POLL {
            match self.unit(ops) {
                Ok(Unit::Moved) => moved = true,
                Ok(Unit::Loaded) => return Poll::Pending { moved: true },
                Ok(Unit::Idle) => break,
                Ok(Unit::Ready) => return Poll::Ready,
                Err(code) => return self.fail(ops, code),
            }
        }
        if let Stage::Close { .. } | Stage::Deliver { .. } = self.stage
            && ops.now() >= self.deadline {
                return self.fail(ops, TIMEOUT);
            }
        Poll::Pending { moved }
    }

    fn reply(&mut self, ops: &mut impl Ops) -> Result<Option<(i64, Vec<u8>)>, i64> {
        match ops.step() {
            Exchange::Moved => Ok(None),
            Exchange::Idle => Err(AGAIN),
            // Kept in flight: retirement reconciles exactly this request.
            Exchange::Done(Err(TIMEOUT)) => { self.timed_out = true; Err(TIMEOUT) }
            Exchange::Done(result) => {
                let request = self.flight.take();
                if result.is_err() { self.fenced = request; }
                result.map(Some)
            }
        }
    }

    fn unit(&mut self, ops: &mut impl Ops) -> Result<Unit, i64> {
        let stage = core::mem::replace(&mut self.stage, Stage::Unstarted);
        let (stage, unit) = match self.advance(ops, stage) {
            Ok(pair) => pair,
            Err((stage, code)) => {
                self.stage = stage;
                return if code == AGAIN { Ok(Unit::Idle) } else { Err(code) };
            }
        };
        self.stage = stage;
        Ok(unit)
    }

    /// One unit. On error the stage that holds the resources is handed back.
    fn advance(&mut self, ops: &mut impl Ops, stage: Stage) -> Result<(Stage, Unit), (Stage, i64)> {
        macro_rules! wait {
            ($stage:expr) => {{
                let stage = $stage;
                match self.reply(ops) {
                    Ok(None) => return Ok((stage, Unit::Moved)),
                    Ok(Some(reply)) => (stage, reply),
                    Err(code) => return Err((stage, code)),
                }
            }};
        }
        match stage {
            Stage::Unstarted => {
                if let Err(code) = self.request(ops, Request::Open) { return Err((Stage::Unstarted, code)); }
                Ok((Stage::Open, Unit::Moved))
            }
            Stage::Open => {
                let (stage, (code, _)) = wait!(Stage::Open);
                if code < 0 { return Err((stage, code)); }
                let handle = code as u64;
                if let Err(code) = self.request(ops, Request::Fstat(handle)) { return Err((Stage::Fstat { handle }, code)); }
                Ok((Stage::Fstat { handle }, Unit::Moved))
            }
            Stage::Fstat { handle } => {
                let (stage, (code, attr)) = wait!(Stage::Fstat { handle });
                if code < 0 { return Err((stage, code)); }
                if attr.len() != ATTR_BYTES { return Err((stage, -5)); }
                let kind = u32::from_le_bytes(attr[..4].try_into().unwrap());
                let length = u64::from_le_bytes(attr[8..16].try_into().unwrap());
                match kind { 1 => {}, 2 => return Err((stage, -21)), _ => return Err((stage, -5)) }
                if length > MAX_IMAGE_BYTES { return Err((stage, -27)); }
                if length == 0 { return Err((stage, -8)); }
                let mut buffer = Vec::new();
                let capacity = CHUNK_BYTES.min(length as usize);
                if buffer.try_reserve_exact(capacity).is_err() { return Err((stage, -12)); }
                buffer.resize(capacity, 0);
                let next = Stage::Prefix { handle, length, buffer, filled: 0 };
                self.read_next(ops, next)
            }
            Stage::Prefix { handle, length, mut buffer, filled } => {
                let (stage, (code, data)) = wait!(Stage::Prefix { handle, length, buffer: core::mem::take(&mut buffer), filled });
                let Stage::Prefix { handle, length, mut buffer, filled } = stage else { unreachable!() };
                let filled = match accept_read(code, &data, &mut buffer, filled) {
                    Ok(filled) => filled,
                    Err(code) => return Err((Stage::Prefix { handle, length, buffer, filled }, code)),
                };
                if filled < buffer.len() {
                    return self.read_next(ops, Stage::Prefix { handle, length, buffer, filled });
                }
                match ops.construct(&buffer, length) {
                    Ok(token) => Ok((Stage::Load { handle, length, token, offset: 0, buffer }, Unit::Moved)),
                    Err(code) => Err((Stage::Prefix { handle, length, buffer, filled }, code)),
                }
            }
            Stage::Load { handle, length, token, offset, mut buffer } => {
                if let Err(code) = ops.load(token, offset, &buffer) {
                    return Err((Stage::Load { handle, length, token, offset, buffer }, code));
                }
                let offset = offset + buffer.len() as u64;
                if offset == length {
                    if !ops.reserves() {
                        return self.publish(ops, handle, token, &[]).map(|(stage, _)| (stage, Unit::Loaded));
                    }
                    if let Err(code) = self.request(ops, Request::Reserve(token)) {
                        return Err((Stage::Reserve { handle, token }, code));
                    }
                    return Ok((Stage::Reserve { handle, token }, Unit::Loaded));
                }
                buffer.resize(CHUNK_BYTES.min((length - offset) as usize), 0);
                let next = Stage::Read { handle, length, token, offset, buffer, filled: 0 };
                self.read_next(ops, next).map(|(stage, _)| (stage, Unit::Loaded))
            }
            Stage::Read { handle, length, token, offset, mut buffer, filled } => {
                let (stage, (code, data)) = wait!(Stage::Read { handle, length, token, offset, buffer: core::mem::take(&mut buffer), filled });
                let Stage::Read { handle, length, token, offset, mut buffer, filled } = stage else { unreachable!() };
                let filled = match accept_read(code, &data, &mut buffer, filled) {
                    Ok(filled) => filled,
                    Err(code) => return Err((Stage::Read { handle, length, token, offset, buffer, filled }, code)),
                };
                if filled < buffer.len() {
                    return self.read_next(ops, Stage::Read { handle, length, token, offset, buffer, filled });
                }
                Ok((Stage::Load { handle, length, token, offset, buffer }, Unit::Moved))
            }
            Stage::Reserve { handle, token } => {
                let (stage, (code, reply)) = wait!(Stage::Reserve { handle, token });
                if code < 0 { return Err((stage, code)); }
                if code != 0 { return Err((stage, -5)); }
                self.publish(ops, handle, token, &reply)
            }
            Stage::Close { child, handle } => match self.reply(ops) {
                Ok(None) => Ok((Stage::Close { child, handle }, Unit::Moved)),
                // An unanswered CLOSE fails the start; retirement reconciles it.
                Err(code @ (AGAIN | TIMEOUT)) => Err((Stage::Close { child, handle }, code)),
                // The synchronous path ignores CLOSE's status, as here.
                Ok(Some(_)) | Err(_) => Ok((Stage::Deliver { child }, Unit::Moved)),
            },
            Stage::Deliver { child } => match ops.deliver() {
                Ok(Delivery::Idle) => Err((Stage::Deliver { child }, AGAIN)),
                // One write per poll: a long record never holds one loop pass.
                Ok(Delivery::Moved) => Ok((Stage::Deliver { child }, Unit::Loaded)),
                Ok(Delivery::Done) => match ops.identify(child) {
                    // A start that becomes ready (delivery and identify done)
                    // at or after its deadline is a failed start.
                    Ok(_) if ops.now() >= self.deadline => Err((Stage::Deliver { child }, TIMEOUT)),
                    Ok(ends) => Ok((Stage::Ready { child, ends }, Unit::Ready)),
                    Err(code) => Err((Stage::Deliver { child }, code)),
                },
                Err(code) => Err((Stage::Deliver { child }, code)),
            },
            Stage::Ready { child, ends } => Ok((Stage::Ready { child, ends }, Unit::Ready)),
            Stage::Failed(code) => Err((Stage::Failed(code), code)),
        }
    }

    fn publish(&mut self, ops: &mut impl Ops, handle: u64, token: u64, reply: &[u8]) -> Result<(Stage, Unit), (Stage, i64)> {
        // Publication never happens at or after the deadline, whatever
        // kernel work (a slow final LOAD) came before it.
        if ops.now() >= self.deadline { return Err((Stage::Reserve { handle, token }, TIMEOUT)); }
        let child = match ops.commit(token, reply) {
            Ok(child) => child,
            Err(code) => return Err((Stage::Reserve { handle, token }, code)),
        };
        ops.published(child);
        if let Err(code) = self.request(ops, Request::Close(handle)) {
            return Err((Stage::Close { child, handle }, code));
        }
        Ok((Stage::Close { child, handle }, Unit::Moved))
    }

    fn read_next(&mut self, ops: &mut impl Ops, stage: Stage) -> Result<(Stage, Unit), (Stage, i64)> {
        let (handle, offset, length) = match &stage {
            Stage::Prefix { handle, buffer, filled, .. } => (*handle, *filled as u64, buffer.len() - filled),
            Stage::Read { handle, offset, buffer, filled, .. } => (*handle, offset + *filled as u64, buffer.len() - filled),
            _ => unreachable!(),
        };
        let length = length.min(CHUNK_BYTES) as u32;
        match self.request(ops, Request::ReadAt { handle, offset, length }) {
            Ok(()) => Ok((stage, Unit::Moved)),
            Err(code) => Err((stage, code)),
        }
    }

    /// End construction with `code` and begin retirement.
    fn fail(&mut self, ops: &mut impl Ops, code: i64) -> Poll {
        self.begin_retirement(ops, code);
        self.reported = true;
        Poll::Failed(code)
    }

    /// Initiate retirement; idempotent. A child already taken by
    /// `complete` is not affected; one ready but not taken is retained.
    pub(crate) fn cancel(&mut self, ops: &mut impl Ops) {
        if self.cleanup.is_none() && !self.completed {
            self.begin_retirement(ops, CANCELLED);
            self.reported = true;
        }
    }

    fn begin_retirement(&mut self, ops: &mut impl Ops, code: i64) {
        let stage = core::mem::replace(&mut self.stage, Stage::Failed(code));
        let mut cleanup = Cleanup { flight: self.flight.take(), started: true, unreconciled: self.timed_out, ..Cleanup::default() };
        match stage {
            Stage::Unstarted => cleanup.started = false,
            Stage::Open | Stage::Failed(_) => {}
            Stage::Fstat { handle } | Stage::Prefix { handle, .. } => cleanup.handle = Some(handle),
            Stage::Load { handle, token, .. } | Stage::Read { handle, token, .. } | Stage::Reserve { handle, token } => {
                // The kernel's answer retires the partial child; never commit.
                ops.abort(token);
                cleanup.handle = Some(handle);
            }
            Stage::Close { child, handle } => {
                ops.retain_failed(child, code);
                cleanup.published = Some(child);
                cleanup.handle = Some(handle);
            }
            Stage::Deliver { child } | Stage::Ready { child, .. } => {
                ops.retain_failed(child, code);
                cleanup.published = Some(child);
            }
        }
        // CLOSE after commit is in flight for this very handle.
        if matches!(cleanup.flight, Some(Request::Close(_))) {
            cleanup.handle = None;
        }
        if let Some(request) = self.fenced {
            cleanup.fenced_request = Some(request);
            // Nothing more can be sent; a handle or OPEN/RESERVE/CLOSE effect stays unconfirmed.
            if let Some(handle) = cleanup.handle.take() { cleanup.unclosed = Some(handle); cleanup.unconfirmed = true; }
            if matches!(request, Request::Open | Request::Reserve(_) | Request::Close(_)) { cleanup.unconfirmed = true; }
        }
        self.cleanup = Some(cleanup);
        self.retire_step(ops);
    }

    /// Drive retirement without waiting. Returns whether anything moved.
    fn retire_step(&mut self, ops: &mut impl Ops) -> bool {
        let Some(cleanup) = self.cleanup.as_mut() else { return false };
        let mut moved = false;
        for _ in 0..UNITS_PER_POLL {
            if let Some(request) = cleanup.flight {
                let step = if cleanup.unreconciled { ops.reconcile() } else { ops.step() };
                match step {
                    Exchange::Moved => { moved = true; continue; }
                    Exchange::Idle => break,
                    Exchange::Done(Err(TIMEOUT)) if !cleanup.unreconciled => { cleanup.unreconciled = true; moved = true; continue; }
                    Exchange::Done(Err(NOT_EXECUTED)) => {
                        // An in-place rebind settled it as never executed:
                        // no effect, so nothing is unconfirmed. A CLOSE
                        // that never ran leaves its handle to close again.
                        moved = true;
                        cleanup.flight = None;
                        cleanup.unreconciled = false;
                        if let Request::Close(handle) = request { cleanup.handle = Some(handle); }
                    }
                    Exchange::Done(Ok((code, payload))) if matches!(request, Request::Custody(_)) => {
                        moved = true;
                        cleanup.flight = None;
                        cleanup.unreconciled = false;
                        // Only a successful, valid answer without the token releases
                        // custody; a refused query is simply asked again.
                        if let Request::Custody(token) = request && custody_released(code, &payload, token) { cleanup.custody = None; }
                        // One custody answer per poll: the row leaves in the server's own time.
                        break;
                    }
                    Exchange::Done(result) => {
                        moved = true;
                        cleanup.flight = None;
                        cleanup.unreconciled = false;
                        // An executed RESERVE (any status) may leave a row in
                        // the server's custody; retirement waits for it.
                        if let (Request::Reserve(token), Ok(_)) = (request, &result) { cleanup.custody = Some(token); }
                        // A successful OPEN names a handle the server holds.
                        if let (Request::Open, Ok((code, _))) = (request, &result)
                            && *code >= 0 { cleanup.handle = Some(*code as u64); }
                        if let Request::Close(_) = request { cleanup.handle = None; }
                        if let Err(code) = result && code != TIMEOUT {
                            cleanup.fenced_request = Some(request);
                            // A fenced channel: nothing more can be sent, and
                            // a handle or the request's effect is unconfirmed.
                            if let Some(handle) = cleanup.handle.take() { cleanup.unclosed = Some(handle); cleanup.unconfirmed = true; }
                            if let Request::Close(handle) = request { cleanup.unclosed = Some(handle); }
                            if matches!(request, Request::Open | Request::Reserve(_) | Request::Close(_)) { cleanup.unconfirmed = true; }
                        }
                    }
                }
            } else if cleanup.unconfirmed {
                // Fenced: the handle stays recorded and is never retried.
                break;
            } else if let Some(token) = cleanup.custody.filter(|_| cleanup.handle.is_none()) {
                let deadline = ops.now().saturating_add(EXCHANGE_TICKS);
                match ops.begin(Request::Custody(token), deadline) {
                    Ok(()) => { cleanup.flight = Some(Request::Custody(token)); moved = true; }
                    Err(_) => { cleanup.unconfirmed = true; moved = true; break; }
                }
            } else if let Some(handle) = cleanup.handle.take() {
                let deadline = ops.now().saturating_add(EXCHANGE_TICKS);
                match ops.begin(Request::Close(handle), deadline) {
                    Ok(()) => { cleanup.flight = Some(Request::Close(handle)); moved = true; }
                    // Refused: this job owns the only conversation, so the
                    // channel is fenced; the handle cannot be closed.
                    Err(_) => { cleanup.unclosed = Some(handle); cleanup.unconfirmed = true; moved = true; break; }
                }
            } else {
                break;
            }
        }
        moved
    }

    pub(crate) fn retirement(&self) -> Option<Retirement> {
        let cleanup = self.cleanup.as_ref()?;
        // Fenced is terminal once nothing is in flight, whatever handle
        // duty is recorded: nothing more can be sent.
        if cleanup.unconfirmed && cleanup.flight.is_none() { return Some(Retirement::FencedUnconfirmed); }
        Some(if cleanup.flight.is_some() || cleanup.handle.is_some() || cleanup.custody.is_some() {
            if cleanup.unreconciled { Retirement::AbortedFsdUnreconciled } else { Retirement::Retiring }
        } else if cleanup.published.is_some() {
            Retirement::PublishedFailedStart
        } else if !cleanup.started {
            Retirement::NothingStarted
        } else {
            Retirement::Aborted
        })
    }

    /// The server-held image handle a fenced retirement could not close.
    // Read by the host tests; natively the record is reported as code 5.
    #[allow(dead_code)]
    pub(crate) fn unclosed(&self) -> Option<u64> { self.cleanup.as_ref().and_then(|c| c.unclosed) }

    /// The child's ends, once, after `Poll::Ready`.
    pub(crate) fn complete(&mut self) -> Result<[u64; 5], i64> {
        match core::mem::replace(&mut self.stage, Stage::Failed(-22)) {
            Stage::Ready { ends, .. } if self.cleanup.is_none() => { self.completed = true; Ok(ends) }
            Stage::Failed(code) => { self.stage = Stage::Failed(code); Err(code) }
            other => { self.stage = other; Err(-11) }
        }
    }

    /// Whether this job still needs polling (not complete, not retired).
    /// The channel was replaced in place (lane fsd-release, contract 2.3):
    /// settle a fenced retirement and resume it on the new channel.
    /// `outcome` is the rebind's settlement of the request the fence cut off
    /// (the reconciled reply, or `NOT_EXECUTED`); `None` when no request was
    /// in flight. A request in flight with no settlement stays unconfirmed.
    /// What was never sent (a refused CLOSE or custody query) is simply
    /// retried: the unclosed handle is closed and custody is queried again.
    pub(crate) fn rebound(&mut self, outcome: Option<Result<(i64, Vec<u8>), i64>>) {
        let Some(cleanup) = self.cleanup.as_mut() else { return };
        if !cleanup.unconfirmed || cleanup.flight.is_some() { return; }
        match (cleanup.fenced_request, outcome) {
            (Some(_), None) => return,
            (Some(Request::Open), Some(Ok((handle, _)))) if handle >= 0 => cleanup.handle = Some(handle as u64),
            (Some(Request::Reserve(token)), Some(Ok(_))) => cleanup.custody = Some(token),
            // An OPEN the server refused opened nothing.
            (Some(Request::Open), Some(Ok((code, _)))) if code < 0 => {}
            // A CLOSE is confirmed only by success or the server no longer
            // knowing the handle; any other status leaves it unconfirmed.
            (Some(Request::Close(handle)), Some(Ok((code, _)))) if code == 0 || code == BAD_HANDLE => {
                if cleanup.unclosed == Some(handle) { cleanup.unclosed = None; }
            }
            (Some(Request::Close(_)), Some(Ok(_))) => return,
            (Some(Request::Close(handle)), Some(Err(NOT_EXECUTED))) => { cleanup.unclosed = Some(handle); }
            // A custody query has no effect: a successful, valid answer without
            // the token releases custody; anything else is asked again.
            (Some(Request::Custody(token)), Some(Ok((code, payload)))) => { if custody_released(code, &payload, token) { cleanup.custody = None; } }
            (Some(_), Some(Err(NOT_EXECUTED))) => {}
            (Some(_), Some(_)) => return,
            (None, _) => {}
        }
        if let Some(handle) = cleanup.unclosed.take() { cleanup.handle = Some(handle); }
        cleanup.fenced_request = None;
        cleanup.unconfirmed = false;
    }

    /// Whether `rebound` has anything to settle: a fenced retirement with
    /// nothing in flight. An unreconciled request takes its settlement
    /// through `reconcile` instead.
    pub(crate) fn fenced(&self) -> bool {
        self.cleanup.as_ref().is_some_and(|cleanup| cleanup.unconfirmed && cleanup.flight.is_none())
    }

    /// Server handles this construction will close itself (excluded from a
    /// rebind's orphan close).
    pub(crate) fn server_handles(&self) -> Vec<u64> {
        let mut handles = Vec::new();
        match &self.stage {
            Stage::Fstat { handle } | Stage::Prefix { handle, .. } | Stage::Load { handle, .. } | Stage::Read { handle, .. }
            | Stage::Reserve { handle, .. } | Stage::Close { handle, .. } => handles.push(*handle),
            _ => {}
        }
        if let Some(cleanup) = &self.cleanup {
            handles.extend(cleanup.handle.iter().chain(cleanup.unclosed.iter()).copied());
            if let Some(Request::Close(handle)) = cleanup.flight.or(cleanup.fenced_request) { handles.push(handle); }
        }
        handles
    }

    pub(crate) fn settled(&self) -> bool {
        match self.retirement() {
            // A fenced retirement is held, not settled: an in-place rebind can
            // still settle it (`rebound`); until then new starts stay refused.
            Some(Retirement::Retiring | Retirement::AbortedFsdUnreconciled | Retirement::FencedUnconfirmed) => false,
            Some(_) => true,
            None => matches!(self.stage, Stage::Ready { .. }),
        }
    }
}

/// A LEASE_CUSTODY reply proves the token released: status 0 and a valid
/// payload that does not list it.
fn custody_released(code: i64, payload: &[u8], token: u64) -> bool {
    code == 0 && !custody_lists(payload, token)
}

const BAD_HANDLE: i64 = -9;

/// Whether a LEASE_CUSTODY payload (`u16` count, then `u64` token, `u64`
/// row, `u8` stage each) lists `token`. A malformed payload counts as
/// listed: custody is never assumed gone.
fn custody_lists(payload: &[u8], token: u64) -> bool {
    let Some(count) = payload.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize) else { return true };
    if payload.len() != 2 + count * 17 { return true; }
    (0..count).any(|index| {
        let at = 2 + index * 17;
        u64::from_le_bytes(payload[at..at + 8].try_into().unwrap()) == token
    })
}

const AGAIN: i64 = -11;
const ATTR_BYTES: usize = 48;
enum Unit { Moved, Loaded, Idle, Ready }

/// A READ_AT reply into `buffer[filled..]`, as `read_exact` accepts it.
fn accept_read(code: i64, data: &[u8], buffer: &mut [u8], filled: usize) -> Result<usize, i64> {
    if code < 0 { return Err(code); }
    let room = buffer.len() - filled;
    let count = data.len().min(room);
    if count == 0 { return Err(-5); }
    buffer[filled..filled + count].copy_from_slice(&data[..count]);
    Ok(filled + count)
}
