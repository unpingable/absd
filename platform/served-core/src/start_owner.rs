//! #234: the one session start sshd constructs across loop passes, and a
//! refused or cancelled one whose retirement is still being driven. Generic
//! over the construction so the host tests drive this owner with the real
//! runtime stage machine (runtime/src/spawn_stages.rs); on ABSD the
//! construction is std's `PendingChild` (absd.rs).
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;
use std::time::Instant;

use crate::conn::{Cancelled, Command, PendingStart};
use crate::launch::{Launch, Profile, Source};
use crate::session_owner::{Admitted, Queued};
use crate::presentation::{NOUN, RESTARTS};
use crate::tty::Terminal;

/// A construction entered the resumable stage machine or already settled
/// during begin. Preparation refusals arrive as the caller's outer error.
pub type BeginResult<K, P, C> = Result<(P, K), io::Result<C>>;

/// The runtime's retirement states (std `os::absd::process::Retirement`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retire { Retiring, NothingStarted, Aborted, Unreconciled, PublishedFailedStart, FencedUnconfirmed }

pub enum Step { Pending(bool), Ready, Failed(io::Error) }

/// A resumable construction. No method waits.
pub trait Construction {
    type Started;
    fn poll(&mut self) -> Step;
    /// After `Step::Ready` only.
    fn complete(self) -> io::Result<Self::Started>;
    fn cancel(&mut self) -> Option<Retire>;
    /// Advances retirement without waiting. Only `Starts::drive` (and the
    /// hand-over record in it) asks; every other reader sees the state
    /// `drive` last observed, so no observer can advance or consume it.
    fn retirement(&self) -> Option<Retire>;
    /// The file-server channel was replaced in place: settle a fenced
    /// retirement from the server's record and resume it (lane fsd-release).
    fn rebound(&mut self);
}

/// The main loop's wait after a pass: `None` runs the next pass at once,
/// otherwise the ticks to sleep at most. A start that moved counts as work
/// done (its next piece may be ready now), and a start or retirement still
/// outstanding keeps the one-tick lifecycle/deadline cadence. Its synchronous
/// file-server replies keep that same cadence rather than joining the common
/// readiness set.
pub fn pass_wait(moved: bool, start_moved: bool, prompt: bool, starts_outstanding: bool, idle_ticks: u64) -> Option<u64> {
    if moved || start_moved { return None; }
    Some(if prompt || starts_outstanding { 1 } else { idle_ticks })
}

/// What an in-place control-channel rebind reported (lane fsd-release,
/// RELEASE-CONTRACT.md 3.5): the new transport's generation, how the
/// pending request was settled, a reservation token the server may still
/// hold, and the new standby's generation once recycled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rebound {
    pub generation: u64,
    pub outcome: &'static str,
    /// Reservation tokens the server may still hold.
    pub custody: Vec<u64>,
    pub recycled: Option<u64>,
    /// Handles of the old channel not yet confirmed closed.
    pub orphans_open: usize,
}

/// Why a rebind changed nothing, or why nothing can be trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryError { Refused(String), Contradiction(String) }

/// The runtime's rebind refusal codes as typed errors.
pub const CONTRADICTION: i64 = -141;
pub fn recovery_error(code: i64) -> RecoveryError {
    match code {
        CONTRADICTION => RecoveryError::Contradiction(format!("the file server replaced a channel generation {NOUN} does not know")),
        -2 => RecoveryError::Refused("no standby control channel".into()),
        -16 => RecoveryError::Refused("the file server could not list the old channel's work exactly; try again".into()),
        -110 | -11 => RecoveryError::Refused("the file server has not answered the rebind yet; run fsd-rebind again".into()),
        code => RecoveryError::Refused(format!("the file server refused the rebind ({code})")),
    }
}

/// The file-server side of recovery. Every method makes at most one bounded
/// exchange on sshd's own channel.
pub trait Recovery {
    /// Replace the control channel's transport with the standby and settle
    /// the pending request exactly. `Err` names why nothing changed (or, for
    /// a contradiction, why nothing can be trusted).
    fn rebind(&mut self) -> Result<Rebound, RecoveryError>;
    /// Make the retired pair the standby again; its generation.
    fn recycle(&mut self) -> Result<u64, String>;
    /// Whether the server still lists this reservation token in custody.
    fn custody_listed(&mut self, token: u64) -> Result<bool, String>;
    /// Retry closing the old channel's orphans; how many stay unconfirmed.
    fn close_orphans(&mut self) -> usize;
}

/// Custody checks and recycle retries run at most this often.
pub const MAINTAIN_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// How long a queued start may wait for its turn (DESIGN-B1.md), counted
/// from queueing to promotion; it equals sshd's login grace. A start
/// promoted near the limit then constructs for up to `CONSTRUCTION_TICKS`,
/// so a client can wait up to that much longer for its program in all.
pub const WAIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long a local console start stays due after its last busy refusal
/// (#288 R2-2). The console asks again on every pass (a tick or so apart)
/// while it waits, so this only matters once it stops asking: a console that
/// went away holds remote starts back for at most this long.
pub const LOCAL_DUE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

pub struct Starts<K, P, C, R = ()> {
    job: Option<Job<K, P, C>>,
    /// Starts that found the owner busy, in arrival order (DESIGN-B1.md).
    /// They hold nothing but their request until promoted.
    waiting: VecDeque<Waiting<R, C>>,
    retiring: Option<Retiring<K>>,
    next: u64,
    /// `SSH SESSION START SETTLED` records emitted, and the last one: each
    /// start emits exactly one, when its fate is known.
    pub settled_count: u64,
    pub last_settled: Option<(u64, &'static str)>,
    /// A retirement ended with the file-server channel fenced: no later
    /// construction can be served, and that is said rather than retried.
    fenced: bool,
    /// When the fence was seen, for `condition`.
    fenced_at: Option<Instant>,
    /// A rebind settled a RESERVE as executed: starts stay refused until the
    /// server no longer lists its token (contract 2.3), and since when.
    custody: Vec<(u64, Instant)>,
    /// Handles of the old channel not yet confirmed closed: starts stay refused.
    orphans: usize,
    orphans_at: Option<Instant>,
    /// The retired pair is not yet the standby again.
    recycle_pending: bool,
    /// A rebind contradicted this process's record: refused for good.
    contradicted: bool,
    last_maintained: Option<Instant>,
    /// A fence is rebound automatically once (contract 3.5(a)); after that
    /// only an administrator's `fsd-rebind` retries.
    auto_rebind_tried: bool,
    /// #288 R2-2: a local console start was refused as busy and is due at
    /// the next idle point, ahead of every queued remote start; until when
    /// (`LOCAL_DUE_GRACE` after its last refusal).
    local_due: Option<Instant>,
}
/// A refused or cancelled construction still retiring. Its SETTLED record
/// waits for the retirement's verdict: `refused` or `cancelled` once it is
/// retired with evidence, `uncertain` as soon as it is unreconciled or
/// fenced (never relabelled afterwards).
struct Retiring<K> {
    construction: K, id: u64, origin: &'static str, settled: bool,
    /// The retirement state `drive` last observed.
    state: Option<Retire>,
    /// Since when it has been unreconciled.
    unreconciled_at: Option<Instant>,
}
struct Waiting<R, C> {
    id: u64,
    request: Option<R>,
    since: Instant,
    /// Refused without ever being constructed (a hold, or the wait limit).
    outcome: Option<io::Result<C>>,
}
struct Job<K, P, C> {
    id: u64,
    prepared: Option<P>,
    construction: Option<K>,
    cancelled: bool,
    /// Settled, for the admitting connection to take.
    outcome: Option<io::Result<C>>,
}
impl<K, P, C, R> Default for Starts<K, P, C, R> {
    fn default() -> Self {
        Self { job: None, waiting: VecDeque::new(), retiring: None, next: 0, settled_count: 0, last_settled: None, fenced: false, fenced_at: None,
            custody: Vec::new(), orphans: 0, orphans_at: None, recycle_pending: false, contradicted: false, last_maintained: None, auto_rebind_tried: false,
            local_due: None }
    }
}

impl<K, P, C, R> Starts<K, P, C, R> {
    fn settle(&mut self, id: u64, word: &'static str, detail: &str) {
        self.settled_count += 1;
        self.last_settled = Some((id, word));
        info!("SSH SESSION START SETTLED id={id} outcome={word}{detail}");
    }
}

impl<K: Construction + 'static, P: 'static, C: 'static, R: 'static> Starts<K, P, C, R> {

    /// What holds new starts back, and since when, as drive last saw it:
    /// `fenced` (until sshd restarts) or `unreconciled` (until the file
    /// server's late reply is read). A plain read; never lifted by time.
    pub fn condition(&self) -> Option<(&'static str, Instant)> {
        if let Some(at) = self.fenced_at.filter(|_| self.fenced) { return Some((if self.contradicted { "contradicted" } else { "fenced" }, at)); }
        if let Some(at) = self.retiring.as_ref().and_then(|r| r.unreconciled_at.filter(|_| r.state == Some(Retire::Unreconciled))) {
            return Some(("unreconciled", at));
        }
        self.custody.first().map(|(_, at)| *at).or(self.orphans_at.filter(|_| self.orphans > 0)).map(|at| ("settling", at))
    }

    /// The management `status` line for session starts: what holds new
    /// starts back and for how long, else idle or starting. A plain read;
    /// existing sessions and management words are unaffected by any hold.
    pub fn status(&self, now: Instant) -> String {
        match self.condition() {
            Some((word, at)) => {
                let ms = now.saturating_duration_since(at).as_millis();
                let until = match word {
                    "fenced" => "an administrator runs fsd-rebind",
                    "contradicted" => RESTARTS,
                    "settling" => "the file server releases an earlier start's reservation and the old channel's handles are confirmed closed",
                    _ => "the file server answers or an administrator runs fsd-rebind",
                };
                format!("held {word} for {ms} ms; new sessions are refused until {until}")
            }
            None if self.idle() && self.waiting.is_empty() => "idle".to_string(),
            None if self.waiting.is_empty() => "a session is starting".to_string(),
            None => format!("a session is starting; {} more queued", self.waiting.len()),
        }
    }

    /// No start and no retirement in progress. A fenced retirement held for
    /// rebind counts as idle here (it waits on an administrator or the
    /// automatic rebind, not on the loop); `refusal` still refuses starts.
    pub fn idle(&self) -> bool {
        self.job.is_none() && self.retiring.as_ref().is_none_or(|r| r.state == Some(Retire::FencedUnconfirmed))
    }

    /// A start or retirement in progress, or a start queued behind one.
    pub fn outstanding(&self) -> bool { !self.idle() || !self.waiting.is_empty() }

    /// Why any start, resumable or synchronous, is refused now. One
    /// construction per process: the synchronous `spawn`, `spawn_local` and
    /// unaccounted starts check this too, and they never overtake a queued
    /// start. A resumable start asks `hold` instead and queues when busy.
    pub fn refusal(&self) -> Option<io::Error> {
        if let Some(hold) = self.hold() { return Some(hold); }
        if !self.idle() || !self.waiting.is_empty() || self.local_pending(Instant::now()) {
            return Some(io::Error::new(io::ErrorKind::WouldBlock, "another session is starting; try again shortly"));
        }
        None
    }

    /// #288 R2-2: why a local console start is refused now. It waits only
    /// for the construction or retirement already in flight, never for
    /// queued remote starts: while one is in flight the start is refused as
    /// busy (`local_console::StartBusy`) and becomes due, so `promote` hands
    /// no queued start the next idle point and the console's retry on its
    /// next pass takes it. That wait is bounded by the construction in
    /// flight (`CONSTRUCTION_TICKS`), plus the retirement of a start refused
    /// meanwhile. A terminal hold refuses local starts too, by name: sshd
    /// has one file-server channel, and no wait here ends a hold.
    pub fn local_refusal(&mut self, now: Instant) -> Option<io::Error> {
        if let Some(hold) = self.hold() { return Some(hold); }
        if self.idle() { return None; }
        if self.local_due.is_none() {
            info!("SSH LOCAL START DUE queued={} in_flight={}", self.waiting.len(), self.job.as_ref().map_or("retiring", |_| "start"));
        }
        self.local_due = Some(now + LOCAL_DUE_GRACE);
        Some(io::Error::new(io::ErrorKind::WouldBlock, crate::local_console::StartBusy))
    }

    /// The local start was taken (it ran, whatever its outcome).
    pub fn local_taken(&mut self) {
        if self.local_due.take().is_some() { info!("SSH LOCAL START TAKEN queued={}", self.waiting.len()); }
    }

    /// The console gave the due start up (Ctrl-C, or its sessions ended):
    /// remote starts get the next turn at once instead of after the grace.
    pub fn local_cancelled(&mut self) {
        if self.local_due.take().is_some() { info!("SSH LOCAL START DUE CANCELLED queued={}", self.waiting.len()); }
    }

    /// A local start is due and its console is still asking.
    pub fn local_pending(&self, now: Instant) -> bool { self.local_due.is_some_and(|until| now < until) }

    /// Whether a new remote start must queue: something is outstanding, or a
    /// local start is due for the next idle point.
    pub fn remote_must_queue(&self, now: Instant) -> bool { self.outstanding() || self.local_pending(now) }

    /// The terminal holds only: states that no wait in this process ends
    /// (an administrator, the file server's late reply, or a restart does).
    pub fn hold(&self) -> Option<io::Error> {
        let refuse = |text: &str| Some(io::Error::new(io::ErrorKind::WouldBlock, text.to_string()));
        if self.fenced {
            return refuse("the file-server channel failed during an earlier session start; new sessions cannot start");
        }
        if self.retiring.as_ref().is_some_and(|r| r.state == Some(Retire::Unreconciled)) {
            return refuse("the file server has not answered an earlier session start; new sessions are refused until it does");
        }
        if !self.custody.is_empty() {
            return refuse("the file server still holds an earlier session start's reservation; new sessions are refused until it releases it");
        }
        if self.orphans > 0 {
            return refuse("handles of the replaced file-server channel are not yet confirmed closed; new sessions are refused until they are");
        }
        if self.retiring.as_ref().is_some_and(|r| r.state == Some(Retire::FencedUnconfirmed)) {
            return refuse("an earlier session start is still settling after the file-server channel was replaced");
        }
        None
    }

    /// Queue a start that found the owner busy (DESIGN-B1.md). The ticket
    /// polls `None` until the start is promoted and settles, or is refused
    /// while waiting (a hold, or `WAIT_LIMIT`).
    pub fn queue(starts: &Rc<RefCell<Self>>, request: R) -> Box<dyn PendingStart<C>> {
        let mut owner = starts.borrow_mut();
        owner.next += 1;
        let id = owner.next;
        let ahead = owner.waiting.len() + usize::from(!owner.idle());
        owner.waiting.push_back(Waiting { id, request: Some(request), since: Instant::now(), outcome: None });
        info!("SSH SESSION START QUEUED id={id} ahead={ahead}");
        Box::new(Ticket { starts: starts.clone(), id, done: false })
    }

    /// One pass of the queue: refuse every waiting start when a hold is set
    /// or its wait is over, then, once the owner is idle, hand the oldest
    /// unrefused start back to the backend to construct under its own id
    /// (`admit_as`, or `refuse_as` when its preparation is refused).
    pub fn promote(starts: &Rc<RefCell<Self>>, now: Instant, limit: std::time::Duration) -> Option<(u64, R)> {
        let mut owner = starts.borrow_mut();
        let hold = owner.hold().map(|error| error.to_string());
        let mut refused = Vec::new();
        for waiting in owner.waiting.iter_mut().filter(|w| w.outcome.is_none()) {
            let text = match &hold {
                Some(text) => text.clone(),
                None if now.saturating_duration_since(waiting.since) > limit =>
                    format!("no session start slot within {} s; try again", limit.as_secs()),
                None => continue,
            };
            waiting.request = None;
            waiting.outcome = Some(Err(io::Error::new(io::ErrorKind::WouldBlock, text)));
            refused.push(waiting.id);
        }
        for id in refused { owner.settle(id, "refused", " queued=true"); }
        if hold.is_some() || !owner.idle() || owner.job.is_some() { return None; }
        // R2-2: the next idle point belongs to a due local start.
        if let Some(until) = owner.local_due {
            if now < until { return None; }
            owner.local_due = None;
            info!("SSH LOCAL START DUE LAPSED");
        }
        let at = owner.waiting.iter().position(|w| w.outcome.is_none())?;
        let waiting = owner.waiting.remove(at).expect("found above");
        info!("SSH SESSION START PROMOTED id={} waited_ms={}", waiting.id, now.saturating_duration_since(waiting.since).as_millis());
        Some((waiting.id, waiting.request.expect("an unrefused waiting start holds its request")))
    }

    /// Install a promoted start's construction under its queued id.
    pub fn admit_as(starts: &Rc<RefCell<Self>>, id: u64, prepared: P, construction: K) {
        let mut owner = starts.borrow_mut();
        owner.job = Some(Job { id, prepared: Some(prepared), construction: Some(construction), cancelled: false, outcome: None });
        info!("SSH SESSION START PENDING id={id}");
    }

    /// A promoted start whose preparation or construction was refused
    /// before anything was built: its ticket takes this outcome.
    pub fn refuse_as(starts: &Rc<RefCell<Self>>, id: u64, outcome: io::Result<C>) {
        let mut owner = starts.borrow_mut();
        let word = if outcome.is_ok() { "ready" } else { "refused" };
        owner.settle(id, word, " queued=true");
        owner.job = Some(Job { id, prepared: None, construction: None, cancelled: false, outcome: Some(outcome) });
    }

    /// A settlement read found CONTROL permanently fenced. Leave live
    /// constructions and their late replies to drive. A fenced retirement
    /// uses the same custody, orphan and recycle bookkeeping as fsd-rebind.
    pub fn rebind_for_settlement(&mut self, recovery: &mut dyn Recovery, now: Instant) -> Result<(), i64> {
        if self.contradicted || !self.idle() {
            return Err(-116);
        }
        self.replace_control(recovery, now).map(|_| ()).map_err(|_| -116)
    }

    fn replace_control(&mut self, recovery: &mut dyn Recovery, now: Instant) -> Result<(u64, &'static str), RecoveryError> {
        match recovery.rebind() {
            Ok(rebound) => {
                info!("SSH START REBIND generation={} outcome={} custody={:?} recycled={:?} orphans_open={}", rebound.generation, rebound.outcome, rebound.custody, rebound.recycled, rebound.orphans_open);
                self.fenced = false;
                self.fenced_at = None;
                for token in rebound.custody { self.custody.push((token, now)); }
                self.orphans = rebound.orphans_open;
                self.orphans_at = (self.orphans > 0).then_some(now);
                self.recycle_pending = rebound.recycled.is_none();
                if let Some(retiring) = self.retiring.as_mut() { retiring.construction.rebound(); }
                Ok((rebound.generation, rebound.outcome))
            }
            Err(RecoveryError::Contradiction(reason)) => {
                info!("SSH START REBIND contradiction: {reason}");
                self.fenced = true;
                self.contradicted = true;
                self.fenced_at.get_or_insert(now);
                Err(RecoveryError::Contradiction(reason))
            }
            Err(error) => Err(error),
        }
    }

    /// The management word `fsd-rebind` (RELEASE-CONTRACT.md 3.5(b)/(c)):
    /// only while starts are held fenced or unreconciled. On success the
    /// fence lifts; an unreconciled retirement then settles from the
    /// server's record on its next drive, and an executed RESERVE keeps
    /// starts refused until its token leaves custody.
    pub fn rebind(&mut self, recovery: &mut dyn Recovery, now: Instant) -> (String, u32) {
        let held = match self.condition() {
            Some(("fenced" | "unreconciled", _)) => true,
            Some(("contradicted", _)) => return (format!("fsd-rebind: refused: an earlier rebind contradicted {NOUN}'s record; {NOUN} must restart\n"), 1),
            _ => false,
        };
        if !held { return ("fsd-rebind: refused: session starts are not held fenced or unreconciled\n".into(), 1); }
        match recovery.rebind() {
            Ok(rebound) => {
                info!("SSH START REBIND generation={} outcome={} custody={:?} recycled={:?} orphans_open={}", rebound.generation, rebound.outcome, rebound.custody, rebound.recycled, rebound.orphans_open);
                self.fenced = false;
                self.fenced_at = None;
                for token in rebound.custody { self.custody.push((token, now)); }
                self.orphans = rebound.orphans_open;
                self.orphans_at = (self.orphans > 0).then_some(now);
                self.recycle_pending = rebound.recycled.is_none();
                // A fenced retirement is settled from the record and resumed;
                // `drive` carries it to its verdict.
                if let Some(retiring) = self.retiring.as_mut() { retiring.construction.rebound(); }
                let pending = if !self.custody.is_empty() || self.orphans > 0 {
                    format!("; starts resume once the file server releases its reservation and {} old handle(s) are confirmed closed", self.orphans)
                } else { String::new() };
                (format!("fsd-rebind: control channel replaced (generation {}); the held request was {}{pending}\n", rebound.generation, rebound.outcome), 0)
            }
            Err(RecoveryError::Contradiction(reason)) => {
                info!("SSH START REBIND contradiction: {reason}");
                self.fenced = true;
                self.contradicted = true;
                self.fenced_at.get_or_insert(now);
                (format!("fsd-rebind: contradiction: {reason}; new sessions stay refused until {RESTARTS}\n"), 1)
            }
            Err(RecoveryError::Refused(reason)) => (format!("fsd-rebind: refused: {reason}\n"), 1),
        }
    }

    /// Custody checks and recycle retries after a rebind, at most once per
    /// `MAINTAIN_EVERY`. Returns whether anything changed.
    pub fn maintain(&mut self, recovery: &mut dyn Recovery, now: Instant) -> bool {
        // 3.5(a): a fenced channel is rebound at once, once. Unreconciled
        // starts wait for an administrator (3.5(b)).
        if self.fenced && !self.contradicted && !self.auto_rebind_tried {
            self.auto_rebind_tried = true;
            let (text, code) = self.rebind(recovery, now);
            info!("SSH START AUTO REBIND code={code} {}", text.trim_end());
            return true;
        }
        if self.custody.is_empty() && self.orphans == 0 && !self.recycle_pending { return false; }
        if self.last_maintained.is_some_and(|at| now.saturating_duration_since(at) < MAINTAIN_EVERY) { return false; }
        self.last_maintained = Some(now);
        let mut changed = false;
        let before = self.custody.len();
        self.custody.retain(|&(token, _)| {
            let released = recovery.custody_listed(token) == Ok(false);
            if released { info!("SSH START CUSTODY RELEASED token={token}"); }
            !released
        });
        changed |= self.custody.len() != before;
        if self.orphans > 0 {
            let left = recovery.close_orphans();
            if left != self.orphans { info!("SSH START ORPHANS open={left}"); changed = true; }
            self.orphans = left;
        }
        if self.recycle_pending && let Ok(generation) = recovery.recycle() {
            info!("SSH START STANDBY RECYCLED generation={generation}");
            self.recycle_pending = false;
            changed = true;
        }
        changed
    }

    pub fn admit(starts: &Rc<RefCell<Self>>, prepared: P, construction: K) -> Box<dyn PendingStart<C>> {
        let mut owner = starts.borrow_mut();
        owner.next += 1;
        let id = owner.next;
        owner.job = Some(Job { id, prepared: Some(prepared), construction: Some(construction), cancelled: false, outcome: None });
        info!("SSH SESSION START PENDING id={id}");
        Box::new(Ticket { starts: starts.clone(), id, done: false })
    }

    /// Advance the pending start and any retirement once, without waiting.
    /// `finish` settles a start with its preparation (and never waits).
    pub fn drive(starts: &Rc<RefCell<Self>>, mut finish: impl FnMut(P, io::Result<K::Started>) -> io::Result<C>) -> bool {
        let mut moved = false;
        {
            let mut owner = starts.borrow_mut();
            if let Some(retiring) = owner.retiring.as_mut() {
                let state = retiring.construction.retirement();
                retiring.state = state;
                if state == Some(Retire::Unreconciled) { retiring.unreconciled_at.get_or_insert_with(Instant::now); }
                let word = match state {
                    _ if retiring.settled => None,
                    Some(Retire::Retiring) => None,
                    Some(Retire::Unreconciled | Retire::FencedUnconfirmed) => Some("uncertain"),
                    _ => Some(retiring.origin),
                };
                let id = retiring.id;
                if word.is_some() { retiring.settled = true; }
                if let Some(word) = word { owner.settle(id, word, ""); moved = true; }
                if state == Some(Retire::FencedUnconfirmed) {
                    // Held for an in-place rebind, never retired here.
                    if !owner.fenced { owner.fenced = true; owner.fenced_at = Some(Instant::now()); moved = true; }
                } else if !matches!(state, Some(Retire::Retiring | Retire::Unreconciled)) {
                    info!("SSH SESSION START RETIRED id={id} state={state:?}");
                    owner.retiring = None;
                    moved = true;
                }
            }
        }
        let mut owner = starts.borrow_mut();
        let Some(job) = owner.job.as_mut() else { return moved };
        if job.outcome.is_some() { return moved; }
        let settled = if job.cancelled {
            None
        } else {
            match job.construction.as_mut().map(Construction::poll) {
                Some(Step::Pending(m)) => return moved | m,
                Some(Step::Ready) => Some(job.construction.take().expect("polled above").complete()),
                Some(Step::Failed(error)) => Some(Err(error)),
                None => Some(Err(io::Error::other("session start has no construction"))),
            }
        };
        let id = job.id;
        let prepared = job.prepared.take().expect("an unsettled start holds its preparation");
        let construction = job.construction.take();
        let cancelled = job.cancelled;
        if cancelled { owner.job = None; }
        drop(owner);
        let ready = matches!(settled, Some(Ok(_)));
        let outcome = finish(prepared, settled.unwrap_or_else(|| Err(io::Error::other("cancelled"))));
        let mut owner = starts.borrow_mut();
        let origin = if cancelled { "cancelled" } else { "refused" };
        match construction {
            // Not ready: the verdict waits for the retirement (`drive`, above).
            Some(construction) => {
                let state = construction.retirement();
                info!("SSH SESSION START REFUSED id={id} retirement={state:?}");
                let unreconciled_at = (state == Some(Retire::Unreconciled)).then(Instant::now);
                owner.retiring = Some(Retiring { construction, id, origin, settled: false, state, unreconciled_at });
            }
            None if ready => owner.settle(id, "ready", if outcome.is_err() { " installed=false" } else { "" }),
            None => owner.settle(id, origin, ""),
        }
        if !cancelled && let Some(job) = owner.job.as_mut() {
            job.outcome = Some(outcome);
        }
        true
    }
}

pub enum Preparation {
    Admitted(Admitted),
    Launch(Launch),
}

impl From<Preparation> for Admitted {
    fn from(preparation: Preparation) -> Self {
        let Preparation::Admitted(admitted) = preparation else {
            unreachable!()
        };
        admitted
    }
}

impl From<Preparation> for Launch {
    fn from(preparation: Preparation) -> Self {
        let Preparation::Launch(launch) = preparation else {
            unreachable!()
        };
        launch
    }
}

pub trait RemoteQueued {
    fn command(&self) -> &Command;
    fn terminal(&self) -> Option<&Terminal>;
    fn prepare<O>(
        self,
        command: &Command,
        profile: Profile,
        construct: impl FnOnce(Preparation) -> io::Result<O>,
    ) -> io::Result<O>;
}

impl RemoteQueued for Queued {
    fn command(&self) -> &Command { &self.command }
    fn terminal(&self) -> Option<&Terminal> { self.terminal.as_ref() }
    fn prepare<O>(
        self,
        command: &Command,
        profile: Profile,
        construct: impl FnOnce(Preparation) -> io::Result<O>,
    ) -> io::Result<O> {
        self.reserved.prepare(command, profile, |admitted| {
            construct(Preparation::Admitted(admitted))
        })
    }
}

impl RemoteQueued for crate::launch::Queued {
    fn command(&self) -> &Command { &self.command }
    fn terminal(&self) -> Option<&Terminal> { self.terminal.as_ref() }
    fn prepare<O>(
        self,
        command: &Command,
        profile: Profile,
        construct: impl FnOnce(Preparation) -> io::Result<O>,
    ) -> io::Result<O> {
        Source::Remote(self.session).prepare(command, profile, |launch| {
            construct(Preparation::Launch(launch))
        })
    }
}

/// The admitting connection's handle on its start. Dropping it cancels.
impl<K: Construction + 'static, P: 'static, C: 'static, R: RemoteQueued + 'static> Starts<K, P, C, R> {
    /// Promote one remote request. Build its profile from the current boot
    /// facts, then check its captured context before the backend prepares it.
    pub fn promote_remote<B, T: From<Preparation>>(
        starts: &Rc<RefCell<Self>>,
        now: Instant,
        backend: &mut B,
        profile: impl FnOnce(&B, &Command, Option<&Terminal>) -> io::Result<(Vec<String>, Profile)>,
        construct: impl FnOnce(&mut B, &Command, Option<&Terminal>, Vec<String>, T)
            -> io::Result<BeginResult<K, P, C>>,
    ) -> bool {
        let Some((id, queued)) = Self::promote(starts, now, WAIT_LIMIT) else {
            return false;
        };
        let command = queued.command().clone();
        let terminal = queued.terminal().cloned();
        let outcome = profile(backend, &command, terminal.as_ref()).and_then(|(argv, profile)| {
            queued.prepare(&command, profile, |preparation| {
                construct(backend, &command, terminal.as_ref(), argv, T::from(preparation))
            })
        });
        match outcome {
            Ok(Ok((prepared, construction))) => Self::admit_as(starts, id, prepared, construction),
            Ok(Err(settled)) => Self::refuse_as(starts, id, settled),
            Err(error) => Self::refuse_as(starts, id, Err(error)),
        }
        true
    }
}

struct Ticket<K: Construction, P, C, R> { starts: Rc<RefCell<Starts<K, P, C, R>>>, id: u64, done: bool }
impl<K: Construction, P, C, R> PendingStart<C> for Ticket<K, P, C, R> {
    fn poll(&mut self) -> Option<io::Result<C>> {
        if self.done { return None; }
        let mut owner = self.starts.borrow_mut();
        if let Some(at) = owner.waiting.iter().position(|w| w.id == self.id) {
            owner.waiting[at].outcome.as_ref()?;
            let outcome = owner.waiting.remove(at).and_then(|w| w.outcome).expect("checked above");
            self.done = true;
            return Some(outcome);
        }
        let Some(job) = owner.job.as_mut().filter(|job| job.id == self.id) else {
            self.done = true;
            return Some(Err(io::Error::other("session start lost its owner")));
        };
        let outcome = job.outcome.take()?;
        owner.job = None;
        self.done = true;
        Some(outcome)
    }
    fn cancel(&mut self) -> Cancelled {
        if self.done { return Cancelled::Retired; }
        self.done = true;
        let mut owner = self.starts.borrow_mut();
        if let Some(at) = owner.waiting.iter().position(|w| w.id == self.id) {
            // Nothing was built for a waiting start: leaving the queue is all.
            let waiting = owner.waiting.remove(at).expect("found above");
            if waiting.outcome.is_none() {
                info!("SSH SESSION START DEQUEUED id={}", self.id);
                owner.settle(self.id, "cancelled", " queued=true");
            }
            return Cancelled::Retired;
        }
        let Some(job) = owner.job.as_mut().filter(|job| job.id == self.id) else { return Cancelled::Retired };
        if let Some(outcome) = job.outcome.take() {
            owner.job = None;
            drop(owner);
            // Completed but never installed: its child is ended as any
            // session child is (its drop), not assumed gone.
            return if outcome.is_ok() { Cancelled::Pending } else { Cancelled::Retired };
        }
        job.cancelled = true;
        let state = job.construction.as_mut().and_then(|k| k.cancel());
        info!("SSH SESSION START CANCEL id={} state={state:?}", self.id);
        match state {
            None | Some(Retire::NothingStarted | Retire::Aborted) => Cancelled::Retired,
            Some(Retire::Unreconciled | Retire::FencedUnconfirmed) => Cancelled::Uncertain,
            Some(Retire::Retiring | Retire::PublishedFailedStart) => Cancelled::Pending,
        }
    }
}
impl<K: Construction, P, C, R> Drop for Ticket<K, P, C, R> {
    /// Initiates retirement; `drive` continues it. Never waits.
    fn drop(&mut self) { if !self.done { let _ = PendingStart::cancel(self); } }
}
