//! #234: the one session start sshd constructs across loop passes, and a
//! refused or cancelled one whose retirement is still being driven. Generic
//! over the construction so the host tests drive this owner with the real
//! runtime stage machine (runtime/src/spawn_stages.rs); on ABSD the
//! construction is std's `PendingChild` (absd.rs).
use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::time::Instant;

use crate::conn::{Cancelled, PendingStart};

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
/// outstanding wakes the loop after one tick rather than the idle cadence:
/// replies from the file server raise no network event.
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
        CONTRADICTION => RecoveryError::Contradiction("the file server replaced a channel generation sshd does not know".into()),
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

pub struct Starts<K, P, C> {
    job: Option<Job<K, P, C>>,
    retiring: Option<Retiring<K>>,
    next: u64,
    /// `SSH SESSION START SETTLED` records emitted, and the last one: each
    /// start emits exactly one, when its fate is known.
    pub(crate) settled_count: u64,
    pub(crate) last_settled: Option<(u64, &'static str)>,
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
struct Job<K, P, C> {
    id: u64,
    prepared: Option<P>,
    construction: Option<K>,
    cancelled: bool,
    /// Settled, for the admitting connection to take.
    outcome: Option<io::Result<C>>,
}
impl<K, P, C> Default for Starts<K, P, C> {
    fn default() -> Self {
        Self { job: None, retiring: None, next: 0, settled_count: 0, last_settled: None, fenced: false, fenced_at: None,
            custody: Vec::new(), orphans: 0, orphans_at: None, recycle_pending: false, contradicted: false, last_maintained: None, auto_rebind_tried: false }
    }
}

impl<K: Construction + 'static, P: 'static, C: 'static> Starts<K, P, C> {
    fn settle(&mut self, id: u64, word: &'static str, detail: &str) {
        self.settled_count += 1;
        self.last_settled = Some((id, word));
        info!("SSH SESSION START SETTLED id={id} outcome={word}{detail}");
    }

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
                    "contradicted" => "sshd restarts",
                    "settling" => "the file server releases an earlier start's reservation and the old channel's handles are confirmed closed",
                    _ => "the file server answers or an administrator runs fsd-rebind",
                };
                format!("held {word} for {ms} ms; new sessions are refused until {until}")
            }
            None if self.idle() => "idle".to_string(),
            None => "a session is starting".to_string(),
        }
    }

    /// No start and no retirement in progress. A fenced retirement held for
    /// rebind counts as idle here (it waits on an administrator or the
    /// automatic rebind, not on the loop); `refusal` still refuses starts.
    pub fn idle(&self) -> bool {
        self.job.is_none() && self.retiring.as_ref().is_none_or(|r| r.state == Some(Retire::FencedUnconfirmed))
    }

    /// Why any start, resumable or synchronous, is refused now. One
    /// construction per process: the synchronous `spawn`, `spawn_local` and
    /// unaccounted starts check this too.
    pub fn refusal(&self) -> Option<io::Error> {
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
        if !self.idle() { return refuse("another session is starting; try again shortly"); }
        None
    }

    /// The management word `fsd-rebind` (RELEASE-CONTRACT.md 3.5(b)/(c)):
    /// only while starts are held fenced or unreconciled. On success the
    /// fence lifts; an unreconciled retirement then settles from the
    /// server's record on its next drive, and an executed RESERVE keeps
    /// starts refused until its token leaves custody.
    pub fn rebind(&mut self, recovery: &mut dyn Recovery, now: Instant) -> (String, u32) {
        let held = match self.condition() {
            Some(("fenced" | "unreconciled", _)) => true,
            Some(("contradicted", _)) => return ("fsd-rebind: refused: an earlier rebind contradicted sshd's record; sshd must restart\n".into(), 1),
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
                (format!("fsd-rebind: contradiction: {reason}; new sessions stay refused until sshd restarts\n"), 1)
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

/// The admitting connection's handle on its start. Dropping it cancels.
struct Ticket<K: Construction, P, C> { starts: Rc<RefCell<Starts<K, P, C>>>, id: u64, done: bool }
impl<K: Construction, P, C> PendingStart<C> for Ticket<K, P, C> {
    fn poll(&mut self) -> Option<io::Result<C>> {
        if self.done { return None; }
        let mut owner = self.starts.borrow_mut();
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
impl<K: Construction, P, C> Drop for Ticket<K, P, C> {
    /// Initiates retirement; `drive` continues it. Never waits.
    fn drop(&mut self) { if !self.done { let _ = PendingStart::cancel(self); } }
}
