//! Operator service control (absd-coord #134), init's half.
//!
//! Init is the supervisor of the services it starts and keeps their
//! termination authority: the kernel lets only a direct parent holding the
//! child handle kill it. An operator asks through the served sshd, which
//! authorizes the session and writes a fixed request frame on a pipe pair
//! init created for it before starting it (startup roles 28 and 29). That
//! channel is the whole authority: no other process holds its write end,
//! and nothing here consults a PID, a name or a boot mode to decide who
//! may ask.
//!
//! Requests name a service and the incarnation they mean (its boot-local
//! generation, optionally its pid), so a stale request can never act on a
//! replacement. Local session zero can administer the SSH transport.
//! The stable constructor and FSD end only with the machine
//! (`shutdown`, `reboot`). A graceful stop closes logd's input (logd drains
//! and exits); a forced stop kills the exact child. A graceful stop that has
//! not ended by `GRACEFUL_TICKS` is escalated to a forced one. Every
//! transition of a request is a kernel-log service record and a history
//! entry: requested, authorized, refused, dispatched, exited, killed,
//! outcome-unknown, and started for an operator start. Status and history
//! questions are answered without records, so polling cannot evict
//! evidence from the kernel ring.
//!
//! This module is pure: init supplies its effects through [`Host`], and the
//! host tests (`service_control_tests.rs`) drive the same code.
// The request encoder and reply decoder are sshd's half; init uses the
// other two, and the host tests check all four against the shared golden.
#![allow(dead_code)]
use core::fmt::{self, Write};

pub const REQUEST_MAGIC: [u8; 8] = *b"ABSDSC01";
pub const REPLY_MAGIC: [u8; 8] = *b"ABSDSR01";
pub const REQUEST_BYTES: usize = 32;
pub const REPLY_HEADER_BYTES: usize = 16;
/// The longest reply text: a full history at about 160 bytes a line.
pub const MAX_REPLY_TEXT: usize = 4096;
/// How long a graceful stop may take before init kills the generation.
pub const GRACEFUL_TICKS: u64 = 2000;
/// How long after a kill init waits for the reap before reporting the
/// outcome unknown (the real end is still recorded when it is reaped).
pub const FORCED_REAP_TICKS: u64 = 1000;
/// History entries init keeps (newest kept).
pub const HISTORY: usize = 24;
/// How long an operator start may take to produce a live generation before
/// its outcome is reported unknown.
pub const START_TICKS: u64 = 10_000;
/// How long init may spend writing one reply, successful writes included.
pub const REPLY_TICKS: u64 = 200;
/// The kernel's timeout error (`-110`).
pub const TIMEOUT: i64 = -110;
/// Observation query 257: the kernel's table capacities (kind 4).
pub const CAPACITY_QUERY: u64 = 257;

/// Service codes, the same numbers init's service records already use.
pub const SERVICE_SSHD: u8 = 1;
pub const SERVICE_FSD: u8 = 2;
pub const SERVICE_LOGD: u8 = 3;

/// The worker's service name in this build. This module also compiles
/// alone for its host tests, so it states the name itself; the default
/// build keeps the spelling existing consumers read (`absd_abi::program::
/// WORKER_NAME` is the same selection for init and the kernel).
#[cfg(not(feature = "no-ssh"))]
pub const WORKER_NAME: &str = "sshd";
#[cfg(feature = "no-ssh")]
pub const WORKER_NAME: &str = "served";

pub fn service_name(code: u8) -> Option<&'static str> {
    match code {
        SERVICE_SSHD => Some(WORKER_NAME),
        SERVICE_FSD => Some("fsd"),
        SERVICE_LOGD => Some("logd"),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Status = 1,
    History = 2,
    Stop = 3,
    Kill = 4,
    Start = 5,
}

impl Action {
    fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Status,
            2 => Self::History,
            3 => Self::Stop,
            4 => Self::Kill,
            5 => Self::Start,
            _ => return None,
        })
    }
    pub fn word(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::History => "history",
            Self::Stop => "stop",
            Self::Kill => "kill",
            Self::Start => "start",
        }
    }
    pub fn mutating(self) -> bool {
        matches!(self, Self::Stop | Self::Kill | Self::Start)
    }
}

/// One request frame. `session` is sshd's session number, for the record
/// only; sshd stamps it and `id`, whatever the shell sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: u32,
    pub action: Action,
    pub service: u8,
    pub session: u16,
    pub generation: u64,
    pub pid: u64,
}

fn word(bytes: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(raw)
}

impl Request {
    pub fn encode(&self) -> [u8; REQUEST_BYTES] {
        let mut out = [0u8; REQUEST_BYTES];
        out[..8].copy_from_slice(&REQUEST_MAGIC);
        out[8..12].copy_from_slice(&self.id.to_le_bytes());
        out[12] = self.action as u8;
        out[13] = self.service;
        out[14..16].copy_from_slice(&self.session.to_le_bytes());
        out[16..24].copy_from_slice(&self.generation.to_le_bytes());
        out[24..32].copy_from_slice(&self.pid.to_le_bytes());
        out
    }
    pub fn decode(bytes: &[u8; REQUEST_BYTES]) -> Result<Self, Reason> {
        if bytes[..8] != REQUEST_MAGIC {
            return Err(Reason::Malformed);
        }
        let id = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let action = Action::from_u8(bytes[12]).ok_or(Reason::Malformed)?;
        if id == 0 {
            return Err(Reason::Malformed);
        }
        Ok(Self {
            id,
            action,
            service: bytes[13],
            session: u16::from_le_bytes([bytes[14], bytes[15]]),
            generation: word(bytes, 16),
            pid: word(bytes, 24),
        })
    }
    /// The generation names the incarnation; a pid, when given, must match too.
    fn names(&self, generation: u64, pid: u64) -> bool {
        self.generation == generation && (self.pid == 0 || self.pid == pid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A status or history question, answered.
    Answered = 0,
    /// An action init issued; its outcome follows as records.
    Dispatched = 1,
    Refused = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Malformed = 1,
    UnknownService = 2,
    Essential = 3,
    Stale = 4,
    NotRunning = 5,
    AlreadyStopping = 6,
    AlreadyRunning = 7,
    CustodyUnknown = 8,
    Retired = 9,
    RestartPending = 10,
    NoIncarnation = 11,
    NotPresent = 12,
    LocalOnly = 13,
    WindowFull = 14,
}

impl Reason {
    fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Malformed,
            2 => Self::UnknownService,
            3 => Self::Essential,
            4 => Self::Stale,
            5 => Self::NotRunning,
            6 => Self::AlreadyStopping,
            7 => Self::AlreadyRunning,
            8 => Self::CustodyUnknown,
            9 => Self::Retired,
            10 => Self::RestartPending,
            11 => Self::NoIncarnation,
            12 => Self::NotPresent,
            13 => Self::LocalOnly,
            14 => Self::WindowFull,
            _ => return None,
        })
    }
    pub fn word(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnknownService => "unknown_service",
            Self::Essential => "essential_service",
            Self::Stale => "stale_incarnation",
            Self::NotRunning => "not_running",
            Self::AlreadyStopping => "already_stopping",
            Self::AlreadyRunning => "already_running",
            Self::CustodyUnknown => "custody_unknown",
            Self::Retired => "retired",
            Self::RestartPending => "restart_pending",
            Self::NoIncarnation => "no_incarnation",
            Self::NotPresent => "not_present",
            Self::LocalOnly => "local_only",
            Self::WindowFull => "restart_window_full",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyHeader {
    pub id: u32,
    pub verdict: Verdict,
    pub reason: Option<Reason>,
    pub length: u16,
}

impl ReplyHeader {
    pub fn encode(&self) -> [u8; REPLY_HEADER_BYTES] {
        let mut out = [0u8; REPLY_HEADER_BYTES];
        out[..8].copy_from_slice(&REPLY_MAGIC);
        out[8..12].copy_from_slice(&self.id.to_le_bytes());
        out[12] = self.verdict as u8;
        out[13] = self.reason.map_or(0, |reason| reason as u8);
        out[14..16].copy_from_slice(&self.length.to_le_bytes());
        out
    }
    pub fn decode(bytes: &[u8; REPLY_HEADER_BYTES]) -> Result<Self, Reason> {
        if bytes[..8] != REPLY_MAGIC {
            return Err(Reason::Malformed);
        }
        let verdict = match bytes[12] {
            0 => Verdict::Answered,
            1 => Verdict::Dispatched,
            2 => Verdict::Refused,
            _ => return Err(Reason::Malformed),
        };
        let reason = match bytes[13] {
            0 => None,
            value => Some(Reason::from_u8(value).ok_or(Reason::Malformed)?),
        };
        if (verdict == Verdict::Refused) != reason.is_some() {
            return Err(Reason::Malformed);
        }
        let length = u16::from_le_bytes([bytes[14], bytes[15]]);
        if length as usize > MAX_REPLY_TEXT {
            return Err(Reason::Malformed);
        }
        Ok(Self {
            id: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            verdict,
            reason,
            length,
        })
    }
}

/// What init holds for logd right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Logd {
    /// This image has no logger.
    NotPresent,
    Live {
        generation: u64,
        pid: u64,
    },
    /// An operator stop was dispatched to this live generation.
    Stopping {
        generation: u64,
        pid: u64,
    },
    /// A retained handle whose identity is unconfirmed, or a quarantined
    /// reap: init takes no action on it.
    Unconfirmed,
    /// No child; an automatic start or restart is due or being attempted.
    Pending,
    /// Ended by an operator stop; waits for an operator start.
    Held,
    /// The automatic crash budget is spent.
    Exhausted,
    /// Stopped for the rest of this boot (refused bootstrap, orderly end).
    Retired,
}

/// Maps init's logger state to [`Logd`]. `child` is whether init holds a
/// child handle; `pid` is zero while that handle's identity is unconfirmed.
pub fn logd_custody(
    present: bool,
    state: crate::logd_policy::State,
    child: bool,
    pid: u64,
    generation: u64,
    quarantined: bool,
) -> Logd {
    use crate::logd_policy::State;
    if !present {
        return Logd::NotPresent;
    }
    if quarantined || (child && pid == 0) {
        return Logd::Unconfirmed;
    }
    match (child, state) {
        (true, State::Running) => Logd::Live { generation, pid },
        (true, State::Stopping) => Logd::Stopping { generation, pid },
        (_, State::Stopped) => Logd::Retired,
        (false, State::Dormant | State::Starting | State::Backoff) => Logd::Pending,
        (false, State::Held) => Logd::Held,
        (false, State::Exhausted) => Logd::Exhausted,
        _ => Logd::Unconfirmed,
    }
}

/// How a reaped generation ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Exited(i64),
    Faulted(i64),
    Killed,
}

/// Init's side of the effects. `graceful` and `force` act on the exact
/// live child and mark the generation as ending on the operator's request
/// only when they succeed; `start` makes an operator-stopped or exhausted
/// logger due at once.
pub trait Host {
    fn now(&self) -> u64;
    fn logd(&self) -> Logd;
    fn essential_pid(&self, service: u8) -> Option<u64>;
    fn ssh_status(&self, history: bool, out: &mut dyn Write) {
        if !history {
            let _ = writeln!(out, "service={WORKER_NAME} state=absent control=local");
        }
    }
    fn ssh_change(&mut self, _r: &Request) -> Result<(), Reason> {
        Err(Reason::NotPresent)
    }
    fn crash_restarts(&self) -> u8;
    fn graceful(&mut self) -> Result<(), i64>;
    fn force(&mut self) -> Result<(), i64>;
    fn start(&mut self) -> Result<(), i64>;
    /// One kernel-log service record (stream 3, lifecycle).
    fn record(&mut self, service: u8, text: &str);
    /// Init's live children it holds no process handle for (see
    /// [`adopted_row`]), or the observation error code.
    fn adopted(&self, out: &mut [Adopted; MAX_PROCESSES]) -> Result<usize, i64>;
}

/// Process table positions the observation query covers (64-slot profile).
pub const MAX_PROCESSES: usize = 64;
/// How often init looks for adopted processes it has no custody of.
pub const CUSTODY_SCAN_TICKS: u64 = 5000;
/// Process observation record size (kernel docs/OPERATOR-OBSERVATIONS.md).
pub const OBSERVATION_BYTES: usize = 256;

/// A live child of init that init holds no handle to: adopted when its own
/// parent ended. In a served boot only sshd starts programs (fsd and logd
/// are started without the spawn right), so such a process descends from an
/// SSH session and its custody record is attributed to sshd (service 1). Init can reap it once it ends but cannot end it (the
/// kernel's kill needs a handle with the kill right), so its custody is
/// reported as none, never assumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adopted {
    pub pid: u64,
    pub program: u64,
    pub state: u64,
}

/// Reads the whole process table through `query` (the observation
/// syscall: query number, record; a negative result is an error). Any
/// error, an unreadable capacity record or a table larger than the scan is
/// an error: a partial scan is never reported as the full set.
pub fn scan_adopted(
    mut query: impl FnMut(u64, &mut [u8; OBSERVATION_BYTES]) -> i64,
    init_pid: u64,
    held: &[u64],
    out: &mut [Adopted; MAX_PROCESSES],
) -> Result<usize, i64> {
    const INCOMPLETE: i64 = -75;
    let mut record = [0u8; OBSERVATION_BYTES];
    let raw = query(CAPACITY_QUERY, &mut record);
    if raw < 0 {
        return Err(raw);
    }
    let at = |record: &[u8; OBSERVATION_BYTES], index: usize| word(record, index * 8);
    let bound = at(&record, 3);
    if at(&record, 0) != 1 || at(&record, 1) != 4 || bound == 0 || bound > MAX_PROCESSES as u64 {
        return Err(INCOMPLETE);
    }
    let mut count = 0;
    for position in 0..bound {
        let mut record = [0u8; OBSERVATION_BYTES];
        let raw = query(position, &mut record);
        if raw < 0 {
            return Err(raw);
        }
        if let Some(row) = adopted_row(&record, init_pid, held) {
            out[count] = row;
            count += 1;
        }
    }
    Ok(count)
}

/// Writes `parts` in order through `write` (bytes written, or a negative
/// error; `TIMEOUT` retries) and gives up once `now()` reaches `deadline`,
/// checked before every write, successful ones included. True only when
/// every byte was written.
pub fn write_bounded(
    parts: &[&[u8]],
    deadline: u64,
    now: impl Fn() -> u64,
    mut write: impl FnMut(&[u8]) -> Result<usize, i64>,
) -> bool {
    for part in parts {
        let mut rest = *part;
        while !rest.is_empty() {
            if now() >= deadline {
                return false;
            }
            match write(rest) {
                Ok(0) => return false,
                Ok(written) => rest = &rest[written.min(rest.len())..],
                Err(TIMEOUT) => {}
                Err(_) => return false,
            }
        }
    }
    true
}

/// Classifies one version-1 process observation record: `Some` for a live
/// (not empty, not ended) child of `init_pid` whose pid is not in `held`.
pub fn adopted_row(
    record: &[u8; OBSERVATION_BYTES],
    init_pid: u64,
    held: &[u64],
) -> Option<Adopted> {
    let at = |index: usize| word(record, index * 8);
    if at(0) != 1 || at(1) != 1 {
        return None;
    }
    let (pid, parent, program, state) = (at(4), at(5), at(6), at(7));
    // 0 empty; 5, 6, 7 ended but unreaped (init reaps those); 1..=4 and
    // 8 (terminating) are live for custody.
    let live = matches!(state, 1..=4 | 8);
    if !live || pid == 0 || parent != init_pid || held.contains(&pid) {
        return None;
    }
    Some(Adopted {
        pid,
        program,
        state,
    })
}

fn state_word(state: u64) -> &'static str {
    match state {
        1 => "starting",
        2 => "runnable",
        3 => "running",
        4 => "waiting",
        8 => "terminating",
        _ => "unknown",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cause {
    Operator,
    Deadline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unknown {
    KillRefused(i64),
    InputRefused(i64),
    StartRefused(i64),
    NoReap,
    CustodyLost,
    NoReplacement,
    ReplacementUnobserved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Requested,
    Authorized,
    Refused(Reason),
    Dispatched {
        forced: bool,
        cause: Cause,
    },
    DispatchedStart,
    Exited(i64),
    Faulted(i64),
    Killed,
    OutcomeUnknown(Unknown),
    /// The operator start's replacement exists; carries the replaced generation.
    Started(u64),
    /// Lifecycle (history only): a generation observed live, or reaped.
    Spawned,
    Ended(End),
}

#[derive(Clone, Copy, Debug)]
struct Event {
    tick: u64,
    kind: Kind,
    id: u32,
    session: u16,
    action: Option<Action>,
    service: u8,
    generation: u64,
    pid: u64,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let service = service_name(self.service);
        let Some(action) = self.action else {
            write!(
                f,
                "service-lifecycle service={} generation={} pid={} event=",
                service.unwrap_or("unknown"),
                self.generation,
                self.pid
            )?;
            return match self.kind {
                Kind::Spawned => f.write_str("started"),
                Kind::Ended(End::Exited(status)) => {
                    write!(f, "ended status={status} reaped=yes settlement=unknown")
                }
                Kind::Ended(End::Faulted(vector)) => {
                    write!(f, "ended fault={vector} reaped=yes settlement=unknown")
                }
                Kind::Ended(End::Killed) => {
                    f.write_str("ended killed reaped=yes settlement=unknown")
                }
                _ => f.write_str("unknown"),
            };
        };
        write!(
            f,
            "service-control id={} session={} action={} service=",
            self.id,
            self.session,
            action.word()
        )?;
        match service {
            Some(name) => f.write_str(name)?,
            None => write!(f, "{}", self.service)?,
        }
        write!(
            f,
            " generation={} pid={} transition=",
            self.generation, self.pid
        )?;
        match self.kind {
            Kind::Requested => f.write_str("requested"),
            Kind::Authorized => write!(f, "authorized via={WORKER_NAME}-session-channel"),
            Kind::Refused(reason) => write!(f, "refused reason={}", reason.word()),
            Kind::Dispatched {
                forced: false,
                cause: _,
            } => write!(
                f,
                "dispatched mode=graceful deadline_ticks={GRACEFUL_TICKS}"
            ),
            Kind::Dispatched {
                forced: true,
                cause,
            } => write!(
                f,
                "dispatched mode=forced cause={}",
                match cause {
                    Cause::Operator => "operator",
                    Cause::Deadline => "deadline",
                }
            ),
            Kind::DispatchedStart => f.write_str("dispatched mode=start"),
            Kind::Exited(status) => {
                write!(f, "exited status={status} reaped=yes settlement=unknown")
            }
            Kind::Faulted(vector) => {
                write!(f, "exited fault={vector} reaped=yes settlement=unknown")
            }
            Kind::Killed => f.write_str("killed reaped=yes settlement=unknown"),
            Kind::OutcomeUnknown(unknown) => match unknown {
                Unknown::KillRefused(code) => {
                    write!(f, "outcome-unknown reason=kill_refused code={code}")
                }
                Unknown::InputRefused(code) => {
                    write!(f, "outcome-unknown reason=input_close_refused code={code}")
                }
                Unknown::StartRefused(code) => {
                    write!(f, "outcome-unknown reason=start_refused code={code}")
                }
                Unknown::NoReap => write!(
                    f,
                    "outcome-unknown reason=no_reap_within_ticks={FORCED_REAP_TICKS}"
                ),
                Unknown::CustodyLost => f.write_str("outcome-unknown reason=custody_lost"),
                Unknown::NoReplacement => write!(
                    f,
                    "outcome-unknown reason=no_replacement_within_ticks={START_TICKS}"
                ),
                Unknown::ReplacementUnobserved => {
                    f.write_str("outcome-unknown reason=replacement_ended_unobserved")
                }
            },
            Kind::Started(replaced) => write!(f, "started replaces={replaced}"),
            Kind::Spawned | Kind::Ended(_) => f.write_str("lifecycle"),
        }
    }
}

/// A bounded text buffer that records truncation instead of failing.
pub struct Text<const N: usize> {
    bytes: [u8; N],
    length: usize,
    pub truncated: bool,
}

impl<const N: usize> Text<N> {
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            length: 0,
            truncated: false,
        }
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
    pub fn as_str(&self) -> &str {
        // Only `write_str` fills it, and it cuts at a character boundary.
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
    pub fn clear(&mut self) {
        self.length = 0;
        self.truncated = false;
    }
}

impl<const N: usize> Write for Text<N> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let room = N - self.length;
        let mut take = text.len().min(room);
        while !text.is_char_boundary(take) {
            take -= 1;
        }
        self.bytes[self.length..self.length + take].copy_from_slice(&text.as_bytes()[..take]);
        self.length += take;
        if take < text.len() {
            self.truncated = true;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingStop {
    /// The graceful request and, if any, the forced one; each learns the outcome.
    ids: [(u32, u16, Action); 2],
    count: usize,
    generation: u64,
    pid: u64,
    deadline: u64,
    forced_at: Option<u64>,
    unknown: bool,
}

#[derive(Clone, Copy, Debug)]
struct PendingStart {
    id: u32,
    session: u16,
    generation: u64,
    pid: u64,
    deadline: u64,
}

pub struct Controller {
    stop: Option<PendingStop>,
    start: Option<PendingStart>,
    /// The live incarnation last observed, and the last one reaped.
    seen: Option<(u64, u64)>,
    last: Option<(u64, u64)>,
    history: [Option<Event>; HISTORY],
    next: usize,
    /// Adopted pids already reported without custody, and when to look again.
    reported: [u64; MAX_PROCESSES],
    next_scan: u64,
    scan_failed: bool,
}

enum Decision {
    Refuse(Reason),
    Graceful,
    Force,
    Start,
}

impl Default for Controller {
    fn default() -> Self {
        Self::new()
    }
}

impl Controller {
    pub const fn new() -> Self {
        Self {
            stop: None,
            start: None,
            seen: None,
            last: None,
            history: [None; HISTORY],
            next: 0,
            reported: [0; MAX_PROCESSES],
            next_scan: 0,
            scan_failed: false,
        }
    }

    /// Reports each newly seen adopted process once, as having no custody.
    fn scan_custody(&mut self, host: &mut dyn Host) {
        let now = host.now();
        if now < self.next_scan {
            return;
        }
        self.next_scan = now.saturating_add(CUSTODY_SCAN_TICKS);
        let mut rows = [Adopted {
            pid: 0,
            program: 0,
            state: 0,
        }; MAX_PROCESSES];
        let count = match host.adopted(&mut rows) {
            Ok(count) => count.min(MAX_PROCESSES),
            Err(code) => {
                if !self.scan_failed {
                    self.scan_failed = true;
                    let mut line = Text::<256>::new();
                    let _ = write!(
                        line,
                        "service-custody scan=unavailable code={code} custody=unknown"
                    );
                    host.record(SERVICE_SSHD, line.as_str());
                }
                return;
            }
        };
        self.scan_failed = false;
        let rows = &rows[..count];
        let mut kept = [0u64; MAX_PROCESSES];
        let mut used = 0;
        for &pid in &self.reported {
            if pid != 0 && rows.iter().any(|row| row.pid == pid) {
                kept[used] = pid;
                used += 1;
            }
        }
        for row in rows {
            if kept[..used].contains(&row.pid) || used == MAX_PROCESSES {
                continue;
            }
            kept[used] = row.pid;
            used += 1;
            let mut line = Text::<256>::new();
            let _ = write!(
                line,
                "service-custody pid={} parent=init program={} state={} custody=reap-only supervisory=none reason=no_kill_handle",
                row.pid,
                row.program,
                state_word(row.state)
            );
            host.record(SERVICE_SSHD, line.as_str());
        }
        self.reported = kept;
    }

    fn push(&mut self, event: Event) {
        self.history[self.next] = Some(event);
        self.next = (self.next + 1) % HISTORY;
    }

    /// One control transition: a kernel-log record and a history entry.
    fn emit(
        &mut self,
        host: &mut dyn Host,
        request: (u32, u16, Action, u8),
        incarnation: (u64, u64),
        kind: Kind,
        reply: Option<&mut dyn Write>,
    ) {
        let (id, session, action, service) = request;
        let event = Event {
            tick: host.now(),
            kind,
            id,
            session,
            action: Some(action),
            service,
            generation: incarnation.0,
            pid: incarnation.1,
        };
        let mut line = Text::<256>::new();
        let _ = write!(line, "{event}");
        host.record(service, line.as_str());
        if let Some(reply) = reply {
            let _ = writeln!(reply, "{event}");
        }
        self.push(event);
    }

    fn lifecycle(&mut self, now: u64, kind: Kind, generation: u64, pid: u64) {
        self.push(Event {
            tick: now,
            kind,
            id: 0,
            session: 0,
            action: None,
            service: SERVICE_LOGD,
            generation,
            pid,
        });
    }

    fn decide(&self, request: &Request, logd: Logd) -> Decision {
        use Decision::Refuse;
        match request.service {
            SERVICE_LOGD if logd == Logd::NotPresent => return Refuse(Reason::NotPresent),
            SERVICE_LOGD => {}
            SERVICE_FSD => return Refuse(Reason::Essential),
            _ => return Refuse(Reason::UnknownService),
        }
        if request.generation == 0 {
            return Refuse(Reason::NoIncarnation);
        }
        let named_last = self.last.is_some_and(|(g, p)| request.names(g, p));
        match (request.action, logd) {
            (_, Logd::Unconfirmed) => Refuse(Reason::CustodyUnknown),
            (Action::Stop | Action::Kill, Logd::Live { generation, pid }) => {
                if !request.names(generation, pid) {
                    Refuse(Reason::Stale)
                } else if request.action == Action::Stop {
                    Decision::Graceful
                } else {
                    Decision::Force
                }
            }
            (Action::Stop | Action::Kill, Logd::Stopping { generation, pid }) => {
                let forced = self.stop.is_some_and(|stop| stop.forced_at.is_some());
                if !request.names(generation, pid) {
                    Refuse(Reason::Stale)
                } else if request.action == Action::Kill && !forced {
                    Decision::Force
                } else {
                    Refuse(Reason::AlreadyStopping)
                }
            }
            (Action::Stop | Action::Kill, _) if named_last => Refuse(Reason::NotRunning),
            (Action::Stop | Action::Kill, _) => Refuse(Reason::Stale),
            (Action::Start, Logd::Live { .. } | Logd::Stopping { .. }) if named_last => {
                Refuse(Reason::AlreadyRunning)
            }
            (Action::Start, Logd::Held | Logd::Exhausted) if named_last => Decision::Start,
            (Action::Start, Logd::Pending) => Refuse(Reason::RestartPending),
            (Action::Start, Logd::Retired) => Refuse(Reason::Retired),
            (Action::Start, _) => Refuse(Reason::Stale),
            (Action::Status | Action::History, _) => Refuse(Reason::Malformed),
        }
    }

    /// A frame `Request::decode` refused. Records and answers the refusal
    /// with whatever identity the frame carries (`id=unknown` when the
    /// header is not usable); returns the id for the reply header (0 when
    /// unknown). No `requested` or `authorized` precedes it.
    pub fn malformed(
        &mut self,
        host: &mut dyn Host,
        frame: &[u8; REQUEST_BYTES],
        reply: &mut dyn Write,
    ) -> (u32, Reason) {
        let mut line = Text::<256>::new();
        let mut service = SERVICE_SSHD;
        let mut id = 0;
        if frame[..8] == REQUEST_MAGIC {
            id = u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]);
            let session = u16::from_le_bytes([frame[14], frame[15]]);
            let _ = write!(line, "service-control id=");
            if id == 0 {
                let _ = write!(line, "unknown");
            } else {
                let _ = write!(line, "{id}");
            }
            let _ = write!(line, " session={session} action=");
            match Action::from_u8(frame[12]) {
                Some(action) => {
                    let _ = write!(line, "{}", action.word());
                }
                None => {
                    let _ = write!(line, "code{}", frame[12]);
                }
            }
            let _ = write!(line, " service=");
            match service_name(frame[13]) {
                Some(name) => {
                    service = frame[13];
                    let _ = write!(line, "{name}");
                }
                None => {
                    let _ = write!(line, "{}", frame[13]);
                }
            }
            let _ = write!(
                line,
                " generation={} pid={}",
                word(frame, 16),
                word(frame, 24)
            );
        } else {
            let _ = write!(line, "service-control id=unknown session=unknown");
        }
        let _ = write!(
            line,
            " transition=refused reason={}",
            Reason::Malformed.word()
        );
        host.record(service, line.as_str());
        let _ = writeln!(reply, "{}", line.as_str());
        (id, Reason::Malformed)
    }

    /// Answers one request. `reply` gets the text sshd relays to the
    /// operator: the answer, or the decision's records.
    /// The verdict, and for a refusal its reason (for the reply header).
    pub fn request(
        &mut self,
        host: &mut dyn Host,
        request: &Request,
        reply: &mut dyn Write,
    ) -> (Verdict, Option<Reason>) {
        self.observe(host);
        if !request.action.mutating() {
            return match self.answer(host, request, reply) {
                Verdict::Refused => (Verdict::Refused, Some(Reason::UnknownService)),
                verdict => (verdict, None),
            };
        }
        let key = (request.id, request.session, request.action, request.service);
        let named = (request.generation, request.pid);
        self.emit(host, key, named, Kind::Requested, None);
        let logd = host.logd();
        if request.service == SERVICE_SSHD {
            // Session zero is stamped exclusively by the local manager.
            let result = if request.session != 0 {
                Err(Reason::LocalOnly)
            } else if request.generation == 0 {
                Err(Reason::NoIncarnation)
            } else {
                host.ssh_change(request)
            };
            if let Err(reason) = result {
                self.emit(host, key, named, Kind::Refused(reason), Some(reply));
                return (Verdict::Refused, Some(reason));
            }
            self.emit(host, key, named, Kind::Authorized, None);
            let kind = if request.action == Action::Start {
                Kind::DispatchedStart
            } else {
                Kind::Dispatched {
                    forced: request.action == Action::Kill,
                    cause: Cause::Operator,
                }
            };
            self.emit(host, key, named, kind, Some(reply));
            return (Verdict::Dispatched, None);
        }
        let decision = self.decide(request, logd);
        if !matches!(decision, Decision::Refuse(_)) {
            // Every check passed: the frame came on init's own service
            // channel (only the served sshd writes it, for an authenticated
            // session), and it names a controllable service's current
            // incarnation that init holds custody of. A refusal is never
            // preceded by `authorized`.
            self.emit(host, key, named, Kind::Authorized, None);
        }
        match decision {
            Decision::Refuse(reason) => {
                self.emit(host, key, named, Kind::Refused(reason), Some(reply));
                (Verdict::Refused, Some(reason))
            }
            Decision::Graceful => {
                let (generation, pid) = live(logd);
                let kind = Kind::Dispatched {
                    forced: false,
                    cause: Cause::Operator,
                };
                self.emit(host, key, (generation, pid), kind, Some(reply));
                match host.graceful() {
                    Ok(()) => {
                        self.stop = Some(PendingStop {
                            ids: [(request.id, request.session, request.action); 2],
                            count: 1,
                            generation,
                            pid,
                            deadline: host.now().saturating_add(GRACEFUL_TICKS),
                            forced_at: None,
                            unknown: false,
                        });
                    }
                    Err(code) => {
                        let kind = Kind::OutcomeUnknown(Unknown::InputRefused(code));
                        self.emit(host, key, (generation, pid), kind, Some(reply));
                    }
                }
                (Verdict::Dispatched, None)
            }
            Decision::Force => {
                let (generation, pid) = live(logd);
                let kind = Kind::Dispatched {
                    forced: true,
                    cause: Cause::Operator,
                };
                self.emit(host, key, (generation, pid), kind, Some(reply));
                match host.force() {
                    Ok(()) => {
                        let now = host.now();
                        let stop = self.stop.get_or_insert(PendingStop {
                            ids: [(request.id, request.session, request.action); 2],
                            count: 0,
                            generation,
                            pid,
                            deadline: now,
                            forced_at: None,
                            unknown: false,
                        });
                        if stop.count < 2 {
                            stop.ids[stop.count] = (request.id, request.session, request.action);
                            stop.count += 1;
                        }
                        stop.forced_at = Some(now);
                    }
                    Err(code) => {
                        // Nothing changed: the generation keeps running. A
                        // pending graceful stop keeps its own deadline.
                        let kind = Kind::OutcomeUnknown(Unknown::KillRefused(code));
                        self.emit(host, key, (generation, pid), kind, Some(reply));
                    }
                }
                (Verdict::Dispatched, None)
            }
            Decision::Start => {
                self.emit(host, key, named, Kind::DispatchedStart, Some(reply));
                match host.start() {
                    Ok(()) => {
                        self.start = Some(PendingStart {
                            id: request.id,
                            session: request.session,
                            generation: request.generation,
                            pid: request.pid,
                            deadline: host.now().saturating_add(START_TICKS),
                        });
                    }
                    Err(code) => {
                        let kind = Kind::OutcomeUnknown(Unknown::StartRefused(code));
                        self.emit(host, key, named, kind, Some(reply));
                    }
                }
                (Verdict::Dispatched, None)
            }
        }
    }

    /// Records a newly live generation (and an operator start's outcome).
    fn observe(&mut self, host: &mut dyn Host) {
        let (generation, pid) = match host.logd() {
            Logd::Live { generation, pid } | Logd::Stopping { generation, pid } => {
                (generation, pid)
            }
            _ => return,
        };
        if self.seen == Some((generation, pid)) {
            return;
        }
        self.seen = Some((generation, pid));
        self.lifecycle(host.now(), Kind::Spawned, generation, pid);
        self.started(host, generation, pid);
    }

    fn started(&mut self, host: &mut dyn Host, generation: u64, pid: u64) {
        if let Some(start) = self.start
            && generation > start.generation
        {
            self.start = None;
            let key = (start.id, start.session, Action::Start, SERVICE_LOGD);
            self.emit(
                host,
                key,
                (generation, pid),
                Kind::Started(start.generation),
                None,
            );
        }
    }

    /// Init's supervision pass: escalation at the graceful deadline,
    /// outcome-unknown when a kill is not confirmed or custody is lost.
    pub fn tick(&mut self, host: &mut dyn Host) {
        self.observe(host);
        self.scan_custody(host);
        let now = host.now();
        let logd = host.logd();
        if logd == Logd::Unconfirmed {
            if let Some(stop) = self.stop.take() {
                for &(id, session, action) in &stop.ids[..stop.count] {
                    let key = (id, session, action, SERVICE_LOGD);
                    let kind = Kind::OutcomeUnknown(Unknown::CustodyLost);
                    self.emit(host, key, (stop.generation, stop.pid), kind, None);
                }
            }
            if let Some(start) = self.start.take() {
                let key = (start.id, start.session, Action::Start, SERVICE_LOGD);
                let kind = Kind::OutcomeUnknown(Unknown::CustodyLost);
                self.emit(host, key, (start.generation, start.pid), kind, None);
            }
            return;
        }
        if let Some(start) = self.start
            && now >= start.deadline
        {
            self.start = None;
            let key = (start.id, start.session, Action::Start, SERVICE_LOGD);
            let kind = Kind::OutcomeUnknown(Unknown::NoReplacement);
            self.emit(host, key, (start.generation, start.pid), kind, None);
        }
        let Some(mut stop) = self.stop else {
            return;
        };
        let incarnation = (stop.generation, stop.pid);
        let (id, session, action) = stop.ids[stop.count - 1];
        let key = (id, session, action, SERVICE_LOGD);
        match stop.forced_at {
            None if now >= stop.deadline => {
                let kind = Kind::Dispatched {
                    forced: true,
                    cause: Cause::Deadline,
                };
                self.emit(host, key, incarnation, kind, None);
                stop.forced_at = Some(now);
                if let Err(code) = host.force() {
                    stop.unknown = true;
                    let kind = Kind::OutcomeUnknown(Unknown::KillRefused(code));
                    self.emit(host, key, incarnation, kind, None);
                }
            }
            Some(at) if !stop.unknown && now >= at.saturating_add(FORCED_REAP_TICKS) => {
                stop.unknown = true;
                for &(id, session, action) in &stop.ids[..stop.count] {
                    let key = (id, session, action, SERVICE_LOGD);
                    self.emit(
                        host,
                        key,
                        incarnation,
                        Kind::OutcomeUnknown(Unknown::NoReap),
                        None,
                    );
                }
            }
            _ => {}
        }
        self.stop = Some(stop);
    }

    /// Init reaped logd generation `generation` (`pid`) with `end`.
    pub fn ended(&mut self, host: &mut dyn Host, generation: u64, pid: u64, end: End) {
        if self.seen != Some((generation, pid))
            && let Some(start) = self.start
            && generation > start.generation
        {
            // A replacement that ended before any pass saw it live: its reap
            // proves it existed, not that the start produced a running
            // service. Report what was observed.
            self.start = None;
            let key = (start.id, start.session, Action::Start, SERVICE_LOGD);
            let kind = Kind::OutcomeUnknown(Unknown::ReplacementUnobserved);
            self.emit(host, key, (generation, pid), kind, None);
        }
        self.seen = None;
        self.last = Some((generation, pid));
        self.lifecycle(host.now(), Kind::Ended(end), generation, pid);
        let Some(stop) = self.stop else {
            return;
        };
        if (stop.generation, stop.pid) != (generation, pid) {
            return;
        }
        self.stop = None;
        let kind = match end {
            End::Exited(status) => Kind::Exited(status),
            End::Faulted(vector) => Kind::Faulted(vector),
            End::Killed => Kind::Killed,
        };
        for &(id, session, action) in &stop.ids[..stop.count] {
            let key = (id, session, action, SERVICE_LOGD);
            self.emit(host, key, (generation, pid), kind, None);
        }
    }

    fn answer(&mut self, host: &mut dyn Host, request: &Request, reply: &mut dyn Write) -> Verdict {
        let all = request.action == Action::Status && request.service == 0;
        if !all && service_name(request.service).is_none() {
            let _ = writeln!(
                reply,
                "service-control action={} service={} transition=refused reason={}",
                request.action.word(),
                request.service,
                Reason::UnknownService.word()
            );
            return Verdict::Refused;
        }
        if request.action == Action::History {
            if request.service == SERVICE_SSHD {
                host.ssh_status(true, reply);
            }
            let keep = if request.service == SERVICE_SSHD {
                6
            } else {
                HISTORY
            };
            for index in HISTORY - keep..HISTORY {
                let slot = (self.next + index) % HISTORY;
                if let Some(event) = self.history[slot]
                    && event.service == request.service
                {
                    let _ = writeln!(reply, "tick={} {event}", event.tick);
                }
            }
            return Verdict::Answered;
        }
        for service in [SERVICE_SSHD, SERVICE_FSD] {
            if service == SERVICE_SSHD && !cfg!(feature = "no-ssh") {
                if all || request.service == service {
                    host.ssh_status(false, reply);
                }
                continue;
            }
            if all || request.service == service {
                let name = service_name(service).unwrap_or("unknown");
                match host.essential_pid(service) {
                    Some(pid) => {
                        let _ = writeln!(
                            reply,
                            "service={name} state=running pid={pid} control=essential"
                        );
                    }
                    None => {
                        let _ =
                            writeln!(reply, "service={name} state=not-running control=essential");
                    }
                }
            }
        }
        if all || request.service == SERVICE_LOGD {
            self.logd_status(host, reply);
        }
        if all {
            let mut rows = [Adopted {
                pid: 0,
                program: 0,
                state: 0,
            }; MAX_PROCESSES];
            match host.adopted(&mut rows) {
                Ok(count) => {
                    for row in &rows[..count.min(MAX_PROCESSES)] {
                        let _ = writeln!(
                            reply,
                            "process pid={} parent=init program={} state={} custody=reap-only supervisory=none reason=no_kill_handle",
                            row.pid,
                            row.program,
                            state_word(row.state)
                        );
                    }
                }
                Err(code) => {
                    let _ = writeln!(
                        reply,
                        "process custody=unknown reason=observation_unavailable code={code}"
                    );
                }
            }
        }
        Verdict::Answered
    }

    fn logd_status(&self, host: &dyn Host, reply: &mut dyn Write) {
        let restarts = host.crash_restarts();
        let last = |reply: &mut dyn Write| match self.last {
            Some((generation, pid)) => write!(reply, " generation={generation} pid={pid}"),
            None => Ok(()),
        };
        let _ = match host.logd() {
            Logd::NotPresent => writeln!(reply, "service=logd state=not-present"),
            Logd::Live { generation, pid } => writeln!(
                reply,
                "service=logd state=running generation={generation} pid={pid} crash_restarts={restarts} control=operator"
            ),
            Logd::Stopping { generation, pid } => {
                let _ = write!(
                    reply,
                    "service=logd state=stopping generation={generation} pid={pid}"
                );
                if let Some(stop) = self.stop {
                    let (id, _, _) = stop.ids[stop.count - 1];
                    let mode = if stop.forced_at.is_some() {
                        "forced"
                    } else {
                        "graceful"
                    };
                    let _ = write!(reply, " request={id} mode={mode}");
                }
                writeln!(reply)
            }
            Logd::Unconfirmed => writeln!(reply, "service=logd state=unknown custody=unconfirmed"),
            Logd::Pending => {
                let _ = write!(reply, "service=logd state=pending");
                let _ = last(reply);
                writeln!(reply, " crash_restarts={restarts}")
            }
            Logd::Held => {
                let _ = write!(reply, "service=logd state=stopped");
                let _ = last(reply);
                writeln!(
                    reply,
                    " by=operator reaped=yes settlement=unknown crash_restarts={restarts}"
                )
            }
            Logd::Exhausted => {
                let _ = write!(reply, "service=logd state=exhausted");
                let _ = last(reply);
                writeln!(reply, " crash_restarts={restarts}")
            }
            Logd::Retired => {
                let _ = write!(reply, "service=logd state=retired");
                let _ = last(reply);
                writeln!(reply)
            }
        };
    }
}

fn live(logd: Logd) -> (u64, u64) {
    match logd {
        Logd::Live { generation, pid } | Logd::Stopping { generation, pid } => (generation, pid),
        _ => (0, 0),
    }
}
