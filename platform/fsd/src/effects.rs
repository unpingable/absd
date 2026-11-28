//! Effect-owner records and the obligation ledger (absd-coord #134 witness
//! (c); effect custody and succession belong to #140).
//!
//! The file server is the owner of the filesystem effects a lease channel
//! asks for. For each such operation it records, under a fresh op id, the
//! incarnation whose authority it acted on, and one event:
//!
//! Lease settlement (composition audit 2026-11-20 #2, D3; steward ruling).
//! The file server reports a lease's effects settled (fence `Ok(true)`, then
//! kernel `retire(reference, effects_settled=true)`) only when every effect
//! accepted under that lease is `committed`, or settled `unknown` or
//! `aborted` and reported as such. Never while any of its ops is `pending`.
//! Fence asks for the commit that settles them; if they are still pending
//! after it (a commit not yet complete), the lease is not settled and
//! management retries. The check reads the ledger's state, not an
//! assumption that a commit is synchronous. On the management path the
//! fence is deferred (split commit): the commit is a cycle the serving loop
//! completes, the fence's ticket covers every pending op of the lease, and
//! management retries until that cycle has completed and the ops read
//! `committed`. A synchronous fence's retries are bounded instead: after
//! `server::SETTLE_PASSES` fence passes that each leave an op pending, its
//! ops are settled `unknown`, reported, and the lease settles on that basis.
//!
//! - `accepted`: the authority was live, the server's own request checks
//!   passed, and the operation reached the filesystem. It is now an
//!   obligation, listed `pending`. A request the server's checks reject
//!   never reaches the filesystem, is not accepted and is not recorded.
//! - `refused`: the authority was not live (the row was withdrawn at the
//!   requester's death, fenced, or not yet admitted), or the ledger was full
//!   of unsettled obligations. Nothing was applied; it is not an obligation.
//! - `refused-unrecorded count>=<n>`: refusal records for a dead row's queue
//!   are best-effort up to the serving loop's read bound. When the bound is
//!   reached, or a partial frame is left, one summary names at least `n`
//!   further requests that got no record of their own; they are closed at
//!   the transport (the row's request end) with no effect.
//! - `committed`: a commit cycle begun after the acceptance completed, or a
//!   successful sync, made it durable (see "Durability" below). It claims durability at
//!   that commit, not that the content stays reachable.
//! - `unreachable cause=unlink`: not a settlement. The file an op wrote has
//!   no name any more, so no reader can reach that content through the
//!   namespace. Emitted once per op, whatever its state, in the observation
//!   that first sees the unlink and before any settlement in that same
//!   observation. The listing row says `reachable=no` from then on.
//! - `aborted`: the filesystem returned an error without poisoning; it had
//!   no effect (see "Whole failure" below).
//! - `unknown`: the filesystem was poisoned before a commit was seen. It is
//!   never later reported committed.
//!
//! Text: `effect op=<fsd>.<n> authority=<pid> event=<event> boot=<boot>
//! lease=<slot>.<issue>`. The owner never replays, so never `replay_of=`.
//! A requester's death changes no state: death is not settlement.
//!
//! Identity (kernel K 8e3e1d69). `authority` is the lease target's process:
//! status word 3, written from `TargetIdentity::process`
//! (src/fsd_escrow.rs:237-245), which is the Created child's table pid
//! (src/fsd_enrollment.rs:394-397). Pids come from a monotonic counter
//! (src/process.rs:552-556); the only give-back is `rewind_newest_pid`
//! (src/process.rs:764-773), reached from `unclaim` of a still-Created
//! process (src/process.rs:755-759, src/sched.rs:1139) and the boot
//! self-test (src/sched.rs:490). So a pid can recur within a boot, but only
//! for a construction that never ran; a lease is served (and so can accept)
//! only after the kernel reports it committed and published. The record
//! therefore also carries the kernel's lease reference `slot.issue`: issue
//! comes from `EscrowTable::issue` (src/fsd_escrow.rs:350-358), checked
//! increment, never decremented, so it never recurs within a boot. `boot`
//! names the boot; `fsd` is this file server's durable recovery generation
//! (`recovery::charge`, incremented at every start), so op ids never recur.
//!
//! Durability (absd-fs, `fs/src/lib.rs`; the split commit,
//! docs/fsd-split-commit-20261120/CONTRACT.md). A commit is a numbered cycle.
//! `Fs::begin_cycle` encodes the whole linked namespace from memory as it is
//! then, or, with nothing dirty, starts a flush-only cycle. Its steps write
//! that image, flush every earlier device write before the superblock and
//! flush again; only then is the cycle completed and the sequence advanced.
//! File data is written to its blocks when accepted (`write_at`), before any
//! later cycle's flush. A cycle already in flight when an op is accepted was
//! encoded without it, so the sequence it installs proves nothing about the
//! op (composition audit 2026-11-20 #2, D1). The rule is the ticket: an op
//! accepted with `b` cycles begun is durable once `Fs::cycles_completed`
//! reaches `b + 1`, the first cycle begun after it. `Fs::sync` finishes any
//! cycle in flight and then runs one more, so its success is that same
//! barrier.
//! A write to a file (WRITE_AT, SET_LEN, SET_READONLY on a handle, OPEN with
//! truncate) names its target object, and its reachability is tracked
//! separately from its settlement. Observation happens at every dispatch
//! boundary, sync and idle commit, and once a serving pass, so no request
//! runs between an unlink or a completed cycle and its observation.
//! An `aborted` op wrote nothing and has no target (`reachable=-`). An
//! `unknown` op keeps its target: it may have written.
//! `reachable=no` is a latch, and sound: `linked` is set only when an object
//! is read from the committed image at mount (fs/src/lib.rs:452) or created
//! with a fresh serial (789-800); the only other write clears it (817, in
//! `detach`, which also drops the name at 816). Every path resolves through
//! the name table (`walk`, 540-552), so no rename (1040-1042) can reach an
//! unlinked object, and absd-fs has no link operation.
//!
//! Whole failure (same file). For every effect operation, each error return
//! that does not poison precedes the operation's first mutation: open
//! (725-770), mkdir (952-960), rmdir (963-982), unlink (984-992), rename
//! (1040-1090), set_readonly (1093-1115), write_at (1283-1313, with
//! allocate 1117-1137 all-or-nothing) and resize (1202-1230). After the
//! first mutation only `commit` or `store` can fail, and both poison
//! (533-538, 646-653). So an error with an unpoisoned filesystem is a whole
//! failure (`aborted`); with a poisoned one it is `unknown`.
//!
//! Crash. The ledger is memory only. A restarted file server cannot account
//! for obligations an earlier generation accepted; its listing header says
//! so: `fsd=<generation> since_seq=<sequence at start> recovered=false`.
//!
//! Records are opt-in (`Server::enable_effect_records`): one console line per
//! write would crowd the kernel ring. The ledger is bounded: settled rows are
//! evicted oldest first and counted; an unsettled row is never evicted.
use alloc::collections::VecDeque;
use alloc::format;
use alloc::vec::Vec;
use core::fmt;

/// Rows kept, settled and unsettled together.
pub const CAPACITY: usize = 256;
/// Longest boot identity kept (the kernel's is 32 hex digits).
pub const BOOT_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Accepted,
    Refused,
    Committed,
    Aborted,
    Unknown,
    /// A dead row's queue went past the refusal bound.
    RefusedUnrecorded,
    /// The file an op wrote was unlinked (`cause=unlink`). Not a settlement.
    Unreachable,
}

impl Event {
    fn name(self) -> &'static str {
        match self {
            Event::Accepted => "accepted",
            Event::Refused => "refused",
            Event::Committed => "committed",
            Event::Aborted => "aborted",
            Event::Unknown => "unknown",
            Event::RefusedUnrecorded => "refused-unrecorded",
            Event::Unreachable => "unreachable",
        }
    }
}

/// The incarnation an op was taken under: kernel pid and lease reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Authority {
    pub pid: u64,
    pub slot: u64,
    pub issue: u64,
}

/// A printable boot identity, at most [`BOOT_BYTES`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Boot {
    bytes: [u8; BOOT_BYTES],
    len: usize,
}

impl Boot {
    /// Keeps letters and digits only, so the identity cannot add fields.
    pub fn new(text: &[u8]) -> Self {
        let mut bytes = [0; BOOT_BYTES];
        let mut len = 0;
        for byte in text.iter().copied().filter(u8::is_ascii_alphanumeric).take(BOOT_BYTES) {
            bytes[len] = byte;
            len += 1;
        }
        Self { bytes, len }
    }
    fn text(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

/// One effect-owner record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    /// This file server's generation and the op's number within it.
    pub generation: u64,
    pub op: u64,
    pub authority: Authority,
    pub event: Event,
    pub boot: Boot,
    /// `refused-unrecorded` only: at least this many requests unrecorded.
    pub at_least: Option<u64>,
    /// `unreachable` only: why (`unlink`).
    pub cause: Option<&'static str>,
}

impl Record {
    fn detail(&self) -> alloc::string::String {
        let mut text = alloc::string::String::new();
        if let Some(n) = self.at_least {
            text.push_str(&format!(" count>={n}"));
        }
        if let Some(cause) = self.cause {
            text.push_str(&format!(" cause={cause}"));
        }
        text
    }
}

impl Record {
    /// `effect op= authority= event=` only, without the identity suffix.
    pub fn short(&self) -> alloc::string::String {
        format!("effect op={} authority={} event={}{}", self.op, self.authority.pid, self.event.name(), self.detail())
    }
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "effect op={}.{} authority={} event={}{} boot={} lease={}.{}",
            self.generation,
            self.op,
            self.authority.pid,
            self.event.name(),
            self.detail(),
            self.boot.text(),
            self.authority.slot,
            self.authority.issue
        )
    }
}

/// An obligation's state in the listing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending,
    Committed,
    Aborted,
    Unknown,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Committed => "committed",
            State::Aborted => "aborted",
            State::Unknown => "unknown",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        [State::Pending, State::Committed, State::Aborted, State::Unknown].into_iter().find(|s| s.name() == text)
    }
    fn settled(self) -> bool {
        matches!(self, State::Committed | State::Aborted)
    }
}

struct Row {
    op: u64,
    authority: Authority,
    state: State,
    /// The commit cycles begun (`Fs::cycles_begun`) when the op was
    /// accepted. Its ticket is the next cycle, `begun + 1`: the first one
    /// encoded or flushed after it.
    begun: u64,
    /// The file object a write targets; `None` for namespace operations.
    target: Option<u64>,
    /// Set once the target is seen unlinked.
    unreachable: bool,
}

pub struct Ledger {
    rows: VecDeque<Row>,
    capacity: usize,
    next: u64,
    evicted: u64,
    boot: Boot,
    generation: u64,
    since: u64,
}

impl Ledger {
    /// `generation`: this file server's durable start count; `since`: the
    /// commit sequence when recording began. Nothing earlier is accounted.
    pub fn new(capacity: usize, boot: Boot, generation: u64, since: u64) -> Self {
        Self { rows: VecDeque::new(), capacity, next: 1, evicted: 0, boot, generation, since }
    }

    /// A ledger for unit tests: boot `test`, generation 1, since 0.
    pub fn with_capacity(capacity: usize) -> Self {
        Self::new(capacity, Boot::new(b"test"), 1, 0)
    }

    fn record(&self, op: u64, authority: Authority, event: Event) -> Record {
        Record { generation: self.generation, op, authority, event, boot: self.boot, at_least: None, cause: None }
    }

    fn id(&mut self) -> u64 {
        let op = self.next;
        self.next += 1;
        op
    }

    /// Take an op under live `authority` with `begun` commit cycles begun.
    /// A full ledger evicts its oldest settled row; with none, the op is
    /// refused instead.
    pub fn accept(&mut self, authority: Authority, begun: u64) -> Result<Record, Record> {
        if self.rows.len() >= self.capacity {
            match self.rows.iter().position(|row| row.state.settled()) {
                Some(index) => {
                    self.rows.remove(index);
                    self.evicted += 1;
                }
                None => return Err(self.refuse(authority)),
            }
        }
        let op = self.id();
        self.rows.push_back(Row { op, authority, state: State::Pending, begun, target: None, unreachable: false });
        Ok(self.record(op, authority, Event::Accepted))
    }

    /// A request under authority that is not live. Not an obligation.
    pub fn refuse(&mut self, authority: Authority) -> Record {
        let op = self.id();
        self.record(op, authority, Event::Refused)
    }

    /// Name the file object an accepted op writes.
    /// Whether any op accepted under the lease  is still
    /// pending (accepted, neither committed nor settled unknown or aborted).
    pub fn pending_for(&self, slot: u64, issue: u64) -> bool {
        self.rows.iter().any(|row| {
            row.state == State::Pending && row.authority.slot == slot && row.authority.issue == issue
        })
    }

    /// The settlement bound passed with ops of lease `slot.issue` still
    /// pending: settle each `unknown` and report it.
    pub fn unknown_for(&mut self, slot: u64, issue: u64) -> Vec<Record> {
        let ops: Vec<u64> = self
            .rows
            .iter()
            .filter(|row| row.state == State::Pending && row.authority.slot == slot && row.authority.issue == issue)
            .map(|row| row.op)
            .collect();
        ops.into_iter().filter_map(|op| self.settle(op, State::Unknown, Event::Unknown)).collect()
    }

    pub fn target(&mut self, op: u64, serial: u64) {
        if let Some(row) = self.rows.iter_mut().find(|row| row.op == op) {
            row.target = Some(serial);
        }
    }

    /// A dead row's queue went past the refusal bound: at least `count`
    /// requests got no record of their own. Not an obligation.
    pub fn refused_unrecorded(&mut self, authority: Authority, count: u64) -> Record {
        let op = self.id();
        Record { at_least: Some(count), ..self.record(op, authority, Event::RefusedUnrecorded) }
    }

    fn settle(&mut self, op: u64, state: State, event: Event) -> Option<Record> {
        let row = self.rows.iter_mut().find(|row| row.op == op && row.state == State::Pending)?;
        row.state = state;
        let authority = row.authority;
        Some(self.record(op, authority, event))
    }

    /// The accepted operation failed in the filesystem. Without poisoning it
    /// failed whole (aborted); with it, the outcome is unknown.
    pub fn failed(&mut self, op: u64, poisoned: bool) -> Option<Record> {
        if poisoned {
            self.settle(op, State::Unknown, Event::Unknown)
        } else {
            // It wrote nothing: there is no content whose reachability to report.
            let record = self.settle(op, State::Aborted, Event::Aborted);
            if let Some(row) = self.rows.iter_mut().find(|row| row.op == op) {
                row.target = None;
            }
            record
        }
    }

    /// Observe the filesystem. First reachability: an op whose target file
    /// has no name any more is reported `unreachable` once, whatever its
    /// state. Then settlement: a poisoned filesystem makes every pending op
    /// unknown; otherwise `completed` (`Fs::cycles_completed`) reaching an
    /// op's ticket (`begun + 1`) commits it.
    pub fn observe(&mut self, completed: u64, poisoned: bool, linked: impl Fn(u64) -> bool) -> Vec<Record> {
        let mut out = Vec::new();
        let lost: Vec<(u64, Authority)> = self
            .rows
            .iter_mut()
            .filter(|row| !row.unreachable && row.target.is_some_and(|serial| !linked(serial)))
            .map(|row| {
                row.unreachable = true;
                (row.op, row.authority)
            })
            .collect();
        for (op, authority) in lost {
            out.push(Record { cause: Some("unlink"), ..self.record(op, authority, Event::Unreachable) });
        }
        let ops: Vec<(u64, u64)> =
            self.rows.iter().filter(|row| row.state == State::Pending).map(|row| (row.op, row.begun)).collect();
        out.extend(ops.into_iter().filter_map(|(op, begun)| {
            if poisoned {
                self.settle(op, State::Unknown, Event::Unknown)
            } else if completed > begun {
                self.settle(op, State::Committed, Event::Committed)
            } else {
                None
            }
        }));
        out
    }

    /// A filesystem sync succeeded: everything accepted before it is durable,
    /// including an op that changed nothing and so needed no new image.
    pub fn synced(&mut self, linked: impl Fn(u64) -> bool) -> Vec<Record> {
        self.observe(u64::MAX, false, linked)
    }

    /// Header `effects v1 boot= fsd= since_seq= recovered=false sequence=
    /// evicted_settled=`, then one `op=<fsd>.<n> authority=<pid>
    /// lease=<slot>.<issue> state= reachable=yes|no|-` line per row, oldest
    /// first (`-`: a namespace operation, no file content to reach).
    pub fn listing(&self, sequence: u64) -> Vec<u8> {
        let mut text = format!(
            "effects v1 boot={} fsd={} since_seq={} recovered=false sequence={sequence} evicted_settled={}\n",
            self.boot.text(),
            self.generation,
            self.since,
            self.evicted
        );
        for row in &self.rows {
            text.push_str(&format!(
                "op={}.{} authority={} lease={}.{} state={} reachable={}\n",
                self.generation,
                row.op,
                row.authority.pid,
                row.authority.slot,
                row.authority.issue,
                row.state.name(),
                match (row.target, row.unreachable) {
                    (None, _) => "-",
                    (Some(_), false) => "yes",
                    (Some(_), true) => "no",
                }
            ));
        }
        text.into_bytes()
    }
}

/// Parse a listing into `(n, pid, state)` rows (`op=<fsd>.<n>`, the fsd
/// generation matching the header's); `None` if any line is malformed or
/// the header is missing.
pub fn parse_listing(bytes: &[u8]) -> Option<Vec<(u64, u64, State)>> {
    let text = core::str::from_utf8(bytes).ok()?;
    let mut lines = text.strip_suffix('\n')?.split('\n');
    let mut fields = lines.next()?.split(' ');
    if fields.next()? != "effects" || fields.next()? != "v1" {
        return None;
    }
    let boot = fields.next()?.strip_prefix("boot=")?;
    if boot.is_empty() || !boot.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let generation: u64 = fields.next()?.strip_prefix("fsd=")?.parse().ok()?;
    fields.next()?.strip_prefix("since_seq=")?.parse::<u64>().ok()?;
    if fields.next()? != "recovered=false" {
        return None;
    }
    fields.next()?.strip_prefix("sequence=")?.parse::<u64>().ok()?;
    fields.next()?.strip_prefix("evicted_settled=")?.parse::<u64>().ok()?;
    if fields.next().is_some() {
        return None;
    }
    lines
        .map(|line| {
            let mut fields = line.split(' ');
            let (fsd, op) = fields.next()?.strip_prefix("op=")?.split_once('.')?;
            if fsd.parse::<u64>().ok()? != generation {
                return None;
            }
            let op = op.parse().ok()?;
            let authority = fields.next()?.strip_prefix("authority=")?.parse().ok()?;
            let (slot, issue) = fields.next()?.strip_prefix("lease=")?.split_once('.')?;
            slot.parse::<u64>().ok()?;
            issue.parse::<u64>().ok()?;
            let state = State::parse(fields.next()?.strip_prefix("state=")?)?;
            if !matches!(fields.next()?, "reachable=yes" | "reachable=no" | "reachable=-") {
                return None;
            }
            fields.next().is_none().then_some((op, authority, state))
        })
        .collect()
}
