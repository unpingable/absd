//! Process lifecycle records (docs/OPERATOR-OBSERVATIONS.md, "Record
//! contract"): each SPAWN/USER/BOUND record is built here as one whole line
//! and handed to the serial writer in a single call. Byte-for-byte the same
//! text the kernel wrote before these were centralized.
use crate::process::{EndCause, Identity, Process, SpawnAbort};
use crate::syscall::Outcome;

/// Longest record: a `SPAWN ABORTED` with two 20-digit pids, a program name
/// cut at `PROGRAM_BYTES` and the longest reason word (157 bytes with its
/// `\n`); `USER FAULT` with three hex words is shorter.
pub const LINE_BYTES: usize = 160;
/// A program name is written as at most this many bytes. Catalog names are
/// string literals in `user_program.rs` (longest today: 21 bytes); `image`
/// is the name of a process started from an image.
pub const PROGRAM_BYTES: usize = 64;

/// One record, always terminated by exactly one `\n` and containing no other.
pub struct Line {
    bytes: [u8; LINE_BYTES],
    len: usize,
}

impl Line {
    const fn new() -> Self {
        Self {
            bytes: [0; LINE_BYTES],
            len: 0,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).expect("record bytes are ASCII")
    }

    fn text(mut self, text: &str) -> Self {
        assert!(!text.contains('\n'), "record field holds a line break");
        let end = self.len + text.len();
        assert!(end < LINE_BYTES, "record longer than one line buffer");
        self.bytes[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        self
    }

    /// A program name never splits or overruns a record: it is cut at
    /// `PROGRAM_BYTES`, and any byte that is not printable ASCII is written
    /// as `?`. Catalog names are already printable and short.
    fn program(mut self, name: &str) -> Self {
        for byte in name.bytes().take(PROGRAM_BYTES) {
            self.bytes[self.len] = if byte.is_ascii_graphic() { byte } else { b'?' };
            self.len += 1;
        }
        self
    }

    fn decimal(self, mut value: u64) -> Self {
        let mut digits = [0u8; 20];
        let mut start = digits.len();
        loop {
            start -= 1;
            digits[start] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        self.text(core::str::from_utf8(&digits[start..]).unwrap())
    }

    fn signed(self, value: i32) -> Self {
        if value < 0 {
            self.text("-").decimal(value.unsigned_abs() as u64)
        } else {
            self.decimal(value as u64)
        }
    }

    fn hex(self, value: u64) -> Self {
        let mut digits = [0u8; 16];
        for (index, digit) in digits.iter_mut().enumerate() {
            let nibble = ((value >> ((15 - index) * 4)) & 0xf) as u8;
            *digit = if nibble < 10 {
                b'0' + nibble
            } else {
                b'a' + nibble - 10
            };
        }
        self.text("0x").text(core::str::from_utf8(&digits).unwrap())
    }

    fn end(self) -> Self {
        let mut line = self;
        line.bytes[line.len] = b'\n';
        line.len += 1;
        line
    }
}

pub fn spawn_ok(pid: u64, parent: u64, program: &str) -> Line {
    Line::new()
        .text("SPAWN OK pid=")
        .decimal(pid)
        .text(" parent=")
        .decimal(parent)
        .text(" program=")
        .program(program)
        .end()
}

pub fn spawn_aborted(pid: u64, parent: u64, program: &str, reason: SpawnAbort) -> Line {
    Line::new()
        .text("SPAWN ABORTED pid=")
        .decimal(pid)
        .text(" parent=")
        .decimal(parent)
        .text(" program=")
        .program(program)
        .text(" reason=")
        .text(reason.word())
        .end()
}

/// Written right after its process's `SPAWN OK` or `SPAWN ABORTED`: the
/// incarnation the kernel issued for that pid, and the bound root (pid and
/// incarnation; itself for a root) or `none` for an unbound process.
pub fn spawn_binding(who: Identity, root: Option<Identity>) -> Line {
    let line = Line::new()
        .text("SPAWN BINDING pid=")
        .decimal(who.pid)
        .text(" incarnation=")
        .decimal(who.incarnation);
    match root {
        None => line.text(" root=none"),
        Some(root) => line
            .text(" root=")
            .decimal(root.pid)
            .text(" root_incarnation=")
            .decimal(root.incarnation),
    }
    .end()
}

/// Why a bound end began for `who`: `self` (its own exit or fault), `kill`
/// (by whom), `subtree` (whose end sealed it), or `unknown`.
pub fn bound_end_cause(who: Identity, cause: Option<EndCause>) -> Line {
    end_cause("BOUND END CAUSE pid=", who, cause)
}

/// Why an end outside the bound continuation happened: `self` (its own exit
/// or fault) or `kill` by its parent. Written right after that end's
/// `USER EXIT`, `USER FAULT` (and `USER FAULT PC`) or `USER KILLED`.
pub fn user_end_cause(who: Identity, cause: EndCause) -> Line {
    end_cause("USER END CAUSE pid=", who, Some(cause))
}

/// An unbound kill's records, in order: `USER KILLED` (by the killer's pid),
/// then `USER END CAUSE` naming the killer's incarnation. `syscall_kill`
/// passes the serial writer.
pub fn write_unbound_kill(victim: Identity, by: Identity, mut sink: impl FnMut(&str)) {
    sink(user_killed(victim.pid, by.pid).as_str());
    sink(user_end_cause(victim, EndCause::Kill(by)).as_str());
}

fn end_cause(prefix: &str, who: Identity, cause: Option<EndCause>) -> Line {
    let line = Line::new()
        .text(prefix)
        .decimal(who.pid)
        .text(" incarnation=")
        .decimal(who.incarnation);
    match cause {
        None => line.text(" cause=unknown"),
        Some(EndCause::Own) => line.text(" cause=self"),
        Some(EndCause::Kill(by)) => line
            .text(" cause=kill by=")
            .decimal(by.pid)
            .text(" by_incarnation=")
            .decimal(by.incarnation),
        Some(EndCause::Subtree(origin)) => line
            .text(" cause=subtree origin=")
            .decimal(origin.pid)
            .text(" origin_incarnation=")
            .decimal(origin.incarnation),
    }
    .end()
}

/// Only for a process whose end outcome is `Exited(status)`; the kernel
/// checks that with `Process::exit_recorded_as` before writing it.
pub fn user_exit(pid: u64, status: i32) -> Line {
    Line::new()
        .text("USER EXIT pid=")
        .decimal(pid)
        .text(" status=")
        .signed(status)
        .end()
}

/// Written before the kill records of a foreign child the kernel ended
/// because it could not be served: `supervisor-lost` or
/// `request-ids-exhausted`.
pub fn foreign_end(who: Identity, cause: &str) -> Line {
    Line::new()
        .text("FOREIGN END pid=")
        .decimal(who.pid)
        .text(" incarnation=")
        .decimal(who.incarnation)
        .text(" cause=")
        .text(cause)
        .end()
}

pub fn user_killed(pid: u64, by: u64) -> Line {
    Line::new()
        .text("USER KILLED pid=")
        .decimal(pid)
        .text(" by=")
        .decimal(by)
        .end()
}

pub fn user_fault(pid: u64, vector: u64, address: u64, error: u64) -> Line {
    Line::new()
        .text("USER FAULT pid=")
        .decimal(pid)
        .text(" vector=")
        .decimal(vector)
        .text(" address=")
        .hex(address)
        .text(" error=")
        .hex(error)
        .end()
}

/// Record contract (U6): a fault's records, in order, each one whole line in
/// one call: `USER FAULT`, then, only when `pc` is given (the builder
/// profile), exactly one `USER FAULT PC` for the same pid.
pub fn write_user_fault(
    pid: u64,
    vector: u64,
    address: u64,
    error: u64,
    pc: Option<u64>,
    mut sink: impl FnMut(&str),
) {
    sink(user_fault(pid, vector, address, error).as_str());
    if let Some(pc) = pc {
        sink(user_fault_pc(pid, pc).as_str());
    }
}

/// The kernel's architecture-normalized view of a user fault, written as one
/// line right before that fault's `USER FAULT` (only when the fault is the
/// outcome). `kind` and `access` are `FaultClass`/`Access` labels (`none`
/// when the architecture reports no access); only user faults reach it.
pub fn user_fault_kind(pid: u64, fault: crate::arch::UserFault) -> Line {
    debug_assert!(fault.from_user, "a kernel fault reached the FAULT1 builder");
    Line::new()
        .text("FAULT1 pid=")
        .decimal(pid)
        .text(" kind=")
        .text(fault.class.label())
        .text(" access=")
        .text(fault.access.map_or("none", |access| access.label()))
        .text(" user=1 address=")
        .hex(fault.address)
        .end()
}

pub fn user_fault_pc(pid: u64, pc: u64) -> Line {
    Line::new()
        .text("USER FAULT PC pid=")
        .decimal(pid)
        .text(" pc=")
        .hex(pc)
        .end()
}

/// Record contract 2: the records that end a bound member, in the order they
/// are written. A killed member's `USER KILLED` (its kill) comes first, then
/// its `BOUND END CAUSE`, then its `BOUND END TERMINAL` (its terminal record).
pub fn bound_end_records(
    pid: u64,
    parent: u64,
    outcome: Outcome,
    cause: Line,
) -> [Option<Line>; 3] {
    [
        (outcome == Outcome::Killed).then(|| user_killed(pid, parent)),
        Some(cause),
        Some(bound_end_terminal(pid, outcome)),
    ]
}

/// Writes a bound member's end records to `sink`, kill first, each as one
/// whole line in one call. `KernelEffects::terminal_ready` passes the serial
/// writer; host tests pass a recorder.
///
/// Owner ruling 2026-11-19: an unbound process that the continuation retires
/// because it still held a bound root's record ends as an unbound process.
/// Its exit or fault records (with `USER END CAUSE`) were written when it
/// ended; a kill gets `USER KILLED` and `USER END CAUSE` here. It never gets
/// `BOUND END CAUSE` or `BOUND END TERMINAL`: binding gives the parent no
/// membership in the subtree.
pub fn write_bound_end(process: &Process, outcome: Outcome, mut sink: impl FnMut(&str)) {
    let (pid, parent) = (process.pid, process.parent);
    if process.bound_account == 0 {
        if outcome == Outcome::Killed {
            let by = match process.end_cause {
                Some(EndCause::Kill(by)) => by,
                _ => Identity {
                    pid: parent,
                    incarnation: 0,
                },
            };
            write_unbound_kill(process.identity(), by, sink);
        }
        return;
    }
    let cause = bound_end_cause(process.identity(), process.end_cause);
    for line in bound_end_records(pid, parent, outcome, cause)
        .into_iter()
        .flatten()
    {
        sink(line.as_str());
    }
}

pub fn bound_end_terminal(pid: u64, outcome: Outcome) -> Line {
    Line::new()
        .text("BOUND END TERMINAL pid=")
        .decimal(pid)
        .text(" outcome=")
        .text(match outcome {
            Outcome::Exited(_) => "exited",
            Outcome::Faulted { .. } => "faulted",
            Outcome::Killed => "killed",
        })
        .end()
}

/// Record contract U5, the reader-side definition: the kind of a record
/// line (with its `\n`) that full-matches exactly one of the eleven forms,
/// or `None`. Other kernel lines that begin with the same words (self-test
/// and diagnostic lines) match none of them.
pub fn lifecycle_kind(line: &str) -> Option<&'static str> {
    lifecycle_body_kind(line.strip_suffix('\n')?)
}

/// `lifecycle_kind` for a record's text without its line end (a kernel-log
/// entry's text).
pub fn lifecycle_body_kind(body: &str) -> Option<&'static str> {
    fn digits(text: &str) -> Option<&str> {
        let end = text
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len());
        (end > 0).then(|| &text[end..])
    }
    fn signed(text: &str) -> Option<&str> {
        digits(text.strip_prefix('-').unwrap_or(text))
    }
    fn hex(text: &str) -> Option<&str> {
        let rest = text.strip_prefix("0x")?;
        (rest.len() >= 16
            && rest[..16]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        .then(|| &rest[16..])
    }
    fn word(text: &str) -> Option<&str> {
        let end = text
            .find(|c: char| !c.is_ascii_graphic())
            .unwrap_or(text.len());
        (end > 0).then(|| &text[end..])
    }
    let done = |rest: Option<&str>| rest == Some("");
    let after = |prefix: &str| body.strip_prefix(prefix);
    if let Some(rest) = after("SPAWN OK pid=") {
        let rest = digits(rest)?.strip_prefix(" parent=")?;
        let rest = digits(rest)?.strip_prefix(" program=")?;
        return done(word(rest)).then_some("SPAWN OK");
    }
    if let Some(rest) = after("SPAWN ABORTED pid=") {
        let rest = digits(rest)?.strip_prefix(" parent=")?;
        let rest = digits(rest)?.strip_prefix(" program=")?;
        let rest = word(rest)?.strip_prefix(" reason=")?;
        return ["bound-end", "drained", "abandoned"]
            .contains(&rest)
            .then_some("SPAWN ABORTED");
    }
    if let Some(rest) = after("SPAWN BINDING pid=") {
        let rest = digits(rest)?.strip_prefix(" incarnation=")?;
        let rest = digits(rest)?.strip_prefix(" root=")?;
        if rest == "none" {
            return Some("SPAWN BINDING");
        }
        let rest = digits(rest)?.strip_prefix(" root_incarnation=")?;
        return done(digits(rest)).then_some("SPAWN BINDING");
    }
    if let Some(rest) = after("BOUND END CAUSE pid=") {
        let rest = digits(rest)?.strip_prefix(" incarnation=")?;
        let rest = digits(rest)?.strip_prefix(" cause=")?;
        if rest == "self" || rest == "unknown" {
            return Some("BOUND END CAUSE");
        }
        let rest = if let Some(rest) = rest.strip_prefix("kill by=") {
            digits(rest)?.strip_prefix(" by_incarnation=")?
        } else {
            let rest = rest.strip_prefix("subtree origin=")?;
            digits(rest)?.strip_prefix(" origin_incarnation=")?
        };
        return done(digits(rest)).then_some("BOUND END CAUSE");
    }
    if let Some(rest) = after("USER END CAUSE pid=") {
        let rest = digits(rest)?.strip_prefix(" incarnation=")?;
        let rest = digits(rest)?.strip_prefix(" cause=")?;
        if rest == "self" {
            return Some("USER END CAUSE");
        }
        let rest = rest.strip_prefix("kill by=")?;
        let rest = digits(rest)?.strip_prefix(" by_incarnation=")?;
        return done(digits(rest)).then_some("USER END CAUSE");
    }
    if let Some(rest) = after("FAULT1 pid=") {
        let rest = digits(rest)?.strip_prefix(" kind=")?;
        let (kind, rest) = rest.split_once(' ')?;
        let rest = rest.strip_prefix("access=")?;
        let (access, rest) = rest.split_once(' ')?;
        let kinds = [
            "translation",
            "permission",
            "alignment",
            "undefined",
            "floating-point",
            "other",
        ];
        if !kinds.contains(&kind) || !["read", "write", "execute", "none"].contains(&access) {
            return None;
        }
        return done(hex(rest.strip_prefix("user=1 address=")?)).then_some("FAULT1");
    }
    if let Some(rest) = after("USER EXIT pid=") {
        let rest = digits(rest)?.strip_prefix(" status=")?;
        return done(signed(rest)).then_some("USER EXIT");
    }
    if let Some(rest) = after("USER KILLED pid=") {
        let rest = digits(rest)?.strip_prefix(" by=")?;
        return done(digits(rest)).then_some("USER KILLED");
    }
    if let Some(rest) = after("USER FAULT PC pid=") {
        let rest = digits(rest)?.strip_prefix(" pc=")?;
        return done(hex(rest)).then_some("USER FAULT PC");
    }
    if let Some(rest) = after("USER FAULT pid=") {
        let rest = digits(rest)?.strip_prefix(" vector=")?;
        let rest = digits(rest)?.strip_prefix(" address=")?;
        let rest = hex(rest)?.strip_prefix(" error=")?;
        return done(hex(rest)).then_some("USER FAULT");
    }
    if let Some(rest) = after("BOUND END TERMINAL pid=") {
        let rest = digits(rest)?.strip_prefix(" outcome=")?;
        return ["exited", "faulted", "killed"]
            .contains(&rest)
            .then_some("BOUND END TERMINAL");
    }
    None
}

/// The kernel-log entry flag bits that record identity reads; equal to
/// `kernel_log::{INFERRED, TRUNCATED, PARTIAL, LOSS}` (pinned by a test).
pub const LOG_INFERRED: u32 = 8;
pub const LOG_DAMAGED: u32 = 1 | 2 | 16;

/// Record contract U5 in the kernel log: an entry (its `flags`, `source` and
/// `text`) is a lifecycle record only if the kernel's own serial writer made
/// it (`inferred`), it is neither truncated, partial nor damaged, its source
/// is the record's first word, and its text is one whole record. A service
/// entry never qualifies, whatever its text.
pub fn lifecycle_entry(flags: u32, source: &[u8], text: &[u8]) -> Option<&'static str> {
    if flags & LOG_INFERRED == 0 || flags & LOG_DAMAGED != 0 {
        return None;
    }
    let kind = lifecycle_body_kind(core::str::from_utf8(text).ok()?)?;
    (source == kind.split(' ').next()?.as_bytes()).then_some(kind)
}

#[cfg(test)]
#[path = "kernel_record_tests.rs"]
pub(crate) mod tests;
