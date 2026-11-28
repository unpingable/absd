use crate::handle::{HandleError, HandleTable};
use crate::process::ProcessTable;

pub const FRAME_BYTES: usize = 256;
pub const MAX_EVENTS: usize = 16;
pub const CAPACITY: usize = 16_384;
pub const QUERY_BASE: u64 = 768;
pub const QUERY_STRIDE: u64 = 32;

pub const SCHEMA_AUTHORITY: u64 = 1;
pub const FRAME_EVENT: u64 = 1;
pub const FRAME_SUMMARY: u64 = 2;
pub const PROVIDER_KERNEL: u8 = 1;
pub const KIND_CHECK: u8 = 1;
pub const KIND_ATTENUATION: u8 = 2;
pub const KIND_DELEGATION: u8 = 3;
pub const KIND_REVOCATION: u8 = 4;
pub const OP_DUPLICATE: u8 = 1;
pub const OP_SPAWN: u8 = 2;
pub const OP_CLOSE: u8 = 3;
pub const OP_PIPE_READ: u8 = 4;
pub const OP_PIPE_WRITE: u8 = 5;
pub const OP_OBSERVE: u8 = 6;
pub const OBJECT_UNKNOWN: u8 = 0;
pub const OBJECT_PIPE: u8 = 1;
pub const OBJECT_DIAGNOSTICS: u8 = 2;
pub const RIGHT_WRITE: u8 = 1;
pub const RIGHT_WAIT: u8 = 2;
pub const RIGHT_READ: u8 = 4;
pub const RIGHT_KILL: u8 = 8;
pub const DECISION_ALLOWED: u8 = 1;
pub const DECISION_DENIED: u8 = 2;
pub const DECISION_INVALID: u8 = 3;
pub const REASON_NONE: u8 = 0;
pub const REASON_RIGHTS: u8 = 1;
pub const REASON_BAD_HANDLE: u8 = 2;
pub const REASON_UNSUPPORTED: u8 = 3;
pub const REASON_LOST: u8 = 4;
pub const REASON_MALFORMED: u8 = 5;
pub const OUTCOME_UNKNOWN: u8 = 0;
pub const OUTCOME_DONE: u8 = 1;
pub const OUTCOME_BLOCKED: u8 = 2;
pub const OUTCOME_ERROR: u8 = 3;
pub const OUTCOME_NOT_APPLICABLE: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub sequence: u64,
    pub dropped: u64,
    pub boot: [u8; 16],
    pub ticks: u64,
    pub subject_pid: u64,
    pub parent_pid: u64,
    pub related_pid: u64,
    pub provider: u8,
    pub kind: u8,
    pub operation: u8,
    pub object_kind: u8,
    pub object_generation: Option<u64>,
    pub source_handle: u64,
    pub effective_handle: u64,
    pub required_rights: u8,
    pub source_rights: u8,
    pub requested_rights: u8,
    pub effective_rights: u8,
    pub decision: u8,
    pub reason: u8,
    pub outcome: u8,
    pub edge_sequence: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub target_pid: u64,
    pub latest_sequence: u64,
    pub dropped: u64,
    pub complete: bool,
}

fn put(frame: &mut [u8; FRAME_BYTES], at: usize, value: u64) {
    frame[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
}

fn word(frame: &[u8; FRAME_BYTES], at: usize) -> u64 {
    u64::from_le_bytes(frame[at * 8..at * 8 + 8].try_into().expect("word"))
}

impl Event {
    fn encode(self) -> [u8; FRAME_BYTES] {
        let mut frame = [0; FRAME_BYTES];
        for (at, value) in [
            SCHEMA_AUTHORITY,
            FRAME_EVENT,
            self.sequence,
            self.dropped,
            self.ticks,
            self.subject_pid,
            self.parent_pid,
            self.related_pid,
            self.provider as u64,
            self.kind as u64,
            self.operation as u64,
            self.object_kind as u64,
            self.object_generation.unwrap_or(u64::MAX),
            self.source_handle,
            self.effective_handle,
            (self.required_rights as u64)
                | (self.source_rights as u64) << 8
                | (self.requested_rights as u64) << 16
                | (self.effective_rights as u64) << 24,
            self.decision as u64,
            self.reason as u64,
            self.outcome as u64,
            self.edge_sequence.unwrap_or(0),
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut frame, at, value);
        }
        frame[160..176].copy_from_slice(&self.boot);
        frame
    }

    pub fn decode(frame: &[u8; FRAME_BYTES]) -> Result<Self, &'static str> {
        if word(frame, 0) != SCHEMA_AUTHORITY || word(frame, 1) != FRAME_EVENT {
            return Err("authority_frame_schema");
        }
        if (22..32).any(|at| word(frame, at) != 0) {
            return Err("authority_frame_reserved");
        }
        let provider = word(frame, 8) as u8;
        let kind = word(frame, 9) as u8;
        let operation = word(frame, 10) as u8;
        let object_kind = word(frame, 11) as u8;
        let decision = word(frame, 16) as u8;
        let reason = word(frame, 17) as u8;
        let outcome = word(frame, 18) as u8;
        if provider != PROVIDER_KERNEL
            || !(KIND_CHECK..=KIND_REVOCATION).contains(&kind)
            || !(OP_DUPLICATE..=OP_OBSERVE).contains(&operation)
            || object_kind > OBJECT_DIAGNOSTICS
            || !(DECISION_ALLOWED..=DECISION_INVALID).contains(&decision)
            || reason > REASON_MALFORMED
            || outcome > OUTCOME_NOT_APPLICABLE
        {
            return Err("authority_frame_enum");
        }
        let rights = word(frame, 15);
        let generation = word(frame, 12);
        let edge = word(frame, 19);
        let mut boot = [0; 16];
        boot.copy_from_slice(&frame[160..176]);
        Ok(Self {
            sequence: word(frame, 2),
            dropped: word(frame, 3),
            boot,
            ticks: word(frame, 4),
            subject_pid: word(frame, 5),
            parent_pid: word(frame, 6),
            related_pid: word(frame, 7),
            provider,
            kind,
            operation,
            object_kind,
            object_generation: (generation != u64::MAX).then_some(generation),
            source_handle: word(frame, 13),
            effective_handle: word(frame, 14),
            required_rights: rights as u8,
            source_rights: (rights >> 8) as u8,
            requested_rights: (rights >> 16) as u8,
            effective_rights: (rights >> 24) as u8,
            decision,
            reason,
            outcome,
            edge_sequence: (edge != 0).then_some(edge),
        })
    }
}

impl Summary {
    fn encode(self) -> [u8; FRAME_BYTES] {
        let mut frame = [0; FRAME_BYTES];
        for (at, value) in [
            SCHEMA_AUTHORITY,
            FRAME_SUMMARY,
            self.target_pid,
            self.latest_sequence,
            self.dropped,
            u64::from(self.complete),
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut frame, at, value);
        }
        frame
    }

    pub fn decode(frame: &[u8; FRAME_BYTES]) -> Result<Self, &'static str> {
        if word(frame, 0) != SCHEMA_AUTHORITY || word(frame, 1) != FRAME_SUMMARY {
            return Err("authority_summary_schema");
        }
        if (6..32).any(|at| word(frame, at) != 0) {
            return Err("authority_summary_reserved");
        }
        let complete = match word(frame, 5) {
            0 => false,
            1 => true,
            _ => return Err("authority_summary_completeness"),
        };
        Ok(Self {
            target_pid: word(frame, 2),
            latest_sequence: word(frame, 3),
            dropped: word(frame, 4),
            complete,
        })
    }
}

/// The kernel-issued incarnations (`Process::incarnation`) of an event's
/// subject and related process, zero where that PID is zero. A PID alone is
/// not an identity: a refused spawn gives its PID back to the next claim, and
/// handle tags are seeded from the PID, so a successor can repeat both. Every
/// edge and every query is keyed on these; they are never encoded, so the
/// schema 1 wire format is unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Incarnations {
    pub subject: u64,
    pub related: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    event: Event,
    incarnations: Incarnations,
}

impl Entry {
    /// Whether this event's subject or related process is exactly `pid` in
    /// `incarnation`.
    fn concerns(&self, pid: u64, incarnation: u64) -> bool {
        let any = cfg!(absd_mutant_trace_pid_query);
        (self.event.subject_pid == pid && (any || self.incarnations.subject == incarnation))
            || (self.event.related_pid == pid && (any || self.incarnations.related == incarnation))
    }
    /// Whether this is a delegation or attenuation that issued `handle` to
    /// `pid` in `incarnation`: the only events an edge may lead to.
    fn issued(&self, pid: u64, incarnation: u64, handle: u64) -> bool {
        matches!(self.event.kind, KIND_DELEGATION | KIND_ATTENUATION)
            && self.event.related_pid == pid
            && (cfg!(absd_mutant_trace_pid_edges) || self.incarnations.related == incarnation)
            && self.event.effective_handle == handle
    }
}

/// Word 19 of a revocation whose edge existed (its handle was issued by a
/// recorded delegation or attenuation) but has been overwritten in the ring:
/// the closure is recorded, its link is visibly unknown. Never a sequence:
/// the ring stops issuing sequences before `u64::MAX` (`Ring::exhausted`).
pub const EDGE_EVICTED: u64 = u64::MAX;

/// Sequences kept back for closing revocations once ordinary sequences run
/// out. After the latch no delegation or attenuation is retained, so no
/// handle becomes traced and no edge opens; closures are then bounded by the
/// edges open at the latch, at most one per live handle: MAX_PROCESS_SLOTS
/// (64) times MAX_PROCESS_HANDLES (128) = 8192, far below 2^32.
pub const CLOSURE_RESERVE: u64 = 1 << 32;
/// The first sequence an ordinary event may not take.
pub const ORDINARY_LIMIT: u64 = u64::MAX - CLOSURE_RESERVE;
const _: () = assert!(
    ((crate::syscall::MAX_PROCESS_SLOTS * crate::syscall::MAX_PROCESS_HANDLES) as u64)
        < CLOSURE_RESERVE
);

/// What a newest-first lookup found for one (pid, incarnation, handle).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edge {
    /// The newest retained issue of the handle, not yet revoked.
    Open(u64),
    /// A retained revocation is newer than any retained issue.
    Closed,
    /// Nothing retained: never issued through the trace, or overwritten.
    Missing,
}

pub struct Ring {
    events: [Option<Entry>; CAPACITY],
    next: u64,
    dropped: u64,
    exhausted: bool,
}

impl Ring {
    pub const fn new() -> Self {
        Self {
            events: [None; CAPACITY],
            next: 1,
            dropped: 0,
            exhausted: false,
        }
    }

    /// Latched when ordinary sequences are used up (`ORDINARY_LIMIT`):
    /// every later ordinary event is refused and counted as dropped, so no
    /// summary is complete again. Closing revocations continue from the
    /// reserve. Sequences never wrap.
    pub fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// An ordinary event; false when it was refused.
    pub fn push(&mut self, event: Event, incarnations: Incarnations) -> bool {
        self.push_as(event, incarnations, false)
    }

    /// `closing` events (revocations that close a recorded edge) may use the
    /// reserve between `ORDINARY_LIMIT` and `u64::MAX - 1`; nothing else may.
    fn push_as(&mut self, mut event: Event, incarnations: Incarnations, closing: bool) -> bool {
        if self.next >= ORDINARY_LIMIT {
            self.exhausted = true;
        }
        let limit = if closing && !cfg!(absd_mutant_trace_refuse_closures) {
            u64::MAX
        } else {
            ORDINARY_LIMIT
        };
        if self.next >= limit && !cfg!(absd_mutant_trace_wrap_sequence) {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        if self.next > CAPACITY as u64 {
            self.dropped = self.dropped.saturating_add(1);
        }
        event.sequence = self.next;
        event.dropped = self.dropped;
        self.events[(self.next.wrapping_sub(1) as usize) % CAPACITY] = Some(Entry {
            event,
            incarnations,
        });
        self.next = self.next.wrapping_add(1);
        true
    }

    /// Events of exactly one incarnation: those whose subject or related
    /// process is `target_pid` in `target_incarnation`. An earlier
    /// incarnation that held the same PID is not part of the answer.
    pub fn query(
        &self,
        target_pid: u64,
        target_incarnation: u64,
        ordinal: u64,
    ) -> Option<[u8; FRAME_BYTES]> {
        if ordinal > MAX_EVENTS as u64 {
            return None;
        }
        let mut matches: [Option<Event>; MAX_EVENTS] = [None; MAX_EVENTS];
        let mut count = 0;
        let mut latest = 0;
        for entry in self.events.iter().flatten() {
            if !entry.concerns(target_pid, target_incarnation) {
                continue;
            }
            let event = &entry.event;
            latest = latest.max(event.sequence);
            if count == MAX_EVENTS {
                if event.sequence <= matches[0].map_or(0, |candidate| candidate.sequence) {
                    continue;
                }
                matches.copy_within(1.., 0);
                count -= 1;
            }
            let mut at = count;
            while at > 0
                && matches[at - 1].is_some_and(|candidate| candidate.sequence > event.sequence)
            {
                matches[at] = matches[at - 1];
                at -= 1;
            }
            matches[at] = Some(*event);
            count += 1;
        }
        if ordinal == 0 {
            return Some(
                Summary {
                    target_pid,
                    latest_sequence: latest,
                    dropped: self.dropped,
                    complete: self.dropped == 0,
                }
                .encode(),
            );
        }
        let event = if ordinal as usize <= count {
            matches[ordinal as usize - 1]
        } else {
            None
        };
        event.map(Event::encode)
    }
}

impl Default for Ring {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(clippy::too_many_arguments)]
fn event(
    subject_pid: u64,
    parent_pid: u64,
    related_pid: u64,
    kind: u8,
    operation: u8,
    object_kind: u8,
    object_generation: Option<u64>,
    source_handle: u64,
    effective_handle: u64,
    required_rights: u8,
    source_rights: u8,
    requested_rights: u8,
    effective_rights: u8,
    decision: u8,
    reason: u8,
    outcome: u8,
) -> Event {
    Event {
        sequence: 0,
        dropped: 0,
        boot: [0; 16],
        ticks: 0,
        subject_pid,
        parent_pid,
        related_pid,
        provider: PROVIDER_KERNEL,
        kind,
        operation,
        object_kind,
        object_generation,
        source_handle,
        effective_handle,
        required_rights,
        source_rights,
        requested_rights,
        effective_rights,
        decision,
        reason,
        outcome,
        edge_sequence: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn make_delegation(
    subject: u64,
    parent: u64,
    child: u64,
    source_handle: u64,
    effective_handle: u64,
    object_kind: u8,
    generation: Option<u64>,
    source_rights: u8,
    effective_rights: u8,
) -> Event {
    event(
        subject,
        parent,
        child,
        KIND_DELEGATION,
        OP_SPAWN,
        object_kind,
        generation,
        source_handle,
        effective_handle,
        0,
        source_rights,
        effective_rights,
        effective_rights,
        DECISION_ALLOWED,
        REASON_NONE,
        OUTCOME_DONE,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn make_attenuation(
    subject: u64,
    parent: u64,
    source_handle: u64,
    effective_handle: u64,
    object_kind: u8,
    generation: Option<u64>,
    source_rights: u8,
    effective_rights: u8,
) -> Event {
    event(
        subject,
        parent,
        subject,
        KIND_ATTENUATION,
        OP_DUPLICATE,
        object_kind,
        generation,
        source_handle,
        effective_handle,
        0,
        source_rights,
        effective_rights,
        effective_rights,
        DECISION_ALLOWED,
        REASON_NONE,
        OUTCOME_DONE,
    )
}

pub fn make_revocation(
    subject: u64,
    parent: u64,
    effective_handle: u64,
    object_kind: u8,
    generation: Option<u64>,
) -> Event {
    event(
        subject,
        parent,
        0,
        KIND_REVOCATION,
        OP_CLOSE,
        object_kind,
        generation,
        0,
        effective_handle,
        0,
        0,
        0,
        0,
        DECISION_ALLOWED,
        REASON_NONE,
        OUTCOME_NOT_APPLICABLE,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn make_authority_check(
    subject: u64,
    parent: u64,
    operation: u8,
    object_kind: u8,
    generation: Option<u64>,
    effective_handle: u64,
    required_rights: u8,
    effective_rights: u8,
    decision: u8,
    reason: u8,
    outcome: u8,
) -> Event {
    event(
        subject,
        parent,
        0,
        KIND_CHECK,
        operation,
        object_kind,
        generation,
        0,
        effective_handle,
        required_rights,
        effective_rights,
        effective_rights,
        effective_rights,
        decision,
        reason,
        outcome,
    )
}

impl Ring {
    /// The newest retained edge a check or revocation by `event.subject_pid`
    /// in `incarnation` on `event.effective_handle` may link to, or `None`
    /// when that incarnation's edge for the handle is already closed by a
    /// revocation or was never recorded.
    /// Retained entries newest first by sequence. Slots are circular, so
    /// after a wrap reverse slot order is not reverse sequence order; every
    /// "newest matching" lookup goes through here.
    fn newest_first(&self) -> impl Iterator<Item = &Entry> {
        let physical = cfg!(absd_mutant_trace_physical_order);
        let retained = if physical {
            0
        } else {
            (self.next - 1).min(CAPACITY as u64)
        };
        let ordered = (0..retained).filter_map(move |back| {
            self.events[(self.next - 2 - back) as usize % CAPACITY].as_ref()
        });
        let slots = physical.then(|| self.events.iter().rev().flatten());
        ordered.chain(slots.into_iter().flatten())
    }

    fn open_edge(&self, event: &Event, incarnation: u64) -> Edge {
        for entry in self.newest_first() {
            if entry.issued(event.subject_pid, incarnation, event.effective_handle) {
                return Edge::Open(entry.event.sequence);
            }
            if !cfg!(absd_mutant_trace_reclose)
                && entry.event.kind == KIND_REVOCATION
                && entry.event.subject_pid == event.subject_pid
                && entry.incarnations.subject == incarnation
                && entry.event.effective_handle == event.effective_handle
            {
                return Edge::Closed;
            }
        }
        Edge::Missing
    }

    /// The word-19 link for a revocation of `handle`: its open edge, the
    /// evicted marker when the handle was traced but its issue is no longer
    /// retained, else none.
    fn closing_edge(
        &self,
        revocation: &Event,
        incarnation: u64,
        traced: bool,
    ) -> Option<Option<u64>> {
        match self.open_edge(revocation, incarnation) {
            Edge::Open(edge) => Some(Some(edge)),
            Edge::Missing if traced && !cfg!(absd_mutant_trace_skip_evicted) => {
                Some(Some(EDGE_EVICTED))
            }
            Edge::Missing | Edge::Closed => None,
        }
    }

    /// Records an ordinary event; false when it was refused (exhaustion).
    pub fn record(&mut self, mut event: Event, incarnations: Incarnations) -> bool {
        if event.edge_sequence.is_none() && matches!(event.kind, KIND_CHECK | KIND_REVOCATION) {
            event.edge_sequence = match self.open_edge(&event, incarnations.subject) {
                Edge::Open(edge) => Some(edge),
                Edge::Closed | Edge::Missing => None,
            };
        }
        self.push(event, incarnations)
    }

    /// `close` of `handle`: linked as `closing_edge` says. A revocation that
    /// closes an edge may use the reserve; any other is ordinary. Returns
    /// whether it was retained.
    pub fn revoke(&mut self, mut revocation: Event, incarnation: u64, traced: bool) -> bool {
        debug_assert_eq!(revocation.kind, KIND_REVOCATION);
        revocation.edge_sequence = self
            .closing_edge(&revocation, incarnation, traced)
            .flatten();
        let closing = revocation.edge_sequence.is_some();
        self.push_as(
            revocation,
            Incarnations {
                subject: incarnation,
                related: 0,
            },
            closing,
        )
    }

    /// Incarnation end for one drained handle, issued as `value`: closes its
    /// edge by recording a revocation (the same form as `close`) from the
    /// closing reserve, and returns whether that closure was retained; false
    /// also when there was nothing to close. The revocation links the open edge, or carries `EDGE_EVICTED`
    /// when the handle was traced but its issue was overwritten, so a reader
    /// that saw the issue always sees it closed. A handle never traced and
    /// without a retained edge records nothing.
    #[allow(clippy::too_many_arguments)]
    pub fn end_handle(
        &mut self,
        pid: u64,
        incarnation: u64,
        parent: u64,
        value: u64,
        drained: crate::handle::Handle,
        boot: [u8; 16],
        ticks: u64,
    ) -> bool {
        let (object_kind, generation) = object_identity(drained.object);
        let mut revocation = make_revocation(pid, parent, value, object_kind, generation);
        revocation.boot = boot;
        revocation.ticks = ticks;
        let Some(edge) = self.closing_edge(&revocation, incarnation, drained.traced()) else {
            return false;
        };
        if cfg!(absd_mutant_trace_keep_edges) {
            return false;
        }
        revocation.edge_sequence = edge;
        self.push_as(
            revocation,
            Incarnations {
                subject: incarnation,
                related: 0,
            },
            true,
        )
    }
}

/// Records an ordinary event; false when exhaustion refused it.
pub fn emit(mut event: Event, incarnations: Incarnations, boot: [u8; 16], ticks: u64) -> bool {
    event.boot = boot;
    event.ticks = ticks;
    unsafe { (&mut *core::ptr::addr_of_mut!(RING)).record(event, incarnations) }
}

/// True when retained: only then is the issued handle traced
/// (`HandleTable::mark_traced`), so a refused issue owes no closure.
#[must_use]
pub fn attenuation(event: Event, incarnations: Incarnations, boot: [u8; 16], ticks: u64) -> bool {
    emit(event, incarnations, boot, ticks)
}

/// As `attenuation`.
#[must_use]
pub fn delegation(event: Event, incarnations: Incarnations, boot: [u8; 16], ticks: u64) -> bool {
    emit(event, incarnations, boot, ticks)
}

/// `close`: `closed` is the handle as it was removed from the table.
pub fn revocation(
    mut event: Event,
    incarnation: u64,
    closed: crate::handle::Handle,
    boot: [u8; 16],
    ticks: u64,
) {
    event.boot = boot;
    event.ticks = ticks;
    unsafe { (&mut *core::ptr::addr_of_mut!(RING)).revoke(event, incarnation, closed.traced()) };
}

pub fn authority_check(event: Event, incarnations: Incarnations, boot: [u8; 16], ticks: u64) {
    emit(event, incarnations, boot, ticks);
}

/// A handle leaves its table without `close`: every path that drains an
/// ending incarnation's handles (abort before publication, and the common
/// exit, kill, fault and bound retirement drain) and the FSD escrow move of
/// an issuer's two child ends call this once per handle, with the value it
/// was issued under. See `Ring::end_handle`.
pub fn end_edge(
    pid: u64,
    incarnation: u64,
    parent: u64,
    value: u64,
    drained: crate::handle::Handle,
    boot: [u8; 16],
    ticks: u64,
) -> bool {
    unsafe {
        (&mut *core::ptr::addr_of_mut!(RING)).end_handle(
            pid,
            incarnation,
            parent,
            value,
            drained,
            boot,
            ticks,
        )
    }
}

pub fn object_identity(object: crate::handle::Object) -> (u8, Option<u64>) {
    match object {
        crate::handle::Object::Pipe(id) => (OBJECT_PIPE, Some(id.generation())),
        crate::handle::Object::Diagnostics => (OBJECT_DIAGNOSTICS, None),
        _ => (OBJECT_UNKNOWN, None),
    }
}

pub fn decompose_query(query: u64) -> Option<(u64, u64)> {
    let offset = query.checked_sub(QUERY_BASE)?;
    let pid = offset / QUERY_STRIDE;
    let ordinal = offset % QUERY_STRIDE;
    if pid == 0 || ordinal > MAX_EVENTS as u64 {
        return None;
    }
    Some((pid, ordinal))
}

pub fn may_observe_process(handles: &HandleTable, pid: u64, right: u8) -> bool {
    handles.may_observe_process(pid, right)
}

pub fn authorize(current: u64, handles: &HandleTable, target: u64) -> Result<(), HandleError> {
    if current == target || may_observe_process(handles, target, RIGHT_WAIT) {
        Ok(())
    } else {
        Err(HandleError::Rights)
    }
}

static mut RING: Ring = Ring::new();

pub fn query_authorized(
    table: &ProcessTable,
    current: usize,
    target_pid: u64,
    ordinal: u64,
) -> Result<[u8; FRAME_BYTES], HandleError> {
    let target_slot = table.slot_of(target_pid).ok_or(HandleError::Rights)?;
    let target_incarnation = table.entries[target_slot].incarnation;
    if current != target_slot
        && !table.entries[current]
            .handles
            .may_observe_process(target_pid, RIGHT_WAIT)
    {
        return Err(HandleError::Rights);
    }
    unsafe {
        (&*core::ptr::addr_of!(RING))
            .query(target_pid, target_incarnation, ordinal)
            .ok_or(HandleError::Invalid)
    }
}

#[cfg(test)]
#[path = "authority_trace_tests.rs"]
mod tests;
