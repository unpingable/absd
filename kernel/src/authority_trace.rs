use crate::handle::{HandleError, HandleTable};
use crate::process::ProcessTable;

pub const FRAME_BYTES: usize = 256;
/// Events in one page of a per-target answer.
pub const MAX_EVENTS: usize = 16;
/// Entries the ring retains when the build does not say: 144 bytes each,
/// 2.25 MiB of kernel static on x86_64.
pub const DEFAULT_CAPACITY: usize = if cfg!(absd_mutant_trace_default_capacity) {
    8_192
} else {
    16_384
};
/// The smallest and largest ring a build may ask for. Below the floor a
/// single 16-event page is a quarter of the ring; the ceiling is 9.0 MiB
/// of static, under `RING_BYTES_LIMIT`.
pub const MIN_CAPACITY: usize = 64;
pub const MAX_CAPACITY: usize = 65_536;
/// Retained entries: `ABSD_TRACE_RING_EVENTS` at build time (decimal, within
/// `MIN_CAPACITY..=MAX_CAPACITY`), else `DEFAULT_CAPACITY`. A profile sizes
/// its ring here; the wire format, the paged answer and every edge rule
/// are the same at any size. A value outside the range, empty or not
/// decimal fails the build: it never falls back to the default.
pub const CAPACITY: usize = capacity_or(option_env!("ABSD_TRACE_RING_EVENTS"), DEFAULT_CAPACITY);
/// The whole static ring may not exceed this at any admitted capacity.
pub const RING_BYTES_LIMIT: usize = 16 << 20;
const _: () = assert!(core::mem::size_of::<Ring>() <= RING_BYTES_LIMIT);

/// `None` (the variable is unset) is the fallback; anything else must be a
/// decimal count within the admitted range.
pub const fn capacity_or(value: Option<&str>, fallback: usize) -> usize {
    match value {
        None => fallback,
        Some(value) => match parse_capacity(value) {
            Some(capacity) => capacity,
            None => panic!("ABSD_TRACE_RING_EVENTS must be a decimal count from 64 to 65536"),
        },
    }
}

/// A decimal count within `MIN_CAPACITY..=MAX_CAPACITY`, or `None`.
pub const fn parse_capacity(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    let mut total = 0;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] < b'0' || bytes[at] > b'9' {
            return None;
        }
        total = total * 10 + (bytes[at] - b'0') as usize;
        at += 1;
    }
    if total < MIN_CAPACITY || total > MAX_CAPACITY {
        return None;
    }
    Some(total)
}
pub const QUERY_BASE: u64 = 768;
pub const QUERY_STRIDE: u64 = 32;
/// A query word is `page << QUERY_PAGE_SHIFT | QUERY_BASE + QUERY_STRIDE *
/// pid + ordinal`. Page 0 is the landed schema 1 query unchanged: the
/// newest `MAX_EVENTS` events of the target. Page `p` holds the next older
/// `MAX_EVENTS`, so the whole retained answer is addressable and no frame
/// changes. Pages count back from the newest event: a new event moves the
/// summary's latest sequence, and an overwrite only shortens the oldest
/// page, so a reader that sees the same latest before and after has read
/// one answer.
pub const QUERY_PAGE_SHIFT: u32 = 48;
/// The low field of a query word: base, target PID and ordinal.
pub const QUERY_TARGET_MASK: u64 = (1 << QUERY_PAGE_SHIFT) - 1;
/// Pages a query may name at any build: enough for a target that owns
/// every entry of the largest ring. A page past the retained answer is
/// exhausted, not invalid.
pub const MAX_PAGES: usize = MAX_CAPACITY / MAX_EVENTS;
const _: () = assert!(MAX_CAPACITY.is_multiple_of(MAX_EVENTS));
const _: () = assert!((MAX_PAGES as u64) <= 1 << (64 - QUERY_PAGE_SHIFT));
const _: () = assert!(MAX_EVENTS < QUERY_STRIDE as usize);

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
pub const RIGHT_WRITE: u32 = 1;
pub const RIGHT_WAIT: u32 = 2;
pub const RIGHT_READ: u32 = 4;
pub const RIGHT_KILL: u32 = 8;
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

/// A handle's rights as an event stores them. `handle::ALL_RIGHTS` is
/// asserted to fit 16 bits, and a handle holds and a check requires only
/// defined rights, so this drops no right; the entry stays 144 bytes.
const fn traced(rights: crate::handle::Rights) -> u16 {
    debug_assert!(rights <= 0xffff);
    rights as u16
}

/// Word 15. Each of the four rights fields is 16 bits: its low byte at
/// byte `field` and its high byte at byte `4 + field`. A frame whose rights
/// all fit a byte is therefore bit-for-bit the frame written before rights
/// bit 8 existed.
const fn pack_rights(fields: [u16; 4]) -> u64 {
    let mut word = 0;
    let mut field = 0;
    while field < 4 {
        let rights = fields[field] as u64;
        word |= (rights & 0xff) << (8 * field) | (rights >> 8) << (32 + 8 * field);
        field += 1;
    }
    word
}

const fn unpack_rights(word: u64, field: u32) -> u16 {
    ((word >> (8 * field)) & 0xff | ((word >> (32 + 8 * field)) & 0xff) << 8) as u16
}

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
    pub required_rights: u16,
    pub source_rights: u16,
    pub requested_rights: u16,
    pub effective_rights: u16,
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
    /// Word 6: the target incarnation is terminal and its handle table is
    /// drained, so no later event can concern it (`TargetState::ended`).
    pub ended: bool,
    /// Word 7: no event of the target incarnation has a lower sequence
    /// (`TargetState::floor`); zero when not reported.
    pub answer_floor: u64,
}

/// What the process table says about a queried incarnation, reported in its
/// summary. `Ring::query` (no table) reports the default: not ended, no floor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TargetState {
    /// Terminal and drained: every end-of-incarnation closure is recorded,
    /// and nothing records an event naming an ended incarnation.
    pub ended: bool,
    /// The ring's next sequence when the incarnation was claimed
    /// (`Process::trace_floor`).
    pub floor: u64,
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
            pack_rights([
                self.required_rights,
                self.source_rights,
                self.requested_rights,
                self.effective_rights,
            ]),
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
            required_rights: unpack_rights(rights, 0),
            source_rights: unpack_rights(rights, 1),
            requested_rights: unpack_rights(rights, 2),
            effective_rights: unpack_rights(rights, 3),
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
            u64::from(self.ended),
            self.answer_floor,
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
        if (8..32).any(|at| word(frame, at) != 0) {
            return Err("authority_summary_reserved");
        }
        let complete = match word(frame, 5) {
            0 => false,
            1 => true,
            _ => return Err("authority_summary_completeness"),
        };
        let ended = match word(frame, 6) {
            0 => false,
            1 => true,
            _ => return Err("authority_summary_ended"),
        };
        Ok(Self {
            target_pid: word(frame, 2),
            latest_sequence: word(frame, 3),
            dropped: word(frame, 4),
            complete,
            ended,
            answer_floor: word(frame, 7),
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

/// Cells in the open-edge index: at least twice the ring, a power of two.
/// Each cell is 0 (empty) or a ring slot plus one.
pub const INDEX_SLOTS: usize = (2 * CAPACITY).next_power_of_two();
const _: () = assert!(INDEX_SLOTS >= 2 * CAPACITY && CAPACITY < u32::MAX as usize);

/// The edge key of an entry: the (pid, incarnation, handle) whose open-edge
/// answer it can decide. An issue keys on the process it issued to, a
/// revocation on the process that revoked; a check has none. These are
/// exactly the triples `open_edge_scan` compares.
fn edge_key(entry: &Entry) -> Option<(u64, u64, u64)> {
    match entry.event.kind {
        KIND_DELEGATION | KIND_ATTENUATION => Some((
            entry.event.related_pid,
            entry.incarnations.related,
            entry.event.effective_handle,
        )),
        KIND_REVOCATION if !cfg!(absd_mutant_trace_index_skip_revocations) => Some((
            entry.event.subject_pid,
            entry.incarnations.subject,
            entry.event.effective_handle,
        )),
        _ => None,
    }
}

fn same_key(a: (u64, u64, u64), b: (u64, u64, u64)) -> bool {
    a.0 == b.0 && (cfg!(absd_mutant_trace_index_any_incarnation) || a.1 == b.1) && a.2 == b.2
}

/// Kernel log source of the line recorded when the open-edge index latches
/// the scan.
pub const DEGRADED_SOURCE: &[u8] = b"authority";
/// The line's fixed text, before the sequence number.
pub const DEGRADED_TEXT: &[u8] = b"AUTHORITY TRACE EDGE INDEX DEGRADED lookups=scan sequence=";

/// The kernel log line for a latch tripped while recording `sequence`.
pub fn degraded_line(sequence: u64) -> ([u8; 96], usize) {
    let mut line = [0u8; 96];
    line[..DEGRADED_TEXT.len()].copy_from_slice(DEGRADED_TEXT);
    let mut digits = [0u8; 20];
    let mut n = sequence;
    let mut count = 0;
    loop {
        digits[count] = b'0' + (n % 10) as u8;
        count += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let mut len = DEGRADED_TEXT.len();
    for at in (0..count).rev() {
        line[len] = digits[at];
        len += 1;
    }
    (line, len)
}

/// The cell a key's probe starts from.
fn index_home(key: (u64, u64, u64)) -> usize {
    let incarnation = if cfg!(absd_mutant_trace_index_any_incarnation) {
        0
    } else {
        key.1
    };
    let mut hash = key.0.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    hash = (hash ^ incarnation.wrapping_mul(0xc2b2_ae3d_27d4_eb4f)).rotate_left(29);
    hash = (hash ^ key.2.wrapping_mul(0x1656_67b1_9e37_79f9)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (hash ^ (hash >> 32)) as usize & (INDEX_SLOTS - 1)
}

pub struct Ring {
    events: [Option<Entry>; CAPACITY],
    /// Open-edge index: for every edge key with a retained entry, the ring
    /// slot of its newest such entry, which alone decides `open_edge`.
    /// Linear probing, backward-shift deletion, never more than half full
    /// (one cell per retained keyed entry, at most CAPACITY). All zero is
    /// empty.
    index: [u32; INDEX_SLOTS],
    next: u64,
    dropped: u64,
    exhausted: bool,
    /// Latched if the index ever could not hold a key or found a cell that
    /// names no keyed entry (neither is reachable): every later lookup is
    /// the scan, so the answer stays today's.
    degraded: bool,
}

impl Ring {
    pub const fn new() -> Self {
        Self {
            events: [None; CAPACITY],
            index: [0; INDEX_SLOTS],
            next: 1,
            dropped: 0,
            exhausted: false,
            degraded: false,
        }
    }

    /// Latched when ordinary sequences are used up (`ORDINARY_LIMIT`):
    /// every later ordinary event is refused and counted as dropped, so no
    /// summary is complete again. Closing revocations continue from the
    /// reserve. Sequences never wrap.
    pub fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// The sequence the next event will take. Every event recorded from now
    /// on has this sequence or a higher one.
    pub fn next_sequence(&self) -> u64 {
        self.next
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
        let slot = (self.next.wrapping_sub(1) as usize) % CAPACITY;
        let was_degraded = self.degraded;
        if let Some(evicted) = self.events[slot]
            && let Some(key) = edge_key(&evicted)
        {
            self.index_evict(slot, key);
        }
        let entry = Entry {
            event,
            incarnations,
        };
        self.events[slot] = Some(entry);
        if let Some(key) = edge_key(&entry) {
            self.index_insert(slot, key);
        }
        if self.degraded && !was_degraded && !cfg!(absd_mutant_trace_index_silent_degrade) {
            // Once per boot: the latch is one-way. Answers stay the scan's;
            // only the cost returns, and the kernel log says so.
            let (line, len) = degraded_line(event.sequence);
            crate::kernel_log::LOG.emit(
                DEGRADED_SOURCE,
                4,
                crate::kernel_log::timestamp(event.ticks),
                &line[..len],
                0,
            );
        }
        self.next = self.next.wrapping_add(1);
        true
    }

    /// Whether the open-edge index has latched the scan (`degraded`).
    pub fn edge_index_degraded(&self) -> bool {
        self.degraded
    }

    /// The ring slot the index holds for `key`, if any.
    fn index_find(&self, key: (u64, u64, u64)) -> Option<usize> {
        let mut at = index_home(key);
        for _ in 0..INDEX_SLOTS {
            let cell = self.index[at];
            if cell == 0 {
                return None;
            }
            let slot = cell as usize - 1;
            if self.events[slot]
                .as_ref()
                .and_then(edge_key)
                .is_some_and(|held| same_key(held, key))
            {
                return Some(slot);
            }
            at = (at + 1) & (INDEX_SLOTS - 1);
        }
        None
    }

    /// `slot` now holds the newest entry for `key`.
    fn index_insert(&mut self, slot: usize, key: (u64, u64, u64)) {
        if self.degraded {
            return;
        }
        let mut at = index_home(key);
        for _ in 0..INDEX_SLOTS {
            let cell = self.index[at];
            if cell == 0 {
                self.index[at] = slot as u32 + 1;
                return;
            }
            let held = self.events[cell as usize - 1].as_ref().and_then(edge_key);
            match held {
                None => break,
                Some(held) if same_key(held, key) => {
                    if !cfg!(absd_mutant_trace_index_keep_older) {
                        self.index[at] = slot as u32 + 1;
                    }
                    return;
                }
                Some(_) => at = (at + 1) & (INDEX_SLOTS - 1),
            }
        }
        if !cfg!(absd_mutant_trace_index_ignore_full) {
            self.degraded = true;
        }
    }

    /// The entry at `slot`, keyed `key`, is about to be overwritten. If it
    /// is still its key's newest entry, every older one is gone too, so the
    /// key leaves the index; otherwise a newer entry holds the key.
    fn index_evict(&mut self, slot: usize, key: (u64, u64, u64)) {
        if self.degraded || cfg!(absd_mutant_trace_index_keep_evicted) {
            return;
        }
        let mask = INDEX_SLOTS - 1;
        let mut hole = index_home(key);
        let mut probed = 0;
        loop {
            let cell = self.index[hole];
            if cell == 0 || probed == INDEX_SLOTS {
                return;
            }
            let found = if cfg!(absd_mutant_trace_index_evict_any) {
                self.events[cell as usize - 1]
                    .as_ref()
                    .and_then(edge_key)
                    .is_some_and(|held| same_key(held, key))
            } else {
                cell as usize == slot + 1
            };
            if found {
                break;
            }
            hole = (hole + 1) & mask;
            probed += 1;
        }
        if cfg!(absd_mutant_trace_index_no_shift) {
            self.index[hole] = 0;
            return;
        }
        let mut at = hole;
        let mut shifted = 0;
        loop {
            // Bounded like every other probe: a table with no empty cell
            // breaks the invariant, and must latch the scan, not spin under
            // the kernel lock.
            if shifted == INDEX_SLOTS {
                self.degraded = true;
                return;
            }
            shifted += 1;
            at = (at + 1) & mask;
            let cell = self.index[at];
            if cell == 0 {
                break;
            }
            let Some(held) = self.events[cell as usize - 1].as_ref().and_then(edge_key) else {
                self.degraded = true;
                return;
            };
            let home = index_home(held);
            // The cell may fill the hole when the hole lies on its probe
            // path, cyclically between its home and its current cell.
            if (at.wrapping_sub(home) & mask) >= (at.wrapping_sub(hole) & mask) {
                self.index[hole] = cell;
                hole = at;
            }
        }
        self.index[hole] = 0;
    }

    /// Events of exactly one incarnation: those whose subject or related
    /// process is `target_pid` in `target_incarnation`. An earlier
    /// incarnation that held the same PID is not part of the answer.
    /// Ordinal 0 (page 0 only) is the summary. Ordinals 1 to `MAX_EVENTS`
    /// are the events of `page`, oldest first; page `p` holds the matching
    /// events ranked `p * MAX_EVENTS` to `p * MAX_EVENTS + MAX_EVENTS - 1`
    /// counting back from the newest. `None` past the retained answer.
    pub fn query(
        &self,
        target_pid: u64,
        target_incarnation: u64,
        page: u64,
        ordinal: u64,
    ) -> Option<[u8; FRAME_BYTES]> {
        self.query_target(
            target_pid,
            target_incarnation,
            page,
            ordinal,
            TargetState::default(),
        )
    }

    /// `query`, with the summary reporting `state` for the incarnation.
    pub fn query_target(
        &self,
        target_pid: u64,
        target_incarnation: u64,
        page: u64,
        ordinal: u64,
        state: TargetState,
    ) -> Option<[u8; FRAME_BYTES]> {
        if ordinal > MAX_EVENTS as u64 || page >= MAX_PAGES as u64 || (ordinal == 0 && page != 0) {
            return None;
        }
        let mut matching = self
            .newest_first()
            .filter(|entry| entry.concerns(target_pid, target_incarnation));
        if ordinal == 0 {
            return Some(
                Summary {
                    target_pid,
                    latest_sequence: matching.next().map_or(0, |entry| entry.event.sequence),
                    dropped: self.dropped,
                    complete: self.dropped == 0,
                    ended: state.ended,
                    answer_floor: state.floor,
                }
                .encode(),
            );
        }
        let skipped = if cfg!(absd_mutant_trace_page_ignored) {
            0
        } else {
            page as usize * MAX_EVENTS
        };
        let mut held: [Option<Event>; MAX_EVENTS] = [None; MAX_EVENTS];
        let mut count = 0;
        for entry in matching.skip(skipped).take(MAX_EVENTS) {
            held[count] = Some(entry.event);
            count += 1;
        }
        if ordinal as usize > count {
            return None;
        }
        let at = if cfg!(absd_mutant_trace_page_newest_first) {
            ordinal as usize - 1
        } else {
            count - ordinal as usize
        };
        held[at].map(Event::encode)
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
    required_rights: u32,
    source_rights: u32,
    requested_rights: u32,
    effective_rights: u32,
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
        required_rights: traced(required_rights),
        source_rights: traced(source_rights),
        requested_rights: traced(requested_rights),
        effective_rights: traced(effective_rights),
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
    source_rights: u32,
    effective_rights: u32,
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
    source_rights: u32,
    effective_rights: u32,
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
    required_rights: u32,
    effective_rights: u32,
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

    /// What `open_edge_scan` answers, from the index: the key's newest
    /// retained entry decides it. The semantic mutants of the scan, and a
    /// degraded index, use the scan itself.
    fn open_edge(&self, event: &Event, incarnation: u64) -> Edge {
        if self.degraded
            || cfg!(absd_mutant_trace_pid_edges)
            || cfg!(absd_mutant_trace_reclose)
            || cfg!(absd_mutant_trace_physical_order)
        {
            return self.open_edge_scan(event, incarnation);
        }
        match self.index_find((event.subject_pid, incarnation, event.effective_handle)) {
            None => Edge::Missing,
            Some(slot) => match self.events[slot] {
                Some(entry) if entry.event.kind == KIND_REVOCATION => Edge::Closed,
                Some(entry) => Edge::Open(entry.event.sequence),
                None => Edge::Missing,
            },
        }
    }

    /// The reference answer: retained entries newest first, the first issue
    /// or revocation of the handle by this incarnation decides. O(CAPACITY).
    fn open_edge_scan(&self, event: &Event, incarnation: u64) -> Edge {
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

/// The target PID, page and ordinal of an authority query word, or `None`
/// for any other encoding: a PID of zero, an ordinal above `MAX_EVENTS`, a
/// page of `MAX_PAGES` or more, or a summary on a page other than 0. A
/// target PID must fit the low field (at most 2^43 - 25); authorization is
/// always checked against the PID decoded here.
pub fn decompose_query(query: u64) -> Option<(u64, u64, u64)> {
    let page = query >> QUERY_PAGE_SHIFT;
    let offset = (query & QUERY_TARGET_MASK).checked_sub(QUERY_BASE)?;
    let pid = offset / QUERY_STRIDE;
    let ordinal = offset % QUERY_STRIDE;
    let unbounded = cfg!(absd_mutant_trace_page_unbounded);
    if pid == 0
        || ordinal > MAX_EVENTS as u64
        || (page >= MAX_PAGES as u64 && !unbounded)
        || (ordinal == 0 && page != 0 && !cfg!(absd_mutant_trace_page_summary))
    {
        return None;
    }
    Some((pid, page, ordinal))
}

pub fn may_observe_process(handles: &HandleTable, pid: u64, right: u32) -> bool {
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

/// The global ring's next sequence: an incarnation claimed now has no event
/// below it (`Process::trace_floor`).
pub fn next_sequence() -> u64 {
    unsafe { (&*core::ptr::addr_of!(RING)).next_sequence() }
}

/// Whether the global ring's open-edge index has latched the scan; the
/// kernel log carries `DEGRADED_TEXT` once when it does.
pub fn edge_index_degraded() -> bool {
    unsafe { (&*core::ptr::addr_of!(RING)).edge_index_degraded() }
}

/// What the table says about `entry` for its summary. Ended only once the
/// handle table is drained: the end-of-incarnation closures are recorded
/// while handles are taken out of it, so a terminal entry still holding a
/// handle may record one more closure. The floor proves a start only while
/// the drop count counts evictions, oldest first; after the exhaustion latch
/// a refused event is counted without evicting the lowest sequence, so an
/// `exhausted` ring reports no floor (zero).
pub fn target_state(entry: &crate::process::Process, exhausted: bool) -> TargetState {
    TargetState {
        ended: !cfg!(absd_mutant_trace_ended_never)
            && entry.is_terminal()
            && (cfg!(absd_mutant_trace_ended_undrained) || entry.handles.live_count() == 0),
        floor: if exhausted && !cfg!(absd_mutant_trace_floor_after_exhaustion) {
            0
        } else if cfg!(absd_mutant_trace_floor_at_query) {
            next_sequence()
        } else {
            entry.trace_floor
        },
    }
}

pub fn query_authorized(
    table: &ProcessTable,
    current: usize,
    target_pid: u64,
    page: u64,
    ordinal: u64,
) -> Result<[u8; FRAME_BYTES], HandleError> {
    let target_slot = table.slot_of(target_pid).ok_or(HandleError::Rights)?;
    let target_incarnation = table.entries[target_slot].incarnation;
    let exhausted = unsafe { (&*core::ptr::addr_of!(RING)).exhausted() };
    let state = target_state(&table.entries[target_slot], exhausted);
    if current != target_slot
        && !table.entries[current]
            .handles
            .may_observe_process(target_pid, RIGHT_WAIT)
    {
        return Err(HandleError::Rights);
    }
    unsafe {
        (&*core::ptr::addr_of!(RING))
            .query_target(target_pid, target_incarnation, page, ordinal, state)
            .ok_or(HandleError::Invalid)
    }
}

#[cfg(test)]
#[path = "authority_trace_tests.rs"]
mod tests;
