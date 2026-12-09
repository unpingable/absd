//! Fixed JSON records for the lab raw-COM1 consumer; no general JSON writer.
use super::{Checkpoint, Coverage, Error, Snapshot, State};
use crate::memory::{MAX_EXTENDED_FRAMES, MAX_OWNER_ID, PAGE_SIZE};
use crate::process::Identity;
use core::fmt::{self, Write};

pub const LINE_BYTES: usize = 512;
pub const SUMMARY_RECORDS: usize = 11;

#[derive(Clone, Copy)]
pub struct Context {
    pub boot: [u8; 16],
    pub identity: Identity,
}
#[derive(Clone, Copy)]
pub struct Metadata {
    pub parent: u64,
    pub program: u64,
    pub published: bool,
    pub stack_used: Option<u64>,
}

struct Line {
    bytes: [u8; LINE_BYTES],
    len: usize,
}
impl Line {
    fn new() -> Self {
        Self {
            bytes: [0; LINE_BYTES],
            len: 0,
        }
    }
    fn as_str(&self) -> Result<&str, Error> {
        core::str::from_utf8(&self.bytes[..self.len]).map_err(|_| Error::Inconsistent)
    }
}
impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        if end > LINE_BYTES {
            return Err(fmt::Error);
        }
        self.bytes[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
struct Hex<'a>(&'a [u8; 16]);
impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
struct StackUsed(Option<u64>);
impl fmt::Display for StackUsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(n) => write!(f, "{n}"),
            None => f.write_str("null"),
        }
    }
}
struct StateFields<'a>(&'a State);
impl fmt::Display for StateFields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0;
        let (present, total, used) = s
            .reservation
            .map_or((false, 0, 0), |r| (true, r.total, r.used));
        write!(
            f,
            "\"event\":{},\"user\":{},\"tables\":{},\"stack\":{},\"present\":{present},\"total\":{total},\"used\":{used},\"held\":{}",
            s.event,
            s.user,
            s.tables,
            s.stack,
            s.held()
        )
    }
}
struct Emitter<F> {
    context: Context,
    sink: F,
    digest: u32,
    records: u64,
}
impl<F: FnMut(&str)> Emitter<F> {
    fn new(context: Context, sink: F) -> Self {
        Self {
            context,
            sink,
            digest: 0x811c9dc5,
            records: 0,
        }
    }
    fn record(&mut self, kind: &str, fields: fmt::Arguments<'_>) -> Result<(), Error> {
        let mut line = Line::new();
        write!(
            line,
            "REGIONS OBSERVER {{\"v\":1,\"type\":\"{kind}\",\"boot\":\"{}\",\"pid\":{},\"inc\":{},",
            Hex(&self.context.boot),
            self.context.identity.pid,
            self.context.identity.incarnation
        )
        .map_err(|_| Error::Inconsistent)?;
        line.write_fmt(fields).map_err(|_| Error::Inconsistent)?;
        line.write_str("}\n").map_err(|_| Error::Inconsistent)?;
        for byte in &line.bytes[..line.len] {
            self.digest = (self.digest ^ u32::from(*byte)).wrapping_mul(0x01000193);
        }
        self.records += 1;
        (self.sink)(line.as_str()?);
        Ok(())
    }
}

fn valid_context(context: Context, parent: u64, program: u64) -> bool {
    context.identity.pid > 0
        && context.identity.pid <= u64::from(MAX_OWNER_ID)
        && context.identity.incarnation > 0
        && parent <= u64::from(MAX_OWNER_ID)
        && program <= u64::from(u32::MAX)
}
fn bounded_state(s: State) -> bool {
    s.valid()
        && s.owned() <= MAX_EXTENDED_FRAMES as u64
        && s.reservation
            .is_none_or(|r| r.total <= MAX_EXTENDED_FRAMES as u64)
}

/// Validate the whole snapshot before emitting a success prefix.
fn validate(context: Context, s: &Snapshot, metadata: Metadata) -> Result<(), Error> {
    if !valid_context(context, metadata.parent, metadata.program) || context.identity != s.identity
    {
        return Err(Error::InvalidIdentity);
    }
    let stack_bytes = crate::layout::KERNEL_STACK_PAGES as u64 * PAGE_SIZE;
    if !s.closed
        || !bounded_state(s.current)
        || s.current.owned() != 0
        || s.current.reservation.is_some()
        || s.current.event == 0
        || (s.peaks.stack.value != 0
            && s.peaks.stack.value != crate::layout::KERNEL_STACK_PAGES as u64)
        || (metadata.published && s.peaks.stack.value != crate::layout::KERNEL_STACK_PAGES as u64)
        || (s.peaks.stack.value == 0) != metadata.stack_used.is_none()
        || metadata.stack_used.is_some_and(|n| n > stack_bytes)
    {
        return Err(Error::Inconsistent);
    }
    let states = [
        s.peaks.user.at,
        s.peaks.tables.at,
        s.peaks.stack.at,
        s.peaks.total.at,
        s.peaks.held.at,
        s.current,
    ];
    // Validate sums and reservation subtraction before reading derived peak
    // values. Malformed snapshots must refuse rather than overflow/panic.
    if states.iter().any(|state| !bounded_state(*state)) {
        return Err(Error::Inconsistent);
    }
    for (peak, value) in [
        (s.peaks.user, s.peaks.user.at.user),
        (s.peaks.tables, s.peaks.tables.at.tables),
        (s.peaks.stack, s.peaks.stack.at.stack),
        (s.peaks.total, s.peaks.total.at.owned()),
        (s.peaks.held, s.peaks.held.at.held()),
    ] {
        if peak.value != value
            || peak.at.event >= s.current.event
            || (peak.value != 0 && peak.at.event == 0)
        {
            return Err(Error::Inconsistent);
        }
    }
    for state in states {
        if !bounded_state(state)
            || state.user > s.peaks.user.value
            || state.tables > s.peaks.tables.value
            || state.stack > s.peaks.stack.value
            || state.owned() > s.peaks.total.value
            || state.held() > s.peaks.held.value
        {
            return Err(Error::Inconsistent);
        }
        for other in states {
            if state.event == other.event && state != other {
                return Err(Error::Inconsistent);
            }
        }
    }
    let coverage = [s.coverage.heap.at, s.coverage.leaves.at, s.coverage.last];
    if s.coverage.checkpoints == 0
        || s.coverage.last.sequence != s.coverage.checkpoints
        || s.coverage.last.allocator_event.checked_add(1) != Some(s.current.event)
        || s.coverage.last.coverage != Coverage::EMPTY
        || s.coverage.heap.value != s.coverage.heap.at.coverage.heap_pages
        || s.coverage.leaves.value != s.coverage.leaves.at.coverage.leaves
    {
        return Err(Error::Inconsistent);
    }
    for point in coverage {
        if point.sequence == 0
            || point.sequence > s.coverage.checkpoints
            || point.allocator_event >= s.current.event
            || !point.coverage.valid()
            || point.coverage.user_pages > s.peaks.user.value
            || point.coverage.tables > s.peaks.tables.value
            || point.coverage.heap_pages > s.coverage.heap.value
            || point.coverage.leaves > s.coverage.leaves.value
        {
            return Err(Error::Inconsistent);
        }
        for other in coverage {
            if point.sequence == other.sequence && point != other {
                return Err(Error::Inconsistent);
            }
        }
        for state in states {
            if state.event == point.allocator_event
                && (state.user != point.coverage.user_pages
                    || state.tables != point.coverage.tables)
            {
                return Err(Error::Inconsistent);
            }
        }
    }
    Ok(())
}

pub fn emit_claim(
    context: Context,
    parent: u64,
    program: u64,
    sink: impl FnMut(&str),
) -> Result<(), Error> {
    if !valid_context(context, parent, program) {
        return Err(Error::InvalidIdentity);
    }
    Emitter::new(context, sink).record("claim", format_args!("\"parent\":{parent},\"program\":{program},\"heap_start\":{},\"heap_end\":{},\"directories\":{}", crate::layout::USER_HEAP_BASE, crate::layout::USER_HEAP_END, crate::layout::USER_DIRECTORIES))
}

pub fn emit_summary(
    context: Context,
    s: &Snapshot,
    metadata: Metadata,
    sink: impl FnMut(&str),
) -> Result<(), Error> {
    validate(context, s, metadata)?;
    let mut out = Emitter::new(context, sink);
    out.record("begin", format_args!("\"parent\":{},\"program\":{},\"events\":{},\"checkpoints\":{},\"published\":{},\"stack_used\":{}", metadata.parent, metadata.program, s.current.event, s.coverage.checkpoints, metadata.published, StackUsed(metadata.stack_used)))?;
    for (name, peak) in [
        ("user", &s.peaks.user),
        ("tables", &s.peaks.tables),
        ("stack", &s.peaks.stack),
        ("total", &s.peaks.total),
        ("held", &s.peaks.held),
    ] {
        out.record(
            "peak",
            format_args!(
                "\"name\":\"{name}\",\"value\":{},{}",
                peak.value,
                StateFields(&peak.at)
            ),
        )?;
    }
    for (name, value, point) in [
        ("heap", s.coverage.heap.value, s.coverage.heap.at),
        ("leaves", s.coverage.leaves.value, s.coverage.leaves.at),
        ("last", 0, s.coverage.last),
    ] {
        emit_coverage(&mut out, name, value, point)?;
    }
    out.record(
        "final",
        format_args!("{},\"closed\":true", StateFields(&s.current)),
    )?;
    let (records, digest) = (out.records, out.digest);
    out.record(
        "end",
        format_args!("\"records\":{records},\"digest\":\"{digest:08x}\""),
    )
}

fn emit_coverage<F: FnMut(&str)>(
    out: &mut Emitter<F>,
    name: &str,
    value: u64,
    point: Checkpoint,
) -> Result<(), Error> {
    let c = point.coverage;
    out.record("coverage", format_args!("\"name\":\"{name}\",\"value\":{value},\"checkpoint\":{},\"allocator_event\":{},\"heap_pages\":{},\"leaves\":{},\"tables\":{},\"user_pages\":{},\"low\":{},\"high\":{}", point.sequence, point.allocator_event, c.heap_pages, c.leaves, c.tables, c.user_pages, c.heap_low, c.heap_high))
}

pub fn emit_refusal(
    identity: Identity,
    error: Error,
    mut sink: impl FnMut(&str),
) -> Result<(), Error> {
    let code = match error {
        Error::InvalidIdentity => 1,
        Error::Slot => 2,
        Error::LivePredecessor => 3,
        Error::StaleIdentity => 4,
        Error::UnknownOwner(_) => 5,
        Error::Arithmetic => 6,
        Error::Inconsistent => 7,
        Error::StillOwned => 8,
        Error::BootUnavailable => 9,
    };
    let mut line = Line::new();
    writeln!(
        line,
        "REGIONS OBSERVER {{\"v\":1,\"type\":\"refused\",\"pid\":{},\"inc\":{},\"code\":{code}}}",
        identity.pid, identity.incarnation
    )
    .map_err(|_| Error::Inconsistent)?;
    sink(line.as_str()?);
    Ok(())
}
