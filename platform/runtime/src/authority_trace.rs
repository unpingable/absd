#![allow(unexpected_cfgs)]

use alloc::{format, vec::Vec};

#[allow(dead_code)]
#[path = "../../target/absd-utils-source/src/authpath.rs"]
pub mod authpath;
use authpath::{
    Event, FRAME_BYTES, MAX_EVENTS, MAX_PAGES, MAX_WINDOW_EVENTS, Observation, Summary,
    prepend_page, query_word,
};

pub use authpath::{QUERY_BASE, QUERY_STRIDE};
#[allow(dead_code)]
pub const CAPACITY: u64 = 16_384;
pub const MAX_QUERIES: u16 = 4096;
pub const ERROR_TRANSITION: i64 = -1001;
pub const EVENT_EXHAUSTED: i64 = -9;
const MAX_SNAPSHOT_ATTEMPTS: u8 = 3;

/// Evidence stays in sequence order: pages arrive newest first.
fn append_unique(evidence: &mut Vec<Event>, event: Event) {
    if !evidence.iter().any(|existing| existing.sequence == event.sequence) {
        let at = evidence.partition_point(|existing| existing.sequence < event.sequence);
        evidence.insert(at, event);
    }
}

fn evidence_matches_window(evidence: &[Event], window: &[Event]) -> bool {
    evidence.len() == window.len()
        && evidence.iter().all(|event| window.iter().any(|candidate| candidate.sequence == event.sequence))
}

pub fn query_address(pid: u64, page: u64, ordinal: u64) -> Result<u64, i64> {
    query_word(pid, page, ordinal).ok_or(-22)
}

pub fn summary_with(
    pid: u64,
    read: impl FnOnce(u64, u64) -> Result<[u8; FRAME_BYTES], i64>,
) -> Result<Summary, i64> {
    let summary = Summary::decode(&read(0, 0)?).map_err(|_| -22)?;
    if summary.target_pid != pid {
        return Err(-22);
    }
    Ok(summary)
}

pub fn events_with(
    pid: u64,
    latest: u64,
    read: impl FnMut(u64, u64) -> Result<[u8; FRAME_BYTES], i64>,
) -> Result<(Summary, Vec<Event>), i64> {
    let mut evidence = Vec::new();
    events_accumulate(pid, latest, read, &mut evidence)
}

pub fn events_accumulate(
    pid: u64,
    latest: u64,
    mut read: impl FnMut(u64, u64) -> Result<[u8; FRAME_BYTES], i64>,
    evidence: &mut Vec<Event>,
) -> Result<(Summary, Vec<Event>), i64> {
    // `read(page, ordinal)`: page 0 is the newest `MAX_EVENTS` events, each
    // next page the ones before. Only exhaustion ends a page; any other
    // error, a frame that does not decode, or pages that do not join into
    // one ascending window fail the whole read. Pages stop joining when the
    // target records an event between two of them, so that case is left to
    // the trailing summary, which reports it as a transition. At most
    // `MAX_PAGES` pages are taken, so a longer answer comes back as a full
    // window, which `answer_complete` refuses and `window_complete` accepts
    // only from a baseline taken before it filled.
    let mut events = Vec::new();
    let mut joined = true;
    for page in 0..MAX_PAGES as u64 {
        let mut held = Vec::new();
        for ordinal in 1..=MAX_EVENTS as u64 {
            match read(page, ordinal) {
                Ok(frame) => {
                    let event = Event::decode(&frame).map_err(|_| -22)?;
                    append_unique(evidence, event);
                    held.push(event);
                }
                Err(EVENT_EXHAUSTED) => break,
                Err(code) => return Err(code),
            }
        }
        match prepend_page(&mut events, held) {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => {
                joined = false;
                break;
            }
        }
    }
    let summary = Summary::decode(&read(0, 0)?).map_err(|_| -22)?;
    if summary.target_pid != pid {
        return Err(-22);
    }
    if summary.latest_sequence != latest {
        return Err(ERROR_TRANSITION);
    }
    if !joined {
        return Err(-22);
    }
    if summary.latest_sequence != 0
        && events.last().map(|event| event.sequence) != Some(summary.latest_sequence)
    {
        return Err(-22);
    }
    Ok((summary, events))
}

#[allow(dead_code)]
fn query(pid: u64, page: u64, ordinal: u64) -> Result<[u8; FRAME_BYTES], i64> {
    crate::observation::read_with_handle(0, query_address(pid, page, ordinal)?)
}

#[allow(dead_code)]
pub fn summary(pid: u64) -> Result<Summary, i64> {
    summary_with(pid, |page, ordinal| query(pid, page, ordinal))
}

#[allow(dead_code)]
pub fn events(pid: u64, latest: u64, evidence: &mut Vec<Event>) -> Result<(Summary, Vec<Event>), i64> {
    events_accumulate(pid, latest, |page, ordinal| query(pid, page, ordinal), evidence)
}

fn stable_events_with<S, E>(
    pid: u64,
    first: &Summary,
    mut summary: S,
    mut events: E,
    evidence: &mut Vec<Event>,
) -> Result<(Summary, Vec<Event>), i64>
where
    S: FnMut(u64) -> Result<Summary, i64>,
    E: FnMut(u64, u64, &mut Vec<Event>) -> Result<(Summary, Vec<Event>), i64>,
{
    let mut current = *first;
    for attempt in 0..MAX_SNAPSHOT_ATTEMPTS {
        match events(pid, current.latest_sequence, evidence) {
            Ok((summary, events)) => {
                for event in &events {
                    append_unique(evidence, *event);
                }
                return Ok((summary, events));
            }
            Err(code) if code == ERROR_TRANSITION && attempt + 1 < MAX_SNAPSHOT_ATTEMPTS => {
                current = summary(pid)?;
            }
            Err(code) => return Err(code),
        }
    }
    unreachable!()
}

/// Whether `events`, read with the trailing summary `end`, is the target's
/// whole retained answer from its start, with no baseline taken before the
/// target ran. The kernel's answer floor says where the answer begins: no
/// event of the incarnation has a lower sequence, and overwrite removes
/// sequences from 1 upward, so a drop count below the floor proves the
/// first event is still held. A kernel that does not report a floor (zero:
/// no drop count is below it), a drop count at or above it, a window at the
/// reader bound, or an event below the floor (a contradiction) is never
/// complete.
pub fn answer_complete(end: &Summary, events: &[Event]) -> bool {
    end.dropped < end.answer_floor
        && events.len() < MAX_WINDOW_EVENTS
        && events.first().is_none_or(|first| first.sequence >= end.answer_floor)
}

pub fn inspect_with<S, E>(pid: u64, mut summary: S, events: E) -> Observation
where
    S: FnMut(u64) -> Result<Summary, i64>,
    E: FnMut(u64, u64, &mut Vec<Event>) -> Result<(Summary, Vec<Event>), i64>,
{
    let first = match summary(pid) {
        Ok(summary) => summary,
        Err(code) => {
            return Observation {
                events: Vec::new(),
                complete: false,
                reason: Some(format!("observation refused ({code})")),
            };
        }
    };
    let mut evidence = Vec::new();
    match stable_events_with(pid, &first, summary, events, &mut evidence) {
        Ok((summary, events)) => {
            let complete = answer_complete(&summary, &events)
                && evidence_matches_window(&evidence, &events);
            Observation {
                events: evidence,
                complete,
                reason: (!complete).then(|| "authority event window incomplete".into()),
            }
        }
        Err(code) => Observation {
            events: evidence,
            complete: false,
            reason: Some(format!("authority event query failed ({code})")),
        },
    }
}

pub fn window_complete(
    baseline_latest: u64,
    _baseline_dropped: u64,
    end: &Summary,
    events: &[Event],
) -> bool {
    let Some(first) = events.first() else {
        return end.dropped <= baseline_latest || end.dropped == 0;
    };
    if end.dropped > baseline_latest || end.dropped >= first.sequence {
        return false;
    }
    events.len() < MAX_WINDOW_EVENTS || first.sequence <= baseline_latest.saturating_add(1)
}

pub struct Capture {
    observation: Observation,
    latest: u64,
    /// A stable answer was read (or the target had none yet).
    read: bool,
    /// The last capture read the kernel's answer without error.
    answered: bool,
    /// `with_baseline`: the summary taken before the operation. Without it
    /// the kernel's answer floor proves the start (`answer_complete`).
    baseline: Option<(u64, u64)>,
    observed_complete: bool,
    /// What the kernel said about the target's end in the last successful
    /// read; `None` before one, and after a failed or refused capture.
    ended: Option<bool>,
    settled: bool,
    finished: bool,
    pub queries: u16,
}

impl Capture {
    pub fn new(pid: u64) -> Self {
        let _ = pid;
        Self {
            observation: Observation {
                events: Vec::new(),
                complete: false,
                reason: Some("authority observation not settled".into()),
            },
            latest: 0,
            read: false,
            answered: false,
            baseline: None,
            observed_complete: false,
            ended: None,
            settled: false,
            finished: false,
            queries: 0,
        }
    }

    pub fn with_baseline(pid: u64, summary: &Summary) -> Self {
        let mut capture = Self::new(pid);
        capture.baseline = Some((summary.latest_sequence, summary.dropped));
        capture
    }

    fn complete_for(&self, end: &Summary, events: &[Event]) -> bool {
        match self.baseline {
            Some((latest, dropped)) => window_complete(latest, dropped, end, events),
            None => answer_complete(end, events),
        }
    }

    /// A successful read: the kernel's end word for the answer just held.
    /// The answer is final once the kernel says the incarnation has ended,
    /// so the capture is settled; nothing else settles a child capture. A
    /// kernel that reports no answer floor does not report the end either
    /// (both words are zero there), so it is never waited on.
    fn note_end(&mut self, end: &Summary) {
        self.answered = true;
        let reported = end.answer_floor != 0;
        self.ended = reported.then_some(end.ended);
        if reported && end.ended {
            self.settled = true;
        }
    }

    fn fail(&mut self, reason: alloc::string::String) -> Observation {
        self.observed_complete = false;
        self.answered = false;
        self.ended = None;
        self.observation.complete = false;
        self.observation.reason = Some(reason);
        self.observation.clone()
    }

    /// True while the last capture read the kernel's answer and the kernel
    /// said the target has not ended. A caller that wants a settled
    /// observation does not reap the target while this holds; any failed
    /// capture, the query cap, or the kernel's end clears it.
    pub fn awaiting_end(&self) -> bool {
        !self.finished && self.ended == Some(false)
    }

    pub fn capture_with<S, E>(&mut self, pid: u64, mut summary: S, events: E) -> Observation
    where
        S: FnMut(u64) -> Result<Summary, i64>,
        E: FnMut(u64, u64, &mut Vec<Event>) -> Result<(Summary, Vec<Event>), i64>,
    {
        if self.finished {
            return self.fail("query after reap refused".into());
        }
        if self.queries >= MAX_QUERIES {
            return self.fail("observation query limit reached".into());
        }
        self.queries += 1;
        let first = match summary(pid) {
            Ok(summary) => summary,
            Err(code) => return self.fail(format!("observation refused ({code})")),
        };
        let unchanged = first.latest_sequence == self.latest
            && if self.read {
                self.answered
            } else {
                first.latest_sequence == 0
            };
        if unchanged {
            // Nothing new since the answer last read successfully (or none
            // exists yet): it is still the whole answer, judged again
            // against this summary's drop count and end. A capture after a
            // failed one reads the answer again instead.
            let held = self.observed_complete || !self.read;
            self.read = true;
            self.observed_complete = held && self.complete_for(&first, &self.observation.events);
            self.note_end(&first);
            self.observation.complete = false;
            self.observation.reason = (!self.observed_complete)
                .then(|| "authority event window incomplete".into());
            return self.observation.clone();
        }
        match stable_events_with(pid, &first, summary, events, &mut self.observation.events) {
            Ok((summary, events)) => {
                self.read = true;
                self.latest = summary.latest_sequence;
                self.observed_complete = self.complete_for(&summary, &events)
                    && evidence_matches_window(&self.observation.events, &events);
                self.note_end(&summary);
                self.observation.complete = false;
                self.observation.reason = (!self.observed_complete)
                    .then(|| "authority event window incomplete".into());
                self.observation.clone()
            }
            Err(code) => self.fail(if code == ERROR_TRANSITION {
                "authority observation changed during capture".into()
            } else {
                format!("authority event query failed ({code})")
            }),
        }
    }

    /// Settlement by the caller, for a target that is not a child: `check`
    /// settles its own fixture once its operations are done.
    pub fn settle(&mut self) {
        self.settled = true;
    }

    pub fn finish(&mut self) -> Observation {
        self.observation.complete = self.settled && self.observed_complete;
        if !self.observation.complete && self.observation.reason.is_none() {
            self.observation.reason = Some("authority observation not settled".into());
        }
        self.finished = true;
        self.observation.clone()
    }
}

/// One step of `check`. Ordinary: a capture. Loss: summaries only. The
/// first loss step records the target's latest sequence, the fixture's own
/// first event (the operation just made recorded it); the step is true once
/// the ring's drop count reaches it, so that event itself was overwritten.
/// An earlier rise of the drop count overwrote only older events and is not
/// reported as the fixture's loss (review F1).
pub fn capture_after_operation<S, E>(
    loss: bool,
    pid: u64,
    fixture_first: &mut u64,
    capture: &mut Capture,
    mut summary: S,
    events: E,
) -> Result<bool, i64>
where
    S: FnMut(u64) -> Result<Summary, i64>,
    E: FnMut(u64, u64, &mut Vec<Event>) -> Result<(Summary, Vec<Event>), i64>,
{
    if loss {
        let now = summary(pid)?;
        if *fixture_first == 0 {
            *fixture_first = now.latest_sequence;
        }
        Ok(*fixture_first != 0 && now.dropped >= *fixture_first)
    } else {
        capture.capture_with(pid, summary, events);
        Ok(false)
    }
}
