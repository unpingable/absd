#![allow(unexpected_cfgs)]

use alloc::{format, vec::Vec};

#[allow(dead_code)]
#[path = "../../target/absd-utils-source/src/authpath.rs"]
pub mod authpath;
use authpath::{Event, FRAME_BYTES, KIND_DELEGATION, MAX_EVENTS, OP_SPAWN, Observation, Summary};

pub const QUERY_BASE: u64 = 768;
pub const QUERY_STRIDE: u64 = 32;
#[allow(dead_code)]
pub const CAPACITY: u64 = 16_384;
pub const MAX_QUERIES: u16 = 4096;
pub const ERROR_TRANSITION: i64 = -1001;
pub const EVENT_EXHAUSTED: i64 = -9;
const MAX_SNAPSHOT_ATTEMPTS: u8 = 3;

fn append_unique(evidence: &mut Vec<Event>, event: Event) {
    if !evidence.iter().any(|existing| existing.sequence == event.sequence) {
        evidence.push(event);
    }
}

fn evidence_matches_window(evidence: &[Event], window: &[Event]) -> bool {
    evidence.len() == window.len()
        && evidence.iter().all(|event| window.iter().any(|candidate| candidate.sequence == event.sequence))
}

pub fn query_address(pid: u64, ordinal: u64) -> Result<u64, i64> {
    pid.checked_mul(QUERY_STRIDE)
        .and_then(|base| base.checked_add(QUERY_BASE))
        .and_then(|base| base.checked_add(ordinal))
        .ok_or(-22)
}

pub fn summary_with(
    pid: u64,
    read: impl FnOnce(u64) -> Result<[u8; FRAME_BYTES], i64>,
) -> Result<Summary, i64> {
    let summary = Summary::decode(&read(0)?).map_err(|_| -22)?;
    if summary.target_pid != pid {
        return Err(-22);
    }
    Ok(summary)
}

pub fn events_with(
    pid: u64,
    latest: u64,
    read: impl FnMut(u64) -> Result<[u8; FRAME_BYTES], i64>,
) -> Result<(Summary, Vec<Event>), i64> {
    let mut evidence = Vec::new();
    events_accumulate(pid, latest, read, &mut evidence)
}

pub fn events_accumulate(
    pid: u64,
    latest: u64,
    mut read: impl FnMut(u64) -> Result<[u8; FRAME_BYTES], i64>,
    evidence: &mut Vec<Event>,
) -> Result<(Summary, Vec<Event>), i64> {
    let mut events = Vec::new();
    for ordinal in 1..=MAX_EVENTS as u64 {
        match read(ordinal) {
            Ok(frame) => {
                let event = Event::decode(&frame).map_err(|_| -22)?;
                append_unique(evidence, event);
                events.push(event);
            }
            Err(EVENT_EXHAUSTED) => break,
            Err(code) => return Err(code),
        }
    }
    let summary = Summary::decode(&read(0)?).map_err(|_| -22)?;
    if summary.target_pid != pid {
        return Err(-22);
    }
    if summary.latest_sequence != latest {
        return Err(ERROR_TRANSITION);
    }
    if summary.latest_sequence != 0
        && events.last().map(|event| event.sequence) != Some(summary.latest_sequence)
    {
        return Err(-22);
    }
    Ok((summary, events))
}

#[allow(dead_code)]
fn query(pid: u64, ordinal: u64) -> Result<[u8; FRAME_BYTES], i64> {
    crate::observation::read_with_handle(0, query_address(pid, ordinal)?)
}

#[allow(dead_code)]
pub fn summary(pid: u64) -> Result<Summary, i64> {
    summary_with(pid, |ordinal| query(pid, ordinal))
}

#[allow(dead_code)]
pub fn events(pid: u64, latest: u64, evidence: &mut Vec<Event>) -> Result<(Summary, Vec<Event>), i64> {
    events_accumulate(pid, latest, |ordinal| query(pid, ordinal), evidence)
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
            let anchor = events.iter().find(|event| {
                event.related_pid == pid
                    && event.kind == KIND_DELEGATION
                    && event.operation == OP_SPAWN
            });
            let (baseline_latest, baseline_dropped) = match anchor {
                Some(event) => (event.sequence.saturating_sub(1), event.dropped),
                None => (0, first.dropped),
            };
            let complete = window_complete(baseline_latest, baseline_dropped, &summary, &events)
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
    events.len() < MAX_EVENTS || first.sequence <= baseline_latest.saturating_add(1)
}

pub struct Capture {
    observation: Observation,
    latest: u64,
    baseline_latest: Option<u64>,
    baseline_dropped: Option<u64>,
    observed_complete: bool,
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
            baseline_latest: None,
            baseline_dropped: None,
            observed_complete: false,
            settled: false,
            finished: false,
            queries: 0,
        }
    }

    pub fn with_baseline(pid: u64, summary: &Summary) -> Self {
        let mut capture = Self::new(pid);
        capture.baseline_latest = Some(summary.latest_sequence);
        capture.baseline_dropped = Some(summary.dropped);
        capture
    }

    pub fn capture_with<S, E>(&mut self, pid: u64, mut summary: S, events: E) -> Observation
    where
        S: FnMut(u64) -> Result<Summary, i64>,
        E: FnMut(u64, u64, &mut Vec<Event>) -> Result<(Summary, Vec<Event>), i64>,
    {
        if self.finished {
            self.observed_complete = false;
            self.observation.complete = false;
            self.observation.reason = Some("query after reap refused".into());
            return self.observation.clone();
        }
        if self.queries >= MAX_QUERIES {
            self.observed_complete = false;
            self.observation.complete = false;
            self.observation.reason = Some("observation query limit reached".into());
            return self.observation.clone();
        }
        self.queries += 1;
        let first = match summary(pid) {
            Ok(summary) => summary,
            Err(code) => {
                self.observed_complete = false;
                self.observation.complete = false;
                self.observation.reason = Some(format!("observation refused ({code})"));
                return self.observation.clone();
            }
        };
        if first.latest_sequence == self.latest {
            let empty_loss = first.latest_sequence == 0 && first.dropped != 0;
            let new_loss = first.dropped > self.baseline_dropped.unwrap_or(0);
            if self.observation.events.is_empty() && (empty_loss || new_loss) {
                self.observed_complete = false;
                self.observation.reason = Some("authority event window incomplete".into());
            } else if self.observation.reason.as_deref().is_none_or(|reason| reason == "authority observation not settled") {
                self.observed_complete = true;
                self.observation.reason = None;
            }
            self.observation.complete = false;
            return self.observation.clone();
        }
        match stable_events_with(pid, &first, summary, events, &mut self.observation.events) {
            Ok((summary, events)) => {
                if self.baseline_latest.is_none() {
                    let anchor = events.iter().find(|event| {
                        event.related_pid == pid
                            && event.kind == KIND_DELEGATION
                            && event.operation == OP_SPAWN
                    });
                    let (latest, dropped) = match anchor {
                        Some(event) => (event.sequence.saturating_sub(1), event.dropped),
                        None => (0, first.dropped),
                    };
                    self.baseline_latest = Some(latest);
                    self.baseline_dropped = Some(dropped);
                }
                self.latest = summary.latest_sequence;
                self.observed_complete = window_complete(
                    self.baseline_latest.expect("capture baseline"),
                    self.baseline_dropped.expect("capture drop baseline"),
                    &summary,
                    &events,
                ) && evidence_matches_window(&self.observation.events, &events);
                self.observation.complete = false;
                self.observation.reason = (!self.observed_complete)
                    .then(|| "authority event window incomplete".into());
            }
            Err(code) => {
                self.observed_complete = false;
                self.observation.complete = false;
                self.observation.reason = Some(if code == ERROR_TRANSITION {
                    "authority observation changed during capture".into()
                } else {
                    format!("authority event query failed ({code})")
                });
            }
        }
        self.observation.clone()
    }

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

pub fn capture_after_operation<S, E>(
    loss: bool,
    pid: u64,
    baseline_dropped: u64,
    capture: &mut Capture,
    mut summary: S,
    events: E,
) -> Result<bool, i64>
where
    S: FnMut(u64) -> Result<Summary, i64>,
    E: FnMut(u64, u64, &mut Vec<Event>) -> Result<(Summary, Vec<Event>), i64>,
{
    if loss {
        Ok(summary(pid)?.dropped > baseline_dropped)
    } else {
        capture.capture_with(pid, summary, events);
        Ok(false)
    }
}
