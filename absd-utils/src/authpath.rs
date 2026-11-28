extern crate alloc;

use alloc::{string::{String, ToString}, vec::Vec};
use core::fmt::Write as _;

pub const FRAME_BYTES: usize = 256;
pub const MAX_EVENTS: usize = 16;
pub const MAX_OUTPUT: usize = 16 * 1024;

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
/// Word 19 of a revocation whose issuing edge existed but was overwritten in
/// the kernel ring (kernel `authority_trace::EDGE_EVICTED`). Never a sequence.
pub const EDGE_EVICTED: u64 = u64::MAX;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub events: Vec<Event>,
    pub complete: bool,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Options {
    Explain,
    Run { verbose: bool, program: Vec<String> },
    Inspect { pid: u64 },
    Check { loss: bool },
    Help,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Complete,
    Inconclusive,
    Refused,
}

impl Exit {
    pub fn code(self) -> i32 {
        match self {
            Self::Complete => 0,
            Self::Inconclusive => 2,
            Self::Refused => 1,
        }
    }
}

pub const HELP: &str = "usage: authpath explain | authpath run [--verbose] -- PROGRAM [ARGS...] | authpath inspect PID | authpath check [--loss]\nLevel 2 covers real shell-child pipe/handle operations. check is only a Diagnostics validation fixture; it is not feature completion.";

fn word(frame: &[u8; FRAME_BYTES], at: usize) -> u64 {
    u64::from_le_bytes(frame[at * 8..at * 8 + 8].try_into().expect("word"))
}

fn rights(value: u64) -> (u8, u8, u8, u8) {
    (
        value as u8,
        (value >> 8) as u8,
        (value >> 16) as u8,
        (value >> 24) as u8,
    )
}

impl Event {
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
        let (required_rights, source_rights, requested_rights, effective_rights) =
            rights(word(frame, 15));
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
            required_rights,
            source_rights,
            requested_rights,
            effective_rights,
            decision,
            reason,
            outcome,
            edge_sequence: (edge != 0).then_some(edge),
        })
    }
}

impl Summary {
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

pub fn parse(args: &[String]) -> Result<Options, &'static str> {
    match args {
        [] => Err("missing authpath subcommand"),
        [flag] if flag == "--help" => Ok(Options::Help),
        [command] if command == "explain" => Ok(Options::Explain),
        [command] if command == "check" => Ok(Options::Check { loss: false }),
        [command, flag] if command == "check" && flag == "--loss" => {
            Ok(Options::Check { loss: true })
        }
        [command, pid] if command == "inspect" => pid
            .parse()
            .map(|pid| Options::Inspect { pid })
            .map_err(|_| "inspect requires a decimal PID"),
        [command, rest @ ..] if command == "run" => {
            let (verbose, operands) = match rest {
                [flag, tail @ ..] if flag == "--verbose" => (true, tail),
                _ => (false, rest),
            };
            let [separator, program @ ..] = operands else {
                return Err("run requires -- followed by PROGRAM");
            };
            if separator != "--" || program.is_empty() {
                return Err("run requires -- followed by PROGRAM");
            }
            Ok(Options::Run {
                verbose,
                program: program.to_vec(),
            })
        }
        _ => Err("unsupported authpath arguments"),
    }
}

fn operation(value: u8) -> &'static str {
    match value {
        OP_DUPLICATE => "duplicate",
        OP_SPAWN => "spawn-transfer",
        OP_CLOSE => "close",
        OP_PIPE_READ => "pipe-read",
        OP_PIPE_WRITE => "pipe-write",
        OP_OBSERVE => "diagnostics-read",
        _ => "unknown",
    }
}

fn decision(value: u8) -> &'static str {
    match value {
        DECISION_ALLOWED => "ALLOWED",
        DECISION_DENIED => "DENIED",
        DECISION_INVALID => "INVALID",
        _ => "UNKNOWN",
    }
}

fn reason(value: u8) -> &'static str {
    match value {
        REASON_NONE => "none",
        REASON_RIGHTS => "missing-right",
        REASON_BAD_HANDLE => "invalid-or-stale-handle",
        REASON_UNSUPPORTED => "unsupported",
        REASON_LOST => "observation-lost",
        REASON_MALFORMED => "malformed",
        _ => "unknown",
    }
}

fn outcome(value: u8) -> &'static str {
    match value {
        OUTCOME_DONE => "DONE",
        OUTCOME_BLOCKED => "BLOCKED",
        OUTCOME_ERROR => "ERROR",
        OUTCOME_NOT_APPLICABLE => "NOT_APPLICABLE",
        _ => "UNKNOWN",
    }
}

fn object(value: u8) -> &'static str {
    match value {
        OBJECT_PIPE => "pipe",
        OBJECT_DIAGNOSTICS => "diagnostics",
        _ => "unknown",
    }
}

fn append_event(text: &mut String, event: &Event, verbose: bool) {
    match event.kind {
        KIND_ATTENUATION => text.push_str("Attenuation: same process\n"),
        KIND_DELEGATION => text.push_str("Delegation: cross process\n"),
        KIND_REVOCATION => {
            text.push_str("Revocation: handle only; object retirement not claimed\n")
        }
        _ => text.push_str("Authority check\n"),
    }
    let _ = writeln!(
        text,
        "  event={} operation={} enforcer=kernel",
        event.sequence,
        operation(event.operation)
    );
    let _ = writeln!(
        text,
        "  Authority decision: {} ({})",
        decision(event.decision),
        reason(event.reason)
    );
    let _ = writeln!(
        text,
        "  Component-reported outcome: {}",
        outcome(event.outcome)
    );
    let _ = writeln!(
        text,
        "  subject-pid={} parent-pid={} related-pid={}",
        event.subject_pid, event.parent_pid, event.related_pid
    );
    let _ = writeln!(
        text,
        "  object={} generation={} source-handle={} effective-handle={}",
        object(event.object_kind),
        event
            .object_generation
            .map_or_else(|| "UNKNOWN".into(), |v| v.to_string()),
        event.source_handle,
        event.effective_handle
    );
    let _ = writeln!(
        text,
        "  rights required={} source={} requested={} effective={}",
        event.required_rights, event.source_rights, event.requested_rights, event.effective_rights
    );
    match event.edge_sequence {
        Some(EDGE_EVICTED) => {
            text.push_str("  observed-lineage-event=evicted (edge existed; record overwritten)\n");
        }
        Some(edge) => {
            let _ = writeln!(text, "  observed-lineage-event={edge}");
        }
        None => text.push_str("  lineage=UNKNOWN (not observed)\n"),
    }
    text.push_str("  Independent effect witness: not established\n");
    if verbose {
        let _ = writeln!(
            text,
            "  provider={} kind={} dropped={} ticks={} boot={:02x?}",
            event.provider, event.kind, event.dropped, event.ticks, event.boot
        );
        let _ = writeln!(
            text,
            "  decision-code={} reason-code={} outcome-code={}",
            event.decision, event.reason, event.outcome
        );
    }
}

pub fn render(observation: &Observation, verbose: bool) -> Result<(Vec<u8>, Exit), &'static str> {
    let mut text = String::from("authpath: level 2 (pipe/handle seam); level 3 remains open\n");
    if !observation.complete {
        let reason = observation
            .reason
            .as_deref()
            .unwrap_or("required observation unavailable");
        let _ = writeln!(text, "UNKNOWN: {reason}");
    }
    for event in &observation.events {
        append_event(&mut text, event, verbose);
    }
    if observation.events.is_empty() && observation.complete {
        text.push_str("No authority events were retained for this authorized target.\n");
    }
    let bytes = text.into_bytes();
    if bytes.len() > MAX_OUTPUT {
        return Err("receipt_output_limit");
    }
    Ok((
        bytes,
        if observation.complete {
            Exit::Complete
        } else {
            Exit::Inconclusive
        },
    ))
}
