//! Bounded init-attribution and exact-PID process acquisition for `why sshd`
//! (`why served` in a no-SSH image).
use crate::model::{Attribution, Issue, ProcessSample, Sshd};
// The worker's name in this image selection (fsd/src/journal.rs WORKER_NAME):
// the stock image's worker is `sshd`, a no-SSH image's is `served`.
#[cfg(not(feature = "no-ssh"))]
macro_rules! worker {
    () => {
        "sshd"
    };
}
#[cfg(feature = "no-ssh")]
macro_rules! worker {
    () => {
        "served"
    };
}

#[path = "../runtime/src/capacity_wire.rs"]
mod capacity_wire;
pub use capacity_wire::Capacity;
#[path = "../runtime/src/kernel_log_wire.rs"]
mod kernel_log_wire;
pub use kernel_log_wire::{Cursor, Read, Record};

const MAX_READS: usize = 256;

fn malformed() -> Issue {
    Issue::code(-22)
}

/// Split the kernel-written `pid=<digits> stream=<token> ` prefix from the
/// producer body without interpreting the body.
fn kernel_prefix(text: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let rest = text.strip_prefix(b"pid=")?;
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let (pid, rest) = rest.split_at(digits);
    let rest = rest.strip_prefix(b" stream=")?;
    let space = rest.iter().position(|&b| b == b' ')?;
    if pid.is_empty() || space == 0 {
        return None;
    }
    Some((pid, &rest[..space], &rest[space + 1..]))
}

fn lifecycle(record: &Record) -> Option<Result<Attribution, Issue>> {
    if record.source() != concat!("service.", worker!()).as_bytes() {
        return None;
    }
    let Some((pid, stream, body)) = kernel_prefix(record.text()) else {
        return Some(Err(malformed()));
    };
    match stream {
        b"stdout" | b"stderr" => return None,
        b"lifecycle" => {}
        _ => return Some(Err(malformed())),
    }
    let Ok(body) = std::str::from_utf8(body) else {
        return Some(Err(malformed()));
    };
    if record.severity != 5
        || record.flags != 0
        || record.ticks.is_none_or(|ticks| ticks > i64::MAX as u64)
    {
        return Some(Err(malformed()));
    }
    let Some(pid) = std::str::from_utf8(pid)
        .ok()
        .and_then(|pid| pid.parse::<u64>().ok())
    else {
        return Some(Err(malformed()));
    };
    if pid == 0 {
        return Some(Err(malformed()));
    }
    let ended = if body == "started" {
        None
    } else if let Some(status) = body.strip_prefix("ended status=") {
        match status.parse::<i64>() {
            Ok(status) => Some(status),
            Err(_) => return Some(Err(malformed())),
        }
    } else {
        return Some(Err(malformed()));
    };
    Some(Ok(Attribution {
        pid,
        sequence: record.sequence,
        ticks: record.ticks,
        ended,
    }))
}

fn process_row(frame: &[u8; 256], slot: u64) -> Result<ProcessSample, Issue> {
    let word = |n: usize| u64::from_le_bytes(frame[n * 8..n * 8 + 8].try_into().unwrap());
    if word(0) != 1 || word(1) != 1 || word(3) != slot || word(7) > 7 || word(2) > i64::MAX as u64 {
        return Err(malformed());
    }
    Ok(ProcessSample {
        slot,
        pid: word(4),
        state: word(7),
        ticks: word(2),
    })
}

pub fn collect(
    budget: u64,
    mut ticks: impl FnMut() -> u64,
    capacity: impl FnOnce() -> Result<Capacity, i64>,
    mut process: impl FnMut(u64) -> Result<[u8; 256], i64>,
    mut log: impl FnMut(&mut Cursor) -> Result<Read, i64>,
) -> Sshd {
    let start = ticks();
    let mut result = Sshd {
        attribution: None,
        process: None,
        issue: None,
        complete: false,
        latest_complete: true,
        transition: false,
        nic: None,
    };
    let mut check = || {
        let now = ticks();
        if now > i64::MAX as u64 || now < start || now - start >= budget {
            Err(Issue::code(-110))
        } else {
            Ok(())
        }
    };
    let mut cursor = Cursor::new();
    let mut fence = None;
    let mut first = true;
    let mut log_failed = false;
    let mut snapshot_complete = false;
    for _ in 0..MAX_READS {
        if check().is_err() {
            result.issue = Some(Issue::code(-110));
            log_failed = true;
            break;
        }
        match log(&mut cursor) {
            Ok(read) => {
                let end = *fence.get_or_insert(read.end);
                if first {
                    result.latest_complete &=
                        read.oldest == 1 && read.lost == 0 && read.producer_dropped == 0;
                    first = false;
                }
                result.latest_complete &= read.lost == 0 && read.producer_dropped == 0;
                if let Some(record) = read.record {
                    if record.sequence >= end {
                        result.transition = true;
                        result.latest_complete = false;
                    } else {
                        match lifecycle(&record) {
                            Some(Ok(attribution)) => {
                                if result.attribution.as_ref().is_some_and(|old| {
                                    old.pid != attribution.pid || old.ended != attribution.ended
                                }) {
                                    result.transition = true;
                                    result.latest_complete = false;
                                }
                                result.attribution = Some(attribution);
                            }
                            Some(Err(issue)) => {
                                result.issue = Some(issue);
                                log_failed = true;
                                break;
                            }
                            None => {}
                        }
                    }
                }
                if read.next >= end {
                    snapshot_complete = true;
                    break;
                }
            }
            Err(code) => {
                result.issue = Some(Issue::code(code));
                log_failed = true;
                break;
            }
        }
        if check().is_err() {
            result.issue = Some(Issue::code(-110));
            log_failed = true;
            break;
        }
    }
    if !snapshot_complete && result.issue.is_none() {
        result.issue = Some(Issue::code(-110));
        log_failed = true;
        result.latest_complete = false;
    }
    if result.attribution.is_none() {
        if result.issue.is_none() {
            result.issue = Some(Issue::new("unavailable", "init_attribution_unavailable"));
        }
        result.latest_complete = false;
        return result;
    }
    if log_failed {
        result.complete = false;
        result.latest_complete = false;
        return result;
    }

    match capacity() {
        Ok(capacity) => {
            for slot in 0..capacity.processes as u64 {
                if check().is_err() {
                    result.issue = Some(Issue::code(-110));
                    break;
                }
                match process(slot) {
                    Ok(frame) => match process_row(&frame, slot) {
                        Ok(row) => {
                            if row.pid == result.attribution.unwrap().pid {
                                if result.process.is_some() {
                                    result.issue = Some(malformed());
                                    break;
                                }
                                result.process = Some(row);
                            }
                        }
                        Err(issue) => {
                            result.issue = Some(issue);
                            break;
                        }
                    },
                    Err(code) => {
                        result.issue = Some(Issue::code(code));
                        break;
                    }
                }
            }
        }
        Err(code) => result.issue = Some(Issue::code(code)),
    }
    if result.issue.is_none() {
        if result.process.is_none() {
            result.issue = Some(Issue::new("unavailable", "attributed_pid_not_in_census"));
        } else {
            result.complete = true;
        }
    }

    let mut tail_complete = false;
    for _ in 0..MAX_READS {
        if check().is_err() {
            result.transition = true;
            result.latest_complete = false;
            break;
        }
        match log(&mut cursor) {
            Ok(read) => {
                if let Some(record) = read.record
                    && record.sequence >= fence.unwrap()
                {
                    match lifecycle(&record) {
                        Some(Ok(_)) | Some(Err(_)) => {
                            result.transition = true;
                            result.latest_complete = false;
                        }
                        None => {}
                    }
                }
                if read.next >= read.end {
                    tail_complete = true;
                    break;
                }
            }
            Err(_) => {
                result.transition = true;
                result.latest_complete = false;
                break;
            }
        }
    }
    if !tail_complete {
        result.transition = true;
        result.latest_complete = false;
    }
    result.latest_complete &= !result.transition;
    result
}
