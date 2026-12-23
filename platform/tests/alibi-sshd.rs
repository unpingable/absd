#[path = "../src/alibi_collect.rs"]
mod acquire;
#[path = "../src/alibi.rs"]
mod model;
#[path = "../src/alibi_worker_collect.rs"]
mod sshd_acquire;
use model::*;
use serde_json::Value;
use sshd_acquire::{Capacity, Read, Record};

fn capacity() -> Capacity {
    Capacity {
        processes: 32,
        handles_per_process: 128,
        spawn_handles: 64,
        pipes: 128,
        cells: 32,
    }
}
fn service(sequence: u64, _pid: u64, body: &[u8]) -> Record {
    let mut record = Record {
        sequence,
        ticks: Some(50),
        severity: 5,
        flags: 0,
        source: [0; 16],
        source_len: 12,
        message: [0; 480],
        len: body.len(),
    };
    record.source[..12].copy_from_slice(b"service.sshd");
    record.message[..body.len()].copy_from_slice(body);
    record
}
fn read(record: Option<Record>, next: u64, oldest: u64, end: u64, lost: u64, dropped: u64) -> Read {
    Read {
        record,
        next,
        oldest,
        end,
        lost,
        producer_dropped: dropped,
    }
}
fn started(pid: u64) -> Vec<Read> {
    let text = format!("pid={pid} stream=lifecycle started");
    vec![
        read(Some(service(1, pid, text.as_bytes())), 1, 1, 2, 0, 0),
        read(None, 2, 1, 2, 0, 0),
        read(None, 2, 1, 2, 0, 0),
    ]
}
fn process(slot: u64, pid: u64, state: u64) -> [u8; 256] {
    let mut bytes = [0; 256];
    for (word, value) in [(0, 1), (1, 1), (2, 200), (3, slot), (4, pid), (7, state)] {
        bytes[word * 8..word * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}
fn collect(
    log: Vec<Read>,
    capacity_result: Result<Capacity, i64>,
    process_result: Result<[u8; 256], i64>,
) -> Sshd {
    let mut log = log.into_iter();
    sshd_acquire::collect(
        1000,
        || 100,
        || capacity_result,
        |slot| {
            let frame = process_result?;
            let actual = u64::from_le_bytes(frame[24..32].try_into().unwrap());
            if actual == slot {
                Ok(frame)
            } else {
                Ok(process(slot, 0, 0))
            }
        },
        |_| Ok(log.next().unwrap()),
    )
}
fn facts(sshd: Sshd) -> Facts {
    Facts {
        boot: Ok([7; 16]),
        start: 100,
        end: 105,
        nic: None,
        space: None,
        sshd: Some(Source {
            result: Ok(sshd),
            start: 100,
            end: 104,
        }),
    }
}

#[test]
fn live_and_terminal_pid_rows_drive_only_the_process_verdict() {
    for (state, verdict, reason) in [
        (3, Verdict::Clear, "init_attributed_process_sampled_live"),
        (4, Verdict::Clear, "init_attributed_process_sampled_live"),
        (
            5,
            Verdict::Degraded,
            "init_attributed_process_sampled_terminal",
        ),
        (
            7,
            Verdict::Degraded,
            "init_attributed_process_sampled_terminal",
        ),
    ] {
        let found = findings(
            &facts(collect(
                started(42),
                Ok(capacity()),
                Ok(process(17, 42, state)),
            )),
            &[Question::Sshd],
        );
        assert_eq!(found[0].verdict, verdict, "state={state}");
        assert_eq!(found[0].reason, reason);
        assert_eq!(found[0].evidence["attributed_pid"], 42);
        assert_eq!(found[0].evidence["process_slot"], 17);
        assert_eq!(found[0].evidence["latest_generation_complete"], true);
    }
}

#[test]
fn empty_process_state_is_unknown_not_live() {
    let found = findings(
        &facts(collect(started(42), Ok(capacity()), Ok(process(17, 42, 0)))),
        &[Question::Sshd],
    );
    assert_eq!(found[0].verdict, Verdict::Unknown);
    assert_eq!(found[0].reason, "attributed_process_state_unknown");
    assert_eq!(found[0].evidence["process_state"], "unknown");

    let mut history = started(42);
    history[0].record = Some(service(1, 42, b"pid=42 stream=lifecycle ended status=0"));
    let found = findings(
        &facts(collect(history, Ok(capacity()), Ok(process(17, 42, 0)))),
        &[Question::Sshd],
    );
    assert_eq!(found[0].verdict, Verdict::Unknown);
    assert_eq!(found[0].reason, "attributed_process_state_unknown");
}

#[test]
fn missing_mapping_pid_and_capacity_are_unknown_not_stopped() {
    let absent = collect(started(42), Ok(capacity()), Ok(process(17, 99, 3)));
    let found = findings(&facts(absent), &[Question::Sshd]);
    assert_eq!(found[0].verdict, Verdict::Unknown);
    assert_eq!(found[0].reason, "attributed_pid_not_in_census");
    assert_eq!(found[0].evidence["attributed_pid"], 42);

    let no_mapping = collect(
        vec![read(None, 1, 1, 1, 0, 0)],
        Ok(capacity()),
        Ok(process(17, 42, 3)),
    );
    assert!(no_mapping.attribution.is_none());
    assert_eq!(
        findings(&facts(no_mapping), &[Question::Sshd])[0].verdict,
        Verdict::Unknown
    );

    let denied = collect(started(42), Err(-13), Ok(process(17, 42, 3)));
    let found = findings(&facts(denied), &[Question::Sshd]);
    assert_eq!(found[0].verdict, Verdict::Unknown);
    assert_eq!(found[0].reason, "authority_refused");
    assert_eq!(found[0].evidence["attributed_pid"], 42);
}

#[test]
fn output_streams_never_parse_as_lifecycle_or_suppress_evidence() {
    let start = service(1, 42, b"pid=42 stream=lifecycle started");
    let mut forged = service(
        2,
        42,
        b"pid=42 stream=stdout pid=42 stream=lifecycle started",
    );
    forged.severity = 6;
    let mut split = service(3, 42, b"pid=42 stream=stdout \xe2\x82");
    split.severity = 6;
    let mut stderr = service(
        4,
        42,
        b"pid=42 stream=stderr \xff stream=lifecycle ended status=1",
    );
    stderr.severity = 4;
    let observed = collect(
        vec![
            read(Some(start), 2, 1, 5, 0, 0),
            read(Some(forged), 3, 1, 5, 0, 0),
            read(Some(split), 4, 1, 5, 0, 0),
            read(Some(stderr), 5, 1, 5, 0, 0),
            read(None, 5, 1, 5, 0, 0),
        ],
        Ok(capacity()),
        Ok(process(17, 42, 3)),
    );
    assert!(observed.issue.is_none());
    assert!(observed.latest_complete);
    assert_eq!(observed.attribution.unwrap().sequence, 1);
    let found = findings(&facts(observed), &[Question::Sshd]);
    assert_eq!(found[0].verdict, Verdict::Clear);
    assert_eq!(found[0].reason, "init_attributed_process_sampled_live");
    assert_eq!(found[0].evidence["attributed_pid"], 42);
}

#[test]
fn forged_lifecycle_severity_and_incomplete_history_never_establish_generation() {
    let mut fake = service(1, 42, b"pid=42 stream=lifecycle started");
    fake.severity = 6;
    let forged = collect(
        vec![read(Some(fake), 1, 1, 2, 0, 0), read(None, 2, 1, 2, 0, 0)],
        Ok(capacity()),
        Ok(process(17, 42, 3)),
    );
    assert!(forged.attribution.is_none());

    let mut history = started(42);
    history[0].oldest = 2;
    let incomplete = collect(history, Ok(capacity()), Ok(process(17, 42, 3)));
    assert!(!incomplete.latest_complete);
    let found = findings(&facts(incomplete), &[Question::Sshd]);
    assert_eq!(found[0].verdict, Verdict::Clear);
    assert_eq!(found[0].evidence["latest_generation_complete"], false);
    assert_eq!(found[0].evidence["ssh_reachability"], "UNKNOWN");
}

#[test]
fn advancing_log_never_claims_a_complete_snapshot() {
    let mut calls = 0;
    let observed = collect(
        vec![read(None, 1, 1, 1, 0, 0)],
        Ok(capacity()),
        Ok(process(17, 42, 3)),
    );
    assert_eq!(
        observed.issue.unwrap().reason,
        "init_attribution_unavailable"
    );
    let observed = sshd_acquire::collect(
        1000,
        || 100,
        || Ok(capacity()),
        |slot| Ok(process(slot, 0, 0)),
        |_| {
            calls += 1;
            Ok(read(
                Some(service(1, 42, b"pid=42 stream=lifecycle started")),
                1,
                1,
                calls + 1,
                0,
                0,
            ))
        },
    );
    assert_eq!(observed.issue.unwrap().reason, "deadline_expired");
    assert!(!observed.latest_complete);
}

#[test]
fn restart_or_malformed_process_row_preserves_unknowns() {
    let mut log = started(42);
    log[1] = read(
        Some(service(2, 43, b"pid=43 stream=lifecycle started")),
        2,
        1,
        3,
        0,
        0,
    );
    log[2] = read(None, 3, 1, 3, 0, 0);
    let restarted = collect(log, Ok(capacity()), Ok(process(17, 42, 3)));
    assert!(!restarted.latest_complete);
    assert_eq!(
        findings(&facts(restarted), &[Question::Sshd])[0].evidence["latest_generation_complete"],
        false
    );

    let mut log = started(42).into_iter();
    let malformed = sshd_acquire::collect(
        1000,
        || 100,
        || Ok(capacity()),
        |slot| {
            if slot == 17 {
                let mut frame = process(17, 42, 3);
                frame[24..32].copy_from_slice(&18u64.to_le_bytes());
                Ok(frame)
            } else {
                Ok(process(slot, 0, 0))
            }
        },
        |_| Ok(log.next().unwrap()),
    );
    assert_eq!(
        findings(&facts(malformed), &[Question::Sshd])[0].reason,
        "invalid_response_or_request"
    );
}

#[test]
fn acquisition_deadline_and_nic_failure_have_independent_effects() {
    let mut clock = [2, 3].into_iter();
    let expired = sshd_acquire::collect(
        1,
        || clock.next().unwrap(),
        || Ok(capacity()),
        |_| Ok(process(17, 42, 3)),
        |_| Ok(read(None, 1, 1, 1, 0, 0)),
    );
    assert_eq!(expired.issue.unwrap().reason, "deadline_expired");

    let mut observed = collect(started(42), Ok(capacity()), Ok(process(17, 42, 3)));
    observed.nic = Some(Source {
        result: Err(Issue::code(-13)),
        start: 100,
        end: 101,
    });
    let facts = facts(observed);
    let found = findings(&facts, &[Question::Sshd]);
    assert_eq!(found[0].verdict, Verdict::Clear);
    assert_eq!(found[0].evidence["process_state"], "running");
    assert_eq!(
        found[0].evidence["nic"]["required_source"]["status"],
        "denied"
    );
}

#[test]
fn sshd_cli_explain_json_and_human_keep_process_scope_explicit() {
    let args = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(
        options(&args("check sshd")).unwrap().questions,
        [Question::Sshd]
    );
    assert_eq!(
        options(&args("explain sshd --json")).unwrap().questions,
        [Question::Sshd]
    );
    assert_eq!(
        options(&args("")).unwrap().questions,
        [Question::Interface, Question::Filesystem]
    );
    let facts = facts(collect(started(42), Ok(capacity()), Ok(process(17, 42, 3))));
    let found = acquire::decide(&facts, &[Question::Sshd], || 106);
    let json: Value =
        serde_json::from_slice(&render(&facts, &found, Output::Json).unwrap()).unwrap();
    assert_eq!(
        json["findings"][0]["question"],
        "attributed-sshd-process-unavailable"
    );
    assert_eq!(json["findings"][0]["evidence"]["ssh_cause"], "UNKNOWN");
    let human = String::from_utf8(render(&facts, &found, Output::Human).unwrap()).unwrap();
    assert!(human.contains("SSH process: CLEAR"), "{human}");
    assert!(human.contains("init-attributed PID 42"), "{human}");
    assert!(human.contains("SSH reachability/cause: UNKNOWN"), "{human}");
    let explanation: Value =
        serde_json::from_slice(&explain(&options(&args("explain sshd --json")).unwrap()).unwrap())
            .unwrap();
    assert_eq!(explanation["collection"], "not performed");
}
