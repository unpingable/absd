#[path = "../src/alibi_collect.rs"]
mod acquire;
#[path = "../src/alibi.rs"]
mod model;
use model::*;
use serde_json::Value;
use std::io::{self, Write};
fn frame() -> [u8; 256] {
    let mut b = [0; 256];
    for (n, v) in [
        (0, 1u64),
        (1, 2),
        (2, 101),
        (3, 1),
        (4, 1),
        (5, 0),
        (6, 1),
        (8, 24),
        (9, 102),
    ] {
        b[n * 8..n * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    b
}
fn sample() -> Facts {
    Facts {
        boot: Ok([7; 16]),
        start: 100,
        end: 105,
        nic: Some(Source {
            result: decode_nic(&frame(), 100, 103),
            start: 100,
            end: 103,
        }),
        space: Some(Source {
            result: Ok(Space {
                block_bytes: 4096,
                data_blocks: 10,
                free_blocks: 1,
                filesystem_id: 9,
                commit: 2,
            }),
            start: 103,
            end: 104,
        }),
        sshd: None,
    }
}
#[test]
fn unavailable_sources_and_context_never_clear() {
    for code in [-2, -5, -13, -22, -38, -110] {
        let mut f = sample();
        f.nic.as_mut().unwrap().result = Err(Issue::code(code));
        f.space.as_mut().unwrap().result = Err(Issue::code(code));
        let found = findings(&f, &[Question::Interface, Question::Filesystem]);
        assert_eq!(exit_status(&found), 2);
        assert!(found.iter().all(|f| f.verdict == Verdict::Unknown));
    }
    {
        let boot = Err(Issue::new("unavailable", "boot_id_unavailable"));
        let mut f = sample();
        f.boot = boot;
        assert_eq!(
            exit_status(&findings(&f, &[Question::Interface, Question::Filesystem])),
            2
        );
    }
    for (start, end) in [(100, 99), (100, 1101), (u64::MAX, u64::MAX)] {
        let mut f = sample();
        f.start = start;
        f.end = end;
        assert_eq!(
            exit_status(&findings(&f, &[Question::Interface, Question::Filesystem])),
            2
        );
    }
}
#[test]
fn reported_conditions_and_mixed_failure_preserve_scopes_and_exit() {
    let mut f = sample();
    let qs = [Question::Interface, Question::Filesystem];
    assert_eq!(exit_status(&findings(&f, &qs)), 0);
    f.space
        .as_mut()
        .unwrap()
        .result
        .as_mut()
        .unwrap()
        .free_blocks = 0;
    f.nic.as_mut().unwrap().result = Err(Issue::code(-13));
    let found = findings(&f, &qs);
    assert_eq!(found[0].verdict, Verdict::Unknown);
    assert_eq!(found[1].verdict, Verdict::Degraded);
    assert_eq!(exit_status(&found), 1);
    let json = render(&f, &found, Output::Json).unwrap();
    let value: Value = serde_json::from_slice(&json).unwrap();
    let human = String::from_utf8(render(&f, &found, Output::Verbose).unwrap()).unwrap();
    assert_eq!(value["schema"], SCHEMA);
    assert_eq!(value["exit_status"], 1);
    assert!(value["kernel_revision"].is_null());
    assert!(value["platform_revision"].is_null());
    for row in value["findings"].as_array().unwrap() {
        for field in ["question", "verdict", "reason", "scope"] {
            assert!(human.contains(row[field].as_str().unwrap()));
        }
    }
    assert!(human.contains("No whole-host health"));
    assert!(json.len() < MAX_OUTPUT);
}
#[test]
fn nic_wire_current_positive_unknowns_and_invalid_neighbors() {
    let base = frame();
    assert_eq!(decode_nic(&base, 100, 103).unwrap().carrier, Some(true));
    for (at, value, expected) in [
        (4, 0, Verdict::Degraded),
        (5, 1, Verdict::Degraded),
        (6, 0, Verdict::Degraded),
        (5, u64::MAX, Verdict::Unknown),
        (6, u64::MAX, Verdict::Unknown),
    ] {
        let mut b = base;
        b[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
        let mut f = sample();
        f.nic.as_mut().unwrap().result = decode_nic(&b, 100, 103);
        assert_eq!(findings(&f, &[Question::Interface])[0].verdict, expected);
    }
    for at in [0, 1, 2, 3, 4, 5, 6, 8, 9] {
        let mut b = base;
        b[at * 8..at * 8 + 8].copy_from_slice(&99_999u64.to_le_bytes());
        assert!(decode_nic(&b, 100, 103).is_err(), "word {at}");
    }
    let mut b = base;
    b[5 * 8..6 * 8].copy_from_slice(&1u64.to_le_bytes());
    b[6 * 8..7 * 8].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut f = sample();
    f.nic.as_mut().unwrap().result = decode_nic(&b, 100, 103);
    assert_eq!(
        findings(&f, &[Question::Interface])[0].verdict,
        Verdict::Degraded
    );
}
#[test]
fn space_wire_strict_is_shared_but_legacy_contract_is_preserved() {
    let mut p = [0u8; 32];
    p[0..4].copy_from_slice(&4096u32.to_le_bytes());
    p[4..8].copy_from_slice(&10u32.to_le_bytes());
    p[8..12].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(space_wire::decode_strict(&p).unwrap().free_blocks, 1);
    for (at, value) in [(0, 0u32), (4, 0), (8, 11), (12, 1)] {
        let mut bad = p;
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(space_wire::decode_strict(&bad).is_err());
        assert!(space_wire::decode(&bad).is_ok());
    }
    assert!(space_wire::decode_strict(&p[..31]).is_err());
}
#[test]
fn collector_uses_one_shared_budget_and_only_selected_sources() {
    let mut clock = [100, 101, 103, 104, 106, 107].into_iter();
    let mut calls = 0;
    let f = acquire::collect(
        &[Question::Interface, Question::Filesystem],
        || clock.next().unwrap(),
        || Ok([0; 16]),
        || Ok(frame()),
        |left| {
            calls += 1;
            assert_eq!(left, 996);
            Err(-110)
        },
        |_| panic!("unselected SSH source"),
    );
    assert_eq!(calls, 1);
    assert_eq!(
        f.space.unwrap().result.unwrap_err().reason,
        "deadline_expired"
    );
    let mut clock = [100, 100, 103, 104].into_iter();
    let f = acquire::collect(
        &[Question::Interface],
        || clock.next().unwrap(),
        || Ok([0; 16]),
        || Ok(frame()),
        |_| panic!("unselected FSD source"),
        |_| panic!("unselected SSH source"),
    );
    assert!(f.space.is_none());
    let mut clock = [100, 1100, 1100, 1100].into_iter();
    let mut called = false;
    let f = acquire::collect(
        &[Question::Filesystem],
        || clock.next().unwrap(),
        || Ok([0; 16]),
        || panic!("unselected NIC"),
        |_| {
            called = true;
            Err(-5)
        },
        |_| panic!("unselected SSH source"),
    );
    assert!(!called);
    assert_eq!(exit_status(&findings(&f, &[Question::Filesystem])), 2);
}
#[test]
fn cli_aliases_explain_and_output_failures() {
    let args = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(
        options(&args("check network --json")).unwrap().questions,
        [Question::Interface]
    );
    assert_eq!(
        options(&args("explain storage")).unwrap().questions,
        [Question::Filesystem]
    );
    for s in ["who", "owe", "--json --json", "interface filesystem"] {
        assert!(options(&args(s)).is_err());
    }
    let o = options(&args("explain --json")).unwrap();
    let v: Value = serde_json::from_slice(&explain(&o).unwrap()).unwrap();
    assert_eq!(v["collection"], "not performed");
    assert!(v.get("verdict").is_none());
    struct Failed;
    impl Write for Failed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert!(write_output(&mut Failed, b"receipt").is_err());
}

#[test]
fn decision_timing_is_measured_after_pure_findings_and_clock_failure_is_unknown() {
    let facts = sample();
    let mut clock = [106, 107].into_iter();
    let found = acquire::decide(&facts, &[Question::Interface, Question::Filesystem], || {
        clock.next().unwrap()
    });
    assert_eq!(
        found
            .iter()
            .map(|f| f.decision_offset_ticks)
            .collect::<Vec<_>>(),
        vec![Some(6), Some(7)]
    );
    assert_eq!(exit_status(&found), 0);
    let mut regression = [106, 105].into_iter();
    let regressed = acquire::decide(&facts, &[Question::Interface, Question::Filesystem], || {
        regression.next().unwrap()
    });
    assert_eq!(regressed[0].verdict, Verdict::Clear);
    assert_eq!(regressed[1].verdict, Verdict::Unknown);
    assert_eq!(regressed[1].reason, "decision_clock_unavailable");
    assert_eq!(regressed[1].decision_offset_ticks, None);
    for now in [104, u64::MAX] {
        let found = acquire::decide(&facts, &[Question::Interface], || now);
        assert_eq!(exit_status(&found), 2);
        assert_eq!(found[0].decision_offset_ticks, None);
        assert_eq!(found[0].reason, "decision_clock_unavailable");
    }
}

#[test]
fn late_decisions_expire_good_and_degraded_evidence_without_discarding_it() {
    for unavailable in [false, true] {
        let mut facts = sample();
        if unavailable {
            facts.nic.as_mut().unwrap().result.as_mut().unwrap().carrier = Some(false);
            facts
                .space
                .as_mut()
                .unwrap()
                .result
                .as_mut()
                .unwrap()
                .free_blocks = 0;
        }
        let qs = [Question::Interface, Question::Filesystem];
        let admitted = acquire::decide(&facts, &qs, || facts.start + BUDGET);
        assert_eq!(exit_status(&admitted), if unavailable { 1 } else { 0 });
        let found = acquire::decide(&facts, &qs, || facts.start + BUDGET + 1);
        assert_eq!(
            exit_status(&found),
            2,
            "late {unavailable:?} observation remained current"
        );
        for (late, prior) in found.iter().zip(admitted.iter()) {
            assert_eq!(late.verdict, Verdict::Unknown);
            assert_eq!(late.reason, "decision_evidence_stale");
            assert_eq!(late.issue.unwrap().status, "stale");
            assert_eq!(late.decision_offset_ticks, Some(BUDGET + 1));
            assert_eq!(late.evidence, prior.evidence);
        }
    }
}

#[test]
fn check_and_explanation_share_explicit_counterevidence_for_each_question() {
    let facts = sample();
    let found = acquire::decide(&facts, &[Question::Interface, Question::Filesystem], || 106);
    let checked: Value =
        serde_json::from_slice(&render(&facts, &found, Output::Json).unwrap()).unwrap();
    let human = String::from_utf8(render(&facts, &found, Output::Verbose).unwrap()).unwrap();
    let options = Options {
        explain: true,
        json: true,
        verbose: false,
        questions: vec![Question::Interface, Question::Filesystem],
    };
    let explanation: Value = serde_json::from_slice(&explain(&options).unwrap()).unwrap();
    let text = String::from_utf8(
        explain(&Options {
            json: false,
            ..options
        })
        .unwrap(),
    )
    .unwrap();
    for (at, row) in checked["findings"].as_array().unwrap().iter().enumerate() {
        let counter = row["would_change_verdict"]
            .as_str()
            .expect("missing falsifier");
        assert!(!counter.is_empty());
        assert!(counter.contains("1000-tick"));
        assert!(counter.contains("UNKNOWN"));
        assert_eq!(
            row["would_change_verdict"],
            explanation["questions"][at]["would_change_verdict"]
        );
        assert!(human.contains(counter));
        assert!(text.contains(counter));
    }
}

// These exercise finalized production findings: hiding failed/stale/partial
// evidence or restoring raw receipt wallpaper would break the operator view.
fn human(facts: &Facts, questions: &[Question], now: u64) -> String {
    let found = acquire::decide(facts, questions, || now);
    String::from_utf8(render(facts, &found, Output::Human).unwrap()).unwrap()
}
#[test]
fn default_reports_readable_scoped_observations_without_receipt_wallpaper() {
    let f = sample();
    let text = human(&f, &[Question::Interface, Question::Filesystem], 106);
    for expected in [
        "Selected NIC: CLEAR",
        "initialized=yes",
        "quarantined=no",
        "carrier=up",
        "Data blocks: CLEAR",
        "1 of 10 data blocks free",
        "4096 bytes each",
        "Source: kernel NIC report; ok; complete",
        "Source: FSD SPACE reply; ok; complete",
        "decision within time window",
        "same boot",
        "Missing, invalid or stale",
        "No whole-host health or SSH cause",
        "Exact kernel/platform revisions: UNKNOWN",
    ] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }
    for hidden in [
        "evidence={",
        "ticks=",
        "decision_offset_ticks",
        "source_completed_offset_ticks",
        "0707070707070707",
        "filesystem_id",
        "would_change_verdict",
        "\"carrier_up\"",
    ] {
        assert!(!text.contains(hidden), "receipt detail leaked: {hidden}");
    }
    assert!(text.len() < 1500, "default too long: {}", text.len());
}
#[test]
fn default_keeps_failed_sources_and_partial_observations_obvious() {
    for (code, word) in [
        (-13, "denied"),
        (-22, "malformed"),
        (-38, "unsupported"),
        (-110, "deadline expired"),
        (-2, "no file server"),
    ] {
        let mut f = sample();
        f.nic.as_mut().unwrap().result = Err(Issue::code(code));
        let text = human(&f, &[Question::Interface], 106);
        assert!(text.contains("Selected NIC: UNKNOWN"), "{text}");
        assert!(text.contains(word), "hidden {word}: {text}");
        assert!(text.contains("no evidence"), "{text}");
        assert!(text.contains("freshness unavailable"), "{text}");
    }
    let mut f = sample();
    let nic = f.nic.as_mut().unwrap().result.as_mut().unwrap();
    nic.disabled = Some(true);
    nic.carrier = None;
    let text = human(&f, &[Question::Interface], 106);
    assert!(text.contains("Selected NIC: DEGRADED"));
    assert!(text.contains("quarantined=yes") && text.contains("carrier=unknown"));
    assert!(text.contains("partial"));
    f.nic.as_mut().unwrap().result.as_mut().unwrap().disabled = Some(false);
    assert!(human(&f, &[Question::Interface], 106).contains("Selected NIC: UNKNOWN"));
    f.space
        .as_mut()
        .unwrap()
        .result
        .as_mut()
        .unwrap()
        .free_blocks = 0;
    let text = human(&f, &[Question::Filesystem], 106);
    assert!(text.contains("Data blocks: DEGRADED") && text.contains("0 of 10 data blocks free"));
}
#[test]
fn default_labels_stale_retained_evidence_and_boot_clock_limits() {
    let mut f = sample();
    let text = human(&f, &[Question::Interface, Question::Filesystem], 1101);
    assert!(text.contains("Selected NIC: UNKNOWN") && text.contains("Data blocks: UNKNOWN"));
    assert!(text.contains("stale") && text.contains("Retained observation"));
    assert!(text.contains("1 of 10 data blocks free"));
    assert!(!text.contains("decision within time window"));
    let text = human(&f, &[Question::Interface], 99);
    assert!(text.contains("decision clock unavailable") && text.contains("freshness unavailable"));
    f.boot = Err(Issue::new("unavailable", "boot_id_unavailable"));
    let text = human(&f, &[Question::Interface], 106);
    assert!(text.contains("Boot identity: UNKNOWN"));
    assert!(text.contains("Selected NIC: UNKNOWN") && text.contains("boot identity unavailable"));
}
#[test]
fn detail_flag_is_accepted_and_render_cap_still_refuses_oversize() {
    let args = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    assert!(options(&args("network --verbose")).is_ok());
    assert!(options(&args("--json --verbose")).is_ok());
    assert!(options(&args("--verbose --verbose")).is_err());
    let f = sample();
    let too_many = findings(&f, &[Question::Interface; 100]);
    assert_eq!(
        render(&f, &too_many, Output::Human),
        Err("receipt_output_limit")
    );
    assert_eq!(
        render(&f, &too_many, Output::Json),
        Err("receipt_output_limit")
    );
    assert_eq!(
        render(&f, &too_many, Output::Verbose),
        Err("receipt_output_limit")
    );
}
