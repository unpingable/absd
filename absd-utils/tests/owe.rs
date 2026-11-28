use absd_utils::owe::*;

fn sample() -> String {
    "journal boot=01010101010101010101010101010101 collector_pid=Some(7) sample_ticks=900 counter_scope=collector_generation pending=0 persistence=written written=9 flushed=9 suppressed=0 rotations=0 memory_evicted=0 sink_lost=0 kernel_lost=0 kernel_producer_dropped=0 partial_tail_bytes=0 error=None\n".into()
}

fn rendered(observation: &Observation) -> String {
    let (bytes, _) = render(observation).unwrap();
    assert!(bytes.len() <= MAX_OUTPUT_BYTES);
    String::from_utf8(bytes).unwrap()
}

fn unknown(sample: String) -> Observation {
    let observed = observe(sample.as_bytes(), [1; 16], 17);
    assert_eq!(observed.state, State::Unknown);
    let (bytes, exit) = render(&observed).unwrap();
    assert_eq!(exit.code(), 2);
    assert!(String::from_utf8(bytes).unwrap().contains("State: UNKNOWN"));
    observed
}

#[test]
fn settled_is_sample_scoped_and_not_an_effect_witness() {
    let observed = observe(sample().as_bytes(), [1; 16], 17);
    assert_eq!(observed.state, State::Settled);
    let (bytes, exit) = render(&observed).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert_eq!(exit.code(), 0);
    assert!(text.contains("State: SETTLED"));
    assert!(text.contains("sample_ticks=900"));
    assert!(text.contains("historical=true"));
    assert!(text.contains("acquisition_ticks=17"));
    assert!(text.contains("independent_effect_witness=not-established"));
    assert!(text.contains("not a census of all filesystem/device obligations"));
    assert!(text.contains("settlement=component-reported FSD sync"));
}

#[test]
fn late_success_is_unknown_before_sample_classification() {
    for acquisition_ticks in [ACQUISITION_LIMIT_TICKS, ACQUISITION_LIMIT_TICKS + 1] {
        let observed = observe(sample().as_bytes(), [1; 16], acquisition_ticks);
        assert_eq!(observed.state, State::Unknown);
        assert!(observed.health.is_none());
        assert!(
            observed
                .reason
                .as_deref()
                .unwrap()
                .contains("acquisition deadline")
        );
        assert_eq!(render(&observed).unwrap().1.code(), 2);
    }
}

#[test]
fn pending_records_are_outstanding_in_collector_custody() {
    let pending = sample()
        .replace("pending=0", "pending=2")
        .replace("persistence=written", "persistence=buffered");
    let observed = observe(pending.as_bytes(), [1; 16], 17);
    assert_eq!(observed.state, State::Outstanding);
    assert_eq!(render(&observed).unwrap().1.code(), 1);
    let text = rendered(&observed);
    assert!(text.contains("custody=logd collector memory"));
    assert!(text.contains("pending=2"));
}

#[test]
fn unflushed_records_are_outstanding_in_sink_custody() {
    let unflushed = sample().replace("flushed=9", "flushed=8");
    let observed = observe(unflushed.as_bytes(), [1; 16], 17);
    assert_eq!(observed.state, State::Outstanding);
    assert_eq!(render(&observed).unwrap().1.code(), 1);
    assert!(rendered(&observed).contains("custody=FSD journal sink"));
}

#[test]
fn unconfirmed_and_volatile_persistence_never_prove_settlement() {
    for persistence in ["unconfirmed", "volatile"] {
        unknown(sample().replace("persistence=written", &format!("persistence={persistence}")));
    }
}

#[test]
fn malformed_missing_duplicate_and_oversized_records_are_unknown() {
    let cases = vec![
        String::new(),
        "x".repeat(MAX_HEALTH_BYTES + 1),
        sample().trim_end().into(),
        sample().replace("journal ", "future "),
        sample().replace("collector_pid=Some(7)", "collector_pid=None"),
        sample().replace("collector_pid=Some(7)", "collector_pid=Some(0)"),
        sample().replace("collector_pid=Some(7)", "collector_pid=Some(+7)"),
        sample().replace("sample_ticks=900", "sample_ticks=0900"),
        sample().replace("boot=01010101010101010101010101010101", "boot=bad"),
        sample().replace(
            "counter_scope=collector_generation",
            "counter_scope=process",
        ),
        sample().replace(
            "collector_pid=",
            "boot=ffffffffffffffffffffffffffffffff collector_pid=",
        ),
        sample().replace("rotations=0", "future=0 rotations=0"),
        sample().replace(" rotations=0", ""),
        sample().replace("error=None", "error=None extra=0"),
        sample() + &sample(),
    ];
    for case in cases {
        unknown(case);
    }
}

#[test]
fn invalid_utf8_is_unknown() {
    let observed = observe(&[0xff], [1; 16], 17);
    assert_eq!(observed.state, State::Unknown);
    assert!(observed.reason.as_deref().unwrap().contains("UTF-8"));
    assert_eq!(render(&observed).unwrap().1.code(), 2);
}

#[test]
fn a_sample_from_another_boot_is_unknown() {
    let observed = observe(sample().as_bytes(), [2; 16], 17);
    assert_eq!(observed.state, State::Unknown);
    assert_eq!(render(&observed).unwrap().1.code(), 2);
    assert!(rendered(&observed).contains("wrong boot"));
}

#[test]
fn every_reported_loss_channel_makes_the_census_unknown() {
    for field in [
        "suppressed",
        "sink_lost",
        "kernel_lost",
        "kernel_producer_dropped",
        "partial_tail_bytes",
    ] {
        unknown(sample().replace(&format!("{field}=0"), &format!("{field}=1")));
    }
}

#[test]
fn provider_error_and_impossible_watermarks_are_unknown_without_echoing_detail() {
    let observed = unknown(sample().replace(
        "error=None",
        "error=Some(Corrupt(\"pending=0 control=\u{1b}\"))",
    ));
    let text = rendered(&observed);
    assert!(!text.contains("Corrupt"));
    assert!(!text.contains("pending=0 control"));
    unknown(sample().replace("flushed=9", "flushed=10"));
}

#[test]
fn persistence_must_agree_with_the_actual_obligation_counters() {
    unknown(sample().replace("pending=0", "pending=1"));
    unknown(
        sample()
            .replace("flushed=9", "flushed=8")
            .replace("persistence=written", "persistence=buffered"),
    );
    unknown(sample().replace("persistence=written", "persistence=buffered"));
}

#[test]
fn rotation_and_eviction_of_written_records_do_not_invent_loss() {
    let changed = sample()
        .replace("rotations=0", "rotations=2")
        .replace("memory_evicted=0", "memory_evicted=5");
    let observed = observe(changed.as_bytes(), [1; 16], 17);
    assert_eq!(observed.state, State::Settled);
    let text = rendered(&observed);
    assert!(text.contains("rotations=2"));
    assert!(text.contains("memory_evicted=5"));
}

#[test]
fn large_counters_remain_exact_u64_text() {
    let changed = sample()
        .replace("sample_ticks=900", "sample_ticks=18446744073709551615")
        .replace("written=9", "written=18446744073709551615")
        .replace("flushed=9", "flushed=18446744073709551615")
        .replace("memory_evicted=0", "memory_evicted=9007199254740993");
    let observed = observe(changed.as_bytes(), [1; 16], 17);
    assert_eq!(observed.state, State::Settled);
    let text = rendered(&observed);
    assert!(text.contains("written=18446744073709551615"));
    assert!(text.contains("flushed=18446744073709551615"));
    assert!(text.contains("memory_evicted=9007199254740993"));
}

#[test]
fn unavailable_is_unknown_with_bounded_escaped_reason() {
    let observed = unavailable("provider\n\u{1b}[31m", [1; 16], 23);
    assert_eq!(observed.state, State::Unknown);
    assert!(observed.health.is_none());
    assert_eq!(render(&observed).unwrap().1.code(), 2);
    let text = rendered(&observed);
    assert!(text.contains("provider\\x0a\\x1b[31m"));
    assert!(!text.contains("\u{1b}"));
    let long = unavailable(&"x".repeat(1000), [1; 16], u64::MAX);
    assert_eq!(long.reason.as_deref().unwrap().len(), 160);
    assert!(rendered(&long).len() <= MAX_OUTPUT_BYTES);
}

#[test]
fn unavailable_boot_identity_is_not_fabricated() {
    let observed = unavailable_without_boot("boot identity refused", 3);
    assert_eq!(observed.expected_boot, None);
    assert_eq!(observed.state, State::Unknown);
    let text = rendered(&observed);
    assert!(text.contains("expected_boot=UNKNOWN"));
    assert!(!text.contains("expected_boot=00000000000000000000000000000000"));
}

#[test]
fn renderer_refuses_unbounded_observations() {
    let observed = Observation {
        health: None,
        expected_boot: Some([1; 16]),
        acquisition_ticks: 0,
        state: State::Unknown,
        reason: Some("x".repeat(MAX_OUTPUT_BYTES)),
    };
    assert_eq!(render(&observed), Err("owe_output_limit"));
}

#[test]
fn parses_only_the_bounded_logd_cli() {
    assert_eq!(parse(&["logd".into()]).unwrap(), Options::Logd);
    assert_eq!(parse(&["--help".into()]).unwrap(), Options::Help);
    for args in [
        vec![],
        vec!["logd".into(), "extra".into()],
        vec!["unknown".into()],
    ] {
        assert!(parse(&args).is_err(), "{args:?} must be refused");
    }
    assert_eq!(Exit::Settled.code(), 0);
    assert_eq!(Exit::Outstanding.code(), 1);
    assert_eq!(Exit::Unknown.code(), 2);
}
