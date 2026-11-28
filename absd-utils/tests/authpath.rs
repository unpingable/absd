use absd_utils::authpath::*;

fn sample(kind: u8) -> Event {
    Event {
        sequence: 41,
        dropped: 2,
        boot: [7; 16],
        ticks: 900,
        subject_pid: 12,
        parent_pid: 4,
        related_pid: if kind == KIND_DELEGATION { 13 } else { 12 },
        provider: PROVIDER_KERNEL,
        kind,
        operation: if kind == KIND_DELEGATION {
            OP_SPAWN
        } else {
            OP_DUPLICATE
        },
        object_kind: OBJECT_PIPE,
        object_generation: Some(3),
        source_handle: 0x111,
        effective_handle: 0x222,
        required_rights: RIGHT_WRITE,
        source_rights: RIGHT_READ | RIGHT_WRITE,
        requested_rights: RIGHT_READ,
        effective_rights: RIGHT_READ,
        decision: DECISION_ALLOWED,
        reason: REASON_NONE,
        outcome: OUTCOME_DONE,
        edge_sequence: Some(40),
    }
}

fn word(frame: &mut [u8; FRAME_BYTES], at: usize, value: u64) {
    frame[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
}

fn encode(event: &Event) -> [u8; FRAME_BYTES] {
    let mut frame = [0; FRAME_BYTES];
    word(&mut frame, 0, SCHEMA_AUTHORITY);
    word(&mut frame, 1, FRAME_EVENT);
    word(&mut frame, 2, event.sequence);
    word(&mut frame, 3, event.dropped);
    word(&mut frame, 4, event.ticks);
    word(&mut frame, 5, event.subject_pid);
    word(&mut frame, 6, event.parent_pid);
    word(&mut frame, 7, event.related_pid);
    word(&mut frame, 8, event.provider as u64);
    word(&mut frame, 9, event.kind as u64);
    word(&mut frame, 10, event.operation as u64);
    word(&mut frame, 11, event.object_kind as u64);
    word(&mut frame, 12, event.object_generation.unwrap_or(u64::MAX));
    word(&mut frame, 13, event.source_handle);
    word(&mut frame, 14, event.effective_handle);
    word(
        &mut frame,
        15,
        (event.required_rights as u64)
            | (event.source_rights as u64) << 8
            | (event.requested_rights as u64) << 16
            | (event.effective_rights as u64) << 24,
    );
    word(&mut frame, 16, event.decision as u64);
    word(&mut frame, 17, event.reason as u64);
    word(&mut frame, 18, event.outcome as u64);
    word(&mut frame, 19, event.edge_sequence.unwrap_or(0));
    frame[160..176].copy_from_slice(&event.boot);
    frame
}

#[test]
fn decodes_a_valid_event_without_inventing_fields() {
    let expected = sample(KIND_DELEGATION);
    let actual = Event::decode(&encode(&expected)).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn rejects_bad_schema_enums_and_reserved_words() {
    for (at, value) in [
        (0, 0),
        (1, 0),
        (8, 0xff),
        (9, 0xff),
        (10, 0xff),
        (16, 0xff),
        (17, 0xff),
        (18, 0xff),
        (22, 1),
    ] {
        let mut frame = encode(&sample(KIND_CHECK));
        word(&mut frame, at, value);
        assert!(Event::decode(&frame).is_err(), "word {at} must be rejected");
    }
}

#[test]
fn decodes_unknown_generation_and_lineage_as_unknown() {
    let mut event = sample(KIND_CHECK);
    event.object_generation = None;
    event.edge_sequence = None;
    assert_eq!(Event::decode(&encode(&event)).unwrap(), event);
}

#[test]
fn decodes_summary_and_rejects_invalid_completeness() {
    let mut frame = [0; FRAME_BYTES];
    word(&mut frame, 0, SCHEMA_AUTHORITY);
    word(&mut frame, 1, FRAME_SUMMARY);
    word(&mut frame, 2, 12);
    word(&mut frame, 3, 99);
    word(&mut frame, 4, 7);
    word(&mut frame, 5, 1);
    assert_eq!(
        Summary::decode(&frame).unwrap(),
        Summary {
            target_pid: 12,
            latest_sequence: 99,
            dropped: 7,
            complete: true
        }
    );
    word(&mut frame, 5, 2);
    assert!(Summary::decode(&frame).is_err());
}

#[test]
fn distinguishes_same_process_attenuation_from_spawn_delegation() {
    let observation = Observation {
        events: vec![sample(KIND_ATTENUATION), sample(KIND_DELEGATION)],
        complete: true,
        reason: None,
    };
    let (text, exit) = render(&observation, false).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("Attenuation: same process"));
    assert!(text.contains("Delegation: cross process"));
    assert_eq!(exit, Exit::Complete);
}

#[test]
fn separates_authority_decision_outcome_and_effect_witness() {
    let observation = Observation {
        events: vec![sample(KIND_CHECK)],
        complete: true,
        reason: None,
    };
    let (text, _) = render(&observation, true).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("Authority decision: ALLOWED"));
    assert!(text.contains("Component-reported outcome: DONE"));
    assert!(text.contains("Independent effect witness: not established"));
    assert!(text.contains("enforcer=kernel"));
}

#[test]
fn parses_the_complete_cli_contract() {
    assert_eq!(parse(&["explain".into()]).unwrap(), Options::Explain);
    assert_eq!(parse(&["--help".into()]).unwrap(), Options::Help);
    assert_eq!(
        parse(&["inspect".into(), "41".into()]).unwrap(),
        Options::Inspect { pid: 41 }
    );
    assert_eq!(
        parse(&["check".into(), "--loss".into()]).unwrap(),
        Options::Check { loss: true }
    );
    assert_eq!(
        parse(&[
            "run".into(),
            "--verbose".into(),
            "--".into(),
            "/bin/echo".into(),
            "hello".into()
        ])
        .unwrap(),
        Options::Run {
            verbose: true,
            program: vec!["/bin/echo".into(), "hello".into()]
        }
    );
    for args in [
        vec![],
        vec!["inspect".into()],
        vec!["inspect".into(), "x".into()],
        vec!["run".into(), "--".into()],
        vec!["unknown".into()],
    ] {
        assert!(parse(&args).is_err(), "{args:?} must be refused");
    }
}

#[test]
fn incomplete_observation_is_inconclusive_not_a_success() {
    let observation = Observation {
        events: vec![],
        complete: false,
        reason: Some("fixture events overwritten".into()),
    };
    let (text, exit) = render(&observation, false).unwrap();
    assert!(
        String::from_utf8(text)
            .unwrap()
            .contains("UNKNOWN: fixture events overwritten")
    );
    assert_eq!(exit, Exit::Inconclusive);
    assert_eq!(exit.code(), 2);
}

#[test]
fn verbose_output_is_bounded_instead_of_truncated() {
    let mut event = sample(KIND_CHECK);
    event.sequence = u64::MAX;
    event.dropped = u64::MAX;
    event.ticks = u64::MAX;
    event.subject_pid = u64::MAX;
    event.parent_pid = u64::MAX;
    event.related_pid = u64::MAX;
    event.source_handle = u64::MAX;
    event.effective_handle = u64::MAX;
    event.object_generation = Some(u64::MAX);
    event.edge_sequence = Some(u64::MAX);
    let observation = Observation {
        events: (0..4 * MAX_EVENTS).map(|_| event).collect(),
        complete: true,
        reason: None,
    };
    assert_eq!(render(&observation, true), Err("receipt_output_limit"));
}

#[test]
fn lineage_renders_a_sequence_or_an_evicted_marker_never_the_raw_marker() {
    let render_edge = |edge| {
        let mut event = sample(KIND_REVOCATION);
        event.edge_sequence = edge;
        let event = Event::decode(&encode(&event)).unwrap();
        let observation = Observation {
            events: vec![event],
            complete: true,
            reason: None,
        };
        String::from_utf8(render(&observation, false).unwrap().0).unwrap()
    };
    let normal = render_edge(Some(40));
    assert!(normal.contains("  observed-lineage-event=40\n"), "{normal}");
    let evicted = render_edge(Some(EDGE_EVICTED));
    assert!(
        evicted.contains("  observed-lineage-event=evicted"),
        "{evicted}"
    );
    assert!(!evicted.contains(&u64::MAX.to_string()), "{evicted}");
    let unknown = render_edge(None);
    assert!(
        unknown.contains("  lineage=UNKNOWN (not observed)\n"),
        "{unknown}"
    );
}
