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
            complete: true,
            ended: false,
            answer_floor: 0,
        }
    );
    word(&mut frame, 5, 2);
    assert!(Summary::decode(&frame).is_err());
}

/// Words 6 and 7 (kernel `authority-summary-v1-ended.hex`): the target's end
/// and its answer floor. Unknown values fail the decode.
#[test]
fn decodes_the_end_and_floor_words_and_rejects_unknown_values() {
    let mut frame = [0; FRAME_BYTES];
    for (at, value) in [
        (0, 1),
        (1, 2),
        (2, 12),
        (3, 21),
        (4, 0),
        (5, 1),
        (6, 1),
        (7, 1),
    ] {
        word(&mut frame, at, value);
    }
    assert_eq!(
        Summary::decode(&frame),
        Ok(Summary {
            target_pid: 12,
            latest_sequence: 21,
            dropped: 0,
            complete: true,
            ended: true,
            answer_floor: 1,
        })
    );
    for (at, value, error) in [
        (6, 2, "authority_summary_ended"),
        (6, u64::MAX, "authority_summary_ended"),
        (8, 1, "authority_summary_reserved"),
        (31, 1, "authority_summary_reserved"),
    ] {
        let mut changed = frame;
        word(&mut changed, at, value);
        assert_eq!(Summary::decode(&changed), Err(error), "word {at}");
    }
    // A floor above a nonzero latest sequence contradicts the kernel; with
    // no retained event any floor is possible, and equal is allowed.
    let mut changed = frame;
    word(&mut changed, 7, 22);
    assert_eq!(Summary::decode(&changed), Err("authority_summary_floor"));
    word(&mut changed, 7, 21);
    assert_eq!(Summary::decode(&changed).map(|s| s.answer_floor), Ok(21));
    word(&mut changed, 3, 0);
    word(&mut changed, 7, 99);
    assert_eq!(Summary::decode(&changed).map(|s| s.answer_floor), Ok(99));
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
    // The widest reason and lineage lines: every byte a line can take.
    event.kind = KIND_REVOCATION;
    event.operation = OP_OBSERVE;
    event.object_kind = OBJECT_DIAGNOSTICS;
    event.decision = DECISION_INVALID;
    event.reason = REASON_BAD_HANDLE;
    event.outcome = OUTCOME_NOT_APPLICABLE;
    event.required_rights = u8::MAX;
    event.source_rights = u8::MAX;
    event.requested_rights = u8::MAX;
    event.effective_rights = u8::MAX;
    event.boot = [0xff; 16];
    let window = |count: usize| Observation {
        events: (0..count).map(|_| event).collect(),
        complete: true,
        reason: None,
    };
    // The largest window a reader accepts always renders, whole.
    let (text, exit) = render(&window(MAX_WINDOW_EVENTS), true).unwrap();
    assert_eq!(exit, Exit::Complete);
    assert!(text.len() <= MAX_OUTPUT);
    assert_eq!(
        String::from_utf8(text).unwrap().matches("  event=").count(),
        MAX_WINDOW_EVENTS
    );
    assert_eq!(
        render(&window(4 * MAX_WINDOW_EVENTS), true),
        Err("receipt_output_limit")
    );
}

#[test]
fn reader_bounds_are_sixteen_pages_of_sixteen() {
    assert_eq!((MAX_EVENTS, MAX_PAGES, MAX_WINDOW_EVENTS), (16, 16, 256));
    assert_eq!(
        (QUERY_BASE, QUERY_STRIDE, QUERY_PAGE_SHIFT, QUERY_PAGES),
        (768, 32, 48, 4096)
    );
    assert!((MAX_PAGES as u64) <= QUERY_PAGES);
}

/// The same literal words the kernel's decoder is tested against
/// (`query_word_vectors_carry_the_page_above_the_landed_word`).
#[test]
fn query_words_carry_the_page_above_the_landed_word() {
    for (pid, page, ordinal, word) in [
        (1, 0, 0, 0x0000_0000_0000_0320u64),
        (1, 0, 16, 0x0000_0000_0000_0330),
        (7, 0, 1, 0x0000_0000_0000_03e1),
        (7, 1, 1, 0x0001_0000_0000_03e1),
        (7, 1, 16, 0x0001_0000_0000_03f0),
        (4096, 2, 16, 0x0002_0000_0002_0310),
        (1, 4095, 1, 0x0fff_0000_0000_0321),
        ((1 << 43) - 25, 4095, 16, 0x0fff_ffff_ffff_fff0),
        ((1 << 43) - 25, 0, 0, 0x0000_ffff_ffff_ffe0),
    ] {
        assert_eq!(query_word(pid, page, ordinal), Some(word), "{word:#018x}");
    }
    // Page 0 is the landed word for every ordinal.
    for ordinal in 0..=16 {
        assert_eq!(query_word(12, 0, ordinal), Some(768 + 32 * 12 + ordinal));
    }
}

#[test]
fn a_query_word_that_could_name_another_target_is_never_built() {
    for (pid, page, ordinal) in [
        (0, 0, 0),
        (0, 1, 1),
        (12, 0, 17),
        (12, 1, 17),
        (12, 0, 31),
        (12, 0, u64::MAX),
        // A summary exists on page 0 only.
        (12, 1, 0),
        (12, 4095, 0),
        // Pages the kernel does not decode.
        (12, 4096, 1),
        (12, 1 << 16, 1),
        (12, u64::MAX, 1),
        // A PID whose word would spill into the page field, or overflow.
        ((1 << 43) - 24, 0, 0),
        ((1 << 43) - 24, 0, 16),
        ((1 << 43) - 24, 1, 1),
        (1 << 43, 0, 0),
        (1 << 59, 0, 1),
        (u64::MAX / 32, 0, 1),
        (u64::MAX, 0, 0),
    ] {
        assert_eq!(
            query_word(pid, page, ordinal),
            None,
            "{pid}/{page}/{ordinal}"
        );
    }
    // The last PID the low field holds, at its last ordinal and page.
    assert_eq!(
        query_word((1 << 43) - 25, 4095, 16),
        Some(0x0fff_ffff_ffff_fff0)
    );
}

fn numbered(sequences: impl IntoIterator<Item = u64>) -> Vec<Event> {
    sequences
        .into_iter()
        .map(|sequence| Event {
            sequence,
            ..sample(KIND_CHECK)
        })
        .collect()
}

fn sequences(events: &[Event]) -> Vec<u64> {
    events.iter().map(|event| event.sequence).collect()
}

/// Reads `total` events (sequences 1 to `total`) the way a reader does:
/// page 0 is the newest 16, each next page the 16 before.
fn read_all(total: u64) -> (Vec<Event>, usize) {
    let mut events = Vec::new();
    let mut pages = 0;
    for page in 0..MAX_PAGES as u64 {
        let newest = total.saturating_sub(page * MAX_EVENTS as u64);
        let oldest = newest.saturating_sub(MAX_EVENTS as u64);
        pages += 1;
        if !prepend_page(&mut events, numbered(oldest + 1..=newest)).unwrap() {
            break;
        }
    }
    (events, pages)
}

#[test]
fn pages_join_into_one_ascending_answer_at_every_boundary_count() {
    for (total, pages) in [
        (0u64, 1usize),
        (1, 1),
        (15, 1),
        (16, 2),
        (17, 2),
        (21, 2),
        (31, 2),
        (32, 3),
        (33, 3),
        (255, 16),
        (256, 16),
    ] {
        let (events, read) = read_all(total);
        assert_eq!(
            sequences(&events),
            (1..=total).collect::<Vec<_>>(),
            "{total}"
        );
        assert_eq!(read, pages, "{total}");
    }
    // Past the reader's bound the window is its newest 256 events and full,
    // which a reader reports as incomplete.
    let (events, read) = read_all(257);
    assert_eq!((events.len(), read), (MAX_WINDOW_EVENTS, MAX_PAGES));
    assert_eq!(sequences(&events), (2..=257).collect::<Vec<_>>());
}

#[test]
fn pages_that_do_not_form_one_answer_are_refused() {
    let newer = numbered(17..=32);
    let refused = |page: Vec<Event>| {
        let mut events = newer.clone();
        let result = prepend_page(&mut events, page);
        // A refused page changes nothing already read.
        assert!(result.is_ok() || events == newer);
        result
    };
    assert_eq!(refused(numbered(1..=16)), Ok(true));
    assert_eq!(refused(numbered(12..=16)), Ok(false));
    assert_eq!(refused(Vec::new()), Ok(false));
    // The same page again, an overlap, a newer page, a touching sequence.
    assert_eq!(refused(numbered(17..=32)), Err("authority_page_order"));
    assert_eq!(refused(numbered(2..=17)), Err("authority_page_order"));
    assert_eq!(refused(numbered(33..=48)), Err("authority_page_order"));
    assert_eq!(refused(numbered([16, 17])), Err("authority_page_order"));
    // Not ascending, repeated, or the sequence no event has.
    assert_eq!(refused(numbered([2, 1])), Err("authority_page_order"));
    assert_eq!(refused(numbered([3, 3])), Err("authority_page_order"));
    assert_eq!(refused(numbered([0, 1])), Err("authority_page_order"));
    assert_eq!(refused(numbered(0..=0)), Err("authority_page_order"));
    // More events than a page holds.
    assert_eq!(refused(numbered(0..=16)), Err("authority_page_length"));
    assert_eq!(refused(numbered(1..=17)), Err("authority_page_length"));
    // The first page is held to the same rules.
    let mut events = Vec::new();
    assert_eq!(
        prepend_page(&mut events, numbered([5, 4])),
        Err("authority_page_order")
    );
    assert!(events.is_empty());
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
