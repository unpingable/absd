extern crate alloc;

#[path = "../runtime/src/authority_trace.rs"]
mod authority_trace;
#[path = "../src/authpath.rs"]
mod authpath;

#[allow(dead_code)]
mod observation {
    pub fn read_with_handle(_: u64, _: u64) -> Result<[u8; 256], i64> { Err(-1001) }
}

use absd_utils::authpath::*;
use authority_trace::{Capture, events_accumulate, events_with, summary_with};

fn word(frame: &mut [u8; FRAME_BYTES], at: usize, value: u64) {
    frame[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
}

/// A summary of a live target whose answer floor is 1 (the ring's start):
/// complete from its start while nothing was dropped.
fn summary(pid: u64, latest: u64, dropped: u64, complete: bool) -> [u8; FRAME_BYTES] {
    summary_at(pid, latest, dropped, complete, 1, false)
}

fn summary_at(pid: u64, latest: u64, dropped: u64, complete: bool, floor: u64, ended: bool) -> [u8; FRAME_BYTES] {
    let mut frame = [0; FRAME_BYTES];
    word(&mut frame, 0, SCHEMA_AUTHORITY);
    word(&mut frame, 1, FRAME_SUMMARY);
    word(&mut frame, 2, pid);
    word(&mut frame, 3, latest);
    word(&mut frame, 4, dropped);
    word(&mut frame, 5, complete as u64);
    word(&mut frame, 6, ended as u64);
    word(&mut frame, 7, floor);
    frame
}

fn decoded_summary(pid: u64, latest: u64, dropped: u64, complete: bool) -> authority_trace::authpath::Summary {
    decoded_at(pid, latest, dropped, 1, false)
        .with_complete(complete)
}

fn decoded_at(pid: u64, latest: u64, dropped: u64, floor: u64, ended: bool) -> authority_trace::authpath::Summary {
    authority_trace::authpath::Summary {
        target_pid: pid,
        latest_sequence: latest,
        dropped,
        complete: dropped == 0,
        ended,
        answer_floor: floor,
    }
}

trait WithComplete {
    fn with_complete(self, complete: bool) -> Self;
}

impl WithComplete for authority_trace::authpath::Summary {
    fn with_complete(mut self, complete: bool) -> Self {
        self.complete = complete;
        self
    }
}

fn event(sequence: u64) -> authority_trace::authpath::Event {
    authority_trace::authpath::Event {
        sequence,
        dropped: 0,
        boot: [3; 16],
        ticks: sequence,
        subject_pid: 12,
        parent_pid: 4,
        related_pid: 12,
        provider: PROVIDER_KERNEL,
        kind: KIND_ATTENUATION,
        operation: OP_DUPLICATE,
        object_kind: OBJECT_DIAGNOSTICS,
        object_generation: None,
        source_handle: 0x111,
        effective_handle: 0x222,
        required_rights: RIGHT_READ,
        source_rights: RIGHT_READ,
        requested_rights: 0,
        effective_rights: 0,
        decision: DECISION_DENIED,
        reason: REASON_RIGHTS,
        outcome: OUTCOME_ERROR,
        edge_sequence: Some(1),
    }
}

fn event_frame(event: &authority_trace::authpath::Event) -> [u8; FRAME_BYTES] {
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
    word(&mut frame, 12, u64::MAX);
    word(&mut frame, 13, event.source_handle);
    word(&mut frame, 14, event.effective_handle);
    word(&mut frame, 15, (event.required_rights as u64)
        | (event.source_rights as u64) << 8
        | (event.requested_rights as u64) << 16
        | (event.effective_rights as u64) << 24);
    word(&mut frame, 16, event.decision as u64);
    word(&mut frame, 17, event.reason as u64);
    word(&mut frame, 18, event.outcome as u64);
    word(&mut frame, 19, event.edge_sequence.unwrap_or(0));
    frame[160..176].copy_from_slice(&event.boot);
    frame
}

#[test]
fn summary_propagates_pid_lookup_and_authority_refusals() {
    assert_eq!(summary_with(12, |_, _| Err(-2)), Err(-2));
    let observation = authority_trace::inspect_with(1, |_| Err((-13).into()), |_, _, _| panic!("hidden target read"));
    assert!(!observation.complete);
    assert!(observation.reason.as_deref().unwrap().contains("refused"));
    assert!(observation.events.is_empty());
}

#[test]
fn summary_rejects_a_different_target_pid() {
    assert_eq!(summary_with(12, |_, _| Ok(summary(13, 8, 0, true))), Err(-22));
}

#[test]
fn event_fetch_rejects_a_different_target_pid() {
    let result = events_with(12, 8, |page, query| match (page, query) {
        (0, 0) => Ok(summary(13, 8, 0, true)),
        (0, 1..=8) => Ok(event_frame(&event(query))),
        _ => Err(-9),
    });
    assert_eq!(result.unwrap_err(), -22);
}

#[test]
fn query_encoding_is_checked_and_pid_direct() {
    assert_eq!(
        authority_trace::query_address(4096, 0, 16),
        Ok(authority_trace::QUERY_BASE + 4096 * authority_trace::QUERY_STRIDE + 16)
    );
    for (pid, ordinal) in [(1 << 59, 0), (u64::MAX, 0), (u64::MAX, 16)] {
        assert_eq!(authority_trace::query_address(pid, 0, ordinal), Err(-22));
    }
    // The page rides above the landed word; the kernel's own vectors.
    assert_eq!(authority_trace::query_address(7, 1, 1), Ok(0x0001_0000_0000_03e1));
    assert_eq!(authority_trace::query_address(4096, 2, 16), Ok(0x0002_0000_0002_0310));
    assert_eq!(authority_trace::query_address(1, 4095, 1), Ok(0x0fff_0000_0000_0321));
    for (pid, page, ordinal) in [(7, 1, 0), (7, 4096, 1), (7, 1, 17), (0, 1, 1), ((1 << 43) - 24, 1, 1)] {
        assert_eq!(authority_trace::query_address(pid, page, ordinal), Err(-22));
    }
}

#[test]
fn event_fetch_revalidates_the_summary_sequence() {
    let mut calls = 0;
    let result = events_with(12, 8, |page, query| {
        calls += 1;
        match (page, query) {
            (0, 0) => Ok(summary(12, 9, 0, true)),
            (0, 1..=8) => Ok(event_frame(&event(query))),
            _ => Err(-9),
        }
    });
    assert_eq!(result.unwrap_err(), authority_trace::ERROR_TRANSITION);
    assert!(calls > 1);
}

#[test]
fn capture_retries_a_transition_and_returns_the_stable_snapshot() {
    let mut capture = Capture::new(12);
    let mut event_calls = 0;
    let observed = capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 1, 0, true)),
        |_, _, _| {
            event_calls += 1;
            if event_calls == 1 { Err(authority_trace::ERROR_TRANSITION) } else { Ok((decoded_summary(12, 1, 0, true), vec![event(1)])) }
        },
    );
    assert!(!observed.complete);
    assert_eq!(event_calls, 2);
    capture.settle();
    let observation = capture.finish();
    assert!(observation.complete, "{observation:?}");
    assert_eq!(observation.events, vec![event(1)]);
    assert_eq!(observation.reason, None);
}

#[test]
fn inspect_retries_a_transition_and_returns_the_stable_snapshot() {
    let mut event_calls = 0;
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, 1, 0, true)),
        |_, _, _| {
            event_calls += 1;
            if event_calls == 1 { Err(authority_trace::ERROR_TRANSITION) } else { Ok((decoded_summary(12, 1, 0, true), vec![event(1)])) }
        },
    );
    assert_eq!(event_calls, 2);
    assert!(observation.complete, "{observation:?}");
    assert_eq!(observation.events, vec![event(1)]);
    assert_eq!(observation.reason, None);
}

#[test]
fn capture_uses_the_retried_summary_sequence_and_loss_state() {
    let mut capture = Capture::new(12);
    let mut summary_calls = 0;
    let mut event_calls = 0;
    let observation = capture.capture_with(
        12,
        |_| {
            summary_calls += 1;
            if summary_calls == 1 {
                Ok(decoded_summary(12, 1, 0, true))
            } else {
                Ok(decoded_summary(12, 2, 2, false))
            }
        },
        |_, latest, _| {
            event_calls += 1;
            if event_calls == 1 {
                Err(authority_trace::ERROR_TRANSITION)
            } else {
                assert_eq!(latest, 2);
                Ok((decoded_summary(12, 2, 2, false), vec![event(2)]))
            }
        },
    );
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"));
    assert_eq!(observation.events, vec![event(2)]);
    capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 2, 2, false)),
        |_, _, _| panic!("an unchanged stable snapshot must not be fetched again"),
    );
}

#[test]
fn repeated_snapshot_transitions_remain_bounded_and_inconclusive() {
    let mut capture = Capture::new(12);
    let mut event_calls = 0;
    let observation = capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 1, 0, true)),
        |_, _, _| {
            event_calls += 1;
            Err(authority_trace::ERROR_TRANSITION)
        },
    );
    assert_eq!(event_calls, 3);
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority observation changed during capture"));
}

#[test]
fn dropped_or_overwritten_evidence_is_not_complete() {
    let decoded = summary_with(12, |_, _| Ok(summary(12, 20, 4, false)));
    assert_eq!(decoded.unwrap().latest_sequence, 20);
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, 20, 20, false)),
        |_, _, _| Ok((decoded_summary(12, 20, 20, false), vec![event(20)])),
    );
    assert!(!observation.complete);
}

#[test]
fn capture_finishes_before_reap_and_never_queries_after_finish() {
    let mut capture = Capture::new(12);
    capture.capture_with(12, |_| Ok(decoded_summary(12, 1, 0, true)), |_, _, _| Ok((decoded_summary(12, 1, 0, true), vec![event(1)])));
    capture.settle();
    let observation = capture.finish();
    assert!(observation.complete);
    assert_eq!(observation.events, vec![event(1)]);
    let after = capture.capture_with(12, |_| panic!("query after reap"), |_, _, _| panic!("event after reap"));
    assert!(!after.complete);
    assert_eq!(after.events, vec![event(1)]);
}

#[test]
fn query_cap_is_inconclusive_instead_of_blocking() {
    let mut capture = Capture::new(12);
    capture.queries = authority_trace::MAX_QUERIES;
    let observation = capture.capture_with(12, |_| panic!("query above cap"), |_, _, _| panic!("event above cap"));
    assert!(!observation.complete);
    assert!(observation.reason.as_deref().unwrap().contains("query limit"));
}

#[test]
fn post_wrap_window_can_be_complete_when_its_events_survive() {
    let end = decoded_summary(12, 12, 4, false);
    assert!(authority_trace::window_complete(10, 4, &end, &[event(11), event(12)]));
}

#[test]
fn overwritten_child_origin_is_not_complete() {
    let end = decoded_summary(12, 12, 10, false);
    assert!(!authority_trace::window_complete(9, 4, &end, &[event(11), event(12)]));
}

#[test]
fn zero_baseline_does_not_hide_overwrite() {
    let end = decoded_summary(12, 12, 1, false);
    assert!(!authority_trace::window_complete(0, 0, &end, &[event(2)]));
}

#[test]
fn mid_capture_eviction_is_not_complete() {
    let end = decoded_summary(12, 12, 11, false);
    assert!(!authority_trace::window_complete(10, 4, &end, &[event(11), event(12)]));
}

#[test]
fn exactly_sixteen_events_with_a_lost_window_start_is_inconclusive() {
    let end = decoded_summary(12, 17, 1, false);
    let events = (2..=17).map(event).collect::<Vec<_>>();
    assert_eq!(events.len(), MAX_EVENTS);
    assert!(!authority_trace::window_complete(0, 0, &end, &events));
}

#[test]
fn interleaved_events_with_global_gaps_are_complete() {
    let end = decoded_summary(12, 300, 0, true);
    let events = [100, 200, 300].map(event);
    assert!(authority_trace::window_complete(0, 0, &end, &events));
}

#[test]
fn exactly_sixteen_events_from_the_baseline_are_complete() {
    let end = decoded_summary(12, 16, 0, true);
    let events = (1..=16).map(event).collect::<Vec<_>>();
    assert_eq!(events.len(), MAX_EVENTS);
    assert!(authority_trace::window_complete(0, 0, &end, &events));
}

#[test]
fn empty_window_after_loss_is_not_complete() {
    let end = decoded_summary(12, 12, 1, false);
    assert!(!authority_trace::window_complete(0, 0, &end, &[]));
}

#[test]
fn zero_new_drops_with_a_small_window_is_complete() {
    let end = decoded_summary(12, 2, 0, true);
    assert!(authority_trace::window_complete(0, 0, &end, &[event(1), event(2)]));
}

#[test]
fn inspect_uses_the_query_window_not_global_history() {
    let mut spawn = event(11);
    spawn.kind = KIND_DELEGATION;
    spawn.operation = OP_SPAWN;
    // Loss before the target's answer floor (11) is not loss of its answer.
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_at(12, 12, 4, 11, false)),
        |_, _, _| Ok((decoded_at(12, 12, 4, 11, false), vec![spawn, event(12)])),
    );
    assert!(observation.complete);
}

#[test]
fn inspect_refuses_a_full_page_whose_start_was_overwritten() {
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, 17, 1, false)),
        |_, _, _| Ok((
            decoded_summary(12, 17, 1, false),
            (2..=17).map(event).collect::<Vec<_>>(),
        )),
    );
    assert!(!observation.complete);
}

#[test]
fn inspect_refuses_an_older_window_lost_after_a_wrap() {
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, 12, 4, false)),
        |_, _, _| Ok((decoded_summary(12, 12, 4, false), vec![event(11), event(12)])),
    );
    assert!(!observation.complete);
}

#[test]
fn child_capture_proves_its_start_from_the_answer_floor() {
    let mut delegation = event(11);
    delegation.kind = KIND_DELEGATION;
    delegation.operation = OP_SPAWN;
    // Floor 11, four older events dropped: the answer is whole.
    let mut capture = Capture::new(12);
    let observation = capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 12, 4, 11, true)),
        |_, _, _| Ok((decoded_at(12, 12, 4, 11, true), vec![delegation, event(12)])),
    );
    assert!(!observation.complete);
    assert!(capture.finish().complete);
    // The same window with the floor at or below the drop count: unknown start.
    for floor in [1, 4] {
        let mut capture = Capture::new(12);
        capture.capture_with(
            12,
            |_| Ok(decoded_at(12, 12, 4, floor, true)),
            |_, _, _| Ok((decoded_at(12, 12, 4, floor, true), vec![delegation, event(12)])),
        );
        assert!(!capture.finish().complete, "floor {floor}");
    }
}

/// A spawn delegation inside the window is not evidence of the start: a
/// kernel that reports no floor never yields a complete answer.
#[test]
fn a_spawn_delegation_without_a_floor_is_not_a_start() {
    let mut delegation = event(11);
    delegation.kind = KIND_DELEGATION;
    delegation.operation = OP_SPAWN;
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 12, 0, 0, false)),
        |_, _, _| Ok((decoded_at(12, 12, 0, 0, false), vec![delegation, event(12)])),
    );
    capture.settle();
    assert!(!capture.finish().complete);
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_at(12, 12, 0, 0, false)),
        |_, _, _| Ok((decoded_at(12, 12, 0, 0, false), vec![delegation, event(12)])),
    );
    assert!(!observation.complete);
}

#[test]
fn check_capture_uses_its_start_summary_as_baseline() {
    let start = decoded_summary(12, 10, 4, false);
    let mut capture = Capture::with_baseline(12, &start);
    let observation = capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 12, 4, false)),
        |_, _, _| Ok((decoded_summary(12, 12, 4, false), vec![event(11), event(12)])),
    );
    assert!(!observation.complete);
    capture.settle();
    assert!(capture.finish().complete);
}

/// Loss steps: `latest` and `dropped` of each summary in turn; the first
/// step after which the fixture counts as overwritten, if any.
fn loss_steps(steps: &[(u64, u64)]) -> Option<usize> {
    let mut capture = Capture::new(12);
    let mut fixture_first = 0;
    steps.iter().position(|&(latest, dropped)| {
        authority_trace::capture_after_operation(
            true,
            12,
            &mut fixture_first,
            &mut capture,
            |_| Ok(decoded_summary(12, latest, dropped, dropped == 0)),
            |_, _, _| panic!("loss mode must not fetch event frames"),
        )
        .unwrap()
    })
}

#[test]
fn loss_capture_waits_for_an_actual_overwrite() {
    // The fixture's first event is sequence 20 (latest after its first operation).
    assert_eq!(loss_steps(&[(20, 0), (40, 0), (60, 19), (80, 20)]), Some(3));
    assert_eq!(loss_steps(&[(20, 0), (40, 0)]), None);
}

/// Review F1: a drop-count rise that overwrote only events older than the
/// fixture is not the fixture's loss; the ring must reach its first event.
#[test]
fn loss_capture_ignores_overwrite_of_events_older_than_the_fixture() {
    assert_eq!(loss_steps(&[(20, 4), (22, 5), (24, 19)]), None);
    assert_eq!(loss_steps(&[(20, 4), (22, 5), (24, 19), (26, 20)]), Some(3));
    // Loss older than the fixture already at its start changes nothing.
    assert_eq!(loss_steps(&[(20, 19), (22, 19)]), None);
    // No event recorded: never reported as overwritten.
    assert_eq!(loss_steps(&[(0, 5), (0, 9)]), None);
}

#[test]
fn loss_model_stops_when_the_fixture_start_is_overwritten() {
    let started = std::time::Instant::now();
    let steps = (1..=authority_trace::CAPACITY + 1)
        .map(|operation| {
            let latest = operation * 2;
            (latest, latest.saturating_sub(authority_trace::CAPACITY))
        })
        .collect::<Vec<_>>();
    // The first event is 2; it goes when 2 + CAPACITY events exist.
    let operations = loss_steps(&steps).unwrap() + 1;
    assert_eq!(operations as u64, authority_trace::CAPACITY / 2 + 1);
    println!("AUTHPATH LOSS HOST MODEL operations={} elapsed={:?}", operations, started.elapsed());
}

#[test]
fn ordinary_capture_still_collects_event_frames() {
    let mut capture = Capture::new(12);
    let stopped = authority_trace::capture_after_operation(
        false,
        12,
        &mut 0,
        &mut capture,
        |_| Ok(decoded_summary(12, 1, 0, true)),
        |_, _, _| Ok((decoded_summary(12, 1, 0, true), vec![event(1)])),
    );
    assert!(!stopped.unwrap());
    assert_eq!(capture.finish().events, vec![event(1)]);
}

#[test]
fn check_loss_is_explicitly_inconclusive() {
    let observation = authpath::check_with(true, true, || Observation { events: Vec::new(), complete: true, reason: None });
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("fixture events overwritten"));
}

#[test]
fn loss_is_not_fabricated_when_no_new_overwrite_is_observed() {
    let observation = authpath::check_with(true, false, || Observation { events: Vec::new(), complete: true, reason: None });
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("fixture overwrite not observed"));
}

#[test]
fn loss_preserves_summary_query_failures() {
    let observation = authpath::check_with(true, false, || Observation {
        events: Vec::new(),
        complete: false,
        reason: Some("authority summary query failed (-2)".into()),
    });
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority summary query failed (-2)"));
}

#[test]
fn child_capture_without_a_retained_spawn_anchor_refuses_cap_truncation() {
    let mut capture = Capture::new(12);
    let newest = (105..=360).map(event).collect::<Vec<_>>();
    capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 360, 0, true)),
        |_, _, _| Ok((decoded_summary(12, 360, 0, true), newest.clone())),
    );
    capture.settle();
    let observation = capture.finish();
    assert_eq!(observation.events.len(), MAX_WINDOW_EVENTS);
    assert!(!observation.complete, "{observation:?}");
    assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"));
    let (_, exit) = authority_trace::authpath::render(&observation, false).unwrap();
    assert_eq!(exit.code(), 2);
}

#[test]
fn capture_uses_the_trailing_summary_drop_count_for_completeness() {
    let start = decoded_summary(12, 100, 90, false);
    let mut capture = Capture::with_baseline(12, &start);
    let survivors = (103..=110).map(event).collect::<Vec<_>>();
    let mut trailing_summary_reads = 0;
    let observation = capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 110, 100, false)),
        |pid, latest, evidence| events_accumulate(pid, latest, |_, ordinal| {
            if ordinal == 0 {
                trailing_summary_reads += 1;
                return Ok(summary(12, 110, 102, false));
            }
            survivors.get(ordinal as usize - 1).map(event_frame).ok_or(-9)
        }, evidence),
    );
    assert_eq!(trailing_summary_reads, 1);
    assert_eq!(observation.events.len(), 8);
    assert!(!observation.complete, "{observation:?}");
}


#[test]
fn event_fetch_propagates_arbitrary_read_errors() {
    let result = events_with(12, 8, |_, ordinal| match ordinal {
        0 => Ok(summary(12, 8, 0, true)),
        1 => Err((-13).into()),
        _ => panic!("acquisition must stop at the read error"),
    });
    assert_eq!(result.unwrap_err(), -13);
}

#[test]
fn event_fetch_refuses_premature_exhaustion() {
    let result = events_with(12, 8, |_, ordinal| match ordinal {
        0 => Ok(summary(12, 8, 0, true)),
        1 => Err(-9),
        _ => panic!("unexpected event read"),
    });
    assert_eq!(result.unwrap_err(), -22);
}

#[test]
fn capture_full_overwrite_is_not_a_complete_empty_shortcut() {
    let mut capture = Capture::new(12);
    let observation = capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 0, 1, false)),
        |_, _, _| panic!("an overwritten empty target must not fetch a new window"),
    );
    assert!(!observation.complete);
    assert!(observation.reason.is_some());
}

fn shared_frame(hex: &str) -> [u8; FRAME_BYTES] {
    let hex = hex.trim();
    assert_eq!(hex.len(), FRAME_BYTES * 2);
    core::array::from_fn(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap())
}

#[test]
fn shared_kernel_event_and_summary_vectors_decode() {
    let event_bytes = shared_frame(include_str!("fixtures/authority-event-v1.hex"));
    let summary_bytes = shared_frame(include_str!("fixtures/authority-summary-v1.hex"));
    // The first schema 1 summary: words 6 and 7 zero, as a kernel without them reports.
    assert_eq!(summary_with(12, |_, _| Ok(summary_bytes)), Ok(decoded_at(12, 1, 0, 0, false)));
    // The kernel's vector for an ended target with answer floor 1.
    let ended_bytes = shared_frame(include_str!("fixtures/authority-summary-v1-ended.hex"));
    assert_eq!(summary_with(12, |_, _| Ok(ended_bytes)), Ok(decoded_at(12, 21, 0, 1, true)));
    let decoded = events_with(12, 1, |_, ordinal| match ordinal {
        0 => Ok(summary_bytes),
        1 => Ok(event_bytes),
        _ => Err(-9),
    });
    let (_, events) = decoded.unwrap();
    assert_eq!(events, vec![event(1)]);
}


#[test]
fn cutoff_renders_unknown_instead_of_complete_history() {
    let mut capture = Capture::new(12);
    capture.capture_with(12, |_| Ok(decoded_summary(12, 1, 0, true)), |_, _, _| Ok((decoded_summary(12, 1, 0, true), vec![event(1)])));
    let observation = capture.finish();
    let (text, exit) = authority_trace::authpath::render(&observation, false).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert_eq!(exit.code(), 2);
    assert!(text.contains("UNKNOWN"));
    assert!(text.contains("authority observation not settled"));
}

#[test]
fn post_child_uncertainty_is_not_pre_child_refusal() {
    let observation = Capture::new(12).finish();
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority observation not settled"));
    let (text, exit) = authority_trace::authpath::render(&observation, false).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert_eq!(exit.code(), 2);
    assert!(text.contains("UNKNOWN"));
    assert!(!text.contains("No authority events were retained"));
}


#[test]
fn complete_empty_is_allowed_only_after_explicit_settlement() {
    let mut capture = Capture::new(12);
    capture.capture_with(12, |_| Ok(decoded_summary(12, 0, 0, true)), |_, _, _| Ok((decoded_summary(12, 0, 0, true), Vec::new())));
    capture.settle();
    let observation = capture.finish();
    assert!(observation.complete, "{observation:?}");
    let (text, exit) = authority_trace::authpath::render(&observation, false).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert_eq!(exit.code(), 0);
    assert!(text.contains("No authority events were retained"));
}


#[test]
fn observation_and_settlement_are_distinct() {
    let mut capture = Capture::new(12);
    let observed = capture.capture_with(12, |_| Ok(decoded_summary(12, 1, 0, true)), |_, _, _| Ok((decoded_summary(12, 1, 0, true), vec![event(1)])));
    assert!(!observed.complete, "capture published COMPLETE before settlement");
    capture.settle();
    assert!(capture.finish().complete);
}


#[test]
fn acquisition_error_preserves_decoded_events_under_unknown() {
    let read = |_, ordinal| match ordinal {
        0 => Ok(summary(12, 8, 0, true)),
        1 => Ok(event_frame(&event(1))),
        2 => Err((-13).into()),
        _ => panic!("acquisition must stop at the read error"),
    };
    assert_eq!(events_with(12, 8, read).unwrap_err(), -13);
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, 8, 0, true)),
        |pid, latest, evidence| events_accumulate(pid, latest, read, evidence),
    );
    assert!(!observation.complete);
    assert_eq!(observation.events, vec![event(1)]);
    let (text, exit) = authority_trace::authpath::render(&observation, false).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert_eq!(exit.code(), 2);
    assert!(text.contains("UNKNOWN"));
    assert!(text.contains("event=1 operation=duplicate"));
}


#[test]
fn transition_and_failed_refresh_preserves_events_in_capture_and_inspection() {
    let mut summary_calls = 0;
    let mut attempts = 0;
    let observation = authority_trace::inspect_with(12, |_| {
        summary_calls += 1;
        if summary_calls == 1 { Ok(decoded_summary(12, 1, 0, true)) } else { Err(-13) }
    }, |pid, latest, evidence| {
        attempts += 1;
        events_accumulate(pid, latest, |_, ordinal| match (attempts, ordinal) {
            (1, 0) => Ok(summary(pid, 2, 0, true)),
            (1, 1) => Ok(event_frame(&event(1))),
            (1, _) => Err(-9),
            _ => Err(-13),
        }, evidence)
    });
    assert_eq!(summary_calls, 2);
    assert_eq!(attempts, 1);
    assert_eq!(observation.events, vec![event(1)]);
    let mut capture = Capture::new(12);
    let mut summary_calls = 0;
    let mut attempts = 0;
    let observation = capture.capture_with(12, |_| {
        summary_calls += 1;
        if summary_calls == 1 { Ok(decoded_summary(12, 1, 0, true)) } else { Err(-13) }
    }, |pid, latest, evidence| {
        attempts += 1;
        events_accumulate(pid, latest, |_, ordinal| match (attempts, ordinal) {
            (1, 0) => Ok(summary(pid, 2, 0, true)),
            (1, 1) => Ok(event_frame(&event(1))),
            (1, _) => Err(-9),
            _ => Err(-13),
        }, evidence)
    });
    assert_eq!(summary_calls, 2);
    assert_eq!(attempts, 1);
    assert_eq!(observation.events, vec![event(1)]);
}

#[test]
fn repeated_transitions_preserve_both_windows_in_capture_and_inspection() {
    let mut attempts = 0;
    let observation = authority_trace::inspect_with(12, |_| Ok(decoded_summary(12, 1, 0, true)), |pid, latest, evidence| {
        attempts += 1;
        events_accumulate(pid, latest, |_, ordinal| match (attempts, ordinal) {
            (1, 0) => Ok(summary(pid, 2, 0, true)),
            (1, 1) => Ok(event_frame(&event(1))),
            (1, _) => Err(-9),
            (2, 0) => Ok(summary(pid, 3, 0, true)),
            (2, 1) => Ok(event_frame(&event(2))),
            (2, _) => Err(-9),
            _ => Err(-13),
        }, evidence)
    });
    assert_eq!(attempts, 3);
    assert_eq!(observation.events, vec![event(1), event(2)]);
    let mut capture = Capture::new(12);
    let mut attempts = 0;
    let observation = capture.capture_with(12, |_| Ok(decoded_summary(12, 1, 0, true)), |pid, latest, evidence| {
        attempts += 1;
        events_accumulate(pid, latest, |_, ordinal| match (attempts, ordinal) {
            (1, 0) => Ok(summary(pid, 2, 0, true)),
            (1, 1) => Ok(event_frame(&event(1))),
            (1, _) => Err(-9),
            (2, 0) => Ok(summary(pid, 3, 0, true)),
            (2, 1) => Ok(event_frame(&event(2))),
            (2, _) => Err(-9),
            _ => Err(-13),
        }, evidence)
    });
    assert_eq!(observation.events, vec![event(1), event(2)]);
}

#[test]
fn retained_history_is_not_replaced_by_a_partial_failed_window() {
    let mut capture = Capture::new(12);
    capture.capture_with(12, |_| Ok(decoded_summary(12, 2, 0, true)), |_, _, _| Ok((decoded_summary(12, 2, 0, true), vec![event(1), event(2)])));
    let mut second_called = false;
    let observation = capture.capture_with(12, |_| Ok(decoded_summary(12, 3, 0, true)), |pid, latest, evidence| {
        second_called = true;
        events_accumulate(pid, latest, |_, ordinal| match ordinal {
            0 => Err(-13),
            1 => Ok(event_frame(&event(1))),
            _ => Err(-9),
        }, evidence)
    });
    assert!(second_called);
    assert_eq!(observation.events, vec![event(1), event(2)]);
}

/// The kernel's paged answer over `retained` (oldest first): page 0 is the
/// newest 16 events, each next page the 16 before, and a summary exists on
/// page 0 only.
fn kernel(retained: &[authority_trace::authpath::Event], dropped: u64) -> impl FnMut(u64, u64) -> Result<[u8; FRAME_BYTES], i64> + '_ {
    move |page, ordinal| {
        if ordinal == 0 {
            assert_eq!(page, 0, "a summary is read from page 0 only");
            return Ok(summary(12, retained.last().map_or(0, |event| event.sequence), dropped, dropped == 0));
        }
        assert!((1..=MAX_EVENTS as u64).contains(&ordinal) && page < MAX_PAGES as u64, "{page}/{ordinal}");
        let end = retained.len().saturating_sub(page as usize * MAX_EVENTS);
        retained[end.saturating_sub(MAX_EVENTS)..end].get(ordinal as usize - 1).map(event_frame).ok_or(-9)
    }
}

fn sequences(events: &[authority_trace::authpath::Event]) -> Vec<u64> {
    events.iter().map(|event| event.sequence).collect()
}

/// What `/bin/echo` leaves under `authpath run` since the incarnation-end
/// closures: 8 spawn transfers, 3 pipe reads, 2 pipe writes, 8 closes.
fn echo_window() -> Vec<authority_trace::authpath::Event> {
    (1..=21u64).map(|at| {
        let mut made = event(100 + at);
        made.decision = DECISION_ALLOWED;
        made.reason = REASON_NONE;
        made.outcome = OUTCOME_DONE;
        made.object_kind = OBJECT_PIPE;
        made.edge_sequence = None;
        match at {
            1..=8 => { made.kind = KIND_DELEGATION; made.operation = OP_SPAWN; made.subject_pid = 4; }
            9..=11 => { made.kind = KIND_CHECK; made.operation = OP_PIPE_READ; made.related_pid = 0; made.edge_sequence = Some(101); }
            12..=13 => { made.kind = KIND_CHECK; made.operation = OP_PIPE_WRITE; made.related_pid = 0; made.edge_sequence = Some(102); }
            _ => { made.kind = KIND_REVOCATION; made.operation = OP_CLOSE; made.related_pid = 0; made.outcome = OUTCOME_NOT_APPLICABLE; made.edge_sequence = Some(100 + at - 13); }
        }
        made
    }).collect()
}

#[test]
fn a_paged_window_is_read_whole_at_every_boundary_count() {
    for total in [0u64, 1, 15, 16, 17, 21, 31, 32, 33, 255, 256] {
        let retained = (1..=total).map(event).collect::<Vec<_>>();
        let mut reads = 0;
        let mut answer = kernel(&retained, 0);
        let (end, events) = events_with(12, total, |page, ordinal| { reads += 1; answer(page, ordinal) }).unwrap();
        assert_eq!(sequences(&events), (1..=total).collect::<Vec<_>>(), "{total}");
        assert!(authority_trace::window_complete(0, 0, &end, &events), "{total}");
        // Every event once, one exhausted read unless the bound ended the read, one summary.
        assert_eq!(reads, total + u64::from(total < MAX_WINDOW_EVENTS as u64) + 1, "{total}");
    }
}

#[test]
fn an_answer_longer_than_the_reader_bound_is_incomplete_not_truncated() {
    let retained = (1..=257).map(event).collect::<Vec<_>>();
    let (end, events) = events_with(12, 257, kernel(&retained, 0)).unwrap();
    assert_eq!(sequences(&events), (2..=257).collect::<Vec<_>>());
    assert_eq!(events.len(), MAX_WINDOW_EVENTS);
    assert!(!authority_trace::window_complete(0, 0, &end, &events));
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, 257, 0, true)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel(&retained, 0), evidence),
    );
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"));
    let (text, exit) = authority_trace::authpath::render(&observation, false).unwrap();
    assert_eq!(exit.code(), 2);
    assert!(String::from_utf8(text).unwrap().contains("UNKNOWN: authority event window incomplete"));
}

/// A child's history as retained: 8 consecutive spawn transfers from
/// `start`, then checks, `total` events in all.
fn child_history(start: u64, total: u64) -> Vec<authority_trace::authpath::Event> {
    (0..total).map(|at| {
        let mut made = event(start + at);
        if at < 8 { made.kind = KIND_DELEGATION; made.operation = OP_SPAWN; made.subject_pid = 4; }
        made
    }).collect()
}

fn inspected(retained: &[authority_trace::authpath::Event]) -> authority_trace::authpath::Observation {
    let latest = retained.last().map_or(0, |event| event.sequence);
    authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, latest, 0, true)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel(retained, 0), evidence),
    )
}

fn captured(retained: &[authority_trace::authpath::Event], seen: &[usize]) -> authority_trace::authpath::Observation {
    let mut capture = Capture::new(12);
    for &seen in seen {
        let latest = retained[seen - 1].sequence;
        capture.capture_with(
            12,
            |_| Ok(decoded_summary(12, latest, 0, true)),
            |pid, latest, evidence| events_accumulate(pid, latest, kernel(&retained[..seen], 0), evidence),
        );
    }
    capture.settle();
    capture.finish()
}

/// A full window may have been cut by the reader bound inside the run of
/// transfers a child receives: the first transfer shown is then not the
/// first one made. Without a baseline a full window is never complete; a
/// transfer at its start proves nothing.
#[test]
fn a_full_window_is_never_complete_on_an_anchor_inside_it() {
    for (total, complete) in [(248u64, true), (255, true), (256, false), (257, false), (258, false), (263, false), (264, false), (265, false), (300, false)] {
        let retained = child_history(50, total);
        let observation = inspected(&retained);
        assert_eq!(observation.complete, complete, "inspect {total}: {:?}", observation.reason);
        assert_eq!(observation.events.len() as u64, total.min(MAX_WINDOW_EVENTS as u64), "inspect {total}");
        let observation = captured(&retained, &[total as usize]);
        assert_eq!(observation.complete, complete, "first capture {total}: {:?}", observation.reason);
        if !complete {
            assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"), "{total}");
            let (_, exit) = authority_trace::authpath::render(&observation, false).unwrap();
            assert_eq!(exit.code(), 2);
        }
    }
    // 257 to 263: the window begins at transfer 2 to 8 and still looks anchored.
    for total in [257u64, 263] {
        let window = events_with(12, 49 + total, kernel(&child_history(50, total), 0)).unwrap().1;
        assert_eq!(window.len(), MAX_WINDOW_EVENTS);
        assert!(window[0].kind == KIND_DELEGATION && window[0].operation == OP_SPAWN, "{total}");
        assert_eq!(window[0].sequence, 50 + total - 256);
    }
}

/// The same cut one page deep, where the first schema 1 reader had it: 17 to
/// 23 events were its newest 16, starting at transfer 2 to 8. Paged, each is
/// read whole from its first transfer.
#[test]
fn a_window_one_page_past_its_first_transfer_is_read_from_the_start() {
    for total in [16u64, 17, 18, 21, 23, 24] {
        let retained = child_history(50, total);
        let page_zero = events_with(12, 49 + total, |page, ordinal| if page == 0 { kernel(&retained, 0)(page, ordinal) } else { Err(-9) }).unwrap().1;
        assert_eq!(page_zero[0].sequence, 50 + total.saturating_sub(16), "{total}");
        for observation in [inspected(&retained), captured(&retained, &[total as usize])] {
            assert!(observation.complete, "{total}: {observation:?}");
            assert_eq!(sequences(&observation.events), (50..50 + total).collect::<Vec<_>>(), "{total}");
            assert_eq!(observation.events.iter().filter(|event| event.operation == OP_SPAWN).count(), 8, "{total}");
        }
    }
}

/// A full window is complete only from a summary taken before the operation
/// (`check`). A child capture judges each window on the answer floor alone,
/// so a full window stays incomplete even when an earlier, shorter capture
/// saw the start (a cost; the earlier rule trusted that baseline).
#[test]
fn a_full_window_is_complete_only_from_a_baseline_taken_before_it() {
    let retained = child_history(50, 300);
    let observation = captured(&retained, &[8, 100, 255]);
    assert!(observation.complete, "{observation:?}");
    let observation = captured(&retained, &[8, 100, 256]);
    assert!(!observation.complete, "{observation:?}");
    assert_eq!(observation.events.len(), MAX_WINDOW_EVENTS);
    for seen in [257usize, 263, 264, 300] {
        let observation = captured(&retained, &[8, 100, seen]);
        assert!(!observation.complete, "{seen}");
        assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"));
    }
    // A full first window, then more: the cut baseline is never trusted later.
    assert!(!captured(&retained, &[256, 256]).complete);
    assert!(!captured(&retained, &[257, 300]).complete);
    // `check`: the baseline is the summary before the fixture ran.
    for (total, complete) in [(255u64, true), (256, true), (257, false)] {
        let events = (101..=100 + total).map(event).collect::<Vec<_>>();
        let mut capture = Capture::with_baseline(12, &decoded_summary(12, 100, 0, true));
        capture.capture_with(
            12,
            |_| Ok(decoded_summary(12, 100 + total, 0, true)),
            |pid, latest, evidence| events_accumulate(pid, latest, kernel(&events, 0), evidence),
        );
        capture.settle();
        assert_eq!(capture.finish().complete, complete, "{total}");
    }
    // No baseline: complete below the bound from the floor, never at it.
    assert!(inspected(&(1..=255).map(event).collect::<Vec<_>>()).complete);
    assert!(!inspected(&(1..=256).map(event).collect::<Vec<_>>()).complete);
    assert!(!inspected(&(2..=257).map(event).collect::<Vec<_>>()).complete);
    assert!(inspected(&(51..=305).map(event).collect::<Vec<_>>()).complete);
}

#[test]
fn the_twenty_one_events_of_an_ordinary_child_are_a_complete_window() {
    let retained = echo_window();
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 121, 0, true)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel(&retained, 0), evidence),
    );
    capture.settle();
    let observation = capture.finish();
    assert!(observation.complete, "{observation:?}");
    assert_eq!(observation.reason, None);
    // Page 0 (the newest 16) is read first; the window is still oldest first.
    assert_eq!(sequences(&observation.events), (101..=121).collect::<Vec<_>>());
    assert_eq!(observation.events, retained);
    let (text, exit) = authority_trace::authpath::render(&observation, false).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert_eq!(exit.code(), 0);
    assert!(!text.contains("UNKNOWN:"), "{text}");
    for (line, count) in [("operation=spawn-transfer", 8), ("operation=pipe-read", 3), ("operation=pipe-write", 2), ("operation=close", 8), ("  event=", 21)] {
        assert_eq!(text.matches(line).count(), count, "{line}");
    }
}

#[test]
fn a_window_grown_across_captures_stays_one_ordered_window() {
    let retained = echo_window();
    let mut capture = Capture::new(12);
    for seen in [8, 13, 21] {
        let latest = retained[seen - 1].sequence;
        capture.capture_with(
            12,
            |_| Ok(decoded_summary(12, latest, 0, true)),
            |pid, latest, evidence| events_accumulate(pid, latest, kernel(&retained[..seen], 0), evidence),
        );
    }
    capture.settle();
    let observation = capture.finish();
    assert!(observation.complete, "{observation:?}");
    assert_eq!(observation.events, retained);
}

#[test]
fn a_kernel_that_refuses_pages_fails_the_read_and_keeps_the_evidence() {
    // A kernel that predates paging decodes a paged word as another PID and
    // refuses it with a rights error; that is never the end of an answer.
    let retained = echo_window();
    let read = |page: u64, ordinal: u64| if page == 0 { kernel(&retained, 0)(page, ordinal) } else { Err(-13) };
    assert_eq!(events_with(12, 121, read).unwrap_err(), -13);
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, 121, 0, true)),
        |pid, latest, evidence| events_accumulate(pid, latest, read, evidence),
    );
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority event query failed (-13)"));
    assert_eq!(sequences(&observation.events), (106..=121).collect::<Vec<_>>());
    let (_, exit) = authority_trace::authpath::render(&observation, false).unwrap();
    assert_eq!(exit.code(), 2);
}

#[test]
fn pages_that_are_not_one_ascending_window_fail_the_read() {
    let retained = (1..=40).map(event).collect::<Vec<_>>();
    let page_zero = |ordinal: u64| event_frame(&event(24 + ordinal));
    // A kernel that ignores the page and answers page 0 again.
    assert_eq!(events_with(12, 40, |_, ordinal| if ordinal == 0 { Ok(summary(12, 40, 0, true)) } else { Ok(page_zero(ordinal)) }).unwrap_err(), -22);
    // Page 1 overlaps page 0 by one event, or is newer than it.
    for first in [10, 41] {
        assert_eq!(events_with(12, 40, |page, ordinal| match (page, ordinal) {
            (0, 0) => Ok(summary(12, 40, 0, true)),
            (0, _) => Ok(page_zero(ordinal)),
            (1, 1..=16) => Ok(event_frame(&event(first + ordinal - 1))),
            _ => Err(-9),
        }).unwrap_err(), -22, "{first}");
    }
    // A page out of order inside itself.
    assert_eq!(events_with(12, 40, |page, ordinal| match (page, ordinal) {
        (0, 0) => Ok(summary(12, 40, 0, true)),
        (0, _) => Ok(page_zero(17 - ordinal)),
        _ => Err(-9),
    }).unwrap_err(), -22);
    // A frame on a later page that does not decode: unknown schema, unknown
    // operation, a nonzero reserved word.
    for (at, value) in [(0usize, 2u64), (10, 7), (22, 1)] {
        let mut evidence = Vec::new();
        let result = events_accumulate(12, 40, |page, ordinal| {
            let mut frame = kernel(&retained, 0)(page, ordinal)?;
            if (page, ordinal) == (1, 3) { word(&mut frame, at, value); }
            Ok(frame)
        }, &mut evidence);
        assert_eq!(result.unwrap_err(), -22, "word {at}");
        // What decoded before the bad frame is kept, in order, for UNKNOWN.
        assert_eq!(sequences(&evidence), vec![9, 10].into_iter().chain(25..=40).collect::<Vec<_>>());
    }
    // The sound answer, for contrast.
    assert_eq!(sequences(&events_with(12, 40, kernel(&retained, 0)).unwrap().1), (1..=40).collect::<Vec<_>>());
}

#[test]
fn an_event_added_while_pages_are_read_is_a_transition_then_one_snapshot() {
    let before = (1..=20).map(event).collect::<Vec<_>>();
    let after = (1..=21).map(event).collect::<Vec<_>>();
    // The target records event 21 between page 0 and page 1: page 1 is then
    // shifted by one, and only the trailing summary shows it.
    let torn = |page: u64, ordinal: u64| if page == 0 && ordinal != 0 { kernel(&before, 0)(page, ordinal) } else { kernel(&after, 0)(page, ordinal) };
    assert_eq!(events_with(12, 20, torn).unwrap_err(), authority_trace::ERROR_TRANSITION);
    let attempts = std::cell::Cell::new(0);
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, if attempts.get() == 0 { 20 } else { 21 }, 0, true)),
        |pid, latest, evidence| {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 { events_accumulate(pid, latest, torn, evidence) } else { events_accumulate(pid, latest, kernel(&after, 0), evidence) }
        },
    );
    assert_eq!(attempts.get(), 2);
    assert!(observation.complete, "{observation:?}");
    assert_eq!(sequences(&observation.events), (1..=21).collect::<Vec<_>>());
}

#[test]
fn an_overwrite_while_pages_are_read_is_not_a_complete_window() {
    // The oldest event is overwritten after page 0 was read: the pages still
    // join, and the trailing summary's drop count refuses the window.
    let before = (1..=40).map(event).collect::<Vec<_>>();
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, 40, 0, true)),
        |pid, latest, evidence| events_accumulate(pid, latest, |page, ordinal| {
            if page == 0 && ordinal != 0 { kernel(&before, 0)(page, ordinal) } else { kernel(&before[1..], 1)(page, ordinal) }
        }, evidence),
    );
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"));
    assert_eq!(sequences(&observation.events), (2..=40).collect::<Vec<_>>());
}

#[test]
fn a_reader_never_asks_past_its_page_bound() {
    // A kernel with an endless answer: every page is full and older.
    let mut reads = Vec::new();
    let (_, events) = events_with(12, 1 << 20, |page, ordinal| {
        reads.push((page, ordinal));
        if ordinal == 0 { return Ok(summary(12, 1 << 20, 0, true)); }
        Ok(event_frame(&event((1 << 20) - page * 16 - (16 - ordinal))))
    }).unwrap();
    assert_eq!(events.len(), MAX_WINDOW_EVENTS);
    assert_eq!(reads.len(), MAX_WINDOW_EVENTS + 1);
    assert_eq!(reads.iter().map(|(page, _)| *page).max(), Some(MAX_PAGES as u64 - 1));
    assert_eq!(reads.last(), Some(&(0, 0)));
}

/// The kernel's paged answer with a summary that reports `floor` and `ended`.
fn kernel_at(retained: &[authority_trace::authpath::Event], dropped: u64, floor: u64, ended: bool) -> impl FnMut(u64, u64) -> Result<[u8; FRAME_BYTES], i64> + '_ {
    let mut inner = kernel(retained, dropped);
    move |page, ordinal| {
        if ordinal == 0 {
            let latest = retained.last().map_or(0, |event| event.sequence);
            return Ok(summary_at(12, latest, dropped, dropped == 0, floor, ended));
        }
        inner(page, ordinal)
    }
}

/// authpath-child-settlement: a child capture settles only on a read whose
/// summary carries the kernel's end, never on the reader's own judgment.
#[test]
fn a_child_capture_settles_only_on_the_kernels_end() {
    let retained = echo_window();
    let mut capture = Capture::new(12);
    for seen in [8, 13, 21] {
        let held = &retained[..seen];
        capture.capture_with(
            12,
            |_| Ok(decoded_at(12, held[seen - 1].sequence, 0, 101, false)),
            |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(held, 0, 101, false), evidence),
        );
        assert!(capture.awaiting_end(), "{seen}");
    }
    // The whole answer, read while the child still runs: not settled.
    let mut unended = Capture::new(12);
    unended.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 101, false)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, 0, 101, false), evidence),
    );
    let observation = unended.finish();
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority observation not settled"));
    assert_eq!(observation.events, retained);
    // Nothing new, and the kernel now says the child has ended: settled
    // without another event read.
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 101, true)),
        |_, _, _| panic!("an unchanged answer is not read again"),
    );
    assert!(!capture.awaiting_end());
    let observation = capture.finish();
    assert!(observation.complete, "{observation:?}");
    assert_eq!(observation.reason, None);
    assert_eq!(observation.events, retained);
    let (text, exit) = authority_trace::authpath::render(&observation, false).unwrap();
    assert_eq!(exit.code(), 0);
    assert!(!String::from_utf8(text).unwrap().contains("UNKNOWN:"));
}

/// The end can arrive between the leading and the trailing summary of one
/// read; the trailing summary is the one the window is judged against.
#[test]
fn the_end_is_taken_from_the_trailing_summary_of_a_stable_read() {
    let retained = echo_window();
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 101, false)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, 0, 101, true), evidence),
    );
    assert!(!capture.awaiting_end());
    assert!(capture.finish().complete);
    // The leading summary alone says ended, the trailing one does not (a
    // stand-in that contradicts itself): the trailing one is used.
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 101, true)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, 0, 101, false), evidence),
    );
    assert!(capture.awaiting_end());
    assert!(!capture.finish().complete);
}

/// An ended answer that is not whole stays incomplete; settlement never
/// makes an incomplete window complete.
#[test]
fn an_ended_answer_that_lost_its_start_stays_incomplete() {
    let retained = echo_window();
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 101, 101, true)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained[1..], 101, 101, true), evidence),
    );
    assert!(!capture.awaiting_end());
    let observation = capture.finish();
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"));
}

/// The wait for the end stops at any failed capture and at the query cap,
/// so a reaper never holds a child on a reader that cannot answer.
#[test]
fn a_failed_capture_or_the_query_cap_stops_waiting_for_the_end() {
    let retained = echo_window();
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 101, false)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, 0, 101, false), evidence),
    );
    assert!(capture.awaiting_end());
    capture.capture_with(12, |_| Err(-13), |_, _, _| panic!("no events after a refused summary"));
    assert!(!capture.awaiting_end());
    let observation = capture.finish();
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("observation refused (-13)"));
    assert_eq!(observation.events, retained);
    // A read that fails after a refusal is read again, not shortcut.
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 101, false)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, 0, 101, false), evidence),
    );
    capture.capture_with(12, |_| Err(-13), |_, _, _| panic!("no events after a refused summary"));
    let mut reread = false;
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 101, true)),
        |pid, latest, evidence| { reread = true; events_accumulate(pid, latest, kernel_at(&retained, 0, 101, true), evidence) },
    );
    assert!(reread);
    assert!(capture.finish().complete);
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 101, false)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, 0, 101, false), evidence),
    );
    capture.queries = authority_trace::MAX_QUERIES;
    capture.capture_with(12, |_| panic!("query above cap"), |_, _, _| panic!("event above cap"));
    assert!(!capture.awaiting_end());
    assert!(!capture.finish().complete);
}

/// A kernel without the end and floor words (both zero, the first schema 1
/// summary) is never waited on, never settles a child and never completes
/// a window without a baseline.
#[test]
fn a_kernel_without_the_end_and_floor_words_fails_closed() {
    let retained = echo_window();
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 0, false)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, 0, 0, false), evidence),
    );
    assert!(!capture.awaiting_end());
    let observation = capture.finish();
    assert!(!observation.complete);
    assert_eq!(observation.events, retained);
    // Even a stand-in that sets ended without a floor does not settle it.
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 0, true)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, 0, 0, true), evidence),
    );
    assert!(!capture.awaiting_end());
    assert!(!capture.finish().complete);
}

/// authpath-answer-start (review finding 2): an overwrite whose boundary
/// falls inside the child's run of 8 transfers. The window then begins at a
/// later transfer and looked anchored; the drop count reaching the answer
/// floor now refuses it. Stand-in kernel: the floor is where the child was
/// claimed, the ring dropped everything up to `dropped`.
#[test]
fn an_overwrite_inside_the_transfer_run_is_never_a_complete_window() {
    let floor = 50;
    for (total, lost) in [(260u64, 5u64), (21, 1), (21, 3), (21, 7), (21, 8), (260, 1), (260, 7)] {
        let history = child_history(floor, total);
        let retained = &history[lost as usize..];
        let dropped = floor - 1 + lost;
        let latest = retained.last().unwrap().sequence;
        let observation = authority_trace::inspect_with(
            12,
            |_| Ok(decoded_at(12, latest, dropped, floor, true)),
            |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(retained, dropped, floor, true), evidence),
        );
        assert!(!observation.complete, "inspect {total}/{lost}");
        assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"));
        let mut capture = Capture::new(12);
        capture.capture_with(
            12,
            |_| Ok(decoded_at(12, latest, dropped, floor, true)),
            |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(retained, dropped, floor, true), evidence),
        );
        let observation = capture.finish();
        assert!(!observation.complete, "capture {total}/{lost}");
        assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"));
        let (_, exit) = authority_trace::authpath::render(&observation, false).unwrap();
        assert_eq!(exit.code(), 2);
    }
    // The reviewer's probe: 260 events, 5 evicted, a 255-event window that
    // begins at transfer 6.
    let history = child_history(floor, 260);
    let window = events_with(12, floor + 259, kernel_at(&history[5..], floor + 4, floor, true)).unwrap().1;
    assert_eq!(window.len(), 255);
    assert_eq!((window[0].sequence, window[0].operation), (floor + 5, OP_SPAWN));
    // Overwrite that stops below the floor: the same answer is whole.
    for dropped in [0, 1, floor - 1] {
        let retained = child_history(floor, 21);
        let mut capture = Capture::new(12);
        capture.capture_with(
            12,
            |_| Ok(decoded_at(12, floor + 20, dropped, floor, true)),
            |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, dropped, floor, true), evidence),
        );
        assert!(capture.finish().complete, "dropped {dropped}");
    }
}

/// A window holding an event below the floor contradicts the kernel.
#[test]
fn an_event_below_the_answer_floor_is_a_contradiction() {
    let end = decoded_at(12, 60, 0, 51, true);
    assert!(authority_trace::answer_complete(&end, &child_history(51, 10)));
    assert!(!authority_trace::answer_complete(&end, &child_history(50, 11)));
    assert!(authority_trace::answer_complete(&decoded_at(12, 0, 0, 51, true), &[]));
    assert!(!authority_trace::answer_complete(&decoded_at(12, 0, 51, 51, true), &[]));
    assert!(!authority_trace::answer_complete(&decoded_at(12, 0, 0, 0, true), &[]));
}

/// authpath-loss-observation: the loss fixture reports its verdict, whether
/// or not an overwrite was observed, and keeps a summary failure's reason.
#[test]
fn the_loss_fixture_reports_whether_an_overwrite_was_observed() {
    let empty = || Observation { events: Vec::new(), complete: false, reason: None };
    for (observed, text) in [(true, "fixture events overwritten"), (false, "fixture overwrite not observed")] {
        let observation = authpath::check_with(true, observed, empty);
        assert!(!observation.complete);
        assert_eq!(observation.reason.as_deref(), Some(text));
        let (rendered, exit) = absd_utils::authpath::render(&observation, false).unwrap();
        assert_eq!(exit.code(), 2);
        assert!(String::from_utf8(rendered).unwrap().contains(&format!("UNKNOWN: {text}")));
    }
}

/// An overwrite that removes the start of an answer already read, with no
/// new event of the target, is caught by the next summary's drop count.
#[test]
fn an_overwrite_after_the_answer_was_read_is_caught_without_a_new_event() {
    let retained = echo_window();
    let mut capture = Capture::new(12);
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 0, 101, false)),
        |pid, latest, evidence| events_accumulate(pid, latest, kernel_at(&retained, 0, 101, false), evidence),
    );
    capture.capture_with(
        12,
        |_| Ok(decoded_at(12, 121, 101, 101, true)),
        |_, _, _| panic!("an unchanged answer is not read again"),
    );
    let observation = capture.finish();
    assert!(!observation.complete);
    assert_eq!(observation.reason.as_deref(), Some("authority event window incomplete"));
}

/// From a baseline, a window longer than one page whose first event is well
/// after the baseline (other targets' events in between) is complete.
#[test]
fn a_baseline_window_longer_than_a_page_with_gaps_is_complete() {
    let end = decoded_summary(12, 170, 0, true);
    let events = (150..=170).map(event).collect::<Vec<_>>();
    assert!(authority_trace::window_complete(100, 0, &end, &events));
}
