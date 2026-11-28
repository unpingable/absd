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

fn summary(pid: u64, latest: u64, dropped: u64, complete: bool) -> [u8; FRAME_BYTES] {
    let mut frame = [0; FRAME_BYTES];
    word(&mut frame, 0, SCHEMA_AUTHORITY);
    word(&mut frame, 1, FRAME_SUMMARY);
    word(&mut frame, 2, pid);
    word(&mut frame, 3, latest);
    word(&mut frame, 4, dropped);
    word(&mut frame, 5, complete as u64);
    frame
}

fn decoded_summary(pid: u64, latest: u64, dropped: u64, complete: bool) -> authority_trace::authpath::Summary {
    authority_trace::authpath::Summary { target_pid: pid, latest_sequence: latest, dropped, complete }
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
    assert_eq!(summary_with(12, |_| Err(-2)), Err(-2));
    let observation = authority_trace::inspect_with(1, |_| Err((-13).into()), |_, _, _| panic!("hidden target read"));
    assert!(!observation.complete);
    assert!(observation.reason.as_deref().unwrap().contains("refused"));
    assert!(observation.events.is_empty());
}

#[test]
fn summary_rejects_a_different_target_pid() {
    assert_eq!(summary_with(12, |_| Ok(summary(13, 8, 0, true))), Err(-22));
}

#[test]
fn event_fetch_rejects_a_different_target_pid() {
    let result = events_with(12, 8, |query| {
        if query == 0 { Ok(summary(13, 8, 0, true)) } else { Ok(event_frame(&event(query))) }
    });
    assert_eq!(result.unwrap_err(), -22);
}

#[test]
fn query_encoding_is_checked_and_pid_direct() {
    assert_eq!(
        authority_trace::query_address(4096, 16),
        Ok(authority_trace::QUERY_BASE + 4096 * authority_trace::QUERY_STRIDE + 16)
    );
    for (pid, ordinal) in [(1 << 59, 0), (u64::MAX, 0), (u64::MAX, 16)] {
        assert_eq!(authority_trace::query_address(pid, ordinal), Err(-22));
    }
}

#[test]
fn event_fetch_revalidates_the_summary_sequence() {
    let mut calls = 0;
    let result = events_with(12, 8, |query| {
        calls += 1;
        if query == 0 {
            Ok(summary(12, 9, 0, true))
        } else {
            Ok(event_frame(&event(query)))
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
    let decoded = summary_with(12, |_| Ok(summary(12, 20, 4, false)));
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
    let observation = authority_trace::inspect_with(
        12,
        |_| Ok(decoded_summary(12, 12, 4, false)),
        |_, _, _| Ok((decoded_summary(12, 12, 4, false), vec![spawn, event(12)])),
    );
    assert!(observation.complete);
}

#[test]
fn inspect_refuses_to_claim_more_than_sixteen_events() {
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
fn child_capture_uses_spawn_delegation_as_its_anchor() {
    let mut capture = Capture::new(12);
    let mut delegation = event(11);
    delegation.kind = KIND_DELEGATION;
    delegation.operation = OP_SPAWN;
    let observation = capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 12, 4, false)),
        |_, _, _| Ok((decoded_summary(12, 12, 4, false), vec![delegation, event(12)])),
    );
    assert!(!observation.complete);
    capture.settle();
    assert!(capture.finish().complete);
}

#[test]
fn later_delegation_is_not_a_spawn_anchor() {
    let mut capture = Capture::new(12);
    let mut delegation = event(11);
    delegation.kind = KIND_DELEGATION;
    let observation = capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 12, 4, false)),
        |_, _, _| Ok((decoded_summary(12, 12, 4, false), vec![delegation, event(12)])),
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

#[test]
fn loss_capture_waits_for_an_actual_overwrite() {
    let mut capture = Capture::new(12);
    let continuing = authority_trace::capture_after_operation(
        true,
        12,
        0,
        &mut capture,
        |_| Ok(decoded_summary(12, 2, 0, true)),
        |_, _, _| panic!("loss mode must not fetch event frames"),
    );
    assert!(!continuing.unwrap());
    let stopped = authority_trace::capture_after_operation(
        true,
        12,
        0,
        &mut capture,
        |_| Ok(decoded_summary(12, 20, 4, false)),
        |_, _, _| panic!("loss mode must not fetch event frames"),
    );
    assert!(stopped.unwrap());
}

#[test]
fn loss_capture_ignores_loss_that_predates_the_fixture() {
    let mut capture = Capture::new(12);
    let continuing = authority_trace::capture_after_operation(
        true,
        12,
        4,
        &mut capture,
        |_| Ok(decoded_summary(12, 20, 4, false)),
        |_, _, _| panic!("loss mode must not fetch event frames"),
    );
    assert!(!continuing.unwrap());
    let stopped = authority_trace::capture_after_operation(
        true,
        12,
        4,
        &mut capture,
        |_| Ok(decoded_summary(12, 22, 5, false)),
        |_, _, _| panic!("loss mode must not fetch event frames"),
    );
    assert!(stopped.unwrap());
}

#[test]
fn loss_model_stops_at_the_wrap_without_frame_queries() {
    let mut capture = Capture::new(12);
    let started = std::time::Instant::now();
    let mut operations = 0;
    for _ in 0..authority_trace::CAPACITY + 1 {
        operations += 1;
        let latest = operations * 2;
        let overwritten = latest > authority_trace::CAPACITY;
        if authority_trace::capture_after_operation(
            true,
            12,
            0,
            &mut capture,
            |_| Ok(decoded_summary(12, latest, u64::from(overwritten), !overwritten)),
            |_, _, _| panic!("loss mode must not fetch event frames"),
        ).unwrap() {
            break;
        }
    }
    assert_eq!(operations, authority_trace::CAPACITY / 2 + 1);
    println!("AUTHPATH LOSS HOST MODEL operations={} elapsed={:?}", operations, started.elapsed());
}

#[test]
fn ordinary_capture_still_collects_event_frames() {
    let mut capture = Capture::new(12);
    let stopped = authority_trace::capture_after_operation(
        false,
        12,
        0,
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
    let newest = (105..=120).map(event).collect::<Vec<_>>();
    let observation = capture.capture_with(
        12,
        |_| Ok(decoded_summary(12, 120, 0, true)),
        |_, _, _| Ok((decoded_summary(12, 120, 0, true), newest.clone())),
    );
    assert_eq!(observation.events.len(), MAX_EVENTS);
    assert!(!observation.complete, "{observation:?}");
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
        |pid, latest, evidence| events_accumulate(pid, latest, |ordinal| {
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
    let result = events_with(12, 8, |ordinal| match ordinal {
        0 => Ok(summary(12, 8, 0, true)),
        1 => Err((-13).into()),
        _ => panic!("acquisition must stop at the read error"),
    });
    assert_eq!(result.unwrap_err(), -13);
}

#[test]
fn event_fetch_refuses_premature_exhaustion() {
    let result = events_with(12, 8, |ordinal| match ordinal {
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
    assert_eq!(summary_with(12, |_| Ok(summary_bytes)), Ok(decoded_summary(12, 1, 0, true)));
    let decoded = events_with(12, 1, |ordinal| match ordinal {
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
    let read = |ordinal| match ordinal {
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
        events_accumulate(pid, latest, |ordinal| match (attempts, ordinal) {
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
        events_accumulate(pid, latest, |ordinal| match (attempts, ordinal) {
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
        events_accumulate(pid, latest, |ordinal| match (attempts, ordinal) {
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
        events_accumulate(pid, latest, |ordinal| match (attempts, ordinal) {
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
        events_accumulate(pid, latest, |ordinal| match ordinal {
            0 => Err(-13),
            1 => Ok(event_frame(&event(1))),
            _ => Err(-9),
        }, evidence)
    });
    assert!(second_called);
    assert_eq!(observation.events, vec![event(1), event(2)]);
}
