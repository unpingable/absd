use super::*;
use crate::handle::{HandleTable, Object, RIGHT_READ, RIGHT_WAIT};
use std::boxed::Box;

fn ring() -> Box<Ring> {
    let ring = Box::<Ring>::new_uninit();
    let pointer = Box::into_raw(ring).cast::<Ring>();
    unsafe {
        core::ptr::write_bytes(pointer, 0, 1);
        core::ptr::write(&mut (*pointer).next, 1);
        Box::from_raw(pointer)
    }
}

/// Ring tests give PID `p` incarnation `p + 100` (zero stays zero).
fn of(pid: u64) -> u64 {
    if pid == 0 { 0 } else { pid + 100 }
}

fn incarnations_of(event: &Event) -> Incarnations {
    Incarnations {
        subject: of(event.subject_pid),
        related: of(event.related_pid),
    }
}

fn record(ring: &mut Ring, event: Event) {
    ring.record(event, incarnations_of(&event));
}

fn push(ring: &mut Ring, event: Event) {
    ring.push(event, incarnations_of(&event));
}

fn query(ring: &Ring, pid: u64, ordinal: u64) -> Option<[u8; FRAME_BYTES]> {
    ring.query(pid, of(pid), 0, ordinal)
}

fn event(sequence: u64, subject: u64, related: u64) -> Event {
    Event {
        sequence,
        dropped: 0,
        boot: [9; 16],
        ticks: sequence * 10,
        subject_pid: subject,
        parent_pid: 1,
        related_pid: related,
        provider: PROVIDER_KERNEL,
        kind: if related == 0 {
            KIND_CHECK
        } else {
            KIND_DELEGATION
        },
        operation: OP_PIPE_WRITE,
        object_kind: OBJECT_PIPE,
        object_generation: Some(2),
        source_handle: sequence + 100,
        effective_handle: sequence + 200,
        required_rights: RIGHT_WRITE as u16,
        source_rights: (RIGHT_READ | RIGHT_WRITE) as u16,
        requested_rights: RIGHT_WRITE as u16,
        effective_rights: RIGHT_WRITE as u16,
        decision: DECISION_ALLOWED,
        reason: REASON_NONE,
        outcome: OUTCOME_DONE,
        edge_sequence: None,
    }
}

fn pid(frame: &[u8; 256]) -> u64 {
    Event::decode(frame).unwrap().subject_pid
}

#[test]
fn ring_returns_only_the_last_sixteen_matching_events_in_order() {
    let mut ring = ring();
    for sequence in 1..=20 {
        push(&mut ring, event(sequence, 12, 0));
    }
    for ordinal in 1..=16 {
        let decoded = Event::decode(&query(&ring, 12, ordinal).unwrap()).unwrap();
        assert_eq!(decoded.sequence, ordinal + 4);
        assert_eq!(decoded.subject_pid, 12);
    }
    assert!(query(&ring, 12, 17).is_none());
    assert!(query(&ring, 99, 0).is_some());
    assert!(query(&ring, 99, 1).is_none());
    // The four older events are page 1; nothing is beyond them.
    for ordinal in 1..=4 {
        let decoded = Event::decode(&ring.query(12, of(12), 1, ordinal).unwrap()).unwrap();
        assert_eq!(decoded.sequence, ordinal);
    }
    assert!(ring.query(12, of(12), 1, 5).is_none());
    assert!(ring.query(12, of(12), 2, 1).is_none());
}

/// One page of a target's answer as sequences, oldest first.
fn page_of(ring: &Ring, pid: u64, page: u64) -> std::vec::Vec<u64> {
    let frames: std::vec::Vec<_> = (1..=MAX_EVENTS as u64)
        .map(|ordinal| ring.query(pid, of(pid), page, ordinal))
        .collect();
    let held = frames.iter().take_while(|frame| frame.is_some()).count();
    assert!(
        frames[held..].iter().all(Option::is_none),
        "page {page} has a gap"
    );
    frames[..held]
        .iter()
        .map(|frame| Event::decode(frame.as_ref().unwrap()).unwrap().sequence)
        .collect()
}

/// The whole answer as a reader assembles it: pages from 0 until one is
/// short, older pages in front.
fn paged(ring: &Ring, pid: u64) -> std::vec::Vec<u64> {
    let mut answer = std::vec::Vec::new();
    for page in 0..MAX_PAGES as u64 {
        let held = page_of(ring, pid, page);
        let short = held.len() < MAX_EVENTS;
        answer.splice(0..0, held);
        if short {
            break;
        }
    }
    answer
}

#[test]
fn a_paged_answer_is_complete_at_every_boundary_count() {
    for count in [0u64, 1, 15, 16, 17, 21, 31, 32, 33, 48, 63] {
        let mut ring = ring();
        // Another target's events are interleaved and never counted.
        for sequence in 1..=count {
            push(&mut ring, event(0, 12, 0));
            if sequence % 3 == 0 && ring.next <= CAPACITY as u64 - count {
                push(&mut ring, event(0, 40, 0));
            }
        }
        let expected: std::vec::Vec<u64> = ring
            .events
            .iter()
            .flatten()
            .filter(|entry| entry.event.subject_pid == 12)
            .map(|entry| entry.event.sequence)
            .collect();
        assert_eq!(expected.len() as u64, count);
        assert_eq!(paged(&ring, 12), expected, "count {count}");
        let full = count / MAX_EVENTS as u64;
        let rest = (count % MAX_EVENTS as u64) as usize;
        for page in 0..full {
            assert_eq!(page_of(&ring, 12, page).len(), MAX_EVENTS, "count {count}");
        }
        assert_eq!(page_of(&ring, 12, full).len(), rest, "count {count}");
        assert!(page_of(&ring, 12, full + 1).is_empty(), "count {count}");
        let summary = Summary::decode(&query(&ring, 12, 0).unwrap()).unwrap();
        assert_eq!(
            summary.latest_sequence,
            expected.last().copied().unwrap_or(0)
        );
        assert!(summary.complete);
    }
}

/// The largest answer this build can hold: one target owns every entry.
#[test]
fn a_target_that_fills_the_ring_is_answered_to_the_last_page() {
    let mut ring = ring();
    for _ in 0..CAPACITY {
        push(&mut ring, event(0, 12, 0));
    }
    let capacity = CAPACITY as u64;
    let events = MAX_EVENTS as u64;
    let last = (capacity - 1) / events;
    let tail = capacity - last * events;
    let ascending =
        |newest: u64, held: u64| -> std::vec::Vec<u64> { (newest + 1 - held..=newest).collect() };
    assert_eq!(page_of(&ring, 12, 0), ascending(capacity, events));
    assert_eq!(
        page_of(&ring, 12, last / 2),
        ascending(
            capacity - (last / 2) * events,
            events.min(capacity - (last / 2) * events)
        )
    );
    assert_eq!(page_of(&ring, 12, last), ascending(tail, tail));
    assert_eq!(page_of(&ring, 12, last)[0], 1);
    assert!(page_of(&ring, 12, last + 1).is_empty());
    assert!(page_of(&ring, 12, MAX_PAGES as u64 - 1).len() <= MAX_EVENTS);
    assert!(ring.query(12, of(12), MAX_PAGES as u64, 1).is_none());
    if CAPACITY <= 4096 {
        assert_eq!(paged(&ring, 12), ascending(capacity, capacity));
    }
}

/// Pages count back from the newest event. A new event moves every page
/// and the summary's latest; an overwrite removes only the oldest event of
/// the oldest page. So an unchanged latest means the pages read belong to
/// one answer.
#[test]
fn only_a_new_event_moves_a_page_and_an_overwrite_shortens_the_oldest() {
    let mut ring = ring();
    for _ in 0..CAPACITY {
        push(&mut ring, event(0, 12, 0));
    }
    let latest = |ring: &Ring| {
        Summary::decode(&query(ring, 12, 0).unwrap())
            .unwrap()
            .latest_sequence
    };
    let before = (page_of(&ring, 12, 0), page_of(&ring, 12, 1), latest(&ring));
    // Another target's event overwrites sequence 1.
    push(&mut ring, event(0, 40, 0));
    assert_eq!(
        (page_of(&ring, 12, 0), page_of(&ring, 12, 1), latest(&ring)),
        before
    );
    let last = (CAPACITY as u64 - 1) / MAX_EVENTS as u64;
    let oldest = if CAPACITY % MAX_EVENTS == 1 {
        page_of(&ring, 12, last - 1)
    } else {
        page_of(&ring, 12, last)
    };
    assert_eq!(oldest[0], 2);
    let summary = Summary::decode(&query(&ring, 12, 0).unwrap()).unwrap();
    assert_eq!((summary.dropped, summary.complete), (1, false));
    // The target's own next event shifts every page by one and is visible.
    push(&mut ring, event(0, 12, 0));
    assert_eq!(latest(&ring), before.2 + 2);
    assert_eq!(page_of(&ring, 12, 0)[MAX_EVENTS - 1], before.2 + 2);
    assert_eq!(page_of(&ring, 12, 0)[..MAX_EVENTS - 1], before.0[1..]);
    assert_eq!(page_of(&ring, 12, 1)[MAX_EVENTS - 1..], before.0[..1]);
}

#[test]
fn a_summary_exists_on_page_zero_only() {
    let mut ring = ring();
    for _ in 0..40 {
        push(&mut ring, event(0, 12, 0));
    }
    assert!(ring.query(12, of(12), 0, 0).is_some());
    for page in [1, 2, 3, MAX_PAGES as u64 - 1, MAX_PAGES as u64, u64::MAX] {
        assert!(ring.query(12, of(12), page, 0).is_none(), "page {page}");
    }
    for (page, ordinal) in [
        (0, 17),
        (1, 17),
        (2, 9),
        (3, 1),
        (MAX_PAGES as u64, 1),
        (u64::MAX, 1),
    ] {
        assert!(
            ring.query(12, of(12), page, ordinal).is_none(),
            "{page}/{ordinal}"
        );
    }
    assert!(ring.query(12, of(12), 2, 8).is_some());
}

#[test]
fn summary_reports_loss_and_related_process_delegation() {
    let mut ring = ring();
    for sequence in 1..=(CAPACITY as u64 + 45) {
        push(&mut ring, event(sequence, 12, 0));
    }
    push(&mut ring, event(CAPACITY as u64 + 46, 12, 13));
    let summary = Summary::decode(&query(&ring, 13, 0).unwrap()).unwrap();
    assert_eq!(summary.target_pid, 13);
    assert_eq!(summary.latest_sequence, CAPACITY as u64 + 46);
    assert_eq!(summary.dropped, 46);
    assert!(!summary.complete);
    assert_eq!(pid(&query(&ring, 13, 1).unwrap()), 12);
    assert!(query(&ring, 14, 0).is_some());
}

#[test]
fn query_shape_is_bounded_and_unambiguous() {
    let pid = 4096;
    assert_eq!(decompose_query(QUERY_BASE + QUERY_STRIDE), Some((1, 0, 0)));
    assert_eq!(
        decompose_query(QUERY_BASE + pid * QUERY_STRIDE + MAX_EVENTS as u64),
        Some((pid, 0, 16))
    );
    for query in [QUERY_BASE - 1, QUERY_BASE, QUERY_BASE + QUERY_STRIDE + 17] {
        assert_eq!(decompose_query(query), None);
    }
}

/// Literal query words: the page is the top 16 bits, the landed
/// `768 + 32 * pid + ordinal` the low 48.
#[test]
fn query_word_vectors_carry_the_page_above_the_landed_word() {
    assert_eq!((QUERY_BASE, QUERY_STRIDE, QUERY_PAGE_SHIFT), (768, 32, 48));
    assert_eq!((MAX_EVENTS, MAX_PAGES), (16, 4096));
    for (word, decoded) in [
        (0x0000_0000_0000_0320, Some((1, 0, 0))),
        (0x0000_0000_0000_0330, Some((1, 0, 16))),
        (0x0000_0000_0000_03e1, Some((7, 0, 1))),
        (0x0001_0000_0000_03e1, Some((7, 1, 1))),
        (0x0001_0000_0000_03f0, Some((7, 1, 16))),
        (0x0002_0000_0002_0310, Some((4096, 2, 16))),
        (0x0fff_0000_0000_0321, Some((1, 4095, 1))),
        // The largest PID the low field holds, at the last page.
        (0x0fff_ffff_ffff_fff0, Some(((1 << 43) - 25, 4095, 16))),
        (0x0000_ffff_ffff_ffe0, Some(((1 << 43) - 25, 0, 0))),
        // A summary on a page other than 0.
        (0x0001_0000_0000_0320, None),
        (0x0fff_0000_0000_03e0, None),
        // Page 4096 and above.
        (0x1000_0000_0000_0321, None),
        (0xffff_0000_0000_0321, None),
        // Ordinals 17 to 31, PID zero and a low field under the base, paged.
        (0x0001_0000_0000_0331, None),
        (0x0001_0000_0000_033f, None),
        (0x0001_0000_0000_0301, None),
        (0x0001_0000_0000_02ff, None),
        (0x0001_0000_0000_0000, None),
    ] {
        assert_eq!(decompose_query(word), decoded, "{word:#018x}");
    }
    // Every valid triple has exactly one word.
    for (pid, page, ordinal) in [(1, 0, 0), (9, 0, 16), (9, 1, 1), (4096, 4095, 16)] {
        let word = page << QUERY_PAGE_SHIFT | (QUERY_BASE + QUERY_STRIDE * pid + ordinal);
        assert_eq!(decompose_query(word), Some((pid, page, ordinal)));
    }
}

/// A paged query is authorized exactly as page 0 is, before any lookup.
#[test]
fn a_paged_query_is_authorized_before_the_ring_is_read() {
    let mut table = crate::process::ProcessTable::new();
    let current = table.claim(0, 0).unwrap();
    let target = table.claim(0, 0).unwrap();
    let pid = table.entries[current].pid;
    let target_pid = table.entries[target].pid;
    for page in [0, 1, MAX_PAGES as u64 - 1] {
        assert_eq!(
            query_authorized(&table, current, target_pid, page, 1),
            Err(HandleError::Rights),
            "page {page}"
        );
        assert_eq!(
            query_authorized(&table, current, pid + 100, page, 1),
            Err(HandleError::Rights),
            "page {page}"
        );
    }
    // The caller's own pages past its answer are exhausted, not refused.
    assert_eq!(
        query_authorized(&table, current, pid, MAX_PAGES as u64 - 1, 1),
        Err(HandleError::Invalid)
    );
    assert_eq!(
        query_authorized(&table, current, pid, 1, 0),
        Err(HandleError::Invalid)
    );
}

#[test]
fn authority_query_resolves_the_exact_live_pid() {
    let mut table = crate::process::ProcessTable::new();
    let current = table.claim(0, 0).unwrap();
    let pid = table.entries[current].pid;
    table.entries[current].state = crate::process::ProcessState::Running;
    let frame = query_authorized(&table, current, pid, 0, 0).unwrap();
    assert_eq!(Summary::decode(&frame).unwrap().target_pid, pid);
    assert_eq!(
        query_authorized(&table, current, pid + 1, 0, 0),
        Err(HandleError::Rights)
    );
}

#[test]
fn authority_query_requires_wait_for_a_second_live_process() {
    let mut table = crate::process::ProcessTable::new();
    let current = table.claim(0, 0).unwrap();
    let target = table.claim(0, 0).unwrap();
    let target_pid = table.entries[target].pid;
    table.entries[current].state = crate::process::ProcessState::Running;
    table.entries[target].state = crate::process::ProcessState::Running;
    assert_eq!(
        query_authorized(&table, current, target_pid, 0, 0),
        Err(HandleError::Rights)
    );
    table.entries[current]
        .handles
        .insert(Object::Process(target_pid), RIGHT_WAIT)
        .unwrap();
    let frame = query_authorized(&table, current, target_pid, 0, 0).unwrap();
    assert_eq!(Summary::decode(&frame).unwrap().target_pid, target_pid);
}

#[test]
fn process_observation_requires_the_exact_wait_handle() {
    let mut handles = HandleTable::new(4);
    let child = handles.insert(Object::Process(12), RIGHT_WAIT).unwrap();
    assert!(may_observe_process(&handles, 12, RIGHT_WAIT));
    assert!(!may_observe_process(&handles, 12, RIGHT_READ));
    assert!(!may_observe_process(&handles, 13, RIGHT_WAIT));
    assert_eq!(authorize(4, &handles, 4), Ok(()));
    assert_eq!(authorize(4, &handles, 12), Ok(()));
    assert_eq!(authorize(4, &handles, 99), Err(HandleError::Rights));
    handles.close(child).unwrap();
    assert!(!may_observe_process(&handles, 12, RIGHT_WAIT));
    assert_eq!(authorize(4, &handles, 12), Err(HandleError::Rights));
}

#[test]
fn a_reused_slot_does_not_inherit_the_old_process_observation_right() {
    let mut handles = HandleTable::new(4);
    handles
        .insert(Object::Process(12), RIGHT_WAIT | RIGHT_KILL)
        .unwrap();
    assert!(may_observe_process(&handles, 12, RIGHT_WAIT));
    assert!(!may_observe_process(&handles, 12, RIGHT_READ));
    assert!(!may_observe_process(&handles, 22, RIGHT_WAIT));
}

#[test]
fn spawn_transfers_preserve_the_exact_source_handle() {
    let mut handles = HandleTable::new(12);
    let source = handles.insert(Object::Diagnostics, RIGHT_READ).unwrap();
    let legacy = handles
        .legacy_spawn_transfer(source, false)
        .unwrap()
        .unwrap();
    assert_eq!(legacy.source_handle, source);
    let mut bytes = [0u8; 24];
    bytes[..8].copy_from_slice(&source.to_le_bytes());
    bytes[8..16].copy_from_slice(&(RIGHT_READ as u64).to_le_bytes());
    let mut copied = [crate::handle::Transfer::EMPTY];
    handles.spawn_copy_transfers(&bytes, &mut copied).unwrap();
    assert_eq!(copied[0].source_handle, source);
}

#[test]
fn lineage_constructors_distinguish_delegation_attenuation_and_revocation() {
    let mut ring = ring();
    record(
        &mut ring,
        make_delegation(
            12,
            1,
            13,
            0x111,
            0x222,
            OBJECT_PIPE,
            Some(3),
            RIGHT_READ | RIGHT_WRITE,
            RIGHT_READ,
        ),
    );
    record(
        &mut ring,
        make_attenuation(13, 12, 0x222, 0x333, OBJECT_PIPE, Some(3), RIGHT_READ, 0),
    );
    record(
        &mut ring,
        make_revocation(13, 12, 0x333, OBJECT_PIPE, Some(3)),
    );
    let delegation = Event::decode(&query(&ring, 13, 1).unwrap()).unwrap();
    assert_eq!(delegation.kind, KIND_DELEGATION);
    assert_eq!((delegation.subject_pid, delegation.related_pid), (12, 13));
    assert_eq!(
        (delegation.source_handle, delegation.effective_handle),
        (0x111, 0x222)
    );
    let attenuation = Event::decode(&query(&ring, 13, 2).unwrap()).unwrap();
    assert_eq!(attenuation.kind, KIND_ATTENUATION);
    assert_eq!(attenuation.subject_pid, attenuation.related_pid);
    let revocation = Event::decode(&query(&ring, 13, 3).unwrap()).unwrap();
    assert_eq!(revocation.kind, KIND_REVOCATION);
    assert_eq!(revocation.outcome, OUTCOME_NOT_APPLICABLE);
}

#[test]
fn denied_pipe_write_has_no_effect_and_allowed_outcomes_stay_separate() {
    let mut pipes = crate::object::PipeTable::new();
    let id = pipes.create(RIGHT_READ | RIGHT_WRITE).unwrap();
    let mut handles = HandleTable::new(12);
    let read_only = handles.insert(Object::Pipe(id), RIGHT_READ).unwrap();
    assert_eq!(
        handles.pipe(read_only, RIGHT_WRITE),
        Err(HandleError::Rights)
    );
    assert_eq!(pipes.status(id).unwrap().available, 0);
    let denied = make_authority_check(
        12,
        1,
        OP_PIPE_WRITE,
        OBJECT_PIPE,
        Some(0),
        read_only,
        RIGHT_WRITE,
        RIGHT_READ,
        DECISION_DENIED,
        REASON_RIGHTS,
        OUTCOME_ERROR,
    );
    assert_eq!(denied.decision, DECISION_DENIED);
    assert_eq!(denied.outcome, OUTCOME_ERROR);
    let allowed = make_authority_check(
        12,
        1,
        OP_PIPE_READ,
        OBJECT_PIPE,
        Some(0),
        read_only,
        RIGHT_READ,
        RIGHT_READ,
        DECISION_ALLOWED,
        REASON_NONE,
        OUTCOME_BLOCKED,
    );
    assert_eq!(allowed.decision, DECISION_ALLOWED);
    assert_eq!(allowed.outcome, OUTCOME_BLOCKED);
}

#[test]
fn staged_attachment_delegation_uses_the_actual_issued_handle_layout() {
    let ordinary = crate::handle::Transfer {
        object: crate::handle::Object::Diagnostics,
        rights: crate::handle::RIGHT_READ,
        as_console: false,
        source_handle: 0x111,
    };
    let console = crate::handle::Transfer {
        object: crate::handle::Object::Console,
        rights: crate::handle::RIGHT_WRITE,
        as_console: true,
        source_handle: 0x222,
    };
    let issued = [0x901, 0x902, 0x903, 0x904];
    let incarnations = Incarnations {
        subject: of(12),
        related: of(13),
    };
    crate::staged_attachment::record_staged_delegation(
        12,
        1,
        13,
        incarnations,
        &ordinary,
        issued[0],
        [7; 16],
        42,
    );
    crate::staged_attachment::record_staged_delegation(
        12,
        1,
        13,
        incarnations,
        &console,
        issued[3],
        [7; 16],
        42,
    );
    let ordinary_event =
        Event::decode(&unsafe { (&*core::ptr::addr_of!(RING)).query(13, of(13), 0, 1) }.unwrap())
            .unwrap();
    assert_eq!(ordinary_event.kind, KIND_DELEGATION);
    assert_eq!(
        (
            ordinary_event.subject_pid,
            ordinary_event.parent_pid,
            ordinary_event.related_pid
        ),
        (12, 1, 13)
    );
    assert_eq!(
        (
            ordinary_event.source_handle,
            ordinary_event.effective_handle
        ),
        (0x111, 0x901)
    );
    let console_event =
        Event::decode(&unsafe { (&*core::ptr::addr_of!(RING)).query(13, of(13), 0, 2) }.unwrap())
            .unwrap();
    assert_eq!(
        (console_event.source_handle, console_event.effective_handle),
        (0x222, 0x904)
    );
}

#[test]
fn overwritten_mint_event_leaves_lineage_unknown() {
    let mut ring = ring();
    record(
        &mut ring,
        make_delegation(
            12,
            1,
            13,
            0x111,
            0x222,
            OBJECT_PIPE,
            Some(3),
            RIGHT_READ | RIGHT_WRITE,
            RIGHT_READ,
        ),
    );
    record(
        &mut ring,
        make_authority_check(
            13,
            12,
            OP_PIPE_READ,
            OBJECT_PIPE,
            Some(3),
            0x222,
            RIGHT_READ,
            RIGHT_READ,
            DECISION_ALLOWED,
            REASON_NONE,
            OUTCOME_DONE,
        ),
    );
    assert_eq!(
        Event::decode(&query(&ring, 13, 2).unwrap())
            .unwrap()
            .edge_sequence,
        Some(1)
    );
    for _ in 0..CAPACITY {
        record(
            &mut ring,
            make_authority_check(
                13,
                12,
                OP_PIPE_READ,
                OBJECT_PIPE,
                Some(3),
                0x222,
                RIGHT_READ,
                RIGHT_READ,
                DECISION_ALLOWED,
                REASON_NONE,
                OUTCOME_DONE,
            ),
        );
    }
    let latest = Event::decode(&query(&ring, 13, 16).unwrap()).unwrap();
    assert_eq!(latest.edge_sequence, None, "{latest:?}");
}

fn shared_frame(hex: &str) -> [u8; FRAME_BYTES] {
    let hex = hex.trim();
    assert_eq!(hex.len(), FRAME_BYTES * 2);
    core::array::from_fn(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap())
}

#[test]
fn authority_event_and_summary_match_shared_vectors() {
    let expected_event = Event {
        sequence: 1,
        dropped: 0,
        boot: [3; 16],
        ticks: 1,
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
        required_rights: RIGHT_READ as u16,
        source_rights: RIGHT_READ as u16,
        requested_rights: 0,
        effective_rights: 0,
        decision: DECISION_DENIED,
        reason: REASON_RIGHTS,
        outcome: OUTCOME_ERROR,
        edge_sequence: Some(1),
    };
    assert_eq!(
        expected_event.encode(),
        shared_frame(include_str!("../tests/fixtures/authority-event-v1.hex"))
    );
    let summary = Summary {
        target_pid: 12,
        latest_sequence: 1,
        dropped: 0,
        complete: true,
        ended: false,
        answer_floor: 0,
    };
    assert_eq!(
        summary.encode(),
        shared_frame(include_str!("../tests/fixtures/authority-summary-v1.hex"))
    );
}

#[test]
fn complete_target_overwrite_has_zero_latest_but_retains_loss() {
    let mut ring = ring();
    push(&mut ring, event(1, 12, 0));
    for sequence in 2..=(CAPACITY as u64 + 1) {
        push(&mut ring, event(sequence, 13, 0));
    }
    let summary = Summary::decode(&query(&ring, 12, 0).unwrap()).unwrap();
    assert_eq!(summary.latest_sequence, 0);
    assert_eq!(summary.dropped, 1);
    assert!(!summary.complete);
    assert!(query(&ring, 12, 1).is_none());
}

/// How an incarnation ends in the host model. Every variant drives the same
/// `ProcessTable` operation the kernel uses; `drain` mirrors the kernel's
/// (`abort_spawn` and `drain_process_resources` call `end_edge` once per
/// handle taken with `take_any_issued`, which `kernel_drains_close_edges`
/// pins in `src/sched.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// A load failure right after the claim: `unclaim` before any handle.
    UnclaimBeforeAttach,
    /// A construction refusal after handles were issued (`refuse_construction`).
    RefusedAfterAttach,
    /// SPAWN_ABORT or a discarded stage after BEGIN or ATTACH (`abort_spawn`).
    AbortedStaged,
    Exited,
    Killed,
    Faulted,
}

const ENDS: [End; 6] = [
    End::UnclaimBeforeAttach,
    End::RefusedAfterAttach,
    End::AbortedStaged,
    End::Exited,
    End::Killed,
    End::Faulted,
];

impl End {
    /// Ends that drain handles through the kernel's releasing drain.
    fn drains(self) -> bool {
        matches!(
            self,
            End::AbortedStaged | End::Exited | End::Killed | End::Faulted
        )
    }
    /// Ends after which the allocator itself gives the PID back.
    fn rewinds(self) -> bool {
        matches!(
            self,
            End::UnclaimBeforeAttach | End::RefusedAfterAttach | End::AbortedStaged
        )
    }
}

fn drain(table: &mut crate::process::ProcessTable, ring: &mut Ring, index: usize) -> usize {
    let (pid, incarnation, parent) = {
        let entry = &table.entries[index];
        (entry.pid, entry.incarnation, entry.parent)
    };
    let mut closed = 0;
    while let Some((value, handle)) = table.entries[index].handles.take_any_issued() {
        closed += usize::from(ring.end_handle(pid, incarnation, parent, value, handle, [0; 16], 0));
    }
    closed
}

struct Reuse {
    table: std::boxed::Box<crate::process::ProcessTable>,
    parent_pid: u64,
    parent_incarnation: u64,
    pid: u64,
    first: u64,
    second: u64,
    successor: usize,
    delegation: u64,
    handle: u64,
    closed: usize,
}

/// One incarnation is delegated a Diagnostics handle, ends by `end`, and a
/// successor is claimed under the same PID, issuing the same handle value.
fn end_then_reuse(end: End, ring: &mut Ring) -> Reuse {
    use crate::process::{ProcessState, ProcessTable};
    let mut table = ProcessTable::boxed_for_test();
    let parent = table.claim(0, 1).unwrap();
    table.entries[parent].state = ProcessState::Runnable;
    let parent_pid = table.entries[parent].pid;
    let parent_incarnation = table.entries[parent].incarnation;

    let index = table.claim(parent_pid, 1).unwrap();
    let pid = table.entries[index].pid;
    let first = table.entries[index].incarnation;
    // The handle value this PID's table issues second (after the console).
    let mut probe = crate::handle::HandleTable::new(pid);
    let _ = probe.insert(Object::Console, RIGHT_READ).unwrap();
    let handle = probe.insert(Object::Diagnostics, RIGHT_READ).unwrap();
    if end != End::UnclaimBeforeAttach {
        let handles = &mut table.entries[index].handles;
        let _ = handles.insert(Object::Console, RIGHT_READ).unwrap();
        assert_eq!(
            handles.insert(Object::Diagnostics, RIGHT_READ).unwrap(),
            handle
        );
        // As the kernel does after recording the delegation below.
        handles.mark_traced(handle);
    }
    // The kernel records a delegation only after the last construction
    // failure point; it is recorded for every end here so the identity half
    // is shown to hold whatever the ring holds.
    ring.record(
        make_delegation(
            parent_pid,
            parent_pid,
            pid,
            77,
            handle,
            OBJECT_DIAGNOSTICS,
            None,
            RIGHT_READ,
            RIGHT_READ,
        ),
        Incarnations {
            subject: parent_incarnation,
            related: first,
        },
    );
    let delegation = ring.next - 1;

    let mut closed = 0;
    match end {
        End::UnclaimBeforeAttach => table.unclaim(index),
        End::RefusedAfterAttach => table.refuse_construction(index, |_| {}),
        End::AbortedStaged => {
            table.begin_created_abort(pid);
            closed = drain(&mut table, ring, index);
            table.unclaim(index);
        }
        End::Exited | End::Killed | End::Faulted => {
            table.entries[index].state = ProcessState::Runnable;
            match end {
                End::Exited => assert!(table.exit(index, 0).fixed),
                End::Killed => table.entries[index].end_by_departed_stop(),
                _ => assert!(table.fault(index, 14, 0x1000, 4).fixed),
            }
            assert!(table.entries[index].is_terminal());
            closed = drain(&mut table, ring, index);
            table.release(index);
        }
    }
    if !end.rewinds() {
        table.reuse_pid_for_test(pid);
    }

    let successor = table.claim(parent_pid, 1).unwrap();
    assert_eq!(table.entries[successor].pid, pid, "{end:?}: PID reused");
    let second = table.entries[successor].incarnation;
    assert_ne!(second, first, "{end:?}: a reused PID is a new incarnation");
    let handles = &mut table.entries[successor].handles;
    let _ = handles.insert(Object::Console, RIGHT_READ).unwrap();
    assert_eq!(
        handles.insert(Object::Diagnostics, RIGHT_READ).unwrap(),
        handle,
        "{end:?}: same handle value in the successor"
    );
    Reuse {
        table,
        parent_pid,
        parent_incarnation,
        pid,
        first,
        second,
        successor,
        delegation,
        handle,
        closed,
    }
}

fn history(ring: &Ring, pid: u64, incarnation: u64) -> std::vec::Vec<Event> {
    (1..=MAX_EVENTS as u64)
        .filter_map(|ordinal| ring.query(pid, incarnation, 0, ordinal))
        .map(|frame| Event::decode(&frame).unwrap())
        .collect()
}

fn successor_check(ring: &mut Ring, reuse: &Reuse) -> Event {
    ring.record(
        make_authority_check(
            reuse.pid,
            reuse.parent_pid,
            OP_OBSERVE,
            OBJECT_DIAGNOSTICS,
            None,
            reuse.handle,
            RIGHT_READ,
            RIGHT_READ,
            DECISION_ALLOWED,
            REASON_NONE,
            OUTCOME_DONE,
        ),
        Incarnations {
            subject: reuse.second,
            related: 0,
        },
    );
    ring.events[(ring.next as usize - 2) % CAPACITY]
        .unwrap()
        .event
}

/// Runs `case` for every end and fails once, naming every end that broke,
/// so a mutant's log shows which ends it reaches.
fn for_every_end(case: impl Fn(End) -> Result<(), std::string::String>) {
    let broken: std::vec::Vec<std::string::String> = ENDS
        .into_iter()
        .filter_map(|end| case(end).err().map(|why| std::format!("{end:?}: {why}")))
        .collect();
    assert!(broken.is_empty(), "broken ends:\n{}", broken.join("\n"));
}

fn require(
    holds: bool,
    why: impl FnOnce() -> std::string::String,
) -> Result<(), std::string::String> {
    if holds { Ok(()) } else { Err(why()) }
}

/// Composition audit 2026-11-20 D1, generalized to every way an incarnation
/// ends: no edge, and no query answer, crosses a PID reuse.
#[test]
fn no_edge_links_across_a_pid_reuse_after_any_end() {
    for_every_end(|end| {
        let mut ring = ring();
        let reuse = end_then_reuse(end, &mut ring);
        let check = successor_check(&mut ring, &reuse);
        require(check.kind == KIND_CHECK, || std::format!("{check:?}"))?;
        require(check.edge_sequence.is_none(), || {
            std::format!("edge crossed the PID reuse: {:?}", check.edge_sequence)
        })?;
        let successor = history(&ring, reuse.pid, reuse.second);
        require(successor.len() == 1, || {
            std::format!("successor history {successor:?}")
        })?;
        let summary = Summary::decode(&ring.query(reuse.pid, reuse.second, 0, 0).unwrap()).unwrap();
        require(summary.latest_sequence == check.sequence, || {
            std::format!("{summary:?}")
        })?;
        // The parent's own history still holds its delegation: it is the
        // parent's event, not the successor's.
        require(
            history(&ring, reuse.parent_pid, reuse.parent_incarnation)
                .iter()
                .any(|event| event.sequence == reuse.delegation),
            || "parent lost its delegation".into(),
        )
    });
}

/// Ending an incarnation by abort, exit, kill or fault closes each open edge
/// with one revocation linked to it, attributed to the ended incarnation.
/// Refusal and a pre-attach failure release nothing through the drain (the
/// kernel records no delegation before their failure points).
#[test]
fn ending_an_incarnation_closes_its_open_edges() {
    for_every_end(|end| {
        let mut ring = ring();
        let reuse = end_then_reuse(end, &mut ring);
        let ended = history(&ring, reuse.pid, reuse.first);
        let closures: std::vec::Vec<&Event> = ended
            .iter()
            .filter(|event| event.kind == KIND_REVOCATION)
            .collect();
        if end.drains() {
            require(reuse.closed == 1, || {
                std::format!("closed {}", reuse.closed)
            })?;
            require(closures.len() == 1, || std::format!("{ended:?}"))?;
            let closure = closures[0];
            require(
                closure.edge_sequence == Some(reuse.delegation)
                    && closure.effective_handle == reuse.handle
                    && closure.operation == OP_CLOSE
                    && closure.outcome == OUTCOME_NOT_APPLICABLE,
                || std::format!("{closure:?}"),
            )?;
        } else {
            require(reuse.closed == 0 && closures.is_empty(), || {
                std::format!("{ended:?}")
            })?;
        }
        // A closed edge stays closed: ending the same handle of the same
        // incarnation again records nothing. Where nothing drained, the
        // edge is still open and this closes it.
        let (value, held) = traced_handle(reuse.pid);
        assert_eq!(value, reuse.handle);
        let again = ring.end_handle(
            reuse.pid,
            reuse.first,
            reuse.parent_pid,
            value,
            held,
            [0; 16],
            0,
        );
        require(again != end.drains(), || {
            std::format!("second end recorded {again}")
        })
    });
}

/// Positive control: incarnation keying still links a successor's check to
/// the delegation the successor itself received for the colliding value.
#[test]
fn successor_check_links_only_its_own_delegation() {
    for end in ENDS {
        let mut ring = ring();
        let reuse = end_then_reuse(end, &mut ring);
        ring.record(
            make_delegation(
                reuse.parent_pid,
                reuse.parent_pid,
                reuse.pid,
                78,
                reuse.handle,
                OBJECT_DIAGNOSTICS,
                None,
                RIGHT_READ,
                RIGHT_READ,
            ),
            Incarnations {
                subject: reuse.parent_incarnation,
                related: reuse.second,
            },
        );
        let own = ring.next - 1;
        ring.record(
            make_authority_check(
                reuse.pid,
                reuse.parent_pid,
                OP_OBSERVE,
                OBJECT_DIAGNOSTICS,
                None,
                reuse.handle,
                RIGHT_READ,
                RIGHT_READ,
                DECISION_ALLOWED,
                REASON_NONE,
                OUTCOME_DONE,
            ),
            Incarnations {
                subject: reuse.second,
                related: 0,
            },
        );
        let successor = history(&ring, reuse.pid, reuse.second);
        assert_eq!(successor.len(), 2, "{end:?}: {successor:?}");
        assert_eq!(successor[1].edge_sequence, Some(own), "{end:?}");
        assert_ne!(own, reuse.delegation);
    }
}

/// The authorized query resolves the target's current incarnation from the
/// table: the successor's self-query by PID sees none of the ended
/// incarnation's events, which stay in the global ring.
#[test]
fn authorized_query_answers_for_the_current_incarnation_only() {
    let mut scratch = ring();
    let reuse = end_then_reuse(End::AbortedStaged, &mut scratch);
    // Only this test puts this table's incarnations in the global ring.
    let _ = delegation(
        make_delegation(
            reuse.parent_pid,
            reuse.parent_pid,
            reuse.pid,
            77,
            reuse.handle,
            OBJECT_DIAGNOSTICS,
            None,
            RIGHT_READ,
            RIGHT_READ,
        ),
        Incarnations {
            subject: reuse.parent_incarnation,
            related: reuse.first,
        },
        [7; 16],
        1,
    );
    let summary =
        Summary::decode(&query_authorized(&reuse.table, reuse.successor, reuse.pid, 0, 0).unwrap())
            .unwrap();
    assert_eq!(
        summary.latest_sequence, 0,
        "successor sees the ended incarnation"
    );
    assert_eq!(
        query_authorized(&reuse.table, reuse.successor, reuse.pid, 0, 1),
        Err(HandleError::Invalid)
    );
}

/// Every kernel drain that ends an incarnation takes handles with their
/// values and closes the edge for each before releasing it; the only bare
/// `take_any` left in the scheduler strips a live qualification actor.
fn drains_close_edges(sched: &str, transition: &str) -> Result<(), &'static str> {
    if sched.contains(".close_process(") {
        return Err("a reap removes process handles without closing edges");
    }
    let reap = sched
        .find(".take_process_issued(")
        .ok_or("reap does not take process handles with values")?;
    if !sched[reap..reap + 200].contains("end_trace_edge(parent, value, handle)") {
        return Err("reap does not close edges");
    }
    if sched.matches(".take_any()").count() != 1 {
        return Err("a scheduler drain takes handles without their values");
    }
    for function in [
        "pub unsafe fn abort_spawn(",
        "unsafe fn drain_process_resources(",
    ] {
        let start = sched.find(function).ok_or("drain function missing")?;
        let body = &sched[start..];
        let body = &body[..body.find("\n}\n").ok_or("unterminated drain function")?];
        let abort = function.starts_with("pub unsafe fn abort_spawn(");
        let drain = if abort { transition } else { body };
        let effects = if abort {
            let start = sched
                .find("fn release_handle(")
                .ok_or("abort release effect missing")?;
            &sched[start..]
        } else {
            body
        };
        let take = drain
            .find(".take_any_issued()")
            .ok_or("drain without take_any_issued")?;
        let end = effects
            .find("end_trace_edge(")
            .ok_or("drain does not close edges")?;
        let release = effects
            .find("release_object(")
            .ok_or("drain releases nothing")?;
        if end > release {
            return Err("edge closed after its object was released");
        }
        if function.starts_with("pub unsafe fn abort_spawn(")
            && !drain[take..].contains("effects.release_handle(index, value, handle)")
        {
            return Err("shared abort drain does not pass issued values to its release effect");
        }
    }
    let helper = sched
        .find("unsafe fn end_trace_edge(")
        .ok_or("end_trace_edge missing")?;
    if !sched[helper..].contains("authority_trace::end_edge(") {
        return Err("end_trace_edge does not reach the trace");
    }
    Ok(())
}

/// The FSD escrow move takes two handles out of the issuer's table without
/// `close`; their edges must close before the move returns.
fn escrow_move_closes_edges(escrow: &str) -> Result<(), &'static str> {
    let moved = escrow
        .find(".move_fsd_pair(")
        .ok_or("escrow move missing")?;
    let after = &escrow[moved..];
    let close = after
        .find("authority_trace::end_edge(")
        .ok_or("escrow move does not close edges")?;
    if after[..close].contains("Ok([") {
        return Err("escrow move returns before closing edges");
    }
    Ok(())
}

#[test]
fn escrow_move_closes_moved_edges() {
    let escrow = include_str!("syscalls/fsd_escrow.rs");
    assert_eq!(escrow_move_closes_edges(escrow), Ok(()));
    let without = escrow.replacen("absd_kernel::authority_trace::end_edge(", "drop((", 1);
    assert_ne!(without, escrow);
    assert!(
        escrow_move_closes_edges(&without).is_err(),
        "escrow mutant escaped"
    );
}

#[test]
fn kernel_drains_close_edges() {
    let sched = include_str!("sched.rs");
    let transition = include_str!("spawn_transition.rs");
    assert_eq!(drains_close_edges(sched, transition), Ok(()));
    let without = sched.replacen("unsafe { end_trace_edge(index, value, handle) };", "", 1);
    assert_ne!(without, sched);
    assert!(
        drains_close_edges(&without, transition).is_err(),
        "abort drain mutant escaped"
    );
    let without = sched.replacen("end_trace_edge(current, value, handle);", "", 1);
    assert_ne!(without, sched);
    assert!(
        drains_close_edges(&without, transition).is_err(),
        "exit drain mutant escaped"
    );
    let reap = sched.replacen("unsafe { end_trace_edge(parent, value, handle) };", "", 1);
    assert_ne!(reap, sched);
    assert!(
        drains_close_edges(&reap, transition).is_err(),
        "reap drain mutant escaped"
    );
    let bare = sched.replacen(".take_any_issued()", ".take_any()", 1);
    assert!(
        drains_close_edges(&bare, transition).is_err(),
        "bare drain mutant escaped"
    );
    let bare = transition.replacen(".take_any_issued()", ".take_any()", 1);
    assert!(
        drains_close_edges(sched, &bare).is_err(),
        "shared abort bare drain mutant escaped"
    );
}

/// Review round 1 (Kimi): within one incarnation, an older delegation and
/// its revocation sit in the last slots and a newer issue of the same handle
/// value wraps into slot 0. Lookups must run in sequence order, not slot
/// order, or the stale revocation hides the newer open edge.
fn wrapped_reissue(ring: &mut Ring) -> (u64, u64) {
    let (pid, handle) = (13, traced_handle(13).0);
    let filler = make_authority_check(
        99,
        1,
        OP_OBSERVE,
        OBJECT_DIAGNOSTICS,
        None,
        handle,
        RIGHT_READ,
        RIGHT_READ,
        DECISION_ALLOWED,
        REASON_NONE,
        OUTCOME_DONE,
    );
    while ring.next < 2 * CAPACITY as u64 - 1 {
        ring.push(filler, incarnations_of(&filler));
    }
    let issue = make_delegation(
        12,
        1,
        pid,
        77,
        handle,
        OBJECT_DIAGNOSTICS,
        None,
        RIGHT_READ,
        RIGHT_READ,
    );
    record(ring, issue);
    let old = ring.next - 1;
    assert_eq!(old, 2 * CAPACITY as u64 - 1);
    record(
        ring,
        make_revocation(pid, 12, handle, OBJECT_DIAGNOSTICS, None),
    );
    record(ring, issue);
    let new = ring.next - 1;
    assert_eq!(
        (new - 1) as usize % CAPACITY,
        0,
        "newer issue wrapped to slot 0"
    );
    (new, handle)
}

#[test]
fn wrapped_check_links_the_newest_issue_of_a_repeated_handle() {
    let mut ring = ring();
    let (new, handle) = wrapped_reissue(&mut ring);
    record(
        &mut ring,
        make_authority_check(
            13,
            12,
            OP_OBSERVE,
            OBJECT_DIAGNOSTICS,
            None,
            handle,
            RIGHT_READ,
            RIGHT_READ,
            DECISION_ALLOWED,
            REASON_NONE,
            OUTCOME_DONE,
        ),
    );
    let check = ring.events[(ring.next as usize - 2) % CAPACITY]
        .unwrap()
        .event;
    assert_eq!(
        check.edge_sequence,
        Some(new),
        "stale revocation hid the newer edge"
    );
}

#[test]
fn wrapped_end_closes_the_newer_issue_of_a_repeated_handle() {
    let mut ring = ring();
    let (new, handle) = wrapped_reissue(&mut ring);
    assert!(
        {
            let (value, held) = traced_handle(13);
            assert_eq!(value, handle);
            ring.end_handle(13, of(13), 12, value, held, [0; 16], 0)
        },
        "end left the newer edge open"
    );
    let closure = ring.events[(ring.next as usize - 2) % CAPACITY]
        .unwrap()
        .event;
    assert_eq!(
        (closure.kind, closure.edge_sequence),
        (KIND_REVOCATION, Some(new))
    );
}

/// The second handle `pid`'s table issues (after its console), as the kernel
/// drain sees it once a recorded delegation marked it traced.
fn traced_handle(pid: u64) -> (u64, crate::handle::Handle) {
    let mut table = crate::handle::HandleTable::new(pid);
    let console = table.insert(Object::Console, RIGHT_READ).unwrap();
    let value = table.insert(Object::Diagnostics, RIGHT_READ).unwrap();
    table.mark_traced(value);
    table.close(console).unwrap();
    let (taken, held) = table.take_any_issued().unwrap();
    assert_eq!(taken, value);
    assert!(held.traced());
    (value, held)
}

/// Review round 2 (Kimi): a delegated handle outlives its delegation's
/// retention. Its end must still be recorded, visibly unlinked.
fn evicted_issue(ring: &mut Ring) -> (u64, crate::handle::Handle) {
    let (value, held) = traced_handle(13);
    record(
        ring,
        make_delegation(
            12,
            1,
            13,
            77,
            value,
            OBJECT_DIAGNOSTICS,
            None,
            RIGHT_READ,
            RIGHT_READ,
        ),
    );
    let filler = make_authority_check(
        99,
        1,
        OP_OBSERVE,
        OBJECT_DIAGNOSTICS,
        None,
        value,
        RIGHT_READ,
        RIGHT_READ,
        DECISION_ALLOWED,
        REASON_NONE,
        OUTCOME_DONE,
    );
    for _ in 0..CAPACITY {
        ring.push(filler, incarnations_of(&filler));
    }
    assert!(
        ring.newest_first()
            .all(|entry| entry.event.kind != KIND_DELEGATION)
    );
    (value, held)
}

#[test]
fn ending_closes_a_traced_handle_whose_issue_was_evicted() {
    let mut ring = ring();
    let (value, held) = evicted_issue(&mut ring);
    assert!(
        ring.end_handle(13, of(13), 12, value, held, [0; 16], 0),
        "evicted edge left without closure"
    );
    let closure = ring.events[(ring.next as usize - 2) % CAPACITY]
        .unwrap()
        .event;
    assert_eq!(closure.kind, KIND_REVOCATION);
    assert_eq!(closure.effective_handle, value);
    assert_eq!(closure.edge_sequence, Some(EDGE_EVICTED));
    // The marker survives the wire and is never a real sequence.
    let decoded = Event::decode(&closure.encode()).unwrap();
    assert_eq!(decoded.edge_sequence, Some(EDGE_EVICTED));
    // An untraced handle with nothing retained still adds nothing.
    let mut untraced = crate::handle::HandleTable::new(13);
    let plain = untraced.insert(Object::Diagnostics, RIGHT_READ).unwrap();
    let (_, plain_held) = untraced.take_any_issued().unwrap();
    let before = ring.next;
    assert!(!ring.end_handle(13, of(13), 12, plain, plain_held, [0; 16], 0));
    assert_eq!(ring.next, before);
}

#[test]
fn closing_a_traced_handle_whose_issue_was_evicted_marks_the_link_unknown() {
    let mut ring = ring();
    let (value, held) = evicted_issue(&mut ring);
    ring.revoke(
        make_revocation(13, 12, value, OBJECT_DIAGNOSTICS, None),
        of(13),
        held.traced(),
    );
    let closure = ring.events[(ring.next as usize - 2) % CAPACITY]
        .unwrap()
        .event;
    assert_eq!(
        closure.edge_sequence,
        Some(EDGE_EVICTED),
        "close lost the evicted marker"
    );
}

fn probe_check() -> Event {
    make_authority_check(
        13,
        12,
        OP_OBSERVE,
        OBJECT_DIAGNOSTICS,
        None,
        0x202,
        RIGHT_READ,
        RIGHT_READ,
        DECISION_ALLOWED,
        REASON_NONE,
        OUTCOME_DONE,
    )
}

/// Review rounds 2 and 3 (Kimi): the sequence space is finite. Ordinary
/// events stop at `ORDINARY_LIMIT` and latch exhaustion; a delegation
/// retained just before the latch is still closed afterwards, from the
/// reserve.
#[test]
fn exhaustion_latches_ordinary_events_but_keeps_closing_edges() {
    let mut ring = ring();
    ring.next = ORDINARY_LIMIT - 1;
    let (value, held) = traced_handle(13);
    record(
        &mut ring,
        make_delegation(
            12,
            1,
            13,
            77,
            value,
            OBJECT_DIAGNOSTICS,
            None,
            RIGHT_READ,
            RIGHT_READ,
        ),
    );
    let delegation = ORDINARY_LIMIT - 1;
    assert!(!ring.exhausted());
    let dropped = ring.dropped;
    assert!(!ring.record(probe_check(), incarnations_of(&probe_check())));
    assert!(ring.exhausted(), "exhaustion not latched");
    assert_eq!(
        ring.dropped,
        dropped + 1,
        "refused event not counted as loss"
    );
    assert_eq!(
        ring.next, ORDINARY_LIMIT,
        "an ordinary event took a reserved sequence"
    );
    assert!(
        ring.end_handle(13, of(13), 12, value, held, [0; 16], 0),
        "closure refused after the latch"
    );
    let closure = ring.events[(ORDINARY_LIMIT - 1) as usize % CAPACITY]
        .unwrap()
        .event;
    assert_eq!(closure.sequence, ORDINARY_LIMIT);
    assert_eq!(
        (closure.kind, closure.edge_sequence),
        (KIND_REVOCATION, Some(delegation))
    );
    let summary = Summary::decode(&query(&ring, 13, 0).unwrap()).unwrap();
    assert!(!summary.complete);
    assert_eq!(summary.latest_sequence, ORDINARY_LIMIT);
}

/// If the reserve itself ran out, a closure is reported lost (false), never
/// claimed, and the sequence never wraps.
#[test]
fn a_closure_beyond_the_reserve_is_reported_lost_and_never_wraps() {
    let mut ring = ring();
    ring.next = u64::MAX - 1;
    let (value, held) = traced_handle(13);
    assert!(ring.end_handle(13, of(13), 12, value, held, [0; 16], 0));
    assert_eq!(ring.next, u64::MAX);
    let (value2, held2) = (value + 1, held);
    let dropped = ring.dropped;
    assert!(
        !ring.end_handle(13, of(13), 12, value2, held2, [0; 16], 0),
        "a lost closure was reported retained"
    );
    assert_eq!(ring.next, u64::MAX, "sequence wrapped");
    assert_eq!(ring.dropped, dropped + 1);
    assert!(ring.exhausted());
}

/// A duplicated process handle carries an attenuation edge; the parent's
/// reap removes it (`take_process_issued`) and must close that edge.
#[test]
fn reaping_closes_an_attenuated_process_handle() {
    let mut ring = ring();
    let mut parent = crate::handle::HandleTable::new(12);
    let original = parent.insert(Object::Process(13), RIGHT_WAIT).unwrap();
    let (copy, object) = parent.duplicate(original, RIGHT_WAIT).unwrap();
    record(
        &mut ring,
        make_attenuation(
            12,
            1,
            original,
            copy,
            OBJECT_UNKNOWN,
            None,
            RIGHT_WAIT,
            RIGHT_WAIT,
        ),
    );
    let edge = ring.next - 1;
    parent.mark_traced(copy);
    assert_eq!(object, Object::Process(13));
    let mut closed = std::vec::Vec::new();
    while let Some((value, held)) = parent.take_process_issued(13) {
        if ring.end_handle(12, of(12), 1, value, held, [0; 16], 0) {
            closed.push(value);
        }
    }
    assert_eq!(closed, [copy], "only the traced copy owes a closure");
    let closure = ring.events[(ring.next as usize - 2) % CAPACITY]
        .unwrap()
        .event;
    assert_eq!(
        (closure.effective_handle, closure.edge_sequence),
        (copy, Some(edge))
    );
    assert!(parent.lookup(original).is_err() && parent.lookup(copy).is_err());
}

#[test]
fn ring_capacity_is_a_bounded_decimal_build_input() {
    assert_eq!(capacity_or(None, DEFAULT_CAPACITY), DEFAULT_CAPACITY);
    assert_eq!(parse_capacity("64"), Some(MIN_CAPACITY));
    assert_eq!(parse_capacity("2048"), Some(2048));
    assert_eq!(parse_capacity("65536"), Some(MAX_CAPACITY));
    for refused in [
        "", "0", "16", "63", "65537", "100000", "999999", " 2048", "2048 ", "+2048", "-1", "0x800",
        "2_048", "2048\n", "4k",
    ] {
        assert_eq!(parse_capacity(refused), None, "{refused:?}");
    }
    assert_eq!(capacity_or(Some("256"), DEFAULT_CAPACITY), 256);
}

#[test]
#[should_panic(expected = "ABSD_TRACE_RING_EVENTS")]
fn a_capacity_outside_the_range_never_falls_back_to_the_default() {
    capacity_or(Some("63"), DEFAULT_CAPACITY);
}

/// The default is pinned by value, not by its own name: 16,384 entries of
/// 144 bytes, an open-edge index of 32,768 four-byte cells and 24 bytes of
/// ring state, 2,490,392 bytes.
#[test]
fn the_default_ring_is_16384_entries_and_2490392_bytes() {
    assert_eq!(DEFAULT_CAPACITY, 16_384);
    assert_eq!(core::mem::size_of::<Option<Entry>>(), 144);
    assert_eq!(
        core::mem::size_of::<Ring>(),
        CAPACITY * core::mem::size_of::<Option<Entry>>() + INDEX_SLOTS * 4 + 24
    );
    assert_eq!(16_384 * 144 + 32_768 * 4 + 24, 2_490_392);
    if option_env!("ABSD_TRACE_RING_EVENTS").is_none() {
        assert_eq!(CAPACITY, 16_384);
        assert_eq!(INDEX_SLOTS, 32_768);
        assert_eq!(core::mem::size_of::<Ring>(), 2_490_392);
    }
}

/// The build's ring is the size the build asked for, and a 16-event answer
/// and the static bound hold at that size.
#[test]
fn this_build_has_the_ring_it_asked_for() {
    let asked = option_env!("ABSD_TRACE_RING_EVENTS").map_or(DEFAULT_CAPACITY, |value| {
        value.parse().expect("decimal capacity")
    });
    assert_eq!(CAPACITY, asked);
    assert_eq!(ring().events.len(), CAPACITY);
    assert!((MIN_CAPACITY..=MAX_CAPACITY).contains(&CAPACITY));
    const { assert!(CAPACITY >= 4 * MAX_EVENTS) };
    let entry = core::mem::size_of::<Option<Entry>>();
    println!(
        "RING entries={CAPACITY} entry_bytes={entry} ring_bytes={}",
        core::mem::size_of::<Ring>()
    );
    assert!(MAX_CAPACITY * entry + 2 * MAX_CAPACITY * 4 + 64 <= RING_BYTES_LIMIT);
}

/// A ring of any admitted size retains exactly its capacity: the first
/// overwrite is counted when entry `CAPACITY + 1` arrives, not before.
#[test]
fn loss_begins_exactly_one_past_the_build_capacity() {
    let mut ring = ring();
    for sequence in 1..=CAPACITY as u64 {
        push(&mut ring, event(sequence, 12, 13));
    }
    let summary = Summary::decode(&query(&ring, 12, 0).unwrap()).unwrap();
    assert_eq!((summary.dropped, summary.complete), (0, true));
    push(&mut ring, event(CAPACITY as u64 + 1, 12, 13));
    let summary = Summary::decode(&query(&ring, 12, 0).unwrap()).unwrap();
    assert_eq!((summary.dropped, summary.complete), (1, false));
    assert_eq!(summary.latest_sequence, CAPACITY as u64 + 1);
}

/// Words 6 and 7 of the summary: the end of the target incarnation and the
/// floor of its answer (authpath-child-settlement, authpath-answer-start).
#[test]
fn the_ended_summary_vector_is_shared_and_strict() {
    let summary = Summary {
        target_pid: 12,
        latest_sequence: 21,
        dropped: 0,
        complete: true,
        ended: true,
        answer_floor: 1,
    };
    let frame = shared_frame(include_str!(
        "../tests/fixtures/authority-summary-v1-ended.hex"
    ));
    assert_eq!(summary.encode(), frame);
    assert_eq!(Summary::decode(&frame), Ok(summary));
    let with = |at: usize, value: u64| {
        let mut changed = frame;
        changed[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
        Summary::decode(&changed)
    };
    assert_eq!(with(6, 2), Err("authority_summary_ended"));
    assert_eq!(with(8, 1), Err("authority_summary_reserved"));
    assert_eq!(with(31, 1), Err("authority_summary_reserved"));
    // The floor is reported as is; a consumer checks it against the events.
    assert_eq!(with(7, 22).map(|summary| summary.answer_floor), Ok(22));
    // A kernel without the words reports both as zero: not ended, no floor.
    let old = Summary::decode(&shared_frame(include_str!(
        "../tests/fixtures/authority-summary-v1.hex"
    )))
    .unwrap();
    assert!(!old.ended);
    assert_eq!(old.answer_floor, 0);
}

/// `ended` is the process table's fact at query time: terminal and drained.
#[test]
fn a_summary_reports_ended_only_once_terminal_and_drained() {
    let mut table = crate::process::ProcessTable::new();
    let current = table.claim(0, 0).unwrap();
    let target = table.claim(0, 0).unwrap();
    let target_pid = table.entries[target].pid;
    table.entries[current].state = crate::process::ProcessState::Running;
    table.entries[current]
        .handles
        .insert(Object::Process(target_pid), RIGHT_WAIT)
        .unwrap();
    let ended = |table: &crate::process::ProcessTable| {
        Summary::decode(&query_authorized(table, current, target_pid, 0, 0).unwrap())
            .unwrap()
            .ended
    };
    let held = table.entries[target]
        .handles
        .insert(Object::Diagnostics, RIGHT_READ)
        .unwrap();
    for state in [
        crate::process::ProcessState::Created,
        crate::process::ProcessState::Runnable,
        crate::process::ProcessState::Running,
        crate::process::ProcessState::Waiting,
    ] {
        table.entries[target].state = state;
        assert!(!ended(&table), "{state:?}");
    }
    for state in [
        crate::process::ProcessState::Exited,
        crate::process::ProcessState::Faulted,
        crate::process::ProcessState::Killed,
    ] {
        table.entries[target].state = state;
        // Terminal but still holding a handle: a closure may still follow.
        assert!(!ended(&table), "undrained {state:?}");
    }
    table.entries[target].handles.close(held).unwrap();
    for state in [
        crate::process::ProcessState::Exited,
        crate::process::ProcessState::Faulted,
        crate::process::ProcessState::Killed,
    ] {
        table.entries[target].state = state;
        assert!(ended(&table), "drained {state:?}");
    }
    table.entries[target].state = crate::process::ProcessState::Running;
    assert!(!ended(&table), "drained but live");
}

/// The floor is fixed when the incarnation is claimed and reported as such,
/// never the ring's position at query time.
#[test]
fn the_answer_floor_is_fixed_at_claim_and_reported_unchanged() {
    let mut table = crate::process::ProcessTable::new();
    let current = table.claim(0, 0).unwrap();
    let before = next_sequence();
    let target = table.claim(0, 0).unwrap();
    let floor = table.entries[target].trace_floor;
    assert!(floor >= before.max(1), "floor {floor} before {before}");
    assert!(floor <= next_sequence());
    let target_pid = table.entries[target].pid;
    table.entries[current]
        .handles
        .insert(Object::Process(target_pid), RIGHT_WAIT)
        .unwrap();
    // A floor no ring position in this suite reaches: reported as stored.
    table.entries[target].trace_floor = 1 << 40;
    let summary =
        Summary::decode(&query_authorized(&table, current, target_pid, 0, 0).unwrap()).unwrap();
    assert_eq!(summary.answer_floor, 1 << 40);
    // Released and claimed again: a new incarnation gets a new floor.
    table.release(target);
    let again = table.claim(0, 0).unwrap();
    assert!(table.entries[again].trace_floor >= 1);
}

/// The reviewer's case on a real ring: a target's answer whose oldest `k`
/// events (inside its run of 8 spawn transfers) were overwritten. The
/// summary's drop count reaches the floor, so the start is visibly lost; an
/// overwrite that stops below the floor leaves it proven.
#[test]
fn an_overwrite_inside_the_transfer_run_reaches_the_answer_floor() {
    let total = 260u64.min(CAPACITY as u64);
    let answer = |before: u64, lost: u64| {
        let mut ring = ring();
        for sequence in 1..=before {
            push(&mut ring, event(sequence, 13, 0));
        }
        let floor = ring.next_sequence();
        for at in 0..total {
            let sequence = floor + at;
            if at < 8 {
                push(&mut ring, event(sequence, 4, 12));
            } else {
                push(&mut ring, event(sequence, 12, 0));
            }
        }
        while ring.dropped < before + lost {
            let sequence = ring.next_sequence();
            push(&mut ring, event(sequence, 13, 0));
        }
        let state = TargetState { ended: true, floor };
        let summary =
            Summary::decode(&ring.query_target(12, of(12), 0, 0, state).unwrap()).unwrap();
        let mut oldest = None;
        for page in 0..MAX_PAGES as u64 {
            let mut count = 0;
            for ordinal in 1..=MAX_EVENTS as u64 {
                let Some(frame) = ring.query_target(12, of(12), page, ordinal, state) else {
                    break;
                };
                count += 1;
                if ordinal == 1 {
                    oldest = Some(Event::decode(&frame).unwrap().sequence);
                }
            }
            if count < MAX_EVENTS {
                break;
            }
        }
        (summary, floor, oldest)
    };
    for lost in [1u64, 3, 5, 7] {
        let (summary, floor, oldest) = answer(0, lost);
        assert_eq!(summary.answer_floor, floor);
        assert!(summary.ended);
        assert!(
            summary.dropped >= summary.answer_floor,
            "lost {lost}: {summary:?}"
        );
        if total - lost <= (MAX_PAGES * MAX_EVENTS) as u64 {
            assert_eq!(oldest, Some(floor + lost), "lost {lost}");
        }
    }
    // Ten events of another target before the claim, all overwritten: the
    // target's own answer is whole and the drop count stays below its floor.
    let (summary, floor, oldest) = answer(10, 0);
    assert_eq!(floor, 11);
    assert!(summary.dropped < summary.answer_floor, "{summary:?}");
    if total <= (MAX_PAGES * MAX_EVENTS) as u64 {
        assert_eq!(oldest, Some(floor));
    }
}

/// Review F5: after the exhaustion latch a refusal raises the drop count
/// without evicting the lowest sequence, so the floor would prove nothing;
/// an exhausted ring reports none.
#[test]
fn an_exhausted_ring_reports_no_answer_floor() {
    let mut entry = crate::process::Process::EMPTY;
    entry.trace_floor = 1 << 40;
    entry.state = crate::process::ProcessState::Running;
    assert_eq!(target_state(&entry, false).floor, 1 << 40);
    assert_eq!(target_state(&entry, true).floor, 0);
    assert!(!target_state(&entry, true).ended);
    entry.state = crate::process::ProcessState::Exited;
    assert!(target_state(&entry, true).ended);
}

// #286: the open-edge index answers exactly as the newest-first scan.

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// The index's representation, checked by brute force: every edge key with
/// a retained entry is found at its newest entry's slot, every occupied cell
/// names a keyed entry, there is one cell per key, and no fallback latched.
fn check_index(ring: &Ring) -> Result<(), std::string::String> {
    if ring.degraded {
        return Err("index degraded to the scan".into());
    }
    let mut newest = std::collections::HashMap::new();
    for entry in ring.newest_first() {
        if let Some(key) = edge_key(entry) {
            let slot = (entry.event.sequence - 1) as usize % CAPACITY;
            newest.entry(key).or_insert(slot);
        }
    }
    let occupied = ring.index.iter().filter(|&&cell| cell != 0).count();
    if occupied != newest.len() {
        return Err(std::format!(
            "{occupied} occupied cells for {} keys",
            newest.len()
        ));
    }
    for &cell in ring.index.iter().filter(|&&cell| cell != 0) {
        if ring.events[cell as usize - 1]
            .as_ref()
            .and_then(edge_key)
            .is_none()
        {
            return Err(std::format!("cell names slot {} without a key", cell - 1));
        }
    }
    for (&key, &slot) in &newest {
        if ring.index_find(key) != Some(slot) {
            return Err(std::format!(
                "key {key:?}: index {:?}, newest slot {slot}",
                ring.index_find(key)
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Universe {
    pids: u64,
    handles: u64,
    lookups: u64,
    /// Longest filler run (each run evicts up to this many entries).
    filler_run: u64,
    /// Percent of operations that reuse a recently issued key, and that
    /// reuse a long-kept one (issued about a ring ago).
    recent_pct: u64,
    veteran_pct: u64,
}

/// What one stream reached; each test requires every case it claims.
#[derive(Debug, Default)]
struct Coverage {
    /// Times the ring wrapped (sequences pushed / CAPACITY).
    wraps: u64,
    /// Lookups compared, by the scan's answer.
    open: u64,
    closed: u64,
    missing: u64,
    /// A handle issued and never closed, whose issue was overwritten: the
    /// scan answers Missing (lineage unknown / `EDGE_EVICTED`) while the
    /// handle is still open.
    evicted_while_open: u64,
    /// Traced closes or ends of such a handle (`EDGE_EVICTED` recorded).
    evicted_marker: u64,
    /// A handle value issued again to the same incarnation after its close.
    reissued_after_close: u64,
    /// Lookups under an incarnation older than the PID's current one.
    stale_incarnation: u64,
    /// PID reuses (a new incarnation for the same PID).
    pid_reuse: u64,
    /// Spawn transfers (delegations) and duplicates (attenuations), all
    /// naming objects from a small shared set.
    transfers: u64,
    duplicates: u64,
    /// Incarnation-end closures (`end_handle`) attempted.
    ends: u64,
    /// Operations whose subject differs from the previous operation's: the
    /// interleaving of processes at the kernel-lock boundary.
    interleaved: u64,
    /// The index latched the scan in the middle of the stream.
    degraded_midstream: bool,
    /// Most occupied index cells seen at a checkpoint.
    peak_cells: u64,
}

fn edge_label(edge: Edge) -> &'static str {
    match edge {
        Edge::Open(_) => "Open",
        Edge::Closed => "Closed",
        Edge::Missing => "Missing",
    }
}

/// Both directions, stated separately: the index never answers with an
/// edge the scan does not return (invented or stale), and never omits or
/// changes one the scan does return (silently dropped); Closed and Missing
/// (lineage unknown, evicted) must match as well.
fn same_edge(fast: Edge, slow: Edge) -> Result<(), std::string::String> {
    match (fast, slow) {
        (Edge::Open(a), Edge::Open(b)) if a == b => Ok(()),
        (Edge::Closed, Edge::Closed) | (Edge::Missing, Edge::Missing) => Ok(()),
        (Edge::Open(a), _) => Err(std::format!(
            "index invented edge {a}; the scan answers {}",
            edge_label(slow)
        )),
        (_, Edge::Open(b)) => Err(std::format!(
            "index omitted edge {b}; it answers {}",
            edge_label(fast)
        )),
        _ => Err(std::format!(
            "index answers {}, the scan {}",
            edge_label(fast),
            edge_label(slow)
        )),
    }
}

/// The observer's view of `pid` in `incarnation`: the summary and every
/// event of every page, in order, exactly as `query_target` frames them.
fn observation(ring: &Ring, pid: u64, incarnation: u64) -> std::vec::Vec<[u8; FRAME_BYTES]> {
    let mut frames = std::vec::Vec::new();
    frames.extend(ring.query_target(pid, incarnation, 0, 0, TargetState::default()));
    for page in 0..MAX_PAGES as u64 {
        let mut any = false;
        for ordinal in 1..=MAX_EVENTS as u64 {
            if let Some(frame) =
                ring.query_target(pid, incarnation, page, ordinal, TargetState::default())
            {
                frames.push(frame);
                any = true;
            }
        }
        if !any {
            break;
        }
    }
    frames
}

/// One seeded stream applied to an indexed ring and to a ring latched to
/// the scan (today's lookup). The stream interleaves several processes, one
/// operation at a time, as the kernel lock orders them: spawn transfers and
/// duplicates of handles naming shared objects, checks, closes (traced and
/// not), incarnation ends, handle values reissued after close, PID reuse
/// with stale incarnations still being looked up, and filler that evicts
/// issues of handles still open, wrapping the ring many times. Required:
/// every lookup the indexed ring makes equals the scan on the same ring (in
/// both directions, `same_edge`); after every operation both rings return
/// the same value and hold the same newest entry, sequence and drop count;
/// at checkpoints both rings are equal entry for entry, every observer
/// answer (summary, pages, order) is byte-identical, and the index's
/// representation holds. With `degrade_at`, the index is made to overflow
/// there and the rest of the stream runs on its fallback.
fn equivalence(
    seed: u64,
    universe: Universe,
    operations: u64,
    degrade_at: Option<u64>,
) -> Result<Coverage, std::string::String> {
    let mut indexed = ring();
    let mut scan = ring();
    scan.degraded = true;
    let mut rng = Rng(seed);
    let mut cover = Coverage::default();
    let traced = traced_handle(13).1;
    let untraced = {
        let mut table = crate::handle::HandleTable::new(13);
        table.insert(Object::Diagnostics, RIGHT_READ).unwrap();
        table.take_any_issued().unwrap().1
    };
    let mut incarnation = std::vec![1u64; universe.pids as usize + 1];
    // The last retained issue ('I') or revocation ('R') per key, as the
    // stream recorded it: an independent account of which handles are open.
    let mut last = std::collections::HashMap::new();
    let mut previous_subject = 0;
    let mut recent: std::vec::Vec<(u64, u64, u64)> = std::vec::Vec::new();
    let mut veterans: std::vec::Vec<(u64, u64, u64)> = std::vec::Vec::new();
    let mut issued = 0u64;
    let lookup_weight = (universe.lookups * 100 / operations.max(1)).clamp(1, 40);
    let checkpoint = (operations / 16).max(1);
    for step in 0..operations {
        let mut pid = 1 + rng.below(universe.pids);
        let other = 1 + rng.below(universe.pids);
        let mut handle = 0x100 + rng.below(universe.handles);
        let generation = Some(rng.below(3));
        let mut current = incarnation[pid as usize];
        if rng.below(16) == 0 && current > 1 {
            current -= 1;
        }
        // Some operations reuse a recently issued key (lookups, closes and
        // reissues of handles that exist, not only misses), some a
        // long-kept key issued about a ring ago (handles still open whose
        // issue is being or has been evicted).
        let reuse = rng.below(100);
        if reuse < universe.recent_pct && !recent.is_empty() {
            (pid, current, handle) = recent[rng.below(recent.len() as u64) as usize];
        } else if reuse < universe.recent_pct + universe.veteran_pct && !veterans.is_empty() {
            (pid, current, handle) = veterans[rng.below(veterans.len() as u64) as usize];
        }
        let stale = current < incarnation[pid as usize];
        let key = (pid, current, handle);
        let incs = Incarnations {
            subject: incarnation[other as usize],
            related: current,
        };
        let roll = rng.below(100);
        let lookup = roll < lookup_weight;
        let probe = make_revocation(pid, other, handle, OBJECT_PIPE, generation);
        let mut slow = None;
        if lookup && (CAPACITY <= 2048 || step % 8 == 0) {
            let fast = indexed.open_edge(&probe, current);
            let reference = indexed.open_edge_scan(&probe, current);
            same_edge(fast, reference).map_err(|why| {
                std::format!("seed {seed} step {step} key ({pid}, {current}, {handle}): {why}")
            })?;
            match reference {
                Edge::Open(_) => cover.open += 1,
                Edge::Closed => cover.closed += 1,
                Edge::Missing => cover.missing += 1,
            }
            if reference == Edge::Missing && last.get(&key) == Some(&'I') {
                cover.evicted_while_open += 1;
            }
            cover.stale_incarnation += stale as u64;
            slow = Some(reference);
        }
        let subject;
        let (a, b) = if lookup {
            subject = pid;
            let incs = Incarnations {
                subject: current,
                related: 0,
            };
            let kind = rng.below(4);
            let result = match kind {
                0 => {
                    let check = make_authority_check(
                        pid,
                        other,
                        OP_PIPE_WRITE,
                        OBJECT_PIPE,
                        generation,
                        handle,
                        RIGHT_WRITE,
                        RIGHT_WRITE,
                        DECISION_ALLOWED,
                        REASON_NONE,
                        OUTCOME_DONE,
                    );
                    (indexed.record(check, incs), scan.record(check, incs))
                }
                1 => (indexed.record(probe, incs), scan.record(probe, incs)),
                2 => {
                    let held = rng.below(2) == 0;
                    if held && slow == Some(Edge::Missing) && last.get(&key) == Some(&'I') {
                        cover.evicted_marker += 1;
                    }
                    (
                        indexed.revoke(probe, current, held),
                        scan.revoke(probe, current, held),
                    )
                }
                _ => {
                    let held = if rng.below(2) == 0 { traced } else { untraced };
                    if held.traced() && slow == Some(Edge::Missing) && last.get(&key) == Some(&'I')
                    {
                        cover.evicted_marker += 1;
                    }
                    cover.ends += 1;
                    (
                        indexed.end_handle(pid, current, other, handle, held, [0; 16], step),
                        scan.end_handle(pid, current, other, handle, held, [0; 16], step),
                    )
                }
            };
            if kind != 0 && result.0 {
                last.insert(key, 'R');
            }
            result
        } else if roll < 75 {
            let duplicate = rng.below(3) == 0;
            let issue = if duplicate {
                make_attenuation(
                    pid,
                    other,
                    handle + 1,
                    handle,
                    OBJECT_PIPE,
                    generation,
                    4,
                    4,
                )
            } else {
                make_delegation(
                    other,
                    1,
                    pid,
                    handle + 1,
                    handle,
                    OBJECT_PIPE,
                    generation,
                    4,
                    4,
                )
            };
            subject = issue.subject_pid;
            let incs = if duplicate {
                Incarnations {
                    subject: current,
                    related: current,
                }
            } else {
                incs
            };
            if last.get(&key) == Some(&'R') {
                cover.reissued_after_close += 1;
            }
            cover.duplicates += duplicate as u64;
            cover.transfers += !duplicate as u64;
            let result = (indexed.record(issue, incs), scan.record(issue, incs));
            if result.0 {
                last.insert(key, 'I');
                if recent.len() < 64 {
                    recent.push(key);
                } else {
                    recent[rng.below(64) as usize] = key;
                }
                issued += 1;
                if issued.is_multiple_of(CAPACITY as u64 / 64) {
                    if veterans.len() < 128 {
                        veterans.push(key);
                    } else {
                        veterans[rng.below(128) as usize] = key;
                    }
                }
            }
            result
        } else if roll < 80 {
            subject = pid;
            incarnation[pid as usize] += 1;
            cover.pid_reuse += 1;
            (true, true)
        } else {
            subject = 0x7777;
            let filler = make_authority_check(
                0x7777,
                1,
                OP_OBSERVE,
                OBJECT_DIAGNOSTICS,
                None,
                handle,
                RIGHT_READ,
                RIGHT_READ,
                DECISION_ALLOWED,
                REASON_NONE,
                OUTCOME_DONE,
            );
            let run = 1 + rng.below(universe.filler_run);
            for _ in 0..run {
                indexed.push(filler, Incarnations::default());
                scan.push(filler, Incarnations::default());
            }
            if degrade_at.is_some_and(|at| step >= at) && !indexed.degraded {
                // Overflow for real: every cell names the filler just
                // written (no key), so the next issue finds no free cell and
                // latches the scan. Both rings get that issue.
                let filler_slot = (indexed.next as usize + CAPACITY - 2) % CAPACITY;
                indexed.index.fill(filler_slot as u32 + 1);
                let issue = make_delegation(
                    other,
                    1,
                    pid,
                    handle + 1,
                    handle,
                    OBJECT_PIPE,
                    generation,
                    4,
                    4,
                );
                let (x, y) = (indexed.record(issue, incs), scan.record(issue, incs));
                if x != y || !indexed.degraded {
                    return Err(std::format!(
                        "seed {seed} step {step}: overflow did not latch the scan"
                    ));
                }
                if x {
                    last.insert(key, 'I');
                }
                cover.degraded_midstream = true;
            }
            (true, true)
        };
        cover.interleaved += (subject != previous_subject) as u64;
        previous_subject = subject;
        let newest = (indexed.next as usize + CAPACITY - 2) % CAPACITY;
        if a != b
            || indexed.next != scan.next
            || indexed.dropped != scan.dropped
            || indexed.events[newest] != scan.events[newest]
        {
            return Err(std::format!(
                "seed {seed} step {step}: indexed ring diverged from the scan ring: returned {a}/{b}, entry {:?} vs {:?}",
                indexed.events[newest],
                scan.events[newest]
            ));
        }
        if step % checkpoint == 0 || step + 1 == operations {
            if indexed.events != scan.events {
                return Err(std::format!("seed {seed} step {step}: rings differ"));
            }
            for target in 1..=universe.pids.min(4) {
                for inc in [incarnation[target as usize], 1] {
                    if observation(&indexed, target, inc) != observation(&scan, target, inc) {
                        return Err(std::format!(
                            "seed {seed} step {step}: observer answer for ({target}, {inc}) differs"
                        ));
                    }
                }
            }
            // Only a forced overflow may latch the scan: a stream that
            // degrades on its own would pass on the fallback while the
            // index is wrong or full.
            if indexed.degraded && !cover.degraded_midstream {
                return Err(std::format!(
                    "seed {seed} step {step}: the index degraded to the scan on its own"
                ));
            }
            if !indexed.degraded {
                let cells = indexed.index.iter().filter(|&&cell| cell != 0).count() as u64;
                cover.peak_cells = cover.peak_cells.max(cells);
                check_index(&indexed)
                    .map_err(|why| std::format!("seed {seed} step {step}: {why}"))?;
            }
        }
    }
    cover.wraps = (indexed.next - 1) / CAPACITY as u64;
    Ok(cover)
}

fn require_coverage(cover: &Coverage, wide: bool) {
    let mut lacking = std::vec::Vec::new();
    let mut need = |name: &str, ok: bool| {
        if !ok {
            lacking.push(std::string::String::from(name));
        }
    };
    need("wraps >= 3", cover.wraps >= 3);
    need("open", cover.open > 0);
    // A wide stream on a tiny ring evicts a close before any lookup of
    // its key comes; there the repeated-key streams cover Closed.
    need("closed", cover.closed > 0 || (wide && CAPACITY < 2048));
    need("missing", cover.missing > 0);
    need("pid reuse", cover.pid_reuse > 0);
    need("stale incarnation", cover.stale_incarnation > 0);
    need("transfers", cover.transfers > 0);
    need("duplicates", cover.duplicates > 0);
    need("ends", cover.ends > 0);
    need("interleaved", cover.interleaved > 100);
    if !wide {
        need("evicted while open", cover.evicted_while_open > 0);
        need("evicted marker", cover.evicted_marker > 0);
        need("reissued after close", cover.reissued_after_close > 0);
    } else {
        need(
            "index at least a fifth full",
            cover.peak_cells * 5 >= CAPACITY as u64,
        );
    }
    assert!(lacking.is_empty(), "stream lacked {lacking:?}: {cover:?}");
}

/// Few PIDs and handle values: repeated issues, closes, reissues, PID reuse
/// and incarnation ends of the same keys across several wraps.
#[test]
fn the_edge_index_answers_as_the_scan_for_repeated_keys() {
    let universe = Universe {
        pids: 4,
        handles: 6,
        lookups: 12_000,
        filler_run: CAPACITY as u64 / 8,
        recent_pct: 50,
        veteran_pct: 25,
    };
    for seed in [0x9e37_79b9_7f4a_7c15, 7, 0xdead_beef, 286] {
        match equivalence(seed, universe, 3 * CAPACITY as u64 + 500, None) {
            Ok(cover) => {
                println!("EDGE INDEX COVERAGE repeated seed={seed} {cover:?}");
                require_coverage(&cover, false);
            }
            Err(why) => panic!("{why}"),
        }
    }
}

/// Many distinct keys: the index runs near half full, with probe
/// collisions and deletions inside long runs.
#[test]
fn the_edge_index_answers_as_the_scan_for_many_keys() {
    let universe = Universe {
        pids: 64,
        handles: 4096,
        lookups: 12_000,
        filler_run: 8,
        recent_pct: 8,
        veteran_pct: 2,
    };
    for seed in [3, 0x1234_5678_9abc_def1] {
        match equivalence(seed, universe, (4 * CAPACITY as u64).max(8192), None) {
            Ok(cover) => {
                println!("EDGE INDEX COVERAGE many seed={seed} {cover:?}");
                require_coverage(&cover, true);
            }
            Err(why) => panic!("{why}"),
        }
    }
}

/// The index overflows in the middle of a stream (forced: its bound makes
/// that unreachable) and the rest of the stream, on the latched scan, still
/// answers and records exactly as the scan ring.
#[test]
fn an_edge_index_that_overflows_midstream_still_answers_as_the_scan() {
    let universe = Universe {
        pids: 4,
        handles: 6,
        lookups: 6_000,
        filler_run: CAPACITY as u64 / 8,
        recent_pct: 50,
        veteran_pct: 25,
    };
    let operations = 3 * CAPACITY as u64 + 500;
    match equivalence(29, universe, operations, Some(operations / 2)) {
        Ok(cover) => {
            println!("EDGE INDEX COVERAGE overflow {cover:?}");
            assert!(cover.degraded_midstream, "{cover:?}");
            require_coverage(&cover, false);
        }
        Err(why) => panic!("{why}"),
    }
}

/// An index with no free cell (unreachable by its bound) latches the scan,
/// so the answer is still the scan's.
#[test]
fn a_full_edge_index_falls_back_to_the_scan() {
    let mut ring = ring();
    record(&mut ring, probe_check());
    // Every cell names slot 0, a check: no key, so no cell is free and none
    // matches.
    ring.index.fill(1);
    let (value, held) = traced_handle(13);
    record(
        &mut ring,
        make_delegation(
            12,
            1,
            13,
            77,
            value,
            OBJECT_DIAGNOSTICS,
            None,
            RIGHT_READ,
            RIGHT_READ,
        ),
    );
    let issue = ring.next - 1;
    record(
        &mut ring,
        make_authority_check(
            13,
            12,
            OP_OBSERVE,
            OBJECT_DIAGNOSTICS,
            None,
            value,
            RIGHT_READ,
            RIGHT_READ,
            DECISION_ALLOWED,
            REASON_NONE,
            OUTCOME_DONE,
        ),
    );
    let check = ring.events[(ring.next as usize - 2) % CAPACITY]
        .unwrap()
        .event;
    assert_eq!(
        check.edge_sequence,
        Some(issue),
        "a full index lost the edge"
    );
    assert!(ring.degraded);
    assert!(ring.end_handle(13, of(13), 12, value, held, [0; 16], 0));
}

/// Review F1/F2: a broken invariant (no empty cell anywhere) reached by the
/// backward shift ends the shift at its bound and latches the scan instead
/// of spinning under the kernel lock, and the kernel log records the latch
/// once, with the sequence being recorded.
#[test]
fn a_shift_with_no_empty_cell_latches_the_scan_and_says_so() {
    let mut ring = ring();
    for handle in 0..CAPACITY as u64 {
        let issue = make_delegation(12, 1, 13, 77, 0x1000 + handle, OBJECT_PIPE, Some(1), 4, 4);
        record(&mut ring, issue);
    }
    check_index(&ring).unwrap();
    // Every cell names slot 0, a keyed delegation: the next push evicts
    // slot 0, finds its cell, and the shift never meets an empty cell.
    ring.index.fill(1);
    let cursor = loop {
        if let Some(end) = crate::kernel_log::LOG.end() {
            break end;
        }
    };
    let filler = probe_check();
    record(&mut ring, filler);
    assert!(ring.degraded, "the unbounded shift did not latch the scan");
    assert!(ring.edge_index_degraded());
    for handle in [1, 2, CAPACITY as u64 / 2, CAPACITY as u64 - 1] {
        let probe = make_revocation(13, 12, 0x1000 + handle, OBJECT_PIPE, Some(1));
        assert_eq!(
            ring.open_edge(&probe, of(13)),
            ring.open_edge_scan(&probe, of(13))
        );
    }
    let (line, len) = degraded_line(CAPACITY as u64 + 1);
    assert_eq!(
        &line[..len],
        std::format!(
            "AUTHORITY TRACE EDGE INDEX DEGRADED lookups=scan sequence={}",
            CAPACITY + 1
        )
        .as_bytes()
    );
    let mut at = cursor;
    let mut seen = 0;
    while let Ok(read) = crate::kernel_log::LOG.read(at) {
        let Some(record) = read.record else { break };
        if record.source() == DEGRADED_SOURCE && record.text() == &line[..len] {
            seen += 1;
        }
        at = read.next;
    }
    assert_eq!(seen, 1, "the latch was not recorded once in the kernel log");
    // Later pushes stay on the scan and record nothing more.
    let before = crate::kernel_log::LOG.end();
    record(&mut ring, filler);
    assert!(ring.degraded);
    let mut at = cursor;
    let mut again = 0;
    while let Ok(read) = crate::kernel_log::LOG.read(at) {
        let Some(record) = read.record else { break };
        if record.source() == DEGRADED_SOURCE && record.text().starts_with(DEGRADED_TEXT) {
            again += record
                .text()
                .ends_with(std::format!("={}", CAPACITY + 2).as_bytes())
                as u32;
        }
        at = read.next;
    }
    assert_eq!(again, 0, "a second latch line after {before:?}");
}

#[test]
fn rights_word_keeps_the_byte_layout_and_carries_rights_above_bit_seven() {
    use crate::handle::{ALL_RIGHTS, RIGHT_EXECUTE_MEMORY, RIGHT_GRANT};
    // Every field within a byte: word 15 is the layout that predates
    // rights bit 8, with bytes 4 through 7 zero.
    let mut old = event(1, 12, 0);
    old.required_rights = 0x11;
    old.source_rights = 0xe7;
    old.requested_rights = 0x04;
    old.effective_rights = 0x80;
    let frame = old.encode();
    assert_eq!(frame[120..128], [0x11, 0xe7, 0x04, 0x80, 0, 0, 0, 0]);
    assert_eq!(Event::decode(&frame), Ok(old));

    // Bits 8 and 9 (GRANT, EXECUTE_MEMORY) survive in each field alone, and
    // through the constructors that take a handle's rights.
    let made = make_attenuation(13, 12, 1, 2, OBJECT_PIPE, Some(3), ALL_RIGHTS, RIGHT_GRANT);
    assert_eq!(made.source_rights as u32, ALL_RIGHTS);
    assert_eq!(made.effective_rights as u32, RIGHT_GRANT);
    assert_eq!(Event::decode(&made.encode()).unwrap().source_rights, 0x3ff);
    for field in 0..4 {
        for rights in [RIGHT_GRANT, RIGHT_EXECUTE_MEMORY, ALL_RIGHTS, 0xffff].map(|r| r as u16) {
            let mut wide = event(1, 12, 0);
            let mut fields = [0x01, 0x02, 0x04, 0x08];
            fields[field] = rights;
            [
                wide.required_rights,
                wide.source_rights,
                wide.requested_rights,
                wide.effective_rights,
            ] = fields;
            let frame = wide.encode();
            assert_eq!(Event::decode(&frame), Ok(wide), "field {field}");
            for other in 0..4 {
                assert_eq!(
                    frame[124 + other] != 0,
                    other == field,
                    "high byte {other} for field {field}"
                );
            }
        }
    }
}
