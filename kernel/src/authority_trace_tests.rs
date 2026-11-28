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
    ring.query(pid, of(pid), ordinal)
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
        required_rights: RIGHT_WRITE,
        source_rights: RIGHT_READ | RIGHT_WRITE,
        requested_rights: RIGHT_WRITE,
        effective_rights: RIGHT_WRITE,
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
    assert_eq!(decompose_query(QUERY_BASE + QUERY_STRIDE), Some((1, 0)));
    assert_eq!(
        decompose_query(QUERY_BASE + pid * QUERY_STRIDE + MAX_EVENTS as u64),
        Some((pid, 16))
    );
    for query in [QUERY_BASE - 1, QUERY_BASE, QUERY_BASE + QUERY_STRIDE + 17] {
        assert_eq!(decompose_query(query), None);
    }
}

#[test]
fn authority_query_resolves_the_exact_live_pid() {
    let mut table = crate::process::ProcessTable::new();
    let current = table.claim(0, 0).unwrap();
    let pid = table.entries[current].pid;
    table.entries[current].state = crate::process::ProcessState::Running;
    let frame = query_authorized(&table, current, pid, 0).unwrap();
    assert_eq!(Summary::decode(&frame).unwrap().target_pid, pid);
    assert_eq!(
        query_authorized(&table, current, pid + 1, 0),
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
        query_authorized(&table, current, target_pid, 0),
        Err(HandleError::Rights)
    );
    table.entries[current]
        .handles
        .insert(Object::Process(target_pid), RIGHT_WAIT)
        .unwrap();
    let frame = query_authorized(&table, current, target_pid, 0).unwrap();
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
        Event::decode(&unsafe { (&*core::ptr::addr_of!(RING)).query(13, of(13), 1) }.unwrap())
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
        Event::decode(&unsafe { (&*core::ptr::addr_of!(RING)).query(13, of(13), 2) }.unwrap())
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
        required_rights: RIGHT_READ,
        source_rights: RIGHT_READ,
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
        .filter_map(|ordinal| ring.query(pid, incarnation, ordinal))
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
        let summary = Summary::decode(&ring.query(reuse.pid, reuse.second, 0).unwrap()).unwrap();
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
        Summary::decode(&query_authorized(&reuse.table, reuse.successor, reuse.pid, 0).unwrap())
            .unwrap();
    assert_eq!(
        summary.latest_sequence, 0,
        "successor sees the ended incarnation"
    );
    assert_eq!(
        query_authorized(&reuse.table, reuse.successor, reuse.pid, 1),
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
        let drain = if function.starts_with("pub unsafe fn abort_spawn(") {
            transition
        } else {
            body
        };
        let take = drain
            .find(".take_any_issued()")
            .ok_or("drain without take_any_issued")?;
        let end = body
            .find("end_trace_edge(")
            .ok_or("drain does not close edges")?;
        let release = body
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
