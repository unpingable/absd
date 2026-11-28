//! diag-231 H1a: the kernel process table composed with the lease escrow.
//! Kept out of `fsd_escrow/tests.rs`, which the fsd-preparing fixture compiles
//! without the process module.
use crate::{
    fsd_escrow::{CancelReason, EscrowTable, Origin, Phase, SourceRef, pair, target},
    object::PipeTable,
    process::{KERNEL_PARENT, ProcessState, ProcessTable, SpawnBinding},
    syscall::Outcome,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

/// diag-231 H1a decision test. A still-Created SPAWN_PARENT_BOUND_V1 root
/// whose constructor is outside the ending set ends (a kill-while-Created
/// shape), and every ending slot is fenced in that turn, as sched_session
/// does. The escrow must not leave the root's lease row Preparing/Ready and
/// fenced: fsd cannot decode that state.
#[test]
fn created_parent_bound_root_ending_alone_never_leaves_a_ready_fenced_row() {
    let mut processes = ProcessTable::new();
    let constructor = processes
        .claim_with_binding(KERNEL_PARENT, 1, u64::MAX - 1, SpawnBinding::Inherit)
        .unwrap();
    processes.entries[constructor].state = ProcessState::Runnable;
    let constructor_pid = processes.entries[constructor].pid;
    let child = processes
        .claim_with_binding(
            constructor_pid,
            1,
            u64::MAX - 1,
            SpawnBinding::ParentBoundV1,
        )
        .unwrap();
    let child_pid = processes.entries[child].pid;
    assert_eq!(processes.entries[child].state, ProcessState::Created);

    let pipes = Rc::new(RefCell::new(PipeTable::boxed_for_test()));
    let live = Rc::new(Cell::new(0));
    let mut escrow = EscrowTable::new();
    let issuer = escrow.enroll_issuer(10).unwrap();
    let root = escrow.enroll_constructor(issuer, constructor_pid).unwrap();
    let account = escrow
        .associate_account(root, Origin::Remote, child_pid)
        .unwrap();
    let mut target = target(constructor_pid, child_pid, 900, account);
    let reference = escrow
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Remote),
            &mut target,
            7,
            [3; 32],
            100,
        )
        .unwrap();
    let ends = pair(&pipes, &live);
    escrow
        .finish(issuer, reference, target.target(), [4; 32], 101, || {
            Ok(ends)
        })
        .unwrap();
    assert_eq!(
        escrow
            .status(constructor_pid, 900, reference)
            .unwrap()
            .phase,
        Phase::Ready
    );

    // The Created root ends alone: its constructor is not in the ending set.
    assert!(processes.begin_bound_end(child_pid, Outcome::Killed, 50));
    assert!(processes.entries[child].pending_end.unwrap().was_created);
    assert!(processes.entries[constructor].pending_end.is_none());
    for slot in 0..processes.entries.len() {
        if processes.entries[slot].pending_end.is_some() {
            escrow
                .fence_process(processes.entries[slot].pid, None)
                .unwrap();
        }
    }

    let view = escrow.status(constructor_pid, 900, reference).unwrap();
    assert!(
        !(matches!(view.phase, Phase::Preparing | Phase::Ready) && view.fenced),
        "a pre-commit row fenced without cancellation: phase={:?} fenced={}",
        view.phase,
        view.fenced
    );
    assert_eq!(view.phase, Phase::Cancelled(CancelReason::TargetAborted));
    assert_eq!(live.get(), 0, "the cancelled row released its pair");
}
