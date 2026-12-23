//! diag-231 H1a: the kernel process table composed with the lease escrow.
//! Kept out of `fsd_escrow/tests.rs`, which the fsd-preparing fixture compiles
//! without the process module.
use crate::{
    accounting::{Consumer, Selection},
    fsd_escrow::{
        CancelReason, Error, EscrowTable, Origin, Phase, SourceRef, close_servers, pair, target,
    },
    object::PipeTable,
    process::{KERNEL_PARENT, ProcessState, ProcessTable, SpawnBinding},
    syscall::Outcome,
};
#[cfg(target_arch = "x86_64")]
mod syscall_fixture;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

#[test]
fn selected_incarnation_survives_reap_and_same_pid_slot_until_lease_retires() {
    let mut processes = ProcessTable::boxed_for_test();
    let launcher = processes.claim(KERNEL_PARENT, 1).unwrap();
    let launcher_pid = processes.entries[launcher].pid;
    processes.entries[launcher].state = ProcessState::Running;
    let constructor = processes
        .claim_with_binding(launcher_pid, 1, u64::MAX - 1, SpawnBinding::ParentBoundV1)
        .unwrap();
    let constructor_pid = processes.entries[constructor].pid;
    processes.entries[constructor].state = ProcessState::Running;
    let child = processes.claim(constructor_pid, 1).unwrap();
    let child_pid = processes.entries[child].pid;
    assert_eq!(
        processes.entries[child].bound_root(),
        Some(processes.entries[constructor].identity())
    );
    let consumer = Consumer::capture(&processes.entries[child], child);
    #[cfg(target_arch = "x86_64")]
    let boot = syscall_fixture::BOOT;
    #[cfg(not(target_arch = "x86_64"))]
    let boot = [7; 16];
    let selected = Selection::Exact {
        boot,
        incarnation: consumer.identity.incarnation,
    };
    assert_eq!(selected.check_boot(Some(boot)), Ok(()));
    assert_eq!(
        selected.check_boot(Some([8; 16])),
        Err(crate::syscall::ERROR_STALE)
    );

    let pipes = Rc::new(RefCell::new(PipeTable::boxed_for_test()));
    let live = Rc::new(Cell::new(0));
    let mut escrow = EscrowTable::new();
    let issuer = escrow.enroll_issuer(10).unwrap();
    let root = escrow.enroll_constructor(issuer, launcher_pid).unwrap();
    let account = escrow
        .associate_account(root, Origin::Remote, constructor_pid)
        .unwrap();
    let mut root_construction = target(launcher_pid, constructor_pid, 899, account);
    let root_lease = escrow
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Remote),
            &mut root_construction,
            6,
            [2; 32],
            90,
        )
        .unwrap();
    escrow
        .finish(
            issuer,
            root_lease,
            root_construction.target(),
            [2; 32],
            91,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    escrow
        .commit(issuer, &root_construction, root_lease, 92, |ends| {
            drop(ends);
            Ok(())
        })
        .unwrap();
    let mut construction = target(constructor_pid, child_pid, 900, account);
    let lease = escrow
        .prepare(
            issuer,
            SourceRef::Lease(root_lease),
            &mut construction,
            7,
            [3; 32],
            100,
        )
        .unwrap();
    let slot = usize::from(lease.slot);
    assert!(escrow.accounting_lease(slot).is_none());
    escrow
        .finish(issuer, lease, construction.target(), [4; 32], 101, || {
            Ok(pair(&pipes, &live))
        })
        .unwrap();
    assert!(escrow.accounting_lease(slot).is_none());
    let ids = escrow
        .status(constructor_pid, 900, lease)
        .unwrap()
        .pipes
        .unwrap();
    let mut owned = None;
    escrow
        .commit(issuer, &construction, lease, 102, |ends| {
            owned = Some(ends);
            processes.entries[child].state = ProcessState::Runnable;
            Ok(())
        })
        .unwrap();
    escrow.record_consumer(lease, consumer.into());
    assert!(selected.includes_process(
        &processes.entries[child],
        child,
        &processes.entries[constructor],
        false
    ));
    assert!(consumer.active(&processes));

    drop(owned);
    processes.entries[child].state = ProcessState::Exited;
    escrow.fence_process(child_pid, Some(account)).unwrap();
    processes.release(child);
    processes.reuse_pid_for_test(child_pid);
    let next = processes.claim(constructor_pid, 1).unwrap();
    let successor = &mut processes.entries[next];
    successor.state = ProcessState::Runnable;
    assert_eq!(next, child);
    assert_eq!(successor.pid, child_pid);
    assert_ne!(successor.incarnation, consumer.identity.incarnation);

    #[cfg(target_arch = "x86_64")]
    {
        use absd_abi::status as abi;
        let rows = syscall_fixture::read_exact(
            &mut processes,
            &escrow,
            constructor,
            consumer.identity.incarnation,
        );
        assert_eq!(rows.len(), 2, "need header plus only the retained lease");
        let word = |row: usize, at: usize| {
            u64::from_le_bytes(rows[row][at * 8..at * 8 + 8].try_into().unwrap())
        };
        assert_eq!(&rows[0][64..80], &boot);
        for (at, expected) in [
            (0, abi::ACCOUNTING_V3),
            (3, 1),
            (13, consumer.identity.incarnation),
            (14, 0),
        ] {
            assert_eq!(word(0, at), expected, "header word {at}");
        }
        for (at, expected) in [
            (0, abi::ACCOUNTING_V3),
            (1, abi::ESCROW_KIND),
            (4, child_pid),
            (5, account.root),
            (6, account.issue),
            (9, u64::from(account.slot)),
            (10, u64::from(lease.slot)),
            (20, consumer.identity.incarnation),
            (28, abi::UNSETTLED_CUSTODY),
            (29, abi::RETIRE_ESCROW),
            (30, lease.issue),
            (31, abi::FSD_ACCOUNT_PAYER),
            (37, abi::AUTH_ESCROW_LEASE),
            (38, lease.issue),
            (39, issuer.process),
            (40, 0),
            (41, issuer.issue),
            (42, 3),
            (43, root_lease.issue),
            (44, u64::from(root_lease.slot)),
            (45, constructor_pid),
        ] {
            assert_eq!(word(1, at), expected, "retained lease word {at}");
        }
    }

    let retained = escrow.accounting_lease(slot).unwrap();
    let retained_consumer = Consumer::from(retained.consumer);
    assert_eq!(retained.reference, lease);
    assert_eq!(retained.account, account);
    assert_eq!(retained_consumer, consumer);
    assert!(!retained_consumer.active(&processes));
    let caller = &mut processes.entries[constructor];
    assert!(selected.includes(retained_consumer, caller, false));
    caller.bound_incarnation += 1;
    assert!(!selected.includes(retained_consumer, caller, false));
    assert!(selected.includes(retained_consumer, caller, true));
    assert!(!selected.includes_process(
        &processes.entries[next],
        next,
        &processes.entries[constructor],
        true
    ));
    assert!(!Selection::All.includes_process(
        &crate::process::Process::EMPTY,
        child,
        &processes.entries[constructor],
        true
    ));

    escrow
        .fence_source(issuer, SourceRef::Lease(lease))
        .unwrap();
    let objects_gone = |_| Ok(ids.iter().all(|&id| pipes.borrow().charge_of(id).is_err()));
    assert_eq!(
        escrow.retire(issuer, lease, true, objects_gone),
        Err(Error::RetirementPending)
    );
    close_servers(&pipes, ids);
    assert_eq!(
        escrow.retire(issuer, lease, false, objects_gone),
        Err(Error::EffectsUnresolved)
    );
    assert!(escrow.accounting_lease(slot).is_some());
    escrow.retire(issuer, lease, true, objects_gone).unwrap();
    assert!(escrow.accounting_lease(slot).is_none());
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        syscall_fixture::read_exact(
            &mut processes,
            &escrow,
            constructor,
            consumer.identity.incarnation,
        )
        .len(),
        1,
        "a retired lease leaves only the exact v3 header",
    );
}

/// diag-231 H1a decision test. A still-Created SPAWN_PARENT_BOUND_V1 root
/// whose constructor is outside the ending set ends (a kill-while-Created
/// shape), and every ending slot is fenced in that turn, as sched_session
/// does. The escrow must not leave the root's lease row Preparing/Ready and
/// fenced: fsd cannot decode that state.
#[test]
fn created_parent_bound_root_ending_alone_never_leaves_a_ready_fenced_row() {
    let mut processes = ProcessTable::boxed_for_test();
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
