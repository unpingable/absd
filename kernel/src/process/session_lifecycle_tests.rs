use super::*;

fn process(table: &mut ProcessTable, parent: u64, binding: SpawnBinding, published: bool) -> usize {
    let index = table
        .claim_with_binding(parent, 1, u64::MAX - 1, binding)
        .unwrap();
    if published {
        table.entries[index].state = ProcessState::Runnable;
    }
    index
}

fn root(table: &mut ProcessTable) -> (usize, u64) {
    let index = process(table, KERNEL_PARENT, SpawnBinding::ParentBoundV1, true);
    (index, table.entries[index].pid)
}

fn drain(table: &mut ProcessTable, pid: u64) {
    assert!(table.take_bound_drain(pid));
    assert!(table.mark_bound_drained(pid));
}

#[test]
fn an_intermediate_close_seals_staging_but_leaves_its_sibling_open() {
    let mut table = ProcessTable::new();
    let (root, root_pid) = root(&mut table);
    let a = process(&mut table, root_pid, SpawnBinding::Inherit, true);
    let b = process(&mut table, root_pid, SpawnBinding::Inherit, true);
    let a_pid = table.entries[a].pid;
    let b_pid = table.entries[b].pid;
    let staged = process(&mut table, a_pid, SpawnBinding::Inherit, false);
    let staged_pid = table.entries[staged].pid;
    assert!(table.can_publish(staged_pid));
    assert!(table.begin_bound_end(a_pid, Outcome::Exited(3), 100));
    assert!(!table.can_publish(staged_pid));
    assert_eq!(table.entries[staged].state, ProcessState::Terminating);
    assert_eq!(
        table.claim_with_max_pid(a_pid, 1, u64::MAX - 1),
        Err(ClaimError::ParentClosing)
    );
    assert!(table.claim(b_pid, 1).is_some());
    assert!(table.entries[root].pending_end.is_none());
    assert!(table.entries[b].pending_end.is_none());
}

#[test]
fn root_closure_seals_all_members_before_another_claim_or_publication() {
    let mut table = ProcessTable::new();
    let (_, root_pid) = root(&mut table);
    let a = process(&mut table, root_pid, SpawnBinding::Inherit, true);
    let a_pid = table.entries[a].pid;
    let staged = process(&mut table, a_pid, SpawnBinding::Inherit, false);
    let staged_pid = table.entries[staged].pid;
    let next = table.next_pid;
    assert!(table.begin_bound_end(root_pid, Outcome::Killed, 50));
    assert_eq!(table.claim(root_pid, 1), None);
    assert_eq!(
        table.claim_with_max_pid(a_pid, 1, u64::MAX - 1),
        Err(ClaimError::ParentClosing)
    );
    assert!(!table.can_publish(staged_pid));
    assert_eq!(table.next_pid, next);
    assert!(table.entries[staged].pending_end.unwrap().was_created);
}

#[test]
fn the_first_outcome_and_deadline_survive_a_later_close() {
    let cases = [
        (Outcome::Exited(3), Outcome::Killed),
        (Outcome::Killed, Outcome::Exited(3)),
        (
            Outcome::Faulted {
                vector: 14,
                address: 0x1234,
                error: 7,
            },
            Outcome::Killed,
        ),
    ];
    for (first, later) in cases {
        let mut table = ProcessTable::new();
        let (index, pid) = root(&mut table);
        assert!(table.begin_bound_end(pid, first, 10));
        assert!(table.begin_bound_end(pid, later, 999));
        let end = table.entries[index].pending_end.unwrap();
        assert_eq!(end.outcome, first);
        assert_eq!(end.deadline, 10);
        assert_eq!(end.phase, DrainPhase::Pending);
        drain(&mut table, pid);
        assert_eq!(table.publish_bound_end(pid), Some(first));
        assert_eq!(table.entries[index].outcome(), Some(first));
        assert!(!table.begin_bound_end(pid, later, 1000));
    }
}

#[test]
fn a_bound_fault_keeps_its_pc_and_any_other_end_has_none() {
    let fault = Outcome::Faulted {
        vector: 14,
        address: 0x1234,
        error: 6,
    };
    for (first, pc) in [
        (fault, 0x40_1a2b),
        (Outcome::Killed, 0),
        (Outcome::Exited(3), 0),
    ] {
        let mut table = ProcessTable::new();
        let (index, pid) = root(&mut table);
        assert!(table.begin_bound_end(pid, first, 10));
        // user_exception records the PC on the faulting entry; a stale value
        // on an entry ending another way must not survive into its record.
        table.entries[index].fault_pc = 0x40_1a2b;
        table.entries[index].crash_regs =
            crate::syscall::CrashRegs::new(crate::syscall::CRASH_ARCH_X86_64, &[7; 20]).unwrap();
        drain(&mut table, pid);
        assert_eq!(table.publish_bound_end(pid), Some(first));
        assert_eq!(table.entries[index].fault_pc, pc);
        // Crash registers likewise survive only a bound fault (#231).
        assert_eq!(table.entries[index].crash_regs.is_none(), pc == 0);
    }
}

#[test]
fn ancestor_closure_does_not_overwrite_an_already_closing_child() {
    let mut table = ProcessTable::new();
    let (_, root_pid) = root(&mut table);
    let child = process(&mut table, root_pid, SpawnBinding::Inherit, true);
    let pid = table.entries[child].pid;
    assert!(table.begin_bound_end(pid, Outcome::Exited(7), 20));
    assert!(table.begin_bound_end(root_pid, Outcome::Killed, 40));
    let end = table.entries[child].pending_end.unwrap();
    assert_eq!(end.outcome, Outcome::Exited(7));
    assert_eq!(end.deadline, 20);
    assert!(table.take_bound_drain(pid));
    assert!(!table.take_bound_drain(pid));
    assert!(table.mark_bound_drained(pid));
    assert!(!table.mark_bound_drained(pid));
}

#[test]
fn stop_observation_cannot_authorize_drain_before_exact_cpu_departure() {
    let mut table = ProcessTable::new();
    let (index, pid) = root(&mut table);
    let claim = table.entries[index].claim_cpu(1);
    assert!(table.begin_bound_end(pid, Outcome::Killed, 100));
    assert!(table.entries[index].is_live());
    assert!(!table.entries[index].is_terminal());
    assert!(!table.entries[index].is_runnable());
    assert!(!table.entries[index].can_wake());
    let record = crate::observation::process_record(&table.entries[index], 7, index);
    assert_eq!(u64::from_le_bytes(record[56..64].try_into().unwrap()), 8);
    assert!(!table.take_bound_drain(pid));
    table.entries[index].stop = StopState::Observed;
    assert!(!table.take_bound_drain(pid));
    let stale = CpuClaim {
        cpu: 1,
        epoch: claim.epoch + 1,
    };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            table.entries[index].depart_cpu(stale);
        }))
        .is_err()
    );
    assert_eq!(table.entries[index].cpu_owner, Some(claim));
    table.entries[index].depart_cpu(claim);
    drain(&mut table, pid);
    assert_eq!(table.publish_bound_end(pid), Some(Outcome::Killed));
    assert!(table.entries[index].is_terminal());
}

#[test]
fn terminal_publication_waits_for_descendant_drain_and_record_reclamation() {
    let mut table = ProcessTable::new();
    let (root, root_pid) = root(&mut table);
    let child = process(&mut table, root_pid, SpawnBinding::Inherit, true);
    let child_pid = table.entries[child].pid;
    let claim = table.entries[child].claim_cpu(1);
    assert!(table.begin_bound_end(root_pid, Outcome::Exited(0), 100));
    drain(&mut table, root_pid);
    assert_eq!(table.publish_bound_end(root_pid), None);
    assert!(!table.entries[root].is_terminal());
    table.entries[child].stop = StopState::Observed;
    table.entries[child].depart_cpu(claim);
    drain(&mut table, child_pid);
    assert_eq!(table.publish_bound_end(child_pid), Some(Outcome::Killed));
    assert_eq!(table.publish_bound_end(root_pid), None);
    assert_eq!(table.account_usage(root_pid), 2);
    table.release(child);
    assert_eq!(table.account_usage(root_pid), 1);
    assert_eq!(table.publish_bound_end(root_pid), Some(Outcome::Exited(0)));
}

#[test]
fn an_unbound_owner_closes_only_its_bound_edges_and_preserves_ordinary_adoption() {
    let mut table = ProcessTable::new();
    let init = process(&mut table, KERNEL_PARENT, SpawnBinding::Inherit, true);
    let init_pid = table.entries[init].pid;
    let owner = process(&mut table, init_pid, SpawnBinding::Inherit, true);
    let owner_pid = table.entries[owner].pid;
    let bound = process(&mut table, owner_pid, SpawnBinding::ParentBoundV1, true);
    let bound_pid = table.entries[bound].pid;
    let nested = process(&mut table, bound_pid, SpawnBinding::Inherit, true);
    let ordinary = process(&mut table, owner_pid, SpawnBinding::Inherit, true);
    assert!(table.begin_bound_end(owner_pid, Outcome::Exited(0), 100));
    assert_eq!(table.entries[owner].state, ProcessState::Terminating);
    assert_eq!(table.entries[bound].state, ProcessState::Terminating);
    assert_eq!(table.entries[nested].state, ProcessState::Terminating);
    assert_eq!(table.entries[ordinary].state, ProcessState::Runnable);
    assert_eq!(table.reparent_children_to_live_init(owner_pid), Some(1));
    assert_eq!(table.entries[ordinary].parent, init_pid);
    assert_eq!(table.entries[bound].parent, owner_pid);
}

#[test]
fn a_closing_init_cannot_acquire_new_ordinary_orphans() {
    let mut table = ProcessTable::new();
    let init = process(&mut table, KERNEL_PARENT, SpawnBinding::Inherit, true);
    let init_pid = table.entries[init].pid;
    process(&mut table, init_pid, SpawnBinding::ParentBoundV1, true);
    let owner = process(&mut table, KERNEL_PARENT, SpawnBinding::Inherit, true);
    let owner_pid = table.entries[owner].pid;
    let child = process(&mut table, owner_pid, SpawnBinding::Inherit, true);
    assert!(table.begin_bound_end(init_pid, Outcome::Exited(0), 100));
    assert_eq!(table.reparent_children_to_live_init(owner_pid), None);
    assert_eq!(table.entries[child].parent, owner_pid);
}

#[test]
fn a_stale_pid_cannot_drain_a_reused_slot_with_the_same_cpu_epoch() {
    let mut table = ProcessTable::new();
    let (_, root_pid) = root(&mut table);
    let child = process(&mut table, root_pid, SpawnBinding::Inherit, true);
    let old_pid = table.entries[child].pid;
    let old_claim = table.entries[child].claim_cpu(1);
    assert!(table.begin_bound_end(old_pid, Outcome::Killed, 10));
    table.entries[child].stop = StopState::Observed;
    table.entries[child].depart_cpu(old_claim);
    drain(&mut table, old_pid);
    assert_eq!(table.publish_bound_end(old_pid), Some(Outcome::Killed));
    table.release(child);
    let replacement = process(&mut table, root_pid, SpawnBinding::Inherit, true);
    assert_eq!(replacement, child);
    let pid = table.entries[replacement].pid;
    let claim = table.entries[replacement].claim_cpu(1);
    assert_eq!(claim, old_claim);
    assert_ne!(pid, old_pid);
    assert!(table.begin_bound_end(pid, Outcome::Killed, 20));
    assert!(!table.take_bound_drain(old_pid));
    assert_eq!(table.entries[replacement].cpu_owner, Some(claim));
    assert!(!table.take_bound_drain(pid));
}

#[test]
fn the_original_absolute_deadline_remains_observable_without_a_waiter() {
    let mut table = ProcessTable::new();
    let (_, pid) = root(&mut table);
    assert!(table.begin_bound_end(pid, Outcome::Exited(3), 10));
    assert!(table.begin_bound_end(pid, Outcome::Killed, 900));
    assert_eq!(table.expired_bound_end(9), None);
    assert_eq!(table.expired_bound_end(10), Some(pid));
    drain(&mut table, pid);
    assert_eq!(table.publish_bound_end(pid), Some(Outcome::Exited(3)));
    assert_eq!(table.expired_bound_end(900), None);
}

#[test]
#[should_panic(expected = "release of closing process")]
fn a_closing_record_cannot_be_freed_by_an_unrelated_release_path() {
    let mut table = ProcessTable::new();
    let (index, pid) = root(&mut table);
    assert!(table.begin_bound_end(pid, Outcome::Killed, 10));
    table.release(index);
}

#[test]
fn a_bound_stop_pins_the_exact_claim_without_reissuing_or_rewriting_the_end() {
    let mut table = ProcessTable::new();
    let (slot, pid) = root(&mut table);
    let claim = table.entries[slot].claim_cpu(1);
    assert!(table.begin_bound_end(pid, Outcome::Exited(3), 100));
    assert_eq!(table.request_bound_stop(pid), Some((slot, claim)));
    assert_eq!(table.entries[slot].stop, StopState::Requested);
    assert_eq!(
        table.entries[slot].pending_end.unwrap().stop_claim,
        Some(claim)
    );
    assert_eq!(table.request_bound_stop(pid), None);
    assert_eq!(
        table.entries[slot].pending_end.unwrap().outcome,
        Outcome::Exited(3)
    );
    assert_eq!(table.entries[slot].pending_end.unwrap().deadline, 100);
    table.entries[slot].stop = StopState::Observed;
    table.entries[slot].depart_cpu(claim);
    assert_eq!(table.request_bound_stop(pid), None);
    assert_eq!(
        table.entries[slot].pending_end.unwrap().stop_claim,
        Some(claim)
    );
}

#[test]
fn an_owned_terminating_record_retains_its_execution_claim_until_departure() {
    let mut table = ProcessTable::new();
    let (slot, pid) = root(&mut table);
    let claim = table.entries[slot].claim_cpu(1);
    assert!(table.entries[slot].has_execution_claim());
    assert!(table.begin_bound_end(pid, Outcome::Killed, 100));
    assert!(table.entries[slot].has_execution_claim());
    table.entries[slot].stop = StopState::Observed;
    table.entries[slot].depart_cpu(claim);
    assert!(!table.entries[slot].has_execution_claim());
}

#[test]
fn staged_rollback_defers_to_the_single_kernel_drain_after_closure() {
    let mut table = ProcessTable::new();
    let (_, root_pid) = root(&mut table);
    let child = process(&mut table, root_pid, SpawnBinding::Inherit, false);
    let pid = table.entries[child].pid;
    assert!(!table.unpublished_retired_or_closing(pid));
    assert!(table.begin_bound_end(root_pid, Outcome::Killed, 10));
    assert!(table.unpublished_retired_or_closing(pid));
    assert_eq!(table.account_usage(root_pid), 2);
    assert_eq!(
        table.entries[child].pending_end.unwrap().phase,
        DrainPhase::Pending
    );
}

#[test]
fn end_intent_scope_and_independent_children_retain_first_deadline() {
    let mut table = ProcessTable::new();
    let plain = process(&mut table, KERNEL_PARENT, SpawnBinding::Inherit, true);
    let plain_pid = table.entries[plain].pid;
    assert!(!table.has_bound_end_scope(plain_pid));
    let (_, parent) = root(&mut table);
    let a = process(&mut table, parent, SpawnBinding::Inherit, true);
    let b = process(&mut table, parent, SpawnBinding::Inherit, true);
    let (a_pid, b_pid) = (table.entries[a].pid, table.entries[b].pid);
    assert!(table.has_bound_end_scope(a_pid));
    assert!(table.has_bound_end_scope(b_pid));
    assert!(!table.has_bound_end_scope(u64::MAX));
    assert!(table.begin_bound_end(a_pid, Outcome::Killed, 100));
    assert!(table.begin_bound_end(b_pid, Outcome::Killed, 110));
    assert!(table.begin_bound_end(a_pid, Outcome::Exited(4), 900));
    assert_eq!(table.entries[a].pending_end.unwrap().deadline, 100);
    assert_eq!(
        table.entries[a].pending_end.unwrap().outcome,
        Outcome::Killed
    );
    assert_eq!(table.entries[b].pending_end.unwrap().deadline, 110);
    assert_eq!(table.entries[a].state, ProcessState::Terminating);
    assert_eq!(table.entries[b].state, ProcessState::Terminating);
    table.entries[plain].state = ProcessState::Exited;
    assert!(!table.has_bound_end_scope(plain_pid));
    table.entries[b].state = ProcessState::Killed;
    table.entries[b].pending_end = None;
    assert!(table.has_bound_end_scope(b_pid));
}
