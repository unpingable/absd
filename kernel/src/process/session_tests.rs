use super::*;

fn root(table: &mut ProcessTable, parent: u64) -> usize {
    table
        .claim_with_binding(parent, 1, u64::MAX - 1, SpawnBinding::ParentBoundV1)
        .expect("an eight-record root fits")
}

fn member(table: &mut ProcessTable, parent: u64) -> usize {
    table.claim(parent, 1).expect("reserved member fits")
}

#[test]
fn ninth_record_refuses_without_consuming_a_pid_or_slot() {
    // Removing inherited charging would let the ninth claim succeed.
    let mut table = ProcessTable::new();
    let owner = member(&mut table, KERNEL_PARENT);
    let owner_pid = table.entries[owner].pid;
    let root = root(&mut table, owner_pid);
    let pid = table.entries[root].pid;
    for _ in 0..7 {
        member(&mut table, pid);
    }
    let next = table.next_pid;
    assert_eq!(table.account_usage(pid), 8);
    assert_eq!(
        table.claim_with_max_pid(pid, 1, u64::MAX - 1),
        Err(ClaimError::ProcessLimit)
    );
    assert_eq!(table.next_pid, next);
    assert_eq!(table.occupied_count(), 9);
}

#[test]
fn terminal_unreaped_and_created_records_still_hold_their_charge() {
    // Releasing a charge at exit intent would admit another member early.
    let mut table = ProcessTable::new();
    let root = root(&mut table, KERNEL_PARENT);
    let pid = table.entries[root].pid;
    let child = member(&mut table, pid);
    for _ in 0..6 {
        member(&mut table, pid);
    }
    table.entries[child].state = ProcessState::Killed;
    assert_eq!(table.claim(pid, 1), None);
    assert_eq!(table.account_usage(pid), 8);
    table.release(child);
    let replacement = member(&mut table, pid);
    assert_eq!(table.entries[replacement].state, ProcessState::Created);
    assert_eq!(table.account_usage(pid), 8);
    assert_eq!(table.claim(pid, 1), None);
}

#[test]
fn a_descendant_inherits_and_cannot_reset_its_account() {
    let mut table = ProcessTable::new();
    let root = root(&mut table, KERNEL_PARENT);
    let pid = table.entries[root].pid;
    let child = member(&mut table, pid);
    let child_pid = table.entries[child].pid;
    let grandchild = member(&mut table, child_pid);
    assert_eq!(table.entries[grandchild].bound_account, pid);
    assert_eq!(table.account_usage(pid), 3);
    let next = table.next_pid;
    assert_eq!(
        table.claim_with_binding(child_pid, 1, u64::MAX - 1, SpawnBinding::ParentBoundV1),
        Err(ClaimError::AccountReset)
    );
    assert_eq!(table.next_pid, next);
    assert_eq!(table.account_usage(pid), 3);
}

#[test]
fn one_account_cannot_consume_another_accounts_reserved_slots() {
    // A merely local cap passes the ninth test but fails this isolation test.
    let mut table = ProcessTable::new();
    let owner = member(&mut table, KERNEL_PARENT);
    let owner_pid = table.entries[owner].pid;
    let a = root(&mut table, owner_pid);
    let b = root(&mut table, owner_pid);
    let a_pid = table.entries[a].pid;
    let b_pid = table.entries[b].pid;
    for _ in 0..7 {
        member(&mut table, a_pid);
    }
    while table.claim(KERNEL_PARENT, 1).is_some() {}
    assert_eq!(table.occupied_count(), MAX_PROCESSES - 7);
    assert_eq!(table.claim(a_pid, 1), None);
    for _ in 0..7 {
        member(&mut table, b_pid);
    }
    assert_eq!(table.occupied_count(), MAX_PROCESSES);
    assert_eq!(table.account_usage(b_pid), 8);
}

#[test]
fn refused_and_aborted_root_admission_leave_no_reservation() {
    let mut table = ProcessTable::new();
    let root = root(&mut table, KERNEL_PARENT);
    table.unclaim(root);
    for _ in 0..MAX_PROCESSES - 7 {
        member(&mut table, KERNEL_PARENT);
    }
    let next = table.next_pid;
    assert_eq!(
        table.claim_with_binding(KERNEL_PARENT, 1, u64::MAX - 1, SpawnBinding::ParentBoundV1),
        Err(ClaimError::Full)
    );
    assert_eq!(table.next_pid, next);
    for _ in 0..7 {
        member(&mut table, KERNEL_PARENT);
    }
    assert_eq!(table.occupied_count(), MAX_PROCESSES);
}

#[test]
fn abnormal_reclamation_returns_capacity_for_more_than_eight_cycles() {
    let mut table = ProcessTable::new();
    let root = root(&mut table, KERNEL_PARENT);
    let pid = table.entries[root].pid;
    for cycle in 0..64 {
        let child = member(&mut table, pid);
        assert_eq!(table.account_usage(pid), 2);
        match cycle % 3 {
            0 => table.unclaim(child),
            1 => {
                table.entries[child].state = ProcessState::Killed;
                table.release(child);
            }
            _ => {
                table.entries[child].state = ProcessState::Faulted;
                table.release(child);
            }
        }
        assert_eq!(table.account_usage(pid), 1);
    }
    for _ in 0..7 {
        member(&mut table, pid);
    }
    assert_eq!(table.claim(pid, 1), None);
}

#[test]
#[should_panic(expected = "account root still has members")]
fn an_account_anchor_cannot_retire_before_its_members() {
    let mut table = ProcessTable::new();
    let root = root(&mut table, KERNEL_PARENT);
    let pid = table.entries[root].pid;
    member(&mut table, pid);
    table.release(root);
}

#[test]
fn the_parent_bound_flag_selects_real_reserved_root_construction() {
    let mut table = ProcessTable::new();
    let binding = SpawnBinding::from_flags(1 << 34).expect("parent-bound v1 flag");
    let root = table
        .claim_with_binding(0, 1, u64::MAX - 1, binding)
        .unwrap();
    let pid = table.entries[root].pid;
    for _ in 0..7 {
        member(&mut table, pid);
    }
    assert_eq!(
        table.claim_with_max_pid(pid, 1, u64::MAX - 1),
        Err(ClaimError::ProcessLimit)
    );
    assert_eq!(
        SpawnBinding::from_flags((1 << 34) | (1 << 33)),
        Ok(SpawnBinding::ParentBoundV1)
    );
    assert_eq!(SpawnBinding::from_flags(1 << 33), Ok(SpawnBinding::Inherit));
}

#[test]
fn the_crash_record_bit_is_refused_by_every_strict_flag_parser() {
    // spawn, spawn_begin and spawn_construct strip SPAWN_CRASH_RECORD and
    // record it on the child; every other spawn call reaches these parsers
    // with the bit set and refuses it rather than ignoring it (#231).
    use crate::syscall::{ERROR_INVALID, SPAWN_CRASH_RECORD, SPAWN_PARENT_BOUND_V1};
    assert_eq!(
        SpawnBinding::from_flags(SPAWN_CRASH_RECORD),
        Err(ERROR_INVALID)
    );
    assert_eq!(
        SpawnBinding::from_flags(SPAWN_CRASH_RECORD | SPAWN_PARENT_BOUND_V1),
        Err(ERROR_INVALID)
    );
    assert!(crate::fsd_enrollment::construction_binding(SPAWN_CRASH_RECORD).is_err());
}

#[test]
fn unknown_spawn_bits_are_not_ignored_beside_a_known_binding_flag() {
    assert_eq!(
        SpawnBinding::from_flags((1 << 34) | (1 << 63)),
        Err(crate::syscall::ERROR_INVALID)
    );
    assert_eq!(
        SpawnBinding::from_flags(1),
        Err(crate::syscall::ERROR_INVALID)
    );
}
