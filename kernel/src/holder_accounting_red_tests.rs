//! Per-holder accounting obligations (#229). Each test drives the real
//! process table, bound-retirement continuation or frame allocator. O1 and O2
//! were RED at 64de64be and are discharged by slice 1 (sealed accounts hold
//! no idle reservation); O3 is still RED and ignored. Run it with
//! `cargo test -p absd-kernel --lib holder_accounting_red -- --ignored`.
//! Removing an `#[ignore]` is the acceptance step of the slice that
//! discharges the named obligation.
use crate::memory::{FrameAllocator, FrameOwner, PAGE_SIZE};
use crate::process::{
    ClaimError, DrainPhase, KERNEL_PARENT, MAX_PROCESSES, ProcessState, ProcessTable, SpawnBinding,
    StopState,
};
use crate::session_retirement::{Effects, progress};
use crate::syscall::Outcome;

/// The real table and continuation; resource destruction is a no-op because
/// these tests concern record charges and reservations only.
struct Machine {
    table: ProcessTable,
}

impl Machine {
    fn new() -> Self {
        Self {
            table: ProcessTable::new(),
        }
    }

    fn create(&mut self, parent: u64, binding: SpawnBinding) -> (usize, u64) {
        let slot = self
            .table
            .claim_with_binding(parent, 1, u64::MAX - 1, binding)
            .expect("fixture claim");
        self.table.entries[slot].state = ProcessState::Runnable;
        (slot, self.table.entries[slot].pid)
    }

    fn unbound_claims_until_refused(&mut self) -> usize {
        let mut admitted = 0;
        while self.table.claim(KERNEL_PARENT, 1).is_some() {
            admitted += 1;
        }
        admitted
    }
}

impl Effects for Machine {
    fn table(&mut self) -> &mut ProcessTable {
        &mut self.table
    }

    fn drain_resources(&mut self, slot: usize, pid: u64) -> bool {
        let p = &self.table.entries[slot];
        assert_eq!(p.pid, pid);
        assert_eq!(p.pending_end.unwrap().phase, DrainPhase::Draining);
        true
    }

    fn before_reap(&mut self, slot: usize, pid: u64, _published: bool) {
        assert_eq!(self.table.entries[slot].pid, pid);
    }

    fn terminal_ready(&mut self, slot: usize, pid: u64, _outcome: Outcome) {
        assert_eq!(self.table.entries[slot].pid, pid);
    }

    fn spawn_aborted(&mut self, slot: usize, pid: u64) {
        assert_eq!(self.table.entries[slot].pid, pid);
    }
}

/// Obligation O1 (contraction): a closed holder is charged for the records it
/// actually retains, not for its original envelope.
///
/// One session ends normally. Its members are drained and reaped by the
/// kernel continuation; its root is terminal and waits for its parent's
/// `wait`. Two records are occupied and no account can admit a member, so
/// every other record is claimable. At 64de64be the terminal root still withheld
/// its seven idle records (`remaining_bound_reservations` counts any occupied
/// anchor), so only 55 of the 62 empty records could be claimed.
#[test]
fn holder_accounting_red_terminal_root_charges_its_record_not_its_envelope() {
    let mut m = Machine::new();
    let (_, owner) = m.create(KERNEL_PARENT, SpawnBinding::Inherit);
    let (root, root_pid) = m.create(owner, SpawnBinding::ParentBoundV1);
    m.create(root_pid, SpawnBinding::Inherit);
    m.create(root_pid, SpawnBinding::Inherit);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Exited(0), 100));
    progress(&mut m);

    // The session is over: the corpse is the only retained record, and the
    // account is sealed against any further member.
    assert_eq!(m.table.entries[root].outcome(), Some(Outcome::Exited(0)));
    assert_eq!(m.table.account_usage(root_pid), 1);
    assert_eq!(m.table.occupied_count(), 2);
    assert_eq!(
        m.table.claim_with_max_pid(root_pid, 1, u64::MAX - 1),
        Err(ClaimError::ParentClosing)
    );

    let empty = MAX_PROCESSES - m.table.occupied_count();
    assert_eq!(
        m.unbound_claims_until_refused(),
        empty,
        "a sealed account with one retained corpse still withholds idle records"
    );
}

/// Obligation O2 (reclamation and protected headroom): records reclaimed from
/// a sealed account return to the pool; they are not re-reserved for a holder
/// that can never use them, least of all against the unbound owner that has
/// to recover.
///
/// The table is full. A full session is killed while one member is still on
/// another CPU, so the root cannot publish. The continuation reaps the six
/// members that departed: six records are physically empty. At 64de64be each
/// reap lowered the account's usage and so raised its idle reservation by one,
/// and an unbound claim (init restarting a service, sshd spawning a helper) was
/// refused `Full` with six empty records.
#[test]
fn holder_accounting_red_draining_account_does_not_re_reserve_reclaimed_records() {
    let mut m = Machine::new();
    let (_, owner) = m.create(KERNEL_PARENT, SpawnBinding::Inherit);
    let (_, root_pid) = m.create(owner, SpawnBinding::ParentBoundV1);
    let (stuck, stuck_pid) = m.create(root_pid, SpawnBinding::Inherit);
    for _ in 0..6 {
        m.create(root_pid, SpawnBinding::Inherit);
    }
    m.unbound_claims_until_refused();
    assert_eq!(m.table.occupied_count(), MAX_PROCESSES);

    m.table.entries[stuck].claim_cpu(1);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 100));
    // The scheduler publishes the one stop request for the remote CPU.
    assert!(m.table.request_bound_stop(stuck_pid).is_some());
    progress(&mut m);

    // Real reclamation happened and the account is sealed.
    assert_eq!(m.table.occupied_count(), MAX_PROCESSES - 6);
    assert_eq!(m.table.account_usage(root_pid), 2);
    assert_eq!(m.table.entries[stuck].stop, StopState::Requested);
    assert_eq!(
        m.table.claim_with_max_pid(root_pid, 1, u64::MAX - 1),
        Err(ClaimError::ParentClosing)
    );

    assert!(
        m.table.claim_with_max_pid(owner, 1, u64::MAX - 1).is_ok(),
        "six reclaimed records are empty, yet the unbound owner is refused"
    );
}

/// Obligation O3 (backing): a protected reservation names backing in every
/// dimension its use needs. A reserved record without construction frames is
/// a logical budget, not a reservation.
///
/// Two sessions are admitted, each with its eight records reserved. One
/// member of session A maps memory until the allocator refuses, as `map`
/// does one frame at a time inside its heap window. Session B is then inside
/// its own admitted share: its member's record claim succeeds. Today the
/// first allocations of that member's construction (page-table root, kernel
/// stack) are refused, because frames have no holder and no reservation in
/// the default build.
#[test]
#[ignore = "RED #229 O3: a reserved record has no frame backing; one holder takes every frame"]
fn holder_accounting_red_reserved_member_is_constructible_after_a_sibling_fills_memory() {
    let mut table = ProcessTable::new();
    let mut frames = FrameAllocator::new();
    frames.add_usable(PAGE_SIZE, 257 * PAGE_SIZE);
    let mut claim = |parent: u64, binding: SpawnBinding| {
        let slot = table
            .claim_with_binding(parent, 1, u64::MAX - 1, binding)
            .expect("record inside the admitted envelope");
        table.entries[slot].pid
    };
    let owner = claim(KERNEL_PARENT, SpawnBinding::Inherit);
    let a_root = claim(owner, SpawnBinding::ParentBoundV1);
    let b_root = claim(owner, SpawnBinding::ParentBoundV1);
    let a_member = claim(a_root, SpawnBinding::Inherit);

    let mut taken = 0;
    while frames
        .allocate(FrameOwner::UserPage(a_member as u32))
        .is_some()
    {
        taken += 1;
    }
    assert_eq!(taken, 256);
    assert_eq!(frames.frames_owned_by(a_member as u32), 256);

    // B is within its reservation: the record is there.
    let b_member = claim(b_root, SpawnBinding::Inherit);
    let root_table = frames.allocate(FrameOwner::PageTable(b_member as u32));
    let stack = frames.allocate_contiguous(
        crate::layout::KERNEL_STACK_PAGES,
        FrameOwner::KernelStack(b_member as u32),
    );
    assert!(
        root_table.is_some() && stack.is_some(),
        "session B holds a reserved record but cannot construct its member: \
         session A's one process owns all {taken} frames"
    );
}

/// Slice 1's release is safe only if nothing can enter a sealed account once
/// its idle records are back in the pool. A construction staged inside the
/// account at seal is Terminating and can never publish, and no member can be
/// claimed through the root or any member, while an unrelated claim takes the
/// released capacity.
#[test]
fn a_sealed_account_admits_and_publishes_nothing_after_its_reservation_returns() {
    let mut m = Machine::new();
    let (_, owner) = m.create(KERNEL_PARENT, SpawnBinding::Inherit);
    let (_, root_pid) = m.create(owner, SpawnBinding::ParentBoundV1);
    let (_, member_pid) = m.create(root_pid, SpawnBinding::Inherit);
    let staged = m
        .table
        .claim_with_binding(member_pid, 1, u64::MAX - 1, SpawnBinding::Inherit)
        .expect("staged construction inside the account");
    let staged_pid = m.table.entries[staged].pid;
    assert_eq!(m.table.entries[staged].state, ProcessState::Created);
    assert!(m.table.can_publish(staged_pid));

    // Fill every record outside the open envelope: five idle records remain
    // reserved for the account, so an unbound claim is refused.
    m.unbound_claims_until_refused();
    assert_eq!(m.table.occupied_count(), MAX_PROCESSES - 5);

    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 100));
    assert_eq!(m.table.entries[staged].state, ProcessState::Terminating);
    assert!(m.table.entries[staged].pending_end.unwrap().was_created);

    // The five idle records return to the pool at seal.
    let released = m.unbound_claims_until_refused();
    assert_eq!(released, 5);
    assert_eq!(m.table.occupied_count(), MAX_PROCESSES);

    for parent in [root_pid, member_pid, staged_pid] {
        assert_eq!(
            m.table.claim_with_max_pid(parent, 1, u64::MAX - 1),
            Err(ClaimError::ParentClosing)
        );
    }
    assert!(!m.table.can_publish(staged_pid));

    // After the drain the staged record is retired, never published.
    progress(&mut m);
    assert!(m.table.slot_of(staged_pid).is_none());
    assert_eq!(
        m.table.claim_with_max_pid(root_pid, 1, u64::MAX - 1),
        Err(ClaimError::ParentClosing)
    );
}
