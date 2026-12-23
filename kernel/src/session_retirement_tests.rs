//! The real continuation/table execute here. Physical frame destruction is
//! replaced by a resource-ownership set; these tests do not prove hardware
//! departure, which still requires the actual scheduler and native CPUs.
use super::*;
use crate::process::{DrainPhase, ProcessState, SpawnAbort, SpawnBinding, StopState};
use std::collections::BTreeSet;
use std::vec::Vec;

struct Machine {
    table: std::boxed::Box<ProcessTable>,
    resources: BTreeSet<u64>,
    published: Vec<(u64, Outcome)>,
    /// #231: `SPAWN ABORTED` records, in order.
    aborted: Vec<u64>,
    /// Record contract 3: every end record (terminal or abort), in order.
    journal: Vec<u64>,
    /// Record contract 2/3: every SPAWN/USER/BOUND line, in emission order,
    /// from the same formatters the kernel writes with.
    lines: Vec<std::string::String>,
}

impl Machine {
    fn new() -> Self {
        Self {
            table: ProcessTable::boxed_for_test(),
            resources: BTreeSet::new(),
            published: Vec::new(),
            aborted: Vec::new(),
            journal: Vec::new(),
            lines: Vec::new(),
        }
    }

    fn create(&mut self, parent: u64, binding: SpawnBinding, published: bool) -> (usize, u64) {
        let slot = self
            .table
            .claim_with_binding(parent, 1, u64::MAX - 1, binding)
            .unwrap();
        let pid = self.table.entries[slot].pid;
        self.resources.insert(pid);
        if published {
            self.table.entries[slot].state = ProcessState::Runnable;
            self.line(crate::kernel_record::spawn_ok(pid, parent, "image"));
            let entry = self.table.entries[slot];
            self.line(crate::kernel_record::spawn_binding(
                entry.identity(),
                entry.bound_root(),
            ));
        }
        (slot, pid)
    }

    fn line(&mut self, line: crate::kernel_record::Line) {
        self.lines.push(line.as_str().into());
    }

    /// The exit syscall's effect, as the kernel arm applies it: whether it is
    /// the first end is read before a bound exit latches through the bound end.
    fn exit(&mut self, slot: usize, status: i32) {
        if self.table.entries[slot].bound_account != 0 {
            let pid = self.table.entries[slot].pid;
            self.table.begin_bound_end(pid, Outcome::Exited(status), 10);
        }
        let exit = self.table.exit(slot, status);
        if let Some(line) = exit.record {
            self.line(line);
        }
        if let Some(line) = exit.cause {
            self.line(line);
        }
    }

    /// A user fault's effect, as the kernel fault path applies it: a bound
    /// fault latches through the bound end first; records only if due.
    fn fault(&mut self, slot: usize, vector: u64, pc: Option<u64>) {
        let pid = self.table.entries[slot].pid;
        let outcome = Outcome::Faulted {
            vector,
            address: 0x1000,
            error: 4,
        };
        if self.table.entries[slot].bound_account != 0 {
            self.table.begin_bound_end(pid, outcome, 10);
        }
        let fault = self.table.fault(slot, vector, 0x1000, 4);
        if fault.recorded {
            let lines = &mut self.lines;
            crate::kernel_record::write_user_fault(pid, vector, 0x1000, 4, pc, |text| {
                lines.push(text.into())
            });
            if let Some(line) = fault.cause {
                self.line(line);
            }
        }
    }

    /// A construction refusal, as `spawn_from_budget` ends one.
    fn refuse(&mut self, slot: usize) {
        let lines = &mut self.lines;
        self.table.refuse_construction(slot, |child| {
            let line = crate::kernel_record::spawn_aborted(
                child.pid,
                child.parent,
                "image",
                SpawnAbort::Abandoned,
            );
            lines.push(line.as_str().into());
            let line = crate::kernel_record::spawn_binding(child.identity(), child.bound_root());
            lines.push(line.as_str().into());
        });
    }

    /// The exit syscall exactly as the kernel arm begins it: the bound end is
    /// tried for every process, so one that still holds a bound child's
    /// record (the parent of a bound root) ends through it too.
    fn exit_as_kernel(&mut self, slot: usize, status: i32) {
        let pid = self.table.entries[slot].pid;
        self.table.begin_bound_end(pid, Outcome::Exited(status), 10);
        let exit = self.table.exit(slot, status);
        if let Some(line) = exit.record {
            self.line(line);
        }
        if let Some(line) = exit.cause {
            self.line(line);
        }
    }

    /// The cause text a member of `root`'s subtree records when the root's
    /// end seals it.
    fn table_identity_of_cause(&self, member: u64) -> std::string::String {
        let slot = self.table.slot_of(member).unwrap();
        let parent = self.table.slot_of(self.table.entries[slot].parent).unwrap();
        let root = self.table.entries[parent];
        std::format!(
            "cause=subtree origin={} origin_incarnation={}",
            root.pid,
            root.incarnation
        )
    }

    fn depart(&mut self, slot: usize) {
        let claim = self.table.entries[slot].cpu_owner.unwrap();
        self.table.entries[slot].stop = StopState::Observed;
        self.table.entries[slot].depart_cpu(claim);
    }
}

impl Effects for Machine {
    fn table(&mut self) -> &mut ProcessTable {
        &mut self.table
    }

    fn drain_resources(&mut self, slot: usize, pid: u64) -> bool {
        let p = &self.table.entries[slot];
        assert_eq!(p.pid, pid);
        assert!(p.cpu_owner.is_none());
        assert_eq!(p.state, ProcessState::Terminating);
        assert_eq!(p.pending_end.unwrap().phase, DrainPhase::Draining);
        assert!(self.resources.remove(&pid), "resources drained twice");
        true
    }

    fn before_reap(&mut self, slot: usize, pid: u64, _published: bool) {
        assert_eq!(self.table.entries[slot].pid, pid);
        assert!(self.table.entries[slot].is_terminal());
        assert!(!self.resources.contains(&pid));
    }

    fn terminal_ready(&mut self, slot: usize, pid: u64, outcome: Outcome) {
        assert_eq!(self.table.entries[slot].pid, pid);
        assert_eq!(self.table.entries[slot].outcome(), Some(outcome));
        assert!(self.table.bound_child_record(pid).is_none());
        assert!(!self.resources.contains(&pid));
        assert!(
            !self.aborted.contains(&pid),
            "BOUND END TERMINAL after SPAWN ABORTED"
        );
        assert_eq!(
            self.table.entries[slot].end_outcome(),
            Some(outcome),
            "a terminal record reports the one end outcome"
        );
        self.published.push((pid, outcome));
        self.journal.push(pid);
        let entry = self.table.entries[slot];
        // The kernel's own writer, with a recording sink.
        crate::kernel_record::write_bound_end(&entry, outcome, |text| self.lines.push(text.into()));
    }

    fn spawn_aborted(&mut self, slot: usize, pid: u64) {
        let p = &self.table.entries[slot];
        assert_eq!(p.pid, pid);
        assert!(p.is_terminal());
        assert!(!self.resources.contains(&pid));
        assert!(
            !self.published.iter().any(|(done, _)| *done == pid),
            "SPAWN ABORTED after BOUND END TERMINAL"
        );
        assert!(!self.aborted.contains(&pid), "second SPAWN ABORTED");
        self.aborted.push(pid);
        self.journal.push(pid);
        let entry = &self.table.entries[slot];
        let line =
            crate::kernel_record::spawn_aborted(pid, entry.parent, "image", SpawnAbort::BoundEnd);
        let binding = crate::kernel_record::spawn_binding(entry.identity(), entry.bound_root());
        self.line(line);
        self.line(binding);
    }
}

/// The kernel's publication sequence over this machine's table.
impl crate::spawn_transition::PublishEffects for Machine {
    fn table(&mut self) -> &mut ProcessTable {
        &mut self.table
    }
    fn prepare(&mut self, _index: usize) {}
    fn spawn_ok(&mut self, index: usize) {
        let p = &self.table.entries[index];
        let line = crate::kernel_record::spawn_ok(p.pid, p.parent, "image");
        self.line(line);
    }
}

#[test]
fn parent_terminal_callback_waits_for_all_claimed_descendants_to_depart() {
    let mut m = Machine::new();
    let (root, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (child, child_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    let (grandchild, grandchild_pid) = m.create(child_pid, SpawnBinding::Inherit, true);
    m.table.entries[child].claim_cpu(1);
    m.table.entries[grandchild].claim_cpu(0);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Exited(4), 100));
    progress(&mut m);
    assert_eq!(m.table.entries[root].outcome(), None);
    assert!(!m.resources.contains(&root_pid));
    assert!(m.resources.contains(&child_pid));
    assert!(m.resources.contains(&grandchild_pid));
    assert!(m.published.is_empty());

    m.depart(grandchild);
    progress(&mut m);
    assert_eq!(m.table.entries[root].outcome(), None);
    assert_eq!(m.table.account_usage(root_pid), 3);
    assert!(!m.resources.contains(&grandchild_pid));

    m.depart(child);
    progress(&mut m);
    assert_eq!(m.table.entries[root].outcome(), Some(Outcome::Exited(4)));
    assert_eq!(m.table.slot_of(child_pid), None);
    assert_eq!(m.table.slot_of(grandchild_pid), None);
    assert_eq!(m.table.account_usage(root_pid), 1);
    assert!(m.resources.is_empty());
    assert_eq!(m.published.last(), Some(&(root_pid, Outcome::Exited(4))));
    assert_eq!(progress(&mut m), 0);
}

#[test]
fn caller_loss_after_the_last_ack_does_not_cancel_kernel_owned_progress() {
    let mut m = Machine::new();
    let (owner, owner_pid) = m.create(0, SpawnBinding::Inherit, true);
    let (_, root_pid) = m.create(owner_pid, SpawnBinding::ParentBoundV1, true);
    let (child, child_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    m.table.entries[child].claim_cpu(1);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    m.depart(child);
    // No userspace caller or StopFence continuation survives this close.
    assert!(m.table.begin_bound_end(owner_pid, Outcome::Exited(9), 50));
    progress(&mut m);
    assert_eq!(m.table.entries[owner].outcome(), Some(Outcome::Exited(9)));
    assert_eq!(m.table.slot_of(root_pid), None);
    assert_eq!(m.table.slot_of(child_pid), None);
    assert!(m.resources.is_empty());
    assert_eq!(m.table.occupied_count(), 1);
}

#[test]
fn asynchronous_created_retirement_neither_publishes_nor_reuses_the_old_pid() {
    let mut m = Machine::new();
    let (root, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (_, staged_pid) = m.create(root_pid, SpawnBinding::Inherit, false);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    progress(&mut m);
    assert_eq!(m.table.entries[root].outcome(), Some(Outcome::Killed));
    assert_eq!(m.table.slot_of(staged_pid), None);
    assert_eq!(m.published, vec![(root_pid, Outcome::Killed)]);
    assert_eq!(m.aborted, vec![staged_pid]);
    m.table.release(root);
    let (_, replacement_pid) = m.create(0, SpawnBinding::Inherit, true);
    assert!(replacement_pid > staged_pid);
    assert!(!m.table.take_bound_drain(staged_pid));
    assert!(m.table.unpublished_retired_or_closing(staged_pid));
    assert!(!m.table.unpublished_retired_or_closing(replacement_pid));
}

/// Observation across the killed-Created chain: the ended row stays
/// unpublished until it is reaped, the reaped PID is not handed back, and the
/// next published process is a different PID with a different incarnation
/// (word 20).
#[test]
fn killed_created_row_stays_unpublished_and_its_pid_is_not_reused() {
    use crate::observation::{INCARNATION_WORD, process_record};
    let incarnation = |p: &crate::process::Process| {
        let record = process_record(p, 0, 0);
        u64::from_le_bytes(
            record[INCARNATION_WORD * 8..INCARNATION_WORD * 8 + 8]
                .try_into()
                .unwrap(),
        )
    };
    let mut m = Machine::new();
    let (root, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (staged, staged_pid) = m.create(root_pid, SpawnBinding::Inherit, false);
    assert!(!m.table.entries[staged].published());
    let staged_incarnation = incarnation(&m.table.entries[staged]);
    assert_ne!(staged_incarnation, 0);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    let ending = m.table.entries[staged];
    assert!(ending.pending_end.is_some_and(|end| end.was_created));
    assert!(!ending.published(), "ended-from-Created row");
    assert_eq!(incarnation(&ending), staged_incarnation);
    assert!(m.table.entries[root].published());
    progress(&mut m);
    assert_eq!(m.aborted, vec![staged_pid]);
    assert_eq!(m.table.slot_of(staged_pid), None);
    m.table.release(root);
    let (later, later_pid) = m.create(0, SpawnBinding::Inherit, false);
    assert_eq!(crate::spawn_transition::publish(&mut m, later_pid), later);
    assert_ne!(
        later_pid, staged_pid,
        "a retired Created PID is never rewound"
    );
    assert!(m.table.entries[later].published());
    assert_ne!(incarnation(&m.table.entries[later]), staged_incarnation);
}

#[test]
fn a_closed_account_does_not_prevent_an_unrelated_reserved_account_from_running() {
    let mut m = Machine::new();
    let (_, a_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (_, b_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (child, child_pid) = m.create(a_pid, SpawnBinding::Inherit, true);
    m.table.entries[child].claim_cpu(1);
    assert!(m.table.begin_bound_end(a_pid, Outcome::Killed, 10));
    progress(&mut m);
    for _ in 0..7 {
        m.create(b_pid, SpawnBinding::Inherit, true);
    }
    assert_eq!(m.table.account_usage(b_pid), 8);
    assert_eq!(m.table.slot_of(child_pid), Some(child));
    m.depart(child);
    progress(&mut m);
    assert_eq!(m.table.slot_of(child_pid), None);
    assert_eq!(m.table.account_usage(b_pid), 8);
    assert_eq!(m.table.account_usage(a_pid), 1);
}

#[test]
fn seventy_abnormal_cycles_restore_capacity_and_reject_stale_claims() {
    let mut m = Machine::new();
    let (owner, owner_pid) = m.create(0, SpawnBinding::Inherit, true);
    for cycle in 0..70 {
        let (root, pid) = m.create(owner_pid, SpawnBinding::ParentBoundV1, true);
        let (child, child_pid) = m.create(pid, SpawnBinding::Inherit, true);
        let claim = m.table.entries[child].claim_cpu((cycle % 2) as u8);
        let first = match cycle % 3 {
            0 => Outcome::Killed,
            1 => Outcome::Exited(7),
            _ => Outcome::Faulted {
                vector: 14,
                address: 4096,
                error: 6,
            },
        };
        assert!(m.table.begin_bound_end(pid, first, 100));
        assert!(m.table.begin_bound_end(pid, Outcome::Killed, 200));
        assert!(m.table.request_bound_stop(child_pid).is_some());
        progress(&mut m);
        assert_eq!(m.table.entries[root].outcome(), None);
        assert_eq!(m.table.entries[root].pending_end.unwrap().deadline, 100);
        let stale = crate::process::CpuClaim {
            epoch: claim.epoch + 1,
            ..claim
        };
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                m.table.entries[child].depart_cpu(stale);
            }))
            .is_err()
        );
        assert_eq!(m.table.entries[child].cpu_owner, Some(claim));
        m.depart(child);
        progress(&mut m);
        assert_eq!(m.table.entries[root].outcome(), Some(first));
        assert!(m.table.slot_of(child_pid).is_none());
        m.table.release(root);
        assert_eq!(m.table.occupied_count(), 1);
        assert_eq!(m.resources, BTreeSet::from([owner_pid]));
        assert_eq!(m.table.entries[owner].pid, owner_pid);
    }
}

#[test]
fn close_publication_and_exit_kill_orders_match_the_first_intent() {
    for publish_first in [false, true] {
        for kill_first in [false, true] {
            let mut m = Machine::new();
            let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
            let (child, child_pid) = m.create(root_pid, SpawnBinding::Inherit, false);
            assert!(m.table.can_publish(child_pid));
            if publish_first {
                m.table.entries[child].state = ProcessState::Runnable;
            }
            let first = if kill_first {
                Outcome::Killed
            } else {
                Outcome::Exited(9)
            };
            let second = if kill_first {
                Outcome::Exited(9)
            } else {
                Outcome::Killed
            };
            assert!(m.table.begin_bound_end(child_pid, first, 90));
            assert!(!m.table.can_publish(child_pid));
            assert!(m.table.begin_bound_end(child_pid, second, 200));
            progress(&mut m);
            if publish_first {
                assert_eq!(m.table.entries[child].outcome(), Some(first));
                assert!(m.published.contains(&(child_pid, first)));
            } else {
                assert!(m.table.slot_of(child_pid).is_none());
                assert!(!m.published.iter().any(|(pid, _)| *pid == child_pid));
            }
        }
    }
}

/// #231 (pid 916): a child killed while still `starting` ends with exactly one
/// record, `SPAWN ABORTED reason=bound-end`, and the abort path stays out.
#[test]
fn a_created_bound_child_gets_one_aborted_record_and_no_terminal() {
    let mut m = Machine::new();
    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (_, shell_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    let (_, starting_pid) = m.create(shell_pid, SpawnBinding::Inherit, false);
    assert_eq!(
        m.table.spawn_abort_reason(starting_pid),
        Some(SpawnAbort::Abandoned)
    );
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    // The spawner's staged discard runs after this; it must not abort again.
    assert_eq!(m.table.spawn_abort_reason(starting_pid), None);
    progress(&mut m);
    assert_eq!(m.aborted, vec![starting_pid]);
    assert!(m.published.contains(&(shell_pid, Outcome::Killed)));
    assert!(m.published.contains(&(root_pid, Outcome::Killed)));
    assert!(!m.published.iter().any(|(pid, _)| *pid == starting_pid));
    assert_eq!(m.table.slot_of(starting_pid), None);
    assert_eq!(m.table.spawn_abort_reason(starting_pid), None);
    progress(&mut m);
    assert_eq!(m.aborted, vec![starting_pid]);
}

/// #231: outside bound retirement the abort path names why, once.
#[test]
fn the_abort_path_reason_follows_the_spawner_and_is_given_once() {
    let mut m = Machine::new();
    let (spawner, spawner_pid) = m.create(0, SpawnBinding::Inherit, true);
    let (child, child_pid) = m.create(spawner_pid, SpawnBinding::Inherit, false);
    assert_eq!(
        m.table.spawn_abort_reason(child_pid),
        Some(SpawnAbort::Abandoned)
    );
    m.table.entries[spawner].state = ProcessState::Killed;
    assert_eq!(
        m.table.spawn_abort_reason(child_pid),
        Some(SpawnAbort::Drained)
    );
    m.table.unclaim(child);
    assert_eq!(m.table.spawn_abort_reason(child_pid), None);
    assert_eq!(m.table.spawn_abort_reason(u64::MAX - 2), None);
    assert!(m.aborted.is_empty() && m.published.is_empty());
}

#[test]
fn spawn_abort_words_are_the_documented_closed_set() {
    let words: Vec<_> = [
        SpawnAbort::BoundEnd,
        SpawnAbort::Drained,
        SpawnAbort::Abandoned,
    ]
    .iter()
    .map(|reason| reason.word())
    .collect();
    assert_eq!(words, ["bound-end", "drained", "abandoned"]);
}

// Record contract (docs/OPERATOR-OBSERVATIONS.md). These assert outcomes, not
// the lock or dispatch gate that enforce them today.

/// Contract 1: the first latched end is the one outcome; a later exit neither
/// changes it nor earns a `USER EXIT`.
#[test]
fn the_first_latched_end_is_the_only_outcome_and_a_later_exit_records_nothing() {
    let mut m = Machine::new();
    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (child, child_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    assert_eq!(m.table.entries[child].end_outcome(), None);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    assert_eq!(m.table.entries[child].end_outcome(), Some(Outcome::Killed));
    // The child's own exit arrives late: the kill stays its outcome.
    m.table.begin_bound_end(child_pid, Outcome::Exited(0), 10);
    assert!(!m.table.latch_exit(child, 0));
    assert_eq!(m.table.entries[child].end_outcome(), Some(Outcome::Killed));
    assert!(!m.table.entries[child].exit_recorded_as(0));
    progress(&mut m);
    assert!(m.published.contains(&(child_pid, Outcome::Killed)));
    assert!(
        !m.published
            .iter()
            .any(|(_, outcome)| matches!(outcome, Outcome::Exited(_)))
    );
}

/// Contract 1, unbound: an exit fixes `exited` only when nothing ended first.
#[test]
fn an_unbound_exit_is_recorded_only_as_its_own_outcome() {
    let mut m = Machine::new();
    let (index, _) = m.create(0, SpawnBinding::Inherit, true);
    assert!(m.table.latch_exit(index, 3));
    assert!(m.table.entries[index].exit_recorded_as(3));
    assert!(!m.table.entries[index].exit_recorded_as(4));
    assert!(
        !m.table.latch_exit(index, 4),
        "a second end does not replace the first"
    );
    assert_eq!(
        m.table.entries[index].end_outcome(),
        Some(Outcome::Exited(3))
    );
    let (killed, _) = m.create(0, SpawnBinding::Inherit, true);
    m.table.entries[killed].state = ProcessState::Killed;
    assert!(!m.table.latch_exit(killed, 0));
    assert!(!m.table.entries[killed].exit_recorded_as(0));
}

/// Contract 2 (own order): no terminal record before that process's end is
/// latched, and exactly one after.
#[test]
fn no_end_record_precedes_the_end_and_each_process_gets_one() {
    let mut m = Machine::new();
    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (_, child_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    progress(&mut m);
    assert!(m.journal.is_empty());
    assert!(m.table.begin_bound_end(root_pid, Outcome::Exited(0), 10));
    progress(&mut m);
    progress(&mut m);
    let mut ended = m.journal.clone();
    ended.sort_unstable();
    assert_eq!(ended, [root_pid, child_pid]);
}

/// Contract 3: a root's terminal record follows the terminal or abort record
/// of every bound descendant.
#[test]
fn a_root_terminal_follows_every_bound_descendant_record() {
    let mut m = Machine::new();
    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (_, shell) = m.create(root_pid, SpawnBinding::Inherit, true);
    let (_, compiler) = m.create(shell, SpawnBinding::Inherit, true);
    let (_, starting) = m.create(shell, SpawnBinding::Inherit, false);
    let (_, sibling) = m.create(root_pid, SpawnBinding::Inherit, true);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    progress(&mut m);
    let position = |pid| m.journal.iter().position(|seen| *seen == pid).unwrap();
    for descendant in [shell, compiler, starting, sibling] {
        assert!(
            position(descendant) < position(root_pid),
            "pid {descendant} after its root"
        );
    }
    assert!(position(compiler) < position(shell));
    assert!(position(starting) < position(shell));
    assert_eq!(m.journal.last(), Some(&root_pid));
}

/// Contract 3: a child's `SPAWN OK` follows its parent's.
#[test]
fn a_child_cannot_publish_before_its_parent() {
    let mut m = Machine::new();
    let (parent, parent_pid) = m.create(0, SpawnBinding::Inherit, false);
    let (_, child_pid) = m.create(parent_pid, SpawnBinding::Inherit, false);
    assert!(!m.table.can_publish(child_pid));
    m.table.entries[parent].state = ProcessState::Runnable;
    assert!(m.table.can_publish(child_pid));
}

/// Record contract 2: per pid, its records run spawn, then exit or kill, then
/// terminal, each at most once. Returns (pid, rank) in emission order.
fn assert_each_process_in_its_own_order(lines: &[std::string::String]) {
    let mut last: std::collections::BTreeMap<u64, u8> = std::collections::BTreeMap::new();
    for line in lines {
        assert!(
            line.ends_with('\n') && line.matches('\n').count() == 1,
            "not one line: {line:?}"
        );
        let (rank, rest) = if let Some(rest) = line.strip_prefix("SPAWN OK pid=") {
            (0, rest)
        } else if let Some(rest) = line.strip_prefix("SPAWN ABORTED pid=") {
            (0, rest)
        } else if let Some(rest) = line.strip_prefix("SPAWN BINDING pid=") {
            (1, rest)
        } else if let Some(rest) = line
            .strip_prefix("USER EXIT pid=")
            .or_else(|| line.strip_prefix("USER KILLED pid="))
            .or_else(|| line.strip_prefix("USER FAULT pid="))
        {
            (2, rest)
        } else if let Some(rest) = line.strip_prefix("USER FAULT PC pid=") {
            (3, rest)
        } else if let Some(rest) = line
            .strip_prefix("BOUND END CAUSE pid=")
            .or_else(|| line.strip_prefix("USER END CAUSE pid="))
        {
            (4, rest)
        } else if let Some(rest) = line.strip_prefix("BOUND END TERMINAL pid=") {
            (5, rest)
        } else {
            panic!("unknown record {line:?}")
        };
        let pid: u64 = rest
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap();
        if let Some(previous) = last.insert(pid, rank) {
            assert!(
                previous < rank,
                "pid {pid}: {line:?} after a record of rank {previous}"
            );
        }
    }
}

fn line_index(lines: &[std::string::String], prefix: &str) -> usize {
    lines
        .iter()
        .position(|line| {
            line.starts_with(prefix)
                && line[prefix.len()..].starts_with(|c: char| !c.is_ascii_digit())
        })
        .unwrap_or_else(|| panic!("no record {prefix:?} in {lines:?}"))
}

/// Contract 2 (Kimi REJECT on bf103e5d): a killed bound member's kill record
/// precedes its terminal record, for every member and the root.
#[test]
fn a_killed_member_writes_its_kill_before_its_terminal() {
    let mut m = Machine::new();
    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (_, shell) = m.create(root_pid, SpawnBinding::Inherit, true);
    let (_, make) = m.create(shell, SpawnBinding::Inherit, true);
    let (_, starting) = m.create(make, SpawnBinding::Inherit, false);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    progress(&mut m);
    assert_each_process_in_its_own_order(&m.lines);
    for pid in [root_pid, shell, make] {
        let kill = line_index(&m.lines, &std::format!("USER KILLED pid={pid}"));
        let terminal = line_index(&m.lines, &std::format!("BOUND END TERMINAL pid={pid}"));
        let cause = line_index(&m.lines, &std::format!("BOUND END CAUSE pid={pid}"));
        assert!(
            kill + 1 == cause && cause + 1 == terminal,
            "pid {pid}: kill at {kill}, cause at {cause}, terminal at {terminal}"
        );
    }
    let aborted = line_index(&m.lines, &std::format!("SPAWN ABORTED pid={starting}"));
    let make_spawn = line_index(&m.lines, &std::format!("SPAWN OK pid={make}"));
    assert!(
        make_spawn < aborted,
        "a child's spawn record follows its parent's SPAWN OK"
    );
    let root_terminal = line_index(&m.lines, &std::format!("BOUND END TERMINAL pid={root_pid}"));
    assert!(
        m.lines[root_terminal + 1..].is_empty(),
        "the root's terminal record is the last"
    );
}

/// Contract 1/2 through the exit syscall's own effect (`ProcessTable::exit`):
/// an unbound exit really latches and writes one `USER EXIT`; a bound exit
/// writes it before its terminal; a late exit after a kill writes nothing.
#[test]
fn the_exit_syscall_effect_latches_and_records_only_its_own_outcome() {
    let mut m = Machine::new();
    let (unbound, unbound_pid) = m.create(0, SpawnBinding::Inherit, true);
    let exit = m.table.exit(unbound, 3);
    assert!(exit.fixed, "an unbound exit fixes its outcome");
    assert_eq!(
        m.table.entries[unbound].end_outcome(),
        Some(Outcome::Exited(3))
    );
    assert_eq!(
        exit.record
            .map(|line| std::string::String::from(line.as_str()))
            .as_deref(),
        Some(std::format!("USER EXIT pid={unbound_pid} status=3\n").as_str())
    );
    let again = m.table.exit(unbound, 4);
    assert!(
        !again.fixed && again.record.is_none(),
        "a second exit neither latches nor records"
    );

    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (member, member_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    m.exit(member, 0);
    let (late, late_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    m.exit(late, 0);
    assert!(!m.table.exit(late, 0).fixed);
    progress(&mut m);
    progress(&mut m);
    assert_each_process_in_its_own_order(&m.lines);
    assert!(
        line_index(&m.lines, &std::format!("USER EXIT pid={member_pid}"))
            < line_index(
                &m.lines,
                &std::format!("BOUND END TERMINAL pid={member_pid}")
            )
    );
    assert!(
        !m.lines
            .iter()
            .any(|line| line.starts_with(&std::format!("USER EXIT pid={late_pid} ")))
    );
}

/// Contract 3, abort half: no `SPAWN ABORTED` for a child whose parent never
/// published. The kernel's only claim site is a spawn made by the running
/// parent or by the kernel, so this state is unreachable; the lib refuses to
/// record it on both lib paths rather than write it out of order.
#[test]
#[should_panic(expected = "SPAWN ABORTED before its parent's SPAWN OK")]
fn a_bound_end_never_records_an_abort_before_its_parents_spawn() {
    let mut m = Machine::new();
    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, false);
    let _ = m.create(root_pid, SpawnBinding::Inherit, false);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    progress(&mut m);
}

#[test]
#[should_panic(expected = "SPAWN ABORTED before its parent's SPAWN OK")]
fn a_construction_refusal_never_records_before_its_parents_spawn() {
    let mut m = Machine::new();
    let (_, parent_pid) = m.create(0, SpawnBinding::Inherit, false);
    let (child, _) = m.create(parent_pid, SpawnBinding::Inherit, false);
    m.table.refuse_construction(child, |_| {});
}

/// U3: a fault after a latched kill keeps `killed` and writes no fault
/// record; a fault that is the outcome writes `USER FAULT` (and, in the
/// builder form, its one `USER FAULT PC`) before its terminal.
#[test]
fn a_fault_is_recorded_only_as_its_own_outcome() {
    let mut m = Machine::new();
    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (faulting, faulting_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    m.fault(faulting, 14, Some(0x40_1000));
    let (late, late_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    let (unbound, unbound_pid) = m.create(0, SpawnBinding::Inherit, true);
    m.fault(unbound, 6, None);
    assert_eq!(
        m.table.entries[unbound].end_outcome(),
        Some(Outcome::Faulted {
            vector: 6,
            address: 0x1000,
            error: 4
        })
    );
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    m.fault(late, 13, Some(1));
    assert_eq!(m.table.entries[late].end_outcome(), Some(Outcome::Killed));
    progress(&mut m);
    progress(&mut m);
    assert_each_process_in_its_own_order(&m.lines);
    let fault = line_index(&m.lines, &std::format!("USER FAULT pid={faulting_pid}"));
    assert!(m.lines[fault + 1].starts_with(&std::format!("USER FAULT PC pid={faulting_pid} ")));
    assert!(
        fault
            < line_index(
                &m.lines,
                &std::format!("BOUND END TERMINAL pid={faulting_pid}")
            )
    );
    assert!(m.lines.iter().any(|line| line == &std::format!("BOUND END TERMINAL pid={late_pid} outcome=killed\n")));
    assert!(
        !m.lines
            .iter()
            .any(|line| line.starts_with(&std::format!("USER FAULT pid={late_pid} ")))
    );
    assert!(
        m.lines
            .iter()
            .any(|line| line.starts_with(&std::format!("USER FAULT pid={unbound_pid} ")))
    );
    assert!(
        !m.lines
            .iter()
            .any(|line| line.starts_with(&std::format!("USER FAULT PC pid={unbound_pid} ")))
    );
}

/// U2: a pid that was published is never claimed again (claims, refusals,
/// aborts and reaps in any order); a never-published pid may be handed back.
#[test]
fn a_published_pid_is_never_claimed_again() {
    // The newest pid, published and then ended, is the one a rewind could
    // hand back: neither unclaim nor release may.
    let mut table = ProcessTable::boxed_for_test();
    for end in [ProcessTable::unclaim, ProcessTable::release] {
        let index = table.claim(0, 0).unwrap();
        let pid = table.entries[index].pid;
        table.entries[index].state = ProcessState::Runnable;
        table.entries[index].state = ProcessState::Exited;
        end(&mut table, index);
        let again = table.claim(0, 0).unwrap();
        assert_ne!(
            table.entries[again].pid, pid,
            "published pid {pid} claimed again"
        );
        table.unclaim(again);
    }
    // A never-published pid, by contrast, is handed back.
    let index = table.claim(0, 0).unwrap();
    let pid = table.entries[index].pid;
    table.unclaim(index);
    let again = table.claim(0, 0).unwrap();
    assert_eq!(table.entries[again].pid, pid);
    table.unclaim(again);
    // And a walk of claims, publications, refusals and reaps in any order.
    let mut table = ProcessTable::boxed_for_test();
    let mut published = std::collections::BTreeSet::new();
    let mut live: Vec<usize> = Vec::new();
    let mut seed: u64 = 0x2318_1119;
    for _ in 0..4000 {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let choice = (seed >> 33) % 4;
        let pick = (seed >> 13) as usize;
        match choice {
            0 | 1 => {
                if let Some(index) = table.claim(0, 0) {
                    let pid = table.entries[index].pid;
                    assert!(
                        !published.contains(&pid),
                        "published pid {pid} claimed again"
                    );
                    live.push(index);
                }
            }
            2 if !live.is_empty() => {
                let index = live[pick % live.len()];
                if table.entries[index].state == ProcessState::Created {
                    table.entries[index].state = ProcessState::Runnable;
                    published.insert(table.entries[index].pid);
                }
            }
            _ if !live.is_empty() => {
                let index = live.swap_remove(pick % live.len());
                if table.entries[index].state == ProcessState::Created {
                    table.unclaim(index);
                } else {
                    table.entries[index].state = ProcessState::Exited;
                    table.unclaim(index);
                }
            }
            _ => {}
        }
    }
    assert!(
        published.len() > 100,
        "the walk published too few pids to mean anything"
    );
}

/// Exported positive vectors (WHOLE-WINDOW-VALIDATION section 4): the record
/// sequences these contract scenarios produce, kept in
/// `tests/fixtures/record-contract-vectors.txt` and compared here. Set
/// ABSD_WRITE_RECORD_VECTORS=1 to regenerate the file after a reviewed change.
#[test]
fn record_contract_vectors_match_the_shared_file() {
    // The seven forms that existed before SPAWN BINDING and BOUND END CAUSE:
    // this file is the record sequence with the two added forms left out, so
    // a consumer that reads only the seven sees exactly what it saw before.
    let mut text = std::string::String::from(
        "# Record contract positive vectors (docs/OPERATOR-OBSERVATIONS.md).\n\
         # Generated by session_retirement::tests::record_contract_vectors_match_the_shared_file.\n\
         # Each scenario is a heading line, then its records in emission order.\n",
    );
    let mut full = std::string::String::from(
        "# Record contract positive vectors with SPAWN BINDING and BOUND END CAUSE\n\
         # (docs/OPERATOR-OBSERVATIONS.md). Generated by\n\
         # session_retirement::tests::record_contract_vectors_match_the_shared_file.\n\
         # Each scenario is a heading line, then its records in emission order.\n",
    );
    let mut scenario = |name: &str, run: &dyn Fn(&mut Machine)| {
        let mut m = Machine::new();
        run(&mut m);
        assert_each_process_in_its_own_order(&m.lines);
        assert_every_spawn_record_is_followed_by_its_binding(&m);
        text.push_str(&std::format!("\n## {name}\n"));
        full.push_str(&std::format!("\n## {name}\n"));
        for line in &m.lines {
            let kind = crate::kernel_record::lifecycle_kind(line);
            assert!(kind.is_some(), "{line:?}");
            full.push_str(line);
            if !matches!(
                kind,
                Some("SPAWN BINDING" | "BOUND END CAUSE" | "USER END CAUSE")
            ) {
                text.push_str(line);
            }
        }
    };
    scenario("killed-subtree-with-starting-child", &|m| {
        let (_, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
        let (_, shell) = m.create(root, SpawnBinding::Inherit, true);
        let (_, make) = m.create(shell, SpawnBinding::Inherit, true);
        let _ = m.create(make, SpawnBinding::Inherit, false);
        assert!(m.table.begin_bound_end(root, Outcome::Killed, 10));
        progress(m);
    });
    scenario("bound-member-exits-then-root-exits", &|m| {
        let (root_slot, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
        let (member, _) = m.create(root, SpawnBinding::Inherit, true);
        m.exit(member, 0);
        progress(m);
        m.exit(root_slot, 2);
        progress(m);
        progress(m);
    });
    scenario("exit-after-kill-records-no-exit", &|m| {
        let (_, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
        let (late, _) = m.create(root, SpawnBinding::Inherit, true);
        assert!(m.table.begin_bound_end(root, Outcome::Killed, 10));
        m.exit(late, 0);
        progress(m);
    });
    scenario("unbound-exit-has-no-terminal", &|m| {
        let (slot, _) = m.create(0, SpawnBinding::Inherit, true);
        m.exit(slot, 7);
    });
    scenario("bound-fault-builder-form-then-root-killed", &|m| {
        let (_, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
        let (faulting, _) = m.create(root, SpawnBinding::Inherit, true);
        m.fault(faulting, 14, Some(0x40_1000));
        progress(m);
        assert!(m.table.begin_bound_end(root, Outcome::Killed, 10));
        progress(m);
        progress(m);
    });
    scenario("fault-after-kill-records-no-fault", &|m| {
        let (_, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
        let (late, _) = m.create(root, SpawnBinding::Inherit, true);
        assert!(m.table.begin_bound_end(root, Outcome::Killed, 10));
        m.fault(late, 13, None);
        progress(m);
    });
    scenario("construction-refusal", &|m| {
        let (_, parent) = m.create(0, SpawnBinding::Inherit, true);
        let (child, _) = m.create(parent, SpawnBinding::Inherit, false);
        m.refuse(child);
    });
    let seven = text.clone();
    // Added with the two forms; they appear only in the full file.
    let mut scenario = |name: &str, run: &dyn Fn(&mut Machine)| {
        let mut m = Machine::new();
        run(&mut m);
        assert_each_process_in_its_own_order(&m.lines);
        assert_every_spawn_record_is_followed_by_its_binding(&m);
        full.push_str(&std::format!("\n## {name}\n"));
        for line in &m.lines {
            assert!(
                crate::kernel_record::lifecycle_kind(line).is_some(),
                "{line:?}"
            );
            full.push_str(line);
        }
    };
    scenario("member-ends-its-own-subtree-then-root-exits", &|m| {
        let (root_slot, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
        let (shell_slot, shell) = m.create(root, SpawnBinding::Inherit, true);
        let _ = m.create(shell, SpawnBinding::Inherit, true);
        m.exit(shell_slot, 1);
        progress(m);
        m.exit(root_slot, 0);
        progress(m);
        progress(m);
    });
    scenario("unbound-parent-of-a-root-exits", &|m| {
        let (shell_slot, shell) = m.create(0, SpawnBinding::Inherit, true);
        let (_, root) = m.create(shell, SpawnBinding::ParentBoundV1, true);
        let _ = m.create(root, SpawnBinding::Inherit, true);
        m.exit_as_kernel(shell_slot, 0);
        progress(m);
        progress(m);
    });
    for (name, produced) in [
        ("record-contract-vectors.txt", &seven),
        ("record-binding-vectors.txt", &full),
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        if std::env::var_os("ABSD_WRITE_RECORD_VECTORS").is_some() {
            std::fs::write(&path, produced).unwrap();
        }
        let shared = std::fs::read_to_string(&path).expect("a record vectors file is missing");
        assert_eq!(
            &shared, produced,
            "tests/fixtures/{name} differs from what the contract tests produce"
        );
    }
}

/// binding-observe: every `SPAWN OK` and `SPAWN ABORTED` is followed at once
/// by exactly one `SPAWN BINDING` for the same pid, naming that entry's
/// incarnation and bound root.
fn assert_every_spawn_record_is_followed_by_its_binding(m: &Machine) {
    let pid_of = |line: &str| -> u64 {
        let rest = &line[line.find("pid=").unwrap() + 4..];
        rest.split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    assert_every_end_has_one_cause_per_incarnation(&m.lines);
    for (at, line) in m.lines.iter().enumerate() {
        let spawn = line.starts_with("SPAWN OK pid=") || line.starts_with("SPAWN ABORTED pid=");
        let binding = line.starts_with("SPAWN BINDING pid=");
        if spawn {
            let next = m.lines.get(at + 1).map(|l| l.as_str()).unwrap_or("");
            assert!(
                next.starts_with("SPAWN BINDING pid=") && pid_of(next) == pid_of(line),
                "{line:?} is not followed by its SPAWN BINDING: {next:?}"
            );
        }
        if binding {
            let previous = at.checked_sub(1).map_or("", |p| m.lines[p].as_str());
            assert!(
                (previous.starts_with("SPAWN OK pid=")
                    || previous.starts_with("SPAWN ABORTED pid="))
                    && pid_of(previous) == pid_of(line),
                "{line:?} does not follow its spawn record"
            );
        }
    }
}

/// #134: every recorded end has exactly one cause record (BOUND END CAUSE or
/// USER END CAUSE), keyed by incarnation, not pid: an end record belongs to
/// the incarnation of its pid's latest SPAWN BINDING, and the cause record
/// must name that incarnation.
fn assert_every_end_has_one_cause_per_incarnation(lines: &[std::string::String]) {
    let field = |line: &str, name: &str| -> u64 {
        let at = line
            .find(name)
            .unwrap_or_else(|| panic!("{name} in {line:?}"));
        line[at + name.len()..]
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    let mut current = std::collections::BTreeMap::new();
    let mut ended = std::collections::BTreeSet::new();
    let mut causes = std::collections::BTreeMap::new();
    for line in lines {
        if line.starts_with("SPAWN BINDING pid=") {
            current.insert(field(line, "pid="), field(line, " incarnation="));
        }
        if ["USER EXIT pid=", "USER KILLED pid=", "USER FAULT pid="]
            .iter()
            .any(|p| line.starts_with(p))
        {
            let pid = field(line, "pid=");
            let incarnation = *current
                .get(&pid)
                .unwrap_or_else(|| panic!("no binding for {line:?}"));
            ended.insert((pid, incarnation));
        }
        if line.starts_with("BOUND END CAUSE pid=") || line.starts_with("USER END CAUSE pid=") {
            *causes
                .entry((field(line, "pid="), field(line, " incarnation=")))
                .or_insert(0) += 1;
        }
    }
    for key in &ended {
        assert_eq!(
            causes.get(key),
            Some(&1),
            "(pid, incarnation) {key:?}: {lines:?}"
        );
    }
    for key in causes.keys() {
        assert!(
            ended.contains(key),
            "cause without an end {key:?}: {lines:?}"
        );
    }
}

/// Kimi rec-2 #3: a second incarnation of a pid that ends without its own
/// cause is caught, even though the first incarnation's cause names the pid.
#[test]
#[should_panic(expected = "(pid, incarnation) (5, 2)")]
fn a_second_incarnation_without_a_cause_is_caught() {
    let lines: Vec<std::string::String> = [
        "SPAWN OK pid=5 parent=1 program=image\n",
        "SPAWN BINDING pid=5 incarnation=1 root=none\n",
        "USER EXIT pid=5 status=0\n",
        "USER END CAUSE pid=5 incarnation=1 cause=self\n",
        "SPAWN OK pid=5 parent=1 program=image\n",
        "SPAWN BINDING pid=5 incarnation=2 root=none\n",
        "USER EXIT pid=5 status=0\n",
    ]
    .into_iter()
    .map(std::string::String::from)
    .collect();
    assert_every_end_has_one_cause_per_incarnation(&lines);
}

/// binding-observe: every claim gets an incarnation no earlier claim had,
/// even when a never-published pid is handed back and claimed again; the
/// pid alone is not the identity.
#[test]
fn every_claim_gets_a_new_incarnation_even_when_its_pid_is_handed_back() {
    let mut table = ProcessTable::boxed_for_test();
    let index = table.claim(0, 0).unwrap();
    let (pid, first) = (table.entries[index].pid, table.entries[index].incarnation);
    assert_ne!(first, 0, "incarnation 0 is never issued");
    table.unclaim(index);
    let again = table.claim(0, 0).unwrap();
    assert_eq!(table.entries[again].pid, pid, "the pid was handed back");
    assert_ne!(
        table.entries[again].incarnation, first,
        "a handed-back pid's new claim reused the old incarnation"
    );
    table.unclaim(again);
    // A walk of claims, publications, refusals and reaps in any order.
    let mut seen = std::collections::BTreeSet::new();
    let mut live: Vec<usize> = Vec::new();
    let mut seed: u64 = 0x2026_1119;
    let mut reclaimed = 0;
    let mut pids = std::collections::BTreeSet::new();
    for _ in 0..4000 {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let pick = (seed >> 13) as usize;
        match (seed >> 33) % 3 {
            0 => {
                if let Some(index) = table.claim(0, 0) {
                    let entry = &table.entries[index];
                    assert_ne!(entry.incarnation, 0);
                    assert!(
                        seen.insert(entry.incarnation),
                        "incarnation {} issued twice",
                        entry.incarnation
                    );
                    reclaimed += usize::from(!pids.insert(entry.pid));
                    live.push(index);
                }
            }
            1 if !live.is_empty() => {
                let index = live[pick % live.len()];
                if table.entries[index].state == ProcessState::Created {
                    table.entries[index].state = ProcessState::Runnable;
                }
            }
            _ if !live.is_empty() => {
                let index = live.swap_remove(pick % live.len());
                if table.entries[index].state != ProcessState::Created {
                    table.entries[index].state = ProcessState::Exited;
                }
                table.unclaim(index);
            }
            _ => {}
        }
    }
    assert!(
        reclaimed > 50,
        "the walk handed back too few pids to mean anything"
    );
}

/// binding-observe: a process's binding is fixed when it is claimed: a root
/// names itself, every member names its root (not its parent), an unbound
/// process names none.
#[test]
fn a_binding_names_the_root_incarnation_for_every_member_and_none_for_unbound() {
    let mut m = Machine::new();
    let (shell_slot, shell) = m.create(0, SpawnBinding::Inherit, true);
    let (root_slot, root) = m.create(shell, SpawnBinding::ParentBoundV1, true);
    let (child_slot, child) = m.create(root, SpawnBinding::Inherit, true);
    let (grand_slot, _) = m.create(child, SpawnBinding::Inherit, false);
    let entries = &m.table.entries;
    let root_id = entries[root_slot].identity();
    assert_eq!(entries[shell_slot].bound_root(), None);
    assert_eq!(entries[root_slot].bound_root(), Some(root_id));
    assert_eq!(entries[child_slot].bound_root(), Some(root_id));
    assert_eq!(entries[grand_slot].bound_root(), Some(root_id));
    assert_ne!(entries[child_slot].identity(), root_id);
    let pid = |slot: usize| entries[slot].pid;
    let binding = |slot: usize| {
        m.lines
            .iter()
            .find(|line| line.starts_with(&std::format!("SPAWN BINDING pid={} ", pid(slot))))
            .cloned()
    };
    assert_eq!(
        binding(shell_slot).unwrap(),
        std::format!(
            "SPAWN BINDING pid={shell} incarnation={} root=none\n",
            entries[shell_slot].incarnation
        )
    );
    let member = std::format!(
        " root={root} root_incarnation={}\n",
        entries[root_slot].incarnation
    );
    assert!(binding(root_slot).unwrap().ends_with(&member));
    assert!(binding(child_slot).unwrap().ends_with(&member));
    assert_eq!(
        binding(grand_slot),
        None,
        "an unpublished child has no record yet"
    );
}

fn cause_of(m: &Machine, pid: u64) -> std::string::String {
    let prefix = std::format!("BOUND END CAUSE pid={pid} ");
    let lines: Vec<_> = m.lines.iter().filter(|l| l.starts_with(&prefix)).collect();
    assert_eq!(lines.len(), 1, "pid {pid}: {lines:?}");
    let line = lines[0];
    line[line.find(" cause=").unwrap() + 1..line.len() - 1].into()
}

/// binding-observe: a bound end records its actual cause: the process's own
/// end, the kill that ended it (by whom), or the end of the bound ancestor
/// whose subtree it was in (which one).
#[test]
fn a_bound_end_records_its_actual_cause() {
    let mut m = Machine::new();
    let (shell_slot, shell) = m.create(0, SpawnBinding::Inherit, true);
    let (_, root) = m.create(shell, SpawnBinding::ParentBoundV1, true);
    let (worker_slot, worker) = m.create(root, SpawnBinding::Inherit, true);
    let (make_slot, make) = m.create(root, SpawnBinding::Inherit, true);
    let (_, cc) = m.create(make, SpawnBinding::Inherit, true);
    let (_, starting) = m.create(make, SpawnBinding::Inherit, false);
    let id = |slot: usize| m.table.entries[slot].identity();
    let (shell_id, make_id) = (id(shell_slot), id(make_slot));
    // The worker ends by itself first; then make ends by itself, which
    // ends make's subtree; then the shell kills the root.
    m.exit(worker_slot, 0);
    progress(&mut m);
    m.exit(make_slot, 2);
    progress(&mut m);
    assert!(m.table.begin_bound_end(root, Outcome::Killed, 10));
    progress(&mut m);
    progress(&mut m);
    assert_eq!(cause_of(&m, worker), "cause=self");
    assert_eq!(cause_of(&m, make), "cause=self");
    assert_eq!(
        cause_of(&m, cc),
        std::format!(
            "cause=subtree origin={make} origin_incarnation={}",
            make_id.incarnation
        )
    );
    assert_eq!(
        cause_of(&m, root),
        std::format!(
            "cause=kill by={shell} by_incarnation={}",
            shell_id.incarnation
        )
    );
    assert!(
        !m.lines
            .iter()
            .any(|l| l.starts_with(&std::format!("BOUND END CAUSE pid={starting} ")))
    );
}

/// The root's own end: a member it still had is ended by the root's end.
#[test]
fn a_root_end_records_subtree_as_its_members_cause() {
    let mut m = Machine::new();
    let (_, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (_, member) = m.create(root, SpawnBinding::Inherit, true);
    let root_id = m.table.entries[0].identity();
    assert_eq!(m.table.entries[0].pid, root);
    m.exit(0, 0);
    progress(&mut m);
    progress(&mut m);
    assert_eq!(cause_of(&m, root), "cause=self");
    assert_eq!(
        cause_of(&m, member),
        std::format!(
            "cause=subtree origin={root} origin_incarnation={}",
            root_id.incarnation
        )
    );
}

/// binding-observe: the cause is the first end's, like the outcome; a later
/// end (a kill after an exit, a subtree end after a kill) changes neither.
#[test]
fn a_later_end_does_not_change_the_recorded_cause() {
    let mut m = Machine::new();
    let (_, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (member_slot, member) = m.create(root, SpawnBinding::Inherit, true);
    m.exit(member_slot, 4);
    assert!(m.table.begin_bound_end(root, Outcome::Killed, 10));
    let _ = m.table.begin_bound_end(member, Outcome::Killed, 99);
    progress(&mut m);
    progress(&mut m);
    assert_eq!(cause_of(&m, member), "cause=self");
}

#[test]
fn an_exit_after_the_subtree_end_keeps_the_subtree_cause() {
    let mut m = Machine::new();
    let (_, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (member_slot, member) = m.create(root, SpawnBinding::Inherit, true);
    let sealed = m.table_identity_of_cause(member);
    assert!(m.table.begin_bound_end(root, Outcome::Killed, 10));
    m.exit(member_slot, 4);
    progress(&mut m);
    progress(&mut m);
    assert_eq!(cause_of(&m, member), sealed);
}

/// Owner ruling 2026-11-19 (record contract 5): an unbound process's own end
/// is always an unbound end, even when it still holds a bound root's record:
/// its `USER EXIT` and `USER END CAUSE cause=self`, never a `BOUND END CAUSE`
/// or `BOUND END TERMINAL`. The root it held still ends by that parent's end
/// and stays fully observable (its kill, cause and terminal).
#[test]
fn the_parent_of_a_bound_root_ends_as_an_unbound_process() {
    let mut m = Machine::new();
    let (shell_slot, shell) = m.create(0, SpawnBinding::Inherit, true);
    let (_, root) = m.create(shell, SpawnBinding::ParentBoundV1, true);
    let (_, member) = m.create(root, SpawnBinding::Inherit, true);
    let shell_id = m.table.entries[shell_slot].identity();
    m.exit_as_kernel(shell_slot, 0);
    progress(&mut m);
    progress(&mut m);
    let mine = |prefix: &str| {
        m.lines
            .iter()
            .filter(|l| l.starts_with(&std::format!("{prefix} pid={shell} ")))
            .count()
    };
    assert_eq!(mine("BOUND END TERMINAL"), 0, "{:?}", m.lines);
    assert_eq!(mine("BOUND END CAUSE"), 0, "{:?}", m.lines);
    assert_eq!(mine("USER EXIT"), 1);
    assert!(m.lines.contains(&std::format!(
        "USER END CAUSE pid={shell} incarnation={} cause=self\n",
        shell_id.incarnation
    )));
    for pid in [root, member] {
        assert_eq!(
            cause_of(&m, pid),
            std::format!(
                "cause=subtree origin={shell} origin_incarnation={}",
                shell_id.incarnation
            )
        );
        assert!(m.lines.contains(&std::format!(
            "BOUND END TERMINAL pid={pid} outcome=killed\n"
        )));
    }
    assert!(m.lines[1].ends_with(" root=none\n"), "{:?}", m.lines[1]);
    assert_every_spawn_record_is_followed_by_its_binding(&m);
}

/// The same holder killed by its own parent: `USER KILLED` and
/// `USER END CAUSE cause=kill` naming that parent, no bound records.
#[test]
fn a_killed_parent_of_a_bound_root_ends_as_an_unbound_process() {
    let mut m = Machine::new();
    let (init_slot, init) = m.create(0, SpawnBinding::Inherit, true);
    let (shell_slot, shell) = m.create(init, SpawnBinding::Inherit, true);
    let (_, root) = m.create(shell, SpawnBinding::ParentBoundV1, true);
    let (init_id, shell_id) = (
        m.table.entries[init_slot].identity(),
        m.table.entries[shell_slot].identity(),
    );
    assert!(m.table.begin_bound_end(shell, Outcome::Killed, 10));
    progress(&mut m);
    progress(&mut m);
    let at = |text: std::string::String| {
        m.lines
            .iter()
            .position(|l| *l == text)
            .unwrap_or_else(|| panic!("{text:?} in {:?}", m.lines))
    };
    let killed = at(std::format!("USER KILLED pid={shell} by={init}\n"));
    let cause = at(std::format!(
        "USER END CAUSE pid={shell} incarnation={} cause=kill by={init} by_incarnation={}\n",
        shell_id.incarnation,
        init_id.incarnation
    ));
    assert_eq!(killed + 1, cause);
    assert!(!m.lines.iter().any(
        |l| l.starts_with(&std::format!("BOUND END TERMINAL pid={shell} "))
            || l.starts_with(&std::format!("BOUND END CAUSE pid={shell} "))
    ));
    assert!(m.lines.contains(&std::format!(
        "BOUND END TERMINAL pid={root} outcome=killed\n"
    )));
    assert_every_spawn_record_is_followed_by_its_binding(&m);
}

/// Kimi REJECT on 0c8a2a7f: a later end never changes the first and never
/// records again, whatever its kind or fields: fault after fault (other or
/// same fields), exit after exit (same status), exit after fault, fault after
/// exit; bound and unbound.
#[test]
fn a_later_end_of_any_kind_neither_changes_nor_rerecords_the_first() {
    let mut m = Machine::new();
    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let first = |vector| Outcome::Faulted {
        vector,
        address: 0x1000,
        error: 4,
    };
    for bound in [false, true] {
        let parent = if bound { root_pid } else { 0 };
        let binding = SpawnBinding::Inherit;
        let (a, a_pid) = m.create(parent, binding, true);
        m.fault(a, 14, Some(1));
        m.fault(a, 13, Some(2));
        m.fault(a, 14, Some(3));
        m.exit(a, 0);
        assert_eq!(m.table.entries[a].end_outcome(), Some(first(14)));
        let (b, b_pid) = m.create(parent, binding, true);
        m.exit(b, 5);
        m.exit(b, 5);
        m.fault(b, 6, None);
        assert_eq!(m.table.entries[b].end_outcome(), Some(Outcome::Exited(5)));
        for (pid, prefix, count) in [
            (a_pid, "USER FAULT pid=", 1),
            (a_pid, "USER FAULT PC pid=", 1),
            (a_pid, "USER EXIT pid=", 0),
            (b_pid, "USER EXIT pid=", 1),
            (b_pid, "USER FAULT pid=", 0),
        ] {
            let seen = m
                .lines
                .iter()
                .filter(|line| line.starts_with(&std::format!("{prefix}{pid} ")))
                .count();
            assert_eq!(
                seen, count,
                "pid {pid} (bound={bound}): {prefix} written {seen} times"
            );
        }
        assert!(m.lines.iter().any(|line| line
            == &std::format!(
                "USER FAULT pid={a_pid} vector=14 address=0x0000000000001000 error=0x0000000000000004\n"
            )));
    }
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    progress(&mut m);
    progress(&mut m);
    assert_each_process_in_its_own_order(&m.lines);
    assert!(m.published.iter().any(|(_, outcome)| *outcome == first(14)));
}

/// r3 (owner-approved): an end latched by another path between whatever the
/// caller saw and the fault/exit table operation wins. The fault or exit then
/// writes nothing (no fields, no record) and nothing panics; the kill keeps
/// its outcome and records. Bound and unbound, with no reliance on the lock.
#[test]
fn a_kill_latched_before_the_fault_or_exit_operation_keeps_everything() {
    let mut m = Machine::new();
    let (_, root_pid) = m.create(0, SpawnBinding::ParentBoundV1, true);
    // Bound members: the caller saw no end; the root's kill latches first.
    let (faulting, faulting_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    let (exiting, exiting_pid) = m.create(root_pid, SpawnBinding::Inherit, true);
    assert_eq!(m.table.entries[faulting].end_outcome(), None);
    assert!(m.table.begin_bound_end(root_pid, Outcome::Killed, 10));
    m.fault(faulting, 14, Some(0x40_1000));
    m.exit(exiting, 7);
    for slot in [faulting, exiting] {
        let entry = &m.table.entries[slot];
        assert_eq!(entry.end_outcome(), Some(Outcome::Killed));
        assert_eq!(
            (entry.fault_vector, entry.fault_address, entry.fault_error),
            (0, 0, 0)
        );
        assert_eq!(entry.exit_status, 0);
        assert!(!entry.end_recorded);
    }
    // Unbound: a kill (state Killed) is already the outcome.
    let (unbound, unbound_pid) = m.create(0, SpawnBinding::Inherit, true);
    m.table.entries[unbound].state = ProcessState::Killed;
    let fault = m.table.fault(unbound, 13, 0x2000, 6);
    assert!(!fault.fixed && !fault.recorded);
    assert!(m.table.exit(unbound, 0).record.is_none());
    assert_eq!(m.table.entries[unbound].fault_vector, 0);
    progress(&mut m);
    progress(&mut m);
    assert_each_process_in_its_own_order(&m.lines);
    for pid in [faulting_pid, exiting_pid, unbound_pid] {
        assert!(!m.lines.iter().any(
            |line| line.starts_with(&std::format!("USER FAULT pid={pid} "))
                || line.starts_with(&std::format!("USER EXIT pid={pid} "))
        ));
    }
    for pid in [faulting_pid, exiting_pid] {
        assert!(
            m.lines
                .iter()
                .any(|line| line == &std::format!("BOUND END TERMINAL pid={pid} outcome=killed\n"))
        );
        assert!(
            m.lines
                .iter()
                .any(|line| line.starts_with(&std::format!("USER KILLED pid={pid} ")))
        );
    }
}

/// #134 evidence: an unbound process's own exit and fault each get one
/// `USER END CAUSE pid=N incarnation=I cause=self`, after its end records; a
/// bound one gets its `BOUND END CAUSE` instead, never both.
#[test]
fn an_unbound_end_records_self_with_its_incarnation_and_a_bound_end_does_not() {
    let mut m = Machine::new();
    let (exiting, exiting_pid) = m.create(0, SpawnBinding::Inherit, true);
    let (faulting, faulting_pid) = m.create(0, SpawnBinding::Inherit, true);
    let (root_slot, root) = m.create(0, SpawnBinding::ParentBoundV1, true);
    let (incarnations, root_incarnation) = (
        [
            m.table.entries[exiting].incarnation,
            m.table.entries[faulting].incarnation,
        ],
        m.table.entries[root_slot].incarnation,
    );
    m.exit(exiting, 3);
    m.fault(faulting, 14, Some(0x40_1000));
    m.exit(root_slot, 0);
    progress(&mut m);
    let at = |text: &str| {
        m.lines
            .iter()
            .position(|l| l == text)
            .unwrap_or_else(|| panic!("{text:?} in {:?}", m.lines))
    };
    let exit_cause = at(&std::format!(
        "USER END CAUSE pid={exiting_pid} incarnation={} cause=self\n",
        incarnations[0]
    ));
    assert_eq!(
        exit_cause,
        at(&std::format!("USER EXIT pid={exiting_pid} status=3\n")) + 1
    );
    let fault_cause = at(&std::format!(
        "USER END CAUSE pid={faulting_pid} incarnation={} cause=self\n",
        incarnations[1]
    ));
    assert_eq!(
        fault_cause,
        at("USER FAULT PC pid=2 pc=0x0000000000401000\n") + 1
    );
    assert!(
        !m.lines
            .iter()
            .any(|l| l.starts_with(&std::format!("USER END CAUSE pid={root} ")))
    );
    at(&std::format!(
        "BOUND END CAUSE pid={root} incarnation={root_incarnation} cause=self\n"
    ));
    assert_every_spawn_record_is_followed_by_its_binding(&m);
}

/// The parent of a bound root gets one cause record for its own end: a
/// USER END CAUSE, no BOUND END CAUSE (owner ruling 2026-11-19).
#[test]
fn the_parent_of_a_bound_root_gets_one_cause_record() {
    let mut m = Machine::new();
    let (shell_slot, shell) = m.create(0, SpawnBinding::Inherit, true);
    let _ = m.create(shell, SpawnBinding::ParentBoundV1, true);
    m.exit_as_kernel(shell_slot, 0);
    progress(&mut m);
    progress(&mut m);
    assert!(
        m.lines
            .iter()
            .any(|l| l.starts_with(&std::format!("USER END CAUSE pid={shell} ")))
    );
    assert!(
        !m.lines
            .iter()
            .any(|l| l.starts_with(&std::format!("BOUND END CAUSE pid={shell} ")))
    );
    assert_every_spawn_record_is_followed_by_its_binding(&m);
}

/// Owner decision 2026-11-20: subject, cause and recipient are distinct. In
/// one run: an unbound parent's bound child (a root) ends; the parent still
/// receives that termination (the child's records name the child as
/// subject, and the child's outcome stays with its direct parent for
/// `wait`); then the parent ends while still holding that record, and its
/// own end is recorded as an unbound end, never as bound-subtree
/// termination.
#[test]
fn a_parent_receives_its_bound_childs_end_and_its_own_end_stays_unbound() {
    let mut m = Machine::new();
    let (shell_slot, shell) = m.create(0, SpawnBinding::Inherit, true);
    let (root_slot, root) = m.create(shell, SpawnBinding::ParentBoundV1, true);
    let (shell_id, root_id) = (
        m.table.entries[shell_slot].identity(),
        m.table.entries[root_slot].identity(),
    );
    // The bound child ends by its own exit.
    m.exit(root_slot, 9);
    progress(&mut m);
    // Subject: the child, by pid and incarnation; cause: its own end.
    assert!(m.lines.contains(&std::format!(
        "BOUND END TERMINAL pid={root} outcome=exited\n"
    )));
    assert_eq!(cause_of(&m, root), "cause=self");
    assert!(m.lines.contains(&std::format!(
        "BOUND END CAUSE pid={root} incarnation={} cause=self\n",
        root_id.incarnation
    )));
    // Recipient: the direct (unbound) parent still holds the child's outcome
    // to reap; binding gave it nothing else.
    assert!(m.table.has_child(shell, root));
    assert_eq!(
        m.table.entries[root_slot].outcome(),
        Some(Outcome::Exited(9))
    );
    assert!(
        m.table.entries[root_slot]
            .outcome_record(crate::syscall::OUTCOME_BYTES)
            .is_some()
    );
    assert_eq!(m.table.entries[shell_slot].bound_root(), None);
    // The parent ends while still holding that record: an unbound end.
    let before = m.lines.len();
    m.exit_as_kernel(shell_slot, 0);
    progress(&mut m);
    progress(&mut m);
    let own: Vec<_> = m.lines[before..]
        .iter()
        .filter(|l| {
            l.contains(&std::format!(" pid={shell} "))
                || l.ends_with(&std::format!(" pid={shell}\n"))
        })
        .cloned()
        .collect();
    assert_eq!(
        own,
        [
            std::format!("USER EXIT pid={shell} status=0\n"),
            std::format!(
                "USER END CAUSE pid={shell} incarnation={} cause=self\n",
                shell_id.incarnation
            ),
        ],
        "{:?}",
        m.lines
    );
    assert_every_spawn_record_is_followed_by_its_binding(&m);
}
