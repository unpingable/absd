//! The kernel's own publish/abort sequences, with recording effects. Frames,
//! CPUs and object release are replaced by a step log; the table work and its
//! order are the production functions'.
use super::*;
use crate::handle::{Object, RIGHT_WRITE};
use crate::observation::{INCARNATION_WORD, process_record};
use crate::process::{Process, SpawnAbort};
use std::string::String;
use std::vec::Vec;

#[derive(Debug, PartialEq)]
enum Step {
    Prepare(usize, ProcessState),
    SpawnOk(String, ProcessState),
    Fence(usize, ProcessState),
    ReleaseHandle,
    ReleaseResources(usize, usize),
    SpawnAborted(String, usize),
    #[cfg(feature = "memory-object-experiment")]
    BeforeReap(usize),
    AfterUnclaim(Option<usize>),
}

struct Recorder {
    table: std::boxed::Box<ProcessTable>,
    steps: Vec<Step>,
    aborting: u64,
    resources_pending: bool,
    #[cfg(feature = "memory-object-experiment")]
    deferred_resource: Option<usize>,
}

impl Recorder {
    fn new() -> Self {
        Self {
            table: ProcessTable::boxed_for_test(),
            steps: Vec::new(),
            aborting: 0,
            resources_pending: false,
            #[cfg(feature = "memory-object-experiment")]
            deferred_resource: None,
        }
    }

    fn record_abort(&mut self, index: usize, reason: SpawnAbort) {
        assert!(self.table.parent_published(index));
        let p = &self.table.entries[index];
        let line = crate::kernel_record::spawn_aborted(p.pid, p.parent, "image", reason);
        self.steps.push(Step::SpawnAborted(
            line.as_str().into(),
            p.handles.live_count(),
        ));
    }
}

impl PublishEffects for Recorder {
    fn table(&mut self) -> &mut ProcessTable {
        &mut self.table
    }
    fn prepare(&mut self, index: usize) {
        let state = self.table.entries[index].state;
        self.steps.push(Step::Prepare(index, state));
    }
    fn spawn_ok(&mut self, index: usize) {
        let p = &self.table.entries[index];
        let line = crate::kernel_record::spawn_ok(p.pid, p.parent, "image");
        self.steps
            .push(Step::SpawnOk(line.as_str().into(), p.state));
    }
}

impl AbortEffects for Recorder {
    fn table(&mut self) -> &mut ProcessTable {
        &mut self.table
    }
    fn reason(&self) -> crate::process::SpawnAbort {
        crate::process::SpawnAbort::Abandoned
    }
    fn fence(&mut self, index: usize) {
        self.aborting = self.table.entries[index].pid;
        self.steps
            .push(Step::Fence(index, self.table.entries[index].state));
    }
    fn release_handle(&mut self, _index: usize, _value: u64, _handle: crate::handle::Handle) {
        self.steps.push(Step::ReleaseHandle);
    }
    fn release_resources(&mut self, index: usize) -> bool {
        let live = self.table.entries[index].handles.live_count();
        self.steps.push(Step::ReleaseResources(index, live));
        #[cfg(feature = "memory-object-experiment")]
        let pending = self.resources_pending
            && self
                .deferred_resource
                .is_none_or(|deferred| deferred == index);
        #[cfg(feature = "memory-object-experiment")]
        if pending {
            self.table.entries[index].defer_runtime_exit();
        }
        #[cfg(feature = "memory-object-experiment")]
        return pending;
        #[cfg(not(feature = "memory-object-experiment"))]
        self.resources_pending
    }
    fn refuse_construction(&mut self, index: usize) {
        let steps = &mut self.steps;
        self.table.refuse_construction(index, |process| {
            let line = crate::kernel_record::spawn_aborted(
                process.pid,
                process.parent,
                "image",
                crate::process::SpawnAbort::Abandoned,
            );
            steps.push(Step::SpawnAborted(
                line.as_str().into(),
                process.handles.live_count(),
            ));
        });
    }
    fn spawn_aborted(&mut self, index: usize) {
        self.record_abort(index, self.reason());
    }
    fn after_unclaim(&mut self) {
        let slot = self.table.slot_of(self.aborting);
        self.steps.push(Step::AfterUnclaim(slot));
    }
}

fn incarnation(p: &Process) -> u64 {
    let record = process_record(p, 0, 0);
    u64::from_le_bytes(
        record[INCARNATION_WORD * 8..INCARNATION_WORD * 8 + 8]
            .try_into()
            .unwrap(),
    )
}

#[test]
fn publish_commits_spawn_ok_while_created_then_makes_the_child_runnable() {
    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let pid = r.table.entries[init].pid;
    assert!(!r.table.entries[init].published());
    let claimed = incarnation(&r.table.entries[init]);
    assert_eq!(publish(&mut r, pid), init);
    assert_eq!(
        r.steps,
        [
            Step::Prepare(init, ProcessState::Created),
            Step::SpawnOk(
                std::format!("SPAWN OK pid={pid} parent=0 program=image\n"),
                ProcessState::Created
            ),
        ]
    );
    assert_eq!(r.table.entries[init].state, ProcessState::Runnable);
    assert!(r.table.entries[init].published());
    assert_eq!(
        incarnation(&r.table.entries[init]),
        claimed,
        "publishing keeps the incarnation"
    );
}

#[test]
fn abort_releases_records_then_unclaims_and_gives_the_pid_back() {
    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let init_pid = r.table.entries[init].pid;
    publish(&mut r, init_pid);
    let child = r.table.claim(init_pid, 7).unwrap();
    let pid = r.table.entries[child].pid;
    r.table.entries[child]
        .handles
        .insert(Object::Console, RIGHT_WRITE)
        .unwrap();
    r.steps.clear();
    abort(&mut r, pid);
    assert_eq!(
        r.steps,
        [
            Step::Fence(child, ProcessState::Created),
            Step::ReleaseHandle,
            Step::ReleaseResources(child, 0),
            Step::SpawnAborted(
                std::format!(
                    "SPAWN ABORTED pid={pid} parent={init_pid} program=image reason=abandoned\n"
                ),
                0
            ),
            Step::AfterUnclaim(None),
        ]
    );
    assert_eq!(r.table.entries[child].state, ProcessState::Empty);
    // The PID was the newest, so unclaim handed it back.
    let next = r.table.claim(init_pid, 9).unwrap();
    assert_eq!(r.table.entries[next].pid, pid);
}

#[test]
fn pending_resources_stop_abort_before_record_or_slot_reuse() {
    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let init_pid = r.table.entries[init].pid;
    publish(&mut r, init_pid);
    let child = r.table.claim(init_pid, 7).unwrap();
    let pid = r.table.entries[child].pid;
    r.resources_pending = true;
    r.steps.clear();

    abort(&mut r, pid);
    assert_eq!(
        r.steps,
        [
            Step::Fence(child, ProcessState::Created),
            Step::ReleaseResources(child, 0),
        ]
    );
    assert_ne!(r.table.entries[child].state, ProcessState::Empty);
    assert_eq!(r.table.entries[child].pid, pid);
}

#[cfg(feature = "memory-object-experiment")]
#[test]
fn deferred_spawn_abort_releases_records_and_unclaims_on_retry() {
    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let init_pid = r.table.entries[init].pid;
    publish(&mut r, init_pid);
    let child = r.table.claim(init_pid, 7).unwrap();
    let pid = r.table.entries[child].pid;
    r.resources_pending = true;
    r.steps.clear();

    abort(&mut r, pid);
    assert_eq!(
        r.table.entries[child].state,
        ProcessState::RuntimeExitPending
    );
    assert!(r.table.entries[child].runtime_exit_pending);
    assert!(r.table.entries[child].runtime_abort.is_some());

    r.steps.clear();
    retry_deferred_abort(&mut r, pid);
    assert_eq!(r.steps, [Step::ReleaseResources(child, 0)]);
    assert_eq!(
        r.table.entries[child].state,
        ProcessState::RuntimeExitPending
    );
    assert_eq!(r.table.slot_of(pid), Some(child));

    r.resources_pending = false;
    retry_deferred_abort(&mut r, pid);
    assert_eq!(
        r.steps,
        [
            Step::ReleaseResources(child, 0),
            Step::ReleaseResources(child, 0),
            Step::SpawnAborted(
                std::format!(
                    "SPAWN ABORTED pid={pid} parent={init_pid} program=image reason=abandoned\n"
                ),
                0
            ),
            Step::AfterUnclaim(None),
        ]
    );
    assert_eq!(r.table.entries[child].state, ProcessState::Empty);
    assert_eq!(r.table.slot_of(pid), None);
    assert_eq!(r.table.entries[init].pid, init_pid);
}

#[cfg(feature = "memory-object-experiment")]
impl crate::session_retirement::Effects for Recorder {
    fn table(&mut self) -> &mut ProcessTable {
        &mut self.table
    }

    fn drain_resources(&mut self, slot: usize, pid: u64) -> bool {
        assert_eq!(self.table.entries[slot].pid, pid);
        if AbortEffects::release_resources(self, slot) {
            return false;
        }
        self.table.entries[slot].complete_runtime_exit();
        true
    }

    fn before_reap(&mut self, slot: usize, pid: u64, _published: bool) {
        assert_eq!(self.table.entries[slot].pid, pid);
        self.steps.push(Step::BeforeReap(slot));
    }

    fn terminal_ready(&mut self, _slot: usize, _pid: u64, _outcome: crate::syscall::Outcome) {}

    fn spawn_aborted(&mut self, slot: usize, pid: u64) {
        assert_eq!(self.table.entries[slot].pid, pid);
        self.record_abort(slot, SpawnAbort::BoundEnd);
    }
}

#[cfg(feature = "memory-object-experiment")]
#[test]
fn bound_retirement_owns_a_deferred_refusal_after_ancestor_exit() {
    check_bound_owner_loss(crate::syscall::Outcome::Exited(0));
}

#[cfg(feature = "memory-object-experiment")]
#[test]
fn bound_retirement_owns_a_deferred_refusal_after_ancestor_kill() {
    check_bound_owner_loss(crate::syscall::Outcome::Killed);
}

#[cfg(feature = "memory-object-experiment")]
fn check_bound_owner_loss(outcome: crate::syscall::Outcome) {
    use crate::process::SpawnBinding;

    let mut r = Recorder::new();
    let root = r
        .table
        .claim_with_binding(0, 1, u64::MAX - 1, SpawnBinding::ParentBoundV1)
        .unwrap();
    let root_pid = r.table.entries[root].pid;
    publish(&mut r, root_pid);
    let child = r
        .table
        .claim_with_binding(root_pid, 7, u64::MAX - 1, SpawnBinding::Inherit)
        .unwrap();
    let child_pid = r.table.entries[child].pid;
    r.table.entries[child]
        .handles
        .insert(Object::Console, RIGHT_WRITE)
        .unwrap();
    r.resources_pending = true;
    refuse(&mut r, child_pid);
    assert_eq!(
        r.table.entries[child].state,
        ProcessState::RuntimeExitPending
    );
    assert_eq!(r.table.entries[child].handles.live_count(), 0);

    assert!(r.table.begin_bound_end(root_pid, outcome, 100));
    assert_eq!(r.table.entries[child].runtime_abort, None);
    assert_eq!(r.table.spawn_abort_reason(child_pid), None);
    r.deferred_resource = Some(child);
    r.steps.clear();
    crate::session_retirement::progress(&mut r);

    assert!(
        r.steps
            .iter()
            .all(|step| !matches!(step, Step::SpawnAborted(_, _))),
        "deferred bound pass emitted SPAWN ABORTED"
    );
    assert_eq!(r.table.entries[child].state, ProcessState::Terminating);
    assert_eq!(
        r.table.entries[child].pending_end.unwrap().phase,
        crate::process::DrainPhase::Pending
    );
    assert_eq!(r.table.entries[root].state, ProcessState::Terminating);

    r.resources_pending = false;
    r.steps.clear();
    crate::session_retirement::progress(&mut r);

    assert_eq!(r.table.entries[child].state, ProcessState::Empty);
    assert_eq!(r.table.entries[root].outcome(), Some(outcome));
    assert_eq!(r.table.entries[root].pending_end, None);
    assert_eq!(
        r.steps
            .iter()
            .filter(|step| matches!(step, Step::ReleaseResources(slot, _) if *slot == child))
            .count(),
        1
    );
    let records: Vec<_> = r
        .steps
        .iter()
        .filter(|step| matches!(step, Step::SpawnAborted(_, _)))
        .collect();
    assert_eq!(
        records,
        [&Step::SpawnAborted(
            std::format!(
                "SPAWN ABORTED pid={child_pid} parent={root_pid} program=image reason=bound-end\n"
            ),
            0,
        )]
    );
    assert_eq!(
        r.steps
            .iter()
            .filter(|step| matches!(step, Step::BeforeReap(slot) if *slot == child))
            .count(),
        1
    );
    assert_eq!(r.table.slot_of(child_pid), None);
    assert_eq!(crate::session_retirement::progress(&mut r), 0);
}

#[cfg(feature = "memory-object-experiment")]
#[test]
fn deferred_refusal_records_after_unbound_parent_exit() {
    check_unbound_owner_loss(crate::syscall::Outcome::Exited(7));
}

#[cfg(feature = "memory-object-experiment")]
#[test]
fn deferred_discard_records_after_unbound_parent_kill() {
    check_unbound_owner_loss(crate::syscall::Outcome::Killed);
}

#[cfg(feature = "memory-object-experiment")]
fn check_unbound_owner_loss(outcome: crate::syscall::Outcome) {
    use crate::syscall::Outcome;

    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let init_pid = r.table.entries[init].pid;
    publish(&mut r, init_pid);
    let parent = r.table.claim(init_pid, 1).unwrap();
    let parent_pid = r.table.entries[parent].pid;
    publish(&mut r, parent_pid);
    let child = r.table.claim(parent_pid, 7).unwrap();
    let child_pid = r.table.entries[child].pid;
    let identity = r.table.entries[child].identity();
    r.table.entries[child]
        .handles
        .insert(Object::Console, RIGHT_WRITE)
        .unwrap();
    r.resources_pending = true;
    r.steps.clear();
    match outcome {
        Outcome::Exited(_) => refuse(&mut r, child_pid),
        Outcome::Killed => {
            assert_eq!(
                r.table.spawn_abort_reason(child_pid),
                Some(SpawnAbort::Abandoned)
            );
            abort(&mut r, child_pid);
        }
        Outcome::Faulted { .. } => unreachable!(),
    }
    assert!(
        r.steps
            .iter()
            .all(|step| !matches!(step, Step::SpawnAborted(_, _)))
    );
    assert_eq!(
        r.table.entries[child].state,
        ProcessState::RuntimeExitPending
    );
    assert_eq!(
        r.table.entries[child].runtime_abort,
        Some(SpawnAbort::Abandoned)
    );
    assert!(r.table.entries[child].runtime_exit_pending);

    assert!(!r.table.begin_bound_end(parent_pid, outcome, 100));
    match outcome {
        Outcome::Exited(status) => assert!(r.table.exit(parent, status).fixed),
        Outcome::Killed => r.table.entries[parent].end_by_departed_stop(),
        Outcome::Faulted { .. } => unreachable!(),
    }
    // Apply the scheduler's live-init adoption and collect the old parent's
    // terminal row. Hardware resource release is represented by the fixture.
    assert_eq!(r.table.reparent_children_to_live_init(parent_pid), Some(1));
    r.table.release(parent);
    assert_eq!(r.table.slot_of(parent_pid), None);
    assert_eq!(r.table.entries[child].identity(), identity);
    assert_eq!(r.table.entries[child].parent, init_pid);
    assert_eq!(r.table.spawn_abort_reason(child_pid), None);

    r.steps.clear();
    assert!(!retry_abort(&mut r, child_pid));
    assert_eq!(r.steps, [Step::ReleaseResources(child, 0)]);
    assert_eq!(r.table.slot_of(child_pid), Some(child));
    assert_eq!(
        r.table.entries[child].runtime_abort,
        Some(SpawnAbort::Abandoned)
    );

    r.resources_pending = false;
    r.steps.clear();
    assert!(retry_abort(&mut r, child_pid));
    assert_eq!(
        r.steps,
        [
            Step::ReleaseResources(child, 0),
            Step::SpawnAborted(
                std::format!(
                    "SPAWN ABORTED pid={child_pid} parent={init_pid} program=image reason=abandoned\n"
                ),
                0,
            ),
            Step::AfterUnclaim(None),
        ]
    );
    assert_eq!(r.table.slot_of(child_pid), None);
    assert_eq!(r.table.spawn_abort_reason(child_pid), None);
}

#[cfg(feature = "memory-object-experiment")]
#[test]
fn deferred_construction_refusal_discards_unretained_handles_and_records_on_retry() {
    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let init_pid = r.table.entries[init].pid;
    publish(&mut r, init_pid);
    let child = r.table.claim(init_pid, 7).unwrap();
    let pid = r.table.entries[child].pid;
    r.table.entries[child]
        .handles
        .insert(Object::Console, RIGHT_WRITE)
        .unwrap();
    r.resources_pending = true;
    r.steps.clear();

    refuse(&mut r, pid);
    assert_eq!(
        r.table.entries[child].state,
        ProcessState::RuntimeExitPending
    );
    assert_eq!(r.table.slot_of(pid), Some(child));
    assert_eq!(r.steps, [Step::ReleaseResources(child, 1)]);

    retry_deferred_abort(&mut r, pid);
    assert_eq!(
        r.steps,
        [
            Step::ReleaseResources(child, 1),
            Step::ReleaseResources(child, 0)
        ]
    );
    assert_eq!(r.table.slot_of(pid), Some(child));

    r.resources_pending = false;
    r.steps.clear();
    retry_deferred_abort(&mut r, pid);
    assert_eq!(
        r.steps,
        [
            Step::ReleaseResources(child, 0),
            Step::SpawnAborted(
                std::format!(
                    "SPAWN ABORTED pid={pid} parent={init_pid} program=image reason=abandoned\n"
                ),
                0
            ),
            Step::AfterUnclaim(None),
        ]
    );
    assert_eq!(r.table.entries[child].state, ProcessState::Empty);
    assert_eq!(r.table.slot_of(pid), None);
    assert_eq!(r.table.entries[init].pid, init_pid);
}

/// Observation across the kernel's own abort and publish: the aborted row's
/// PID is reused, and the later published process under that PID has a
/// different incarnation (word 20) and image.
#[test]
fn aborted_pid_reused_by_a_published_process_is_distinguishable() {
    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let init_pid = r.table.entries[init].pid;
    publish(&mut r, init_pid);
    let staged = r.table.claim(init_pid, 7).unwrap();
    let pid = r.table.entries[staged].pid;
    let before = process_record(&r.table.entries[staged], 10, staged);
    assert!(!r.table.entries[staged].published());
    abort(&mut r, pid);
    let later = r.table.claim(init_pid, 9).unwrap();
    assert_eq!(r.table.entries[later].pid, pid, "aborted PID was reused");
    assert_eq!(publish(&mut r, pid), later);
    let after = process_record(&r.table.entries[later], 11, later);
    let word = |record: &[u8; crate::observation::BYTES], at: usize| {
        u64::from_le_bytes(record[at * 8..at * 8 + 8].try_into().unwrap())
    };
    assert_eq!((word(&before, 4), word(&after, 4)), (pid, pid));
    assert!(r.table.entries[later].published());
    assert_ne!(word(&before, INCARNATION_WORD), 0);
    assert_ne!(word(&after, INCARNATION_WORD), 0);
    assert_ne!(
        word(&before, INCARNATION_WORD),
        word(&after, INCARNATION_WORD)
    );
    assert_ne!(word(&before, 6), word(&after, 6));

    // The construction refusal (`spawn_from_budget`) gives a PID back too.
    let refused = r.table.claim(init_pid, 7).unwrap();
    let refused_pid = r.table.entries[refused].pid;
    let refused_incarnation = incarnation(&r.table.entries[refused]);
    assert!(!r.table.entries[refused].published());
    r.table.refuse_construction(refused, |_| {});
    let reused = r.table.claim(init_pid, 9).unwrap();
    assert_eq!(r.table.entries[reused].pid, refused_pid);
    publish(&mut r, refused_pid);
    assert!(r.table.entries[reused].published());
    assert_ne!(incarnation(&r.table.entries[reused]), refused_incarnation);
}

struct NoEnd;
impl crate::fsd_escrow::Endpoint for NoEnd {
    fn pipe_id(&self) -> crate::object::PipeId {
        panic!("no endpoint")
    }
}

/// B2-F3 through the production table sequence: the spawn call narrows its
/// Created child by PID (`restrict_created_child`), then `publish` makes it
/// Runnable. At its first dispatch (`claim_cpu`) the entry gate already
/// refuses it every legacy spawn; an unnarrowed sibling keeps them.
#[test]
fn accounted_only_child_is_barred_at_its_first_dispatch() {
    use crate::fsd_enrollment::spawn_gate;
    use crate::syscall::{ERROR_RIGHTS, SYS_SPAWN, SYS_SPAWN_MANY_COPY};
    let escrow = crate::fsd_escrow::EscrowTable::<NoEnd>::new();
    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let init_pid = r.table.entries[init].pid;
    publish(&mut r, init_pid);
    let spawn = |r: &mut Recorder, narrow: bool| {
        let child = r.table.claim(init_pid, 7).unwrap();
        r.table.entries[child].may_spawn = true;
        let pid = r.table.entries[child].pid;
        if narrow {
            assert!(r.table.restrict_created_child(pid));
        }
        assert_eq!(publish(r, pid), child);
        child
    };
    let barred = spawn(&mut r, true);
    let sibling = spawn(&mut r, false);
    for (index, refused) in [(barred, true), (sibling, false)] {
        r.table.entries[index].claim_cpu(0);
        assert_eq!(r.table.entries[index].state, ProcessState::Running);
        assert_eq!(r.table.entries[index].accounted_spawn_only, refused);
        for profile in [false, true] {
            for number in [SYS_SPAWN, SYS_SPAWN_MANY_COPY, 0x7ff1] {
                assert_eq!(
                    spawn_gate(&r.table, &escrow, index, profile, number),
                    if refused { Err(ERROR_RIGHTS) } else { Ok(()) }
                );
            }
        }
    }
}

/// A refused narrowing (no Created child under that PID) changes nothing,
/// and the spawn call's discard (`abort`) then leaves no child at all: no
/// slot, no runnable entry, no handle to it in the parent.
#[test]
fn refused_narrowing_leaves_no_runnable_child_and_no_parent_handle() {
    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let init_pid = r.table.entries[init].pid;
    publish(&mut r, init_pid);
    r.table.entries[init].claim_cpu(0);
    let parent_handles = r.table.entries[init].handles.live_count();
    let child = r.table.claim(init_pid, 7).unwrap();
    let pid = r.table.entries[child].pid;
    // A wrong PID, and a child already published, are both refused.
    assert!(!r.table.restrict_created_child(pid + 1));
    assert!(!r.table.restrict_created_child(0));
    assert!(!r.table.entries[child].accounted_spawn_only);
    abort(&mut r, pid);
    assert_eq!(r.table.slot_of(pid), None);
    assert_eq!(r.table.entries[child].state, ProcessState::Empty);
    assert_eq!(r.table.first_runnable(), None);
    assert_eq!(r.table.entries[init].handles.live_count(), parent_handles);
    let published = r.table.claim(init_pid, 7).unwrap();
    let published_pid = r.table.entries[published].pid;
    publish(&mut r, published_pid);
    assert!(!r.table.restrict_created_child(published_pid));
    assert!(!r.table.entries[published].accounted_spawn_only);
}

/// Real teardown, not a slot overwrite: a narrowed child exits and is
/// released (`latch_exit`, `release`), or is aborted unpublished
/// (`abort`); the next claim of that slot starts unnarrowed.
#[test]
fn torn_down_accounted_only_slot_is_reused_unflagged() {
    let mut r = Recorder::new();
    let init = r.table.claim(0, 1).unwrap();
    let init_pid = r.table.entries[init].pid;
    publish(&mut r, init_pid);
    let child = r.table.claim(init_pid, 7).unwrap();
    let pid = r.table.entries[child].pid;
    assert!(r.table.restrict_created_child(pid));
    publish(&mut r, pid);
    let claim = r.table.entries[child].claim_cpu(0);
    r.table.entries[child].depart_cpu(claim);
    assert!(r.table.latch_exit(child, 0));
    r.table.release(child);
    let reused = r.table.claim(init_pid, 7).unwrap();
    assert_eq!(reused, child);
    assert!(!r.table.entries[reused].accounted_spawn_only);
    let reused_pid = r.table.entries[reused].pid;
    assert!(r.table.restrict_created_child(reused_pid));
    abort(&mut r, reused_pid);
    let again = r.table.claim(init_pid, 7).unwrap();
    assert_eq!(again, child);
    assert!(!r.table.entries[again].accounted_spawn_only);
}
