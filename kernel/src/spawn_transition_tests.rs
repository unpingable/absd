//! The kernel's own publish/abort sequences, with recording effects. Frames,
//! CPUs and object release are replaced by a step log; the table work and its
//! order are the production functions'.
use super::*;
use crate::handle::{Object, RIGHT_WRITE};
use crate::observation::{INCARNATION_WORD, process_record};
use crate::process::Process;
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
    AfterUnclaim(Option<usize>),
}

struct Recorder {
    table: ProcessTable,
    steps: Vec<Step>,
    aborting: u64,
}

impl Recorder {
    fn new() -> Self {
        Self {
            table: ProcessTable::new(),
            steps: Vec::new(),
            aborting: 0,
        }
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
    fn fence(&mut self, index: usize) {
        self.aborting = self.table.entries[index].pid;
        self.steps
            .push(Step::Fence(index, self.table.entries[index].state));
    }
    fn release_handle(&mut self, _index: usize, _value: u64, _handle: crate::handle::Handle) {
        self.steps.push(Step::ReleaseHandle);
    }
    fn release_resources(&mut self, index: usize) {
        let live = self.table.entries[index].handles.live_count();
        self.steps.push(Step::ReleaseResources(index, live));
    }
    fn spawn_aborted(&mut self, index: usize) {
        let p = &self.table.entries[index];
        let line = crate::kernel_record::spawn_aborted(
            p.pid,
            p.parent,
            "image",
            crate::process::SpawnAbort::Abandoned,
        );
        let live = p.handles.live_count();
        self.steps
            .push(Step::SpawnAborted(line.as_str().into(), live));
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
