//! Kernel-owned bound retirement ordering. Hardware/resource callbacks live
//! in the scheduler; no table borrow is retained across one of those calls.
use crate::process::{DrainPhase, MAX_PROCESSES, ProcessState, ProcessTable};
use crate::syscall::Outcome;

pub trait Effects {
    fn table(&mut self) -> &mut ProcessTable;
    /// Returns true when physical destruction completed.
    fn drain_resources(&mut self, slot: usize, pid: u64) -> bool;
    fn before_reap(&mut self, slot: usize, pid: u64, published: bool);
    fn terminal_ready(&mut self, slot: usize, pid: u64, outcome: Outcome);
    /// #231: a never-published child's only end record (instead of
    /// `terminal_ready`), written before its reap.
    fn spawn_aborted(&mut self, slot: usize, pid: u64);
}

enum Action {
    Drain {
        slot: usize,
        pid: u64,
    },
    Reap {
        slot: usize,
        pid: u64,
    },
    Publish {
        slot: usize,
        pid: u64,
        outcome: Outcome,
        was_created: bool,
    },
}

fn next(table: &mut ProcessTable, deferred: &[u64]) -> Option<Action> {
    for slot in 0..table.entries.len() {
        let pid = table.entries[slot].pid;
        if !deferred.contains(&pid) && table.take_bound_drain(pid) {
            return Some(Action::Drain { slot, pid });
        }
    }
    for parent in &table.entries {
        if parent.state != ProcessState::Terminating
            || !parent
                .pending_end
                .is_some_and(|end| end.phase == DrainPhase::Drained)
        {
            continue;
        }
        if let Some(slot) = table.entries.iter().position(|child| {
            child.parent == parent.pid && child.bound_account != 0 && child.is_terminal()
        }) {
            return Some(Action::Reap {
                slot,
                pid: table.entries[slot].pid,
            });
        }
    }
    for slot in 0..table.entries.len() {
        let entry = &table.entries[slot];
        let Some(end) = entry.pending_end else {
            continue;
        };
        let pid = entry.pid;
        if let Some(outcome) = table.publish_bound_end(pid) {
            return Some(Action::Publish {
                slot,
                pid,
                outcome,
                was_created: end.was_created,
            });
        }
    }
    None
}

fn reap(effects: &mut impl Effects, slot: usize, pid: u64, published: bool) {
    effects.before_reap(slot, pid, published);
    let table = effects.table();
    assert_eq!(
        table.entries[slot].pid, pid,
        "retirement reap identity changed"
    );
    assert!(table.entries[slot].is_terminal());
    // Asynchronous Created retirement may still have an old kernel
    // continuation referring to this PID. Never rewind it for reuse.
    table.release(slot);
}

/// Do bounded kernel work without waiting for a CPU or a userspace caller.
/// A record can drain, publish and be reaped at most once in this pass.
pub fn progress(effects: &mut impl Effects) -> usize {
    let budget = effects.table().entries.len() * 3;
    let mut deferred = [0; MAX_PROCESSES];
    let mut deferred_count = 0;
    let mut actions = 0;
    for _ in 0..budget {
        let Some(action) = next(effects.table(), &deferred[..deferred_count]) else {
            break;
        };
        match action {
            Action::Drain { slot, pid } => {
                if !effects.drain_resources(slot, pid) {
                    assert!(
                        effects.table().defer_bound_drain(pid),
                        "retirement defer identity changed"
                    );
                    deferred[deferred_count] = pid;
                    deferred_count += 1;
                    actions += 1;
                    continue;
                }
                assert!(
                    effects.table().mark_bound_drained(pid),
                    "retirement drain identity changed"
                );
            }
            Action::Reap { slot, pid } => reap(effects, slot, pid, true),
            Action::Publish {
                slot,
                pid,
                outcome,
                was_created,
            } => {
                if was_created {
                    assert!(
                        effects.table().parent_published(slot),
                        "SPAWN ABORTED before its parent's SPAWN OK"
                    );
                    effects.spawn_aborted(slot, pid);
                    reap(effects, slot, pid, false);
                } else {
                    effects.terminal_ready(slot, pid, outcome);
                }
            }
        }
        actions += 1;
    }
    actions
}

#[cfg(test)]
#[path = "session_retirement_tests.rs"]
mod tests;
