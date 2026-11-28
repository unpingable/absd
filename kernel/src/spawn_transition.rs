//! The table-side sequences of `sched::activate_spawn` and `sched::abort_spawn`.
//! The kernel runs them through its effects; host tests run the same
//! functions, so a dropped or reordered step fails there too.
use crate::handle::Handle;
use crate::process::{ProcessState, ProcessTable};

/// What publication needs beyond the table.
pub trait PublishEffects {
    fn table(&mut self) -> &mut ProcessTable;
    /// Per-CPU and operator preparation of the still-Created child.
    fn prepare(&mut self, index: usize);
    /// Commits the child's `SPAWN OK` and its `SPAWN BINDING` (K3: before it
    /// can be selected).
    fn spawn_ok(&mut self, index: usize);
}

/// Publishes a completely built child: open ancestry, Created, prepared,
/// `SPAWN OK` committed, then the one Created -> Runnable move.
pub fn publish(effects: &mut impl PublishEffects, pid: u64) -> usize {
    let index = effects
        .table()
        .slot_of(pid)
        .expect("activate unknown spawn");
    assert!(
        effects.table().can_publish(pid),
        "activation outside open ancestry"
    );
    if effects.table().entries[index].state != ProcessState::Created {
        panic!("activate pid {pid} outside Created state");
    }
    effects.prepare(index);
    effects.spawn_ok(index);
    effects.table().entries[index].state = ProcessState::Runnable;
    index
}

/// What abandoning a Created child needs beyond the table.
pub trait AbortEffects {
    fn table(&mut self) -> &mut ProcessTable;
    /// Closes the Created root's logical authority while its stamp is present.
    fn fence(&mut self, index: usize);
    fn release_handle(&mut self, index: usize, value: u64, handle: Handle);
    fn release_resources(&mut self, index: usize);
    /// Writes `SPAWN ABORTED`, after every handle and frame is returned.
    fn spawn_aborted(&mut self, index: usize);
    /// Account retirement once the claim is given back.
    fn after_unclaim(&mut self);
}

/// Abandons a fully built but unpublished child: fence, release each handle,
/// release resources, record, give the claim (and its PID if newest) back.
pub fn abort(effects: &mut impl AbortEffects, pid: u64) {
    let index = effects.table().begin_created_abort(pid);
    effects.fence(index);
    while let Some((value, handle)) = effects.table().entries[index].handles.take_any_issued() {
        effects.release_handle(index, value, handle);
    }
    effects.release_resources(index);
    effects.spawn_aborted(index);
    effects.table().unclaim(index);
    effects.after_unclaim();
}

#[cfg(test)]
#[path = "spawn_transition_tests.rs"]
mod tests;
