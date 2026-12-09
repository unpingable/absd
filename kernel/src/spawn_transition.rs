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
    fn reason(&self) -> crate::process::SpawnAbort;
    /// Closes the Created root's logical authority while its stamp is present.
    fn fence(&mut self, index: usize);
    fn release_handle(&mut self, index: usize, value: u64, handle: Handle);
    /// Returns true when an acknowledged teardown remains pending.
    fn release_resources(&mut self, index: usize) -> bool;
    /// Ends a construction refusal whose resource release completed immediately.
    fn refuse_construction(&mut self, index: usize);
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
    if effects.release_resources(index) {
        #[cfg(feature = "memory-object-experiment")]
        {
            let reason = effects.reason();
            effects.table().entries[index].runtime_abort = Some(reason);
        }
        return;
    }
    effects.spawn_aborted(index);
    effects.table().unclaim(index);
    effects.after_unclaim();
}

pub fn refuse(effects: &mut impl AbortEffects, pid: u64) {
    let index = effects.table().slot_of(pid).expect("refuse unknown spawn");
    if effects.release_resources(index) {
        #[cfg(feature = "memory-object-experiment")]
        {
            let child = &mut effects.table().entries[index];
            // Construction never retained these handles. Discard them before
            // either the abort retry or bound retirement takes over the slot.
            while child.handles.take_any().is_some() {}
            child.runtime_abort = Some(crate::process::SpawnAbort::Abandoned);
        }
        return;
    }
    effects.refuse_construction(index);
}

pub fn retry_deferred_abort(effects: &mut impl AbortEffects, pid: u64) {
    let _ = retry_abort(effects, pid);
}

pub fn retry_abort(effects: &mut impl AbortEffects, pid: u64) -> bool {
    #[cfg(feature = "memory-object-experiment")]
    {
        let index = effects
            .table()
            .slot_of(pid)
            .expect("retry unknown spawn abort");
        if !effects.table().entries[index].is_retiring()
            || !effects.table().entries[index].runtime_exit_pending
        {
            return false;
        }
        if effects.release_resources(index) {
            return false;
        }
        effects.table().entries[index].complete_runtime_exit();
        effects.table().entries[index]
            .runtime_abort
            .take()
            .expect("deferred spawn abort lost its reason");
        effects.spawn_aborted(index);
        effects.table().unclaim(index);
        effects.after_unclaim();
        true
    }
    #[cfg(not(feature = "memory-object-experiment"))]
    {
        let _ = (effects, pid);
        false
    }
}

#[cfg(test)]
#[path = "spawn_transition_tests.rs"]
mod tests;
