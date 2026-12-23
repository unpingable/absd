//! Bound end continuations, serviced under the existing scheduler lock.
use super::*;
use absd_kernel::process::StopState;
use absd_kernel::session_retirement::{self, Effects};
use absd_kernel::syscall::Outcome;

struct KernelEffects;

impl Effects for KernelEffects {
    fn table(&mut self) -> &mut ProcessTable {
        unsafe { table() }
    }

    fn drain_resources(&mut self, slot: usize, pid: u64) -> bool {
        unsafe {
            assert_eq!(table().entries[slot].pid, pid);
            let claim = table().entries[slot]
                .pending_end
                .expect("bound drain without end")
                .stop_claim;
            let Some(drained) = drain_process_resources(slot) else {
                return false;
            };
            assert_eq!(drained.0, pid);
            if let Some(claim) = claim {
                crate::smp_user::reclaimed(slot, pid, claim);
            }
            true
        }
    }

    fn before_reap(&mut self, slot: usize, pid: u64, published: bool) {
        unsafe {
            assert_eq!(table().entries[slot].pid, pid);
            if published {
                #[cfg(target_arch = "x86_64")]
                crate::smp_operator::release(slot, &table().entries[slot]);
                stats().reaps += 1;
            }
        }
    }

    fn spawn_aborted(&mut self, slot: usize, pid: u64) {
        unsafe {
            assert_eq!(table().entries[slot].pid, pid);
            record_spawn_aborted(slot, absd_kernel::process::SpawnAbort::BoundEnd);
        }
    }

    fn terminal_ready(&mut self, slot: usize, pid: u64, outcome: Outcome) {
        unsafe {
            let parent = {
                let entry = &table().entries[slot];
                assert_eq!(entry.pid, pid);
                assert_eq!(entry.outcome(), Some(outcome));
                assert_eq!(entry.handles.live_count(), 0);
                assert_eq!(vm::frames().frames_owned_by(pid as u32), 0);
                #[cfg(target_arch = "x86_64")]
                crate::smp_operator::terminal(entry);
                absd_kernel::kernel_record::write_bound_end(entry, outcome, serial::write);
                entry.parent
            };
            finish_terminated_process(slot, pid, parent);
            // A kill waiter observes the entire bound subtree, not just this
            // process's earlier physical frame destruction. Caller loss is OK.
            if let Some(index) = table().slot_of(parent) {
                let waiter = &mut table().entries[index];
                if waiter.state == ProcessState::Waiting
                    && waiter.wait_kind == WaitKind::StopFence
                    && waiter.wait_target == pid
                    && waiter.stop == StopState::Active
                {
                    waiter.clear_wait();
                    waiter.task.context.set_result(0);
                    make_runnable(waiter);
                }
            }
        }
    }
}

/// Latch before publishing any terminal state. CPU stop requests and their
/// deadlines belong to the kernel records, independently of a caller's wait.
pub(crate) unsafe fn begin_bound_end(index: usize, outcome: Outcome) -> bool {
    crate::kernel_lock::assert_current_owner();
    {
        let t = unsafe { table() };
        let p = &t.entries[index];
        if p.is_terminal()
            || (p.bound_account == 0
                && p.pending_end.is_none()
                && t.bound_child_record(p.pid).is_none())
        {
            return false;
        }
    }
    let until =
        deadline(crate::syscalls::STOP_OBSERVE_TICKS).expect("bound end deadline exhausted");
    let mut existed = [false; MAX_PROCESSES];
    let pid = unsafe {
        for (slot, entry) in table().entries.iter().enumerate() {
            existed[slot] = entry.pending_end.is_some();
        }
        table().entries[index].pid
    };
    if !unsafe { table() }.begin_bound_end(pid, outcome, until) {
        return false;
    }
    #[cfg(feature = "linux-l1")]
    absd_kernel::foreign::write_bound_supervisor_losses(
        unsafe { table() },
        index,
        &existed,
        serial::write,
    );
    for (slot, existed) in existed.into_iter().enumerate() {
        let (pid, ending, self_owned) = unsafe {
            let p = &table().entries[slot];
            (
                p.pid,
                p.pending_end,
                slot == cpu::current() && p.cpu_owner.is_some_and(|claim| claim.cpu == cpu::id()),
            )
        };
        let Some(end) = ending else { continue };
        // Logical end is latched for every affected record before signalling
        // stops. Fence publication without holding a table borrow over drops.
        unsafe { crate::syscalls::fence_fsd_process(slot) };
        if !existed && !end.was_created {
            unsafe {
                match end.outcome {
                    Outcome::Exited(_) => stats().exits += 1,
                    Outcome::Faulted { .. } => stats().faults += 1,
                    Outcome::Killed => stats().kills += 1,
                }
            }
        }
        if !self_owned && let Some((slot, claim)) = unsafe { table() }.request_bound_stop(pid) {
            crate::kernel_lock::signal_remote_stop(slot, pid, claim);
        }
    }
    true
}

pub(crate) unsafe fn progress_bound_ends() {
    crate::kernel_lock::assert_current_owner();
    // APs can latch ends and depart. Leave every drain pending for the
    // BSP scheduler pass under the same lock, before taking any claim.
    // Resource destruction can release display or HDA ownership.
    if !cpu::is_bootstrap_processor() {
        return;
    }
    if unsafe { table() }
        .entries
        .iter()
        .any(|entry| entry.state == ProcessState::Terminating)
    {
        session_retirement::progress(&mut KernelEffects);
    }
}
