//! Created-child stop qualification control; explicit test-init only.
use super::{CREATED_ABORTED, CREATED_PID};
use crate::{ap, cpu, kernel_lock, sched, serial};
use absd_kernel::handle::Object;
use absd_kernel::process::{ProcessState, StopState};
use core::arch::asm;
use core::sync::atomic::Ordering;

pub(crate) fn install_created_stop() {
    kernel_lock::assert_held(kernel_lock::BSP);
    ap::install_bsp_stop_fixture(request_bsp_spawner_stop);
}

/// The sole controlled serialization gap between installing a child handle
/// and publishing that still-Created child. AP can request stop against the
/// exact BSP owner, but cannot reclaim the spawner or activate the child.
pub(crate) fn prepublication_gap(current: usize, child: u64, handle: u64) {
    kernel_lock::assert_held(kernel_lock::BSP);
    assert_eq!(cpu::current(), current);
    let table = unsafe { sched::table() };
    let spawner = &table.entries[current];
    let claim = spawner.cpu_owner.expect("Created spawner not CPU-owned");
    assert_eq!(claim.cpu, kernel_lock::BSP);
    assert_eq!(spawner.state, ProcessState::Running);
    assert_eq!(spawner.stop, StopState::Active);
    assert_eq!(
        spawner.handles.lookup(handle).unwrap().object,
        Object::Process(child)
    );
    let child_slot = table.slot_of(child).expect("Created child missing");
    assert_eq!(table.entries[child_slot].state, ProcessState::Created);
    let token = ap::StopToken {
        slot: current,
        pid: spawner.pid,
        claim,
    };
    assert_eq!(CREATED_PID.swap(child, Ordering::AcqRel), 0);
    ap::start_bsp_stop_fixture(token);
    let start = unsafe { core::arch::x86_64::_rdtsc() };
    kernel_lock::release(kernel_lock::BSP);
    unsafe { asm!("sti", options(nomem, nostack)) };
    while !ap::poll_bsp_stop_committed(token) {
        if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) >= ap::FIXTURE_STOP_TSC_BOUND
        {
            unsafe { asm!("cli", options(nomem, nostack)) };
            kernel_lock::acquire(kernel_lock::BSP);
            panic!("Created spawner stop was not committed");
        }
        core::hint::spin_loop();
    }
    unsafe { asm!("cli", options(nomem, nostack)) };
    kernel_lock::acquire(kernel_lock::BSP);
    let table = unsafe { sched::table() };
    assert_eq!(table.entries[current].pid, token.pid);
    assert_eq!(table.entries[current].cpu_owner, Some(token.claim));
    assert_eq!(table.entries[current].stop, StopState::Requested);
    assert_eq!(table.entries[child_slot].state, ProcessState::Created);
    assert!(table.entries[current].handles.has_process(child));
    serial::write("SMP CREATED phase=request-observed-bsp pid=");
    serial::decimal(token.pid);
    serial::write(" child=");
    serial::decimal(child);
    serial::write(" tick=");
    serial::decimal(sched::now());
    serial::write("\n");
}

unsafe fn request_bsp_spawner_stop(token: ap::StopToken) -> bool {
    kernel_lock::assert_held(kernel_lock::FIXTURE_AP);
    let child_pid = CREATED_PID.load(Ordering::Acquire);
    let table = unsafe { sched::table() };
    let child_created = table
        .slot_of(child_pid)
        .is_some_and(|slot| table.entries[slot].state == ProcessState::Created);
    let Some(spawner) = table.entries.get_mut(token.slot) else {
        return false;
    };
    if child_pid == 0
        || spawner.pid != token.pid
        || spawner.cpu_owner != Some(token.claim)
        || spawner.state != ProcessState::Running
        || spawner.stop != StopState::Active
        || !spawner.handles.has_process(child_pid)
        || !child_created
    {
        return false;
    }
    spawner.stop = StopState::Requested;
    true
}

/// BSP calls this only after its CPU-owned reaper has checked actual
/// RSP/CR3/TSS departure and drained the stopped spawner. The child was
/// never published; its installed handle and all frames were rolled back.
pub(crate) fn on_bsp_spawner_departed(token: ap::StopToken) {
    kernel_lock::assert_held(kernel_lock::BSP);
    assert!(ap::poll_bsp_stop_committed(token));
    let child = CREATED_PID.load(Ordering::Acquire);
    assert_ne!(child, 0);
    assert!(unsafe { sched::table() }.slot_of(child).is_none());
    CREATED_PID.store(0, Ordering::Release);
    CREATED_ABORTED.fetch_add(1, Ordering::AcqRel);
    serial::write("SMP CREATED phase=departed-drained pid=");
    serial::decimal(token.pid);
    serial::write(" tick=");
    serial::decimal(sched::now());
    serial::write("\n");
    ap::complete_bsp_stop_fixture(token);
}
