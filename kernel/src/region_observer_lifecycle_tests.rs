use crate::memory::{FrameAllocator, PAGE_SIZE};
use crate::process::{Identity, ProcessState, ProcessTable, StopState};
use std::boxed::Box;

#[test]
fn actual_claim_identity_survives_failed_construction_and_slot_reuse() {
    let mut table = Box::new(ProcessTable::new());
    let mut frames = Box::new(FrameAllocator::new());
    frames.add_usable(PAGE_SIZE, 8 * PAGE_SIZE);
    let slot = table.claim(0, 0).unwrap();
    let first = table.entries[slot].identity();
    frames
        .observe_process_claim(slot, &table.entries[slot])
        .unwrap();
    // No root or declaration was installed before this construction refused.
    assert!(table.entries[slot].region_owner.is_none());
    let summary = frames.observe_process_close(&table.entries[slot]).unwrap();
    assert_eq!(summary.identity, first);
    assert!(summary.closed);
    table.unclaim(slot);
    let again = table.claim(0, 0).unwrap();
    assert_eq!(again, slot);
    let second = table.entries[slot].identity();
    assert_ne!(second, first);
    frames
        .observe_process_claim(slot, &table.entries[slot])
        .unwrap();
    assert!(frames.observe_snapshot(first).is_err());
    assert_eq!(frames.observe_snapshot(second).unwrap().current.owned(), 0);
}

#[test]
fn zero_frames_cannot_substitute_for_cpu_departure_or_region_identity() {
    let mut table = Box::new(ProcessTable::new());
    let mut frames = Box::new(FrameAllocator::new());
    let slot = table.claim(0, 0).unwrap();
    let process = &mut table.entries[slot];
    frames.observe_process_claim(slot, process).unwrap();
    let id = process.identity();
    process.region_owner = Some(id);
    process.state = ProcessState::Runnable;
    let claim = process.claim_cpu(0);
    assert!(frames.observe_process_close(process).is_err());
    process.stop = StopState::Requested;
    assert!(frames.observe_process_close(process).is_err());
    process.depart_cpu(claim);
    assert_eq!(process.stop, StopState::Departed);
    process.region_owner = Some(Identity {
        pid: id.pid,
        incarnation: id.incarnation + 1,
    });
    assert!(frames.observe_process_close(process).is_err());
    process.region_owner = Some(id);
    assert!(frames.observe_process_close(process).unwrap().closed);
}

#[test]
fn live_root_and_kernel_stack_metadata_prevent_premature_terminal_summary() {
    let mut table = Box::new(ProcessTable::new());
    let mut frames = Box::new(FrameAllocator::new());
    let slot = table.claim(0, 0).unwrap();
    let process = &mut table.entries[slot];
    frames.observe_process_claim(slot, process).unwrap();
    process.address_space.root = PAGE_SIZE;
    assert!(frames.observe_process_close(process).is_err());
    process.address_space.root = 0;
    process.task.kernel_stack_base = PAGE_SIZE;
    assert!(frames.observe_process_close(process).is_err());
    process.task.kernel_stack_base = 0;
    assert!(frames.observe_process_close(process).unwrap().closed);
}

#[test]
fn claim_only_attaches_to_fresh_created_metadata_before_backing() {
    let mut table = Box::new(ProcessTable::new());
    let mut frames = Box::new(FrameAllocator::new());
    frames.add_usable(PAGE_SIZE, 8 * PAGE_SIZE);
    let slot = table.claim(0, 0).unwrap();
    let p = &mut table.entries[slot];
    let id = p.identity();
    p.region_owner = Some(id);
    assert!(frames.observe_process_claim(slot, p).is_err());
    p.region_owner = None;
    p.task.kernel_stack_top = PAGE_SIZE;
    assert!(frames.observe_process_claim(slot, p).is_err());
    p.task.kernel_stack_top = 0;
    let region = crate::regions::Region::new(
        crate::layout::USER_HEAP_BASE,
        crate::layout::USER_HEAP_BASE + PAGE_SIZE,
        crate::layout::USER_HEAP_BASE + PAGE_SIZE,
        crate::regions::Permissions::READ_WRITE,
        crate::regions::Kind::Anonymous,
    )
    .unwrap();
    p.region_plan.insert(region).unwrap();
    assert!(frames.observe_process_claim(slot, p).is_err());
    p.region_plan = crate::regions::RegionPlan::EMPTY;
    p.state = ProcessState::Runnable;
    assert!(frames.observe_process_claim(slot, p).is_err());
    let cpu = p.claim_cpu(0);
    assert!(frames.observe_process_claim(slot, p).is_err());
    p.depart_cpu(cpu);
    p.state = ProcessState::Created;
    p.stop = StopState::Requested;
    assert!(frames.observe_process_claim(slot, p).is_err());
    p.stop = StopState::Active;
    p.address_space.root = PAGE_SIZE;
    assert!(frames.observe_process_claim(slot, p).is_err());
    p.address_space = crate::process::AddressSpace::EMPTY;
    let frame = frames
        .allocate(crate::memory::FrameOwner::UserPage(id.pid as u32))
        .unwrap();
    assert!(frames.observe_process_claim(slot, p).is_err());
    frames
        .free(frame, crate::memory::FrameOwner::UserPage(id.pid as u32))
        .unwrap();
    frames.observe_process_claim(slot, p).unwrap();
}
