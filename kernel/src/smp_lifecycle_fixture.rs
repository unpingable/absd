//! Kernel-owned lifecycle qualification assembly; explicit test-init only.
use super::{
    EXPECTED_PID, EXPECTED_SLOT, MAPPING_PIN, NEXT_MODE, STOP_ACK_BASE, STOP_OBSERVED_BASE,
    STOP_REQUEST_EPOCH, STOP_REQUEST_PID, STOP_REQUEST_SLOT, STOP_REQUEST_TICK,
};
use crate::{ap, cpu, kernel_lock, sched, serial, vm};
use absd_kernel::layout::USER_HEAP_BASE;
use absd_kernel::process::{ProcessState, StopState};
use core::arch::asm;
use core::sync::atomic::Ordering;

/// BSP's exact BKL-owned request linearization. AP never reads PIT ticks;
/// the sampled request/fence interval is a measurement, not a hard bound.
pub(crate) fn record_remote_request(token: ap::StopToken) {
    kernel_lock::assert_held(kernel_lock::BSP);
    assert_eq!(token.claim.cpu, kernel_lock::FIXTURE_AP);
    assert_eq!(STOP_REQUEST_PID.load(Ordering::Acquire), 0);
    STOP_REQUEST_SLOT.store(token.slot, Ordering::Relaxed);
    STOP_REQUEST_EPOCH.store(token.claim.epoch, Ordering::Relaxed);
    STOP_REQUEST_TICK.store(sched::now(), Ordering::Relaxed);
    STOP_OBSERVED_BASE.store(ap::observed_count(), Ordering::Relaxed);
    STOP_ACK_BASE.store(ap::ack_count(), Ordering::Relaxed);
    STOP_REQUEST_PID.store(token.pid, Ordering::Release);
    serial::write("SMP STOP phase=request pid=");
    serial::decimal(token.pid);
    serial::write(" slot=");
    serial::decimal(token.slot as u64);
    serial::write(" epoch=");
    serial::decimal(token.claim.epoch);
    serial::write(" tick=");
    serial::decimal(sched::now());
    serial::write("\n");
}

pub(crate) fn install() {
    kernel_lock::assert_held(kernel_lock::BSP);
    ap::install_fixture_callbacks(claim_child, run_child);
}

/// This runs after the child is published, while the spawner still owns the
/// BSP syscall stack.  AP may claim only that child; the BSP yields the BKL
/// without yielding its own process ownership or any mutable table borrow.
pub(crate) fn after_publication(current: usize, child: u64) {
    kernel_lock::assert_held(kernel_lock::BSP);
    assert_eq!(cpu::current(), current);
    let mode = NEXT_MODE.fetch_add(1, Ordering::AcqRel);
    assert!(mode < 4, "unexpected lifecycle child publication");
    let table = unsafe { sched::table() };
    let child_slot = table.slot_of(child).expect("fixture child absent");
    assert_eq!(table.entries[child_slot].state, ProcessState::Runnable);
    assert_eq!(table.entries[current].state, ProcessState::Running);
    let parent_pid = table.entries[current].pid;
    let parent_claim = table.entries[current].cpu_owner.expect("spawner unowned");
    assert_eq!(parent_claim.cpu, kernel_lock::BSP);
    EXPECTED_SLOT.store(child_slot, Ordering::Relaxed);
    EXPECTED_PID.store(child, Ordering::Release);
    ap::start_fixture();
    // AP has no PIT source; the BSP's TSC bound does not depend on an IRQ.
    // IRQ0/4/14 remain lock-free while this continuation is open.
    let start = unsafe { core::arch::x86_64::_rdtsc() };
    kernel_lock::release(kernel_lock::BSP);
    unsafe { asm!("sti", options(nomem, nostack)) };
    let token = loop {
        if let Some(token) = ap::poll_claimed() {
            if token.slot != child_slot || token.pid != child {
                unsafe { asm!("cli", options(nomem, nostack)) };
                kernel_lock::acquire(kernel_lock::BSP);
                panic!("AP claimed a different child");
            }
            let active = if mode == 3 {
                true // AP is held before resource entry for this control.
            } else if mode == 0 {
                ap::poll_resource_active(token)
            } else {
                ap::poll_handler_active(token)
            };
            if active {
                break token;
            }
        }
        if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) >= ap::FIXTURE_STOP_TSC_BOUND
        {
            unsafe { asm!("cli", options(nomem, nostack)) };
            kernel_lock::acquire(kernel_lock::BSP);
            panic!("AP fixture did not claim resources");
        }
        core::hint::spin_loop();
    };
    unsafe { asm!("cli", options(nomem, nostack)) };
    kernel_lock::acquire(kernel_lock::BSP);
    let table = unsafe { sched::table() };
    assert_eq!(table.entries[current].pid, parent_pid);
    assert_eq!(table.entries[current].cpu_owner, Some(parent_claim));
    assert_eq!(table.entries[child_slot].cpu_owner, Some(token.claim));
    assert_eq!(table.entries[child_slot].stop, StopState::Active);
    if mode == 3 {
        // This request is committed while AP owns the process but before it
        // loads victim resources. Repeating the exact token must be a no-op;
        // a single post-pivot ACK and drain still produce one outcome.
        table.entries[child_slot].stop = StopState::Requested;
        record_remote_request(token);
        let ack_before = ap::ack_count();
        kernel_lock::signal_remote_stop(child_slot, child, token.claim);
        // Select the existing repeat-stop case after AP departure but before
        // BSP consumes its ACK. BKL remains held, so no drain or slot reuse
        // can occur; AP's early-stop path needs no BKL to leave resources.
        let start = unsafe { core::arch::x86_64::_rdtsc() };
        while !ap::poll_ack_pending(token) {
            assert!(
                unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start)
                    < ap::FIXTURE_STOP_TSC_BOUND,
                "repeat-stop fixture did not reach AP departure"
            );
            core::hint::spin_loop();
        }
        assert_eq!(ap::ack_count(), ack_before + 1);
        serial::write("SMP STOP REPEAT phase=departed-before-drain\n");
        kernel_lock::signal_remote_stop(child_slot, child, token.claim);
    }
}

unsafe fn claim_child() -> Option<ap::VictimLease> {
    kernel_lock::assert_held(kernel_lock::FIXTURE_AP);
    let pid = EXPECTED_PID.load(Ordering::Acquire);
    let slot = EXPECTED_SLOT.load(Ordering::Relaxed);
    let table = unsafe { sched::table() };
    let process = table.entries.get_mut(slot)?;
    if pid == 0 || process.pid != pid || process.state != ProcessState::Runnable {
        return None;
    }
    let claim = process.claim_cpu(kernel_lock::FIXTURE_AP);
    Some(ap::VictimLease {
        token: ap::StopToken { slot, pid, claim },
        mode: match NEXT_MODE.load(Ordering::Acquire) - 1 {
            0 => ap::FixtureMode::LogicalUser,
            1 => ap::FixtureMode::BoundedHandler,
            2 => ap::FixtureMode::MappingContinuation,
            3 => ap::FixtureMode::EarlyStop,
            _ => return None,
        },
        cr3: process.address_space.root,
        kernel_stack_base: process.task.kernel_stack_base,
        kernel_stack_top: process.task.kernel_stack_top,
    })
}

unsafe fn run_child(lease: ap::VictimLease) {
    match lease.mode {
        ap::FixtureMode::LogicalUser => {}
        ap::FixtureMode::EarlyStop => ap::fixture_fail_closed(),
        ap::FixtureMode::BoundedHandler => ap::mark_handler_active(),
        ap::FixtureMode::MappingContinuation => {
            kernel_lock::acquire(kernel_lock::FIXTURE_AP);
            {
                let process = &mut unsafe { sched::table() }.entries[lease.token.slot];
                assert_eq!(process.pid, lease.token.pid);
                assert_eq!(process.cpu_owner, Some(lease.token.claim));
                assert_eq!(process.stop, StopState::Active);
                unsafe {
                    vm::map_user_page(
                        vm::frames(),
                        &mut process.address_space,
                        process.pid as u32,
                        USER_HEAP_BASE,
                        true,
                        false,
                    )
                }
                .expect("AP mapping fixture failed");
            }
            // The map is committed; this continuation pin remains until the
            // handler stops, so BSP reclamation must wait for departure ACK.
            MAPPING_PIN.store(true, Ordering::Release);
            kernel_lock::release(kernel_lock::FIXTURE_AP);
            // Publish the continuation only after mapping and pin commit.
            // BSP may now request stop while the pin is still live.
            ap::mark_handler_active();
        }
    }
    let start = unsafe { core::arch::x86_64::_rdtsc() };
    while !ap::fixture_stop_requested(lease.token) {
        if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) >= ap::FIXTURE_STOP_TSC_BOUND
        {
            ap::fixture_fail_closed();
        }
        core::hint::spin_loop();
    }
    if lease.mode == ap::FixtureMode::MappingContinuation {
        MAPPING_PIN.store(false, Ordering::Release);
    }
}
