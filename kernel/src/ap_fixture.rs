//! Dedicated test-init AP lifecycle and Created-stop backend.

use super::*;

core::arch::global_asm!(include_str!("ap_fixture.S"), options(att_syntax));

/// Called by AP assembly with IF=0 on the just-loaded victim stack. A
/// request already present at this boundary suppresses callback execution;
/// the assembly still pivots back before any ACK can be published.
#[unsafe(no_mangle)]
extern "C" fn ap_victim_entry_gate() -> u64 {
    RESOURCE_ACTIVE.store(true, Ordering::Release);
    let state = REQUEST_STATE.load(Ordering::Acquire);
    if state == 0 {
        return 1;
    }
    let lease = unsafe { (*core::ptr::addr_of!(ACTIVE_LEASE)).expect("AP lease absent") };
    let requested = token_from_fields(&REQUEST_SLOT, &REQUEST_PID, &REQUEST_EPOCH);
    if !matches!(state, 1 | 2) || requested != lease.token {
        fail_closed();
    }
    0
}

/// Called on the real victim stack by ap_enter_victim. No AP syscall or
/// ordinary scheduler entry is reachable from this callback boundary.
#[unsafe(no_mangle)]
extern "C" fn ap_fixture_run_current() {
    let lease = unsafe { (*core::ptr::addr_of!(ACTIVE_LEASE)).expect("AP fixture missing lease") };
    // The IPI may arrive between the assembly entry gate and this call.
    // Recheck the exact request at the callback boundary so a request that
    // has already been published cannot start the controlled callback.
    match REQUEST_STATE.load(Ordering::Acquire) {
        0 => {}
        1 | 2 => {
            if token_from_fields(&REQUEST_SLOT, &REQUEST_PID, &REQUEST_EPOCH) != lease.token {
                fail_closed();
            }
            return;
        }
        _ => fail_closed(),
    }
    let callback = unsafe { (*core::ptr::addr_of!(RUN_FIXTURE)).expect("AP run callback missing") };
    unsafe { callback(lease) };
}

fn wait_for_observed_stop(lease: VictimLease) {
    let start = unsafe { core::arch::x86_64::_rdtsc() };
    unsafe { asm!("sti", options(nomem, nostack)) };
    loop {
        match REQUEST_STATE.load(Ordering::Acquire) {
            2 => {
                unsafe { asm!("cli", options(nomem, nostack)) };
                let requested = token_from_fields(&REQUEST_SLOT, &REQUEST_PID, &REQUEST_EPOCH);
                if requested != lease.token {
                    fail_closed();
                }
                return;
            }
            0 | 1 => {}
            _ => fail_closed(),
        }
        // AP owns no timer. Polling the TSC with IF=1 bounds a missing
        // request or lost IPI without relying on another wake source.
        if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) >= STOP_TSC_BOUND {
            fail_closed();
        }
        core::hint::spin_loop();
    }
}

fn assert_ap_departed(lease: VictimLease) {
    let rsp: u64;
    let cr3: u64;
    unsafe {
        asm!("mov {}, rsp", out(reg) rsp, options(nostack, preserves_flags));
        asm!("mov {}, cr3", out(reg) cr3, options(nostack, preserves_flags));
    }
    let tss_ptr = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(AP_TSS_RSP0_ADDRESS)) };
    let rsp0 = unsafe { core::ptr::read_unaligned(tss_ptr as *const u64) };
    let boot = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(AP_BOOT_CR3)) };
    let ap_stack_base = core::ptr::addr_of!(AP_BOOT_STACK).cast::<Stack>() as u64;
    if rsp < ap_stack_base
        || rsp >= ap_stack_base + STACK_BYTES as u64
        || rsp >= lease.kernel_stack_base && rsp < lease.kernel_stack_top
        || cr3 != boot
        || cr3 == lease.cr3
        || rsp0 != entry_stack_top(AP_ID)
        || rsp0 >= lease.kernel_stack_base && rsp0 < lease.kernel_stack_top
    {
        fail_closed();
    }
}

pub(super) fn run_one_fixture() {
    if !crate::kernel_lock::active() {
        fail_closed();
    }
    crate::kernel_lock::acquire_until(
        crate::kernel_lock::FIXTURE_AP,
        COMMAND_DEADLINE.load(Ordering::Relaxed),
    );
    let callback =
        unsafe { (*core::ptr::addr_of!(CLAIM_FIXTURE)).expect("AP claim callback missing") };
    let Some(lease) = (unsafe { callback() }) else {
        fail_closed()
    };
    if lease.token.claim.cpu != AP_ID
        || lease.token.pid == 0
        || lease.cr3 == 0
        || lease.kernel_stack_base == 0
        || lease.kernel_stack_top <= lease.kernel_stack_base
        || lease.kernel_stack_top & 0xf != 0
    {
        fail_closed();
    }
    unsafe { core::ptr::write(core::ptr::addr_of_mut!(ACTIVE_LEASE), Some(lease)) };
    store_token(lease.token, &REQUEST_SLOT, &REQUEST_PID, &REQUEST_EPOCH);
    CLAIMED.store(true, Ordering::Release);
    crate::kernel_lock::release(crate::kernel_lock::FIXTURE_AP);
    if lease.mode == FixtureMode::EarlyStop {
        // This is the deterministic claim-to-hardware boundary case. The BSP
        // may request stop once it sees CLAIMED; AP remains on its own stack,
        // boot CR3 and entry TSS until its IPI handler observes that token.
        wait_for_observed_stop(lease);
    }
    // A request may arrive before this call or while the callback runs.
    // Only this assembly may touch the victim stack/CR3/TSS on AP.
    unsafe { ap_enter_victim(lease.cr3, lease.kernel_stack_top, lease.kernel_stack_top) };
    assert_ap_departed(lease);
    RESOURCE_ACTIVE.store(false, Ordering::Release);
    HANDLER_ACTIVE.store(false, Ordering::Release);
    if crate::kernel_lock::owner() == Some(crate::kernel_lock::FIXTURE_AP) {
        fail_closed();
    }
    // The assembly has restored AP RSP, boot CR3 and entry TSS.rsp0. Keep
    // interrupts enabled only while waiting for the IPI observation.
    wait_for_observed_stop(lease);
    unsafe { core::ptr::write(core::ptr::addr_of_mut!(ACTIVE_LEASE), None) };
    store_token(lease.token, &ACK_SLOT, &ACK_PID, &ACK_EPOCH);
    REQUEST_STATE.store(3, Ordering::Release);
    CLAIMED.store(false, Ordering::Release);
    if ACK_COUNT.fetch_add(1, Ordering::Release) == u64::MAX {
        fail_closed();
    }
    ACK_STATE.store(1, Ordering::Release);
    // Wake a BSP that is in idle `hlt`; it will Acquire the ACK and drain.
    // The fixed IPI is handled by its own BSP gate installed by the owner.
    // That BSP gate must not acquire the BKL or mutate the process table.
    send_ipi_to(0, FIXED | u32::from(BSP_ACK_VECTOR));
}

pub(super) fn run_bsp_stop_fixture() {
    if !crate::kernel_lock::active() {
        fail_closed();
    }
    crate::kernel_lock::acquire_until(
        crate::kernel_lock::FIXTURE_AP,
        COMMAND_DEADLINE.load(Ordering::Relaxed),
    );
    let token = StopToken {
        slot: BSP_STOP_SLOT.load(Ordering::Acquire) as usize,
        pid: BSP_STOP_PID.load(Ordering::Acquire),
        claim: CpuClaim {
            cpu: crate::kernel_lock::BSP,
            epoch: BSP_STOP_EPOCH.load(Ordering::Acquire),
        },
    };
    let callback =
        unsafe { (*core::ptr::addr_of!(STOP_BSP_FIXTURE)).expect("AP BSP-stop callback missing") };
    let committed = unsafe { callback(token) };
    crate::kernel_lock::release(crate::kernel_lock::FIXTURE_AP);
    if !committed {
        fail_closed();
    }
    BSP_STOP_COMMITTED.store(true, Ordering::Release);
    send_ipi_to(0, FIXED | u32::from(BSP_ACK_VECTOR));
}
