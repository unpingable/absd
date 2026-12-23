//! Native keyboard adapter. All Seat access is serialized by the existing BKL.
//! FIFO effects are BSP/IF-clear work, after table borrows have ended.
use super::*;
use absd_kernel::keyboard::{KeyboardReady, LossReason};
use absd_kernel::usb_keyboard::{Error as UsbError, ObservedReport};

pub(crate) fn ready() -> KeyboardReady {
    crate::kernel_lock::assert_current_owner();
    unsafe { table() }
        .keyboard
        .as_ref()
        .and_then(|a| a.seat.readiness())
        .unwrap_or(KeyboardReady::NONE)
}

/// An AP may retire a process without device access. Leave its effect pending
/// for the BSP, and suppress readiness publication until that purge is applied.
/// A stale close contributes no effect and cannot purge a successor.
pub(crate) fn flush() -> bool {
    crate::kernel_lock::assert_current_owner();
    let pending = unsafe { table() }
        .keyboard
        .as_ref()
        .is_some_and(|a| a.seat.text_purge_pending());
    if !pending {
        return true;
    }
    if !crate::cpu::is_bootstrap_processor() {
        return false;
    }
    let purge = {
        let table = unsafe { table() };
        table
            .keyboard
            .as_mut()
            .is_some_and(|a| a.seat.take_text_purge())
    };
    if purge {
        serial::purge_keyboard_input();
    }
    true
}

pub(super) fn read(current_pid: u64, handle: u64, address: u64, length: u64) -> i64 {
    crate::kernel_lock::assert_current_owner();
    let space = {
        let table = unsafe { table() };
        let Some(slot) = table.slot_of(current_pid) else {
            return ERROR_BAD_HANDLE;
        };
        table.entries[slot].address_space
    };
    // These callbacks touch only copied address-space metadata/user memory;
    // neither reacquires the global table nor performs a wake scan.
    let result = absd_kernel::keyboard_control::read_with(
        unsafe { table() },
        current_pid,
        handle,
        length,
        |size| unsafe { check_user_range(&space, address, size, true) }.map_err(|_| ERROR_FAULT),
        |bytes| unsafe { copy_to_user(&space, address, bytes) }.map_err(|_| ERROR_FAULT),
    );
    if result == ERROR_FAULT {
        unsafe { stats() }.pointer_refusals += 1;
    }
    result
}

/// A second text keyboard may not inject text through an event focus.
pub(crate) fn alternate_text() -> bool {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    flush()
        && unsafe { table() }
            .keyboard
            .as_ref()
            .is_none_or(|a| a.seat.readiness().is_none())
}

/// Called only for a transport-validated current report. Physical/Caps state
/// has progressed in Reports regardless of which route this observation takes.
pub(crate) fn observe(observation: Result<ObservedReport, UsbError>, tick: u64) -> bool {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    assert!(flush());
    let text = {
        let table = unsafe { table() };
        table.keyboard.as_mut().map_or_else(
            || absd_kernel::keyboard_control::text_eligible(&observation),
            |a| a.observe(observation, tick),
        )
    };
    // Sequence exhaustion can retire authority while processing the report.
    assert!(flush());
    text
}

pub(crate) fn installed_report(
    source: absd_kernel::console_input::Source,
    report: Result<ObservedReport, UsbError>,
    tick: u64,
) -> bool {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    assert!(flush());
    let text = unsafe { table() }.keyboard.as_mut().map_or_else(
        || absd_kernel::keyboard_control::text_eligible(&report),
        |a| a.installed_report(source, report, tick),
    );
    assert!(flush());
    text
}

pub(crate) fn reconcile_installed(ready: u64) {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    if unsafe { table() }
        .keyboard
        .as_mut()
        .is_some_and(|a| a.reconcile_installed(ready))
    {
        assert!(flush());
        unsafe { wake_readable_waiters() };
    }
}

/// Initial initialization precedes the process table and active BKL. Its
/// actual terminal/running state is reconciled by the first scheduler pump.
/// Recovery restores only source availability; an observed baseline and fresh
/// designation/claim are still required. No GET_REPORT runs in this path.
pub(crate) fn source_live(live: bool) {
    reconcile_source(live, false);
}

/// Retire the primary raw event attachment without cutting the shared
/// text stream. An actual focus transition still requires its purge.
pub(crate) fn local_attachment(live: bool) {
    reconcile_source(live, true);
}

fn reconcile_source(live: bool, shared_text: bool) {
    if !crate::kernel_lock::active() {
        return;
    }
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    let changed = {
        let table = unsafe { table() };
        if let Some(a) = table.keyboard.as_mut() {
            if live && !a.seat.source_live() {
                a.seat.recover_attachment().is_ok()
            } else if !live && a.seat.source_live() {
                if shared_text {
                    a.seat
                        .retire(absd_kernel::keyboard::RetireReason::SourceFence);
                } else {
                    a.seat.source_fenced(LossReason::Unsupported);
                }
                true
            } else {
                false
            }
        } else {
            false
        }
    };
    if changed {
        // Terminal fence publishes -9 before idle can consider boot liveness.
        unsafe {
            wake_readable_waiters();
        }
    }
}
