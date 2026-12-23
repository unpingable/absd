//! Bounded queries using an explicit read-only Diagnostics grant. Only root
//! init may fall back to its private Console. Readout grants neither process
//! control nor device read/write authority.
use super::{handle_error, stats, table};
use absd_kernel::handle::HandleError;
use absd_kernel::syscall::{ERROR_FAULT, ERROR_INVALID};
use absd_kernel::user_memory::{check_user_range, copy_to_user};
use absd_kernel::{authority_trace, observation as wire};

#[cfg(target_arch = "x86_64")]
pub(super) fn device_query(query: u64) -> bool {
    query == wire::QUERY_NIC || (512..768).contains(&query)
}

pub(super) unsafe fn read(current: usize, handle: u64, address: u64, query: u64) -> i64 {
    let authority = authority_trace::decompose_query(query);
    let process = &unsafe { table() }.entries[current];
    let allow_console = authority.is_none()
        && query != wire::QUERY_FRAME_PEAK
        && absd_kernel::kernel_log::root_init_role(process.pid, process.parent, process.program);
    let authorization =
        absd_kernel::kernel_log::authorize_reader_for(&process.handles, handle, allow_console);
    if authority.is_none() {
        let effective = process
            .handles
            .lookup(handle)
            .map_or(0, |found| found.rights);
        let (decision, reason, outcome) = match authorization {
            Ok(()) => (
                authority_trace::DECISION_ALLOWED,
                authority_trace::REASON_NONE,
                authority_trace::OUTCOME_NOT_APPLICABLE,
            ),
            Err(HandleError::Rights) => (
                authority_trace::DECISION_DENIED,
                authority_trace::REASON_RIGHTS,
                authority_trace::OUTCOME_ERROR,
            ),
            Err(_) => (
                authority_trace::DECISION_INVALID,
                authority_trace::REASON_BAD_HANDLE,
                authority_trace::OUTCOME_ERROR,
            ),
        };
        authority_trace::authority_check(
            authority_trace::make_authority_check(
                process.pid,
                process.parent,
                authority_trace::OP_OBSERVE,
                authority_trace::OBJECT_DIAGNOSTICS,
                None,
                handle,
                authority_trace::RIGHT_READ,
                effective,
                decision,
                reason,
                outcome,
            ),
            authority_trace::Incarnations {
                subject: process.incarnation,
                related: 0,
            },
            super::boot_identity().unwrap_or([0; 16]),
            crate::sched::now(),
        );
    }
    if let Err(error) = authorization {
        return unsafe { handle_error(error) };
    }
    // A read grant does not pin its holder to the BSP. Device access still
    // belongs there; do not send an ordinary AP caller to the fatal backstop.
    #[cfg(target_arch = "x86_64")]
    if device_query(query) && crate::cpu::id() != crate::kernel_lock::BSP {
        return absd_kernel::syscall::ERROR_NOT_IMPLEMENTED;
    }
    let space = unsafe { table() }.entries[current].address_space;
    if unsafe { check_user_range(&space, address, wire::BYTES, true) }.is_err() {
        unsafe { stats() }.pointer_refusals += 1;
        return ERROR_FAULT;
    }
    let record = if let Some((target_pid, page, ordinal)) = authority {
        match authority_trace::query_authorized(
            unsafe { table() },
            current,
            target_pid,
            page,
            ordinal,
        ) {
            Ok(record) => record,
            Err(error) => return unsafe { handle_error(error) },
        }
    } else if query < absd_kernel::process::MAX_PROCESSES as u64 {
        wire::process_record(
            &unsafe { table() }.entries[query as usize],
            crate::sched::now(),
            query as usize,
        )
    } else if query == wire::QUERY_CAPACITY {
        wire::capacity_record(crate::sched::now())
    } else if query == wire::QUERY_FRAME_PEAK {
        wire::frame_peak_record(
            crate::sched::now(),
            unsafe { crate::vm::frames() }.peak_allocated() as u64,
        )
    } else if query == wire::QUERY_NIC {
        #[cfg(target_arch = "x86_64")]
        {
            crate::nic_device::observation()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            return absd_kernel::syscall::ERROR_NOT_IMPLEMENTED;
        }
    } else if (512..768).contains(&query) {
        #[cfg(target_arch = "x86_64")]
        {
            match crate::nic_device::candidate_observation((query - 512) as usize) {
                Some(record) => record,
                None => return absd_kernel::syscall::ERROR_NOT_FOUND,
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            return absd_kernel::syscall::ERROR_NOT_IMPLEMENTED;
        }
    } else {
        return ERROR_INVALID;
    };
    if unsafe { copy_to_user(&space, address, &record) }.is_err() {
        unsafe { stats() }.pointer_refusals += 1;
        return ERROR_FAULT;
    }
    0
}
