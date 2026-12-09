use crate::vm;
use absd_kernel::layout::USER_HEAP_BASE;
use absd_kernel::memory::{FrameAllocator, PAGE_SIZE};
use absd_kernel::process::Process;
use absd_kernel::syscall::ERROR_INVALID;
#[cfg(feature = "executable-memory-experiment")]
use absd_kernel::syscall::ERROR_NOT_IMPLEMENTED;

/// Applies syscall 83 under the current process's exclusive address-space ownership.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn apply(
    process: &mut Process,
    frames: &FrameAllocator,
    address: u64,
    pages: u64,
    selector: u64,
    heap_end: u64,
    #[cfg(feature = "executable-memory-experiment")] _single_cpu_boot: bool,
    invalidate: impl FnMut(u64),
    synchronize: impl FnOnce(),
) -> i64 {
    use vm::{AnonymousProtection, Protection};

    #[cfg(feature = "executable-memory-experiment")]
    if matches!(
        selector,
        absd_kernel::executable_memory_abi::PROTECT_READ_ONLY
            | absd_kernel::executable_memory_abi::PROTECT_NONE
    ) && !_single_cpu_boot
    {
        return ERROR_NOT_IMPLEMENTED;
    }
    if let Err(code) = process.runtime_protection_request_allowed(address, pages, selector == 1) {
        return code;
    }
    let target = match selector {
        0 => AnonymousProtection::Switch(Protection::ReadWrite),
        1 => AnonymousProtection::Switch(Protection::ReadExecute),
        #[cfg(feature = "executable-memory-experiment")]
        absd_kernel::executable_memory_abi::PROTECT_READ_ONLY => AnonymousProtection::ReadOnly,
        #[cfg(feature = "executable-memory-experiment")]
        absd_kernel::executable_memory_abi::PROTECT_NONE => AnonymousProtection::NoAccess,
        _ => return ERROR_INVALID,
    };
    let pid = process.pid as u32;
    let Some(end) = pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| address.checked_add(bytes))
    else {
        return ERROR_INVALID;
    };
    if address < USER_HEAP_BASE || end > heap_end {
        return ERROR_INVALID;
    }
    let (writable, executable) = target.region_permissions();
    if !(0..pages).all(|index| {
        process.region_allows(
            process.identity(),
            address + index * PAGE_SIZE,
            writable,
            executable,
        )
    }) {
        return ERROR_INVALID;
    }
    match unsafe {
        vm::set_anonymous_protection(
            frames,
            &mut process.address_space,
            pid,
            address,
            pages,
            target,
            invalidate,
            || {},
        )
    } {
        Ok(()) => {
            synchronize();
            0
        }
        Err(_) => ERROR_INVALID,
    }
}
