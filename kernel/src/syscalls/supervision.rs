use super::*;
use absd_kernel::user_memory::check_user_range;

#[path = "region_back.rs"]
mod region_back;

/// Test builds only: the page index at which one process asked its own next
/// mutation to fail. No other process's call sees or clears it.
#[cfg(feature = "spawn-image-rollback-test")]
static mut MUTATION_FAIL: absd_kernel::injection::OneShot<MAX_PROCESSES> =
    absd_kernel::injection::OneShot::new();

pub(super) unsafe fn region_mutation(
    current: usize,
    handle: u64,
    record: u64,
    request_id: u64,
) -> i64 {
    if handle == 0 && record == 0 && request_id == absd_kernel::syscall::REGION_MUTATION_PROBE {
        return absd_abi::declared_image::REGION_MUTATION_V1;
    }
    #[cfg(feature = "spawn-image-rollback-test")]
    let fail_at = {
        let pid = unsafe { table() }.entries[current].pid;
        let armed = unsafe { &mut *core::ptr::addr_of_mut!(MUTATION_FAIL) };
        if record == 0 && request_id == absd_kernel::syscall::REGION_MUTATION_MAP_FAIL_PROBE {
            if handle > 4096 {
                return ERROR_INVALID;
            }
            armed.arm(current, pid, handle);
            return absd_abi::declared_image::REGION_MUTATION_V1;
        }
        armed.take(current, pid)
    };
    #[cfg(not(feature = "spawn-image-rollback-test"))]
    let fail_at = None;
    unsafe { region_mutation_inner(current, handle, record, request_id, fail_at) }
}

unsafe fn region_mutation_inner(
    current: usize,
    handle: u64,
    record: u64,
    request_id: u64,
    fail_at: Option<u64>,
) -> i64 {
    let table = unsafe { table() };
    let pid = match table.entries[current]
        .handles
        .process(handle, absd_kernel::handle::RIGHT_SUPERVISE_REGIONS)
    {
        Ok(pid) => pid,
        Err(error) => return unsafe { super::handle_error(error) },
    };
    let Some(index) = table.slot_of(pid) else {
        return ERROR_STALE;
    };
    if let Err(error) =
        absd_kernel::foreign::supervised_thread_pointer_allowed(&table.entries[index], request_id)
    {
        return match error {
            absd_kernel::foreign::ForeignError::Stale => ERROR_STALE,
            _ => ERROR_INVALID,
        };
    }
    let mut raw = [0; absd_abi::declared_image::REGION_MUTATION_BYTES];
    if unsafe { copy_from_user(&table.entries[current].address_space, record, &mut raw) }.is_err() {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    let Some(request) = absd_abi::declared_image::Mutation::from_bytes(&raw) else {
        return ERROR_INVALID;
    };
    if request.version == absd_abi::declared_image::REGION_MUTATION_RANGE_VERSION
        && let Err(error) =
            absd_kernel::foreign::supervised_copy_allowed(&table.entries[index], request_id)
    {
        return match error {
            absd_kernel::foreign::ForeignError::Stale => ERROR_STALE,
            _ => ERROR_INVALID,
        };
    }
    let frames = unsafe { vm::frames() };
    let process = &mut table.entries[index];
    let owner = pid as u32;
    if let Some(permissions) = request.protection() {
        if !vm::low_base(&process.address_space) {
            return ERROR_NOT_IMPLEMENTED;
        }
        let Some(end) = request.address.checked_add(request.pages * PAGE_SIZE) else {
            return ERROR_INVALID;
        };
        // The parked split-root child stays BSP-owned (foreign::declared_state).
        // Entry left its root, PGE and PCID are disabled (install_kernel_alias),
        // and split_iretq reloads its CR3 before resumption. There is no remote
        // owner to shoot down. Complete a local full fence after the PTE stores.
        return match unsafe {
            vm::protect_declared(
                frames,
                &mut process.address_space,
                owner,
                &process.region_plan,
                request.address..end,
                permissions,
                || core::arch::asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags)),
            )
        } {
            Ok(()) => 0,
            Err(vm::MapError::BadPermissions) => -13, // Linux EACCES
            Err(_) => ERROR_NO_MEMORY,
        };
    }
    let region_index = match usize::try_from(request.region_index) {
        Ok(index) if index < process.region_plan.regions().len() => index,
        _ => return ERROR_INVALID,
    };
    let region = process.region_plan.regions()[region_index];
    if !matches!(
        region.kind(),
        absd_kernel::regions::Kind::Heap | absd_kernel::regions::Kind::Anonymous
    ) {
        return ERROR_INVALID;
    }
    let result = match request.operation {
        absd_abi::declared_image::REGION_MUTATION_BACK => unsafe {
            region_back::back(
                frames,
                &mut process.address_space,
                &mut process.region_plan,
                owner,
                region_index,
                request.address,
                request.pages,
                fail_at,
                crate::invalidate_page,
            )
        }
        .map(|_| ()),
        absd_abi::declared_image::REGION_MUTATION_RELEASE => unsafe {
            region_back::release(
                frames,
                &mut process.address_space,
                &process.region_plan,
                owner,
                region_index,
                request.address,
                request.pages,
                crate::invalidate_page,
            )
        },
        _ => Err(region_back::Error::Invalid),
    };
    match result {
        Ok(()) => 0,
        Err(region_back::Error::Invalid) => ERROR_INVALID,
        Err(region_back::Error::NoMemory) => ERROR_NO_MEMORY,
    }
}

pub(super) unsafe fn supervised_memory(
    current: usize,
    handle: u64,
    address: u64,
    record: u64,
) -> i64 {
    let table = unsafe { table() };
    let pid = match table.entries[current]
        .handles
        .process(handle, absd_kernel::handle::RIGHT_SUPERVISE_MEMORY)
    {
        Ok(pid) => pid,
        Err(error) => return unsafe { super::handle_error(error) },
    };
    let Some(index) = table.slot_of(pid) else {
        return ERROR_STALE;
    };
    let Some(pending) = absd_kernel::foreign::parked_request_id(&table.entries[index]) else {
        return absd_kernel::syscall::ERROR_AGAIN;
    };
    let mut header = [0_u8; absd_kernel::syscall::SUPERVISED_MEMORY_HEADER_BYTES];
    if unsafe { copy_from_user(&table.entries[current].address_space, record, &mut header) }
        .is_err()
    {
        return ERROR_FAULT;
    }
    let operation = u64::from_le_bytes(header[..8].try_into().unwrap());
    if matches!(
        operation,
        absd_abi::foreign::SUPERVISED_COPY_FROM_CHILD | absd_abi::foreign::SUPERVISED_COPY_TO_CHILD
    ) {
        return unsafe { supervised_copy(current, index, address, record) };
    }
    if !matches!(
        operation,
        absd_kernel::syscall::SUPERVISED_MEMORY_V1
            | absd_kernel::syscall::SUPERVISED_MEMORY_CHECK_WRITE_V1
    ) {
        return ERROR_INVALID;
    }
    if u64::from_le_bytes(header[16..24].try_into().unwrap()) != pending {
        return ERROR_STALE;
    }
    let bytes = u64::from_le_bytes(header[8..16].try_into().unwrap());
    if bytes > absd_abi::foreign::FOREIGN_PAYLOAD_BYTES as u64 {
        return ERROR_INVALID;
    }
    let length = bytes as usize;
    if length == 0 {
        return 0;
    }
    if operation == absd_kernel::syscall::SUPERVISED_MEMORY_CHECK_WRITE_V1 {
        return if unsafe {
            check_user_range(&table.entries[index].address_space, address, length, true)
        }
        .is_ok()
        {
            0
        } else {
            ERROR_FAULT
        };
    }
    if unsafe { check_user_range(&table.entries[index].address_space, address, length, false) }
        .is_err()
    {
        return ERROR_FAULT;
    }
    let mut payload = [0_u8; absd_abi::foreign::FOREIGN_PAYLOAD_BYTES];
    if unsafe {
        copy_from_user(
            &table.entries[index].address_space,
            address,
            &mut payload[..length],
        )
    }
    .is_err()
    {
        return ERROR_FAULT;
    }
    if unsafe {
        copy_to_user(
            &table.entries[current].address_space,
            record + absd_kernel::syscall::SUPERVISED_MEMORY_HEADER_BYTES as u64,
            &payload[..length],
        )
    }
    .is_err()
    {
        return ERROR_FAULT;
    }
    0
}

/// Bulk copy between the supervisor's buffer and its parked version 3
/// child (`absd_abi::foreign::SupervisedCopy`). Both whole ranges are
/// checked before any byte moves, so a refusal copies nothing; the child
/// stays parked either way, and its supervisor still owes the reply.
unsafe fn supervised_copy(current: usize, index: usize, address: u64, record: u64) -> i64 {
    use absd_abi::foreign::{
        SUPERVISED_COPY_RECORD_BYTES, SUPERVISED_COPY_TO_CHILD, SupervisedCopy,
    };
    let table = unsafe { table() };
    let mut bytes = [0_u8; SUPERVISED_COPY_RECORD_BYTES];
    if unsafe { copy_from_user(&table.entries[current].address_space, record, &mut bytes) }.is_err()
    {
        return ERROR_FAULT;
    }
    let Some(copy) = SupervisedCopy::from_bytes(&bytes) else {
        return ERROR_INVALID;
    };
    match absd_kernel::foreign::supervised_copy_allowed(&table.entries[index], copy.request_id) {
        Ok(()) => {}
        Err(absd_kernel::foreign::ForeignError::Stale) => return ERROR_STALE,
        Err(_) => return ERROR_INVALID,
    }
    if copy.bytes == 0 {
        return 0;
    }
    let supervisor = &table.entries[current].address_space;
    let child = &table.entries[index].address_space;
    let result = if copy.operation == SUPERVISED_COPY_TO_CHILD {
        unsafe {
            absd_kernel::user_memory::copy_between(
                supervisor,
                copy.buffer,
                child,
                address,
                copy.bytes as usize,
            )
        }
    } else {
        unsafe {
            absd_kernel::user_memory::copy_between(
                child,
                address,
                supervisor,
                copy.buffer,
                copy.bytes as usize,
            )
        }
    };
    if result.is_ok() { 0 } else { ERROR_FAULT }
}

pub(super) unsafe fn supervised_thread_pointer(
    current: usize,
    handle: u64,
    value: u64,
    request_id: u64,
) -> i64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let table = table();
        let pid = match table.entries[current]
            .handles
            .process(handle, absd_kernel::handle::RIGHT_SUPERVISE_TP)
        {
            Ok(pid) => pid,
            Err(error) => return super::handle_error(error),
        };
        let Some(index) = table.slot_of(pid) else {
            return ERROR_STALE;
        };
        if let Err(error) = absd_kernel::foreign::supervised_thread_pointer_allowed(
            &table.entries[index],
            request_id,
        ) {
            return match error {
                absd_kernel::foreign::ForeignError::Stale => ERROR_STALE,
                _ => ERROR_INVALID,
            };
        }
        let low = table.entries[index].region_plan.low();
        if let Err(code) = absd_kernel::thread_pointer::validate_in(value, low) {
            return code;
        }
        table.entries[index].task.thread_pointer = value;
        0
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = (current, handle, value, request_id);
        ERROR_NOT_IMPLEMENTED
    }
}

pub(super) unsafe fn thread_pointer(
    current: usize,
    operation: u64,
    value: u64,
    reserved: u64,
) -> i64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        use absd_kernel::syscall::{
            THREAD_POINTER_QUERY, THREAD_POINTER_READ, THREAD_POINTER_SET, THREAD_POINTER_V1,
        };
        match operation {
            THREAD_POINTER_QUERY if value == 0 && reserved == 0 => THREAD_POINTER_V1,
            THREAD_POINTER_SET if reserved == 0 => {
                let low = table().entries[current].region_plan.low();
                if let Err(code) = absd_kernel::thread_pointer::validate_in(value, low) {
                    return code;
                }
                table().entries[current].task.thread_pointer = value;
                crate::cpu::restore_thread_pointer(value);
                0
            }
            THREAD_POINTER_READ if value == 0 && reserved == 0 => {
                table().entries[current].task.thread_pointer as i64
            }
            _ => ERROR_INVALID,
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = (current, operation, value, reserved);
        ERROR_NOT_IMPLEMENTED
    }
}
