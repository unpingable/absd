//! Delegated authority and protection transitions for runtime code generation.
//! The capability authorizes a transition; it never owns or aliases a frame.

use crate::handle::{Object, RIGHT_KILL};
use crate::memory::PAGE_SIZE;
use crate::memory_object::{Mapping, MappingState, PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::memory_object_abi::MEM_MAPPINGS;
use crate::memory_object_calls::{Kernel, Machine};
use crate::process::ProcessTable;
use crate::runtime_memory::{Protection, Request, Start, TransitionKind};
use crate::syscall::{
    ERROR_AGAIN, ERROR_BAD_HANDLE, ERROR_FAULT, ERROR_INVALID, ERROR_NO_MEMORY, ERROR_RIGHTS,
    ERROR_STALE,
};
use crate::user_memory::copy_from_user;

/// Shared execution uses the spawn-time process grant.
pub fn require(table: &ProcessTable, current: usize) -> Result<(), i64> {
    if cfg!(absd_mutant_exec_no_authority) {
        return Ok(());
    }
    table.entries[current].runtime_protection_allowed()
}

fn object_error(error: crate::memory_object::Error) -> i64 {
    match error {
        crate::memory_object::Error::Invalid
        | crate::memory_object::Error::ScopeFixed
        | crate::memory_object::Error::StillMapped => ERROR_INVALID,
        crate::memory_object::Error::NoMemory => ERROR_NO_MEMORY,
        crate::memory_object::Error::Stale => ERROR_STALE,
        crate::memory_object::Error::Rights => ERROR_RIGHTS,
    }
}

fn invalidate<M: Machine>(machine: &mut M, address: u64) {
    if !cfg!(absd_mutant_exec_no_fence) {
        machine.invalidate(address);
    }
}

fn synchronize<M: Machine>(machine: &mut M) {
    if !cfg!(absd_mutant_exec_no_isync) {
        machine.synchronize_instructions();
    }
}

fn flags(protection: u8) -> (bool, bool, bool) {
    (
        protection & PROT_READ != 0,
        protection & PROT_WRITE != 0,
        protection & PROT_EXEC != 0,
    )
}

fn runtime_request(root: u64, address: u64, pages: u64, protection: u8) -> Request {
    let target = match protection {
        0 => Protection::NONE,
        PROT_READ => Protection::R,
        value if value == PROT_READ | PROT_WRITE => Protection::RW,
        value if value == PROT_READ | PROT_EXEC => Protection::RX,
        _ => unreachable!("validated runtime protection"),
    };
    Request {
        root,
        kind: TransitionKind::Protect,
        base: address,
        pages,
        target,
    }
}

fn mapping_slot<M: Machine>(kernel: &Kernel<'_, M>, mapping: Mapping) -> Option<usize> {
    kernel
        .table
        .entries
        .iter()
        .position(|process| process.pid != 0 && process.identity() == mapping.mapper)
}

/// Rewrites one already-preflighted shared record. A false result means the
/// record and PTEs diverged and is a kernel invariant failure, not a user error.
unsafe fn rewrite_shared<M: Machine>(
    kernel: &mut Kernel<'_, M>,
    slot: usize,
    mapping: Mapping,
    protection: u8,
) {
    let (readable, writable, executable) = flags(protection);
    for page in 0..u64::from(mapping.pages) {
        let address = mapping.base + page * PAGE_SIZE;
        let frame = unsafe {
            kernel
                .objects
                .frame(mapping.object_index(), mapping.first_page + page as u32)
        }
        .expect("mapping outside its object");
        let rewritten = unsafe {
            kernel.machine.protect_shared_page_exec(
                &mut kernel.table.entries[slot].address_space,
                address,
                frame,
                readable,
                writable,
                executable,
            )
        };
        assert!(rewritten, "shared protection preflight diverged");
        invalidate(kernel.machine, address);
    }
}

/// `mem_exec_protect(0, request, 0)` changes one whole shared mapping record.
///
/// # Safety
/// The caller holds kernel serialization. Every referenced address space and
/// frame is valid and remains so through the preflight/rewrite transaction.
pub unsafe fn protect<M: Machine>(
    kernel: &mut Kernel<'_, M>,
    current: usize,
    reserved: u64,
    request: u64,
    zero: u64,
) -> i64 {
    if reserved != 0 || zero != 0 {
        return ERROR_INVALID;
    }
    if let Err(code) = require(kernel.table, current) {
        return code;
    }
    let mut raw = [0; crate::executable_memory_abi::EXEC_PROTECT_REQUEST_BYTES];
    if unsafe {
        copy_from_user(
            &kernel.table.entries[current].address_space,
            request,
            &mut raw,
        )
    }
    .is_err()
    {
        return ERROR_FAULT;
    }
    let request = crate::executable_memory_abi::ProtectRequest::from_bytes(raw);
    if !request.valid_protection() || request.pages == 0 {
        return ERROR_INVALID;
    }
    let Some(end) = request
        .pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| request.address.checked_add(bytes))
    else {
        return ERROR_INVALID;
    };
    let protection = request.protection as u8;
    let (_, writable, executable) = flags(protection);
    let process = &mut kernel.table.entries[current];
    if !(request.address..end)
        .step_by(PAGE_SIZE as usize)
        .all(|address| {
            process.runtime_region_allows(process.identity(), address, writable, executable)
        })
    {
        return ERROR_INVALID;
    }

    let mapper = process.identity();
    let (id, _) = match kernel.table.entries[current]
        .handles
        .lookup(request.subject)
    {
        Ok(handle) => match handle.object {
            Object::Memory(id) => (id, handle.rights),
            _ => return ERROR_BAD_HANDLE,
        },
        Err(_) => return ERROR_BAD_HANDLE,
    };
    let index = match kernel.objects.resolve(id) {
        Ok(index) => index,
        Err(error) => return object_error(error),
    };
    let process = &mut kernel.table.entries[current];
    let Some(record) = kernel.objects.find(mapper, request.address, request.pages) else {
        return ERROR_INVALID;
    };
    let mapping = kernel.objects.mapping(record).expect("found mapping");
    if mapping.object_index() != index {
        return ERROR_BAD_HANDLE;
    }
    if let Err(error) = kernel.objects.can_set_protection(record, protection) {
        return object_error(error);
    }
    if !cfg!(absd_mutant_exec_no_preflight) {
        for page in 0..request.pages {
            let address = request.address + page * PAGE_SIZE;
            let Some(frame) = (unsafe {
                kernel
                    .objects
                    .frame(index, mapping.first_page + page as u32)
            }) else {
                return ERROR_INVALID;
            };
            if !unsafe {
                kernel
                    .machine
                    .shared_page_matches(&process.address_space, address, frame)
            } {
                return ERROR_INVALID;
            }
        }
    }
    if kernel.machine.acknowledged_smp() {
        let transition = runtime_request(
            process.address_space.root,
            request.address,
            request.pages,
            protection,
        );
        let start = match kernel.transition_begin(current, transition) {
            Ok(start) => start,
            Err(code) => return code,
        };
        if matches!(start, Start::New(_)) {
            unsafe { rewrite_shared(kernel, current, mapping, 0) };
        }
        synchronize(kernel.machine);
        kernel.transition_publish(transition, start);
        if let Err(code) = kernel.transition_wait(transition) {
            return code;
        }
        unsafe { rewrite_shared(kernel, current, mapping, protection) };
        kernel
            .objects
            .set_protection(record, protection)
            .expect("preflighted shared protection");
        kernel.transition_commit(transition);
        synchronize(kernel.machine);
        return 0;
    }
    unsafe { rewrite_shared(kernel, current, mapping, protection) };
    kernel
        .objects
        .set_protection(record, protection)
        .expect("preflighted shared protection");
    synchronize(kernel.machine);
    0
}

/// `mem_seal(memory_handle, seals, 0)`. The execution conversion
/// removes every writer before publishing its one-way seal.
///
/// # Safety
/// The caller holds kernel serialization. Every mapping's address space and
/// backing frame remains valid through preflight, rewrite, and publication.
pub unsafe fn seal<M: Machine>(
    kernel: &mut Kernel<'_, M>,
    current: usize,
    memory_handle: u64,
    seals: u64,
    reserved: u64,
) -> i64 {
    use crate::executable_memory_abi::{MEM_SEAL_FOR_EXEC, MEM_SEAL_WRITE};

    if seals & !(MEM_SEAL_WRITE | MEM_SEAL_FOR_EXEC) != 0
        || seals & MEM_SEAL_WRITE == 0
        || reserved != 0
    {
        return ERROR_INVALID;
    }
    let for_exec = seals & MEM_SEAL_FOR_EXEC != 0;
    if for_exec && let Err(code) = require(kernel.table, current) {
        return code;
    }
    let (id, rights) = match kernel.table.entries[current].handles.lookup(memory_handle) {
        Ok(handle) => match handle.object {
            Object::Memory(id) => (id, handle.rights),
            _ => return ERROR_BAD_HANDLE,
        },
        Err(_) => return ERROR_BAD_HANDLE,
    };
    if rights & RIGHT_KILL == 0 {
        return ERROR_RIGHTS;
    }
    let index = match kernel.objects.resolve(id) {
        Ok(index) => index,
        Err(error) => return object_error(error),
    };
    if !for_exec {
        return match kernel.objects.seal_write(index) {
            Ok(()) => 0,
            Err(crate::memory_object::Error::StillMapped) => ERROR_AGAIN,
            Err(error) => object_error(error),
        };
    }

    // Validate every affected mapper and PTE before the first rewrite.
    if !cfg!(absd_mutant_exec_no_preflight) {
        for record in 0..MEM_MAPPINGS {
            let Some(mapping) = kernel.objects.mapping(record) else {
                continue;
            };
            if mapping.state != MappingState::Mapped
                || mapping.object_index() != index
                || mapping.max_protection & PROT_WRITE == 0
            {
                continue;
            }
            let Some(slot) = mapping_slot(kernel, mapping) else {
                return ERROR_INVALID;
            };
            if slot != current
                && kernel.table.entries[slot].cpu_owner.is_some()
                && !kernel.machine.acknowledged_smp()
            {
                return ERROR_AGAIN;
            }
            for page in 0..u64::from(mapping.pages) {
                let address = mapping.base + page * PAGE_SIZE;
                let Some(frame) = (unsafe {
                    kernel
                        .objects
                        .frame(index, mapping.first_page + page as u32)
                }) else {
                    return ERROR_INVALID;
                };
                if !unsafe {
                    kernel.machine.shared_page_matches(
                        &kernel.table.entries[slot].address_space,
                        address,
                        frame,
                    )
                } {
                    return ERROR_INVALID;
                }
            }
        }
    }
    for record in 0..MEM_MAPPINGS {
        let Some(mapping) = kernel.objects.mapping(record) else {
            continue;
        };
        if mapping.state != MappingState::Mapped
            || mapping.object_index() != index
            || mapping.max_protection & PROT_WRITE == 0
        {
            continue;
        }
        let slot = mapping_slot(kernel, mapping).expect("sealed mapper vanished");
        if kernel.machine.acknowledged_smp() {
            if mapping.protection & PROT_WRITE == 0 {
                continue;
            }
            let root = kernel.table.entries[slot].address_space.root;
            let transition = runtime_request(
                root,
                mapping.base,
                u64::from(mapping.pages),
                mapping.protection & !PROT_WRITE,
            );
            let start = match kernel.transition_begin(current, transition) {
                Ok(start) => start,
                Err(code) => return code,
            };
            if matches!(start, Start::New(_)) {
                unsafe { rewrite_shared(kernel, slot, mapping, 0) };
            }
            synchronize(kernel.machine);
            kernel.transition_publish(transition, start);
            if let Err(code) = kernel.transition_wait(transition) {
                return code;
            }
            unsafe { rewrite_shared(kernel, slot, mapping, mapping.protection & !PROT_WRITE) };
            kernel
                .objects
                .set_protection(record, mapping.protection & !PROT_WRITE)
                .expect("sealed mapping protection");
            kernel.transition_commit(transition);
        } else {
            unsafe { rewrite_shared(kernel, slot, mapping, mapping.protection & !PROT_WRITE) };
        }
    }
    kernel
        .objects
        .convert_writers_for_exec(index)
        .expect("live object execution seal");
    synchronize(kernel.machine);
    0
}

#[cfg(test)]
#[path = "executable_memory_tests.rs"]
mod tests;
