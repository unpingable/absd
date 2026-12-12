#[cfg(target_arch = "x86_64")]
use crate::sched::switch_from_frame;
use crate::sched::{stats, table};
use absd_abi::foreign::{
    FOREIGN_REPLY_BYTES, FOREIGN_V2_REPLY_BYTES, FOREIGN_WIRE_VERSION_V3, ForeignReply,
    ForeignReplyV2,
};
#[cfg(target_arch = "x86_64")]
use absd_kernel::arch::linux_syscall::{
    call_parts, prepare_return, requires_supervisor, return_frame,
};
use absd_kernel::foreign::{
    ForeignError, read_linux_call, reply_linux_call, validate_linux_reply_v2,
};
#[cfg(target_arch = "x86_64")]
use absd_kernel::foreign::{begin_linux_call, begin_linux_call_v2};
use absd_kernel::handle::RIGHT_FOREIGN;
use absd_kernel::syscall::{
    ERROR_AGAIN, ERROR_FAULT, ERROR_INVALID, ERROR_NOT_IMPLEMENTED, ERROR_STALE,
};
use absd_kernel::user_memory::{check_user_range, copy_from_user, copy_to_user};

pub(super) fn read(current: usize, handle: u64, out: u64, reserved: u64) -> i64 {
    if !cfg!(feature = "linux-l1") {
        return ERROR_NOT_IMPLEMENTED;
    }
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let table = unsafe { table() };
    let pid = match table.entries[current]
        .handles
        .process(handle, RIGHT_FOREIGN)
    {
        Ok(pid) => pid,
        Err(error) => return unsafe { super::handle_error(error) },
    };
    let Some(index) = table.slot_of(pid) else {
        return ERROR_STALE;
    };
    if table.entries[index].foreign.wire_version == FOREIGN_WIRE_VERSION_V3 {
        let Some(request) = absd_kernel::foreign::read_call_v3(&table.entries[index]) else {
            return ERROR_AGAIN;
        };
        if unsafe {
            copy_to_user(
                &table.entries[current].address_space,
                out,
                &request.to_bytes(),
            )
        }
        .is_err()
        {
            unsafe { stats().pointer_refusals += 1 };
            return ERROR_FAULT;
        }
        return 0;
    }
    if table.entries[index].foreign.wire_version == 2 {
        let Some(request) = absd_kernel::foreign::read_linux_call_v2(&table.entries[index]) else {
            return ERROR_AGAIN;
        };
        if unsafe {
            copy_to_user(
                &table.entries[current].address_space,
                out,
                &request.to_bytes(),
            )
        }
        .is_err()
        {
            unsafe { stats().pointer_refusals += 1 };
            return ERROR_FAULT;
        }
        return 0;
    }
    let Some(request) = read_linux_call(&table.entries[index]) else {
        return ERROR_AGAIN;
    };
    if unsafe {
        copy_to_user(
            &table.entries[current].address_space,
            out,
            &request.to_bytes(),
        )
    }
    .is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    0
}

pub(super) fn reply(current: usize, handle: u64, record: u64, reserved: u64) -> i64 {
    if !cfg!(feature = "linux-l1") {
        return ERROR_NOT_IMPLEMENTED;
    }
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let table = unsafe { table() };
    let pid = match table.entries[current]
        .handles
        .process(handle, RIGHT_FOREIGN)
    {
        Ok(pid) => pid,
        Err(error) => return unsafe { super::handle_error(error) },
    };
    let Some(index) = table.slot_of(pid) else {
        return ERROR_STALE;
    };
    #[cfg(target_arch = "x86_64")]
    if table.entries[index].foreign.wire_version == FOREIGN_WIRE_VERSION_V3 {
        return reply_v3(current, handle, record, index);
    }
    if table.entries[index].foreign.wire_version == 2 {
        let mut version = [0; 8];
        if unsafe { copy_from_user(&table.entries[current].address_space, record, &mut version) }
            .is_err()
        {
            unsafe { stats().pointer_refusals += 1 };
            return ERROR_FAULT;
        }
        if u64::from_le_bytes(version) != 2 {
            return ERROR_INVALID;
        }
        let mut bytes = [0_u8; FOREIGN_V2_REPLY_BYTES];
        if unsafe { copy_from_user(&table.entries[current].address_space, record, &mut bytes) }
            .is_err()
        {
            unsafe { stats().pointer_refusals += 1 };
            return ERROR_FAULT;
        }
        let Some(reply) = ForeignReplyV2::from_bytes(&bytes) else {
            return ERROR_INVALID;
        };
        if let Err(error) = validate_linux_reply_v2(&table.entries[index], &reply) {
            return match error {
                ForeignError::Stale => ERROR_STALE,
                _ => ERROR_INVALID,
            };
        }
        if reply.payload_len != 0 {
            if let Err(error) = table.entries[current]
                .handles
                .process(handle, absd_kernel::handle::RIGHT_SUPERVISE_MEMORY)
            {
                return unsafe { super::handle_error(error) };
            }
            if unsafe {
                check_user_range(
                    &table.entries[index].address_space,
                    reply.destination,
                    reply.payload_len as usize,
                    true,
                )
            }
            .is_err()
            {
                return ERROR_FAULT;
            }
            if unsafe {
                copy_to_user(
                    &table.entries[index].address_space,
                    reply.destination,
                    &reply.payload[..reply.payload_len as usize],
                )
            }
            .is_err()
            {
                return ERROR_FAULT;
            }
        }
        return match absd_kernel::foreign::reply_linux_call_v2(&mut table.entries[index], &reply) {
            Ok(()) => 0,
            Err(ForeignError::Stale) => ERROR_STALE,
            Err(
                ForeignError::NotLinux
                | ForeignError::Busy
                | ForeignError::WrongPersonality
                | ForeignError::BadPayload,
            ) => ERROR_INVALID,
        };
    }
    let mut bytes = [0_u8; FOREIGN_REPLY_BYTES];
    if unsafe { copy_from_user(&table.entries[current].address_space, record, &mut bytes) }.is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    let reply = match ForeignReply::from_bytes(&bytes) {
        Ok(reply) => reply,
        Err(_) => return ERROR_INVALID,
    };
    match reply_linux_call(&mut table.entries[index], &reply) {
        Ok(()) => 0,
        Err(ForeignError::Stale) => ERROR_STALE,
        Err(
            ForeignError::NotLinux
            | ForeignError::Busy
            | ForeignError::WrongPersonality
            | ForeignError::BadPayload,
        ) => ERROR_INVALID,
    }
}

/// A version 3 reply: the record's own version word is read first, so a
/// supervisor built for another version is refused, not misread.
#[cfg(target_arch = "x86_64")]
fn reply_v3(current: usize, handle: u64, record: u64, index: usize) -> i64 {
    use absd_abi::foreign::{FOREIGN_V3_REPLY_BYTES, ForeignReplyV3};
    use absd_kernel::foreign::Applied;
    let table = unsafe { table() };
    let mut version = [0; 8];
    if unsafe { copy_from_user(&table.entries[current].address_space, record, &mut version) }
        .is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    if u64::from_le_bytes(version) != FOREIGN_WIRE_VERSION_V3 {
        return ERROR_INVALID;
    }
    let mut bytes = [0_u8; FOREIGN_V3_REPLY_BYTES];
    if unsafe { copy_from_user(&table.entries[current].address_space, record, &mut bytes) }.is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    let Some(reply) = ForeignReplyV3::from_bytes(&bytes) else {
        return ERROR_INVALID;
    };
    let (_, start, end) = crate::vm::extent(&table.entries[index].address_space);
    let user = (start, end);
    if let Err(error) = absd_kernel::foreign::validate_reply_v3(&table.entries[index], &reply, user)
    {
        return match error {
            ForeignError::Stale => ERROR_STALE,
            _ => ERROR_INVALID,
        };
    }
    if reply.payload_len != 0 {
        if let Err(error) = table.entries[current]
            .handles
            .process(handle, absd_kernel::handle::RIGHT_SUPERVISE_MEMORY)
        {
            return unsafe { super::handle_error(error) };
        }
        if unsafe {
            check_user_range(
                &table.entries[index].address_space,
                reply.destination,
                reply.payload_len as usize,
                true,
            )
        }
        .is_err()
        {
            return ERROR_FAULT;
        }
        if unsafe {
            copy_to_user(
                &table.entries[index].address_space,
                reply.destination,
                &reply.payload[..reply.payload_len as usize],
            )
        }
        .is_err()
        {
            return ERROR_FAULT;
        }
    }
    match absd_kernel::foreign::reply_call_v3(&mut table.entries[index], &reply, user) {
        Ok(Applied::Resumed) => 0,
        Ok(Applied::End(status)) => {
            unsafe { super::end_foreign_exit(index, status) };
            0
        }
        Err(ForeignError::Stale) => ERROR_STALE,
        Err(_) => ERROR_INVALID,
    }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn user_linux_syscall_dispatch(frame: *mut u64) -> u64 {
    crate::debug_assert_interrupts_disabled();
    // Word 17 is the R11 the stub pushed: the RFLAGS before SYSCALL masked it.
    #[cfg(feature = "entry-ac-check")]
    crate::entry_ac::observe(
        crate::entry_ac::Path::Syscall,
        unsafe { *frame.add(17) },
        true,
    );
    unsafe {
        let frame = &mut *frame.cast::<[u64; 20]>();
        prepare_return(frame);
        let current = crate::cpu::current();
        let (root, personality) = {
            let table = table();
            let process = &table.entries[current];
            (process.address_space.root, process.foreign.personality)
        };
        if table().entries[current].stop != absd_kernel::process::StopState::Active {
            switch_from_frame(frame.as_mut_ptr(), false);
        }
        if personality != absd_kernel::syscall::PERSONALITY_LINUX {
            return_frame(frame, absd_kernel::syscall::ERROR_NOT_IMPLEMENTED as u64);
            return root;
        }
        let (number, args) = call_parts(frame);
        if table().entries[current].foreign.wire_version == FOREIGN_WIRE_VERSION_V3 {
            // Version 3: the number is data. The child parks on every trap;
            // one that cannot be served (no supervisor, no request id left)
            // is ended by `doomed_foreign` before anything runs again.
            let (trap_pc, next_pc) = absd_kernel::arch::linux_syscall::trap_pcs(frame);
            let _ = absd_kernel::foreign::begin_trap_v3(
                &mut table().entries[current],
                number,
                args,
                trap_pc,
                next_pc,
            );
            switch_from_frame(frame.as_mut_ptr(), false);
        }
        if requires_supervisor(number)
            && let Err(code) =
                absd_kernel::foreign::supervised_call_allowed(table(), &table().entries[current])
        {
            return_frame(frame, code as u64);
            return root;
        }
        if table().entries[current].foreign.wire_version == 2 && !matches!(number, 60 | 231) {
            let result = begin_linux_call_v2(&mut table().entries[current], number, args);
            if let Err(error) = result {
                let code = match error {
                    ForeignError::NotLinux => ERROR_NOT_IMPLEMENTED,
                    ForeignError::Busy => ERROR_AGAIN,
                    ForeignError::BadPayload => ERROR_INVALID,
                    ForeignError::Stale | ForeignError::WrongPersonality => ERROR_INVALID,
                };
                return_frame(frame, code as u64);
                return root;
            }
            switch_from_frame(frame.as_mut_ptr(), false);
        }
        match number {
            1 => {
                if args[2] > absd_abi::foreign::FOREIGN_PAYLOAD_BYTES as u64 {
                    return_frame(frame, ERROR_INVALID as u64);
                    return root;
                }
                let length = args[2] as usize;
                let mut payload = [0_u8; absd_abi::foreign::FOREIGN_PAYLOAD_BYTES];
                if length != 0
                    && copy_from_user(
                        &table().entries[current].address_space,
                        args[1],
                        &mut payload[..length],
                    )
                    .is_err()
                {
                    return_frame(frame, ERROR_FAULT as u64);
                    return root;
                }
                let result = begin_linux_call(
                    &mut table().entries[current],
                    number,
                    args,
                    &payload[..length],
                );
                if let Err(error) = result {
                    let code = match error {
                        ForeignError::NotLinux => ERROR_NOT_IMPLEMENTED,
                        ForeignError::Busy => ERROR_AGAIN,
                        ForeignError::BadPayload => ERROR_INVALID,
                        ForeignError::Stale | ForeignError::WrongPersonality => ERROR_INVALID,
                    };
                    return_frame(frame, code as u64);
                    return root;
                }
                switch_from_frame(frame.as_mut_ptr(), false);
            }
            60 | 231 => super::exit_current(current, args[0] as i32),
            _ => {
                let result = begin_linux_call(&mut table().entries[current], number, args, &[]);
                if let Err(error) = result {
                    let code = match error {
                        ForeignError::NotLinux => ERROR_NOT_IMPLEMENTED,
                        ForeignError::Busy => ERROR_AGAIN,
                        ForeignError::BadPayload => ERROR_INVALID,
                        ForeignError::Stale | ForeignError::WrongPersonality => ERROR_INVALID,
                    };
                    return_frame(frame, code as u64);
                    return root;
                }
                switch_from_frame(frame.as_mut_ptr(), false);
            }
        }
    }
}
