//! Staged image syscalls. Any refusal aborts only the caller's own staging.
use super::*;
use crate::sched::staged;
use absd_kernel::syscall::{
    CrashRequest, DisplayLabel, SPAWN_BEGIN_REQUEST_BYTES, SPAWN_CHUNK_BYTES,
    SPAWN_DISPLAY_LABEL_RECORD_BYTES, SPAWN_LOAD_REQUEST_BYTES, SYS_SPAWN_ABORT, SYS_SPAWN_BEGIN,
    SYS_SPAWN_COMMIT, SYS_SPAWN_LOAD,
};

pub(super) unsafe fn call(current: usize, op: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    let result = unsafe { inner(current, op, arg0, arg1, arg2) };
    match result {
        Ok(value) => value,
        Err(code) => {
            unsafe { staged::discard(current) };
            code
        }
    }
}
unsafe fn words<const N: usize>(
    current: usize,
    address: u64,
    out: &mut [u8; N],
) -> Result<(), i64> {
    let space = unsafe { table() }.entries[current].address_space;
    if unsafe { copy_from_user(&space, address, out) }.is_err() {
        unsafe { stats().pointer_refusals += 1 };
        return Err(ERROR_FAULT);
    }
    Ok(())
}
/// arg2 of begin/construct: zero for no label, else the canonical record.
unsafe fn display_label(current: usize, address: u64) -> Result<DisplayLabel, i64> {
    if address == 0 {
        return Ok(DisplayLabel::NONE);
    }
    let mut raw = [0; SPAWN_DISPLAY_LABEL_RECORD_BYTES];
    unsafe { words(current, address, &mut raw) }?;
    DisplayLabel::parse(&raw).ok_or(ERROR_INVALID)
}
fn word(bytes: &[u8], index: usize) -> u64 {
    u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap())
}
unsafe fn inner(current: usize, op: u64, arg0: u64, arg1: u64, arg2: u64) -> Result<i64, i64> {
    // Only begin takes arg2 (a display label); every other operation keeps it zero.
    if arg2 != 0 && op != SYS_SPAWN_BEGIN {
        return Err(ERROR_INVALID);
    }
    // Abort remains available even if authority was withdrawn during staging.
    if op != SYS_SPAWN_ABORT && !unsafe { table() }.entries[current].may_spawn {
        return Err(ERROR_RIGHTS);
    }
    match op {
        SYS_SPAWN_BEGIN => {
            let label = unsafe { display_label(current, arg2) }?;
            unsafe { staged::admit(current) }?;
            let (arg1, crash) = CrashRequest::split(arg1)?;
            let binding = SpawnBinding::from_flags(arg1)?;
            if arg1 & SPAWN_CONSOLE != 0 {
                return Err(ERROR_INVALID);
            }
            if !unsafe { table() }.entries[current].handles.has_free_slot() {
                return Err(ERROR_TOO_MANY_HANDLES);
            }
            let mut raw = [0; SPAWN_BEGIN_REQUEST_BYTES];
            unsafe { words(current, arg0, &mut raw) }?;
            let (address, prefix_bytes, length, records, count) = (
                word(&raw, 0),
                word(&raw, 1),
                word(&raw, 2),
                word(&raw, 3),
                word(&raw, 4),
            );
            if length == 0
                || length > MAX_SPAWN_IMAGE_BYTES
                || prefix_bytes == 0
                || prefix_bytes > SPAWN_CHUNK_BYTES as u64
                || prefix_bytes > length
                || count > MAX_SPAWN_HANDLES as u64
            {
                return Err(ERROR_INVALID);
            }
            let space = unsafe { table() }.entries[current].address_space;
            if unsafe { check_user_range(&space, address, prefix_bytes as usize, false) }.is_err() {
                unsafe { stats().pointer_refusals += 1 };
                return Err(ERROR_FAULT);
            }
            let mut transfers = [Transfer::EMPTY; MAX_SPAWN_HANDLES];
            unsafe { read_transfers(current, records, &mut transfers[..count as usize]) }?;
            let prefix = UserImage {
                space,
                address,
                length: prefix_bytes as usize,
            };
            unsafe {
                staged::begin(
                    current,
                    &prefix,
                    length as usize,
                    &transfers[..count as usize],
                    arg1,
                    binding,
                    label,
                    crash,
                )
            }
            .map(|token| token as i64)
        }
        SYS_SPAWN_LOAD => {
            let stage = unsafe { staged::take(current, arg0) }?;
            let mut raw = [0; SPAWN_LOAD_REQUEST_BYTES];
            unsafe { words(current, arg1, &mut raw) }?;
            let (offset, address, bytes) = (word(&raw, 0), word(&raw, 1), word(&raw, 2));
            if bytes == 0 || bytes > SPAWN_CHUNK_BYTES as u64 {
                return Err(ERROR_INVALID);
            }
            let space = unsafe { table() }.entries[current].address_space;
            if unsafe { check_user_range(&space, address, bytes as usize, false) }.is_err() {
                unsafe { stats().pointer_refusals += 1 };
                return Err(ERROR_FAULT);
            }
            let source = UserImage {
                space,
                address,
                length: bytes as usize,
            };
            unsafe { staged::load(current, stage, offset as usize, &source) }?;
            Ok(0)
        }
        SYS_SPAWN_COMMIT => {
            if arg1 != 0 {
                return Err(ERROR_INVALID);
            }
            let stage = unsafe { staged::take(current, arg0) }?;
            let child = unsafe { staged::complete(current, stage) }?;
            let no_spawn = child.flags & SPAWN_NO_SPAWN != 0;
            let result = unsafe { publish_child(current, child.publish(current), no_spawn) };
            if result < 0 { Err(result) } else { Ok(result) }
        }
        SYS_SPAWN_ABORT => {
            if arg1 != 0 {
                return Err(ERROR_INVALID);
            }
            drop(unsafe { staged::take(current, arg0) }?);
            Ok(0)
        }
        _ => Err(ERROR_INVALID),
    }
}

/// The new path deliberately does not inherit legacy discard-on-error.
/// A stale peer or attach request cannot discard the constructor's new stage.
pub(super) unsafe fn construct_call(
    current: usize,
    op: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
) -> i64 {
    match unsafe { construct_inner(current, op, arg0, arg1, arg2) } {
        Ok(value) => value,
        Err(code) => code,
    }
}
unsafe fn construct_inner(
    current: usize,
    op: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
) -> Result<i64, i64> {
    use absd_kernel::syscall::{
        SPAWN_ATTACH_REQUEST_BYTES, SPAWN_CONSTRUCT_REQUEST_BYTES, SPAWN_CONSTRUCT_V1,
        SPAWN_DISPLAY_LABEL_PROBE, SPAWN_DISPLAY_LABEL_V1, SYS_SPAWN_ATTACH, SYS_SPAWN_CONSTRUCT,
    };
    if op == SYS_SPAWN_CONSTRUCT && arg0 == 0 && arg1 == 0 && arg2 == 0 {
        return Ok(SPAWN_CONSTRUCT_V1);
    }
    if op == SYS_SPAWN_CONSTRUCT && arg0 == 0 && arg1 == 0 && arg2 == SPAWN_DISPLAY_LABEL_PROBE {
        return Ok(SPAWN_DISPLAY_LABEL_V1);
    }
    if op == SYS_SPAWN_CONSTRUCT
        && arg0 == 0
        && arg1 == 0
        && arg2 == absd_kernel::syscall::SPAWN_CRASH_RECORD_PROBE
    {
        return Ok(absd_kernel::syscall::SPAWN_CRASH_RECORD_V1);
    }
    if op == SYS_SPAWN_CONSTRUCT
        && arg0 == 0
        && arg1 == 0
        && arg2 == absd_kernel::syscall::SPAWN_CRASH_RECORD_INHERIT_PROBE
    {
        return Ok(absd_kernel::syscall::SPAWN_CRASH_RECORD_INHERIT_V1);
    }
    // Only construct takes arg2 (a display label); attach keeps it zero.
    if arg2 != 0 && op != SYS_SPAWN_CONSTRUCT {
        return Err(ERROR_INVALID);
    }
    if !unsafe { table() }.entries[current].may_spawn {
        return Err(ERROR_RIGHTS);
    }
    match op {
        SYS_SPAWN_CONSTRUCT => {
            let label = unsafe { display_label(current, arg2) }?;
            let (arg1, crash) = CrashRequest::split(arg1)?;
            let (binding, _) = absd_kernel::fsd_enrollment::construction_binding(arg1)?;
            if arg1 & SPAWN_CONSOLE != 0 {
                return Err(ERROR_INVALID);
            }
            if !unsafe { table() }.entries[current].handles.has_free_slot() {
                return Err(ERROR_TOO_MANY_HANDLES);
            }
            let mut raw = [0; SPAWN_CONSTRUCT_REQUEST_BYTES];
            unsafe { words(current, arg0, &mut raw) }?;
            let (address, prefix_bytes, length, count) =
                (word(&raw, 0), word(&raw, 1), word(&raw, 2), word(&raw, 3));
            let receivers = if arg1 & absd_kernel::syscall::SPAWN_NO_FSD != 0 {
                0
            } else {
                2
            };
            if length == 0
                || length > MAX_SPAWN_IMAGE_BYTES
                || prefix_bytes == 0
                || prefix_bytes > SPAWN_CHUNK_BYTES as u64
                || prefix_bytes > length
                || count == 0
                || count > (MAX_SPAWN_HANDLES - receivers) as u64
            {
                return Err(ERROR_INVALID);
            }
            let space = unsafe { table() }.entries[current].address_space;
            if unsafe { check_user_range(&space, address, prefix_bytes as usize, false) }.is_err() {
                unsafe { stats().pointer_refusals += 1 };
                return Err(ERROR_FAULT);
            }
            let prefix = UserImage {
                space,
                address,
                length: prefix_bytes as usize,
            };
            unsafe {
                staged::begin_construct(
                    current,
                    &prefix,
                    length as usize,
                    count as usize,
                    arg1,
                    binding,
                    label,
                    crash,
                )
            }
            .map(|token| token as i64)
        }
        SYS_SPAWN_ATTACH => {
            let mut raw = [0; SPAWN_ATTACH_REQUEST_BYTES];
            unsafe { words(current, arg1, &mut raw) }?;
            let (address, count) = (word(&raw, 0), word(&raw, 1));
            if count == 0 || count > MAX_SPAWN_HANDLES as u64 {
                return Err(ERROR_INVALID);
            }
            let mut transfers = [Transfer::EMPTY; MAX_SPAWN_HANDLES];
            unsafe { read_transfers(current, address, &mut transfers[..count as usize]) }?;
            unsafe { staged::attach(current, arg0, &transfers[..count as usize]) }?;
            Ok(0)
        }
        _ => Err(ERROR_INVALID),
    }
}
