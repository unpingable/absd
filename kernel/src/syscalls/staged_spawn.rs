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
            // Preserve the operation's ordinary error precedence. A stale or
            // foreign token must not reach the legacy own-stage abort path.
            if op == SYS_SPAWN_BEGIN || unsafe { staged::validate(current, arg0) }.is_ok() {
                unsafe { staged::discard(current) };
            }
            code
        }
    }
}
unsafe fn words(current: usize, address: u64, out: &mut [u8]) -> Result<(), i64> {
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
            let request =
                unsafe { read_transfers(current, records, &mut transfers[..count as usize]) }?;
            let count = request.handle_count;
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
                    &transfers[..count],
                    arg1,
                    binding,
                    label,
                    crash,
                    request.execute_memory,
                )
            }
            .map(|token| token as i64)
        }
        SYS_SPAWN_LOAD => {
            let stage = unsafe { staged::take(current, arg0) }?;
            #[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
            if stage.resource.is_declared() {
                unsafe { load_declared(current, stage, arg1) }?;
                return Ok(0);
            }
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
            let (child, accounting) = child.publish(current);
            let result = unsafe { publish_child(current, child, no_spawn, accounting) };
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

#[cfg(all(
    not(absd_host_fixture),
    feature = "linux-l1",
    feature = "spawn-image-rollback-test",
    target_arch = "x86_64"
))]
static mut DECLARED_QUOTA: absd_kernel::injection::OneShot<MAX_PROCESSES> =
    absd_kernel::injection::OneShot::new();

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
pub(super) unsafe fn declared_call(
    current: usize,
    op: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
) -> i64 {
    use absd_kernel::syscall::{
        SPAWN_DECLARED_IMAGE_PROBE, SPAWN_DECLARED_IMAGE_V1, SPAWN_INITIAL_STACK_PROBE,
        SPAWN_INITIAL_STACK_V1, SYS_SPAWN_DECLARED_BEGIN,
    };
    if op == SYS_SPAWN_DECLARED_BEGIN && arg0 == 0 && arg1 == 0 {
        match arg2 {
            SPAWN_DECLARED_IMAGE_PROBE => return SPAWN_DECLARED_IMAGE_V1,
            SPAWN_INITIAL_STACK_PROBE => return SPAWN_INITIAL_STACK_V1,
            _ => {}
        }
    }
    // Test builds only. The probe arms a frame ceiling for this caller's own
    // next declared BEGIN allocation. COMMIT can release the kernel lock in
    // an SMP qualification gap, so publication must never carry this quota.
    #[cfg(feature = "spawn-image-rollback-test")]
    {
        let caller = &unsafe { table() }.entries[current];
        let armed = unsafe { &mut *core::ptr::addr_of_mut!(DECLARED_QUOTA) };
        if op == SYS_SPAWN_DECLARED_BEGIN
            && arg1 == 0
            && arg2 == absd_kernel::syscall::SPAWN_DECLARED_ALLOCATION_FAIL_PROBE
        {
            if !caller.may_spawn {
                return ERROR_RIGHTS;
            }
            // A ceiling below what is already reserved is one the reservation
            // core refuses to hold; such a build has no use for this probe.
            if arg0 > 4096 || cfg!(feature = "frame-admission-core") {
                return ERROR_INVALID;
            }
            armed.arm(current, caller.pid, arg0);
            return SPAWN_DECLARED_IMAGE_V1;
        }
    }
    let result = unsafe { declared_inner(current, op, arg0, arg1, arg2) };
    match result {
        Ok(value) => value,
        Err(code) => {
            if op == SYS_SPAWN_DECLARED_BEGIN
                || unsafe { staged::validate_declared(current, arg0) }.is_ok()
            {
                unsafe { staged::discard(current) };
            }
            code
        }
    }
}

/// The allocation operation cannot yield the BKL. Consume the probe only
/// here, after input validation, and restore the quota before any publication.
#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
unsafe fn begin_declared_with_probe(
    current: usize,
    declaration: absd_kernel::declared_image::Declaration,
) -> Result<u64, i64> {
    #[cfg(feature = "spawn-image-rollback-test")]
    let ceiling = {
        let pid = unsafe { table() }.entries[current].pid;
        unsafe { &mut *core::ptr::addr_of_mut!(DECLARED_QUOTA) }
            .take(current, pid)
            .filter(|_| unsafe { crate::vm::frames() }.quota().is_none())
    };
    #[cfg(feature = "spawn-image-rollback-test")]
    if let Some(ceiling) = ceiling {
        unsafe { crate::vm::frames() }.set_quota(Some(ceiling as usize));
    }
    let result = unsafe { staged::begin_declared(current, declaration) };
    #[cfg(feature = "spawn-image-rollback-test")]
    if ceiling.is_some() {
        unsafe { crate::vm::frames() }.set_quota(None);
    }
    result
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
unsafe fn declared_inner(
    current: usize,
    op: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
) -> Result<i64, i64> {
    use absd_kernel::syscall::{
        SYS_SPAWN_DECLARED_ABORT, SYS_SPAWN_DECLARED_BEGIN, SYS_SPAWN_DECLARED_COMMIT,
        SYS_SPAWN_DECLARED_LOAD,
    };
    if arg2 != 0 {
        return Err(ERROR_INVALID);
    }
    if op != SYS_SPAWN_DECLARED_ABORT && !unsafe { table() }.entries[current].may_spawn {
        return Err(ERROR_RIGHTS);
    }
    match op {
        SYS_SPAWN_DECLARED_BEGIN => {
            unsafe { staged::admit_declared(current) }?;
            let declaration = unsafe { read_declaration(current, arg0, arg1) }?;
            unsafe { begin_declared_with_probe(current, declaration) }.map(|token| token as i64)
        }
        SYS_SPAWN_DECLARED_LOAD => {
            let stage = unsafe { staged::take_declared(current, arg0) }?;
            unsafe { load_declared(current, stage, arg1) }?;
            Ok(0)
        }
        SYS_SPAWN_DECLARED_COMMIT => {
            if arg1 != 0 {
                return Err(ERROR_INVALID);
            }
            let stage = unsafe { staged::take_declared(current, arg0) }?;
            let child = unsafe { staged::complete(current, stage) }?;
            let (child, accounting) = child.publish(current);
            let result = unsafe { publish_child(current, child, true, accounting) };
            if result < 0 { Err(result) } else { Ok(result) }
        }
        SYS_SPAWN_DECLARED_ABORT => {
            if arg1 != 0 {
                return Err(ERROR_INVALID);
            }
            drop(unsafe { staged::take_declared(current, arg0) }?);
            Ok(0)
        }
        _ => Err(ERROR_INVALID),
    }
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
unsafe fn read_declaration(
    current: usize,
    begin_address: u64,
    records: u64,
) -> Result<absd_kernel::declared_image::Declaration, i64> {
    use absd_abi::declared_image as wire;
    let mut raw = [0; wire::BEGIN_BYTES];
    unsafe { words(current, begin_address, &mut raw) }?;
    let begin = wire::Begin::from_bytes(&raw).ok_or(ERROR_INVALID)?;
    if !absd_kernel::declared_image::Declaration::version_known(begin.version) {
        return Err(ERROR_INVALID);
    }
    let byte_count = begin.region_count as usize * wire::REGION_BYTES;
    let space = unsafe { table() }.entries[current].address_space;
    if records.checked_add(byte_count as u64).is_none()
        || unsafe { check_user_range(&space, records, byte_count, false) }.is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return Err(ERROR_FAULT);
    }
    let mut descriptors = [wire::Region::EMPTY; wire::MAX_REGIONS];
    for (index, descriptor) in descriptors[..begin.region_count as usize]
        .iter_mut()
        .enumerate()
    {
        let mut raw = [0; wire::REGION_BYTES];
        unsafe {
            words(
                current,
                records + (index * wire::REGION_BYTES) as u64,
                &mut raw,
            )
        }?;
        *descriptor = wire::Region::from_bytes(&raw).ok_or(ERROR_INVALID)?;
    }
    absd_kernel::declared_image::Declaration::validate(
        begin,
        &descriptors[..begin.region_count as usize],
    )
    .map_err(|error| match error {
        absd_kernel::declared_image::Error::NoMemory => ERROR_NO_MEMORY,
        _ => ERROR_INVALID,
    })
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
unsafe fn load_declared(
    current: usize,
    stage: absd_kernel::staged_spawn::Stage<staged::Unpublished>,
    address: u64,
) -> Result<(), i64> {
    use absd_abi::declared_image as wire;
    let mut raw = [0; wire::LOAD_BYTES];
    unsafe { words(current, address, &mut raw) }?;
    let request = wire::Load::from_bytes(&raw).ok_or(ERROR_INVALID)?;
    let space = unsafe { table() }.entries[current].address_space;
    if unsafe {
        check_user_range(
            &space,
            request.source_address,
            request.bytes as usize,
            false,
        )
    }
    .is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return Err(ERROR_FAULT);
    }
    let source = UserImage {
        space,
        address: request.source_address,
        length: request.bytes as usize,
    };
    unsafe { staged::load_declared(current, stage, request, &source) }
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
    use absd_kernel::syscall::{
        SPAWN_CONSTRUCT_DECLARED, SPAWN_CONSTRUCT_DECLARED_PROBE, SPAWN_CONSTRUCT_DECLARED_V1,
    };
    const DECLARED_SUPPORTED: bool = cfg!(all(
        not(absd_host_fixture),
        feature = "low-region",
        feature = "frame-admission-v0",
        target_arch = "x86_64"
    ));
    #[cfg(all(
        not(absd_host_fixture),
        feature = "low-region",
        feature = "frame-admission-v0",
        feature = "spawn-image-rollback-test",
        target_arch = "x86_64"
    ))]
    if op == SYS_SPAWN_CONSTRUCT
        && arg1 == 0
        && arg2 == absd_kernel::syscall::SPAWN_CONSTRUCT_DECLARED_FAIL_PROBE
    {
        use absd_kernel::syscall::{
            SPAWN_CONSTRUCT_DECLARED_FAIL_BEGIN, SPAWN_CONSTRUCT_DECLARED_FAIL_COMMIT,
        };
        if arg0 == 0 {
            return Ok(unsafe { crate::vm::frames() }.idle_reserved_frames() as i64);
        }
        if !(SPAWN_CONSTRUCT_DECLARED_FAIL_BEGIN..=SPAWN_CONSTRUCT_DECLARED_FAIL_COMMIT)
            .contains(&arg0)
        {
            return Err(ERROR_INVALID);
        }
        if !unsafe { table() }.entries[current].may_spawn {
            return Err(ERROR_RIGHTS);
        }
        unsafe { staged::arm_declared_failure(current, arg0) };
        return Ok(SPAWN_CONSTRUCT_DECLARED_V1);
    }
    if op == SYS_SPAWN_CONSTRUCT && arg0 == 0 && arg1 == 0 && arg2 == SPAWN_CONSTRUCT_DECLARED_PROBE
    {
        return if DECLARED_SUPPORTED {
            Ok(SPAWN_CONSTRUCT_DECLARED_V1)
        } else {
            Err(absd_kernel::syscall::ERROR_NOT_IMPLEMENTED)
        };
    }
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
    if op == SYS_SPAWN_CONSTRUCT
        && arg0 == 0
        && arg1 == 0
        && arg2 == absd_kernel::syscall::SPAWN_EXECUTE_MEMORY_PROBE
    {
        return Ok(absd_kernel::syscall::SPAWN_EXECUTE_MEMORY_V1);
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
            if arg1 & SPAWN_CONSTRUCT_DECLARED != 0 {
                if !DECLARED_SUPPORTED {
                    return Err(absd_kernel::syscall::ERROR_NOT_IMPLEMENTED);
                }
                #[cfg(all(
                    not(absd_host_fixture),
                    feature = "low-region",
                    feature = "frame-admission-v0",
                    target_arch = "x86_64"
                ))]
                {
                    use absd_kernel::syscall::{SPAWN_CONSTRUCT_DECLARED_BYTES, SPAWN_NO_FSD};
                    let flags = arg1 & !SPAWN_CONSTRUCT_DECLARED;
                    if flags != SPAWN_NO_FSD | SPAWN_NO_SPAWN {
                        return Err(ERROR_INVALID);
                    }
                    if !unsafe { table() }.entries[current].handles.has_free_slot() {
                        return Err(ERROR_TOO_MANY_HANDLES);
                    }
                    let mut raw = [0; SPAWN_CONSTRUCT_DECLARED_BYTES];
                    unsafe { words(current, arg0, &mut raw) }?;
                    let declaration =
                        unsafe { read_declaration(current, word(&raw, 0), word(&raw, 1)) }?;
                    return unsafe {
                        staged::begin_construct_declared(current, declaration, flags, label)
                    }
                    .map(|token| token as i64);
                }
            }
            let (arg1, crash) = CrashRequest::split(arg1)?;
            let execute_record = arg1 & absd_kernel::syscall::SPAWN_CONSTRUCT_EXECUTE_MEMORY != 0;
            let arg1 = arg1 & !absd_kernel::syscall::SPAWN_CONSTRUCT_EXECUTE_MEMORY;
            let (binding, _) = absd_kernel::fsd_enrollment::construction_binding(arg1)?;
            if arg1 & SPAWN_CONSOLE != 0 {
                return Err(ERROR_INVALID);
            }
            if !unsafe { table() }.entries[current].handles.has_free_slot() {
                return Err(ERROR_TOO_MANY_HANDLES);
            }
            let mut raw = [0; SPAWN_CONSTRUCT_REQUEST_BYTES];
            let bytes = if execute_record {
                SPAWN_CONSTRUCT_REQUEST_BYTES
            } else {
                SPAWN_CONSTRUCT_REQUEST_BYTES - 8
            };
            unsafe { words(current, arg0, &mut raw[..bytes]) }?;
            let (address, prefix_bytes, length, count, rights) = (
                word(&raw, 0),
                word(&raw, 1),
                word(&raw, 2),
                word(&raw, 3),
                if execute_record { word(&raw, 4) } else { 0 },
            );
            let execute_memory =
                unsafe { table() }.entries[current].execute_memory_request(rights)?;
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
                    execute_memory,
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
            let request =
                unsafe { read_transfers(current, address, &mut transfers[..count as usize]) }?;
            if request.execute_memory {
                return Err(ERROR_INVALID);
            }
            let count = request.handle_count;
            unsafe { staged::attach(current, arg0, &transfers[..count]) }?;
            Ok(0)
        }
        _ => Err(ERROR_INVALID),
    }
}
