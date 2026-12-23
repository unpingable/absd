use absd_abi::declared_image::{
    Begin, Load, MAX_REGIONS, Mutation, REGION_BYTES, REGION_MUTATION_V1, Region,
};
use absd_abi::syscall::{
    REGION_MUTATION_MAP_FAIL_PROBE, REGION_MUTATION_PROBE, SPAWN_DECLARED_ALLOCATION_FAIL_PROBE,
    SPAWN_DECLARED_IMAGE_PROBE, SPAWN_DECLARED_IMAGE_V1, SPAWN_INITIAL_STACK_PROBE,
    SPAWN_INITIAL_STACK_V1, SYS_REGION_MUTATION, SYS_SPAWN_DECLARED_ABORT,
    SYS_SPAWN_DECLARED_BEGIN, SYS_SPAWN_DECLARED_COMMIT, SYS_SPAWN_DECLARED_LOAD,
    SYS_SUPERVISED_THREAD_POINTER, SYS_THREAD_POINTER, THREAD_POINTER_QUERY, THREAD_POINTER_READ,
    THREAD_POINTER_SET, THREAD_POINTER_V1,
};

pub fn probes() -> Result<(), crate::Error> {
    let image = crate::result(unsafe {
        crate::syscall3(SYS_SPAWN_DECLARED_BEGIN, 0, 0, SPAWN_DECLARED_IMAGE_PROBE)
    })?;
    let stack = crate::result(unsafe {
        crate::syscall3(SYS_SPAWN_DECLARED_BEGIN, 0, 0, SPAWN_INITIAL_STACK_PROBE)
    })?;
    let thread =
        crate::result(unsafe { crate::syscall3(SYS_THREAD_POINTER, THREAD_POINTER_QUERY, 0, 0) })?;
    region_mutation_probe()?;
    if image as i64 != SPAWN_DECLARED_IMAGE_V1
        || stack as i64 != SPAWN_INITIAL_STACK_V1
        || thread as i64 != THREAD_POINTER_V1
    {
        return Err(crate::Error::NotImplemented);
    }
    Ok(())
}

pub fn fail_allocations(count: u64) -> Result<(), crate::Error> {
    let result = crate::result(unsafe {
        crate::syscall3(
            SYS_SPAWN_DECLARED_BEGIN,
            count,
            0,
            SPAWN_DECLARED_ALLOCATION_FAIL_PROBE,
        )
    })?;
    if result as i64 != SPAWN_DECLARED_IMAGE_V1 {
        return Err(crate::Error::NotImplemented);
    }
    Ok(())
}

pub fn region_mutation_probe() -> Result<(), crate::Error> {
    let result = crate::result(unsafe {
        crate::syscall3(SYS_REGION_MUTATION, 0, 0, REGION_MUTATION_PROBE)
    })?;
    if result as i64 != REGION_MUTATION_V1 {
        return Err(crate::Error::NotImplemented);
    }
    Ok(())
}

pub fn fail_mutation_after(mapped: u64) -> Result<(), crate::Error> {
    let result = crate::result(unsafe {
        crate::syscall3(
            SYS_REGION_MUTATION,
            mapped,
            0,
            REGION_MUTATION_MAP_FAIL_PROBE,
        )
    })?;
    if result as i64 != REGION_MUTATION_V1 {
        return Err(crate::Error::NotImplemented);
    }
    Ok(())
}

pub fn mutate(
    child: crate::Child,
    request: &Mutation,
    request_id: u64,
) -> Result<(), crate::Error> {
    let request = request.to_bytes();
    crate::result(unsafe {
        crate::syscall3(
            SYS_REGION_MUTATION,
            child.raw(),
            request.as_ptr() as u64,
            request_id,
        )
    })?;
    Ok(())
}

pub fn begin(begin: &Begin, regions: &[Region]) -> Result<u64, crate::Error> {
    begin_with(begin, regions, |begin, records| unsafe {
        crate::syscall3(SYS_SPAWN_DECLARED_BEGIN, begin, records, 0)
    })
}

fn begin_with(
    begin: &Begin,
    regions: &[Region],
    request: impl FnOnce(u64, u64) -> i64,
) -> Result<u64, crate::Error> {
    if regions.len() > MAX_REGIONS + 1 {
        return Err(crate::Error::Invalid);
    }
    let begin = begin.to_bytes();
    let mut records = [0; REGION_BYTES * (MAX_REGIONS + 1)];
    for (index, region) in regions.iter().copied().enumerate() {
        records[index * REGION_BYTES..(index + 1) * REGION_BYTES]
            .copy_from_slice(&region.to_bytes());
    }
    crate::result(request(begin.as_ptr() as u64, records.as_ptr() as u64))
}

/// An unpublished supervised image under the caller's current account.
/// Dropping the token aborts any stage still retained by the kernel.
pub struct AccountedImage(u64);

impl AccountedImage {
    pub fn probe() -> Result<(), crate::Error> {
        use absd_abi::syscall::*;
        let version =
            unsafe { crate::syscall3(SYS_SPAWN_CONSTRUCT, 0, 0, SPAWN_CONSTRUCT_DECLARED_PROBE) };
        if version == SPAWN_CONSTRUCT_DECLARED_V1 {
            Ok(())
        } else {
            Err(crate::Error::NotImplemented)
        }
    }

    pub fn begin(begin: &Begin, regions: &[Region]) -> Result<Self, crate::Error> {
        use absd_abi::syscall::*;
        begin_with(begin, regions, |begin, regions| {
            let request = [begin.to_le(), regions.to_le()];
            unsafe {
                crate::syscall3(
                    SYS_SPAWN_CONSTRUCT,
                    request.as_ptr() as u64,
                    SPAWN_CONSTRUCT_DECLARED | SPAWN_NO_FSD | SPAWN_NO_SPAWN,
                    0,
                )
            }
        })
        .map(Self)
    }

    pub fn load(&mut self, request: &Load) -> Result<(), crate::Error> {
        let request = request.to_bytes();
        crate::result(unsafe {
            crate::syscall3(
                absd_abi::syscall::SYS_SPAWN_LOAD,
                self.0,
                request.as_ptr() as u64,
                0,
            )
        })
        .map(|_| ())
    }

    pub fn commit(&mut self) -> Result<crate::Child, crate::Error> {
        let child = crate::result(unsafe {
            crate::syscall3(absd_abi::syscall::SYS_SPAWN_COMMIT, self.0, 0, 0)
        })?;
        self.0 = 0;
        Ok(crate::Child::from_raw(child))
    }
}

impl Drop for AccountedImage {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { crate::syscall3(absd_abi::syscall::SYS_SPAWN_ABORT, self.0, 0, 0) };
        }
    }
}

pub fn load(token: u64, request: &Load) -> Result<(), crate::Error> {
    let request = request.to_bytes();
    crate::result(unsafe {
        crate::syscall3(SYS_SPAWN_DECLARED_LOAD, token, request.as_ptr() as u64, 0)
    })?;
    Ok(())
}

pub fn commit(token: u64) -> Result<crate::Child, crate::Error> {
    crate::result(unsafe { crate::syscall3(SYS_SPAWN_DECLARED_COMMIT, token, 0, 0) })
        .map(crate::Child::from_raw)
}

pub fn abort(token: u64) -> Result<(), crate::Error> {
    crate::result(unsafe { crate::syscall3(SYS_SPAWN_DECLARED_ABORT, token, 0, 0) })?;
    Ok(())
}

#[cfg(target_arch = "x86_64")]
pub fn fs_word0() -> u64 {
    let value: u64;
    unsafe { core::arch::asm!("mov {}, fs:[0]", out(reg) value) };
    value
}

pub fn set_thread_pointer(value: u64) -> Result<(), crate::Error> {
    crate::result(unsafe { crate::syscall3(SYS_THREAD_POINTER, THREAD_POINTER_SET, value, 0) })?;
    Ok(())
}

pub fn thread_pointer() -> Result<u64, crate::Error> {
    crate::result(unsafe { crate::syscall3(SYS_THREAD_POINTER, THREAD_POINTER_READ, 0, 0) })
}

pub fn set_supervised_thread_pointer(
    child: crate::Child,
    value: u64,
    request_id: u64,
) -> Result<(), crate::Error> {
    crate::result(unsafe {
        crate::syscall3(
            SYS_SUPERVISED_THREAD_POINTER,
            child.raw(),
            value,
            request_id,
        )
    })?;
    Ok(())
}
