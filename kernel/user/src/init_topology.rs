//! Shared init topology reservation and process census checks.
use super::{Error, getpid, resource_census, syscall3};

const PRIVATE_TEST_SYSCALL: u64 = 0x7fff;
const TOPOLOGY_RESERVATION_OP: u64 = 12;

/// Read the number of kernel-owned qualification slots reserved beside init.
/// Older/non-qualification kernels return NOT_IMPLEMENTED and retain the
/// ordinary zero-reservation capacity.
pub(super) fn topology_reservation() -> Result<usize, &'static str> {
    if getpid() != 1 {
        return Err("init identity before topology query");
    }
    let raw = unsafe { syscall3(PRIVATE_TEST_SYSCALL, TOPOLOGY_RESERVATION_OP, 0, 0) };
    let reserve = match raw {
        0 => 0,
        1 => 1,
        2 => 2,
        6 | 10 => {
            let cpus = unsafe { syscall3(PRIVATE_TEST_SYSCALL, TOPOLOGY_RESERVATION_OP, 1, 0) };
            if !matches!(cpus, 4 | 6) || raw != 2 * (cpus - 1) {
                return Err("multicore topology reservation query");
            }
            raw as usize
        }
        code if Error::from_code(code) == Error::NotImplemented => 0,
        _ => return Err("topology reservation query"),
    };
    require_process_count(1 + reserve, "initial process census")?;
    Ok(reserve)
}

pub(super) fn require_process_count(
    expected: usize,
    step: &'static str,
) -> Result<(), &'static str> {
    let census = resource_census().map_err(|_| step)?;
    if census.processes != expected as u64 {
        return Err(step);
    }
    Ok(())
}

/// Closed N-way pressure needs a reservation before constructing a service.
/// Ordinary/legacy boots refuse this private CPU query and keep their policy.
pub(super) fn reserve_multicore_service() -> Result<(), &'static str> {
    let cpus = unsafe { syscall3(PRIVATE_TEST_SYSCALL, TOPOLOGY_RESERVATION_OP, 1, 0) };
    match cpus {
        2 | 4 | 6 => topology_reservation().map(|_| ()),
        code if Error::from_code(code) == Error::NotImplemented => Ok(()),
        _ => Err("multicore service reservation query"),
    }
}
