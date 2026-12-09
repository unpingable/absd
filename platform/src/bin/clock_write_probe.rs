#![feature(restricted_std)]
//! Qualification fixture, never installed: an ordinary program holds no
//! handle that sets civil time. It sends sshd's own `clock set` request
//! through every handle value its table can hold and reports what happened.
//! It also reports whether it was given a control channel through which a
//! clock owner would act for it.
use absd_runtime::civil_clock;
use core::arch::asm;

const SYS_CLOSE: u64 = 9;
const SYS_PIPE_CREATE: u64 = 16;
const SYS_CIVIL_UPDATE: u64 = 0x7fb1;
const ERROR_RIGHTS: i64 = -1;
const ERROR_BAD_HANDLE: i64 = -9;
/// A handle value is `tag << 8 | slot`; tags count up from `seed << 24 | 1`.
const SLOTS: u64 = 256;
const MAX_TAGS: u64 = 4096;
const YEAR_2000_NS: u64 = 946_684_800 * civil_clock::NS;

fn syscall(number: u64, a0: u64, a1: u64) -> i64 {
    let raw: i64;
    unsafe {
        asm!("int 0x80", inout("rax") number => raw, in("rdi") a0, in("rsi") a1, in("rdx") 0u64,
             options(nostack, preserves_flags));
    }
    raw
}

fn probe() -> Result<String, String> {
    let before = civil_clock::info().map_err(|e| format!("clock read {e}"))?;
    let request = civil_clock::set_request(
        YEAR_2000_NS,
        absd_runtime::ticks(),
        civil_clock::MANUAL,
        [0; 4],
        0,
        0,
        0,
    );
    let update = |handle: u64| syscall(SYS_CIVIL_UPDATE, handle, request.as_ptr() as u64);
    // The newest handle bounds every tag this table has issued.
    let newest = syscall(SYS_PIPE_CREATE, 0, 0);
    if newest <= 0 {
        return Err(format!("pipe {newest}"));
    }
    let last = newest as u64 >> 8;
    let first = (last >> 24 << 24) | 1;
    if last - first >= MAX_TAGS {
        return Err(format!("{} handle tags to scan", last - first + 1));
    }
    let (mut held, mut absent, mut other) = (0u64, 0u64, 0u64);
    for handle in [0, absd_runtime::clock_owner_handle()]
        .into_iter()
        .chain((first..=last + 1).flat_map(|tag| (0..SLOTS).map(move |slot| tag << 8 | slot)))
    {
        match update(handle) {
            ERROR_RIGHTS => held += 1,
            ERROR_BAD_HANDLE => absent += 1,
            _ => other += 1,
        }
    }
    let direct = civil_clock::set_sample(
        YEAR_2000_NS,
        absd_runtime::ticks(),
        civil_clock::MANUAL,
        [0; 4],
        0,
        0,
        0,
    );
    syscall(SYS_CLOSE, newest as u64, 0);
    let after = civil_clock::info().map_err(|e| format!("clock read {e}"))?;
    let session = absd_runtime::session::channel().is_some();
    let service = absd_runtime::service_control_handles().is_some();
    let report = format!(
        "owner_handle={} session_control={session} service_control={service} held_refused={held} \
         absent_refused={absent} not_refused={other} direct={:?} generation={}->{} source={}->{}",
        absd_runtime::clock_owner_handle(),
        direct,
        before.generation,
        after.generation,
        before.source,
        after.source,
    );
    // The pipe just made is held, so a scan that found nothing held looked in the wrong place.
    let moved = after.unix_ns.zip(before.unix_ns).is_none_or(|(a, b)| a < b);
    if other != 0
        || session
        || service
        || held == 0
        || direct.is_ok()
        || absd_runtime::clock_owner_handle() != 0
        || (before.generation, before.source) != (after.generation, after.source)
        || moved
    {
        return Err(report);
    }
    Ok(report)
}

fn main() {
    absd_runtime::link_anchor();
    match probe() {
        Ok(report) => println!("CLOCK WRITE REFUSED {report}"),
        Err(report) => {
            eprintln!("CLOCK WRITE PROBE FAILED {report}");
            std::process::exit(1);
        }
    }
}
