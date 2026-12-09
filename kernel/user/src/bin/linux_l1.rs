#![no_std]
#![no_main]

use absd_abi::foreign::{ForeignReply, ForeignRequest};
use absd_abi::syscall::{PERSONALITY_NATIVE, SPAWN_LINUX, SPAWN_NO_SPAWN};
use absd_user::{Child, Error, MultiStart, Outcome, duplicate, spawn_image, wait_timeout};

absd_user::multi_entry!(main);

static IMAGE: &[u8] = include_bytes!(env!("ABSD_LINUX_L1_FIXTURE_EMBED"));
const TICKS: u64 = 5_000;

fn main(start: MultiStart<'_>) -> i32 {
    match run(start) {
        Ok(()) => 0,
        Err(step) => {
            let _ = absd_user::cprintln!(start.console, "LINUX L1 FAILED stage={step}");
            1
        }
    }
}

fn next_request(child: Child) -> Result<ForeignRequest, &'static str> {
    let mut request = ForeignRequest::new(1, 1, 1, 0, [0; 6]);
    for _ in 0..10_000 {
        match absd_user::linux::read(child.raw(), &mut request) {
            Ok(()) => return Ok(request),
            Err(Error::Again) => absd_user::yield_now(),
            Err(_) => return Err("request-read"),
        }
    }
    Err("request-timeout")
}

fn run(start: MultiStart<'_>) -> Result<(), &'static str> {
    let child = spawn_image(IMAGE, &[], SPAWN_LINUX | SPAWN_NO_SPAWN).map_err(|_| "linux-spawn")?;
    let narrowed = duplicate(child.raw(), absd_user::RIGHT_WAIT).map_err(|_| "narrow-handle")?;
    let mut probe = ForeignRequest::new(1, 1, 1, 0, [0; 6]);
    if absd_user::linux::read(narrowed, &mut probe) != Err(Error::Rights) {
        return Err("foreign-right-required");
    }

    for index in 0..3 {
        let request = next_request(child)?;
        if index == 0 {
            let mut wrong = ForeignReply::for_request(&request, 0);
            wrong.personality = PERSONALITY_NATIVE;
            if absd_user::linux::reply(child.raw(), &wrong) != Err(Error::Invalid) {
                return Err("wrong-abi-reply");
            }
            let pending = next_request(child)?;
            if pending != request {
                return Err("wrong-abi-mutated-request");
            }
        }
        let result = absd_user::linux::translate(&request, |payload| {
            match start.console.write_all(payload) {
                Ok(()) => payload.len() as i64,
                Err(error) => error.code(),
            }
        });
        let reply = ForeignReply::for_request(&request, result);
        absd_user::linux::reply(child.raw(), &reply).map_err(|_| "reply")?;
        if index == 0 && absd_user::linux::reply(child.raw(), &reply) != Err(Error::Stale) {
            return Err("stale-reply");
        }
    }
    absd_user::close(narrowed).map_err(|_| "narrow-close")?;
    if wait_timeout(Some(child), TICKS) != Ok(Outcome::Exited(0)) {
        return Err("linux-exit");
    }
    absd_user::cprintln!(start.console, "LINUX L1 ABSD OK").map_err(|_| "success-print")?;

    let native = spawn_image(IMAGE, &[], SPAWN_NO_SPAWN).map_err(|_| "native-spawn")?;
    if absd_user::linux::read(native.raw(), &mut probe) != Err(Error::Rights) {
        return Err("native-foreign-right");
    }
    if wait_timeout(Some(native), TICKS) != Ok(Outcome::Exited(81)) {
        return Err("wrong-personality-exit");
    }
    absd_user::cprintln!(start.console, "LINUX L1 NEGATIVES OK").map_err(|_| "negative-print")?;
    Ok(())
}
