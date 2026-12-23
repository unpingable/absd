//! Managed foreground supervisor for an accounted low-base Linux child.

mod census;
mod devices;
#[cfg(any(test, feature = "session-pcm"))]
mod dsp;
mod service;

use absd_runtime::graphics::{Session, Stop};
use absd_user::declared::AccountedImage;
use absd_user::linux_launch::StaticExec;
use absd_user::{
    Child, Error, Outcome, child_guard::ChildGuard, foreign, linux_syscalls, wait_timeout,
};
use std::fs::File;
use std::io::Read;
use std::process::ExitCode;

const CHILD_WAIT: u64 = 5_000;
const MAX_IMAGE: u64 = absd_abi::syscall::MAX_SPAWN_IMAGE_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Run,
    Census,
    Revoke,
}

fn launch(
    session: &mut Session,
    mode: Mode,
    path: &str,
    args: &[String],
    granted: Option<service::Granted>,
) -> Result<u8, String> {
    AccountedImage::probe().map_err(description)?;
    let file = File::open(path).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    file.take(MAX_IMAGE + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > MAX_IMAGE {
        return Err("image exceeds the staged executable size limit".into());
    }
    let random = absd_user::random::ChildRandom::new()
        .next_child()
        .map_err(|error| format!("AT_RANDOM {error:?}"))?;
    let mut stack = Box::new([0; absd_user::linux_stack::STACK_BYTES]);
    let args: Vec<_> = args.iter().map(|arg| arg.as_bytes()).collect();
    let pages = match mode {
        Mode::Run => [16_384, 4_096],
        Mode::Census | Mode::Revoke => [1, 1],
    };
    let image = StaticExec::prepare(
        &bytes,
        &args,
        &[],
        path.as_bytes(),
        &random,
        &mut stack,
        pages,
    )
    .map_err(description)?;
    let baseline = if mode == Mode::Census {
        Some(census::check_rollback(&image)?)
    } else {
        None
    };
    let child = image.spawn().map_err(description)?;
    let _child = ChildGuard::new(child);
    let status = if mode == Mode::Run {
        let mut profile = service::Service::new(child, path, granted, &image, session)?;
        play(session, child, &mut profile)?
    } else {
        supervise(session, child, mode)?
    };
    if let Some(baseline) = baseline {
        census::check_finished(baseline, status)?;
    }
    Ok(status)
}

fn supervise(session: &mut Session, child: Child, mode: Mode) -> Result<u8, String> {
    let mut first = true;
    let revoke_deadline = absd_user::time().saturating_add(60_000);
    loop {
        if mode == Mode::Revoke && !first {
            if absd_user::time() >= revoke_deadline {
                return Err("subtree revoke did not arrive".into());
            }
        } else {
            match session.try_key() {
                Ok(_) => {}
                Err(Stop::Revoked) => return Ok(130),
                Err(Stop::Failed) => return Err("Session input failed".into()),
            }
        }
        let request = match foreign::read(child.raw()) {
            Ok(request) => request,
            Err(Error::Again) => match wait_timeout(Some(child), 1) {
                Err(Error::Timeout) => continue,
                result => return outcome(result),
            },
            Err(error) => return Err(description(error)),
        };
        if first && mode != Mode::Run {
            session
                .present(0, 0, 1, 1, &[0x00ff_ffff])
                .map_err(|_| String::from("Session presentation failed"))?;
            if request.number != 39 || request.request_id != 1 || request.pid == 0 {
                return Err("expected the fixed-address witness's getpid trap".into());
            }
        }
        match request.number {
            60 | 231 => {
                linux_syscalls::end_request(child, &request).map_err(description)?;
                return outcome(wait_timeout(Some(child), CHILD_WAIT));
            }
            number => {
                let reply = match number {
                    39 if mode == Mode::Revoke => 0,
                    39 => request.pid,
                    186 => request.pid,
                    _ => (-38_i64) as u64,
                };
                foreign::reply(child.raw(), &linux_syscalls::linux_reply(&request, reply))
                    .map_err(description)?;
                if first && mode != Mode::Run {
                    eprintln!(
                        "LINUX ACCOUNTED RUNNING parent={} child={} incarnation={}",
                        absd_user::getpid(),
                        request.pid,
                        request.incarnation
                    );
                }
            }
        }
        first = false;
    }
}

fn play(session: &mut Session, child: Child, profile: &mut service::Service) -> Result<u8, String> {
    let mut announced = false;
    loop {
        match profile.input(session) {
            Ok(()) => {}
            Err(Stop::Revoked) => return Ok(130),
            Err(Stop::Failed) => return Err("Session input failed".into()),
        }
        let request = match foreign::read(child.raw()) {
            Ok(request) => request,
            Err(Error::Again) => match wait_timeout(Some(child), 1) {
                Err(Error::Timeout) => continue,
                result => return outcome(result),
            },
            Err(error) => return Err(description(error)),
        };
        if !announced {
            eprintln!(
                "LINUX PROGRAM RUNNING parent={} child={} incarnation={}",
                absd_user::getpid(),
                request.pid,
                request.incarnation
            );
            announced = true;
        }
        if matches!(request.number, 60 | 231) {
            linux_syscalls::end_request(child, &request).map_err(description)?;
            let status = outcome(wait_timeout(Some(child), CHILD_WAIT))?;
            eprintln!(
                "LINUX PROGRAM EXIT pid={} incarnation={} status={status}",
                request.pid, request.incarnation
            );
            return Ok(status);
        }
        // A session can run indefinitely. One intercepted request has one
        // child-access budget, including any framebuffer transfer.
        let deadline = absd_user::time().saturating_add(CHILD_WAIT + 1);
        let reply = profile.dispatch(session, &request, deadline)?;
        match profile.complete(session) {
            Ok(()) => {}
            Err(Stop::Revoked) => return Ok(130),
            Err(Stop::Failed) => return Err("Session restoration failed".into()),
        }
        foreign::reply(child.raw(), &linux_syscalls::linux_reply(&request, reply))
            .map_err(description)?;
    }
}

fn outcome(result: Result<Outcome, Error>) -> Result<u8, String> {
    match result.map_err(description)? {
        Outcome::Exited(code) => Ok(code as u8),
        other => Err(format!("Linux child terminated with {other:?}")),
    }
}

fn description(error: Error) -> String {
    format!("{error:?} ({})", error.code())
}

fn run() -> Result<u8, String> {
    let mut args = std::env::args();
    args.next();
    let mut path = args
        .next()
        .ok_or("usage linux-personality [--read FILE|--census|--revoke] IMAGE [ARG ...]")?;
    let granted = if path == "--read" {
        let granted = service::Granted::open(args.next().ok_or("missing read grant")?)?;
        path = args.next().ok_or("missing executable")?;
        Some(granted)
    } else {
        None
    };
    let (mode, path) = match path.as_str() {
        "--census" => (Mode::Census, args.next().ok_or("missing census fixture")?),
        "--revoke" => (Mode::Revoke, args.next().ok_or("missing revoke fixture")?),
        _ => (Mode::Run, path),
    };
    let args: Vec<_> = args.collect();
    let mut session = Session::connect().map_err(|_| "graphical Session required")?;
    launch(&mut session, mode, &path, &args, granted)
}

fn main() -> ExitCode {
    absd_runtime::link_anchor();
    match run() {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            eprintln!("LINUX ACCOUNTED FAILED {error}");
            ExitCode::FAILURE
        }
    }
}
