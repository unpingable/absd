#![cfg_attr(target_os = "absd", feature(restricted_std))]
#![allow(unexpected_cfgs)]

#[cfg(target_os = "absd")]
fn main() -> std::io::Result<std::process::ExitCode> {
    use absd_runtime::fsd::{self, ChildFs};
    use std::io;
    use std::process::{Command, ExitCode};

    absd_runtime::link_anchor();
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [mode, command, rest @ ..] = args.as_slice() else {
        return Err(io::Error::other("expected spawn-pkg-ro PROGRAM [ARGS...]"));
    };
    if mode != "spawn-pkg-ro" {
        return Err(io::Error::other("expected spawn-pkg-ro"));
    }
    if absd_runtime::process::lacks_spawn_right() {
        eprintln!("pkg fixture: kernel refused spawn");
        return Ok(ExitCode::from(1));
    }
    fsd::set_next_child(ChildFs::Slot {
        own: 1,
        spares: Vec::new(),
    });
    let status = Command::new(command).args(rest).status()?;
    Ok(ExitCode::from(
        status
            .code()
            .and_then(|code| code.try_into().ok())
            .unwrap_or(1),
    ))
}

#[cfg(not(target_os = "absd"))]
fn main() {
    std::process::exit(2);
}
