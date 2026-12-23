#![feature(restricted_std)]
#![feature(absd_fs_ext)]
//! absd-sh: the native script and interactive shell (logic in `sh/src/lib.rs`, host-tested;
//! the platform, pipelines and redirections, in `src/sh_host.rs`).
//! `sh FILE [ARG...]`, `sh -s` and `sh -c COMMAND` execute script input.
//! Without arguments it reads interactive commands with continuation prompts.
//! Children are filesystem executables started by `std::process::Command`
//! with the shell's working directory; a stream that is not piped or
//! redirected is the shell's own. Accounted children retain the existing
//! spawn ceiling for nested make/compiler commands. Legacy commands start
//! with the spawn right removed, with a one-shot delegation for the
//! `pkg run` intermediary.

#[path = "../../sh/src/lib.rs"]
mod shell;
#[path = "../sh_host.rs"]
mod sh_host;
// The session control protocol (sshd's side is ssh/src/absd.rs).
#[path = "../../served-core/src/control.rs"]
#[allow(dead_code)]
mod session_control;

#[path = "../sh_input.rs"]
mod sh_input;

use shell::Shell;
use std::io;

/// A qualification-only build (scripts/run-contain-matrix.sh, its negative
/// control) sets this at compile time to leave the spawn right with the
/// commands it starts in the legacy path. Accounted shells retain their
/// inherited ceiling independently of this qualification control.
const KEEP_SPAWN_RIGHT: bool = option_env!("ABSD_SH_QUALIFICATION_KEEP_SPAWN_RIGHT").is_some();

fn main() {
    absd_runtime::link_anchor();
    if let Err(code)=absd_runtime::process::select_descendant_spawn_policy(KEEP_SPAWN_RIGHT){
        eprintln!("absd-sh: descendant spawn policy refused code={code}");std::process::exit(125);
    }
    // A developer shell (#231): commands it starts keep their registers if
    // they fault, for `lastcrash` to show on request. Nothing prints them
    // otherwise, and a kernel without crash records is never sent the flag.
    absd_runtime::process::crash_record_children(true);
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let cwd = std::env::current_dir()
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
        .filter(|p| p.starts_with('/'))
        .unwrap_or_else(|| "/".to_string());
    let mut host = sh_host::Absd::new();
    if args.as_slice() == ["--edit-prompt"] {
        host.edit_prompt = true;
        args.clear();
    }
    let mut shell = Shell::new(host, cwd);
    shell.set_environment(std::env::vars());
    if args.first().is_some_and(|arg| arg == shell::STAGE_OPTION) {
        let status =
            shell::stage_session(&mut shell, &args[1..], &mut io::stdout(), &mut io::stderr());
        std::process::exit(status);
    }
    let mode = match shell::parse_args(&args) {
        Ok(mode) => mode,
        Err(usage) => {
            eprintln!("absd-sh: {usage}");
            std::process::exit(shell::STATUS_USAGE);
        }
    };
    let status = if mode.is_interactive() {
        shell::session(
            &mut shell,
            mode,
            &mut sh_input::interactive(),
            &mut io::stdout(),
            &mut io::stderr(),
        )
    } else {
        shell::session(
            &mut shell,
            mode,
            &mut io::stdin().lock(),
            &mut io::stdout(),
            &mut io::stderr(),
        )
    };
    std::process::exit(status);
}
