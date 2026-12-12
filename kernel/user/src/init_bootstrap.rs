//! Shared selected-child bootstrap and orphan drain used by both init profiles.
use crate::init_assertions::SUPERVISOR_WAIT_TICKS;
use absd_user::{Console, Error, Outcome, info, spawn_with, wait_any_timeout};

pub(super) fn bootstrap_child(console: Console, selected: u64) -> Result<(), &'static str> {
    bootstrap_child_arg(console, selected, 0)
}

pub(super) fn bootstrap_child_arg(
    console: Console,
    selected: u64,
    argument: u64,
) -> Result<(), &'static str> {
    let child = spawn_with(selected, 0, argument).map_err(|_| "bootstrap spawn")?;
    let selected_pid = info(Some(child))
        .map_err(|_| "bootstrap child identity")?
        .pid;
    // The child may print a non-newline prompt before init resumes after
    // spawn. Start a fresh line so this acceptance record stays unambiguous.
    // The interactive ARM console echoes keystrokes as they arrive. A late
    // parent message would split the first command or hide the prompt.
    if !cfg!(target_arch = "aarch64") || selected != absd_user::program::SHELL {
        let _ = console.write_str("\nINIT SPAWN OK\n");
    }
    // Wait-any lets PID 1 drain adopted terminal descendants even while the
    // selected program remains live. The returned PID identifies what was
    // reaped; it is not a process handle and therefore not info/kill authority.
    let mut selected_done = false;
    loop {
        match wait_any_timeout(SUPERVISOR_WAIT_TICKS) {
            Ok(result) if result.pid == selected_pid => {
                if result.outcome != Outcome::Exited(0) {
                    return Err("bootstrap child outcome");
                }
                selected_done = true;
            }
            Ok(_) => {}
            Err(Error::Timeout) => {}
            Err(Error::NoChild) if selected_done => break,
            Err(Error::NoChild) => return Err("bootstrap child disappeared"),
            Err(_) => return Err("bootstrap orphan drain"),
        }
    }
    let _ = console.write_str("INIT REAP OK\n");
    Ok(())
}
