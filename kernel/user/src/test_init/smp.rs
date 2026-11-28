//! Userspace SMP lifecycle scenarios; uses the real shared syscall wrappers.
use absd_user::{Console, Outcome, kill, program, spawn, spawn_with, wait};

pub(super) fn run_smp_lifecycle(console: Console) -> Result<(), &'static str> {
    // Each published child is claimed exclusively by the kernel-only AP
    // before this spawn returns. The real kill/wait syscalls then exercise
    // StopFence, post-departure reclaim and one terminal outcome.
    for phase in 0..4 {
        let child =
            spawn_with(program::SLEEPER, 0, 1000).map_err(|_| "SMP lifecycle child spawn")?;
        let _ = console.line(format_args!("SMP LIFECYCLE PHASE {phase}\n"));
        kill(child).map_err(|_| "SMP lifecycle stop")?;
        match wait(Some(child)).map_err(|_| "SMP lifecycle wait")? {
            Outcome::Killed => {}
            _ => return Err("SMP lifecycle outcome"),
        }
    }
    Ok(())
}

pub(super) fn run_smp_created_stop() -> Result<(), &'static str> {
    let _ = spawn(program::SLEEPER);
    Err("Created stop returned to spawner")
}
