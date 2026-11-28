//! Dedicated machine-recovery scenario; uses existing handle/syscall mechanisms.
use absd_user::{Console, MACHINE_RIGHT_RECOVER, close, duplicate, program, spawn_with, wait};

/// The `machine-recover-test` boot: neither PID 1 nor the boot mode
/// authorizes `machine_recover`, the handle does. Init hands a recover-only
/// duplicate to a child and keeps nothing else; the child's request resets
/// the machine, so returning here at all is the failure.
pub(super) fn run_machine_recover_test(console: Console, machine: u64) -> Result<(), &'static str> {
    if machine == 0 {
        return Err("no machine handle");
    }
    let recover_only =
        duplicate(machine, MACHINE_RIGHT_RECOVER).map_err(|_| "machine recover-only")?;
    close(machine).map_err(|_| "machine handle close")?;
    let _ = console.write_str("MACHINE RECOVER TEST handing recover-only handle\n");
    let child = spawn_with(program::MACHINE_PROBE, recover_only, machine)
        .map_err(|_| "machine probe spawn")?;
    let _ = wait(Some(child));
    Err("machine recover through a recover-only handle returned")
}
