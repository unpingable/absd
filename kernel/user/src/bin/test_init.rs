//! Explicit FPU/MXCSR, RT and resource/lifecycle, SMP and machine-recovery and fuzz qualification init; no production supervisor.
#![no_std]
#![no_main]
use absd_user::child_guard::wait_probe;
use core::fmt::Write;
#[path = "../test_init/console_retry.rs"]
mod console_retry;
#[path = "../test_init/hostile.rs"]
mod hostile;
#[path = "../init_assertions.rs"]
mod init_assertions;
#[path = "../init_bootstrap.rs"]
mod init_bootstrap;
#[path = "../init_failure.rs"]
mod init_failure;
#[path = "../init_profile.rs"]
mod init_profile;
// #185: the mode-0 qualification suite, moved unchanged from production init.
#[path = "../init_suite.rs"]
mod init_suite;
#[path = "../init_topology.rs"]
#[allow(dead_code)] // reserve_multicore_service is production-only
mod init_topology;
#[path = "../test_init/machine.rs"]
mod machine;
#[path = "../test_init/rt.rs"]
mod rt;
#[path = "../test_init/smp.rs"]
mod smp;
use absd_abi::layout::{USER_ADDRESS_LIMIT, USER_HEAP_BASE, USER_STACK_BASE, USER_STACK_TOP};
use absd_abi::syscall::{
    VECTOR_GENERAL_PROTECTION, VECTOR_INVALID_OPCODE, VECTOR_PAGE_FAULT, VECTOR_SIMD_ERROR,
};
use absd_user::{Child, Console, Outcome, Start, close, kill, program, sleep, spawn_with, wait};
// Parent bindings the moved suite and topology modules import (`use super::`).
use absd_user::{
    Cell, Error, INFO_STATE_LIVE, INFO_STATE_TERMINAL, INFO_STATE_WAITING, LineBuffer,
    MACHINE_RIGHT_RECOVER, MACHINE_RIGHT_RESTART, MACHINE_RIGHT_STOP, MAX_SPAWN_HANDLES, Pipe,
    RIGHT_KILL, RIGHT_READ, RIGHT_WAIT, RIGHT_WRITE, STOP_CODE_MAX, STOP_CODE_MIN, SpawnHandleCopy,
    abi_version, duplicate, frame_stats, frame_stats_raw, getpid, info, machine_recover,
    machine_restart, machine_stop, map, pipe_info, pipe_info_raw, resource_census, spawn,
    spawn_captured, spawn_many_copy, spawn_many_copy_raw, syscall3, time, unmap, wait_any,
    wait_any_timeout, wait_timeout, wall_clock, yield_now,
};
use init_assertions::{SUPERVISOR_WAIT_TICKS, expect_waiting};
#[used]
#[unsafe(link_section = ".absd_init_profile")]
static INIT_PROFILE: [u8; 27] = *b"ABSD_INIT_SCENARIO_TEST_V7\0";
const ENROLL_STREAM: bool = !env!("ABSD_ENROLL_STREAM").is_empty();
// The suite's machine handle, as production init held it for mode 0: the
// suite narrows and refuses with it, then closes it (`verify_machine_right`).
static mut MACHINE: u64 = 0;
absd_user::entry!(main);
fn main(start: Start) -> i32 {
    let console = start.console;
    let _ = console.write_str("USER INIT STARTED\n");
    // Only the extracted recovery scenario uses its original startup handle.
    // Every other extracted mode still closes machine authority immediately.
    let machine_recovery = start.arg == program::INIT_MODE_MACHINE_RECOVER_TEST;
    let suite = start.arg == program::INIT_MODE_SUITE;
    if suite {
        unsafe { MACHINE = start.machine };
    }
    let mut phase = "startup";
    let mut client_progress = init_suite::ClientServiceProgress::default();
    let result =
        if !machine_recovery && !suite && start.machine != 0 && close(start.machine).is_err() {
            Err("machine handle close")
        } else if !init_profile::accepts(start.arg, true) {
            Err("test-init requires extracted scenario startup mode")
        } else if (machine_recovery || suite || start.arg == program::INIT_MODE_FUZZ)
            && ENROLL_STREAM
            && !init_profile::enrollment_mode_accepts(start.arg)
        {
            // Keep the predecessor's enrollment refusal before any duplicate/spawn.
            Err("enroll build: only a durable boot")
        } else {
            phase = match start.arg {
                program::INIT_MODE_SUITE => "suite-topology",
                program::INIT_MODE_FUZZ => "fuzz",
                program::INIT_MODE_MACHINE_RECOVER_TEST => "machine-recovery",
                program::INIT_MODE_SMP_LIFECYCLE => "smp-lifecycle",
                program::INIT_MODE_SMP_CREATED_STOP => "smp-created-stop",
                program::INIT_MODE_HOSTILE => "hostile",
                program::INIT_MODE_RT_TEST => "rt-test",
                program::INIT_MODE_RT_CLASS => "rt-class",
                _ => "fpu",
            };
            match start.arg {
                program::INIT_MODE_SUITE => {
                    init_topology::topology_reservation().and_then(|reserve| {
                        let _ = console.write_str("init: spawning demonstration programs\n");
                        phase = "suite";
                        init_suite::run(console, reserve, &mut client_progress)?;
                        phase = "machine-rights";
                        init_suite::verify_machine_right(console)?;
                        phase = "console-retry";
                        console_retry::run(console)
                    })
                }
                program::INIT_MODE_FUZZ => init_bootstrap::bootstrap_child(console, program::FUZZ),
                program::INIT_MODE_MACHINE_RECOVER_TEST => {
                    machine::run_machine_recover_test(console, start.machine)
                }
                program::INIT_MODE_SMP_LIFECYCLE => smp::run_smp_lifecycle(console),
                program::INIT_MODE_SMP_CREATED_STOP => smp::run_smp_created_stop(),
                program::INIT_MODE_HOSTILE => hostile::run_hostile(console),
                program::INIT_MODE_RT_TEST => rt::run_rt_test(console),
                program::INIT_MODE_RT_CLASS => rt::run_rt_class(console),
                _ => run_fpu_test(console),
            }
        };
    match result {
        Ok(()) => {
            let _ = console.write_str("USERSPACE BOOTSTRAP OK\n");
            0
        }
        Err(step) => {
            if let Some((generation, phase)) = client_progress.location {
                init_failure::report(
                    console,
                    step,
                    Some(generation),
                    format_args!("client-service-{phase}"),
                );
            } else {
                init_failure::report(console, step, None, phase);
            }
            99
        }
    }
}

/// The `fpu-test` boot (docs/HOSTILE-USERSPACE.md): two tasks holding
/// distinct MXCSR configurations and XMM sentinels across yields and timer
/// preemptions; one task faulting on a deliberately unmasked SIMD exception;
/// and witness tasks proving a fresh process sees the kernel's default
/// control state after a predecessor's fault, ordinary exit, and kill.
fn run_fpu_test(console: Console) -> Result<(), &'static str> {
    // 1. MXCSR isolation across context switches: two concurrent tasks with
    // deliberately distinct rounding control and FTZ/DAZ configuration, each
    // verifying its own state (and rounding-sensitive arithmetic) after every
    // switch.
    let task_a = spawn_with(program::FPU_MXCSR, 0, 0).map_err(|_| "fpu task A spawn")?;
    let task_b = spawn_with(program::FPU_MXCSR, 0, 1).map_err(|_| "fpu task B spawn")?;
    expect_exit(task_a, 0, "fpu task A outcome")?;
    expect_exit(task_b, 0, "fpu task B outcome")?;
    let _ = console.write_str("FPU MXCSR ISOLATION OK\n");

    // 2. An unmasked SSE divide-by-zero must end exactly this task with #XM
    // (vector 19), and the next task must not inherit its control state.
    let faulted = spawn_with(program::FPU_MXCSR, 0, 2).map_err(|_| "fpu xm spawn")?;
    match wait(Some(faulted)) {
        Ok(Outcome::Faulted {
            vector: VECTOR_SIMD_ERROR,
            error: 0,
            ..
        }) => {}
        _ => return Err("fpu xm outcome"),
    }
    let _ = console.write_str("FPU XM FAULT OK\n");
    let witness = spawn_with(program::FPU_MXCSR, 0, 3).map_err(|_| "fpu post-fault spawn")?;
    expect_exit(witness, 0, "fpu post-fault witness outcome")?;
    let _ = console.write_str("FPU POST-FAULT WITNESS OK\n");

    // 3a. Ordinary exit while holding distinctive FPU state, then a witness.
    let exited = spawn_with(program::FPU_MXCSR, 0, 4).map_err(|_| "fpu dirty exit spawn")?;
    expect_exit(exited, 0, "fpu dirty exit outcome")?;
    let witness = spawn_with(program::FPU_MXCSR, 0, 3).map_err(|_| "fpu post-exit spawn")?;
    expect_exit(witness, 0, "fpu post-exit witness outcome")?;
    let _ = console.write_str("FPU EXIT WITNESS OK\n");

    // 3b. Kill while the task holds distinctive FPU state, then a witness.
    // The sleep window lets the looping task run and install its state
    // before the kill lands; it can never exit on its own.
    let looper = spawn_with(program::FPU_MXCSR, 0, 5).map_err(|_| "fpu dirty loop spawn")?;
    sleep(10);
    kill(looper).map_err(|_| "fpu dirty loop kill")?;
    match wait_probe(looper, 5_000) {
        Ok(Outcome::Killed) => {}
        _ => return Err("fpu dirty loop outcome"),
    }
    let witness = spawn_with(program::FPU_MXCSR, 0, 3).map_err(|_| "fpu post-kill spawn")?;
    expect_exit(witness, 0, "fpu post-kill witness outcome")?;
    let _ = console.write_str("FPU KILL WITNESS OK\n");
    Ok(())
}

fn expect_exit(child: Child, status: i32, step: &'static str) -> Result<(), &'static str> {
    match wait(Some(child)) {
        Ok(Outcome::Exited(actual)) if actual == status => Ok(()),
        _ => Err(step),
    }
}
