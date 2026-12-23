//! The kernel-started process. It drives the spawn/wait lifecycle:
//! 1. run the demonstration programs and check each outcome;
//! 2. fill the process table, prove spawn fails closed, then reap everything;
//! 3. cycle hundreds of short-lived children so the kernel can prove that
//!    frame usage returns to baseline.
#![no_std]
#![no_main]

// Private #96 producers: only an opt-in build (scripts/build-user.sh,
// ABSD_USER_NATIVE_PCM=1) has these startup modes; default init refuses them
// as unknown.
#[cfg(feature = "mwm-experiment")]
#[path = "../mwm_coordinator.rs"]
mod mwm_coordinator;
#[cfg(feature = "native-pcm-experiment")]
#[path = "../pcm_tone.rs"]
mod pcm_tone;
use core::fmt::Write;
#[path = "../console_lines.rs"]
mod console_lines;
const _: () = assert!(console_lines::WRITE_BYTES == absd_user::MAX_WRITE);
#[path = "../format_deadline.rs"]
mod format_deadline;
#[path = "../init_bootstrap.rs"]
mod init_bootstrap;
use init_bootstrap::{bootstrap_child, bootstrap_child_arg};
#[path = "../init_assertions.rs"]
mod init_assertions;
#[path = "../init_failure.rs"]
mod init_failure;
#[path = "../init_topology.rs"]
mod init_topology;
use init_topology::{reserve_multicore_service, topology_reservation};
#[path = "../init_profile.rs"]
mod init_profile;
#[path = "../logd_policy.rs"]
mod logd_policy;
#[cfg(feature = "runtime-memory-smp")]
#[allow(dead_code)]
#[path = "../runtime_memory_protocol.rs"]
mod runtime_memory_protocol;
#[path = "../service_append.rs"]
mod service_append;
#[path = "../service_control.rs"]
mod service_control;
#[path = "../worker_console.rs"]
mod worker_console;

use absd_abi::layout::{BUILDER_LARGE_ENVELOPE, BUILDER_PROFILE};
use absd_user::program::{ServedEndFailure, ServedEscalation};
use absd_user::{
    Cell, Child, Console, Error, INFO_STATE_TERMINAL, LineBuffer, MAX_SPAWN_HANDLES, MAX_WRITE,
    Outcome, Pipe, RIGHT_READ, RIGHT_WRITE, SpawnHandleCopy, Start, close, duplicate, getpid, info,
    kill, program, resource_census, spawn_many_copy, spawn_with, syscall3, time, wait,
    wait_any_timeout, wait_timeout,
};
use absd_user::{MACHINE_RIGHT_STOP, machine_recover, machine_restart, machine_stop};
use program::restart_budget::{self, ServedAge};

// Supervision must retain a live deadline so a stuck worker cannot leave the
// machine parked forever in the kernel idle loop.
// The accepted workload limit is 120,000 ticks. Only the #115 builder profile
// raises it: its fixed recipe runs 56 sequential compiler invocations inside a
// finite two-hour deadline, and the builder envelope, whose single compiles of
// `core` outlast two hours on the native allocator, gets eight.
const FORMAT_IMPORT: bool = !env!("ABSD_FORMAT_IMPORT").is_empty();
const EXTERNAL_WAIT_TICKS: u64 = if BUILDER_LARGE_ENVELOPE {
    28_800_000
} else if BUILDER_PROFILE {
    7_200_000
} else {
    120_000
};
/// A worker holding the NIC in a qualification boot is a server whose run
/// is paced by its network peers, not by its input: it gets an hour, or
/// what the build's `ABSD_NET_WAIT_TICKS` says (a harness shortens it to
/// watch the deadline act). A served boot's worker has no deadline.
const NET_WAIT_TICKS_DEFAULT: u64 = 3_600_000;
const NET_WAIT_TICKS_BUILD: &str = env!("ABSD_NET_WAIT_TICKS");
/// How often init reaps ended orphans a server worker's descendants left
/// while the worker runs (see `reap_adopted_orphans`).
const ORPHAN_REAP_TICKS: u64 = 100;
const BATCH_INPUT_SELECTOR: &[u8] = b"absd-batch-module-v1";
// First-stage development allowance for the dedicated stage importer only.
const BATCH_WAIT_TICKS: u64 = 1_800_000;
const EXTERNAL_LIVE_IO_TICKS: u64 = 5_000;
const EXTERNAL_LIVE_MAX_BYTES: usize = 128 * 1024;
const EXTERNAL_LIVE_CREDIT: usize = 64;
const EXTERNAL_LIVE_MAGIC: &[u8; 8] = b"ABSDST01";
const EXTERNAL_INPUT: &[u8] = include_bytes!(env!("ABSD_EXTERNAL_INPUT_EMBED"));
const EXTERNAL_READER_INPUT: &[u8] = include_bytes!(env!("ABSD_EXTERNAL_READER_INPUT_EMBED"));
/// Whether this image carries an external reader for durable boots.
const EXTERNAL_READER_PRESENT: bool = !env!("ABSD_EXTERNAL_READER_PRESENT").is_empty();
/// Whether this image carries a file server for `fsd` durable boots.
const FILE_SERVER_PRESENT: bool = !env!("ABSD_FILE_SERVER_PRESENT").is_empty();
/// A dedicated enrollment build (`make ENROLL_STREAM=1`, docs/USERSPACE.md):
/// its one durable worker generation reads its input over absd-stream-v1
/// instead of the embedded bytes. Chosen when the image is built; no boot
/// option selects it. Such an image boots nothing else.
const ENROLL_STREAM: bool = !env!("ABSD_ENROLL_STREAM").is_empty();
/// The control channel and the client slots of an `fsd` boot.
const LOGD_FAULT: bool = matches!(env!("ABSD_LOGD_FAULT").as_bytes(), b"1");
const LOGD_PRESENT: bool = !env!("ABSD_LOGD_PRESENT").is_empty();
/// The platform's private inspector of the one read-only maintenance
/// target (docs/hardware/IGNER-CONTAINMENT.md): started once, in an `fsd`
/// boot that was granted a target, before the worker.
const MAINTENANCE_INSPECTOR_PRESENT: bool = !env!("ABSD_MAINTENANCE_INSPECTOR_PRESENT").is_empty();
const FSD_ACCOUNTED: bool = matches!(env!("ABSD_FSD_ACCOUNTED").as_bytes(), b"1");
const ACCOUNTED_CLIENT_ARGS: &[u8] = b"\x01\x00\x0f\x00--fsd-client=v1";
const FSD_CHANNELS: usize = if FSD_ACCOUNTED {
    1
} else {
    1 + program::FILE_SERVER_SLOTS
};
/// The standby control pair (platform lane fsd-release-20261120,
/// `absd_fsd::control`): accounted profile only, right after CONTROL. sshd
/// holds its client ends as its own (roles 30 and 31, never a spare); a
/// `REBIND` on it replaces CONTROL's transport in place, so a fenced or
/// stuck control conversation no longer needs a served-boot restart.
const STANDBY_CHANNELS: usize = if FSD_ACCOUNTED { 1 } else { 0 };
const STANDBY_CHANNEL: usize = FSD_CHANNELS;
/// The inspector's private channel follows the client slots; the logger's
/// is last, as the file server requires.
const MAINTENANCE_CHANNELS: usize = if MAINTENANCE_INSPECTOR_PRESENT { 1 } else { 0 };
const MAINTENANCE_CHANNEL: usize = FSD_CHANNELS + STANDBY_CHANNELS;
const LOGD_CHANNEL_INDEX: usize = FSD_CHANNELS + STANDBY_CHANNELS + MAINTENANCE_CHANNELS;
const FSD_TOTAL_CHANNELS: usize =
    FSD_CHANNELS + STANDBY_CHANNELS + MAINTENANCE_CHANNELS + if LOGD_PRESENT { 1 } else { 0 };
// Startup vectors retain their 64-entry wire contract.
const _: () = assert!(7 + 2 * FSD_TOTAL_CHANNELS <= MAX_SPAWN_HANDLES);
const _: () = assert!(20 + 2 * (FSD_CHANNELS + STANDBY_CHANNELS) <= MAX_SPAWN_HANDLES);
// Four channel endpoints, seven inherited/liveness/diagnostic handles, six
// temporary capture/startup ends and one child at the FSD construction peak,
// plus the four ends of sshd's service-control channel at its spawn.
const _: () = assert!(4 * FSD_TOTAL_CHANNELS + 18 + 10 <= absd_abi::syscall::MAX_PROCESS_HANDLES);
/// How long init waits for the file server to finish after the worker
/// ended (it sees end of file on its control channel, commits, and exits).
const FSD_STOP_TICKS: u64 = 30_000;
/// After a served boot's worker and file server have ended: how long init
/// waits for the orphans the sessions left to end. Init cannot end them
/// (it holds no handle to an adopted process); if any is still alive then,
/// the orderly end escalates (`end_served`): a requested halt stops the
/// machine with `program::SERVED_UNREAPED_STOP_CODE`, a requested restart
/// takes the recovery reset. Storage is committed by then: the file server
/// has already stopped.
const SERVED_DRAIN_TICKS: u64 = 20_000;
/// A dead served worker may have left a descendant holding its captured
/// output pipe. Do not wait forever for that process to close the stream.
const SERVED_POST_WORKER_OUTPUT_TICKS: u64 = 10_000;
const SERVED_RECOVERY_STOP_TICKS: u64 = 1_000;
const SERVED_RECOVERY_DRAIN_TICKS: u64 = 2_000;
/// How long init waits for the file server's finalize run, which leaves
/// init's verdict for the next generation's recovery ledger after an
/// orderly end completed (one mount, one fact, one commit).
const SERVED_FINALIZE_TICKS: u64 = 5_000;

#[path = "../local_console.rs"]
mod local_console;
#[cfg(absd_transport)]
#[path = "../transport.rs"]
mod transport;
#[cfg(absd_transport)]
#[used]
#[unsafe(link_section = ".absd_ssh_profile")]
static SSH_TRANSPORT_PROFILE: [u8; 22] = *b"ABSD_SSH_TRANSPORT_V1\0";

#[path = "../init_broker.rs"]
mod broker;

#[used]
#[unsafe(link_section = ".absd_init_profile")]
static INIT_PROFILE: [u8; 24] = *b"ABSD_INIT_PRODUCTION_V1\0";

absd_user::entry!(main);

// Set once before workers are spawned. Never persisted in the installation.
static RESCUE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static SAFE_MODE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
fn safe_mode() -> bool {
    SAFE_MODE.load(core::sync::atomic::Ordering::Relaxed)
}

fn main(mut start: Start) -> i32 {
    let rescue = program::init_mode(start.arg) == program::INIT_MODE_SERVED_RESCUE;
    RESCUE.store(rescue, core::sync::atomic::Ordering::Relaxed);
    if rescue || program::init_mode(start.arg) == program::INIT_MODE_SERVED_SAFE {
        if start.nic != 0 || program::init_step(start.arg) != 0 {
            return 99;
        }
        SAFE_MODE.store(true, core::sync::atomic::Ordering::Relaxed);
        // Keep the complete existing writable-entry fence and recovery path.
        start.arg = (start.arg & !program::INIT_MODE_MASK) | program::INIT_MODE_SERVED_FSD;
    }
    let console = start.console;
    let _ = console_lines::frame(console, b"USER INIT STARTED\n");
    // The kernel's machine handle: init keeps it only in the modes whose
    // policy uses it (a durable boot grants the worker a stop-only copy; a
    // served boot restarts the machine on request). Elsewhere it is closed
    // at once: ending init ends those boots.
    if !init_profile::accepts(start.arg, false) {
        init_failure::report(console, "production profile startup mode", None, "startup");
        return 99;
    }
    let mode = program::init_mode(start.arg);
    if let Err(step) = accounted_bootstrap(mode) {
        init_failure::report(console, step, None, "accounted-bootstrap");
        return 99;
    }
    let keeps_machine = matches!(
        mode,
        program::INIT_MODE_EXTERNAL
            | program::INIT_MODE_EXTERNAL_LIVE
            | program::INIT_MODE_BLOCK_PROBE
            | program::INIT_MODE_DURABLE
            | program::INIT_MODE_DURABLE_FSD
            | program::INIT_MODE_SERVED_FSD
            | program::INIT_MODE_SERVED_FSD_EXIT_TEST
            | program::INIT_MODE_SERVED_FSD_HANG_TEST
    );
    if keeps_machine || (cfg!(feature = "mwm-experiment") && mode == 0x4d57) {
        if start.machine == 0 {
            init_failure::report(console, "missing machine stop handle", None, "startup");
            return 99;
        }
        unsafe { MACHINE = start.machine };
    } else if start.machine != 0 && close(start.machine).is_err() {
        init_failure::report(console, "machine handle close", None, "startup");
        return 99;
    }
    if ENROLL_STREAM && let Err(step) = enroll_admitted(mode, start.nic) {
        init_failure::report(console, step, None, "enrollment");
        return 99;
    }
    // The read-only maintenance target rides to the `fsd` flow, which
    // inspects it once the file server serves (the report is exported
    // through it). Every other mode has nowhere to put a report.
    if start.maintenance != 0 {
        if matches!(
            mode,
            program::INIT_MODE_DURABLE_FSD
                | program::INIT_MODE_SERVED_FSD
                | program::INIT_MODE_SERVED_FSD_EXIT_TEST
                | program::INIT_MODE_SERVED_FSD_HANG_TEST
        ) {
            unsafe { MAINTENANCE_TARGET = start.maintenance };
        } else {
            let _ = console_lines::frame(
                console,
                b"MAINTENANCE INSPECTOR REFUSED reason=fsd boot required\n",
            );
            let _ = close(start.maintenance);
        }
    }
    let result = match start.arg {
        #[cfg(feature = "native-pcm-experiment")]
        0x50434d => pcm_tone::run(console).map_err(InitFailure::from),
        #[cfg(feature = "native-pcm-experiment")]
        0x50434e => pcm_tone::underrun(console).map_err(InitFailure::from),
        #[cfg(feature = "native-pcm-experiment")]
        0x50434f => pcm_tone::stop_pending(console).map_err(InitFailure::from),
        #[cfg(feature = "native-pcm-experiment")]
        0x504350 => pcm_tone::producer_death(console).map_err(InitFailure::from),
        #[cfg(feature = "native-pcm-experiment")]
        0x504351 => pcm_tone::death_child(console, start.handle).map_err(InitFailure::from),
        #[cfg(feature = "mwm-experiment")]
        0x4d57 => match mwm_coordinator::run(console) {
            Err(mwm_coordinator::UNREAPED) => {
                const MWM_UNREAPED_STOP_CODE: u64 = 23;
                stop_with_retained_handles(console, MWM_UNREAPED_STOP_CODE)
            }
            result => result.map_err(InitFailure::from),
        },
        program::INIT_MODE_SHELL => {
            bootstrap_child(console, program::SHELL).map_err(InitFailure::from)
        }
        _ if mode == program::INIT_MODE_SHELL && program::init_step(start.arg) == 1 => {
            bootstrap_child_arg(console, program::SHELL, 1).map_err(InitFailure::from)
        }
        program::INIT_MODE_EXTERNAL => topology_reservation()
            .and_then(|_| run_external(console, false))
            .map_err(InitFailure::from),
        program::INIT_MODE_EXTERNAL_LIVE => run_external(console, true).map_err(InitFailure::from),
        arg if program::init_mode(arg) == program::INIT_MODE_BLOCK_PROBE => run_durable(
            console,
            start.handle,
            program::BLOCK_PROBE,
            program::init_step(arg),
        ),
        arg if program::init_mode(arg) == program::INIT_MODE_DURABLE => {
            // A `net` durable boot: the worker, and only the worker, also
            // gets the NIC (docs/NETWORK.md).
            unsafe { WORKER_NIC = start.nic };
            run_durable(
                console,
                start.handle,
                program::EXTERNAL_WORKLOAD,
                program::init_step(arg),
            )
        }
        arg if program::init_mode(arg) == program::INIT_MODE_DURABLE_FSD => {
            unsafe { WORKER_NIC = start.nic };
            run_durable_fsd(
                console,
                start.handle,
                program::init_step(arg),
                FsdFixture::None,
            )
        }
        arg if matches!(
            program::init_mode(arg),
            program::INIT_MODE_SERVED_FSD
                | program::INIT_MODE_SERVED_FSD_EXIT_TEST
                | program::INIT_MODE_SERVED_FSD_HANG_TEST
        ) =>
        {
            unsafe {
                WORKER_NIC = start.nic;
                SERVED = true;
                LOCAL_FENCE = mode == program::INIT_MODE_SERVED_FSD
                    && program::init_fence(arg) == program::INIT_FENCE_LOCAL;
            }
            let fixture = match program::init_mode(arg) {
                program::INIT_MODE_SERVED_FSD_EXIT_TEST => FsdFixture::ExitOnNotice,
                program::INIT_MODE_SERVED_FSD_HANG_TEST => FsdFixture::HangOnNotice,
                _ => FsdFixture::None,
            };
            run_durable_fsd(console, start.handle, program::init_step(arg), fixture)
        }
        arg if program::init_mode(arg) == program::INIT_MODE_NET_PROBE => {
            run_net_probe(console, start.nic, program::init_step(arg)).map_err(InitFailure::from)
        }
        _ => Err("unknown startup mode".into()),
    };
    match result {
        Ok(()) => {
            if served() {
                local_console::release(console);
            }
            let _ = console_lines::frame(console, b"USERSPACE BOOTSTRAP OK\n");
            0
        }
        Err(InitFailure { step, generation }) => {
            // Only a fault during service is recovered here. Once the
            // worker's request was reaped, a failure finishes the orderly
            // end (`end_served` escalates it); once `end_served` ran, it
            // has decided.
            if served() {
                let request = unsafe { SERVED_REQUEST };
                match program::served_failure_route(
                    unsafe { SERVED_END_DECIDED },
                    request.is_some(),
                ) {
                    program::ServedFailureRoute::FaultRecovery => {
                        return recover_served(console, step, generation, true);
                    }
                    program::ServedFailureRoute::OrderlyEnd => {
                        let mut line = LineBuffer::new();
                        let _ = writeln!(line, "SERVED SHUTDOWN STREAM FAILED step={step}");
                        let _ = external_line(console, &line);
                        if let Some(worker) = request {
                            let server_pid = unsafe { FSD_SERVER_PID };
                            let _ = end_served(console, worker, server_pid, true);
                        }
                    }
                    program::ServedFailureRoute::Decided => {}
                }
            }
            // Best effort: failure diagnostics and status still proceed if
            // captured publication is already retired or this flush fails.
            let _ = console_lines::boundary(console);
            init_failure::report(console, step, generation, format_args!("mode-{mode}"));
            99
        }
    }
}

struct InitFailure {
    step: &'static str,
    generation: Option<u64>,
}

impl InitFailure {
    fn during_generation(step: &'static str, generation: u64) -> Self {
        Self {
            step,
            generation: Some(generation),
        }
    }
}

impl From<&'static str> for InitFailure {
    fn from(step: &'static str) -> Self {
        Self {
            step,
            generation: None,
        }
    }
}

fn external_line(console: Console, line: &LineBuffer) -> Result<(), &'static str> {
    console_lines::frame(console, line.as_bytes())
}

fn external_chunk(console: Console, offset: usize, bytes: &[u8]) -> Result<(), &'static str> {
    // Both stdout and stderr use this formatter. A stderr read can exceed
    // the stdout caller's 96-byte batch; bound the encoded frame here.
    for (index, chunk) in bytes.chunks(96).enumerate() {
        let offset = offset + index * 96;
        let mut line = LineBuffer::new();
        let _ = write!(line, "EXTERNAL OUTPUT CHUNK offset={offset:016x} data=");
        for byte in chunk {
            let _ = write!(line, "{byte:02x}");
        }
        let _ = writeln!(line);
        external_line(console, &line)?;
    }
    Ok(())
}

fn external_worker_chunk(
    console: Console,
    terminal: Option<&mut local_console::Terminal>,
    output: &mut worker_console::Output,
    stream: usize,
    bytes: &[u8],
    deadline: u64,
) -> Result<(), &'static str> {
    if terminal.is_some() && !local_console::startup_capture_closed() {
        // A trusted worker marker can arrive after FSD wrote its witness but
        // before init read that queued line. Drain after receiving the worker
        // bytes, before framing them. Sixteen bounded transfers exceed both
        // finite FSD pipes; a continuing/partial stream refuses startup.
        let mut drained = false;
        for _ in 0..16 {
            if drain_fsd_logs(console, deadline) == Ok(true) {
                drained = true;
                break;
            }
        }
        if !drained {
            return Err("local startup FSD publication incomplete");
        }
    }
    if terminal.is_none_or(|terminal| terminal.capture_worker(stream, bytes)) {
        output.push(stream, bytes)?;
    } else {
        output.omit(bytes)?;
    }
    Ok(())
}

fn external_split_notice(
    console: Console,
    stream: usize,
    reason: worker_console::Split,
    offset: usize,
    bytes: usize,
) -> Result<(), &'static str> {
    let mut line = LineBuffer::new();
    let stream = if stream == 0 { "stdout" } else { "stderr" };
    let _ = writeln!(
        line,
        "EXTERNAL OUTPUT SPLIT stream={stream} reason={} offset={offset:016x} bytes={bytes}",
        reason.name()
    );
    external_line(console, &line)
}

fn external_worker_startup(
    console: Console,
    terminal: &mut local_console::Terminal,
    output: &mut worker_console::Output,
    input: Pipe,
    fsd_idle: bool,
) -> Result<(), &'static str> {
    if fsd_idle && terminal.startup_ready() && !local_console::startup_capture_closed() {
        output.before_handoff()?;
        console_lines::boundary(console)?;
    }
    terminal.startup_drained(fsd_idle);
    terminal.step(console, input);
    Ok(())
}

fn external_output_end(
    console: Console,
    local: bool,
    output_offset: usize,
    digest: u32,
) -> Result<(), &'static str> {
    // Internal count/digest still cover omitted runtime bytes. Do not claim
    // that a local startup prefix is a complete physical transcript.
    if local && local_console::startup_capture_closed() {
        return Ok(());
    }
    let mut end = LineBuffer::new();
    let _ = writeln!(
        end,
        "EXTERNAL OUTPUT END bytes={output_offset} digest={digest:08x}"
    );
    external_line(console, &end)
}

const EXTERNAL_ABORT_TSC_BOUND: u64 = 1 << 34;
const EXTERNAL_ABORT_UNREAPED_STOP_CODE: u64 = 22;

fn abort_cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        // The TSC is readable from user mode. Use raw elapsed cycles as a
        // backstop, like the xHCI recovery deadline.
        unsafe { core::arch::x86_64::_rdtsc() }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

/// Keep the exact child's I/O open until its outcome has been delivered.
/// On expiry this never returns to a caller that could close the I/O.
fn external_abort_outcome(
    console: Console,
    child: Child,
    input_writer: Pipe,
    writer_open: bool,
    output_reader: Pipe,
    stderr: &mut CapturedPipe,
    known: Option<Outcome>,
) -> Outcome {
    let outcome = match known {
        Some(outcome) => outcome,
        None => {
            let mut probe_tick = time();
            let deadline = probe_tick.saturating_add(SERVED_RECOVERY_STOP_TICKS);
            let start_cycles = abort_cycles();
            let mut pending = false;
            loop {
                let now = time();
                let tsc_expired =
                    abort_cycles().wrapping_sub(start_cycles) >= EXTERNAL_ABORT_TSC_BOUND;
                if now >= deadline || tsc_expired {
                    let mut line = LineBuffer::new();
                    let clock = if tsc_expired { "tsc" } else { "pit" };
                    let _ = writeln!(
                        line,
                        "EXTERNAL ABORT UNREAPED child={} outcome=unknown io=retained deadline={clock}",
                        child.raw()
                    );
                    let _ = external_line(console, &line);
                    escalate_external_abort(console, tsc_expired);
                }
                if now >= probe_tick {
                    let _ = kill(child);
                    // A timed wait can park on a stalled PIT. Only enter the
                    // exact wait after observing the child's terminal state,
                    // which cannot go back to live before PID 1 reaps it.
                    let outcome = info(Some(child)).and_then(|identity| {
                        if identity.state == INFO_STATE_TERMINAL {
                            wait_timeout(Some(child), 1)
                        } else {
                            Err(Error::Timeout)
                        }
                    });
                    match outcome {
                        Ok(outcome) => {
                            note_worker_outcome(outcome);
                            break outcome;
                        }
                        Err(error) if !pending => {
                            let mut line = LineBuffer::new();
                            let _ = writeln!(
                                line,
                                "EXTERNAL ABORT PENDING child={} io=retained wait={error:?}",
                                child.raw()
                            );
                            let _ = external_line(console, &line);
                            pending = true;
                        }
                        Err(_) => {}
                    }
                    probe_tick = now.saturating_add(1);
                }
                absd_user::yield_now();
            }
        }
    };
    if writer_open {
        let _ = close(input_writer.raw());
    }
    let _ = close(output_reader.raw());
    stderr.close();
    outcome
}

fn escalate_external_abort(console: Console, tsc_expired: bool) -> ! {
    // Ordinary recovery performs PIT-timed waits and can enter maintenance
    // before readiness. Neither can settle this abort with a stalled clock
    // or an unready generation.
    if served() && unsafe { SERVED_READY } && !tsc_expired {
        let _ = recover_served(console, "external abort unreaped", Some(1), false);
    }
    stop_with_retained_handles(console, EXTERNAL_ABORT_UNREAPED_STOP_CODE)
}

fn stop_with_retained_handles(console: Console, code: u64) -> ! {
    // PID 1 keeps the boot-supplied stop authority for these modes. This
    // syscall is non-returning with that handle and a valid stop code.
    let refusal = machine_stop(unsafe { MACHINE }, code);
    let _ = external_line(console, &line_of("INIT MACHINE STOP REFUSED"));
    panic!("machine stop refused: {refusal:?}");
}

fn live_input_refused(console: Console, reason: &str) {
    let mut line = LineBuffer::new();
    let _ = writeln!(line, "EXTERNAL INPUT REFUSED reason={reason}");
    let _ = external_line(console, &line);
}

fn console_read_exact(
    console: Console,
    mut bytes: &mut [u8],
    deadline: u64,
) -> Result<(), &'static str> {
    while !bytes.is_empty() {
        let ticks = remaining_wait(deadline, 2).map_err(|_| "external live input timeout")?;
        match console.read_timeout(bytes, ticks) {
            Ok(0) => return Err("external live input eof"),
            Ok(count) => bytes = &mut bytes[count..],
            Err(Error::Timeout) => {}
            Err(_) => return Err("external live input read"),
        }
    }
    Ok(())
}

enum LiveInputError {
    Failed(&'static str),
    ReaderClosed,
}

impl From<&'static str> for LiveInputError {
    fn from(error: &'static str) -> Self {
        Self::Failed(error)
    }
}

fn write_pipe_exact(writer: Pipe, mut bytes: &[u8], deadline: u64) -> Result<(), LiveInputError> {
    while !bytes.is_empty() {
        let ticks = remaining_wait(deadline, 2).map_err(|_| "external live pipe timeout")?;
        match writer.write_timeout(bytes, ticks) {
            Ok(0) => return Err("external live zero pipe write".into()),
            Ok(count) => bytes = &bytes[count..],
            Err(Error::Timeout) => {}
            Err(Error::BrokenPipe) => return Err(LiveInputError::ReaderClosed),
            Err(_) => return Err("external live pipe write".into()),
        }
    }
    Ok(())
}

fn receive_live_input(
    console: Console,
    writer: Pipe,
    deadline: u64,
) -> Result<usize, LiveInputError> {
    external_line(console, &{
        let mut line = LineBuffer::new();
        let _ = writeln!(
            line,
            "EXTERNAL INPUT READY protocol=absd-stream-v1 max={EXTERNAL_LIVE_MAX_BYTES} credit={EXTERNAL_LIVE_CREDIT}"
        );
        line
    })?;
    let mut magic = [0u8; 8];
    let input_deadline = time().saturating_add(EXTERNAL_LIVE_IO_TICKS).min(deadline);
    if let Err(error) = console_read_exact(console, &mut magic, input_deadline) {
        live_input_refused(console, "header-timeout");
        return Err(error.into());
    }
    if &magic != EXTERNAL_LIVE_MAGIC {
        live_input_refused(console, "bad-header");
        return Err("external live input header".into());
    }
    external_line(console, &{
        let mut line = LineBuffer::new();
        let _ = writeln!(line, "EXTERNAL INPUT ACCEPTED protocol=absd-stream-v1");
        line
    })?;

    let mut total = 0usize;
    loop {
        let remaining = EXTERNAL_LIVE_MAX_BYTES - total;
        let credit = remaining.min(EXTERNAL_LIVE_CREDIT);
        let mut line = LineBuffer::new();
        let _ = writeln!(line, "EXTERNAL INPUT CREDIT offset={total} max={credit}");
        external_line(console, &line)?;

        let mut length_bytes = [0u8; 2];
        let input_deadline = time().saturating_add(EXTERNAL_LIVE_IO_TICKS).min(deadline);
        if let Err(error) = console_read_exact(console, &mut length_bytes, input_deadline) {
            live_input_refused(console, "truncated-chunk-header");
            return Err(error.into());
        }
        let length = usize::from(u16::from_be_bytes(length_bytes));
        if length == 0 {
            let mut line = LineBuffer::new();
            let _ = writeln!(line, "EXTERNAL INPUT EOF bytes={total}");
            external_line(console, &line)?;
            close(writer.raw()).map_err(|_| "external live input close")?;
            return Ok(total);
        }
        if length > credit {
            live_input_refused(console, "chunk-exceeds-credit");
            return Err("external live input credit".into());
        }
        let mut payload = [0u8; EXTERNAL_LIVE_CREDIT];
        let input_deadline = time().saturating_add(EXTERNAL_LIVE_IO_TICKS).min(deadline);
        if let Err(error) = console_read_exact(console, &mut payload[..length], input_deadline) {
            live_input_refused(console, "truncated-chunk-payload");
            return Err(error.into());
        }
        write_pipe_exact(writer, &payload[..length], deadline)?;
        total += length;
    }
}

/// An enrollment image runs only a plain durable boot, with no NIC,
/// broker, reader, file server or embedded input beside it.
fn enroll_admitted(mode: u64, nic: u64) -> Result<(), &'static str> {
    if !init_profile::enrollment_mode_accepts(mode) {
        return Err("enroll build: only a durable boot");
    }
    if nic != 0 {
        return Err("enroll build: a NIC was granted");
    }
    if broker::enabled() || EXTERNAL_READER_PRESENT || FILE_SERVER_PRESENT {
        return Err("enroll build: a broker, reader or file server is present");
    }
    if !EXTERNAL_INPUT.is_empty() {
        return Err("enroll build: embedded input is present");
    }
    Ok(())
}

/// A durable boot: the kernel handed init the block device in RSI. The
/// selected multi-start program receives the input pipe, the block device,
/// a read-only cell carrying this boot's step number, and its captured
/// console, in that order.
fn run_durable(console: Console, block: u64, selected: u64, step: u64) -> Result<(), InitFailure> {
    if block == 0 {
        return Err("no block device".into());
    }
    reserve_multicore_service()?;
    if broker::enabled() {
        broker::check_policy()?;
    }
    if EXTERNAL_INPUT == BATCH_INPUT_SELECTOR
        && (!matches!(step, 1 | 2 | 3 | 6)
            || selected != program::EXTERNAL_WORKLOAD
            || worker_nic() != 0
            || broker::enabled()
            || EXTERNAL_READER_PRESENT
            || ENROLL_STREAM)
    {
        return Err("batch input requires a dedicated durable importer".into());
    }
    // Worker generations: a worker that ends with the abort status is
    // replaced, up to the bound, with one added to the step word's
    // replacement digit so the replacement knows it is resuming and takes
    // its progress from the device's evidence. Any other outcome
    // ends the boot. Every generation gets fresh pipes and a fresh cell;
    // nothing volatile passes from one worker to the next.
    let deadline = time().saturating_add(external_wait_ticks(
        Party::Worker(1),
        !ENROLL_STREAM && EXTERNAL_INPUT == BATCH_INPUT_SELECTOR,
    ));
    let mut step = step;
    let mut generation = 1u64;
    loop {
        let failure = |step| InitFailure::during_generation(step, generation);
        if time() >= deadline {
            return Err(failure("external workload deadline"));
        }
        let step_cell = Cell::create(step).map_err(|_| failure("durable step cell"))?;
        let extra = [
            SpawnHandleCopy::new(block, RIGHT_READ | RIGHT_WRITE),
            SpawnHandleCopy::new(step_cell.raw(), RIGHT_READ),
        ];
        let outcome = run_external_with(
            console,
            ENROLL_STREAM,
            selected,
            &extra,
            EXTERNAL_INPUT,
            Party::Worker(generation),
            Some(deadline),
        );
        close(step_cell.raw()).map_err(|_| failure("durable step cell close"))?;
        if broker::enabled() {
            // Retire the worker's broker tree once, on exit or refusal.
            // A new generation needs every exact reap confirmed.
            broker::close_worker(console).map_err(failure)?;
            let stats = broker::stats();
            let mut line = LineBuffer::new();
            let _ = writeln!(
                line,
                "BROKER SUMMARY generation={generation} requests={} dropped={} started={} refused={} exited={} reclaimed={} idle={}",
                stats.requests,
                stats.dropped,
                stats.started,
                stats.refused,
                stats.exited,
                stats.reclaimed,
                broker::idle()
            );
            external_line(console, &line).map_err(failure)?;
            if !broker::idle() {
                return Err(failure("broker left a child or channel behind"));
            }
        }
        let result = match outcome.map_err(failure)? {
            Outcome::Exited(0) => Ok(()),
            Outcome::Exited(status) if status == program::DURABLE_WORKER_ABORT_STATUS => {
                // The stream was consumed by the first generation: a
                // replacement could only run without its input.
                if ENROLL_STREAM {
                    return Err(failure("enroll worker aborted"));
                }
                if EXTERNAL_INPUT == BATCH_INPUT_SELECTOR {
                    return Err(failure("batch importer aborted"));
                }
                if generation >= program::DURABLE_MAX_GENERATIONS {
                    return Err(failure("durable worker generations exhausted"));
                }
                no_live_descendant(deadline).map_err(failure)?;
                step = program::durable_replacement_step(step);
                generation += 1;
                continue;
            }
            _ => Err("durable worker outcome"),
        };
        // The reader reads what the worker left durable, whatever the worker's
        // outcome: a refused or failed write still leaves committed state.
        if EXTERNAL_READER_PRESENT {
            no_live_descendant(deadline).map_err(failure)?;
            let reader = run_reader(console, block, step);
            return result.and(reader).map_err(failure);
        }
        return result.map_err(failure);
    }
}

/// An `fsd` durable boot: the file server is the only process with the
/// read-write block handle; the worker gets a control channel and client
/// channels to it and no block handle at all. Init mints every channel
/// before either starts (a handle exists only at spawn), keeps no end of
/// any, and gives the server its ends first. One worker generation: the
/// client ends are gone once the worker has them, so no replacement could
/// get them. The boot fails if the server ends while the worker runs.
// Private wrappers for this embedded S1 consumer, not a general user library.
// Standalone fallback matches the default geometry in src/frame_geometry.rs.
const SERVED_INIT_FRAMES: u64 = frame_budget(option_env!("ABSD_SERVED_INIT_FRAMES"), 24635);
const SERVED_FSD_FRAMES: u64 = frame_budget(option_env!("ABSD_SERVED_FSD_FRAMES"), 9333);
/// SYS_FRAME_ADMIT_SELF headroom mode: kernel src/frame_admission.rs, same
/// tree, deliberately not in absd-abi (no permanent ABI for the switch).
const FRAME_ADMIT_HEADROOM: u64 = 1;
/// E24 development profile only: measured headroom (kernel build.rs derives
/// it from budgets/served-init-headroom.toml); empty everywhere else.
const SERVED_INIT_HEADROOM: Option<u64> = match env!("ABSD_SERVED_INIT_HEADROOM").as_bytes() {
    b"" => None,
    _ => Some(frame_budget(Some(env!("ABSD_SERVED_INIT_HEADROOM")), 1)),
};
const SERVED_LOGD_FRAMES: u64 = frame_budget(option_env!("ABSD_SERVED_LOGD_FRAMES"), 9333);
const SERVED_SSHD_FRAMES: u64 = frame_budget(option_env!("ABSD_SERVED_SSHD_FRAMES"), 9434);
const fn frame_budget(value: Option<&str>, fallback: u64) -> u64 {
    let Some(value) = value else {
        return fallback;
    };
    let bytes = value.as_bytes();
    let mut total = 0;
    let mut i = 0;
    while i < bytes.len() {
        assert!(bytes[i] >= b'0' && bytes[i] <= b'9');
        total = total * 10 + (bytes[i] - b'0') as u64;
        i += 1;
    }
    assert!(total > 0 && total <= absd_abi::syscall::MAX_FRAME_ADMISSION_FRAMES);
    total
}

fn frame_admission_result(
    mut console: Console,
    service: &str,
    frames: u64,
    raw: i64,
) -> Result<u64, Error> {
    if raw < 0 {
        let _ = writeln!(
            console,
            "SERVED FRAME ADMISSION REFUSED service={service} frames={frames} error={raw}"
        );
        Err(Error::from_code(raw))
    } else {
        Ok(raw as u64)
    }
}
fn admit_served_init(mut console: Console) -> Result<(), Error> {
    // E24 development profile (kernel feature e24-headroom): admit the
    // measured headroom beyond init's current ownership (reserved1 = 1).
    // Every other build passes an empty value and keeps the fixed total.
    if let Some(headroom) = SERVED_INIT_HEADROOM {
        let raw = unsafe {
            syscall3(
                absd_abi::syscall::SYS_FRAME_ADMIT_SELF,
                headroom,
                FRAME_ADMIT_HEADROOM,
                0,
            )
        };
        if raw > 0 {
            let _ = writeln!(
                console,
                "SERVED INIT ADMISSION mode=headroom headroom={headroom} total={raw} {}",
                env!("ABSD_SERVED_INIT_HEADROOM_RECORD")
            );
        }
        return frame_admission_result(console, "init", headroom, raw).map(|_| ());
    }
    let raw = unsafe {
        syscall3(
            absd_abi::syscall::SYS_FRAME_ADMIT_SELF,
            SERVED_INIT_FRAMES,
            0,
            0,
        )
    };
    frame_admission_result(console, "init", SERVED_INIT_FRAMES, raw).map(|_| ())
}
fn spawn_served_reserved(
    console: Console,
    service: &str,
    frames: u64,
    program: u64,
    copies: &[SpawnHandleCopy],
) -> Result<Child, Error> {
    // Encode both records explicitly: the supported ABI does not rely on
    // the layout or alignment of the Rust structs.
    let mut records =
        [0u8; absd_abi::syscall::MAX_SPAWN_HANDLES * absd_abi::syscall::SPAWN_HANDLE_COPY_BYTES];
    for (copy, bytes) in copies.iter().zip(
        records
            .as_chunks_mut::<{ absd_abi::syscall::SPAWN_HANDLE_COPY_BYTES }>()
            .0
            .iter_mut(),
    ) {
        bytes[..8].copy_from_slice(&copy.source.to_le_bytes());
        bytes[8..16].copy_from_slice(&copy.rights.to_le_bytes());
        bytes[16..].copy_from_slice(&copy.flags.to_le_bytes());
    }
    let request = absd_abi::syscall::SpawnReservedRequest {
        program_and_flags: program,
        copies_address: records.as_ptr() as u64,
        copies_count: copies.len() as u64,
        total_frames: frames,
    }
    .to_bytes();
    let raw = unsafe {
        syscall3(
            absd_abi::syscall::SYS_SPAWN_RESERVED_COPY,
            request.as_ptr() as u64,
            0,
            0,
        )
    };
    frame_admission_result(console, service, frames, raw).map(Child::from_raw)
}

fn run_durable_fsd(
    console: Console,
    block: u64,
    step: u64,
    fixture: FsdFixture,
) -> Result<(), InitFailure> {
    if served() {
        local_console::claim(console)?;
    }
    if block == 0 {
        return Err("no block device".into());
    }
    if served() {
        admit_served_init(console).map_err(|_| "frame self admission")?;
    }
    reserve_multicore_service()?;
    if !FILE_SERVER_PRESENT {
        return Err("fsd boot without a file server image".into());
    }
    if broker::enabled() || EXTERNAL_READER_PRESENT {
        return Err("fsd boot takes no broker policy or reader".into());
    }
    // The rescue branch starts neither the session owner nor normal FSD.
    // One read-only inspection, then at most one scoped repair child.
    if RESCUE.load(core::sync::atomic::Ordering::Relaxed) {
        if !unsafe { LOCAL_FENCE } || !local_console::enabled() {
            return Err("rescue needs local console and retired disk".into());
        }
        let diagnostic = absd_user::kernel_log::mint_diagnostics(console.raw())
            .map_err(|_| "rescue diagnostics")?;
        unsafe {
            SERVICE_DIAGNOSTICS = diagnostic;
        }
        let result = rescue_profile(console, block);
        let _ = close(diagnostic);
        unsafe {
            SERVICE_DIAGNOSTICS = 0;
        }
        return result.map_err(InitFailure::from);
    }
    // server[i] = (request reader, reply writer); client[i] the opposite.
    let mut server = [(0u64, 0u64); FSD_TOTAL_CHANNELS];
    let mut client = [(0u64, 0u64); FSD_TOTAL_CHANNELS];
    for index in 0..FSD_TOTAL_CHANNELS {
        // CONTROL and its standby are both control-class pairs.
        let class = if index == 0 || (STANDBY_CHANNELS == 1 && index == STANDBY_CHANNEL) {
            1
        } else {
            0
        };
        let (request_reader, request_writer) = split_pipe_class(console, class)?;
        let (reply_reader, reply_writer) = split_pipe_class(console, class)?;
        server[index] = (request_reader, reply_writer);
        client[index] = (request_writer, reply_reader);
    }
    // A served boot's two essential services each get a liveness cell
    // before either is started (docs/service-lifecycle-20261008/
    // LIVENESS.md): init keeps the originals and reads them in its reap
    // pass once the generation is ready; each service gets a copy with
    // read and write rights and transitions it once per loop pass. The
    // cells are kernel objects init releases at the orderly end, so the
    // end-of-boot accounting still finds none.
    if served() {
        let worker_cell = Cell::create(0).map_err(|_| "served liveness cell")?;
        let server_cell = Cell::create(0).map_err(|_| "served liveness cell")?;
        unsafe { SERVED_LIVENESS_CELLS = (worker_cell.raw(), server_cell.raw()) };
    }
    // Real consumers: private logd, legacy local collection and the guarded
    // FSD finalizer. Init retains their separate explicit READ grant.
    let diagnostic = absd_user::kernel_log::mint_diagnostics(console.raw())
        .map_err(|_| "logging diagnostics mint")?;
    unsafe {
        SERVICE_DIAGNOSTICS = diagnostic;
    }
    let resume_local =
        if unsafe { LOCAL_FENCE } && local_console::enabled() {
            match run_private_fsd(console, block, false, true) {
                Ok(0) => false,
                Ok(42) => match local_console::confirm_recovery(console) {
                    Ok(local_console::Recovery::Resume) => true,
                    // No writer was started. End init through normal kernel
                    // accounting and device retirement without finalizing FSD.
                    Ok(local_console::Recovery::Shutdown) => return Ok(()),
                    Err(reason) => local_console::hold(console, reason, None),
                },
                _ => return Err(
                    "local filesystem check failed. No writes. Preserve the disk for inspection"
                        .into(),
                ),
            }
        } else {
            false
        };
    let (server_child, server_pid) =
        spawn_file_server(console, block, &server, fixture, resume_local)?;
    for (request, reply) in server {
        close(request).map_err(|_| "fsd server end close")?;
        close(reply).map_err(|_| "fsd server end close")?;
    }
    unsafe {
        (&mut *core::ptr::addr_of_mut!(FSD_CLIENT)).copy_from_slice(&client[..FSD_CHANNELS]);
        if STANDBY_CHANNELS == 1 {
            FSD_STANDBY_CLIENT = *client
                .get(STANDBY_CHANNEL)
                .ok_or("standby channel construction")?;
        }
        if LOGD_PRESENT {
            LOGD_CHANNEL = *client
                .get(LOGD_CHANNEL_INDEX)
                .ok_or("logger channel construction")?;
        }
        FSD_SERVER_PID = server_pid;
        if served() {
            FSD_SERVER_HANDLE = server_child.raw();
            SERVED_BLOCK = block;
        }
    }
    let mut line = LineBuffer::new();
    let _ = writeln!(
        line,
        "FILE SERVER START pid={server_pid} channels={FSD_TOTAL_CHANNELS}"
    );
    external_line(console, &line)?;
    // The maintenance target is inspected before the worker starts, so the
    // report is on the filesystem when the first session logs in and the
    // target is closed (and retired by the kernel) before anything else
    // runs. Init keeps its ends of the private channel: the channel stays
    // idle afterwards, never at end of file.
    let target = unsafe { MAINTENANCE_TARGET };
    if target != 0 {
        unsafe { MAINTENANCE_TARGET = 0 };
        let channel = if MAINTENANCE_INSPECTOR_PRESENT {
            client.get(MAINTENANCE_CHANNEL).copied()
        } else {
            None
        };
        inspect_maintenance_target(console, target, channel);
    }
    let failure = |step| InitFailure::during_generation(step, 1);
    let step_cell = Cell::create(step).map_err(|_| failure("durable step cell"))?;
    let extra = [SpawnHandleCopy::new(step_cell.raw(), RIGHT_READ)];
    let outcome = run_external_with(
        console,
        false,
        program::EXTERNAL_WORKLOAD,
        &extra,
        EXTERNAL_INPUT,
        Party::Worker(1),
        None,
    );
    // Attempt every cleanup before propagating the first custody error.
    #[cfg(absd_transport)]
    let transport_end = transport::finish(console);
    let step_end = close(step_cell.raw());
    let logger_end = LOGD_PRESENT.then(|| logd_finish(console)).transpose();
    #[cfg(absd_transport)]
    transport_end.map_err(failure)?;
    step_end.map_err(|_| failure("durable step cell close"))?;
    logger_end.map_err(failure)?;
    if served() {
        // An exit 0 or 98 is the operator's request: `end_served` decides
        // its outcome. Anything else is a fault during service; the step
        // names which component (the worker's own outcome, or the file
        // server ending while the worker ran, or a stream failure).
        return match outcome {
            Ok(
                worker @ (Outcome::Exited(0)
                | Outcome::Exited(program::SERVED_WORKER_RESTART_STATUS)),
            ) => end_served(console, worker, server_pid, false),
            Ok(_) => Err("served worker fault"),
            Err(step) => Err(step),
        }
        .map_err(failure);
    }
    // The worker's client ends (and init's copies, closed at its spawn)
    // are gone: the server reads end of file on its control channel and
    // stops. A server that already ended was reaped above.
    let stop_deadline = fsd_stop_deadline();
    let server_status = wait_file_server(console, server_pid, stop_deadline)
        .map_err(|_| failure("file server did not stop"))?;
    let mut line = LineBuffer::new();
    let _ = writeln!(
        line,
        "FILE SERVER OUTCOME pid={server_pid} status={server_status}"
    );
    external_line(console, &line).map_err(failure)?;
    let logs = finish_fsd_logs(console);
    service_outcome(console, server_pid, 2, server_status);
    logs.map_err(failure)?;
    let outcome = outcome.map_err(failure)?;
    let result = match outcome {
        Outcome::Exited(0) => Ok(()),
        _ => Err("durable worker outcome"),
    };
    no_live_descendant(stop_deadline).map_err(failure)?;
    if server_status != 0 {
        return Err(failure("file server outcome"));
    }
    result.map_err(failure)?;
    // The bounded boot's worker succeeded, its output ended, the file
    // server was reaped successfully and no descendant remains. Regrant
    // this same boot's block authority only for its checked finalizer.
    finalize_file_server(console, block, true).map_err(|_| failure("file server finalization"))
}

/// Relative waits wake one tick past their requested interval. Leave that
/// tick in the caller's budget, and never submit zero (an indefinite wait).
fn remaining_wait(deadline: u64, cap: u64) -> Result<u64, Error> {
    let ticks = deadline.saturating_sub(time()).saturating_sub(1).min(cap);
    if ticks == 0 {
        Err(Error::Timeout)
    } else {
        Ok(ticks)
    }
}

fn wait_file_server(
    console: Console,
    server_pid: u64,
    deadline: u64,
) -> Result<i64, ServedEndFailure> {
    if let Some(status) = unsafe { FSD_SERVER_OUTCOME } {
        return Ok(status);
    }
    loop {
        drain_fsd_logs(console, deadline).map_err(|_| ServedEndFailure::FileServerTimeout)?;
        let ticks = remaining_wait(deadline, 1).map_err(|_| ServedEndFailure::FileServerTimeout)?;
        match wait_any_timeout(ticks) {
            Ok(result) if result.pid == server_pid => {
                let status = outcome_status(result.outcome);
                unsafe {
                    FSD_SERVER_HANDLE = 0;
                    FSD_SERVER_OUTCOME = Some(status);
                }
                return if time() <= deadline {
                    Ok(status)
                } else {
                    Err(ServedEndFailure::FileServerTimeout)
                };
            }
            Ok(result) => {
                let mut line = LineBuffer::new();
                let _ = writeln!(line, "INIT ORPHAN REAPED pid={}", result.pid);
                if external_line(console, &line).is_err() && !served() {
                    return Err(ServedEndFailure::WorkerStream);
                }
            }
            Err(Error::Timeout) => {}
            Err(_) => return Err(ServedEndFailure::FileServerWait),
        }
    }
}

/// The end of a served boot. The worker (sshd) has ended its sessions and
/// exited, asking for a halt (0) or a restart; the file server sees its
/// control channel close, commits, and stops. Init waits for the file
/// server, reaps what the sessions left, then either returns (the kernel's
/// end-of-boot accounting halts the machine) or arms the restart first,
/// with its own right. An orderly end that cannot finish as asked
/// escalates here and never reaches `recover_served`: a requested halt
/// stops the machine, a requested restart takes the recovery reset
/// (docs/PROCESS-STARTUP.md, "Served boot and orderly shutdown"). Console
/// write failures do not change the outcome.
fn end_served(
    console: Console,
    worker: Outcome,
    server_pid: u64,
    stream_failed: bool,
) -> Result<(), &'static str> {
    local_console::release(console);
    unsafe { SERVED_END_DECIDED = true };
    // The worker is reaped; the file server ends on its own at the channel
    // EOF. Neither beats again, and the cells must not survive init.
    close_served_liveness();
    let restart = worker == Outcome::Exited(program::SERVED_WORKER_RESTART_STATUS);
    // A file server that did not end reports status -1.
    let (server_status, server_failure) =
        match wait_file_server(console, server_pid, fsd_stop_deadline()) {
            Ok(status) => (status, None),
            Err(failure) => (-1, Some(failure)),
        };
    let logs = finish_fsd_logs(console);
    service_outcome(console, server_pid, 2, server_status);
    if server_failure.is_none() {
        let mut line = LineBuffer::new();
        let _ = writeln!(
            line,
            "FILE SERVER OUTCOME pid={server_pid} status={server_status}"
        );
        let _ = external_line(console, &line);
    }
    let server_failure = match server_failure {
        None if server_status != 0 => Some(ServedEndFailure::FileServerStatus),
        None if logs.is_err() => Some(ServedEndFailure::FileServerLogDeadline),
        failure => failure,
    };
    if let Some(failure) = server_failure {
        served_shutdown_line(console, worker, server_status, 0, false);
        return escalate_served(console, restart, failure);
    }
    let deadline = time().saturating_add(SERVED_DRAIN_TICKS);
    let mut reaped = 0u64;
    let drained = loop {
        let Ok(ticks) = remaining_wait(deadline, 1) else {
            break Err(ServedEndFailure::Unreaped);
        };
        match wait_any_timeout(ticks) {
            Err(Error::NoChild) if time() <= deadline => break Ok(()),
            Err(Error::NoChild) => break Err(ServedEndFailure::Unreaped),
            Ok(result) => {
                reaped += 1;
                let mut line = LineBuffer::new();
                let _ = writeln!(line, "INIT ORPHAN REAPED pid={}", result.pid);
                let _ = external_line(console, &line);
            }
            Err(Error::Timeout) => {}
            Err(_) => break Err(ServedEndFailure::DrainWait),
        }
    };
    served_shutdown_line(console, worker, server_status, reaped, drained.is_ok());
    if let Err(failure) = drained {
        // A process the sessions left may still be running and init cannot
        // end it. The file server already stopped after committing.
        if failure == ServedEndFailure::Unreaped {
            let _ = external_line(
                console,
                &line_of("SERVED SHUTDOWN UNREAPED adopted_child_residue=true"),
            );
        }
        return escalate_served(console, restart, failure);
    }
    if stream_failed {
        return escalate_served(console, restart, ServedEndFailure::WorkerStream);
    }
    // The end completed as asked: file server status 0, every orphan
    // reaped within the bound, the worker's stream clean. Only now is
    // init's verdict recorded, by the file server run once more in its
    // finalize mode with the block handle init kept: the next
    // generation's recovery ledger clears its streak on that fact, not on
    // sshd's request or the server's own stop. A finalization failure can
    // leave the streak uncleared. An unsettled writer also fails the end.
    if let Err(FinalizerFailure::Unreaped) =
        finalize_file_server(console, unsafe { SERVED_BLOCK }, false)
    {
        return escalate_served(console, restart, ServedEndFailure::FinalizerUnreaped);
    }
    if restart {
        machine_restart(unsafe { MACHINE }).map_err(|_| "served restart refused")?;
    }
    Ok(())
}

enum FinalizerFailure {
    Failed,
    Unreaped,
}

/// Init's one private inspection of the maintenance target: the platform's
/// inspector gets the target read-only under its own role, one file server
/// channel (bound by the server to the report directory) and the console;
/// no diagnostics, no block device, no spawning. Init waits a bounded time
/// and closes the target whatever happened.
fn inspect_maintenance_target(console: Console, target: u64, channel: Option<(u64, u64)>) {
    use absd_user::broker::{
        ROLE_FS_REPLY, ROLE_FS_REQUEST, ROLE_MAINTENANCE_TARGET, ROLE_STDIN, startup_record,
    };

    // The spawn's kernel error code, so a refusal is diagnosable from the
    // console (bob, 2026-11-09: "inspector spawn" alone could not say why).
    let mut spawn_error: i64 = 0;
    let outcome: Result<Outcome, &'static str> = (|| {
        if !MAINTENANCE_INSPECTOR_PRESENT {
            return Err("inspector image absent");
        }
        let (request, reply) = channel.ok_or("inspector channel absent")?;
        let (startup_reader, startup_writer) = split_pipe(console)?;
        let startup_writer = Pipe::from_raw(startup_writer);
        let (stdin_reader, stdin_writer) = split_pipe(console)?;
        close(stdin_writer).map_err(|_| "inspector stdin close")?;
        let copies = [
            SpawnHandleCopy::new(startup_reader, RIGHT_READ),
            SpawnHandleCopy::new(stdin_reader, RIGHT_READ),
            SpawnHandleCopy::new(target, RIGHT_READ),
            SpawnHandleCopy::new(request, RIGHT_WRITE),
            SpawnHandleCopy::new(reply, RIGHT_READ),
            SpawnHandleCopy::console(console.raw(), RIGHT_WRITE),
        ];
        let roles = [
            (ROLE_STDIN, 1u8),
            (ROLE_MAINTENANCE_TARGET, 2u8),
            (ROLE_FS_REQUEST, 3u8),
            (ROLE_FS_REPLY, 4u8),
        ];
        let spawned = spawn_many_copy(
            program::MAINTENANCE_INSPECTOR | absd_abi::syscall::SPAWN_NO_SPAWN,
            &copies,
        );
        let _ = close(startup_reader);
        let _ = close(stdin_reader);
        let child = spawned.map_err(|error| {
            spawn_error = error.code();
            "inspector spawn"
        })?;
        let mut record = [0u8; 128];
        let args: &[u8] = if FSD_ACCOUNTED {
            ACCOUNTED_CLIENT_ARGS
        } else {
            &[0, 0]
        };
        let length = startup_record(&mut record, &roles, args).ok_or("inspector startup record")?;
        startup_writer
            .write_all(&record[..length])
            .map_err(|_| "inspector startup write")?;
        close(startup_writer.raw()).map_err(|_| "inspector startup close")?;
        match wait_timeout(Some(child), init_assertions::SUPERVISOR_WAIT_TICKS) {
            Ok(outcome) => Ok(outcome),
            Err(Error::Timeout) => {
                let _ = kill(child);
                let _ = wait_timeout(Some(child), SERVED_RECOVERY_STOP_TICKS);
                Err("inspector timeout")
            }
            Err(_) => Err("inspector wait"),
        }
    })();
    let mut line = LineBuffer::new();
    match outcome {
        Ok(outcome) => {
            let _ = writeln!(line, "MAINTENANCE INSPECTOR outcome={outcome:?}");
        }
        Err(reason) => {
            let _ = write!(line, "MAINTENANCE INSPECTOR REFUSED reason={reason}");
            if reason == "inspector spawn" {
                let _ = write!(line, " error={spawn_error}");
            }
            let _ = writeln!(line);
        }
    }
    let _ = console_lines::frame(console, line.as_bytes());
    let _ = close(target);
}

fn finalize_file_server(
    console: Console,
    block: u64,
    bounded: bool,
) -> Result<(), FinalizerFailure> {
    run_private_fsd(console, block, bounded, false).map(|_| ())
}

fn rescue_profile(console: Console, block: u64) -> Result<(), &'static str> {
    let show = |text: &str| console.write_str(text).map_err(|_| "rescue display");
    show("\r\nABSD local rescue. Checking the installation read-only.\r\n")?;
    let unsettled = || {
        unsafe { SERVED_END_DECIDED = true };
        escalate_served(console, false, ServedEndFailure::FinalizerUnreaped)
    };
    let inspection = private_child(console, block, false, true, Some(&[]));
    if matches!(inspection, Err(FinalizerFailure::Unreaped)) {
        return unsettled();
    }
    if !matches!(inspection, Ok(0)) {
        show("No repair started. Check disk state, release, recovery enrollment and profile.\r\n")?;
        return Ok(());
    }
    show(
        "Operator login profile found. No changes made.\r\nTo move .profile to .profile.rescue, type repair. Enter cancels.\r\nrescue> ",
    )?;
    let mut answer = [0u8; 128];
    if local_console::rescue_line(console, &mut answer, false)? != b"repair" {
        show("Cancelled. No changes made.\r\n")?;
        return Ok(());
    }
    show("Recovery password (hidden): ")?;
    let mut secret = local_console::RecoveryInput([0; 128]);
    let bytes = local_console::rescue_line(console, &mut secret.0, true)?;
    if bytes.is_empty() {
        return Ok(());
    }
    let outcome = private_child(console, block, false, false, Some(bytes));
    drop(secret);
    match outcome {
        Ok(0) => show("Saved .profile.rescue. Boot normally to sign in.\r\n"),
        Err(FinalizerFailure::Unreaped) => unsettled(),
        Ok(43) => show("Recovery authentication failed. No changes made.\r\n"),
        _ => show("Repair unconfirmed. Check disk state before retrying.\r\n"),
    }
}

fn run_private_fsd(
    console: Console,
    block: u64,
    bounded: bool,
    checking: bool,
) -> Result<i64, FinalizerFailure> {
    private_child(console, block, bounded, checking, None)
}

fn private_child(
    console: Console,
    block: u64,
    bounded: bool,
    checking: bool,
    repair: Option<&[u8]>,
) -> Result<i64, FinalizerFailure> {
    use absd_user::broker::{
        ROLE_BLOCK, ROLE_STDERR, ROLE_STDIN, ROLE_STDOUT, ROLE_STEP, startup_record,
    };
    let prefix = if checking {
        "LOCAL CHECK"
    } else if bounded {
        "FSD SHUTDOWN"
    } else {
        "SERVED SHUTDOWN"
    };
    let mut unreaped = false;
    let mut publication_failed = false;
    let mut line = LineBuffer::new();
    // Name both output descriptors in the startup record. Init drains their
    // shared stream while the child runs and forwards it as diagnostics.
    let outcome: Result<Outcome, &'static str> = (|| {
        if block == 0 {
            return Err("no block handle");
        }
        let (startup_reader, startup_writer) = split_pipe(console)?;
        let mut startup_reader = CapturedPipe(startup_reader);
        let mut startup_writer = CapturedPipe(startup_writer);
        let (stdin_reader, stdin_writer) = split_pipe(console)?;
        let mut stdin_reader = CapturedPipe(stdin_reader);
        let mut input = CapturedPipe(stdin_writer);
        if let Some(password) = repair.filter(|v| !v.is_empty()) {
            Pipe::from_raw(input.0)
                .write_all(password)
                .map_err(|_| "rescue input")?;
        }
        input.close();
        let (output_reader, output_writer) = split_pipe(console)?;
        let output_reader = CapturedPipe(output_reader);
        let mut output_writer = CapturedPipe(output_writer);
        let step = Cell::create(0).map_err(|_| "finalize step cell")?;
        let copies = [
            SpawnHandleCopy::new(startup_reader.0, RIGHT_READ),
            SpawnHandleCopy::new(stdin_reader.0, RIGHT_READ),
            SpawnHandleCopy::new(
                block,
                if checking {
                    RIGHT_READ
                } else {
                    RIGHT_READ | RIGHT_WRITE
                },
            ),
            SpawnHandleCopy::new(step.raw(), RIGHT_READ),
            SpawnHandleCopy::new(unsafe { SERVICE_DIAGNOSTICS }, RIGHT_READ),
            SpawnHandleCopy::new(output_writer.0, RIGHT_WRITE),
            SpawnHandleCopy::new(output_writer.0, RIGHT_WRITE),
            SpawnHandleCopy::console(console.raw(), RIGHT_WRITE),
        ];
        let roles = [
            (ROLE_STDIN, 1u8),
            (ROLE_BLOCK, 2u8),
            (ROLE_STEP, 3u8),
            (absd_user::broker::ROLE_DIAGNOSTICS, 4u8),
            (ROLE_STDOUT, 5u8),
            (ROLE_STDERR, 6u8),
        ];
        let spawned = spawn_many_copy(
            program::FILE_SERVER | absd_abi::syscall::SPAWN_NO_SPAWN,
            &copies,
        );
        startup_reader.close();
        stdin_reader.close();
        output_writer.close();
        let _ = close(step.raw());
        let child = spawned.map_err(|_| "finalize spawn")?;
        let flag: &[u8] = if repair.is_some() {
            if checking {
                b"--inspect-profile"
            } else {
                b"--repair-profile"
            }
        } else if checking {
            b"--check-local"
        } else if bounded {
            b"--finalize-bounded"
        } else {
            b"--finalize"
        };
        let mut encoded = [0u8; 32];
        encoded[..2].copy_from_slice(&1u16.to_le_bytes());
        encoded[2..4].copy_from_slice(&(flag.len() as u16).to_le_bytes());
        encoded[4..4 + flag.len()].copy_from_slice(flag);
        let mut record = [0u8; 128];
        let outcome = (|| {
            let length = startup_record(&mut record, &roles, &encoded[..4 + flag.len()])
                .ok_or("finalize startup record")?;
            Pipe::from_raw(startup_writer.0)
                .write_all(&record[..length])
                .map_err(|_| "finalize startup write")?;
            startup_writer.close();
            let until = time().saturating_add(if repair.is_some() {
                60_000
            } else {
                SERVED_FINALIZE_TICKS
            });
            let mut bytes = [0; absd_user::MAX_WRITE];
            loop {
                let remaining = until.saturating_sub(time());
                if remaining == 0 {
                    return Err("finalize timeout");
                }
                let n = Pipe::from_raw(output_reader.0)
                    .read_timeout(&mut bytes, remaining)
                    .map_err(|_| "finalize output read")?;
                if n == 0 {
                    break;
                }
                // Keep draining after a publication error so diagnostic
                // delivery cannot determine the child's storage outcome.
                if !publication_failed && console.write_diagnostic(&bytes[..n]) != Ok(n) {
                    publication_failed = true;
                }
            }
            let remaining = until.saturating_sub(time());
            if remaining == 0 {
                return Err("finalize timeout");
            }
            wait_timeout(Some(child), remaining).map_err(|error| match error {
                Error::Timeout => "finalize timeout",
                _ => "finalize wait",
            })
        })();
        if outcome.is_err() {
            let _ = kill(child);
            match wait_timeout(Some(child), SERVED_RECOVERY_STOP_TICKS) {
                Ok(_) => {}
                Err(error) => {
                    unreaped = true;
                    let _ = writeln!(
                        line,
                        "{prefix} FINALIZER UNREAPED child={} block_writer=retained wait={error:?}",
                        child.raw()
                    );
                    let _ = external_line(console, &line);
                    line = LineBuffer::new();
                }
            }
        }
        outcome
    })();
    if publication_failed {
        let _ = console_lines::frame(console, b"\nPRIVATE FSD DIAGNOSTICS INCOMPLETE\n");
    }
    let successful = match outcome {
        Ok(outcome) => {
            if checking || repair.is_some() {
                return Ok(outcome_status(outcome));
            }
            let _ = writeln!(
                line,
                "{prefix} FINALIZED status={}",
                outcome_status(outcome)
            );
            outcome_status(outcome) == 0
        }
        Err(step) => {
            let _ = writeln!(line, "{prefix} FINALIZE FAILED step={step}");
            false
        }
    };
    let _ = external_line(console, &line);
    if successful {
        Ok(0)
    } else if unreaped {
        Err(FinalizerFailure::Unreaped)
    } else {
        Err(FinalizerFailure::Failed)
    }
}

/// The one `SERVED SHUTDOWN action=` line every orderly end prints, before
/// any escalation.
fn served_shutdown_line(
    console: Console,
    worker: Outcome,
    server_status: i64,
    reaped: u64,
    drained: bool,
) {
    let action = if worker == Outcome::Exited(program::SERVED_WORKER_RESTART_STATUS) {
        "restart"
    } else {
        "halt"
    };
    let mut line = LineBuffer::new();
    let _ = writeln!(
        line,
        "SERVED SHUTDOWN action={action} worker_status={} file_server_status={server_status} orphans_reaped={reaped} drained={drained}",
        outcome_status(worker)
    );
    let _ = external_line(console, &line);
}

/// A failed orderly end: one marker, then the outcome the operator's
/// request decides. A requested halt stops the machine (it never comes back
/// up); a requested restart takes the whole-machine recovery reset, whose
/// census the kernel prints, once the generation was ready, and stops
/// before that (reason suffixed `_before_ready`). Returns only if the kernel refused; main then
/// fails the boot without a reset.
fn escalate_served(
    console: Console,
    restart: bool,
    failure: ServedEndFailure,
) -> Result<(), &'static str> {
    let ready = unsafe { SERVED_READY };
    let escalation = failure.escalation(restart, ready);
    let mut line = LineBuffer::new();
    let _ = writeln!(
        line,
        "SERVED SHUTDOWN ESCALATED requested={} reason={}{} outcome={} code={}",
        if restart { "restart" } else { "halt" },
        failure.reason(),
        if restart && !ready {
            "_before_ready"
        } else {
            ""
        },
        escalation.name(),
        failure.code()
    );
    let _ = external_line(console, &line);
    let machine = unsafe { MACHINE };
    let refusal = match escalation {
        ServedEscalation::Stop(code) => machine_stop(machine, code),
        ServedEscalation::RecoveryReset => machine_recover(machine),
    };
    let mut line = LineBuffer::new();
    let _ = writeln!(line, "SERVED SHUTDOWN ESCALATION REFUSED error={refusal:?}");
    let _ = external_line(console, &line);
    Err("served escalation refused")
}

/// A failed served generation is recovered by a whole-machine reset, at
/// most `SERVED_RECOVERY_BUDGET` times before the carried charges age out.
/// The durable count advertised before readiness and the FSD's age receipt
/// decide whether this failure resets the machine or stops with a named code. This
/// first attempts bounded process stop/wait, but adopted live descendants
/// have no kill handle in init and are reported as residue. The reset is not
/// a process reclamation fence or a filesystem sync. A second boot mounts
/// committed metadata or refuses it under the filesystem's rules; data
/// without a completed sync may reflect a subset of prior writes.
fn recover_served(
    console: Console,
    reason: &'static str,
    generation: Option<u64>,
    allow_local_hold: bool,
) -> i32 {
    // Before the logger stops: its last pass can still persist this record.
    let mut cause = LineBuffer::new();
    let _ = write!(cause, "recovery reason={reason}");
    service_record(console, getpid(), 1, 3, cause.as_bytes());
    if LOGD_PRESENT && let Err(step) = logd_finish(console) {
        let line = if step == "logd shutdown deadline" {
            "SERVED RECOVERY REFUSED logd_shutdown_deadline\n"
        } else {
            "SERVED RECOVERY REFUSED logd_reap_unconfirmed\n"
        };
        let _ = console.write_str(line);
        return 99;
    }
    if !unsafe { SERVED_READY } && !local_console::enabled() {
        let _ = console_lines::frame(console, b"SERVED RECOVERY REFUSED generation_not_ready\n");
        init_failure::report(console, reason, generation, "served-recovery");
        return 99;
    }
    let mut line = LineBuffer::new();
    match unsafe { FSD_SERVER_OUTCOME } {
        Some(status) => {
            let _ = writeln!(
                line,
                "SERVED RECOVERY BEGIN reason={reason} file_server_status={status}"
            );
        }
        None => {
            let _ = writeln!(
                line,
                "SERVED RECOVERY BEGIN reason={reason} file_server_status=running"
            );
        }
    }
    let _ = external_line(console, &line);
    let worker = unsafe { SERVED_WORKER_HANDLE };
    let server = unsafe { FSD_SERVER_HANDLE };
    stop_served_process(console, program::WORKER_NAME, worker);
    let fsd_status = stop_served_process(console, "fsd", server).or(unsafe { FSD_SERVER_OUTCOME });

    let deadline = time().saturating_add(SERVED_RECOVERY_DRAIN_TICKS);
    let mut reaped = 0u64;
    let drained = loop {
        if time() >= deadline {
            break false;
        }
        match wait_any_timeout(1) {
            Ok(result) => {
                reaped += 1;
                let mut line = LineBuffer::new();
                let _ = writeln!(
                    line,
                    "SERVED RECOVERY REAP pid={} outcome={}",
                    result.pid,
                    outcome_status(result.outcome)
                );
                let _ = external_line(console, &line);
            }
            Err(Error::NoChild) => break true,
            Err(Error::Timeout) => {}
            Err(_) => break false,
        }
    };
    if allow_local_hold && local_console::enabled() && !unsafe { SERVED_READY } {
        let hold_reason = pre_ready_hold_reason(reason, fsd_status);
        if drained && fsd_status == Some(i64::from(program::FSD_ENTRY_UNFENCED_STATUS)) {
            // SAFETY: init retained this generation's grant until shutdown.
            let result = inspect_unfenced(console, unsafe { SERVED_BLOCK });
            return finish_inspection(console, hold_reason, result);
        }
        // Keep storage advice visible even if no inspector can start.
        let notice = match fsd_status {
            Some(s)
                if s == i64::from(program::FSD_ENTRY_UNFENCED_STATUS)
                    || s == i64::from(program::FSD_ENTRY_STATE_REFUSED_STATUS) =>
            {
                Some("Read-only login is unavailable.\n")
            }
            _ => None,
        };
        local_console::hold(console, hold_reason, notice);
    }
    // FSD can commit and report age after the last supervision drain.
    let logs = finish_fsd_logs(console);
    // Init is the only writer of the probe; read it through a raw pointer
    // like `observe_served_ready` does.
    let streak = if logs.is_err() {
        None
    } else {
        unsafe {
            (*core::ptr::addr_of!(FSD_BUDGET_AGE))
                .carried((*core::ptr::addr_of!(SERVED_READY_PROBE)).streak(), time())
        }
    };
    let refusal = match (program::recovery_decision(streak), streak) {
        (program::RecoveryDecision::Reset, Some(streak)) => {
            let mut line = LineBuffer::new();
            let _ = writeln!(
                line,
                "SERVED RECOVERY RESET reaped={reaped} children_drained={drained} streak={streak} budget={} durability=completed_sync_only",
                program::SERVED_RECOVERY_BUDGET
            );
            let _ = external_line(console, &line);
            local_console::release(console);
            // The lines above are diagnostics: a quiet screen never draws
            // them, and one earlier failed write has retired them all. With
            // the presentation released an ordinary write is drawn and never
            // waits for the serial port. Say it before the delay, so it can
            // be read, and again after it, when a full serial queue may have
            // drained: the kernel's own last lines follow at once.
            let mut cause = LineBuffer::new();
            let _ = writeln!(cause, "Restarting after a service failure: {reason}");
            let _ = console.write_once(cause.as_bytes());
            absd_user::sleep(restart_budget::backoff(streak as u32 + 1));
            let _ = console.write_once(cause.as_bytes());
            machine_recover(unsafe { MACHINE })
        }
        // A reset is decided only on an advertised streak; without one
        // the decision is a stop, so this arm never prints a made-up 0.
        (program::RecoveryDecision::Reset, None) => {
            let _ = external_line(
                console,
                &line_of("SERVED RECOVERY REFUSED reset_without_streak"),
            );
            Error::Invalid
        }
        (program::RecoveryDecision::Stop { code, reason: why }, _) => {
            // The budget is spent (or was never advertised): the machine
            // stops with a named code and does not come back by itself.
            let mut line = LineBuffer::new();
            let _ = write!(line, "SERVED RECOVERY ESCALATED reason={why} streak=");
            match streak {
                Some(streak) => {
                    let _ = write!(line, "{streak}");
                }
                None => {
                    let _ = write!(line, "unknown");
                }
            }
            let _ = writeln!(
                line,
                " budget={} reaped={reaped} children_drained={drained} outcome=stop code={code}",
                program::SERVED_RECOVERY_BUDGET
            );
            let _ = external_line(console, &line);
            if allow_local_hold && local_console::enabled() {
                local_console::hold(console, why, None);
            }
            local_console::release(console);
            machine_stop(unsafe { MACHINE }, code)
        }
    };
    let mut line = LineBuffer::new();
    let _ = writeln!(line, "SERVED RECOVERY REFUSED error={refusal:?}");
    let _ = external_line(console, &line);
    if allow_local_hold && local_console::enabled() {
        local_console::hold(console, "machine recovery refused", None);
    }
    99
}

#[derive(Debug, Eq, PartialEq)]
enum InspectionEnd {
    Exit,
    Shutdown,
}

const INSPECTION_EXIT: &str = concat!(
    "ABSD INSPECTION EXIT: Read-only inspection ended. The computer is still on but can do nothing more.\n",
    "To return to read-only inspection, hold the power button until the computer switches off, then press the power button again.\n",
);
const INSPECTION_REFUSED: &str =
    "ABSD INSPECTION REFUSED: Read-only inspection stopped without a confirmed result.\n";

fn inspection_end(
    relayed: Result<(), &'static str>,
    joined: Result<Outcome, Error>,
) -> Result<InspectionEnd, &'static str> {
    relayed?;
    match joined {
        Ok(Outcome::Exited(0)) => Ok(InspectionEnd::Exit),
        Ok(Outcome::Exited(program::FSD_INSPECTION_SHUTDOWN_STATUS)) => Ok(InspectionEnd::Shutdown),
        Ok(_) => Err("inspection child ended without a request"),
        Err(_) => Err("inspection child could not be reaped"),
    }
}

fn finish_inspection(
    console: Console,
    hold_reason: &str,
    result: Result<InspectionEnd, &'static str>,
) -> i32 {
    let notice = match result {
        Ok(InspectionEnd::Shutdown) => {
            // Return through the usual kernel accounting and device
            // stop. This read-only boot cannot finalize the ledger.
            local_console::release(console);
            if console
                .write_str("ABSD INSPECTION SHUTDOWN: Starting orderly power-off.\n")
                .is_ok()
            {
                return program::INIT_INSPECTION_SHUTDOWN_STATUS;
            }
            INSPECTION_REFUSED
        }
        Ok(InspectionEnd::Exit) => local_console::hold_after_exit(console, INSPECTION_EXIT),
        Err(error) => {
            let mut terminal = console;
            let _ = write!(terminal, "ABSD INSPECTION END unconfirmed: {error}\r\n");
            INSPECTION_REFUSED
        }
    };
    local_console::hold(console, hold_reason, Some(notice));
}

/// After a refused entry and confirmed service drain, grant only a private
/// terminal pair and read access to the same block handle. No worker or
/// session issuer. The reader repeats the guard assessment before login.
fn inspect_unfenced(console: Console, block: u64) -> Result<InspectionEnd, &'static str> {
    use absd_user::broker::{ROLE_BLOCK, ROLE_STDIN, ROLE_STDOUT, startup_record};
    if block == 0 {
        return Err("no block");
    }
    local_console::claim(console)?;
    console_lines::boundary(console)?;
    local_console::write_lines(
        console,
        b"\nABSD LOCAL MAINTENANCE: ABSD cannot tell if earlier writes have finished.\nRead-only login. Sign in to view files. Do not reinstall.\n",
    )
    .map_err(|_| "console")?;
    let flag = b"--local-read-only";
    let mut args = [0; 4 + b"--local-read-only".len()];
    args[..2].copy_from_slice(&1u16.to_le_bytes());
    args[2..4].copy_from_slice(&(flag.len() as u16).to_le_bytes());
    args[4..].copy_from_slice(flag);
    let roles = [(ROLE_STDIN, 1), (ROLE_BLOCK, 2), (ROLE_STDOUT, 3)];
    let mut msg = [0; 128];
    let n = startup_record(&mut msg, &roles, &args).ok_or("inspection record")?;
    let (start, send) = split_pipe(console)?;
    let (input, keys) = split_pipe(console)?;
    let (display, output) = split_pipe(console)?;
    let handles = [
        SpawnHandleCopy::new(start, RIGHT_READ),
        SpawnHandleCopy::new(input, RIGHT_READ),
        SpawnHandleCopy::new(block, RIGHT_READ),
        SpawnHandleCopy::new(output, RIGHT_WRITE),
        SpawnHandleCopy::console(console.raw(), RIGHT_WRITE),
    ];
    let child = spawn_many_copy(
        program::FILE_SERVER | absd_abi::syscall::SPAWN_NO_SPAWN,
        &handles,
    );
    let copies_closed = [start, input, output].map(close);
    // The runtime consumes the startup record through EOF. Close this
    // writer before waiting for any reply, including on a short write.
    let sent = child.and_then(|_| Pipe::from_raw(send).write_all(&msg[..n]));
    let closed = close(send);
    let result = (|| {
        sent.and(closed).map_err(|_| "inspection start")?;
        if copies_closed.iter().any(Result::is_err) {
            return Err("inspection pipe copies");
        }
        let mut buf = [0u8; 128];
        loop {
            match Pipe::from_raw(display).read_timeout(&mut buf, 1) {
                Ok(0) => break,
                Ok(n) => local_console::write_lines(console, &buf[..n])
                    .map_err(|_| "inspection display")?,
                Err(Error::Timeout) => {}
                Err(_) => return Err("inspection pipe"),
            }
            match console.read_timeout(&mut buf, 1) {
                Ok(n) if n > 0 => {
                    let sent = Pipe::from_raw(keys).write_timeout(&buf[..n], 10);
                    buf.fill(0);
                    if sent != Ok(n) {
                        return Err("inspection input");
                    }
                }
                Err(Error::Timeout) | Ok(_) => {}
                Err(_) => return Err("inspection keyboard"),
            }
        }
        Ok(())
    })();
    let relay_closed = close(keys).and(close(display));
    let joined = child.and_then(|child| {
        let joined = wait_timeout(Some(child), SERVED_RECOVERY_STOP_TICKS);
        if joined.is_err() {
            let _ = kill(child);
            let _ = wait_timeout(Some(child), SERVED_RECOVERY_STOP_TICKS);
        }
        joined
    });
    inspection_end(
        result.and(relay_closed.map_err(|_| "inspection relay close")),
        joined,
    )
}

/// The maintenance banner's reason before readiness. A file server that
/// refused writable entry exits with a status naming its guard assessment
/// (the details are on its own RECOVERY line); the worker then fails only
/// because it has no server, so the banner names the refusal instead.
fn pre_ready_hold_reason(reason: &'static str, fsd_status: Option<i64>) -> &'static str {
    match fsd_status {
        Some(s) if s == program::FSD_ENTRY_UNFENCED_STATUS as i64 => {
            "ABSD cannot tell if earlier writes have finished.\nKeep the disk offline and get help copying your files. Do not reinstall."
        }
        Some(s) if s == program::FSD_ENTRY_STATE_REFUSED_STATUS as i64 => {
            "ABSD could not verify the filesystem or its recovery records.\nKeep the disk offline and get help copying your files. Do not reinstall."
        }
        _ => reason,
    }
}

/// Best effort is measured here; a failed stop or wait never becomes a
/// fabricated drain claim. Kernel machine reset is the fallback boundary.
/// Returns the process's status when the wait joined an exit.
fn stop_served_process(console: Console, name: &str, handle: u64) -> Option<i64> {
    if handle == 0 {
        let mut line = LineBuffer::new();
        let _ = writeln!(
            line,
            "SERVED RECOVERY SERVICE name={name} state=already_reaped_or_absent"
        );
        let _ = external_line(console, &line);
        return None;
    }
    let child = Child::from_raw(handle);
    let Ok(identity) = info(Some(child)) else {
        let mut line = LineBuffer::new();
        let _ = writeln!(
            line,
            "SERVED RECOVERY SERVICE name={name} state=stale_handle"
        );
        let _ = external_line(console, &line);
        return None;
    };
    let stop = if identity.state == INFO_STATE_TERMINAL {
        Ok(())
    } else {
        kill(child)
    };
    let joined = wait_timeout(Some(child), SERVED_RECOVERY_STOP_TICKS);
    let mut line = LineBuffer::new();
    let _ = writeln!(
        line,
        "SERVED RECOVERY SERVICE name={name} pid={} stop={stop:?} wait={joined:?}",
        identity.pid
    );
    let _ = external_line(console, &line);
    joined.ok().map(outcome_status)
}

fn line_of(text: &str) -> LineBuffer {
    let mut line = LineBuffer::new();
    let _ = writeln!(line, "{text}");
    line
}

/// Init's machine handle (stop, restart, and recover rights) while its mode's policy
/// uses it; zero otherwise.
static mut MACHINE: u64 = 0;
/// A served boot (`fsd served`): no worker deadline, and the worker's exit
/// asks for a halt or a restart.
static mut SERVED: bool = false;
static mut LOCAL_FENCE: bool = false;
/// Set once `end_served` runs: from then on it has decided the outcome and
/// `recover_served` never runs.
static mut SERVED_END_DECIDED: bool = false;
/// The served worker's exit 0 (halt) or 98 (restart), recorded the moment
/// init reaps it, before anything else can fail.
static mut SERVED_REQUEST: Option<Outcome> = None;

static mut FSD_STOP_DEADLINE: Option<u64> = None;

fn fsd_stop_deadline() -> u64 {
    unsafe { FSD_STOP_DEADLINE }.unwrap_or_else(|| time().saturating_add(FSD_STOP_TICKS))
}

/// Retain the worker's lifecycle evidence before doing further I/O.
fn note_worker_outcome(outcome: Outcome) {
    if fsd_boot() && unsafe { FSD_STOP_DEADLINE }.is_none() {
        unsafe { FSD_STOP_DEADLINE = Some(time().saturating_add(FSD_STOP_TICKS)) };
    }
    if !served() {
        return;
    }
    unsafe { SERVED_WORKER_HANDLE = 0 };
    if LOGD_PRESENT {
        logd_stop_request();
    }
    // sshd, the channel's only other holder, has ended: release init's
    // ends so no pipe outlives the boot's accounting.
    service_channel_close();
    if matches!(
        outcome,
        Outcome::Exited(0) | Outcome::Exited(program::SERVED_WORKER_RESTART_STATUS)
    ) {
        unsafe { SERVED_REQUEST = Some(outcome) };
    }
}

fn served() -> bool {
    unsafe { SERVED }
}

/// The qualification deadline of a NIC worker, from the build or the
/// default hour.
fn net_wait_ticks() -> u64 {
    NET_WAIT_TICKS_BUILD
        .parse()
        .unwrap_or(NET_WAIT_TICKS_DEFAULT)
}

fn accounted_bootstrap(mode: u64) -> Result<(), &'static str> {
    if !FSD_ACCOUNTED {
        return Ok(());
    }
    if !matches!(
        mode,
        program::INIT_MODE_SERVED_FSD
            | program::INIT_MODE_SERVED_FSD_EXIT_TEST
            | program::INIT_MODE_SERVED_FSD_HANG_TEST
    ) {
        return Err("accounted profile startup mode");
    }
    let version = unsafe {
        absd_user::syscall3(
            absd_abi::syscall::SYS_FSD_ISSUER_MINT,
            0,
            0,
            absd_abi::syscall::FSD_BOOTSTRAP_V1 as u64,
        )
    };
    if version != absd_abi::syscall::FSD_BOOTSTRAP_V1 {
        return Err("accounted bootstrap negotiation");
    }
    Ok(())
}
fn service_pipe(console: Console, class: u64) -> Result<Pipe, Error> {
    if !FSD_ACCOUNTED {
        return Pipe::create();
    }
    let raw = unsafe {
        absd_user::syscall3(
            absd_abi::syscall::SYS_PIPE_CREATE,
            console.raw(),
            class,
            absd_abi::syscall::FSD_BOOTSTRAP_V1 as u64,
        )
    };
    if raw <= 0 {
        return Err(Error::from_code(if raw < 0 {
            raw
        } else {
            absd_abi::syscall::ERROR_INVALID
        }));
    }
    Ok(Pipe::from_raw(raw as u64))
}
fn split_pipe(console: Console) -> Result<(u64, u64), &'static str> {
    split_pipe_class(console, 0)
}
fn split_pipe_class(console: Console, class: u64) -> Result<(u64, u64), &'static str> {
    let both = service_pipe(console, class).map_err(|_| "fsd channel pipe")?;
    // Partial construction can recur on a replacement attempt. Leave no
    // extra reader, writer or pipe behind on a handle limit refusal.
    let reader = duplicate(both.raw(), RIGHT_READ).map_err(|_| {
        let _ = close(both.raw());
        "fsd channel reader"
    })?;
    let writer = duplicate(both.raw(), RIGHT_WRITE).map_err(|_| {
        let _ = close(reader);
        let _ = close(both.raw());
        "fsd channel writer"
    })?;
    close(both.raw()).map_err(|_| {
        let _ = close(reader);
        let _ = close(writer);
        "fsd channel split"
    })?;
    Ok((reader, writer))
}

// Init is the sole authority for these labels. The kernel checks the init
// role and its writable Console; service payload bytes never set metadata.
fn service_record(console: Console, pid: u64, service: u64, stream: u64, text: &[u8]) {
    // Bounded nonblocking append. Ring contention/loss is visible to readers.
    // A refused append was not written: say so once per (service, code).
    if let Err(code) = absd_user::kernel_log::append_service(
        console.raw(),
        pid,
        service,
        stream,
        &text[..text.len().min(256)],
    ) {
        let mut line = LineBuffer::new();
        let refusals = unsafe { &mut *core::ptr::addr_of_mut!(SERVICE_APPEND_REFUSALS) };
        if refusals.unreported(service, code, &mut line) {
            // Marked only once written: a failed console write is retried.
            if console
                .write_str(core::str::from_utf8(line.as_bytes()).unwrap_or(""))
                .is_ok()
            {
                refusals.reported(service, code);
            } else {
                refusals.failed_writes = refusals.failed_writes.saturating_add(1);
            }
        }
    }
}
static mut SERVICE_APPEND_REFUSALS: service_append::Refusals = service_append::Refusals::new();
// Close a settled capture even if a later publication step fails.
struct CapturedPipe(u64);
impl CapturedPipe {
    fn close(&mut self) {
        if self.0 != 0 {
            let _ = close(self.0);
            self.0 = 0;
        }
    }
}
impl Drop for CapturedPipe {
    fn drop(&mut self) {
        self.close();
    }
}
fn service_outcome(console: Console, pid: u64, service: u64, status: i64) {
    let mut text = LineBuffer::new();
    let _ = write!(text, "ended status={status}");
    service_record(console, pid, service, 3, text.as_bytes());
}
static mut SERVICE_DIAGNOSTICS: u64 = 0;
/// The kernel's read-only maintenance target grant (R9), until the `fsd`
/// flow has inspected and closed it.
static mut MAINTENANCE_TARGET: u64 = 0;
static mut LOGD_CHANNEL: (u64, u64) = (0, 0);
static mut LOGD_CHILD: u64 = 0;
static mut LOGD_PID: u64 = 0;
// Observation sequence only; exact child handles remain the lifecycle identity.
static mut LOGD_GENERATION: u64 = 0;
static mut LOGD_SPAWN_ERROR: Option<i64> = None;
static mut LOGD_INPUT: u64 = 0;
static mut LOGD_OUTPUT: u64 = 0;
static mut LOGD_CELL: u64 = 0;
static mut LOGD_BEAT: (u64, u64) = (0, 0);
static mut LOGD_COLLECT_PROBE: logd_policy::Collected = logd_policy::Collected::new();
static mut LOGD_UNKNOWN_REAP: logd_policy::ReapGuard = logd_policy::ReapGuard::new();
static mut LOGD_FAULT_AT: u64 = u64::MAX;
static mut LOGD_FAULT_INJECTED: bool = false;
static mut LOGD_POLICY: logd_policy::Policy = logd_policy::Policy::new();
// Every endpoint below is occurrence-owned; a refused spawn closes all copies.
struct LogdHandles([u64; 6]);
impl LogdHandles {
    fn keep(&mut self, handle: u64) {
        for h in &mut self.0 {
            if *h == handle {
                *h = 0;
            }
        }
    }
}
impl Drop for LogdHandles {
    fn drop(&mut self) {
        for h in self.0 {
            if h != 0 {
                let _ = close(h);
            }
        }
    }
}
fn logd_spawn(console: Console, initial: bool) -> Result<(), &'static str> {
    unsafe { LOGD_SPAWN_ERROR = None };
    use absd_user::broker::logd_startup_record;
    let mut owned = LogdHandles([0; 6]);
    let (sr, sw) = split_pipe(console)?;
    owned.0[0] = sr;
    owned.0[1] = sw;
    let (ir, iw) = split_pipe(console)?;
    owned.0[2] = ir;
    owned.0[3] = iw;
    let (or, ow) = split_pipe(console)?;
    owned.0[4] = or;
    owned.0[5] = ow;
    if unsafe { LOGD_CELL } == 0 {
        unsafe {
            LOGD_CELL = Cell::create(0).map_err(|_| "logd liveness cell")?.raw();
        }
    }
    let channel = unsafe { LOGD_CHANNEL };
    let copies = [
        SpawnHandleCopy::new(sr, RIGHT_READ),
        SpawnHandleCopy::new(ir, RIGHT_READ),
        SpawnHandleCopy::new(channel.0, RIGHT_WRITE),
        SpawnHandleCopy::new(channel.1, RIGHT_READ),
        SpawnHandleCopy::new(unsafe { SERVICE_DIAGNOSTICS }, RIGHT_READ),
        SpawnHandleCopy::new(unsafe { LOGD_CELL }, RIGHT_READ | RIGHT_WRITE),
        SpawnHandleCopy::console(ow, RIGHT_WRITE),
    ];
    let mut record = [0u8; 128];
    let length = if FSD_ACCOUNTED {
        absd_user::broker::logd_startup_record_args(&mut record, ACCOUNTED_CLIENT_ARGS)
    } else {
        logd_startup_record(&mut record)
    }
    .ok_or("logd startup record")?;
    if Pipe::from_raw(sw).write_all(&record[..length]).is_err() {
        return Err("logd startup write");
    }
    let selected = program::LOGD | absd_abi::syscall::SPAWN_NO_SPAWN;
    let child = if served() && initial {
        spawn_served_reserved(console, "logd", SERVED_LOGD_FRAMES, selected, &copies)
    } else {
        spawn_many_copy(selected, &copies)
    }
    .map_err(|error| {
        unsafe { LOGD_SPAWN_ERROR = Some(error.code()) };
        "logd spawn"
    })?;
    unsafe { LOGD_GENERATION = LOGD_GENERATION.saturating_add(1) };
    unsafe {
        (*core::ptr::addr_of_mut!(LOGD_POLICY)).spawned(time());
    }
    let pid = match info(Some(child)) {
        Ok(info) => info.pid,
        Err(_) => {
            let _ = kill(child);
            // Never retry while the created identity may still be live.
            let disposition = unsafe {
                (*core::ptr::addr_of_mut!(LOGD_UNKNOWN_REAP)).poll(|| {
                    wait_timeout(Some(child), 1000)
                        .map(|_| ())
                        .map_err(Error::code)
                })
            };
            if disposition == logd_policy::Reap::Confirmed {
                logd_ended(console, 0, -1);
            } else {
                unsafe {
                    LOGD_CHILD = child.raw();
                    (*core::ptr::addr_of_mut!(LOGD_POLICY)).stop();
                }
                service_record(
                    console,
                    getpid(),
                    3,
                    3,
                    if disposition == logd_policy::Reap::Quarantined {
                        logd_policy::QUARANTINED_NOTICE.as_bytes()
                    } else {
                        logd_policy::UNCONFIRMED_NOTICE.as_bytes()
                    },
                );
            }
            return Err("logd identity");
        }
    };
    let version = Cell::from_raw(unsafe { LOGD_CELL })
        .read()
        .map(|v| v.0)
        .unwrap_or(0);
    unsafe {
        LOGD_CHILD = child.raw();
        LOGD_PID = pid;
        LOGD_INPUT = iw;
        LOGD_OUTPUT = or;
        LOGD_BEAT = (version, time());
        LOGD_COLLECT_PROBE = logd_policy::Collected::new();
    }
    owned.keep(iw);
    owned.keep(or);
    if unsafe { (*core::ptr::addr_of!(LOGD_POLICY)).reporting() } {
        service_record(
            console,
            pid,
            3,
            3,
            b"started; exclusive private logger channel",
        );
    }
    Ok(())
}
// Kernel bootstrap authority closes at the unchanged stdout READY delivery.
// The one reserved attempt happens before init reads any worker output.
fn logd_bootstrap(console: Console) {
    let policy = unsafe { &mut *core::ptr::addr_of_mut!(LOGD_POLICY) };
    if policy.state != logd_policy::State::Dormant || !policy.begin(time()) {
        return;
    }
    if let Err(reason) = logd_spawn(console, true) {
        // Refuse only the logger. FSD/sshd boot continues, but this generation
        // never falls back to unreserved creation or retries retired admission.
        unsafe { (*core::ptr::addr_of_mut!(LOGD_POLICY)).stop() };
        let event = if unsafe { LOGD_CHILD } != 0 {
            "reserved start unconfirmed; child state unknown"
        } else {
            "reserved start refused; not running"
        };
        logd_problem(console, 1, event, reason, unsafe { LOGD_SPAWN_ERROR }, None);
    }
}
// The typed lifecycle ring always retains a bounded fact; physical notices
// stop when local startup capture closes and the terminal owns presentation.
// This does not claim live persistence or turn the observation number into authority.
fn logd_problem(
    console: Console,
    generation: u64,
    event: &str,
    reason: &str,
    code: Option<i64>,
    next: Option<u64>,
) {
    let mut line = LineBuffer::new();
    let _ = write!(
        line,
        "logd: {event}. service=logd generation={generation} error={reason:?} code="
    );
    match code {
        Some(code) => {
            let _ = write!(line, "{code}");
        }
        None => {
            let _ = write!(line, "unknown");
        }
    }
    let _ = write!(line, " next_backoff_ticks=");
    match next {
        Some(ticks) => {
            let _ = write!(line, "{ticks}");
        }
        None => {
            let _ = write!(line, "none");
        }
    }
    service_record(console, getpid(), 3, 3, line.as_bytes());
    if !local_console::startup_capture_closed() {
        let _ = writeln!(line);
        let _ = console_lines::frame(console, line.as_bytes());
    }
}
fn logd_output(console: Console) {
    let h = unsafe { LOGD_OUTPUT };
    if h == 0 {
        return;
    }
    let mut bytes = [0u8; 256];
    let read = Pipe::from_raw(h).read_timeout(&mut bytes, 1);
    if matches!(read, Ok(0)) || matches!(read, Err(error) if error != Error::Timeout) {
        let _ = console_lines::finish(console, console_lines::LOGD);
    }
    if let Ok(n) = read
        && n > 0
    {
        let collected = unsafe { (*core::ptr::addr_of_mut!(LOGD_COLLECT_PROBE)).push(&bytes[..n]) };
        if collected
            && unsafe { (*core::ptr::addr_of!(LOGD_POLICY)).state } == logd_policy::State::Running
        {
            let sustained = unsafe { (*core::ptr::addr_of_mut!(LOGD_POLICY)).collected(time()) };
            if sustained {
                let mut notice = LineBuffer::new();
                let _ = logd_policy::write_observation(
                    &mut notice,
                    false,
                    0,
                    unsafe { (*core::ptr::addr_of!(LOGD_POLICY)).restarts },
                    0,
                );
                service_record(console, getpid(), 3, 3, notice.as_bytes());
            }
            if LOGD_FAULT && !unsafe { LOGD_FAULT_INJECTED } {
                unsafe {
                    LOGD_FAULT_AT = time().saturating_add(20);
                }
            }
        }
        // Retain every bounded output read and R4 progress/fault handling.
        // Local presentation ownership gates only the physical rendering.
        service_record(console, unsafe { LOGD_PID }, 3, 1, &bytes[..n]);
        if !local_console::startup_capture_closed() {
            let _ = console_lines::forward(console, console_lines::LOGD, &bytes[..n]);
        }
    }
}
fn logd_release_streams(console: Console) {
    for _ in 0..8 {
        logd_output(console);
    }
    let _ = console_lines::finish(console, console_lines::LOGD);
    for h in unsafe { [LOGD_INPUT, LOGD_OUTPUT] } {
        if h != 0 {
            let _ = close(h);
        }
    }
    unsafe {
        LOGD_INPUT = 0;
        LOGD_OUTPUT = 0;
    }
}
fn logd_retry_notice(console: Console) {
    let policy = unsafe { &*core::ptr::addr_of!(LOGD_POLICY) };
    if policy.state == logd_policy::State::Exhausted {
        service_record(
            console,
            getpid(),
            3,
            3,
            logd_policy::EXHAUSTED_NOTICE.as_bytes(),
        );
    } else if policy.state == logd_policy::State::Backoff && policy.should_notice() {
        let mut text = LineBuffer::new();
        let _ = logd_policy::write_observation(
            &mut text,
            true,
            policy.unproductive,
            policy.restarts,
            policy.due.saturating_sub(time()),
        );
        service_record(console, getpid(), 3, 3, text.as_bytes());
    }
}
fn logd_ended(console: Console, pid: u64, status: i64) {
    if status != logd_policy::REATTACH_EXIT_STATUS
        || unsafe { (*core::ptr::addr_of!(LOGD_POLICY)).reporting() }
    {
        service_outcome(console, pid, 3, status);
    }
    unsafe {
        (*core::ptr::addr_of_mut!(LOGD_POLICY)).ended(time(), status);
    }
    let policy = unsafe { &*core::ptr::addr_of!(LOGD_POLICY) };
    let next =
        (policy.state == logd_policy::State::Backoff).then(|| policy.due.saturating_sub(time()));
    logd_problem(
        console,
        unsafe { LOGD_GENERATION },
        "generation ended",
        "child outcome",
        Some(status),
        next,
    );
    logd_retry_notice(console);
}
fn logd_step(console: Console) {
    #[cfg(absd_transport)]
    let quiet = transport::skip_empty(unsafe { LOGD_OUTPUT });
    #[cfg(not(absd_transport))]
    let quiet = false;
    if !quiet {
        logd_output(console);
    }
    if unsafe { LOGD_CHILD } != 0 {
        // Unknown/quarantined identity is owned by the bounded exact reaper;
        // no watchdog or fault path may act on that raw handle here.
        if unsafe { LOGD_PID } == 0 {
            return;
        }
        if LOGD_FAULT && !unsafe { LOGD_FAULT_INJECTED } && time() >= unsafe { LOGD_FAULT_AT } {
            unsafe {
                LOGD_FAULT_INJECTED = true;
            }
            service_record(
                console,
                unsafe { LOGD_PID },
                3,
                3,
                b"fault fixture: one kill requested after ready and flushed acquisition",
            );
            let result = kill(Child::from_raw(unsafe { LOGD_CHILD }));
            if result.is_err() {
                service_record(
                    console,
                    unsafe { LOGD_PID },
                    3,
                    3,
                    b"fault fixture: kill refused; no successful fault claimed",
                );
            }
        }
        let cell = Cell::from_raw(unsafe { LOGD_CELL });
        if let Ok((version, _)) = cell.read() {
            let (old, since) = unsafe { LOGD_BEAT };
            if version != old {
                unsafe {
                    LOGD_BEAT = (version, time());
                }
            } else if time().saturating_sub(since) > 5000 {
                service_record(
                    console,
                    unsafe { LOGD_PID },
                    3,
                    3,
                    b"liveness stale for 5000 ticks; watchdog kill requested",
                );
                if kill(Child::from_raw(unsafe { LOGD_CHILD })).is_err() {
                    service_record(
                        console,
                        unsafe { LOGD_PID },
                        3,
                        3,
                        b"watchdog kill refused; collector identity retained",
                    );
                }
                unsafe {
                    LOGD_BEAT = (old, time());
                }
            }
        }
        return;
    }
    // Cold startup waits for FSD/sshd readiness on the ordinary served path.
    if served() && !unsafe { SERVED_READY } {
        return;
    }
    if unsafe { (*core::ptr::addr_of_mut!(LOGD_POLICY)).begin(time()) }
        && let Err(reason) = logd_spawn(console, false)
    {
        // A post-spawn metadata/reap failure already owns its disposition.
        if unsafe { (*core::ptr::addr_of!(LOGD_POLICY)).state } != logd_policy::State::Starting {
            let policy = unsafe { &*core::ptr::addr_of!(LOGD_POLICY) };
            let next = (policy.state == logd_policy::State::Backoff)
                .then(|| policy.due.saturating_sub(time()));
            logd_problem(
                console,
                unsafe { LOGD_GENERATION },
                "replacement identity unavailable",
                reason,
                unsafe { LOGD_SPAWN_ERROR },
                next,
            );
            return;
        }
        let mut notice = LineBuffer::new();
        let _ = write!(notice, "init: logd start refused: {reason}");
        if unsafe { (*core::ptr::addr_of!(LOGD_POLICY)).reporting() } {
            service_record(console, getpid(), 3, 3, notice.as_bytes());
        }
        unsafe {
            (*core::ptr::addr_of_mut!(LOGD_POLICY)).refused(time());
        }
        let policy = unsafe { &*core::ptr::addr_of!(LOGD_POLICY) };
        logd_problem(
            console,
            unsafe { LOGD_GENERATION }.saturating_add(1),
            "replacement refused; not running",
            reason,
            unsafe { LOGD_SPAWN_ERROR },
            Some(policy.due.saturating_sub(time())),
        );
        logd_retry_notice(console);
    }
}
fn logd_stop_request() {
    unsafe {
        (*core::ptr::addr_of_mut!(LOGD_POLICY)).stop();
    }
    let h = unsafe { LOGD_INPUT };
    if h != 0 {
        let _ = close(h);
        unsafe {
            LOGD_INPUT = 0;
        }
    }
}
fn logd_finish(console: Console) -> Result<(), &'static str> {
    logd_stop_request();
    if unsafe { (*core::ptr::addr_of!(LOGD_UNKNOWN_REAP)).quarantined } {
        service_record(
            console,
            getpid(),
            3,
            3,
            logd_policy::QUARANTINED_NOTICE.as_bytes(),
        );
        return Err("logd child quarantined");
    }
    let handle = unsafe { LOGD_CHILD };
    let mut result = Ok(());
    if handle != 0 {
        let deadline = time().saturating_add(2000);
        loop {
            let reaped = remaining_wait(deadline, 1).and_then(|_| {
                logd_output(console);
                drain_fsd_logs(console, deadline)?;
                let ticks = remaining_wait(deadline, 1)?;
                wait_timeout(Some(Child::from_raw(handle)), ticks)
            });
            match reaped {
                Ok(outcome) => {
                    if time() > deadline {
                        result = Err("logd shutdown deadline");
                    }
                    service_outcome(console, unsafe { LOGD_PID }, 3, outcome_status(outcome));
                    break;
                }
                Err(Error::Timeout) if remaining_wait(deadline, 1).is_ok() => {}
                Err(error) if error != Error::Timeout && unsafe { LOGD_PID } == 0 => {
                    unsafe {
                        (*core::ptr::addr_of_mut!(LOGD_UNKNOWN_REAP)).poll(|| Err(error.code()));
                    }
                    service_record(
                        console,
                        getpid(),
                        3,
                        3,
                        logd_policy::QUARANTINED_NOTICE.as_bytes(),
                    );
                    return Err("logd exact wait refused");
                }
                Err(error) => {
                    let _ = kill(Child::from_raw(handle));
                    if let Err(error) = wait_timeout(Some(Child::from_raw(handle)), 1000) {
                        if unsafe { LOGD_PID } == 0 {
                            unsafe {
                                (*core::ptr::addr_of_mut!(LOGD_UNKNOWN_REAP))
                                    .poll(|| Err(error.code()));
                            }
                        }
                        service_record(
                            console,
                            unsafe { LOGD_PID },
                            3,
                            3,
                            if unsafe { (*core::ptr::addr_of!(LOGD_UNKNOWN_REAP)).quarantined } {
                                logd_policy::QUARANTINED_NOTICE.as_bytes()
                            } else {
                                logd_policy::UNCONFIRMED_NOTICE.as_bytes()
                            },
                        );
                        return Err("logd reap unconfirmed");
                    }
                    let (step, notice): (&str, &[u8]) = if error == Error::Timeout {
                        (
                            "logd shutdown deadline",
                            b"shutdown drain timed out; collector killed",
                        )
                    } else {
                        (
                            "logd exact wait refused",
                            b"shutdown wait refused; collector killed",
                        )
                    };
                    service_record(console, unsafe { LOGD_PID }, 3, 3, notice);
                    result = Err(step);
                    break;
                }
            }
        }
    }
    logd_release_streams(console);
    for h in unsafe { [LOGD_CHANNEL.0, LOGD_CHANNEL.1, LOGD_CELL] } {
        if h != 0 {
            let _ = close(h);
        }
    }
    unsafe {
        LOGD_CHILD = 0;
        LOGD_PID = 0;
        LOGD_CHANNEL = (0, 0);
        LOGD_CELL = 0;
    }
    result
}

static mut FSD_LOG_READERS: [u64; 2] = [0; 2];
static mut FSD_SERIAL_FAILED: bool = false;
static mut FSD_BUDGET_AGE: ServedAge = ServedAge::new();
fn drain_fsd_logs(console: Console, deadline: u64) -> Result<bool, Error> {
    // One transfer per stream per supervision pass prevents a flood from
    // monopolizing init. Service output never waits for filesystem writes.
    let mut idle = true;
    for (stream, handle) in unsafe { FSD_LOG_READERS }.into_iter().enumerate() {
        if handle == 0 {
            continue;
        }
        let ticks = remaining_wait(deadline, 1)?;
        let mut bytes = [0u8; 256];
        match Pipe::from_raw(handle).read_timeout(&mut bytes, ticks) {
            Ok(0) => {
                let _ = close(handle);
                if console_lines::finish(console, console_lines::FSD_STDOUT + stream).is_err() {
                    unsafe { FSD_SERIAL_FAILED = true };
                }
                unsafe { FSD_LOG_READERS[stream] = 0 };
            }
            Ok(count) => {
                idle = false;
                if stream == 0 {
                    unsafe { (*core::ptr::addr_of_mut!(FSD_BUDGET_AGE)).push(&bytes[..count]) };
                }
                service_record(
                    console,
                    unsafe { FSD_SERVER_PID },
                    2,
                    stream as u64 + 1,
                    &bytes[..count],
                );
                // Preserve anchored startup records without interleaving
                // other output into a partial FSD line. Runtime bytes remain
                // in the service journal after local presentation begins.
                if !local_console::startup_capture_closed()
                    && console_lines::forward(
                        console,
                        console_lines::FSD_STDOUT + stream,
                        &bytes[..count],
                    )
                    .is_err()
                {
                    unsafe { FSD_SERIAL_FAILED = true };
                }
            }
            Err(Error::Timeout) => {}
            Err(_) => {
                let _ = close(handle);
                if console_lines::finish(console, console_lines::FSD_STDOUT + stream).is_err() {
                    unsafe { FSD_SERIAL_FAILED = true };
                }
                unsafe { FSD_LOG_READERS[stream] = 0 };
            }
        }
    }
    Ok(idle
        && unsafe { !FSD_SERIAL_FAILED }
        && console_lines::source_boundary(console_lines::FSD_STDOUT)
        && console_lines::source_boundary(console_lines::FSD_STDERR))
}
fn finish_fsd_logs(console: Console) -> Result<(), &'static str> {
    // Pipe capacity is finite; sixteen transfers exceed both pipe buffers.
    // Two streams per pass, one requested tick and one scheduler tick each.
    const PASSES: u64 = 16;
    let deadline = time().saturating_add(PASSES * 2 * 2);
    let mut result = Ok(());
    for _ in 0..PASSES {
        if drain_fsd_logs(console, deadline).is_err() {
            result = Err("file server log drain deadline");
            break;
        }
    }
    for (i, handle) in unsafe { FSD_LOG_READERS }.into_iter().enumerate() {
        if handle != 0 {
            let _ = close(handle);
        }
        if console_lines::finish(console, console_lines::FSD_STDOUT + i).is_err() {
            unsafe { FSD_SERIAL_FAILED = true };
        }
        unsafe { FSD_LOG_READERS[i] = 0 };
    }
    if time() > deadline {
        return Err("file server log drain deadline");
    }
    result
}

fn outcome_status(outcome: Outcome) -> i64 {
    match outcome {
        Outcome::Exited(status) => status as i64,
        Outcome::Faulted { vector, .. } => -(vector as i64) - 1000,
        Outcome::Killed => -1,
    }
}

/// Starts the catalog's file server without the spawn right:
/// `[startup, block, (request, reply) per channel, liveness (served boots
/// only), stdout, stderr, diagnostics (without logd only), console]`, the
/// block handle read-write. Init captures stdout and stderr and forwards
/// startup lines to the serial log; the console is a copy of init's own.
fn spawn_file_server(
    console: Console,
    block: u64,
    server: &[(u64, u64); FSD_TOTAL_CHANNELS],
    fixture: FsdFixture,
    resume_local: bool,
) -> Result<(Child, u64), &'static str> {
    use absd_user::broker::{
        ROLE_BLOCK, ROLE_FS_REPLY, ROLE_FS_REQUEST, ROLE_LIVENESS, ROLE_STDERR, ROLE_STDOUT,
        startup_record,
    };
    if unsafe { FSD_SERVER_HANDLE } != 0 {
        return Err("previous file server child still owned");
    }
    // Refuse poisoned publication before allocating pipes or spawning a child.
    console_lines::start(console, console_lines::FSD_STDOUT)?;
    console_lines::start(console, console_lines::FSD_STDERR)?;
    let (startup_reader, startup_writer) = split_pipe(console)?;
    let startup_writer = Pipe::from_raw(startup_writer);
    let (stdout_reader, stdout_writer) = split_pipe(console)?;
    let (stderr_reader, stderr_writer) = split_pipe(console)?;
    let mut copies = [SpawnHandleCopy::new(0, 0); 7 + 2 * FSD_TOTAL_CHANNELS];
    let mut roles = [(0u8, 0u8); 5 + 2 * FSD_TOTAL_CHANNELS];
    copies[0] = SpawnHandleCopy::new(startup_reader, RIGHT_READ);
    copies[1] = SpawnHandleCopy::new(block, RIGHT_READ | RIGHT_WRITE);
    roles[0] = (ROLE_BLOCK, 1);
    let mut count = 2;
    let mut role_count = 1;
    for (request, reply) in server.iter() {
        copies[count] = SpawnHandleCopy::new(*request, RIGHT_READ);
        copies[count + 1] = SpawnHandleCopy::new(*reply, RIGHT_WRITE);
        roles[role_count] = (ROLE_FS_REQUEST, count as u8);
        roles[role_count + 1] = (ROLE_FS_REPLY, count as u8 + 1);
        count += 2;
        role_count += 2;
    }
    // Only a served boot's file server beats: the cell exists only there.
    let server_cell = unsafe { SERVED_LIVENESS_CELLS.1 };
    if server_cell != 0 {
        copies[count] = SpawnHandleCopy::new(server_cell, RIGHT_READ | RIGHT_WRITE);
        roles[role_count] = (ROLE_LIVENESS, count as u8);
        count += 1;
        role_count += 1;
    }
    for (handle, role) in [(stdout_writer, ROLE_STDOUT), (stderr_writer, ROLE_STDERR)] {
        copies[count] = SpawnHandleCopy::new(handle, RIGHT_WRITE);
        roles[role_count] = (role, count as u8);
        count += 1;
        role_count += 1;
    }
    // Normal FSD with a private logger has no local ring reader. Without
    // that logger its existing local Collector still consumes the ring.
    if !LOGD_PRESENT {
        copies[count] = SpawnHandleCopy::new(unsafe { SERVICE_DIAGNOSTICS }, RIGHT_READ);
        roles[role_count] = (absd_user::broker::ROLE_DIAGNOSTICS, count as u8);
        count += 1;
        role_count += 1;
    }
    copies[count] = SpawnHandleCopy::console(console.raw(), RIGHT_WRITE);
    count += 1;
    let selected = program::FILE_SERVER | absd_abi::syscall::SPAWN_NO_SPAWN;
    let spawned = if served() {
        spawn_served_reserved(
            console,
            "fsd",
            SERVED_FSD_FRAMES,
            selected,
            &copies[..count],
        )
    } else {
        spawn_many_copy(selected, &copies[..count])
    };
    // Retain the exact real child before any fallible startup delivery.
    if let Ok(child) = spawned.as_ref() {
        unsafe { FSD_SERVER_HANDLE = child.raw() };
    }
    close(startup_reader).map_err(|_| "fsd startup reader close")?;
    let child = spawned.map_err(|_| "file server spawn")?;
    let server_pid = info(Some(child)).map_err(|_| "file server identity")?.pid;
    unsafe { FSD_SERVER_PID = server_pid };
    let issuer = unsafe {
        absd_user::syscall3(
            absd_abi::syscall::SYS_FSD_ISSUER_MINT,
            console.raw(),
            child.raw(),
            if FSD_ACCOUNTED {
                absd_abi::syscall::FSD_BOOTSTRAP_V1 as u64
            } else {
                0
            },
        )
    };
    if issuer <= 0 {
        return Err("file server issuer grant");
    }
    close(stdout_writer).map_err(|_| "fsd stdout writer close")?;
    close(stderr_writer).map_err(|_| "fsd stderr writer close")?;
    unsafe { FSD_LOG_READERS = [stdout_reader, stderr_reader] };
    service_record(console, server_pid, 2, 3, b"started");
    let mut record = [0u8; 512];
    // The record, not the ELF's build-time argv, controls a kernel-started
    // file server. Only the named local VM modes pass a failure flag.
    const EXIT_FLAG: &[u8] = b"--qualification-exit-on-notice";
    const HANG_FLAG: &[u8] = b"--qualification-hang-on-notice";
    const _: () = assert!(HANG_FLAG.len() == EXIT_FLAG.len());
    let flag: &[u8] = match fixture {
        FsdFixture::None => b"",
        FsdFixture::ExitOnNotice => EXIT_FLAG,
        FsdFixture::HangOnNotice => HANG_FLAG,
    };
    // Only a kernel-checked local fence, successful read-only child and
    // local operator confirmation reach this private serving invocation.
    let fence: &[u8] = if resume_local {
        b"--resume-local"
    } else if unsafe { LOCAL_FENCE } {
        b"--checked-local"
    } else if served() {
        b"--storage-fence=none"
    } else {
        b""
    };
    let mut encoded = [0u8; 256];
    let mut length = 2;
    let mut argc = 0u16;
    let mut logger = LineBuffer::new();
    if LOGD_PRESENT {
        let _ = write!(logger, "--logger-channel={LOGD_CHANNEL_INDEX}");
    }
    // The inspector's channel is named to the server only in a boot the
    // kernel granted a target: the server prepares the report directory and
    // lets sessions mount it exactly then, so an ordinary boot's file server
    // starts as it did before the inspector existed (platform
    // docs/WRITABLE-ENTRY.md, "In-guest read-only inspection").
    let mut maintenance = LineBuffer::new();
    if MAINTENANCE_INSPECTOR_PRESENT && unsafe { MAINTENANCE_TARGET } != 0 {
        let _ = write!(maintenance, "--maintenance-channel={MAINTENANCE_CHANNEL}");
    }
    let mut standby = LineBuffer::new();
    if STANDBY_CHANNELS == 1 {
        let _ = write!(standby, "--standby-channel={STANDBY_CHANNEL}");
    }
    let mut issuer_arg = LineBuffer::new();
    let _ = write!(issuer_arg, "--escrow-issuer={issuer}");
    let mut budget_period = LineBuffer::new();
    if served() {
        let _ = write!(
            budget_period,
            "--recovery-budget-period={}",
            restart_budget::SERVED.period
        );
    }
    let leases: &[u8] = if FSD_ACCOUNTED {
        b"--fsd-leases=v1"
    } else {
        b""
    };
    for arg in [
        flag,
        fence,
        logger.as_bytes(),
        maintenance.as_bytes(),
        standby.as_bytes(),
        issuer_arg.as_bytes(),
        leases,
        budget_period.as_bytes(),
    ] {
        if arg.is_empty() {
            continue;
        }
        encoded[length..length + 2].copy_from_slice(&(arg.len() as u16).to_le_bytes());
        encoded[length + 2..length + 2 + arg.len()].copy_from_slice(arg);
        length += 2 + arg.len();
        argc += 1;
    }
    encoded[..2].copy_from_slice(&argc.to_le_bytes());
    let args = &encoded[..length];
    let length =
        startup_record(&mut record, &roles[..role_count], args).ok_or("fsd startup record")?;
    startup_writer
        .write_all(&record[..length])
        .map_err(|_| "fsd startup write")?;
    close(startup_writer.raw()).map_err(|_| "fsd startup close")?;
    Ok((child, server_pid))
}

/// The client ends of an `fsd` boot's channels until the worker has them;
/// zero otherwise.
static mut FSD_CLIENT: [(u64, u64); FSD_CHANNELS] = [(0, 0); FSD_CHANNELS];
/// The standby control pair's client ends until the worker has them.
static mut FSD_STANDBY_CLIENT: (u64, u64) = (0, 0);
/// The file server's PID in an `fsd` boot; zero otherwise.
static mut FSD_SERVER_PID: u64 = 0;
/// Init's original process handle is kept for a served failure boundary.
/// This does not grant init authority over adopted descendants.
static mut FSD_SERVER_HANDLE: u64 = 0;
/// The process handle originally returned for sshd. It is retained by init
/// for bounded stop attempts if the served generation fails.
static mut SERVED_WORKER_HANDLE: u64 = 0;
/// The served worker's pid, for operator service status only.
static mut SERVED_WORKER_PID: u64 = 0;
/// Only the captured SSH listener record proves this generation ready.
/// Pre-ready startup failure refuses automatic reset of a broken image.
static mut SERVED_READY: bool = false;
static mut SERVED_READY_PROBE: program::ServedReadyProbe = program::ServedReadyProbe::new();
/// The file server's status if it ended while the worker ran.
static mut FSD_SERVER_OUTCOME: Option<i64> = None;
/// The block handle init keeps through a served boot, regranted once to
/// the file server's finalize run at a completed orderly end.
static mut SERVED_BLOCK: u64 = 0;
/// The liveness cells of a served boot, `(sshd, file server)`: init's
/// original handles (all rights), created before either service starts
/// and released at the orderly end. Zero outside a served boot.
static mut SERVED_LIVENESS_CELLS: (u64, u64) = (0, 0);
/// The liveness judgment over those cells (docs/service-lifecycle-20261008/
/// LIVENESS.md); policy in `program::ServedLiveness`, readings from here.
static mut SERVED_LIVENESS: program::ServedLiveness = program::ServedLiveness::new();

/// The one fixed control argument a qualification served boot passes its
/// file server; ordinary served boots pass none (`program::INIT_MODE_*`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FsdFixture {
    None,
    ExitOnNotice,
    HangOnNotice,
}

/// Reads both liveness cells once the generation is ready and judges them.
/// `Err` names the unresponsive component, in the words `recover_served`
/// prints; the console line before it carries the idle counts. Before
/// readiness nothing is judged (pre-ready failures are refusals, never
/// resets), and the first reading after readiness only starts the clock.
fn check_served_liveness(console: Console) -> Result<(), &'static str> {
    let (worker, server) = unsafe { SERVED_LIVENESS_CELLS };
    if worker == 0 || server == 0 || !unsafe { SERVED_READY } {
        return Ok(());
    }
    let (sshd_version, _) = Cell::from_raw(worker)
        .read()
        .map_err(|_| "served liveness cell read")?;
    let (fsd_version, _) = Cell::from_raw(server)
        .read()
        .map_err(|_| "served liveness cell read")?;
    let now = time();
    // Init is the only task touching the judgment; a raw pointer avoids a
    // reference to mutable static data, as the readiness probe does.
    let judge = core::ptr::addr_of_mut!(SERVED_LIVENESS);
    if !unsafe { (*judge).started() } {
        unsafe { (*judge).start(now, sshd_version, fsd_version) };
        return Ok(());
    }
    match unsafe { (*judge).observe(now, sshd_version, fsd_version) } {
        program::LivenessVerdict::Live => Ok(()),
        program::LivenessVerdict::Gap { ticks } => {
            // Informational: a console write failure here must not become
            // a fault of the services.
            let mut line = LineBuffer::new();
            let _ = writeln!(line, "SERVED LIVENESS GAP ticks={ticks}");
            let _ = external_line(console, &line);
            Ok(())
        }
        program::LivenessVerdict::Stale {
            component,
            idle_ticks,
            sshd_idle_ticks,
            fsd_idle_ticks,
        } => {
            let mut line = LineBuffer::new();
            let _ = writeln!(
                line,
                "SERVED LIVENESS STALE component={} idle_ticks={idle_ticks} bound={} {}={sshd_idle_ticks} fsd_idle_ticks={fsd_idle_ticks}",
                component.name(),
                program::SERVED_LIVENESS_TICKS,
                program::WORKER_IDLE_FIELD
            );
            let _ = external_line(console, &line);
            Err(component.unresponsive_reason())
        }
    }
}

/// Releases init's liveness cells once both services are gone (the
/// orderly end), so the end-of-boot accounting finds no cell. The services'
/// copies went with their processes.
fn close_served_liveness() {
    let (worker, server) = unsafe { SERVED_LIVENESS_CELLS };
    unsafe { SERVED_LIVENESS_CELLS = (0, 0) };
    for handle in [worker, server] {
        if handle != 0 {
            let _ = close(handle);
        }
    }
}

fn fsd_boot() -> bool {
    unsafe { FSD_SERVER_PID != 0 }
}

/// The exclusive-writer rule holds only if nothing the worker started outlives
/// it: a descendant could still hold the read-write block handle. Orphans
/// come to init, so init reaps any that have ended and refuses to go on while
/// one is alive.
fn no_live_descendant(deadline: u64) -> Result<(), &'static str> {
    loop {
        let ticks = remaining_wait(deadline, 1).map_err(|_| "external workload deadline")?;
        match wait_timeout(None, ticks) {
            Err(Error::NoChild) if time() <= deadline => return Ok(()),
            Err(Error::NoChild) => return Err("external workload deadline"),
            Ok(_) => {}
            Err(Error::Timeout) => return Err("durable worker left a live descendant"),
            Err(_) => return Err("durable descendant check"),
        }
    }
}

/// After the durable worker has exited, init still holds the block handle and
/// gives the reader a new handle to the same device with read rights only:
/// the reader's authority is strictly less than the worker's, and the kernel,
/// not the reader, refuses any write through it.
fn run_reader(console: Console, block: u64, step: u64) -> Result<(), &'static str> {
    let reader_block = duplicate(block, RIGHT_READ).map_err(|_| "reader block handle")?;
    let step_cell = Cell::create(step).map_err(|_| "reader step cell")?;
    let extra = [
        SpawnHandleCopy::new(reader_block, RIGHT_READ),
        SpawnHandleCopy::new(step_cell.raw(), RIGHT_READ),
    ];
    let outcome = run_external_with(
        console,
        false,
        program::EXTERNAL_READER,
        &extra,
        EXTERNAL_READER_INPUT,
        Party::Reader,
        None,
    );
    close(step_cell.raw()).map_err(|_| "reader step cell close")?;
    close(reader_block).map_err(|_| "reader block handle close")?;
    match outcome? {
        Outcome::Exited(0) => Ok(()),
        _ => Err("durable reader outcome"),
    }
}

fn run_external(console: Console, live: bool) -> Result<(), &'static str> {
    match run_external_with(
        console,
        live,
        program::EXTERNAL_WORKLOAD,
        &[],
        EXTERNAL_INPUT,
        Party::Plain,
        None,
    )? {
        Outcome::Exited(0) => Ok(()),
        _ => Err("external workload outcome"),
    }
}

/// Who a workload child is. Durable workers and the reader continue the
/// captured output stream rather than restarting it, and report their
/// outcomes on the console so a host can see every process of the boot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Party {
    Plain,
    Worker(u64),
    Reader,
}

fn external_outcome_line(
    console: Console,
    party: Party,
    child_pid: u64,
    outcome: Outcome,
) -> Result<(), &'static str> {
    let status = match outcome {
        Outcome::Exited(status) => status as i64,
        Outcome::Faulted { vector, .. } => -(vector as i64) - 1000,
        Outcome::Killed => -1,
    };
    match party {
        Party::Plain => {
            let mut line = LineBuffer::new();
            let _ = writeln!(
                line,
                "EXTERNAL WORKLOAD OUTCOME pid={child_pid} status={status}"
            );
            external_line(console, &line)?;
        }
        Party::Worker(generation) => {
            let mut line = LineBuffer::new();
            let _ = writeln!(
                line,
                "DURABLE WORKER OUTCOME generation={generation} pid={child_pid} status={status}"
            );
            external_line(console, &line)?;
        }
        Party::Reader => {
            let mut line = LineBuffer::new();
            let _ = writeln!(
                line,
                "DURABLE READER OUTCOME pid={child_pid} status={status}"
            );
            external_line(console, &line)?;
        }
    }
    Ok(())
}

/// Runs one workload child to completion, feeding it `input`, and returns
/// its outcome.
fn external_wait_ticks(party: Party, batch: bool) -> u64 {
    if batch {
        return BATCH_WAIT_TICKS;
    }
    let worker = matches!(party, Party::Worker(_));
    let nic_ticks = (worker && !served() && worker_nic() != 0).then(net_wait_ticks);
    format_deadline::select(
        EXTERNAL_WAIT_TICKS,
        FORMAT_IMPORT,
        worker,
        served(),
        nic_ticks,
    )
}

fn run_external_with(
    console: Console,
    live: bool,
    selected: u64,
    extra: &[SpawnHandleCopy],
    input_bytes: &[u8],
    party: Party,
    workload_deadline: Option<u64>,
) -> Result<Outcome, &'static str> {
    if served()
        && local_console::enabled()
        && matches!(party, Party::Worker(_))
        && (live || !input_bytes.is_empty())
    {
        return Err("local console requires exclusive live physical input and empty fixture input");
    }
    let input = service_pipe(console, 0).map_err(|_| "external input pipe")?;
    let input_reader = duplicate(input.raw(), RIGHT_READ).map_err(|_| "external input reader")?;
    let input_writer =
        Pipe::from_raw(duplicate(input.raw(), RIGHT_WRITE).map_err(|_| "external input writer")?);
    close(input.raw()).map_err(|_| "external input split")?;

    let output = service_pipe(console, 0).map_err(|_| "external output pipe")?;
    let output_reader =
        Pipe::from_raw(duplicate(output.raw(), RIGHT_READ).map_err(|_| "external output reader")?);
    let output_writer =
        duplicate(output.raw(), RIGHT_WRITE).map_err(|_| "external output writer")?;
    close(output.raw()).map_err(|_| "external output split")?;

    if extra.len() > 2 {
        return Err("external extra handles");
    }
    let brokered = matches!(party, Party::Worker(_)) && broker::enabled();
    // A worker that holds the NIC is told so by a startup record, even
    // without a broker channel.
    // So is the external worker of a durable boot, whose record names the
    // stop-only machine handle init grants it.
    let recorded = brokered
        || (matches!(party, Party::Worker(_))
            && (worker_nic() != 0 || fsd_boot() || selected == program::EXTERNAL_WORKLOAD));
    let mut terminal = if served() && local_console::enabled() && matches!(party, Party::Worker(_))
    {
        Some(if FSD_ACCOUNTED {
            local_console::Terminal::new_with(|| {
                service_pipe(console, 0).map_err(|_| "local terminal pipe")
            })?
        } else {
            local_console::Terminal::new()?
        })
    } else {
        None
    };
    if let Some(terminal) = terminal.as_mut()
        && !safe_mode()
    {
        terminal.enable_graphics(|| split_pipe(console))?;
    }
    let local_writer = terminal.as_ref().map_or(0, |terminal| terminal.writer());
    let graphics = terminal
        .as_ref()
        .map_or([0; 3], local_console::Terminal::graphics_grants);
    let (stderr_reader, stderr_writer) = if recorded && fsd_boot() {
        split_pipe(console)?
    } else {
        (0, output_writer)
    };
    let mut stderr_guard = CapturedPipe(stderr_reader);
    let execute_memory = selected == program::EXTERNAL_WORKLOAD && input_bytes == b"exec-memory\n";
    #[cfg(feature = "runtime-memory-smp")]
    let runtime_copies =
        runtime_memory_protocol::runtime_launch_requested(input_bytes).then(|| {
            runtime_memory_protocol::external_manager_copies(
                SpawnHandleCopy::new(input_reader, RIGHT_READ),
                output_writer,
            )
        });
    #[cfg(not(feature = "runtime-memory-smp"))]
    let runtime_copies: Option<[SpawnHandleCopy; 4]> = None;
    let child = if recorded {
        spawn_worker_brokered(
            console,
            selected,
            input_reader,
            extra,
            output_writer,
            stderr_writer,
            local_writer,
            graphics,
            execute_memory,
        )?
    } else if let Some(copies) = runtime_copies {
        spawn_many_copy(selected, &copies).map_err(|_| "runtime manager spawn")?
    } else {
        let mut copies = [SpawnHandleCopy::new(0, 0); 5];
        copies[0] = SpawnHandleCopy::new(input_reader, RIGHT_READ);
        copies[1..1 + extra.len()].copy_from_slice(extra);
        copies[1 + extra.len()] = SpawnHandleCopy::console(output_writer, RIGHT_WRITE);
        let mut count = 2 + extra.len();
        if execute_memory {
            copies[count] = SpawnHandleCopy::execute_memory();
            count += 1;
        }
        spawn_many_copy(selected, &copies[..count]).map_err(|_| "external workload spawn")?
    };
    let mut reaped_worker = None;
    let mut writer_open = true;
    macro_rules! abort_worker {
        () => {
            external_abort_outcome(
                console,
                child,
                input_writer,
                writer_open,
                output_reader,
                &mut stderr_guard,
                reaped_worker,
            )
        };
    }
    if let Some(terminal) = terminal.as_mut() {
        terminal.spawned();
    }
    if served() && matches!(party, Party::Worker(_)) {
        unsafe { SERVED_WORKER_HANDLE = child.raw() };
    }
    let setup = (|| {
        close(input_reader).map_err(|_| "external parent input reader")?;
        close(output_writer).map_err(|_| "external parent output writer")?;
        if stderr_writer != 0 && stderr_writer != output_writer {
            close(stderr_writer).map_err(|_| "external stderr writer close")?;
        }
        info(Some(child))
            .map(|info| info.pid)
            .map_err(|_| "external child identity")
    })();
    let child_pid = match setup {
        Ok(pid) => pid,
        Err(error) => {
            abort_worker!();
            return Err(error);
        }
    };
    if fsd_boot() {
        service_record(console, child_pid, 1, 3, b"started");
    }
    if LOGD_PRESENT && fsd_boot() && matches!(party, Party::Worker(_)) {
        // This function has not read worker stdout/stderr yet. A logger refusal
        // is terminal only for logd; boot and the worker continue normally.
        logd_bootstrap(console);
    }
    if matches!(party, Party::Plain | Party::Worker(1))
        && console_lines::frame(console, b"EXTERNAL OUTPUT BEGIN encoding=hex\n").is_err()
    {
        abort_worker!();
        return Err("external output begin");
    }
    let publication = match party {
        Party::Plain => Ok(()),
        Party::Worker(generation) => {
            let mut line = LineBuffer::new();
            let _ = writeln!(
                line,
                "DURABLE WORKER GENERATION generation={generation} pid={child_pid}"
            );
            external_line(console, &line)
        }
        Party::Reader => {
            let mut line = LineBuffer::new();
            let _ = writeln!(line, "DURABLE READER START pid={child_pid} rights=read");
            external_line(console, &line)
        }
    };
    if let Err(error) = publication {
        abort_worker!();
        return Err(error);
    }

    let served_worker = matches!(party, Party::Worker(_)) && served();
    let batch = !live && input_bytes == BATCH_INPUT_SELECTOR;
    let deadline = workload_deadline
        .unwrap_or_else(|| time().saturating_add(external_wait_ticks(party, batch)));
    // A server worker (NIC, no broker) starts programs itself, and their
    // descendants outlive them (no process-tree kill): init adopts those
    // and must reap them while the worker runs, or each one keeps a
    // process-table entry for the rest of the boot.
    let reaps_orphans = matches!(party, Party::Worker(_))
        && (worker_nic() != 0 || fsd_boot())
        && !broker::enabled();
    #[cfg(absd_transport)]
    let mut ssh_watch = transport::Watch::new();
    let mut next_orphan_reap = 0u64;
    let mut worker_end_tick: Option<u64> = None;
    let mut batch_bytes = [0u8; 1024];
    let (mut batch_start, mut batch_end) = (0, 0);
    let mut input_offset = 0usize;
    let mut worker_output =
        worker_console::Output::new(console, unsafe { EXTERNAL_OUTPUT_OFFSET }, unsafe {
            EXTERNAL_OUTPUT_DIGEST
        });
    let mut output_eof = false;
    let mut input_error = None;
    let mut input_closed_tick: Option<u64> = None;
    if live {
        match receive_live_input(console, input_writer, deadline) {
            Ok(received) => {
                input_offset = received;
                writer_open = false;
            }
            Err(LiveInputError::ReaderClosed) => {
                if close(input_writer.raw()).is_err() {
                    abort_worker!();
                    return Err("external live input close");
                }
                writer_open = false;
                input_error = Some("external live pipe write");
                input_closed_tick = Some(time());
            }
            Err(LiveInputError::Failed(error)) => {
                abort_worker!();
                return Err(error);
            }
        }
    }
    let mut stderr_open = stderr_reader != 0;
    while !output_eof || stderr_open {
        // Readiness observed in the preceding pass must be followed by an
        // actual drain of FSD's already-published startup records.
        let mut turn_deadline = deadline;
        if served_worker {
            for end in worker_end_tick.into_iter().chain(input_closed_tick) {
                turn_deadline =
                    turn_deadline.min(end.saturating_add(SERVED_POST_WORKER_OUTPUT_TICKS));
            }
        }
        // Only omit empty reads during normal service. Startup must
        // establish its own stream boundaries and final drains must wait.
        #[cfg(absd_transport)]
        let quiet = served_worker
            && !batch
            && reaped_worker.is_none()
            && (terminal.is_none() || local_console::startup_capture_closed())
            && unsafe { FSD_LOG_READERS }
                .into_iter()
                .all(transport::skip_empty);
        #[cfg(not(absd_transport))]
        let quiet = false;
        let fsd_idle = !quiet && drain_fsd_logs(console, turn_deadline) == Ok(true);
        if let Some(terminal) = terminal.as_mut()
            && external_worker_startup(
                console,
                terminal,
                &mut worker_output,
                input_writer,
                fsd_idle,
            )
            .is_err()
        {
            abort_worker!();
            return Err("external startup publication");
        }
        if LOGD_PRESENT && fsd_boot() {
            logd_step(console);
        }
        if served_worker && reaped_worker.is_none() {
            service_control_step(
                console,
                #[cfg(absd_transport)]
                ssh_watch.as_mut(),
            );
        }
        if served_worker {
            publish_init_status(&InitServices(console, None));
        }
        #[cfg(absd_transport)]
        let read_stderr =
            stderr_open && (batch || output_eof || !transport::skip_empty(stderr_reader));
        #[cfg(not(absd_transport))]
        let read_stderr = stderr_open;
        if read_stderr {
            let mut bytes = [0u8; 256];
            match remaining_wait(turn_deadline, 1)
                .and_then(|ticks| Pipe::from_raw(stderr_reader).read_timeout(&mut bytes, ticks))
            {
                Ok(0) => {
                    if worker_output.finish_stream(1).is_err() {
                        abort_worker!();
                        return Err("external stderr frame");
                    }
                    stderr_open = false;
                }
                Ok(n) => {
                    if fsd_boot() {
                        service_record(console, child_pid, 1, 2, &bytes[..n]);
                    }
                    // Preserve serial framing and readiness observation for
                    // sshd's existing stderr diagnostics.
                    if external_worker_chunk(
                        console,
                        terminal.as_mut(),
                        &mut worker_output,
                        1,
                        &bytes[..n],
                        turn_deadline,
                    )
                    .is_err()
                    {
                        abort_worker!();
                        return Err("external stderr frame");
                    }
                    if served() {
                        observe_served_ready(&bytes[..n]);
                    }
                }
                Err(Error::Timeout) => {}
                Err(_) => {
                    if worker_output.read_error_stream(1).is_err() {
                        abort_worker!();
                        return Err("external stderr frame");
                    }
                    stderr_open = false;
                }
            }
        }
        // A closed input reader does not close its independent output pipe.
        // Retain the worker while draining it. Served workers have no general
        // deadline, so reuse their existing failed-output bound for this case.
        if served()
            && input_closed_tick.is_some_and(|closed| {
                time() >= closed.saturating_add(SERVED_POST_WORKER_OUTPUT_TICKS)
            })
        {
            let outcome = abort_worker!();
            external_outcome_line(console, party, child_pid, outcome)?;
            return Err("served worker output held after input closure");
        }
        if served()
            && worker_end_tick.is_some_and(|ended| {
                time() >= ended.saturating_add(SERVED_POST_WORKER_OUTPUT_TICKS)
            })
        {
            abort_worker!();
            return Err("served worker output held after exit");
        }
        if brokered && let Err(error) = broker::service(console, turn_deadline) {
            abort_worker!();
            return Err(error);
        }
        if time() >= deadline {
            let outcome = abort_worker!();
            if input_error.is_some() {
                external_outcome_line(console, party, child_pid, outcome)?;
            }
            return Err("external workload deadline");
        }
        if reaps_orphans && reaped_worker.is_none() && time() >= next_orphan_reap {
            next_orphan_reap = time().saturating_add(ORPHAN_REAP_TICKS);
            match reap_adopted_orphans(console, child_pid, turn_deadline.min(next_orphan_reap)) {
                Ok(worker) => {
                    if let Some(outcome) = worker {
                        let ended = time();
                        worker_end_tick = Some(ended);
                        if served_worker {
                            turn_deadline = turn_deadline
                                .min(ended.saturating_add(SERVED_POST_WORKER_OUTPUT_TICKS));
                        }
                        note_worker_outcome(outcome);
                    }
                    reaped_worker = worker;
                }
                Err(error) => {
                    abort_worker!();
                    return Err(error);
                }
            }
            // The liveness judgment rides the same cadence while the worker
            // runs: a service whose cell stopped moving is a fault during
            // service, routed exactly as an exit would be.
            if served()
                && reaped_worker.is_none()
                && let Err(error) = check_served_liveness(console)
            {
                abort_worker!();
                return Err(error);
            }
        }
        #[cfg(absd_transport)]
        if reaped_worker.is_none()
            && let Some(watch) = ssh_watch.as_mut()
        {
            if let Err(reason) = watch.poll(console) {
                abort_worker!();
                return Err(reason);
            }
            #[cfg(feature = "fault-qualification")]
            if terminal
                .as_mut()
                .is_some_and(local_console::Terminal::take_transport_fault)
            {
                watch.inject_transport_fault(console);
            }
        }
        if batch && writer_open && batch_start == batch_end {
            match remaining_wait(turn_deadline, 2)
                .and_then(|ticks| console.read_timeout(&mut batch_bytes, ticks))
            {
                Ok(0) => {
                    if close(input_writer.raw()).is_err() {
                        abort_worker!();
                        return Err("batch input close");
                    }
                    writer_open = false;
                }
                Ok(count) => {
                    batch_start = 0;
                    batch_end = count;
                }
                Err(_) => {
                    abort_worker!();
                    return Err("batch input read");
                }
            }
        }
        if batch && writer_open {
            match remaining_wait(turn_deadline, 2).and_then(|ticks| {
                input_writer.write_timeout(&batch_bytes[batch_start..batch_end], ticks)
            }) {
                Ok(written) if written != 0 => batch_start += written,
                Err(Error::Timeout) => {}
                _ => {
                    abort_worker!();
                    return Err("batch input write");
                }
            }
        } else if !live && writer_open && input_offset < input_bytes.len() {
            let end = (input_offset + 256).min(input_bytes.len());
            match remaining_wait(turn_deadline, 2).and_then(|ticks| {
                input_writer.write_timeout(&input_bytes[input_offset..end], ticks)
            }) {
                Ok(0) => {
                    abort_worker!();
                    return Err("external zero input write");
                }
                Ok(written) => input_offset += written,
                Err(Error::Timeout) => {}
                Err(Error::BrokenPipe) => {
                    if close(input_writer.raw()).is_err() {
                        abort_worker!();
                        return Err("external input eof");
                    }
                    writer_open = false;
                    input_error = Some("external input write");
                    let closed = time();
                    input_closed_tick = Some(closed);
                    if served_worker {
                        turn_deadline = turn_deadline
                            .min(closed.saturating_add(SERVED_POST_WORKER_OUTPUT_TICKS));
                    }
                }
                Err(_) => {
                    abort_worker!();
                    return Err("external input write");
                }
            }
        } else if !live && writer_open && terminal.is_none() {
            if close(input_writer.raw()).is_err() {
                abort_worker!();
                return Err("external input eof");
            }
            writer_open = false;
        }

        if batch
            && writer_open
            && absd_user::wait_readable(
                &[output_reader.raw()],
                absd_abi::syscall::WAIT_READABLE_POLL,
            ) == Ok(0)
        {
            continue;
        }
        // Share the existing bounded stdout wait with the relay. No
        // bytes consumed on wake. Always service stdout first if ready.
        #[cfg(absd_transport)]
        if served_worker
            && !batch
            && reaped_worker.is_none()
            && !output_eof
            && let Some([commands, events]) = transport::idle_inputs()
            && let Ok(ticks) = remaining_wait(turn_deadline, 2)
        {
            match absd_user::wait_readable(&[output_reader.raw(), commands, events], ticks) {
                Ok(mask) if mask & 1 == 0 => continue,
                Err(Error::Timeout) => continue,
                _ => {} // Ready stdout or an unsupported wait: use the original read.
            }
        }
        let mut output = [0u8; 96];
        match remaining_wait(turn_deadline, 2)
            .and_then(|ticks| output_reader.read_timeout(&mut output, ticks))
        {
            Ok(0) => {
                if worker_output.finish_stream(0).is_err() {
                    abort_worker!();
                    return Err("external output frame");
                }
                output_eof = true;
            }
            Ok(count) => {
                if fsd_boot() {
                    service_record(console, child_pid, 1, 1, &output[..count]);
                }
                if external_worker_chunk(
                    console,
                    terminal.as_mut(),
                    &mut worker_output,
                    0,
                    &output[..count],
                    turn_deadline,
                )
                .is_err()
                {
                    abort_worker!();
                    return Err("external output frame");
                }
                if served() && input_error.is_none() {
                    observe_served_ready(&output[..count]);
                }
            }
            Err(Error::Timeout) => {}
            Err(_) => {
                abort_worker!();
                return Err("external output read");
            }
        }
    }
    if (writer_open && terminal.is_none()) || (!live && !batch && input_offset != input_bytes.len())
    {
        input_error.get_or_insert("external input incomplete");
    }
    if writer_open && terminal.is_none() && reaped_worker.is_none() {
        // Output EOF with incomplete input still refuses the stream. End the
        // worker before closing this writer: otherwise EOF could make a
        // refused enrollment stream look complete to a live reader.
        let _ = kill(child);
        match remaining_wait(deadline, 500).and_then(|ticks| wait_timeout(Some(child), ticks)) {
            Ok(outcome) => {
                note_worker_outcome(outcome);
                reaped_worker = Some(outcome);
            }
            Err(_) => {
                abort_worker!();
                return Err("external workload outcome");
            }
        }
    }
    if writer_open {
        if close(input_writer.raw()).is_err() {
            abort_worker!();
            return Err("external input eof");
        }
        writer_open = false;
    }
    let outcome = match reaped_worker {
        Some(outcome) => outcome,
        None => {
            match remaining_wait(deadline, 500).and_then(|ticks| wait_timeout(Some(child), ticks)) {
                Ok(outcome) => {
                    note_worker_outcome(outcome);
                    outcome
                }
                Err(_) => {
                    abort_worker!();
                    return Err("external workload outcome");
                }
            }
        }
    };
    if served_worker {
        publish_init_status(&InitServices(console, None));
    }
    if brokered {
        // Send any pending exit replies before run_durable retires the tree.
        // The worker's exact outcome has already been collected here.
        broker::service(console, deadline)?;
    }
    close(output_reader.raw()).map_err(|_| "external output close")?;
    worker_output.finish()?;
    let (output_offset, digest) = worker_output.position();
    unsafe {
        EXTERNAL_OUTPUT_OFFSET = output_offset;
        EXTERNAL_OUTPUT_DIGEST = digest;
    }
    if fsd_boot() {
        let mut lifecycle = LineBuffer::new();
        let _ = write!(lifecycle, "ended status={}", outcome_status(outcome));
        service_record(console, child_pid, 1, 3, lifecycle.as_bytes());
        // The final NIC stop runs after the journal closes. Leave the
        // operator a boot-scoped notice without predicting the stop result.
        if served_worker
            && matches!(
                outcome,
                Outcome::Exited(0 | program::SERVED_WORKER_RESTART_STATUS)
            )
            && worker_nic() != 0
            && let Ok(info) = absd_user::Nic::from_raw(worker_nic()).info()
            && info.backend == absd_abi::nic::NIC_BACKEND_E1000
            && info.flags & absd_abi::nic::NIC_FLAG_DISABLED == 0
        {
            service_record(
                console,
                child_pid,
                1,
                3,
                b"E1000 stop pending, DMA drain unconfirmed",
            );
        }
    }
    external_outcome_line(console, party, child_pid, outcome)?;
    // Preserve continuation: a nonzero worker can be replaced, or followed
    // by a durable reader. Served recovery can also continue its stream.
    // An ordinary input refusal returns Err, preventing those continuations.
    if let Some(error) = input_error {
        if served() {
            return Err(error);
        }
    } else if outcome != Outcome::Exited(0)
        || (matches!(party, Party::Worker(_)) && EXTERNAL_READER_PRESENT)
    {
        return Ok(outcome);
    }

    external_output_end(console, terminal.is_some(), output_offset, digest)?;
    match input_error {
        Some(error) => Err(error),
        None => Ok(outcome),
    }
}

/// The NIC handle a `net` durable boot's worker receives; zero otherwise.
static mut WORKER_NIC: u64 = 0;

/// Reaps every ended child init has adopted, without waiting for live
/// ones. Wait-any can also return the worker itself once it has ended;
/// its outcome is handed back so the caller does not wait for it again.
///
/// The file server stops when the worker, its control channel's last
/// writer, has exited; both can be waiting to be reaped at once, and
/// wait-any may return the server first. So a server that ended fails the
/// boot only if no ended worker follows it: the worker is still running.
fn reap_adopted_orphans(
    console: Console,
    worker_pid: u64,
    deadline: u64,
) -> Result<Option<Outcome>, &'static str> {
    if LOGD_PRESENT && unsafe { LOGD_CHILD } != 0 && unsafe { LOGD_PID } == 0 {
        let Ok(ticks) = remaining_wait(deadline, 1) else {
            return Ok(None);
        };
        let already_quarantined = unsafe { (*core::ptr::addr_of!(LOGD_UNKNOWN_REAP)).quarantined };
        let disposition = unsafe {
            (*core::ptr::addr_of_mut!(LOGD_UNKNOWN_REAP)).poll(|| {
                wait_timeout(Some(Child::from_raw(LOGD_CHILD)), ticks)
                    .map(|_| ())
                    .map_err(Error::code)
            })
        };
        match disposition {
            logd_policy::Reap::Confirmed => {
                service_record(console,getpid(),3,3,b"Retained logger child reaped by exact handle. PID unavailable; replacement remains stopped.");
                unsafe {
                    LOGD_CHILD = 0;
                }
            }
            logd_policy::Reap::Pending => return Ok(None),
            logd_policy::Reap::Quarantined if !already_quarantined => {
                service_record(
                    console,
                    getpid(),
                    3,
                    3,
                    logd_policy::QUARANTINED_NOTICE.as_bytes(),
                );
                unsafe {
                    (*core::ptr::addr_of_mut!(LOGD_POLICY)).stop();
                }
            }
            logd_policy::Reap::Quarantined => {}
        }
    }
    let mut server_ended = false;
    loop {
        let result = remaining_wait(deadline, 1).and_then(wait_any_timeout);
        match result {
            Ok(result) if LOGD_PRESENT && result.pid == unsafe { LOGD_PID } => {
                logd_release_streams(console);
                // Successful wait_any closed this exact known Child identity.
                unsafe {
                    LOGD_CHILD = 0;
                    LOGD_PID = 0;
                }
                logd_ended(console, result.pid, outcome_status(result.outcome));
                service_control_ended(console, result.pid, result.outcome);
            }
            #[cfg(absd_transport)]
            Ok(result)
                if let Some(role) = absd_user::broker::served_wait(
                    result.pid,
                    worker_pid,
                    transport::pid(),
                    result.outcome,
                ) =>
            {
                match role {
                    absd_user::broker::ServedWait::Worker(outcome) => return Ok(Some(outcome)),
                    absd_user::broker::ServedWait::Transport => {
                        transport::reaped(
                            console,
                            result.pid,
                            #[cfg(feature = "fault-qualification")]
                            result.outcome,
                        );
                    }
                }
            }
            #[cfg(not(absd_transport))]
            Ok(result) if result.pid != 0 && result.pid == worker_pid => {
                return Ok(Some(result.outcome));
            }
            Ok(result) if fsd_boot() && result.pid == unsafe { FSD_SERVER_PID } => {
                // The ended server's last bytes are still in its pipes, and
                // the recovery this arm leads to never drains them. Collect
                // them here, before the outcome record, as the logger arm
                // does. Bounded: sixteen one-tick transfers per stream, then
                // both readers are closed whatever a writer still holds.
                let logs = finish_fsd_logs(console);
                unsafe { FSD_SERVER_OUTCOME = Some(outcome_status(result.outcome)) };
                service_outcome(console, result.pid, 2, outcome_status(result.outcome));
                unsafe { FSD_SERVER_HANDLE = 0 };
                logs?;
                server_ended = true;
            }
            Ok(result) => {
                let mut line = LineBuffer::new();
                if unsafe { (*core::ptr::addr_of!(LOGD_UNKNOWN_REAP)).quarantined } {
                    let _ = writeln!(
                        line,
                        "INIT UNCLASSIFIED ADOPTED pid={} outcome={} (may be unidentified logger; original custody remains unconfirmed)",
                        result.pid,
                        outcome_status(result.outcome)
                    );
                } else {
                    let _ = writeln!(line, "INIT ORPHAN REAPED pid={}", result.pid);
                }
                external_line(console, &line)?;
            }
            Err(Error::Timeout) if server_ended => {
                return Err("file server ended while the worker ran");
            }
            Err(Error::Timeout) => return Ok(None),
            Err(_) => return Err("adopted orphan reap"),
        }
    }
}

fn observe_served_ready(bytes: &[u8]) {
    if unsafe { SERVED_READY } {
        return;
    }
    // Init is the only writer and has one task; use a raw pointer to the
    // fixed parser state without taking a reference to mutable static data.
    let probe = core::ptr::addr_of_mut!(SERVED_READY_PROBE);
    if unsafe { (*probe).push(bytes) } {
        unsafe { SERVED_READY = true };
    }
}

fn worker_nic() -> u64 {
    unsafe { WORKER_NIC }
}

/// Starts the durable worker (without the spawn right in broker mode) with a startup
/// record: `[startup, input, block, step, (nic), (request, reply, slots..),
/// console, (process-rights)]`. The broker channel is there only when a policy
/// is embedded. The trailing process-rights record occupies no handle position.
#[allow(clippy::too_many_arguments)]
fn spawn_worker_brokered(
    console: Console,
    selected: u64,
    input_reader: u64,
    extra: &[SpawnHandleCopy],
    output_writer: u64,
    stderr_writer: u64,
    local_writer: u64,
    graphics: [u64; 3],
    execute_memory: bool,
) -> Result<Child, &'static str> {
    use absd_user::broker::{
        ROLE_BLOCK, ROLE_FS_REPLY, ROLE_FS_REQUEST, ROLE_FS_STANDBY_REPLY, ROLE_FS_STANDBY_REQUEST,
        ROLE_LIVENESS, ROLE_MACHINE, ROLE_NIC, ROLE_STDERR, ROLE_STDIN, ROLE_STDOUT, ROLE_STEP,
        startup_record,
    };
    // An `fsd` worker gets the step cell and channels, never the block.
    let fsd = fsd_boot();
    if fsd && served() && unsafe { SERVED_WORKER_HANDLE } != 0 {
        return Err("previous served worker child still owned");
    }
    if extra.len() != if fsd { 1 } else { 2 } {
        return Err("broker worker needs block and step");
    }
    let channel = if broker::enabled() {
        broker::open_worker_channel(extra[0].source)?
    } else {
        broker::ChannelEnds::empty()
    };
    let startup = service_pipe(console, 0).map_err(|_| "broker startup pipe")?;
    let startup_reader =
        duplicate(startup.raw(), RIGHT_READ).map_err(|_| "broker startup reader")?;
    let startup_writer =
        Pipe::from_raw(duplicate(startup.raw(), RIGHT_WRITE).map_err(|_| "broker startup writer")?);
    close(startup.raw()).map_err(|_| "broker startup split")?;
    const CAPACITY: usize = broker::CHANNEL_HANDLES + 2 * (FSD_CHANNELS + STANDBY_CHANNELS);
    let mut copies = [SpawnHandleCopy::new(0, 0); 21 + CAPACITY];
    let mut roles = [(0u8, 0u8); 19 + CAPACITY];
    copies[0] = SpawnHandleCopy::new(startup_reader, RIGHT_READ);
    copies[1] = SpawnHandleCopy::new(input_reader, RIGHT_READ);
    roles[0] = (ROLE_STDIN, 1);
    let mut count = 2;
    let mut role_count = 1;
    if !fsd {
        copies[count] = extra[0];
        roles[role_count] = (ROLE_BLOCK, count as u8);
        count += 1;
        role_count += 1;
    }
    copies[count] = extra[extra.len() - 1];
    roles[role_count] = (ROLE_STEP, count as u8);
    count += 1;
    role_count += 1;
    if worker_nic() != 0 {
        copies[count] = SpawnHandleCopy::new(worker_nic(), RIGHT_READ | RIGHT_WRITE);
        roles[role_count] = (ROLE_NIC, count as u8);
        count += 1;
        role_count += 1;
    }
    // A qualification durable worker may stop the machine at a named point
    // (its crash matrices do): a copy with the stop right and nothing else.
    // An `fsd` boot's worker (sshd), served or not, gets no machine handle.
    let machine = unsafe { MACHINE };
    if !fsd && machine != 0 {
        copies[count] = SpawnHandleCopy::new(machine, MACHINE_RIGHT_STOP);
        roles[role_count] = (ROLE_MACHINE, count as u8);
        count += 1;
        role_count += 1;
    }
    for position in 0..channel.count {
        let role = channel.roles[position];
        let rights = if role == absd_user::broker::ROLE_REQUEST
            || role == absd_user::broker::ROLE_SLOT_STDIN
        {
            RIGHT_WRITE
        } else {
            RIGHT_READ
        };
        copies[count] = SpawnHandleCopy::new(channel.handles[position], rights);
        roles[role_count] = (role, count as u8);
        count += 1;
        role_count += 1;
    }
    if fsd {
        for (request, reply) in unsafe { FSD_CLIENT } {
            copies[count] = SpawnHandleCopy::new(request, RIGHT_WRITE);
            roles[role_count] = (ROLE_FS_REQUEST, count as u8);
            copies[count + 1] = SpawnHandleCopy::new(reply, RIGHT_READ);
            roles[role_count + 1] = (ROLE_FS_REPLY, count as u8 + 1);
            count += 2;
            role_count += 2;
        }
        let (request, reply) = unsafe { FSD_STANDBY_CLIENT };
        if request != 0 {
            copies[count] = SpawnHandleCopy::new(request, RIGHT_WRITE);
            roles[role_count] = (ROLE_FS_STANDBY_REQUEST, count as u8);
            copies[count + 1] = SpawnHandleCopy::new(reply, RIGHT_READ);
            roles[role_count + 1] = (ROLE_FS_STANDBY_REPLY, count as u8 + 1);
            count += 2;
            role_count += 2;
        }
    }
    #[cfg(absd_transport)]
    let transport = transport::start(console)?;
    #[cfg(absd_transport)]
    if let Some(pair) = transport.as_ref() {
        for (handle, role, rights) in [
            (pair.0, absd_user::broker::ROLE_SSH_COMMANDS, RIGHT_WRITE),
            (pair.1, absd_user::broker::ROLE_SSH_EVENTS, RIGHT_READ),
        ] {
            copies[count] = SpawnHandleCopy::new(handle, rights);
            roles[role_count] = (role, count as u8);
            count += 1;
            role_count += 1;
        }
    }
    // The served worker's liveness cell (docs/service-lifecycle-20261008/
    // LIVENESS.md): read and write rights, like the file server's.
    let worker_cell = unsafe { SERVED_LIVENESS_CELLS.0 };
    if fsd && served() && worker_cell != 0 {
        copies[count] = SpawnHandleCopy::new(worker_cell, RIGHT_READ | RIGHT_WRITE);
        roles[role_count] = (ROLE_LIVENESS, count as u8);
        count += 1;
        role_count += 1;
    }
    if local_writer != 0 {
        copies[count] = SpawnHandleCopy::new(local_writer, RIGHT_WRITE);
        roles[role_count] = (absd_user::broker::ROLE_LOCAL_TERMINAL, count as u8);
        count += 1;
        role_count += 1;
    }
    if graphics[0] != 0 {
        for (handle, role, rights) in [
            (graphics[0], absd_user::broker::ROLE_DISPLAY, RIGHT_WRITE),
            (
                graphics[1],
                absd_user::broker::ROLE_PHYSICAL_REQUESTS,
                RIGHT_WRITE,
            ),
            (
                graphics[2],
                absd_user::broker::ROLE_PHYSICAL_EVENTS,
                RIGHT_READ,
            ),
        ] {
            copies[count] = SpawnHandleCopy::new(handle, rights);
            roles[role_count] = (role, count as u8);
            count += 1;
            role_count += 1;
        }
    }
    // Operator service control (absd-coord #134): the served sshd alone gets
    // the write end of init's request pipe and the read end of its reply
    // pipe. Init keeps the opposite ends; holding the write end is the whole
    // authority to ask, and sshd never passes it on.
    let service_channel = if fsd && served() {
        Some(ServiceChannel::open(console)?)
    } else {
        None
    };
    if let Some(channel) = service_channel.as_ref() {
        copies[count] = SpawnHandleCopy::new(channel.request_writer, RIGHT_WRITE);
        roles[role_count] = (absd_user::broker::ROLE_SERVICE_REQUESTS, count as u8);
        copies[count + 1] = SpawnHandleCopy::new(channel.reply_reader, RIGHT_READ);
        roles[role_count + 1] = (absd_user::broker::ROLE_SERVICE_REPLIES, count as u8 + 1);
        count += 2;
        role_count += 2;
    }
    // Read-only observations are ordinary operator functionality. Mint only
    // for the served worker, then discard init's temporary handle after the
    // spawn attempt; each worker generation receives its own explicit copy.
    let diagnostics = if fsd && served() {
        absd_user::kernel_log::mint_diagnostics(console.raw())
            .map_err(|_| "served diagnostics mint")?
    } else {
        0
    };
    if diagnostics != 0 {
        copies[count] = SpawnHandleCopy::new(diagnostics, RIGHT_READ);
        roles[role_count] = (absd_user::broker::ROLE_DIAGNOSTICS, count as u8);
        count += 1;
        role_count += 1;
    }
    // Only this served external worker owns software civil-clock updates.
    // Init drops the temporary mint after the spawn attempt; session children
    // never receive this role through the runtime's ordinary inheritance.
    let clock_owner = if served() && fsd && selected == program::EXTERNAL_WORKLOAD {
        match absd_user::civil_clock::mint(console.raw()) {
            Ok(handle) => handle,
            Err(_) => {
                if diagnostics != 0 {
                    let _ = close(diagnostics);
                }
                return Err("served clock-owner mint");
            }
        }
    } else {
        0
    };
    if clock_owner != 0 {
        copies[count] = SpawnHandleCopy::new(clock_owner, RIGHT_WRITE);
        roles[role_count] = (absd_user::broker::ROLE_CLOCK_OWNER, count as u8);
        count += 1;
        role_count += 1;
    }
    for (handle, role) in [(output_writer, ROLE_STDOUT), (stderr_writer, ROLE_STDERR)] {
        copies[count] = SpawnHandleCopy::new(handle, RIGHT_WRITE);
        roles[role_count] = (role, count as u8);
        count += 1;
        role_count += 1;
    }
    copies[count] = SpawnHandleCopy::console(output_writer, RIGHT_WRITE);
    count += 1;
    if execute_memory {
        copies[count] = SpawnHandleCopy::execute_memory();
        count += 1;
    }
    // Only broker mode withholds the spawn right (docs/BROKER.md). A NIC
    // worker without a policy keeps it, as every other unbrokered worker
    // does: a server (sshd) starts its session programs from the
    // filesystem itself (docs/PROCESS-STARTUP.md).
    let flags = if broker::enabled() {
        absd_abi::syscall::SPAWN_NO_SPAWN
    } else {
        0
    };
    // The worker init will enroll as root constructor is born unable to
    // spawn except as that constructor: before enrollment, and for good if
    // enrollment is withheld, the kernel refuses its every spawn (B2-F3).
    let flags = if fsd && FSD_ACCOUNTED {
        flags | absd_abi::syscall::SPAWN_ACCOUNTED_ONLY
    } else {
        flags
    };
    let spawned = if fsd && served() {
        spawn_served_reserved(
            console,
            program::WORKER_NAME,
            SERVED_SSHD_FRAMES,
            selected | flags,
            &copies[..count],
        )
    } else {
        spawn_many_copy(selected | flags, &copies[..count])
    };
    #[cfg(absd_transport)]
    drop(transport);
    if fsd
        && served()
        && let Ok(child) = spawned.as_ref()
    {
        unsafe { SERVED_WORKER_HANDLE = child.raw() };
        unsafe { SERVED_WORKER_PID = info(Some(*child)).map_or(0, |info| info.pid) };
    }
    if let Some(mut channel) = service_channel {
        // The child's ends are copied (or the spawn failed): init keeps only
        // its own, and only for a started sshd. Dropping closes the rest.
        if spawned.is_ok() {
            channel.keep();
        }
    }
    if clock_owner != 0 {
        close(clock_owner).map_err(|_| "served clock-owner parent close")?;
    }
    if diagnostics != 0 {
        close(diagnostics).map_err(|_| "served diagnostics parent close")?;
    }
    close(startup_reader).map_err(|_| "broker startup reader close")?;
    channel.close();
    if fsd {
        // Init keeps no end of any channel: the worker's copies are the
        // clients' only source, so the server can count them.
        for (request, reply) in unsafe { FSD_CLIENT } {
            close(request).map_err(|_| "fsd client end close")?;
            close(reply).map_err(|_| "fsd client end close")?;
        }
        unsafe { FSD_CLIENT = [(0, 0); FSD_CHANNELS] };
        let (request, reply) = unsafe { FSD_STANDBY_CLIENT };
        if request != 0 {
            close(request).map_err(|_| "fsd standby end close")?;
            close(reply).map_err(|_| "fsd standby end close")?;
            unsafe { FSD_STANDBY_CLIENT = (0, 0) };
        }
    }
    let child = spawned.map_err(|_| "external workload spawn")?;
    if fsd && FSD_ACCOUNTED {
        let enrolled = unsafe {
            absd_user::syscall3(
                absd_abi::syscall::SYS_FSD_CONSTRUCTOR_ENROLL,
                console.raw(),
                child.raw(),
                0,
            )
        };
        if enrolled != absd_abi::syscall::FSD_CONSTRUCTOR_V1 {
            // Even a refused startup retains its exact child handle for boot
            // cleanup; do not replace this child after an unknown outcome.
            unsafe { SERVED_WORKER_HANDLE = child.raw() };
            // A file server that refused (and ended) closed its issuer: the
            // worker starts without the constructor role, as in legacy.
            settle_refused_enrollment(console, enrolled)?;
        }
    }
    if broker::enabled() {
        broker::set_owner(channel.requester, child);
    }
    let mut record = [0u8; 512];
    let args: &[u8] = if fsd && served() && safe_mode() {
        if FSD_ACCOUNTED {
            b"\x02\x00\x0f\x00--fsd-client=v1\x0b\x00--safe-mode"
        } else {
            b"\x01\x00\x0b\x00--safe-mode"
        }
    } else if fsd && FSD_ACCOUNTED {
        ACCOUNTED_CLIENT_ARGS
    } else {
        &[0, 0]
    };
    let length =
        startup_record(&mut record, &roles[..role_count], args).ok_or("broker startup record")?;
    startup_writer
        .write_all(&record[..length])
        .map_err(|_| "broker startup write")?;
    close(startup_writer.raw()).map_err(|_| "broker startup close")?;
    Ok(child)
}

/// How long init waits, after the kernel refused constructor enrollment as
/// stale, for the file server whose ended issuer explains the refusal.
const ENROLLMENT_SERVER_END_TICKS: u64 = 1_000;

/// The accounted constructor enrollment needs the file server's live issuer.
/// A file server that refuses before readiness (the read-only entry refusal
/// after an unclean end) ends, and its issuer with it, racing this
/// enrollment. When the kernel refuses it as stale and the exact file-server
/// child has ended, init settles that server as its reap arm does (its last
/// bytes, then its outcome) and lets the worker start without the
/// constructor role: it finds no server and refuses, as in legacy, and the
/// generation, never ready, is refused by name (DESIGN-B2.md). Any other
/// refusal, or a file server still running, fails the boot as before.
#[inline(never)]
fn settle_refused_enrollment(console: Console, enrolled: i64) -> Result<(), &'static str> {
    const REFUSED: &str = "file server constructor enrollment";
    if enrolled != absd_abi::syscall::ERROR_STALE {
        return Err(REFUSED);
    }
    let status = match (unsafe { FSD_SERVER_HANDLE }, unsafe { FSD_SERVER_OUTCOME }) {
        (0, Some(status)) => status,
        (0, None) => return Err(REFUSED),
        (server, _) => {
            match wait_timeout(Some(Child::from_raw(server)), ENROLLMENT_SERVER_END_TICKS) {
                Ok(outcome) => {
                    let status = outcome_status(outcome);
                    let logs = finish_fsd_logs(console);
                    unsafe {
                        FSD_SERVER_OUTCOME = Some(status);
                        FSD_SERVER_HANDLE = 0;
                    }
                    service_outcome(console, unsafe { FSD_SERVER_PID }, 2, status);
                    logs?;
                    status
                }
                Err(_) => return Err(REFUSED),
            }
        }
    };
    let mut line = LineBuffer::new();
    let _ = writeln!(
        line,
        "SERVED CONSTRUCTOR WITHHELD reason=file_server_ended file_server_status={status}"
    );
    external_line(console, &line)
}

/// A `net-probe` boot: the kernel's NIC qualification program gets the NIC
/// init was granted, and `step` selects its phase (docs/NETWORK.md).
fn run_net_probe(console: Console, nic: u64, step: u64) -> Result<(), &'static str> {
    if nic == 0 {
        return Err("no NIC");
    }
    reserve_multicore_service()?;
    let child = spawn_with(program::NIC_PROBE, nic, step).map_err(|_| "nic probe spawn")?;
    let outcome = wait(Some(child)).map_err(|_| "nic probe wait")?;
    let _ = console.line(format_args!("NET PROBE OUTCOME {outcome:?}\n"));
    match outcome {
        Outcome::Exited(0) => Ok(()),
        _ => Err("nic probe outcome"),
    }
}

/// Captured-output framing continues across durable worker generations.
static mut EXTERNAL_OUTPUT_OFFSET: usize = 0;
static mut EXTERNAL_OUTPUT_DIGEST: u32 = 0x811c_9dc5;

// ---- Operator service control (absd-coord #134) ----
//
// The decisions, records and history are `service_control` (host-tested);
// this glue supplies init's actual state and effects. Init's request pipe is
// polled without blocking once per supervision pass; a reply is written
// whole within `SERVICE_REPLY_TICKS` or dropped (sshd then reports the
// outcome unknown; the records still say what init did).

/// Init's ends: the request pipe's read end and the reply pipe's write end.
static mut SERVICE_REQUESTS: u64 = 0;
static mut SERVICE_REPLIES: u64 = 0;
static mut SERVICE_FRAME: [u8; service_control::REQUEST_BYTES] =
    [0; service_control::REQUEST_BYTES];
static mut SERVICE_FRAME_USED: usize = 0;
static mut SERVICE_CONTROL: service_control::Controller = service_control::Controller::new();
static mut SERVICE_REPLY: service_control::Text<{ service_control::MAX_REPLY_TEXT }> =
    service_control::Text::new();

struct ServiceChannel {
    request_reader: u64,
    request_writer: u64,
    reply_reader: u64,
    reply_writer: u64,
}

impl ServiceChannel {
    fn open(console: Console) -> Result<Self, &'static str> {
        let (request_reader, request_writer) = split_pipe(console)?;
        let (reply_reader, reply_writer) = match split_pipe(console) {
            Ok(ends) => ends,
            Err(error) => {
                let _ = close(request_reader);
                let _ = close(request_writer);
                return Err(error);
            }
        };
        Ok(Self {
            request_reader,
            request_writer,
            reply_reader,
            reply_writer,
        })
    }
    /// Hands init's ends to the supervision loop; the child's are closed on drop.
    fn keep(&mut self) {
        unsafe {
            SERVICE_REQUESTS = self.request_reader;
            SERVICE_REPLIES = self.reply_writer;
        }
        self.request_reader = 0;
        self.reply_writer = 0;
    }
}

// Any early return between creating the channel and the spawn closes it.
impl Drop for ServiceChannel {
    fn drop(&mut self) {
        for handle in [
            self.request_reader,
            self.request_writer,
            self.reply_reader,
            self.reply_writer,
        ] {
            if handle != 0 {
                let _ = close(handle);
            }
        }
    }
}

fn service_channel_close() {
    for handle in unsafe { [SERVICE_REQUESTS, SERVICE_REPLIES] } {
        if handle != 0 {
            let _ = close(handle);
        }
    }
    unsafe {
        SERVICE_REQUESTS = 0;
        SERVICE_REPLIES = 0;
        SERVICE_FRAME_USED = 0;
    }
}

struct InitServices<'a>(
    Console,
    #[cfg_attr(not(absd_transport), allow(dead_code))] Option<&'a mut SshWatch>,
);
#[cfg(absd_transport)]
type SshWatch = transport::Watch;
#[cfg(not(absd_transport))]
type SshWatch = ();

impl service_control::Host for InitServices<'_> {
    #[cfg(absd_transport)]
    fn ssh_status(&self, history: bool, out: &mut dyn Write) {
        if let Some(watch) = self.1.as_ref() {
            watch.describe(history, out);
        } else if !history {
            let _ = writeln!(out, "service=sshd state=absent control=local");
        }
    }
    #[cfg(absd_transport)]
    fn ssh_change(&mut self, r: &service_control::Request) -> Result<(), service_control::Reason> {
        self.1
            .as_mut()
            .ok_or(service_control::Reason::NotPresent)?
            .change(r)
    }
    fn now(&self) -> u64 {
        time()
    }
    fn logd(&self) -> service_control::Logd {
        let child = unsafe { LOGD_CHILD } != 0;
        service_control::logd_custody(
            LOGD_PRESENT,
            unsafe { (*core::ptr::addr_of!(LOGD_POLICY)).state },
            child,
            unsafe { LOGD_PID },
            unsafe { LOGD_GENERATION },
            unsafe { (*core::ptr::addr_of!(LOGD_UNKNOWN_REAP)).quarantined },
        )
    }
    fn essential_pid(&self, service: u8) -> Option<u64> {
        let (handle, pid) = match service {
            #[cfg(feature = "no-ssh")]
            service_control::SERVICE_SSHD => unsafe { (SERVED_WORKER_HANDLE, SERVED_WORKER_PID) },
            service_control::SERVICE_FSD => unsafe { (FSD_SERVER_HANDLE, FSD_SERVER_PID) },
            _ => return None,
        };
        (handle != 0 && pid != 0).then_some(pid)
    }
    fn crash_restarts(&self) -> u8 {
        unsafe { (*core::ptr::addr_of!(LOGD_POLICY)).restarts }
    }
    fn graceful(&mut self) -> Result<(), i64> {
        // logd drains and exits at end of file on its input.
        let input = unsafe { LOGD_INPUT };
        if input == 0 {
            return Err(Error::Invalid.code());
        }
        close(input).map_err(Error::code)?;
        unsafe {
            LOGD_INPUT = 0;
            (*core::ptr::addr_of_mut!(LOGD_POLICY)).operator_stop();
        }
        Ok(())
    }
    fn force(&mut self) -> Result<(), i64> {
        // The kernel's own rule: init kills its exact direct child.
        kill(Child::from_raw(unsafe { LOGD_CHILD })).map_err(Error::code)?;
        unsafe { (*core::ptr::addr_of_mut!(LOGD_POLICY)).operator_stop() };
        Ok(())
    }
    fn start(&mut self) -> Result<(), i64> {
        if unsafe { (*core::ptr::addr_of_mut!(LOGD_POLICY)).operator_start(time()) } {
            Ok(())
        } else {
            Err(Error::Invalid.code())
        }
    }
    fn record(&mut self, service: u8, text: &str) {
        service_record(self.0, getpid(), u64::from(service), 3, text.as_bytes());
    }
    fn adopted(
        &self,
        out: &mut [service_control::Adopted; service_control::MAX_PROCESSES],
    ) -> Result<usize, i64> {
        let held = unsafe {
            [
                FSD_SERVER_PID,
                LOGD_PID,
                SERVED_WORKER_PID,
                #[cfg(absd_transport)]
                transport::pid(),
            ]
        };
        let diagnostics = unsafe { SERVICE_DIAGNOSTICS };
        // Any observation error ends the scan as unknown, never as a
        // shorter list (service_control::scan_adopted).
        service_control::scan_adopted(
            |query, record| unsafe {
                syscall3(0x7fc1, diagnostics, record.as_mut_ptr() as u64, query)
            },
            getpid(),
            &held,
            out,
        )
    }
}

/// One supervision pass: at most one request answered, then the
/// controller's deadlines and custody scan.
fn service_control_step(console: Console, #[cfg(absd_transport)] watch: Option<&mut SshWatch>) {
    #[cfg(not(absd_transport))]
    let watch = None;
    let mut host = InitServices(console, watch);
    let control = unsafe { &mut *core::ptr::addr_of_mut!(SERVICE_CONTROL) };
    let requests = unsafe { SERVICE_REQUESTS };
    if requests != 0
        && absd_user::wait_readable(&[requests], absd_user::WAIT_READABLE_POLL)
            .is_ok_and(|mask| mask != 0)
    {
        let frame = unsafe { &mut *core::ptr::addr_of_mut!(SERVICE_FRAME) };
        let used = unsafe { SERVICE_FRAME_USED };
        match Pipe::from_raw(requests).read_timeout(&mut frame[used..], 1) {
            Ok(0) => service_channel_close(),
            Ok(read) => {
                unsafe { SERVICE_FRAME_USED = used + read };
                if used + read == service_control::REQUEST_BYTES {
                    unsafe { SERVICE_FRAME_USED = 0 };
                    service_request(&mut host, control, frame);
                }
            }
            Err(Error::Timeout) => {}
            Err(_) => service_channel_close(),
        }
    }
    control.tick(&mut host);
}

fn publish_init_status(host: &InitServices) {
    use absd_abi::status::{self, Service};
    use service_control::{Host, Logd};

    let essential = |service| match host.essential_pid(service) {
        Some(pid) => Service {
            state: status::RUNNING,
            pid,
            generation: 0,
        },
        None => Service {
            state: status::STOPPED,
            ..Service::UNKNOWN
        },
    };
    let logd = match host.logd() {
        Logd::Live { generation, pid } => Service {
            state: status::RUNNING,
            pid,
            generation,
        },
        Logd::Stopping { generation, pid } => Service {
            state: status::STOPPING,
            pid,
            generation,
        },
        other => Service {
            state: match other {
                Logd::NotPresent => status::NOT_PRESENT,
                Logd::Pending => status::PENDING,
                Logd::Held => status::STOPPED,
                Logd::Exhausted => status::EXHAUSTED,
                Logd::Retired => status::RETIRED,
                _ => status::UNKNOWN,
            },
            ..Service::UNKNOWN
        },
    };
    let report = [
        essential(service_control::SERVICE_SSHD),
        essential(service_control::SERVICE_FSD),
        logd,
    ];
    static mut LAST: Option<(u64, status::InitReport)> = None;
    let now = host.now();
    if unsafe { LAST }.is_some_and(|(tick, last)| {
        last == report && now.saturating_sub(tick) < status::INIT_REFRESH_TICKS
    }) {
        return;
    }
    let wire = status::encode_init_report(&report);
    // A refusal leaves the previous view subject to the kernel's age bound.
    if unsafe {
        syscall3(
            status::SYS_PUBLISH_INIT_STATUS,
            wire.as_ptr() as u64,
            wire.len() as u64,
            0,
        )
    } == 0
    {
        unsafe {
            LAST = Some((now, report));
        }
    }
}

fn service_request(
    host: &mut InitServices,
    control: &mut service_control::Controller,
    frame: &[u8; service_control::REQUEST_BYTES],
) {
    use service_control::{ReplyHeader, Request, Verdict};
    let text = unsafe { &mut *core::ptr::addr_of_mut!(SERVICE_REPLY) };
    text.clear();
    let (id, (verdict, reason)) = match Request::decode(frame) {
        Ok(request) => (request.id, control.request(host, &request, text)),
        // Only sshd writes here; a malformed frame is a defect. It is
        // refused, recorded and answered under whatever id and session it
        // carries; fixed frames keep the channel aligned.
        Err(_) => {
            let (id, reason) = control.malformed(host, frame, text);
            (id, (Verdict::Refused, Some(reason)))
        }
    };
    let header = ReplyHeader {
        id,
        verdict,
        reason,
        length: text.as_bytes().len() as u16,
    };
    let replies = unsafe { SERVICE_REPLIES };
    let encoded = header.encode();
    // The deadline bounds the whole reply, successful writes included; a
    // reply that cannot be delivered whole ends the channel rather than
    // leave it misaligned.
    let delivered = service_control::write_bounded(
        &[&encoded[..], text.as_bytes()],
        time().saturating_add(service_control::REPLY_TICKS),
        time,
        |bytes| {
            Pipe::from_raw(replies)
                .write_timeout(bytes, 2)
                .map_err(Error::code)
        },
    );
    if !delivered {
        service_channel_close();
    }
}

fn service_control_ended(console: Console, pid: u64, outcome: Outcome) {
    let end = match outcome {
        Outcome::Exited(status) => service_control::End::Exited(status as i64),
        Outcome::Faulted { vector, .. } => service_control::End::Faulted(vector as i64),
        Outcome::Killed => service_control::End::Killed,
    };
    let control = unsafe { &mut *core::ptr::addr_of_mut!(SERVICE_CONTROL) };
    control.ended(
        &mut InitServices(console, None),
        unsafe { LOGD_GENERATION },
        pid,
        end,
    );
}
