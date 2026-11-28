//! Resource and lifecycle negative-test scenario, explicitly selected.
use crate::{expect_exit, init_assertions::expect_waiting};
use absd_abi::syscall::{VECTOR_DIVIDE_ERROR, VECTOR_GENERAL_PROTECTION, VECTOR_PAGE_FAULT};
use absd_user::frame_stats;
use absd_user::{
    Cell, Child, Console, Error, INFO_STATE_TERMINAL, Outcome, Pipe, RIGHT_READ, RIGHT_WAIT,
    RIGHT_WRITE, close, duplicate, info, kill, program, sleep, spawn, spawn_with, wait, wait_any,
    wait_any_timeout, wait_timeout,
};

/// One fatal hostile case: the probe child must die of exactly the exception
/// the architecture and the page tables derive for its act (see the table in
/// docs/HOSTILE-USERSPACE.md); `address` pins CR2 where it is deterministic.
struct HostileCase {
    arg: u64,
    name: &'static str,
    vector: u64,
    error: u64,
    address: Option<u64>,
}

const HOSTILE_SUPERVISOR: u64 = 0x10_0000;
const HOSTILE_GAP: u64 = 0x0000_0081_0000_0000;

const HOSTILE_CASES: &[HostileCase] = &[
    HostileCase {
        arg: 1,
        name: "READ SUPERVISOR",
        vector: VECTOR_PAGE_FAULT,
        error: 0x5,
        address: Some(HOSTILE_SUPERVISOR),
    },
    HostileCase {
        arg: 2,
        name: "WRITE SUPERVISOR",
        vector: VECTOR_PAGE_FAULT,
        error: 0x7,
        address: Some(HOSTILE_SUPERVISOR),
    },
    HostileCase {
        arg: 3,
        name: "EXEC SUPERVISOR",
        vector: VECTOR_PAGE_FAULT,
        error: 0x15,
        address: Some(HOSTILE_SUPERVISOR),
    },
    HostileCase {
        arg: 4,
        name: "EXEC NX HEAP",
        vector: VECTOR_PAGE_FAULT,
        error: 0x15,
        address: None,
    },
    HostileCase {
        arg: 5,
        name: "WRITE TEXT",
        vector: VECTOR_PAGE_FAULT,
        error: 0x7,
        address: None,
    },
    HostileCase {
        arg: 6,
        name: "READ NULL SUPERVISOR",
        vector: VECTOR_PAGE_FAULT,
        error: 0x5,
        address: Some(0),
    },
    HostileCase {
        arg: 7,
        name: "READ GAP",
        vector: VECTOR_PAGE_FAULT,
        error: 0x4,
        address: Some(HOSTILE_GAP),
    },
    HostileCase {
        arg: 8,
        name: "DIVIDE ZERO",
        vector: VECTOR_DIVIDE_ERROR,
        error: 0,
        address: None,
    },
    HostileCase {
        arg: 9,
        name: "IO INSTRUCTION",
        vector: VECTOR_GENERAL_PROTECTION,
        error: 0,
        address: None,
    },
    HostileCase {
        arg: 10,
        name: "LIDT",
        vector: VECTOR_GENERAL_PROTECTION,
        error: 0,
        address: None,
    },
    HostileCase {
        // `int3` from CPL 3 through the DPL-0 vector-3 gate fails the
        // software-interrupt DPL check: #GP with the IDT-referencing error
        // code (vector << 3) | 0b010. The act still terminates the task.
        arg: 11,
        name: "INT3",
        vector: VECTOR_GENERAL_PROTECTION,
        error: 0x1a,
        address: None,
    },
    HostileCase {
        // Intel SDM derives #GP(0) for a noncanonical data read, and real
        // hardware is expected to deliver that. The qualified execution
        // environment (QEMU 8.2.2 TCG) instead performs the page walk:
        // the address's PML4 index (bits 47:39) is 0, and every user root
        // shares supervisor PML4 entry 0 (`src/vm.rs`), so the walk lands
        // on present supervisor mappings and reports a supervisor
        // protection #PF (error 0x5) with CR2 set to the address. Both
        // outcomes contain the act and terminate the task; the pin is the
        // TCG-derived one, and the SDM #GP on physical hardware remains
        // unproven (docs/HOSTILE-USERSPACE.md).
        arg: 12,
        name: "NONCANONICAL",
        vector: VECTOR_PAGE_FAULT,
        error: 0x5,
        address: Some(0x8000_0000_0000_0000),
    },
];

/// Crash/relaunch cycles (divide-by-zero) that must each fault identically.
const HOSTILE_CRASH_CYCLES: u32 = 32;
/// Probe case selector of the invalid-syscall flood.
const HOSTILE_CASE_FLOOD: u64 = 13;
/// Bound on every witness wait; a starved witness fails the boot.
const HOSTILE_WITNESS_TICKS: u64 = 10_000;
/// Probe case selectors of the state-machine spike (docs/HOSTILE-USERSPACE.md).
const HOSTILE_CASE_STATE_HANDLES: u64 = 14;
const HOSTILE_CASE_FORK_BOMB: u64 = 15;
const HOSTILE_CASE_VM_CHURN: u64 = 16;
const HOSTILE_CASE_EXIT_MAPPED: u64 = 17;
const HOSTILE_CASE_KILL_MAPPED: u64 = 18;
const HOSTILE_CASE_CELLS_EXHAUSTED: u64 = 19;
const HOSTILE_CASE_PIPES_EXHAUSTED: u64 = 20;
const HOSTILE_CASE_CHURN: u64 = 21;
const HOSTILE_CASE_CHURN_FOREVER: u64 = 22;
const HOSTILE_CASE_FAULT_WITH_CHILD_AND_PIPE: u64 = 23;
const HOSTILE_CASE_MIDDLE_WAITER: u64 = 24;
const HOSTILE_CASE_BLOCKED_READER: u64 = 25;
/// Ticks init lets the kill-mapped and churn-forever probes run before the
/// kill arrives: long enough to own their state, short enough to stay quick.
const HOSTILE_KILL_DELAY_TICKS: u64 = 50;
/// Bound of the timed wait that must expire against a never-ending child.
const HOSTILE_TIMEOUT_TICKS: u64 = 50;

/// Free/allocated frame counts as one comparable value for the reclamation
/// oracles of the state phases.
fn frame_counts() -> Result<(u64, u64), &'static str> {
    let stats = frame_stats().map_err(|_| "hostile frame stats")?;
    Ok((stats.free_frames, stats.allocated_frames))
}

/// Collects one adopted child with the wanted outcome. Witness #1 has been
/// terminal since phase one without being reaped, so any `wait_any` can
/// return it first; record that and keep waiting.
fn reap_adoptee(
    witness_pid: u64,
    witness_reaped: &mut bool,
    expected: Outcome,
    step: &'static str,
) -> Result<(), &'static str> {
    loop {
        match wait_any_timeout(HOSTILE_WITNESS_TICKS) {
            Ok(result) if result.pid == witness_pid => {
                if *witness_reaped || result.outcome != Outcome::Exited(0) {
                    return Err(step);
                }
                *witness_reaped = true;
            }
            Ok(result) if result.outcome == expected => return Ok(()),
            _ => return Err(step),
        }
    }
}

/// The hostile-userspace qualification boot (docs/HOSTILE-USERSPACE.md): one
/// well-behaved witness must stay schedulable across a non-fatal abuse
/// battery, a table of fatal cases, a crash/relaunch loop, and a syscall
/// flood that init ends with `kill`.
pub fn run_hostile(console: Console) -> Result<(), &'static str> {
    // With no children at all, waiting for one is refused, not parked.
    if wait_any() != Err(Error::NoChild) {
        return Err("hostile empty wait");
    }

    let witness = spawn(program::HELLO_B).map_err(|_| "hostile witness spawn")?;
    // Witness #1 stays terminal-but-unreaped until the end of the boot, so
    // any `wait_any` in the state phases can collect it first; its PID tells
    // it apart from the adopted children those phases actually wait for.
    let witness_pid = info(Some(witness)).map_err(|_| "hostile witness info")?.pid;
    let mut witness_reaped = false;

    let battery = spawn_with(program::HOSTILE_PROBE, 0, 0).map_err(|_| "hostile battery spawn")?;
    match wait(Some(battery)).map_err(|_| "hostile battery wait")? {
        Outcome::Exited(0) => {}
        _ => return Err("hostile battery outcome"),
    }
    let _ = console.write_str("HOSTILE SYS ABUSE OK\n");

    for case in HOSTILE_CASES {
        let child =
            spawn_with(program::HOSTILE_PROBE, 0, case.arg).map_err(|_| "hostile case spawn")?;
        match wait(Some(child)).map_err(|_| "hostile case wait")? {
            Outcome::Faulted {
                vector,
                address,
                error,
            } if vector == case.vector
                && error == case.error
                && case.address.is_none_or(|expected| expected == address) => {}
            _ => return Err(case.name),
        }
        let _ = console.line(format_args!("HOSTILE {} OK\n", case.name));
    }

    // Repeated crash/relaunch cycles must not destabilize the kernel: each
    // fresh process faults on the same vector and is reaped completely.
    for _ in 0..HOSTILE_CRASH_CYCLES {
        let child = spawn_with(program::HOSTILE_PROBE, 0, 8).map_err(|_| "hostile crash spawn")?;
        match wait(Some(child)).map_err(|_| "hostile crash wait")? {
            Outcome::Faulted {
                vector: VECTOR_DIVIDE_ERROR,
                ..
            } => {}
            _ => return Err("hostile crash cycle outcome"),
        }
    }
    let _ = console.write_str("HOSTILE CRASH CYCLES OK\n");

    // A syscall flood from one task must not starve a well-behaved task: the
    // second witness finishes while the flood runs, then init kills and
    // reaps the flood.
    let flood = spawn_with(program::HOSTILE_PROBE, 0, HOSTILE_CASE_FLOOD)
        .map_err(|_| "hostile flood spawn")?;
    let second = spawn(program::HELLO_B).map_err(|_| "hostile second witness spawn")?;
    match wait_timeout(Some(second), HOSTILE_WITNESS_TICKS)
        .map_err(|_| "hostile second witness wait")?
    {
        Outcome::Exited(0) => {}
        _ => return Err("hostile flood witness outcome"),
    }
    kill(flood).map_err(|_| "hostile flood kill")?;
    match wait(Some(flood)).map_err(|_| "hostile flood wait")? {
        Outcome::Killed => {}
        _ => return Err("hostile flood outcome"),
    }
    let _ = console.write_str("HOSTILE FLOOD WITNESS OK\n");

    // S1: handle and object lifetime abuse — duplicates, stale and crafted
    // values, rights narrowing, bounded transfers, and a full handle table.
    let state = spawn_with(program::HOSTILE_PROBE, 0, HOSTILE_CASE_STATE_HANDLES)
        .map_err(|_| "hostile state spawn")?;
    expect_exit(state, 0, "hostile state handles outcome")?;
    let _ = console.write_str("HOSTILE STATE HANDLES OK\n");

    // S2: process lifecycle. The process table fails closed at its bound and
    // recovers; kill/wait/info edges around reaping stay exact.
    let bomb = spawn_with(program::HOSTILE_PROBE, 0, HOSTILE_CASE_FORK_BOMB)
        .map_err(|_| "hostile bomb spawn")?;
    expect_exit(bomb, 0, "hostile fork bomb outcome")?;
    // Positive control: a fresh spawn works immediately after the bomb.
    let control = spawn(program::EXIT7).map_err(|_| "hostile post-bomb spawn")?;
    expect_exit(control, 7, "hostile post-bomb outcome")?;

    // Kill landing on a live child: no yield sits between spawn and kill, so
    // normally the child has never been scheduled; but the PIT can preempt
    // init in that window and let exit7 run to its own exit first, which the
    // kernel correctly answers with a no-op kill and `Exited(7)`. Retry until
    // the kill demonstrably arrived while the child was alive; the bounded
    // retry keeps the kill/refusal counters exact either way.
    let mut lost_race = 0u32;
    let child = loop {
        let child = spawn(program::EXIT7).map_err(|_| "hostile pre-run spawn")?;
        kill(child).map_err(|_| "hostile pre-run kill")?;
        // A second kill of the terminal child is a harmless no-op.
        kill(child).map_err(|_| "hostile double kill")?;
        match wait(Some(child)).map_err(|_| "hostile pre-run wait")? {
            Outcome::Killed => break child,
            Outcome::Exited(7) => {
                lost_race += 1;
                if lost_race > 100 {
                    return Err("hostile pre-run race");
                }
            }
            _ => return Err("hostile pre-run outcome"),
        }
    };
    // Reaping consumed the handle: every further use of it is refused.
    if kill(child) != Err(Error::BadHandle) {
        return Err("hostile kill after reap");
    }
    if wait(Some(child)) != Err(Error::BadHandle) {
        return Err("hostile double wait");
    }
    if info(Some(child)).map(|_| ()) != Err(Error::BadHandle) {
        return Err("hostile info after reap");
    }

    // A narrowed wait-only duplicate cannot kill; the original can, and
    // reaping consumes every duplicate of the child's handle.
    let child = spawn_with(program::SLEEPER, 0, u64::MAX).map_err(|_| "hostile narrowed spawn")?;
    let narrowed = duplicate(child.raw(), RIGHT_WAIT).map_err(|_| "hostile narrowed dup")?;
    if kill(Child::from_raw(narrowed)) != Err(Error::Rights) {
        return Err("hostile narrowed kill");
    }
    kill(child).map_err(|_| "hostile narrowed original")?;
    match wait(Some(child)).map_err(|_| "hostile narrowed wait")? {
        Outcome::Killed => {}
        _ => return Err("hostile narrowed outcome"),
    }
    if close(narrowed) != Err(Error::BadHandle) {
        return Err("hostile narrowed after reap");
    }

    // A bounded wait on a live child times out and leaves it alive.
    let child = spawn_with(program::SLEEPER, 0, u64::MAX).map_err(|_| "hostile timeout spawn")?;
    if wait_timeout(Some(child), HOSTILE_TIMEOUT_TICKS) != Err(Error::Timeout) {
        return Err("hostile wait timeout");
    }
    if info(Some(child)).map_err(|_| "hostile timeout info")?.state == INFO_STATE_TERMINAL {
        return Err("hostile timeout state");
    }
    kill(child).map_err(|_| "hostile timeout kill")?;
    match wait(Some(child)).map_err(|_| "hostile timeout wait")? {
        Outcome::Killed => {}
        _ => return Err("hostile timeout outcome"),
    }

    // A faulting parent releases its transferred pipe end and orphans its own
    // child: EOF on the pipe, and init adopts and reaps the sleeper.
    let pipe = Pipe::create().map_err(|_| "hostile case23 pipe")?;
    let writer = duplicate(pipe.raw(), RIGHT_WRITE).map_err(|_| "hostile case23 writer")?;
    let reader = duplicate(pipe.raw(), RIGHT_READ).map_err(|_| "hostile case23 reader")?;
    close(pipe.raw()).map_err(|_| "hostile case23 close")?;
    let child = spawn_with(
        program::HOSTILE_PROBE,
        writer,
        HOSTILE_CASE_FAULT_WITH_CHILD_AND_PIPE,
    )
    .map_err(|_| "hostile case23 spawn")?;
    close(writer).map_err(|_| "hostile case23 close writer")?;
    match wait(Some(child)).map_err(|_| "hostile case23 wait")? {
        Outcome::Faulted {
            vector: VECTOR_DIVIDE_ERROR,
            ..
        } => {}
        _ => return Err("hostile case23 outcome"),
    }
    let mut byte = [0u8; 1];
    if Pipe::from_raw(reader).read_once(&mut byte) != Ok(0) {
        return Err("hostile case23 eof");
    }
    close(reader).map_err(|_| "hostile case23 close reader")?;
    reap_adoptee(
        witness_pid,
        &mut witness_reaped,
        Outcome::Exited(0),
        "hostile case23 adoptee",
    )?;

    // A parent killed while blocked in `wait`: its child is adopted.
    let child = spawn_with(program::HOSTILE_PROBE, 0, HOSTILE_CASE_MIDDLE_WAITER)
        .map_err(|_| "hostile case24 spawn")?;
    expect_waiting(child, "hostile case24 waiting")?;
    kill(child).map_err(|_| "hostile case24 kill")?;
    match wait(Some(child)).map_err(|_| "hostile case24 wait")? {
        Outcome::Killed => {}
        _ => return Err("hostile case24 outcome"),
    }
    reap_adoptee(
        witness_pid,
        &mut witness_reaped,
        Outcome::Exited(0),
        "hostile case24 adoptee",
    )?;

    // A process killed while blocked in a pipe read releases its end: the
    // surviving writer sees a broken pipe, not a hang.
    let pipe = Pipe::create().map_err(|_| "hostile case25 pipe")?;
    let writer = duplicate(pipe.raw(), RIGHT_WRITE).map_err(|_| "hostile case25 writer")?;
    let reader = duplicate(pipe.raw(), RIGHT_READ).map_err(|_| "hostile case25 reader")?;
    close(pipe.raw()).map_err(|_| "hostile case25 close")?;
    let child = spawn_with(program::HOSTILE_PROBE, reader, HOSTILE_CASE_BLOCKED_READER)
        .map_err(|_| "hostile case25 spawn")?;
    close(reader).map_err(|_| "hostile case25 close reader")?;
    expect_waiting(child, "hostile case25 waiting")?;
    kill(child).map_err(|_| "hostile case25 kill")?;
    match wait(Some(child)).map_err(|_| "hostile case25 wait")? {
        Outcome::Killed => {}
        _ => return Err("hostile case25 outcome"),
    }
    if Pipe::from_raw(writer).write_once(&[7u8]) != Err(Error::BrokenPipe) {
        return Err("hostile case25 broken pipe");
    }
    close(writer).map_err(|_| "hostile case25 close writer")?;
    let _ = console.write_str("HOSTILE STATE LIFECYCLE OK\n");

    // S3: VM lifetime. Churn returns every frame it allocates; a faulting or
    // killed process leaves nothing mapped. The frame counts pin reclamation.
    let before = frame_counts()?;
    let churn = spawn_with(program::HOSTILE_PROBE, 0, HOSTILE_CASE_VM_CHURN)
        .map_err(|_| "hostile vm churn spawn")?;
    expect_exit(churn, 0, "hostile vm churn outcome")?;
    if frame_counts()? != before {
        return Err("hostile vm churn frames");
    }
    let before = frame_counts()?;
    let mapped = spawn_with(program::HOSTILE_PROBE, 0, HOSTILE_CASE_EXIT_MAPPED)
        .map_err(|_| "hostile exit-mapped spawn")?;
    match wait(Some(mapped)).map_err(|_| "hostile exit-mapped wait")? {
        Outcome::Faulted {
            vector: VECTOR_DIVIDE_ERROR,
            ..
        } => {}
        _ => return Err("hostile exit-mapped outcome"),
    }
    if frame_counts()? != before {
        return Err("hostile exit-mapped frames");
    }
    let before = frame_counts()?;
    let mapped = spawn_with(program::HOSTILE_PROBE, 0, HOSTILE_CASE_KILL_MAPPED)
        .map_err(|_| "hostile kill-mapped spawn")?;
    sleep(HOSTILE_KILL_DELAY_TICKS);
    kill(mapped).map_err(|_| "hostile kill-mapped kill")?;
    match wait(Some(mapped)).map_err(|_| "hostile kill-mapped wait")? {
        Outcome::Killed => {}
        _ => return Err("hostile kill-mapped outcome"),
    }
    if frame_counts()? != before {
        return Err("hostile kill-mapped frames");
    }
    let _ = console.write_str("HOSTILE STATE VM OK\n");

    // S4: bounded object tables fail closed at capacity, and a process that
    // exits still holding a full table drains every object it held.
    for (case, step) in [
        (HOSTILE_CASE_CELLS_EXHAUSTED, "hostile cells outcome"),
        (HOSTILE_CASE_PIPES_EXHAUSTED, "hostile pipes outcome"),
    ] {
        let before = frame_counts()?;
        let child = spawn_with(program::HOSTILE_PROBE, 0, case).map_err(|_| step)?;
        expect_exit(child, 0, step)?;
        if frame_counts()? != before {
            return Err("hostile objects frames");
        }
    }
    // Positive control: both object tables work again at once.
    let pipe = Pipe::create().map_err(|_| "hostile objects pipe")?;
    if pipe.write_once(&[0xa5; 4]) != Ok(4) {
        return Err("hostile objects pipe write");
    }
    let mut back = [0u8; 4];
    if pipe.read_once(&mut back) != Ok(4) || back != [0xa5; 4] {
        return Err("hostile objects pipe read");
    }
    close(pipe.raw()).map_err(|_| "hostile objects pipe close")?;
    let cell = Cell::create(1).map_err(|_| "hostile objects cell")?;
    if cell.transition(0, 2) != Ok(1) {
        return Err("hostile objects cell transition");
    }
    if cell.read() != Ok((1, 2)) {
        return Err("hostile objects cell read");
    }
    close(cell.raw()).map_err(|_| "hostile objects cell close")?;
    let _ = console.write_str("HOSTILE STATE OBJECTS OK\n");

    // S5: an innocent witness makes bounded progress while a hostile worker
    // churns spawn/map/pipe/cell cycles with no yields, preempted by the PIT;
    // the unbounded churner is then killed mid-sequence and strays drain.
    let churn_witness = spawn(program::ISOLATION).map_err(|_| "hostile churn witness spawn")?;
    let churner = spawn_with(program::HOSTILE_PROBE, 0, HOSTILE_CASE_CHURN)
        .map_err(|_| "hostile churn spawn")?;
    match wait_timeout(Some(churn_witness), HOSTILE_WITNESS_TICKS)
        .map_err(|_| "hostile churn witness wait")?
    {
        Outcome::Exited(0) => {}
        _ => return Err("hostile churn witness outcome"),
    }
    match wait_timeout(Some(churner), HOSTILE_WITNESS_TICKS).map_err(|_| "hostile churn wait")? {
        Outcome::Exited(0) => {}
        _ => return Err("hostile churn outcome"),
    }
    let forever = spawn_with(program::HOSTILE_PROBE, 0, HOSTILE_CASE_CHURN_FOREVER)
        .map_err(|_| "hostile churn-forever spawn")?;
    sleep(HOSTILE_KILL_DELAY_TICKS);
    kill(forever).map_err(|_| "hostile churn-forever kill")?;
    match wait(Some(forever)).map_err(|_| "hostile churn-forever wait")? {
        Outcome::Killed => {}
        _ => return Err("hostile churn-forever outcome"),
    }
    // Adopted strays of the killed churner (an in-flight exit7 child) finish
    // on their own and drain here; witness #1 may surface first.
    loop {
        match wait_any_timeout(HOSTILE_WITNESS_TICKS) {
            Ok(result) if result.pid == witness_pid => {
                if witness_reaped || result.outcome != Outcome::Exited(0) {
                    return Err("hostile drain witness");
                }
                witness_reaped = true;
            }
            Ok(result) if result.outcome == Outcome::Exited(7) => {}
            Err(Error::NoChild) => break,
            _ => return Err("hostile drain outcome"),
        }
    }
    let _ = console.write_str("HOSTILE STATE CHURN OK\n");

    // The witness present since before every hostile act must have finished
    // cleanly by now: the scheduler kept making progress throughout. (A
    // `wait_any` in the state phases may already have collected it.)
    if !witness_reaped {
        match wait_timeout(Some(witness), HOSTILE_WITNESS_TICKS)
            .map_err(|_| "hostile witness wait")?
        {
            Outcome::Exited(0) => {}
            _ => return Err("hostile witness outcome"),
        }
    }
    let _ = console.write_str("HOSTILE WITNESS OK\n");
    Ok(())
}
