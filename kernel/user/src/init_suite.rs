//! The mode-0 qualification suite, selected only by test-init since #185.
//! Bodies, order and authority storage are unchanged from production init.
use super::init_topology::require_process_count;
use super::{
    Cell, Child, Console, Error, INFO_STATE_LIVE, INFO_STATE_TERMINAL, INFO_STATE_WAITING,
    LineBuffer, MACHINE, MACHINE_RIGHT_RECOVER, MACHINE_RIGHT_RESTART, MACHINE_RIGHT_STOP,
    MAX_SPAWN_HANDLES, Outcome, Pipe, RIGHT_KILL, RIGHT_READ, RIGHT_WAIT, RIGHT_WRITE,
    STOP_CODE_MAX, STOP_CODE_MIN, SUPERVISOR_WAIT_TICKS, SpawnHandleCopy, USER_ADDRESS_LIMIT,
    USER_HEAP_BASE, USER_STACK_BASE, USER_STACK_TOP, VECTOR_GENERAL_PROTECTION,
    VECTOR_INVALID_OPCODE, VECTOR_PAGE_FAULT, Write, abi_version, close, duplicate, expect_waiting,
    frame_stats, frame_stats_raw, info, kill, machine_recover, machine_restart, machine_stop, map,
    pipe_info, pipe_info_raw, program, sleep, spawn, spawn_captured, spawn_many_copy,
    spawn_many_copy_raw, spawn_with, time, unmap, wait, wait_any, wait_any_timeout, wait_timeout,
    wall_clock, yield_now,
};

/// Maximum child capacity with no kernel-reserved qualification processes.
const SPAWN_CAPACITY: usize = absd_abi::syscall::MAX_PROCESS_SLOTS - 1;
const PROCESS_TABLE_CAPACITY: usize = SPAWN_CAPACITY + 1;
const STRESS_CYCLES: usize = 200;
const HANDLE_LIFETIME_CYCLES: usize = 8;
const OBJECT_CAPACITY_CYCLES: usize = 3;
/// Lines the pipe child sends; 16 bytes each, more than the pipe holds.
const PIPER_LINES: u64 = 150;

/// The machine handle is authority like any other handle: it narrows, it
/// names nothing in another process, and the kernel refuses every attempt
/// to end the machine without the right, including the retired
/// boot-mode-gated `stop` (syscall 28). The suite then closes it.
pub(super) fn verify_machine_right(console: Console) -> Result<(), &'static str> {
    let machine = unsafe { MACHINE };
    if machine == 0 {
        return Err("no machine handle");
    }
    if duplicate(machine, RIGHT_READ) != Err(Error::Rights) {
        return Err("machine handle took a right outside its kind");
    }
    let stop_only = duplicate(machine, MACHINE_RIGHT_STOP).map_err(|_| "machine stop-only")?;
    let restart_only =
        duplicate(machine, MACHINE_RIGHT_RESTART).map_err(|_| "machine restart-only")?;
    let recover_only =
        duplicate(machine, MACHINE_RIGHT_RECOVER).map_err(|_| "machine recover-only")?;
    let retired = unsafe { absd_user::syscall3(28, STOP_CODE_MIN, 0, 0) };
    // Each right is its own: restart does not imply recover, and recover
    // implies neither stop nor restart. Every refusal is logged.
    if machine_stop(restart_only, STOP_CODE_MIN) != Error::Rights
        || machine_restart(stop_only) != Err(Error::Rights)
        || machine_recover(stop_only) != Error::Rights
        || machine_recover(restart_only) != Error::Rights
        || machine_stop(recover_only, STOP_CODE_MIN) != Error::Rights
        || machine_restart(recover_only) != Err(Error::Rights)
        || machine_recover(0) != Error::BadHandle
        || machine_stop(stop_only, STOP_CODE_MIN - 1) != Error::Invalid
        || machine_stop(stop_only, STOP_CODE_MAX + 1) != Error::Invalid
        || machine_stop(0, STOP_CODE_MIN) != Error::BadHandle
        || machine_stop(console.raw(), STOP_CODE_MIN) != Error::BadHandle
        || retired != absd_abi::syscall::ERROR_NOT_IMPLEMENTED
    {
        return Err("machine right refusal");
    }
    // A child holds no machine handle unless one is copied to it: init's
    // handle value names nothing there, and a restart-only copy can neither
    // recover nor stop.
    for (handed, refused) in [(0, 1), (restart_only, 2)] {
        let child = spawn_with(program::MACHINE_PROBE, handed, machine)
            .map_err(|_| "machine probe spawn")?;
        if wait(Some(child)) != Ok(Outcome::Exited(refused)) {
            return Err("machine probe outcome");
        }
    }
    for handle in [stop_only, restart_only, recover_only, machine] {
        close(handle).map_err(|_| "machine handle close")?;
    }
    unsafe { MACHINE = 0 };
    let _ = console.write_str("MACHINE RIGHT OK\n");
    Ok(())
}

fn expect_client_service_process_baseline(reserve: usize) -> Result<(), &'static str> {
    require_process_count(2 + reserve, "client service drained census")
}

pub(super) fn run(
    console: Console,
    reserve: usize,
    client_progress: &mut ClientServiceProgress,
) -> Result<(), &'static str> {
    // Phase 1: the demonstration programs.
    let a = spawn(program::HELLO_A).map_err(|_| "spawn hello-a")?;
    let b = spawn(program::HELLO_B).map_err(|_| "spawn hello-b")?;
    let seven = spawn(program::EXIT7).map_err(|_| "spawn exit7")?;
    let faulty = spawn(program::FAULT).map_err(|_| "spawn fault")?;
    expect_exit(a, 0, "hello-a outcome")?;
    expect_exit(b, 0, "hello-b outcome")?;
    expect_exit(seven, 7, "exit7 outcome")?;
    expect_fault(faulty, "fault outcome")?;

    // Other exception classes are process failures too, reported by vector.
    let trap = spawn(program::TRAP).map_err(|_| "spawn trap")?;
    let privileged = spawn(program::PRIVILEGED).map_err(|_| "spawn privileged")?;
    match wait(Some(trap)) {
        Ok(Outcome::Faulted {
            vector: VECTOR_INVALID_OPCODE,
            error: 0,
            ..
        }) => {}
        _ => return Err("trap outcome"),
    }
    match wait(Some(privileged)) {
        Ok(Outcome::Faulted {
            vector: VECTOR_GENERAL_PROTECTION,
            error: 0,
            ..
        }) => {}
        _ => return Err("privileged outcome"),
    }

    // Anonymous memory: map/unmap cycles, an exact fault on an unmapped
    // page, and the implicit guard page below the user stack.
    let heap = spawn(program::HEAP).map_err(|_| "spawn heap")?;
    expect_exit(heap, 0, "heap outcome")?;
    let alloc_probe = spawn(program::ALLOC_PROBE).map_err(|_| "spawn alloc probe")?;
    expect_exit(alloc_probe, 0, "alloc probe outcome")?;
    let isolation_a = spawn(program::ISOLATION).map_err(|_| "spawn isolation a")?;
    let isolation_b = spawn(program::ISOLATION).map_err(|_| "spawn isolation b")?;
    expect_exit(isolation_a, 0, "isolation a outcome")?;
    expect_exit(isolation_b, 0, "isolation b outcome")?;
    let _ = console.write_str("ADDRESS SPACE ISOLATION OK\n");
    let stack_grow = spawn(program::STACK_GROW).map_err(|_| "spawn stack-grow")?;
    expect_exit(stack_grow, 0, "stack-grow outcome")?;
    let stack_jump = spawn(program::STACK_JUMP).map_err(|_| "spawn stack-jump")?;
    match wait(Some(stack_jump)) {
        Ok(Outcome::Faulted {
            vector: VECTOR_PAGE_FAULT,
            address,
            error: 0x6,
        }) if address == USER_STACK_TOP - 4 * 4096 => {}
        _ => return Err("stack-jump outcome"),
    }
    let _ = console.write_str("STACK GROW ISOLATION OK\n");
    let unmapped = spawn(program::UNMAPPED).map_err(|_| "spawn unmapped")?;
    match wait(Some(unmapped)) {
        Ok(Outcome::Faulted {
            vector: VECTOR_PAGE_FAULT,
            address,
            error: 0x4,
        }) if address == USER_HEAP_BASE => {}
        _ => return Err("unmapped outcome"),
    }
    let overflow = spawn(program::OVERFLOW).map_err(|_| "spawn overflow")?;
    match wait(Some(overflow)) {
        Ok(Outcome::Faulted {
            vector: VECTOR_PAGE_FAULT,
            address,
            error: 0x6,
        }) if (USER_STACK_BASE - 4096..USER_STACK_BASE).contains(&address) => {}
        _ => return Err("overflow outcome"),
    }

    // The first native object: conditional transitions on a kernel cell.
    let cell = spawn(program::CELL).map_err(|_| "spawn cell")?;
    expect_exit(cell, 0, "cell outcome")?;

    // Handle transfer: three children race on one cell handed over at
    // spawn. Every successful transition adds exactly one, so the final
    // version and value are known regardless of interleaving.
    let shared = Cell::create(0).map_err(|_| "create shared cell")?;
    match spawn_with(program::SHARED, shared.raw() + 1, 1) {
        Err(Error::BadHandle) => {}
        _ => return Err("spawn with bogus handle"),
    }
    let racers = [
        spawn_with(program::SHARED, shared.raw(), 1).map_err(|_| "spawn racer")?,
        spawn_with(program::SHARED, shared.raw(), 2).map_err(|_| "spawn racer")?,
        spawn_with(program::SHARED, shared.raw(), 3).map_err(|_| "spawn racer")?,
    ];
    for racer in racers {
        expect_exit(racer, 0, "racer outcome")?;
    }
    if shared.read() != Ok((150, 150)) {
        return Err("shared cell state");
    }
    // Rights reduction: a child holding a read-only duplicate cannot move
    // the cell, and the reference it held is released when it exits.
    let readonly = duplicate(shared.raw(), RIGHT_READ).map_err(|_| "duplicate read-only")?;
    let reader = spawn_with(program::READONLY, readonly, 0).map_err(|_| "spawn readonly")?;
    expect_exit(reader, 0, "readonly outcome")?;
    if shared.read() != Ok((150, 150)) {
        return Err("read-only child changed the cell");
    }
    close(readonly).map_err(|_| "close read-only")?;
    close(shared.raw()).map_err(|_| "close shared cell")?;

    verify_multi_handle_spawn(console)?;
    verify_pipe_cell_composition(console)?;
    verify_pipe_info(console)?;
    verify_input_stream(console)?;
    verify_handle_lifetime_stress(console)?;

    // Blocking on change: a watcher sleeps on the cell while init advances
    // it to the stop mark, and a wait on an already-moved version returns
    // at once.
    let watched = Cell::create(0).map_err(|_| "create watched cell")?;
    let watcher = spawn_with(program::WATCHER, watched.raw(), 0).map_err(|_| "spawn watcher")?;
    let mut version = 0;
    for step in 1..=100u64 {
        version = watched
            .transition(version, step)
            .map_err(|_| "advance watched cell")?;
        if step % 10 == 0 {
            yield_now();
        }
    }
    if watched.wait_change(0) != Ok(100) {
        return Err("wait on moved cell");
    }
    expect_exit(watcher, 0, "watcher outcome")?;
    close(watched.raw()).map_err(|_| "close watched cell")?;

    // Pipes: a child streams numbered lines through a write end; init
    // reads until the child's exit drops the last writer. The stream is
    // larger than the pipe, so both sides block and wake along the way.
    let both = Pipe::create().map_err(|_| "create pipe")?;
    let reading = Pipe::from_raw(duplicate(both.raw(), RIGHT_READ).map_err(|_| "dup read end")?);
    let writing = duplicate(both.raw(), RIGHT_WRITE).map_err(|_| "dup write end")?;
    close(both.raw()).map_err(|_| "close both ends")?;
    let piper = spawn_with(program::PIPER, writing, PIPER_LINES).map_err(|_| "spawn piper")?;
    close(writing).map_err(|_| "close init write end")?;
    let mut total = 0;
    let mut newlines = 0;
    let mut expected = 0u64;
    let mut carry = [0u8; 16];
    let mut carried = 0;
    loop {
        let mut chunk = [0u8; 100];
        let count = reading.read_once(&mut chunk).map_err(|_| "pipe read")?;
        if count == 0 {
            break;
        }
        total += count;
        for &byte in &chunk[..count] {
            carry[carried] = byte;
            carried += 1;
            if byte == b'\n' {
                // Every line must arrive whole, in order, exactly once.
                let mut line = *b"piper: line 000\n";
                line[12] = b'0' + (expected / 100 % 10) as u8;
                line[13] = b'0' + (expected / 10 % 10) as u8;
                line[14] = b'0' + (expected % 10) as u8;
                if carry[..carried] != line {
                    return Err("pipe line content");
                }
                expected += 1;
                newlines += 1;
                carried = 0;
            }
        }
    }
    if newlines != PIPER_LINES || total != (PIPER_LINES * 16) as usize || carried != 0 {
        return Err("pipe stream length");
    }
    expect_exit(piper, 0, "piper outcome")?;
    // Reading from a drained pipe with no writer stays at end of file.
    if reading.read_once(&mut [0u8; 8]) != Ok(0) {
        return Err("pipe eof");
    }
    close(reading.raw()).map_err(|_| "close read end")?;
    // A write with no reader left is refused, not blocked.
    let lonely = Pipe::create().map_err(|_| "create lonely pipe")?;
    let writer = Pipe::from_raw(duplicate(lonely.raw(), RIGHT_WRITE).map_err(|_| "dup lonely")?);
    close(lonely.raw()).map_err(|_| "close lonely")?;
    match writer.write_once(b"x") {
        Err(Error::BrokenPipe) => {}
        _ => return Err("write without reader"),
    }
    close(writer.raw()).map_err(|_| "close lonely writer")?;
    let _ = console.write_str("init: pipe stream verified\n");

    // Output capture: a child spawned with a pipe as its console writes its
    // ordinary greeting into the pipe, and nothing reaches the serial port.
    let capture = Pipe::create().map_err(|_| "create capture pipe")?;
    let capture_read =
        Pipe::from_raw(duplicate(capture.raw(), RIGHT_READ).map_err(|_| "dup capture read")?);
    let capture_write = duplicate(capture.raw(), RIGHT_WRITE).map_err(|_| "dup capture write")?;
    close(capture.raw()).map_err(|_| "close capture")?;
    let not_a_console = Cell::create(0).map_err(|_| "create decoy cell")?;
    match spawn_captured(program::HELLO_B, not_a_console.raw(), 0) {
        Err(Error::BadHandle) => {}
        _ => return Err("capture into a cell"),
    }
    close(not_a_console.raw()).map_err(|_| "close decoy cell")?;
    match spawn_captured(program::HELLO_B, capture_read.raw(), 0) {
        Err(Error::Rights) => {}
        _ => return Err("capture into a read-only end"),
    }
    let both_ends = Pipe::create().map_err(|_| "create undivided pipe")?;
    match spawn_captured(program::HELLO_B, both_ends.raw(), 0) {
        Err(Error::Rights) => {}
        _ => return Err("capture into an undivided pipe"),
    }
    close(both_ends.raw()).map_err(|_| "close undivided pipe")?;
    let captured =
        spawn_captured(program::HELLO_B, capture_write, 0).map_err(|_| "spawn captured")?;
    close(capture_write).map_err(|_| "close capture write")?;
    let mut collected = [0u8; 64];
    let mut filled = 0;
    loop {
        let count = capture_read
            .read_once(&mut collected[filled..])
            .map_err(|_| "capture read")?;
        if count == 0 {
            break;
        }
        filled += count;
    }
    if &collected[..filled] != b"user-B: hello from ELF userspace\n" {
        return Err("captured bytes");
    }
    expect_exit(captured, 0, "captured outcome")?;
    close(capture_read.raw()).map_err(|_| "close capture read")?;
    let _ = console.write_str("init: captured child output through a pipe\n");

    // Time: a child sleeps on the kernel clock while init waits with a
    // timeout too short to see it exit, then without one. A wait on a cell
    // nobody moves ends by timeout. Both leave nothing runnable meanwhile,
    // so the kernel has to idle until the timer wakes someone.
    let started = time();
    let sleeper = spawn_with(program::SLEEPER, 0, 40).map_err(|_| "spawn sleeper")?;
    match wait_timeout(Some(sleeper), 5) {
        Err(Error::Timeout) => {}
        _ => return Err("wait timeout"),
    }
    expect_exit(sleeper, 0, "sleeper outcome")?;
    if time() < started + 40 {
        return Err("sleep too short");
    }
    let still = Cell::create(0).map_err(|_| "create still cell")?;
    let before = time();
    match still.wait_change_timeout(0, 10) {
        Err(Error::Timeout) => {}
        _ => return Err("cell wait timeout"),
    }
    if time() < before + 10 {
        return Err("cell wait timeout too short");
    }
    close(still.raw()).map_err(|_| "close still cell")?;
    let _ = console.write_str("init: timed waits verified\n");

    // The ABI generation: a constant, the same on every call, equal to the
    // value this program was built against (the platform runtime refuses to
    // start on any other).
    let generation = abi_version().map_err(|_| "abi version")?;
    if generation != absd_abi::KERNEL_ABI || abi_version() != Ok(generation) {
        return Err("abi version mismatch");
    }
    let mut line = LineBuffer::new();
    let _ = writeln!(line, "ABI VERSION OK n={generation}");
    let _ = console.write_all(line.as_bytes());

    // The wall clock: the CMOS RTC, whole seconds. It must read, must not
    // run backwards, and must advance across a sleep of more than a second
    // (PIT ticks count delivered interrupts, so they never run ahead of
    // real time). The host checks the value against its own clock.
    let first = wall_clock().map_err(|_| "wall clock read")?;
    sleep(1_100);
    let second = wall_clock().map_err(|_| "wall clock second read")?;
    if second <= first {
        return Err("wall clock did not advance");
    }
    let mut line = LineBuffer::new();
    let _ = writeln!(
        line,
        "WALL CLOCK OK seconds={first} advanced={}",
        second - first
    );
    let _ = console.write_all(line.as_bytes());

    // Frame counts: one consistent allocator state per call. Mapping pages
    // moves exactly that many frames (plus any page tables) from free to
    // allocated and unmapping returns them; the tracked total never
    // changes after boot; a bad record address is refused.
    let before = frame_stats().map_err(|_| "frame stats")?;
    let total = before.free_frames + before.allocated_frames;
    if before.frame_bytes != 4096
        || before.allocation_limit != absd_abi::syscall::FRAME_LIMIT_NONE
        || before.free_frames == 0
    {
        return Err("frame stats record");
    }
    let pages = absd_abi::syscall::MAX_MAP_PAGES;
    let mapped = map(pages).map_err(|_| "frame stats map")?;
    let during = frame_stats().map_err(|_| "frame stats during")?;
    unmap(mapped, pages).map_err(|_| "frame stats unmap")?;
    let after = frame_stats().map_err(|_| "frame stats after")?;
    if during.free_frames + during.allocated_frames != total
        || after.free_frames + after.allocated_frames != total
        || during.allocated_frames < before.allocated_frames + pages
        || after.allocated_frames + pages > during.allocated_frames
    {
        return Err("frame stats accounting");
    }
    if Error::from_code(frame_stats_raw(0)) != Error::Fault {
        return Err("frame stats bad address");
    }
    let mut line = LineBuffer::new();
    let _ = writeln!(
        line,
        "FRAME STATS OK tracked={total} free={} allocated={} limit=none mapped={}",
        before.free_frames,
        before.allocated_frames,
        during.allocated_frames - before.allocated_frames
    );
    let _ = console.write_all(line.as_bytes());

    // Process metadata: about ourselves, about a live child, and about a
    // finished child whose outcome has not been collected yet.
    let me = info(None).map_err(|_| "info self")?;
    if me.pid != 1 || me.parent != 0 || me.program != program::INIT || me.state != INFO_STATE_LIVE {
        return Err("info self record");
    }
    let napper = spawn_with(program::SLEEPER, 0, 5).map_err(|_| "spawn napper")?;
    let child = info(Some(napper)).map_err(|_| "info child")?;
    if child.pid <= 1
        || child.parent != 1
        || child.program != program::SLEEPER
        || (child.state != INFO_STATE_LIVE && child.state != INFO_STATE_WAITING)
    {
        return Err("info child record");
    }
    // Elapsed ticks do not prove the child's continuation has run to exit.
    // Observe the unreaped terminal record under the existing bounded
    // supervision deadline; wait below still checks its exact outcome.
    let deadline = time().saturating_add(SUPERVISOR_WAIT_TICKS);
    loop {
        let record = info(Some(napper)).map_err(|_| "info finished child")?;
        match record.state {
            INFO_STATE_TERMINAL => break,
            INFO_STATE_LIVE | INFO_STATE_WAITING if time() < deadline => yield_now(),
            _ => return Err("info terminal state"),
        }
    }
    expect_exit(napper, 0, "napper outcome")?;
    match info(Some(napper)) {
        Err(Error::BadHandle) => {}
        _ => return Err("info after reap"),
    }

    verify_process_rights(console)?;

    // Cancellation: a child blocked forever on a cell nobody moves is
    // ended by kill; everything it held comes back and wait says Killed.
    let frozen = Cell::create(0).map_err(|_| "create frozen cell")?;
    let stuck = spawn_with(program::WATCHER, frozen.raw(), 0).map_err(|_| "spawn stuck watcher")?;
    expect_waiting(stuck, "stuck watcher not blocked")?;
    kill(stuck).map_err(|_| "kill")?;
    kill(stuck).map_err(|_| "kill again")?;
    match wait(Some(stuck)) {
        Ok(Outcome::Killed) => {}
        _ => return Err("killed outcome"),
    }
    match kill(stuck) {
        Err(Error::BadHandle) => {}
        _ => return Err("kill after reap"),
    }
    close(frozen.raw()).map_err(|_| "close frozen cell")?;
    let _ = console.write_str("init: cancellation verified\n");

    // Bounded transfers: with both ends held here, a read of the empty pipe
    // and a write into the full pipe each end by timeout instead of
    // waiting for a peer that never comes.
    let idle_pipe = Pipe::create().map_err(|_| "create idle pipe")?;
    let before = time();
    match idle_pipe.read_timeout(&mut [0u8; 8], 5) {
        Err(Error::Timeout) => {}
        _ => return Err("pipe read timeout"),
    }
    if time() < before + 5 {
        return Err("pipe read timeout too short");
    }
    let filler = [b'x'; 256];
    loop {
        match idle_pipe.write_timeout(&filler, 5) {
            Ok(_) => {}
            Err(Error::Timeout) => break,
            Err(_) => return Err("pipe fill"),
        }
    }
    close(idle_pipe.raw()).map_err(|_| "close idle pipe")?;
    let _ = console.write_str("init: bounded transfers verified\n");

    // Two concurrent SSE users must each keep their own register state.
    let fpu_a = spawn(program::FPU).map_err(|_| "spawn fpu")?;
    let fpu_b = spawn(program::FPU).map_err(|_| "spawn fpu")?;
    expect_exit(fpu_a, 0, "fpu outcome")?;
    expect_exit(fpu_b, 0, "fpu outcome")?;
    // Reaping closed the handle: it cannot be waited on or closed again.
    match wait(Some(fpu_b)) {
        Err(Error::BadHandle) => {}
        _ => return Err("stale child handle"),
    }
    match close(fpu_b.raw()) {
        Err(Error::BadHandle) => {}
        _ => return Err("close stale handle"),
    }
    // A closed process handle no longer waits, but wait-any still reaps.
    let closed = spawn(program::EXIT7).map_err(|_| "spawn closed")?;
    close(closed.raw()).map_err(|_| "close child handle")?;
    match wait(Some(closed)) {
        Err(Error::BadHandle) => {}
        _ => return Err("wait on closed handle"),
    }
    match wait_any() {
        Ok(result) if result.outcome == Outcome::Exited(7) => {}
        _ => return Err("wait-any after close"),
    }
    let _ = console.write_str("init: demonstration outcomes verified\n");

    verify_init_reaper(console)?;
    verify_supervision(console)?;
    verify_service_recovery(console)?;
    verify_client_service(console, reserve, client_progress)?;
    client_progress.location = None;

    // Phase 2: a worker applies a request and faults before reply. Its retained
    // cell stays inspectable while all process slots refuse the higher-
    // generation reconciler, which succeeds once one filler is reaped.
    let pressured = Cell::create(0).map_err(|_| "create pressured recovery cell")?;
    const PRESSURED_REQUEST: u64 = 0xd4;
    let (uncertain, uncertain_pid) = spawn_recovery_live(
        pressured,
        6,
        PRESSURED_REQUEST,
        program::RECOVERY_MODE_APPLY_THEN_FAULT,
    )?;
    report_recovery_instance(console, 6, uncertain_pid, PRESSURED_REQUEST);
    expect_recovery_fault(uncertain, "pressured predecessor outcome")?;
    if pressured.read() != Ok((1, PRESSURED_REQUEST)) {
        return Err("pressured predecessor state");
    }
    let recovery_fill_count = SPAWN_CAPACITY - reserve;
    let mut fillers = [Child::from_raw(0); SPAWN_CAPACITY];
    for filler in &mut fillers[..recovery_fill_count] {
        *filler = spawn(program::EXIT7).map_err(|_| "spawn to capacity")?;
    }
    require_process_count(PROCESS_TABLE_CAPACITY, "recovery full census")?;
    match spawn_recovery(
        pressured,
        7,
        PRESSURED_REQUEST,
        program::RECOVERY_MODE_RECONCILE,
    ) {
        Err(Error::Again) => {}
        Err(_) => return Err("wrong pressured supervisor error"),
        Ok(_) => return Err("pressured supervisor unexpectedly spawned"),
    }
    if pressured.read() != Ok((1, PRESSURED_REQUEST)) {
        return Err("pressured refusal changed recovery cell");
    }
    let _ = console.write_str("RECOVERY REPLACEMENT REFUSED\n");

    let released_pid = info(Some(fillers[0]))
        .map_err(|_| "inspect pressured filler")?
        .pid;
    expect_exit(fillers[0], 7, "reap pressured filler")?;
    require_process_count(PROCESS_TABLE_CAPACITY - 1, "recovery one-slot census")?;
    let replacement = match spawn_recovery(
        pressured,
        7,
        PRESSURED_REQUEST,
        program::RECOVERY_MODE_RECONCILE,
    ) {
        Ok(child) => child,
        Err(_) => return Err("pressured supervisor replacement spawn"),
    };
    require_process_count(PROCESS_TABLE_CAPACITY, "recovery replacement census")?;
    let replacement_info = info(Some(replacement)).map_err(|_| "inspect pressured replacement")?;
    let supervisor_pid = info(None).map_err(|_| "inspect pressured supervisor")?.pid;
    if replacement_info.pid == released_pid
        || replacement_info.parent != supervisor_pid
        || replacement_info.program != program::RECOVERY_WORKER
        || (replacement_info.state != INFO_STATE_LIVE
            && replacement_info.state != INFO_STATE_WAITING
            && replacement_info.state != INFO_STATE_TERMINAL)
    {
        return Err("pressured replacement identity");
    }
    report_recovery_instance(console, 7, replacement_info.pid, PRESSURED_REQUEST);
    if replacement_info.pid == uncertain_pid {
        return Err("pressured recovery reused predecessor pid");
    }
    expect_recovery_exit(replacement, "pressured recovery outcome")?;
    require_process_count(
        PROCESS_TABLE_CAPACITY - 1,
        "recovery replacement exit census",
    )?;
    if pressured.read() != Ok((1, PRESSURED_REQUEST)) {
        return Err("pressured replacement transition");
    }
    close(pressured.raw()).map_err(|_| "close pressured recovery cell")?;
    let _ = console.write_str("RECOVERY RESOURCE REFUSAL OK\n");
    let _ = console.write_str("SUPERVISOR RESOURCE REFUSAL OK\n");
    let _ = console.write_str("SERVICE RECOVERY OK\n");

    for _ in 1..recovery_fill_count {
        match wait_any() {
            Ok(result) if result.outcome == Outcome::Exited(7) => {}
            _ => return Err("wait-any outcome"),
        }
    }
    require_process_count(1 + reserve, "recovery drained census")?;
    match wait_any() {
        Err(Error::NoChild) => {}
        _ => return Err("wait with no children"),
    }
    // Teardown must make a process slot immediately reusable.
    let reused = spawn(program::EXIT7).map_err(|_| "spawn after process capacity")?;
    expect_exit(reused, 7, "process capacity reuse outcome")?;
    let _ = console.write_str("init: spawn capacity bounded and reaped\n");
    let _ = console.write_str("PROCESS CAPACITY OK\n");

    verify_handle_capacity(console)?;
    verify_object_capacity(console)?;

    // Phase 3: sequential spawn/exit/reap cycles, every fourth one a fault.
    for cycle in 0..STRESS_CYCLES {
        if cycle % 4 == 0 {
            let pid = spawn(program::FAULT).map_err(|_| "stress spawn fault")?;
            expect_fault(pid, "stress fault outcome")?;
        } else {
            let pid = spawn(program::EXIT7).map_err(|_| "stress spawn exit7")?;
            expect_exit(pid, 7, "stress exit outcome")?;
        }
    }
    let _ = console.write_str("init: lifecycle stress complete\n");
    Ok(())
}

fn verify_multi_handle_spawn(console: Console) -> Result<(), &'static str> {
    let cell = Cell::create(41).map_err(|_| "create multi cell")?;
    let readonly = duplicate(cell.raw(), RIGHT_READ).map_err(|_| "duplicate multi read-only")?;
    let good = [
        SpawnHandleCopy::new(cell.raw(), RIGHT_READ),
        SpawnHandleCopy::new(cell.raw(), RIGHT_WRITE),
        SpawnHandleCopy::console(console.raw(), RIGHT_WRITE),
    ];

    // The kernel validates the complete user range before looking at any
    // source handle, and refuses counts outside the fixed ABI bound.
    match spawn_many_copy_raw(program::MULTI_HANDLE, USER_ADDRESS_LIMIT, 1) {
        Err(Error::Fault) => {}
        _ => return Err("multi invalid pointer"),
    }
    match spawn_many_copy_raw(
        program::MULTI_HANDLE,
        good.as_ptr() as u64,
        MAX_SPAWN_HANDLES as u64 + 1,
    ) {
        Err(Error::Invalid) => {}
        _ => return Err("multi oversized count"),
    }
    match spawn_many_copy(
        program::MULTI_HANDLE,
        &[SpawnHandleCopy::new(u64::MAX, RIGHT_READ)],
    ) {
        Err(Error::BadHandle) => {}
        _ => return Err("multi invalid source"),
    }
    match spawn_many_copy(
        program::MULTI_HANDLE,
        &[SpawnHandleCopy::new(readonly, RIGHT_READ | RIGHT_WRITE)],
    ) {
        Err(Error::Rights) => {}
        _ => return Err("multi rights escalation"),
    }

    // Duplicate source entries are accepted and arrive as distinct ordered
    // handles. A console replacement coexists with both ordinary copies.
    let first = spawn_many_copy(program::MULTI_HANDLE, &good).map_err(|_| "spawn multi first")?;
    let first_pid = info(Some(first)).map_err(|_| "info multi first")?.pid;
    expect_exit(first, 0, "multi first outcome")?;
    if cell.read() != Ok((1, 42)) {
        return Err("multi first transition");
    }

    // The wire vector stays at 64 while destination occupancy is 128. A full
    // legal copy vector now fits alongside the child's default Console.
    let maximum = [SpawnHandleCopy::new(cell.raw(), RIGHT_READ); MAX_SPAWN_HANDLES];
    // A full destination vector does not change a catalog program's entry ABI.
    match spawn_many_copy(program::EXIT7, &maximum) {
        Err(Error::Invalid) => {}
        _ => return Err("multi legacy vector entry"),
    }
    let capacity =
        spawn_many_copy(program::MULTI_HANDLE, &maximum).map_err(|_| "multi full transfer")?;
    expect_exit(capacity, 0, "multi full transfer outcome")?;
    let second =
        spawn_many_copy(program::MULTI_HANDLE, &good).map_err(|_| "spawn multi after rollback")?;
    if info(Some(second)).map_err(|_| "info multi second")?.pid != first_pid + 2 {
        return Err("multi failed request consumed pid");
    }
    expect_exit(second, 0, "multi second outcome")?;
    if cell.read() != Ok((2, 43)) {
        return Err("multi second transition");
    }
    // COPY semantics: all parent sources remain usable and explicitly close.
    if Cell::from_raw(readonly).read() != Ok((2, 43)) {
        return Err("multi parent source lost");
    }
    let console_probe = [SpawnHandleCopy::console(console.raw(), RIGHT_WRITE)];
    let console_parent = spawn_many_copy(program::MULTI_HANDLE, &console_probe)
        .map_err(|_| "spawn narrowed console parent")?;
    expect_exit(console_parent, 0, "narrowed console parent outcome")?;
    let _ = console.write_str("CHILD CONSOLE RIGHTS OK\n");
    close(readonly).map_err(|_| "close multi read-only")?;
    close(cell.raw()).map_err(|_| "close multi cell")?;
    let _ = console.write_str("MULTI HANDLE SPAWN OK\n");
    Ok(())
}

fn verify_pipe_cell_composition(console: Console) -> Result<(), &'static str> {
    let pipe = Pipe::create().map_err(|_| "create composed pipe")?;
    let reader = Pipe::from_raw(
        duplicate(pipe.raw(), RIGHT_READ).map_err(|_| "duplicate composed read end")?,
    );
    let writer = duplicate(pipe.raw(), RIGHT_WRITE).map_err(|_| "duplicate composed write end")?;
    close(pipe.raw()).map_err(|_| "close composed pipe")?;
    let cell = Cell::create(100).map_err(|_| "create composed cell")?;

    // The child gets exactly a write-only view of the shared cell and a
    // write-only pipe endpoint as its console. Neither source is moved out
    // of the parent; both are closed explicitly below after observation.
    let copies = [
        SpawnHandleCopy::new(cell.raw(), RIGHT_WRITE),
        SpawnHandleCopy::console(writer, RIGHT_WRITE),
    ];
    let child = spawn_many_copy(program::MULTI_HANDLE, &copies)
        .map_err(|_| "spawn pipe-cell composition")?;
    close(writer).map_err(|_| "close parent composed writer")?;

    // Drain to EOF before waiting. The child's short deterministic record
    // cannot fill the pipe, and EOF proves its last write endpoint closed.
    let mut captured = [0u8; 64];
    let mut length = 0;
    loop {
        let count = reader
            .read_once(&mut captured[length..])
            .map_err(|_| "read composed output")?;
        if count == 0 {
            break;
        }
        length += count;
        if length == captured.len() {
            return Err("composed output too long");
        }
    }
    if &captured[..length] != b"pipe-cell: version 1 value 101\n" {
        return Err("composed output content");
    }
    if reader.read_once(&mut [0u8; 1]) != Ok(0) {
        return Err("composed eof not stable");
    }
    expect_exit(child, 0, "pipe-cell child outcome")?;
    if cell.read() != Ok((1, 101)) {
        return Err("composed cell transition");
    }
    close(reader.raw()).map_err(|_| "close composed reader")?;
    close(cell.raw()).map_err(|_| "close composed cell")?;
    let _ = console.write_str("HANDLE TRANSFER OK\n");
    let _ = console.write_str("PIPE CELL COMPOSE OK\n");
    Ok(())
}

/// `pipe_info` counts every handle's read and write rights, across
/// processes, reports the fill level, never blocks, and refuses anything
/// that is not a live pipe handle.
fn verify_pipe_info(console: Console) -> Result<(), &'static str> {
    let both = Pipe::create().map_err(|_| "pipe info create")?;
    let reader = Pipe::from_raw(duplicate(both.raw(), RIGHT_READ).map_err(|_| "pipe info reader")?);
    let writer =
        Pipe::from_raw(duplicate(both.raw(), RIGHT_WRITE).map_err(|_| "pipe info writer")?);
    let expect = |pipe: Pipe, available, readers, writers, step| {
        let info = pipe.info().map_err(|_| step)?;
        if info.available != available
            || info.space != 1024 - available
            || info.readers != readers
            || info.writers != writers
        {
            return Err(step);
        }
        Ok(())
    };
    expect(both, 0, 2, 2, "pipe info fresh")?;
    close(both.raw()).map_err(|_| "pipe info split")?;
    expect(reader, 0, 1, 1, "pipe info split counts")?;
    writer.write_all(b"12345").map_err(|_| "pipe info write")?;
    expect(writer, 5, 1, 1, "pipe info fill")?;
    // A handle without rights counts as neither reader nor writer but may
    // still ask.
    let bare = Pipe::from_raw(duplicate(writer.raw(), 0).map_err(|_| "pipe info bare")?);
    expect(bare, 5, 1, 1, "pipe info bare handle")?;
    // A copy held by a child counts until the child is reaped.
    let child =
        spawn_with(program::SLEEPER, writer.raw(), 1_000_000).map_err(|_| "pipe info child")?;
    expect(reader, 5, 1, 2, "pipe info child writer")?;
    kill(child).map_err(|_| "pipe info child kill")?;
    let _ = wait(Some(child)).map_err(|_| "pipe info child wait")?;
    expect(reader, 5, 1, 1, "pipe info child reaped")?;
    close(writer.raw()).map_err(|_| "pipe info close writer")?;
    expect(bare, 5, 1, 0, "pipe info no writer")?;
    let mut drained = [0u8; 8];
    if reader.read_once(&mut drained) != Ok(5) || reader.read_once(&mut drained) != Ok(0) {
        return Err("pipe info end of file");
    }
    let cell = Cell::create(1).map_err(|_| "pipe info cell")?;
    if pipe_info(cell.raw()) != Err(Error::BadHandle)
        || pipe_info(0x7fff) != Err(Error::BadHandle)
        || pipe_info_raw(reader.raw(), 0) != -14
        || pipe_info_raw(reader.raw(), 0xffff_8000_0000_0000) != -14
    {
        return Err("pipe info refusals");
    }
    close(cell.raw()).map_err(|_| "pipe info cell close")?;
    close(bare.raw()).map_err(|_| "pipe info bare close")?;
    close(reader.raw()).map_err(|_| "pipe info reader close")?;
    if pipe_info(reader.raw()) != Err(Error::BadHandle) {
        return Err("pipe info stale handle");
    }
    let _ = console.write_str("PIPE INFO OK\n");
    Ok(())
}

fn verify_input_stream(console: Console) -> Result<(), &'static str> {
    let input = Pipe::create().map_err(|_| "create input stream")?;
    let input_reader = duplicate(input.raw(), RIGHT_READ).map_err(|_| "duplicate input reader")?;
    let input_writer =
        Pipe::from_raw(duplicate(input.raw(), RIGHT_WRITE).map_err(|_| "duplicate input writer")?);
    close(input.raw()).map_err(|_| "close combined input stream")?;

    let output = Pipe::create().map_err(|_| "create stream output")?;
    let output_reader =
        Pipe::from_raw(duplicate(output.raw(), RIGHT_READ).map_err(|_| "duplicate output reader")?);
    let output_writer =
        duplicate(output.raw(), RIGHT_WRITE).map_err(|_| "duplicate output writer")?;
    close(output.raw()).map_err(|_| "close combined stream output")?;

    let copies = [
        SpawnHandleCopy::new(input_reader, RIGHT_READ),
        SpawnHandleCopy::console(output_writer, RIGHT_WRITE),
    ];
    let child =
        spawn_many_copy(program::INPUT_STREAM, &copies).map_err(|_| "spawn input stream probe")?;
    close(input_reader).map_err(|_| "close parent input reader")?;
    close(output_writer).map_err(|_| "close parent output writer")?;

    // More than one pipe capacity is generated incrementally. A full pipe
    // blocks this producer until the concurrently running child drains it.
    let mut sent = 0usize;
    while sent < program::INPUT_STREAM_BYTES {
        let mut chunk = [0u8; 211];
        let count = (program::INPUT_STREAM_BYTES - sent).min(chunk.len());
        for (offset, byte) in chunk[..count].iter_mut().enumerate() {
            *byte = program::input_stream_byte(sent + offset);
        }
        input_writer
            .write_all(&chunk[..count])
            .map_err(|_| "write input stream")?;
        sent += count;
    }
    close(input_writer.raw()).map_err(|_| "close input writer")?;

    let mut report = [0u8; 64];
    let mut length = 0usize;
    loop {
        if length == report.len() {
            return Err("input stream report too long");
        }
        let count = output_reader
            .read_once(&mut report[length..])
            .map_err(|_| "read input stream report")?;
        if count == 0 {
            break;
        }
        length += count;
    }
    if &report[..length] != b"stream-input: bytes=1245 digest=faef2b56\n" {
        return Err("input stream report content");
    }
    expect_exit(child, 0, "input stream outcome")?;
    close(output_reader.raw()).map_err(|_| "close output reader")?;
    let _ = console.write_str("INPUT STREAM OK\n");
    Ok(())
}

/// Repeats cross-process object ownership transitions enough times to expose
/// stale-generation and reference-count errors. Every cycle closes parent
/// sources before the child is collected, and every remaining local handle
/// is explicitly released.
fn verify_handle_lifetime_stress(console: Console) -> Result<(), &'static str> {
    for cycle in 0..HANDLE_LIFETIME_CYCLES as u64 {
        // A multi-entry child retains two independently narrowed copies after
        // the parent closes their common source. Other parent copies remain
        // valid after child exit and reap.
        let cell = Cell::create(cycle).map_err(|_| "lifetime create cell")?;
        let readonly = duplicate(cell.raw(), RIGHT_READ).map_err(|_| "lifetime narrow cell")?;
        let observer = duplicate(cell.raw(), RIGHT_READ | RIGHT_WRITE)
            .map_err(|_| "lifetime duplicate observer")?;
        if duplicate(readonly, RIGHT_READ | RIGHT_WRITE) != Err(Error::Rights) {
            return Err("lifetime rights escalation");
        }
        let readonly_copy =
            duplicate(readonly, RIGHT_READ).map_err(|_| "lifetime duplicate narrowed")?;
        let copies = [
            SpawnHandleCopy::new(cell.raw(), RIGHT_READ),
            SpawnHandleCopy::new(cell.raw(), RIGHT_WRITE),
            SpawnHandleCopy::console(console.raw(), RIGHT_WRITE),
        ];
        let child =
            spawn_many_copy(program::MULTI_HANDLE, &copies).map_err(|_| "lifetime spawn multi")?;
        close(cell.raw()).map_err(|_| "lifetime close parent source")?;
        expect_exit(child, 0, "lifetime multi outcome")?;
        if Cell::from_raw(readonly).read() != Ok((1, cycle + 1))
            || Cell::from_raw(observer).read() != Ok((1, cycle + 1))
        {
            return Err("lifetime cell separation");
        }
        close(readonly_copy).map_err(|_| "lifetime close narrowed copy")?;
        if close(readonly_copy) != Err(Error::BadHandle) {
            return Err("lifetime stale close");
        }
        close(readonly).map_err(|_| "lifetime close narrowed")?;
        close(observer).map_err(|_| "lifetime close observer")?;

        // The watcher blocks with the only remaining cell reference. Closing
        // the parent's source must not invalidate it; kill releases that last
        // reference, and reap reports the requested terminal outcome.
        let frozen = Cell::create(0).map_err(|_| "lifetime create frozen")?;
        let blocked =
            spawn_with(program::WATCHER, frozen.raw(), 0).map_err(|_| "lifetime spawn blocked")?;
        close(frozen.raw()).map_err(|_| "lifetime close frozen source")?;
        expect_waiting(blocked, "lifetime watcher not blocked")?;
        kill(blocked).map_err(|_| "lifetime kill blocked")?;
        match wait(Some(blocked)) {
            Ok(Outcome::Killed) => {}
            _ => return Err("lifetime killed outcome"),
        }

        // This child never touches its inherited pipe handle. While it is
        // live, its writer keeps an empty read blocked. Process termination
        // releases the writer before reap, so EOF is observable while the
        // terminal process record still exists.
        let held = Pipe::create().map_err(|_| "lifetime create held pipe")?;
        let held_reader =
            Pipe::from_raw(duplicate(held.raw(), RIGHT_READ).map_err(|_| "lifetime held read")?);
        let held_writer = duplicate(held.raw(), RIGHT_WRITE).map_err(|_| "lifetime held write")?;
        close(held.raw()).map_err(|_| "lifetime close held pipe")?;
        let holder =
            spawn_with(program::SLEEPER, held_writer, 20).map_err(|_| "lifetime spawn holder")?;
        close(held_writer).map_err(|_| "lifetime close held writer")?;
        match held_reader.read_timeout(&mut [0u8; 1], 1) {
            Err(Error::Timeout) => {}
            _ => return Err("lifetime writer not retained"),
        }
        // Wait for teardown itself instead of assuming a delay is long
        // enough: EOF is delivered only after exit drops the child's last
        // writer, while its terminal process record is still unreaped.
        if held_reader.read_once(&mut [0u8; 1]) != Ok(0) {
            return Err("lifetime eof before reap");
        }
        if info(Some(holder))
            .map_err(|_| "lifetime info terminal holder")?
            .state
            != INFO_STATE_TERMINAL
        {
            return Err("lifetime holder not terminal");
        }
        expect_exit(holder, 0, "lifetime holder outcome")?;
        match info(Some(holder)) {
            Err(Error::BadHandle) => {}
            _ => return Err("lifetime holder handle after reap"),
        }
        close(held_reader.raw()).map_err(|_| "lifetime close held reader")?;

        // Captured output uses a child-owned console writer after its parent
        // source is closed. EOF proves the endpoint vanished on exit.
        let captured = Pipe::create().map_err(|_| "lifetime create capture")?;
        let capture_reader = Pipe::from_raw(
            duplicate(captured.raw(), RIGHT_READ).map_err(|_| "lifetime capture read")?,
        );
        let capture_writer =
            duplicate(captured.raw(), RIGHT_WRITE).map_err(|_| "lifetime capture write")?;
        close(captured.raw()).map_err(|_| "lifetime close capture")?;
        let speaker = spawn_captured(program::HELLO_B, capture_writer, 0)
            .map_err(|_| "lifetime spawn captured")?;
        close(capture_writer).map_err(|_| "lifetime close capture writer")?;
        let mut bytes = [0u8; 40];
        let mut length = 0;
        loop {
            let count = capture_reader
                .read_once(&mut bytes[length..])
                .map_err(|_| "lifetime read capture")?;
            if count == 0 {
                break;
            }
            length += count;
            if length == bytes.len() {
                return Err("lifetime capture too long");
            }
        }
        if &bytes[..length] != b"user-B: hello from ELF userspace\n" {
            return Err("lifetime capture content");
        }
        if capture_reader.read_once(&mut [0u8; 1]) != Ok(0) {
            return Err("lifetime capture eof unstable");
        }
        expect_exit(speaker, 0, "lifetime captured outcome")?;
        close(capture_reader.raw()).map_err(|_| "lifetime close capture reader")?;

        // Dropping the final reader turns a surviving write-only endpoint
        // into an immediate broken pipe rather than a permanent block.
        let lonely = Pipe::create().map_err(|_| "lifetime create lonely")?;
        let lonely_writer =
            Pipe::from_raw(duplicate(lonely.raw(), RIGHT_WRITE).map_err(|_| "lifetime lonely")?);
        close(lonely.raw()).map_err(|_| "lifetime drop lonely reader")?;
        if lonely_writer.write_once(b"x") != Err(Error::BrokenPipe) {
            return Err("lifetime broken pipe");
        }
        close(lonely_writer.raw()).map_err(|_| "lifetime close lonely writer")?;
    }
    let _ = console.write_str("HANDLE LIFETIME STRESS OK\n");
    Ok(())
}

/// Process-control authority may be narrowed locally, but process handles
/// never cross a spawn boundary because parentage and reaping stay local.
fn verify_process_rights(console: Console) -> Result<(), &'static str> {
    // Reaping a process record consumes every handle in the parent's table,
    // not only the handle used to wait.
    let reaped = spawn_with(program::SLEEPER, 0, 100).map_err(|_| "process reap spawn")?;
    let reaped_wait = Child::from_raw(
        duplicate(reaped.raw(), RIGHT_WAIT).map_err(|_| "process reap duplicate wait")?,
    );
    let reaped_kill = Child::from_raw(
        duplicate(reaped.raw(), RIGHT_KILL).map_err(|_| "process reap duplicate kill")?,
    );
    kill(reaped_kill).map_err(|_| "process reap kill")?;
    match wait_timeout(Some(reaped_wait), 500) {
        Ok(Outcome::Killed) => {}
        _ => return Err("process reap outcome"),
    }
    if info(Some(reaped)) != Err(Error::BadHandle)
        || wait_timeout(Some(reaped_wait), 1) != Err(Error::BadHandle)
        || kill(reaped_kill) != Err(Error::BadHandle)
    {
        return Err("process reap left a live handle");
    }
    let _ = console.write_str("PROCESS HANDLE REAP OK\n");

    let child = spawn_with(program::SLEEPER, 0, 100).map_err(|_| "process rights spawn")?;
    let child_pid = info(Some(child)).map_err(|_| "process rights info")?.pid;
    let wait_only = Child::from_raw(
        duplicate(child.raw(), RIGHT_WAIT).map_err(|_| "process rights duplicate wait")?,
    );
    let kill_only = Child::from_raw(
        duplicate(child.raw(), RIGHT_KILL).map_err(|_| "process rights duplicate kill")?,
    );

    if kill(wait_only) != Err(Error::Rights) {
        return Err("wait-only process handle killed");
    }
    if info(Some(kill_only)) != Err(Error::Rights) {
        return Err("kill-only process handle inspected");
    }
    if wait_timeout(Some(kill_only), 1) != Err(Error::Rights) {
        return Err("kill-only process handle waited");
    }

    // Both legacy and descriptor-array transfer reject process objects before
    // claiming a child slot. The next successful spawn proves PID rollback.
    if spawn_with(program::EXIT7, child.raw(), 0) != Err(Error::BadHandle) {
        return Err("legacy process handle transfer");
    }
    let process_copy = [SpawnHandleCopy::new(child.raw(), RIGHT_WAIT)];
    if spawn_many_copy(program::MULTI_HANDLE, &process_copy) != Err(Error::BadHandle) {
        return Err("multi process handle transfer");
    }

    // Remove every wait-capable handle before termination. Targeted wait was
    // refused above, but parentage still lets this process reap the child:
    // wait-any must identify and reap the child without consulting a handle.
    close(child.raw()).map_err(|_| "close full process handle")?;
    close(wait_only.raw()).map_err(|_| "close wait-only process handle")?;
    kill(kill_only).map_err(|_| "kill-only process handle")?;
    match wait_any() {
        Ok(result) if result.pid == child_pid && result.outcome == Outcome::Killed => {}
        _ => return Err("wait-any parentage outcome"),
    }
    let _ = console.write_str("WAIT ANY PARENTAGE OK\n");
    let probe = spawn(program::EXIT7).map_err(|_| "process rights rollback probe")?;
    if info(Some(probe))
        .map_err(|_| "process rights probe info")?
        .pid
        != child_pid + 1
    {
        return Err("process transfer consumed pid");
    }
    expect_exit(probe, 7, "process rights probe outcome")?;
    let _ = console.write_str("PROCESS RIGHTS OK\n");
    Ok(())
}

/// PID 1 adopts both terminal and live grandchildren. The orphaner's own
/// handle is targeted first, leaving identified wait-any to collect exactly
/// the adopted child and prove its original outcome survived reparenting.
/// Adoption makes init the parent for reaping only: the numeric PID is not a
/// handle.
fn verify_init_reaper(console: Console) -> Result<(), &'static str> {
    let first_terminal = reap_terminal_orphan(true)?;
    let second_terminal = reap_terminal_orphan(false)?;
    if first_terminal == second_terminal {
        return Err("adopted terminal identity reused");
    }

    let live = spawn_with(program::ORPHANER, 0, 1).map_err(|_| "spawn live orphaner")?;
    let live_pid = info(Some(live)).map_err(|_| "inspect live orphaner")?.pid;
    expect_exit(live, 0, "live orphaner outcome")?;
    match wait_any_timeout(SUPERVISOR_WAIT_TICKS) {
        Ok(result) if result.pid == live_pid + 1 && result.outcome == Outcome::Exited(0) => {}
        _ => return Err("adopt live orphan outcome"),
    }
    verify_adoption_handle_pressure()?;
    let _ = console.write_str("WAIT ANY PID OK\n");
    let _ = console.write_str("ORPHAN ADOPTION OK\n");
    let _ = console.write_str("ADOPTION HANDLE PRESSURE OK\n");
    let _ = console.write_str("INIT REAPER OK\n");
    Ok(())
}

/// Fill PID 1's handle table before an orphan becomes adoptable. Reparenting
/// is a parent link recorded in the process table, so it must neither mint
/// authority nor consume a handle slot in the adopter.
fn verify_adoption_handle_pressure() -> Result<(), &'static str> {
    let control = Cell::create(0).map_err(|_| "adoption pressure control")?;
    let reader = duplicate(control.raw(), RIGHT_READ).map_err(|_| "adoption pressure reader")?;
    let orphaner =
        spawn_with(program::ORPHANER, reader, 2).map_err(|_| "adoption pressure spawn orphaner")?;
    close(reader).map_err(|_| "adoption pressure close reader")?;
    let orphaner_pid = info(Some(orphaner))
        .map_err(|_| "adoption pressure inspect orphaner")?
        .pid;
    yield_now();

    let mut held = [0u64; absd_abi::syscall::MAX_PROCESS_HANDLES];
    let mut count = 0;
    loop {
        match duplicate(control.raw(), RIGHT_READ) {
            Ok(handle) => {
                held[count] = handle;
                count += 1;
            }
            Err(Error::TooManyHandles) => break,
            Err(_) => return Err("adoption pressure fill handles"),
        }
        if count == held.len() {
            return Err("adoption pressure exceeded handle bound");
        }
    }
    // Console, the machine handle, control, and the orphaner's process
    // handle occupy four slots.
    if count != absd_abi::syscall::MAX_PROCESS_HANDLES - 4
        || Cell::create(1) != Err(Error::TooManyHandles)
    {
        return Err("adoption pressure initial boundary");
    }

    if control.transition(0, 1) != Ok(1) {
        return Err("adoption pressure release orphaner");
    }
    let deadline = time().saturating_add(SUPERVISOR_WAIT_TICKS);
    loop {
        match info(Some(orphaner)) {
            Ok(record) if record.state == INFO_STATE_TERMINAL => break,
            Ok(_) if time() < deadline => yield_now(),
            Ok(_) => return Err("adoption pressure orphaner deadline"),
            Err(_) => return Err("adoption pressure inspect terminal orphaner"),
        }
    }
    // The adopted terminal child is now PID 1's cleanup responsibility, but
    // the table remains exactly full: adoption consumed no handle slot.
    if Cell::create(2) != Err(Error::TooManyHandles) {
        return Err("adoption consumed or freed handle slot");
    }

    close(held[0]).map_err(|_| "adoption pressure free explicit slot")?;
    let probe = Cell::create(3).map_err(|_| "adoption pressure reuse explicit slot")?;
    if probe.read() != Ok((0, 3)) {
        return Err("adoption pressure reuse probe");
    }
    close(probe.raw()).map_err(|_| "adoption pressure close probe")?;
    expect_exit(orphaner, 0, "adoption pressure orphaner outcome")?;
    match wait_any_timeout(SUPERVISOR_WAIT_TICKS) {
        Ok(result) if result.pid == orphaner_pid + 1 && result.outcome == Outcome::Exited(7) => {}
        _ => return Err("adoption pressure child outcome"),
    }

    for &handle in &held[1..count] {
        close(handle).map_err(|_| "adoption pressure drain handle")?;
    }
    close(control.raw()).map_err(|_| "adoption pressure close control")?;
    Ok(())
}

fn reap_terminal_orphan(check_authority: bool) -> Result<u64, &'static str> {
    let orphaner = spawn_with(program::ORPHANER, 0, 0).map_err(|_| "spawn terminal orphaner")?;
    let orphaner_pid = info(Some(orphaner))
        .map_err(|_| "inspect terminal orphaner")?
        .pid;
    expect_exit(orphaner, 0, "terminal orphaner outcome")?;
    let adopted_pid = orphaner_pid + 1;
    if check_authority {
        let guessed = Child::from_raw(adopted_pid);
        if info(Some(guessed)) != Err(Error::BadHandle) || kill(guessed) != Err(Error::BadHandle) {
            return Err("adoption minted process authority");
        }
    }
    match wait_any_timeout(SUPERVISOR_WAIT_TICKS) {
        Ok(result) if result.pid == adopted_pid && result.outcome == Outcome::Exited(7) => {
            Ok(result.pid)
        }
        _ => Err("adopt terminal orphan outcome"),
    }
}

/// Restarts are an ordinary userspace policy: each instance is a fresh
/// process receiving one fresh, rights-narrowed copy of an explicit cell.
fn verify_supervision(console: Console) -> Result<(), &'static str> {
    let recovery = Cell::create(0).map_err(|_| "supervisor create recovery cell")?;
    let recovery_handle = recovery.raw();

    let (first, first_pid) = spawn_supervised_live(recovery, 1)?;
    report_supervised_instance(console, 1, first_pid);
    expect_supervised_fault(first, "supervisor first outcome")?;
    if recovery.read() != Ok((1, 1)) {
        return Err("supervisor first transition");
    }
    let _ = console.write_str("SUPERVISOR OBSERVED FAULT\n");

    let (replacement, replacement_pid) = spawn_supervised_live(recovery, 2)?;
    report_supervised_instance(console, 2, replacement_pid);
    if replacement_pid == first_pid {
        return Err("supervisor replacement identity");
    }
    let _ = console.write_str("SUPERVISOR REPLACEMENT SPAWNED\n");
    expect_supervised_exit(replacement)?;
    if recovery.read() != Ok((2, 2)) {
        return Err("supervisor replacement transition");
    }
    let _ = console.write_str("SUPERVISOR RECONCILE OK\n");
    close(recovery.raw()).map_err(|_| "supervisor close recovery cell")?;

    // Orderly stop is an ordinary control-cell transition followed by a
    // bounded wait. The worker holds read/wait authority only.
    let graceful = Cell::create(0).map_err(|_| "supervisor create graceful cell")?;
    let graceful_worker =
        spawn_supervised_control(graceful, program::SUPERVISED_MODE_GRACEFUL_STOP, 3)?;
    let graceful_pid = info(Some(graceful_worker))
        .map_err(|_| "supervisor inspect graceful worker")?
        .pid;
    report_supervised_instance(console, 3, graceful_pid);
    // Reaching a fresh cell, duplicate, process slot, and process handle only
    // after the replacement survived and recovery state resolved establishes
    // the slack needed for the next required operation.
    let _ = console.write_str("SUPERVISOR CLOSURE OK\n");
    let _ = console.write_str("SUPERVISOR RESTART OK\n");
    yield_now();
    if graceful.transition(0, program::SUPERVISED_STOP_VALUE) != Ok(1) {
        return Err("supervisor request graceful stop");
    }
    expect_supervised_exit(graceful_worker)?;
    close(graceful.raw()).map_err(|_| "supervisor close graceful cell")?;
    let _ = console.write_str("SUPERVISOR GRACEFUL STOP OK\n");
    let _ = console.write_str("GRACEFUL STOP OK\n");

    // A non-progressing instance receives the same explicit stop request.
    // Only after its bounded wait expires does init use the child handle's
    // kill right, preserving Exited versus Killed as distinct outcomes.
    let stuck = Cell::create(0).map_err(|_| "supervisor create stuck cell")?;
    let stuck_worker = spawn_supervised_control(stuck, program::SUPERVISED_MODE_STUCK, 4)?;
    let stuck_pid = info(Some(stuck_worker))
        .map_err(|_| "supervisor inspect stuck worker")?
        .pid;
    report_supervised_instance(console, 4, stuck_pid);
    // This fixture's only block is its indefinite sleep after the mandatory
    // rights refusal. A scheduling yield alone cannot prove that prefix ran.
    expect_waiting(stuck_worker, "supervisor stuck setup waiting")?;
    let _ = absd_user::cprintln!(
        console,
        "SUPERVISOR STUCK READY pid={} state=waiting after-rights-check=1",
        stuck_pid
    );
    if stuck.transition(0, program::SUPERVISED_STOP_VALUE) != Ok(1) {
        return Err("supervisor request stuck stop");
    }
    match wait_timeout(Some(stuck_worker), 5) {
        Err(Error::Timeout) => {}
        _ => return Err("supervisor stuck deadline did not expire"),
    }
    kill(stuck_worker).map_err(|_| "supervisor kill stuck worker")?;
    match wait_timeout(Some(stuck_worker), SUPERVISOR_WAIT_TICKS) {
        Ok(Outcome::Killed) => {}
        _ => return Err("supervisor reap stuck worker"),
    }
    if info(Some(stuck_worker)) != Err(Error::BadHandle) {
        return Err("supervisor stuck handle remained live");
    }
    close(stuck.raw()).map_err(|_| "supervisor close stuck cell")?;
    let _ = console.write_str("SUPERVISOR STOP FALLBACK OK\n");
    let _ = console.write_str("SUPERVISOR TIMED WAIT OK\n");
    let _ = console.write_str("FORCED STOP OK\n");

    // Version two is the local escalation sentinel. Each fresh worker finds
    // both allowed transitions stale and faults. The fixed restart budget is
    // exhausted after exactly two instances; there is no third spawn site.
    const MAX_RESTARTS: usize = 2;
    let escalation = Cell::create(0).map_err(|_| "supervisor create escalation cell")?;
    if escalation.raw() == recovery_handle
        || escalation.transition(0, u64::MAX) != Ok(1)
        || escalation.transition(1, u64::MAX) != Ok(2)
    {
        return Err("supervisor escalation sentinel");
    }
    let mut attempts = 0;
    let mut previous_pid = 0;
    while attempts < MAX_RESTARTS {
        let generation = attempts as u64 + 1;
        let (worker, pid) = spawn_supervised_live(escalation, generation)?;
        report_supervised_instance(console, generation, pid);
        if pid == previous_pid {
            return Err("supervisor escalation identity");
        }
        previous_pid = pid;
        expect_supervised_fault(worker, "supervisor escalation outcome")?;
        attempts += 1;
    }
    if attempts != MAX_RESTARTS || escalation.read() != Ok((2, u64::MAX)) {
        return Err("supervisor escalation budget");
    }
    let escalation_handle = escalation.raw();
    close(escalation.raw()).map_err(|_| "supervisor close escalation cell")?;
    let _ = console.write_str("SUPERVISOR ESCALATION OK\n");

    // The next cell allocation succeeds immediately, carries a new opaque
    // handle value, and is independently readable: no worker reference or
    // terminal process record survived its wait.
    let probe =
        Cell::create(0x5355_5045_5256_4953).map_err(|_| "supervisor create reclaim probe")?;
    if probe.raw() == escalation_handle || probe.read() != Ok((0, 0x5355_5045_5256_4953)) {
        return Err("supervisor reclaim probe");
    }
    close(probe.raw()).map_err(|_| "supervisor close reclaim probe")?;
    let _ = console.write_str("SUPERVISOR RECLAIM OK\n");
    Ok(())
}

/// Bounded userspace request recovery over one explicitly shared cell per
/// case. A replacement is always a fresh process and is never called recovery
/// until its exact outcome and the authoritative cell state are reconciled.
fn verify_service_recovery(console: Console) -> Result<(), &'static str> {
    const REQUEST_A: u64 = 0xa1;
    const REQUEST_B: u64 = 0xb2;
    const REQUEST_C: u64 = 0xc3;
    let mut pids = [0u64; 6];

    // Case A: failure before mutation leaves the request unapplied. Exactly
    // one fresh, bounded retry performs the conditional update.
    let before = Cell::create(0).map_err(|_| "recovery create pre-request cell")?;
    let before_handle = before.raw();
    let (first, first_pid) =
        spawn_recovery_live(before, 1, REQUEST_A, program::RECOVERY_MODE_FAULT_BEFORE)?;
    pids[0] = first_pid;
    report_recovery_instance(console, 1, first_pid, REQUEST_A);
    expect_recovery_fault(first, "pre-request worker outcome")?;
    if before.raw() != before_handle || before.read() != Ok((0, 0)) {
        return Err("pre-request state changed");
    }
    let _ = console.write_str("RECOVERY NOT PERFORMED OK\n");
    sleep(1);
    let (retry, retry_pid) =
        spawn_recovery_live(before, 2, REQUEST_A, program::RECOVERY_MODE_NORMAL)?;
    pids[1] = retry_pid;
    report_recovery_instance(console, 2, retry_pid, REQUEST_A);
    if retry_pid == first_pid {
        return Err("recovery retry identity");
    }
    expect_recovery_exit(retry, "recovery retry outcome")?;
    if before.raw() != before_handle || before.read() != Ok((1, REQUEST_A)) {
        return Err("recovery retry state");
    }
    close(before.raw()).map_err(|_| "recovery close pre-request cell")?;
    let _ = console.write_str("REQUEST IDENTITY OK\n");
    let _ = console.write_str("CONDITIONAL SERVICE UPDATE OK\n");

    // Case B: the request was applied before the reply was lost. The fresh
    // process classifies applied(request), proves expected version zero is
    // stale, and exits without advancing the cell again.
    let applied = Cell::create(0).map_err(|_| "recovery create applied cell")?;
    let applied_handle = applied.raw();
    let (uncertain, uncertain_pid) = spawn_recovery_live(
        applied,
        3,
        REQUEST_B,
        program::RECOVERY_MODE_APPLY_THEN_FAULT,
    )?;
    pids[2] = uncertain_pid;
    report_recovery_instance(console, 3, uncertain_pid, REQUEST_B);
    expect_recovery_fault(uncertain, "applied-before-reply outcome")?;
    if applied.read() != Ok((1, REQUEST_B)) {
        return Err("applied-before-reply state");
    }
    sleep(1);
    let (reconcile, reconcile_pid) =
        spawn_recovery_live(applied, 4, REQUEST_B, program::RECOVERY_MODE_RECONCILE)?;
    pids[3] = reconcile_pid;
    report_recovery_instance(console, 4, reconcile_pid, REQUEST_B);
    if reconcile_pid == uncertain_pid {
        return Err("reconcile replacement identity");
    }
    let _ = console.write_str("RESTART BEFORE RECOVERY OK\n");
    expect_recovery_exit(reconcile, "reconcile outcome")?;
    if applied.raw() != applied_handle || applied.read() != Ok((1, REQUEST_B)) {
        return Err("reconcile double applied");
    }
    let _ = console.write_str("RECOVERY RECONCILE OK\n");

    // Generation is diagnostic startup data, not authority or a fencing
    // token. A deliberately older fresh instance must still classify the
    // already-applied request and leave the authoritative state unchanged.
    let (stale_generation, stale_pid) =
        spawn_recovery_live(applied, 2, REQUEST_B, program::RECOVERY_MODE_RECONCILE)?;
    pids[5] = stale_pid;
    report_recovery_instance(console, 2, stale_pid, REQUEST_B);
    if stale_pid == uncertain_pid || stale_pid == reconcile_pid {
        return Err("stale generation process identity");
    }
    expect_recovery_exit(stale_generation, "stale generation outcome")?;
    if applied.raw() != applied_handle || applied.read() != Ok((1, REQUEST_B)) {
        return Err("stale generation changed state");
    }
    close(applied.raw()).map_err(|_| "recovery close applied cell")?;
    let _ = console.write_str("NO DOUBLE APPLY OK\n");
    let _ = console.write_str("SERVICE STATE SURVIVES RESTART OK\n");

    // Case C: the ordinary request/reply path performs one transition and
    // reports a normal exit, without invoking any recovery policy.
    let normal = Cell::create(0).map_err(|_| "recovery create normal cell")?;
    let (worker, worker_pid) =
        spawn_recovery_live(normal, 5, REQUEST_C, program::RECOVERY_MODE_NORMAL)?;
    pids[4] = worker_pid;
    report_recovery_instance(console, 5, worker_pid, REQUEST_C);
    expect_recovery_exit(worker, "normal service outcome")?;
    if normal.read() != Ok((1, REQUEST_C)) {
        return Err("normal service state");
    }
    close(normal.raw()).map_err(|_| "recovery close normal cell")?;
    let _ = console.write_str("RECOVERY NORMAL COMPLETION OK\n");

    for left in 0..pids.len() {
        for right in left + 1..pids.len() {
            if pids[left] == pids[right] {
                return Err("service generation pid reused");
            }
        }
    }
    let _ = console.write_str("SERVICE GENERATION OK\n");
    Ok(())
}

/// One long-lived userspace client observes a stable three-cell service slot
/// while init explicitly replaces every worker. Generation is directory
/// metadata; conditional transitions on `state` decide whether a request was
/// applied, and init alone retains process handles.
#[derive(Default)]
pub(super) struct ClientServiceProgress {
    status_version: u64,
    // The attempted status publication. A failed publication can precede
    // the new worker's START, and a stale event can name a different generation.
    pub(super) location: Option<(u64, u64)>,
}

fn verify_client_service(
    console: Console,
    reserve: usize,
    progress: &mut ClientServiceProgress,
) -> Result<(), &'static str> {
    let status = Cell::create(0).map_err(|_| "client service create status")?;
    let control = Cell::create(0).map_err(|_| "client service create control")?;
    let state = Cell::create(0).map_err(|_| "client service create state")?;
    let stable_handles = [status.raw(), control.raw(), state.raw()];
    let client =
        spawn_service_client(status, control, state).map_err(|_| "client service spawn client")?;
    let client_pid = info(Some(client))
        .map_err(|_| "client service inspect client")?
        .pid;
    require_process_count(2 + reserve, "client service baseline census")?;
    let mut worker_pids = [0u64; 9];

    // Generation 1 fails before mutation. Publishing UNAVAILABLE only after
    // exact fault classification tells the client that the same request is
    // still pending rather than inviting a blind concurrent retry.
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMMAND_FAULT,
        1,
        0,
        1,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    let first = spawn_service_worker(status, control, state)
        .map_err(|_| "client service spawn generation 1")?;
    worker_pids[0] = service_worker_pid(first, client_pid, &worker_pids[..0])?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_ACTIVE_FAULT,
        1,
        worker_pids[0],
        1,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    expect_client_service_fault(first, "client service generation 1 outcome")?;
    require_service_state(state, 0, 0)?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_UNAVAILABLE,
        1,
        0,
        1,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    require_service_state(state, 0, 0)?;
    let _ = console.write_str("CLIENT RETRY NOT PERFORMED OK\n");

    // Generation 2 performs the sole retry, then remains alive until the
    // client has observed completion and init explicitly publishes STOP.
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMMAND_RETRY,
        2,
        0,
        2,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    let retry = spawn_service_worker(status, control, state)
        .map_err(|_| "client service spawn generation 2")?;
    worker_pids[1] = service_worker_pid(retry, client_pid, &worker_pids[..1])?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_ACTIVE_RETRY,
        2,
        worker_pids[1],
        2,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    wait_service_state(state, 1, program::CLIENT_SERVICE_REQUEST_A)?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMPLETE_RETRY,
        2,
        worker_pids[1],
        2,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_STOP,
        2,
        worker_pids[1],
        2,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    expect_client_service_exit(retry, 0, "client service generation 2 outcome")?;
    require_service_state(state, 1, program::CLIENT_SERVICE_REQUEST_A)?;
    let _ = console.write_str("CLIENT GENERATION CHANGE OK\n");

    // Generation 3's status remains monotonic. Its request event deliberately
    // names generation 2; both worker and surviving client classify that
    // event as obsolete without treating generation as kernel authority.
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMMAND_STALE,
        3,
        0,
        2,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    let stale = spawn_service_worker(status, control, state)
        .map_err(|_| "client service spawn stale generation")?;
    worker_pids[2] = service_worker_pid(stale, client_pid, &worker_pids[..2])?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_ACTIVE_STALE,
        3,
        worker_pids[2],
        2,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    expect_client_service_exit(stale, 42, "client service stale outcome")?;
    require_service_state(state, 1, program::CLIENT_SERVICE_REQUEST_A)?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_STALE_REFUSED,
        3,
        worker_pids[2],
        2,
        program::CLIENT_SERVICE_REQUEST_A,
    )?;
    require_service_state(state, 1, program::CLIENT_SERVICE_REQUEST_A)?;
    let _ = console.write_str("STALE GENERATION REFUSED OK\n");

    // Generation 4 applies B and loses its reply. Generation 5 observes the
    // applied request and proves that replaying the prior expected version
    // is stale, leaving the authoritative cell unchanged.
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMMAND_APPLY_FAULT,
        4,
        0,
        4,
        program::CLIENT_SERVICE_REQUEST_B,
    )?;
    let uncertain = spawn_service_worker(status, control, state)
        .map_err(|_| "client service spawn generation 4")?;
    worker_pids[3] = service_worker_pid(uncertain, client_pid, &worker_pids[..3])?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_ACTIVE_APPLY_FAULT,
        4,
        worker_pids[3],
        4,
        program::CLIENT_SERVICE_REQUEST_B,
    )?;
    expect_client_service_fault(uncertain, "client service generation 4 outcome")?;
    require_service_state(state, 2, program::CLIENT_SERVICE_REQUEST_B)?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMMAND_RECONCILE,
        5,
        0,
        5,
        program::CLIENT_SERVICE_REQUEST_B,
    )?;
    let reconcile = spawn_service_worker(status, control, state)
        .map_err(|_| "client service spawn generation 5")?;
    worker_pids[4] = service_worker_pid(reconcile, client_pid, &worker_pids[..4])?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_ACTIVE_RECONCILE,
        5,
        worker_pids[4],
        5,
        program::CLIENT_SERVICE_REQUEST_B,
    )?;
    expect_client_service_exit(reconcile, 0, "client service generation 5 outcome")?;
    require_service_state(state, 2, program::CLIENT_SERVICE_REQUEST_B)?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMPLETE_RECONCILE,
        5,
        worker_pids[4],
        5,
        program::CLIENT_SERVICE_REQUEST_B,
    )?;
    require_service_state(state, 2, program::CLIENT_SERVICE_REQUEST_B)?;
    let _ = console.write_str("CLIENT RECONCILE COMPLETED OK\n");
    let _ = console.write_str("CLIENT NO DOUBLE APPLY OK\n");

    // Generation 6 is the ordinary request/completion path.
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMMAND_NORMAL,
        6,
        0,
        6,
        program::CLIENT_SERVICE_REQUEST_C,
    )?;
    let normal = spawn_service_worker(status, control, state)
        .map_err(|_| "client service spawn generation 6")?;
    worker_pids[5] = service_worker_pid(normal, client_pid, &worker_pids[..5])?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_ACTIVE_NORMAL,
        6,
        worker_pids[5],
        6,
        program::CLIENT_SERVICE_REQUEST_C,
    )?;
    expect_client_service_exit(normal, 0, "client service generation 6 outcome")?;
    require_service_state(state, 3, program::CLIENT_SERVICE_REQUEST_C)?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMPLETE_NORMAL,
        6,
        worker_pids[5],
        6,
        program::CLIENT_SERVICE_REQUEST_C,
    )?;
    let _ = console.write_str("CLIENT NORMAL COMPLETION OK\n");

    // Generation 7 leaves D applied before faulting. The active filler prefix
    // occupies every process slot alongside init, client and reserved tasks.
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMMAND_APPLY_FAULT,
        7,
        0,
        7,
        program::CLIENT_SERVICE_REQUEST_D,
    )?;
    let pressured = spawn_service_worker(status, control, state)
        .map_err(|_| "client service spawn generation 7")?;
    worker_pids[6] = service_worker_pid(pressured, client_pid, &worker_pids[..6])?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_ACTIVE_APPLY_FAULT,
        7,
        worker_pids[6],
        7,
        program::CLIENT_SERVICE_REQUEST_D,
    )?;
    expect_client_service_fault(pressured, "client service generation 7 outcome")?;
    require_service_state(state, 4, program::CLIENT_SERVICE_REQUEST_D)?;
    let full_filler_count = SPAWN_CAPACITY - 1 - reserve;
    let mut full_fillers = [Child::from_raw(0); SPAWN_CAPACITY - 1];
    for filler in &mut full_fillers[..full_filler_count] {
        *filler = spawn(program::EXIT7).map_err(|_| "client service fill all slots")?;
    }
    require_process_count(PROCESS_TABLE_CAPACITY, "client service full census")?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_PENDING_CAPACITY,
        8,
        0,
        8,
        program::CLIENT_SERVICE_REQUEST_D,
    )?;
    if spawn_service_worker(status, control, state) != Err(Error::Again) {
        return Err("client service full table refusal");
    }
    require_service_state(state, 4, program::CLIENT_SERVICE_REQUEST_D)?;
    let (_, status_word) = status
        .read()
        .map_err(|_| "client service read pending status")?;
    if status_word != program::client_service_word(program::CLIENT_SERVICE_PENDING_CAPACITY, 8, 0) {
        return Err("client service pending status changed");
    }
    let _ = console.write_str("CLIENT SERVICE UNAVAILABLE OK\n");
    let _ = console.write_str("RECOVERY HEADROOM EXHAUSTED OK\n");

    expect_client_service_exit(full_fillers[0], 7, "client service free one slot")?;
    require_process_count(PROCESS_TABLE_CAPACITY - 1, "client service one-slot census")?;
    let resumed = spawn_service_worker(status, control, state)
        .map_err(|_| "client service resume generation 8")?;
    require_process_count(PROCESS_TABLE_CAPACITY, "client service resumed census")?;
    worker_pids[7] = service_worker_pid(resumed, client_pid, &worker_pids[..7])?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_ACTIVE_CAPACITY,
        8,
        worker_pids[7],
        8,
        program::CLIENT_SERVICE_REQUEST_D,
    )?;
    expect_client_service_exit(resumed, 0, "client service generation 8 outcome")?;
    require_service_state(state, 4, program::CLIENT_SERVICE_REQUEST_D)?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMPLETE_CAPACITY,
        8,
        worker_pids[7],
        8,
        program::CLIENT_SERVICE_REQUEST_D,
    )?;
    require_service_state(state, 4, program::CLIENT_SERVICE_REQUEST_D)?;
    let _ = console.write_str("CLIENT SERVICE RESUME OK\n");
    for filler in &full_fillers[1..full_filler_count] {
        expect_client_service_exit(*filler, 7, "client service drain full fillers")?;
    }
    expect_client_service_process_baseline(reserve)?;

    // The active prefix leaves one process slot beyond init, client and the
    // kernel-reserved qualification processes.
    let headroom_filler_count = SPAWN_CAPACITY - 2 - reserve;
    let mut headroom_fillers = [Child::from_raw(0); SPAWN_CAPACITY - 2];
    for filler in &mut headroom_fillers[..headroom_filler_count] {
        *filler = spawn(program::EXIT7).map_err(|_| "client service fill with headroom")?;
    }
    require_process_count(PROCESS_TABLE_CAPACITY - 1, "client service headroom census")?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_PENDING_HEADROOM,
        9,
        0,
        9,
        program::CLIENT_SERVICE_REQUEST_E,
    )?;
    let admitted = spawn_service_worker(status, control, state)
        .map_err(|_| "client service headroom admission")?;
    require_process_count(
        PROCESS_TABLE_CAPACITY,
        "client service headroom admission census",
    )?;
    worker_pids[8] = service_worker_pid(admitted, client_pid, &worker_pids[..8])?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_ACTIVE_HEADROOM,
        9,
        worker_pids[8],
        9,
        program::CLIENT_SERVICE_REQUEST_E,
    )?;
    expect_client_service_exit(admitted, 0, "client service generation 9 outcome")?;
    require_service_state(state, 5, program::CLIENT_SERVICE_REQUEST_E)?;
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_COMPLETE_HEADROOM,
        9,
        worker_pids[8],
        9,
        program::CLIENT_SERVICE_REQUEST_E,
    )?;
    let _ = console.write_str("RECOVERY HEADROOM PRESERVED OK\n");
    require_process_count(
        PROCESS_TABLE_CAPACITY - 1,
        "client service post-admission census",
    )?;
    for filler in &headroom_fillers[..headroom_filler_count] {
        expect_client_service_exit(*filler, 7, "client service drain headroom fillers")?;
    }
    expect_client_service_process_baseline(reserve)?;

    // The same client and cells survived all nine worker identities. FINISH
    // is an explicit bounded stop, not process replacement or implicit EOF.
    if info(Some(client))
        .map_err(|_| "client service inspect surviving client")?
        .pid
        != client_pid
        || [status.raw(), control.raw(), state.raw()] != stable_handles
    {
        return Err("client service stable identity");
    }
    publish_client_service(
        status,
        control,
        progress,
        program::CLIENT_SERVICE_FINISH,
        9,
        0,
        9,
        program::CLIENT_SERVICE_REQUEST_E,
    )?;
    expect_client_service_exit(client, 0, "client service client outcome")?;
    require_service_state(state, 5, program::CLIENT_SERVICE_REQUEST_E)?;
    for left in 0..worker_pids.len() {
        for right in left + 1..worker_pids.len() {
            if worker_pids[left] == worker_pids[right] {
                return Err("client service worker pid reused");
            }
        }
    }
    let _ = console.write_str("CLIENT GENERATION CONTRACT OK\n");
    let _ = console.write_str("CLIENT SERVICE OBJECTS STABLE OK\n");
    let _ = console.write_str("CLIENT SURVIVES SERVICE RESTART OK\n");
    let _ = console.write_str("MULTI GENERATION SERVICE OK\n");

    close(status.raw()).map_err(|_| "client service close status")?;
    close(control.raw()).map_err(|_| "client service close control")?;
    close(state.raw()).map_err(|_| "client service close state")?;
    let reclaim = Cell::create(0x434c_4945_4e54).map_err(|_| "client service reclaim probe")?;
    if reclaim.read() != Ok((0, 0x434c_4945_4e54)) {
        return Err("client service reclaim state");
    }
    close(reclaim.raw()).map_err(|_| "client service close reclaim probe")?;
    Ok(())
}

fn spawn_service_client(status: Cell, control: Cell, state: Cell) -> Result<Child, Error> {
    spawn_many_copy(
        program::SERVICE_CLIENT,
        &[
            SpawnHandleCopy::new(status.raw(), RIGHT_READ),
            SpawnHandleCopy::new(control.raw(), RIGHT_READ | RIGHT_WRITE),
            SpawnHandleCopy::new(state.raw(), RIGHT_READ),
        ],
    )
}

fn spawn_service_worker(status: Cell, control: Cell, state: Cell) -> Result<Child, Error> {
    spawn_many_copy(
        program::CLIENT_SERVICE_WORKER,
        &[
            SpawnHandleCopy::new(status.raw(), RIGHT_READ),
            SpawnHandleCopy::new(control.raw(), RIGHT_READ),
            SpawnHandleCopy::new(state.raw(), RIGHT_READ | RIGHT_WRITE),
        ],
    )
}

fn service_worker_pid(child: Child, client_pid: u64, prior: &[u64]) -> Result<u64, &'static str> {
    let record = info(Some(child)).map_err(|_| "client service inspect worker")?;
    if record.pid == client_pid
        || prior.contains(&record.pid)
        || record.program != program::CLIENT_SERVICE_WORKER
        || (record.state != INFO_STATE_LIVE
            && record.state != INFO_STATE_WAITING
            && record.state != INFO_STATE_TERMINAL)
    {
        return Err("client service worker identity");
    }
    Ok(record.pid)
}

#[allow(clippy::too_many_arguments)]
fn publish_client_service(
    status: Cell,
    control: Cell,
    progress: &mut ClientServiceProgress,
    phase: u64,
    generation: u64,
    worker_pid: u64,
    event_generation: u64,
    request: u64,
) -> Result<(), &'static str> {
    progress.location = Some((generation, phase));
    let published = program::client_service_word(phase, generation, worker_pid);
    let next = status
        .transition(progress.status_version, published)
        .map_err(|_| "client service publish status")?;
    if next != progress.status_version + 1 {
        return Err("client service status version");
    }
    progress.status_version = next;

    let expected = program::client_service_word(phase, event_generation, request);
    let deadline = time().saturating_add(SUPERVISOR_WAIT_TICKS);
    loop {
        let (seen, value) = control
            .read()
            .map_err(|_| "client service read acknowledgement")?;
        if value == expected {
            return Ok(());
        }
        let now = time();
        if now >= deadline {
            return Err("client service acknowledgement timeout");
        }
        match control.wait_change_timeout(seen, deadline - now) {
            Ok(_) => {}
            Err(Error::Timeout) => return Err("client service acknowledgement timeout"),
            Err(_) => return Err("client service acknowledgement wait"),
        }
    }
}

fn wait_service_state(cell: Cell, version: u64, value: u64) -> Result<(), &'static str> {
    let deadline = time().saturating_add(SUPERVISOR_WAIT_TICKS);
    loop {
        let (seen, observed) = cell.read().map_err(|_| "client service read state")?;
        if (seen, observed) == (version, value) {
            return Ok(());
        }
        if seen > version {
            return Err("client service state advanced unexpectedly");
        }
        let now = time();
        if now >= deadline {
            return Err("client service state timeout");
        }
        match cell.wait_change_timeout(seen, deadline - now) {
            Ok(_) => {}
            Err(Error::Timeout) => return Err("client service state timeout"),
            Err(_) => return Err("client service state wait"),
        }
    }
}

fn require_service_state(cell: Cell, version: u64, value: u64) -> Result<(), &'static str> {
    if cell.read() == Ok((version, value)) {
        Ok(())
    } else {
        Err("client service state changed")
    }
}

fn expect_client_service_fault(child: Child, step: &'static str) -> Result<(), &'static str> {
    match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
        Ok(Outcome::Faulted {
            vector: VECTOR_INVALID_OPCODE,
            error: 0,
            ..
        }) => {}
        Ok(_) => return Err(step),
        Err(Error::Timeout) => {
            kill(child).map_err(|_| "client service kill timed-out fault")?;
            let _ = wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS);
            return Err("client service fault timeout");
        }
        Err(_) => return Err("client service fault wait"),
    }
    if info(Some(child)) != Err(Error::BadHandle) {
        return Err("client service fault handle remained live");
    }
    Ok(())
}

fn expect_client_service_exit(
    child: Child,
    status: i32,
    step: &'static str,
) -> Result<(), &'static str> {
    match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
        Ok(Outcome::Exited(actual)) if actual == status => {}
        Ok(_) => return Err(step),
        Err(Error::Timeout) => {
            kill(child).map_err(|_| "client service kill timed-out exit")?;
            let _ = wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS);
            return Err("client service exit timeout");
        }
        Err(_) => return Err("client service exit wait"),
    }
    if info(Some(child)) != Err(Error::BadHandle) {
        return Err("client service exit handle remained live");
    }
    Ok(())
}

fn spawn_recovery(cell: Cell, generation: u64, request: u64, mode: u64) -> Result<Child, Error> {
    let granted = duplicate(cell.raw(), RIGHT_READ | RIGHT_WRITE)?;
    let argument = program::recovery_arg(mode, generation, request);
    let spawned = spawn_with(program::RECOVERY_WORKER, granted, argument);
    if let Err(error) = close(granted) {
        if let Ok(child) = spawned {
            let _ = kill(child);
            let _ = wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS);
        }
        return Err(error);
    }
    spawned
}

fn spawn_recovery_live(
    cell: Cell,
    generation: u64,
    request: u64,
    mode: u64,
) -> Result<(Child, u64), &'static str> {
    let child =
        spawn_recovery(cell, generation, request, mode).map_err(|_| "recovery worker spawn")?;
    let pid = info(Some(child))
        .map_err(|_| "inspect recovery worker")?
        .pid;
    Ok((child, pid))
}

fn report_recovery_instance(console: Console, generation: u64, pid: u64, request: u64) {
    let _ = absd_user::cprintln!(
        console,
        "SERVICE INSTANCE service=test generation={} pid={} request={}",
        generation,
        pid,
        request
    );
}

fn expect_recovery_fault(child: Child, wrong_fault: &'static str) -> Result<(), &'static str> {
    match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
        Ok(Outcome::Faulted {
            vector: VECTOR_INVALID_OPCODE,
            error: 0,
            ..
        }) => {}
        Ok(Outcome::Faulted { .. }) => return Err(wrong_fault),
        Ok(Outcome::Exited(_)) => return Err("recovery worker unexpectedly exited"),
        Ok(Outcome::Killed) => return Err("recovery worker unexpectedly killed"),
        Err(Error::Timeout) => {
            kill(child).map_err(|_| "kill timed-out recovery worker")?;
            match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
                Ok(Outcome::Killed) => return Err("recovery fault timed out"),
                _ => return Err("reap timed-out recovery worker"),
            }
        }
        Err(_) => return Err("recovery fault wait"),
    }
    if info(Some(child)) != Err(Error::BadHandle) {
        return Err("recovery fault handle remained live");
    }
    Ok(())
}

fn expect_recovery_exit(child: Child, wrong_exit: &'static str) -> Result<(), &'static str> {
    match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
        Ok(Outcome::Exited(0)) => {}
        Ok(Outcome::Exited(_)) => return Err(wrong_exit),
        Ok(Outcome::Faulted { .. }) => return Err("recovery worker faulted"),
        Ok(Outcome::Killed) => return Err("recovery worker killed"),
        Err(Error::Timeout) => {
            kill(child).map_err(|_| "kill timed-out recovery completion")?;
            match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
                Ok(Outcome::Killed) => return Err("recovery completion timed out"),
                _ => return Err("reap timed-out recovery completion"),
            }
        }
        Err(_) => return Err("recovery completion wait"),
    }
    if info(Some(child)) != Err(Error::BadHandle) {
        return Err("recovery exit handle remained live");
    }
    Ok(())
}

/// Starts one worker and returns the exact userspace spawn error. The
/// temporary authority is closed after the syscall on both result paths.
fn spawn_supervised(cell: Cell, generation: u64) -> Result<Child, Error> {
    spawn_supervised_with_rights(
        cell,
        RIGHT_WRITE,
        program::SUPERVISED_MODE_TRANSITION,
        generation,
    )
}

fn spawn_supervised_control(cell: Cell, mode: u64, generation: u64) -> Result<Child, &'static str> {
    spawn_supervised_with_rights(cell, RIGHT_READ, mode, generation)
        .map_err(|_| "supervisor control spawn failure")
}

fn spawn_supervised_with_rights(
    cell: Cell,
    rights: u64,
    mode: u64,
    generation: u64,
) -> Result<Child, Error> {
    let granted = duplicate(cell.raw(), rights)?;
    let argument = program::supervised_arg(mode, generation);
    let spawned = spawn_with(program::SUPERVISED_WORKER, granted, argument);
    if let Err(error) = close(granted) {
        // This cannot occur for the fresh duplicate above. If the invariant is
        // ever broken after a successful spawn, do not abandon a live child.
        if let Ok(child) = spawned {
            let _ = kill(child);
            let _ = wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS);
        }
        return Err(error);
    }
    spawned
}

fn spawn_supervised_live(cell: Cell, generation: u64) -> Result<(Child, u64), &'static str> {
    let child = spawn_supervised(cell, generation).map_err(|_| "supervisor spawn failure")?;
    let pid = info(Some(child))
        .map_err(|_| "supervisor inspect fresh worker")?
        .pid;
    Ok((child, pid))
}

fn report_supervised_instance(console: Console, generation: u64, pid: u64) {
    let _ = absd_user::cprintln!(
        console,
        "SUPERVISOR INSTANCE generation={} pid={}",
        generation,
        pid
    );
}

fn expect_supervised_fault(child: Child, wrong_fault: &'static str) -> Result<(), &'static str> {
    match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
        Ok(Outcome::Faulted {
            vector: VECTOR_INVALID_OPCODE,
            error: 0,
            ..
        }) => {}
        Ok(Outcome::Faulted { .. }) => return Err(wrong_fault),
        Ok(Outcome::Exited(_)) => return Err("supervisor unexpected exit"),
        Ok(Outcome::Killed) => return Err("supervisor unexpected kill"),
        Err(Error::Timeout) => {
            kill(child).map_err(|_| "supervisor kill stuck fault worker")?;
            match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
                Ok(Outcome::Killed) => return Err("supervisor fault worker timed out"),
                _ => return Err("supervisor reap stuck fault worker"),
            }
        }
        Err(_) => return Err("supervisor fault wait"),
    }
    if info(Some(child)) != Err(Error::BadHandle) {
        return Err("supervisor fault handle remained live");
    }
    Ok(())
}

fn expect_supervised_exit(child: Child) -> Result<(), &'static str> {
    match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
        Ok(Outcome::Exited(0)) => {}
        Ok(Outcome::Exited(_)) => return Err("supervisor replacement status"),
        Ok(Outcome::Faulted { .. }) => return Err("supervisor replacement fault"),
        Ok(Outcome::Killed) => return Err("supervisor replacement killed"),
        Err(Error::Timeout) => {
            kill(child).map_err(|_| "supervisor kill stuck replacement")?;
            match wait_timeout(Some(child), SUPERVISOR_WAIT_TICKS) {
                Ok(Outcome::Killed) => return Err("supervisor replacement timed out"),
                _ => return Err("supervisor reap stuck replacement"),
            }
        }
        Err(_) => return Err("supervisor replacement wait"),
    }
    if info(Some(child)) != Err(Error::BadHandle) {
        return Err("supervisor exit handle remained live");
    }
    Ok(())
}

/// Fills init's own handle table without creating distinct objects. Process
/// occupancy is separate from the unchanged 64-entry spawn-transfer vector.
fn verify_handle_capacity(console: Console) -> Result<(), &'static str> {
    let anchor = Cell::create(0x4841_4e44_4c45).map_err(|_| "handle capacity anchor")?;
    let mut held = [0u64; absd_abi::syscall::MAX_PROCESS_HANDLES];
    let mut count = 0;
    loop {
        match duplicate(anchor.raw(), RIGHT_READ) {
            Ok(handle) => {
                held[count] = handle;
                count += 1;
            }
            Err(Error::TooManyHandles) => break,
            Err(_) => return Err("handle capacity fill"),
        }
        if count == held.len() {
            return Err("handle table exceeded ABI bound");
        }
    }
    // Console, the machine handle, and the anchor occupy three slots; every
    // remaining slot must have received one duplicate, with no existing
    // entry overwritten.
    if count != absd_abi::syscall::MAX_PROCESS_HANDLES - 3
        || anchor.read() != Ok((0, 0x4841_4e44_4c45))
    {
        return Err("handle capacity size");
    }
    for &handle in &held[..count] {
        if Cell::from_raw(handle).read() != Ok((0, 0x4841_4e44_4c45)) {
            return Err("handle capacity overwrite");
        }
    }

    // Every operation that needs a new caller-side handle fails before it
    // can publish an object or child. Spawn-many's child-capacity rollback is
    // independently covered by verify_multi_handle_spawn above.
    if Cell::create(1) != Err(Error::TooManyHandles)
        || Pipe::create() != Err(Error::TooManyHandles)
        || spawn(program::EXIT7) != Err(Error::TooManyHandles)
        || spawn_many_copy(program::MULTI_HANDLE, &[]) != Err(Error::TooManyHandles)
    {
        return Err("handle capacity refusal");
    }

    let stale = held[count - 1];
    close(stale).map_err(|_| "handle capacity free slot")?;
    count -= 1;
    if close(stale) != Err(Error::BadHandle) {
        return Err("handle capacity stale value");
    }
    let replacement =
        duplicate(anchor.raw(), RIGHT_READ).map_err(|_| "handle capacity immediate reuse")?;
    if replacement == stale || Cell::from_raw(replacement).read() != Ok((0, 0x4841_4e44_4c45)) {
        return Err("handle capacity replacement");
    }
    if duplicate(anchor.raw(), RIGHT_READ) != Err(Error::TooManyHandles) {
        return Err("handle capacity refill boundary");
    }

    close(replacement).map_err(|_| "handle capacity close replacement")?;
    for &handle in &held[..count] {
        close(handle).map_err(|_| "handle capacity drain")?;
    }
    close(anchor.raw()).map_err(|_| "handle capacity close anchor")?;
    let _ = console.write_str("HANDLE CAPACITY OK\n");
    Ok(())
}

/// Finds the cell and pipe table boundaries through their public allocation
/// failures, then repeatedly proves that freeing one object makes exactly one
/// slot immediately reusable. No kernel-private capacity is copied here.
fn verify_object_capacity(console: Console) -> Result<(), &'static str> {
    for cycle in 0..OBJECT_CAPACITY_CYCLES as u64 {
        let mut held = [Cell::from_raw(0); absd_abi::syscall::MAX_PROCESS_HANDLES];
        let mut count = 0;
        loop {
            match Cell::create(cycle) {
                Ok(cell) => {
                    held[count] = cell;
                    count += 1;
                }
                Err(Error::NoMemory) => break,
                Err(_) => return Err("cell object capacity fill"),
            }
            if count == held.len() {
                return Err("cell object capacity unbounded");
            }
        }
        if count == 0 {
            return Err("cell object capacity zero");
        }
        let stale = held[0].raw();
        close(stale).map_err(|_| "cell object capacity free")?;
        let replacement = Cell::create(0xc000 + cycle).map_err(|_| "cell object capacity reuse")?;
        if replacement.raw() == stale || replacement.read() != Ok((0, 0xc000 + cycle)) {
            return Err("cell object capacity replacement");
        }
        if Cell::create(0) != Err(Error::NoMemory) {
            return Err("cell object capacity refill boundary");
        }
        close(replacement.raw()).map_err(|_| "cell object capacity close replacement")?;
        for cell in &held[1..count] {
            close(cell.raw()).map_err(|_| "cell object capacity drain")?;
        }
    }

    for _ in 0..OBJECT_CAPACITY_CYCLES {
        let mut held = [Pipe::from_raw(0); absd_abi::syscall::MAX_PROCESS_HANDLES];
        let mut count = 0;
        let exhausted = loop {
            match Pipe::create() {
                Ok(pipe) => {
                    held[count] = pipe;
                    count += 1;
                }
                Err(error @ (Error::NoMemory | Error::TooManyHandles)) => break error,
                Err(_) => return Err("pipe object capacity fill"),
            }
            if count == held.len() {
                return Err("pipe object capacity unbounded");
            }
        };
        if count == 0 {
            return Err("pipe object capacity zero");
        }
        let stale = held[0].raw();
        close(stale).map_err(|_| "pipe object capacity free")?;
        let replacement = Pipe::create().map_err(|_| "pipe object capacity reuse")?;
        let mut byte = [0u8; 1];
        if replacement.raw() == stale
            || replacement.write_once(b"p") != Ok(1)
            || replacement.read_once(&mut byte) != Ok(1)
            || byte != *b"p"
        {
            return Err("pipe object capacity replacement");
        }
        if Pipe::create() != Err(exhausted) {
            return Err("pipe object capacity refill boundary");
        }
        close(replacement.raw()).map_err(|_| "pipe object capacity close replacement")?;
        for pipe in &held[1..count] {
            close(pipe.raw()).map_err(|_| "pipe object capacity drain")?;
        }
    }
    let _ = console.write_str("OBJECT CAPACITY OK\n");
    Ok(())
}

fn expect_exit(child: Child, status: i32, step: &'static str) -> Result<(), &'static str> {
    match wait(Some(child)) {
        Ok(Outcome::Exited(actual)) if actual == status => Ok(()),
        _ => Err(step),
    }
}

/// A present/write/user page fault from the `fault` program.
fn expect_fault(child: Child, step: &'static str) -> Result<(), &'static str> {
    match wait(Some(child)) {
        Ok(Outcome::Faulted {
            vector: VECTOR_PAGE_FAULT,
            error,
            ..
        }) if error & 7 == 7 => Ok(()),
        _ => Err(step),
    }
}
