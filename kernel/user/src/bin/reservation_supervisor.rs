//! Opt-in external fixture; parent-local kill/wait authority is its administration boundary.
#![no_std]
#![no_main]
#[path = "../reservation_fixture.rs"]
mod fixture;
use absd_abi::syscall::SpawnHandleCopy;
use absd_user::{
    Cell, Child, Error, MultiStart, Outcome, Pipe, close, cprintln, frame_stats, info, kill, map,
    program, resource_census, time, unmap, wait_timeout,
};
use fixture::*;
absd_user::multi_entry!(main);
fn main(start: MultiStart<'_>) -> i32 {
    // Drain the external launcher's input so it can supervise output normally.
    let [input, _] = start.handles else {
        return 90;
    };
    let mut bytes = [0u8; 128];
    loop {
        match Pipe::from_raw(*input).read_once(&mut bytes) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => return 91,
        }
    }
    match run(start) {
        Ok(()) => 0,
        Err(step) => {
            let _ = cprintln!(start.console, "RESERVATION FAILED step={}", step);
            94
        }
    }
}
static ACTOR_IMAGE: &[u8] = include_bytes!(env!("ABSD_RESERVATION_ACTOR_EMBED"));

fn image_call(
    number: u64,
    image: &[u8],
    copies: &[SpawnHandleCopy],
    total: u64,
    flags: u64,
) -> i64 {
    let request = absd_abi::syscall::SpawnImageRequest {
        image: image.as_ptr() as u64,
        image_bytes: image.len() as u64,
        handles: copies.as_ptr() as u64,
        handle_count: copies.len() as u64,
    };
    call(number, &request as *const _ as u64, flags, total)
}
fn actor(protected: bool, total: u64, cell: Cell) -> Result<Child, Error> {
    let copies = [SpawnHandleCopy::new(
        cell.raw(),
        absd_abi::syscall::RIGHT_READ | absd_abi::syscall::RIGHT_WRITE,
    )];
    if protected {
        let raw = image_call(SPAWN_IMAGE, ACTOR_IMAGE, &copies, total, 0);
        if raw < 0 {
            Err(Error::Unknown(raw))
        } else {
            Ok(Child::from_raw(raw as u64))
        }
    } else {
        absd_user::spawn_image(ACTOR_IMAGE, &copies, 0)
    }
}
fn catalog_actor(total: u64, cell: Cell) -> Result<Child, Error> {
    let raw = call(SPAWN, program::OWNER_1, total, cell.raw());
    if raw < 0 {
        Err(Error::Unknown(raw))
    } else {
        Ok(Child::from_raw(raw as u64))
    }
}

// A failed phase still owns its actors. Stop every known child before
// collecting outcomes under one separate cleanup allowance.
fn require_ready(
    cell: Cell,
    value: u64,
    phase: &'static str,
    children: impl Iterator<Item = Child> + Clone,
    cells: &[Cell],
) -> Result<(), &'static str> {
    if until(cell, value).is_ok() {
        return Ok(());
    }
    let deadline = time().saturating_add(1_001);
    let mut confirmed = true;
    for child in children.clone() {
        if time() >= deadline {
            confirmed = false;
            break;
        }
        confirmed &= kill(child).is_ok();
    }
    for child in children {
        let remaining = deadline.saturating_sub(time());
        confirmed &= remaining > 1 && wait_timeout(Some(child), remaining - 1).is_ok();
    }
    for cell in cells {
        confirmed &= close(cell.raw()).is_ok();
    }
    Err(if confirmed {
        phase
    } else {
        "readiness cleanup unconfirmed"
    })
}

fn abort_controls(
    start: MultiStart<'_>,
    baseline: absd_abi::syscall::ResourceCensus,
) -> Result<(), &'static str> {
    use absd_abi::syscall::{RIGHT_READ, RIGHT_WRITE};
    if call(QUERY, 3, 0, 0) != 3 {
        return Err("image qualification profile");
    }
    let cell = Cell::create(4).map_err(|_| "abort cell")?;
    let anchor = actor(true, 64, cell).map_err(|_| "anchor")?;
    let anchor_pid = info(Some(anchor)).map_err(|_| "anchor identity")?.pid;
    require_ready(cell, 40, "anchor ready", [anchor].into_iter(), &[cell])?;
    kill(anchor).map_err(|_| "anchor kill")?;
    wait_timeout(Some(anchor), 1000).map_err(|_| "anchor reap")?;
    set(cell, 4).map_err(|_| "abort cell reset")?;
    let copies = [
        SpawnHandleCopy::new(cell.raw(), RIGHT_READ | RIGHT_WRITE),
        SpawnHandleCopy::new(cell.raw(), RIGHT_READ),
        SpawnHandleCopy::console(start.console.raw(), RIGHT_WRITE),
    ];
    let witness_before = cell.read().map_err(|_| "witness before")?;
    let live = image_call(SPAWN_IMAGE, ACTOR_IMAGE, &copies, 64, 0);
    if live < 0
        || wait_timeout(Some(Child::from_raw(live as u64)), 1000).map_err(|_| "witness wait")?
            != Outcome::Exited(0)
    {
        return Err("execution witness activation");
    }
    let witness_after = cell.read().map_err(|_| "witness after")?;
    if witness_after == witness_before || witness_after.1 != 80 {
        return Err("execution witness did not change");
    }
    set(cell, 4).map_err(|_| "witness reset")?;
    let before = resource_census().map_err(|_| "abort census")?;
    let cell_before = cell.read().map_err(|_| "abort cell before")?;
    let pipe_before = absd_user::pipe_info(start.console.raw()).map_err(|_| "abort pipe")?;
    for _ in 0..64 {
        if image_call(ABORT_IMAGE, ACTOR_IMAGE, &copies, 64, 0) != -11 {
            return Err("built abort result");
        }
        if resource_census().map_err(|_| "abort after")? != before
            || call(QUERY, 1, 0, 0) != 192
            || cell.read().map_err(|_| "abort child ran")? != cell_before
            || absd_user::pipe_info(start.console.raw())
                .map_err(|_| "abort pipe after")?
                .writers
                != pipe_before.writers
        {
            return Err("built abort leaked or activated");
        }
    }
    let next = actor(true, 64, cell).map_err(|_| "abort next child")?;
    if info(Some(next)).map_err(|_| "abort next identity")?.pid != anchor_pid + 2 {
        return Err("abort consumed PID");
    }
    kill(next).map_err(|_| "abort next kill")?;
    wait_timeout(Some(next), 1000).map_err(|_| "abort next reap")?;
    // Existing quota failure injection must refuse rather than withdraw backing.
    if image_call(
        absd_abi::syscall::SYS_SPAWN_IMAGE,
        ACTOR_IMAGE,
        &copies,
        1,
        0,
    ) != -22
        || resource_census().map_err(|_| "quota census")? != before
        || call(QUERY, 1, 0, 0) != 192
    {
        return Err("quota withdrew reservation");
    }
    if image_call(SPAWN_IMAGE, &[0u8; 64], &copies, 64, 0) != -8 {
        return Err("borrowed bad image");
    }
    if call(SPAWN_IMAGE, 1, 0, 64) != -14 {
        return Err("borrowed bad descriptor");
    }
    close(cell.raw()).map_err(|_| "abort close")?;
    if resource_census().map_err(|_| "abort final")? != baseline || call(QUERY, 1, 0, 0) != 192 {
        return Err("abort final return");
    }
    cprintln!(start.console,"IMAGE ABORT OK cycles=64 frames_idle_objects_pid_return=true child_not_activated=true execution_witness_verified=true quota_refused=-22").map_err(|_|"abort output")?;
    Ok(())
}

/// SPAWN_ACCOUNTED_ONLY through the production syscalls: the same probe
/// child, spawned once without and once with the flag, reports what its
/// first syscalls returned. Narrowed, every legacy spawn (0x7ff1 included)
/// is ERROR_RIGHTS; the control gets each call's own refusal of bit 41.
fn spawn_gate_probe(start: MultiStart<'_>) -> Result<(), &'static str> {
    use absd_abi::syscall::{RIGHT_READ, SPAWN_ACCOUNTED_ONLY};
    let cell = Cell::create(0).map_err(|_| "gate cell")?;
    let copies = [
        SpawnHandleCopy::new(cell.raw(), RIGHT_READ),
        SpawnHandleCopy::new(cell.raw(), RIGHT_READ),
    ];
    let mut seen = [[0i64; 3]; 2];
    for (row, flags) in [0, SPAWN_ACCOUNTED_ONLY].into_iter().enumerate() {
        let child = absd_user::spawn_many_copy(program::OWNER_1 | flags, &copies)
            .map_err(|_| "gate spawn")?;
        let Outcome::Exited(code) = wait_timeout(Some(child), 1000).map_err(|_| "gate wait")?
        else {
            return Err("gate outcome");
        };
        if code < 64 {
            return Err("gate child created a process");
        }
        seen[row] = [
            -(code as i64 / 4096),
            -(code as i64 / 64 % 64),
            -(code as i64 % 64),
        ];
    }
    close(cell.raw()).map_err(|_| "gate close")?;
    let [control, narrowed] = seen;
    cprintln!(
        start.console,
        "SPAWN GATE control experimental={} spawn={} spawn_image={} accounted_only experimental={} spawn={} spawn_image={}",
        control[0], control[1], control[2], narrowed[0], narrowed[1], narrowed[2]
    )
    .map_err(|_| "gate output")?;
    if narrowed != [-1; 3] || control.contains(&-1) {
        return Err("spawn gate");
    }
    Ok(())
}

fn run(start: MultiStart<'_>) -> Result<(), &'static str> {
    spawn_gate_probe(start)?;
    let warm = map(1).map_err(|_| "warm")?;
    unmap(warm, 1).map_err(|_| "warm unmap")?;
    let mut samples = [0u64; 32];
    for sample in &mut samples {
        let t = ticks();
        let p = map(64).map_err(|_| "map timing")?;
        *sample = ticks() - t;
        unmap(p, 64).map_err(|_| "timing unmap")?;
    }
    samples.sort_unstable();
    cprintln!(
        start.console,
        "MAP64 COST guest_tsc_median={} min={} max={} samples=32",
        samples[16],
        samples[0],
        samples[31]
    )
    .map_err(|_| "timing output")?;
    let baseline = resource_census().map_err(|_| "baseline")?;
    let owned = call(QUERY, 0, 0, 0);
    let admission = call(ADMIT, (owned.max(0) + 192) as u64, 0, 0);
    let protected = admission == 0;
    if !protected && admission != -38 {
        return Err("supervisor admission");
    }
    cprintln!(
        start.console,
        "MODE protected={} supervisor_idle={} borrowed_image=true",
        protected,
        if protected { 192 } else { 0 }
    )
    .map_err(|_| "mode")?;
    if protected {
        abort_controls(start, baseline)?;
        if call(ADMIT, 65536, 0, 0) != -22 {
            return Err("duplicate admission");
        }
        let idle = call(QUERY, 1, 0, 0);
        let cell = Cell::create(4).map_err(|_| "failure cell")?;
        let before = resource_census().map_err(|_| "failure baseline")?;
        let mut failures = 0;
        for total in 1..=64 {
            match actor(true, total, cell) {
                Err(Error::Unknown(-12)) => {
                    if resource_census().map_err(|_| "failed census")? != before
                        || call(QUERY, 1, 0, 0) != idle
                    {
                        return Err("initialization leak");
                    }
                    failures += 1;
                }
                Ok(child) => {
                    kill(child).map_err(|_| "init kill")?;
                    wait_timeout(Some(child), 1000).map_err(|_| "init reap")?;
                    break;
                }
                Err(_) => return Err("failed init semantics"),
            }
        }
        if failures == 0 || failures == 64 {
            return Err("initialization sweep");
        }
        close(cell.raw()).map_err(|_| "failure cell close")?;
        cprintln!(
            start.console,
            "INITIALIZATION REFUSALS OK count={} exact_return=true",
            failures
        )
        .map_err(|_| "init output")?;
        let before = resource_census().map_err(|_| "negative baseline")?;
        if call(SPAWN, program::OWNER_2, 64, 0) != -22
            || resource_census().map_err(|_| "bad image census")? != before
            || call(QUERY, 1, 0, 0) != 192
        {
            return Err("bad image reservation leak");
        }
        if call(SPAWN, program::OWNER_1, 64, 0x12345678) != -9 {
            return Err("invalid transfer handle");
        }
        if call(QUERY, 0, 1, 0) != -22 || call(ADMIT, 1, 1, 0) != -22 {
            return Err("experimental arguments");
        }
        let cell = Cell::create(6).map_err(|_| "rights cell")?;
        let raw = call(
            SPAWN,
            program::OWNER_1 | absd_abi::syscall::SPAWN_NO_SPAWN,
            64,
            cell.raw(),
        );
        if raw < 0
            || wait_timeout(Some(Child::from_raw(raw as u64)), 1000).map_err(|_| "rights wait")?
                != Outcome::Exited(0)
        {
            return Err("spawn permission");
        }
        let copies = [SpawnHandleCopy::new(
            cell.raw(),
            absd_abi::syscall::RIGHT_READ | absd_abi::syscall::RIGHT_WRITE,
        )];
        let raw = image_call(
            SPAWN_IMAGE,
            ACTOR_IMAGE,
            &copies,
            64,
            absd_abi::syscall::SPAWN_NO_SPAWN,
        );
        if raw < 0
            || wait_timeout(Some(Child::from_raw(raw as u64)), 1000)
                .map_err(|_| "image rights wait")?
                != Outcome::Exited(0)
        {
            return Err("image spawn permission");
        }
        close(cell.raw()).map_err(|_| "rights close")?;
        cprintln!(
            start.console,
            "NEGATIVE OK bad_image=-22 bad_handle=-9 bad_arguments=-22 no_spawn=-1 image_no_spawn=-1"
        )
        .map_err(|_| "negative output")?;
        for cycle in 0..64 {
            let role = match cycle % 4 {
                0 => 3,
                1 => 4,
                2 => 5,
                _ => 7,
            };
            let cell = Cell::create(role).map_err(|_| "cycle cell")?;
            let child = if cycle == 0 {
                catalog_actor(64, cell)
            } else {
                actor(true, 64, cell)
            }
            .map_err(|_| "cycle admission")?;
            if role == 4 {
                require_ready(cell, 40, "cycle ready", [child].into_iter(), &[cell])?;
                kill(child).map_err(|_| "cycle kill")?;
            }
            let outcome = wait_timeout(Some(child), 1000).map_err(|_| "cycle wait")?;
            if !matches!(
                (role, outcome),
                (3, Outcome::Exited(0))
                    | (4, Outcome::Killed)
                    | (5, Outcome::Faulted { vector: 6, .. })
                    | (7, Outcome::Faulted { vector: 14, .. })
            ) {
                return Err("cycle outcome");
            }
            if info(Some(child)) != Err(Error::BadHandle) {
                return Err("stale handle");
            }
            close(cell.raw()).map_err(|_| "cycle close")?;
            if resource_census().map_err(|_| "cycle census")? != baseline
                || call(QUERY, 1, 0, 0) != 192
            {
                return Err("cycle leak");
            }
        }
        cprintln!(
            start.console,
            "LIFECYCLE OK cycles=64 exit_kill_fault=true stale_handles_refused=true stack_exhaustion_vector=14"
        )
        .map_err(|_| "cycles output")?;
    }
    let ac = Cell::create(1).map_err(|_| "A cell")?;
    let bc = Cell::create(2).map_err(|_| "B cell")?;
    let a = actor(protected, 640, ac).map_err(|_| "A spawn")?;
    require_ready(ac, 10, "A ready", [a].into_iter(), &[ac, bc])?;
    let b = actor(false, 0, bc).map_err(|_| "B spawn")?;
    require_ready(bc, 20, "B initial ready", [a, b].into_iter(), &[ac, bc])?;
    let mut fillers = [None; absd_abi::syscall::MAX_PROCESS_SLOTS];
    let mut filler_count = 0;
    loop {
        match absd_user::spawn_with(program::SLEEPER, 0, 100000) {
            Ok(child) if filler_count < fillers.len() => {
                fillers[filler_count] = Some(child);
                filler_count += 1;
            }
            Err(Error::Again) => break,
            _ => return Err("process pressure refusal"),
        }
    }
    if filler_count == 0
        || resource_census().map_err(|_| "full census")?.processes
            != absd_abi::syscall::MAX_PROCESS_SLOTS as u64
    {
        return Err("process pressure occupancy");
    }
    let full = resource_census().map_err(|_| "full before")?;
    if protected && call(SPAWN, program::OWNER_1, 640, ac.raw()) != -11 {
        return Err("full reserved constructor");
    }
    if resource_census().map_err(|_| "full after")? != full {
        return Err("full constructor leaked");
    }
    cprintln!(start.console,"SLOT PRESSURE OK occupied={} fillers={} refusal=-11 existing_commitments_preconstructed=true",absd_abi::syscall::MAX_PROCESS_SLOTS,filler_count).map_err(|_|"slot output")?;
    set(bc, 200).map_err(|_| "B exhaustion go")?;
    require_ready(
        bc,
        21,
        "B exhaustion",
        [a, b].into_iter().chain(fillers.into_iter().flatten()),
        &[ac, bc],
    )?;
    let breport = bc.read().map_err(|_| "B report")?.1;
    let bpages = (breport >> 16) & 0xffff_ffff;
    let competing_admit = (breport >> 48) as u16 as i16 as i64;
    if competing_admit != if protected { -12 } else { -38 } {
        // The negative control deliberately takes this path under full slot
        // and memory pressure. A live supervisor still owns these handles;
        // do not leave its known children for init's reparenting policy.
        for child in [Some(b), Some(a)].into_iter().chain(fillers).flatten() {
            kill(child).map_err(|_| "B admission cleanup kill")?;
            if wait_timeout(Some(child), 1000).map_err(|_| "B admission cleanup reap")?
                != Outcome::Killed
            {
                return Err("B admission cleanup outcome");
            }
        }
        close(ac.raw()).map_err(|_| "B admission cleanup A cell")?;
        close(bc.raw()).map_err(|_| "B admission cleanup B cell")?;
        if resource_census().map_err(|_| "B admission cleanup census")? != baseline
            || (protected && call(QUERY, 1, 0, 0) != 192)
        {
            return Err("B admission cleanup return");
        }
        cprintln!(
            start.console,
            "B ADMISSION REFUSED observed={} expected={} cleanup=true",
            competing_admit,
            if protected { -12 } else { -38 }
        )
        .map_err(|_| "B admission refusal output")?;
        return Err("B admission result");
    }
    cprintln!(
        start.console,
        "B EXHAUSTED pages={} refusal=-12 retries=3 competing_admit={}",
        bpages,
        competing_admit
    )
    .map_err(|_| "B output")?;
    if protected {
        let free = frame_stats().map_err(|_| "pressure stats")?.free_frames;
        let idle = call(QUERY, 1, 0, 0);
        if free != idle as u64 {
            return Err("B left ordinary capacity");
        }
        let before = resource_census().map_err(|_| "full pressure census")?;
        if call(SPAWN, program::OWNER_1, 640, ac.raw()) != -11
            || resource_census().map_err(|_| "admission after")? != before
            || call(QUERY, 1, 0, 0) != idle
        {
            return Err("full admission changed backing");
        }
    }
    set(ac, 100).map_err(|_| "A go")?;
    require_ready(
        ac,
        if protected { 11 } else { 12 },
        "A result",
        [a, b].into_iter().chain(fillers.into_iter().flatten()),
        &[ac, bc],
    )?;
    if protected {
        cprintln!(start.console,"A CAPACITY OK total=640 used=640 pages=512 stack_descent=12 recycle=512 cap_refusal=-12").map_err(|_|"A output")?;
    } else {
        cprintln!(start.console, "A REFUSED -12").map_err(|_| "A refusal output")?;
    }
    let pressure_start = ticks();
    let memory = map(64);
    let pressure_cycles = ticks() - pressure_start;
    if protected {
        let p = memory.map_err(|_| "supervisor headroom")?;
        touch(p, 64);
        unmap(p, 64).map_err(|_| "supervisor release")?;
        if info(Some(b)).is_err() {
            return Err("supervisor observation");
        }
        cprintln!(
            start.console,
            "SUPERVISOR HEADROOM OK map=64 observe=true kill_wait=true map64_tsc={}",
            pressure_cycles
        )
        .map_err(|_| "supervisor output")?;
    } else if memory != Err(Error::NoMemory) {
        return Err("baseline supervisor unexpectedly backed");
    } else if wait_timeout(Some(a), 1000).map_err(|_| "baseline A reap")? != Outcome::Exited(12) {
        return Err("baseline A outcome");
    }
    // Reclaim a real slot while all other slots remain occupied. Its actual
    // frames return to the ordinary pool; B must exhaust those too before
    // testing refusal for unavailable backing rather than unavailable slots.
    let filler = fillers[filler_count - 1].take().ok_or("missing filler")?;
    kill(filler).map_err(|_| "filler kill")?;
    if wait_timeout(Some(filler), 1000).map_err(|_| "filler reap")? != Outcome::Killed {
        return Err("filler outcome");
    }
    set(bc, 220).map_err(|_| "B reexhaust go")?;
    require_ready(
        bc,
        22,
        "B reexhaust",
        [Some(b), protected.then_some(a)]
            .into_iter()
            .chain(fillers)
            .flatten(),
        &[ac, bc],
    )?;
    cprintln!(
        start.console,
        "B REEXHAUSTED pages={} refusal=-12 retries=3 returned_slot_reused=false",
        bc.read().map_err(|_| "B final pages")?.1 >> 16
    )
    .map_err(|_| "B reexhaust output")?;
    if protected {
        let free = frame_stats()
            .map_err(|_| "second pressure stats")?
            .free_frames;
        let idle = call(QUERY, 1, 0, 0);
        let before = resource_census().map_err(|_| "admission census")?;
        if free != idle as u64
            || call(SPAWN, program::OWNER_1, 640, ac.raw()) != -12
            || resource_census().map_err(|_| "admission after")? != before
            || call(QUERY, 1, 0, 0) != idle
        {
            return Err("unbacked admission");
        }
        cprintln!(
            start.console,
            "PRESSURE OK free={} idle_reserved={} competing_spawn=-12 slot_available=true",
            free,
            idle
        )
        .map_err(|_| "pressure output")?;
        set(ac, 300).map_err(|_| "A release")?;
    }
    for filler in fillers.into_iter().flatten() {
        kill(filler).map_err(|_| "remaining filler kill")?;
        if wait_timeout(Some(filler), 1000).map_err(|_| "remaining filler reap")? != Outcome::Killed
        {
            return Err("remaining filler outcome");
        }
    }
    kill(b).map_err(|_| "B kill")?;
    if wait_timeout(Some(b), 1000).map_err(|_| "B reap")? != Outcome::Killed {
        return Err("B outcome");
    }
    if protected && wait_timeout(Some(a), 1000).map_err(|_| "A reap")? != Outcome::Exited(0) {
        return Err("A outcome");
    }
    close(ac.raw()).map_err(|_| "A close")?;
    close(bc.raw()).map_err(|_| "B close")?;
    if resource_census().map_err(|_| "final census")? != baseline {
        return Err("final resource return");
    }
    if protected && call(QUERY, 1, 0, 0) != 192 {
        return Err("final idle return");
    }
    cprintln!(
        start.console,
        "RESERVATION RESULT protected={} exact_return=true",
        protected
    )
    .map_err(|_| "result")?;
    Ok(())
}
