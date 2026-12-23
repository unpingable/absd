//! RT scenario orchestration; real kernel/syscall paths, explicit test-init only.
use absd_abi::syscall::VECTOR_INVALID_OPCODE;
use absd_user::child_guard::ChildGuard;
use absd_user::{
    Child, Console, Error, Outcome, kill, program, sleep, spawn_with, time, timeout_before,
    wait_timeout,
};

fn stop(child: Child, deadline: u64) -> Result<Outcome, &'static str> {
    kill(child).map_err(|_| "rt kill")?;
    let ticks = timeout_before(deadline).map_err(|_| "rt stop deadline")?;
    wait_timeout(Some(child), ticks).map_err(|_| "rt reap")
}

// Sequential scenarios share one continuously runnable non-yielding hog.
pub fn run_rt_test(console: Console) -> Result<(), &'static str> {
    // Closed fixture quiet start, before any RT object exists.
    // Retained default KVM delivery can have boot-time timer debt.
    sleep(100);
    let hog = spawn_with(program::RT_PROBE, 0, 0).map_err(|_| "rt hog spawn")?;
    let _hog = ChildGuard::with_cleanup(hog, 1_000);
    for mode in [1, 2] {
        let _ = console.write_str(if mode == 1 {
            "RT SCENARIO mode=1\n"
        } else {
            "RT SCENARIO mode=2\n"
        });
        let rt = spawn_with(program::RT_PROBE, 0, mode).map_err(|_| "rt spawn")?;
        sleep(270);
        let _rt = ChildGuard::with_cleanup(rt, 1_000);
        match stop(rt, time().saturating_add(5_001))? {
            Outcome::Killed => (),
            _ => return Err("rt unexpectedly ended"),
        }
    }
    match stop(hog, time().saturating_add(5_001))? {
        Outcome::Killed => Ok(()),
        _ => Err("hog unexpectedly ended"),
    }
}

pub fn run_rt_class(console: Console) -> Result<(), &'static str> {
    // Closed fixture quiet start, before any RT object exists.
    // Retained default KVM delivery can have boot-time timer debt.
    sleep(100);
    // An ordinary caller cannot enter the class through its completion operation.
    if absd_user::rt_next() != Err(Error::Invalid) {
        return Err("ordinary RT operation accepted");
    }
    for scenario in 1..=12 {
        let _ = console.line(format_args!("RT CASE id={scenario}\n"));
        let hog = if scenario == 7 {
            None
        } else {
            Some(spawn_with(program::RT_PROBE, 0, 0).map_err(|_| "class hog spawn")?)
        };
        let _hog = hog.map(|child| ChildGuard::with_cleanup(child, 1_000));
        let modes: &[u64] = match scenario {
            1 | 7 => &[1],
            2 => &[2],
            3 => &[3],
            4 => &[4],
            5 => &[5],
            6 => &[6],
            8 => &[8],
            9 => &[9, 9],
            10 => &[10, 13],
            11 => &[11],
            _ => &[12],
        };
        let mut children = [None; 2];
        let mut _guards = [None, None];
        for (slot, &mode) in modes.iter().enumerate() {
            let child = spawn_with(program::RT_PROBE, 0, mode).map_err(|_| "class RT spawn")?;
            children[slot] = Some(child);
            _guards[slot] = Some(ChildGuard::with_cleanup(child, 1_000));
        }
        sleep(270);
        let deadline = time().saturating_add(5_001);
        for child in children.into_iter().flatten() {
            match stop(child, deadline)? {
                Outcome::Killed if scenario != 12 => (),
                Outcome::Faulted {
                    vector: VECTOR_INVALID_OPCODE,
                    ..
                } if scenario == 12 => (),
                _ => return Err("class RT outcome"),
            }
        }
        if let Some(hog) = hog {
            match stop(hog, deadline)? {
                Outcome::Killed => (),
                _ => return Err("class hog outcome"),
            }
        }
    }
    let _ = console.write_str("RT CLASS CASES OK\n");
    Ok(())
}
