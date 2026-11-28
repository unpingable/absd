//! RT scenario orchestration; real kernel/syscall paths, explicit test-init only.
use absd_abi::syscall::VECTOR_INVALID_OPCODE;
use absd_user::{Console, Error, Outcome, kill, program, sleep, spawn_with, wait};

// Sequential scenarios share one continuously runnable non-yielding hog.
pub fn run_rt_test(console: Console) -> Result<(), &'static str> {
    // Closed fixture quiet start, before any RT object exists.
    // Retained default KVM delivery can have boot-time timer debt.
    sleep(100);
    let hog = spawn_with(program::RT_PROBE, 0, 0).map_err(|_| "rt hog spawn")?;
    for mode in [1, 2] {
        let _ = console.write_str(if mode == 1 {
            "RT SCENARIO mode=1\n"
        } else {
            "RT SCENARIO mode=2\n"
        });
        let rt = spawn_with(program::RT_PROBE, 0, mode).map_err(|_| "rt spawn")?;
        sleep(270);
        kill(rt).map_err(|_| "rt kill")?;
        match wait(Some(rt)).map_err(|_| "rt reap")? {
            Outcome::Killed => (),
            _ => return Err("rt unexpectedly ended"),
        }
    }
    kill(hog).map_err(|_| "hog kill")?;
    match wait(Some(hog)).map_err(|_| "hog reap")? {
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
        for (slot, &mode) in modes.iter().enumerate() {
            children[slot] =
                Some(spawn_with(program::RT_PROBE, 0, mode).map_err(|_| "class RT spawn")?);
        }
        sleep(270);
        for child in children.into_iter().flatten() {
            kill(child).map_err(|_| "class RT kill")?;
            match wait(Some(child)).map_err(|_| "class RT reap")? {
                Outcome::Killed if scenario != 12 => (),
                Outcome::Faulted {
                    vector: VECTOR_INVALID_OPCODE,
                    ..
                } if scenario == 12 => (),
                _ => return Err("class RT outcome"),
            }
        }
        if let Some(hog) = hog {
            kill(hog).map_err(|_| "class hog kill")?;
            match wait(Some(hog)).map_err(|_| "class hog reap")? {
                Outcome::Killed => (),
                _ => return Err("class hog outcome"),
            }
        }
    }
    let _ = console.write_str("RT CLASS CASES OK\n");
    Ok(())
}
