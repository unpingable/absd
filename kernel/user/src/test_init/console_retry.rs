//! B3 console-write retry through the real trap and scheduler (suite boot,
//! kernel feature `console-retry-fixture` only; silently absent otherwise).
//! The fixture makes armed console writes take the serial-room refusal path:
//! the writer sleeps in a `ConsoleWrite` wait and re-issues the same trap.
//! Checked here: the write's return value, that the kernel saw every
//! re-issued trap with the refused one's number and arguments, that the next
//! ordinary waits (a timed pipe read, a sleep) behave normally, the same for
//! a `transfer` write, and kill, reap and slot reuse of a child waiting in a
//! retry. The host check (`scripts/check-console-retry.py`) checks that each
//! retried line reached COM1 exactly once and the killed child's never did.
use absd_abi::syscall::{ERROR_TIMEOUT, SYS_TRANSFER, TRANSFER_WRITE};
use absd_user::{
    Console, Error, INFO_STATE_WAITING, Outcome, Pipe, info, kill, program, sleep, spawn_with,
    syscall3, time, wait, yield_now,
};

const FIXTURE: u64 = 0x7ffd;

fn fixture(command: u64, pid: u64, count: u64) -> i64 {
    unsafe { syscall3(FIXTURE, command, pid, count) }
}

/// (refusals, mismatches, completed) for `pid`.
fn report(pid: u64) -> (u64, u64, u64) {
    let word = fixture(2, pid, 0) as u64;
    (
        word & 0xfffff,
        (word >> 20) & 0xfffff,
        (word >> 40) & 0xfffff,
    )
}

pub fn run(console: Console) -> Result<(), &'static str> {
    if fixture(0, 0, 0) != 0 {
        return Ok(());
    }
    let _ = console.write_str("CONSOLE RETRY BEGIN\n");
    let me = info(None).map_err(|_| "retry self info")?.pid;

    // 1. A plain write refused three times returns its whole length once.
    let line = b"CONSOLE RETRY WRITE once\n";
    if fixture(1, me, 3) != 0 {
        return Err("retry arm");
    }
    if console.write_once(line) != Ok(line.len()) {
        return Err("retry write return");
    }
    if report(me) != (3, 0, 1) {
        return Err("retry write refusals/trap identity");
    }

    // 2. The next ordinary waits are not retries: a timed pipe read times
    // out with -110, and a sleep returns after its ticks.
    let pipe = Pipe::create().map_err(|_| "retry pipe")?;
    let mut byte = [0u8; 1];
    if pipe.read_timeout(&mut byte, 3) != Err(Error::Timeout) {
        return Err("retry next timed wait");
    }
    let before = time();
    sleep(2);
    if time() < before + 2 {
        return Err("retry next sleep");
    }

    // 3. A `transfer` console write, refused twice.
    let line = b"CONSOLE RETRY TRANSFER once\n";
    if fixture(1, me, 2) != 0 {
        return Err("retry transfer arm");
    }
    let record = [line.as_ptr() as u64, line.len() as u64, 0];
    let written = unsafe {
        syscall3(
            SYS_TRANSFER,
            console.raw(),
            record.as_ptr() as u64,
            TRANSFER_WRITE,
        )
    };
    if written != line.len() as i64 {
        return Err("retry transfer return");
    }
    if report(me) != (5, 0, 2) {
        return Err("retry transfer refusals/trap identity");
    }

    // 4. Kill a child while it waits in a retry; reap it; reuse the slot.
    let child = spawn_with(program::SLEEPER, 0, 1).map_err(|_| "retry child spawn")?;
    let pid = info(Some(child)).map_err(|_| "retry child info")?.pid;
    if fixture(1, pid, u64::MAX) != 0 {
        return Err("retry child arm");
    }
    sleep(30);
    let (refusals, mismatches, completed) = report(pid);
    if refusals < 2 || mismatches != 0 || completed != 0 {
        return Err("retry child not retrying");
    }
    // Kill it while it is asleep in the retry: yield until it is waiting,
    // then kill at once (one CPU: it cannot run between the two calls). The
    // fixture records the state the kill found, under the kernel lock.
    let mut waiting = false;
    for _ in 0..1000 {
        if info(Some(child)).map_err(|_| "retry child state")?.state == INFO_STATE_WAITING {
            waiting = true;
            break;
        }
        yield_now();
    }
    if !waiting {
        return Err("retry child never waiting");
    }
    kill(child).map_err(|_| "retry child kill")?;
    let at_kill = fixture(3, pid, 0) as u64;
    if at_kill >> 32 != 0b11 {
        return Err("retry kill did not find a ConsoleWrite wait");
    }
    let slot = at_kill & 0xffff_ffff;
    if wait(Some(child)) != Ok(Outcome::Killed) {
        return Err("retry child reap");
    }
    // The next child takes the freed slot (the lowest empty one), with every
    // wait field clear when its spawn publishes it (recorded in that spawn
    // syscall, before the child can run), and inherits no retry.
    let next = spawn_with(program::SLEEPER, 0, 1).map_err(|_| "retry reuse spawn")?;
    let reused = info(Some(next)).map_err(|_| "retry reuse info")?.pid;
    let fresh = fixture(4, 0, 0);
    if fresh < 0 || fresh as u64 != slot | 1 << 32 | reused << 40 {
        let mut line = absd_user::LineBuffer::new();
        let _ = core::fmt::Write::write_fmt(
            &mut line,
            format_args!("CONSOLE RETRY REUSE killed_slot={slot} fresh={fresh:#x}\n"),
        );
        let _ = console.write_all(line.as_bytes());
        return Err("retry reuse slot or wait fields");
    }
    if wait(Some(next)) != Ok(Outcome::Exited(0)) {
        return Err("retry reuse outcome");
    }
    if report(reused) != (0, 0, 0) {
        return Err("retry reuse inherited a retry");
    }
    // 5. Refusals continue for much longer than this transfer's own
    // wait. Older kernels eventually admitted this line after 50 retries.
    let line = b"CONSOLE RETRY EXPIRED WRITE LEAK\n";
    if fixture(1, me, 50) != 0 {
        return Err("retry expiry arm");
    }
    let record = [line.as_ptr() as u64, line.len() as u64, 7];
    let written = unsafe {
        syscall3(
            SYS_TRANSFER,
            console.raw(),
            record.as_ptr() as u64,
            TRANSFER_WRITE,
        )
    };
    let counters = report(me);
    if fixture(1, me, 0) != 0
        || written != ERROR_TIMEOUT
        || !(6..55).contains(&counters.0)
        || counters.1 != 0
        || counters.2 != 2
    {
        return Err("console retry did not expire without admission");
    }
    let _ = console.write_str("CONSOLE RETRY DEADLINE OK\n");
    let _ = console.write_str("CONSOLE RETRY OK writes=2 killed_waiting=1\n");
    Ok(())
}
