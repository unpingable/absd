//! Test-init fixture (feature `console-retry-fixture`, never in production):
//! forces console writes of an armed process to take the real serial-room
//! refusal path (`WaitOutcome::Retry`), so a suite case can drive the actual
//! trap, sleep, wake and re-issue through the scheduler, and checks that
//! every re-issued trap carries the refused one's syscall number and
//! arguments. Syscall `0x7ffd(command, pid, count)`:
//! 0 probe (returns 0); 1 arm `pid` for `count` refusals (`u64::MAX`: until
//! re-armed); 2 report `pid`: refusals | mismatches << 20 | completed << 40;
//! 3 the state an armed `pid` was in when its parent's `kill` reached it,
//! read under the kernel lock in the kill syscall: slot | 1 << 32 when it was
//! `Waiting` in a `ConsoleWrite` wait | 1 << 33 when recorded; 4 the slot
//! the last `spawn` gave a child, read in that spawn syscall before the child
//! can run | 1 << 32 when its wait fields were clear (no wait kind, target,
//! deadline, record, cell, pipe, readable or transfer wait) | its pid << 40.
use absd_kernel::process::MAX_PROCESSES;

#[derive(Clone, Copy)]
struct Entry {
    killed: u64,
    pid: u64,
    left: u64,
    refusals: u64,
    mismatches: u64,
    completed: u64,
    first: Option<[u64; 4]>,
}

const EMPTY: Entry = Entry {
    killed: 0,
    pid: 0,
    left: 0,
    refusals: 0,
    mismatches: 0,
    completed: 0,
    first: None,
};
static mut ENTRIES: [Entry; MAX_PROCESSES] = [EMPTY; MAX_PROCESSES];
/// The trap being dispatched (number and arguments), under the kernel lock.
static mut TRAP: [u64; 4] = [0; 4];

pub fn entered(trap: [u64; 4]) {
    unsafe { TRAP = trap };
}

/// The entry of an armed (or once armed) `pid`; never allocates.
fn entry(pid: u64) -> Option<&'static mut Entry> {
    let entries = unsafe { &mut *core::ptr::addr_of_mut!(ENTRIES) };
    entries.iter_mut().find(|e| e.pid == pid && pid != 0)
}

/// The entry for `pid`, allocated on first arming.
fn armed_entry(pid: u64) -> Option<&'static mut Entry> {
    if entry(pid).is_some() {
        return entry(pid);
    }
    let entries = unsafe { &mut *core::ptr::addr_of_mut!(ENTRIES) };
    let index = entries.iter().position(|e| e.pid == 0)?;
    entries[index] = Entry { pid, ..EMPTY };
    Some(&mut entries[index])
}

pub fn control(command: u64, pid: u64, count: u64) -> i64 {
    match command {
        0 => 0,
        1 => armed_entry(pid).map_or(-12, |e| {
            e.left = count;
            e.first = None;
            0
        }),
        2 => entry(pid).map_or(0, |e| {
            (e.refusals.min(0xfffff)
                | e.mismatches.min(0xfffff) << 20
                | e.completed.min(0xfffff) << 40) as i64
        }),
        3 => entry(pid).map_or(0, |e| e.killed as i64),
        4 => (unsafe { SPAWNED }) as i64,
        _ => -22,
    }
}

/// The last spawned child, recorded in its spawn syscall (command 4).
static mut SPAWNED: u64 = 0;

pub fn spawned(pid: u64, slot: usize, p: &absd_kernel::process::Process) {
    let clear = p.wait_kind == absd_kernel::process::WaitKind::None
        && p.wait_target == 0
        && p.wake_at.is_none()
        && p.console_write_deadline.is_none()
        && p.wait_record == 0
        && p.wait_record_bytes == 0
        && p.wait_cell.is_none()
        && p.wait_pipe.is_none()
        && p.wait_readable.is_none()
        && p.wait_transfer.is_none();
    unsafe { SPAWNED = slot as u64 | u64::from(clear) << 32 | pid << 40 };
}

/// The parent's `kill` reached armed `pid` in table slot `slot`.
pub fn killing(pid: u64, slot: usize, process: &absd_kernel::process::Process) {
    let Some(e) = entry(pid) else { return };
    let waiting = process.state == absd_kernel::process::ProcessState::Waiting
        && process.wait_kind == absd_kernel::process::WaitKind::ConsoleWrite;
    e.killed = slot as u64 | u64::from(waiting) << 32 | 1 << 33;
}

/// Whether this console write of `pid` is to be refused.
pub fn force(pid: u64) -> bool {
    let Some(e) = entry(pid) else { return false };
    if e.left == 0 {
        return false;
    }
    if e.left != u64::MAX {
        e.left -= 1;
    }
    true
}

/// A refused write's trap, before its rewind: number and arguments. The
/// first refusal of an armed run sets the reference; each later one (the
/// re-issued trap) must match it.
pub fn refused(pid: u64) {
    let trap = unsafe { TRAP };
    let Some(e) = entry(pid) else { return };
    e.refusals += 1;
    match e.first {
        None => e.first = Some(trap),
        Some(first) if first != trap => e.mismatches += 1,
        Some(_) => {}
    }
}

/// A console write of `pid` completed after refusals: the completing trap
/// must match the refused one too.
pub fn completed(pid: u64) {
    let trap = unsafe { TRAP };
    let Some(e) = entry(pid) else { return };
    if let Some(first) = e.first.take() {
        if first != trap {
            e.mismatches += 1;
        }
        e.completed += 1;
    }
}
