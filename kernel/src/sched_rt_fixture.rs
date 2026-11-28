//! RT scenario setup and pending cohort state; explicit test-init profile only.
use super::{event, now, park};
use crate::sched::{BootMode, boot_mode};
use absd_kernel::process::{Process, ProcessState, WaitKind};
use absd_kernel::rt::{BoundedRt, Priority, SchedulingClass, State};

/// Closed fixture configuration. The scheduler itself does not inspect program IDs.
pub(in crate::sched) fn configure(index: usize, process: &mut Process, mode: u64) {
    if !matches!(boot_mode(), BootMode::RtTest | BootMode::RtClass)
        || process.program != absd_kernel::program::RT_PROBE as usize
        || mode == 0
    {
        return;
    }
    let (priority, delay, period, budget) = match mode {
        1..=8 | 11 | 12 => (Priority::RtLow, 10, 20, 5),
        9 => (Priority::RtLow, 10, 20, 5),
        10 => (Priority::RtLow, 10, 30, 8),
        13 => (Priority::RtHigh, 14, 30, 5),
        _ => return,
    };
    let first = now()
        .checked_add(delay)
        .expect("RT fixture clock exhausted");
    let mut rt = BoundedRt::new(priority, first, period, budget);
    // Deliberate initial ordinary sleep: exact wake/exhaust/release boundaries.
    // Only fixture initialization; normal blocking uses the existing wait paths.
    if mode == 8 || mode == 11 {
        rt.state = State::Blocked;
        process.state = ProcessState::Waiting;
        process.wait_kind = WaitKind::Sleep;
        process.wake_at = Some(first + if mode == 8 { period - budget } else { period });
    }
    process.class = SchedulingClass::BoundedRt(rt);
    if rt.state == State::Waiting {
        park(process);
    }
    // Published child remains parked until init has committed scenario sleep.
    // Pending slot+PID is fixture identity, not a general admission API.
    unsafe {
        let entry = core::ptr::addr_of_mut!(PENDING)
            .cast::<Option<(u64, u64)>>()
            .add(index);
        assert!(
            core::ptr::read(entry).is_none(),
            "pending RT fixture slot reused"
        );
        core::ptr::write(entry, Some((process.pid, mode)));
    }
}

fn config_record(process: &Process, mode: u64) {
    let rt = process.class.rt().unwrap();
    let priority = rt.priority;
    let first = rt.release;
    let period = rt.period;
    let budget = rt.budget;
    event(
        "RT CONFIG",
        &[
            (" pid=", process.pid),
            (" tick=", now()),
            (" mode=", mode),
            (" priority=", priority as u64),
            (" first=", first),
            (" period=", period),
            (" budget=", budget),
            (" state=", rt.state as u64),
        ],
    );
}

static mut PENDING: [Option<(u64, u64)>; absd_kernel::process::MAX_PROCESSES] =
    [None; absd_kernel::process::MAX_PROCESSES];
pub(crate) fn pending_pid(pid: u64) -> bool {
    if !matches!(boot_mode(), BootMode::RtTest | BootMode::RtClass) {
        return false;
    }
    unsafe {
        (0..absd_kernel::process::MAX_PROCESSES).any(|i| {
            core::ptr::read(
                core::ptr::addr_of!(PENDING)
                    .cast::<Option<(u64, u64)>>()
                    .add(i),
            )
            .is_some_and(|(p, _)| p == pid)
        })
    }
}
/// Fixture-only cohort publication, called after the parent sleep commits.
/// Period/budget/priority and scheduler selection remain untouched.
pub(crate) fn arm_fixture(table: &mut absd_kernel::process::ProcessTable, current: usize) {
    if !matches!(boot_mode(), BootMode::RtTest | BootMode::RtClass)
        || table.entries[current].pid != 1
    {
        return;
    }
    assert_eq!(table.entries[current].state, ProcessState::Waiting);
    assert_eq!(table.entries[current].wait_kind, WaitKind::Sleep);
    let anchor = now().checked_add(10).expect("RT fixture clock exhausted");
    for index in 0..absd_kernel::process::MAX_PROCESSES {
        let ptr = unsafe {
            core::ptr::addr_of_mut!(PENDING)
                .cast::<Option<(u64, u64)>>()
                .add(index)
        };
        let Some((pid, mode)) = (unsafe { core::ptr::read(ptr) }) else {
            continue;
        };
        let p = &mut table.entries[index];
        assert_eq!(p.pid, pid, "stale pending fixture PID");
        assert!(p.is_live());
        assert!(p.cpu_owner.is_none(), "pending fixture already CPU-owned");
        let rt = p.class.rt_mut().expect("pending fixture lost class");
        assert_eq!(rt.sequence, 0, "fixture armed after release");
        assert!(matches!(rt.state, State::Waiting | State::Blocked));
        let first = anchor
            .checked_add(if mode == 13 { 4 } else { 0 })
            .expect("RT fixture clock exhausted");
        rt.release = first;
        rt.next_release = first;
        let wake = first
            .checked_add(if mode == 8 {
                rt.period - rt.budget
            } else if mode == 11 {
                rt.period
            } else {
                0
            })
            .expect("RT fixture wake exhausted");
        p.wake_at = Some(wake);
        unsafe {
            core::ptr::write(ptr, None);
        }
        config_record(p, mode);
    }
}

/// Retire a pending scenario child before ordinary RT class removal.
pub(super) fn remove_pending(process: &mut Process) -> bool {
    if matches!(boot_mode(), BootMode::RtTest | BootMode::RtClass) {
        unsafe {
            for index in 0..absd_kernel::process::MAX_PROCESSES {
                let ptr = core::ptr::addr_of_mut!(PENDING)
                    .cast::<Option<(u64, u64)>>()
                    .add(index);
                if core::ptr::read(ptr).is_some_and(|(pid, _)| pid == process.pid) {
                    core::ptr::write(ptr, None);
                    process.class = SchedulingClass::Normal;
                    return true;
                }
            }
        }
    }
    false
}
