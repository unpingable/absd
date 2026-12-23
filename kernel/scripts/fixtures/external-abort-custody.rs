#![allow(dead_code, unused_variables)]

extern crate self as absd_user;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt::Write;
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};

type Console = ();
type LineBuffer = String;
#[derive(Clone, Copy)]
struct Child(u64);
impl Child {
    fn raw(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Killed,
}
#[derive(Clone, Copy, Debug)]
enum Error {
    Timeout,
}
struct Pipe(u64);
impl Pipe {
    fn raw(self) -> u64 {
        self.0
    }
}

const ENROLL_STREAM: bool = false;
static mut SERVED_WORKER_HANDLE: u64 = 0;
static mut SERVED_READY: bool = true;
static mut MACHINE: u64 = 42;
const SERVED_RECOVERY_STOP_TICKS: u64 = 1_000;
const INFO_STATE_TERMINAL: u64 = 1;
fn served() -> bool {
    SERVED.get()
}
struct Info {
    state: u64,
}
fn info(_: Option<Child>) -> Result<Info, Error> {
    Ok(Info {
        state: if FROZEN_PIT.get() {
            0
        } else {
            INFO_STATE_TERMINAL
        },
    })
}
fn time() -> u64 {
    CLOCK.get()
}
fn yield_now() {
    advance();
}
fn line_of(line: &str) -> String {
    line.into()
}
#[derive(Debug, PartialEq, Eq)]
enum Escalation {
    MachineStop,
    ServedRecovery,
}
fn recover_served(
    _: Console,
    reason: &str,
    generation: Option<u64>,
    allow_local_hold: bool,
) -> i32 {
    assert_eq!(
        (reason, generation, allow_local_hold),
        ("external abort unreaped", Some(1), false)
    );
    panic_any(Escalation::ServedRecovery)
}
fn machine_stop(machine: u64, code: u64) -> Error {
    assert_eq!((machine, code), (42, 22));
    panic_any(Escalation::MachineStop)
}
fn note_worker_outcome(_: Outcome) { if served() { unsafe { SERVED_WORKER_HANDLE = 0; } } }
fn kill(_: Child) -> Result<(), Error> {
    record("kill".into());
    Err(Error::Timeout)
}
fn close(handle: u64) -> Result<(), Error> {
    record(format!("close {handle}"));
    Ok(())
}
fn external_line(_: Console, line: &str) -> Result<(), Error> {
    record(line.trim().into());
    Ok(())
}
fn wait_timeout(child: Option<Child>, ticks: u64) -> Result<Outcome, Error> {
    assert!(!FROZEN_PIT.get(), "parked the exact wait on a frozen PIT");
    assert_eq!(child.unwrap().raw(), 42);
    assert!(ticks == 1 || ticks == 500);
    record("wait 42".into());
    WAIT.with_borrow_mut(|wait| wait.pop_front().unwrap_or(Err(Error::Timeout)))
}
thread_local! {
    static SERVED: Cell<bool> = const { Cell::new(false) };
    static CLOCK: Cell<u64> = const { Cell::new(0) };
    static FROZEN_PIT: Cell<bool> = const { Cell::new(false) };
    static TSC: Cell<u64> = const { Cell::new(0) };
    static WAIT: RefCell<VecDeque<Result<Outcome, Error>>> = const { RefCell::new(VecDeque::new()) };
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}
fn record(event: String) {
    EVENTS.with_borrow_mut(|events| events.push(event));
}

// ABORT
fn abort(known: Option<Outcome>) -> Option<Outcome> {
    let (child, input, output) = (Child(42), Pipe(11), Pipe(12));
    let stderr = &mut std::mem::ManuallyDrop::new(CapturedPipe(13));
    todo!() // CALL
}

pub fn sleep(ticks: u64) {
    assert_ne!(ticks, 0);
    advance();
}

fn advance() {
    if !FROZEN_PIT.get() {
        CLOCK.set(CLOCK.get() + 100);
    }
    TSC.set(TSC.get() + (1 << 30));
    assert!(TSC.get() <= (1 << 36), "never-reaping child hung init");
}

#[test]
fn never_reaping_child_expires_on_pit_with_io_retained() {
    SERVED.set(true);
    assert_escalation(Escalation::ServedRecovery);
    assert!(CLOCK.get() <= 1_000);
    assert_retained();
}

#[test]
fn never_reaping_child_expires_with_frozen_pit_and_io_retained() {
    FROZEN_PIT.set(true);
    SERVED.set(true);
    assert_escalation(Escalation::MachineStop);
    assert_eq!(CLOCK.get(), 0);
    assert_retained();
}

fn assert_escalation(expected: Escalation) {
    let result = catch_unwind(AssertUnwindSafe(|| abort(None))).expect_err("abort must escalate");
    assert_eq!(result.downcast_ref::<Escalation>(), Some(&expected));
}

fn assert_retained() {
    EVENTS.with_borrow(|events| {
        assert!(
            events
                .iter()
                .any(|event| event.contains("EXTERNAL ABORT UNREAPED child=42"))
        );
        assert!(events.iter().all(|event| !event.starts_with("close ")));
    });
}

#[test]
fn pending_abort_holds_init_and_capture_until_retry_can_reap() {
    WAIT.with_borrow_mut(|wait| wait.extend([Err(Error::Timeout), Ok(Outcome::Killed)]));
    assert_eq!(
        abort(None),
        Some(Outcome::Killed),
        "init would exit and implicitly close the pending child's pipes"
    );
    EVENTS.with_borrow(|events| {
        let pending = events
            .iter()
            .position(|event| event.contains("EXTERNAL ABORT PENDING child=42"))
            .unwrap();
        let final_wait = events.iter().rposition(|event| event == "wait 42").unwrap();
        let first_close = events
            .iter()
            .position(|event| event.starts_with("close "))
            .unwrap();
        assert!(
            pending < final_wait && final_wait < first_close,
            "{events:?}"
        );
    });
}

#[test]
fn a_confirmed_reap_releases_capture_ends_after_the_wait() {
    WAIT.with_borrow_mut(|wait| wait.push_back(Ok(Outcome::Killed)));
    assert_eq!(abort(None), Some(Outcome::Killed));
    EVENTS.with_borrow(|events| {
        assert_eq!(
            events,
            &["kill", "wait 42", "close 11", "close 12", "close 13"]
        );
    });
}

#[test]
fn a_previously_reaped_child_does_not_get_killed_or_waited_again() {
    assert_eq!(abort(Some(Outcome::Killed)), Some(Outcome::Killed));
    EVENTS.with_borrow(|events| {
        assert_eq!(events, &["close 11", "close 12", "close 13"]);
    });
}
