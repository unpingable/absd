#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Write;

extern crate self as absd_abi;
extern crate self as absd_user;
mod broker {
    pub const ROLE_STDIN: u8 = 1;
    pub const ROLE_BLOCK: u8 = 2;
    pub const ROLE_STEP: u8 = 3;
    pub const ROLE_DIAGNOSTICS: u8 = 4;
    pub const ROLE_STDOUT: u8 = 5;
    pub const ROLE_STDERR: u8 = 6;
    pub fn startup_record(_: &mut [u8], _: &[(u8, u8)], _: &[u8]) -> Option<usize> {
        Some(16)
    }
}
mod syscall {
    pub const SPAWN_NO_SPAWN: u64 = 0;
}
mod program {
    pub const FILE_SERVER: u64 = 1;
}

const MAX_WRITE: usize = 256;
type Console = FakeConsole;
type LineBuffer = String;
type InitResult = Result<(), &'static str>;

const RIGHT_READ: u64 = 1;
const RIGHT_WRITE: u64 = 2;
const SERVED_FINALIZE_TICKS: u64 = 10;
const SERVED_RECOVERY_STOP_TICKS: u64 = 5;
const SERVED_UNREAPED_STOP_CODE: u64 = 1;
const SERVED_FILE_SERVER_STOP_CODE: u64 = 2;
const SERVED_WORKER_STREAM_STOP_CODE: u64 = 3;
static mut SERVICE_DIAGNOSTICS: u64 = 4;
static mut SERVED_BLOCK: u64 = 2;
static mut MACHINE: u64 = 0;

#[derive(Clone, Copy)]
struct Child;
impl Child {
    fn raw(self) -> u64 {
        42
    }
}
#[derive(Clone, Copy, Debug)]
enum Outcome {
    Exited(i64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error {
    Timeout,
    WaitFailed,
}

struct Pipe(u64);
impl Pipe {
    fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
    fn raw(&self) -> u64 {
        self.0
    }
    fn write_all(&self, _: &[u8]) -> Result<(), Error> {
        CASE.with_borrow(|case| case.startup)
    }
    fn read_timeout(&self, bytes: &mut [u8], ticks: u64) -> Result<usize, Error> {
        assert_eq!(self.0, 14);
        assert_eq!(ticks, SERVED_FINALIZE_TICKS);
        CASE.with_borrow_mut(|case| {
            assert!(
                case.closed.contains(&15),
                "init retained the child's output writer"
            );
            let Some(output) = case.output.pop_front() else {
                case.output_ended = true;
                return Ok(0);
            };
            bytes[..output.len()].copy_from_slice(output);
            Ok(output.len())
        })
    }
}
struct Cell;
impl Cell {
    fn create(_: u64) -> Result<Self, Error> {
        Ok(Self)
    }
    fn raw(&self) -> u64 {
        20
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SpawnHandleCopy {
    source: u64,
    rights: u64,
    console: bool,
}
impl SpawnHandleCopy {
    fn new(source: u64, rights: u64) -> Self {
        Self {
            source,
            rights,
            console: false,
        }
    }
    fn console(source: u64, rights: u64) -> Self {
        Self {
            source,
            rights,
            console: true,
        }
    }
}
#[derive(Clone, Copy)]
struct FakeConsole;
impl FakeConsole {
    fn raw(self) -> u64 {
        1
    }
    fn write_diagnostic(self, bytes: &[u8]) -> Result<usize, Error> {
        CASE.with_borrow_mut(|case| {
            let n = case.short_write.take().unwrap_or(bytes.len());
            case.diagnostics.extend_from_slice(&bytes[..n]);
            Ok(n)
        })
    }
}
type RealConsole = FakeConsole;

struct Case {
    startup: Result<(), Error>,
    output: VecDeque<&'static [u8]>,
    output_ended: bool,
    short_write: Option<usize>,
    diagnostics: Vec<u8>,
    copies: Vec<SpawnHandleCopy>,
    next_pipe: u64,
    outcomes: VecDeque<Result<Outcome, Error>>,
    waits: Vec<u64>,
    closed: Vec<u64>,
    lines: Vec<String>,
    killed: usize,
}
thread_local! {
    static CASE: RefCell<Case> = RefCell::new(Case {
        startup: Ok(()), output: VecDeque::new(), output_ended: false,
        short_write: None, diagnostics: vec![], copies: vec![], next_pipe: 10,
        outcomes: VecDeque::new(), waits: vec![], closed: vec![], lines: vec![], killed: 0,
    });
}

fn split_pipe(_: RealConsole) -> Result<(u64, u64), &'static str> {
    Ok(CASE.with_borrow_mut(|case| {
        let reader = case.next_pipe;
        case.next_pipe += 2;
        (reader, reader + 1)
    }))
}
fn close(raw: u64) -> Result<(), Error> {
    CASE.with_borrow_mut(|case| case.closed.push(raw));
    Ok(())
}
fn spawn_many_copy(_: u64, copies: &[SpawnHandleCopy]) -> Result<Child, Error> {
    CASE.with_borrow_mut(|case| case.copies.extend_from_slice(copies));
    Ok(Child)
}
fn time() -> u64 {
    50
}
mod console_lines {
    pub fn frame(console: super::Console, bytes: &[u8]) -> super::InitResult {
        super::external_line(console, std::str::from_utf8(bytes).unwrap())
    }
}
fn wait_timeout(child: Option<Child>, ticks: u64) -> Result<Outcome, Error> {
    assert_eq!(child.unwrap().raw(), 42);
    CASE.with_borrow_mut(|case| {
        if ticks == SERVED_FINALIZE_TICKS {
            assert!(case.output_ended, "finalizer wait ran before output EOF");
        }
        case.waits.push(ticks);
        case.outcomes.pop_front().expect("unexpected wait")
    })
}
fn kill(_: Child) -> Result<(), Error> {
    CASE.with_borrow_mut(|case| case.killed += 1);
    Err(Error::WaitFailed)
}
fn outcome_status(outcome: Outcome) -> i64 {
    let Outcome::Exited(status) = outcome;
    status
}
fn external_line(_: RealConsole, line: &str) -> InitResult {
    CASE.with_borrow_mut(|case| case.lines.push(line.to_owned()));
    Ok(())
}
fn escalate_served(_: RealConsole, _: bool, failure: ServedEndFailure) -> InitResult {
    Err(failure.reason())
}
fn machine_restart(_: u64) -> InitResult {
    panic!("ordinary restart after unknown outcome")
}

// POLICY
fn served_end_after_drain(console: RealConsole, restart: bool, stream_failed: bool) -> InitResult {
    todo!() // END
}
// FINALIZER

#[test]
fn exact_finalizer_reap_is_required_to_finish_orderly_shutdown() {
    CASE.with_borrow_mut(|c| {
        c.outcomes
            .extend([Err(Error::Timeout), Err(Error::Timeout)])
    });
    assert!(
        served_end_after_drain(FakeConsole, false, false).is_err(),
        "bootstrap would report OK over an unreaped finalizer"
    );
    CASE.with_borrow(|c| {
        assert_eq!(c.waits, [10, 5]);
        assert_eq!(c.killed, 1);
        assert!(
            c.lines
                .iter()
                .any(|line| line.contains("FINALIZER UNREAPED") && line.contains("child=42"))
        );
    });
}

#[test]
fn post_spawn_startup_failure_still_needs_an_exact_reap() {
    CASE.with_borrow_mut(|c| {
        c.startup = Err(Error::WaitFailed);
        c.outcomes.push_back(Err(Error::WaitFailed));
    });
    assert!(served_end_after_drain(FakeConsole, false, false).is_err());
    CASE.with_borrow(|c| {
        assert_eq!(c.waits, [5]);
        assert_eq!(c.killed, 1);
    });
}

#[test]
fn a_confirmed_outcome_settles_custody_even_after_timeout() {
    CASE.with_borrow_mut(|c| {
        c.outcomes
            .extend([Err(Error::Timeout), Ok(Outcome::Exited(1))])
    });
    assert_eq!(served_end_after_drain(FakeConsole, false, false), Ok(()));
    CASE.with_borrow(|c| {
        assert_eq!(c.waits, [10, 5]);
        assert!(
            c.lines
                .iter()
                .any(|line| line.contains("FINALIZE FAILED step=finalize timeout"))
        );
    });
}

#[test]
fn private_fsd_output_uses_init_diagnostics_and_is_drained_before_reap() {
    let drain = b"JOURNAL DRAIN disposition=flushed\n";
    let finalized = b"FSD FINALIZED boot=fixture\n";
    CASE.with_borrow_mut(|case| {
        case.output.extend([drain.as_slice(), finalized.as_slice()]);
        case.outcomes.push_back(Ok(Outcome::Exited(0)));
    });
    assert_eq!(served_end_after_drain(FakeConsole, false, false), Ok(()));
    CASE.with_borrow(|case| {
        assert_eq!(
            case.diagnostics,
            [drain.as_slice(), finalized.as_slice()].concat()
        );
        assert!(case.output_ended);
        assert_eq!(case.waits, [SERVED_FINALIZE_TICKS]);
        assert_eq!(
            case.copies[5..],
            [
                SpawnHandleCopy::new(15, RIGHT_WRITE),
                SpawnHandleCopy::new(15, RIGHT_WRITE),
                SpawnHandleCopy::console(1, RIGHT_WRITE),
            ]
        );
        assert!(case.closed.contains(&14));
    });
}

#[test]
fn short_diagnostic_write_does_not_kill_the_private_fsd_child() {
    CASE.with_borrow_mut(|case| {
        case.output.extend([
            b"first diagnostic\n".as_slice(),
            b"second diagnostic\n".as_slice(),
        ]);
        case.short_write = Some(5);
        case.outcomes.push_back(Ok(Outcome::Exited(0)));
    });
    assert!(matches!(
        run_private_fsd(FakeConsole, 2, false, true),
        Ok(0)
    ));
    CASE.with_borrow(|case| {
        assert!(case.output_ended);
        assert_eq!(case.killed, 0);
        assert_eq!(case.diagnostics, b"first");
        assert!(
            case.lines
                .iter()
                .any(|line| line.contains("PRIVATE FSD DIAGNOSTICS INCOMPLETE"))
        );
    });
}
