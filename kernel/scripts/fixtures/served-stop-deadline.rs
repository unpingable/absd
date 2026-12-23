#![allow(dead_code)]
use std::cell::Cell;
use std::fmt::Write;
type LineBuffer = String;
const FSD_STOP_TICKS: u64 = 4;
const SERVER_PID: u64 = 2;
static mut FSD_SERVER_OUTCOME: Option<i64> = None;
static mut FSD_SERVER_HANDLE: u64 = 1;

thread_local! {
    static TIME: Cell<u64> = const { Cell::new(0) };
    static SERVER_EXIT: Cell<u64> = const { Cell::new(u64::MAX) };
}

#[derive(Clone, Copy)]
struct Console;
#[derive(Debug, PartialEq, Eq)]
enum ServedEndFailure { FileServerTimeout, FileServerWait, WorkerStream }
enum Error { Timeout, Other }
struct Reaped { pid: u64, outcome: i64 }
fn time() -> u64 { TIME.get() }
fn served() -> bool { true }
fn drain_fsd_logs(_: Console, _: u64) -> Result<bool, Error> { Ok(true) }
fn outcome_status(outcome: i64) -> i64 { outcome }
fn external_line(_: Console, _: &str) -> Result<(), ()> { Ok(()) }
fn wait_any_timeout(interval: u64) -> Result<Reaped, Error> {
    assert_eq!(interval, 1);
    let now = TIME.get() + 1;
    TIME.set(now);
    assert!(now <= FSD_STOP_TICKS, "unrelated reaps kept the server wait past its deadline");
    Ok(Reaped { pid: if now == SERVER_EXIT.get() { SERVER_PID } else { 9 }, outcome: 0 })
}

fn await_server(console: Console, server_pid: u64) -> (i64, Option<ServedEndFailure>) {
    // WAIT
    (server_status, server_failure)
}

#[test]
fn unrelated_reaps_cannot_keep_served_shutdown_alive() {
    assert_eq!(
        await_server(Console, SERVER_PID),
        (-1, Some(ServedEndFailure::FileServerTimeout))
    );
    assert_eq!(TIME.get(), FSD_STOP_TICKS - 1);
    assert_eq!(unsafe { FSD_SERVER_HANDLE }, 1);

    // An earlier worker outcome already started the shutdown clock.
    TIME.set(0);
    unsafe { FSD_STOP_DEADLINE = Some(2) };
    SERVER_EXIT.set(2);
    assert_eq!(await_server(Console, SERVER_PID), (-1, Some(ServedEndFailure::FileServerTimeout)));
    assert_eq!(TIME.get(), 1);
    unsafe { FSD_STOP_DEADLINE = None };
    assert_eq!(unsafe { FSD_SERVER_HANDLE }, 1);

    TIME.set(0);
    SERVER_EXIT.set(2);
    assert_eq!(await_server(Console, SERVER_PID), (0, None));
    assert_eq!(TIME.get(), 2);
    assert_eq!(unsafe { FSD_SERVER_HANDLE }, 0);
}
