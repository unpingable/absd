#![allow(dead_code, unused_mut, unused_variables)]

use std::cell::{Cell, RefCell};

extern crate self as absd_user;
type LineBuffer = String;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Child(u64);
impl Child {
    fn raw(self) -> u64 {
        self.0
    }
}
const WAIT_TICKS: u64 = 10;
#[derive(Clone, Copy)]
struct Console;
impl Console {
    fn write_all(self, bytes: &[u8]) -> Result<(), Error> {
        record(String::from_utf8(bytes.to_vec()).unwrap());
        Ok(())
    }
}
fn sleep(ticks: u64) {
    CLOCK.set(CLOCK.get() + ticks);
}
fn time() -> u64 {
    CLOCK.get()
}
#[derive(Clone, Copy)]
struct Pipe(u64);
impl Pipe {
    fn raw(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy, Debug)]
enum Outcome {
    Killed,
}
#[derive(Debug)]
enum Error {
    Timeout,
}
enum End {
    Io,
}
struct Client;
impl Client {
    fn end(&mut self, _: End) {}
}
struct Source(Option<u64>);
trait Retire {
    fn retire(self, _: Console, _: u64) -> Result<Outcome, &'static str>;
}
impl Retire for u64 {
    fn retire(self, _: Console, _: u64) -> Result<Outcome, &'static str> {
        record(format!("retire {self}"));
        Err("injected wait failure")
    }
}
impl Source {
    fn retire(&mut self, console: Console, session: u64) -> Result<Outcome, &'static str> {
        self.0.unwrap().retire(console, session)
    }
    fn settle_pending(&mut self, _: Console) -> Result<(), &'static str> {
        record(format!("settle {}", self.0.take().unwrap()));
        Ok(())
    }
}
thread_local! {
    static CLOCK: Cell<u64> = const { Cell::new(0) };
    static NEVER_REAP: Cell<bool> = const { Cell::new(false) };
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}
fn record(event: String) {
    EVENTS.with_borrow_mut(|events| events.push(event));
}
fn ledger(_: Console, index: usize, _: &Client) -> Result<(), &'static str> {
    record(format!("ledger {index}"));
    Err("injected ledger failure")
}
fn close(raw: u64) -> Result<(), Error> {
    record(format!("close {raw}"));
    Ok(())
}
fn kill(child: Child) -> Result<(), Error> {
    assert_eq!(child.raw(), 11);
    record("kill 11".into());
    Err(Error::Timeout)
}
fn wait_timeout(child: Option<Child>, ticks: u64) -> Result<Outcome, Error> {
    assert_eq!(child, Some(Child(11)));
    if NEVER_REAP.get() {
        CLOCK.set(CLOCK.get() + ticks);
        assert!(CLOCK.get() <= 2_000, "pending peer hung the coordinator");
        return Err(Error::Timeout);
    }
    assert!(ticks <= WAIT_TICKS);
    EVENTS.with_borrow_mut(|events| {
        let second = events.iter().any(|event| event == "wait 11 pending");
        if second {
            events.push("wait 11 reaped".into());
            Ok(Outcome::Killed)
        } else {
            events.push("wait 11 pending".into());
            Err(Error::Timeout)
        }
    })
}
mod pending_stop {
    // PENDING
}
// ABORT

fn cleanup(mut peers: [Source; 2], console: Console) -> Result<(), &'static str> {
    let mut clients = [Client, Client];
    let sessions = [17, 29];
    todo!() // CLEANUP
}

#[test]
fn reporting_failure_cannot_skip_the_other_peer_or_forget_stop_records() {
    assert!(cleanup([Source(Some(11)), Source(Some(22))], Console).is_err());
    EVENTS.with_borrow(|events| {
        assert!(
            events.iter().any(|event| event == "retire 22"),
            "cleanup skipped the second peer: {events:?}"
        );
        assert!(
            events.iter().any(|event| event == "settle 11"),
            "cleanup discarded A without an exact reap"
        );
        assert!(
            events.iter().any(|event| event == "settle 22"),
            "cleanup discarded B without an exact reap"
        );
    });
}

#[test]
fn coordinator_keeps_readiness_until_its_exact_child_is_reaped() {
    todo!(); // CALL
    EVENTS.with_borrow(|events| {
        let reap = events
            .iter()
            .position(|event| event == "wait 11 reaped")
            .expect("coordinator returned with stop pending");
        let close = events.iter().position(|event| event == "close 21").unwrap();
        assert!(reap < close);
    });
}

#[test]
fn never_reaping_peer_reaches_terminal_retention() {
    NEVER_REAP.set(true);
    todo!(); // CALL
    EVENTS.with_borrow(|events| {
        assert!(
            events
                .iter()
                .any(|event| event.contains("MWM STOP UNREAPED child=11"))
        );
        assert!(events.iter().all(|event| event != "close 21"));
    });
}
