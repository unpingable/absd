#![allow(dead_code)]
use std::cell::{Cell, RefCell};

extern crate self as absd_user;
fn time() -> u64 { 0 }
type Child = u64;
const WAIT: u64 = 100;
#[derive(Clone, Copy)]
struct Pipe(u64);
impl Pipe {
    fn raw(self) -> u64 { self.0 }
    fn from_raw(raw: u64) -> Self { Self(raw) }
}
#[derive(Clone, Copy)]
struct Console;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome { Exited(u64) }
#[derive(Debug)]
enum Error { Timeout, Other }
enum End { Io }
struct Client;
impl Client {
    fn end(&mut self, _: End) {}
}
thread_local! {
    static A_WAITS: Cell<u32> = const { Cell::new(0) };
    static B_WAITS: Cell<u32> = const { Cell::new(0) };
    static CLOSED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}
fn close(raw: u64) -> Result<(), Error> {
    CLOSED.with_borrow_mut(|closed| {
        assert_ne!(raw, 0);
        assert!(!closed.contains(&raw), "closed a retired pipe twice");
        closed.push(raw);
    });
    Ok(())
}
fn wait_timeout(child: Option<Child>, interval: u64) -> Result<Outcome, Error> {
    assert_eq!(interval, WAIT);
    if child == Some(11) {
        let calls = A_WAITS.get() + 1;
        A_WAITS.set(calls);
        if calls <= 2 {
            return Err(Error::Timeout);
        }
    } else {
        assert_eq!(child, Some(22));
        B_WAITS.set(B_WAITS.get() + 1);
    }
    Ok(Outcome::Exited(0))
}
fn kill(child: Child) -> Result<(), Error> {
    assert_eq!(child, 11);
    Ok(())
}
fn line(_: Console, _: std::fmt::Arguments<'_>) -> Result<(), &'static str> { Ok(()) }
fn ledger(_: Console, _: usize, _: &Client) -> Result<(), &'static str> { Ok(()) }

mod pending_stop {
    use super::{Child, Console};

    pub fn reap(_: Console, _: Child, _: u64) -> Result<(), &'static str> {
        panic!("cleanup should have an exact outcome before entering pending stop");
    }
}

// PEER
// RETIRE
// ADAPTER

fn peer(child: Child, handle: u64) -> Source {
    Source(Some(Peer {
        child: PEER_CHILD, reader: Pipe(handle), input: Some(Pipe(handle + 1)),
        bytes: [0; 256], used: 0, length: 0, last_progress: 0, read_size: 0,
    }))
}

fn try_a(peers: &mut [Source; 2], console: Console, sessions: [u64; 2]) -> Result<Outcome, &'static str> {
    let deadline = time() + WAIT + 1;
    // TRY
    Ok(outcome)
}

#[allow(unused_mut)]
fn finish(mut peers: [Source; 2], console: Console, sessions: [u64; 2]) -> Result<(), &'static str> {
    let mut clients = [Client, Client];
    // CLEANUP
    cleanup
}

#[test]
fn final_cleanup_retries_reap_without_reclosing_the_retired_pipes() {
    let mut peers = [peer(11, 1), peer(22, 3)];
    let sessions = [17, 29];
    assert!(try_a(&mut peers, Console, sessions).is_err());
    assert_eq!(A_WAITS.get(), 2);
    finish(peers, Console, sessions).unwrap();
    assert_eq!(A_WAITS.get(), 3, "final cleanup forgot the unreaped peer");
    assert_eq!(B_WAITS.get(), 1);
    CLOSED.with_borrow(|closed| assert_eq!(closed.as_slice(), [1, 2, 3, 4]));
}
