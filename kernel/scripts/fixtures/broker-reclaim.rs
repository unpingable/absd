#![allow(dead_code)]
use std::cell::{Cell, RefCell};

#[derive(Clone, Copy)]
pub struct Console;
impl Console {
    fn line(self, args: std::fmt::Arguments<'_>) -> Result<(), ()> {
        LOG.with_borrow_mut(|log| log.push(args.to_string()));
        Ok(())
    }
}
#[derive(Clone, Copy)]
struct Pipe(u64);
impl Pipe {
    fn raw(self) -> u64 {
        self.0
    }
}
#[derive(Clone, Copy)]
struct Slot {
    stdin: u64,
    stdout: u64,
    stderr: u64,
    spent: bool,
}
#[derive(Clone, Copy)]
struct Requester {
    active: bool,
    open: bool,
    request: Pipe,
    reply: Pipe,
    name: &'static str,
    slot_count: usize,
    slots: [Slot; 0],
}
impl Requester {
    const EMPTY: Self = Self {
        active: false, open: false, request: Pipe(0), reply: Pipe(0),
        name: "", slot_count: 0, slots: [],
    };
}
#[derive(Clone, Copy)]
struct Brokered {
    active: bool,
    requester: usize,
    child: u64,
    pid: u64,
    slot: u8,
    channel: Option<usize>,
}
const MAX_BROKERED: usize = 2;
const MAX_REQUESTERS: usize = 2;
struct Stats { reclaimed: usize }
struct Broker {
    requesters: [Requester; MAX_REQUESTERS],
    brokered: [Brokered; MAX_BROKERED],
    stats: Stats,
}
static mut BROKER: Broker = Broker {
    requesters: [Requester::EMPTY; 2],
    brokered: [
        Brokered {active: false, requester: 0, child: 10, pid: 10, slot: 0, channel: Some(1)},
        Brokered {active: false, requester: 1, child: 20, pid: 20, slot: 0, channel: None},
    ],
    stats: Stats {reclaimed: 0},
};
fn broker() -> &'static mut Broker {
    // One fixture case at a time; init also serializes its broker.
    unsafe { &mut *std::ptr::addr_of_mut!(BROKER) }
}
thread_local! {
    static FAIL: Cell<u64> = const { Cell::new(0) };
    static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static CLOSED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}
fn kill(child: u64) -> Result<(), ()> {
    if child == FAIL.get() { Err(()) } else { Ok(()) }
}
fn wait_timeout(child: Option<u64>, _: u64) -> Result<i64, ()> {
    if child == Some(FAIL.get()) { Err(()) } else { Ok(0) }
}
fn status_of(outcome: i64) -> i64 {
    outcome
}
fn close(handle: u64) -> Result<(), ()> {
    CLOSED.with_borrow_mut(|closed| {
        assert!(!closed.contains(&handle), "closed handle twice: {handle}");
        closed.push(handle);
    });
    Ok(())
}

const RECLAIM_TICKS: u64 = 1000;
fn time() -> u64 { 0 }
fn remaining_wait(deadline: u64, cap: u64) -> Result<u64, ()> {
    assert_eq!(deadline, MAX_BROKERED as u64 * (RECLAIM_TICKS + 1));
    Ok(cap)
}
// RECLAIM

#[test]
fn keeps_live_child_and_channel_until_exact_reap_including_detached_descendant() {
    for (unreaped, entry) in [(10, 0), (20, 1)] {
        broker().stats.reclaimed = 0;
        for (index, name) in ["worker", "child"].into_iter().enumerate() {
            broker().requesters[index] = Requester {
                active: true, open: true, request: Pipe(index as u64 + 1), name,
                ..Requester::EMPTY
            };
            broker().brokered[index].active = true;
        }
        LOG.with_borrow_mut(Vec::clear);
        CLOSED.with_borrow_mut(Vec::clear);
        broker().brokered[0].channel = Some(1);
        FAIL.set(unreaped);
        assert_eq!(close_worker(Console), Err("broker cleanup reap"));
        assert!(broker().brokered[entry].active, "forgot unreaped child {unreaped}");
        assert_ne!(broker().stats.reclaimed, MAX_BROKERED);
        assert!(broker().requesters[entry].active);
        assert!(!broker().requesters[entry].open);
        LOG.with_borrow(|log| assert!(log.iter().all(|line| !line.contains(
            &format!("BROKER RECLAIMED pid={unreaped}")
        ))));

        FAIL.set(0);
        close_worker(Console).unwrap();
        assert!(broker().brokered.iter().all(|entry| !entry.active));
        assert!(broker().requesters.iter().all(|requester| !requester.active));
        assert_eq!(broker().stats.reclaimed, MAX_BROKERED);
        CLOSED.with_borrow(|closed| assert_eq!(closed.len(), MAX_REQUESTERS));
    }
}
