//! Host test of `runtime/src/netchan.rs` (#225 request channels): arming
//! fresh channels for one child, delegating a copy of an own channel, and
//! which handles each path closes. Built standalone (as the allocator test
//! is), with the runtime's kernel calls replaced by a recorder.
#![allow(dead_code)]
extern crate self as absd_broker;
use std::cell::RefCell;

pub const MAX_NETS: usize = 2;
pub const RIGHT_READ: u64 = 1;
pub const RIGHT_WRITE: u64 = 2;

thread_local! {
    static CLOSED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    static NEXT: RefCell<u64> = const { RefCell::new(100) };
}
fn fresh() -> u64 {
    NEXT.with(|n| {
        let mut n = n.borrow_mut();
        *n += 1;
        *n
    })
}
pub fn duplicate(_: u64, _: u64) -> Result<u64, i64> {
    Ok(fresh())
}
/// # Safety
/// A recorder: close (9) and pipe_create (16) only.
pub unsafe fn syscall3(number: u64, a: u64, _: u64, _: u64) -> i64 {
    match number {
        9 => {
            CLOSED.with(|c| c.borrow_mut().push(a));
            0
        }
        16 => fresh() as i64,
        _ => -38,
    }
}
fn closed() -> Vec<u64> {
    CLOSED.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

pub fn close(handle:u64)->Result<(),i64>{let result=unsafe{syscall3(9,handle,0,0)};if result<0{Err(result)}else{Ok(())}}
#[path = "../runtime/src/child_endpoints.rs"]
mod child_endpoints;
#[path = "../runtime/src/netchan.rs"]
mod netchan;

#[test]
fn fresh_channels_are_spent_by_one_spawn_and_closed_after_it() {
    closed();
    let parent = netchan::give_fresh_to_next_child(2).unwrap();
    // pipe() closes the combined handle it duplicated from: 4 pipes.
    assert_eq!(closed().len(), 4);
    let child = netchan::take_next().expect("armed");
    assert_eq!(child.pairs().len(), 2);
    let ends: Vec<u64> = child.pairs().iter().flat_map(|&(a, b)| [a, b]).collect();
    for &(a, b) in &parent[..2] {
        assert!(!ends.contains(&a) && !ends.contains(&b), "the parent keeps the opposite ends");
    }
    drop(child);
    assert_eq!(closed(), ends, "the runtime closes its copies of the child's ends");
    assert!(netchan::take_next().is_none(), "one spawn only");
}

#[test]
fn a_delegated_copy_closes_nothing_and_needs_an_own_channel() {
    netchan::install(&[(10, 11), (12, 13)]);
    assert_eq!((netchan::count(), netchan::channel(1), netchan::channel(2)), (2, Some((12, 13)), None));
    assert_eq!(netchan::give_next_child(2), Err(-22));
    assert!(netchan::take_next().is_none());
    closed();
    netchan::give_next_child(1).unwrap();
    let child = netchan::take_next().unwrap();
    assert_eq!(child.pairs(), &[(12, 13)]);
    drop(child);
    assert!(closed().is_empty(), "the shell keeps its own channel");
    // Re-arming replaces an unspent fresh arm and closes its child ends.
    netchan::give_fresh_to_next_child(1).unwrap();
    closed();
    netchan::give_next_child(0).unwrap();
    assert_eq!(closed().len(), 2);
    netchan::cancel_next_child();
    assert!(netchan::take_next().is_none());
    assert!(closed().is_empty());
}
