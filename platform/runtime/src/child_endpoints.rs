//! Process-local one-spawn endpoint intent. No pipe exists until the actual
//! Created token is supplied. Native Rust state is not a transfer schema.
use crate::{RIGHT_READ, RIGHT_WRITE};
use core::cell::Cell;
#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Receiver,
    Requester,
}
#[derive(Clone, Copy)]
struct State<const N: usize> {
    next: u64,
    issue: u64,
    armed: bool,
    captured: bool,
    complete: bool,
    count: usize,
    class: u64,
    direction: Direction,
    parent: [(u64, u64); N],
}
pub(crate) struct Slot<const N: usize>(Cell<State<N>>);
// Runtime startup and spawning are single-threaded and never re-enter.
unsafe impl<const N: usize> Sync for Slot<N> {}
impl<const N: usize> Slot<N> {
    pub(crate) const fn new() -> Self {
        Self(Cell::new(State {
            next: 0,
            issue: 0,
            armed: false,
            captured: false,
            complete: false,
            count: 0,
            class: 0,
            direction: Direction::Receiver,
            parent: [(0, 0); N],
        }))
    }
    fn state(&self) -> State<N> {
        self.0.get()
    }
    fn store(&self, state: State<N>) {
        self.0.set(state)
    }
    pub(crate) fn occupied(&self) -> bool {
        self.state().issue != 0
    }
    pub(crate) fn arm(
        &'static self,
        count: usize,
        class: u64,
        direction: Direction,
    ) -> Result<Ticket<N>, i64> {
        let mut state = self.state();
        if state.issue != 0 {
            return Err(-11);
        }
        if count == 0 || count > N || !(2..=4).contains(&class) {
            return Err(-22);
        }
        let issue = state.next.checked_add(1).ok_or(-11)?;
        state.next = issue;
        state.issue = issue;
        state.armed = true;
        state.captured = false;
        state.complete = false;
        state.count = count;
        state.class = class;
        state.direction = direction;
        self.store(state);
        Ok(Ticket {
            slot: self,
            issue,
            owned: true,
        })
    }
    pub(crate) fn capture(&'static self) -> Option<Captured<N>> {
        let mut state = self.state();
        if !state.armed {
            return None;
        }
        state.armed = false;
        state.captured = true;
        self.store(state);
        Some(Captured {
            slot: self,
            issue: state.issue,
            count: state.count,
            child: [(0, 0); N],
            started: false,
        })
    }
    fn metadata(&self, issue: u64) -> Result<(u64, Direction), i64> {
        let state = self.state();
        if state.issue != issue || !state.captured || state.complete {
            return Err(-116);
        }
        Ok((state.class, state.direction))
    }
    fn store_parent(&self, issue: u64, index: usize, pair: (u64, u64)) -> Result<(), i64> {
        let mut state = self.state();
        if state.issue != issue
            || !state.captured
            || state.complete
            || index >= state.count
            || state.parent[index] != (0, 0)
        {
            return Err(-116);
        }
        state.parent[index] = pair;
        self.store(state);
        Ok(())
    }
}
fn close(handle: u64) {
    if handle != 0 {
        assert!(crate::close(handle).is_ok(), "owned child endpoint close");
    }
}
fn close_pairs(pairs: &mut [(u64, u64)]) {
    for pair in pairs {
        let (a, b) = core::mem::take(pair);
        close(a);
        close(b);
    }
}
struct Pipe([u64; 2]);
impl Drop for Pipe {
    fn drop(&mut self) {
        let [a, b] = core::mem::take(&mut self.0);
        close(a);
        close(b);
    }
}
struct Allocating {
    both: u64,
    read: u64,
    write: u64,
}
impl Drop for Allocating {
    fn drop(&mut self) {
        close(self.both);
        close(self.read);
        close(self.write);
    }
}
fn pipe(token: u64, class: u64) -> Result<Pipe, i64> {
    let both = unsafe { crate::syscall3(59, token, class, 0) };
    if both < 0 {
        return Err(both);
    }
    if both == 0 {
        return Err(-5);
    }
    let mut guard = Allocating {
        both: both as u64,
        read: 0,
        write: 0,
    };
    guard.read = crate::duplicate(guard.both, RIGHT_READ)?;
    guard.write = crate::duplicate(guard.both, RIGHT_WRITE)?;
    close(core::mem::take(&mut guard.both));
    Ok(Pipe([
        core::mem::take(&mut guard.read),
        core::mem::take(&mut guard.write),
    ]))
}
/// The controller owns this exact issue's unclaimed parent ends. Drop cancels
/// only that issue; it never touches a successor arm or the child's handles.
pub struct Ticket<const N: usize> {
    slot: &'static Slot<N>,
    issue: u64,
    owned: bool,
}
impl<const N: usize> Ticket<N> {
    /// Call after the spawn returns. Failure does not imply publication; the
    /// ordinary construction/failed-start owner retains the process outcome.
    pub fn finish(mut self) -> Result<Parents<N>, i64> {
        let mut state = self.slot.state();
        if state.issue != self.issue || !state.captured || !state.complete {
            return Err(-11);
        }
        let pairs = core::mem::replace(&mut state.parent, [(0, 0); N]);
        let count = state.count;
        state.issue = 0;
        state.count = 0;
        state.captured = false;
        state.complete = false;
        self.slot.store(state);
        self.owned = false;
        Ok(Parents { pairs, count })
    }
}
impl<const N: usize> Drop for Ticket<N> {
    fn drop(&mut self) {
        if !self.owned {
            return;
        }
        let mut state = self.slot.state();
        if state.issue != self.issue {
            return;
        }
        let mut pairs = core::mem::replace(&mut state.parent, [(0, 0); N]);
        state.issue = 0;
        state.armed = false;
        state.captured = false;
        state.complete = false;
        state.count = 0;
        self.slot.store(state);
        close_pairs(&mut pairs);
    }
}
/// Parent references remain charged to the actual child account until closed.
pub struct Parents<const N: usize> {
    pairs: [(u64, u64); N],
    count: usize,
}
impl<const N: usize> Parents<N> {
    pub fn pairs(&self) -> &[(u64, u64)] {
        &self.pairs[..self.count]
    }
    /// Transfer closing responsibility to the existing controller's owner.
    pub fn into_pairs(mut self) -> ([(u64, u64); N], usize) {
        (core::mem::replace(&mut self.pairs, [(0, 0); N]), self.count)
    }
}
impl<const N: usize> Drop for Parents<N> {
    fn drop(&mut self) {
        close_pairs(&mut self.pairs);
    }
}
pub(crate) struct Captured<const N: usize> {
    slot: &'static Slot<N>,
    issue: u64,
    count: usize,
    child: [(u64, u64); N],
    started: bool,
}
impl<const N: usize> Captured<N> {
    pub(crate) fn count(&self) -> usize {
        self.count
    }
    pub(crate) fn pairs(&self) -> &[(u64, u64)] {
        &self.child[..self.count]
    }
    pub(crate) fn materialize(&mut self, token: u64) -> Result<(), i64> {
        if self.started || token == 0 {
            return Err(-116);
        }
        let (class, direction) = self.slot.metadata(self.issue)?;
        self.started = true;
        for index in 0..self.count {
            let mut first = pipe(token, class)?;
            let mut second = pipe(token, class)?;
            let (child, parent) = match direction {
                Direction::Receiver => ((first.0[0], second.0[1]), (first.0[1], second.0[0])),
                Direction::Requester => ((first.0[1], second.0[0]), (first.0[0], second.0[1])),
            };
            self.slot.store_parent(self.issue, index, parent)?;
            self.child[index] = child;
            first.0 = [0, 0];
            second.0 = [0, 0];
        }
        let mut state = self.slot.state();
        if state.issue != self.issue {
            return Err(-116);
        }
        state.complete = true;
        self.slot.store(state);
        Ok(())
    }
}
impl<const N: usize> Drop for Captured<N> {
    fn drop(&mut self) {
        close_pairs(&mut self.child);
    }
}
