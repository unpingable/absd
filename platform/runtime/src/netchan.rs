//! Application network request channels (#225, startup roles 26/27): pipe
//! pairs between a process and the network issuer in the NIC holder. The
//! holder writes requests and reads replies; the issuer holds the opposite
//! ends. What travels on them is `absd_net::appnet`'s business.
//!
//! A server creates fresh channels for one child ([`give_fresh_to_next_child`],
//! sshd for a session shell); the runtime closes its copies of the child's
//! ends right after that spawn, as for the session control channel. A
//! process holding channels hands a *copy* of one to exactly one later
//! spawn only when it says so ([`give_next_child`], the shell for a `net`
//! command); nothing is inherited implicitly. The issuer derives a
//! command's scope from how many processes hold a channel's request end
//! (`fsd::pipe_info` writers), not from anything the command can send.

use core::cell::Cell;

use crate::{RIGHT_READ, RIGHT_WRITE, duplicate, syscall3};

/// Channels one startup record may carry (`absd_broker::MAX_NETS`).
pub const MAX: usize = absd_broker::MAX_NETS;

const SYS_CLOSE: u64 = 9;
const SYS_PIPE_CREATE: u64 = 16;

type Pairs = [(u64, u64); MAX];

struct Global<T: Copy>(Cell<T>);
// Single-threaded: written by the CRT before `main`, then by this module.
unsafe impl<T: Copy> Sync for Global<T> {}

/// This process's own channels: (requests writer, replies reader).
static OWN: Global<(Pairs, usize)> = Global(Cell::new(([(0, 0); MAX], 0)));
/// The next child's ends, and whether this process owns (and so closes)
/// them after the spawn: fresh channels yes, a delegated copy of its own no.
static NEXT: Global<(Pairs, usize, bool)> = Global(Cell::new(([(0, 0); MAX], 0, false)));
static DEFERRED:crate::child_endpoints::Slot<MAX>=crate::child_endpoints::Slot::new();
/// Fresh request-channel intent only. The actual Created target pays for
/// materialization; the network issuer takes its parent ends after spawn.
pub fn arm_fresh_next_child(count:usize)->Result<crate::child_endpoints::Ticket<MAX>,i64>{
    if NEXT.0.get().1!=0{return Err(-11);}
    DEFERRED.arm(count,4,crate::child_endpoints::Direction::Requester)
}


pub(crate) fn install(pairs: &[(u64, u64)]) {
    let mut own = [(0, 0); MAX];
    let count = pairs.len().min(MAX);
    own[..count].copy_from_slice(&pairs[..count]);
    OWN.0.set((own, count));
}

/// This process's channels, (requests writer, replies reader), in record order.
pub fn channel(index: usize) -> Option<(u64, u64)> {
    let (own, count) = OWN.0.get();
    (index < count).then(|| own[index])
}

pub fn count() -> usize {
    OWN.0.get().1
}

fn close(handle: u64) {
    if handle != 0 {
        unsafe { syscall3(SYS_CLOSE, handle, 0, 0) };
    }
}

fn pipe() -> Result<(u64, u64), i64> {
    let both = unsafe { syscall3(SYS_PIPE_CREATE, 0, 0, 0) };
    if both < 0 {
        return Err(both);
    }
    let reader = duplicate(both as u64, RIGHT_READ);
    let writer = duplicate(both as u64, RIGHT_WRITE);
    close(both as u64);
    match (reader, writer) {
        (Ok(reader), Ok(writer)) => Ok((reader, writer)),
        (reader, writer) => {
            close(reader.unwrap_or(0));
            close(writer.unwrap_or(0));
            Err(reader.and(writer).err().unwrap_or(-12))
        }
    }
}

/// Creates `count` fresh channels for the next child this process starts
/// and returns this process's ends, (requests reader, replies writer).
pub fn give_fresh_to_next_child(count: usize) -> Result<Pairs, i64> {
    if DEFERRED.occupied(){return Err(-11);}
    cancel_next_child();
    let mut child = [(0, 0); MAX];
    let mut parent = [(0, 0); MAX];
    for index in 0..count.min(MAX) {
        let made = pipe().and_then(|requests| match pipe() {
            Ok(replies) => Ok((requests, replies)),
            Err(code) => {
                close(requests.0);
                close(requests.1);
                Err(code)
            }
        });
        match made {
            Ok(((requests_reader, requests_writer), (replies_reader, replies_writer))) => {
                child[index] = (requests_writer, replies_reader);
                parent[index] = (requests_reader, replies_writer);
            }
            Err(code) => {
                for (a, b) in child.iter().chain(parent.iter()) {
                    close(*a);
                    close(*b);
                }
                return Err(code);
            }
        }
    }
    NEXT.0.set((child, count.min(MAX), true));
    Ok(parent)
}

/// Hands a copy of this process's channel `index` to the next spawn only.
pub fn give_next_child(index: usize) -> Result<(), i64> {
    if DEFERRED.occupied(){return Err(-11);}
    cancel_next_child();
    let pair = channel(index).ok_or(-22i64)?;
    let mut child = [(0, 0); MAX];
    child[0] = pair;
    NEXT.0.set((child, 1, false));
    Ok(())
}

/// Spends an armed channel that no spawn took.
pub fn cancel_next_child() {
    drop(take_next());
}

pub(crate) struct ChildEnds {
    pairs: Pairs,
    count: usize,
    owned: bool,
    deferred:Option<crate::child_endpoints::Captured<MAX>>,
}

impl ChildEnds {
    pub(crate) fn is_deferred(&self)->bool{self.deferred.is_some()}
    pub(crate) fn can_attach_accounted(&self)->bool{self.deferred.is_some() || !self.owned}
    pub(crate) fn materialize(&mut self,token:u64)->Result<(),i64>{
        if let Some(deferred)=self.deferred.as_mut(){
            deferred.materialize(token)?;self.pairs[..self.count].copy_from_slice(deferred.pairs());
        }
        Ok(())
    }
    pub(crate) fn pairs(&self) -> &[(u64, u64)] {
        &self.pairs[..self.count]
    }
}

impl Drop for ChildEnds {
    fn drop(&mut self) {
        if self.owned {
            for &(a, b) in self.pairs() {
                close(a);
                close(b);
            }
        }
    }
}

pub(crate) fn take_next() -> Option<ChildEnds> {
    if let Some(deferred)=DEFERRED.capture(){return Some(ChildEnds{pairs:[(0,0);MAX],count:deferred.count(),owned:false,deferred:Some(deferred)});}
    let (pairs, count, owned) = NEXT.0.replace(([(0, 0); MAX], 0, false));
    (count > 0).then_some(ChildEnds { pairs, count, owned, deferred:None })
}
