//! The single-threaded constructor's admission and publication boundary.
//! A permit follows the request through queuing, preparation and retirement.
//! The FSD independently reconstructs the same association from kernel status.
use crate::generation::{Counter, Generation, Member, Request};
use crate::lease_status::LeaseStatus;
use crate::proto::status::DENIED;
use alloc::rc::{Rc, Weak};
use alloc::vec::Vec;
use core::cell::Cell;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Grant {
    pub request: Option<Request>,
    pub issuer: [u64; 2],
    pub member: Member,
}
impl Grant {
    pub fn root(request: Option<Request>, observation: LeaseStatus) -> Result<Self, i64> {
        let w = observation.words();
        if w[10] != 0 || (request.is_some() != (w[13] == 1)) {
            return Err(DENIED);
        }
        Ok(Self {
            request,
            issuer: [w[8], w[9]],
            member: Member {
                start: request.map_or(0, |r| r.id),
                constructor: [w[11], w[12]],
                account: [w[5], w[6]],
                root: w[7],
                process: w[3],
                reference: observation.reference(),
            },
        })
    }
    pub fn derive(self, observation: LeaseStatus) -> Result<Self, i64> {
        let w = observation.words();
        let m = self.member;
        if w[10] != 1
            || [w[11], w[12]] != m.reference.words()
            || w[2] != m.process
            || [w[5], w[6]] != m.account
            || w[7] != m.root
            || [w[8], w[9]] != self.issuer
        {
            return Err(DENIED);
        }
        Ok(Self {
            member: Member {
                reference: observation.reference(),
                process: w[3],
                ..m
            },
            ..self
        })
    }
}
#[derive(Debug, Eq, PartialEq)]
struct Start {
    request: Option<Request>,
    grant: Cell<Option<Grant>>,
    sealed: Cell<bool>,
    process_done: Cell<bool>,
    cancelled: Cell<bool>,
    committed: Cell<bool>,
    slots: core::cell::RefCell<Vec<usize>>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Permit(Rc<Start>);
impl Permit {
    fn new(request: Option<Request>) -> Self {
        Self(Rc::new(Start {
            request,
            grant: Cell::new(None),
            sealed: Cell::new(false),
            process_done: Cell::new(false),
            cancelled: Cell::new(false),
            committed: Cell::new(false),
            slots: Default::default(),
        }))
    }
    pub fn request(&self) -> Option<Request> {
        self.0.request
    }
    pub(crate) fn same_start(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
    pub fn live(&self) -> bool {
        !self.0.cancelled.get()
    }
    pub fn sealed(&self) -> bool {
        self.0.sealed.get()
    }
    /// Constructor observation only: definitive cancellation before publication
    /// or exact wait. Never called merely because a permit or binding drops.
    pub fn process_ended(&self) {
        self.0.process_done.set(true);
    }
    pub(crate) fn process_done(&self) -> bool {
        self.0.process_done.get()
    }
    pub fn cancel(&self) {
        self.0.cancelled.set(true);
    }
    pub fn grant(&self) -> Option<Grant> {
        self.0.grant.get()
    }
    pub fn legacy(&self, slots: &[usize]) -> Result<(), i64> {
        let mut held = self.0.slots.borrow_mut();
        if !self.live()
            || self.grant().is_some()
            || self.0.committed.get()
            || !held.is_empty()
            || slots.is_empty()
            || slots
                .iter()
                .enumerate()
                .any(|(i, s)| !(1..=255).contains(s) || slots[..i].contains(s))
        {
            return Err(DENIED);
        }
        held.extend_from_slice(slots);
        Ok(())
    }
    /// Called before the runtime issues COMMIT for an accounted child.
    pub fn materialize(&self, status: LeaseStatus) -> Result<(), i64> {
        if !self.live()
            || self.grant().is_some()
            || !self.0.slots.borrow().is_empty()
            || self.0.committed.get()
            || (status.words()[13] == 1) != self.request().is_some()
        {
            return Err(DENIED);
        }
        self.0.grant.set(Some(Grant::root(self.request(), status)?));
        Ok(())
    }
    /// Publication to the caller is distinct from the kernel's commit. A
    /// committed child losing this race stays with the existing ender.
    pub fn commit(&self) -> Result<(), i64> {
        if !self.live() || self.0.committed.replace(true) {
            return Err(DENIED);
        }
        Ok(())
    }
}

pub struct Owner {
    generation: Option<Generation>,
    next: Counter,
    starts: Vec<Weak<Start>>,
}
impl Owner {
    pub fn new(generation: Option<Generation>) -> Self {
        Self {
            generation,
            next: Counter::default(),
            starts: Vec::new(),
        }
    }
    pub fn local(&self) -> Permit {
        Permit::new(None)
    }
    pub fn remote(&mut self) -> Result<Permit, i64> {
        let generation = self.generation.ok_or(DENIED)?;
        let id = self.next.issue().ok_or(DENIED)?;
        let permit = Permit::new(Some(Request { generation, id }));
        self.starts.retain(|s| s.strong_count() != 0);
        self.starts.push(Rc::downgrade(&permit.0));
        Ok(permit)
    }
    pub fn seal(
        &mut self,
        peer: crate::generation::Peer,
    ) -> Result<crate::settlement::Ledger, i64> {
        let generation = self.generation.ok_or(DENIED)?;
        self.fence(generation);
        let id = self.next.issue().ok_or(DENIED)?;
        let mut ledger = crate::settlement::Ledger::new(Request { generation, id }, peer);
        for start in self.starts.iter().filter_map(Weak::upgrade) {
            start.sealed.set(true);
            ledger.start(
                Permit(start.clone()),
                start.grant.get(),
                &start.slots.borrow(),
            )?;
        }
        Ok(ledger)
    }
    /// Reopen only after the last frozen inventory and every constructor
    /// ticket have settled. The request high-water mark spans generations.
    pub fn successor(
        &mut self,
        ledger: &crate::settlement::Ledger,
        number: u64,
        exchange: impl FnOnce(crate::proto::Frame) -> Result<(i64, Vec<u8>), i64>,
    ) -> Result<(), i64> {
        use crate::{
            proto::{Frame, op},
            settlement::{Outcome, SUCCESSOR},
        };
        let old = ledger.fence();
        if self.generation.is_some()
            || number <= old.request.generation.number
            || ledger.outcome() != Outcome::Complete
        {
            return Err(DENIED);
        }
        let request = Frame::request(op::SESSION_SEAL)
            .u8(SUCCESSOR)
            .u64(number)
            .bytes(&old.encode());
        let (status, data) = exchange(request)?;
        if status != 0 || data.get(..8) != Some(&number.to_le_bytes()) || data[8..] != old.encode()
        {
            return Err(DENIED);
        }
        self.starts.clear();
        self.generation = Some(Generation {
            number,
            ..old.request.generation
        });
        Ok(())
    }
    pub fn fence(&mut self, generation: Generation) -> bool {
        if self.generation != Some(generation) {
            return false;
        }
        self.generation = None;
        for start in self.starts.iter().filter_map(Weak::upgrade) {
            Permit(start).cancel();
        }
        true
    }
}
#[cfg(test)]
mod tests;
