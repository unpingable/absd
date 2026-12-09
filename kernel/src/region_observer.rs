//! Lab-only allocator-instance ledger. It observes; it never admits resources.
use crate::memory::{FrameOwner, MAX_OWNER_ID};
use crate::process::{Identity, MAX_PROCESSES};
#[path = "region_observer_wire.rs"]
pub mod wire;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidIdentity,
    Slot,
    LivePredecessor,
    StaleIdentity,
    UnknownOwner(u32),
    Arithmetic,
    Inconsistent,
    StillOwned,
    BootUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation {
    pub total: u64,
    pub used: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct State {
    pub event: u64,
    pub user: u64,
    pub tables: u64,
    pub stack: u64,
    pub reservation: Option<Reservation>,
}

impl State {
    const EMPTY: Self = Self {
        event: 0,
        user: 0,
        tables: 0,
        stack: 0,
        reservation: None,
    };
    fn checked_owned(self) -> Option<u64> {
        self.user.checked_add(self.tables)?.checked_add(self.stack)
    }
    /// States enter the ledger only after checked arithmetic and conservation.
    pub fn owned(self) -> u64 {
        self.user + self.tables + self.stack
    }
    pub fn held(self) -> u64 {
        self.reservation.map_or(0, |r| r.total - r.used)
    }
    fn valid(self) -> bool {
        self.checked_owned().is_some_and(|owned| {
            self.reservation
                .is_none_or(|r| r.total != 0 && r.used == owned && r.used <= r.total)
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peak {
    pub value: u64,
    pub at: State,
}

impl Peak {
    const EMPTY: Self = Self {
        value: 0,
        at: State::EMPTY,
    };
    fn consider(&mut self, value: u64, at: State, held: bool) {
        // A fully used admission can have a zero held maximum. Preserve its
        // presence witness rather than replacing it with absent/zero.
        if value > self.value
            || (held
                && value == self.value
                && self.at.reservation.is_none()
                && at.reservation.is_some())
        {
            *self = Self { value, at };
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peaks {
    pub user: Peak,
    pub tables: Peak,
    pub stack: Peak,
    pub total: Peak,
    pub held: Peak,
}

impl Peaks {
    const EMPTY: Self = Self {
        user: Peak::EMPTY,
        tables: Peak::EMPTY,
        stack: Peak::EMPTY,
        total: Peak::EMPTY,
        held: Peak::EMPTY,
    };
    fn include(&mut self, state: State) {
        self.user.consider(state.user, state, false);
        self.tables.consider(state.tables, state, false);
        self.stack.consider(state.stack, state, false);
        self.total.consider(state.owned(), state, false);
        self.held.consider(state.held(), state, true);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub identity: Identity,
    pub current: State,
    pub peaks: Peaks,
    pub closed: bool,
    pub coverage: CoveragePeaks,
}

impl Snapshot {
    const EMPTY: Self = Self {
        identity: Identity {
            pid: 0,
            incarnation: 0,
        },
        current: State::EMPTY,
        peaks: Peaks::EMPTY,
        closed: true,
        coverage: CoveragePeaks::EMPTY,
    };
}

/// A coherent PTE scan, distinct from transient allocator ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Coverage {
    pub heap_pages: u64,
    pub leaves: u64,
    pub tables: u64,
    pub user_pages: u64,
    pub heap_low: u64,
    pub heap_high: u64,
}
impl Coverage {
    pub const EMPTY: Self = Self {
        heap_pages: 0,
        leaves: 0,
        tables: 0,
        user_pages: 0,
        heap_low: 0,
        heap_high: 0,
    };
    fn valid(self) -> bool {
        let heap = if self.heap_pages == 0 {
            self.heap_low == 0 && self.heap_high == 0
        } else {
            self.heap_low >= crate::layout::USER_HEAP_BASE
                && self.heap_high <= crate::layout::USER_HEAP_END
                && self.heap_high > self.heap_low
                && self.heap_low.is_multiple_of(crate::memory::PAGE_SIZE)
                && self.heap_high.is_multiple_of(crate::memory::PAGE_SIZE)
                && self.heap_pages <= (self.heap_high - self.heap_low) / crate::memory::PAGE_SIZE
        };
        heap && self.heap_pages <= self.user_pages
            && self.leaves <= crate::frame_geometry::MAX_LEAF_TABLES as u64
            && self.user_pages <= self.leaves * 512
            && if self.tables == 0 {
                self.leaves == 0 && self.user_pages == 0
            } else {
                self.tables >= self.leaves + 3
                    && self.tables <= self.leaves + crate::layout::USER_DIRECTORIES as u64 + 2
            }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub sequence: u64,
    pub allocator_event: u64,
    pub coverage: Coverage,
}
impl Checkpoint {
    const EMPTY: Self = Self {
        sequence: 0,
        allocator_event: 0,
        coverage: Coverage::EMPTY,
    };
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoveragePeak {
    pub value: u64,
    pub at: Checkpoint,
}
impl CoveragePeak {
    const EMPTY: Self = Self {
        value: 0,
        at: Checkpoint::EMPTY,
    };
    fn include(&mut self, value: u64, at: Checkpoint) {
        if self.at.sequence == 0 || value > self.value {
            *self = Self { value, at };
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoveragePeaks {
    pub checkpoints: u64,
    pub heap: CoveragePeak,
    pub leaves: CoveragePeak,
    pub last: Checkpoint,
}
impl CoveragePeaks {
    const EMPTY: Self = Self {
        checkpoints: 0,
        heap: CoveragePeak::EMPTY,
        leaves: CoveragePeak::EMPTY,
        last: Checkpoint::EMPTY,
    };
}

pub struct Observer {
    records: [Snapshot; MAX_PROCESSES],
    enabled: bool,
    fault: Option<Error>,
}

impl Observer {
    pub const fn new() -> Self {
        Self {
            records: [Snapshot::EMPTY; MAX_PROCESSES],
            enabled: false,
            fault: None,
        }
    }
    pub fn fault(&self) -> Option<Error> {
        self.fault
    }
    pub fn refuse(&mut self, error: Error) {
        self.fault.get_or_insert(error);
    }
    pub fn claim(&mut self, slot: usize, identity: Identity) -> Result<(), Error> {
        if let Some(error) = self.fault {
            return Err(error);
        }
        if identity.pid == 0 || identity.pid > u64::from(MAX_OWNER_ID) || identity.incarnation == 0
        {
            return Err(Error::InvalidIdentity);
        }
        let old = self.records.get(slot).ok_or(Error::Slot)?;
        if !old.closed
            || self
                .records
                .iter()
                .any(|r| !r.closed && r.identity.pid == identity.pid)
        {
            return Err(Error::LivePredecessor);
        }
        if identity.incarnation <= old.identity.incarnation {
            return Err(Error::StaleIdentity);
        }
        self.records[slot] = Snapshot {
            identity,
            closed: false,
            ..Snapshot::EMPTY
        };
        self.enabled = true;
        Ok(())
    }
    fn index(&self, identity: Identity) -> Result<usize, Error> {
        if let Some(error) = self.fault {
            return Err(error);
        }
        self.records
            .iter()
            .position(|r| r.identity == identity && r.identity.pid != 0)
            .ok_or(Error::StaleIdentity)
    }
    pub fn snapshot(&self, identity: Identity) -> Result<Snapshot, Error> {
        Ok(self.records[self.index(identity)?])
    }
    pub fn close(&mut self, identity: Identity) -> Result<Snapshot, Error> {
        let index = self.index(identity)?;
        let r = &mut self.records[index];
        if r.closed {
            return Err(Error::StaleIdentity);
        }
        if r.current.owned() != 0 || r.current.reservation.is_some() {
            return Err(Error::StillOwned);
        }
        r.current.event = r.current.event.checked_add(1).ok_or(Error::Arithmetic)?;
        r.closed = true;
        Ok(*r)
    }
    pub fn checkpoint(
        &mut self,
        identity: Identity,
        coverage: Coverage,
    ) -> Result<Checkpoint, Error> {
        let index = self.index(identity)?;
        let r = &mut self.records[index];
        if r.closed
            || !coverage.valid()
            || coverage.tables != r.current.tables
            || coverage.user_pages != r.current.user
        {
            return Err(Error::Inconsistent);
        }
        let sequence = r
            .coverage
            .checkpoints
            .checked_add(1)
            .ok_or(Error::Arithmetic)?;
        let checkpoint = Checkpoint {
            sequence,
            allocator_event: r.current.event,
            coverage,
        };
        r.coverage.checkpoints = sequence;
        r.coverage.heap.include(coverage.heap_pages, checkpoint);
        r.coverage.leaves.include(coverage.leaves, checkpoint);
        r.coverage.last = checkpoint;
        Ok(checkpoint)
    }
    /// Called only after successful real allocator mutations. A diagnostic
    /// fault invalidates measurement but does not alter allocation policy.
    pub fn allocated(&mut self, owner: FrameOwner, count: usize, reservation: Option<Reservation>) {
        if let Some(pid) = owner.pid() {
            self.mutation(pid, Some((owner, count, true)), reservation);
        }
    }
    pub fn freed(&mut self, owner: FrameOwner, reservation: Option<Reservation>) {
        if let Some(pid) = owner.pid() {
            self.mutation(pid, Some((owner, 1, false)), reservation);
        }
    }
    pub fn reservation(&mut self, pid: u32, value: Option<Reservation>) {
        self.mutation(pid, None, value);
    }
    fn mutation(
        &mut self,
        pid: u32,
        delta: Option<(FrameOwner, usize, bool)>,
        reservation: Option<Reservation>,
    ) {
        if !self.enabled || self.fault.is_some() {
            return;
        }
        if let Err(error) = self.change(pid, delta, reservation) {
            self.refuse(error);
        }
    }
    fn change(
        &mut self,
        pid: u32,
        delta: Option<(FrameOwner, usize, bool)>,
        reservation: Option<Reservation>,
    ) -> Result<(), Error> {
        let r = self
            .records
            .iter_mut()
            .find(|r| !r.closed && r.identity.pid == u64::from(pid))
            .ok_or(Error::UnknownOwner(pid))?;
        let mut state = r.current;
        state.event = state.event.checked_add(1).ok_or(Error::Arithmetic)?;
        if let Some((owner, count, add)) = delta {
            let count = u64::try_from(count).map_err(|_| Error::Arithmetic)?;
            let field = match owner {
                FrameOwner::UserPage(_) => &mut state.user,
                FrameOwner::PageTable(_) => &mut state.tables,
                FrameOwner::KernelStack(_) => &mut state.stack,
                FrameOwner::Kernel => return Err(Error::Inconsistent),
                #[cfg(feature = "delegated-frames")]
                FrameOwner::Delegated(_) => return Err(Error::Inconsistent),
            };
            *field = if add {
                field.checked_add(count)
            } else {
                field.checked_sub(count)
            }
            .ok_or(Error::Arithmetic)?;
        }
        state.reservation = reservation;
        if !state.valid() {
            return Err(Error::Inconsistent);
        }
        r.current = state;
        r.peaks.include(state);
        Ok(())
    }
}

impl Default for Observer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_and_sequence_overflow_refuse_without_wrapping_a_peak() {
        let id = Identity {
            pid: 7,
            incarnation: 31,
        };
        let mut observer = Observer::new();
        observer.claim(0, id).unwrap();
        observer.records[0].current.event = u64::MAX;
        observer.allocated(FrameOwner::UserPage(7), 1, None);
        assert_eq!(observer.fault(), Some(Error::Arithmetic));
        assert_eq!(observer.records[0].current.user, 0);
        assert_eq!(observer.records[0].peaks.total.value, 0);

        let mut observer = Observer::new();
        observer.claim(0, id).unwrap();
        observer.records[0].current.user = u64::MAX;
        observer.allocated(FrameOwner::PageTable(7), 1, None);
        assert_eq!(observer.fault(), Some(Error::Inconsistent));
        assert_eq!(observer.records[0].current.tables, 0);
    }
}
