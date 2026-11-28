//! One bounded physical keyboard event seat, serialized by the integrating BKL.
//!
//! Authority includes the boot seat, attachment, original init full PID,
//! designation generation/owner full PID and lease epoch. Revoke, final READ
//! close, owner exit and terminal source fence purge pending events and retire
//! designation eligibility. Old aliases cannot decrement a successor's count.
//! Recovery requires a fresh designation/claim and an observed valid baseline.
//!
//! Prepared identities are proposals only: hold the BKL across handle insertion
//! and commit, and roll back that insertion on any commit refusal. Table/rights
//! resolution, process publication, FIFO routing and wait completion belong to
//! the syscall owner, not this state. Native Rust state is internal; wire v1 is
//! not a state-transfer or downgrade schema. Hardware quiescence, successor
//! validation and authority reconstruction need separately admitted mechanisms.

use crate::usb_keyboard::{ObservedReport, PhysicalState};
pub use absd_abi::keyboard::LossReason;
use absd_abi::keyboard::{Baseline, Event, Identity, KeyboardRecord, Record};

pub const QUEUE_CAPACITY: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Designation {
    pub seat: u64,
    pub attachment: u64,
    pub generation: u64,
    pub owner: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease {
    pub designation: Designation,
    pub epoch: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Stale,
    Denied,
    NotReady,
    Busy,
    Exhausted,
    Invalid,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetireReason {
    Revoke,
    FinalReadClose,
    OwnerExit,
    SourceFence,
    Exhausted,
}

/// Snapshot only, never authority. Actual wait completion must resolve every
/// process-local full handle and its READ right again under the same BKL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyboardReady {
    pub owner: u64,
    pub lease: Lease,
    pub source_live: bool,
    pub queued: usize,
}

impl KeyboardReady {
    /// No currently live READ lease. Its zero identity can never be issued.
    pub const NONE: Self = Self {
        owner: 0,
        lease: Lease {
            designation: Designation {
                seat: 0,
                attachment: 0,
                generation: 0,
                owner: 0,
            },
            epoch: 0,
        },
        source_live: false,
        queued: 0,
    };
    pub fn valid(&self, owner: u64, lease: Lease) -> bool {
        self.source_live && self.owner == owner && self.lease == lease
    }
}

/// CAP defaults to the production 128 records; smaller bounds exercise the
/// identical queue and authority transitions in exhaustive host tests.
#[cfg_attr(test, derive(Clone))]
pub struct Seat<const CAP: usize = QUEUE_CAPACITY> {
    seat: u64,
    original_init: u64,
    init_live: bool,
    attachment: u64,
    source_live: bool,
    exhausted: bool,
    designation_generation: u64,
    lease_epoch: u64,
    sequence: u64,
    designation: Option<Designation>,
    lease: Option<Lease>,
    readers: u32,
    baseline: Option<PhysicalState>,
    observation_tick: u64,
    queue: [KeyboardRecord; CAP],
    head: usize,
    len: usize,
    text_purge: bool,
}

impl<const CAP: usize> Seat<CAP> {
    /// IDs come from trusted boot construction, never an assumed PID 1.
    pub const fn new(seat: u64, original_init: u64) -> Self {
        assert!(seat != 0 && original_init != 0 && CAP >= 2 && CAP <= QUEUE_CAPACITY);
        Self {
            seat,
            original_init,
            init_live: true,
            attachment: 1,
            source_live: true,
            exhausted: false,
            designation_generation: 0,
            lease_epoch: 0,
            sequence: 0,
            designation: None,
            lease: None,
            readers: 0,
            baseline: None,
            observation_tick: 0,
            queue: [[0; 64]; CAP],
            head: 0,
            len: 0,
            text_purge: false,
        }
    }

    /// The sole boot-controller lifetime check, independent of source readiness.
    /// Admin aliases consult this instead of maintaining another init identity.
    pub fn validate_init(&self, init: u64) -> Result<(), Error> {
        if init == self.original_init && self.init_live {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }

    fn controller(&self, init: u64) -> Result<(), Error> {
        if init != self.original_init || !self.init_live {
            Err(Error::Denied)
        } else if self.exhausted {
            Err(Error::Exhausted)
        } else if !self.source_live {
            Err(Error::NotReady)
        } else {
            Ok(())
        }
    }

    /// Does not cut the previous owner unless a checked counter is exhausted.
    pub fn prepare_designation(&mut self, init: u64, owner: u64) -> Result<Designation, Error> {
        self.controller(init)?;
        if owner == 0 {
            return Err(Error::Invalid);
        }
        let generation = self.next(self.designation_generation)?;
        Ok(Designation {
            seat: self.seat,
            attachment: self.attachment,
            generation,
            owner,
        })
    }

    pub fn commit_designation(&mut self, init: u64, designation: Designation) -> Result<(), Error> {
        self.controller(init)?;
        if designation.owner == 0
            || designation.seat != self.seat
            || designation.attachment != self.attachment
            || self.designation_generation.checked_add(1) != Some(designation.generation)
        {
            return Err(Error::Stale);
        }
        self.clear_authority();
        self.designation_generation = designation.generation;
        self.designation = Some(designation);
        Ok(())
    }

    /// Validate a claim-view identity without claiming or requiring an idle lease.
    pub fn validate_designation(&self, owner: u64, designation: Designation) -> Result<(), Error> {
        if self.designation != Some(designation) || !self.source_live || self.exhausted {
            Err(Error::Stale)
        } else if owner != designation.owner {
            Err(Error::Denied)
        } else {
            Ok(())
        }
    }

    pub fn prepare_claim(&mut self, owner: u64, designation: Designation) -> Result<Lease, Error> {
        self.validate_designation(owner, designation)?;
        if self.lease.is_some() {
            return Err(Error::Busy);
        }
        if self.baseline.is_none() {
            return Err(Error::NotReady);
        }
        let epoch = self.next(self.lease_epoch)?;
        self.reserve_sequences(1)?;
        Ok(Lease { designation, epoch })
    }

    /// Commit after one READ handle has been inserted successfully. Its initial
    /// baseline uses the last physical observation's tick, not the claim time.
    pub fn commit_claim(&mut self, owner: u64, lease: Lease) -> Result<(), Error> {
        self.validate_designation(owner, lease.designation)?;
        if self.lease.is_some() {
            return Err(Error::Busy);
        }
        if self.lease_epoch.checked_add(1) != Some(lease.epoch) {
            return Err(Error::Stale);
        }
        let baseline = self.baseline.ok_or(Error::NotReady)?;
        self.reserve_sequences(1)?;
        self.lease_epoch = lease.epoch;
        self.lease = Some(lease);
        self.text_purge = true;
        self.readers = 1;
        self.push(Event::Sync(wire_baseline(baseline)), self.observation_tick);
        Ok(())
    }

    pub fn observe(&mut self, report: ObservedReport, tick: u64) -> Result<(), Error> {
        if !self.source_live || self.exhausted {
            return Err(Error::NotReady);
        }
        if !wire_baseline(report.after).is_valid() {
            return self.report_lost(LossReason::Malformed, tick);
        }
        let continuous = self.baseline.is_some() && report.before == self.baseline;
        self.baseline = Some(report.after);
        self.observation_tick = tick;
        if self.lease.is_none() {
            return Ok(());
        }
        if !continuous {
            return self.publish(&[Event::Sync(wire_baseline(report.after))], tick);
        }
        // The physical seam supplies at most 20 transitions, including modifiers.
        let mut events = [Event::Sync(wire_baseline(report.after)); 20];
        let transitions = report.transitions.as_slice();
        for (event, edge) in events.iter_mut().zip(transitions) {
            *event = if edge.pressed {
                Event::Press {
                    usage: edge.usage,
                    modifiers: report.after.modifiers,
                }
            } else {
                Event::Release {
                    usage: edge.usage,
                    modifiers: report.after.modifiers,
                }
            };
        }
        self.publish(&events[..transitions.len()], tick)
    }

    /// Transient malformed/rollover/unsupported input loses physical continuity,
    /// not ownership. Unknown physical edges never inflate the omitted count.
    pub fn report_lost(&mut self, reason: LossReason, tick: u64) -> Result<(), Error> {
        if !self.source_live || self.exhausted {
            return Err(Error::NotReady);
        }
        if reason == LossReason::Overflow {
            return Err(Error::Invalid);
        }
        self.baseline = None;
        self.observation_tick = tick;
        if self.lease.is_none() {
            return Ok(());
        }
        self.publish(
            &[Event::Lost {
                baseline: None,
                reason,
                omitted: 0,
            }],
            tick,
        )
    }

    /// A terminal transport fence invalidates READ immediately: no final LOST
    /// remains readable. The supplied reason is diagnostic, never continuity.
    pub fn source_fenced(&mut self, _reason: LossReason) {
        if self.source_live {
            self.text_purge = true;
            self.retire(RetireReason::SourceFence);
        }
    }

    /// Driver calls only after its own recovery/quiescence conditions hold.
    /// This does not designate or claim, and no baseline is inferred.
    pub fn recover_attachment(&mut self) -> Result<(), Error> {
        if self.exhausted {
            return Err(Error::Exhausted);
        }
        if self.source_live {
            return Err(Error::Busy);
        }
        let attachment = self.next(self.attachment)?;
        self.attachment = attachment;
        self.source_live = true;
        self.baseline = None;
        Ok(())
    }

    pub fn retire(&mut self, reason: RetireReason) {
        self.text_purge |= self.designation.is_some() || reason == RetireReason::Revoke;
        self.clear_authority();
        // Invalidate even uncommitted designation proposals from before a cut.
        if let Some(next) = self.designation_generation.checked_add(1) {
            self.designation_generation = next;
        } else {
            self.exhausted = true;
        }
        if reason == RetireReason::Exhausted {
            self.exhausted = true;
        }
        if reason == RetireReason::SourceFence || self.exhausted {
            self.source_live = false;
            self.baseline = None;
        }
    }

    pub fn process_exit(&mut self, pid: u64) {
        if pid == self.original_init {
            self.init_live = false;
            self.retire(RetireReason::OwnerExit);
        } else if self.designation.is_some_and(|d| d.owner == pid) {
            self.retire(RetireReason::OwnerExit);
        }
    }

    fn validate_lease(&self, owner: u64, lease: Lease) -> Result<(), Error> {
        if self.lease != Some(lease) || !self.source_live || self.exhausted {
            Err(Error::Stale)
        } else if owner != lease.designation.owner {
            Err(Error::Denied)
        } else {
            Ok(())
        }
    }

    /// Call only for an inserted alias retaining READ. A narrowed non-READ
    /// alias contributes no reference, and a failed insertion contributes none.
    pub fn add_reader(&mut self, owner: u64, lease: Lease) -> Result<(), Error> {
        self.validate_lease(owner, lease)?;
        let Some(readers) = self.readers.checked_add(1) else {
            self.retire(RetireReason::Exhausted);
            return Err(Error::Exhausted);
        };
        self.readers = readers;
        Ok(())
    }

    pub fn drop_reader(&mut self, owner: u64, lease: Lease) -> Result<(), Error> {
        self.validate_lease(owner, lease)?;
        self.readers -= 1;
        if self.readers == 0 {
            self.retire(RetireReason::FinalReadClose);
        }
        Ok(())
    }

    /// Extract the deferred BSP FIFO effect in a short table borrow. End that
    /// borrow before applying the purge and republishing Console readiness.
    pub fn take_text_purge(&mut self) -> bool {
        core::mem::take(&mut self.text_purge)
    }
    pub fn text_purge_pending(&self) -> bool {
        self.text_purge
    }
    pub fn source_live(&self) -> bool {
        self.source_live
    }

    pub fn readiness(&self) -> Option<KeyboardReady> {
        self.lease.map(|lease| KeyboardReady {
            owner: lease.designation.owner,
            lease,
            source_live: self.source_live,
            queued: self.len,
        })
    }

    pub fn ready(&self, owner: u64, lease: Lease) -> Result<bool, Error> {
        self.validate_lease(owner, lease)?;
        Ok(self.len != 0)
    }

    /// Copy whole records first; a failed output copy never consumes the queue.
    /// The caller holds serialization and the callback must not call back into
    /// this Seat or its owning process table.
    pub fn read_with(
        &mut self,
        owner: u64,
        lease: Lease,
        count: usize,
        copy: impl FnOnce(&[u8]) -> Result<(), i64>,
    ) -> Result<usize, i64> {
        self.validate_lease(owner, lease)
            .map_err(|_| crate::syscall::ERROR_BAD_HANDLE)?;
        if count == 0 || count > 4 {
            return Err(crate::syscall::ERROR_INVALID);
        }
        let count = count.min(self.len);
        if count == 0 {
            return Err(crate::syscall::ERROR_AGAIN);
        }
        let mut bytes = [0u8; 256];
        for (i, out) in bytes[..count * 64]
            .as_chunks_mut::<64>()
            .0
            .iter_mut()
            .enumerate()
        {
            *out = self.queue[(self.head + i) % CAP];
        }
        copy(&bytes[..count * 64])?;
        for _ in 0..count {
            self.read(owner, lease).expect("serialized keyboard copy");
        }
        Ok(count * 64)
    }

    /// Caller validates the output range before consuming a record.
    pub fn read(&mut self, owner: u64, lease: Lease) -> Result<Option<KeyboardRecord>, Error> {
        self.validate_lease(owner, lease)?;
        if self.len == 0 {
            return Ok(None);
        }
        let record = self.queue[self.head];
        self.queue[self.head] = [0; 64];
        self.head = (self.head + 1) % CAP;
        self.len -= 1;
        Ok(Some(record))
    }

    fn clear_queue(&mut self) {
        self.queue.fill([0; 64]);
        self.head = 0;
        self.len = 0;
    }

    fn clear_authority(&mut self) {
        self.text_purge |= self.lease.is_some();
        self.clear_queue();
        self.lease = None;
        self.designation = None;
        self.readers = 0;
    }

    fn next(&mut self, value: u64) -> Result<u64, Error> {
        value.checked_add(1).ok_or_else(|| {
            self.retire(RetireReason::Exhausted);
            Error::Exhausted
        })
    }

    fn reserve_sequences(&mut self, count: usize) -> Result<(), Error> {
        if self.sequence.checked_add(count as u64).is_none() {
            self.retire(RetireReason::Exhausted);
            Err(Error::Exhausted)
        } else {
            Ok(())
        }
    }

    fn publish(&mut self, events: &[Event], tick: u64) -> Result<(), Error> {
        if self.len + events.len() <= CAP {
            self.reserve_sequences(events.len())?;
            for event in events {
                self.push(*event, tick);
            }
        } else {
            // Count each discarded record, including markers, and preserve the
            // exact known omission debt carried by discarded LOST markers.
            let mut omitted = (self.len + events.len()) as u32;
            for i in 0..self.len {
                let record = Record::from_bytes(self.queue[(self.head + i) % CAP]).unwrap();
                if let Event::Lost {
                    omitted: previous, ..
                } = record.event()
                {
                    omitted = omitted.saturating_add(previous);
                }
            }
            let baseline = self.baseline.map(wire_baseline);
            self.reserve_sequences(if baseline.is_some() { 2 } else { 1 })?;
            self.clear_queue();
            self.push(
                Event::Lost {
                    baseline,
                    reason: LossReason::Overflow,
                    omitted,
                },
                tick,
            );
            if let Some(baseline) = baseline {
                self.push(Event::Sync(baseline), tick);
            }
        }
        Ok(())
    }

    /// publish/claim preflight checked all capacity and sequence arithmetic.
    fn push(&mut self, event: Event, tick: u64) {
        let lease = self.lease.unwrap();
        self.sequence += 1;
        self.queue[(self.head + self.len) % CAP] = Record::new(
            Identity {
                seat: self.seat,
                attachment: self.attachment,
                lease: lease.epoch,
            },
            self.sequence,
            tick,
            event,
        )
        .unwrap()
        .to_bytes();
        self.len += 1;
    }
}

fn wire_baseline(state: PhysicalState) -> Baseline {
    Baseline {
        modifiers: state.modifiers,
        keys: state.keys,
        key_count: state.key_count,
    }
}

#[cfg(test)]
#[path = "keyboard_tests.rs"]
mod tests;
