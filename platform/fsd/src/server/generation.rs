//! Scope is selected by the served boot. No frame selects it for the server.
//! Legacy slots have no kernel reservation. A successful RELEASE withdraws
//! the entire binding, but each channel still needs its own quiet witness.
use super::*;
use crate::generation::{Frame as Record, Generation, Request};
use crate::settlement::{Seal, legacy};

#[derive(Clone, Copy)]
struct Binding {
    start: Request,
    primary: usize,
    released: Option<u64>,
    quiet: bool,
    unknown: bool,
}
#[derive(Default)]
pub(super) struct Sessions {
    selected: Option<Generation>,
    sealed: Option<Seal>,
    // Provisional until the first scoped request. A lost CONTROL reply
    // must leave the old cut replayable, including across local repair.
    offered: Option<u64>,
    legacy: Vec<Option<Binding>>,
    last: u64,
}

fn tag(bytes: &[u8]) -> Result<Option<Request>, i64> {
    if bytes.is_empty() {
        return Ok(None);
    }
    Request::decode(bytes).map(Some).ok_or(status::INVALID)
}

impl<D: Device> Server<D> {
    /// Startup only. No generation change or successor operation.
    pub fn with_generation(mut self, selected: Generation) -> Self {
        assert!(self.sessions.selected.is_none());
        self.sessions.selected = Some(selected);
        self
    }
    pub(crate) fn successor(&mut self, previous: Record, number: u64) -> Result<(), i64> {
        let seal = self.sessions.sealed.as_ref().ok_or(status::DENIED)?;
        let old = previous.request.generation;
        if self.sessions.selected != Some(old)
            || number <= old.number
            || self.sessions.offered.is_some_and(|g| number < g)
            || seal.receipt(seal.len())
                != Some(
                    Record {
                        message: crate::generation::Message::Sealed(seal.len() as u64),
                        ..previous
                    }
                    .encode(),
                )
        {
            return Err(status::DENIED);
        }
        self.sessions.offered = Some(number);
        Ok(())
    }
    pub fn seal(&self) -> Option<&Seal> {
        // A provisional successor can request its own empty inventory.
        if self.sessions.offered.is_some() {
            None
        } else {
            self.sessions.sealed.as_ref()
        }
    }
    // BIND, accounted PREPARE and the first inventory all consume the
    // offer before any work. Local requests never pass this boundary.
    pub(crate) fn admit_start(&mut self, start: Request) -> bool {
        if let Some(number) = self.sessions.offered {
            let offered = self
                .sessions
                .selected
                .map(|old| Generation { number, ..old });
            if offered != Some(start.generation) {
                return false;
            }
            self.sessions.selected = offered;
            self.sessions.offered = None;
            self.sessions.sealed = None;
        }
        self.sessions.selected == Some(start.generation) && self.seal().is_none()
    }
    pub(crate) fn begin_seal(&mut self, fence: Record, accounted: bool) -> Result<Seal, i64> {
        if self.lease_mode != accounted || !self.admit_start(fence.request) {
            return Err(status::DENIED);
        }
        Seal::new(fence)
    }
    pub(crate) fn install_seal(&mut self, seal: Seal) {
        self.sessions.sealed = Some(seal);
    }
    pub(crate) fn confirm_retired(&mut self, grant: crate::session::Grant) {
        if let Some(seal) = self.sessions.sealed.as_mut() {
            seal.confirm(crate::generation::Message::Retired(grant.member));
        }
    }
    pub(crate) fn reply_pending(&self, channel: usize) -> bool {
        self.external.iter().any(|reply| reply.channel == channel)
    }

    pub(super) fn unfinished_release(&self, slot: usize) -> bool {
        self.sessions
            .legacy
            .get(slot)
            .copied()
            .flatten()
            .is_some_and(|b| {
                b.unknown
                    || b.released
                        .is_none_or(|ticket| ticket > self.fs.cycles_completed())
            })
    }
    pub(super) fn bind_start(&mut self, bytes: &[u8]) -> Result<Option<Request>, i64> {
        let start = tag(bytes)?;
        if start.is_some_and(|r| !self.admit_start(r) || r.id <= self.sessions.last) {
            return Err(status::DENIED);
        }
        Ok(start)
    }
    pub(super) fn register_binding(
        &mut self,
        slot: usize,
        spares: &[usize],
        start: Option<Request>,
    ) {
        if let Some(start) = start {
            self.sessions.last = start.id;
            self.sessions.legacy.resize(self.channels.len(), None);
        }
        for index in core::iter::once(slot).chain(spares.iter().copied()) {
            // The BIND path has rechecked exact keeper counts and empty pipes.
            self.drained(index);
            if let Some(start) = start {
                self.sessions.legacy[index] = Some(Binding {
                    start,
                    primary: slot,
                    released: None,
                    quiet: false,
                    unknown: false,
                });
            }
        }
    }
    pub(super) fn failed_close(&mut self, slot: usize) {
        if let Some(Some(b)) = self.sessions.legacy.get_mut(slot) {
            b.unknown = true;
        }
    }
    // A binding's owner still sends its original RELEASE on drop. If
    // sealing already withdrew it, do not release anything a second time.
    pub(super) fn seal_withdrew(&self, slot: usize, bytes: &[u8]) -> bool {
        let Ok(Some(start)) = tag(bytes) else {
            return false;
        };
        self.sessions.selected == Some(start.generation)
            && self
                .seal()
                .is_some_and(|seal| seal.contains(legacy(start, slot)))
            && self.channels[slot].role == Role::Unbound
    }
    pub(super) fn check_release(&self, slot: usize, bytes: &[u8]) -> Result<(), i64> {
        let expected = self
            .sessions
            .legacy
            .get(slot)
            .copied()
            .flatten()
            .map(|b| b.start);
        if tag(bytes)? != expected {
            return Err(status::DENIED);
        }
        Ok(())
    }
    pub(super) fn released_binding(&mut self, slot: usize) {
        let ticket = self.fs.cycles_begun() + u64::from(self.fs.pending());
        for binding in self
            .sessions
            .legacy
            .iter_mut()
            .flatten()
            .filter(|b| b.primary == slot && b.released.is_none())
        {
            binding.released = Some(ticket);
        }
    }
    pub(super) fn drained(&mut self, slot: usize) {
        if let Some(Some(binding)) = self.sessions.legacy.get_mut(slot) {
            binding.quiet = true;
        }
        self.advance_releases();
    }
    pub(super) fn advance_releases(&mut self) {
        let completed = self.fs.cycles_completed();
        for (slot, row) in self.sessions.legacy.iter_mut().enumerate() {
            let Some(b) = row else {
                continue;
            };
            if b.unknown
                || !b.quiet
                || b.released.is_none_or(|ticket| ticket > completed)
                || self.fs.poisoned()
            {
                continue;
            }
            if let Some(seal) = self.sessions.sealed.as_mut() {
                seal.confirm(legacy(b.start, slot));
            }
            *row = None;
        }
    }
    pub fn seal_legacy(&mut self, fence: Record) -> Result<(), i64> {
        let mut seal = self.begin_seal(fence, false)?;
        if self.sessions.last >= fence.request.id {
            return Err(status::DENIED);
        }
        let mut release = Vec::new();
        for (slot, binding) in self.sessions.legacy.iter().enumerate() {
            let Some(b) = binding else {
                continue;
            };
            if b.start.generation != fence.request.generation || b.start.id >= fence.request.id {
                return Err(status::DENIED);
            }
            seal.add(legacy(b.start, slot));
            if slot == b.primary && b.released.is_none() {
                release.push((slot, b.start));
            }
        }
        self.install_seal(seal);
        for (slot, start) in release {
            let mut bytes = [0; 57];
            bytes[0] = slot as u8;
            bytes[1..].copy_from_slice(&start.encode());
            self.deferred(|s| s.release(&mut Reader(&bytes))).0?;
        }
        self.advance_releases();
        Ok(())
    }
}
