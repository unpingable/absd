//! Sealed inventory and one-member receipts. An inventory is frozen by
//! the FSD on its private endpoint, before any of its entries are withdrawn.
//! Never infer completion from absence in a later live census.
use crate::generation::{Frame, Message, Peer, Request, SIZE};
use crate::proto::status::DENIED;
use crate::session::Permit;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Unknown,
    Complete,
}

/// One entry per accounted row or legacy channel. Only the owning FSD
/// paths can insert or complete members. Keep facts after slot reuse.
pub struct Seal {
    fence: Frame,
    entries: Vec<(Message, bool)>,
}
impl Seal {
    pub(crate) fn new(fence: Frame) -> Result<Self, i64> {
        if fence.message != Message::Fence || Frame::decode(&fence.encode()) != Some(fence) {
            return Err(DENIED);
        }
        Ok(Self {
            fence,
            entries: Vec::new(),
        })
    }
    pub(crate) fn add(&mut self, message: Message) {
        self.entries.push((message, false));
    }
    pub(crate) fn confirm(&mut self, message: Message) {
        if let Some((_, done)) = self.entries.iter_mut().find(|(m, _)| *m == message) {
            *done = true;
        }
    }
    pub(crate) fn contains(&self, message: Message) -> bool {
        self.entries.iter().any(|(member, _)| *member == message)
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Replay without consumption. The final record is mandatory even at zero.
    pub fn receipt(&self, index: usize) -> Option<[u8; SIZE]> {
        let message = if index == self.len() && self.entries.iter().all(|(_, done)| *done) {
            Message::Sealed(index as u64)
        } else {
            let (m, done) = self.entries.get(index)?;
            if !done {
                return None;
            }
            *m
        };
        Some(
            Frame {
                message,
                ..self.fence
            }
            .encode(),
        )
    }
}

/// Independent constructor ledger. Start obligations include queued starts
/// with no process or FSD row yet. Neither a dropped ticket nor an FSD
/// acknowledgment constitutes a process observation.
pub struct Ledger {
    fence: Frame,
    starts: Vec<Permit>,
    required: Vec<Message>,
    expected: Option<Vec<(Message, bool)>>,
    complete: bool,
    collecting: Vec<(Message, bool)>,
    count: Option<usize>,
}
impl Ledger {
    pub(crate) fn new(request: Request, peer: Peer) -> Self {
        Self {
            fence: Frame {
                request,
                peer,
                message: Message::Fence,
            },
            starts: Vec::new(),
            required: Vec::new(),
            expected: None,
            complete: false,
            collecting: Vec::new(),
            count: None,
        }
    }
    pub(crate) fn start(
        &mut self,
        permit: Permit,
        grant: Option<crate::session::Grant>,
        slots: &[usize],
    ) -> Result<(), i64> {
        let request = permit.request().ok_or(DENIED)?;
        self.starts.push(permit);
        if let Some(grant) = grant {
            if grant.issuer != self.fence.peer.issuer {
                return Err(DENIED);
            }
            self.required.push(Message::Retired(grant.member));
        }
        for &slot in slots {
            self.required.push(legacy(request, slot));
        }
        Ok(())
    }
    pub fn fence(&self) -> Frame {
        self.fence
    }
    /// Only the constructor calls this, after a definitive abort before
    /// publication or the exact child's settled end. No transport input.
    pub fn process(&mut self, start: &Permit) -> bool {
        let Some(at) = self.starts.iter().position(|r| r.same_start(start)) else {
            return false;
        };
        self.starts.swap_remove(at);
        true
    }
    pub(crate) fn accept(&mut self, bytes: &[u8]) -> bool {
        let Some(frame) = Frame::decode(bytes) else {
            return false;
        };
        if self.complete || frame.request != self.fence.request || frame.peer != self.fence.peer {
            return false;
        }
        let Some(expected) = self.expected.as_mut() else {
            return false;
        };
        if let Message::Sealed(count) = frame.message {
            self.complete =
                count == expected.len() as u64 && expected.iter().all(|(_, done)| *done);
            return self.complete;
        }
        let Some((_, done)) = expected.iter_mut().find(|(m, _)| *m == frame.message) else {
            return false;
        };
        !core::mem::replace(done, true)
    }
    /// Observe exact constructor notifications, including delayed enders.
    pub fn collect_processes(&mut self) {
        self.starts.retain(|permit| !permit.process_done());
    }
    pub fn witnesses(&self) -> (bool, bool) {
        (self.complete, self.starts.is_empty())
    }
    pub fn outcome(&self) -> Outcome {
        if self.complete && self.starts.is_empty() {
            Outcome::Complete
        } else {
            Outcome::Unknown
        }
    }
}

/// One successful BIND per start. Its non-reused request number is also
/// the binding incarnation across the primary slot and its spares.
pub(crate) fn legacy(request: Request, slot: usize) -> Message {
    Message::Released {
        start: request.id,
        slot: slot as u64,
        incarnation: request.id,
    }
}

use crate::lease_service::{Kernel, Registry};
use crate::proto::{self, Reader, op, status};
use crate::{CONTROL, Server};
use absd_fs::Device;

const INVENTORY: u8 = 0;
const RECEIPT: u8 = 1;
pub(crate) const SUCCESSOR: u8 = 2;
/// The owner can leave at most this many unanswered proposals on CONTROL.
pub const SUCCESSOR_ATTEMPTS: usize = 3;

/// CONTROL admission and sequence ownership remain with the serving loop.
/// Retry reads the same immutable cut. One bounded record per exchange.
pub fn control<D: Device, K: Kernel>(
    server: &mut Server<D>,
    registry: Option<&mut Registry<K>>,
    channel: usize,
    body: &[u8],
) -> Result<proto::Frame, i64> {
    if channel != CONTROL {
        return Err(DENIED);
    }
    let mut r = Reader(body);
    if r.u8() != Some(op::SESSION_SEAL) {
        return Err(status::INVALID);
    }
    let action = r.u8().ok_or(status::INVALID)?;
    if action == SUCCESSOR {
        let number = r.u64().ok_or(status::INVALID)?;
        let fence = Frame::decode(r.rest())
            .filter(|f| f.message == Message::Fence)
            .ok_or(status::INVALID)?;
        server.successor(fence, number)?;
        return Ok(proto::Frame::reply(0).u64(number).bytes(&fence.encode()));
    }
    let index = r.u8().ok_or(status::INVALID)? as usize;
    let fence = Frame::decode(r.rest()).ok_or(status::INVALID)?;
    if server.seal().is_none() {
        if action != INVENTORY || index != 0 || fence.message != Message::Fence {
            return Err(status::INVALID);
        }
        match registry {
            Some(registry) => registry.seal(server, fence)?,
            None => server.seal_legacy(fence)?,
        }
    }
    let seal = server.seal().ok_or(status::IO)?;
    reply(seal, fence, action, index)
}

fn reply(seal: &Seal, fence: Frame, action: u8, index: usize) -> Result<proto::Frame, i64> {
    if fence != seal.fence || index > seal.len() {
        return Err(DENIED);
    }
    let record = match action {
        INVENTORY if index == seal.len() => fence.encode(),
        INVENTORY => Frame {
            message: seal.entries[index].0,
            ..fence
        }
        .encode(),
        RECEIPT => seal.receipt(index).ok_or(status::AGAIN)?,
        _ => return Err(status::INVALID),
    };
    Ok(proto::Frame::reply(0)
        .u8(action)
        .u8(index as u8)
        .u8(seal.len() as u8)
        .bytes(&record))
}

impl Ledger {
    /// Test adapter for a frozen cut. Exercise the production reply
    /// encoder and consumer without borrowing the registry during polling.
    #[cfg(test)]
    pub(crate) fn inventory(&mut self, seal: &Seal) -> bool {
        for index in 0..=seal.len() {
            let Ok(frame) = reply(seal, self.fence, INVENTORY, index) else {
                return false;
            };
            let bytes = frame.finish();
            let mut r = Reader(&bytes[proto::HEADER..bytes.len() - proto::TRAILER]);
            if self
                .step(|_| Ok((r.i64().unwrap(), r.rest().to_vec())))
                .is_err()
            {
                return false;
            }
        }
        true
    }
    fn cursor(&self) -> (u8, usize) {
        match &self.expected {
            None => (INVENTORY, self.collecting.len()),
            Some(entries) => (
                RECEIPT,
                entries
                    .iter()
                    .position(|(_, done)| !*done)
                    .unwrap_or(entries.len()),
            ),
        }
    }
    /// Caller supplies one bounded exchange on the existing private channel.
    /// A lost or mismatched response advances nothing. Retry the same index.
    pub fn step(
        &mut self,
        exchange: impl FnOnce(proto::Frame) -> Result<(i64, Vec<u8>), i64>,
    ) -> Result<Outcome, i64> {
        if self.complete {
            return Ok(self.outcome());
        }
        let (action, index) = self.cursor();
        let request = proto::Frame::request(op::SESSION_SEAL)
            .u8(action)
            .u8(index as u8)
            .bytes(&self.fence.encode());
        let (status, bytes) = exchange(request)?;
        if status != 0 {
            return Err(status);
        }
        let mut r = Reader(&bytes);
        if r.u8() != Some(action) || r.u8() != Some(index as u8) {
            return Err(DENIED);
        }
        let count = r.u8().ok_or(status::INVALID)? as usize;
        if index > count || self.count.is_some_and(|expected| expected != count) {
            return Err(DENIED);
        }
        let bytes = r.rest();
        let record = Frame::decode(bytes).ok_or(status::INVALID)?;
        if record.request != self.fence.request || record.peer != self.fence.peer {
            return Err(DENIED);
        }
        if action == INVENTORY {
            if index == count {
                if record != self.fence
                    || self
                        .required
                        .iter()
                        .any(|m| !self.collecting.contains(&(*m, false)))
                {
                    return Err(DENIED);
                }
                self.expected = Some(core::mem::take(&mut self.collecting));
            } else {
                let start = match record.message {
                    Message::Retired(member) => member.start,
                    Message::Released {
                        start, incarnation, ..
                    } if start == incarnation => start,
                    _ => return Err(DENIED),
                };
                if start >= self.fence.request.id
                    || self.collecting.contains(&(record.message, false))
                {
                    return Err(DENIED);
                }
                self.collecting.push((record.message, false));
            }
            self.count = Some(count);
        } else if self
            .expected
            .as_ref()
            .and_then(|entries| entries.get(index))
            .is_some_and(|(m, _)| *m != record.message)
            || !self.accept(bytes)
        {
            return Err(DENIED);
        }
        Ok(self.outcome())
    }
}
