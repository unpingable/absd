//! In-place replacement of CONTROL's transport (lane fsd-release-20261120,
//! `RELEASE-CONTRACT.md` sections 2.2, 3.3 and 3.4).
//!
//! In the accounted profile sshd's one file-server channel is CONTROL. A
//! second control-class pair, the standby, is provisioned by init. When the
//! primary's framing is lost (a malformed frame, a failed reply write, or a
//! client whose exact conversation fenced or never got its reply), the
//! standby's holder sends `REBIND`. The CONTROL client record (mounts,
//! opens) is kept: only the transport changes. The reply says exactly which
//! CONTROL request executed last and what its reply was, so the client can
//! settle its pending request as reconciled or never executed.
//!
//! Pure state: the serving loop owns the pipes and calls these methods at
//! its single dispatch boundary. Holding the standby pair is the authority
//! (capability, not a kernel-attested PID); the PID half of a sequence word
//! is a consistency check only.
use alloc::vec::Vec;

use crate::proto::{self, Frame, Reader, status};

/// Refused without effect (the frame never entered a handler).
pub const REFUSED: i64 = -116;
/// A client request settled by REBIND as never executed (`Resolution::NotExecuted`),
/// as the runtime reports it to the request's owner.
pub const NOT_EXECUTED: i64 = -140;
/// A REBIND reply the client cannot reconcile with its own record (another
/// generation): the client latches refused (`Resolution::Contradiction`).
pub const CONTRADICTION: i64 = -141;

/// Why fsd fenced the primary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fence {
    /// A frame on CONTROL failed exact framing.
    Malformed,
    /// A reply write on CONTROL failed.
    ReplyWrite,
    /// The latched PID disagrees with the kernel-verified root constructor.
    Identity,
}
impl Fence {
    pub fn name(self) -> &'static str {
        match self {
            Fence::Malformed => "malformed",
            Fence::ReplyWrite => "reply-write",
            Fence::Identity => "identity",
        }
    }
}

/// The non-primary pair's state. The primary is `primary_gen`, possibly
/// fenced; there is no other state (contract 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Other {
    Standby(u64),
    Retiring(u64),
}

/// What a successful `REBIND` reports (wire order in [`RebindReply`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebindReply {
    pub old_gen: u64,
    pub new_gen: u64,
    /// Seq word of the last CONTROL frame that entered a handler; 0: none.
    pub executed_through: u64,
    /// That frame's whole stamped reply; empty when none.
    pub last_reply: Vec<u8>,
    /// Seq words of whole frames taken off the old transport, never dispatched.
    pub not_executed: Vec<u64>,
    /// Bytes of an incomplete frame dropped from the old transport.
    pub partial_dropped: u64,
    /// Exact counts of what the fenced primary dropped before this REBIND:
    /// whole frames (none was dispatched: nothing is from a fenced
    /// transport) and bytes that were no whole frame.
    pub fenced_frames: u64,
    pub fenced_bytes: u64,
    /// Handle numbers in CONTROL's open table.
    pub opens: Vec<u64>,
    /// Root-sourced registry rows: (token, reference row, stage).
    pub root_rows: Vec<CustodyRow>,
}

/// One root-sourced lease row still in fsd custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodyRow {
    pub token: u64,
    pub row: u64,
    /// 0 installing, 1 finished (served or awaiting commit), 2 ending.
    pub stage: u8,
}

/// Most entries a REBIND reply lists. Never truncated: a REBIND whose old
/// inbox holds more undispatched whole frames is refused `BUSY`
/// ([`Control::rebind_fits`]).
pub const MAX_LIST: usize = 64;

impl RebindReply {
    pub fn payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for word in [self.old_gen, self.new_gen, self.executed_through, self.partial_dropped, self.fenced_frames, self.fenced_bytes] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&(self.last_reply.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.last_reply);
        out.extend_from_slice(&(self.not_executed.len() as u16).to_le_bytes());
        for seq in &self.not_executed {
            out.extend_from_slice(&seq.to_le_bytes());
        }
        out.extend_from_slice(&(self.opens.len() as u16).to_le_bytes());
        for handle in &self.opens {
            out.extend_from_slice(&handle.to_le_bytes());
        }
        encode_rows(&mut out, &self.root_rows);
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, i64> {
        let mut reader = Reader(bytes);
        let mut word = || reader.u64().ok_or(status::INVALID);
        let (old_gen, new_gen, executed_through, partial_dropped, fenced_frames, fenced_bytes) =
            (word()?, word()?, word()?, word()?, word()?, word()?);
        let length = reader.u32().ok_or(status::INVALID)? as usize;
        if length > proto::MAX_FRAME {
            return Err(status::INVALID);
        }
        let last_reply = reader.take(length).ok_or(status::INVALID)?.to_vec();
        let not_executed = words(&mut reader)?;
        let opens = words(&mut reader)?;
        let root_rows = decode_rows(&mut reader)?;
        if !reader.0.is_empty() || new_gen == 0 || old_gen == new_gen {
            return Err(status::INVALID);
        }
        Ok(Self { old_gen, new_gen, executed_through, last_reply, not_executed, partial_dropped, fenced_frames, fenced_bytes, opens, root_rows })
    }
}

fn words(reader: &mut Reader) -> Result<Vec<u64>, i64> {
    let count = reader.u16().ok_or(status::INVALID)? as usize;
    if count > MAX_LIST {
        return Err(status::INVALID);
    }
    (0..count).map(|_| reader.u64().ok_or(status::INVALID)).collect()
}

pub fn encode_rows(out: &mut Vec<u8>, rows: &[CustodyRow]) {
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    for row in rows {
        out.extend_from_slice(&row.token.to_le_bytes());
        out.extend_from_slice(&row.row.to_le_bytes());
        out.push(row.stage);
    }
}

pub fn decode_rows(reader: &mut Reader) -> Result<Vec<CustodyRow>, i64> {
    let count = reader.u16().ok_or(status::INVALID)? as usize;
    if count > MAX_LIST {
        return Err(status::INVALID);
    }
    (0..count)
        .map(|_| {
            Ok(CustodyRow {
                token: reader.u64().ok_or(status::INVALID)?,
                row: reader.u64().ok_or(status::INVALID)?,
                stage: reader.u8().ok_or(status::INVALID)?,
            })
        })
        .collect()
}

/// Builds a `REBIND{old_gen}` request for the transport to stamp.
pub fn rebind_frame(old_gen: u64) -> Frame {
    Frame::request(proto::op::REBIND).u64(old_gen)
}
pub fn rebind_request(old_gen: u64) -> Vec<u8> {
    rebind_frame(old_gen).finish()
}

/// Builds a `RECYCLE{retiring_gen}` request for the transport to stamp.
pub fn recycle_frame(generation: u64) -> Frame {
    Frame::request(proto::op::RECYCLE).u64(generation)
}
pub fn recycle_request(generation: u64) -> Vec<u8> {
    recycle_frame(generation).finish()
}

/// The logical CONTROL record's transport custody.
#[derive(Debug)]
pub struct Control {
    /// None: no standby was provisioned; nothing can rebind or recycle.
    standby: Option<usize>,
    primary_gen: u64,
    fenced: Option<Fence>,
    other: Other,
    max_gen: u64,
    /// PID half of the first admitted CONTROL frame.
    pid: Option<u64>,
    executed_through: u64,
    last_reply: Option<Vec<u8>>,
    /// Exact counts dropped from the fenced primary since its fence.
    fenced_frames: u64,
    fenced_bytes: u64,
    /// The counts the last successful REBIND reported.
    closed_fence: (u64, u64),
}

impl Control {
    /// `standby`: the serving loop's index of the standby pair. The primary
    /// is always [`crate::CONTROL`]; a rebind swaps the pairs' places.
    pub fn new(standby: Option<usize>) -> Self {
        let other = if standby.is_some() { Other::Standby(2) } else { Other::Retiring(2) };
        Self { standby, primary_gen: 1, fenced: None, other, max_gen: 2, pid: None, executed_through: 0, last_reply: None, fenced_frames: 0, fenced_bytes: 0, closed_fence: (0, 0) }
    }
    /// The loop index that holds the standby or retiring pair.
    pub fn owns(&self, channel: usize) -> bool {
        self.standby == Some(channel)
    }
    pub fn standby_index(&self) -> Option<usize> {
        self.standby
    }
    pub fn other(&self) -> Other {
        self.other
    }
    pub fn primary_gen(&self) -> u64 {
        self.primary_gen
    }
    pub fn fenced(&self) -> Option<Fence> {
        self.fenced
    }
    pub fn executed_through(&self) -> u64 {
        self.executed_through
    }
    pub fn last_reply(&self) -> Option<&[u8]> {
        self.last_reply.as_deref()
    }

    /// Whether a frame with this sequence word may enter a handler on the
    /// primary: its PID half is CONTROL's (latched on the first admitted
    /// frame) and it is later than everything executed. A refused frame
    /// never enters a handler and is not recorded.
    pub fn admit(&mut self, seq: u64) -> Result<(), i64> {
        self.admissible(seq)?;
        self.pid.get_or_insert(seq >> 32);
        Ok(())
    }
    /// [`Control::admit`]'s check without latching anything.
    fn admissible(&self, seq: u64) -> Result<(), i64> {
        let pid = seq >> 32;
        if pid == 0 || self.pid.is_some_and(|known| known != pid) || seq <= self.executed_through {
            return Err(REFUSED);
        }
        Ok(())
    }

    /// Whether a frame taken whole from the standby is a valid REBIND,
    /// without changing anything: the right op, this primary's generation,
    /// the holder counts, and an admissible seq word. The loop checks this
    /// before any capacity refusal, so an invalid frame is always refused
    /// -116 and retires the pair; only a valid REBIND may be refused BUSY.
    pub fn rebind_valid(&self, seq: u64, body: &[u8], holders_ok: bool) -> Result<(u64, u64), i64> {
        let Other::Standby(standby_gen) = self.other else { return Err(REFUSED) };
        let mut reader = Reader(body);
        if reader.u8() != Some(proto::op::REBIND) {
            return Err(REFUSED);
        }
        let old_gen = reader.u64().ok_or(REFUSED)?;
        if !reader.0.is_empty() || old_gen != self.primary_gen || !holders_ok {
            return Err(REFUSED);
        }
        self.admissible(seq)?;
        Ok((old_gen, standby_gen))
    }

    /// Invariant D: called in the same serial step that produced the reply
    /// of a frame that entered a handler (whatever its status), before any
    /// later dispatch or REBIND. `reply` is the whole stamped frame.
    pub fn record(&mut self, seq: u64, reply: &[u8]) {
        debug_assert!(seq > self.executed_through);
        self.executed_through = seq;
        self.last_reply = Some(reply.to_vec());
    }

    /// The kernel names the root constructor of a reservation CONTROL made.
    /// Disagreement with the latched PID fences the primary.
    pub fn confirm_constructor(&mut self, constructor: u64) -> bool {
        if self.pid.is_some_and(|pid| pid != constructor) {
            self.fence(Fence::Identity);
            return false;
        }
        true
    }

    /// Account for what a fenced primary drops, exactly (whole frames and
    /// other bytes); the next REBIND reports it.
    pub fn fenced_dropped(&mut self, frames: u64, bytes: u64) {
        self.fenced_frames += frames;
        self.fenced_bytes += bytes;
    }
    pub fn fenced_counts(&self) -> (u64, u64) {
        (self.fenced_frames, self.fenced_bytes)
    }
    /// The fenced counts a successful `rebind` just closed (it resets them).
    pub fn fenced_counts_before_rebind(&self) -> (u64, u64) {
        self.closed_fence
    }
    /// Whether the old transport's undispatched whole frames can be listed
    /// exactly. The serving loop stops reading a channel once a whole frame
    /// is at the head of its inbox, reads at most 256 bytes at a time, and no
    /// frame is shorter than 25 bytes, so at most 11 can be there. A larger
    /// count is refused `BUSY` with no effect, never truncated; the client
    /// retries, because a fenced primary's inbox is drained (and counted)
    /// every visit and a live primary's frames are dispatched in turn.
    pub fn rebind_fits(undispatched: usize) -> bool {
        undispatched <= MAX_LIST
    }

    /// Stop dispatching from the primary. Returns true the first time.
    pub fn fence(&mut self, reason: Fence) -> bool {
        if self.fenced.is_some() {
            return false;
        }
        self.fenced = Some(reason);
        true
    }

    /// The first frame on the standby was not a valid `REBIND`: the pair
    /// becomes `Retiring` and is recovered only by `RECYCLE`.
    pub fn standby_invalid(&mut self) {
        if let Other::Standby(generation) = self.other {
            self.other = Other::Retiring(generation);
        }
    }

    /// Validates a `REBIND` taken as a whole frame from the standby pair
    /// and, if valid, swaps generations: the standby becomes primary and the
    /// old primary `Retiring`. `holders_ok`: the standby has exactly one
    /// request writer and one reply reader besides fsd. Any refusal makes
    /// the standby `Retiring`. Returns `(old_gen, new_gen, executed_through,
    /// last_reply)` as they stood before this REBIND; the caller records the
    /// REBIND's own reply afterwards.
    pub fn rebind(&mut self, seq: u64, body: &[u8], holders_ok: bool) -> Result<(u64, u64, u64, Vec<u8>), i64> {
        let result = self.rebind_valid(seq, body, holders_ok).and_then(|gens| self.admit(seq).map(|()| gens));
        let (old_gen, new_gen) = match result {
            Ok(gens) => gens,
            Err(code) => {
                self.standby_invalid();
                return Err(code);
            }
        };
        let before = (old_gen, new_gen, self.executed_through, self.last_reply.clone().unwrap_or_default());
        self.primary_gen = new_gen;
        self.other = Other::Retiring(old_gen);
        self.fenced = None;
        self.closed_fence = (self.fenced_frames, self.fenced_bytes);
        (self.fenced_frames, self.fenced_bytes) = (0, 0);
        Ok(before)
    }

    /// `RECYCLE{generation}` on the primary: the retiring pair becomes the standby
    /// with a fresh generation when `quiescent` (no bytes either way, only
    /// the one client and fsd hold it, fsd's buffers for it empty).
    pub fn recycle(&mut self, body: &[u8], quiescent: bool) -> Result<u64, i64> {
        let mut reader = Reader(body);
        if reader.u8() != Some(proto::op::RECYCLE) {
            return Err(status::INVALID);
        }
        let generation = reader.u64().ok_or(status::INVALID)?;
        if !reader.0.is_empty() || self.standby.is_none() || self.other != Other::Retiring(generation) {
            return Err(REFUSED);
        }
        if !quiescent {
            return Err(status::BUSY);
        }
        self.max_gen += 1;
        self.other = Other::Standby(self.max_gen);
        Ok(self.max_gen)
    }
}

/// How the client settles its pending conversation from a REBIND report
/// (contract 2.3).
#[derive(Debug, PartialEq, Eq)]
pub enum Resolution {
    /// No conversation was pending.
    Clean,
    /// The pending request executed; this is its reply (status, payload).
    Reconciled(i64, Vec<u8>),
    /// The pending request never entered a handler and never will.
    NotExecuted,
    /// The report contradicts the client's own record.
    Contradiction,
}

/// `pending`: the client's pending seq, if any.
pub fn resolve(pending: Option<u64>, report: &RebindReply) -> Resolution {
    let Some(seq) = pending else { return Resolution::Clean };
    if report.executed_through != 0 && report.executed_through >> 32 != seq >> 32 {
        return Resolution::Contradiction;
    }
    if seq == report.executed_through {
        let mut inbox = crate::Inbox::new();
        inbox.push(&report.last_reply);
        return match inbox.take_exact() {
            Ok(crate::Taken::Frame { seq: found, body }) if found == seq && body.len() >= 8 && inbox.is_empty() => {
                Resolution::Reconciled(i64::from_le_bytes(body[..8].try_into().unwrap()), body[8..].to_vec())
            }
            _ => Resolution::Contradiction,
        };
    }
    if seq > report.executed_through {
        return Resolution::NotExecuted;
    }
    Resolution::Contradiction
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
