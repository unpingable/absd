//! Delimited frames for a channel that outlives its holders.
//!
//! init gives every logd generation the same logger pipe pair. A generation
//! that dies after reading part of a reply, or writing part of a request,
//! leaves a piece of a frame in the pipe, and no reader of plain frames can
//! find the next boundary: the leftover is payload, and a payload can hold
//! header-like bytes or a whole valid-looking frame. So on that channel
//! each frame, in both directions, is written as
//!
//! ```text
//! 0x00  stuffed(frame)  0x00
//! ```
//!
//! where `stuffed` is consistent-overhead byte stuffing: it contains no
//! zero byte. A zero on the wire is therefore always a frame boundary,
//! whatever the frames carry.
//!
//! The server reads requests with [`Requests`]. A client reads replies
//! with [`Deframer`]:
//!
//! A reader that has not yet seen a boundary ([`Deframer::new`]: a new
//! incarnation) discards bytes up to the first one, counted: they can only
//! be what an earlier holder left of a frame it had begun to read. From
//! then on every run between boundaries must unstuff to exactly one whole
//! frame that passes its check, or the channel is malformed (`-74`), as
//! before. The leading zero is what lets a reader on a clean pipe tell its
//! own first reply from such a leftover; the trailing one completes a
//! frame without waiting for the next.
use alloc::vec::Vec;

use crate::{Inbox, proto};

const MALFORMED: i64 = -74;
/// Who speaks delimited frames: the process init starts under this name
/// with the private conversation (`runtime/src/lib.rs`). The server
/// delimits its private logger channel in the lease profile
/// (`ssh/src/fsd_server.rs`); init selects both together, by one build
/// setting. A disagreement refuses the logger's VERSION and nothing else.
pub const LOGGER: &[u8] = b"logd";
/// The byte that never occurs inside a stuffed frame.
pub const DELIMITER: u8 = 0;
/// Most stuffed bytes of one frame: one code byte per 254, and one more.
pub const MAX_STUFFED: usize = proto::MAX_FRAME + proto::MAX_FRAME / 254 + 2;

/// `frame` as the delimited channel carries it.
pub fn encode(frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(frame.len() + frame.len() / 254 + 4);
    out.push(DELIMITER);
    let mut code_at = out.len();
    out.push(1);
    for &byte in frame {
        if byte != 0 {
            out.push(byte);
            out[code_at] += 1;
            if out[code_at] != 0xff {
                continue;
            }
        }
        code_at = out.len();
        out.push(1);
    }
    out.push(DELIMITER);
    out
}

/// The reading end of a delimited channel, for one incarnation.
#[derive(Debug)]
pub struct Deframer {
    /// A boundary has been seen: what follows is frame-aligned.
    synced: bool,
    /// Bytes discarded before the first boundary.
    tail: u64,
    /// The frame being unstuffed.
    frame: Vec<u8>,
    /// Stuffed bytes since the last boundary.
    stuffed: u64,
    /// Data bytes left in the current block.
    block: u8,
    /// The current block stands for a zero if another block follows it.
    zero: bool,
    /// The run since the last boundary can no longer be a frame.
    damaged: bool,
}

/// What one byte completed.
enum Step {
    Nothing,
    /// One whole verified frame, handed to the inbox: its sequence word.
    Frame(u64),
    /// A run between two boundaries that was no frame: its stuffed bytes.
    Damage(u64),
}

impl Default for Deframer {
    fn default() -> Self {
        Self::new()
    }
}

impl Deframer {
    pub const fn new() -> Self {
        Self { synced: false, tail: 0, frame: Vec::new(), stuffed: 0, block: 0, zero: false, damaged: false }
    }

    /// Bytes an earlier holder left of a frame it had begun to read,
    /// discarded at this reader's first boundary; `None` before that
    /// boundary or when it was the first byte read.
    pub fn tail(&self) -> Option<u64> {
        (self.synced && self.tail != 0).then_some(self.tail)
    }

    /// Bytes read from the pipe. Each whole verified frame they complete
    /// is handed to `inbox`, in order. A run that is no frame is refused.
    pub fn push(&mut self, bytes: &[u8], inbox: &mut Inbox) -> Result<(), i64> {
        for &byte in bytes {
            if !self.synced {
                if byte == DELIMITER {
                    self.synced = true;
                } else {
                    // Longer than any frame: not the rest of one.
                    self.tail += 1;
                    if self.tail > MAX_STUFFED as u64 {
                        return Err(MALFORMED);
                    }
                }
                continue;
            }
            // Refused as soon as it is certain, not at the next boundary.
            if matches!(self.step(byte, inbox), Step::Damage(_)) || self.damaged {
                return Err(MALFORMED);
            }
        }
        Ok(())
    }

    fn step(&mut self, byte: u8, inbox: &mut Inbox) -> Step {
        if byte == DELIMITER {
            return self.boundary(inbox);
        }
        self.stuffed += 1;
        if self.damaged {
            return Step::Nothing;
        }
        if self.stuffed > MAX_STUFFED as u64 {
            self.damaged = true;
        } else if self.block == 0 {
            if self.zero {
                self.data(0);
            }
            self.block = byte - 1;
            self.zero = byte != 0xff;
        } else {
            self.block -= 1;
            self.data(byte);
        }
        Step::Nothing
    }

    fn data(&mut self, byte: u8) {
        if self.frame.len() == proto::MAX_FRAME {
            self.damaged = true;
            return;
        }
        // Grow to exactly what the header announces, like `Inbox::push`.
        if self.frame.len() == self.frame.capacity() {
            let want = match proto::parse_header(&self.frame) {
                Some((length, _)) => proto::HEADER + length + proto::TRAILER,
                None => proto::HEADER,
            };
            self.frame.reserve_exact(want.saturating_sub(self.frame.len()).max(1));
        }
        self.frame.push(byte);
    }

    /// A boundary: nothing since the last one, exactly one whole frame, or
    /// a run that was none.
    fn boundary(&mut self, inbox: &mut Inbox) -> Step {
        let stuffed = core::mem::take(&mut self.stuffed);
        let whole = !core::mem::take(&mut self.damaged) && self.block == 0 && proto::verify(&self.frame);
        self.block = 0;
        self.zero = false;
        if stuffed == 0 {
            return Step::Nothing;
        }
        let frame = core::mem::take(&mut self.frame);
        if !whole {
            return Step::Damage(stuffed);
        }
        let seq = proto::parse_header(&frame).map_or(0, |(_, seq)| seq);
        inbox.push_frame(frame);
        Step::Frame(seq)
    }
}

/// The server's reading end of a delimited channel: requests arrive as
/// replies leave. Nothing a client writes can stop the server. A run
/// between two boundaries that is no whole verified frame is dropped and
/// counted, never parsed, and the next whole verified request is served,
/// whoever sends it: what a dead holder left of a request it had begun to
/// write costs its successor nothing. The channel's one client is a
/// trusted system service and damage is what its crash leaves; a sequence
/// word's PID half is unauthenticated, so it is reported and never used
/// to refuse a sender.
#[derive(Debug)]
pub struct Requests {
    reader: Deframer,
    /// The PID the last whole request claimed.
    claimed: Option<u64>,
    /// Damaged runs, their stuffed bytes, and the PID the last whole
    /// request before the latest one claimed; not yet reported.
    damage: (u64, u64, Option<u64>),
}

impl Default for Requests {
    fn default() -> Self {
        Self::new()
    }
}

impl Requests {
    pub fn new() -> Self {
        Self { reader: Deframer { synced: true, ..Deframer::new() }, claimed: None, damage: (0, 0, None) }
    }

    /// Bytes read from the request pipe; whole frames go to `inbox`.
    pub fn push(&mut self, bytes: &[u8], inbox: &mut Inbox) {
        for &byte in bytes {
            match self.reader.step(byte, inbox) {
                Step::Nothing => {}
                Step::Damage(stuffed) => {
                    self.damage.0 += 1;
                    self.damage.1 += stuffed;
                    self.damage.2 = self.claimed;
                }
                Step::Frame(seq) => self.claimed = Some(seq >> 32),
            }
        }
    }

    /// Damaged runs, their bytes, and the PID claimed by the last whole
    /// request before the latest (unauthenticated), since the last call.
    pub fn take_damage(&mut self) -> Option<(u64, u64, Option<u64>)> {
        let damage = core::mem::take(&mut self.damage);
        (damage.0 != 0).then_some(damage)
    }
}

#[cfg(test)]
#[path = "delimit_tests.rs"]
mod tests;
