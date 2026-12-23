//! Private served-owner v1. Fixed little-endian records, no native layout.
//! The receiver supplies the trusted endpoint and child from its spawn record.
//! Decoded numbers never authorize a send, process operation or lease.
use crate::lease_status::Reservation;

#[derive(Default)]
pub struct Counter(u64);
impl Counter {
    pub fn issue(&mut self) -> Option<u64> {
        self.0 = self.0.checked_add(1)?;
        Some(self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generation {
    pub boot: [u8; 32],
    pub service: u64,
    pub number: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub generation: Generation,
    pub id: u64,
}
impl Request {
    pub fn encode(self) -> [u8; 56] {
        let mut bytes = [0; 56];
        bytes[..32].copy_from_slice(&self.generation.boot);
        put(
            &mut bytes[32..],
            &[self.generation.service, self.generation.number, self.id],
        );
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 56 {
            return None;
        }
        let boot = bytes[..32].try_into().ok()?;
        let [service, number, id] = words(&bytes[32..]);
        if boot == [0; 32] || [service, number, id].contains(&0) {
            return None;
        }
        Some(Self {
            generation: Generation {
                boot,
                service,
                number,
            },
            id,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub endpoint: u64,
    pub handle: u64,
    pub pid: u64,
    pub issuer: [u64; 2],
}

/// Constructor and issuer are (process, issue). Account and reservation
/// are (slot, issue). Descendants retain the root's constructor and start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub start: u64,
    pub constructor: [u64; 2],
    pub account: [u64; 2],
    pub root: u64,
    pub process: u64,
    pub reference: Reservation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    Reserve,
    Commit,
    Cancel,
    Fence,
    Retired(Member),
    Sealed(u64),
    Ready,
    Notice {
        reason: u64,
        count: u64,
    },
    Started(Member),
    Released {
        start: u64,
        slot: u64,
        incarnation: u64,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    pub request: Request,
    pub peer: Peer,
    pub message: Message,
}
pub const SIZE: usize = 176;
fn put(bytes: &mut [u8], values: &[u64]) {
    for (chunk, value) in bytes.chunks_exact_mut(8).zip(values) {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
}
fn words<const N: usize>(bytes: &[u8]) -> [u64; N] {
    core::array::from_fn(|i| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap()))
}
impl Frame {
    pub fn encode(self) -> [u8; SIZE] {
        use Message::*;
        let mut bytes = [0; SIZE];
        bytes[..5].copy_from_slice(b"SGEN\x01");
        bytes[8..64].copy_from_slice(&self.request.encode());
        let Peer {
            endpoint,
            handle,
            pid,
            issuer: [issuer, issue],
        } = self.peer;
        put(&mut bytes[64..104], &[endpoint, handle, pid, issuer, issue]);
        let data = &mut bytes[104..];
        bytes[5] = match self.message {
            Reserve => 1,
            Commit => 2,
            Cancel => 3,
            Fence => 4,
            Retired(m) | Started(m) => {
                let [slot, issue] = m.reference.words();
                put(
                    data,
                    &[
                        m.start,
                        m.constructor[0],
                        m.constructor[1],
                        m.account[0],
                        m.account[1],
                        m.root,
                        m.process,
                        slot,
                        issue,
                    ],
                );
                if matches!(self.message, Retired(_)) {
                    5
                } else {
                    9
                }
            }
            Sealed(count) => {
                put(data, &[count]);
                6
            }
            Ready => 7,
            Notice { reason, count } => {
                put(data, &[reason, count]);
                8
            }
            Released {
                start,
                slot,
                incarnation,
            } => {
                put(data, &[start, slot, incarnation]);
                10
            }
        };
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        use Message::*;
        if bytes.len() != SIZE || &bytes[..5] != b"SGEN\x01" {
            return None;
        }
        let request = Request::decode(&bytes[8..64])?;
        let [endpoint, handle, pid, issuer, issue] = words(&bytes[64..104]);
        if [endpoint, handle, pid, issuer, issue].contains(&0) {
            return None;
        }
        let peer = Peer {
            endpoint,
            handle,
            pid,
            issuer: [issuer, issue],
        };
        let [a, b, c, d, e, f, g, h, i] = words(&bytes[104..]);
        let message = match bytes[5] {
            1 => Reserve,
            2 => Commit,
            3 => Cancel,
            4 => Fence,
            5 | 9 if d < 6 && ![a, b, c, e, f, g].contains(&0) => {
                let m = Member {
                    start: a,
                    constructor: [b, c],
                    account: [d, e],
                    root: f,
                    process: g,
                    reference: Reservation::from_words([h, i]).ok()?,
                };
                if bytes[5] == 5 {
                    Retired(m)
                } else {
                    Started(m)
                }
            }
            6 => Sealed(a),
            7 => Ready,
            8 if a != 0 => Notice {
                reason: a,
                count: b,
            },
            10 if a != 0 && (1..=255).contains(&b) && c != 0 => Released {
                start: a,
                slot: b,
                incarnation: c,
            },
            _ => return None,
        };
        let result = Self {
            request,
            peer,
            message,
        };
        // Refuse reserved bits and nonzero tails even on short variants.
        (result.encode() == bytes).then_some(result)
    }
}

/// A one-use exact reply expectation held by the endpoint owner.
pub struct Expected(Option<Frame>);
impl Expected {
    pub fn new(frame: Frame) -> Self {
        Self(Some(frame))
    }
    pub fn fence(&mut self) {
        self.0 = None;
    }
    pub fn accept(&mut self, bytes: &[u8]) -> bool {
        if self.0.is_none() || Frame::decode(bytes) != self.0 {
            return false;
        }
        self.fence();
        true
    }
}
#[cfg(test)]
mod tests;
