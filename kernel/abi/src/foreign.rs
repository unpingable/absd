use crate::syscall::{FOREIGN_WIRE_VERSION, PERSONALITY_LINUX};

pub const FOREIGN_PAYLOAD_BYTES: usize = 256;
pub const FOREIGN_REQUEST_BYTES: usize = 13 * 8 + FOREIGN_PAYLOAD_BYTES;
pub const FOREIGN_REPLY_BYTES: usize = 6 * 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForeignDecodeError {
    Length,
    Version,
    Personality,
    Identity,
    PayloadLength,
    TrailingData,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignRequest {
    pub pid: u64,
    pub incarnation: u64,
    pub request_id: u64,
    pub number: u64,
    pub args: [u64; 6],
    pub payload_len: u64,
    pub payload: [u8; FOREIGN_PAYLOAD_BYTES],
}

impl ForeignRequest {
    pub const fn new(
        pid: u64,
        incarnation: u64,
        request_id: u64,
        number: u64,
        args: [u64; 6],
    ) -> Self {
        Self {
            pid,
            incarnation,
            request_id,
            number,
            args,
            payload_len: 0,
            payload: [0; FOREIGN_PAYLOAD_BYTES],
        }
    }

    pub fn set_payload(&mut self, payload: &[u8]) -> Result<(), ForeignDecodeError> {
        if payload.len() > FOREIGN_PAYLOAD_BYTES {
            return Err(ForeignDecodeError::PayloadLength);
        }
        self.payload = [0; FOREIGN_PAYLOAD_BYTES];
        self.payload[..payload.len()].copy_from_slice(payload);
        self.payload_len = payload.len() as u64;
        Ok(())
    }

    pub const fn args(&self) -> &[u64; 6] {
        &self.args
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload[..self.payload_len as usize]
    }

    pub fn to_bytes(self) -> [u8; FOREIGN_REQUEST_BYTES] {
        let mut bytes = [0; FOREIGN_REQUEST_BYTES];
        let words = [
            FOREIGN_WIRE_VERSION,
            PERSONALITY_LINUX,
            self.pid,
            self.incarnation,
            self.request_id,
            self.number,
            self.args[0],
            self.args[1],
            self.args[2],
            self.args[3],
            self.args[4],
            self.args[5],
            self.payload_len,
        ];
        for (index, word) in words.iter().enumerate() {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes[13 * 8..].copy_from_slice(&self.payload);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ForeignDecodeError> {
        if bytes.len() != FOREIGN_REQUEST_BYTES {
            return Err(ForeignDecodeError::Length);
        }
        let mut words = [0u64; 13];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap());
        }
        if words[0] != FOREIGN_WIRE_VERSION {
            return Err(ForeignDecodeError::Version);
        }
        if words[1] != PERSONALITY_LINUX {
            return Err(ForeignDecodeError::Personality);
        }
        if words[2] == 0 || words[3] == 0 || words[4] == 0 {
            return Err(ForeignDecodeError::Identity);
        }
        if words[12] > FOREIGN_PAYLOAD_BYTES as u64 {
            return Err(ForeignDecodeError::PayloadLength);
        }
        if bytes[13 * 8 + words[12] as usize..]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(ForeignDecodeError::TrailingData);
        }
        let mut request = Self::new(
            words[2],
            words[3],
            words[4],
            words[5],
            [words[6], words[7], words[8], words[9], words[10], words[11]],
        );
        request.set_payload(&bytes[13 * 8..13 * 8 + words[12] as usize])?;
        Ok(request)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignReply {
    pub personality: u64,
    pub pid: u64,
    pub incarnation: u64,
    pub request_id: u64,
    pub result: u64,
}

impl ForeignReply {
    pub const fn for_request(request: &ForeignRequest, result: u64) -> Self {
        Self {
            personality: PERSONALITY_LINUX,
            pid: request.pid,
            incarnation: request.incarnation,
            request_id: request.request_id,
            result,
        }
    }

    pub const fn result(&self) -> u64 {
        self.result
    }

    pub fn to_bytes(self) -> [u8; FOREIGN_REPLY_BYTES] {
        let mut bytes = [0; FOREIGN_REPLY_BYTES];
        for (index, word) in [
            FOREIGN_WIRE_VERSION,
            self.personality,
            self.pid,
            self.incarnation,
            self.request_id,
            self.result,
        ]
        .iter()
        .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ForeignDecodeError> {
        if bytes.len() != FOREIGN_REPLY_BYTES {
            return Err(ForeignDecodeError::Length);
        }
        let mut words = [0u64; 6];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap());
        }
        if words[0] != FOREIGN_WIRE_VERSION {
            return Err(ForeignDecodeError::Version);
        }
        if words[1] != PERSONALITY_LINUX {
            return Err(ForeignDecodeError::Personality);
        }
        if words[2] == 0 || words[3] == 0 || words[4] == 0 {
            return Err(ForeignDecodeError::Identity);
        }
        Ok(Self {
            personality: words[1],
            pid: words[2],
            incarnation: words[3],
            request_id: words[4],
            result: words[5],
        })
    }
}

pub const FOREIGN_WIRE_VERSION_V2: u64 = 2;
pub const FOREIGN_V2_REQUEST_BYTES: usize = 96;
pub const FOREIGN_V2_REPLY_BYTES: usize = 320;

fn v2_word(bytes: &[u8], index: usize) -> u64 {
    u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignRequestV2 {
    pub pid: u64,
    pub incarnation: u64,
    pub request_id: u64,
    pub number: u64,
    pub args: [u64; 6],
}

impl ForeignRequestV2 {
    pub const fn new(
        pid: u64,
        incarnation: u64,
        request_id: u64,
        number: u64,
        args: [u64; 6],
    ) -> Self {
        Self {
            pid,
            incarnation,
            request_id,
            number,
            args,
        }
    }

    pub fn to_bytes(self) -> [u8; FOREIGN_V2_REQUEST_BYTES] {
        let mut bytes = [0; FOREIGN_V2_REQUEST_BYTES];
        for (index, word) in [
            FOREIGN_WIRE_VERSION_V2,
            PERSONALITY_LINUX,
            self.pid,
            self.incarnation,
            self.request_id,
            self.number,
            self.args[0],
            self.args[1],
            self.args[2],
            self.args[3],
            self.args[4],
            self.args[5],
        ]
        .into_iter()
        .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8; FOREIGN_V2_REQUEST_BYTES]) -> Option<Self> {
        if v2_word(bytes, 0) != FOREIGN_WIRE_VERSION_V2
            || v2_word(bytes, 1) != PERSONALITY_LINUX
            || v2_word(bytes, 2) == 0
            || v2_word(bytes, 3) == 0
            || v2_word(bytes, 4) == 0
        {
            return None;
        }
        Some(Self::new(
            v2_word(bytes, 2),
            v2_word(bytes, 3),
            v2_word(bytes, 4),
            v2_word(bytes, 5),
            [
                v2_word(bytes, 6),
                v2_word(bytes, 7),
                v2_word(bytes, 8),
                v2_word(bytes, 9),
                v2_word(bytes, 10),
                v2_word(bytes, 11),
            ],
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignReplyV2 {
    pub personality: u64,
    pub pid: u64,
    pub incarnation: u64,
    pub request_id: u64,
    pub result: u64,
    pub destination: u64,
    pub payload_len: u64,
    pub payload: [u8; FOREIGN_PAYLOAD_BYTES],
}

impl ForeignReplyV2 {
    pub const fn for_request(request: &ForeignRequestV2, result: u64) -> Self {
        Self {
            personality: PERSONALITY_LINUX,
            pid: request.pid,
            incarnation: request.incarnation,
            request_id: request.request_id,
            result,
            destination: 0,
            payload_len: 0,
            payload: [0; FOREIGN_PAYLOAD_BYTES],
        }
    }

    pub fn to_bytes(self) -> [u8; FOREIGN_V2_REPLY_BYTES] {
        let mut bytes = [0; FOREIGN_V2_REPLY_BYTES];
        for (index, word) in [
            FOREIGN_WIRE_VERSION_V2,
            self.personality,
            self.pid,
            self.incarnation,
            self.request_id,
            self.result,
            self.destination,
            self.payload_len,
        ]
        .into_iter()
        .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes[64..].copy_from_slice(&self.payload);
        bytes
    }

    pub fn from_bytes(bytes: &[u8; FOREIGN_V2_REPLY_BYTES]) -> Option<Self> {
        if v2_word(bytes, 0) != FOREIGN_WIRE_VERSION_V2
            || v2_word(bytes, 1) != PERSONALITY_LINUX
            || v2_word(bytes, 2) == 0
            || v2_word(bytes, 3) == 0
            || v2_word(bytes, 4) == 0
            || v2_word(bytes, 7) > FOREIGN_PAYLOAD_BYTES as u64
            || bytes[64 + v2_word(bytes, 7) as usize..]
                .iter()
                .any(|byte| *byte != 0)
        {
            return None;
        }
        let mut payload = [0; FOREIGN_PAYLOAD_BYTES];
        payload.copy_from_slice(&bytes[64..]);
        Some(Self {
            personality: v2_word(bytes, 1),
            pid: v2_word(bytes, 2),
            incarnation: v2_word(bytes, 3),
            request_id: v2_word(bytes, 4),
            result: v2_word(bytes, 5),
            destination: v2_word(bytes, 6),
            payload_len: v2_word(bytes, 7),
            payload,
        })
    }
}

// Wire version 3: one request and one reply record for every personality.
//
// The kernel knows a trap convention (which instruction traps, which
// registers carry the call, which a reply may set) and nothing about the
// operating system the child was built for. The personality tag is an opaque
// word the spawner chose; the kernel copies it into every request and
// refuses a reply whose convention or tag differs from the child's.
//
// Every trap is forwarded: the kernel interprets no call number. The
// supervisor's reply carries the verdict, so ending the child is the
// supervisor's answer to whatever its personality calls exit.

pub const FOREIGN_WIRE_VERSION_V3: u64 = 3;
pub const FOREIGN_V3_REQUEST_WORDS: usize = 17;
pub const FOREIGN_V3_REQUEST_BYTES: usize = FOREIGN_V3_REQUEST_WORDS * 8;
pub const FOREIGN_V3_REPLY_WORDS: usize = 15;
pub const FOREIGN_V3_REPLY_BYTES: usize = FOREIGN_V3_REPLY_WORDS * 8 + FOREIGN_PAYLOAD_BYTES;

/// x86-64 `SYSCALL`: number in RAX; arguments in RDI, RSI, RDX, R10, R8, R9.
/// A reply may set RAX (result 0), RDX (result 1) and the carry flag. RCX
/// and R11 are clobbered as the instruction defines.
pub const CONVENTION_X64_SYSCALL_SYSV: u64 = 1;
/// Reserved: AArch64 `SVC #0` (X8; X0-X5; reply X0, X1, carry). No kernel
/// implements it yet.
pub const CONVENTION_A64_SVC0: u64 = 2;

/// The child executed its convention's trap instruction.
pub const REQUEST_KIND_TRAP: u64 = 1;
/// Reserved: a fault reflected to the supervisor. Never sent yet.
pub const REQUEST_KIND_FAULT: u64 = 2;
/// Reserved: the supervisor asked for a running child to be parked. Never
/// sent yet.
pub const REQUEST_KIND_INTERRUPTED: u64 = 3;

/// Resume after the trap instruction.
pub const VERDICT_RESUME: u64 = 1;
/// Resume at `pc`, which must lie in the child's user region; resuming at
/// the request's `trap_pc` re-issues the call.
pub const VERDICT_RESUME_AT: u64 = 2;
/// End the child with `status`.
pub const VERDICT_END: u64 = 3;
/// Reserved: end only the thread named by the request. No kernel has
/// threads yet, so every kernel refuses it; the value is fixed now so that
/// threads need no new wire version.
pub const VERDICT_END_THREAD: u64 = 4;

pub const REPLY_SET_RESULT0: u64 = 1;
pub const REPLY_SET_RESULT1: u64 = 2;
pub const REPLY_SET_CARRY: u64 = 4;
pub const REPLY_SET_ALL: u64 = REPLY_SET_RESULT0 | REPLY_SET_RESULT1 | REPLY_SET_CARRY;

/// What a declared-image BEGIN names in its `foreign_wire_version` word for
/// a supervised child. The value 2 is wire version 2 as landed (Linux tag,
/// x86-64 `SYSCALL`). For version 3 the word is
/// `3 | convention << 8 | tag << 32`; bits 16..32 are zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignSelector {
    pub wire_version: u64,
    pub convention: u64,
    pub tag: u64,
}

impl ForeignSelector {
    pub const fn v3(convention: u8, tag: u32) -> u64 {
        FOREIGN_WIRE_VERSION_V3 | (convention as u64) << 8 | (tag as u64) << 32
    }

    pub const fn decode(word: u64) -> Option<Self> {
        if word == FOREIGN_WIRE_VERSION_V2 {
            return Some(Self {
                wire_version: FOREIGN_WIRE_VERSION_V2,
                convention: CONVENTION_X64_SYSCALL_SYSV,
                tag: PERSONALITY_LINUX,
            });
        }
        let convention = (word >> 8) & 0xff;
        if word & 0xff != FOREIGN_WIRE_VERSION_V3 || (word >> 16) & 0xffff != 0 || convention == 0 {
            return None;
        }
        Some(Self {
            wire_version: FOREIGN_WIRE_VERSION_V3,
            convention,
            tag: word >> 32,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignRequestV3 {
    pub convention: u64,
    pub tag: u64,
    pub pid: u64,
    pub incarnation: u64,
    /// Never reused within an incarnation: a child that has used them all
    /// ends rather than wrap.
    pub request_id: u64,
    pub kind: u64,
    /// Reserved for a thread identity; zero.
    pub thread: u64,
    /// User address of the trap instruction.
    pub trap_pc: u64,
    /// User address of the instruction after it.
    pub next_pc: u64,
    pub number: u64,
    pub args: [u64; 6],
}

impl ForeignRequestV3 {
    pub fn to_bytes(self) -> [u8; FOREIGN_V3_REQUEST_BYTES] {
        let mut bytes = [0; FOREIGN_V3_REQUEST_BYTES];
        for (index, word) in [
            FOREIGN_WIRE_VERSION_V3,
            self.convention,
            self.tag,
            self.pid,
            self.incarnation,
            self.request_id,
            self.kind,
            self.thread,
            self.trap_pc,
            self.next_pc,
            self.number,
            self.args[0],
            self.args[1],
            self.args[2],
            self.args[3],
            self.args[4],
            self.args[5],
        ]
        .into_iter()
        .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8; FOREIGN_V3_REQUEST_BYTES]) -> Option<Self> {
        let word = |index| v2_word(bytes, index);
        if word(0) != FOREIGN_WIRE_VERSION_V3
            || word(1) == 0
            || word(3) == 0
            || word(4) == 0
            || word(5) == 0
            || !matches!(
                word(6),
                REQUEST_KIND_TRAP | REQUEST_KIND_FAULT | REQUEST_KIND_INTERRUPTED
            )
        {
            return None;
        }
        Some(Self {
            convention: word(1),
            tag: word(2),
            pid: word(3),
            incarnation: word(4),
            request_id: word(5),
            kind: word(6),
            thread: word(7),
            trap_pc: word(8),
            next_pc: word(9),
            number: word(10),
            args: [word(11), word(12), word(13), word(14), word(15), word(16)],
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignReplyV3 {
    pub convention: u64,
    pub tag: u64,
    pub pid: u64,
    pub incarnation: u64,
    pub request_id: u64,
    pub verdict: u64,
    /// Which of result 0, result 1 and carry the reply writes; a register it
    /// does not name keeps the value the child trapped with.
    pub set: u64,
    pub result0: u64,
    pub result1: u64,
    /// 0 or 1; meaningful only with `REPLY_SET_CARRY`.
    pub carry: u64,
    /// `VERDICT_RESUME_AT` only.
    pub pc: u64,
    /// `VERDICT_END` only: an `i32` status, sign-extended.
    pub status: u64,
    pub destination: u64,
    pub payload_len: u64,
    pub payload: [u8; FOREIGN_PAYLOAD_BYTES],
}

impl ForeignReplyV3 {
    const fn blank(request: &ForeignRequestV3, verdict: u64) -> Self {
        Self {
            convention: request.convention,
            tag: request.tag,
            pid: request.pid,
            incarnation: request.incarnation,
            request_id: request.request_id,
            verdict,
            set: 0,
            result0: 0,
            result1: 0,
            carry: 0,
            pc: 0,
            status: 0,
            destination: 0,
            payload_len: 0,
            payload: [0; FOREIGN_PAYLOAD_BYTES],
        }
    }

    /// Resume after the trap with result 0 and nothing else changed.
    pub const fn resume(request: &ForeignRequestV3, result0: u64) -> Self {
        let mut reply = Self::blank(request, VERDICT_RESUME);
        reply.set = REPLY_SET_RESULT0;
        reply.result0 = result0;
        reply
    }

    /// Resume after the trap with result 0, result 1 and the carry flag set
    /// as given (the BSD convention: carry set means result 0 is an error).
    pub const fn resume_with(
        request: &ForeignRequestV3,
        result0: u64,
        result1: u64,
        carry: bool,
    ) -> Self {
        let mut reply = Self::blank(request, VERDICT_RESUME);
        reply.set = REPLY_SET_ALL;
        reply.result0 = result0;
        reply.result1 = result1;
        reply.carry = carry as u64;
        reply
    }

    /// Resume at `pc` with no register changed.
    pub const fn resume_at(request: &ForeignRequestV3, pc: u64) -> Self {
        let mut reply = Self::blank(request, VERDICT_RESUME_AT);
        reply.pc = pc;
        reply
    }

    pub const fn end(request: &ForeignRequestV3, status: i32) -> Self {
        let mut reply = Self::blank(request, VERDICT_END);
        reply.status = status as i64 as u64;
        reply
    }

    pub fn to_bytes(self) -> [u8; FOREIGN_V3_REPLY_BYTES] {
        let mut bytes = [0; FOREIGN_V3_REPLY_BYTES];
        for (index, word) in [
            FOREIGN_WIRE_VERSION_V3,
            self.convention,
            self.tag,
            self.pid,
            self.incarnation,
            self.request_id,
            self.verdict,
            self.set,
            self.result0,
            self.result1,
            self.carry,
            self.pc,
            self.status,
            self.destination,
            self.payload_len,
        ]
        .into_iter()
        .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes[FOREIGN_V3_REPLY_WORDS * 8..].copy_from_slice(&self.payload);
        bytes
    }

    /// Decodes a reply and refuses every field its verdict does not use, so
    /// that an unused word can later be given a meaning.
    pub fn from_bytes(bytes: &[u8; FOREIGN_V3_REPLY_BYTES]) -> Option<Self> {
        let word = |index| v2_word(bytes, index);
        let base = FOREIGN_V3_REPLY_WORDS * 8;
        if word(0) != FOREIGN_WIRE_VERSION_V3
            || word(1) == 0
            || word(3) == 0
            || word(4) == 0
            || word(5) == 0
            || word(14) > FOREIGN_PAYLOAD_BYTES as u64
            || bytes[base + word(14) as usize..]
                .iter()
                .any(|byte| *byte != 0)
        {
            return None;
        }
        let mut payload = [0; FOREIGN_PAYLOAD_BYTES];
        payload.copy_from_slice(&bytes[base..]);
        let reply = Self {
            convention: word(1),
            tag: word(2),
            pid: word(3),
            incarnation: word(4),
            request_id: word(5),
            verdict: word(6),
            set: word(7),
            result0: word(8),
            result1: word(9),
            carry: word(10),
            pc: word(11),
            status: word(12),
            destination: word(13),
            payload_len: word(14),
            payload,
        };
        let registers_named = reply.set & !REPLY_SET_ALL == 0
            && (reply.set & REPLY_SET_RESULT0 != 0 || reply.result0 == 0)
            && (reply.set & REPLY_SET_RESULT1 != 0 || reply.result1 == 0)
            && (reply.set & REPLY_SET_CARRY != 0 || reply.carry == 0)
            && reply.carry <= 1;
        let payload_named = reply.payload_len != 0 || reply.destination == 0;
        let well_formed = match reply.verdict {
            VERDICT_RESUME => {
                registers_named && payload_named && reply.pc == 0 && reply.status == 0
            }
            VERDICT_RESUME_AT => registers_named && payload_named && reply.status == 0,
            VERDICT_END => {
                reply.set == 0
                    && reply.result0 == 0
                    && reply.result1 == 0
                    && reply.carry == 0
                    && reply.pc == 0
                    && reply.destination == 0
                    && reply.payload_len == 0
                    && reply.status as i64 == reply.status as i64 as i32 as i64
            }
            _ => false,
        };
        well_formed.then_some(reply)
    }

    pub const fn end_status(&self) -> i32 {
        self.status as i64 as i32
    }
}

/// Bulk copy between a supervisor and its parked version 3 child, through
/// `SYS_SUPERVISED_MEMORY` (77) as operations 3 and 4 beside the 256-byte
/// version 1 read. The supervisor names a buffer in its own memory; the
/// kernel checks both whole ranges (the child's readable or writable, the
/// supervisor's the other way) and then copies page by page, so a refused
/// call copies nothing. The conventional `process_vm_readv` /
/// `process_vm_writev` shape, bounded per call.
///
/// Record, 32 bytes: operation, bytes, request id, supervisor buffer.
pub const SUPERVISED_COPY_FROM_CHILD: u64 = 3;
pub const SUPERVISED_COPY_TO_CHILD: u64 = 4;
pub const SUPERVISED_COPY_RECORD_BYTES: usize = 32;
/// The most one call moves: sixteen pages, the declared-image load piece.
pub const SUPERVISED_COPY_MAX_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SupervisedCopy {
    pub operation: u64,
    pub bytes: u64,
    pub request_id: u64,
    pub buffer: u64,
}

impl SupervisedCopy {
    pub fn to_bytes(self) -> [u8; SUPERVISED_COPY_RECORD_BYTES] {
        let mut bytes = [0; SUPERVISED_COPY_RECORD_BYTES];
        for (index, word) in [self.operation, self.bytes, self.request_id, self.buffer]
            .into_iter()
            .enumerate()
        {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    /// Refuses an unknown operation, a zero request id and a length over
    /// the bound. A zero length decodes; it copies nothing.
    pub fn from_bytes(bytes: &[u8; SUPERVISED_COPY_RECORD_BYTES]) -> Option<Self> {
        let copy = Self {
            operation: v2_word(bytes, 0),
            bytes: v2_word(bytes, 1),
            request_id: v2_word(bytes, 2),
            buffer: v2_word(bytes, 3),
        };
        (matches!(
            copy.operation,
            SUPERVISED_COPY_FROM_CHILD | SUPERVISED_COPY_TO_CHILD
        ) && copy.request_id != 0
            && copy.bytes <= SUPERVISED_COPY_MAX_BYTES)
            .then_some(copy)
    }
}

#[cfg(test)]
mod tests {
    use super::{ForeignReply, ForeignRequest};
    use crate::syscall::{PERSONALITY_LINUX, RIGHT_FOREIGN, SPAWN_LINUX};

    #[test]
    fn linux_request_round_trip_preserves_all_arguments_and_payload() {
        let mut request = ForeignRequest::new(7, 9, 4, 1, [10, 11, 12, 13, 14, 15]);
        request.set_payload(&[1, 2, 3]).unwrap();
        let bytes = request.to_bytes();
        assert_eq!(bytes.len(), 360);
        assert_eq!(
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            PERSONALITY_LINUX
        );
        assert_eq!(u64::from_le_bytes(bytes[72..80].try_into().unwrap()), 13);
        assert_eq!(ForeignRequest::from_bytes(&bytes).unwrap(), request);
        assert_eq!(request.args()[3], 13);
        assert!(request.set_payload(&[0; 257]).is_err());
    }

    #[test]
    fn reply_round_trip_preserves_negative_linux_results() {
        let request = ForeignRequest::new(7, 9, 4, 1, [0; 6]);
        let reply = ForeignReply::for_request(&request, -14_i64 as u64);
        let bytes = reply.to_bytes();
        assert_eq!(bytes.len(), 48);
        assert_eq!(ForeignReply::from_bytes(&bytes).unwrap(), reply);
        assert_eq!(reply.result(), -14_i64 as u64);
    }

    #[test]
    fn codecs_reject_wrong_identity_version_and_trailing_data() {
        let request = ForeignRequest::new(7, 9, 4, 1, [0; 6]);
        let mut bytes = request.to_bytes();
        bytes[0] = 2;
        assert!(ForeignRequest::from_bytes(&bytes).is_err());
        let mut bytes = request.to_bytes();
        bytes[8] = 0;
        assert!(ForeignRequest::from_bytes(&bytes).is_err());
        let mut bytes = request.to_bytes();
        bytes[96..104].copy_from_slice(&257_u64.to_le_bytes());
        assert!(ForeignRequest::from_bytes(&bytes).is_err());
        let mut bytes = ForeignReply::for_request(&request, 0).to_bytes();
        bytes[8] = 2;
        assert!(ForeignReply::from_bytes(&bytes).is_err());
    }

    #[test]
    fn v2_request_and_reply_have_exact_bounded_codecs() {
        use super::{ForeignReplyV2, ForeignRequestV2};
        let request = ForeignRequestV2::new(7, 9, 4, 70, [0, 1, 2, 3, 4, 5]);
        let bytes = request.to_bytes();
        assert_eq!(bytes.len(), 96);
        assert_eq!(ForeignRequestV2::from_bytes(&bytes), Some(request));
        let reply = ForeignReplyV2::for_request(&request, 0);
        let bytes = reply.to_bytes();
        assert_eq!(bytes.len(), 320);
        assert_eq!(ForeignReplyV2::from_bytes(&bytes), Some(reply));
        let mut wrong = bytes;
        wrong[0] = 1;
        assert_eq!(ForeignReplyV2::from_bytes(&wrong), None);
        let mut wrong = bytes;
        wrong[8] = 2;
        assert_eq!(ForeignReplyV2::from_bytes(&wrong), None);
        let mut wrong = bytes;
        wrong[56..64].copy_from_slice(&257u64.to_le_bytes());
        assert_eq!(ForeignReplyV2::from_bytes(&wrong), None);
        let mut trailing = reply;
        trailing.payload_len = 1;
        trailing.payload[0] = 7;
        let mut wrong = trailing.to_bytes();
        wrong[65] = 8;
        assert_eq!(ForeignReplyV2::from_bytes(&wrong), None);
        wrong[64] = 7;
        wrong[65] = 0;
        wrong[66..].fill(0);
        assert!(ForeignReplyV2::from_bytes(&wrong).is_some());
        for index in 0..5 {
            let mut wrong = request.to_bytes();
            wrong[index * 8] = 0;
            assert_eq!(ForeignRequestV2::from_bytes(&wrong), None);
        }
        let empty = ForeignReplyV2 {
            destination: u64::MAX,
            ..ForeignReplyV2::for_request(&request, 0)
        };
        assert_eq!(ForeignReplyV2::from_bytes(&empty.to_bytes()), Some(empty));
        let full = ForeignReplyV2 {
            payload_len: 256,
            payload: [0x5a; 256],
            ..reply
        };
        assert_eq!(ForeignReplyV2::from_bytes(&full.to_bytes()), Some(full));
        let mut trailing = full.to_bytes();
        trailing[56..64].copy_from_slice(&255u64.to_le_bytes());
        trailing[64 + 255] = 1;
        assert_eq!(ForeignReplyV2::from_bytes(&trailing), None);
    }

    #[test]
    fn linux_selection_and_supervision_are_explicit_bits() {
        assert_eq!(SPAWN_LINUX, 1 << 40);
        assert_eq!(RIGHT_FOREIGN, 1 << 4);
        assert_ne!(SPAWN_LINUX, 0);
        assert_ne!(RIGHT_FOREIGN, 0);
    }

    #[test]
    fn v3_records_have_exact_layouts_and_carry_convention_and_tag() {
        use super::*;
        let request = ForeignRequestV3 {
            convention: CONVENTION_X64_SYSCALL_SYSV,
            tag: 0x4253_4446,
            pid: 7,
            incarnation: 9,
            request_id: 4,
            kind: REQUEST_KIND_TRAP,
            thread: 0,
            trap_pc: 0x20_1000,
            next_pc: 0x20_1002,
            number: 4,
            args: [1, 2, 3, 4, 5, 6],
        };
        let bytes = request.to_bytes();
        assert_eq!(bytes.len(), 136);
        let words: [u64; 17] = core::array::from_fn(|index| {
            u64::from_le_bytes(bytes[index * 8..][..8].try_into().unwrap())
        });
        assert_eq!(
            words,
            [
                3,
                1,
                0x4253_4446,
                7,
                9,
                4,
                1,
                0,
                0x20_1000,
                0x20_1002,
                4,
                1,
                2,
                3,
                4,
                5,
                6
            ]
        );
        assert_eq!(ForeignRequestV3::from_bytes(&bytes), Some(request));
        for index in [0, 1, 3, 4, 5, 6] {
            let mut wrong = bytes;
            wrong[index * 8..][..8].copy_from_slice(&0u64.to_le_bytes());
            assert_eq!(ForeignRequestV3::from_bytes(&wrong), None, "word {index}");
        }
        let mut wrong = bytes;
        wrong[48] = 4;
        assert_eq!(ForeignRequestV3::from_bytes(&wrong), None);

        let reply = ForeignReplyV3::resume_with(&request, 22, 0x1234, true);
        let bytes = reply.to_bytes();
        assert_eq!(bytes.len(), 376);
        let words: [u64; 15] = core::array::from_fn(|index| {
            u64::from_le_bytes(bytes[index * 8..][..8].try_into().unwrap())
        });
        assert_eq!(
            words,
            [
                3,
                1,
                0x4253_4446,
                7,
                9,
                4,
                VERDICT_RESUME,
                7,
                22,
                0x1234,
                1,
                0,
                0,
                0,
                0
            ]
        );
        assert_eq!(ForeignReplyV3::from_bytes(&bytes), Some(reply));
        let plain = ForeignReplyV3::resume(&request, 5);
        assert_eq!(plain.set, REPLY_SET_RESULT0);
        assert_eq!(ForeignReplyV3::from_bytes(&plain.to_bytes()), Some(plain));
        let restart = ForeignReplyV3::resume_at(&request, request.trap_pc);
        assert_eq!(
            ForeignReplyV3::from_bytes(&restart.to_bytes()),
            Some(restart)
        );
        let end = ForeignReplyV3::end(&request, -3);
        assert_eq!(ForeignReplyV3::from_bytes(&end.to_bytes()), Some(end));
        assert_eq!(end.end_status(), -3);
    }

    #[test]
    fn v3_reply_refuses_every_field_its_verdict_does_not_use() {
        use super::*;
        let request = ForeignRequestV3 {
            convention: CONVENTION_X64_SYSCALL_SYSV,
            tag: 9,
            pid: 7,
            incarnation: 9,
            request_id: 4,
            kind: REQUEST_KIND_TRAP,
            thread: 0,
            trap_pc: 0x1000,
            next_pc: 0x1002,
            number: 1,
            args: [0; 6],
        };
        let refused =
            |reply: ForeignReplyV3| ForeignReplyV3::from_bytes(&reply.to_bytes()).is_none();
        let resume = ForeignReplyV3::resume(&request, 1);
        let end_reply = ForeignReplyV3::end(&request, 0);
        // A register or flag outside the convention's reply set.
        assert!(refused(ForeignReplyV3 { set: 8, ..resume }));
        assert!(refused(ForeignReplyV3 {
            set: 1 << 63 | 1,
            ..resume
        }));
        // Values for registers the reply does not name.
        assert!(refused(ForeignReplyV3 {
            result1: 1,
            ..resume
        }));
        assert!(refused(ForeignReplyV3 { carry: 1, ..resume }));
        assert!(refused(ForeignReplyV3 { set: 0, ..resume }));
        // Carry is one bit: no other flag can be asked for.
        assert!(refused(ForeignReplyV3 {
            set: REPLY_SET_CARRY | 1,
            carry: 2,
            ..resume
        }));
        assert!(refused(ForeignReplyV3 {
            set: REPLY_SET_CARRY | 1,
            carry: 0x200,
            ..resume
        }));
        assert!(refused(ForeignReplyV3 {
            pc: 0x1000,
            ..resume
        }));
        assert!(refused(ForeignReplyV3 {
            status: 1,
            ..resume
        }));
        assert!(refused(ForeignReplyV3 {
            destination: 0x1000,
            ..resume
        }));
        assert!(refused(ForeignReplyV3 {
            verdict: 0,
            ..resume
        }));
        // Reserved for threads: refused as unsupported until they exist.
        assert_eq!(VERDICT_END_THREAD, 4);
        assert!(refused(ForeignReplyV3 {
            verdict: VERDICT_END_THREAD,
            ..resume
        }));
        assert!(refused(ForeignReplyV3 {
            verdict: VERDICT_END_THREAD,
            ..end_reply
        }));
        assert!(refused(ForeignReplyV3 {
            verdict: 5,
            ..resume
        }));
        assert!(refused(ForeignReplyV3 {
            payload_len: 257,
            ..resume
        }));
        let end = ForeignReplyV3::end(&request, 0);
        assert!(refused(ForeignReplyV3 {
            set: 1,
            result0: 1,
            ..end
        }));
        assert!(refused(ForeignReplyV3 { pc: 0x1000, ..end }));
        assert!(refused(ForeignReplyV3 {
            payload_len: 1,
            destination: 0x1000,
            ..end
        }));
        assert!(refused(ForeignReplyV3 {
            status: 1 << 31,
            ..end
        }));
        assert!(refused(ForeignReplyV3 {
            status: 1 << 32,
            ..end
        }));
        let at = ForeignReplyV3::resume_at(&request, 0x1000);
        assert!(refused(ForeignReplyV3 { status: 1, ..at }));
        let mut trailing = ForeignReplyV3 {
            payload_len: 1,
            destination: 0x1000,
            ..resume
        };
        trailing.payload[0] = 7;
        assert!(!refused(trailing));
        let mut bytes = trailing.to_bytes();
        bytes[121] = 1;
        assert_eq!(ForeignReplyV3::from_bytes(&bytes), None);
        let mut bytes = resume.to_bytes();
        bytes[0] = 2;
        assert_eq!(ForeignReplyV3::from_bytes(&bytes), None);
    }

    #[test]
    fn selector_keeps_version_two_and_packs_version_three() {
        use super::*;
        assert_eq!(
            ForeignSelector::decode(2),
            Some(ForeignSelector {
                wire_version: 2,
                convention: CONVENTION_X64_SYSCALL_SYSV,
                tag: PERSONALITY_LINUX
            })
        );
        let word = ForeignSelector::v3(CONVENTION_X64_SYSCALL_SYSV as u8, 0x4253_4446);
        assert_eq!(word, 0x4253_4446_0000_0103);
        assert_eq!(
            ForeignSelector::decode(word),
            Some(ForeignSelector {
                wire_version: 3,
                convention: 1,
                tag: 0x4253_4446
            })
        );
        // Tag zero is a tag like any other.
        assert!(ForeignSelector::decode(ForeignSelector::v3(1, 0)).is_some());
        for word in [0, 1, 3, 4, 0x103 | 1 << 16, 0x103 | 1 << 31, 0x102, 0x104] {
            assert_eq!(ForeignSelector::decode(word), None, "{word:#x}");
        }
    }

    #[test]
    fn supervised_copy_round_trips_and_refuses_what_it_cannot_name() {
        use super::{
            SUPERVISED_COPY_FROM_CHILD, SUPERVISED_COPY_MAX_BYTES, SUPERVISED_COPY_TO_CHILD,
            SupervisedCopy,
        };
        let good = SupervisedCopy {
            operation: SUPERVISED_COPY_TO_CHILD,
            bytes: SUPERVISED_COPY_MAX_BYTES,
            request_id: 9,
            buffer: 0x4000_0000,
        };
        assert_eq!(SupervisedCopy::from_bytes(&good.to_bytes()), Some(good));
        let read = SupervisedCopy {
            operation: SUPERVISED_COPY_FROM_CHILD,
            bytes: 0,
            ..good
        };
        assert_eq!(SupervisedCopy::from_bytes(&read.to_bytes()), Some(read));
        for bad in [
            SupervisedCopy {
                bytes: SUPERVISED_COPY_MAX_BYTES + 1,
                ..good
            },
            SupervisedCopy {
                request_id: 0,
                ..good
            },
            // The version 1 read and its write check are not bulk operations.
            SupervisedCopy {
                operation: 1,
                ..good
            },
            SupervisedCopy {
                operation: 2,
                ..good
            },
            SupervisedCopy {
                operation: 5,
                ..good
            },
        ] {
            assert_eq!(SupervisedCopy::from_bytes(&bad.to_bytes()), None);
        }
    }
}
