//! Foreground-key channel v1. This is a userspace transient protocol, not
//! a kernel ABI or a persistent generation-transfer format.

pub const VERSION: u8 = 1;
pub const HEADER_BYTES: usize = 28;
pub const MAX_KEY_BYTES: usize = 32;
pub const MAX_FRAME: usize = HEADER_BYTES + MAX_KEY_BYTES;
pub const KEY_BUDGET: usize = 512;
pub const CONTROL_RESERVE: usize = 64;
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub const TRANSITION_TICKS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Hello = 1,
    Declare = 2,
    Acquire = 3,
    Release = 4,
    Ready = 5,
    Restored = 6,
    Refused = 7,
    Key = 8,
    Ended = 9,
    Prepare = 10,
    Commit = 11,
    Retire = 12,
    Provenance = 13,
    Prepared = 14,
    Declared = 15,
    AcquireGraphics = 16,
    PrepareGraphics = 17,
    RawKey = 18,
    AcquireTerminal = 19,
    PrepareTerminal = 20,
    TerminalMode = 21,
    TerminalModeSet = 22,
}
/// Additive v1 terminal lease modes. Existing key and graphics clients keep
/// their original frame shapes and behavior.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TerminalMode(u8);

impl TerminalMode {
    pub fn decode(flags: u8) -> Result<Self, WireError> {
        if flags & !15 != 0 { return Err(WireError::Payload); }
        Ok(Self(flags))
    }
    // The session producer includes this module and only decodes modes.
    #[allow(dead_code)]
    pub fn encode(self) -> u8 { self.0 }
    pub fn echo(self) -> bool { self.0 & 1 != 0 }
    pub fn interrupt(self) -> bool { self.0 & 2 != 0 }
    pub fn onlcr(self) -> bool { self.0 & 8 != 0 }
    pub fn carriage_return(self) -> bool { self.0 & 4 != 0 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DataIntent {
    Unused = 1,
    Data = 2,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum InputKind {
    Terminal = 1,
    Stream = 2,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Provenance {
    pub stdin: InputKind,
    pub stdout_terminal: bool,
    pub stderr_terminal: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    NonTerminal = 1,
    DataInput = 2,
    PendingInput = 3,
    IntentUnresolved = 4,
    Busy = 5,
    Unavailable = 6,
    Stale = 7,
    Ineligible = 8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    ChildToOwner,
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    OwnerToChild,
    OwnerToProducer,
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    ProducerToOwner,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Version,
    Kind,
    Length,
    Identity,
    Payload,
    Direction,
    Correlation,
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    Exhausted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub child_id: u64,
    pub lease: u64,
    pub request_id: u64,
    bytes: [u8; MAX_KEY_BYTES],
    length: usize,
}
impl Frame {
    pub fn new(
        kind: Kind,
        child_id: u64,
        lease: u64,
        request_id: u64,
        payload: &[u8],
    ) -> Result<Self, WireError> {
        if payload.len() > MAX_KEY_BYTES {
            return Err(WireError::Length);
        }
        let mut bytes = [0; MAX_KEY_BYTES];
        bytes[..payload.len()].copy_from_slice(payload);
        let frame = Self {
            kind,
            child_id,
            lease,
            request_id,
            bytes,
            length: payload.len(),
        };
        frame.validate()?;
        Ok(frame)
    }
    pub fn payload(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
    pub fn encoded_len(&self) -> usize {
        HEADER_BYTES + self.length
    }
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        self.validate()?;
        let n = self.encoded_len();
        if out.len() < n {
            return Err(WireError::Length);
        }
        out[0] = VERSION;
        out[1] = self.kind as u8;
        out[2..4].copy_from_slice(&(self.length as u16).to_le_bytes());
        out[4..12].copy_from_slice(&self.child_id.to_le_bytes());
        out[12..20].copy_from_slice(&self.lease.to_le_bytes());
        out[20..28].copy_from_slice(&self.request_id.to_le_bytes());
        out[28..n].copy_from_slice(self.payload());
        Ok(n)
    }
    fn validate(&self) -> Result<(), WireError> {
        if self.child_id == 0 {
            return Err(WireError::Identity);
        }
        use Kind::*;
        let lease_required = matches!(
            self.kind,
            Release | Ready | Restored | Key | RawKey | Prepare | PrepareGraphics | PrepareTerminal | TerminalMode | TerminalModeSet | Commit | Retire | Prepared
        );
        let lease_zero = matches!(self.kind, Hello | Declare | Acquire | AcquireGraphics | AcquireTerminal | Provenance | Declared);
        if (lease_required && self.lease == 0) || (lease_zero && self.lease != 0) {
            return Err(WireError::Identity);
        }
        if matches!(self.kind, Hello | Ended) {
            if self.request_id != 0 {
                return Err(WireError::Correlation);
            }
        } else if self.request_id == 0 {
            return Err(WireError::Correlation);
        }
        let valid = match self.kind {
            Hello | Prepare | PrepareGraphics => crate_provenance(self.payload()),
            PrepareTerminal => self.length == 4 && crate_provenance(&self.payload()[..3])
                && terminal_mode_valid(self.bytes[3]),
            AcquireTerminal | TerminalMode => self.length == 1
                && terminal_mode_valid(self.bytes[0]),
            Provenance => self.length == 0 || crate_provenance(self.payload()),
            Declare | Acquire => self.length == 1 && DataIntent::decode(self.bytes[0]).is_ok(),
            Refused => self.length == 1 && Refusal::decode(self.bytes[0]).is_ok(),
            RawKey => self.length == 4 && self.bytes[0] <= 1,
            Key => self.length > 0 && self.length <= MAX_KEY_BYTES,
            _ => self.length == 0,
        };
        if !valid {
            return Err(WireError::Payload);
        }
        Ok(())
    }
    pub fn validate_direction(&self, direction: Direction) -> Result<(), WireError> {
        use Kind::*;
        let valid = match direction {
            Direction::ChildToOwner => matches!(self.kind, Declare | Acquire | AcquireGraphics | AcquireTerminal | TerminalMode | Release),
            Direction::OwnerToChild => matches!(
                self.kind,
                Hello | Ready | Restored | Refused | Key | RawKey | Ended | Declared | TerminalModeSet
            ),
            Direction::OwnerToProducer => {
                matches!(self.kind, Prepare | PrepareGraphics | PrepareTerminal | TerminalMode | Commit | Retire)
                    || (self.kind == Provenance && self.length == 0)
            }
            Direction::ProducerToOwner => {
                matches!(
                    self.kind,
                    Prepared | Ready | Restored | Refused | Key | RawKey | Ended | TerminalModeSet
                ) || (self.kind == Provenance && self.length == 3)
            }
        };
        if valid {
            Ok(())
        } else {
            Err(WireError::Direction)
        }
    }
    /// Exact correlation, independently from lease retirement policy.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn matches(&self, child_id: u64, lease: u64, request_id: u64) -> Result<(), WireError> {
        if self.child_id == child_id && self.lease == lease && self.request_id == request_id {
            Ok(())
        } else {
            Err(WireError::Correlation)
        }
    }
}

fn terminal_mode_valid(flags: u8) -> bool { TerminalMode::decode(flags).is_ok() }

fn crate_provenance(bytes: &[u8]) -> bool {
    Provenance::decode(bytes).is_ok()
}
impl DataIntent {
    pub fn decode(value: u8) -> Result<Self, WireError> {
        match value {
            1 => Ok(Self::Unused),
            2 => Ok(Self::Data),
            _ => Err(WireError::Payload),
        }
    }
}
impl InputKind {
    pub fn decode(value: u8) -> Result<Self, WireError> {
        match value {
            1 => Ok(Self::Terminal),
            2 => Ok(Self::Stream),
            _ => Err(WireError::Payload),
        }
    }
}
impl Provenance {
    pub fn encode(self) -> [u8; 3] {
        [
            self.stdin as u8,
            self.stdout_terminal as u8,
            self.stderr_terminal as u8,
        ]
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != 3 || bytes[1] > 1 || bytes[2] > 1 {
            return Err(WireError::Payload);
        }
        Ok(Self {
            stdin: InputKind::decode(bytes[0])?,
            stdout_terminal: bytes[1] != 0,
            stderr_terminal: bytes[2] != 0,
        })
    }
}
impl Refusal {
    pub fn decode(value: u8) -> Result<Self, WireError> {
        match value {
            1 => Ok(Self::NonTerminal),
            2 => Ok(Self::DataInput),
            3 => Ok(Self::PendingInput),
            4 => Ok(Self::IntentUnresolved),
            5 => Ok(Self::Busy),
            6 => Ok(Self::Unavailable),
            7 => Ok(Self::Stale),
            8 => Ok(Self::Ineligible),
            _ => Err(WireError::Payload),
        }
    }
}
impl Kind {
    fn decode(value: u8) -> Result<Self, WireError> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Declare),
            3 => Ok(Self::Acquire),
            4 => Ok(Self::Release),
            5 => Ok(Self::Ready),
            6 => Ok(Self::Restored),
            7 => Ok(Self::Refused),
            8 => Ok(Self::Key),
            9 => Ok(Self::Ended),
            10 => Ok(Self::Prepare),
            11 => Ok(Self::Commit),
            12 => Ok(Self::Retire),
            13 => Ok(Self::Provenance),
            14 => Ok(Self::Prepared),
            15 => Ok(Self::Declared),
            16 => Ok(Self::AcquireGraphics),
            17 => Ok(Self::PrepareGraphics),
            18 => Ok(Self::RawKey),
            19 => Ok(Self::AcquireTerminal),
            20 => Ok(Self::PrepareTerminal),
            21 => Ok(Self::TerminalMode),
            22 => Ok(Self::TerminalModeSet),
            _ => Err(WireError::Kind),
        }
    }
}
/// One bounded in-progress frame. Invalid frames poison this decoder until
/// its owning conversation is explicitly reset; no untrusted resynchronization.
pub struct Decoder {
    bytes: [u8; MAX_FRAME],
    used: usize,
    expected: usize,
    direction: Direction,
    failed: bool,
}
impl Decoder {
    pub const fn new(direction: Direction) -> Self {
        Self {
            bytes: [0; MAX_FRAME],
            used: 0,
            expected: HEADER_BYTES,
            direction,
            failed: false,
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn reset(&mut self) {
        self.used = 0;
        self.expected = HEADER_BYTES;
        self.failed = false;
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn is_partial(&self) -> bool {
        self.used != 0
    }
    pub fn push(&mut self, byte: u8) -> Result<Option<Frame>, WireError> {
        if self.failed {
            return Err(WireError::Payload);
        }
        let result = self.push_inner(byte);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn push_inner(&mut self, byte: u8) -> Result<Option<Frame>, WireError> {
        if self.used >= MAX_FRAME {
            return Err(WireError::Length);
        }
        self.bytes[self.used] = byte;
        self.used += 1;
        if self.used == 1 && byte != VERSION {
            return Err(WireError::Version);
        }
        if self.used == 2 {
            Kind::decode(byte)?;
        }
        if self.used == 4 {
            let length = u16::from_le_bytes([self.bytes[2], self.bytes[3]]) as usize;
            if length > MAX_KEY_BYTES {
                return Err(WireError::Length);
            }
            self.expected = HEADER_BYTES + length;
        }
        if self.used < self.expected {
            return Ok(None);
        }
        let word =
            |start: usize| u64::from_le_bytes(self.bytes[start..start + 8].try_into().unwrap());
        let frame = Frame::new(
            Kind::decode(self.bytes[1])?,
            word(4),
            word(12),
            word(20),
            &self.bytes[28..self.expected],
        )?;
        frame.validate_direction(self.direction)?;
        self.used = 0;
        self.expected = HEADER_BYTES;
        Ok(Some(frame))
    }
}
/// Separate instances serve child identities, lease generations and requests.
/// Exhaustion refuses the next identity; zero and retired values are never reused.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub struct Counter(u64);
impl Counter {
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub const fn new() -> Self {
        Self(0)
    }
    // Fallible and sequence-numbering, so it is not an Iterator::next; renaming would touch callers.
    #[allow(clippy::should_implement_trait)]
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn next(&mut self) -> Result<u64, WireError> {
        self.0 = self.0.checked_add(1).ok_or(WireError::Exhausted)?;
        Ok(self.0)
    }
}
impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn decode(frame: Frame, direction: Direction) -> Result<Frame, WireError> {
        let mut bytes = [0; MAX_FRAME];
        let n = frame.encode(&mut bytes)?;
        let mut decoder = Decoder::new(direction);
        let mut result = None;
        for (index, byte) in bytes[..n].iter().enumerate() {
            result = decoder.push(*byte)?;
            if index + 1 < n {
                assert_eq!(result, None);
            }
        }
        result.ok_or(WireError::Length)
    }
    #[test]
    fn every_direction_has_a_restricted_opcode_set() {
        let provenance = Provenance {
            stdin: InputKind::Terminal,
            stdout_terminal: true,
            stderr_terminal: false,
        };
        let vectors = [
            (
                Kind::Hello,
                0,
                0,
                provenance.encode().to_vec(),
                Direction::OwnerToChild,
            ),
            (Kind::Declare, 0, 1, vec![1], Direction::ChildToOwner),
            (Kind::Acquire, 0, 2, vec![2], Direction::ChildToOwner),
            (Kind::Release, 3, 3, vec![], Direction::ChildToOwner),
            (Kind::Ready, 3, 2, vec![], Direction::OwnerToChild),
            (Kind::Restored, 3, 3, vec![], Direction::OwnerToChild),
            (
                Kind::Refused,
                0,
                2,
                vec![Refusal::PendingInput as u8],
                Direction::OwnerToChild,
            ),
            (Kind::Key, 3, 2, vec![b'q'; 32], Direction::OwnerToChild),
            (Kind::Ended, 3, 0, vec![], Direction::OwnerToChild),
            (
                Kind::Prepare,
                3,
                4,
                provenance.encode().to_vec(),
                Direction::OwnerToProducer,
            ),
            (Kind::Commit, 3, 5, vec![], Direction::OwnerToProducer),
            (Kind::Retire, 3, 6, vec![], Direction::OwnerToProducer),
            (Kind::Provenance, 0, 7, vec![], Direction::OwnerToProducer),
            (
                Kind::Provenance,
                0,
                7,
                provenance.encode().to_vec(),
                Direction::ProducerToOwner,
            ),
            (Kind::Prepared, 3, 4, vec![], Direction::ProducerToOwner),
            (Kind::Declared, 0, 1, vec![], Direction::OwnerToChild),
        ];
        for (kind, lease, request, payload, direction) in vectors {
            let frame = Frame::new(kind, 8, lease, request, &payload).unwrap();
            assert_eq!(decode(frame, direction), Ok(frame));
            if direction != Direction::ChildToOwner {
                assert_eq!(
                    decode(frame, Direction::ChildToOwner),
                    Err(WireError::Direction)
                );
            }
        }
    }
    #[test]
    fn malformed_header_is_rejected_before_accumulating_payload() {
        let mut decoder = Decoder::new(Direction::OwnerToChild);
        assert_eq!(decoder.push(2), Err(WireError::Version));
        assert!(decoder.push(1).is_err());
        decoder.reset();
        assert_eq!(decoder.push(1), Ok(None));
        assert_eq!(decoder.push(255), Err(WireError::Kind));
        decoder.reset();
        for byte in [1, 8, 33] {
            assert_eq!(decoder.push(byte), Ok(None));
        }
        assert_eq!(decoder.push(0), Err(WireError::Length));
        decoder.reset();
        for byte in [1, 8, 0] {
            assert_eq!(decoder.push(byte), Ok(None));
        }
        assert_eq!(decoder.push(1), Err(WireError::Length));
    }
    #[test]
    fn invalid_payload_and_identity_refuse() {
        assert_eq!(
            Frame::new(Kind::Key, 0, 1, 1, b"q"),
            Err(WireError::Identity)
        );
        assert_eq!(
            Frame::new(Kind::Key, 1, 0, 1, b"q"),
            Err(WireError::Identity)
        );
        assert_eq!(
            Frame::new(Kind::Key, 1, 1, 0, b"q"),
            Err(WireError::Correlation)
        );
        assert_eq!(Frame::new(Kind::Key, 1, 1, 1, &[]), Err(WireError::Payload));
        assert_eq!(
            Frame::new(Kind::Key, 1, 1, 1, &[0; 33]),
            Err(WireError::Length)
        );
        assert_eq!(
            Frame::new(Kind::Declare, 1, 0, 1, &[0]),
            Err(WireError::Payload)
        );
        assert_eq!(
            Frame::new(Kind::Hello, 1, 0, 0, &[1, 2, 1]),
            Err(WireError::Payload)
        );
        assert_eq!(
            Frame::new(Kind::Refused, 1, 0, 1, &[99]),
            Err(WireError::Payload)
        );
        assert_eq!(
            Frame::new(Kind::Ready, 1, 1, 1, &[0]),
            Err(WireError::Payload)
        );
        let frame = Frame::new(Kind::Key, 8, 21, 2, b"x").unwrap();
        for identity in [(9, 21, 2), (8, 20, 2), (8, 21, 1)] {
            assert_eq!(
                frame.matches(identity.0, identity.1, identity.2),
                Err(WireError::Correlation)
            );
        }
        assert_eq!(frame.matches(8, 21, 2), Ok(()));
    }
    #[test]
    fn decoder_handles_multiple_frames_without_an_unbounded_buffer() {
        let frame = Frame::new(Kind::Key, 8, 21, 2, &[b'x'; 32]).unwrap();
        let mut bytes = [0; MAX_FRAME];
        let n = frame.encode(&mut bytes).unwrap();
        let mut decoder = Decoder::new(Direction::OwnerToChild);
        for _ in 0..40 {
            for (index, byte) in bytes[..n].iter().enumerate() {
                assert_eq!(
                    decoder.push(*byte),
                    Ok(if index + 1 == n { Some(frame) } else { None })
                );
            }
            assert!(!decoder.is_partial());
        }
        assert!(frame.encode(&mut [0; MAX_FRAME - 1]).is_err());
    }
    #[test]
    fn counters_are_separate_and_exhaustion_never_reuses_identity() {
        let mut child = Counter::new();
        let mut lease = Counter::new();
        assert_eq!(child.next(), Ok(1));
        assert_eq!(child.next(), Ok(2));
        assert_eq!(lease.next(), Ok(1));
        let mut exhausted = Counter(u64::MAX - 1);
        assert_eq!(exhausted.next(), Ok(u64::MAX));
        assert_eq!(exhausted.next(), Err(WireError::Exhausted));
        assert_eq!(exhausted.next(), Err(WireError::Exhausted));
    }
    #[test]
    fn actual_frame_roundtrip_is_bounded() {
        let frame = Frame::new(Kind::Key, 8, 21, 1, b"q").unwrap();
        let mut bytes = [0; MAX_FRAME];
        assert_eq!(frame.encode(&mut bytes), Ok(29));
        assert_eq!(&bytes[..4], &[VERSION, Kind::Key as u8, 1, 0]);
    }
}
