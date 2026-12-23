//! Observed ICMPv6 errors about complete, recently submitted UDP packets.
//! No route, socket, address, retry or packet-construction authority follows.

pub const RECENT_MS: u64 = 1000;
pub const HISTORY: usize = 4;
/// Complete invoking packet must fit the minimum-MTU error envelope.
pub const MAX_QUOTE: usize = 1232;
pub const WIRE_LEN: usize = 8;
pub const FEEDBACK: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub kind: u8,
    pub code: u8,
    /// Packet Too Big's untrusted 32-bit MTU; zero for other errors.
    pub detail: u32,
}
impl Observation {
    pub fn encode(self) -> [u8; WIRE_LEN] {
        let mut bytes = [self.kind, self.code, 0, 0, 0, 0, 0, 0];
        bytes[4..].copy_from_slice(&self.detail.to_be_bytes());
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != WIRE_LEN || bytes[2..4] != [0, 0] {
            return None;
        }
        let result = Self {
            kind: bytes[0],
            code: bytes[1],
            detail: u32::from_be_bytes(bytes[4..8].try_into().ok()?),
        };
        match (result.kind, result.code, result.detail) {
            (1, 0..=6, 0) | (3, 0..=1, 0) | (2, 0, 1..=u32::MAX) => Some(result),
            _ => None,
        }
    }
}
/// Internal proof-framer stamp, not a transferable capability or wire token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub(super) endpoint: super::Endpoint,
    pub(super) generation: u64,
}
impl Stamp {
    /// For a [`super::Service`] implementation only: the endpoint and the
    /// engine's feedback generation when FEEDBACK answered. The engine
    /// validates it; it carries no authority of its own.
    #[doc(hidden)]
    pub const fn engine(endpoint: super::Endpoint, generation: u64) -> Self {
        Self { endpoint, generation }
    }
    pub const fn endpoint(self) -> super::Endpoint {
        self.endpoint
    }
    pub const fn generation(self) -> u64 {
        self.generation
    }
}
