//! Bounded static, on-link IPv6 UDP. Only the NIC holder installs an
//! address/link identity and creates exact peer grants. Neighbor discovery
//! resolves delivery addresses; received packets never construct authority.

pub use crate::datagram::Error;
pub mod channel;
pub mod dns;
pub mod dns_tcp;
pub mod feedback;
pub mod routing;
pub mod session;
mod service;
pub use service::Service;
pub mod stream;

pub const MAX_DATAGRAM: usize = 1232;
pub const QUEUE_PACKETS: usize = 4;
pub const MAX_ENDPOINTS: usize = 8;

/// One owner-configured address and link identity. Scope is an owner-issued
/// service-local interface identity, not a field trusted from a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub address: [u8; 16],
    pub prefix_len: u8,
    pub scope: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: [u8; 16],
    pub port: u16,
    pub scope: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub local_port: u16,
    pub peer: Address,
}

/// Process-local reference to one implementation generation. This Rust
/// representation is neither a transferable schema nor a capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    instance: u64,
    slot: usize,
    epoch: u64,
}
