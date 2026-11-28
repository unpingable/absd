//! The engine seam under the unchanged datagram grant/channel contract.
//! Kept in its own module so the contract module's items are unchanged.

use super::*;

/// The NIC holder's datagram engine, below the unchanged grant/channel
/// contract (`Session`, `channel::Channel`). `Stack` (smoltcp) is the default
/// implementation; an alternative engine implements the same four calls with
/// the same refusals, bounds and generation rules (docs/NATIVE-UDP.md).
/// Only the trusted NIC holder holds the implementing value.
pub trait Service {
    fn datagram_bind(&mut self, grant: Grant) -> Result<Endpoint, Error>;
    fn datagram_send(
        &mut self,
        endpoint: Endpoint,
        peer: Address,
        bytes: &[u8],
    ) -> Result<(), Error>;
    fn datagram_receive(
        &mut self,
        endpoint: Endpoint,
        bytes: &mut [u8],
    ) -> Result<(usize, Address), Error>;
    fn datagram_close(&mut self, endpoint: Endpoint) -> Result<(), Error>;
}

// Forwarding shims, always inlined so the reference build's call graph
// (and so its code) is the one it had before the seam existed.
#[cfg(feature = "smoltcp")]
impl<L: Link> Service for Stack<L> {
    #[inline(always)]
    fn datagram_bind(&mut self, grant: Grant) -> Result<Endpoint, Error> {
        Stack::datagram_bind(self, grant)
    }
    #[inline(always)]
    fn datagram_send(
        &mut self,
        endpoint: Endpoint,
        peer: Address,
        bytes: &[u8],
    ) -> Result<(), Error> {
        Stack::datagram_send(self, endpoint, peer, bytes)
    }
    #[inline(always)]
    fn datagram_receive(
        &mut self,
        endpoint: Endpoint,
        bytes: &mut [u8],
    ) -> Result<(usize, Address), Error> {
        Stack::datagram_receive(self, endpoint, bytes)
    }
    #[inline(always)]
    fn datagram_close(&mut self, endpoint: Endpoint) -> Result<(), Error> {
        Stack::datagram_close(self, endpoint)
    }
}

impl Endpoint {
    /// For a [`Service`] implementation only: its own engine instance, table
    /// slot and generation. The engine validates every field on each call;
    /// a reference minted here carries no authority of its own.
    pub const fn engine(instance: u64, slot: usize, epoch: u64) -> Self {
        Self {
            instance,
            slot,
            epoch,
        }
    }
    pub const fn instance(self) -> u64 {
        self.instance
    }
    pub const fn slot(self) -> usize {
        self.slot
    }
    pub const fn epoch(self) -> u64 {
        self.epoch
    }
}
