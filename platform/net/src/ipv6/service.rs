//! The static on-link IPv6 datagram contract as a trait (absd-coord #156
//! N3), so `Session` serves it on either engine. `Stack` forwards each
//! method to its inherent method of the same name.
use super::*;

pub trait Service {
    fn configure_ipv6(&mut self, config: Config) -> Result<(), Error>;
    fn ipv6_config(&self) -> Option<Config>;
    fn ipv6_bind(&mut self, grant: Grant) -> Result<Endpoint, Error>;
    fn ipv6_send(&mut self, endpoint: Endpoint, peer: Address, bytes: &[u8]) -> Result<(), Error>;
    fn ipv6_receive(&mut self, endpoint: Endpoint, bytes: &mut [u8]) -> Result<(usize, Address), Error>;
    fn ipv6_feedback(&mut self, endpoint: Endpoint) -> Result<Option<feedback::Observation>, Error>;
    fn ipv6_close(&mut self, endpoint: Endpoint) -> Result<(), Error>;
    fn ipv6_fence(&mut self);
    /// The framed channel's FEEDBACK guard: a stamp of the endpoint and the
    /// engine's feedback generation (bumped by a failed link I/O or a clock
    /// rewind), checked again before the reply is released.
    fn ipv6_feedback_stamp(&mut self, endpoint: Endpoint) -> Result<feedback::Stamp, Error>;
    fn ipv6_feedback_valid(&mut self, stamp: feedback::Stamp) -> bool;
    /// The one owner-configured /128 route (`routing::Route`): installed
    /// once, before any IPv6 grant; it admits nothing by itself.
    fn configure_ipv6_route(&mut self, route: routing::Route) -> Result<(), Error>;
    fn ipv6_route(&self) -> Option<routing::Route>;
}

// Forwarding shims, always inlined so the reference build's call graph is
// the one it had before the seam existed.

impl Endpoint {
    /// For a [`Service`] implementation only: its own engine instance, table
    /// slot and generation. The engine validates every field on each call;
    /// a reference minted here carries no authority of its own.
    #[doc(hidden)]
    pub const fn engine(instance: u64, slot: usize, epoch: u64) -> Self {
        Self { instance, slot, epoch }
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
