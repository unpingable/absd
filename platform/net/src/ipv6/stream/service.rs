//! The scoped IPv6 outbound stream grant contract as a trait (absd-coord
//! #156 N3), so `Session` serves it on either engine. `Stack` forwards each
//! method to its inherent method of the same name; each engine is held to
//! those semantics by the same request-byte comparison in host tests.
use super::{Endpoint, Error, Grant, Status};
#[cfg(feature = "smoltcp")]
use crate::{Link, Stack};

pub trait Service {
    /// Reserves authority and resources only; no handshake until CONNECT.
    fn ipv6_stream_grant(&mut self, grant: Grant) -> Result<Endpoint, Error>;
    fn ipv6_stream_connect(&mut self, endpoint: Endpoint) -> Result<Status, Error>;
    fn ipv6_stream_status(&mut self, endpoint: Endpoint) -> Result<Status, Error>;
    /// Success means locally queued bytes, never peer/application receipt.
    fn ipv6_stream_write(&mut self, endpoint: Endpoint, bytes: &[u8]) -> Result<usize, Error>;
    fn ipv6_stream_read(&mut self, endpoint: Endpoint, bytes: &mut [u8]) -> Result<usize, Error>;
    /// FIN after queued data; read authority and the handle are retained.
    fn ipv6_stream_shutdown_write(&mut self, endpoint: Endpoint) -> Result<(), Error>;
    fn ipv6_stream_close(&mut self, endpoint: Endpoint) -> Result<(), Error>;
    fn ipv6_stream_abort(&mut self, endpoint: Endpoint) -> Result<(), Error>;
    /// Local fencing discards queues; it cannot recall emitted data.
    fn ipv6_stream_fence(&mut self);
}

// Forwarding shims, always inlined so the reference build's call graph is
// the one it had before the seam existed.
#[cfg(feature = "smoltcp")]
impl<L: Link> Service for Stack<L> {
    #[inline(always)]
    fn ipv6_stream_grant(&mut self, grant: Grant) -> Result<Endpoint, Error> {
        Stack::ipv6_stream_grant(self, grant)
    }
    #[inline(always)]
    fn ipv6_stream_connect(&mut self, endpoint: Endpoint) -> Result<Status, Error> {
        Stack::ipv6_stream_connect(self, endpoint)
    }
    #[inline(always)]
    fn ipv6_stream_status(&mut self, endpoint: Endpoint) -> Result<Status, Error> {
        Stack::ipv6_stream_status(self, endpoint)
    }
    #[inline(always)]
    fn ipv6_stream_write(&mut self, endpoint: Endpoint, bytes: &[u8]) -> Result<usize, Error> {
        Stack::ipv6_stream_write(self, endpoint, bytes)
    }
    #[inline(always)]
    fn ipv6_stream_read(&mut self, endpoint: Endpoint, bytes: &mut [u8]) -> Result<usize, Error> {
        Stack::ipv6_stream_read(self, endpoint, bytes)
    }
    #[inline(always)]
    fn ipv6_stream_shutdown_write(&mut self, endpoint: Endpoint) -> Result<(), Error> {
        Stack::ipv6_stream_shutdown_write(self, endpoint)
    }
    #[inline(always)]
    fn ipv6_stream_close(&mut self, endpoint: Endpoint) -> Result<(), Error> {
        Stack::ipv6_stream_close(self, endpoint)
    }
    #[inline(always)]
    fn ipv6_stream_abort(&mut self, endpoint: Endpoint) -> Result<(), Error> {
        Stack::ipv6_stream_abort(self, endpoint)
    }
    #[inline(always)]
    fn ipv6_stream_fence(&mut self) {
        Stack::ipv6_stream_fence(self)
    }
}

impl Endpoint {
    /// For a [`Service`] implementation only: its own engine instance, table
    /// slot and generation. The engine validates every field on each call;
    /// a reference minted here carries no authority of its own.
    #[doc(hidden)]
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
