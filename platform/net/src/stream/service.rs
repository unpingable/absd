//! The native stream engine implements this contract beneath Session and Channel.
use super::{Endpoint, Error, Grant, Status};

pub trait Service {
    /// Reserves authority and resources only; no handshake until CONNECT.
    fn stream_grant(&mut self, grant: Grant) -> Result<Endpoint, Error>;
    fn stream_connect(&mut self, endpoint: Endpoint) -> Result<Status, Error>;
    fn stream_status(&mut self, endpoint: Endpoint) -> Result<Status, Error>;
    /// Success means locally queued bytes, never peer/application receipt.
    fn stream_write(&mut self, endpoint: Endpoint, bytes: &[u8]) -> Result<usize, Error>;
    fn stream_read(&mut self, endpoint: Endpoint, bytes: &mut [u8]) -> Result<usize, Error>;
    /// FIN after queued data; read authority and the handle are retained.
    fn stream_shutdown_write(&mut self, endpoint: Endpoint) -> Result<(), Error>;
    fn stream_close(&mut self, endpoint: Endpoint) -> Result<(), Error>;
    fn stream_abort(&mut self, endpoint: Endpoint) -> Result<(), Error>;
    /// Inbound (server) grants; an engine without them refuses.
    fn stream_listen(&mut self, _endpoint: Endpoint) -> Result<Status, Error> {
        Err(Error::Invalid)
    }
    fn stream_accept(&mut self, _endpoint: Endpoint) -> Result<Status, Error> {
        Err(Error::Invalid)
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
