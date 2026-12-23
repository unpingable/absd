//! One preauthorized inbound flow, not a general accept loop. LISTEN and
//! ACCEPT consume the owner's existing endpoint; packets never mint grants.
use super::*;
use crate::datagram::channel::Pipe;

pub const VERSION: u8 = 3;
pub const LISTEN: u8 = 32;
pub const ACCEPT: u8 = 33;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub local_port: u16,
    pub peer: Address,
    /// 100..=10,000 ms from LISTEN, bounded by the original grant lifetime.
    pub accept_timeout_ms: u64,
    /// 100..=60,000 ms from owner construction, never renewed by ACCEPT.
    pub lifetime_ms: u64,
}

/// The latest checksum-validated peer-tuple refusal at the server filter.
/// Addresses describe this observation, not authenticated or stable identity.
/// No packet bytes, handles, authority or unbounded history are retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerRefusal {
    pub source: Address,
    pub destination: Address,
    pub expected_peer: Address,
    pub tcp_flags: u8,
    pub tcp_sequence: u32,
    pub frame_bytes: usize,
}

/// The inbound grant's engine side, beside the outbound contract
/// ([`super::Service`], which also carries LISTEN and ACCEPT): construction
/// with its exact-peer filter, the strict channel's authority recheck, and
/// the software discard. Implemented by `Stack` and the ABSD engine.
pub trait Service: super::Service {
    fn stream_server_grant(&mut self, grant: Grant) -> Result<Endpoint, Error>;
    /// Whether the endpoint still has authority (live or acknowledging its
    /// terminal operation, no fault, link up, clock monotonic, within its
    /// deadlines); refreshes its clock when it has, discards it when not.
    fn stream_server_authorized(&mut self, endpoint: Endpoint, terminal_ack: bool) -> bool;
    /// Immediate software discard; no terminal reset is retained.
    fn stream_server_discard(&mut self, endpoint: Endpoint);
}

/// Typed v3/family4 session, with one implicit owner-issued endpoint.
pub struct Session {
    inner: super::Session,
    terminal_ack: bool,
}
impl Session {
    pub fn grant<S: Service + ?Sized>(stack: &mut S, grant: Grant) -> Result<Self, Error> {
        Ok(Self {
            inner: super::Session {
                endpoint: stack.stream_server_grant(grant)?,
                peer: grant.peer,
                inbound: true,
                mtu_refusal: false,
            },
            terminal_ack: false,
        })
    }
    pub fn request<S: super::Service + ?Sized>(
        &mut self,
        stack: &mut S,
        bytes: &[u8],
        reply: &mut [u8; crate::datagram::MAX_MESSAGE],
    ) -> usize {
        let n = self.inner.request(stack, bytes, reply);
        if reply[2] == 0 && matches!(bytes.get(1), Some(&CLOSE) | Some(&ABORT)) {
            // This permits the terminal acknowledgement and bounded drain,
            // never fresh endpoint operations or a renewed lifetime.
            self.terminal_ack = true;
        }
        n
    }
    pub fn revoke<S: super::Service + ?Sized>(&mut self, stack: &mut S) {
        self.inner.revoke(stack)
    }
    /// The engine reference this session serves (no authority of its own:
    /// the engine validates it on every call).
    pub fn endpoint(&self) -> Endpoint {
        self.inner.endpoint
    }
}
impl<S: Service + ?Sized> channel::Handler<S> for Session {
    fn request(
        &mut self,
        stack: &mut S,
        bytes: &[u8],
        reply: &mut [u8; crate::datagram::MAX_MESSAGE],
    ) -> usize {
        self.request(stack, bytes, reply)
    }
    fn revoke(&mut self, stack: &mut S) {
        self.revoke(stack)
    }
    fn authorized(&mut self, stack: &mut S) -> bool {
        stack.stream_server_authorized(self.inner.endpoint, self.terminal_ack)
    }
    fn fence(&mut self, stack: &mut S) {
        stack.stream_server_discard(self.inner.endpoint);
    }
}
pub struct Channel(channel::Channel<Session>);
impl Channel {
    pub fn grant<S: Service + ?Sized>(stack: &mut S, grant: Grant) -> Result<Self, Error> {
        Ok(Self(
            channel::Channel::new(Session::grant(stack, grant)?).strict(),
        ))
    }
    pub fn poll<S: Service + ?Sized, P: Pipe>(&mut self, stack: &mut S, pipe: &mut P) -> bool {
        self.0.poll(stack, pipe)
    }
    pub fn revoke<S: Service + ?Sized>(&mut self, stack: &mut S) {
        self.0.revoke(stack)
    }
    pub fn live(&self) -> bool {
        self.0.live()
    }
    /// The engine reference this channel serves (no authority of its own).
    pub fn endpoint(&self) -> Endpoint {
        self.0.session().endpoint()
    }
}
pub struct Client<P: Pipe>(super::Client<P>, bool);
impl<P: Pipe> Client<P> {
    pub fn new(pipe: P, peer: Address, pause: fn(u64)) -> Self {
        Self(super::Client::server(pipe, peer, pause), false)
    }
    pub fn accept(&mut self, deadline: u64) -> Result<(), Error> {
        if self.1 {
            return Err(Error::Invalid);
        }
        self.0.connect(deadline)?;
        self.1 = true;
        Ok(())
    }
    pub fn read(&mut self, bytes: &mut [u8], deadline: u64) -> Result<usize, Error> {
        if !self.1 {
            return Err(Error::Again);
        }
        self.0.read(bytes, deadline)
    }
    pub fn write_all(&mut self, bytes: &[u8], deadline: u64) -> Result<(), Error> {
        if !self.1 {
            return Err(Error::Again);
        }
        self.0.write_all(bytes, deadline)
    }
    pub fn shutdown_write(&mut self, deadline: u64) -> Result<(), Error> {
        if !self.1 {
            return Err(Error::Again);
        }
        self.0.shutdown_write(deadline)
    }
    pub fn close(&mut self, deadline: u64) -> Result<(), Error> {
        self.0.close(deadline)
    }
}

/// One typed v3 transaction. Partial failures retire the caller's pipe; a
/// possibly executed WRITE must not be retried. Client enforces that rule.
pub fn transact<P: Pipe>(
    pipe: &mut P,
    request: &[u8],
    reply: &mut [u8; crate::datagram::MAX_MESSAGE],
    timeout: u64,
) -> Result<usize, i64> {
    crate::datagram::channel::transact_versioned(pipe, request, reply, timeout, VERSION, 4)
}
