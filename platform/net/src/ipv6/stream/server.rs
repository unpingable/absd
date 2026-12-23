//! One preauthorized on-link inbound flow; packets never mint grants.
//! This v3/family-6 protocol is separate from the outbound v2 Session.
use super::*;

pub const VERSION: u8 = 3;
pub const LISTEN: u8 = 32;
pub const ACCEPT: u8 = 33;
pub use super::{FAMILY, HEADER, MAX_MESSAGE};
mod channel;
mod client;
pub use channel::{Channel, transact};
pub use client::Client;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub local_port: u16,
    pub peer: Address,
    /// 100..=10,000 ms from LISTEN, bounded by the original owner lifetime.
    pub accept_timeout_ms: u64,
    /// 100..=60,000 ms from owner construction, never renewed by ACCEPT.
    pub lifetime_ms: u64,
}

/// The scoped IPv6 inbound grant's engine side (absd-coord #156 N3), beside
/// the outbound contract ([`super::Service`]): construction with its
/// exact-peer filter, LISTEN and ACCEPT, the strict channel's authority
/// recheck and the software discard. `Stack` forwards each method to its
/// inherent method; each engine is held to those semantics by the same
/// request-byte comparison in host tests.
pub trait Service: super::Service {
    fn ipv6_stream_server_grant(&mut self, grant: Grant) -> Result<Endpoint, Error>;
    fn ipv6_stream_listen(&mut self, endpoint: Endpoint) -> Result<Status, Error>;
    fn ipv6_stream_accept(&mut self, endpoint: Endpoint) -> Result<Status, Error>;
    /// Whether the endpoint still has authority (live or acknowledging its
    /// terminal operation, no fault, link up, clock monotonic, within its
    /// deadlines); refreshes its clock when it has.
    fn ipv6_stream_server_authorized(&mut self, endpoint: Endpoint, terminal_ack: bool) -> bool;
    /// Immediate software discard; no reset is sent.
    fn ipv6_stream_server_discard(&mut self, endpoint: Endpoint);
}

pub struct Session {
    endpoint: Endpoint,
    peer: Address,
    terminal_ack: bool,
}
impl Session {
    pub fn grant<S: Service + ?Sized>(stack: &mut S, grant: Grant) -> Result<Self, Error> {
        Ok(Self {
            endpoint: stack.ipv6_stream_server_grant(grant)?,
            peer: grant.peer,
            terminal_ack: false,
        })
    }
    /// The engine reference this session serves (no authority of its own:
    /// the engine validates it on every call).
    pub fn endpoint(&self) -> Endpoint {
        self.endpoint
    }
    pub fn request<S: Service + ?Sized>(
        &mut self,
        stack: &mut S,
        request: &[u8],
        reply: &mut [u8; MAX_MESSAGE],
    ) -> usize {
        reply[..HEADER].fill(0);
        reply[0] = VERSION;
        reply[1] = request.get(1).copied().unwrap_or(0);
        reply[3] = FAMILY;
        reply[4..20].copy_from_slice(&self.peer.ip);
        reply[20..24].copy_from_slice(&self.peer.scope.to_be_bytes());
        reply[24..26].copy_from_slice(&self.peer.port.to_be_bytes());
        let result = (|| {
            if request.len() < HEADER
                || request[0] != VERSION
                || request[2] != 0
                || request[3] != FAMILY
            {
                return Err(Error::Invalid);
            }
            if request[4..20] != self.peer.ip
                || request[20..24] != self.peer.scope.to_be_bytes()
                || request[24..26] != self.peer.port.to_be_bytes()
            {
                return Err(Error::Denied);
            }
            let length = u16::from_be_bytes([request[26], request[27]]) as usize;
            if request[1] != WRITE && request.len() != HEADER {
                return Err(Error::Invalid);
            }
            match request[1] {
                LISTEN | ACCEPT | STATUS => {
                    if length != 0 {
                        return Err(Error::Invalid);
                    }
                    let status = match request[1] {
                        LISTEN => stack.ipv6_stream_listen(self.endpoint)?,
                        ACCEPT => stack.ipv6_stream_accept(self.endpoint)?,
                        _ => stack.ipv6_stream_status(self.endpoint)?,
                    };
                    reply[HEADER] = u8::from(status.connected)
                        | (u8::from(status.write_closed) << 1)
                        | (u8::from(status.peer_finished) << 2);
                    reply[26..28].copy_from_slice(&1u16.to_be_bytes());
                    Ok(1)
                }
                WRITE => {
                    if length > MAX_IO || request.len() != HEADER + length {
                        return Err(Error::Invalid);
                    }
                    let n = stack.ipv6_stream_write(self.endpoint, &request[HEADER..])?;
                    reply[26..28].copy_from_slice(&(n as u16).to_be_bytes());
                    Ok(0)
                }
                READ => {
                    if length == 0 || length > MAX_IO {
                        return Err(Error::Invalid);
                    }
                    let n = stack
                        .ipv6_stream_read(self.endpoint, &mut reply[HEADER..HEADER + length])?;
                    reply[26..28].copy_from_slice(&(n as u16).to_be_bytes());
                    Ok(n)
                }
                SHUTDOWN_WRITE | CLOSE | ABORT => {
                    if length != 0 {
                        return Err(Error::Invalid);
                    }
                    match request[1] {
                        SHUTDOWN_WRITE => stack.ipv6_stream_shutdown_write(self.endpoint)?,
                        CLOSE => stack.ipv6_stream_close(self.endpoint)?,
                        _ => stack.ipv6_stream_abort(self.endpoint)?,
                    };
                    if request[1] != SHUTDOWN_WRITE {
                        self.terminal_ack = true;
                    }
                    Ok(0)
                }
                _ => Err(Error::Invalid),
            }
        })();
        match result {
            Ok(n) => HEADER + n,
            Err(e) => {
                reply[2] = e.code();
                reply[26..28].fill(0);
                HEADER
            }
        }
    }
    pub fn revoke<S: Service + ?Sized>(&mut self, stack: &mut S) {
        if !self.terminal_ack {
            stack.ipv6_stream_server_discard(self.endpoint);
        }
    }
}
