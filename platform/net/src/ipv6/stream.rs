//! Native exact-peer scoped IPv6 outbound TCP streams. Only the NIC holder constructs grants.
//! Clients use a dedicated pipe capability, never an engine socket or NIC.
pub use super::session::{FAMILY, HEADER, MAX_MESSAGE, VERSION};
use super::*;
pub use crate::stream::{
    ABORT, CLOSE, CONNECT, Error, READ, SHUTDOWN_WRITE, STATUS, Status, WRITE,
};
pub mod channel;
pub mod client;
pub mod server;
mod service;
pub use channel::Channel;
pub use client::Client;
pub use service::Service;

pub const MAX_ENDPOINTS: usize = 8;
pub const BUFFER_BYTES: usize = 1024;
// TCP requires a configured path at least as large as the Stack's immutable
// IP MTU (default 1500/MSS1440, opt-in 1280/MSS1220), including any explicit
// router. Smaller paths and dynamic PTB adaptation remain unsupported.
pub const MAX_IO: usize = 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub local_port: u16,
    pub peer: Address,
    /// 100..=10,000 ms from the first CONNECT request.
    pub connect_timeout_ms: u64,
    /// 100..=60,000 ms from grant construction, at least connect_timeout_ms.
    pub lifetime_ms: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    instance: u64,
    slot: usize,
    epoch: u64,
}

/// One implicit endpoint per service channel; no endpoint selector in requests.
pub struct Session {
    endpoint: Endpoint,
    peer: Address,
}
impl Session {
    pub fn grant<S: Service + ?Sized>(stack: &mut S, grant: Grant) -> Result<Self, Error> {
        Ok(Self {
            endpoint: stack.ipv6_stream_grant(grant)?,
            peer: grant.peer,
        })
    }
    pub fn revoke<S: Service + ?Sized>(&mut self, stack: &mut S) {
        let _ = stack.ipv6_stream_abort(self.endpoint);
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
                || (request[2] != 0 || request[3] != FAMILY)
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
                CONNECT | STATUS => {
                    if length != 0 {
                        return Err(Error::Invalid);
                    }
                    let status = if request[1] == CONNECT {
                        stack.ipv6_stream_connect(self.endpoint)?
                    } else {
                        stack.ipv6_stream_status(self.endpoint)?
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
}
