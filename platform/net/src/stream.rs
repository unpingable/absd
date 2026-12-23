//! Native outbound TCP streams. Only the NIC holder constructs grants.
//! Clients use a dedicated pipe capability, never an engine socket or NIC.
use crate::datagram::Address;

pub const MAX_ENDPOINTS: usize = 8;
pub const BUFFER_BYTES: usize = 8192;
pub const MAX_IO: usize = 1024;
pub const MAX_MESSAGE: usize = MAX_IO + 12;
pub const VERSION: u8 = 1;
pub const CONNECT: u8 = 16;
pub const STATUS: u8 = 17;
pub const WRITE: u8 = 18;
pub const READ: u8 = 19;
pub const SHUTDOWN_WRITE: u8 = 20;
pub const CLOSE: u8 = 21;
pub const ABORT: u8 = 22;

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
pub enum Error {
    Invalid,
    Denied,
    InUse,
    Exhausted,
    Again,
    Eof,
    Closed,
    Stale,
    Timeout,
    LinkDown,
    DeviceFailed,
    LinkUnknown,
    WriteClosed,
    Oversize,
    Clock,
    /// Local framed IPC failed; a WRITE may already have queued bytes.
    Channel(i64),
    /// Experimental v4 terminal advice. Earlier queued/submitted effects remain unknown.
    FragmentationNeeded {
        mtu: u16,
    },
}
impl Error {
    pub fn code(self) -> u8 {
        match self {
            Self::Invalid => 1,
            Self::Denied => 2,
            Self::InUse => 3,
            Self::Exhausted => 4,
            Self::Again => 5,
            Self::Eof => 6,
            Self::Closed => 7,
            Self::Stale => 8,
            Self::Timeout => 9,
            Self::LinkDown => 10,
            Self::DeviceFailed => 11,
            Self::LinkUnknown => 12,
            Self::WriteClosed => 13,
            Self::Oversize => 14,
            Self::Clock => 15,
            Self::Channel(_) => 16,
            Self::FragmentationNeeded { .. } => mtu::STATUS,
        }
    }
    pub(crate) fn decode(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Invalid,
            2 => Self::Denied,
            3 => Self::InUse,
            4 => Self::Exhausted,
            5 => Self::Again,
            6 => Self::Eof,
            7 => Self::Closed,
            8 => Self::Stale,
            9 => Self::Timeout,
            10 => Self::LinkDown,
            11 => Self::DeviceFailed,
            12 => Self::LinkUnknown,
            13 => Self::WriteClosed,
            14 => Self::Oversize,
            15 => Self::Clock,
            _ => return None,
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub connected: bool,
    pub write_closed: bool,
    pub peer_finished: bool,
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
    inbound: bool,
    mtu_refusal: bool,
}
impl Session {
    pub fn grant<S: Service + ?Sized>(stack: &mut S, grant: Grant) -> Result<Self, Error> {
        Ok(Self {
            endpoint: stack.stream_grant(grant)?,
            peer: grant.peer,
            inbound: false,
            mtu_refusal: false,
        })
    }
    pub fn revoke<S: Service + ?Sized>(&mut self, stack: &mut S) {
        let _ = stack.stream_abort(self.endpoint);
    }
    pub fn request<S: Service + ?Sized>(
        &mut self,
        stack: &mut S,
        request: &[u8],
        reply: &mut [u8; crate::datagram::MAX_MESSAGE],
    ) -> usize {
        reply[..12].fill(0);
        let version = if self.inbound {
            server::VERSION
        } else if self.mtu_refusal {
            mtu::VERSION
        } else {
            VERSION
        };
        let family = if self.inbound { 4 } else { 0 };
        reply[0] = version;
        reply[3] = family;
        reply[1] = request.get(1).copied().unwrap_or(0);
        reply[4..8].copy_from_slice(&self.peer.ip);
        reply[8..10].copy_from_slice(&self.peer.port.to_be_bytes());
        let result = (|| {
            if request.len() < 12
                || request[0] != version
                || request[2] != 0
                || request[3] != family
            {
                return Err(Error::Invalid);
            }
            if request[4..8] != self.peer.ip || request[8..10] != self.peer.port.to_be_bytes() {
                return Err(Error::Denied);
            }
            let length = u16::from_be_bytes([request[10], request[11]]) as usize;
            if request[1] != WRITE && request.len() != 12 {
                return Err(Error::Invalid);
            }
            match request[1] {
                CONNECT | STATUS | server::LISTEN | server::ACCEPT => {
                    if length != 0 {
                        return Err(Error::Invalid);
                    }
                    let status = match request[1] {
                        CONNECT if !self.inbound => stack.stream_connect(self.endpoint)?,
                        server::LISTEN if self.inbound => stack.stream_listen(self.endpoint)?,
                        server::ACCEPT if self.inbound => stack.stream_accept(self.endpoint)?,
                        STATUS => stack.stream_status(self.endpoint)?,
                        _ => return Err(Error::Invalid),
                    };
                    reply[12] = u8::from(status.connected)
                        | (u8::from(status.write_closed) << 1)
                        | (u8::from(status.peer_finished) << 2);
                    reply[10..12].copy_from_slice(&1u16.to_be_bytes());
                    Ok(1)
                }
                WRITE => {
                    if length > MAX_IO || request.len() != 12 + length {
                        return Err(Error::Invalid);
                    }
                    let n = stack.stream_write(self.endpoint, &request[12..])?;
                    reply[10..12].copy_from_slice(&(n as u16).to_be_bytes());
                    Ok(0)
                }
                READ => {
                    if length == 0 || length > MAX_IO {
                        return Err(Error::Invalid);
                    }
                    let n = stack.stream_read(self.endpoint, &mut reply[12..12 + length])?;
                    reply[10..12].copy_from_slice(&(n as u16).to_be_bytes());
                    Ok(n)
                }
                SHUTDOWN_WRITE | CLOSE | ABORT => {
                    if length != 0 {
                        return Err(Error::Invalid);
                    }
                    match request[1] {
                        SHUTDOWN_WRITE => stack.stream_shutdown_write(self.endpoint)?,
                        CLOSE => stack.stream_close(self.endpoint)?,
                        _ => stack.stream_abort(self.endpoint)?,
                    };
                    Ok(0)
                }
                _ => Err(Error::Invalid),
            }
        })();
        match result {
            Ok(n) => 12 + n,
            Err(e) => {
                reply[2] = e.code();
                reply[10..12].fill(0);
                if let Error::FragmentationNeeded { mtu } = e {
                    // This error can originate only from an opt-in endpoint.
                    // Never expose new semantics on a legacy or server channel.
                    if self.mtu_refusal {
                        reply[10..12].copy_from_slice(&mtu.to_be_bytes());
                    } else {
                        reply[2] = Error::Invalid.code();
                    }
                }
                12
            }
        }
    }
}
pub mod channel;
pub mod client;
mod service;
pub use service::Service;
pub use client::Client;

pub mod server;

/// Explicit experimental stream v4 policy and bounded observer.
pub mod mtu;
