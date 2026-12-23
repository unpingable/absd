//! Native static-IPv4 datagrams. The NIC holder constructs exact grants;
//! clients receive a dedicated pipe session, never a NIC or socket number.
//! See docs/NATIVE-UDP.md for authority, bounds and replacement semantics.

pub const MAX_DATAGRAM: usize = 1472;
pub const QUEUE_PACKETS: usize = 4;
pub const MAX_ENDPOINTS: usize = 8;
pub const MAX_MESSAGE: usize = MAX_DATAGRAM + 12;
pub const VERSION: u8 = 1;
pub const SEND: u8 = 1;
pub const RECEIVE: u8 = 2;
pub const CLOSE: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: [u8; 4],
    pub port: u16,
}

/// Only the trusted NIC holder creates grants. Local ports are explicit,
/// nonprivileged, exclusive and bound to the configured local IPv4 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub local_port: u16,
    pub peer: Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    InUse,
    Exhausted,
    Oversize,
    Again,
    /// The queued datagram remains intact for a larger receive.
    TooSmall {
        needed: usize,
    },
    Stale,
    LinkDown,
    DeviceFailed,
    LinkUnknown,
    /// Matched, unauthenticated feedback about a recently submitted packet.
    Icmp(crate::icmp::Error),
    /// This grant learned a smaller ceiling; no packet was enqueued.
    PathMtu {
        maximum: usize,
    },
}

impl Error {
    pub fn code(self) -> u8 {
        match self {
            Self::Invalid => 1,
            Self::Denied => 2,
            Self::InUse => 3,
            Self::Exhausted => 4,
            Self::Oversize => 5,
            Self::Again => 6,
            Self::TooSmall { .. } => 7,
            Self::Stale => 8,
            Self::LinkDown => 9,
            Self::DeviceFailed => 10,
            Self::LinkUnknown => 11,
            Self::Icmp(crate::icmp::Error::DestinationUnreachable { .. }) => 12,
            Self::Icmp(crate::icmp::Error::TimeExceeded { .. }) => 13,
            Self::Icmp(crate::icmp::Error::FragmentationNeeded { .. }) => 14,
            Self::PathMtu { .. } => 15,
        }
    }
}

/// A service-local reference, not a serializable authority token. A client
/// uses its kernel pipe capability; request bytes never select an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    instance: u64,
    slot: usize,
    epoch: u64,
}

/// One channel's implicit endpoint. A request cannot select another
/// channel's grant. The owner must close it at pipe EOF/error/partial-frame
/// timeout; the target adapter below enforces that lifecycle.
pub struct Session {
    endpoint: Endpoint,
}

impl Session {
    pub fn grant<S: Service>(stack: &mut S, grant: Grant) -> Result<Self, Error> {
        Ok(Self {
            endpoint: stack.datagram_bind(grant)?,
        })
    }

    pub fn revoke<S: Service>(&mut self, stack: &mut S) {
        let _ = stack.datagram_close(self.endpoint);
    }

    /// Request: version, opcode, reserved[2], peer IPv4, peer port BE,
    /// length BE, data (SEND only). RECEIVE length is buffer capacity.
    /// Reply: version, opcode, status, reserved, peer, port, length BE,
    /// data (successful RECEIVE only). Other replies are exactly 12 bytes.
    /// Malformed messages never execute an operation.
    pub fn request<S: Service>(
        &mut self,
        stack: &mut S,
        request: &[u8],
        reply: &mut [u8; MAX_MESSAGE],
    ) -> usize {
        reply[..12].fill(0);
        reply[0] = VERSION;
        reply[1] = request.get(1).copied().unwrap_or(0);
        let result = (|| {
            if request.len() < 12 || request[0] != VERSION || request[2..4] != [0, 0] {
                return Err(Error::Invalid);
            }
            let peer = Address {
                ip: request[4..8].try_into().unwrap(),
                port: u16::from_be_bytes(request[8..10].try_into().unwrap()),
            };
            let length = u16::from_be_bytes(request[10..12].try_into().unwrap()) as usize;
            match request[1] {
                SEND => {
                    if request.len() != 12 + length {
                        return Err(Error::Invalid);
                    }
                    stack.datagram_send(self.endpoint, peer, &request[12..])?;
                    Ok(0)
                }
                RECEIVE => {
                    if request.len() != 12
                        || peer
                            != (Address {
                                ip: [0; 4],
                                port: 0,
                            })
                        || length > MAX_DATAGRAM
                    {
                        return Err(Error::Invalid);
                    }
                    let (length, peer) =
                        stack.datagram_receive(self.endpoint, &mut reply[12..12 + length])?;
                    reply[4..8].copy_from_slice(&peer.ip);
                    reply[8..10].copy_from_slice(&peer.port.to_be_bytes());
                    reply[10..12].copy_from_slice(&(length as u16).to_be_bytes());
                    Ok(length)
                }
                CLOSE => {
                    if request.len() != 12 || request[4..12] != [0; 8] {
                        return Err(Error::Invalid);
                    }
                    stack.datagram_close(self.endpoint)?;
                    Ok(0)
                }
                _ => Err(Error::Invalid),
            }
        })();
        match result {
            Ok(length) => 12 + length,
            Err(error) => {
                reply[2] = error.code();
                if let Error::TooSmall { needed } = error {
                    reply[10..12].copy_from_slice(&(needed as u16).to_be_bytes());
                }
                let detail = match error {
                    Error::Icmp(
                        crate::icmp::Error::DestinationUnreachable { code }
                        | crate::icmp::Error::TimeExceeded { code },
                    ) => Some(code as u16),
                    Error::Icmp(crate::icmp::Error::FragmentationNeeded { mtu }) => Some(mtu),
                    Error::PathMtu { maximum } => Some(maximum as u16),
                    _ => None,
                };
                if let Some(detail) = detail {
                    reply[10..12].copy_from_slice(&detail.to_be_bytes());
                }
                12
            }
        }
    }
}

pub mod channel;

mod service;
pub use service::Service;
