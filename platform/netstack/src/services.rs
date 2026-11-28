//! The TCP services of the native wire loop's probe
//! (src/bin/netstack_tcp_service_probe.rs, scripts/native-netstack-tcp-matrix.py),
//! here so the host tests run exactly the probe's configuration and code:
//! the same limits, the same listeners, the same per-connection service.
//!
//! Ports: 7 echo; 9 discard; 19 source (the peer sends a 4-byte big-endian
//! length, the service sends that many pattern bytes and closes); 13 count
//! (reads to the peer's FIN, answers the 8-byte count, closes: half-close);
//! 4 stop (the run ends). Every connection's end is reported as a line.
//!
//! Dual stack (#156 N3): every port listens on IPv4 and on IPv6 (each its
//! own TCP table, the same state machine), and connections of both
//! families are served by the same code.
//!
//! UDP over IPv6 (#156 N3): `Udp6Echo` echoes datagrams on `UDP6_PORT`
//! through the datagram contract (`absd_net::ipv6::Service`), granted for
//! exactly the Linux peer's address and `UDP6_PEER_PORT`, as an owner
//! grants a consumer; anything else is refused by the contract.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use absd_net::ipv6::{self, Service as _};
use absd_net::serve::Service;
use absd_net::{Link, NetError};

use crate::adapter::{Config, NativeStack};
use crate::{Limits, ListenHandle, Secret, TcpError, TcpHandle};

/// The probe's static lab address (the Linux peer is 198.51.100.1).
pub const GUEST: [u8; 4] = [198, 51, 100, 2];
/// Its IPv6 address, fd00:156::2/64 (the Linux peer is fd00:156::1).
pub const GUEST6: [u8; 16] = [0xfd, 0, 1, 0x56, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
pub const PEER6: [u8; 16] = [0xfd, 0, 1, 0x56, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const PREFIX6: u8 = 64;
/// The owner's interface scope for the one NIC.
pub const SCOPE6: u32 = 1;
pub const PORTS: [u16; 5] = [7, 9, 19, 13, 4];
/// The IPv6 UDP echo's port, and the one peer port its grant names.
pub const UDP6_PORT: u16 = 7007;
pub const UDP6_PEER_PORT: u16 = 47007;
pub const STOP_PORT: u16 = 4;

/// The probe's limits: a listener per port, 64 KiB buffers.
pub fn limits() -> Limits {
    Limits {
        tcp_listeners: PORTS.len(),
        tcp_rx_buffer: 65_535,
        tcp_tx_buffer: 65_536,
        ..Limits::standard()
    }
}

pub fn config() -> Config {
    Config {
        address: GUEST,
        prefix_len: 24,
        gateway: None,
    }
}

/// Opens the probe's engine on `link`: exactly what the probe does (the
/// probe passes `Secret::platform()`, the host twin a test secret).
/// IPv6 is configured too; its address is usable after DAD (`DAD_MS`).
pub fn open<L: Link>(link: L, secret: Secret) -> Result<NativeStack<L>, String> {
    let mut stack = NativeStack::open_with(link, config(), limits(), secret).map_err(|e| format!("engine {e:?}"))?;
    stack
        .configure_ipv6(config6())
        .map_err(|e| format!("ipv6 {e:?}"))?;
    Ok(stack)
}

pub fn config6() -> absd_net::ipv6::Config {
    absd_net::ipv6::Config { address: GUEST6, prefix_len: PREFIX6, scope: SCOPE6 }
}

/// The address family a listener or connection belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// Byte `i` of the source pattern.
pub fn pattern(i: u64) -> u8 {
    (i.wrapping_mul(7) + 3) as u8
}

struct Slot {
    connection: TcpHandle,
    family: Family,
    port: u16,
    peer: String,
    received: u64,
    sent: u64,
    pending: Vec<u8>,
    source_left: Option<u64>,
    header: Vec<u8>,
    peer_finished: bool,
}

/// Connection ends so far: finished, reset, timeout, other.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ends {
    pub finished: u64,
    pub reset: u64,
    pub timeout: u64,
    pub other: u64,
}

pub struct Services {
    listeners: Vec<(u16, Family, ListenHandle)>,
    slots: Vec<Slot>,
    /// Ends of both families; `ends6` counts the IPv6 ones again.
    pub ends: Ends,
    pub ends6: Ends,
    pub stopped: bool,
}

// One family's operations, so the service code is the same for both.
fn recv<L: Link>(stack: &mut NativeStack<L>, family: Family, c: TcpHandle, buffer: &mut [u8]) -> Result<usize, NetError> {
    match family {
        Family::V4 => Service::recv(stack, c, buffer),
        Family::V6 => stack.recv6(c, buffer),
    }
}

fn send<L: Link>(stack: &mut NativeStack<L>, family: Family, c: TcpHandle, bytes: &[u8]) -> Result<usize, NetError> {
    match family {
        Family::V4 => Service::send(stack, c, bytes),
        Family::V6 => stack.send6(c, bytes),
    }
}

fn close<L: Link>(stack: &mut NativeStack<L>, family: Family, c: TcpHandle) {
    let _ = match family {
        Family::V4 => Service::close(stack, c),
        Family::V6 => stack.close6(c),
    };
}

fn abort<L: Link>(stack: &mut NativeStack<L>, family: Family, c: TcpHandle) {
    let _ = match family {
        Family::V4 => Service::abort(stack, c),
        Family::V6 => stack.abort6(c),
    };
}

impl Services {
    /// A listener on every port, or the refusal (named as the engine gave it).
    pub fn listen<L: Link>(stack: &mut NativeStack<L>) -> Result<Self, String> {
        let mut listeners = Vec::new();
        for &port in &PORTS {
            let listener = Service::listen(stack, port, 4).map_err(|e| format!("listen {port}: {e:?}"))?;
            listeners.push((port, Family::V4, listener));
            let listener = stack.listen6(port, 4).map_err(|e| format!("listen6 {port}: {e:?}"))?;
            listeners.push((port, Family::V6, listener));
        }
        Ok(Self {
            listeners,
            slots: Vec::new(),
            ends: Ends::default(),
            ends6: Ends::default(),
            stopped: false,
        })
    }

    /// Connections still closing on either family.
    pub fn closing<L: Link>(stack: &NativeStack<L>) -> usize {
        Service::closing_count(stack) + stack.closing_count6()
    }

    pub fn open_count(&self) -> usize {
        self.slots.len()
    }

    /// One pass: accept, serve every connection, report each end.
    pub fn step<L: Link>(&mut self, stack: &mut NativeStack<L>, line: &mut dyn FnMut(String)) {
        for &(port, family, listener) in &self.listeners {
            loop {
                let accepted = match family {
                    Family::V4 => Service::accept(stack, listener),
                    Family::V6 => stack.accept6(listener),
                };
                let Some(connection) = accepted else { break };
                if port == STOP_PORT {
                    self.stopped = true;
                    close(stack, family, connection);
                    continue;
                }
                let peer = match family {
                    Family::V4 => format!("{:?}", Service::remote(stack, connection).ok().flatten()),
                    Family::V6 => format!("{:02x?}", stack.remote6(connection).ok()),
                };
                let _ = match family {
                    Family::V4 => stack.disable_nagle(connection),
                    Family::V6 => stack.disable_nagle6(connection),
                };
                self.slots.push(Slot {
                    connection,
                    family,
                    port,
                    peer,
                    received: 0,
                    sent: 0,
                    pending: Vec::new(),
                    source_left: None,
                    header: Vec::new(),
                    peer_finished: false,
                });
            }
        }
        let (ends, ends6) = (&mut self.ends, &mut self.ends6);
        self.slots.retain_mut(|slot| match serve(stack, slot) {
            Some(end) => {
                for ends in [Some(&mut *ends), (slot.family == Family::V6).then_some(&mut *ends6)].into_iter().flatten() {
                    match end {
                        "finished" => ends.finished += 1,
                        "reset" => ends.reset += 1,
                        "timeout" => ends.timeout += 1,
                        _ => ends.other += 1,
                    }
                }
                if end != "finished" {
                    abort(stack, slot.family, slot.connection);
                }
                line(format!(
                    "NETSTACK TCP CONN family={:?} port={} peer={} received={} sent={} end={end}",
                    slot.family, slot.port, slot.peer, slot.received, slot.sent
                ));
                false
            }
            None => true,
        });
    }
}

fn serve<L: Link>(stack: &mut NativeStack<L>, slot: &mut Slot) -> Option<&'static str> {
    let (c, family) = (slot.connection, slot.family);
    let mut buffer = [0u8; 4096];
    for _ in 0..16 {
        let mut moved = false;
        if !slot.peer_finished && slot.pending.len() < 16_384 {
            match recv(stack, family, c, &mut buffer) {
                Ok(0) => {}
                Ok(n) => {
                    moved = true;
                    slot.received += n as u64;
                    match slot.port {
                        7 => slot.pending.extend_from_slice(&buffer[..n]),
                        19 if slot.source_left.is_none() => {
                            slot.header.extend_from_slice(&buffer[..n]);
                            if slot.header.len() >= 4 {
                                let length = u32::from_be_bytes([
                                    slot.header[0],
                                    slot.header[1],
                                    slot.header[2],
                                    slot.header[3],
                                ]);
                                slot.source_left = Some(u64::from(length));
                            }
                        }
                        _ => {}
                    }
                }
                Err(NetError::Finished) => {
                    slot.peer_finished = true;
                    moved = true;
                    if slot.port == 13 {
                        slot.pending.extend_from_slice(&slot.received.to_be_bytes());
                    }
                }
                Err(_) => return Some(reason(stack, family, c)),
            }
        }
        if let Some(left) = slot.source_left
            && left > 0
            && slot.pending.is_empty()
        {
            let chunk = left.min(4096);
            slot.pending = (slot.sent..slot.sent + chunk).map(pattern).collect();
            slot.source_left = Some(left - chunk);
        }
        if !slot.pending.is_empty() {
            match send(stack, family, c, &slot.pending) {
                Ok(n) => {
                    slot.pending.drain(..n);
                    slot.sent += n as u64;
                    moved |= n > 0;
                }
                Err(_) => return Some(reason(stack, family, c)),
            }
        }
        let done_sending = slot.pending.is_empty() && slot.source_left.is_none_or(|left| left == 0);
        let finished = match slot.port {
            19 => slot.source_left == Some(0) && slot.pending.is_empty(),
            _ => slot.peer_finished && done_sending,
        };
        if finished {
            close(stack, family, c);
            return Some("finished");
        }
        if !moved {
            break;
        }
    }
    None
}

fn reason<L: Link>(stack: &NativeStack<L>, family: Family, c: TcpHandle) -> &'static str {
    let error = match family {
        Family::V4 => stack.tcp_error(c),
        Family::V6 => stack.tcp6_error(c),
    };
    match error {
        Ok(Some(TcpError::Reset)) => "reset",
        Ok(Some(TcpError::Timeout)) => "timeout",
        Ok(Some(_)) => "failed",
        _ => "closed",
    }
}

/// The IPv6 UDP echo: every datagram the grant delivers is sent back to
/// the granted peer. Counts what it received, echoed (and those bytes) and
/// any contract error other than `Again`; the run's verdict needs none.
pub struct Udp6Echo {
    endpoint: ipv6::Endpoint,
    peer: ipv6::Address,
    pending: Option<Vec<u8>>,
    pub received: u64,
    pub echoed: u64,
    pub bytes: u64,
    pub errors: u64,
}

impl Udp6Echo {
    pub fn grant<L: Link>(stack: &mut NativeStack<L>) -> Result<Self, String> {
        let peer = ipv6::Address { ip: PEER6, port: UDP6_PEER_PORT, scope: SCOPE6 };
        let endpoint = stack
            .ipv6_bind(ipv6::Grant { local_port: UDP6_PORT, peer })
            .map_err(|e| format!("udp6 bind: {e:?}"))?;
        Ok(Self { endpoint, peer, pending: None, received: 0, echoed: 0, bytes: 0, errors: 0 })
    }

    /// Echoes what has arrived; a send the engine cannot take yet waits.
    pub fn step<L: Link>(&mut self, stack: &mut NativeStack<L>) {
        for _ in 0..16 {
            if let Some(datagram) = &self.pending {
                match stack.ipv6_send(self.endpoint, self.peer, datagram) {
                    Ok(()) => {
                        self.echoed += 1;
                        self.bytes += datagram.len() as u64;
                    }
                    Err(ipv6::Error::Again) => return,
                    Err(_) => self.errors += 1,
                }
                self.pending = None;
            }
            let mut buffer = [0u8; ipv6::MAX_DATAGRAM];
            match stack.ipv6_receive(self.endpoint, &mut buffer) {
                Ok((n, _)) => {
                    self.received += 1;
                    self.pending = Some(buffer[..n].to_vec());
                }
                Err(ipv6::Error::Again) => return,
                Err(_) => {
                    self.errors += 1;
                    return;
                }
            }
        }
    }
}
