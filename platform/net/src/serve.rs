//! The TCP serving surface a NIC holder uses (listen, accept, byte I/O,
//! close). The native engine implements these calls on plain bytes. Handles are
//! opaque, generation-checked values of the implementation: a spent handle
//! never names a later connection or listener.

use crate::{Config, LinkReading, NetError, TcpState};

/// The serving engine's remaining obligation on an exact IPv4 TCP tuple.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpTransport {
    Live,
    PendingReset,
    TimeWait,
}

pub trait Service {
    type Listener: Copy + Eq + core::fmt::Debug;
    type Connection: Copy + Eq + core::fmt::Debug;

    /// Frames in, timers, frames out; whether anything may have changed.
    fn poll(&mut self) -> bool;
    /// Blocks for a frame or the next timer, at most `max_ms` (and the
    /// engine's own ceiling), at least one tick unless `max_ms` is 0.
    fn wait(&mut self, max_ms: u64);
    /// The same bounded wait, advanced by any supplied pipe that is readable.
    /// The returned mask reports readiness; bit zero is the NIC when present.
    fn wait_inputs(&mut self, inputs: &[u64], max_ms: u64) -> u64 {
        let _ = inputs;
        self.wait(max_ms);
        0
    }

    fn listen(&mut self, port: u16, backlog: usize) -> Result<Self::Listener, NetError>;
    fn unlisten(&mut self, listener: Self::Listener) -> Result<(), NetError>;
    fn accept(&mut self, listener: Self::Listener) -> Option<Self::Connection>;

    fn state(&mut self, connection: Self::Connection) -> Result<TcpState, NetError>;
    fn remote(&mut self, connection: Self::Connection) -> Result<Option<([u8; 4], u16)>, NetError>;
    /// `Ok(0)` when nothing is waiting, `Err(Finished)` at the peer's FIN,
    /// `Err(Closed)` after a reset or timeout.
    fn recv(&mut self, connection: Self::Connection, buffer: &mut [u8]) -> Result<usize, NetError>;
    /// Queues what fits (`Ok(0)` under backpressure); never peer receipt.
    fn send(&mut self, connection: Self::Connection, bytes: &[u8]) -> Result<usize, NetError>;
    fn send_room(&mut self, connection: Self::Connection) -> Result<usize, NetError>;
    fn send_queue(&mut self, connection: Self::Connection) -> Result<usize, NetError>;
    fn may_recv(&mut self, connection: Self::Connection) -> Result<bool, NetError>;
    fn disable_nagle(&mut self, connection: Self::Connection) -> Result<(), NetError>;
    fn disable_transport_timeout(&mut self, connection: Self::Connection) -> Result<(), NetError>;
    /// FIN after queued data; the handle is spent; reset after the bound.
    fn close_with_timeout(
        &mut self,
        connection: Self::Connection,
        timeout_ms: u64,
    ) -> Result<(), NetError>;
    fn close(&mut self, connection: Self::Connection) -> Result<(), NetError>;
    /// RST; the handle is spent.
    fn abort(&mut self, connection: Self::Connection) -> Result<(), NetError>;
    /// Connections closed by the application whose close has not finished.
    fn closing_count(&self) -> usize;
    /// Exact owner-side transport or final TCP control obligation.
    fn tcp_transport(&self, _local_port: u16, _peer: [u8; 4], _port: u16) -> Option<TcpTransport> {
        None
    }
}

/// A configured DHCP lease and the resolver learned with it.
#[cfg(feature = "dhcpv4")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DhcpLease {
    pub config: Config,
    pub resolver: Option<crate::Ipv4Address>,
}

/// Where the installed IPv4 binding came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv4Source {
    Static,
    Dhcp,
    Unconfigured,
}

/// The IPv4 binding in force, as its one owner (the engine) holds it. The
/// worker derives everything that depends on the network from this value at
/// the moment of use: the resolver of a policy that says `resolver dhcp`,
/// the generation application grants are fenced on, the listener's address
/// and its own report. It keeps no copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Binding {
    /// The address comes from DHCP (bound or not) rather than configuration.
    pub dhcp: bool,
    /// The installed address; `None` while DHCP holds no lease.
    pub ipv4: Option<Ipv4State>,
    /// The resolver learned with the lease in force.
    pub resolver: Option<[u8; 4]>,
    /// Advances on every change of the three above, and on nothing else.
    pub generation: u64,
}

/// Installed IPv4 binding for the supported single-address/default-route profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4State {
    pub address: [u8; 4],
    pub prefix: u8,
    pub gateway: Option<[u8; 4]>,
}

/// One fixed ICMP echo for an admitted local command. The owner supplies
/// the scope id. A client cannot supply packet bytes or select another id.
#[derive(Clone, Copy, Debug)]
pub enum LocalEcho {
    Start { id: u64, peer: [u8; 4], until: u64 },
    Observe(u64),
    Cancel(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EchoStatus {
    Pending,
    Reply(u64),
    NoReply,
    Unavailable,
}

/// What a NIC holder observes and configures beside serving: its link, its
/// IPv4 interface, its socket census. The served watch and configuration
/// code use only this (`NetWatch` is generic over it).
pub trait Host {
    fn local_echo(&mut self, _: LocalEcho) -> EchoStatus { EchoStatus::Unavailable }
    /// The link's monotonic clock.
    fn now_ms(&self) -> u64;
    /// One `nic_info` reading; `None` when refused.
    fn read_link(&self) -> Option<LinkReading>;
    /// Sends the kernel refused (any reason), the transmit hold (a send
    /// refused for lack of carrier, cleared by any other result) and the
    /// count of such refusals.
    fn link_errors(&self) -> u64;
    fn tx_held(&self) -> bool;
    fn no_carrier(&self) -> u64;
    /// The current static or DHCP-learned IPv4 configuration.
    fn config(&self) -> Config;
    /// Read back installed state, or None when it cannot be established.
    fn effective_ipv4(&self) -> Option<Ipv4State> {
        None
    }
    /// The NIC's backend and how many full-size segments one connection's
    /// receive window invites on it, both fixed when the stack opened. A
    /// host that cannot tell reports an unknown backend, held to one.
    fn receive_burst(&self) -> (crate::NicBackend, usize) {
        (crate::NicBackend::Unknown, crate::RX_BURST_HELD)
    }
    /// Sockets held: listeners, connections, closes in progress.
    fn socket_count(&self) -> usize;
    /// An application endpoint, or other custody, is active.
    fn configuration_busy(&self) -> bool;
    /// Replaces the IPv4 configuration once everything is retired.
    fn reconfigure_ipv4(&mut self, config: Config) -> Result<(), NetError>;
    /// Starts DHCP without blocking the owner's local services. Engines that
    /// do not support DHCP refuse without changing state.
    fn enable_dhcp(&mut self) -> Result<(), NetError> {
        Err(NetError::Config)
    }
    /// The current lease and resolver, when one is configured.
    #[cfg(feature = "dhcpv4")]
    fn dhcp_lease(&self) -> Option<DhcpLease> {
        None
    }
    /// The binding in force. An engine with static configuration only
    /// reports what it reads back, at generation 0.
    fn ipv4_binding(&self) -> Ipv4Binding {
        Ipv4Binding { dhcp: false, ipv4: self.effective_ipv4(), resolver: None, generation: 0 }
    }
    /// The address the listener on `port` is bound to; `None` while it is
    /// parked for want of one (or there is no such listener).
    fn listener_address(&self, port: u16) -> Option<[u8; 4]> {
        let _ = port;
        self.effective_ipv4().map(|ipv4| ipv4.address)
    }
    /// Whether this binding is static, DHCP-learned, or absent.
    fn ipv4_source(&self) -> Ipv4Source {
        if self.effective_ipv4().is_some() {
            Ipv4Source::Static
        } else {
            Ipv4Source::Unconfigured
        }
    }
}
