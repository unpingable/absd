//! The TCP serving surface a NIC holder uses (listen, accept, byte I/O,
//! close), as a trait over plain bytes so the service code above it runs
//! on either engine: [`crate::Stack`] (smoltcp, the default) or the
//! ABSD-written engine (`absd_netstack::adapter::NativeStack`, #156 N2).
//!
//! The semantics are `Stack`'s, documented on its inherent methods; each
//! implementation is held to them by the same host tests. Handles are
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

#[cfg(feature = "smoltcp")]
impl<L: crate::Link> Service for crate::Stack<L> {
    type Listener = crate::Listener;
    type Connection = crate::Connection;

    fn poll(&mut self) -> bool {
        crate::Stack::poll(self)
    }
    fn wait(&mut self, max_ms: u64) {
        crate::Stack::wait(self, max_ms)
    }
    fn wait_inputs(&mut self, inputs: &[u64], max_ms: u64) -> u64 {
        crate::Stack::wait_inputs(self, inputs, max_ms)
    }
    fn listen(&mut self, port: u16, backlog: usize) -> Result<Self::Listener, NetError> {
        crate::Stack::listen(self, port, backlog)
    }
    fn unlisten(&mut self, listener: Self::Listener) -> Result<(), NetError> {
        crate::Stack::unlisten(self, listener)
    }
    fn accept(&mut self, listener: Self::Listener) -> Option<Self::Connection> {
        crate::Stack::accept(self, listener)
    }
    fn state(&mut self, connection: Self::Connection) -> Result<TcpState, NetError> {
        crate::Stack::state(self, connection)
    }
    fn remote(&mut self, connection: Self::Connection) -> Result<Option<([u8; 4], u16)>, NetError> {
        Ok(crate::Stack::remote(self, connection)?.map(|(ip, port)| (ip.octets(), port)))
    }
    fn recv(&mut self, connection: Self::Connection, buffer: &mut [u8]) -> Result<usize, NetError> {
        crate::Stack::recv(self, connection, buffer)
    }
    fn send(&mut self, connection: Self::Connection, bytes: &[u8]) -> Result<usize, NetError> {
        crate::Stack::send(self, connection, bytes)
    }
    fn send_room(&mut self, connection: Self::Connection) -> Result<usize, NetError> {
        crate::Stack::send_room(self, connection)
    }
    fn send_queue(&mut self, connection: Self::Connection) -> Result<usize, NetError> {
        crate::Stack::send_queue(self, connection)
    }
    fn may_recv(&mut self, connection: Self::Connection) -> Result<bool, NetError> {
        crate::Stack::may_recv(self, connection)
    }
    fn disable_nagle(&mut self, connection: Self::Connection) -> Result<(), NetError> {
        crate::Stack::disable_nagle(self, connection)
    }
    fn disable_transport_timeout(&mut self, connection: Self::Connection) -> Result<(), NetError> {
        crate::Stack::disable_transport_timeout(self, connection)
    }
    fn close_with_timeout(
        &mut self,
        connection: Self::Connection,
        timeout_ms: u64,
    ) -> Result<(), NetError> {
        crate::Stack::close_with_timeout(self, connection, timeout_ms)
    }
    fn close(&mut self, connection: Self::Connection) -> Result<(), NetError> {
        crate::Stack::close(self, connection)
    }
    fn abort(&mut self, connection: Self::Connection) -> Result<(), NetError> {
        crate::Stack::abort(self, connection)
    }
    fn closing_count(&self) -> usize {
        crate::Stack::closing_count(self)
    }
    fn tcp_transport(&self, local_port: u16, peer: [u8; 4], port: u16) -> Option<TcpTransport> {
        crate::Stack::tcp_transport(self, local_port, peer, port)
    }
}

/// Installed IPv4 binding for the supported single-address/default-route profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4State {
    pub address: [u8; 4],
    pub prefix: u8,
    pub gateway: Option<[u8; 4]>,
}

/// What a NIC holder observes and configures beside serving: its link, its
/// IPv4 interface, its socket census. sshd's watch and configuration code
/// use only this (`NetWatch` is generic over it).
pub trait Host {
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
    /// The static IPv4 configuration in force.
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
}

#[cfg(feature = "smoltcp")]
impl<L: crate::Link> Host for crate::Stack<L> {
    #[inline(always)]
    fn now_ms(&self) -> u64 {
        self.link().now_ms()
    }
    #[inline(always)]
    fn read_link(&self) -> Option<LinkReading> {
        crate::Stack::read_link(self)
    }
    #[inline(always)]
    fn link_errors(&self) -> u64 {
        self.stats().link_errors
    }
    #[inline(always)]
    fn tx_held(&self) -> bool {
        self.stats().tx_held
    }
    #[inline(always)]
    fn no_carrier(&self) -> u64 {
        self.stats().no_carrier
    }
    #[inline(always)]
    fn config(&self) -> Config {
        crate::Stack::config(self)
    }
    fn receive_burst(&self) -> (crate::NicBackend, usize) {
        (self.link().backend(), self.port.rx_burst)
    }
    fn effective_ipv4(&self) -> Option<Ipv4State> {
        use smoltcp::wire::{IpAddress, IpCidr};
        let mut addresses = self
            .iface
            .ip_addrs()
            .iter()
            .filter_map(|address| match address {
                IpCidr::Ipv4(address) => Some(address),
                IpCidr::Ipv6(_) => None,
            });
        let address = addresses.next()?;
        if addresses.next().is_some() {
            return None;
        }
        let gateway = match self
            .iface
            .routes()
            .get_default_ipv4_route()
            .filter(|route| route.expires_at.is_none_or(|expiry| self.now() <= expiry))
            .map(|route| route.via_router)
        {
            Some(IpAddress::Ipv4(router)) => Some(router.octets()),
            Some(IpAddress::Ipv6(_)) => return None,
            None => None,
        };
        Some(Ipv4State {
            address: address.address().octets(),
            prefix: address.prefix_len(),
            gateway,
        })
    }

    #[inline(always)]
    fn socket_count(&self) -> usize {
        crate::Stack::socket_count(self)
    }
    #[inline(always)]
    fn configuration_busy(&self) -> bool {
        crate::Stack::configuration_busy(self)
    }
    #[inline(always)]
    fn reconfigure_ipv4(&mut self, config: Config) -> Result<(), NetError> {
        crate::Stack::reconfigure_ipv4(self, config)
    }
}
