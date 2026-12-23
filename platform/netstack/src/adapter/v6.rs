//! The static on-link IPv6 datagram contract (`absd_net::ipv6::Service`)
//! on the ABSD engine (absd-coord #156 N3), with the reference's admission,
//! liveness and fencing. One declared difference: the engine runs DAD
//! (RFC 4862), so for `engine::DAD_MS` after `configure_ipv6` the address
//! is tentative and a send answers `Again`; the reference does no DAD.
//! Configuration returns `Again` if the solicitation cannot be queued,
//! submission fails or the full observation interval cannot be timed.
//! Retry configuration once the queue, link and clock permit a fresh probe.
//!
//! The explicit route (`absd_net::ipv6::routing`) as the reference's: one
//! /128 peer through an on-prefix router, installed once before any IPv6
//! grant, for the engine's life. It admits nothing by itself: a
//! datagram or outbound stream grant may name that exact peer (address,
//! port and scope); an inbound grant never may. The engine resolves only
//! the router and sends the peer's packets to it.

use absd_net::ipv6::{self, Address, Config, Endpoint, Error, Grant, feedback::{Observation, Stamp}, routing::Route};

use super::*;
use crate::engine::{Ipv6Config, Route6};

const _: () = assert!(crate::engine::MAX_DATAGRAM6 == ipv6::MAX_DATAGRAM);
const _: () = assert!(ipv6::MAX_ENDPOINTS == datagram::MAX_ENDPOINTS);

pub(super) struct Entry6 {
    handle: Option<UdpHandle>,
    grant: Grant,
    epoch: u64,
}

#[derive(Default)]
pub(super) struct Endpoints6 {
    entries: Vec<Entry6>,
    next_epoch: u64,
    last_ms: Option<u64>,
    pub(super) dad_missed: u64,
    /// Failed link I/O so far: the feedback generation is one more (the
    /// reference's `Feedback::lost` counter, which a FEEDBACK stamp names).
    lost: u64,
    /// The owner's explicit route, with the peer's port and scope.
    route: Option<Route>,
}

impl Endpoints6 {
    /// A failed link send or receive: earlier feedback correlation and any
    /// FEEDBACK reply not yet released are invalid.
    pub(super) fn lost(&mut self) {
        self.lost = self.lost.saturating_add(1);
    }

    fn generation(&self) -> Option<u64> {
        self.lost.checked_add(1).filter(|_| self.lost != u64::MAX)
    }

    pub(super) fn active(&self) -> bool {
        self.entries.iter().any(|entry| entry.handle.is_some())
    }

    /// The exact routed peer (address, port and scope), as the reference's
    /// grants compare it.
    pub(super) fn routed(&self, peer: Address) -> bool {
        self.route.is_some_and(|route| route.peer == peer)
    }
}

fn udp_error(error: UdpError) -> Error {
    match error {
        UdpError::Denied => Error::Denied,
        UdpError::InUse => Error::InUse,
        UdpError::Stale => Error::Stale,
        UdpError::Oversize | UdpError::PathMtu { .. } => Error::Oversize,
        UdpError::Again => Error::Again,
        UdpError::TooSmall { needed } => Error::TooSmall { needed },
        UdpError::Exhausted => Error::Exhausted,
    }
}

impl<L: Link> NativeStack<L> {
    fn entry6(&self, endpoint: Endpoint) -> Result<&Entry6, Error> {
        if endpoint.instance() != self.instance {
            return Err(Error::Stale);
        }
        self.v6
            .entries
            .get(endpoint.slot())
            .filter(|entry| entry.epoch == endpoint.epoch() && entry.handle.is_some())
            .ok_or(Error::Stale)
    }

    /// The reference's `ipv6_live`: a clock rewind is `Stale`, a link
    /// failure its reason; either fences IPv6, the datagrams and streams.
    pub(super) fn live6(&mut self) -> Result<(), Error> {
        let now = self.link.now_ms();
        let rewind = self.v6.last_ms.is_some_and(|last| now < last);
        self.v6.last_ms = Some(now);
        let result = if rewind { Err(Error::Stale) } else { self.live() };
        if result.is_err() {
            self.fence6();
            if rewind {
                self.engine.interrupt_dad();
                self.datagram_fence();
                self.stream_fence();
            }
        }
        result
    }

    /// The reference's `ipv6_fence`: the IPv6 datagrams and streams.
    pub(super) fn fence6(&mut self) {
        self.stream6_fence();
        for entry in &mut self.v6.entries {
            if let Some(handle) = entry.handle.take() {
                let _ = self.engine.udp6_close(handle);
            }
        }
    }

    /// IPv6 endpoints currently bound.
    pub fn ipv6_endpoint_count(&self) -> usize {
        self.engine.udp6_open_count()
    }

    /// Install the IPv6 address with a fixed TCP IP MTU (1280..=1500).
    pub fn configure_ipv6_tcp_mtu(&mut self, config: Config, mtu: usize) -> Result<(), Error> {
        let before = self.link.read();
        if let Some(error) = super::link_error(before) {
            return Err(error);
        }
        let missed = before.ok_or(Error::LinkUnknown)?.rx_missed;
        let config = Ipv6Config { address: config.address, prefix_len: config.prefix_len, scope: config.scope };
        let now = self.link.now_ms();
        self.engine.configure_ipv6_tcp_mtu(config, now, mtu).map_err(|error| match error {
            crate::Ipv6Error::Denied => Error::Denied,
            crate::Ipv6Error::InUse => Error::InUse,
            crate::Ipv6Error::Again => Error::Again,
        })?;
        // Configuration appends exactly one solicitation to the FIFO. No
        // poll or ingress runs before the drain, so its result is the last.
        let submitted = self.flush_last_submission();
        let after = self.link.read();
        if let Some(error) = super::link_error(after) {
            self.engine.finish_dad_submission(now, None);
            return Err(error);
        }
        let submitted = submitted.filter(|_| after.is_some_and(|r| r.rx_missed == missed));
        if !self.engine.finish_dad_submission(now, submitted) {
            return Err(Error::Again);
        }
        self.v6.dad_missed = missed;
        self.v6.last_ms = submitted;
        Ok(())
    }

    pub fn ipv6_tcp_mtu(&self) -> Option<usize> {
        self.engine.tcp6().map(|table| usize::from(table.local_mss()) + 60)
    }
}

impl<L: Link> ipv6::Service for NativeStack<L> {
    fn configure_ipv6(&mut self, config: Config) -> Result<(), Error> {
        self.configure_ipv6_tcp_mtu(config, 1500)
    }

    fn ipv6_config(&self) -> Option<Config> {
        self.engine
            .ipv6_config()
            .map(|config| Config { address: config.address, prefix_len: config.prefix_len, scope: config.scope })
    }

    fn ipv6_bind(&mut self, grant: Grant) -> Result<Endpoint, Error> {
        let config = self.engine.ipv6_config().ok_or(Error::Denied)?;
        if grant.peer.scope != config.scope
            || !self.engine.admit_peer6(grant.local_port, grant.peer.ip, grant.peer.port)
            || (!config.on_prefix(grant.peer.ip) && !self.v6.routed(grant.peer))
        {
            return Err(Error::Denied);
        }
        self.live6()?;
        let vacant = self.v6.entries.iter().position(|entry| entry.handle.is_none());
        let handle = self
            .engine
            .udp6_open(grant.local_port, grant.peer.ip, grant.peer.port)
            .map_err(udp_error)?;
        let epoch = self.v6.next_epoch.max(1);
        let Some(next) = epoch.checked_add(1) else {
            let _ = self.engine.udp6_close(handle);
            return Err(Error::Exhausted);
        };
        self.v6.next_epoch = next;
        let entry = Entry6 { handle: Some(handle), grant, epoch };
        let slot = if let Some(slot) = vacant {
            self.v6.entries[slot] = entry;
            slot
        } else {
            self.v6.entries.push(entry);
            self.v6.entries.len() - 1
        };
        Ok(Endpoint::engine(self.instance, slot, epoch))
    }

    fn ipv6_send(&mut self, endpoint: Endpoint, peer: Address, bytes: &[u8]) -> Result<(), Error> {
        let entry = self.entry6(endpoint)?;
        if peer != entry.grant.peer {
            return Err(Error::Denied);
        }
        if bytes.len() > ipv6::MAX_DATAGRAM {
            return Err(Error::Oversize);
        }
        let handle = entry.handle.ok_or(Error::Stale)?;
        self.live6()?;
        let now = self.link.now_ms();
        self.engine.udp6_send(handle, bytes, now).map_err(udp_error)?;
        self.flush();
        Ok(())
    }

    fn ipv6_receive(&mut self, endpoint: Endpoint, bytes: &mut [u8]) -> Result<(usize, Address), Error> {
        let entry = self.entry6(endpoint)?;
        let (handle, peer) = (entry.handle.ok_or(Error::Stale)?, entry.grant.peer);
        self.live6()?;
        let length = self.engine.udp6_receive(handle, bytes).map_err(udp_error)?;
        Ok((length, peer))
    }

    fn ipv6_feedback(&mut self, endpoint: Endpoint) -> Result<Option<Observation>, Error> {
        let handle = self.entry6(endpoint)?.handle.ok_or(Error::Stale)?;
        self.live6()?;
        let now = self.link.now_ms();
        Ok(self
            .engine
            .udp6_feedback(handle, now)
            .map_err(udp_error)?
            .map(|report| Observation { kind: report.kind, code: report.code, detail: report.detail }))
    }

    fn ipv6_close(&mut self, endpoint: Endpoint) -> Result<(), Error> {
        let handle = self.entry6(endpoint)?.handle.ok_or(Error::Stale)?;
        let _ = self.engine.udp6_close(handle);
        self.v6.entries[endpoint.slot()].handle = None;
        Ok(())
    }

    fn ipv6_fence(&mut self) {
        self.fence6();
    }

    fn ipv6_feedback_stamp(&mut self, endpoint: Endpoint) -> Result<Stamp, Error> {
        self.entry6(endpoint)?;
        self.live6()?;
        Ok(Stamp::engine(endpoint, self.v6.generation().ok_or(Error::Exhausted)?))
    }

    fn ipv6_feedback_valid(&mut self, stamp: Stamp) -> bool {
        self.entry6(stamp.endpoint()).is_ok()
            && self.live6().is_ok()
            && self.v6.generation() == Some(stamp.generation())
    }

    /// The reference's order: the route's authority (`Denied`), then no
    /// route and no IPv6 grant yet (`InUse`), then the link. The engine's
    /// one route slot cannot be full here (the reference's `Exhausted`).
    fn configure_ipv6_route(&mut self, route: Route) -> Result<(), Error> {
        let config = self.engine.ipv6_config().ok_or(Error::Denied)?;
        let engine_route = Route6 { router: route.router, peer: route.peer.ip };
        if route.peer.scope != config.scope || route.peer.port == 0 || !engine_route.valid(&config) {
            return Err(Error::Denied);
        }
        if self.v6.route.is_some() || self.v6.active() || self.ipv6_stream_count() != 0 {
            return Err(Error::InUse);
        }
        self.live6()?;
        self.engine.configure_ipv6_route(engine_route).map_err(|_| Error::InUse)?;
        self.v6.route = Some(route);
        Ok(())
    }

    fn ipv6_route(&self) -> Option<Route> {
        self.v6.route
    }
}

// ---- TCP over IPv6 for plain-bytes services (the probe; N4's v6 serving) --

impl<L: Link> NativeStack<L> {
    pub fn listen6(&mut self, port: u16, backlog: usize) -> Result<ListenHandle, NetError> {
        self.engine.tcp6_listen(port, backlog).map_err(net_error)
    }
    pub fn accept6(&mut self, listener: ListenHandle) -> Option<TcpHandle> {
        self.engine.tcp6_accept(listener).ok().flatten()
    }
    /// An active open to an on-prefix peer; usable once `state6` reports
    /// it established.
    pub fn connect6(&mut self, remote: [u8; 16], remote_port: u16, local_port: u16) -> Result<TcpHandle, NetError> {
        let now = self.link.now_ms();
        let handle = self.engine.tcp6_connect(local_port, remote, remote_port, now).map_err(net_error)?;
        self.flush();
        Ok(handle)
    }
    pub fn state6(&self, connection: TcpHandle) -> Result<TcpState, NetError> {
        self.engine.tcp6().ok_or(NetError::Config)?.state(connection).map_err(net_error)
    }
    pub fn remote6(&self, connection: TcpHandle) -> Result<([u8; 16], u16), NetError> {
        self.engine.tcp6().ok_or(NetError::Config)?.remote(connection).map_err(net_error)
    }
    pub fn tcp6_error(&self, connection: TcpHandle) -> Result<Option<TcpError>, NetError> {
        self.engine.tcp6().ok_or(NetError::Config)?.error(connection).map_err(net_error)
    }
    pub fn recv6(&mut self, connection: TcpHandle, buffer: &mut [u8]) -> Result<usize, NetError> {
        let now = self.link.now_ms();
        self.engine.tcp6_recv(connection, buffer, now).map_err(net_error)
    }
    pub fn send6(&mut self, connection: TcpHandle, bytes: &[u8]) -> Result<usize, NetError> {
        let now = self.link.now_ms();
        self.engine.tcp6_send(connection, bytes, now).map_err(net_error)
    }
    pub fn shutdown_write6(&mut self, connection: TcpHandle) -> Result<(), NetError> {
        let now = self.link.now_ms();
        self.engine.tcp6_shutdown_write(connection, now).map_err(net_error)
    }
    pub fn disable_nagle6(&mut self, connection: TcpHandle) -> Result<(), NetError> {
        self.engine.tcp6_set_nagle(connection, false).map_err(net_error)
    }
    /// FIN after queued data, bounded by `CLOSE_LINGER_MS`.
    pub fn close6(&mut self, connection: TcpHandle) -> Result<(), NetError> {
        let now = self.link.now_ms();
        self.engine.tcp6_close(connection, CLOSE_LINGER_MS, now).map_err(net_error)
    }
    pub fn abort6(&mut self, connection: TcpHandle) -> Result<(), NetError> {
        let now = self.link.now_ms();
        self.engine.tcp6_abort(connection, now).map_err(net_error)
    }
    /// Closed connections still finishing (not TIME-WAIT), as `closing_count`.
    pub fn closing_count6(&self) -> usize {
        self.engine.tcp6().map_or(0, |table| table.closing_count())
    }
}
