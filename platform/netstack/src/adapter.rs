//! The engine on a NIC: [`NativeStack`] owns one `absd_net::Link` and
//! implements the unchanged native datagram contract
//! (`absd_net::datagram::Service`), so `Session`/`Channel` and every
//! consumer behind a pipe (the native DNS client among them) run on it
//! without change.
//!
//! It also serves TCP through `absd_net::serve::Service`, the surface sshd
//! uses on `absd_net::Stack` (listen, accept, byte I/O, close), so service
//! code generic over that trait runs on either engine (#156 N2). One
//! difference, toward truth: `send` on a connection still opening returns
//! `Ok(0)` (nothing queued yet) where the reference returns `Closed`.
//!
//! Selection is by construction: a NIC holder opens either
//! `absd_net::Stack` or `NativeStack` on its one `Link` value, which both
//! take by move. Nothing here constructs the other engine.
//!
//! Contract mapping (docs/NATIVE-UDP.md): grant admission, exact-peer
//! filtering, exclusive nonprivileged ports, 8 endpoints of 4 queued
//! datagrams, generation-checked references, fence-on-link-failure with one
//! preserved terminal reason, `TooSmall` without consuming, and the ICMP
//! feedback codes are those of `Stack`. Differences, all toward refusal:
//! wrong-source datagrams are discarded at ingress (they never occupy the
//! grant's queue), and no path-MTU ceiling is learned (`PathMtu` is never
//! returned; `FragmentationNeeded` is still reported).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use absd_net::datagram::{self, Address, Endpoint, Error, Grant, Service};
use absd_net::{Link, LinkReading, NetError, serve};

use crate::engine::{Engine, IcmpReport, UdpError, UdpHandle};
use crate::tcp::{ListenHandle, State as TcpState, TcpError, TcpHandle};
use crate::route::{ConfigError, Ipv4Config};
use crate::{Counters, Drop, Limits, Secret};

const _: () = assert!(crate::MAX_DATAGRAM == datagram::MAX_DATAGRAM);
const _: () = assert!(crate::FRAME_MAX == absd_net::FRAME_MAX);
const _: () = assert!(Limits::standard().udp_endpoints == datagram::MAX_ENDPOINTS);
const _: () = assert!(Limits::standard().udp_queue == datagram::QUEUE_PACKETS);

mod stream6;
mod v6;

/// Frames taken from the link in one `poll`, so a flood cannot hold it.
pub const RX_BUDGET: usize = 32;

/// A static IPv4 interface in plain bytes (no engine type).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub address: [u8; 4],
    pub prefix_len: u8,
    pub gateway: Option<[u8; 4]>,
}

/// Link-side counters, named as in `absd_net::Stats` where they match.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub rx_frames: u64,
    pub rx_oversize: u64,
    pub tx_frames: u64,
    pub link_errors: u64,
    pub last_error: i64,
    pub no_carrier: u64,
    pub tx_held: bool,
    /// Datagrams discarded for a source other than the grant's peer.
    pub udp_grant_dropped: u64,
    /// Fences caused by a link reading (down, disabled or unknown).
    pub link_fences: u64,
}

struct Entry {
    handle: Option<UdpHandle>,
    grant: Grant,
    epoch: u64,
    terminal: Option<Error>,
}

// Disjoint from absd_net's instance numbers, which count up from 1.
static INSTANCE: AtomicU64 = AtomicU64::new(1 << 63);

/// The ABSD engine bound to one NIC.
pub struct NativeStack<L: Link> {
    link: L,
    engine: Engine,
    rx: Box<[u8; absd_net::FRAME_MAX]>,
    instance: u64,
    entries: Vec<Entry>,
    next_epoch: u64,
    stats: Stats,
    down: bool,
    streams: Streams,
    v6: v6::Endpoints6,
    streams6: stream6::Streams6,
    /// Kept for `reconfigure_ipv4`, which never draws again.
    secret: Secret,
}

fn link_error(reading: Option<LinkReading>) -> Option<Error> {
    match reading {
        None => Some(Error::LinkUnknown),
        Some(r) if r.disabled => Some(Error::DeviceFailed),
        Some(r) if !r.link_up => Some(Error::LinkDown),
        Some(_) => None,
    }
}

fn report(report: IcmpReport) -> Error {
    Error::Icmp(match report {
        IcmpReport::DestinationUnreachable { code } => {
            absd_net::icmp::Error::DestinationUnreachable { code }
        }
        IcmpReport::TimeExceeded { code } => absd_net::icmp::Error::TimeExceeded { code },
        IcmpReport::FragmentationNeeded { mtu } => {
            absd_net::icmp::Error::FragmentationNeeded { mtu }
        }
    })
}

impl<L: Link> NativeStack<L> {
    /// Opens the engine on `link` with the standard limits and secrets from
    /// the platform entropy source; without one it refuses
    /// (`ConfigError::Entropy`, always on the host build).
    pub fn open(link: L, config: Config) -> Result<Self, ConfigError> {
        Self::open_with(link, config, Limits::standard(), Secret::platform()?)
    }

    /// Explicit limits and secrets (`Secret::platform` for a reachable
    /// stack; `Secret::from_test_seed` only in host tests and measurement).
    pub fn open_with(
        link: L,
        config: Config,
        limits: Limits,
        secret: Secret,
    ) -> Result<Self, ConfigError> {
        if limits.udp_endpoints > datagram::MAX_ENDPOINTS {
            return Err(ConfigError::Limits);
        }
        let engine = Engine::new(
            Ipv4Config {
                mac: link.mac(),
                address: config.address,
                prefix_len: config.prefix_len,
                gateway: config.gateway,
            },
            limits,
            secret,
            link.now_ms(),
        )?;
        let instance = INSTANCE
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| ConfigError::Limits)?;
        Ok(Self {
            link,
            engine,
            rx: Box::new([0; absd_net::FRAME_MAX]),
            instance,
            entries: Vec::new(),
            next_epoch: 1,
            stats: Stats::default(),
            down: false,
            streams: Streams::new()?,
            v6: v6::Endpoints6::default(),
            streams6: stream6::Streams6::new()?,
            secret,
        })
    }

    pub fn link(&self) -> &L {
        &self.link
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    #[cfg(test)]
    pub(crate) fn engine_for_tests(&mut self) -> &mut Engine {
        &mut self.engine
    }

    pub fn counters(&self) -> Counters {
        self.engine.counters()
    }

    pub fn stats(&self) -> Stats {
        let mut stats = self.stats;
        stats.udp_grant_dropped = self.engine.counters().drop_count(Drop::UdpPeerMismatch);
        stats
    }

    /// Endpoints currently bound.
    pub fn endpoint_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.handle.is_some())
            .count()
    }

    fn active(&self) -> bool {
        self.entries.iter().any(|entry| entry.handle.is_some())
            || self.streams.active()
            || self.v6.active()
            || self.streams6.active()
    }

    /// Every failed link send or receive comes here; it also invalidates
    /// IPv6 feedback correlation, as the reference.
    fn count_link_error(&mut self, code: i64) {
        self.stats.link_errors = self.stats.link_errors.saturating_add(1);
        self.stats.last_error = code;
        self.engine.ipv6_lost();
        self.v6.lost();
    }

    fn ingest(&mut self, length: usize, now_ms: u64) {
        self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
        if length > absd_net::FRAME_MAX {
            self.stats.rx_oversize = self.stats.rx_oversize.saturating_add(1);
            self.engine.count(Drop::Oversize);
            return;
        }
        self.engine.ingress(&self.rx[..length], now_ms);
    }

    fn flush(&mut self) {
        while let Some(frame) = self.engine.transmit() {
            match self.link.send(&frame) {
                Ok(()) => {
                    let now = self.link.now_ms();
                    self.engine.submitted(&frame, now);
                    self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                    self.stats.tx_held = false;
                }
                Err(code) => {
                    self.count_link_error(code);
                    self.stats.tx_held = code == absd_net::NIC_NO_CARRIER;
                    if self.stats.tx_held {
                        self.stats.no_carrier = self.stats.no_carrier.saturating_add(1);
                    }
                }
            }
        }
    }

    /// Reads the link once; a failure fences every endpoint with its
    /// reason and drops engine link state on the transition.
    fn live(&mut self) -> Result<(), Error> {
        match link_error(self.link.read()) {
            None => {
                self.down = false;
                Ok(())
            }
            Some(error) => {
                self.fence_reason(Some(error));
                self.stream_fence();
                if !self.down {
                    self.down = true;
                    self.stats.link_fences = self.stats.link_fences.saturating_add(1);
                    self.engine.link_down();
                }
                Err(error)
            }
        }
    }

    /// Frames in (bounded), timers, frames out. Returns whether any frame
    /// was received.
    pub fn poll(&mut self) -> bool {
        if self.v6.active() {
            let _ = self.live6();
        } else if self.active() {
            let _ = self.live();
        }
        let now = self.link.now_ms();
        let mut received = false;
        for _ in 0..RX_BUDGET {
            match self.link.receive(&mut self.rx, 0) {
                Ok(Some(length)) => {
                    self.ingest(length, now);
                    received = true;
                }
                Ok(None) => break,
                Err(code) => {
                    self.count_link_error(code);
                    break;
                }
            }
        }
        self.engine.tick(self.link.now_ms());
        if self.streams.active() {
            self.stream_maintain();
        }
        if self.streams6.active() {
            self.stream6_maintain();
        }
        self.flush();
        received
    }

    /// Blocks for a frame or the next engine timer, at most `max_ms` and
    /// `absd_net::MAX_WAIT_MS`, at least one tick. A failing link still
    /// waits out the bound on the local clock (no spin).
    pub fn wait(&mut self, max_ms: u64) {
        if max_ms == 0 {
            return;
        }
        self.flush();
        let now = self.link.now_ms();
        let limit = max_ms.min(absd_net::MAX_WAIT_MS);
        let delay = self
            .engine
            .poll_at()
            .map_or(limit, |at| at.saturating_sub(now));
        let bound = delay.clamp(1, limit);
        match self.link.receive(&mut self.rx, bound) {
            Ok(Some(length)) => {
                let now = self.link.now_ms();
                self.ingest(length, now);
                self.flush();
            }
            Ok(None) => {}
            Err(code) => {
                self.count_link_error(code);
                self.link.pause(bound);
            }
        }
    }

    fn entry(&self, endpoint: Endpoint) -> Result<&Entry, Error> {
        if endpoint.instance() != self.instance {
            return Err(Error::Stale);
        }
        self.entries
            .get(endpoint.slot())
            .filter(|entry| entry.epoch == endpoint.epoch() && entry.handle.is_some())
            .ok_or(Error::Stale)
    }

    fn take_terminal(&mut self, endpoint: Endpoint) -> Option<Error> {
        if endpoint.instance() != self.instance {
            return None;
        }
        self.entries
            .get_mut(endpoint.slot())
            .filter(|entry| entry.epoch == endpoint.epoch() && entry.handle.is_none())
            .and_then(|entry| entry.terminal.take())
    }

    /// Fences every endpoint (service shutdown or reconfiguration).
    /// Reopening needs fresh owner-issued grants.
    pub fn datagram_fence(&mut self) {
        self.fence_reason(None);
    }

    fn fence_reason(&mut self, reason: Option<Error>) {
        for entry in &mut self.entries {
            if let Some(handle) = entry.handle.take() {
                let _ = self.engine.udp_close(handle);
                entry.terminal = reason;
            } else if reason.is_none() {
                entry.terminal = None;
            }
        }
    }

    /// One `key=value` line of the counters that are nonzero, for logs.
    pub fn fields(&self) -> String {
        let counters = self.engine.counters();
        let stats = self.stats();
        let mut line = String::new();
        let _ = write!(
            line,
            "rx_frames={} tx_frames={} delivered={} udp_sent={} arp_requests={} arp_replies={} \
             arp_learned={} arp_defended={} arp_abandoned={} echo_replies={} icmp_errors={} \
             icmp_errors_limited={} icmp_feedback={} rx_oversize={} link_errors={} no_carrier={} \
             link_fences={} arp_entries={}",
            stats.rx_frames,
            stats.tx_frames,
            counters.delivered,
            counters.udp_sent,
            counters.arp_requests,
            counters.arp_replies,
            counters.arp_learned,
            counters.arp_defended,
            counters.arp_abandoned,
            counters.echo_replies,
            counters.icmp_errors,
            counters.icmp_errors_limited,
            counters.icmp_feedback,
            stats.rx_oversize,
            stats.link_errors,
            stats.no_carrier,
            stats.link_fences,
            self.engine.arp_entries(),
        );
        for reason in Drop::ALL {
            let count = counters.drop_count(reason);
            if count != 0 {
                let _ = write!(line, " drop.{}={count}", reason.name());
            }
        }
        line
    }
}

impl<L: Link> Service for NativeStack<L> {
    fn datagram_bind(&mut self, grant: Grant) -> Result<Endpoint, Error> {
        let vacant = self.entries.iter().position(|entry| entry.handle.is_none());
        let handle = self
            .engine
            .udp_open(grant.local_port, grant.peer.ip, grant.peer.port)
            .map_err(|error| match error {
                UdpError::Denied => Error::Denied,
                UdpError::InUse => Error::InUse,
                _ => Error::Exhausted,
            })?;
        let epoch = self.next_epoch;
        let Some(next) = epoch.checked_add(1) else {
            let _ = self.engine.udp_close(handle);
            return Err(Error::Exhausted);
        };
        self.next_epoch = next;
        let entry = Entry {
            handle: Some(handle),
            grant,
            epoch,
            terminal: None,
        };
        let slot = if let Some(slot) = vacant {
            self.entries[slot] = entry;
            slot
        } else {
            self.entries.push(entry);
            self.entries.len() - 1
        };
        Ok(Endpoint::engine(self.instance, slot, epoch))
    }

    fn datagram_send(
        &mut self,
        endpoint: Endpoint,
        peer: Address,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if let Some(error) = self.take_terminal(endpoint) {
            return Err(error);
        }
        let entry = self.entry(endpoint)?;
        if peer != entry.grant.peer {
            return Err(Error::Denied);
        }
        if bytes.len() > datagram::MAX_DATAGRAM {
            return Err(Error::Oversize);
        }
        let handle = entry.handle.ok_or(Error::Stale)?;
        if let Err(error) = self.live() {
            // This request receives the reason; a later one must not again.
            let _ = self.take_terminal(endpoint);
            return Err(error);
        }
        let now = self.link.now_ms();
        if let Some(feedback) = self
            .engine
            .udp_feedback(handle, now)
            .map_err(|_| Error::Stale)?
        {
            return Err(report(feedback));
        }
        self.engine
            .udp_send(handle, bytes, now)
            .map_err(|error| match error {
                UdpError::Oversize => Error::Oversize,
                UdpError::Stale => Error::Stale,
                _ => Error::Exhausted,
            })
    }

    fn datagram_receive(
        &mut self,
        endpoint: Endpoint,
        bytes: &mut [u8],
    ) -> Result<(usize, Address), Error> {
        if let Some(error) = self.take_terminal(endpoint) {
            return Err(error);
        }
        let entry = self.entry(endpoint)?;
        let (handle, peer) = (entry.handle.ok_or(Error::Stale)?, entry.grant.peer);
        if let Err(error) = self.live() {
            let _ = self.take_terminal(endpoint);
            return Err(error);
        }
        let now = self.link.now_ms();
        if let Some(feedback) = self
            .engine
            .udp_feedback(handle, now)
            .map_err(|_| Error::Stale)?
        {
            return Err(report(feedback));
        }
        match self.engine.udp_receive(handle, bytes) {
            Ok(length) => Ok((length, peer)),
            Err(UdpError::TooSmall { needed }) => Err(Error::TooSmall { needed }),
            Err(UdpError::Again) => Err(Error::Again),
            Err(_) => Err(Error::Stale),
        }
    }

    fn datagram_close(&mut self, endpoint: Endpoint) -> Result<(), Error> {
        // Explicit revocation invalidates even an unread diagnostic.
        let _ = self.take_terminal(endpoint);
        let handle = self.entry(endpoint)?.handle.ok_or(Error::Stale)?;
        let _ = self.engine.udp_close(handle);
        self.entries[endpoint.slot()].handle = None;
        Ok(())
    }
}

/// Bound on an application close (FIN-WAIT-2 has no timer of its own), as
/// the reference stack's `CLOSE_LINGER_MS`.
pub const CLOSE_LINGER_MS: u64 = 30_000;

fn net_error(error: TcpError) -> NetError {
    match error {
        TcpError::Stale => NetError::Unknown,
        TcpError::InUse => NetError::InUse,
        TcpError::Invalid => NetError::Config,
        TcpError::Exhausted => NetError::Exhausted,
        TcpError::Finished => NetError::Finished,
        TcpError::Closed | TcpError::Reset | TcpError::Refused | TcpError::Timeout => {
            NetError::Closed
        }
    }
}

fn tcp_state(state: TcpState) -> absd_net::TcpState {
    use absd_net::TcpState as S;
    match state {
        TcpState::Closed => S::Closed,
        TcpState::Listen => S::Listen,
        TcpState::SynSent => S::SynSent,
        TcpState::SynReceived => S::SynReceived,
        TcpState::Established => S::Established,
        TcpState::FinWait1 => S::FinWait1,
        TcpState::FinWait2 => S::FinWait2,
        TcpState::CloseWait => S::CloseWait,
        TcpState::Closing => S::Closing,
        TcpState::LastAck => S::LastAck,
        TcpState::TimeWait => S::TimeWait,
    }
}

impl<L: Link> NativeStack<L> {
    /// Starts an active open from `local_port`; usable once `state`
    /// reports it established (as `absd_net::Stack::connect`).
    pub fn connect(
        &mut self,
        remote: [u8; 4],
        port: u16,
        local_port: u16,
    ) -> Result<TcpHandle, NetError> {
        let now = self.link.now_ms();
        self.engine
            .tcp_connect(local_port, remote, port, now)
            .map_err(net_error)
    }

    /// Half-close: FIN after queued data, reading continues.
    pub fn shutdown_write(&mut self, connection: TcpHandle) -> Result<(), NetError> {
        let now = self.link.now_ms();
        self.engine
            .tcp_shutdown_write(connection, now)
            .map_err(net_error)
    }

    /// Why a connection closed, when it failed.
    pub fn tcp_error(&self, connection: TcpHandle) -> Result<Option<TcpError>, NetError> {
        self.engine.tcp().error(connection).map_err(net_error)
    }

    pub fn tcp_counters(&self) -> crate::TcpCounters {
        self.engine.tcp_counters()
    }
}

impl<L: Link> serve::Service for NativeStack<L> {
    type Listener = ListenHandle;
    type Connection = TcpHandle;

    fn poll(&mut self) -> bool {
        NativeStack::poll(self)
    }
    fn wait(&mut self, max_ms: u64) {
        NativeStack::wait(self, max_ms)
    }
    fn listen(&mut self, port: u16, backlog: usize) -> Result<ListenHandle, NetError> {
        self.engine.tcp_listen(port, backlog).map_err(net_error)
    }
    fn unlisten(&mut self, listener: ListenHandle) -> Result<(), NetError> {
        let now = self.link.now_ms();
        self.engine.tcp_unlisten(listener, now).map_err(net_error)
    }
    fn accept(&mut self, listener: ListenHandle) -> Option<TcpHandle> {
        self.engine.tcp_accept(listener).ok().flatten()
    }
    fn state(&mut self, connection: TcpHandle) -> Result<absd_net::TcpState, NetError> {
        self.engine
            .tcp()
            .state(connection)
            .map(tcp_state)
            .map_err(net_error)
    }
    fn remote(&mut self, connection: TcpHandle) -> Result<Option<([u8; 4], u16)>, NetError> {
        self.engine
            .tcp()
            .remote(connection)
            .map(Some)
            .map_err(net_error)
    }
    fn recv(&mut self, connection: TcpHandle, buffer: &mut [u8]) -> Result<usize, NetError> {
        let now = self.link.now_ms();
        self.engine
            .tcp_recv(connection, buffer, now)
            .map_err(net_error)
    }
    fn send(&mut self, connection: TcpHandle, bytes: &[u8]) -> Result<usize, NetError> {
        let now = self.link.now_ms();
        self.engine
            .tcp_send(connection, bytes, now)
            .map_err(net_error)
    }
    fn send_room(&mut self, connection: TcpHandle) -> Result<usize, NetError> {
        self.engine.tcp().send_room(connection).map_err(net_error)
    }
    fn send_queue(&mut self, connection: TcpHandle) -> Result<usize, NetError> {
        self.engine.tcp().send_queue(connection).map_err(net_error)
    }
    fn may_recv(&mut self, connection: TcpHandle) -> Result<bool, NetError> {
        self.engine.tcp().may_recv(connection).map_err(net_error)
    }
    fn disable_nagle(&mut self, connection: TcpHandle) -> Result<(), NetError> {
        self.engine
            .tcp_set_nagle(connection, false)
            .map_err(net_error)
    }
    fn disable_transport_timeout(&mut self, connection: TcpHandle) -> Result<(), NetError> {
        self.engine
            .tcp_set_idle_timeout(connection, None)
            .map_err(net_error)
    }
    fn close_with_timeout(&mut self, connection: TcpHandle, timeout_ms: u64) -> Result<(), NetError> {
        let now = self.link.now_ms();
        self.engine
            .tcp_close(connection, timeout_ms, now)
            .map_err(net_error)
    }
    fn close(&mut self, connection: TcpHandle) -> Result<(), NetError> {
        serve::Service::close_with_timeout(self, connection, CLOSE_LINGER_MS)
    }
    fn abort(&mut self, connection: TcpHandle) -> Result<(), NetError> {
        let now = self.link.now_ms();
        self.engine.tcp_abort(connection, now).map_err(net_error)
    }
    fn closing_count(&self) -> usize {
        self.engine.tcp().closing_count()
    }
    fn tcp_transport(&self, local_port: u16, peer: [u8; 4], port: u16) -> Option<serve::TcpTransport> {
        self.engine.tcp().transport(local_port, peer, port)
    }
}

// ---- The native stream grant contract (absd_net::stream::Service) --------

use absd_net::stream::{
    self as st, Endpoint as StreamEndpoint, Error as StreamError, Grant as StreamGrant, Status,
};

struct StreamEntry {
    grant: StreamGrant,
    epoch: u64,
    live: bool,
    handle: Option<TcpHandle>,
    /// Inbound (server) grant: its port is reserved for the exact peer from
    /// construction; LISTEN opens `listener`, ACCEPT sets `accepted`.
    inbound: bool,
    accepted: bool,
    listener: Option<ListenHandle>,
    /// The inbound grant's own exact-peer reservation, released only
    /// through this handle, once (a stale entry owns nothing).
    reservation: Option<crate::tcp::ReservationHandle>,
    started: Option<u64>,
    expires: u64,
    last_ms: u64,
    error: Option<StreamError>,
    connected: bool,
    write_closed: bool,
    peer_finished: bool,
}

struct Streams {
    instance: u64,
    next_epoch: u64,
    entries: Vec<StreamEntry>,
}

// Disjoint from absd_net's stream instances, which count up from 1.
static STREAM_INSTANCE: AtomicU64 = AtomicU64::new(1 << 63);

impl Streams {
    fn new() -> Result<Self, ConfigError> {
        let instance = STREAM_INSTANCE
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| ConfigError::Limits)?;
        Ok(Self {
            instance,
            next_epoch: 1,
            entries: Vec::new(),
        })
    }
    fn active(&self) -> bool {
        self.entries.iter().any(|e| e.live || e.handle.is_some())
    }
    fn reserved(&self, port: u16) -> bool {
        self.entries
            .iter()
            .any(|e| (e.live || e.handle.is_some()) && e.grant.local_port == port)
    }
    fn entry(&self, endpoint: StreamEndpoint) -> Result<&StreamEntry, StreamError> {
        if endpoint.instance() != self.instance {
            return Err(StreamError::Stale);
        }
        self.entries
            .get(endpoint.slot())
            .filter(|e| e.epoch == endpoint.epoch() && e.live)
            .ok_or(StreamError::Stale)
    }
}

fn stream_link_error(reading: Option<LinkReading>) -> Option<StreamError> {
    match reading {
        None => Some(StreamError::LinkUnknown),
        Some(r) if r.disabled => Some(StreamError::DeviceFailed),
        Some(r) if !r.link_up => Some(StreamError::LinkDown),
        Some(_) => None,
    }
}

impl<L: Link> NativeStack<L> {
    /// Fences every stream grant: local queues are discarded (the engine
    /// resets the connection); externally emitted data cannot be recalled.
    pub fn stream_fence(&mut self) {
        let now = self.link.now_ms();
        for slot in 0..self.streams.entries.len() {
            let e = &mut self.streams.entries[slot];
            e.live = false;
            if e.inbound {
                // As the reference: inbound grants keep a Stale terminal
                // error and are discarded in software, no reset.
                e.error.get_or_insert(StreamError::Stale);
                self.release_inbound(slot);
            } else if let Some(handle) = e.handle.take() {
                let _ = self.engine.tcp_abort(handle, now);
            }
        }
    }

    /// Discards an inbound grant's connection silently and releases its
    /// listener and port reservation.
    fn release_inbound(&mut self, slot: usize) {
        let e = &mut self.streams.entries[slot];
        if let Some(handle) = e.handle.take() {
            let _ = self.engine.tcp_discard(handle);
        }
        if let Some(listener) = e.listener.take() {
            let now = self.link.now_ms();
            let _ = self.engine.tcp_unlisten(listener, now);
        }
        if let Some(reservation) = e.reservation.take() {
            self.engine.tcp_unreserve(reservation);
        }
    }

    fn stream_live(&mut self) -> Result<(), StreamError> {
        match stream_link_error(self.link.read()) {
            None => Ok(()),
            Some(error) => {
                let _ = self.live();
                self.stream_fence();
                Err(error)
            }
        }
    }

    fn stream_checked(&mut self, endpoint: StreamEndpoint) -> Result<usize, StreamError> {
        self.streams.entry(endpoint)?;
        self.stream_live()?;
        self.stream_maintain();
        let entry = self.streams.entry(endpoint)?;
        if let Some(error) = entry.error {
            return Err(error);
        }
        Ok(endpoint.slot())
    }

    /// Deadlines and the engine's connection state onto each live grant
    /// (as the reference's `stream_maintain`).
    fn stream_maintain(&mut self) {
        let now = self.link.now_ms();
        for slot in 0..self.streams.entries.len() {
            let e = &mut self.streams.entries[slot];
            if e.inbound && (e.live || e.handle.is_some() || e.listener.is_some()) {
                // Inbound authority also bounds a pending accept and the
                // listener; crossing a boundary discards in software.
                let boundary = if now < e.last_ms {
                    Some(StreamError::Clock)
                } else if now >= e.expires
                    || (!e.accepted
                        && e.started.is_some_and(|start| {
                            now.saturating_sub(start) >= e.grant.connect_timeout_ms
                        }))
                {
                    Some(StreamError::Timeout)
                } else {
                    None
                };
                if let Some(error) = boundary {
                    e.error.get_or_insert(error);
                    e.last_ms = now;
                    self.release_inbound(slot);
                    continue;
                }
                if e.handle.is_none()
                    && let Some(listener) = e.listener
                    && let Ok(Some(handle)) = self.engine.tcp_accept(listener)
                {
                    let _ = self.engine.tcp_set_idle_timeout(handle, None);
                    let e = &mut self.streams.entries[slot];
                    e.handle = Some(handle);
                }
            }
            let e = &mut self.streams.entries[slot];
            if !e.live || e.error.is_some() {
                continue;
            }
            e.error = if now < e.last_ms {
                Some(StreamError::Clock)
            } else if now >= e.expires {
                Some(StreamError::Timeout)
            } else {
                None
            };
            e.last_ms = now;
            if let Some(handle) = e.handle {
                let state = self.engine.tcp().state(handle).unwrap_or(TcpState::Closed);
                if matches!(state, TcpState::Established | TcpState::CloseWait) {
                    e.connected = true;
                }
                if matches!(
                    state,
                    TcpState::CloseWait | TcpState::Closing | TcpState::LastAck | TcpState::TimeWait
                ) {
                    e.peer_finished = true;
                }
                if !e.connected && e.error.is_none() {
                    if state == TcpState::Closed {
                        e.error = Some(StreamError::Closed);
                    } else if e
                        .started
                        .is_some_and(|start| now.saturating_sub(start) >= e.grant.connect_timeout_ms)
                    {
                        e.error = Some(StreamError::Timeout);
                    }
                }
                if e.connected && state == TcpState::Closed && !e.peer_finished && e.error.is_none() {
                    e.error = Some(StreamError::Closed);
                }
                if e.error.is_some() {
                    // The single reset opportunity; the grant keeps its
                    // terminal error until the owner revokes it.
                    if let Some(handle) = e.handle.take() {
                        let _ = self.engine.tcp_abort(handle, now);
                    }
                    if e.inbound {
                        self.release_inbound(slot);
                    }
                }
            }
        }
    }

    fn stream_retire(&mut self, endpoint: StreamEndpoint, abort: bool) -> Result<(), StreamError> {
        self.streams.entry(endpoint)?;
        let now = self.link.now_ms();
        let slot = endpoint.slot();
        let e = &mut self.streams.entries[slot];
        e.live = false;
        if e.inbound {
            // Abort discards in software (no reset), as the reference; a
            // close sends FIN after queued data. Either releases the
            // listener and the port's reservation.
            if !abort && let Some(handle) = e.handle.take() {
                let _ = self.engine.tcp_close(handle, CLOSE_LINGER_MS, now);
            }
            self.release_inbound(slot);
            return Ok(());
        }
        if let Some(handle) = e.handle.take() {
            let _ = if abort {
                self.engine.tcp_abort(handle, now)
            } else {
                self.engine.tcp_close(handle, CLOSE_LINGER_MS, now)
            };
        }
        Ok(())
    }
}

impl<L: Link> st::Service for NativeStack<L> {
    fn stream_grant(&mut self, grant: StreamGrant) -> Result<StreamEndpoint, StreamError> {
        let config = self.engine.config();
        let ip = u32::from_be_bytes(grant.peer.ip);
        let local = u32::from_be_bytes(config.address);
        let mask = u32::MAX << (32 - config.prefix_len);
        let subnet = local & mask;
        if grant.local_port < 1024
            || grant.peer.port == 0
            || grant.peer.ip[0] == 0
            || grant.peer.ip[0] == 127
            || grant.peer.ip[0] >= 224
            || ip == local
            || ip == subnet
            || ip == (subnet | !mask)
            || (ip & mask != subnet && config.gateway.is_none())
            || !(100..=10_000).contains(&grant.connect_timeout_ms)
            || !(grant.connect_timeout_ms..=60_000).contains(&grant.lifetime_ms)
        {
            return Err(StreamError::Invalid);
        }
        if self.streams.reserved(grant.local_port) || self.engine.tcp().port_in_use(grant.local_port) {
            return Err(StreamError::InUse);
        }
        let vacant = self
            .streams
            .entries
            .iter()
            .position(|e| !e.live && e.handle.is_none());
        if vacant.is_none() && self.streams.entries.len() == st::MAX_ENDPOINTS {
            return Err(StreamError::Exhausted);
        }
        let now = self.link.now_ms();
        let expires = now.checked_add(grant.lifetime_ms).ok_or(StreamError::Invalid)?;
        let epoch = self.streams.next_epoch;
        self.streams.next_epoch = epoch.checked_add(1).ok_or(StreamError::Exhausted)?;
        let entry = StreamEntry {
            grant,
            epoch,
            live: true,
            handle: None,
            inbound: false,
            accepted: false,
            listener: None,
            reservation: None,
            started: None,
            expires,
            last_ms: now,
            error: None,
            connected: false,
            write_closed: false,
            peer_finished: false,
        };
        let slot = if let Some(slot) = vacant {
            self.streams.entries[slot] = entry;
            slot
        } else {
            self.streams.entries.push(entry);
            self.streams.entries.len() - 1
        };
        Ok(StreamEndpoint::engine(self.streams.instance, slot, epoch))
    }

    fn stream_connect(&mut self, endpoint: StreamEndpoint) -> Result<Status, StreamError> {
        let slot = self.stream_checked(endpoint)?;
        if self.streams.entries[slot].inbound {
            return Err(StreamError::Denied);
        }
        if self.streams.entries[slot].started.is_none() {
            let grant = self.streams.entries[slot].grant;
            let now = self.link.now_ms();
            let handle = self
                .engine
                .tcp_connect(grant.local_port, grant.peer.ip, grant.peer.port, now)
                .map_err(|_| StreamError::Invalid)?;
            // This grant has explicit connect and lifetime deadlines.
            let _ = self.engine.tcp_set_idle_timeout(handle, None);
            let e = &mut self.streams.entries[slot];
            e.handle = Some(handle);
            e.started = Some(now);
        }
        st::Service::stream_status(self, endpoint)
    }

    fn stream_status(&mut self, endpoint: StreamEndpoint) -> Result<Status, StreamError> {
        let slot = self.stream_checked(endpoint)?;
        let e = &self.streams.entries[slot];
        Ok(Status {
            connected: e.connected,
            write_closed: e.write_closed,
            peer_finished: e.peer_finished,
        })
    }

    fn stream_write(&mut self, endpoint: StreamEndpoint, bytes: &[u8]) -> Result<usize, StreamError> {
        let slot = self.stream_checked(endpoint)?;
        let e = &self.streams.entries[slot];
        if bytes.len() > st::MAX_IO {
            return Err(StreamError::Oversize);
        }
        if e.write_closed {
            return Err(StreamError::WriteClosed);
        }
        if !e.connected || (e.inbound && !e.accepted) {
            return Err(StreamError::Again);
        }
        let handle = e.handle.ok_or(StreamError::Closed)?;
        let state = self.engine.tcp().state(handle).map_err(|_| StreamError::Closed)?;
        if !matches!(state, TcpState::Established | TcpState::CloseWait) {
            return Err(StreamError::Closed);
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        let now = self.link.now_ms();
        match self.engine.tcp_send(handle, bytes, now) {
            Ok(0) => Err(StreamError::Again),
            Ok(n) => Ok(n),
            Err(_) => Err(StreamError::Closed),
        }
    }

    fn stream_read(&mut self, endpoint: StreamEndpoint, bytes: &mut [u8]) -> Result<usize, StreamError> {
        let slot = self.stream_checked(endpoint)?;
        let e = &self.streams.entries[slot];
        if bytes.is_empty() || bytes.len() > st::MAX_IO {
            return Err(StreamError::Invalid);
        }
        if !e.connected || (e.inbound && !e.accepted) {
            return Err(StreamError::Again);
        }
        let handle = e.handle.ok_or(StreamError::Closed)?;
        let now = self.link.now_ms();
        match self.engine.tcp_recv(handle, bytes, now) {
            Ok(0) => Err(StreamError::Again),
            Ok(n) => Ok(n),
            Err(TcpError::Finished) => Err(StreamError::Eof),
            Err(_) => Err(StreamError::Closed),
        }
    }

    fn stream_shutdown_write(&mut self, endpoint: StreamEndpoint) -> Result<(), StreamError> {
        let slot = self.stream_checked(endpoint)?;
        let now = self.link.now_ms();
        let e = &mut self.streams.entries[slot];
        if !e.connected || (e.inbound && !e.accepted) {
            return Err(StreamError::Again);
        }
        if !e.write_closed {
            let handle = e.handle.ok_or(StreamError::Closed)?;
            let _ = self.engine.tcp_shutdown_write(handle, now);
            e.write_closed = true;
        }
        Ok(())
    }

    fn stream_close(&mut self, endpoint: StreamEndpoint) -> Result<(), StreamError> {
        self.stream_retire(endpoint, false)
    }

    fn stream_listen(&mut self, endpoint: StreamEndpoint) -> Result<Status, StreamError> {
        let slot = self.stream_checked(endpoint)?;
        let e = &self.streams.entries[slot];
        if !e.inbound || e.started.is_some() {
            return Err(StreamError::Invalid);
        }
        let port = e.grant.local_port;
        let listener = self.engine.tcp_listen(port, 1).map_err(|_| StreamError::Invalid)?;
        let now = self.link.now_ms();
        let e = &mut self.streams.entries[slot];
        e.listener = Some(listener);
        e.started = Some(now);
        Ok(Status {
            connected: false,
            write_closed: false,
            peer_finished: false,
        })
    }

    fn stream_accept(&mut self, endpoint: StreamEndpoint) -> Result<Status, StreamError> {
        let slot = self.stream_checked(endpoint)?;
        let e = &self.streams.entries[slot];
        if !e.inbound || e.started.is_none() || e.accepted {
            return Err(StreamError::Invalid);
        }
        if !e.connected {
            return Err(StreamError::Again);
        }
        let peer = e.grant.peer;
        let handle = e.handle.ok_or(StreamError::Closed)?;
        if self.engine.tcp().remote(handle) != Ok((peer.ip, peer.port)) {
            st::Service::stream_abort(self, endpoint)?;
            return Err(StreamError::Denied);
        }
        self.streams.entries[slot].accepted = true;
        st::Service::stream_status(self, endpoint)
    }

    fn stream_abort(&mut self, endpoint: StreamEndpoint) -> Result<(), StreamError> {
        self.stream_retire(endpoint, true)
    }
}

// ---- Observation and configuration (absd_net::serve::Host) ---------------

/// The TCP receive buffer `open_net` and `reconfigure_ipv4` give each
/// connection: what was asked for, at most 65,535 bytes (no window
/// scaling), and at most the NIC backend's receive burst in full segments
/// (`absd_net::NicBackend::rx_burst_frames`). The engine never advertises
/// more window than the buffer has free, so this is what one connection's
/// window can invite: eight segments on an admitted backend, one on the
/// RTL8125 or an unknown one, whose ring must not be invited to run out.
/// Unlike the reference, which clamps the window and keeps its buffer, this
/// bounds the buffer itself. Never under the 536 bytes `Limits` requires.
pub fn net_rx_buffer(backend: absd_net::NicBackend, requested: usize) -> usize {
    let burst = backend.rx_burst_frames() * usize::from(crate::tcp::LOCAL_MSS);
    requested.min(65_535).min(burst).max(536)
}

impl<L: Link> NativeStack<L> {
    /// Opens the engine from the reference's configuration type: address,
    /// prefix and gateway; the TCP buffers from `rx_buffer`/`tx_buffer`.
    /// The receive buffer is also held to the link's backend's receive
    /// burst ([`net_rx_buffer`]). Secrets come from the platform entropy
    /// source, as `open`. `open_with` takes its `Limits` as given and
    /// applies no such bound: its callers are host tests and the netstack
    /// probes, which ask for 65,535 bytes whatever the NIC, so a probe is
    /// not for a backend that is held.
    pub fn open_net(link: L, config: absd_net::Config) -> Result<Self, ConfigError> {
        Self::open_net_with(link, config, Secret::platform()?)
    }

    /// `open_net` with explicit secrets (host tests).
    pub fn open_net_with(link: L, config: absd_net::Config, secret: Secret) -> Result<Self, ConfigError> {
        let limits = Limits {
            tcp_rx_buffer: net_rx_buffer(link.backend(), config.rx_buffer),
            tcp_tx_buffer: config.tx_buffer.min(1 << 20),
            ..Limits::standard()
        };
        Self::open_with(
            link,
            Config {
                address: config.address.octets(),
                prefix_len: config.prefix_len,
                gateway: config.gateway.map(|g| g.octets()),
            },
            limits,
            secret,
        )
    }
}

impl<L: Link> serve::Host for NativeStack<L> {
    fn now_ms(&self) -> u64 {
        self.link.now_ms()
    }
    fn read_link(&self) -> Option<LinkReading> {
        self.link.read()
    }
    fn link_errors(&self) -> u64 {
        self.stats.link_errors
    }
    fn tx_held(&self) -> bool {
        self.stats.tx_held
    }
    fn no_carrier(&self) -> u64 {
        self.stats.no_carrier
    }
    /// Segments, from the receive buffer: the window is its free space.
    fn receive_burst(&self) -> (absd_net::NicBackend, usize) {
        let segment = usize::from(crate::tcp::LOCAL_MSS);
        (
            self.link.backend(),
            self.engine.limits().tcp_rx_buffer.div_ceil(segment),
        )
    }
    fn config(&self) -> absd_net::Config {
        let config = self.engine.config();
        let limits = self.engine.limits();
        absd_net::Config {
            address: absd_net::Ipv4Address::from(config.address),
            prefix_len: config.prefix_len,
            gateway: config.gateway.map(absd_net::Ipv4Address::from),
            rx_buffer: limits.tcp_rx_buffer,
            tx_buffer: limits.tcp_tx_buffer,
        }
    }
    fn effective_ipv4(&self) -> Option<serve::Ipv4State> {
        // This is the active engine's route input, not sshd's requested snapshot.
        let config = self.engine.config();
        Some(serve::Ipv4State {
            address: config.address,
            prefix: config.prefix_len,
            gateway: config.gateway,
        })
    }
    fn socket_count(&self) -> usize {
        self.engine.tcp().live_count() + self.engine.tcp().listener_count()
    }
    /// As the reference's: any live grant, or IPv6 configured at all (an
    /// IPv6 configuration is for the engine's life).
    fn configuration_busy(&self) -> bool {
        self.active() || self.engine.ipv6_config().is_some()
    }
    /// A fresh engine on the new address once nothing is held (counters
    /// restart; the link, instance numbers and endpoint epochs continue).
    fn reconfigure_ipv4(&mut self, config: absd_net::Config) -> Result<(), NetError> {
        // As the reference, which releases a socket at TIME-WAIT: only live
        // connections and listeners hold the configuration.
        if serve::Host::configuration_busy(self) || self.engine.tcp().live_count() != 0
            || self.engine.tcp().listener_count() != 0
        {
            return Err(NetError::InUse);
        }
        // The new configuration's buffers, as `open_net` takes them.
        let limits = Limits {
            tcp_rx_buffer: net_rx_buffer(self.link.backend(), config.rx_buffer),
            tcp_tx_buffer: config.tx_buffer.min(1 << 20),
            ..self.engine.limits()
        };
        let engine = Engine::new(
            Ipv4Config {
                mac: self.link.mac(),
                address: config.address.octets(),
                prefix_len: config.prefix_len,
                gateway: config.gateway.map(|g| g.octets()),
            },
            limits,
            // The same keys: TIME-WAIT reincarnation stays protected and
            // nothing weaker can be substituted here.
            self.secret,
            self.link.now_ms(),
        )
        .map_err(|_| NetError::Config)?;
        // IPv6 is never configured here (`configuration_busy`).
        self.engine = engine;
        Ok(())
    }
}

impl<L: Link> st::server::Service for NativeStack<L> {
    fn stream_server_grant(&mut self, grant: st::server::Grant) -> Result<StreamEndpoint, StreamError> {
        let config = self.engine.config();
        let mask = u32::MAX << (32 - config.prefix_len);
        if u32::from_be_bytes(grant.peer.ip) & mask != u32::from_be_bytes(config.address) & mask {
            return Err(StreamError::Invalid);
        }
        let endpoint = st::Service::stream_grant(
            self,
            StreamGrant {
                local_port: grant.local_port,
                peer: grant.peer,
                connect_timeout_ms: grant.accept_timeout_ms,
                lifetime_ms: grant.lifetime_ms,
            },
        )?;
        // The exact-peer filter, before any listener exists.
        let Ok(reservation) = self
            .engine
            .tcp_reserve(grant.local_port, grant.peer.ip, grant.peer.port)
        else {
            self.streams.entries[endpoint.slot()].live = false;
            return Err(StreamError::Exhausted);
        };
        let e = &mut self.streams.entries[endpoint.slot()];
        e.inbound = true;
        e.reservation = Some(reservation);
        Ok(endpoint)
    }

    fn stream_server_authorized(&mut self, endpoint: StreamEndpoint, terminal_ack: bool) -> bool {
        if endpoint.instance() != self.streams.instance {
            return false;
        }
        let now = self.link.now_ms();
        let link_up = self.link.read().is_some_and(|r| r.link_up && !r.disabled);
        let valid = self.streams.entries.get_mut(endpoint.slot()).is_some_and(|e| {
            let valid = e.epoch == endpoint.epoch()
                && e.inbound
                && (e.live || terminal_ack)
                && e.error.is_none()
                && link_up
                && now >= e.last_ms
                && now < e.expires
                && (e.accepted
                    || e.started
                        .is_none_or(|start| now.saturating_sub(start) < e.grant.connect_timeout_ms));
            if valid {
                e.last_ms = now;
            }
            valid
        });
        if !valid {
            st::server::Service::stream_server_discard(self, endpoint);
        }
        valid
    }

    fn stream_server_discard(&mut self, endpoint: StreamEndpoint) {
        if endpoint.instance() != self.streams.instance {
            return;
        }
        let slot = endpoint.slot();
        if let Some(e) = self.streams.entries.get_mut(slot)
            && e.epoch == endpoint.epoch()
            && e.inbound
        {
            e.live = false;
            e.error.get_or_insert(StreamError::Stale);
            self.release_inbound(slot);
        }
    }
}
