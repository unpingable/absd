//! The scoped IPv6 outbound stream grant contract
//! (`absd_net::ipv6::stream::Service`) on the ABSD engine (absd-coord #156
//! N3), over the engine's IPv6 TCP table (`tcp6_*`), with the reference's
//! admission order, deadlines, liveness and fencing.
//!
//! An off-prefix peer is admitted only as the exact routed peer of the
//! explicit route (`adapter::v6`), as the reference's; inbound grants never
//! name it. Declared differences, as for the IPv4 grants: the
//! connection's buffers are the engine's limits, not the reference's 1024
//! bytes, so a write may queue more; a retired grant's slot is reusable at
//! once while the engine finishes the close (its port stays in use until
//! then); a fence resets established connections. During the engine's DAD the SYN waits (retransmitted).
//!
//! Inbound grants (`ipv6::stream::server`, LISTEN/ACCEPT) as the
//! reference's: the port is reserved for the exact peer from construction
//! (a stranger's SYN is dropped silently, no SYN-ACK and no RST), the
//! accept deadline, the lifetime, a clock rewind or a link fault ends the
//! grant with a software discard (no reset), and ACCEPT rechecks the
//! connection's remote address and port.

use absd_net::ipv6::stream::{self as s6, Endpoint, Error, Grant, Status, server as sv6};

use super::*;
use crate::engine::usable_address;

struct Entry6 {
    grant: Grant,
    epoch: u64,
    live: bool,
    handle: Option<TcpHandle>,
    started: Option<u64>,
    expires: u64,
    last_ms: u64,
    error: Option<Error>,
    connected: bool,
    write_closed: bool,
    peer_finished: bool,
    /// Inbound (server) grant: its port is reserved for the exact peer
    /// from construction; LISTEN opens `listener`, ACCEPT sets `accepted`.
    inbound: bool,
    accepted: bool,
    listener: Option<ListenHandle>,
    /// The inbound grant's own exact-peer reservation, released only
    /// through this handle, once (a stale entry owns nothing).
    reservation: Option<crate::tcp::ReservationHandle>,
    /// The inbound grant's current boundary: the lifetime, or after LISTEN
    /// and until ACCEPT the accept deadline within it (the reference's
    /// server rule `expires`).
    boundary: u64,
}

pub(super) struct Streams6 {
    instance: u64,
    next_epoch: u64,
    entries: Vec<Entry6>,
}

// Disjoint from absd_net's IPv6 stream instances, which count up from 1.
static STREAM6_INSTANCE: AtomicU64 = AtomicU64::new(1 << 63);

impl Streams6 {
    pub(super) fn new() -> Result<Self, ConfigError> {
        let instance = STREAM6_INSTANCE
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| ConfigError::Limits)?;
        Ok(Self {
            instance,
            next_epoch: 1,
            entries: Vec::new(),
        })
    }

    pub(super) fn active(&self) -> bool {
        self.entries
            .iter()
            .any(|e| e.live || e.handle.is_some() || e.listener.is_some())
    }

    fn reserved(&self, port: u16) -> bool {
        self.entries
            .iter()
            .any(|e| (e.live || e.handle.is_some()) && e.grant.local_port == port)
    }

    fn entry(&self, endpoint: Endpoint) -> Result<&Entry6, Error> {
        if endpoint.instance() != self.instance {
            return Err(Error::Stale);
        }
        self.entries
            .get(endpoint.slot())
            .filter(|e| e.epoch == endpoint.epoch() && e.live)
            .ok_or(Error::Stale)
    }
}

fn link_reason(reading: Option<LinkReading>) -> Option<Error> {
    match reading {
        None => Some(Error::LinkUnknown),
        Some(r) if r.disabled => Some(Error::DeviceFailed),
        Some(r) if !r.link_up => Some(Error::LinkDown),
        Some(_) => None,
    }
}

impl<L: Link> NativeStack<L> {
    /// Fences every IPv6 stream grant: local queues are discarded (the
    /// engine resets the connection); emitted data cannot be recalled.
    pub(super) fn stream6_fence(&mut self) {
        let now = self.link.now_ms();
        for slot in 0..self.streams6.entries.len() {
            let e = &mut self.streams6.entries[slot];
            e.live = false;
            if e.inbound {
                // As the reference: inbound grants keep a Stale terminal
                // error and are discarded in software, no reset.
                e.error.get_or_insert(Error::Stale);
                self.release6_inbound(slot);
            } else if let Some(handle) = e.handle.take() {
                let _ = self.engine.tcp6_abort(handle, now);
            }
        }
    }

    /// Discards an inbound grant's connection silently and releases its
    /// listener and the port's exact-peer reservation.
    fn release6_inbound(&mut self, slot: usize) {
        let e = &mut self.streams6.entries[slot];
        if let Some(handle) = e.handle.take() {
            let _ = self.engine.tcp6_discard(handle);
        }
        if let Some(listener) = e.listener.take() {
            let now = self.link.now_ms();
            let _ = self.engine.tcp6_unlisten(listener, now);
        }
        if let Some(reservation) = e.reservation.take() {
            self.engine.tcp6_unreserve(reservation);
        }
    }

    /// The reference's `ipv6_stream_live`: a link failure fences IPv6
    /// (datagrams and streams), the IPv4 streams and the datagrams, and
    /// answers its reason.
    fn stream6_live(&mut self) -> Result<(), Error> {
        match link_reason(self.link.read()) {
            None => Ok(()),
            Some(error) => {
                let _ = self.live();
                self.fence6();
                Err(error)
            }
        }
    }

    fn stream6_checked(&mut self, endpoint: Endpoint) -> Result<usize, Error> {
        self.streams6.entry(endpoint)?;
        self.stream6_live()?;
        self.stream6_maintain();
        let entry = self.streams6.entry(endpoint)?;
        if let Some(error) = entry.error {
            return Err(error);
        }
        if entry.inbound && !entry.accepted {
            return Err(Error::Again);
        }
        Ok(endpoint.slot())
    }

    /// The reference's `ipv6_server_checked` (LISTEN, ACCEPT and an inbound
    /// retire): no global link check; a link fault reaches the grant
    /// through its own boundary.
    fn server6_checked(&mut self, endpoint: Endpoint) -> Result<usize, Error> {
        if !self.streams6.entry(endpoint)?.inbound {
            return Err(Error::Invalid);
        }
        self.server6_maintain();
        let e = &self.streams6.entries[endpoint.slot()];
        if let Some(error) = e.error {
            return Err(error);
        }
        if !e.live {
            return Err(Error::Stale);
        }
        Ok(endpoint.slot())
    }

    /// Inbound grants (the reference's `ipv6_server_maintain`): a clock
    /// rewind, the current boundary or a link fault latches its error and
    /// discards in software; a pending connection is taken from the
    /// listener; the connection's state is observed.
    fn server6_maintain(&mut self) {
        let now = self.link.now_ms();
        let link = link_reason(self.link.read());
        for slot in 0..self.streams6.entries.len() {
            let e = &mut self.streams6.entries[slot];
            if !e.inbound || (!e.live && e.handle.is_none() && e.listener.is_none()) {
                continue;
            }
            let fault = if now < e.last_ms {
                Some(Error::Clock)
            } else if now >= e.boundary {
                Some(Error::Timeout)
            } else {
                link
            };
            e.last_ms = now;
            e.error = e.error.or(fault);
            if e.error.is_none()
                && e.handle.is_none()
                && let Some(listener) = e.listener
                && let Ok(Some(handle)) = self.engine.tcp6_accept(listener)
            {
                // The grant has explicit accept and lifetime deadlines.
                let _ = self.engine.tcp6_set_idle_timeout(handle, None);
                self.streams6.entries[slot].handle = Some(handle);
            }
            let e = &mut self.streams6.entries[slot];
            let mut remove = e.error.is_some();
            if let Some(handle) = e.handle {
                let state = self
                    .engine
                    .tcp6()
                    .and_then(|t| t.state(handle).ok())
                    .unwrap_or(TcpState::Closed);
                if matches!(state, TcpState::Established | TcpState::CloseWait) {
                    e.connected = true;
                }
                if matches!(
                    state,
                    TcpState::CloseWait | TcpState::Closing | TcpState::LastAck | TcpState::TimeWait
                ) {
                    e.peer_finished = true;
                }
                if e.live && state == TcpState::Closed {
                    e.error.get_or_insert(Error::Closed);
                    remove = true;
                }
            }
            if remove {
                e.live = false;
                self.release6_inbound(slot);
            }
        }
    }

    /// Deadlines and the engine's connection state onto each grant (the
    /// reference's `ipv6_stream_maintain` for outbound grants).
    pub(super) fn stream6_maintain(&mut self) {
        self.server6_maintain();
        let now = self.link.now_ms();
        for e in &mut self.streams6.entries {
            if e.inbound || !e.live || e.error.is_some() {
                continue;
            }
            e.error = if now < e.last_ms {
                Some(Error::Clock)
            } else if now >= e.expires {
                Some(Error::Timeout)
            } else {
                None
            };
            e.last_ms = now;
            let Some(handle) = e.handle else { continue };
            let state = self
                .engine
                .tcp6()
                .and_then(|t| t.state(handle).ok())
                .unwrap_or(TcpState::Closed);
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
                    e.error = Some(Error::Closed);
                } else if e
                    .started
                    .is_some_and(|start| now.saturating_sub(start) >= e.grant.connect_timeout_ms)
                {
                    e.error = Some(Error::Timeout);
                }
            }
            if e.connected && state == TcpState::Closed && !e.peer_finished && e.error.is_none() {
                e.error = Some(Error::Closed);
            }
            if e.error.is_some() {
                // The single reset opportunity; the grant keeps its
                // terminal error until the owner revokes it.
                if let Some(handle) = e.handle.take() {
                    let _ = self.engine.tcp6_abort(handle, now);
                }
            }
        }
    }

    fn stream6_retire(&mut self, endpoint: Endpoint, abort: bool) -> Result<(), Error> {
        if self.streams6.entry(endpoint)?.inbound {
            // As the reference's `ipv6_server_retire`: a close of an
            // accepted connection sends FIN after queued data; anything
            // else discards in software. Either releases the listener and
            // the port's reservation.
            let slot = self.server6_checked(endpoint)?;
            let now = self.link.now_ms();
            let e = &mut self.streams6.entries[slot];
            e.live = false;
            if !abort
                && e.accepted
                && let Some(handle) = e.handle.take()
            {
                let _ = self.engine.tcp6_close(handle, CLOSE_LINGER_MS, now);
                self.flush();
            }
            self.release6_inbound(slot);
            return Ok(());
        }
        let now = self.link.now_ms();
        let e = &mut self.streams6.entries[endpoint.slot()];
        e.live = false;
        if let Some(handle) = e.handle.take() {
            let _ = if abort {
                self.engine.tcp6_abort(handle, now)
            } else {
                self.engine.tcp6_close(handle, CLOSE_LINGER_MS, now)
            };
        }
        Ok(())
    }

    /// IPv6 stream grants currently live or holding a connection.
    pub fn ipv6_stream_count(&self) -> usize {
        self.streams6
            .entries
            .iter()
            .filter(|e| e.live || e.handle.is_some())
            .count()
    }
}

impl<L: Link> s6::Service for NativeStack<L> {
    fn ipv6_stream_grant(&mut self, grant: Grant) -> Result<Endpoint, Error> {
        let config = self.engine.ipv6_config().ok_or(Error::Denied)?;
        // The reference's admission, in its order: authority, then bounds,
        // then the link, then the port, then the table.
        if grant.local_port < 1024
            || grant.peer.port == 0
            || grant.peer.scope != config.scope
            || !usable_address(grant.peer.ip)
            || grant.peer.ip == config.address
            || (!config.on_prefix(grant.peer.ip) && !self.v6.routed(grant.peer))
        {
            return Err(Error::Denied);
        }
        if !(100..=10_000).contains(&grant.connect_timeout_ms)
            || !(grant.connect_timeout_ms..=60_000).contains(&grant.lifetime_ms)
        {
            return Err(Error::Invalid);
        }
        self.stream6_live()?;
        if self.streams6.reserved(grant.local_port)
            || self
                .engine
                .tcp6()
                .is_some_and(|t| t.port_in_use(grant.local_port))
        {
            return Err(Error::InUse);
        }
        let vacant = self
            .streams6
            .entries
            .iter()
            .position(|e| !e.live && e.handle.is_none() && e.listener.is_none());
        if vacant.is_none() && self.streams6.entries.len() == s6::MAX_ENDPOINTS {
            return Err(Error::Exhausted);
        }
        let now = self.link.now_ms();
        let expires = now.checked_add(grant.lifetime_ms).ok_or(Error::Invalid)?;
        let epoch = self.streams6.next_epoch;
        self.streams6.next_epoch = epoch.checked_add(1).ok_or(Error::Exhausted)?;
        let entry = Entry6 {
            grant,
            epoch,
            live: true,
            handle: None,
            started: None,
            expires,
            last_ms: now,
            error: None,
            connected: false,
            write_closed: false,
            peer_finished: false,
            inbound: false,
            accepted: false,
            listener: None,
            reservation: None,
            boundary: expires,
        };
        let slot = if let Some(slot) = vacant {
            self.streams6.entries[slot] = entry;
            slot
        } else {
            self.streams6.entries.push(entry);
            self.streams6.entries.len() - 1
        };
        Ok(Endpoint::engine(self.streams6.instance, slot, epoch))
    }

    fn ipv6_stream_connect(&mut self, endpoint: Endpoint) -> Result<Status, Error> {
        if self.streams6.entry(endpoint)?.inbound {
            return Err(Error::Invalid);
        }
        let slot = self.stream6_checked(endpoint)?;
        if self.streams6.entries[slot].started.is_none() {
            let grant = self.streams6.entries[slot].grant;
            let now = self.link.now_ms();
            let handle = self
                .engine
                .tcp6_connect(grant.local_port, grant.peer.ip, grant.peer.port, now)
                .map_err(|_| Error::Invalid)?;
            // This grant has explicit connect and lifetime deadlines.
            let _ = self.engine.tcp6_set_idle_timeout(handle, None);
            let e = &mut self.streams6.entries[slot];
            e.handle = Some(handle);
            e.started = Some(now);
            self.flush();
        }
        s6::Service::ipv6_stream_status(self, endpoint)
    }

    fn ipv6_stream_status(&mut self, endpoint: Endpoint) -> Result<Status, Error> {
        let slot = self.stream6_checked(endpoint)?;
        let e = &self.streams6.entries[slot];
        Ok(Status {
            connected: e.connected,
            write_closed: e.write_closed,
            peer_finished: e.peer_finished,
        })
    }

    fn ipv6_stream_write(&mut self, endpoint: Endpoint, bytes: &[u8]) -> Result<usize, Error> {
        let slot = self.stream6_checked(endpoint)?;
        let e = &self.streams6.entries[slot];
        if bytes.len() > s6::MAX_IO {
            return Err(Error::Oversize);
        }
        if e.write_closed {
            return Err(Error::WriteClosed);
        }
        if !e.connected {
            return Err(Error::Again);
        }
        let handle = e.handle.ok_or(Error::Closed)?;
        let state = self
            .engine
            .tcp6()
            .and_then(|t| t.state(handle).ok())
            .ok_or(Error::Closed)?;
        if !matches!(state, TcpState::Established | TcpState::CloseWait) {
            return Err(Error::Closed);
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        let now = self.link.now_ms();
        let sent = self.engine.tcp6_send(handle, bytes, now);
        self.flush();
        match sent {
            Ok(0) => Err(Error::Again),
            Ok(n) => Ok(n),
            Err(_) => Err(Error::Closed),
        }
    }

    fn ipv6_stream_read(&mut self, endpoint: Endpoint, bytes: &mut [u8]) -> Result<usize, Error> {
        let slot = self.stream6_checked(endpoint)?;
        let e = &self.streams6.entries[slot];
        if bytes.is_empty() || bytes.len() > s6::MAX_IO {
            return Err(Error::Invalid);
        }
        if !e.connected {
            return Err(Error::Again);
        }
        let handle = e.handle.ok_or(Error::Closed)?;
        let now = self.link.now_ms();
        let received = self.engine.tcp6_recv(handle, bytes, now);
        self.flush();
        match received {
            Ok(0) => Err(Error::Again),
            Ok(n) => Ok(n),
            Err(TcpError::Finished) => Err(Error::Eof),
            Err(_) => Err(Error::Closed),
        }
    }

    fn ipv6_stream_shutdown_write(&mut self, endpoint: Endpoint) -> Result<(), Error> {
        let slot = self.stream6_checked(endpoint)?;
        let now = self.link.now_ms();
        let e = &mut self.streams6.entries[slot];
        if !e.connected {
            return Err(Error::Again);
        }
        if !e.write_closed {
            let handle = e.handle.ok_or(Error::Closed)?;
            let _ = self.engine.tcp6_shutdown_write(handle, now);
            e.write_closed = true;
            self.flush();
        }
        Ok(())
    }

    fn ipv6_stream_close(&mut self, endpoint: Endpoint) -> Result<(), Error> {
        self.stream6_retire(endpoint, false)
    }

    fn ipv6_stream_abort(&mut self, endpoint: Endpoint) -> Result<(), Error> {
        self.stream6_retire(endpoint, true)
    }

    fn ipv6_stream_fence(&mut self) {
        self.stream6_fence();
    }
}

impl<L: Link> sv6::Service for NativeStack<L> {
    fn ipv6_stream_server_grant(&mut self, grant: sv6::Grant) -> Result<Endpoint, Error> {
        let config = self.engine.ipv6_config().ok_or(Error::Denied)?;
        if !config.on_prefix(grant.peer.ip) {
            return Err(Error::Denied);
        }
        let endpoint = s6::Service::ipv6_stream_grant(
            self,
            Grant {
                local_port: grant.local_port,
                peer: grant.peer,
                connect_timeout_ms: grant.accept_timeout_ms,
                lifetime_ms: grant.lifetime_ms,
            },
        )?;
        // The exact-peer filter, before any listener exists.
        let Ok(reservation) = self
            .engine
            .tcp6_reserve(grant.local_port, grant.peer.ip, grant.peer.port)
        else {
            self.streams6.entries[endpoint.slot()].live = false;
            return Err(Error::Exhausted);
        };
        let e = &mut self.streams6.entries[endpoint.slot()];
        e.inbound = true;
        e.reservation = Some(reservation);
        Ok(endpoint)
    }

    fn ipv6_stream_listen(&mut self, endpoint: Endpoint) -> Result<Status, Error> {
        let slot = self.server6_checked(endpoint)?;
        let e = &self.streams6.entries[slot];
        if e.started.is_some() {
            return Err(Error::Invalid);
        }
        let now = self.link.now_ms();
        if now < e.last_ms || now >= e.expires {
            let error = if now < e.last_ms { Error::Clock } else { Error::Timeout };
            sv6::Service::ipv6_stream_server_discard(self, endpoint);
            self.streams6.entries[slot].error = Some(error);
            return Err(error);
        }
        let port = e.grant.local_port;
        let listener = self.engine.tcp6_listen(port, 1).map_err(|_| Error::Invalid)?;
        let e = &mut self.streams6.entries[slot];
        e.listener = Some(listener);
        e.started = Some(now);
        e.boundary = now.saturating_add(e.grant.connect_timeout_ms).min(e.expires);
        Ok(Status {
            connected: false,
            write_closed: false,
            peer_finished: false,
        })
    }

    fn ipv6_stream_accept(&mut self, endpoint: Endpoint) -> Result<Status, Error> {
        let slot = self.server6_checked(endpoint)?;
        let e = &self.streams6.entries[slot];
        if e.started.is_none() || e.accepted {
            return Err(Error::Invalid);
        }
        if !e.connected {
            return Err(Error::Again);
        }
        let peer = e.grant.peer;
        let handle = e.handle.ok_or(Error::Closed)?;
        if self.engine.tcp6().and_then(|t| t.remote(handle).ok()) != Some((peer.ip, peer.port)) {
            sv6::Service::ipv6_stream_server_discard(self, endpoint);
            return Err(Error::Denied);
        }
        let e = &mut self.streams6.entries[slot];
        e.accepted = true;
        e.boundary = e.expires;
        s6::Service::ipv6_stream_status(self, endpoint)
    }

    fn ipv6_stream_server_authorized(&mut self, endpoint: Endpoint, terminal_ack: bool) -> bool {
        self.server6_maintain();
        if endpoint.instance() != self.streams6.instance {
            return false;
        }
        let now = self.link.now_ms();
        let link_up = link_reason(self.link.read()).is_none();
        self.streams6.entries.get_mut(endpoint.slot()).is_some_and(|e| {
            let valid = e.epoch == endpoint.epoch()
                && e.inbound
                && (e.live || terminal_ack)
                && e.error.is_none()
                && now >= e.last_ms
                && now < e.expires
                && now < e.boundary
                && link_up;
            if valid {
                e.last_ms = now;
            }
            valid
        })
    }

    fn ipv6_stream_server_discard(&mut self, endpoint: Endpoint) {
        if endpoint.instance() != self.streams6.instance {
            return;
        }
        let slot = endpoint.slot();
        if let Some(e) = self.streams6.entries.get_mut(slot)
            && e.epoch == endpoint.epoch()
            && e.inbound
        {
            e.live = false;
            self.release6_inbound(slot);
        }
    }
}
