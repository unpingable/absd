//! IPv6 on the engine (absd-coord #156 N3): one owner-configured unicast
//! address, Duplicate Address Detection (RFC 4862 5.4), Neighbor Discovery
//! in place of ARP (RFC 4861: NS/NA only, no routers, redirects, SLAAC or
//! DHCPv6), ICMPv6 echo, errors and matched feedback (RFC 4443), and UDP
//! with the reference contract's limits (absd_net::ipv6: exact peers,
//! 1232-byte datagrams). TCP over IPv6 shares `tcp`'s one state machine.
//!
//! Declared policy, all counted: every extension header is refused by name
//! (`wire6`); no multicast but the address's solicited-node group and
//! all-nodes, and those only for ND; Neighbor Advertisements never create a
//! cache entry, never come from a proxy (target must equal source), and an
//! unsolicited one (S clear) never changes a cached link-layer address
//! (stricter than RFC 4861 7.2.5's override rule).
//!
//! One owner-configured /128 route (the reference's `ipv6::routing`): an
//! off-prefix peer reached through an on-prefix router. Only that peer's
//! traffic goes to the router, whose link-layer address ND resolves; there
//! is no default route, no router discovery and no redirect.

use super::*;
use crate::wire6::{self, Icmpv6, Ipv6};

/// RFC 4861 RetransTimer: one DAD probe, then this long without a conflict.
pub const DAD_MS: u64 = 1000;
/// The reference's UDP ceiling: a 1280-byte packet (absd_net::ipv6).
pub const MAX_DATAGRAM6: usize = 1232;
/// An ICMPv6 error quotes as much of the invoking packet as fits in the
/// minimum MTU (RFC 4443 2.4 (c)).
const MAX_QUOTE6: usize = wire6::MIN_MTU - wire6::IPV6_HEADER - 8;
const ALL_NODES: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Config {
    pub address: [u8; 16],
    pub prefix_len: u8,
    /// The owner's interface identity (nonzero), as the reference's.
    pub scope: u32,
}

impl Ipv6Config {
    /// The reference's rule (absd_net `configure_ipv6`).
    pub fn valid(&self) -> bool {
        self.scope != 0 && (1..=128).contains(&self.prefix_len) && usable_address(self.address)
    }

    /// In the configured prefix.
    pub fn on_prefix(&self, address: [u8; 16]) -> bool {
        same_prefix(address, self.address, self.prefix_len)
    }

    /// Directly reachable: in the prefix, or link-local (RFC 4861 5.2).
    pub fn on_link(&self, address: [u8; 16]) -> bool {
        self.on_prefix(address) || wire6::link_local(address)
    }
}

/// Global, unique-local and fe80::/64 link-local unicast; everything else
/// (mapped, compatible, loopback, multicast, reserved) is refused, as the
/// reference's `usable_address`.
pub fn usable_address(ip: [u8; 16]) -> bool {
    ip[0] & 0xe0 == 0x20
        || ip[0] & 0xfe == 0xfc
        || (ip[0] == 0xfe && ip[1] == 0x80 && ip[2..8].iter().all(|byte| *byte == 0))
}

pub fn same_prefix(left: [u8; 16], right: [u8; 16], prefix_len: u8) -> bool {
    let whole = usize::from(prefix_len / 8);
    let remaining = prefix_len % 8;
    left[..whole] == right[..whole]
        && (remaining == 0 || (left[whole] ^ right[whole]) & (u8::MAX << (8 - remaining)) == 0)
}

/// The configured address's life (RFC 4862 5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressState {
    /// DAD running: only ND is handled, nothing is sent from the address.
    Tentative,
    Preferred,
    /// Another node holds the address; IPv6 stays off until a new engine.
    Duplicate,
}

/// The one explicit route: `peer` (off the prefix) through `router` (an
/// on-prefix neighbor), as `absd_net::ipv6::routing::Route` without the
/// transport port and scope, which the contract layer checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route6 {
    pub router: [u8; 16],
    pub peer: [u8; 16],
}

impl Route6 {
    /// The reference's `configure_ipv6_route` address rule: the router a
    /// usable on-prefix address other than ours; the peer a usable,
    /// non-link-local address off the prefix.
    pub fn valid(&self, config: &Ipv6Config) -> bool {
        usable_address(self.router)
            && self.router != config.address
            && config.on_prefix(self.router)
            && usable_address(self.peer)
            && self.peer[0] != 0xfe
            && !config.on_prefix(self.peer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6Error {
    /// The configuration fails the reference's rule.
    Denied,
    /// Already configured (reconfiguration needs a fresh engine).
    InUse,
    /// The initial solicitation did not fit in the transmit queue.
    Again,
}

/// Matched ICMPv6 feedback, in the reference's observation terms
/// (absd_net::ipv6::feedback::Observation): destination unreachable codes
/// 0..=6, time exceeded 0..=1, packet too big with its MTU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report6 {
    pub kind: u8,
    pub code: u8,
    pub detail: u32,
}

struct Sent6 {
    /// The complete IPv6 packet as submitted (the quote must equal it).
    packet: Vec<u8>,
    mac: [u8; 6],
    at: u64,
}

pub(super) struct Endpoint6 {
    generation: u64,
    local_port: u16,
    peer: [u8; 16],
    peer_port: u16,
    received: VecDeque<Vec<u8>>,
    sent: [Option<Sent6>; SENT_MEMORY],
    next_sent: usize,
    feedback: Option<(Report6, u64)>,
}

pub(super) struct V6 {
    pub(super) config: Ipv6Config,
    pub(super) state: AddressState,
    dad_until: Option<u64>,
    dad_retry_at: u64,
    pub(super) nd: arp::Cache<[u8; 16], QueuedFrame>,
    endpoints: Vec<Option<Endpoint6>>,
    /// The same TCP state machine as IPv4's, over IPv6 addresses.
    pub(super) tcp: tcp::Table<[u8; 16]>,
    tcp_out: Vec<tcp::Out<[u8; 16]>>,
    route: Option<Route6>,
}

impl V6 {
    /// The neighbor a packet for `destination` goes to: itself when on
    /// link; the router for the routed peer, and only for an endpoint's or
    /// connection's `own` traffic (echo replies, ICMPv6 errors and resets
    /// for strangers never take the route, as the reference's routed
    /// ingress admits only granted traffic); otherwise none.
    fn next_hop(&self, destination: [u8; 16], own: bool) -> Option<[u8; 16]> {
        if self.config.on_link(destination) {
            Some(destination)
        } else {
            self.route.filter(|route| own && route.peer == destination).map(|route| route.router)
        }
    }

    /// A peer an endpoint or connection may name: on the prefix, or the
    /// routed peer.
    fn reachable(&self, peer: [u8; 16]) -> bool {
        self.config.on_prefix(peer) || self.route.is_some_and(|route| route.peer == peer)
    }

    pub(super) fn poll_at(&self) -> Option<u64> {
        let dad = (self.state == AddressState::Tentative)
            .then_some(self.dad_until.unwrap_or(self.dad_retry_at));
        [dad, self.nd.poll_at(), self.tcp.poll_at()].into_iter().flatten().min()
    }

    /// Forgets every recorded submission and pending feedback.
    fn forget_sent(&mut self) {
        for endpoint in self.endpoints.iter_mut().flatten() {
            endpoint.feedback = None;
            endpoint.sent = Default::default();
        }
    }

    pub(super) fn link_down(&mut self) -> usize {
        self.forget_sent();
        self.nd.flush()
    }

    pub(super) fn rewind(&mut self, now_ms: u64) -> usize {
        self.forget_sent();
        if self.state == AddressState::Tentative {
            // Direct engine callers model a submitted probe. Restart their
            // window, but never revive an interrupted adapter observation.
            self.dad_until = self.dad_until.and_then(|_| now_ms.checked_add(DAD_MS));
            self.dad_retry_at = now_ms;
        }
        self.tcp.rewind(now_ms);
        self.nd.flush()
    }
}

impl Engine {
    /// Installs the address once and starts DAD.
    /// Queue exhaustion returns `Again` without installing the address.
    /// Direct engine users model submission at configuration time. The
    /// link adapter starts the observation window after successful send.
    /// The address becomes `AddressState::Preferred` after `DAD_MS` without a conflict.
    pub fn configure_ipv6(&mut self, config: Ipv6Config, now_ms: u64) -> Result<(), Ipv6Error> {
        self.configure_ipv6_tcp_mtu(config, now_ms, 1500)
    }

    /// Set the TCP segment ceiling before DAD or any connection. This is
    /// not a general IPv6 output filter or dynamic path MTU discovery.
    pub fn configure_ipv6_tcp_mtu(&mut self, config: Ipv6Config, now_ms: u64, mtu: usize) -> Result<(), Ipv6Error> {
        if !config.valid() {
            return Err(Ipv6Error::Denied);
        }
        if self.v6.is_some() {
            return Err(Ipv6Error::InUse);
        }
        let tcp = tcp::Table::with_mtu(self.limits, self.secret.tcp6, now_ms, mtu)
            .ok_or(Ipv6Error::Denied)?;
        let deadline = now_ms.checked_add(DAD_MS).ok_or(Ipv6Error::Again)?;
        self.clock(now_ms);
        let mut endpoints = Vec::with_capacity(self.limits.udp_endpoints);
        endpoints.resize_with(self.limits.udp_endpoints, || None);
        self.v6 = Some(V6 {
            config,
            state: AddressState::Tentative,
            dad_until: Some(deadline),
            dad_retry_at: deadline,
            nd: arp::Cache::new(self.limits),
            endpoints,
            // Its own 128-bit ISN key.
            tcp,
            tcp_out: Vec::new(),
            route: None,
        });
        if !self.queue_dad(config) {
            self.v6 = None;
            return Err(Ipv6Error::Again);
        }
        Ok(())
    }

    fn queue_dad(&mut self, config: Ipv6Config) -> bool {
        // RFC 4862 5.4.2: from the unspecified address, no link-layer option.
        let group = wire6::solicited_node(config.address);
        self.send_nd(
            [0; 16],
            group,
            wire6::multicast_mac(group),
            wire6::ND_NEIGHBOR_SOLICIT,
            [0; 4],
            config.address,
            None,
        )
    }

    pub(crate) fn interrupt_dad(&mut self) {
        if let Some(v6) = self.v6.as_mut()
            && v6.state == AddressState::Tentative
        {
            v6.dad_until = None;
        }
    }

    pub(crate) fn retry_dad(&mut self, now: u64) -> bool {
        let Some(v6) = self.v6.as_mut() else { return false };
        if v6.state != AddressState::Tentative || v6.dad_until.is_some()
            || now < v6.dad_retry_at
        {
            return false;
        }
        // A busy poll loop must not turn a persistent send error into a flood.
        let Some(next) = now.checked_add(DAD_MS) else { return false };
        v6.dad_retry_at = next;
        let config = v6.config;
        self.queue_dad(config)
    }

    pub(crate) fn rearm_dad(&mut self, started: u64, submitted: Option<u64>) -> bool {
        let Some(v6) = self.v6.as_mut() else { return false };
        if v6.state != AddressState::Tentative {
            return false;
        }
        v6.dad_until = submitted.filter(|&at| at >= started).and_then(|at| at.checked_add(DAD_MS));
        v6.dad_until.is_some()
    }

    /// Called synchronously by the adapter before exposing the new address.
    /// A send error does not establish whether a solicitation reached the wire.
    pub(crate) fn finish_dad_submission(&mut self, started: u64, submitted: Option<u64>) -> bool {
        if self.rearm_dad(started, submitted) {
            true
        } else {
            self.v6 = None;
            false
        }
    }

    /// A failed link send or receive can have had an irreversible effect:
    /// it is no evidence of submission and invalidates every recorded IPv6
    /// datagram and pending feedback (the reference's `Feedback::lost`).
    pub fn ipv6_lost(&mut self) {
        if let Some(v6) = self.v6.as_mut() {
            v6.forget_sent();
        }
    }

    /// Installs the one explicit route, once (the reference's
    /// `configure_ipv6_route` rule): the router is a usable on-prefix
    /// address other than ours; the peer a usable, non-link-local address
    /// off the prefix. `Denied` without IPv6 or for a bad route.
    pub fn configure_ipv6_route(&mut self, route: Route6) -> Result<(), Ipv6Error> {
        let v6 = self.v6.as_mut().ok_or(Ipv6Error::Denied)?;
        if !route.valid(&v6.config) {
            return Err(Ipv6Error::Denied);
        }
        if v6.route.is_some() {
            return Err(Ipv6Error::InUse);
        }
        v6.route = Some(route);
        Ok(())
    }

    pub fn ipv6_route(&self) -> Option<Route6> {
        self.v6.as_ref().and_then(|v6| v6.route)
    }

    pub fn ipv6_config(&self) -> Option<Ipv6Config> {
        self.v6.as_ref().map(|v6| v6.config)
    }

    pub fn ipv6_state(&self) -> Option<AddressState> {
        self.v6.as_ref().map(|v6| v6.state)
    }

    pub(crate) fn nd_pending(&self) -> bool {
        self.v6.as_ref().is_some_and(|v| v.nd.queued() != 0)
    }

    pub fn nd_entries(&self) -> usize {
        self.v6.as_ref().map_or(0, |v6| v6.nd.len())
    }

    pub(super) fn tick6(&mut self, now_ms: u64, drained_at: Option<u64>) {
        let Some(v6) = self.v6.as_mut() else { return };
        if v6.state == AddressState::Tentative
            && v6.dad_until.zip(drained_at).is_some_and(|(until, at)| until <= at && at <= now_ms)
        {
            v6.state = AddressState::Preferred;
        }
        let tick = v6.nd.tick(now_ms);
        self.counters.arp_abandoned = self.counters.arp_abandoned.saturating_add(tick.abandoned as u64);
        for target in tick.retries {
            self.solicit(target);
        }
        if let Some(v6) = self.v6.as_mut() {
            v6.tcp.timers(now_ms);
        }
        self.tcp6_output(now_ms);
    }

    fn frame6(&self, mac: [u8; 6], source: [u8; 16], destination: [u8; 16], next: u8, hop: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0; wire::ETHERNET_HEADER + wire6::IPV6_HEADER + payload.len()];
        wire::write_ethernet(&mut frame, mac, self.config.mac, wire6::ETHERTYPE_IPV6);
        wire6::write_ipv6(&mut frame[wire::ETHERNET_HEADER..], payload.len(), next, hop, source, destination);
        frame[wire::ETHERNET_HEADER + wire6::IPV6_HEADER..].copy_from_slice(payload);
        frame
    }

    /// An NS or NA, hop limit 255 (RFC 4861 7.1).
    #[allow(clippy::too_many_arguments)]
    fn send_nd(
        &mut self,
        source: [u8; 16],
        destination: [u8; 16],
        mac: [u8; 6],
        kind: u8,
        rest: [u8; 4],
        target: [u8; 16],
        option: Option<u8>,
    ) -> bool {
        let (body, length) = wire6::nd_body(target, option.map(|kind| (kind, self.config.mac)));
        let mut icmp = vec![0; 8 + length];
        wire6::write_icmpv6(&mut icmp, source, destination, kind, 0, rest, &body[..length]);
        let frame = self.frame6(mac, source, destination, wire6::NEXT_ICMPV6, wire6::ND_HOP_LIMIT, &icmp);
        let sent = self.queue(frame).is_ok();
        if sent {
            if kind == wire6::ND_NEIGHBOR_SOLICIT {
                bump(&mut self.counters.nd_solicits);
            } else {
                bump(&mut self.counters.nd_adverts);
            }
        }
        sent
    }

    /// Address resolution (RFC 4861 7.2.2): to the solicited-node group,
    /// with our link-layer address.
    fn solicit(&mut self, target: [u8; 16]) {
        let Some(ours) = self.v6.as_ref().map(|v6| v6.config.address) else { return };
        let group = wire6::solicited_node(target);
        self.send_nd(ours, group, wire6::multicast_mac(group), wire6::ND_NEIGHBOR_SOLICIT, [0; 4], target, Some(1));
    }

    /// Frames and queues one IPv6 packet from the configured address. As
    /// `send_ip`: `own` traffic may wait for ND; a reply to inbound traffic
    /// goes only to a cached neighbor, so strangers create no state.
    pub(super) fn send_ip6(&mut self, destination: [u8; 16], next: u8, payload: &[u8], now_ms: u64, own: bool, udp: Option<UdpHandle>) -> Result<(), Drop> {
        let v6 = self.v6.as_ref().ok_or(Drop::Ipv6Unconfigured)?;
        if v6.state != AddressState::Preferred {
            return Err(Drop::Ipv6Tentative);
        }
        // The routed peer's packets go to the router's link-layer address.
        let hop = v6.next_hop(destination, own).ok_or(Drop::Ipv6Destination)?;
        let source = v6.config.address;
        let frame = self.frame6([0; 6], source, destination, next, wire6::HOP_LIMIT, payload);
        let v6 = self.v6.as_mut().ok_or(Drop::Ipv6Unconfigured)?;
        if let Some(mac) = v6.nd.lookup(hop, now_ms, own) {
            let mut frame = frame;
            frame[..6].copy_from_slice(&mac);
            self.queue(QueuedFrame { bytes: frame, udp })
        } else if !own {
            Err(Drop::ReplyUnresolved)
        } else {
            if v6.nd.hold(hop, QueuedFrame { bytes: frame, udp }, now_ms)? {
                self.solicit(hop);
            }
            Ok(())
        }
    }

    pub(super) fn ipv6_in(&mut self, ethernet: &wire::Ethernet<'_>, now_ms: u64) -> Result<Disposition, Drop> {
        let Some(v6) = self.v6.as_ref() else {
            return Err(Drop::Ipv6Unconfigured);
        };
        let (config, state) = (v6.config, v6.state);
        let ip = wire6::parse_ipv6(ethernet.payload)?;
        let packet = &ethernet.payload[..wire6::IPV6_HEADER + ip.payload.len()];
        let unicast = ip.destination == config.address;
        // The link-layer destination must be ours for unicast, and the
        // group's own MAC for the two groups accepted (RFC 2464 7).
        let group = ip.destination == wire6::solicited_node(config.address) || ip.destination == ALL_NODES;
        let link_ok = if unicast {
            ethernet.destination == self.config.mac
        } else {
            group && ethernet.destination == wire6::multicast_mac(ip.destination)
        };
        if !link_ok {
            return Err(Drop::Ipv6Destination);
        }
        let dad_probe = wire6::unspecified(ip.source);
        // Our own address as source only on an NA: another holder's claim,
        // checked as a conflict in `advertisement`.
        let own_source = ip.source == config.address;
        if wire6::multicast(ip.source)
            || (own_source && ip.next != wire6::NEXT_ICMPV6)
            || !(dad_probe || usable_address(ip.source) || wire6::link_local(ip.source))
        {
            return Err(Drop::Ipv6Source);
        }
        if dad_probe && ip.next != wire6::NEXT_ICMPV6 {
            return Err(Drop::Ipv6Source);
        }
        if ip.next == wire6::NEXT_ICMPV6 {
            return self.icmp6_in(ethernet, &ip, packet, unicast, now_ms);
        }
        // Only ND reaches a tentative or duplicate address (RFC 4862 5.4).
        if state != AddressState::Preferred {
            return Err(Drop::Ipv6Tentative);
        }
        match ip.next {
            wire6::NEXT_UDP => self.udp6_in(&ip, packet, unicast, now_ms),
            wire6::NEXT_TCP => self.tcp6_in(&ip, unicast, now_ms),
            // No Next Header: nothing to answer.
            59 => Err(Drop::ProtocolUnsupported),
            _ => {
                if unicast {
                    // RFC 8200 4: unrecognized next header, pointer to it.
                    self.icmp6_error(ip.source, packet, wire6::ICMP_PARAMETER_PROBLEM, 1, 6u32.to_be_bytes(), now_ms);
                }
                Err(Drop::ProtocolUnsupported)
            }
        }
    }

    fn icmp6_in(&mut self, ethernet: &wire::Ethernet<'_>, ip: &Ipv6<'_>, packet: &[u8], unicast: bool, now_ms: u64) -> Result<Disposition, Drop> {
        let icmp = wire6::parse_icmpv6(ip)?;
        if self.v6.as_ref().is_some_and(|v6| v6.config.address == ip.source) && icmp.kind != wire6::ND_NEIGHBOR_ADVERT {
            return Err(Drop::Ipv6Source);
        }
        let state = self.v6.as_ref().map(|v6| v6.state).ok_or(Drop::Ipv6Unconfigured)?;
        match icmp.kind {
            wire6::ND_NEIGHBOR_SOLICIT => return self.solicitation(ethernet, ip, &icmp, now_ms),
            wire6::ND_NEIGHBOR_ADVERT => return self.advertisement(ethernet, ip, &icmp, now_ms),
            // Static configuration: routers, their advertisements and
            // redirects are refused (declared).
            wire6::ND_ROUTER_SOLICIT | wire6::ND_ROUTER_ADVERT | wire6::ND_REDIRECT => {
                return Err(Drop::Icmpv6Unsupported);
            }
            _ => {}
        }
        if state != AddressState::Preferred || wire6::unspecified(ip.source) {
            return Err(Drop::Ipv6Tentative);
        }
        if !unicast {
            return Err(Drop::Icmpv6Multicast);
        }
        match (icmp.kind, icmp.code) {
            (wire6::ICMP_ECHO_REQUEST, 0) => {
                let mut body = vec![0; 8 + icmp.body.len()];
                let ours = self.v6.as_ref().map(|v6| v6.config.address).unwrap_or_default();
                wire6::write_icmpv6(&mut body, ours, ip.source, wire6::ICMP_ECHO_REPLY, 0, icmp.rest, icmp.body);
                self.send_ip6(ip.source, wire6::NEXT_ICMPV6, &body, now_ms, false, None)?;
                bump(&mut self.counters.echo_replies);
                Ok(Disposition::Replied)
            }
            (wire6::ICMP_ECHO_REPLY, _) => Err(Drop::IcmpUnsolicited),
            (
                wire6::ICMP_UNREACHABLE
                | wire6::ICMP_PACKET_TOO_BIG
                | wire6::ICMP_TIME_EXCEEDED
                | wire6::ICMP_PARAMETER_PROBLEM,
                _,
            ) => {
                self.feedback6(ethernet, ip, packet, &icmp, now_ms)
            }
            _ => Err(Drop::Icmpv6Unsupported),
        }
    }

    /// RFC 4861 7.1.1 and 7.2.3; RFC 4862 5.4.3 while tentative.
    fn solicitation(&mut self, ethernet: &wire::Ethernet<'_>, ip: &Ipv6<'_>, icmp: &Icmpv6<'_>, now_ms: u64) -> Result<Disposition, Drop> {
        let nd = wire6::parse_nd(ip, icmp)?;
        let v6 = self.v6.as_mut().ok_or(Drop::Ipv6Unconfigured)?;
        let ours = v6.config.address;
        if nd.target != ours {
            return Err(Drop::NdNotForUs);
        }
        let dad_probe = wire6::unspecified(ip.source);
        if dad_probe && (ip.destination != wire6::solicited_node(ours) || nd.link.is_some()) {
            return Err(Drop::NdInvalid);
        }
        // The sender's own link-layer address, or nothing.
        if nd.link.is_some_and(|mac| mac != ethernet.source) {
            return Err(Drop::NdInvalid);
        }
        match v6.state {
            AddressState::Tentative if dad_probe => {
                // Another node is claiming the same address: ours is lost.
                v6.state = AddressState::Duplicate;
                bump(&mut self.counters.dad_conflicts);
                self.counters.last_conflict = Some(ethernet.source);
                return Err(Drop::NdConflict);
            }
            AddressState::Tentative | AddressState::Duplicate => return Err(Drop::Ipv6Tentative),
            AddressState::Preferred => {}
        }
        if dad_probe {
            // Defend (RFC 4861 7.2.4): to all-nodes, solicited flag clear.
            self.counters.last_conflict = Some(ethernet.source);
            self.send_nd(ours, ALL_NODES, wire6::multicast_mac(ALL_NODES), wire6::ND_NEIGHBOR_ADVERT, [0x20, 0, 0, 0], ours, Some(2));
            return Ok(Disposition::Replied);
        }
        if !v6.config.on_link(ip.source) {
            return Err(Drop::NdOffLink);
        }
        let mac = match nd.link {
            Some(mac) => {
                // An NS naming us creates or refreshes the sender (as an
                // ARP request does); frames waiting for it are released.
                match v6.nd.update(ip.source, mac, now_ms, true) {
                    Ok(frames) => {
                        bump(&mut self.counters.nd_learned);
                        for frame in frames {
                            let _ = self.queue(frame);
                        }
                    }
                    Err(reason) => self.count(reason),
                }
                Some(mac)
            }
            None => v6.nd.lookup(ip.source, now_ms, false),
        };
        let Some(mac) = mac else {
            return Err(Drop::ReplyUnresolved);
        };
        // Solicited and override (RFC 4861 7.2.4), with our address.
        self.send_nd(ours, ip.source, mac, wire6::ND_NEIGHBOR_ADVERT, [0x60, 0, 0, 0], ours, Some(2));
        Ok(Disposition::Replied)
    }

    /// RFC 4861 7.1.2 and 7.2.5, with the declared refusals in the module
    /// documentation: no creation, no proxy, no unsolicited change.
    fn advertisement(&mut self, ethernet: &wire::Ethernet<'_>, ip: &Ipv6<'_>, icmp: &Icmpv6<'_>, now_ms: u64) -> Result<Disposition, Drop> {
        let nd = wire6::parse_nd(ip, icmp)?;
        if wire6::multicast(ip.destination) && nd.solicited {
            return Err(Drop::NdInvalid);
        }
        if wire6::unspecified(ip.source) {
            return Err(Drop::NdInvalid);
        }
        let v6 = self.v6.as_mut().ok_or(Drop::Ipv6Unconfigured)?;
        // Every validation comes before any state changes, DAD included: a
        // proxied, mislabelled or off-link NA never counts as a conflict.
        if nd.target != ip.source || nd.link.is_some_and(|mac| mac != ethernet.source) {
            return Err(Drop::NdInvalid);
        }
        if !v6.config.on_link(nd.target) {
            return Err(Drop::NdOffLink);
        }
        if nd.target == v6.config.address {
            // A valid NA from another node owning our address (its source
            // is the target, as checked): DAD fails while tentative.
            if v6.state == AddressState::Tentative {
                v6.state = AddressState::Duplicate;
                bump(&mut self.counters.dad_conflicts);
            }
            self.counters.last_conflict = Some(nd.link.unwrap_or(ethernet.source));
            return Err(Drop::NdConflict);
        }
        if v6.state != AddressState::Preferred {
            return Err(Drop::Ipv6Tentative);
        }
        // Only a solicited answer resolves or changes an entry (declared,
        // stricter than RFC 4861 7.2.5, which lets an unsolicited NA move an
        // INCOMPLETE entry to STALE): an off-path S=0 NA to all-nodes must
        // not complete our pending resolution with its own MAC.
        if !nd.solicited {
            return Err(Drop::NdUnsolicited);
        }
        let target = nd.target;
        let mac = if v6.nd.incomplete(target) {
            // Our own resolution: the answer must carry the address.
            nd.link.ok_or(Drop::NdInvalid)?
        } else {
            let cached = v6.nd.lookup(target, now_ms, false).ok_or(Drop::NdUnsolicited)?;
            match nd.link {
                None => cached,
                Some(mac) if mac == cached || nd.override_flag => mac,
                Some(_) => return Err(Drop::NdUnsolicited),
            }
        };
        let frames = v6.nd.update(target, mac, now_ms, false)?;
        bump(&mut self.counters.nd_learned);
        for frame in frames {
            let _ = self.queue(frame);
        }
        Ok(Disposition::Consumed)
    }

    /// An ICMPv6 error about `packet` back to its source, rate limited with
    /// the ICMPv4 errors. Callers ask only for unicast, non-ICMPv6 packets.
    fn icmp6_error(&mut self, source: [u8; 16], packet: &[u8], kind: u8, code: u8, rest: [u8; 4], now_ms: u64) {
        self.refill(now_ms);
        if self.tokens == 0 {
            bump(&mut self.counters.icmp_errors_limited);
            return;
        }
        self.tokens -= 1;
        let Some(ours) = self.v6.as_ref().map(|v6| v6.config.address) else { return };
        let quote = &packet[..packet.len().min(MAX_QUOTE6)];
        let mut body = vec![0; 8 + quote.len()];
        wire6::write_icmpv6(&mut body, ours, source, kind, code, rest, quote);
        if self.send_ip6(source, wire6::NEXT_ICMPV6, &body, now_ms, false, None).is_ok() {
            bump(&mut self.counters.icmp_errors);
        }
    }

    /// The reference's matching (absd_net::ipv6::feedback): an error from
    /// the peer to our MAC and address, quoting exactly a complete UDP
    /// packet the endpoint submitted to that MAC within the window. A
    /// terminal report replaces unread advice; otherwise the first stays.
    fn feedback6(&mut self, ethernet: &wire::Ethernet<'_>, ip: &Ipv6<'_>, packet: &[u8], icmp: &Icmpv6<'_>, now_ms: u64) -> Result<Disposition, Drop> {
        let detail = u32::from_be_bytes(icmp.rest);
        let report = Report6 { kind: icmp.kind, code: icmp.code, detail };
        let decodable = matches!(
            (report.kind, report.code, report.detail),
            (1, 0..=6, 0) | (3, 0..=1, 0) | (2, 0, 1..=u32::MAX)
        );
        // Parameter problem, unrecognized next header, pointing at our
        // segment's Next Header field: the peer has no TCP (RFC 5461 4:
        // a hard error, as protocol unreachable). Only for TCP; UDP does
        // not decode it, as the reference.
        let no_tcp = (report.kind, report.code, report.detail)
            == (wire6::ICMP_PARAMETER_PROBLEM, 1, 6);
        if !(decodable || no_tcp) || packet.len() > wire6::MIN_MTU || ip.hop_limit == 0 {
            return Err(Drop::Icmpv6Unsupported);
        }
        let quote = icmp.body;
        if quote.len() < wire6::IPV6_HEADER || quote[0] >> 4 != 6 {
            return Err(Drop::Icmpv6Unmatched);
        }
        if quote[6] == wire6::NEXT_TCP {
            return self.feedback6_tcp(ip, quote, report, now_ms);
        }
        if no_tcp {
            return Err(Drop::Icmpv6Unsupported);
        }
        if quote.len() < 48
            || quote.len() > MAX_QUOTE6
            || quote[6] != wire6::NEXT_UDP
            || quote.len() != wire6::IPV6_HEADER + usize::from(u16::from_be_bytes([quote[4], quote[5]]))
        {
            return Err(Drop::Icmpv6Unmatched);
        }
        let window = self.limits.feedback_window_ms;
        let v6 = self.v6.as_mut().ok_or(Drop::Ipv6Unconfigured)?;
        for endpoint in v6.endpoints.iter_mut().flatten() {
            if ip.source != endpoint.peer {
                continue;
            }
            let fresh = |record: &Sent6| now_ms.checked_sub(record.at).is_some_and(|age| age <= window);
            if !endpoint
                .sent
                .iter()
                .flatten()
                .any(|record| record.packet == quote && record.mac == ethernet.source && fresh(record))
            {
                continue;
            }
            for record in &mut endpoint.sent {
                if record.as_ref().is_some_and(|record| record.packet == quote) {
                    *record = None;
                }
            }
            let terminal_over_advice = report.kind == 1
                && endpoint.feedback.is_some_and(|(pending, _)| matches!(pending.kind, 2 | 3));
            if endpoint.feedback.is_none() || terminal_over_advice {
                endpoint.feedback = Some((report, now_ms));
            }
            bump(&mut self.counters.icmp_feedback);
            return Ok(Disposition::Consumed);
        }
        Err(Drop::Icmpv6Unmatched)
    }

    /// A quoted TCP segment of ours (RFC 5927 4.1 over RFC 4443): our
    /// source address, then ports and sequence number, which the table
    /// checks against what is in flight. Port unreachable, or parameter
    /// problem for an unrecognized next header (TCP), refuses an opening
    /// connection; Packet Too Big lowers the MSS to no less than
    /// 1220 (RFC 8201: the IPv6 minimum MTU less headers).
    fn feedback6_tcp(&mut self, _ip: &Ipv6<'_>, quote: &[u8], report: Report6, now_ms: u64) -> Result<Disposition, Drop> {
        let v6 = self.v6.as_mut().ok_or(Drop::Ipv6Unconfigured)?;
        if quote.len() < wire6::IPV6_HEADER + 8 || quote[8..24] != v6.config.address {
            return Err(Drop::Icmpv6Unmatched);
        }
        let word = |at: usize| u16::from_be_bytes([quote[at], quote[at + 1]]);
        let advice = match report.kind {
            wire6::ICMP_UNREACHABLE if report.code == 4 => tcp::Advice::Unreachable { code: 3 },
            wire6::ICMP_UNREACHABLE => tcp::Advice::Unreachable { code: 1 },
            wire6::ICMP_TIME_EXCEEDED => tcp::Advice::TimeExceeded,
            wire6::ICMP_PARAMETER_PROBLEM => tcp::Advice::Unreachable { code: 2 },
            _ => tcp::Advice::FragmentationNeeded {
                mtu: report.detail.clamp(1, u32::from(u16::MAX)) as u16,
                quoted_length: 0,
            },
        };
        let peer: [u8; 16] = quote[24..40].try_into().unwrap_or_default();
        let seq = u32::from_be_bytes([quote[44], quote[45], quote[46], quote[47]]);
        if !v6.tcp.icmp(peer, word(40), word(42), seq, advice) {
            return Err(Drop::Icmpv6Unmatched);
        }
        bump(&mut self.counters.icmp_feedback);
        self.tcp6_output(now_ms);
        Ok(Disposition::Consumed)
    }

    fn tcp6_in(&mut self, ip: &Ipv6<'_>, unicast: bool, now_ms: u64) -> Result<Disposition, Drop> {
        let pseudo = wire6::pseudo(ip.source, ip.destination, wire6::NEXT_TCP, ip.payload.len());
        let segment = wire::parse_tcp_in(ip.payload, pseudo)?;
        if !unicast {
            return Err(Drop::TcpBroadcast);
        }
        let v6 = self.v6.as_mut().ok_or(Drop::Ipv6Unconfigured)?;
        let delivered = v6.tcp.input(
            &tcp::Segment {
                peer: ip.source,
                peer_port: segment.source_port,
                local_port: segment.destination_port,
                seq: segment.seq,
                ack: segment.ack,
                flags: segment.flags,
                window: segment.window,
                mss: segment.mss,
                window_scale: segment.window_scale,
                payload: segment.payload,
            },
            now_ms,
        );
        self.tcp6_output(now_ms);
        match delivered? {
            true => {
                bump(&mut self.counters.delivered);
                Ok(Disposition::Delivered)
            }
            false => Ok(Disposition::Consumed),
        }
    }

    /// Frames what the IPv6 TCP table has to send, as transmit room allows.
    pub(super) fn tcp6_output(&mut self, now_ms: u64) {
        let room = self.limits.tx_queue.saturating_sub(self.tx.len());
        let Some(v6) = self.v6.as_mut() else { return };
        let ours = v6.config.address;
        let mut out = core::mem::take(&mut v6.tcp_out);
        v6.tcp.output(now_ms, room, &mut out);
        for segment in out.drain(..) {
            let options = if segment.window_scale.is_some() { 4 } else { 0 };
            let length = wire::tcp_length(segment.mss, segment.payload.len()) + options;
            let mut bytes = vec![0; length];
            let pseudo = wire6::pseudo(ours, segment.peer, wire6::NEXT_TCP, length);
            wire::write_tcp_scaled_in(
                &mut bytes,
                pseudo,
                segment.local_port,
                segment.peer_port,
                segment.seq,
                segment.ack,
                segment.flags,
                segment.window,
                segment.mss,
                segment.window_scale,
                &segment.payload,
            );
            // Refused here is lost as on the wire; retransmission recovers.
            let _ = self.send_ip6(segment.peer, wire6::NEXT_TCP, &bytes, now_ms, segment.own, None);
        }
        if let Some(v6) = self.v6.as_mut() {
            v6.tcp_out = out;
        }
    }

    /// Runs `call` on the IPv6 TCP table at `now_ms`, then sends.
    fn with_tcp6<R>(&mut self, now_ms: u64, call: impl FnOnce(&mut tcp::Table<[u8; 16]>) -> Result<R, TcpError>) -> Result<R, TcpError> {
        self.clock(now_ms);
        let result = call(&mut self.v6.as_mut().ok_or(TcpError::Invalid)?.tcp);
        self.tcp6_output(now_ms);
        result
    }

    pub fn tcp6(&self) -> Option<&tcp::Table<[u8; 16]>> {
        self.v6.as_ref().map(|v6| &v6.tcp)
    }

    pub fn tcp6_listen(&mut self, port: u16, backlog: usize) -> Result<ListenHandle, TcpError> {
        self.v6.as_mut().ok_or(TcpError::Invalid)?.tcp.listen(port, backlog)
    }

    pub fn tcp6_unlisten(&mut self, listener: ListenHandle, now_ms: u64) -> Result<(), TcpError> {
        self.with_tcp6(now_ms, |tcp| tcp.unlisten(listener))
    }

    pub fn tcp6_accept(&mut self, listener: ListenHandle) -> Result<Option<TcpHandle>, TcpError> {
        self.v6.as_mut().ok_or(TcpError::Invalid)?.tcp.accept(listener)
    }

    /// An active open to a usable peer other than ourselves, on the
    /// prefix or the routed peer.
    pub fn tcp6_connect(&mut self, local_port: u16, peer: [u8; 16], peer_port: u16, now_ms: u64) -> Result<TcpHandle, TcpError> {
        let v6 = self.v6.as_ref().ok_or(TcpError::Invalid)?;
        if !usable_address(peer) || peer == v6.config.address || !v6.reachable(peer) {
            return Err(TcpError::Invalid);
        }
        self.with_tcp6(now_ms, |tcp| tcp.connect(local_port, peer, peer_port, now_ms))
    }

    pub fn tcp6_send(&mut self, handle: TcpHandle, bytes: &[u8], now_ms: u64) -> Result<usize, TcpError> {
        self.with_tcp6(now_ms, |tcp| tcp.send(handle, bytes))
    }

    pub fn tcp6_recv(&mut self, handle: TcpHandle, buffer: &mut [u8], now_ms: u64) -> Result<usize, TcpError> {
        self.with_tcp6(now_ms, |tcp| tcp.recv(handle, buffer))
    }

    pub fn tcp6_shutdown_write(&mut self, handle: TcpHandle, now_ms: u64) -> Result<(), TcpError> {
        self.with_tcp6(now_ms, |tcp| tcp.shutdown_write(handle))
    }

    pub fn tcp6_close(&mut self, handle: TcpHandle, linger_ms: u64, now_ms: u64) -> Result<(), TcpError> {
        self.with_tcp6(now_ms, |tcp| tcp.close(handle, linger_ms, now_ms))
    }

    pub fn tcp6_abort(&mut self, handle: TcpHandle, now_ms: u64) -> Result<(), TcpError> {
        self.with_tcp6(now_ms, |tcp| tcp.abort(handle))
    }

    pub fn tcp6_reserve(&mut self, port: u16, peer: [u8; 16], peer_port: u16) -> Result<tcp::ReservationHandle, TcpError> {
        self.v6.as_mut().ok_or(TcpError::Invalid)?.tcp.reserve(port, peer, peer_port)
    }

    /// Releases only the reservation the handle names (its owner's).
    pub fn tcp6_unreserve(&mut self, handle: tcp::ReservationHandle) {
        if let Some(v6) = self.v6.as_mut() {
            v6.tcp.unreserve(handle);
        }
    }

    pub fn tcp6_discard(&mut self, handle: TcpHandle) -> Result<(), TcpError> {
        self.v6.as_mut().ok_or(TcpError::Invalid)?.tcp.discard(handle)
    }

    pub fn tcp6_set_nagle(&mut self, handle: TcpHandle, enabled: bool) -> Result<(), TcpError> {
        self.v6.as_mut().ok_or(TcpError::Invalid)?.tcp.set_nagle(handle, enabled)
    }

    pub fn tcp6_set_idle_timeout(&mut self, handle: TcpHandle, ms: Option<u64>) -> Result<(), TcpError> {
        self.v6.as_mut().ok_or(TcpError::Invalid)?.tcp.set_idle_timeout(handle, ms)
    }

    // ---- UDP over IPv6 ----------------------------------------------------

    fn udp6_in(&mut self, ip: &Ipv6<'_>, packet: &[u8], unicast: bool, now_ms: u64) -> Result<Disposition, Drop> {
        let pseudo = wire6::pseudo(ip.source, ip.destination, wire6::NEXT_UDP, ip.payload.len());
        let udp = wire::parse_udp_in(ip.payload, pseudo, true)?;
        if udp.destination_port == 0 || udp.source_port == 0 {
            return Err(Drop::UdpMalformed);
        }
        if !unicast {
            return Err(Drop::UdpBroadcast);
        }
        let queue = self.limits.udp_queue;
        let v6 = self.v6.as_mut().ok_or(Drop::Ipv6Unconfigured)?;
        let Some(endpoint) = v6
            .endpoints
            .iter_mut()
            .flatten()
            .find(|endpoint| endpoint.local_port == udp.destination_port)
        else {
            // RFC 4443 3.1 code 4, port unreachable.
            self.icmp6_error(ip.source, packet, wire6::ICMP_UNREACHABLE, 4, [0; 4], now_ms);
            return Err(Drop::UdpNoEndpoint);
        };
        if (ip.source, udp.source_port) != (endpoint.peer, endpoint.peer_port) {
            return Err(Drop::UdpPeerMismatch);
        }
        if udp.payload.len() > MAX_DATAGRAM6 {
            return Err(Drop::Oversize);
        }
        if endpoint.received.len() >= queue {
            return Err(Drop::UdpQueueFull);
        }
        endpoint.received.push_back(udp.payload.to_vec());
        bump(&mut self.counters.delivered);
        Ok(Disposition::Delivered)
    }

    /// Records a submitted IPv6 UDP packet for feedback matching.
    pub(super) fn submitted6(&mut self, frame: &[u8], now_ms: u64) {
        let Some(v6) = self.v6.as_mut() else { return };
        let Some(ip) = frame.get(wire::ETHERNET_HEADER..) else { return };
        if ip.len() < 48 || ip[6] != wire6::NEXT_UDP || ip.len() > MAX_QUOTE6 {
            return;
        }
        if ip.len() != wire6::IPV6_HEADER + usize::from(u16::from_be_bytes([ip[4], ip[5]])) {
            return;
        }
        let word = |at: usize| u16::from_be_bytes([ip[at], ip[at + 1]]);
        let destination: [u8; 16] = ip[24..40].try_into().unwrap_or_default();
        if ip[8..24] != v6.config.address {
            return;
        }
        let mut mac = [0; 6];
        mac.copy_from_slice(&frame[..6]);
        if let Some(endpoint) = v6.endpoints.iter_mut().flatten().find(|endpoint| {
            (endpoint.local_port, endpoint.peer, endpoint.peer_port) == (word(40), destination, word(42))
        }) {
            let at = endpoint.next_sent;
            endpoint.sent[at] = Some(Sent6 { packet: ip.to_vec(), mac, at: now_ms });
            endpoint.next_sent = (at + 1) % SENT_MEMORY;
        }
    }

    fn endpoint6(&mut self, handle: UdpHandle) -> Result<&mut Endpoint6, UdpError> {
        self.v6
            .as_mut()
            .ok_or(UdpError::Stale)?
            .endpoints
            .get_mut(handle.slot)
            .and_then(Option::as_mut)
            .filter(|endpoint| endpoint.generation == handle.generation)
            .ok_or(UdpError::Stale)
    }

    /// Whether the reference would admit this exact peer address (on the
    /// prefix or the routed peer, usable, not ourselves, an unprivileged
    /// local port); the contract layer also checks the routed port.
    pub fn admit_peer6(&self, local_port: u16, peer: [u8; 16], peer_port: u16) -> bool {
        self.v6.as_ref().is_some_and(|v6| {
            local_port >= 1024
                && peer_port != 0
                && usable_address(peer)
                && peer != v6.config.address
                && v6.reachable(peer)
        })
    }

    pub fn udp6_open(&mut self, local_port: u16, peer: [u8; 16], peer_port: u16) -> Result<UdpHandle, UdpError> {
        if !self.admit_peer6(local_port, peer, peer_port) {
            return Err(UdpError::Denied);
        }
        let generation = self.next_generation;
        let queue = self.limits.udp_queue;
        let v6 = self.v6.as_mut().ok_or(UdpError::Denied)?;
        if v6.endpoints.iter().flatten().any(|endpoint| endpoint.local_port == local_port) {
            return Err(UdpError::InUse);
        }
        let slot = v6.endpoints.iter().position(Option::is_none).ok_or(UdpError::Exhausted)?;
        self.next_generation = generation.checked_add(1).ok_or(UdpError::Exhausted)?;
        v6.endpoints[slot] = Some(Endpoint6 {
            generation,
            local_port,
            peer,
            peer_port,
            received: VecDeque::with_capacity(queue),
            sent: Default::default(),
            next_sent: 0,
            feedback: None,
        });
        Ok(UdpHandle { slot, generation })
    }

    /// Queues one datagram to the endpoint's peer (or holds it for ND).
    /// `Again` while the address is tentative.
    pub fn udp6_send(&mut self, handle: UdpHandle, payload: &[u8], now_ms: u64) -> Result<(), UdpError> {
        let endpoint = self.endpoint6(handle)?;
        if payload.len() > MAX_DATAGRAM6 {
            return Err(UdpError::Oversize);
        }
        let (peer, peer_port, local_port) = (endpoint.peer, endpoint.peer_port, endpoint.local_port);
        let ours = self.v6.as_ref().map(|v6| v6.config.address).ok_or(UdpError::Stale)?;
        let mut segment = vec![0; wire::UDP_HEADER + payload.len()];
        let pseudo = wire6::pseudo(ours, peer, wire6::NEXT_UDP, segment.len());
        wire::write_udp_in(&mut segment, pseudo, local_port, peer_port, payload);
        self.clock(now_ms);
        match self.send_ip6(peer, wire6::NEXT_UDP, &segment, now_ms, true, Some(handle)) {
            Ok(()) => {
                bump(&mut self.counters.udp_sent);
                Ok(())
            }
            Err(Drop::Ipv6Tentative | Drop::ArpQueueFull) => Err(UdpError::Again),
            Err(_) => Err(UdpError::Exhausted),
        }
    }

    pub fn udp6_pending(&mut self, handle: UdpHandle) -> Result<Option<usize>, UdpError> {
        Ok(self.endpoint6(handle)?.received.front().map(Vec::len))
    }

    pub fn udp6_receive(&mut self, handle: UdpHandle, buffer: &mut [u8]) -> Result<usize, UdpError> {
        let endpoint = self.endpoint6(handle)?;
        let needed = endpoint.received.front().ok_or(UdpError::Again)?.len();
        if buffer.len() < needed {
            return Err(UdpError::TooSmall { needed });
        }
        let datagram = endpoint.received.pop_front().ok_or(UdpError::Again)?;
        buffer[..needed].copy_from_slice(&datagram);
        Ok(needed)
    }

    pub fn udp6_feedback(&mut self, handle: UdpHandle, now_ms: u64) -> Result<Option<Report6>, UdpError> {
        self.clock(now_ms);
        let window = self.limits.feedback_window_ms;
        let endpoint = self.endpoint6(handle)?;
        Ok(endpoint
            .feedback
            .take()
            .filter(|(_, at)| now_ms.checked_sub(*at).is_some_and(|age| age <= window))
            .map(|(report, _)| report))
    }

    pub fn udp6_close(&mut self, handle: UdpHandle) -> Result<(), UdpError> {
        self.endpoint6(handle)?;
        if let Some(v6) = self.v6.as_mut() {
            v6.nd.retain_frames(|frame| frame.udp != Some(handle));
            self.tx.retain(|frame| frame.udp != Some(handle));
            v6.endpoints[handle.slot] = None;
        }
        Ok(())
    }

    pub fn udp6_open_count(&self) -> usize {
        self.v6.as_ref().map_or(0, |v6| v6.endpoints.iter().flatten().count())
    }
}
