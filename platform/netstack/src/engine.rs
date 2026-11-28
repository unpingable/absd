//! The IPv4/UDP host state machine. Pure: every call takes the current
//! time; frames come in as borrowed bytes and leave through [`Engine::transmit`].
//! Nothing here blocks, allocates without a bound, or touches a device.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use crate::arp;
use crate::tcp::{self, ListenHandle, TcpError, TcpHandle};
use crate::route::{Ipv4Config, RouteError};
use crate::secret::Secret;
use crate::wire::{self, Arp, Ipv4};
use crate::{Counters, Drop, Limits, MAX_DATAGRAM, bump};

mod v6;
pub use v6::{AddressState, DAD_MS, Ipv6Config, Ipv6Error, MAX_DATAGRAM6, Report6, Route6, same_prefix, usable_address};

/// What happened to one received frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// A UDP datagram was queued for an endpoint.
    Delivered,
    /// A reply (ARP or ICMP echo) was queued.
    Replied,
    /// Used without a reply: an ARP update or matched ICMP feedback.
    Consumed,
    /// Refused; counted under the reason.
    Dropped(Drop),
}

/// Matched ICMP feedback for an endpoint, in the codes the native datagram
/// contract carries (`absd_net::icmp::Error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcmpReport {
    /// Type 3, codes 0..=15 except 4.
    DestinationUnreachable { code: u8 },
    /// Type 11, codes 0 and 1.
    TimeExceeded { code: u8 },
    /// Type 3 code 4; zero when the router gave no MTU.
    FragmentationNeeded { mtu: u16 },
}

/// Refusals of local UDP calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpError {
    /// The grant fails the admission rule (`Ipv4Config::admit_peer`).
    Denied,
    InUse,
    /// No free endpoint, transmit or resolution room.
    Exhausted,
    /// The handle names a closed or reused endpoint.
    Stale,
    Oversize,
    /// Nothing queued.
    Again,
    /// The next datagram is larger than the buffer; it stays queued.
    TooSmall {
        needed: usize,
    },
}

/// One endpoint by slot and generation; a closed handle never revives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpHandle {
    slot: usize,
    generation: u64,
}

impl UdpHandle {
    pub fn slot(self) -> usize {
        self.slot
    }
}

/// The comparable part of a sent datagram an ICMP error must quote: the
/// 20-byte IP header and the 8-byte UDP header.
const QUOTE: usize = wire::IPV4_HEADER + wire::UDP_HEADER;
const SENT_MEMORY: usize = 4;

struct Endpoint {
    generation: u64,
    local_port: u16,
    peer: [u8; 4],
    peer_port: u16,
    received: VecDeque<Vec<u8>>,
    sent: [Option<([u8; QUOTE], u64)>; SENT_MEMORY],
    next_sent: usize,
    feedback: Option<(IcmpReport, u64)>,
}

pub struct Engine {
    config: Ipv4Config,
    limits: Limits,
    arp: arp::Cache,
    tx: VecDeque<Vec<u8>>,
    endpoints: Vec<Option<Endpoint>>,
    next_generation: u64,
    identification: u16,
    tokens: u32,
    refilled_ms: u64,
    defended_ms: Option<u64>,
    /// The latest time seen, to notice a clock running backwards.
    clock_ms: u64,
    counters: Counters,
    tcp: tcp::Table,
    tcp_out: Vec<tcp::Out>,
    v6: Option<v6::V6>,
    /// The construction secrets, for the IPv6 TCP table's own key.
    secret: Secret,
}

impl Engine {
    /// `secret` keys the TCP ISNs and starts the IPv4 identification
    /// sequence; it is the engine's only randomness. `now_ms` starts the
    /// ICMP rate limiter.
    pub fn new(
        config: Ipv4Config,
        limits: Limits,
        secret: Secret,
        now_ms: u64,
    ) -> Result<Self, crate::ConfigError> {
        config.validate()?;
        if !limits.valid() {
            return Err(crate::ConfigError::Limits);
        }
        let mut endpoints = Vec::with_capacity(limits.udp_endpoints);
        endpoints.resize_with(limits.udp_endpoints, || None);
        Ok(Self {
            config,
            limits,
            arp: arp::Cache::new(limits),
            tx: VecDeque::with_capacity(limits.tx_queue),
            endpoints,
            next_generation: 1,
            identification: secret.identification,
            tokens: limits.icmp_error_burst,
            refilled_ms: now_ms,
            defended_ms: None,
            clock_ms: now_ms,
            counters: Counters::default(),
            tcp: tcp::Table::new(limits, secret.tcp4, now_ms),
            tcp_out: Vec::new(),
            v6: None,
            secret,
        })
    }

    pub fn config(&self) -> Ipv4Config {
        self.config
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn counters(&self) -> Counters {
        self.counters
    }

    pub fn arp_entries(&self) -> usize {
        self.arp.len()
    }

    pub fn arp_queued(&self) -> usize {
        self.arp.queued()
    }

    /// The latest time any call supplied.
    pub fn now_ms(&self) -> u64 {
        self.clock_ms
    }

    pub fn tx_queued(&self) -> usize {
        self.tx.len()
    }

    /// The next frame for the link, oldest first.
    pub fn transmit(&mut self) -> Option<Vec<u8>> {
        let frame = self.tx.pop_front()?;
        bump(&mut self.counters.tx_frames);
        Some(frame)
    }

    /// When `tick` next has work (an ARP retry), if ever.
    pub fn poll_at(&self) -> Option<u64> {
        [self.arp.poll_at(), self.tcp.poll_at(), self.v6.as_ref().and_then(|v6| v6.poll_at())]
            .into_iter()
            .flatten()
            .min()
    }

    /// Runs due timers: ARP retries and abandonment, entry expiry.
    pub fn tick(&mut self, now_ms: u64) {
        self.clock(now_ms);
        let tick = self.arp.tick(now_ms);
        self.counters.arp_abandoned = self
            .counters
            .arp_abandoned
            .saturating_add(tick.abandoned as u64);
        for ip in tick.retries {
            self.request(ip);
        }
        self.tick6(now_ms);
        self.tcp.timers(now_ms);
        self.tcp_output(now_ms);
    }

    /// The link lost carrier or failed: cached addresses and every queued
    /// frame are dropped; endpoints keep their state (the adapter fences
    /// them under the datagram contract).
    pub fn link_down(&mut self) {
        let dropped = self.arp.flush() + self.tx.len() + self.v6.as_mut().map_or(0, |v6| v6.link_down());
        self.tx.clear();
        self.counters.arp_abandoned = self.counters.arp_abandoned.saturating_add(dropped as u64);
        bump(&mut self.counters.link_flushes);
        for endpoint in self.endpoints.iter_mut().flatten() {
            endpoint.feedback = None;
        }
    }

    /// Handles one received frame.
    pub fn ingress(&mut self, frame: &[u8], now_ms: u64) -> Disposition {
        bump(&mut self.counters.rx_frames);
        self.clock(now_ms);
        let outcome = match self.dispatch(frame, now_ms) {
            Ok(outcome) => outcome,
            Err(reason) => Disposition::Dropped(reason),
        };
        if let Disposition::Dropped(reason) = outcome {
            self.count(reason);
        }
        outcome
    }

    /// Counts a refusal the adapter made before the engine saw the frame.
    pub fn count(&mut self, reason: Drop) {
        bump(&mut self.counters.drops[reason as usize]);
    }

    fn dispatch(&mut self, frame: &[u8], now_ms: u64) -> Result<Disposition, Drop> {
        if frame.len() > crate::FRAME_MAX {
            return Err(Drop::Oversize);
        }
        let ethernet = wire::parse_ethernet(frame)?;
        if ethernet.ethertype == crate::wire6::ETHERTYPE_IPV6 {
            if wire::group_mac(ethernet.source) || ethernet.source == [0; 6] || ethernet.source == self.config.mac {
                return Err(Drop::LinkSource);
            }
            return self.ipv6_in(&ethernet, now_ms);
        }
        let link_broadcast = ethernet.destination == wire::BROADCAST_MAC;
        if ethernet.destination != self.config.mac && !link_broadcast {
            return Err(Drop::LinkDestination);
        }
        if wire::group_mac(ethernet.source)
            || ethernet.source == [0; 6]
            || ethernet.source == self.config.mac
        {
            return Err(Drop::LinkSource);
        }
        match ethernet.ethertype {
            wire::ETHERTYPE_ARP => self.arp_in(ethernet.payload, now_ms),
            wire::ETHERTYPE_IPV4 => self.ipv4_in(ethernet.payload, link_broadcast, now_ms),
            _ => Err(Drop::EtherType),
        }
    }

    fn arp_in(&mut self, payload: &[u8], now_ms: u64) -> Result<Disposition, Drop> {
        let arp = wire::parse_arp(payload)?;
        if wire::group_mac(arp.sender_mac) || arp.sender_mac == [0; 6] {
            return Err(Drop::ArpMalformed);
        }
        let ours = self.config.address;
        if arp.sender_ip == ours {
            if arp.sender_mac == self.config.mac {
                return Err(Drop::LinkSource);
            }
            self.counters.last_conflict = Some(arp.sender_mac);
            self.defend(now_ms);
            return Err(Drop::ArpConflict);
        }
        let for_us = arp.target_ip == ours;
        // RFC 5227 probe: sender 0.0.0.0 is never cached. A probe for our
        // address is answered, which tells the prober it is taken.
        if arp.sender_ip == [0; 4] {
            if for_us && arp.operation == wire::ARP_REQUEST {
                self.counters.last_conflict = Some(arp.sender_mac);
                self.reply_arp(&arp);
                return Ok(Disposition::Replied);
            }
            return Err(Drop::ArpNotForUs);
        }
        if !self.config.on_link(arp.sender_ip) || !self.config.plausible_source(arp.sender_ip) {
            return Err(Drop::ArpSender);
        }
        let known = self.arp.incomplete(arp.sender_ip)
            || self.arp.lookup(arp.sender_ip, now_ms, false).is_some();
        let request = arp.operation == wire::ARP_REQUEST;
        // Create only for a request naming us (RFC 826 "am I the target");
        // a reply refreshes an entry we hold and creates none (no cache
        // poisoning by unsolicited replies).
        match self
            .arp
            .update(arp.sender_ip, arp.sender_mac, now_ms, for_us && request)
        {
            Ok(frames) => {
                if known || (for_us && request) {
                    bump(&mut self.counters.arp_learned);
                }
                for frame in frames {
                    let _ = self.queue(frame);
                }
            }
            // Full of our own outstanding resolutions: still answer.
            Err(reason) => self.count(reason),
        }
        if for_us && request {
            self.reply_arp(&arp);
            return Ok(Disposition::Replied);
        }
        if known {
            return Ok(Disposition::Consumed);
        }
        Err(if for_us {
            Drop::ArpUnsolicited
        } else {
            Drop::ArpNotForUs
        })
    }

    fn reply_arp(&mut self, request: &Arp) {
        let reply = Arp {
            operation: wire::ARP_REPLY,
            sender_mac: self.config.mac,
            sender_ip: self.config.address,
            target_mac: request.sender_mac,
            target_ip: request.sender_ip,
        };
        if self
            .queue(wire::arp_frame(request.sender_mac, &reply).to_vec())
            .is_ok()
        {
            bump(&mut self.counters.arp_replies);
        }
    }

    /// One broadcast announcement of our binding per defend period
    /// (RFC 5227 2.4 (b)): the conflict is reported, never ignored.
    fn defend(&mut self, now_ms: u64) {
        if self
            .defended_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < self.limits.conflict_defend_ms)
        {
            return;
        }
        self.defended_ms = Some(now_ms);
        let announcement = Arp {
            operation: wire::ARP_REQUEST,
            sender_mac: self.config.mac,
            sender_ip: self.config.address,
            target_mac: [0; 6],
            target_ip: self.config.address,
        };
        if self
            .queue(wire::arp_frame(wire::BROADCAST_MAC, &announcement).to_vec())
            .is_ok()
        {
            bump(&mut self.counters.arp_defended);
        }
    }

    fn request(&mut self, ip: [u8; 4]) {
        let request = Arp {
            operation: wire::ARP_REQUEST,
            sender_mac: self.config.mac,
            sender_ip: self.config.address,
            target_mac: [0; 6],
            target_ip: ip,
        };
        if self
            .queue(wire::arp_frame(wire::BROADCAST_MAC, &request).to_vec())
            .is_ok()
        {
            bump(&mut self.counters.arp_requests);
        }
    }

    fn queue(&mut self, frame: Vec<u8>) -> Result<(), Drop> {
        if self.tx.len() >= self.limits.tx_queue {
            self.count(Drop::TxQueueFull);
            return Err(Drop::TxQueueFull);
        }
        self.tx.push_back(frame);
        Ok(())
    }

    fn ipv4_in(
        &mut self,
        payload: &[u8],
        link_broadcast: bool,
        now_ms: u64,
    ) -> Result<Disposition, Drop> {
        let ip = wire::parse_ipv4(payload)?;
        if !self.config.accepts(ip.destination) {
            return Err(Drop::Ipv4Destination);
        }
        let unicast = ip.destination == self.config.address;
        if unicast && link_broadcast {
            return Err(Drop::Ipv4LinkBroadcast);
        }
        if !self.config.plausible_source(ip.source) {
            return Err(Drop::Ipv4Source);
        }
        match ip.protocol {
            wire::PROTOCOL_ICMP => self.icmp_in(&ip, unicast, now_ms),
            wire::PROTOCOL_UDP => self.udp_in(&ip, unicast, now_ms),
            wire::PROTOCOL_TCP => self.tcp_in(&ip, unicast, now_ms),
            _ => {
                if unicast {
                    self.icmp_error(&ip, 3, 2, now_ms);
                }
                Err(Drop::ProtocolUnsupported)
            }
        }
    }

    fn icmp_in(&mut self, ip: &Ipv4<'_>, unicast: bool, now_ms: u64) -> Result<Disposition, Drop> {
        let icmp = wire::parse_icmp(ip.payload)?;
        if !unicast {
            return Err(Drop::IcmpBroadcast);
        }
        match (icmp.kind, icmp.code) {
            (8, 0) => {
                let mut body = vec![0; wire::ICMP_HEADER + icmp.body.len()];
                wire::write_icmp(&mut body, 0, 0, icmp.rest, icmp.body);
                self.send_ip(ip.source, wire::PROTOCOL_ICMP, &body, now_ms, false)?;
                bump(&mut self.counters.echo_replies);
                Ok(Disposition::Replied)
            }
            (0, _) => Err(Drop::IcmpUnsolicited),
            (3, 4) => {
                let mtu = u16::from_be_bytes([icmp.rest[2], icmp.rest[3]]);
                if mtu != 0 && !(576..1500).contains(&mtu) {
                    return Err(Drop::IcmpUnsupported);
                }
                // Advice no smaller than the quoted datagram is no advice
                // (the reference engine ignores it too).
                let quoted = icmp
                    .body
                    .get(2..4)
                    .map(|b| u16::from_be_bytes([b[0], b[1]]));
                if mtu != 0 && quoted.is_some_and(|length| mtu >= length) {
                    return Err(Drop::IcmpUnsupported);
                }
                self.feedback(icmp.body, IcmpReport::FragmentationNeeded { mtu }, now_ms)
            }
            (3, code @ 0..=15) => self.feedback(
                icmp.body,
                IcmpReport::DestinationUnreachable { code },
                now_ms,
            ),
            (11, code @ 0..=1) => {
                self.feedback(icmp.body, IcmpReport::TimeExceeded { code }, now_ms)
            }
            _ => Err(Drop::IcmpUnsupported),
        }
    }

    /// Matches an ICMP error's quotation to a datagram an endpoint sent in
    /// the feedback window. The quote must equal what was sent except for
    /// the fields a router may rewrite (TOS/ECN, TTL, header checksum).
    fn feedback(
        &mut self,
        quoted: &[u8],
        report: IcmpReport,
        now_ms: u64,
    ) -> Result<Disposition, Drop> {
        if quoted.len() < QUOTE || quoted[0] != 0x45 {
            return Err(Drop::IcmpUnmatched);
        }
        if quoted[9] == wire::PROTOCOL_TCP {
            // A quoted TCP segment of ours: ports and sequence number
            // (RFC 5927 4.1); the TCP table validates the sequence.
            if quoted[12..16] != self.config.address {
                return Err(Drop::IcmpUnmatched);
            }
            let word = |at: usize| u16::from_be_bytes([quoted[at], quoted[at + 1]]);
            let advice = match report {
                IcmpReport::DestinationUnreachable { code } => tcp::Advice::Unreachable { code },
                IcmpReport::TimeExceeded { .. } => tcp::Advice::TimeExceeded,
                IcmpReport::FragmentationNeeded { mtu } => tcp::Advice::FragmentationNeeded {
                    mtu,
                    quoted_length: word(2),
                },
            };
            let peer = [quoted[16], quoted[17], quoted[18], quoted[19]];
            let seq = u32::from_be_bytes([quoted[24], quoted[25], quoted[26], quoted[27]]);
            if !self.tcp.icmp(peer, word(20), word(22), seq, advice) {
                return Err(Drop::IcmpUnmatched);
            }
            bump(&mut self.counters.icmp_feedback);
            self.tcp_output(now_ms);
            return Ok(Disposition::Consumed);
        }
        let mut probe = [0u8; QUOTE];
        probe.copy_from_slice(&quoted[..QUOTE]);
        let mask = |bytes: &mut [u8; QUOTE]| {
            bytes[1] = 0;
            bytes[8] = 0;
            bytes[10] = 0;
            bytes[11] = 0;
        };
        mask(&mut probe);
        let window = self.limits.feedback_window_ms;
        for endpoint in self.endpoints.iter_mut().flatten() {
            // A quote is reported once: the matched record is spent, so a
            // duplicated or replayed error cannot refuse later sends.
            let matched = endpoint.sent.iter_mut().find(|record| {
                record.is_some_and(|(sent, at)| {
                    let mut sent = sent;
                    mask(&mut sent);
                    sent == probe && now_ms.checked_sub(at).is_some_and(|age| age <= window)
                })
            });
            if let Some(record) = matched {
                *record = None;
                endpoint.feedback.get_or_insert((report, now_ms));
                bump(&mut self.counters.icmp_feedback);
                return Ok(Disposition::Consumed);
            }
        }
        Err(Drop::IcmpUnmatched)
    }

    fn udp_in(&mut self, ip: &Ipv4<'_>, unicast: bool, now_ms: u64) -> Result<Disposition, Drop> {
        let udp = wire::parse_udp(ip)?;
        if udp.destination_port == 0 {
            return Err(Drop::UdpMalformed);
        }
        let Some(endpoint) = self
            .endpoints
            .iter_mut()
            .flatten()
            .find(|endpoint| endpoint.local_port == udp.destination_port)
        else {
            if unicast {
                self.icmp_error(ip, 3, 3, now_ms);
            }
            return Err(Drop::UdpNoEndpoint);
        };
        if !unicast {
            return Err(Drop::UdpBroadcast);
        }
        if (ip.source, udp.source_port) != (endpoint.peer, endpoint.peer_port) {
            return Err(Drop::UdpPeerMismatch);
        }
        if endpoint.received.len() >= self.limits.udp_queue {
            return Err(Drop::UdpQueueFull);
        }
        // A 1514-byte frame cannot carry more; kept explicit for jumbo links.
        if udp.payload.len() > MAX_DATAGRAM {
            return Err(Drop::Oversize);
        }
        endpoint.received.push_back(udp.payload.to_vec());
        bump(&mut self.counters.delivered);
        Ok(Disposition::Delivered)
    }

    fn refill(&mut self, now_ms: u64) {
        let period = self.limits.icmp_error_refill_ms;
        let earned = now_ms.saturating_sub(self.refilled_ms) / period;
        if earned > 0 {
            self.tokens = self
                .tokens
                .saturating_add(earned.min(u64::from(u32::MAX)) as u32)
                .min(self.limits.icmp_error_burst);
            self.refilled_ms = self.refilled_ms.saturating_add(earned * period);
        }
    }

    /// An ICMP error about `ip` back to its source (RFC 792, RFC 1122
    /// 3.2.2): the original header and first 8 payload bytes. Callers only
    /// ask for unicast, unfragmented, non-ICMP packets; the rate limit
    /// bounds the rest.
    fn icmp_error(&mut self, ip: &Ipv4<'_>, kind: u8, code: u8, now_ms: u64) {
        self.refill(now_ms);
        if self.tokens == 0 {
            bump(&mut self.counters.icmp_errors_limited);
            return;
        }
        self.tokens -= 1;
        let quoted = ip.payload.len().min(8);
        let mut body = vec![0; wire::ICMP_HEADER + ip.header.len() + quoted];
        let mut quote = Vec::with_capacity(ip.header.len() + quoted);
        quote.extend_from_slice(ip.header);
        quote.extend_from_slice(&ip.payload[..quoted]);
        wire::write_icmp(&mut body, kind, code, [0; 4], &quote);
        if self
            .send_ip(ip.source, wire::PROTOCOL_ICMP, &body, now_ms, false)
            .is_ok()
        {
            bump(&mut self.counters.icmp_errors);
        }
    }

    /// Routes, frames and queues one IPv4 packet carrying `payload`.
    /// `own` traffic (an endpoint's datagram) may wait for ARP; a reply to
    /// inbound traffic (echo reply, ICMP error) is sent only to a cached
    /// address and otherwise dropped, so strangers cannot fill the ARP
    /// table or hold queue at the endpoints' expense.
    fn send_ip(
        &mut self,
        destination: [u8; 4],
        protocol: u8,
        payload: &[u8],
        now_ms: u64,
        own: bool,
    ) -> Result<(), Drop> {
        let hop = self
            .config
            .next_hop(destination)
            .map_err(|_| Drop::Ipv4Destination)?
            .address();
        let mut frame = vec![0; wire::ETHERNET_HEADER + wire::IPV4_HEADER + payload.len()];
        wire::write_ethernet(&mut frame, [0; 6], self.config.mac, wire::ETHERTYPE_IPV4);
        let identification = self.identification;
        wire::write_ipv4(
            &mut frame[wire::ETHERNET_HEADER..],
            payload.len(),
            identification,
            protocol,
            self.config.address,
            destination,
        );
        frame[wire::ETHERNET_HEADER + wire::IPV4_HEADER..].copy_from_slice(payload);
        if let Some(mac) = self.arp.lookup(hop, now_ms, own) {
            frame[..6].copy_from_slice(&mac);
            self.queue(frame)?;
        } else if !own {
            return Err(Drop::ReplyUnresolved);
        } else if self.arp.hold(hop, frame, now_ms)? {
            self.request(hop);
        }
        self.identification = identification.wrapping_add(1);
        Ok(())
    }

    /// The adapter reports each frame the link accepted. A datagram is
    /// remembered for ICMP matching from this moment (not from enqueue), as
    /// in the reference engine; frames that never left are never matched.
    pub fn submitted(&mut self, frame: &[u8], now_ms: u64) {
        self.clock(now_ms);
        if frame.get(12..14) == Some(&[0x86, 0xdd]) {
            self.submitted6(frame, now_ms);
            return;
        }
        let ip = match frame.get(wire::ETHERNET_HEADER..) {
            Some(ip)
                if frame[12..14] == [8, 0] && ip.len() >= QUOTE && ip[9] == wire::PROTOCOL_UDP =>
            {
                ip
            }
            _ => return,
        };
        let sport = u16::from_be_bytes([ip[20], ip[21]]);
        let dport = u16::from_be_bytes([ip[22], ip[23]]);
        let destination = [ip[16], ip[17], ip[18], ip[19]];
        let mut quote = [0; QUOTE];
        quote.copy_from_slice(&ip[..QUOTE]);
        if let Some(endpoint) = self.endpoints.iter_mut().flatten().find(|endpoint| {
            (endpoint.local_port, endpoint.peer, endpoint.peer_port) == (sport, destination, dport)
        }) {
            let at = endpoint.next_sent;
            endpoint.sent[at] = Some((quote, now_ms));
            endpoint.next_sent = (at + 1) % SENT_MEMORY;
        }
    }

    /// A clock that ran backwards invalidates every time-stamped record:
    /// ICMP matching memory and pending feedback are cleared, ARP state is
    /// flushed (its deadlines are in the abandoned timeline), and the ICMP
    /// error limiter restarts from now.
    fn clock(&mut self, now_ms: u64) {
        if now_ms < self.clock_ms {
            for endpoint in self.endpoints.iter_mut().flatten() {
                endpoint.sent = [None; SENT_MEMORY];
                endpoint.feedback = None;
            }
            let dropped = self.arp.flush() + self.v6.as_mut().map_or(0, |v6| v6.rewind(now_ms));
            self.counters.arp_abandoned =
                self.counters.arp_abandoned.saturating_add(dropped as u64);
            self.refilled_ms = now_ms;
            self.tcp.rewind(now_ms);
            bump(&mut self.counters.clock_rewinds);
        }
        self.clock_ms = now_ms;
    }

    fn endpoint(&mut self, handle: UdpHandle) -> Result<&mut Endpoint, UdpError> {
        self.endpoints
            .get_mut(handle.slot)
            .and_then(Option::as_mut)
            .filter(|endpoint| endpoint.generation == handle.generation)
            .ok_or(UdpError::Stale)
    }

    /// Binds an exact-peer endpoint on `local_port`.
    pub fn udp_open(
        &mut self,
        local_port: u16,
        peer: [u8; 4],
        peer_port: u16,
    ) -> Result<UdpHandle, UdpError> {
        if !self.config.admit_peer(local_port, peer, peer_port) {
            return Err(UdpError::Denied);
        }
        if self
            .endpoints
            .iter()
            .flatten()
            .any(|endpoint| endpoint.local_port == local_port)
        {
            return Err(UdpError::InUse);
        }
        let slot = self
            .endpoints
            .iter()
            .position(Option::is_none)
            .ok_or(UdpError::Exhausted)?;
        let generation = self.next_generation;
        self.next_generation = generation.checked_add(1).ok_or(UdpError::Exhausted)?;
        self.endpoints[slot] = Some(Endpoint {
            generation,
            local_port,
            peer,
            peer_port,
            received: VecDeque::with_capacity(self.limits.udp_queue),
            sent: [None; SENT_MEMORY],
            next_sent: 0,
            feedback: None,
        });
        Ok(UdpHandle { slot, generation })
    }

    /// Queues one datagram to the endpoint's peer. Success means queued
    /// locally (or held for ARP); UDP promises no delivery.
    pub fn udp_send(
        &mut self,
        handle: UdpHandle,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<(), UdpError> {
        let endpoint = self.endpoint(handle)?;
        if payload.len() > MAX_DATAGRAM {
            return Err(UdpError::Oversize);
        }
        let (peer, peer_port, local_port) =
            (endpoint.peer, endpoint.peer_port, endpoint.local_port);
        let mut segment = vec![0; wire::UDP_HEADER + payload.len()];
        wire::write_udp(
            &mut segment,
            self.config.address,
            peer,
            local_port,
            peer_port,
            payload,
        );
        self.clock(now_ms);
        self.send_ip(peer, wire::PROTOCOL_UDP, &segment, now_ms, true)
            .map_err(|_| UdpError::Exhausted)?;
        bump(&mut self.counters.udp_sent);
        Ok(())
    }

    /// Length of the next queued datagram, if any.
    pub fn udp_pending(&mut self, handle: UdpHandle) -> Result<Option<usize>, UdpError> {
        Ok(self.endpoint(handle)?.received.front().map(Vec::len))
    }

    /// Copies the next datagram out; a buffer too small leaves it queued.
    pub fn udp_receive(&mut self, handle: UdpHandle, buffer: &mut [u8]) -> Result<usize, UdpError> {
        let endpoint = self.endpoint(handle)?;
        let needed = endpoint.received.front().ok_or(UdpError::Again)?.len();
        if buffer.len() < needed {
            return Err(UdpError::TooSmall { needed });
        }
        let datagram = endpoint.received.pop_front().ok_or(UdpError::Again)?;
        buffer[..needed].copy_from_slice(&datagram);
        Ok(needed)
    }

    /// Takes matched ICMP feedback received within the feedback window.
    pub fn udp_feedback(
        &mut self,
        handle: UdpHandle,
        now_ms: u64,
    ) -> Result<Option<IcmpReport>, UdpError> {
        self.clock(now_ms);
        let window = self.limits.feedback_window_ms;
        let endpoint = self.endpoint(handle)?;
        Ok(endpoint
            .feedback
            .take()
            .filter(|(_, at)| now_ms.checked_sub(*at).is_some_and(|age| age <= window))
            .map(|(report, _)| report))
    }

    /// Discards the endpoint and its queue; the handle is spent.
    pub fn udp_close(&mut self, handle: UdpHandle) -> Result<(), UdpError> {
        self.endpoint(handle)?;
        self.endpoints[handle.slot] = None;
        Ok(())
    }

    pub fn udp_open_count(&self) -> usize {
        self.endpoints.iter().flatten().count()
    }

    /// Whether `route` can reach `destination` (exposed for diagnostics).
    pub fn route(&self, destination: [u8; 4]) -> Result<crate::NextHop, RouteError> {
        self.config.next_hop(destination)
    }

    // ---- TCP ----------------------------------------------------------------

    fn tcp_in(&mut self, ip: &Ipv4<'_>, unicast: bool, now_ms: u64) -> Result<Disposition, Drop> {
        let segment = wire::parse_tcp(ip)?;
        if !unicast {
            return Err(Drop::TcpBroadcast);
        }
        let delivered = self.tcp.input(
            &tcp::Segment {
                peer: ip.source,
                peer_port: segment.source_port,
                local_port: segment.destination_port,
                seq: segment.seq,
                ack: segment.ack,
                flags: segment.flags,
                window: segment.window,
                mss: segment.mss,
                payload: segment.payload,
            },
            now_ms,
        );
        self.tcp_output(now_ms);
        match delivered? {
            true => {
                bump(&mut self.counters.delivered);
                Ok(Disposition::Delivered)
            }
            false => Ok(Disposition::Consumed),
        }
    }

    /// Frames what the TCP table has to send, as transmit room allows.
    fn tcp_output(&mut self, now_ms: u64) {
        let room = self.limits.tx_queue.saturating_sub(self.tx.len());
        let mut out = core::mem::take(&mut self.tcp_out);
        self.tcp.output(now_ms, room, &mut out);
        for segment in out.drain(..) {
            let mut bytes = vec![0; wire::tcp_length(segment.mss, segment.payload.len())];
            wire::write_tcp(
                &mut bytes,
                self.config.address,
                segment.peer,
                segment.local_port,
                segment.peer_port,
                segment.seq,
                segment.ack,
                segment.flags,
                segment.window,
                segment.mss,
                &segment.payload,
            );
            // A frame refused here is lost like one lost on the wire; the
            // retransmission timer recovers it.
            let _ = self.send_ip(segment.peer, wire::PROTOCOL_TCP, &bytes, now_ms, segment.own);
        }
        self.tcp_out = out;
    }

    #[cfg(test)]
    pub(crate) fn tcp_set_dupacks_for_test(&mut self, handle: TcpHandle, n: u32) {
        self.tcp.set_dupacks_for_test(handle, n)
    }

    pub fn tcp_counters(&self) -> tcp::TcpCounters {
        self.tcp.counters()
    }

    pub fn tcp(&self) -> &tcp::Table {
        &self.tcp
    }

    pub fn tcp_listen(&mut self, port: u16, backlog: usize) -> Result<ListenHandle, TcpError> {
        self.tcp.listen(port, backlog)
    }

    pub fn tcp_unlisten(&mut self, listener: ListenHandle, now_ms: u64) -> Result<(), TcpError> {
        self.clock(now_ms);
        self.tcp.unlisten(listener)?;
        self.tcp_output(now_ms);
        Ok(())
    }

    pub fn tcp_accept(&mut self, listener: ListenHandle) -> Result<Option<TcpHandle>, TcpError> {
        self.tcp.accept(listener)
    }

    /// Starts an active open to an admitted peer (`Ipv4Config::admit_peer`).
    pub fn tcp_connect(
        &mut self,
        local_port: u16,
        peer: [u8; 4],
        peer_port: u16,
        now_ms: u64,
    ) -> Result<TcpHandle, TcpError> {
        if self.config.next_hop(peer).is_err() {
            return Err(TcpError::Invalid);
        }
        self.clock(now_ms);
        let handle = self.tcp.connect(local_port, peer, peer_port, now_ms)?;
        self.tcp_output(now_ms);
        Ok(handle)
    }

    pub fn tcp_send(
        &mut self,
        handle: TcpHandle,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<usize, TcpError> {
        self.clock(now_ms);
        let n = self.tcp.send(handle, bytes)?;
        self.tcp_output(now_ms);
        Ok(n)
    }

    pub fn tcp_recv(
        &mut self,
        handle: TcpHandle,
        buffer: &mut [u8],
        now_ms: u64,
    ) -> Result<usize, TcpError> {
        self.clock(now_ms);
        let n = self.tcp.recv(handle, buffer)?;
        self.tcp_output(now_ms);
        Ok(n)
    }

    pub fn tcp_shutdown_write(&mut self, handle: TcpHandle, now_ms: u64) -> Result<(), TcpError> {
        self.clock(now_ms);
        self.tcp.shutdown_write(handle)?;
        self.tcp_output(now_ms);
        Ok(())
    }

    pub fn tcp_close(
        &mut self,
        handle: TcpHandle,
        linger_ms: u64,
        now_ms: u64,
    ) -> Result<(), TcpError> {
        self.clock(now_ms);
        self.tcp.close(handle, linger_ms, now_ms)?;
        self.tcp_output(now_ms);
        Ok(())
    }

    pub fn tcp_abort(&mut self, handle: TcpHandle, now_ms: u64) -> Result<(), TcpError> {
        self.clock(now_ms);
        self.tcp.abort(handle)?;
        self.tcp_output(now_ms);
        Ok(())
    }

    /// Reserves `port` for one exact peer (inbound stream grants).
    pub fn tcp_reserve(&mut self, port: u16, peer: [u8; 4], peer_port: u16) -> Result<tcp::ReservationHandle, TcpError> {
        self.tcp.reserve(port, peer, peer_port)
    }

    /// Releases only the reservation the handle names (its owner's).
    pub fn tcp_unreserve(&mut self, handle: tcp::ReservationHandle) {
        self.tcp.unreserve(handle)
    }

    /// Silent release (no reset).
    pub fn tcp_discard(&mut self, handle: TcpHandle) -> Result<(), TcpError> {
        self.tcp.discard(handle)
    }

    pub fn tcp_set_nagle(&mut self, handle: TcpHandle, enabled: bool) -> Result<(), TcpError> {
        self.tcp.set_nagle(handle, enabled)
    }

    pub fn tcp_set_idle_timeout(
        &mut self,
        handle: TcpHandle,
        ms: Option<u64>,
    ) -> Result<(), TcpError> {
        self.tcp.set_idle_timeout(handle, ms)
    }
}
