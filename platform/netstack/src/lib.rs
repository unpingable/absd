//! ABSD-written IPv4/UDP protocol engine (absd-coord #156, N0+N1).
//!
//! The kernel moves Ethernet frames; this crate is the protocol code that
//! runs in the one process holding the NIC. It is an alternative to the
//! smoltcp-based `absd_net::Stack`, selected by explicit construction
//! ([`adapter::NativeStack::open`]); `Stack` remains the default everywhere.
//!
//! Layers, bottom up:
//!
//! * [`wire`] — Ethernet II, ARP, IPv4, ICMPv4 and UDP parsers/emitters.
//! * [`arp`] — a bounded ARP cache and resolution queue.
//! * [`route`] — static on-link/gateway host routing; no forwarding.
//! * [`engine`] — the state machine: ingress dispatch, ARP resolution,
//!   ICMP echo and errors, UDP endpoints, timers, counters. Pure: time and
//!   randomness are inputs, frames are byte slices in and `Vec`s out.
//! * [`adapter`] — binds the engine to `absd_net::Link` and implements the
//!   unchanged native datagram contract (`absd_net::datagram::Service`).
//!
//! Supported profile and declared refusals: IPv4 only; no fragments (sent
//! or accepted); no forwarding; no multicast groups; IP options parsed for
//! shape, source routes refused; UDP length must match the IP payload;
//! ICMP echo replies to unicast requests; ICMP port/protocol unreachable
//! errors, rate limited, never in answer to broadcasts or ICMP errors. TCP
//! per [`tcp`] (N2); IPv6 per `engine::v6` (N3). No DHCP.
//!
//! Every behaviour that differs from `absd_net::Stack` behind the same
//! contract is listed in docs/NATIVE-NETSTACK-DIFFERENCES.md (N4).

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod adapter;
pub mod arp;
pub mod engine;
pub mod route;
pub mod secret;
pub mod services;
pub mod tcp;
pub mod wire;
pub mod wire6;

#[cfg(test)]
mod tests;

pub use engine::{
    AddressState, Disposition, Engine, IcmpReport, Ipv6Config, Ipv6Error, Report6, Route6, UdpError, UdpHandle,
};
pub use route::{ConfigError, Ipv4Config, NextHop, RouteError};
pub use secret::Secret;
pub use tcp::{ListenHandle, State as TcpState, TcpCounters, TcpError, TcpHandle};

/// Largest UDP payload: a 1500-byte IP MTU less IPv4 and UDP headers. Equal
/// to `absd_net::datagram::MAX_DATAGRAM` (checked in `adapter`).
pub const MAX_DATAGRAM: usize = 1472;
/// Largest Ethernet frame handled (header plus a 1500-byte payload).
pub const FRAME_MAX: usize = 1514;

/// Every resource bound of one engine. All are fixed at construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// ARP table entries, resolved and incomplete together.
    pub arp_entries: usize,
    /// Frames held for one unresolved address, and for all of them.
    pub arp_queue_per_entry: usize,
    pub arp_queue_total: usize,
    /// Requests sent for one resolution before its frames are dropped.
    pub arp_attempts: u8,
    pub arp_retry_ms: u64,
    /// Lifetime of a resolved entry; it is asked for again after this.
    pub arp_lifetime_ms: u64,
    /// Frames ready for the link.
    pub tx_queue: usize,
    /// UDP endpoints, and received datagrams queued per endpoint.
    pub udp_endpoints: usize,
    pub udp_queue: usize,
    /// ICMP error token bucket: burst, and one token per refill period.
    pub icmp_error_burst: u32,
    pub icmp_error_refill_ms: u64,
    /// ICMP feedback is matched only to a datagram sent this recently.
    pub feedback_window_ms: u64,
    /// At most one defending ARP announcement per this period.
    pub conflict_defend_ms: u64,
    /// TCP connections (any state but LISTEN, TIME-WAIT included) and
    /// listeners. A TIME-WAIT connection is reclaimed when the table is full.
    pub tcp_connections: usize,
    pub tcp_listeners: usize,
    /// Per-connection receive and send buffers. No window scaling: the
    /// receive buffer is at most 65,535 bytes.
    pub tcp_rx_buffer: usize,
    pub tcp_tx_buffer: usize,
    /// TIME-WAIT lasts this long (2 MSL).
    pub tcp_time_wait_ms: u64,
    /// Default transport timeout: a connection that receives nothing for
    /// this long is reset (as the reference's 60 s; callers may disable it).
    pub tcp_idle_ms: u64,
    /// A closed connection whose close has not finished is reset after this.
    pub tcp_linger_ms: u64,
    /// Retransmission gives up after this long without progress (R2,
    /// RFC 9293 3.8.3), and a SYN after `tcp_syn_timeout_ms`.
    pub tcp_user_timeout_ms: u64,
    pub tcp_syn_timeout_ms: u64,
}

impl Limits {
    /// The N1 profile: the native datagram contract's 8 endpoints of 4
    /// queued datagrams each (docs/NATIVE-UDP.md), and small ARP state.
    pub const fn standard() -> Self {
        Self {
            arp_entries: 16,
            arp_queue_per_entry: 2,
            arp_queue_total: 8,
            arp_attempts: 3,
            arp_retry_ms: 1000,
            arp_lifetime_ms: 60_000,
            tx_queue: 32,
            udp_endpoints: 8,
            udp_queue: 4,
            icmp_error_burst: 8,
            icmp_error_refill_ms: 100,
            feedback_window_ms: 1000,
            conflict_defend_ms: 10_000,
            tcp_connections: 16,
            tcp_listeners: 4,
            tcp_rx_buffer: 8192,
            tcp_tx_buffer: 8192,
            tcp_time_wait_ms: 60_000,
            tcp_idle_ms: 60_000,
            tcp_linger_ms: 30_000,
            tcp_user_timeout_ms: 100_000,
            tcp_syn_timeout_ms: 75_000,
        }
    }

    /// Every bound nonzero and none large enough to defeat its purpose.
    pub fn valid(&self) -> bool {
        (1..=256).contains(&self.arp_entries)
            && (1..=16).contains(&self.arp_queue_per_entry)
            && (self.arp_queue_per_entry..=256).contains(&self.arp_queue_total)
            && (1..=16).contains(&self.arp_attempts)
            && (1..=60_000).contains(&self.arp_retry_ms)
            && (1..=3_600_000).contains(&self.arp_lifetime_ms)
            && (1..=1024).contains(&self.tx_queue)
            && (1..=64).contains(&self.udp_endpoints)
            && (1..=64).contains(&self.udp_queue)
            && (1..=1024).contains(&self.icmp_error_burst)
            && (1..=60_000).contains(&self.icmp_error_refill_ms)
            && (1..=60_000).contains(&self.feedback_window_ms)
            && (1..=3_600_000).contains(&self.conflict_defend_ms)
            && (1..=256).contains(&self.tcp_connections)
            && (1..=16).contains(&self.tcp_listeners)
            && (536..=65_535).contains(&self.tcp_rx_buffer)
            && (536..=1 << 20).contains(&self.tcp_tx_buffer)
            && (1..=240_000).contains(&self.tcp_time_wait_ms)
            && (1..=3_600_000).contains(&self.tcp_idle_ms)
            && (1..=3_600_000).contains(&self.tcp_linger_ms)
            && (1_000..=3_600_000).contains(&self.tcp_user_timeout_ms)
            && (1_000..=3_600_000).contains(&self.tcp_syn_timeout_ms)
    }
}

/// Why a received frame was not used. Each is counted separately; this is
/// the engine's refusal map (see also [`UdpError`] for local calls).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Drop {
    /// Shorter than an Ethernet header.
    Runt,
    /// Larger than the configured frame size (counted by the adapter).
    Oversize,
    /// Not addressed to this MAC or to broadcast (multicast included).
    LinkDestination,
    /// Group, zero or this host's own source MAC.
    LinkSource,
    /// Neither IPv4 nor ARP (IPv6, VLAN tags and the rest).
    EtherType,
    ArpMalformed,
    /// Not Ethernet/IPv4, or not a request or reply.
    ArpUnsupported,
    /// Sender address off-link or not a plausible unicast host.
    ArpSender,
    /// Another MAC claims this host's address (counted and defended).
    ArpConflict,
    /// About neither this host nor a cached entry.
    ArpNotForUs,
    /// A reply to this host for an address it never asked for or holds.
    ArpUnsolicited,
    /// No room for a new entry (all incomplete) — the frame was still used.
    ArpCacheFull,
    /// The resolution queue is full; the outbound frame was refused.
    ArpQueueFull,
    Ipv4Truncated,
    Ipv4Version,
    Ipv4HeaderLength,
    Ipv4TotalLength,
    Ipv4Checksum,
    /// The reserved flag bit was set.
    Ipv4Reserved,
    /// More-fragments or a nonzero offset: no reassembly (declared policy).
    Ipv4Fragment,
    /// Option list malformed.
    Ipv4Options,
    /// Loose or strict source route.
    Ipv4SourceRoute,
    /// Not this host's address or a broadcast it accepts: no forwarding.
    Ipv4Destination,
    /// Unicast to this host carried in a link-layer broadcast (RFC 1122 3.3.6).
    Ipv4LinkBroadcast,
    /// Source is this host, broadcast, multicast, loopback or unspecified.
    Ipv4Source,
    /// Neither ICMP, UDP nor TCP (protocol unreachable sent when unicast).
    ProtocolUnsupported,
    IcmpMalformed,
    IcmpChecksum,
    /// Broadcast ICMP is not answered or interpreted.
    IcmpBroadcast,
    /// A type or code outside the supported profile.
    IcmpUnsupported,
    /// An error quoting nothing this host recently sent.
    IcmpUnmatched,
    /// Echo replies: this engine sends no echo requests.
    IcmpUnsolicited,
    UdpMalformed,
    UdpChecksum,
    /// No endpoint on the port (port unreachable sent when unicast).
    UdpNoEndpoint,
    /// The port's endpoint is bound to a different peer (exact grant).
    UdpPeerMismatch,
    /// Broadcast to a bound port: grants are exact unicast peers.
    UdpBroadcast,
    UdpQueueFull,
    /// The transmit queue was full.
    TxQueueFull,
    /// A reply (echo reply, ICMP error) to an address with no cached MAC:
    /// replies never create ARP state.
    ReplyUnresolved,
    TcpMalformed,
    TcpChecksum,
    /// TCP is unicast only.
    TcpBroadcast,
    /// No connection or listener (answered with RST unless it was one).
    TcpNoConnection,
    /// Outside the receive window (RFC 9293 3.10.7.4; answered with ACK).
    TcpUnacceptable,
    /// An ACK for data never sent, or older than the window (RFC 5961 5).
    TcpBadAck,
    /// A RST or SYN not exactly at RCV.NXT (RFC 5961 3, 4): challenged.
    TcpChallenged,
    /// The listener's backlog or the connection table is full.
    TcpBacklogFull,
    /// Out-of-order data needing more held ranges than the bound.
    TcpReassemblyFull,
    /// Otherwise not acceptable in the connection's state (no ACK bit,
    /// a bare ACK to a listener answered by RST, and the like).
    TcpState,
    /// To a port reserved for one exact peer, from another source: dropped
    /// silently (an inbound stream grant's filter).
    TcpPeerFilter,
    Ipv6Truncated,
    Ipv6Version,
    /// The payload length exceeds the frame.
    Ipv6Length,
    /// Any extension header, fragments included: refused (declared policy).
    Ipv6Extension,
    Icmpv6Malformed,
    Icmpv6Checksum,
    /// An NS/NA failing RFC 4861 7.1 validation.
    NdInvalid,
    /// IPv6 arrived before `configure_ipv6`.
    Ipv6Unconfigured,
    /// Not our address, its solicited-node group or all-nodes, or a
    /// link-layer destination that does not match the IP destination.
    Ipv6Destination,
    /// Multicast, our own, unspecified (outside DAD) or an unusable source.
    Ipv6Source,
    /// The address is tentative (DAD running) or duplicate: only ND is used.
    Ipv6Tentative,
    /// Router solicitation/advertisement, redirect, or another type outside
    /// the profile (declared refusals).
    Icmpv6Unsupported,
    /// An ICMPv6 error quoting nothing this host recently sent.
    Icmpv6Unmatched,
    /// ICMPv6 other than ND to a multicast group is not answered.
    Icmpv6Multicast,
    /// An NS whose target is not this host's address.
    NdNotForUs,
    /// An NA for no outstanding or cached entry, or an unsolicited one that
    /// would change a cached address (never creates or poisons an entry).
    NdUnsolicited,
    /// Another node claims this host's IPv6 address.
    NdConflict,
    /// An NS/NA source or target outside the prefix and not link-local.
    NdOffLink,
}

impl Drop {
    pub const COUNT: usize = Drop::NdOffLink as usize + 1;
    pub const ALL: [Drop; Drop::COUNT] = [
        Drop::Runt,
        Drop::Oversize,
        Drop::LinkDestination,
        Drop::LinkSource,
        Drop::EtherType,
        Drop::ArpMalformed,
        Drop::ArpUnsupported,
        Drop::ArpSender,
        Drop::ArpConflict,
        Drop::ArpNotForUs,
        Drop::ArpUnsolicited,
        Drop::ArpCacheFull,
        Drop::ArpQueueFull,
        Drop::Ipv4Truncated,
        Drop::Ipv4Version,
        Drop::Ipv4HeaderLength,
        Drop::Ipv4TotalLength,
        Drop::Ipv4Checksum,
        Drop::Ipv4Reserved,
        Drop::Ipv4Fragment,
        Drop::Ipv4Options,
        Drop::Ipv4SourceRoute,
        Drop::Ipv4Destination,
        Drop::Ipv4LinkBroadcast,
        Drop::Ipv4Source,
        Drop::ProtocolUnsupported,
        Drop::IcmpMalformed,
        Drop::IcmpChecksum,
        Drop::IcmpBroadcast,
        Drop::IcmpUnsupported,
        Drop::IcmpUnmatched,
        Drop::IcmpUnsolicited,
        Drop::UdpMalformed,
        Drop::UdpChecksum,
        Drop::UdpNoEndpoint,
        Drop::UdpPeerMismatch,
        Drop::UdpBroadcast,
        Drop::UdpQueueFull,
        Drop::TxQueueFull,
        Drop::ReplyUnresolved,
        Drop::TcpMalformed,
        Drop::TcpChecksum,
        Drop::TcpBroadcast,
        Drop::TcpNoConnection,
        Drop::TcpUnacceptable,
        Drop::TcpBadAck,
        Drop::TcpChallenged,
        Drop::TcpBacklogFull,
        Drop::TcpReassemblyFull,
        Drop::TcpState,
        Drop::TcpPeerFilter,
        Drop::Ipv6Truncated,
        Drop::Ipv6Version,
        Drop::Ipv6Length,
        Drop::Ipv6Extension,
        Drop::Icmpv6Malformed,
        Drop::Icmpv6Checksum,
        Drop::NdInvalid,
        Drop::Ipv6Unconfigured,
        Drop::Ipv6Destination,
        Drop::Ipv6Source,
        Drop::Ipv6Tentative,
        Drop::Icmpv6Unsupported,
        Drop::Icmpv6Unmatched,
        Drop::Icmpv6Multicast,
        Drop::NdNotForUs,
        Drop::NdUnsolicited,
        Drop::NdConflict,
        Drop::NdOffLink,
    ];

    /// Stable lower-case name for counters and logs.
    pub fn name(self) -> &'static str {
        match self {
            Drop::Runt => "runt",
            Drop::Oversize => "oversize",
            Drop::LinkDestination => "link_destination",
            Drop::LinkSource => "link_source",
            Drop::EtherType => "ethertype",
            Drop::ArpMalformed => "arp_malformed",
            Drop::ArpUnsupported => "arp_unsupported",
            Drop::ArpSender => "arp_sender",
            Drop::ArpConflict => "arp_conflict",
            Drop::ArpNotForUs => "arp_not_for_us",
            Drop::ArpUnsolicited => "arp_unsolicited",
            Drop::ArpCacheFull => "arp_cache_full",
            Drop::ArpQueueFull => "arp_queue_full",
            Drop::Ipv4Truncated => "ipv4_truncated",
            Drop::Ipv4Version => "ipv4_version",
            Drop::Ipv4HeaderLength => "ipv4_header_length",
            Drop::Ipv4TotalLength => "ipv4_total_length",
            Drop::Ipv4Checksum => "ipv4_checksum",
            Drop::Ipv4Reserved => "ipv4_reserved",
            Drop::Ipv4Fragment => "ipv4_fragment",
            Drop::Ipv4Options => "ipv4_options",
            Drop::Ipv4SourceRoute => "ipv4_source_route",
            Drop::Ipv4Destination => "ipv4_destination",
            Drop::Ipv4LinkBroadcast => "ipv4_link_broadcast",
            Drop::Ipv4Source => "ipv4_source",
            Drop::ProtocolUnsupported => "protocol_unsupported",
            Drop::IcmpMalformed => "icmp_malformed",
            Drop::IcmpChecksum => "icmp_checksum",
            Drop::IcmpBroadcast => "icmp_broadcast",
            Drop::IcmpUnsupported => "icmp_unsupported",
            Drop::IcmpUnmatched => "icmp_unmatched",
            Drop::IcmpUnsolicited => "icmp_unsolicited",
            Drop::UdpMalformed => "udp_malformed",
            Drop::UdpChecksum => "udp_checksum",
            Drop::UdpNoEndpoint => "udp_no_endpoint",
            Drop::UdpPeerMismatch => "udp_peer_mismatch",
            Drop::UdpBroadcast => "udp_broadcast",
            Drop::UdpQueueFull => "udp_queue_full",
            Drop::TxQueueFull => "tx_queue_full",
            Drop::ReplyUnresolved => "reply_unresolved",
            Drop::TcpMalformed => "tcp_malformed",
            Drop::TcpChecksum => "tcp_checksum",
            Drop::TcpBroadcast => "tcp_broadcast",
            Drop::TcpNoConnection => "tcp_no_connection",
            Drop::TcpUnacceptable => "tcp_unacceptable",
            Drop::TcpBadAck => "tcp_bad_ack",
            Drop::TcpChallenged => "tcp_challenged",
            Drop::TcpBacklogFull => "tcp_backlog_full",
            Drop::TcpReassemblyFull => "tcp_reassembly_full",
            Drop::TcpState => "tcp_state",
            Drop::TcpPeerFilter => "tcp_peer_filter",
            Drop::Ipv6Truncated => "ipv6_truncated",
            Drop::Ipv6Version => "ipv6_version",
            Drop::Ipv6Length => "ipv6_length",
            Drop::Ipv6Extension => "ipv6_extension",
            Drop::Icmpv6Malformed => "icmpv6_malformed",
            Drop::Icmpv6Checksum => "icmpv6_checksum",
            Drop::NdInvalid => "nd_invalid",
            Drop::Ipv6Unconfigured => "ipv6_unconfigured",
            Drop::Ipv6Destination => "ipv6_destination",
            Drop::Ipv6Source => "ipv6_source",
            Drop::Ipv6Tentative => "ipv6_tentative",
            Drop::Icmpv6Unsupported => "icmpv6_unsupported",
            Drop::Icmpv6Unmatched => "icmpv6_unmatched",
            Drop::Icmpv6Multicast => "icmpv6_multicast",
            Drop::NdNotForUs => "nd_not_for_us",
            Drop::NdUnsolicited => "nd_unsolicited",
            Drop::NdConflict => "nd_conflict",
            Drop::NdOffLink => "nd_off_link",
        }
    }
}

/// Engine counters since construction. Every field saturates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counters {
    pub rx_frames: u64,
    /// UDP datagrams queued for an endpoint.
    pub delivered: u64,
    /// Frames handed out by `Engine::transmit`.
    pub tx_frames: u64,
    pub arp_requests: u64,
    pub arp_replies: u64,
    pub arp_learned: u64,
    pub arp_defended: u64,
    /// Frames dropped because resolution gave up or the link went down.
    pub arp_abandoned: u64,
    pub echo_replies: u64,
    pub icmp_errors: u64,
    /// ICMP errors not sent because the rate limit was exhausted.
    pub icmp_errors_limited: u64,
    /// ICMP errors matched to an endpoint's recent datagram.
    pub icmp_feedback: u64,
    /// UDP datagrams the application sent (queued or held for ARP).
    pub udp_sent: u64,
    pub link_flushes: u64,
    /// Times the supplied clock ran backwards (time-stamped state cleared).
    pub clock_rewinds: u64,
    /// The latest observed conflicting claim to this host's address.
    pub last_conflict: Option<[u8; 6]>,
    /// Neighbor solicitations and advertisements sent (DAD included).
    pub nd_solicits: u64,
    pub nd_adverts: u64,
    /// Neighbor entries created or refreshed by ND.
    pub nd_learned: u64,
    /// DAD found the configured IPv6 address in use.
    pub dad_conflicts: u64,
    pub drops: [u64; Drop::COUNT],
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            rx_frames: 0,
            delivered: 0,
            tx_frames: 0,
            arp_requests: 0,
            arp_replies: 0,
            arp_learned: 0,
            arp_defended: 0,
            arp_abandoned: 0,
            echo_replies: 0,
            icmp_errors: 0,
            icmp_errors_limited: 0,
            icmp_feedback: 0,
            udp_sent: 0,
            link_flushes: 0,
            clock_rewinds: 0,
            last_conflict: None,
            nd_solicits: 0,
            nd_adverts: 0,
            nd_learned: 0,
            dad_conflicts: 0,
            drops: [0; Drop::COUNT],
        }
    }
}

impl Counters {
    pub fn drop_count(&self, reason: Drop) -> u64 {
        self.drops[reason as usize]
    }

    pub fn total_drops(&self) -> u64 {
        self.drops
            .iter()
            .fold(0u64, |acc, n| acc.saturating_add(*n))
    }
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}
