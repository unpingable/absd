//! IPv6 (RFC 8200), ICMPv6 (RFC 4443) and Neighbor Discovery messages
//! (RFC 4861): bounded parsers over the received frame and emitters into
//! caller-owned buffers, written from those RFCs (no other implementation's
//! source adapted). Policy: only TCP, UDP and ICMPv6 directly after the
//! fixed header; every extension header, fragments included, is refused by
//! name rather than skipped.

use crate::Drop;
use crate::wire::{finish, sum};

pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const IPV6_HEADER: usize = 40;
pub const NEXT_TCP: u8 = 6;
pub const NEXT_UDP: u8 = 17;
pub const NEXT_ICMPV6: u8 = 58;
pub const HOP_LIMIT: u8 = 64;
/// ND messages are sent and accepted only with hop limit 255 (RFC 4861 7.1).
pub const ND_HOP_LIMIT: u8 = 255;
/// The IPv6 minimum link MTU (RFC 8200 5).
pub const MIN_MTU: usize = 1280;

pub const ICMP_UNREACHABLE: u8 = 1;
pub const ICMP_PACKET_TOO_BIG: u8 = 2;
pub const ICMP_TIME_EXCEEDED: u8 = 3;
pub const ICMP_PARAMETER_PROBLEM: u8 = 4;
pub const ICMP_ECHO_REQUEST: u8 = 128;
pub const ICMP_ECHO_REPLY: u8 = 129;
pub const ND_ROUTER_SOLICIT: u8 = 133;
pub const ND_ROUTER_ADVERT: u8 = 134;
pub const ND_NEIGHBOR_SOLICIT: u8 = 135;
pub const ND_NEIGHBOR_ADVERT: u8 = 136;
pub const ND_REDIRECT: u8 = 137;

/// Extension header numbers (RFC 8200 4, IANA): refused by policy.
pub fn extension(next: u8) -> bool {
    matches!(next, 0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140 | 253 | 254)
}

fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn addr(bytes: &[u8], at: usize) -> [u8; 16] {
    let mut out = [0; 16];
    out.copy_from_slice(&bytes[at..at + 16]);
    out
}

pub fn multicast(address: [u8; 16]) -> bool {
    address[0] == 0xff
}

pub fn unspecified(address: [u8; 16]) -> bool {
    address == [0; 16]
}

pub fn link_local(address: [u8; 16]) -> bool {
    address[0] == 0xfe && address[1] & 0xc0 == 0x80
}

/// The solicited-node multicast group of `address` (RFC 4291 2.7.1).
pub fn solicited_node(address: [u8; 16]) -> [u8; 16] {
    let mut group = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 0];
    group[13..].copy_from_slice(&address[13..]);
    group
}

/// The Ethernet destination for an IPv6 multicast group (RFC 2464 7).
pub fn multicast_mac(group: [u8; 16]) -> [u8; 6] {
    [0x33, 0x33, group[12], group[13], group[14], group[15]]
}

/// The modified EUI-64 link-local address for `mac` (RFC 4291 2.5.1).
pub fn link_local_for(mac: [u8; 6]) -> [u8; 16] {
    [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5],
    ]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6<'a> {
    pub next: u8,
    pub hop_limit: u8,
    pub source: [u8; 16],
    pub destination: [u8; 16],
    /// Exactly the payload length's bytes; Ethernet padding excluded.
    pub payload: &'a [u8],
}

pub fn parse_ipv6(bytes: &[u8]) -> Result<Ipv6<'_>, Drop> {
    if bytes.len() < IPV6_HEADER {
        return Err(Drop::Ipv6Truncated);
    }
    if bytes[0] >> 4 != 6 {
        return Err(Drop::Ipv6Version);
    }
    let length = usize::from(word(bytes, 4));
    if IPV6_HEADER + length > bytes.len() {
        return Err(Drop::Ipv6Length);
    }
    let next = bytes[6];
    if extension(next) {
        return Err(Drop::Ipv6Extension);
    }
    Ok(Ipv6 {
        next,
        hop_limit: bytes[7],
        source: addr(bytes, 8),
        destination: addr(bytes, 24),
        payload: &bytes[IPV6_HEADER..IPV6_HEADER + length],
    })
}

pub fn write_ipv6(out: &mut [u8], payload: usize, next: u8, hop_limit: u8, source: [u8; 16], destination: [u8; 16]) {
    out[0] = 0x60;
    out[1..4].fill(0);
    out[4..6].copy_from_slice(&(payload as u16).to_be_bytes());
    out[6] = next;
    out[7] = hop_limit;
    out[8..24].copy_from_slice(&source);
    out[24..40].copy_from_slice(&destination);
}

/// The IPv6 pseudo-header sum (RFC 8200 8.1).
pub fn pseudo(source: [u8; 16], destination: [u8; 16], next: u8, length: usize) -> u32 {
    let mut acc = sum(0, &source);
    acc = sum(acc, &destination);
    acc += (length as u32 >> 16) + (length as u32 & 0xffff);
    acc + u32::from(next)
}

/// Whether an upper-layer message verifies under the pseudo-header.
pub fn verifies(ip: &Ipv6<'_>) -> bool {
    finish(sum(pseudo(ip.source, ip.destination, ip.next, ip.payload.len()), ip.payload)) == 0
}

/// The checksum to store in an upper-layer message whose field is zero.
pub fn checksum(source: [u8; 16], destination: [u8; 16], next: u8, message: &[u8]) -> u16 {
    finish(sum(pseudo(source, destination, next, message.len()), message))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Icmpv6<'a> {
    pub kind: u8,
    pub code: u8,
    /// The four bytes after the checksum (identifier/sequence, MTU, pointer,
    /// ND flags).
    pub rest: [u8; 4],
    pub body: &'a [u8],
}

pub fn parse_icmpv6<'a>(ip: &Ipv6<'a>) -> Result<Icmpv6<'a>, Drop> {
    let bytes = ip.payload;
    if bytes.len() < 8 {
        return Err(Drop::Icmpv6Malformed);
    }
    if !verifies(ip) {
        return Err(Drop::Icmpv6Checksum);
    }
    Ok(Icmpv6 {
        kind: bytes[0],
        code: bytes[1],
        rest: [bytes[4], bytes[5], bytes[6], bytes[7]],
        body: &bytes[8..],
    })
}

pub fn write_icmpv6(out: &mut [u8], source: [u8; 16], destination: [u8; 16], kind: u8, code: u8, rest: [u8; 4], body: &[u8]) {
    let length = 8 + body.len();
    let icmp = &mut out[..length];
    icmp[0] = kind;
    icmp[1] = code;
    icmp[2..4].fill(0);
    icmp[4..8].copy_from_slice(&rest);
    icmp[8..].copy_from_slice(body);
    let check = checksum(source, destination, NEXT_ICMPV6, icmp);
    icmp[2..4].copy_from_slice(&check.to_be_bytes());
}

/// A Neighbor Solicitation or Advertisement (RFC 4861 4.3, 4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nd {
    pub target: [u8; 16],
    /// The source (NS) or target (NA) link-layer address option.
    pub link: Option<[u8; 6]>,
    /// NA flags: router, solicited, override.
    pub solicited: bool,
    pub override_flag: bool,
}

/// Validates an NS/NA (RFC 4861 7.1.1, 7.1.2): hop limit 255, code 0, a
/// non-multicast target, well-formed options (none of length zero), and the
/// link-layer option only of the expected type and 8 bytes.
pub fn parse_nd(ip: &Ipv6<'_>, icmp: &Icmpv6<'_>) -> Result<Nd, Drop> {
    if ip.hop_limit != ND_HOP_LIMIT || icmp.code != 0 || icmp.body.len() < 16 {
        return Err(Drop::NdInvalid);
    }
    let target = addr(icmp.body, 0);
    if multicast(target) {
        return Err(Drop::NdInvalid);
    }
    let wanted = if icmp.kind == ND_NEIGHBOR_SOLICIT { 1 } else { 2 };
    let mut link = None;
    let mut options = &icmp.body[16..];
    while !options.is_empty() {
        if options.len() < 2 {
            return Err(Drop::NdInvalid);
        }
        let length = usize::from(options[1]) * 8;
        if length == 0 || length > options.len() {
            return Err(Drop::NdInvalid);
        }
        // Options with a defined size must have it (RFC 4861 4.6), even
        // when this message ignores them: prefix information 4, MTU 1.
        if (options[0] == 3 && length != 32) || (options[0] == 5 && length != 8) {
            return Err(Drop::NdInvalid);
        }
        if options[0] == wanted {
            if length != 8 {
                return Err(Drop::NdInvalid);
            }
            let mut mac = [0; 6];
            mac.copy_from_slice(&options[2..8]);
            link = Some(mac);
        }
        options = &options[length..];
    }
    Ok(Nd {
        target,
        link,
        solicited: icmp.rest[0] & 0x40 != 0,
        override_flag: icmp.rest[0] & 0x20 != 0,
    })
}

/// The body of an NS (with source link-layer option unless `dad`) or an NA
/// (with target link-layer option): target address then option.
pub fn nd_body(target: [u8; 16], option: Option<(u8, [u8; 6])>) -> ([u8; 24], usize) {
    let mut body = [0u8; 24];
    body[..16].copy_from_slice(&target);
    match option {
        Some((kind, mac)) => {
            body[16] = kind;
            body[17] = 1;
            body[18..24].copy_from_slice(&mac);
            (body, 24)
        }
        None => (body, 16),
    }
}
