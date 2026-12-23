//! Ethernet II, ARP (Ethernet/IPv4 only), IPv4, ICMPv4 and UDP: bounded
//! parsers that borrow the received frame, and emitters that write into a
//! caller-owned buffer. Written from RFC 791, 792, 826, 768, 1071 and 1122;
//! no other implementation's source was adapted.
//!
//! Parsers check every length before reading and refuse rather than repair:
//! a refusal is a [`Drop`] reason, never a panic. Emitters always produce
//! a valid checksum.

use crate::Drop;

pub const ETHERNET_HEADER: usize = 14;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];
pub const ARP_LENGTH: usize = 28;
pub const IPV4_HEADER: usize = 20;
pub const UDP_HEADER: usize = 8;
pub const ICMP_HEADER: usize = 8;
pub const PROTOCOL_ICMP: u8 = 1;
pub const PROTOCOL_UDP: u8 = 17;
pub const DEFAULT_TTL: u8 = 64;
pub const ARP_REQUEST: u16 = 1;
pub const ARP_REPLY: u16 = 2;

/// Partial one's-complement sum of `bytes` (RFC 1071), big-endian words,
/// an odd trailing byte padded with zero.
pub fn sum(acc: u32, bytes: &[u8]) -> u32 {
    let mut acc = u64::from(acc);
    let mut chunks = bytes.chunks_exact(4);
    for word in &mut chunks {
        acc += u64::from(u32::from_be_bytes([word[0], word[1], word[2], word[3]]));
    }
    let mut remainder = chunks.remainder().chunks_exact(2);
    for pair in &mut remainder {
        acc += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let [last] = remainder.remainder() {
        acc += u64::from(*last) << 8;
    }
    while acc > u64::from(u32::MAX) {
        acc = (acc & 0xffff_ffff) + (acc >> 32);
    }
    acc as u32
}

/// Folds a partial sum and complements it: the value to store.
pub fn finish(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// The checksum to store for `bytes` (whose checksum field is zero).
pub fn checksum(bytes: &[u8]) -> u16 {
    finish(sum(0, bytes))
}

/// True when `bytes`, checksum field included, verifies.
pub fn verifies(bytes: &[u8]) -> bool {
    finish(sum(0, bytes)) == 0
}

fn pseudo_header(source: [u8; 4], destination: [u8; 4], protocol: u8, length: usize) -> u32 {
    let mut acc = sum(0, &source);
    acc = sum(acc, &destination);
    acc += u32::from(protocol);
    acc + length as u32
}

fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn quad(bytes: &[u8], at: usize) -> [u8; 4] {
    [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]
}

fn mac(bytes: &[u8], at: usize) -> [u8; 6] {
    let mut out = [0; 6];
    out.copy_from_slice(&bytes[at..at + 6]);
    out
}

/// A multicast (or broadcast) MAC has the group bit set.
pub fn group_mac(address: [u8; 6]) -> bool {
    address[0] & 1 != 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ethernet<'a> {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    pub ethertype: u16,
    /// Everything after the header, Ethernet padding included.
    pub payload: &'a [u8],
}

pub fn parse_ethernet(frame: &[u8]) -> Result<Ethernet<'_>, Drop> {
    if frame.len() < ETHERNET_HEADER {
        return Err(Drop::Runt);
    }
    Ok(Ethernet {
        destination: mac(frame, 0),
        source: mac(frame, 6),
        ethertype: word(frame, 12),
        payload: &frame[ETHERNET_HEADER..],
    })
}

pub fn write_ethernet(out: &mut [u8], destination: [u8; 6], source: [u8; 6], ethertype: u16) {
    out[0..6].copy_from_slice(&destination);
    out[6..12].copy_from_slice(&source);
    out[12..14].copy_from_slice(&ethertype.to_be_bytes());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arp {
    pub operation: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
    pub target_mac: [u8; 6],
    pub target_ip: [u8; 4],
}

/// RFC 826 for hardware type 1 (Ethernet) and protocol 0x0800 only.
/// Trailing Ethernet padding is ignored.
pub fn parse_arp(payload: &[u8]) -> Result<Arp, Drop> {
    if payload.len() < ARP_LENGTH {
        return Err(Drop::ArpMalformed);
    }
    if word(payload, 0) != 1
        || word(payload, 2) != ETHERTYPE_IPV4
        || payload[4] != 6
        || payload[5] != 4
    {
        return Err(Drop::ArpUnsupported);
    }
    let operation = word(payload, 6);
    if operation != ARP_REQUEST && operation != ARP_REPLY {
        return Err(Drop::ArpUnsupported);
    }
    Ok(Arp {
        operation,
        sender_mac: mac(payload, 8),
        sender_ip: quad(payload, 14),
        target_mac: mac(payload, 18),
        target_ip: quad(payload, 24),
    })
}

/// A complete 42-byte ARP frame.
pub fn arp_frame(destination: [u8; 6], arp: &Arp) -> [u8; ETHERNET_HEADER + ARP_LENGTH] {
    let mut frame = [0; ETHERNET_HEADER + ARP_LENGTH];
    write_ethernet(&mut frame, destination, arp.sender_mac, ETHERTYPE_ARP);
    let body = &mut frame[ETHERNET_HEADER..];
    body[0..2].copy_from_slice(&1u16.to_be_bytes());
    body[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    body[4] = 6;
    body[5] = 4;
    body[6..8].copy_from_slice(&arp.operation.to_be_bytes());
    body[8..14].copy_from_slice(&arp.sender_mac);
    body[14..18].copy_from_slice(&arp.sender_ip);
    body[18..24].copy_from_slice(&arp.target_mac);
    body[24..28].copy_from_slice(&arp.target_ip);
    frame
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4<'a> {
    /// The whole header, options included; its length is IHL * 4.
    pub header: &'a [u8],
    /// Exactly `total_length - IHL * 4` bytes; padding is excluded.
    pub payload: &'a [u8],
    pub identification: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub source: [u8; 4],
    pub destination: [u8; 4],
}

/// RFC 791 header validation for a host. Options are checked for a
/// well-formed TLV layout and otherwise not interpreted, except that
/// source-route options are refused (RFC 1122 3.3.5 permits a host to
/// discard them; ABSD does not forward). Any fragment is refused: this
/// engine does not reassemble (declared policy, `Drop::Ipv4Fragment`).
pub fn parse_ipv4(payload: &[u8]) -> Result<Ipv4<'_>, Drop> {
    if payload.len() < IPV4_HEADER {
        return Err(Drop::Ipv4Truncated);
    }
    if payload[0] >> 4 != 4 {
        return Err(Drop::Ipv4Version);
    }
    let header_length = usize::from(payload[0] & 0x0f) * 4;
    if header_length < IPV4_HEADER {
        return Err(Drop::Ipv4HeaderLength);
    }
    let total_length = usize::from(word(payload, 2));
    if total_length < header_length || total_length > payload.len() {
        return Err(Drop::Ipv4TotalLength);
    }
    let header = &payload[..header_length];
    if !verifies(header) {
        return Err(Drop::Ipv4Checksum);
    }
    let fragment = word(payload, 6);
    // Bit 0 reserved, bit 1 DF, bit 2 MF, then the 13-bit offset.
    if fragment & 0x8000 != 0 {
        return Err(Drop::Ipv4Reserved);
    }
    if fragment & 0x2000 != 0 || fragment & 0x1fff != 0 {
        return Err(Drop::Ipv4Fragment);
    }
    options(&header[IPV4_HEADER..])?;
    Ok(Ipv4 {
        header,
        payload: &payload[header_length..total_length],
        identification: word(payload, 4),
        ttl: payload[8],
        protocol: payload[9],
        source: quad(payload, 12),
        destination: quad(payload, 16),
    })
}

fn options(mut bytes: &[u8]) -> Result<(), Drop> {
    while let Some(&kind) = bytes.first() {
        match kind {
            0 => return Ok(()),
            1 => bytes = &bytes[1..],
            _ => {
                let length = usize::from(*bytes.get(1).ok_or(Drop::Ipv4Options)?);
                if length < 2 || length > bytes.len() {
                    return Err(Drop::Ipv4Options);
                }
                // Loose and strict source route, and record route's
                // relative, are routing requests; a host refuses them.
                if matches!(kind, 131 | 137) {
                    return Err(Drop::Ipv4SourceRoute);
                }
                bytes = &bytes[length..];
            }
        }
    }
    Ok(())
}

/// Writes a 20-byte header (no options, DF set: this host neither sends
/// nor accepts fragments) with its checksum.
pub fn write_ipv4(
    out: &mut [u8],
    payload_length: usize,
    identification: u16,
    protocol: u8,
    source: [u8; 4],
    destination: [u8; 4],
) {
    let header = &mut out[..IPV4_HEADER];
    header.fill(0);
    header[0] = 0x45;
    header[2..4].copy_from_slice(&((IPV4_HEADER + payload_length) as u16).to_be_bytes());
    header[4..6].copy_from_slice(&identification.to_be_bytes());
    header[6] = 0x40;
    header[8] = DEFAULT_TTL;
    header[9] = protocol;
    header[12..16].copy_from_slice(&source);
    header[16..20].copy_from_slice(&destination);
    let check = checksum(header);
    header[10..12].copy_from_slice(&check.to_be_bytes());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Udp<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    /// Whether the sender supplied a checksum (zero means none, RFC 768).
    pub checksummed: bool,
    pub payload: &'a [u8],
}

/// RFC 768 over an already validated IPv4 packet. The UDP length must equal
/// the IP payload length exactly: a shorter UDP length with trailing bytes
/// inside the IP datagram is refused rather than trimmed.
pub fn parse_udp<'a>(ip: &Ipv4<'a>) -> Result<Udp<'a>, Drop> {
    let pseudo = pseudo_header(ip.source, ip.destination, PROTOCOL_UDP, ip.payload.len());
    parse_udp_in(ip.payload, pseudo, false)
}

/// UDP under a caller's pseudo-header sum (over the whole IP payload
/// length). `mandatory`: a zero checksum is refused (IPv6, RFC 8200 8.1).
pub(crate) fn parse_udp_in(bytes: &[u8], pseudo: u32, mandatory: bool) -> Result<Udp<'_>, Drop> {
    if bytes.len() < UDP_HEADER {
        return Err(Drop::UdpMalformed);
    }
    let length = usize::from(word(bytes, 4));
    if length != bytes.len() {
        return Err(Drop::UdpMalformed);
    }
    let stored = word(bytes, 6);
    if stored == 0 && mandatory {
        return Err(Drop::UdpChecksum);
    }
    if stored != 0 && finish(sum(pseudo, bytes)) != 0 {
        return Err(Drop::UdpChecksum);
    }
    Ok(Udp {
        source_port: word(bytes, 0),
        destination_port: word(bytes, 2),
        checksummed: stored != 0,
        payload: &bytes[UDP_HEADER..],
    })
}

/// Writes a UDP header and payload with a checksum (never zero on the wire;
/// a computed zero is sent as 0xffff, RFC 768).
pub fn write_udp(
    out: &mut [u8],
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) {
    let length = UDP_HEADER + payload.len();
    let pseudo = pseudo_header(source, destination, PROTOCOL_UDP, length);
    write_udp_in(out, pseudo, source_port, destination_port, payload);
}

/// `write_udp` under a caller's pseudo-header sum for this length.
pub(crate) fn write_udp_in(out: &mut [u8], pseudo: u32, source_port: u16, destination_port: u16, payload: &[u8]) {
    let length = UDP_HEADER + payload.len();
    let udp = &mut out[..length];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    udp[6..8].fill(0);
    udp[8..].copy_from_slice(payload);
    let check = match finish(sum(pseudo, udp)) {
        0 => 0xffff,
        value => value,
    };
    udp[6..8].copy_from_slice(&check.to_be_bytes());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Icmp<'a> {
    pub kind: u8,
    pub code: u8,
    /// The four bytes after the checksum (identifier/sequence, MTU, unused).
    pub rest: [u8; 4],
    pub body: &'a [u8],
}

pub fn parse_icmp(bytes: &[u8]) -> Result<Icmp<'_>, Drop> {
    if bytes.len() < ICMP_HEADER {
        return Err(Drop::IcmpMalformed);
    }
    if !verifies(bytes) {
        return Err(Drop::IcmpChecksum);
    }
    Ok(Icmp {
        kind: bytes[0],
        code: bytes[1],
        rest: quad(bytes, 4),
        body: &bytes[ICMP_HEADER..],
    })
}

pub fn write_icmp(out: &mut [u8], kind: u8, code: u8, rest: [u8; 4], body: &[u8]) {
    let length = ICMP_HEADER + body.len();
    let icmp = &mut out[..length];
    icmp[0] = kind;
    icmp[1] = code;
    icmp[2..4].fill(0);
    icmp[4..8].copy_from_slice(&rest);
    icmp[8..].copy_from_slice(body);
    let check = checksum(icmp);
    icmp[2..4].copy_from_slice(&check.to_be_bytes());
}

pub const PROTOCOL_TCP: u8 = 6;
pub const TCP_HEADER: usize = 20;
/// The MSS option as this engine sends it (kind 2, length 4).
pub const TCP_MSS_OPTION: usize = 4;

/// TCP control bits (RFC 9293 3.1); ECE/CWR are parsed and ignored.
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcp<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub seq: u32,
    pub ack: u32,
    /// The low eight control bits.
    pub flags: u8,
    pub window: u16,
    /// The MSS option, honoured only on a SYN (RFC 9293 3.7.1).
    pub mss: Option<u16>,
    /// The window-scale option, honoured only on a SYN (RFC 7323 2.2).
    pub window_scale: Option<u8>,
    pub payload: &'a [u8],
}

/// RFC 9293 3.1 over an already validated IPv4 packet: the checksum is
/// mandatory, the data offset must fit, and the option list must have a
/// well-formed TLV layout (unknown kinds are skipped; RFC 9293 3.2). An MSS
/// option with a length other than 4 is malformed, and so is a segment
/// carrying more than one of SYN, FIN and RST.
pub fn parse_tcp<'a>(ip: &Ipv4<'a>) -> Result<Tcp<'a>, Drop> {
    let pseudo = pseudo_header(ip.source, ip.destination, PROTOCOL_TCP, ip.payload.len());
    parse_tcp_in(ip.payload, pseudo)
}

/// TCP under a caller's pseudo-header sum (over the whole segment length).
pub(crate) fn parse_tcp_in(bytes: &[u8], pseudo: u32) -> Result<Tcp<'_>, Drop> {
    if bytes.len() < TCP_HEADER {
        return Err(Drop::TcpMalformed);
    }
    let offset = usize::from(bytes[12] >> 4) * 4;
    if offset < TCP_HEADER || offset > bytes.len() {
        return Err(Drop::TcpMalformed);
    }
    if finish(sum(pseudo, bytes)) != 0 {
        return Err(Drop::TcpChecksum);
    }
    let flags = bytes[13];
    // At most one of SYN, FIN and RST: the combinations have no defined
    // meaning for a host and are a scanning staple (declared refusal).
    if (flags & (TCP_SYN | TCP_FIN | TCP_RST)).count_ones() > 1 {
        return Err(Drop::TcpMalformed);
    }
    let mut mss = None;
    let mut window_scale = None;
    let mut options = &bytes[TCP_HEADER..offset];
    while let Some(&kind) = options.first() {
        match kind {
            0 => break,
            1 => options = &options[1..],
            _ => {
                let length = usize::from(*options.get(1).ok_or(Drop::TcpMalformed)?);
                if length < 2 || length > options.len() {
                    return Err(Drop::TcpMalformed);
                }
                if kind == 2 {
                    if length != 4 {
                        return Err(Drop::TcpMalformed);
                    }
                    if flags & TCP_SYN != 0 {
                        mss = Some(word(options, 2));
                    }
                } else if kind == 3 {
                    if length != 3 {
                        return Err(Drop::TcpMalformed);
                    }
                    if flags & TCP_SYN != 0 {
                        window_scale = Some(options[2]);
                    }
                }
                options = &options[length..];
            }
        }
    }
    Ok(Tcp {
        source_port: word(bytes, 0),
        destination_port: word(bytes, 2),
        seq: u32::from_be_bytes(quad(bytes, 4)),
        ack: u32::from_be_bytes(quad(bytes, 8)),
        flags,
        window: word(bytes, 14),
        mss,
        window_scale,
        payload: &bytes[offset..],
    })
}

/// Bytes `write_tcp` needs for a segment.
pub fn tcp_length(mss: Option<u16>, payload: usize) -> usize {
    tcp_length_with_scale(mss, None, payload)
}

fn tcp_length_with_scale(mss: Option<u16>, window_scale: Option<u8>, payload: usize) -> usize {
    TCP_HEADER + if mss.is_some() { TCP_MSS_OPTION } else { 0 }
        + if window_scale.is_some() { 4 } else { 0 } + payload
}

/// Writes a TCP header (with the MSS option when given), the payload and
/// the checksum. The urgent pointer is always zero (URG is never sent).
#[allow(clippy::too_many_arguments)]
pub fn write_tcp(
    out: &mut [u8],
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    payload: &[u8],
) {
    write_tcp_scaled(out, source, destination, source_port, destination_port, seq, ack, flags, window, mss, None, payload);
}

/// `write_tcp` with an optional RFC 7323 window-scale option.
#[allow(clippy::too_many_arguments)]
pub fn write_tcp_scaled(
    out: &mut [u8],
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    window_scale: Option<u8>,
    payload: &[u8],
) {
    let pseudo = pseudo_header(source, destination, PROTOCOL_TCP, tcp_length_with_scale(mss, window_scale, payload.len()));
    write_tcp_scaled_in(out, pseudo, source_port, destination_port, seq, ack, flags, window, mss, window_scale, payload);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_tcp_scaled_in(
    out: &mut [u8],
    pseudo: u32,
    source_port: u16,
    destination_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    window_scale: Option<u8>,
    payload: &[u8],
) {
    let length = tcp_length_with_scale(mss, window_scale, payload.len());
    let header = length - payload.len();
    let tcp = &mut out[..length];
    tcp[0..2].copy_from_slice(&source_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = ((header / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    tcp[16..20].fill(0);
    if let Some(mss) = mss {
        tcp[20] = 2;
        tcp[21] = 4;
        tcp[22..24].copy_from_slice(&mss.to_be_bytes());
    }
    if let Some(scale) = window_scale {
        let at = length - payload.len() - 4;
        tcp[at] = 3;
        tcp[at + 1] = 3;
        tcp[at + 2] = scale;
        tcp[at + 3] = 1;
    }
    tcp[header..].copy_from_slice(payload);
    let check = finish(sum(pseudo, tcp));
    tcp[16..18].copy_from_slice(&check.to_be_bytes());
}
