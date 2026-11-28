//! Frame builders (smoltcp emitters) and engine fixtures.

use std::vec;
use std::vec::Vec;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, Icmpv4Packet, Icmpv4Repr, IpAddress, IpProtocol, Ipv4Address, Ipv4Packet,
    Ipv4Repr, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};

use crate::{Engine, Ipv4Config, Limits};

pub const OUR_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
pub const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
pub const GATEWAY_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];
pub const OUR_IP: [u8; 4] = [198, 51, 100, 2];
pub const PEER_IP: [u8; 4] = [198, 51, 100, 1];
pub const GATEWAY_IP: [u8; 4] = [198, 51, 100, 254];
pub const REMOTE_IP: [u8; 4] = [203, 0, 113, 7];

pub fn config() -> Ipv4Config {
    Ipv4Config {
        mac: OUR_MAC,
        address: OUR_IP,
        prefix_len: 24,
        gateway: Some(GATEWAY_IP),
    }
}

pub fn engine() -> Engine {
    Engine::new(config(), Limits::standard(), crate::Secret::from_test_seed(0x1234_5678), 0).unwrap()
}

fn caps() -> ChecksumCapabilities {
    ChecksumCapabilities::default()
}

fn ethernet(frame: &mut [u8], destination: [u8; 6], source: [u8; 6], protocol: EthernetProtocol) {
    EthernetRepr {
        src_addr: EthernetAddress(source),
        dst_addr: EthernetAddress(destination),
        ethertype: protocol,
    }
    .emit(&mut EthernetFrame::new_unchecked(frame));
}

/// A well-formed Ethernet/IPv4/UDP frame from an independent emitter.
pub fn udp_frame(
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = vec![0; 14 + 20 + 8 + payload.len()];
    ethernet(
        &mut frame,
        destination_mac,
        source_mac,
        EthernetProtocol::Ipv4,
    );
    Ipv4Repr {
        src_addr: Ipv4Address::from(source),
        dst_addr: Ipv4Address::from(destination),
        next_header: IpProtocol::Udp,
        payload_len: 8 + payload.len(),
        hop_limit: 64,
    }
    .emit(&mut Ipv4Packet::new_unchecked(&mut frame[14..]), &caps());
    UdpRepr {
        src_port: source_port,
        dst_port: destination_port,
    }
    .emit(
        &mut UdpPacket::new_unchecked(&mut frame[34..]),
        &IpAddress::Ipv4(Ipv4Address::from(source)),
        &IpAddress::Ipv4(Ipv4Address::from(destination)),
        payload.len(),
        |bytes| bytes.copy_from_slice(payload),
        &caps(),
    );
    frame
}

/// The usual peer-to-us datagram.
pub fn from_peer(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    udp_frame(
        OUR_MAC,
        PEER_MAC,
        PEER_IP,
        OUR_IP,
        source_port,
        destination_port,
        payload,
    )
}

pub fn arp_frame(
    destination_mac: [u8; 6],
    operation: ArpOperation,
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
) -> Vec<u8> {
    let mut frame = vec![0; 42];
    ethernet(
        &mut frame,
        destination_mac,
        sender_mac,
        EthernetProtocol::Arp,
    );
    ArpRepr::EthernetIpv4 {
        operation,
        source_hardware_addr: EthernetAddress(sender_mac),
        source_protocol_addr: Ipv4Address::from(sender_ip),
        target_hardware_addr: EthernetAddress(target_mac),
        target_protocol_addr: Ipv4Address::from(target_ip),
    }
    .emit(&mut ArpPacket::new_unchecked(&mut frame[14..]));
    frame
}

pub fn arp_request(sender_mac: [u8; 6], sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    arp_frame(
        [0xff; 6],
        ArpOperation::Request,
        sender_mac,
        sender_ip,
        [0; 6],
        target_ip,
    )
}

pub fn arp_reply(sender_mac: [u8; 6], sender_ip: [u8; 4]) -> Vec<u8> {
    arp_frame(
        OUR_MAC,
        ArpOperation::Reply,
        sender_mac,
        sender_ip,
        OUR_MAC,
        OUR_IP,
    )
}

pub fn echo_request(destination: [u8; 4], ident: u16, seq_no: u16, data: &[u8]) -> Vec<u8> {
    let repr = Icmpv4Repr::EchoRequest {
        ident,
        seq_no,
        data,
    };
    let mut frame = vec![0; 14 + 20 + repr.buffer_len()];
    ethernet(&mut frame, OUR_MAC, PEER_MAC, EthernetProtocol::Ipv4);
    Ipv4Repr {
        src_addr: Ipv4Address::from(PEER_IP),
        dst_addr: Ipv4Address::from(destination),
        next_header: IpProtocol::Icmp,
        payload_len: repr.buffer_len(),
        hop_limit: 64,
    }
    .emit(&mut Ipv4Packet::new_unchecked(&mut frame[14..]), &caps());
    repr.emit(&mut Icmpv4Packet::new_unchecked(&mut frame[34..]), &caps());
    frame
}

/// An ICMP error from `source` quoting `quoted` (an IP packet), carried to us.
pub fn icmp_error(
    source: [u8; 4],
    source_mac: [u8; 6],
    kind: u8,
    code: u8,
    rest: [u8; 4],
    quoted: &[u8],
) -> Vec<u8> {
    let mut frame = vec![0; 14 + 20 + 8 + quoted.len()];
    ethernet(&mut frame, OUR_MAC, source_mac, EthernetProtocol::Ipv4);
    Ipv4Repr {
        src_addr: Ipv4Address::from(source),
        dst_addr: Ipv4Address::from(OUR_IP),
        next_header: IpProtocol::Icmp,
        payload_len: 8 + quoted.len(),
        hop_limit: 64,
    }
    .emit(&mut Ipv4Packet::new_unchecked(&mut frame[14..]), &caps());
    let icmp = &mut frame[34..];
    icmp[0] = kind;
    icmp[1] = code;
    icmp[4..8].copy_from_slice(&rest);
    icmp[8..].copy_from_slice(quoted);
    let mut packet = Icmpv4Packet::new_unchecked(icmp);
    packet.fill_checksum();
    frame
}

/// Recomputes the IPv4 header checksum after a deliberate mutation (over
/// as much of the claimed header as the frame holds).
pub fn fix_ip(frame: &mut [u8]) {
    let header = (usize::from(frame[14] & 0x0f) * 4)
        .max(20)
        .min(frame.len() - 14);
    frame[24..26].fill(0);
    let check = crate::wire::checksum(&frame[14..14 + header]);
    frame[24..26].copy_from_slice(&check.to_be_bytes());
}

/// (source, destination, source port, destination port, payload).
pub type Datagram = ([u8; 4], [u8; 4], u16, u16, Vec<u8>);

/// Parses an emitted frame with smoltcp: (source, destination, sport,
/// dport, payload) of a valid IPv4/UDP frame, or None.
pub fn smoltcp_udp(frame: &[u8]) -> Option<Datagram> {
    let ethernet = EthernetFrame::new_checked(frame).ok()?;
    if ethernet.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
    let repr = Ipv4Repr::parse(&ip, &caps()).ok()?;
    if repr.next_header != IpProtocol::Udp {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    let source = IpAddress::Ipv4(repr.src_addr);
    let destination = IpAddress::Ipv4(repr.dst_addr);
    let header = UdpRepr::parse(&udp, &source, &destination, &caps()).ok()?;
    Some((
        repr.src_addr.octets(),
        repr.dst_addr.octets(),
        header.src_port,
        header.dst_port,
        udp.payload().to_vec(),
    ))
}

/// Drains the engine's transmit queue.
pub fn drain(engine: &mut Engine) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    while let Some(frame) = engine.transmit() {
        frames.push(frame);
    }
    frames
}

/// An engine that already knows the peer's and gateway's MACs.
pub fn resolved_engine() -> Engine {
    let mut engine = engine();
    for (mac, ip) in [(PEER_MAC, PEER_IP), (GATEWAY_MAC, GATEWAY_IP)] {
        engine.ingress(&arp_request(mac, ip, OUR_IP), 0);
    }
    drain(&mut engine);
    engine
}

/// Small deterministic generator for property tests (xorshift64*).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// One TCP segment as smoltcp reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub source: [u8; 4],
    pub destination: [u8; 4],
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: Option<u32>,
    pub syn: bool,
    pub fin: bool,
    pub rst: bool,
    pub window: u16,
    pub mss: Option<u16>,
    pub payload: Vec<u8>,
}

/// Parses an emitted frame with smoltcp's TCP parser (checksum verified).
pub fn smoltcp_tcp(frame: &[u8]) -> Option<Seen> {
    let ethernet = EthernetFrame::new_checked(frame).ok()?;
    if ethernet.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
    let repr = Ipv4Repr::parse(&ip, &caps()).ok()?;
    if repr.next_header != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let source = IpAddress::Ipv4(repr.src_addr);
    let destination = IpAddress::Ipv4(repr.dst_addr);
    let header = TcpRepr::parse(&tcp, &source, &destination, &caps()).ok()?;
    Some(Seen {
        source: repr.src_addr.octets(),
        destination: repr.dst_addr.octets(),
        sport: header.src_port,
        dport: header.dst_port,
        seq: header.seq_number.0 as u32,
        ack: header.ack_number.map(|n| n.0 as u32),
        syn: tcp.syn(),
        fin: tcp.fin(),
        rst: tcp.rst(),
        window: header.window_len,
        mss: header.max_seg_size,
        payload: header.payload.to_vec(),
    })
}

/// Flag bits for [`tcp_frame`] (the engine's own constants are not used
/// to build test input).
pub const F: u8 = 0x01;
pub const S: u8 = 0x02;
pub const R: u8 = 0x04;
pub const P: u8 = 0x08;
pub const A: u8 = 0x10;

/// A TCP frame from the peer, built with smoltcp's packet setters (any
/// flag combination; MSS option when given; valid checksums).
#[allow(clippy::too_many_arguments)]
pub fn tcp_frame(
    source_port: u16,
    destination_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    payload: &[u8],
) -> Vec<u8> {
    let options = if mss.is_some() { 4 } else { 0 };
    let tcp_len = 20 + options + payload.len();
    let mut frame = vec![0; 14 + 20 + tcp_len];
    ethernet(&mut frame, OUR_MAC, PEER_MAC, EthernetProtocol::Ipv4);
    Ipv4Repr {
        src_addr: Ipv4Address::from(PEER_IP),
        dst_addr: Ipv4Address::from(OUR_IP),
        next_header: IpProtocol::Tcp,
        payload_len: tcp_len,
        hop_limit: 64,
    }
    .emit(&mut Ipv4Packet::new_unchecked(&mut frame[14..]), &caps());
    let mut tcp = TcpPacket::new_unchecked(&mut frame[34..]);
    tcp.set_src_port(source_port);
    tcp.set_dst_port(destination_port);
    tcp.set_seq_number(TcpSeqNumber(seq as i32));
    tcp.set_ack_number(TcpSeqNumber(ack as i32));
    tcp.set_header_len((20 + options) as u8);
    tcp.set_fin(flags & F != 0);
    tcp.set_syn(flags & S != 0);
    tcp.set_rst(flags & R != 0);
    tcp.set_psh(flags & P != 0);
    tcp.set_ack(flags & A != 0);
    tcp.set_window_len(window);
    tcp.set_urgent_at(0);
    if let Some(mss) = mss {
        let o = tcp.options_mut();
        o[0] = 2;
        o[1] = 4;
        o[2..4].copy_from_slice(&mss.to_be_bytes());
    }
    tcp.payload_mut().copy_from_slice(payload);
    tcp.fill_checksum(
        &IpAddress::Ipv4(Ipv4Address::from(PEER_IP)),
        &IpAddress::Ipv4(Ipv4Address::from(OUR_IP)),
    );
    frame
}

std::thread_local! {
    /// Lets `drain_tcp` pass checked ICMP errors (for fuzzing, where a
    /// mutated protocol number earns a protocol unreachable).
    pub static ICMP_ALLOWED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Every emitted frame, parsed as TCP by smoltcp (panics on any other).
/// An ARP request (a cached entry expiring) is answered for the peer and
/// the gateway, so long-running cases keep their resolution.
pub fn drain_tcp(engine: &mut Engine) -> Vec<Seen> {
    let mut seen = Vec::new();
    loop {
        let frames = drain(engine);
        if frames.is_empty() {
            return seen;
        }
        for frame in frames {
            if frame.len() >= 42 && frame[12..14] == [8, 6] {
                let target = [frame[38], frame[39], frame[40], frame[41]];
                let mac = if target == PEER_IP { PEER_MAC } else { GATEWAY_MAC };
                let now = engine.now_ms();
                engine.ingress(&arp_reply(mac, target), now);
                continue;
            }
            if frame.len() > 34 && frame[23] == 1 && ICMP_ALLOWED.with(|a| a.get()) {
                let ip = Ipv4Packet::new_checked(&frame[14..]).expect("ipv4");
                assert!(Icmpv4Packet::new_checked(ip.payload()).expect("icmp").verify_checksum());
                continue;
            }
            seen.push(smoltcp_tcp(&frame).unwrap_or_else(|| panic!("not TCP: {frame:02x?}")));
        }
    }
}
