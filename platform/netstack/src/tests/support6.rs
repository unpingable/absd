//! IPv6 frame builders and parsers from smoltcp (the independent oracle),
//! and a configured IPv6 engine fixture (N3).

use std::vec;
use std::vec::Vec;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    EthernetFrame, EthernetProtocol, Icmpv6Packet, Icmpv6Repr, IpAddress, IpProtocol, Ipv6Address,
    Ipv6Packet, Ipv6Repr, NdiscNeighborFlags, NdiscRepr, RawHardwareAddress, UdpPacket, UdpRepr,
};

use super::support::{OUR_MAC, PEER_MAC, engine};
use crate::engine::DAD_MS;
use crate::wire6::{multicast_mac, solicited_node};
use crate::{Engine, Ipv6Config};

pub const OUR6: [u8; 16] = [0xfd, 0, 0, 0x15, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
pub const PEER6: [u8; 16] = [0xfd, 0, 0, 0x15, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const OTHER6: [u8; 16] = [0xfd, 0, 0, 0x15, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
pub const OFF6: [u8; 16] = [0xfd, 0, 0, 0x99, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const PEER_LL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const ALL_NODES: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const OTHER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];

pub fn config6() -> Ipv6Config {
    Ipv6Config { address: OUR6, prefix_len: 64, scope: 1 }
}

fn caps() -> ChecksumCapabilities {
    ChecksumCapabilities::default()
}

/// Configured and past DAD at t = DAD_MS, transmit queue drained.
pub fn engine6() -> Engine {
    let mut e = engine();
    e.configure_ipv6(config6(), 0).unwrap();
    e.tick(DAD_MS);
    while e.transmit().is_some() {}
    e
}

pub fn ethernet6(destination: [u8; 6], source: [u8; 6], ip: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 14 + ip.len()];
    frame[..6].copy_from_slice(&destination);
    frame[6..12].copy_from_slice(&source);
    frame[12..14].copy_from_slice(&[0x86, 0xdd]);
    frame[14..].copy_from_slice(ip);
    frame
}

/// The link destination smoltcp's peer would use for `ip`'s destination.
pub fn mac_for(destination: [u8; 16]) -> [u8; 6] {
    if destination[0] == 0xff { multicast_mac(destination) } else { OUR_MAC }
}

pub fn icmp6_ip(source: [u8; 16], destination: [u8; 16], hop: u8, repr: &Icmpv6Repr<'_>) -> Vec<u8> {
    let mut bytes = vec![0; 40 + repr.buffer_len()];
    Ipv6Repr {
        src_addr: Ipv6Address::from(source),
        dst_addr: Ipv6Address::from(destination),
        next_header: IpProtocol::Icmpv6,
        payload_len: repr.buffer_len(),
        hop_limit: hop,
    }
    .emit(&mut Ipv6Packet::new_unchecked(&mut bytes[..]));
    repr.emit(
        &Ipv6Address::from(source),
        &Ipv6Address::from(destination),
        &mut Icmpv6Packet::new_unchecked(&mut bytes[40..]),
        &caps(),
    );
    bytes
}

pub fn icmp6_frame(source_mac: [u8; 6], source: [u8; 16], destination: [u8; 16], hop: u8, repr: &Icmpv6Repr<'_>) -> Vec<u8> {
    ethernet6(mac_for(destination), source_mac, &icmp6_ip(source, destination, hop, repr))
}

/// A peer's NS for `target`, with its link-layer option unless `None`.
pub fn ns(source_mac: [u8; 6], source: [u8; 16], destination: [u8; 16], target: [u8; 16], option: Option<[u8; 6]>) -> Vec<u8> {
    icmp6_frame(
        source_mac,
        source,
        destination,
        255,
        &Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
            target_addr: Ipv6Address::from(target),
            lladdr: option.map(|mac| RawHardwareAddress::from_bytes(&mac)),
        }),
    )
}

pub fn na(source_mac: [u8; 6], source: [u8; 16], destination: [u8; 16], target: [u8; 16], solicited: bool, override_flag: bool, option: Option<[u8; 6]>) -> Vec<u8> {
    let mut flags = NdiscNeighborFlags::empty();
    if solicited {
        flags |= NdiscNeighborFlags::SOLICITED;
    }
    if override_flag {
        flags |= NdiscNeighborFlags::OVERRIDE;
    }
    icmp6_frame(
        source_mac,
        source,
        destination,
        255,
        &Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags,
            target_addr: Ipv6Address::from(target),
            lladdr: option.map(|mac| RawHardwareAddress::from_bytes(&mac)),
        }),
    )
}

pub fn udp6_ip(source: [u8; 16], destination: [u8; 16], source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 40 + 8 + payload.len()];
    Ipv6Repr {
        src_addr: Ipv6Address::from(source),
        dst_addr: Ipv6Address::from(destination),
        next_header: IpProtocol::Udp,
        payload_len: 8 + payload.len(),
        hop_limit: 64,
    }
    .emit(&mut Ipv6Packet::new_unchecked(&mut bytes[..]));
    UdpRepr { src_port: source_port, dst_port: destination_port }.emit(
        &mut UdpPacket::new_unchecked(&mut bytes[40..]),
        &IpAddress::Ipv6(Ipv6Address::from(source)),
        &IpAddress::Ipv6(Ipv6Address::from(destination)),
        payload.len(),
        |out| out.copy_from_slice(payload),
        &caps(),
    );
    bytes
}

pub fn udp6_from_peer(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    ethernet6(OUR_MAC, PEER_MAC, &udp6_ip(PEER6, OUR6, source_port, destination_port, payload))
}

/// What smoltcp reads in an emitted IPv6 frame.
#[derive(Debug, PartialEq, Eq)]
pub struct Seen6 {
    pub destination_mac: [u8; 6],
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub hop: u8,
    pub body: Body6,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Body6 {
    Ns { target: [u8; 16], option: Option<[u8; 6]> },
    Na { target: [u8; 16], solicited: bool, override_flag: bool, router: bool, option: Option<[u8; 6]> },
    EchoReply { ident: u16, seq_no: u16, data: Vec<u8> },
    Error { kind: u8, code: u8, rest: [u8; 4], quote: Vec<u8> },
    Udp { source_port: u16, destination_port: u16, payload: Vec<u8> },
    Tcp(Vec<u8>),
    Other(Vec<u8>),
}

fn link_option(raw: Option<RawHardwareAddress>) -> Option<[u8; 6]> {
    raw.map(|mac| {
        let mut out = [0; 6];
        out.copy_from_slice(mac.as_bytes());
        out
    })
}

/// Parses an emitted IPv6 frame with smoltcp, checksums verified; None if
/// smoltcp refuses it.
pub fn smoltcp6(frame: &[u8]) -> Option<Seen6> {
    let ethernet = EthernetFrame::new_checked(frame).ok()?;
    if ethernet.ethertype() != EthernetProtocol::Ipv6 {
        return None;
    }
    let ip = Ipv6Packet::new_checked(ethernet.payload()).ok()?;
    let repr = Ipv6Repr::parse(&ip).ok()?;
    if ethernet.payload().len() != 40 + repr.payload_len {
        return None;
    }
    let (source, destination) = (repr.src_addr, repr.dst_addr);
    let payload = ip.payload();
    let body = match repr.next_header {
        IpProtocol::Icmpv6 => {
            let icmp = Icmpv6Packet::new_checked(payload).ok()?;
            match Icmpv6Repr::parse(&source, &destination, &icmp, &caps()).ok()? {
                Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit { target_addr, lladdr }) => {
                    Body6::Ns { target: target_addr.octets(), option: link_option(lladdr) }
                }
                Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert { flags, target_addr, lladdr }) => Body6::Na {
                    target: target_addr.octets(),
                    solicited: flags.contains(NdiscNeighborFlags::SOLICITED),
                    override_flag: flags.contains(NdiscNeighborFlags::OVERRIDE),
                    router: flags.contains(NdiscNeighborFlags::ROUTER),
                    option: link_option(lladdr),
                },
                Icmpv6Repr::EchoReply { ident, seq_no, data } => Body6::EchoReply { ident, seq_no, data: data.to_vec() },
                _ if payload[0] < 128 => Body6::Error {
                    kind: payload[0],
                    code: payload[1],
                    rest: payload[4..8].try_into().unwrap(),
                    quote: payload[8..].to_vec(),
                },
                _ => Body6::Other(payload.to_vec()),
            }
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(payload).ok()?;
            if udp.checksum() == 0 {
                return None;
            }
            let header = UdpRepr::parse(&udp, &IpAddress::Ipv6(source), &IpAddress::Ipv6(destination), &caps()).ok()?;
            Body6::Udp { source_port: header.src_port, destination_port: header.dst_port, payload: udp.payload().to_vec() }
        }
        IpProtocol::Tcp => Body6::Tcp(payload.to_vec()),
        _ => Body6::Other(payload.to_vec()),
    };
    Some(Seen6 {
        destination_mac: ethernet.dst_addr().0,
        source: source.octets(),
        destination: destination.octets(),
        hop: repr.hop_limit,
        body,
    })
}

/// Drains and parses every frame; a frame smoltcp refuses fails the test.
pub fn drain6(e: &mut Engine) -> Vec<Seen6> {
    let mut out = Vec::new();
    while let Some(frame) = e.transmit() {
        out.push(smoltcp6(&frame).unwrap_or_else(|| panic!("smoltcp refuses {frame:02x?}")));
    }
    out
}

/// Makes the peer known to the engine through its own NS.
pub fn learn_peer(e: &mut Engine, now: u64) {
    e.ingress(&ns(PEER_MAC, PEER6, solicited_node(OUR6), OUR6, Some(PEER_MAC)), now);
    while e.transmit().is_some() {}
}

/// As `smoltcp6` for a received frame: Ethernet padding beyond the IPv6
/// payload length is not part of the packet.
pub fn smoltcp6_received(frame: &[u8]) -> Option<Seen6> {
    if frame.len() < 54 {
        return None;
    }
    let end = 54 + usize::from(u16::from_be_bytes([frame[18], frame[19]]));
    smoltcp6(frame.get(..end)?)
}
