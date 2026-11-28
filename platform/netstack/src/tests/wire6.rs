//! IPv6, ICMPv6 and ND parsing and emission against smoltcp's parsers.

use std::vec;
use std::vec::Vec;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv6Address, Ipv6Packet, Ipv6Repr, NdiscRepr,
    NdiscNeighborFlags, RawHardwareAddress,
};

use crate::Drop;
use crate::wire6::*;

const A: [u8; 16] = [0xfd, 0, 0, 0x15, 0x6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const B: [u8; 16] = [0xfd, 0, 0, 0x15, 0x6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// An IPv6 packet carrying `repr`, emitted by smoltcp.
fn smoltcp_icmp(source: [u8; 16], destination: [u8; 16], hop: u8, repr: &Icmpv6Repr<'_>) -> Vec<u8> {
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
        &ChecksumCapabilities::default(),
    );
    bytes
}

#[test]
fn smoltcp_echo_and_nd_parse() {
    let echo = smoltcp_icmp(B, A, 64, &Icmpv6Repr::EchoRequest { ident: 7, seq_no: 9, data: b"ping" });
    let ip = parse_ipv6(&echo).unwrap();
    assert_eq!((ip.next, ip.source, ip.destination), (NEXT_ICMPV6, B, A));
    let icmp = parse_icmpv6(&ip).unwrap();
    assert_eq!((icmp.kind, icmp.rest, icmp.body), (ICMP_ECHO_REQUEST, [0, 7, 0, 9], &b"ping"[..]));

    let ns = smoltcp_icmp(
        B,
        solicited_node(A),
        255,
        &Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
            target_addr: Ipv6Address::from(A),
            lladdr: Some(RawHardwareAddress::from_bytes(&[2, 0, 0, 0, 0, 1])),
        }),
    );
    let ip = parse_ipv6(&ns).unwrap();
    let icmp = parse_icmpv6(&ip).unwrap();
    assert_eq!(icmp.kind, ND_NEIGHBOR_SOLICIT);
    let nd = parse_nd(&ip, &icmp).unwrap();
    assert_eq!((nd.target, nd.link), (A, Some([2, 0, 0, 0, 0, 1])));

    let na = smoltcp_icmp(
        B,
        A,
        255,
        &Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE,
            target_addr: Ipv6Address::from(B),
            lladdr: Some(RawHardwareAddress::from_bytes(&[2, 0, 0, 0, 0, 1])),
        }),
    );
    let ip = parse_ipv6(&na).unwrap();
    let nd = parse_nd(&ip, &parse_icmpv6(&ip).unwrap()).unwrap();
    assert!(nd.solicited && nd.override_flag);
    assert_eq!(nd.link, Some([2, 0, 0, 0, 0, 1]));
}

#[test]
fn our_emitters_parse_with_smoltcp() {
    // Echo reply.
    let mut packet = vec![0u8; 40 + 8 + 4];
    write_ipv6(&mut packet, 12, NEXT_ICMPV6, HOP_LIMIT, A, B);
    write_icmpv6(&mut packet[40..], A, B, ICMP_ECHO_REPLY, 0, [0, 7, 0, 9], b"pong");
    let ip = Ipv6Packet::new_checked(&packet[..]).unwrap();
    let repr = Ipv6Repr::parse(&ip).unwrap();
    assert_eq!(repr.next_header, IpProtocol::Icmpv6);
    let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    let parsed = Icmpv6Repr::parse(
        &Ipv6Address::from(A),
        &Ipv6Address::from(B),
        &icmp,
        &ChecksumCapabilities::default(),
    )
    .unwrap();
    assert_eq!(parsed, Icmpv6Repr::EchoReply { ident: 7, seq_no: 9, data: b"pong" });
    // Neighbor advertisement with a target link-layer option.
    let (body, length) = nd_body(A, Some((2, [2, 0, 0, 0, 0, 2])));
    let mut packet = vec![0u8; 40 + 8 + length];
    write_ipv6(&mut packet, 8 + length, NEXT_ICMPV6, ND_HOP_LIMIT, A, B);
    write_icmpv6(&mut packet[40..], A, B, ND_NEIGHBOR_ADVERT, 0, [0x60, 0, 0, 0], &body[..length]);
    let ip = Ipv6Packet::new_checked(&packet[..]).unwrap();
    let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    let parsed = Icmpv6Repr::parse(&Ipv6Address::from(A), &Ipv6Address::from(B), &icmp, &ChecksumCapabilities::default()).unwrap();
    assert!(matches!(parsed, Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert { .. })), "{parsed:?}");
}

#[test]
fn extension_headers_and_bad_shapes_are_refused_by_name() {
    let echo = smoltcp_icmp(B, A, 64, &Icmpv6Repr::EchoRequest { ident: 1, seq_no: 1, data: b"x" });
    for next in [0u8, 43, 44, 50, 51, 60, 135, 139, 140, 253, 254] {
        let mut bytes = echo.clone();
        bytes[6] = next;
        assert_eq!(parse_ipv6(&bytes), Err(Drop::Ipv6Extension), "next header {next}");
    }
    assert_eq!(parse_ipv6(&echo[..39]), Err(Drop::Ipv6Truncated));
    let mut v4 = echo.clone();
    v4[0] = 0x45;
    assert_eq!(parse_ipv6(&v4), Err(Drop::Ipv6Version));
    let mut long = echo.clone();
    long[5] = long[5].wrapping_add(1);
    assert_eq!(parse_ipv6(&long), Err(Drop::Ipv6Length));
    let mut bad = echo.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let ip = parse_ipv6(&bad).unwrap();
    assert_eq!(parse_icmpv6(&ip), Err(Drop::Icmpv6Checksum));
    // ND with a hop limit other than 255, or a zero-length option.
    let ns = smoltcp_icmp(
        B,
        solicited_node(A),
        64,
        &Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit { target_addr: Ipv6Address::from(A), lladdr: None }),
    );
    let ip = parse_ipv6(&ns).unwrap();
    assert_eq!(parse_nd(&ip, &parse_icmpv6(&ip).unwrap()), Err(Drop::NdInvalid));
}

#[test]
fn addresses_follow_their_rfcs() {
    assert_eq!(solicited_node(A)[..13], [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff]);
    assert_eq!(multicast_mac(solicited_node(A)), [0x33, 0x33, 0xff, 0, 0, 2]);
    assert_eq!(link_local_for([2, 0, 0, 0, 0, 2]), [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0, 0, 2]);
    assert!(link_local(link_local_for([2, 0, 0, 0, 0, 2])));
}
