//! Parser and emitter cases, each malformed shape by name.

use std::vec::Vec;

use super::support::*;
use crate::Drop;
use crate::wire::*;

fn ip_of(frame: &[u8]) -> Result<Ipv4<'_>, Drop> {
    parse_ipv4(&frame[14..])
}

#[test]
fn rfc1071_example_checksum() {
    // RFC 1071 section 3: words 0001 f203 f4f5 f6f7 sum to ddf2.
    let bytes = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(finish(sum(0, &bytes)), !0xddf2);
    assert_eq!(checksum(&[0xff]), !0xff00);
    assert!(verifies(&[0xff, 0xff]));
}

#[test]
fn checksum_survives_largest_ip_payload() {
    let bytes = [0xffu8; 65_535];
    assert_eq!(finish(sum(0, &bytes)), checksum(&bytes));
    let _ = checksum(&bytes);
}

#[cfg(absd_reference_tests)]
#[test]
fn independent_frames_parse() {
    let frame = from_peer(5353, 7002, b"hello");
    let ip = ip_of(&frame).unwrap();
    assert_eq!(
        (ip.source, ip.destination, ip.protocol),
        (PEER_IP, OUR_IP, PROTOCOL_UDP)
    );
    let udp = parse_udp(&ip).unwrap();
    assert_eq!(
        (udp.source_port, udp.destination_port, udp.payload),
        (5353, 7002, &b"hello"[..])
    );
    assert!(udp.checksummed);
}

#[cfg(absd_reference_tests)]
#[test]
fn our_emitters_parse_with_smoltcp() {
    let mut frame = std::vec![0u8; 14 + 20 + 8 + 3];
    write_ethernet(&mut frame, PEER_MAC, OUR_MAC, ETHERTYPE_IPV4);
    write_ipv4(&mut frame[14..], 11, 0xbeef, PROTOCOL_UDP, OUR_IP, PEER_IP);
    write_udp(&mut frame[34..], OUR_IP, PEER_IP, 7002, 5353, b"abc");
    assert_eq!(
        smoltcp_udp(&frame),
        Some((OUR_IP, PEER_IP, 7002, 5353, b"abc".to_vec()))
    );
}

#[test]
fn udp_checksum_zero_is_sent_as_ffff() {
    // Find a payload whose checksum computes to zero, then check the wire.
    for n in 0..=u16::MAX {
        let mut frame = std::vec![0u8; 14 + 20 + 8 + 2];
        write_udp(
            &mut frame[34..],
            OUR_IP,
            PEER_IP,
            7002,
            5353,
            &n.to_be_bytes(),
        );
        if frame[40..42] == [0xff, 0xff] {
            write_ipv4(&mut frame[14..], 10, 1, PROTOCOL_UDP, OUR_IP, PEER_IP);
            write_ethernet(&mut frame, PEER_MAC, OUR_MAC, ETHERTYPE_IPV4);
            assert!(parse_udp(&ip_of(&frame).unwrap()).unwrap().checksummed);
            #[cfg(absd_reference_tests)]
            assert!(smoltcp_udp(&frame).is_some());
            return;
        }
    }
    panic!("no zero-checksum payload in 2^16");
}

#[test]
fn ethernet_runt() {
    assert_eq!(parse_ethernet(&[0; 13]), Err(Drop::Runt));
    assert!(parse_ethernet(&[0; 14]).is_ok());
}

#[test]
fn ipv4_truncated_header() {
    let frame = from_peer(1, 2, b"");
    for cut in 0..20 {
        assert_eq!(
            parse_ipv4(&frame[14..14 + cut]),
            Err(Drop::Ipv4Truncated),
            "cut {cut}"
        );
    }
}

#[test]
fn ipv4_bad_version() {
    let mut frame = from_peer(1, 2, b"");
    frame[14] = 0x65;
    fix_ip(&mut frame);
    assert_eq!(ip_of(&frame), Err(Drop::Ipv4Version));
}

#[test]
fn ipv4_ihl_below_five() {
    for ihl in 0..5u8 {
        let mut frame = from_peer(1, 2, b"");
        frame[14] = 0x40 | ihl;
        assert_eq!(ip_of(&frame), Err(Drop::Ipv4HeaderLength), "ihl {ihl}");
    }
}

#[test]
fn ipv4_ihl_beyond_total_length() {
    let mut frame = from_peer(1, 2, b"");
    frame[14] = 0x4f; // 60-byte header in a 28-byte datagram
    fix_ip(&mut frame);
    assert_eq!(ip_of(&frame), Err(Drop::Ipv4TotalLength));
}

#[test]
fn ipv4_total_length_beyond_frame() {
    let mut frame = from_peer(1, 2, b"abcd");
    frame[16..18].copy_from_slice(&200u16.to_be_bytes());
    fix_ip(&mut frame);
    assert_eq!(ip_of(&frame), Err(Drop::Ipv4TotalLength));
}

#[test]
fn ipv4_total_length_below_header() {
    let mut frame = from_peer(1, 2, b"abcd");
    frame[16..18].copy_from_slice(&19u16.to_be_bytes());
    fix_ip(&mut frame);
    assert_eq!(ip_of(&frame), Err(Drop::Ipv4TotalLength));
}

#[test]
fn ipv4_padding_is_excluded_from_payload() {
    let mut frame = from_peer(5353, 7002, b"x");
    frame.extend_from_slice(&[0xaa; 20]);
    let ip = ip_of(&frame).unwrap();
    assert_eq!(ip.payload.len(), 9);
    assert_eq!(parse_udp(&ip).unwrap().payload, b"x");
}

#[test]
fn ipv4_bad_header_checksum() {
    let mut frame = from_peer(1, 2, b"");
    frame[24] ^= 0x01;
    assert_eq!(ip_of(&frame), Err(Drop::Ipv4Checksum));
}

#[test]
fn ipv4_fragments_refused() {
    for (flags, name) in [
        (0x2000u16, "more fragments"),
        (0x0001, "offset 8"),
        (0x3fff, "both"),
        (0x4000 | 0x0010, "DF and offset"),
    ] {
        let mut frame = from_peer(1, 2, b"");
        frame[20..22].copy_from_slice(&flags.to_be_bytes());
        fix_ip(&mut frame);
        assert_eq!(ip_of(&frame), Err(Drop::Ipv4Fragment), "{name}");
    }
    // DF alone is an ordinary unfragmented datagram.
    let mut frame = from_peer(1, 2, b"");
    frame[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
    fix_ip(&mut frame);
    assert!(ip_of(&frame).is_ok());
}

#[test]
fn ipv4_reserved_flag_refused() {
    let mut frame = from_peer(1, 2, b"");
    frame[20] |= 0x80;
    fix_ip(&mut frame);
    assert_eq!(ip_of(&frame), Err(Drop::Ipv4Reserved));
}

/// A frame with `options` (padded to a multiple of 4) after the header.
fn with_options(options: &[u8]) -> Vec<u8> {
    let original = from_peer(5353, 7002, b"opt");
    let padded = options.len().div_ceil(4) * 4;
    let mut frame = original[..34].to_vec();
    frame.extend_from_slice(options);
    frame.resize(34 + padded, 0);
    frame.extend_from_slice(&original[34..]);
    frame[14] = 0x40 | (5 + padded / 4) as u8;
    let total = (20 + padded + 8 + 3) as u16;
    frame[16..18].copy_from_slice(&total.to_be_bytes());
    fix_ip(&mut frame);
    frame
}

#[test]
fn ipv4_options_wellformed_accepted() {
    // NOP, NOP, timestamp (len 8), end of list.
    let frame = with_options(&[1, 1, 68, 8, 5, 0, 0, 0, 0, 0, 0, 0, 0]);
    let ip = ip_of(&frame).unwrap();
    assert_eq!(ip.header.len(), 36);
    // The UDP checksum is over the pseudo-header and payload only.
    assert_eq!(parse_udp(&ip).unwrap().payload, b"opt");
}

#[test]
fn ipv4_options_malformed() {
    for options in [
        &[68u8][..],
        &[68, 1][..],
        &[68, 0][..],
        &[68, 40, 0, 0][..],
        &[7, 9, 0, 0, 0, 0, 0, 0][..],
    ] {
        let frame = with_options(options);
        assert_eq!(ip_of(&frame), Err(Drop::Ipv4Options), "{options:?}");
    }
}

#[test]
fn ipv4_source_route_refused() {
    for kind in [131u8, 137] {
        let frame = with_options(&[kind, 7, 4, 1, 2, 3, 4, 0]);
        assert_eq!(ip_of(&frame), Err(Drop::Ipv4SourceRoute), "{kind}");
    }
}

#[test]
fn udp_length_must_match_ip_payload() {
    for length in [0u16, 7, 8, 10, 12, 1000] {
        let mut frame = from_peer(5353, 7002, b"abc");
        // The checksum is left stale: the length is refused first.
        frame[38..40].copy_from_slice(&length.to_be_bytes());
        let ip = ip_of(&frame).unwrap();
        assert_eq!(parse_udp(&ip), Err(Drop::UdpMalformed), "length {length}");
    }
}

#[test]
fn udp_truncated_header() {
    let mut frame = from_peer(5353, 7002, b"");
    frame.truncate(34 + 5);
    frame[16..18].copy_from_slice(&25u16.to_be_bytes());
    fix_ip(&mut frame);
    assert_eq!(parse_udp(&ip_of(&frame).unwrap()), Err(Drop::UdpMalformed));
}

#[test]
fn udp_bad_checksum() {
    let mut frame = from_peer(5353, 7002, b"abc");
    *frame.last_mut().unwrap() ^= 0x40;
    assert_eq!(parse_udp(&ip_of(&frame).unwrap()), Err(Drop::UdpChecksum));
}

#[test]
fn udp_zero_checksum_accepted() {
    let mut frame = from_peer(5353, 7002, b"abc");
    frame[40..42].fill(0);
    let ip = ip_of(&frame).unwrap();
    let udp = parse_udp(&ip).unwrap();
    assert!(!udp.checksummed);
    assert_eq!(udp.payload, b"abc");
}

#[test]
fn arp_shapes() {
    let frame = arp_request(PEER_MAC, PEER_IP, OUR_IP);
    let arp = parse_arp(&frame[14..]).unwrap();
    assert_eq!(
        (arp.operation, arp.sender_ip, arp.target_ip),
        (ARP_REQUEST, PEER_IP, OUR_IP)
    );
    assert_eq!(parse_arp(&frame[14..41]), Err(Drop::ArpMalformed));
    for (at, value) in [
        (14 + 1, 6u8),
        (14 + 2, 0x86),
        (14 + 4, 8),
        (14 + 5, 16),
        (14 + 7, 3),
    ] {
        let mut bad = frame.clone();
        bad[at] = value;
        assert_eq!(
            parse_arp(&bad[14..]),
            Err(Drop::ArpUnsupported),
            "byte {at}"
        );
    }
    let ours = arp_frame_bytes();
    assert_eq!(parse_arp(&ours[14..]).unwrap().target_ip, PEER_IP);
    #[cfg(absd_reference_tests)]
    {
        let packet = smoltcp::wire::ArpPacket::new_checked(&ours[14..]).unwrap();
        assert!(smoltcp::wire::ArpRepr::parse(&packet).is_ok());
    }
}

fn arp_frame_bytes() -> [u8; 42] {
    crate::wire::arp_frame(
        BROADCAST_MAC,
        &Arp {
            operation: ARP_REQUEST,
            sender_mac: OUR_MAC,
            sender_ip: OUR_IP,
            target_mac: [0; 6],
            target_ip: PEER_IP,
        },
    )
}

#[cfg(absd_reference_tests)]
#[test]
fn icmp_shapes() {
    let frame = echo_request(OUR_IP, 7, 9, b"ping");
    let ip = ip_of(&frame).unwrap();
    let icmp = parse_icmp(ip.payload).unwrap();
    assert_eq!(
        (icmp.kind, icmp.code, icmp.rest, icmp.body),
        (8, 0, [0, 7, 0, 9], &b"ping"[..])
    );
    assert_eq!(parse_icmp(&ip.payload[..7]), Err(Drop::IcmpMalformed));
    let mut bad = ip.payload.to_vec();
    bad[9] ^= 1;
    assert_eq!(parse_icmp(&bad), Err(Drop::IcmpChecksum));
}
