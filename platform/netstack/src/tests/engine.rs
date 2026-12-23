//! Engine state machine: ARP, routing, ICMP, UDP dispatch, limits, timers.

use std::vec::Vec;

use smoltcp::wire::ArpOperation;

use super::support::*;
use crate::wire;
use crate::{Disposition, Drop, Engine, IcmpReport, Ipv4Config, Limits, UdpError};

fn arp_of(frame: &[u8]) -> wire::Arp {
    assert_eq!(&frame[12..14], &[8, 6]);
    wire::parse_arp(&frame[14..]).unwrap()
}

#[test]
fn config_validation() {
    let good = config();
    assert!(good.validate().is_ok());
    for (bad, what) in [
        (
            Ipv4Config {
                mac: [1, 0, 0, 0, 0, 1],
                ..good
            },
            "group mac",
        ),
        (
            Ipv4Config {
                mac: [0; 6],
                ..good
            },
            "zero mac",
        ),
        (
            Ipv4Config {
                prefix_len: 0,
                ..good
            },
            "prefix 0",
        ),
        (
            Ipv4Config {
                prefix_len: 33,
                ..good
            },
            "prefix 33",
        ),
        (
            Ipv4Config {
                address: [127, 0, 0, 1],
                ..good
            },
            "loopback",
        ),
        (
            Ipv4Config {
                address: [198, 51, 100, 0],
                ..good
            },
            "network",
        ),
        (
            Ipv4Config {
                address: [198, 51, 100, 255],
                ..good
            },
            "broadcast",
        ),
        (
            Ipv4Config {
                address: [224, 0, 0, 1],
                ..good
            },
            "multicast",
        ),
        (
            Ipv4Config {
                gateway: Some([198, 51, 100, 255]),
                ..good
            },
            "broadcast gateway",
        ),
        (
            Ipv4Config {
                gateway: Some(OUR_IP),
                ..good
            },
            "gateway is us",
        ),
    ] {
        assert!(bad.validate().is_err(), "{what}");
        assert!(
            Engine::new(bad, Limits::standard(), crate::Secret::from_test_seed(0), 0).is_err(),
            "{what}"
        );
    }
    let mut limits = Limits::standard();
    limits.udp_queue = 0;
    assert_eq!(
        Engine::new(good, limits, crate::Secret::from_test_seed(0), 0).err(),
        Some(crate::ConfigError::Limits)
    );
}

#[test]
fn routes_on_link_and_through_gateway() {
    let e = engine();
    assert_eq!(e.route(PEER_IP), Ok(crate::NextHop::OnLink(PEER_IP)));
    assert_eq!(e.route(REMOTE_IP), Ok(crate::NextHop::Gateway(GATEWAY_IP)));
    for unroutable in [
        OUR_IP,
        [0, 0, 0, 0],
        [127, 0, 0, 1],
        [224, 0, 0, 9],
        [255; 4],
        [198, 51, 100, 255],
        [198, 51, 100, 0],
    ] {
        assert_eq!(
            e.route(unroutable),
            Err(crate::RouteError::Unroutable),
            "{unroutable:?}"
        );
    }
    let no_gateway = Engine::new(
        Ipv4Config {
            gateway: None,
            ..config()
        },
        Limits::standard(),
        crate::Secret::from_test_seed(0),
        0,
    )
    .unwrap();
    assert_eq!(no_gateway.route(REMOTE_IP), Err(crate::RouteError::NoRoute));
}

#[test]
fn arp_request_for_us_is_answered_and_learned() {
    let mut e = engine();
    assert_eq!(
        e.ingress(&arp_request(PEER_MAC, PEER_IP, OUR_IP), 5),
        Disposition::Replied
    );
    let frames = drain(&mut e);
    assert_eq!(frames.len(), 1);
    assert_eq!(&frames[0][..6], &PEER_MAC);
    let reply = arp_of(&frames[0]);
    assert_eq!(
        (
            reply.operation,
            reply.sender_mac,
            reply.sender_ip,
            reply.target_mac,
            reply.target_ip
        ),
        (wire::ARP_REPLY, OUR_MAC, OUR_IP, PEER_MAC, PEER_IP)
    );
    // smoltcp reads our reply as a valid ARP reply.
    let packet = smoltcp::wire::ArpPacket::new_checked(&frames[0][14..]).unwrap();
    assert!(matches!(
        smoltcp::wire::ArpRepr::parse(&packet).unwrap(),
        smoltcp::wire::ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            ..
        }
    ));
    assert_eq!(e.arp_entries(), 1);
    assert_eq!(e.counters().arp_replies, 1);
}

#[test]
fn arp_for_another_host_is_not_cached() {
    let mut e = engine();
    assert_eq!(
        e.ingress(&arp_request(PEER_MAC, PEER_IP, [198, 51, 100, 3]), 0),
        Disposition::Dropped(Drop::ArpNotForUs)
    );
    assert_eq!(e.arp_entries(), 0);
    assert!(drain(&mut e).is_empty());
}

#[test]
fn arp_off_link_or_implausible_sender_refused() {
    let mut e = engine();
    for sender in [
        REMOTE_IP,
        [198, 51, 100, 255],
        [127, 0, 0, 1],
        [224, 1, 1, 1],
    ] {
        assert_eq!(
            e.ingress(&arp_request(PEER_MAC, sender, OUR_IP), 0),
            Disposition::Dropped(Drop::ArpSender),
            "{sender:?}"
        );
    }
    assert_eq!(e.arp_entries(), 0);
}

#[test]
fn outbound_datagram_waits_for_arp_then_flows() {
    let mut e = engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    e.udp_send(h, b"query", 10).unwrap();
    let frames = drain(&mut e);
    assert_eq!(frames.len(), 1, "only the ARP request leaves");
    let request = arp_of(&frames[0]);
    assert_eq!(
        (request.operation, request.target_ip),
        (wire::ARP_REQUEST, PEER_IP)
    );
    assert_eq!(&frames[0][..6], &[0xff; 6]);
    assert_eq!(e.arp_queued(), 1);
    assert_eq!(
        e.ingress(&arp_reply(PEER_MAC, PEER_IP), 20),
        Disposition::Consumed
    );
    let frames = drain(&mut e);
    assert_eq!(frames.len(), 1);
    assert_eq!(&frames[0][..6], &PEER_MAC);
    assert_eq!(
        smoltcp_udp(&frames[0]),
        Some((OUR_IP, PEER_IP, 7002, 5353, b"query".to_vec()))
    );
    // Resolved now: the next send goes straight out.
    e.udp_send(h, b"again", 30).unwrap();
    assert_eq!(drain(&mut e).len(), 1);
}

#[test]
fn unsolicited_arp_reply_does_not_create_entry() {
    let mut e = engine();
    // Addressed to us, but we asked nothing: a reply only updates an entry
    // we hold (hardened against cache poisoning; RFC 826's merge would add).
    assert_eq!(
        e.ingress(&arp_reply(PEER_MAC, PEER_IP), 0),
        Disposition::Dropped(Drop::ArpUnsolicited)
    );
    assert_eq!(e.arp_entries(), 0);
}

#[test]
fn arp_retries_then_abandons_with_clock() {
    let mut e = engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    e.udp_send(h, b"q", 0).unwrap();
    assert_eq!(drain(&mut e).len(), 1);
    assert_eq!(e.poll_at(), Some(1000));
    e.tick(999);
    assert!(drain(&mut e).is_empty());
    e.tick(1000);
    assert_eq!(drain(&mut e).len(), 1, "second request");
    e.tick(2000);
    assert_eq!(drain(&mut e).len(), 1, "third request");
    e.tick(3000);
    assert!(drain(&mut e).is_empty());
    assert_eq!(e.arp_queued(), 0);
    assert_eq!(e.arp_entries(), 0);
    assert_eq!(e.counters().arp_abandoned, 1);
    assert_eq!(e.counters().arp_requests, 3);
    assert_eq!(e.poll_at(), None);
}

#[test]
fn arp_entry_expires_and_is_asked_again() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    e.udp_send(h, b"q", 10).unwrap();
    assert_eq!(&drain(&mut e)[0][..6], &PEER_MAC);
    e.udp_send(h, b"q", 60_000).unwrap();
    let frames = drain(&mut e);
    assert_eq!(
        arp_of(&frames[0]).target_ip,
        PEER_IP,
        "expired entry re-resolved"
    );
}

#[test]
fn arp_queue_bounds() {
    let mut e = engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    e.udp_send(h, b"1", 0).unwrap();
    e.udp_send(h, b"2", 0).unwrap();
    assert_eq!(
        e.udp_send(h, b"3", 0),
        Err(UdpError::Again),
        "per-entry bound"
    );
    assert_eq!(e.arp_queued(), 2);
}

#[test]
fn arp_conflict_is_counted_and_defended_at_a_bounded_rate() {
    let mut e = engine();
    let attacker = [2, 9, 9, 9, 9, 9];
    assert_eq!(
        e.ingress(&arp_request(attacker, OUR_IP, OUR_IP), 100),
        Disposition::Dropped(Drop::ArpConflict)
    );
    let frames = drain(&mut e);
    assert_eq!(frames.len(), 1);
    let announce = arp_of(&frames[0]);
    assert_eq!(
        (announce.sender_mac, announce.sender_ip, announce.target_ip),
        (OUR_MAC, OUR_IP, OUR_IP)
    );
    for t in [200, 5000, 10_099] {
        assert_eq!(
            e.ingress(&arp_reply(attacker, OUR_IP), t),
            Disposition::Dropped(Drop::ArpConflict)
        );
        assert!(drain(&mut e).is_empty(), "rate-limited at {t}");
    }
    assert_eq!(
        e.ingress(&arp_reply(attacker, OUR_IP), 10_100),
        Disposition::Dropped(Drop::ArpConflict)
    );
    assert_eq!(drain(&mut e).len(), 1);
    let c = e.counters();
    assert_eq!(
        (
            c.drop_count(Drop::ArpConflict),
            c.arp_defended,
            c.last_conflict
        ),
        (5, 2, Some(attacker))
    );
    // The conflicting claim never entered the cache.
    assert_eq!(e.arp_entries(), 0);
}

#[test]
fn arp_probe_for_our_address_is_answered_not_cached() {
    let mut e = engine();
    let prober = [2, 7, 7, 7, 7, 7];
    assert_eq!(
        e.ingress(&arp_request(prober, [0; 4], OUR_IP), 0),
        Disposition::Replied
    );
    assert_eq!(arp_of(&drain(&mut e)[0]).target_mac, prober);
    assert_eq!(e.counters().last_conflict, None);
    assert_eq!(e.arp_entries(), 0);
    assert_eq!(
        e.ingress(&arp_request(prober, [0; 4], PEER_IP), 0),
        Disposition::Dropped(Drop::ArpNotForUs)
    );
}

#[test]
fn arp_cache_exhaustion_evicts_resolved_never_pending() {
    let mut e = engine();
    let limit = Limits::standard().arp_entries;
    // Two resolutions of our own are outstanding.
    let a = e.udp_open(7002, [198, 51, 100, 10], 53).unwrap();
    let b = e.udp_open(7003, [198, 51, 100, 11], 53).unwrap();
    e.udp_send(a, b"a", 0).unwrap();
    e.udp_send(b, b"b", 0).unwrap();
    drain(&mut e);
    // A flood of hosts asking for us fills and churns the table.
    for i in 0..200u32 {
        let ip = [198, 51, 100, 20 + (i % 200) as u8];
        let mac = [2, 1, 0, 0, (i >> 8) as u8, i as u8];
        e.ingress(&arp_request(mac, ip, OUR_IP), u64::from(i));
        assert!(e.arp_entries() <= limit);
        assert!(e.tx_queued() <= Limits::standard().tx_queue);
        drain(&mut e);
    }
    assert_eq!(e.arp_entries(), limit);
    // Our two pending resolutions survived and still complete.
    e.ingress(&arp_reply([2, 0, 0, 0, 1, 10], [198, 51, 100, 10]), 300);
    e.ingress(&arp_reply([2, 0, 0, 0, 1, 11], [198, 51, 100, 11]), 300);
    let frames = drain(&mut e);
    assert_eq!(frames.len(), 2, "both held datagrams released");
}

#[test]
fn arp_cache_full_of_pending_still_answers() {
    let mut limits = Limits::standard();
    limits.arp_entries = 2;
    let mut e = Engine::new(config(), limits, crate::Secret::from_test_seed(0), 0).unwrap();
    for (port, last) in [(7002u16, 10u8), (7003, 11)] {
        let h = e.udp_open(port, [198, 51, 100, last], 53).unwrap();
        e.udp_send(h, b"x", 0).unwrap();
    }
    let h = e.udp_open(7004, [198, 51, 100, 12], 53).unwrap();
    assert_eq!(
        e.udp_send(h, b"x", 0),
        Err(UdpError::Exhausted),
        "no room for a third resolution"
    );
    drain(&mut e);
    assert_eq!(
        e.ingress(&arp_request(PEER_MAC, PEER_IP, OUR_IP), 1),
        Disposition::Replied
    );
    assert_eq!(e.counters().drop_count(Drop::ArpCacheFull), 1);
    assert_eq!(e.arp_entries(), 2);
}

#[test]
fn wrong_destination_mac_and_ip() {
    let mut e = resolved_engine();
    e.udp_open(7002, PEER_IP, 5353).unwrap();
    let other_mac = udp_frame(
        [2, 3, 3, 3, 3, 3],
        PEER_MAC,
        PEER_IP,
        OUR_IP,
        5353,
        7002,
        b"x",
    );
    assert_eq!(
        e.ingress(&other_mac, 0),
        Disposition::Dropped(Drop::LinkDestination)
    );
    let multicast = udp_frame(
        [1, 0, 0x5e, 0, 0, 1],
        PEER_MAC,
        PEER_IP,
        OUR_IP,
        5353,
        7002,
        b"x",
    );
    assert_eq!(
        e.ingress(&multicast, 0),
        Disposition::Dropped(Drop::LinkDestination)
    );
    let other_ip = udp_frame(
        OUR_MAC,
        PEER_MAC,
        PEER_IP,
        [198, 51, 100, 3],
        5353,
        7002,
        b"x",
    );
    assert_eq!(
        e.ingress(&other_ip, 0),
        Disposition::Dropped(Drop::Ipv4Destination),
        "no forwarding"
    );
    let remote = udp_frame(OUR_MAC, PEER_MAC, PEER_IP, REMOTE_IP, 5353, 7002, b"x");
    assert_eq!(
        e.ingress(&remote, 0),
        Disposition::Dropped(Drop::Ipv4Destination)
    );
    let group_ip = udp_frame(
        OUR_MAC,
        PEER_MAC,
        PEER_IP,
        [224, 0, 0, 251],
        5353,
        7002,
        b"x",
    );
    assert_eq!(
        e.ingress(&group_ip, 0),
        Disposition::Dropped(Drop::Ipv4Destination)
    );
    assert!(drain(&mut e).is_empty(), "no ICMP for any of these");
}

#[test]
fn source_checks() {
    let mut e = resolved_engine();
    e.udp_open(7002, PEER_IP, 5353).unwrap();
    for source in [
        OUR_IP,
        [0; 4],
        [127, 0, 0, 1],
        [255; 4],
        [198, 51, 100, 255],
        [230, 0, 0, 1],
    ] {
        let frame = udp_frame(OUR_MAC, PEER_MAC, source, OUR_IP, 5353, 7002, b"x");
        assert_eq!(
            e.ingress(&frame, 0),
            Disposition::Dropped(Drop::Ipv4Source),
            "{source:?}"
        );
    }
    let looped = udp_frame(OUR_MAC, OUR_MAC, PEER_IP, OUR_IP, 5353, 7002, b"x");
    assert_eq!(
        e.ingress(&looped, 0),
        Disposition::Dropped(Drop::LinkSource)
    );
    let group_source = udp_frame(
        OUR_MAC,
        [3, 0, 0, 0, 0, 1],
        PEER_IP,
        OUR_IP,
        5353,
        7002,
        b"x",
    );
    assert_eq!(
        e.ingress(&group_source, 0),
        Disposition::Dropped(Drop::LinkSource)
    );
    assert!(drain(&mut e).is_empty());
}

#[test]
fn unicast_in_link_broadcast_dropped() {
    let mut e = resolved_engine();
    e.udp_open(7002, PEER_IP, 5353).unwrap();
    let frame = udp_frame([0xff; 6], PEER_MAC, PEER_IP, OUR_IP, 5353, 7002, b"x");
    assert_eq!(
        e.ingress(&frame, 0),
        Disposition::Dropped(Drop::Ipv4LinkBroadcast)
    );
}

#[test]
fn broadcast_udp_never_answered_or_delivered() {
    let mut e = resolved_engine();
    e.udp_open(7002, PEER_IP, 5353).unwrap();
    for destination in [[255; 4], [198, 51, 100, 255]] {
        let bound = udp_frame([0xff; 6], PEER_MAC, PEER_IP, destination, 5353, 7002, b"x");
        assert_eq!(
            e.ingress(&bound, 0),
            Disposition::Dropped(Drop::UdpBroadcast)
        );
        let closed = udp_frame([0xff; 6], PEER_MAC, PEER_IP, destination, 5353, 9999, b"x");
        assert_eq!(
            e.ingress(&closed, 0),
            Disposition::Dropped(Drop::UdpNoEndpoint)
        );
    }
    assert!(
        drain(&mut e).is_empty(),
        "no port unreachable for broadcast"
    );
}

#[test]
fn echo_request_answered() {
    let mut e = resolved_engine();
    assert_eq!(
        e.ingress(&echo_request(OUR_IP, 0x1234, 7, b"absd ping"), 0),
        Disposition::Replied
    );
    let frames = drain(&mut e);
    assert_eq!(frames.len(), 1);
    let reply = &frames[0];
    assert_eq!(&reply[..6], &PEER_MAC);
    let ip = wire::parse_ipv4(&reply[14..]).unwrap();
    assert_eq!(
        (ip.source, ip.destination, ip.protocol),
        (OUR_IP, PEER_IP, 1)
    );
    let packet = smoltcp::wire::Icmpv4Packet::new_checked(ip.payload).unwrap();
    let repr = smoltcp::wire::Icmpv4Repr::parse(&packet, &Default::default()).unwrap();
    assert_eq!(
        repr,
        smoltcp::wire::Icmpv4Repr::EchoReply {
            ident: 0x1234,
            seq_no: 7,
            data: b"absd ping"
        }
    );
    assert_eq!(e.counters().echo_replies, 1);
}

#[test]
fn echo_to_broadcast_ignored() {
    let mut e = resolved_engine();
    let mut frame = echo_request([198, 51, 100, 255], 1, 1, b"x");
    frame[..6].copy_from_slice(&[0xff; 6]);
    assert_eq!(
        e.ingress(&frame, 0),
        Disposition::Dropped(Drop::IcmpBroadcast)
    );
    assert!(drain(&mut e).is_empty());
}

#[test]
fn echo_reply_unsolicited() {
    let mut e = resolved_engine();
    let mut frame = echo_request(OUR_IP, 1, 1, b"x");
    frame[34] = 0;
    frame[36..38].fill(0);
    let check = wire::checksum(&frame[34..]);
    frame[36..38].copy_from_slice(&check.to_be_bytes());
    assert_eq!(
        e.ingress(&frame, 0),
        Disposition::Dropped(Drop::IcmpUnsolicited)
    );
}

/// Parses an ICMP error we sent: (type, code, quoted bytes).
fn our_icmp_error(frame: &[u8]) -> (u8, u8, Vec<u8>) {
    let ip = wire::parse_ipv4(&frame[14..]).unwrap();
    assert_eq!((ip.source, ip.protocol), (OUR_IP, 1));
    let icmp = wire::parse_icmp(ip.payload).unwrap();
    (icmp.kind, icmp.code, icmp.body.to_vec())
}

#[test]
fn port_unreachable_quotes_header_and_eight_bytes() {
    let mut e = resolved_engine();
    let frame = from_peer(5353, 9999, b"no listener here");
    assert_eq!(
        e.ingress(&frame, 0),
        Disposition::Dropped(Drop::UdpNoEndpoint)
    );
    let frames = drain(&mut e);
    assert_eq!(frames.len(), 1);
    let (kind, code, quote) = our_icmp_error(&frames[0]);
    assert_eq!((kind, code), (3, 3));
    assert_eq!(quote, frame[14..14 + 28].to_vec());
    // smoltcp reads it as DstUnreachable(PortUnreachable). Its parser needs
    // the quoted datagram to be whole, so use one with no payload.
    e.ingress(&from_peer(5353, 9999, b""), 0);
    let frames = drain(&mut e);
    let ip = smoltcp::wire::Ipv4Packet::new_checked(&frames[0][14..]).unwrap();
    let icmp = smoltcp::wire::Icmpv4Packet::new_checked(ip.payload()).unwrap();
    assert!(matches!(
        smoltcp::wire::Icmpv4Repr::parse(&icmp, &Default::default()).unwrap(),
        smoltcp::wire::Icmpv4Repr::DstUnreachable {
            reason: smoltcp::wire::Icmpv4DstUnreachable::PortUnreachable,
            ..
        }
    ));
}

#[test]
fn protocol_unreachable_for_unsupported_protocol() {
    // TCP is served since N2; SCTP (132) stands for every other protocol.
    let mut e = resolved_engine();
    let mut frame = from_peer(5353, 22, b"");
    frame[23] = 132;
    fix_ip(&mut frame);
    assert_eq!(
        e.ingress(&frame, 0),
        Disposition::Dropped(Drop::ProtocolUnsupported)
    );
    let (kind, code, _) = our_icmp_error(&drain(&mut e)[0]);
    assert_eq!((kind, code), (3, 2));
}

#[test]
fn icmp_errors_rate_limited() {
    let mut e = resolved_engine();
    let burst = Limits::standard().icmp_error_burst as usize;
    for _ in 0..burst + 5 {
        e.ingress(&from_peer(5353, 9999, b"x"), 0);
    }
    assert_eq!(drain(&mut e).len(), burst);
    assert_eq!(e.counters().icmp_errors_limited, 5);
    e.ingress(&from_peer(5353, 9999, b"x"), 99);
    assert!(
        drain(&mut e).is_empty(),
        "no token before the refill period"
    );
    e.ingress(&from_peer(5353, 9999, b"x"), 100);
    assert_eq!(drain(&mut e).len(), 1, "one token per period");
}

#[test]
fn icmp_errors_never_answer_icmp_errors() {
    let mut e = resolved_engine();
    // An unmatched ICMP error is dropped silently.
    let quoted = from_peer(1, 2, b"12345678");
    let frame = icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &quoted[14..]);
    assert_eq!(
        e.ingress(&frame, 0),
        Disposition::Dropped(Drop::IcmpUnmatched)
    );
    assert!(drain(&mut e).is_empty());
}

#[test]
fn udp_delivery_and_exact_peer() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    assert_eq!(
        e.ingress(&from_peer(5353, 7002, b"answer"), 0),
        Disposition::Delivered
    );
    // Wrong source port, wrong source address (on-link host), spoofed MAC.
    assert_eq!(
        e.ingress(&from_peer(5354, 7002, b"spoof"), 0),
        Disposition::Dropped(Drop::UdpPeerMismatch)
    );
    let other = udp_frame(
        OUR_MAC,
        PEER_MAC,
        [198, 51, 100, 9],
        OUR_IP,
        5353,
        7002,
        b"spoof",
    );
    assert_eq!(
        e.ingress(&other, 0),
        Disposition::Dropped(Drop::UdpPeerMismatch)
    );
    let mut buffer = [0u8; 64];
    assert_eq!(e.udp_receive(h, &mut buffer), Ok(6));
    assert_eq!(&buffer[..6], b"answer");
    assert_eq!(e.udp_receive(h, &mut buffer), Err(UdpError::Again));
    assert!(drain(&mut e).is_empty(), "mismatches are silent");
}

#[test]
fn udp_queue_limit_and_too_small() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    for i in 0..6u8 {
        let expect = if i < 4 {
            Disposition::Delivered
        } else {
            Disposition::Dropped(Drop::UdpQueueFull)
        };
        assert_eq!(e.ingress(&from_peer(5353, 7002, &[i; 10]), 0), expect);
    }
    let mut small = [0u8; 9];
    assert_eq!(
        e.udp_receive(h, &mut small),
        Err(UdpError::TooSmall { needed: 10 })
    );
    let mut buffer = [0u8; 10];
    assert_eq!(e.udp_receive(h, &mut buffer), Ok(10));
    assert_eq!(buffer, [0; 10], "TooSmall did not consume");
}

#[test]
fn largest_datagram_and_oversize() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    let big = [0x5a; crate::MAX_DATAGRAM];
    e.udp_send(h, &big, 0).unwrap();
    let frame = drain(&mut e).pop().unwrap();
    assert_eq!(frame.len(), crate::FRAME_MAX);
    assert_eq!(smoltcp_udp(&frame).unwrap().4.len(), crate::MAX_DATAGRAM);
    assert_eq!(
        e.udp_send(h, &[0; crate::MAX_DATAGRAM + 1], 0),
        Err(UdpError::Oversize)
    );
    assert_eq!(
        e.ingress(&from_peer(5353, 7002, &big), 0),
        Disposition::Delivered
    );
    let mut jumbo = from_peer(5353, 7002, &big);
    jumbo.push(0);
    assert_eq!(e.ingress(&jumbo, 0), Disposition::Dropped(Drop::Oversize));
}

#[test]
fn udp_endpoint_table_bounds_and_generations() {
    let mut e = resolved_engine();
    assert_eq!(e.udp_open(1023, PEER_IP, 53), Err(UdpError::Denied));
    assert_eq!(e.udp_open(7000, PEER_IP, 0), Err(UdpError::Denied));
    assert_eq!(
        e.udp_open(7000, [198, 51, 100, 255], 53),
        Err(UdpError::Denied)
    );
    let handles: Vec<_> = (0..8)
        .map(|i| e.udp_open(7000 + i, PEER_IP, 53).unwrap())
        .collect();
    assert_eq!(e.udp_open(7100, PEER_IP, 53), Err(UdpError::Exhausted));
    assert_eq!(e.udp_open(7000, PEER_IP, 54), Err(UdpError::InUse));
    e.udp_close(handles[3]).unwrap();
    assert_eq!(e.udp_close(handles[3]), Err(UdpError::Stale));
    let reused = e.udp_open(7100, PEER_IP, 53).unwrap();
    assert_eq!(reused.slot(), handles[3].slot());
    assert_eq!(
        e.udp_send(handles[3], b"x", 0),
        Err(UdpError::Stale),
        "old handle never revives"
    );
    assert!(e.udp_send(reused, b"x", 0).is_ok());
}

#[test]
fn closed_port_after_close_gets_port_unreachable() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    e.ingress(&from_peer(5353, 7002, b"x"), 0);
    e.udp_close(h).unwrap();
    assert_eq!(
        e.ingress(&from_peer(5353, 7002, b"x"), 0),
        Disposition::Dropped(Drop::UdpNoEndpoint)
    );
}

/// Sends one datagram and returns the frame that left (its first 28 IP
/// bytes are what an ICMP error about it quotes).
fn sent_quote(e: &mut Engine, h: crate::UdpHandle, now: u64) -> Vec<u8> {
    e.udp_send(h, b"question", now).unwrap();
    let frame = drain(e).pop().unwrap();
    // The adapter reports the link's acceptance; matching starts here.
    e.submitted(&frame, now);
    frame
}

fn quote_of(frame: &[u8]) -> Vec<u8> {
    frame[14..14 + 28].to_vec()
}

#[test]
fn icmp_feedback_matched_to_recent_datagram() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    let mut quote = quote_of(&sent_quote(&mut e, h, 100));
    // A router rewrites TTL and the header checksum; still matched.
    quote[8] = 1;
    quote[10] ^= 0xff;
    let frame = icmp_error(GATEWAY_IP, GATEWAY_MAC, 3, 3, [0; 4], &quote);
    assert_eq!(e.ingress(&frame, 200), Disposition::Consumed);
    assert_eq!(
        e.udp_feedback(h, 300),
        Ok(Some(IcmpReport::DestinationUnreachable { code: 3 }))
    );
    assert_eq!(e.udp_feedback(h, 300), Ok(None), "taken once");
    // The quote is spent: a duplicated or replayed error is not reported again.
    assert_eq!(
        e.ingress(&frame, 300),
        Disposition::Dropped(Drop::IcmpUnmatched)
    );
    // Time exceeded and fragmentation needed carry their details.
    let quote = quote_of(&sent_quote(&mut e, h, 300));
    e.ingress(
        &icmp_error(GATEWAY_IP, GATEWAY_MAC, 11, 0, [0; 4], &quote),
        300,
    );
    assert_eq!(
        e.udp_feedback(h, 300),
        Ok(Some(IcmpReport::TimeExceeded { code: 0 }))
    );
    let quote = quote_of(&sent_quote(&mut e, h, 300));
    // Advice not below the quoted datagram's own length (36) is no advice;
    // a real smaller-MTU report on a larger datagram is reported.
    let frame = icmp_error(GATEWAY_IP, GATEWAY_MAC, 3, 4, [0, 0, 0x05, 0x78], &quote);
    assert_eq!(
        e.ingress(&frame, 300),
        Disposition::Dropped(Drop::IcmpUnsupported)
    );
    e.udp_send(h, &[0; 1450], 300).unwrap();
    let big = drain(&mut e).pop().unwrap();
    e.submitted(&big, 300);
    let frame = icmp_error(
        GATEWAY_IP,
        GATEWAY_MAC,
        3,
        4,
        [0, 0, 0x05, 0x78],
        &quote_of(&big),
    );
    assert_eq!(e.ingress(&frame, 300), Disposition::Consumed);
    assert_eq!(
        e.udp_feedback(h, 300),
        Ok(Some(IcmpReport::FragmentationNeeded { mtu: 1400 }))
    );
}

#[test]
fn icmp_feedback_only_for_datagrams_that_left() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    e.udp_send(h, b"question", 100).unwrap();
    let frame = drain(&mut e).pop().unwrap();
    // Not reported to the adapter as sent (held, refused or flushed).
    let error = icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &quote_of(&frame));
    assert_eq!(
        e.ingress(&error, 150),
        Disposition::Dropped(Drop::IcmpUnmatched)
    );
    // Time is counted from the link's acceptance, not the enqueue.
    e.submitted(&frame, 2000);
    assert_eq!(e.ingress(&error, 2900), Disposition::Consumed);
}

#[test]
fn icmp_feedback_refusals() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    let quote = quote_of(&sent_quote(&mut e, h, 100));
    // A different identification (another packet) is not ours.
    let mut other = quote.clone();
    other[5] ^= 1;
    assert_eq!(
        e.ingress(&icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &other), 200),
        Disposition::Dropped(Drop::IcmpUnmatched)
    );
    // Spoofed port quote.
    let mut port = quote.clone();
    port[22] ^= 1;
    assert_eq!(
        e.ingress(&icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &port), 200),
        Disposition::Dropped(Drop::IcmpUnmatched)
    );
    // Too short a quote.
    assert_eq!(
        e.ingress(
            &icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &quote[..27]),
            200
        ),
        Disposition::Dropped(Drop::IcmpUnmatched)
    );
    // Unsupported codes and MTUs.
    for (kind, code, rest) in [(11, 2, [0; 4]), (3, 4, [0, 0, 0x01, 0x00]), (5, 0, [0; 4])] {
        assert_eq!(
            e.ingress(
                &icmp_error(PEER_IP, PEER_MAC, kind, code, rest, &quote),
                200
            ),
            Disposition::Dropped(Drop::IcmpUnsupported)
        );
    }
    // Matched but read late: expired.
    assert_eq!(
        e.ingress(&icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &quote), 1100),
        Disposition::Consumed
    );
    assert_eq!(e.udp_feedback(h, 2101), Ok(None));
    // Outside the feedback window.
    let quote = quote_of(&sent_quote(&mut e, h, 2200));
    assert_eq!(
        e.ingress(&icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &quote), 3201),
        Disposition::Dropped(Drop::IcmpUnmatched)
    );
    // A clock that runs backwards clears the matching memory.
    let quote = quote_of(&sent_quote(&mut e, h, 4000));
    assert_eq!(
        e.ingress(&icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &quote), 3999),
        Disposition::Dropped(Drop::IcmpUnmatched)
    );
    assert_eq!(e.counters().clock_rewinds, 1);
}

#[test]
fn replies_never_create_arp_state() {
    let mut e = engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    // Echo requests and closed-port datagrams from unresolved spoofed
    // sources: no reply, no entry, no held frame.
    for last in 10..60u8 {
        let source = [198, 51, 100, last];
        let mut ping = echo_request(OUR_IP, 1, 1, b"x");
        ping[26..30].copy_from_slice(&source);
        fix_ip(&mut ping);
        assert_eq!(
            e.ingress(&ping, 0),
            Disposition::Dropped(Drop::ReplyUnresolved)
        );
        let closed = udp_frame(OUR_MAC, PEER_MAC, source, OUR_IP, 1, 9999, b"x");
        assert_eq!(
            e.ingress(&closed, 0),
            Disposition::Dropped(Drop::UdpNoEndpoint)
        );
    }
    assert_eq!((e.arp_entries(), e.arp_queued(), e.tx_queued()), (0, 0, 0));
    // The endpoint's own send still resolves and is held.
    e.udp_send(h, b"q", 0).unwrap();
    assert_eq!(e.arp_queued(), 1);
}

#[test]
fn arp_flood_cannot_evict_own_entries() {
    let mut e = engine();
    let h = e.udp_open(7002, REMOTE_IP, 53).unwrap();
    e.udp_send(h, b"q", 0).unwrap();
    drain(&mut e);
    e.ingress(&arp_reply(GATEWAY_MAC, GATEWAY_IP), 1);
    assert_eq!(&drain(&mut e)[0][..6], &GATEWAY_MAC);
    for i in 0..300u32 {
        let ip = [198, 51, 100, 2 + (i % 250) as u8 + 1];
        if ip == GATEWAY_IP {
            continue;
        }
        e.ingress(
            &arp_request([2, 1, 0, 0, (i >> 8) as u8, i as u8], ip, OUR_IP),
            2 + u64::from(i),
        );
        drain(&mut e);
    }
    e.udp_send(h, b"q", 400).unwrap();
    let frames = drain(&mut e);
    assert_eq!(frames.len(), 1);
    assert_eq!(
        &frames[0][..6],
        &GATEWAY_MAC,
        "gateway entry survived the flood"
    );
}

#[test]
fn gateway_route_uses_gateway_mac() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, REMOTE_IP, 53).unwrap();
    e.udp_send(h, b"q", 0).unwrap();
    let frame = drain(&mut e).pop().unwrap();
    assert_eq!(&frame[..6], &GATEWAY_MAC);
    assert_eq!(smoltcp_udp(&frame).unwrap().1, REMOTE_IP);
    // An answer from the remote host arrives through the gateway's MAC.
    let answer = udp_frame(OUR_MAC, GATEWAY_MAC, REMOTE_IP, OUR_IP, 53, 7002, b"a");
    assert_eq!(e.ingress(&answer, 1), Disposition::Delivered);
}

#[test]
fn link_down_flushes_arp_and_queues() {
    let mut e = engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    e.udp_send(h, b"q", 0).unwrap();
    assert_eq!(e.tx_queued(), 1);
    e.link_down();
    assert_eq!((e.tx_queued(), e.arp_queued(), e.arp_entries()), (0, 0, 0));
    assert_eq!(e.counters().arp_abandoned, 2);
    assert_eq!(e.poll_at(), None);
}

#[test]
fn tx_queue_bound() {
    let mut limits = Limits::standard();
    limits.tx_queue = 2;
    let mut e = Engine::new(config(), limits, crate::Secret::from_test_seed(0), 0).unwrap();
    for (mac, ip) in [
        (PEER_MAC, PEER_IP),
        (GATEWAY_MAC, GATEWAY_IP),
        ([2, 5, 5, 5, 5, 5], [198, 51, 100, 5]),
    ] {
        e.ingress(&arp_request(mac, ip, OUR_IP), 0);
    }
    assert_eq!(e.tx_queued(), 2);
    assert_eq!(e.counters().drop_count(Drop::TxQueueFull), 1);
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    assert_eq!(e.udp_send(h, b"x", 0), Err(UdpError::Exhausted));
}

#[test]
fn unsupported_ethertypes() {
    let mut e = engine();
    for ethertype in [[0x81, 0x00], [0x88, 0xcc], [0x00, 0x2e]] {
        let mut frame = from_peer(1, 2, b"");
        frame[12..14].copy_from_slice(&ethertype);
        assert_eq!(e.ingress(&frame, 0), Disposition::Dropped(Drop::EtherType));
    }
    // IPv6 before `configure_ipv6` (N3): refused under its own reason.
    let mut frame = from_peer(1, 2, b"");
    frame[12..14].copy_from_slice(&[0x86, 0xdd]);
    assert_eq!(e.ingress(&frame, 0), Disposition::Dropped(Drop::Ipv6Unconfigured));
}

#[test]
fn identification_follows_seed_and_increments() {
    let mut a = Engine::new(config(), Limits::standard(), crate::Secret::from_test_seed(7), 0).unwrap();
    let mut b = Engine::new(config(), Limits::standard(), crate::Secret::from_test_seed(7), 0).unwrap();
    for e in [&mut a, &mut b] {
        e.ingress(&arp_request(PEER_MAC, PEER_IP, OUR_IP), 0);
        drain(e);
    }
    let ha = a.udp_open(7002, PEER_IP, 53).unwrap();
    let hb = b.udp_open(7002, PEER_IP, 53).unwrap();
    for _ in 0..3 {
        a.udp_send(ha, b"x", 0).unwrap();
        b.udp_send(hb, b"x", 0).unwrap();
    }
    let fa = drain(&mut a);
    assert_eq!(fa, drain(&mut b), "same seed, same bytes");
    let ids: Vec<u16> = fa
        .iter()
        .map(|f| u16::from_be_bytes([f[18], f[19]]))
        .collect();
    assert_eq!(
        ids,
        [ids[0], ids[0].wrapping_add(1), ids[0].wrapping_add(2)]
    );
}

#[test]
fn udp_close_purges_only_the_spent_generation_before_and_after_resolution() {
    let mut e = engine();
    let old = e.udp_open(7000, PEER_IP, 53).unwrap();
    let other = e.udp_open(7001, PEER_IP, 53).unwrap();
    e.udp_send(old, b"old", 0).unwrap();
    e.udp_send(other, b"live", 0).unwrap();
    assert_eq!(drain(&mut e).len(), 1); // ARP request
    e.udp_close(old).unwrap();
    assert_eq!(e.arp_queued(), 1);
    let new = e.udp_open(7000, PEER_IP, 53).unwrap();
    e.udp_send(new, b"new", 1).unwrap();
    assert_eq!(e.udp_close(old), Err(UdpError::Stale));
    e.ingress(&arp_reply(PEER_MAC, PEER_IP), 2);
    assert_eq!(e.arp_queued(), 0);
    let sent = drain(&mut e);
    assert_eq!(sent.len(), 2);
    assert!(sent[0].ends_with(b"live") && sent[1].ends_with(b"new"));
    e.udp_send(other, b"still-live", 3).unwrap();
    e.udp_send(new, b"cancel", 3).unwrap();
    e.udp_close(new).unwrap();
    let sent = drain(&mut e);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].ends_with(b"still-live"));
}

#[test]
fn udp_close_after_arp_resolution_before_drain() {
    let mut e = engine();
    let old = e.udp_open(7000, PEER_IP, 53).unwrap();
    e.udp_send(old, b"cancel", 0).unwrap();
    drain(&mut e);
    e.ingress(&arp_reply(PEER_MAC, PEER_IP), 1);
    assert_eq!(e.tx_queued(), 1);
    e.udp_close(old).unwrap();
    assert!(drain(&mut e).is_empty());
}

#[test]
fn aggregate_neighbor_pressure_does_not_admit_a_third_packet() {
    let mut limits = Limits::standard();
    limits.arp_queue_total = 2;
    limits.arp_queue_per_entry = 2;
    let mut e = Engine::new(config(), limits, crate::Secret::from_test_seed(0), 0).unwrap();
    let first = e.udp_open(7000, [198, 51, 100, 10], 53).unwrap();
    let second = e.udp_open(7001, [198, 51, 100, 11], 53).unwrap();
    e.udp_send(first, b"a", 0).unwrap();
    e.udp_send(second, b"b", 0).unwrap();
    assert_eq!(e.udp_send(second, b"c", 0), Err(UdpError::Again));
    assert_eq!(e.arp_queued(), 2);
    e.udp_close(first).unwrap();
    e.udp_send(second, b"c", 1).unwrap();
    assert_eq!(e.arp_queued(), 2);
}

#[test]
fn path_mtu_only_limits_the_matched_grant_for_one_bounded_episode() {
    let mut e = resolved_engine();
    let h = e.udp_open(7002, PEER_IP, 5353).unwrap();
    let other = e.udp_open(7003, PEER_IP, 5353).unwrap();
    let advice = |e: &mut Engine, now, mtu: u16, size| {
        e.udp_send(h, &std::vec![0; size], now).unwrap();
        let big = drain(e).pop().unwrap();
        e.submitted(&big, now);
        let [hi, lo] = mtu.to_be_bytes();
        let frame = icmp_error(GATEWAY_IP, GATEWAY_MAC, 3, 4, [0, 0, hi, lo], &quote_of(&big));
        assert_eq!(e.ingress(&frame, now), Disposition::Consumed);
    };
    advice(&mut e, 100, 900, 1000);
    assert_eq!(e.udp_send(h, &[0; 873], 101), Err(UdpError::PathMtu { maximum: 872 }));
    advice(&mut e, 2000, 576, 872);
    assert_eq!(e.udp_feedback(h, 2000), Ok(Some(IcmpReport::FragmentationNeeded { mtu: 576 })));
    e.udp_close(other).unwrap();
    assert_eq!(e.udp_send(other, b"stale", 0), Err(UdpError::Stale));
    let other = e.udp_open(7003, PEER_IP, 5353).unwrap();
    let end = 100 + absd_net::icmp::CEILING_MS;
    assert_eq!(e.udp_send(h, &[0; 549], end - 1), Err(UdpError::PathMtu { maximum: 548 }));
    assert!(drain(&mut e).is_empty());
    e.udp_send(other, &[0; 1000], end - 1).unwrap();
    e.udp_send(h, &[0; 548], end - 1).unwrap();
    e.udp_send(h, &[0; 1000], end).unwrap();
    drain(&mut e);
    advice(&mut e, end + 1, 576, 1000);
    e.udp_send(h, &[0; 549], end).unwrap(); // clock rewind
    e.ingress(&arp_reply(PEER_MAC, PEER_IP), end + 1);
    drain(&mut e);
    advice(&mut e, end + 2, 576, 1000);
    e.udp_close(h).unwrap();
    let fresh = e.udp_open(7002, PEER_IP, 5353).unwrap();
    e.udp_send(fresh, &[0; 549], end + 3).unwrap();
}

#[test]
fn neighbor_probe_is_one_shot_on_link_and_conveys_no_application_data() {
    let mut e = engine();
    assert!(!e.probe_neighbor(REMOTE_IP, 1, 2001));
    assert!(!e.probe_neighbor(OUR_IP, 1, 2001));
    assert!(!e.probe_neighbor(PEER_IP, 1, 1));
    assert!(e.probe_neighbor(PEER_IP, 1, 2001));
    assert!(!e.probe_neighbor(PEER_IP, 1, 2001));
    let frames = drain(&mut e);
    assert_eq!(frames.len(), 1);
    assert_eq!(arp_of(&frames[0]).target_ip, PEER_IP);
    assert_eq!(e.arp_queued(), 0);
    e.tick(1001);
    assert!(drain(&mut e).is_empty());
    assert!(!e.neighbor_matches(PEER_IP, PEER_MAC, 1001));
    assert_eq!(e.ingress(&arp_reply(PEER_MAC, PEER_IP), 1002), Disposition::Consumed);
    assert!(e.neighbor_matches(PEER_IP, PEER_MAC, 1002));
    assert_eq!(e.udp_open_count(), 0);
    assert!(drain(&mut e).is_empty());
    let mut expired = engine();
    assert!(expired.probe_neighbor(PEER_IP, 1, 2001));
    drain(&mut expired);
    expired.tick(2001);
    assert_eq!(expired.arp_entries(), 0);
    assert!(drain(&mut expired).is_empty());
}
