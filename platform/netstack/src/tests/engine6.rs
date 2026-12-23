//! The engine's IPv6 (N3): DAD, ND, ICMPv6 and UDP, each frame it emits
//! read back by smoltcp, each refusal under its named reason.

use std::vec;
use std::vec::Vec;

use smoltcp::wire::{Icmpv6Repr, Ipv6Address, NdiscRepr, NdiscRouterFlags};

use super::support::{OUR_MAC, PEER_MAC, engine};
use super::support6::*;
use crate::engine::{DAD_MS, MAX_DATAGRAM6};
use crate::wire6::{multicast_mac, solicited_node};
use crate::{AddressState, Disposition, Drop, Ipv6Config, Ipv6Error, Report6, UdpError};

#[test]
fn configuration_follows_the_reference_rule() {
    let mut e = engine();
    for bad in [
        Ipv6Config { scope: 0, ..config6() },
        Ipv6Config { prefix_len: 0, ..config6() },
        Ipv6Config { prefix_len: 129, ..config6() },
        Ipv6Config { address: [0; 16], ..config6() },
        Ipv6Config { address: ALL_NODES, ..config6() },
        Ipv6Config { address: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], ..config6() },
        Ipv6Config { address: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1], ..config6() },
        Ipv6Config { address: [0xfe, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], ..config6() },
    ] {
        assert_eq!(e.configure_ipv6(bad, 0), Err(Ipv6Error::Denied), "{bad:?}");
    }
    assert_eq!(e.ipv6_config(), None);
    e.configure_ipv6(config6(), 0).unwrap();
    assert_eq!(e.configure_ipv6(config6(), 0), Err(Ipv6Error::InUse));
    assert_eq!(e.ipv6_state(), Some(AddressState::Tentative));
}

#[test]
fn dad_probes_once_then_the_address_is_preferred() {
    let mut e = engine();
    e.configure_ipv6(config6(), 100).unwrap();
    let probe = drain6(&mut e);
    assert_eq!(
        probe,
        vec![Seen6 {
            destination_mac: multicast_mac(solicited_node(OUR6)),
            source: [0; 16],
            destination: solicited_node(OUR6),
            hop: 255,
            body: Body6::Ns { target: OUR6, option: None },
        }]
    );
    assert_eq!(e.poll_at(), Some(100 + DAD_MS));
    // Tentative: nothing is sent from the address and only ND is used.
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    assert_eq!(e.udp6_send(h, b"x", 200), Err(UdpError::Again));
    let echo = icmp6_frame(PEER_MAC, PEER6, OUR6, 64, &Icmpv6Repr::EchoRequest { ident: 1, seq_no: 1, data: b"x" });
    assert_eq!(e.ingress(&echo, 300), Disposition::Dropped(Drop::Ipv6Tentative));
    assert_eq!(e.ingress(&udp6_from_peer(5353, 7000, b"x"), 300), Disposition::Dropped(Drop::Ipv6Tentative));
    // RFC 4862 5.4.3: a unicast-sourced NS for the tentative address is
    // silently ignored.
    let solicit = ns(PEER_MAC, PEER6, solicited_node(OUR6), OUR6, Some(PEER_MAC));
    assert_eq!(e.ingress(&solicit, 400), Disposition::Dropped(Drop::Ipv6Tentative));
    assert!(drain6(&mut e).is_empty());
    e.tick(100 + DAD_MS - 1);
    assert_eq!(e.ipv6_state(), Some(AddressState::Tentative));
    e.tick(100 + DAD_MS);
    assert_eq!(e.ipv6_state(), Some(AddressState::Preferred));
    assert_eq!(e.counters().nd_solicits, 1);
}

#[test]
fn dad_conflicts_make_the_address_duplicate() {
    // Another node's DAD probe for the same address.
    let mut e = engine();
    e.configure_ipv6(config6(), 0).unwrap();
    let probe = ns(OTHER_MAC, [0; 16], solicited_node(OUR6), OUR6, None);
    assert_eq!(e.ingress(&probe, 10), Disposition::Dropped(Drop::NdConflict));
    assert_eq!(e.ipv6_state(), Some(AddressState::Duplicate));
    e.tick(DAD_MS * 5);
    assert_eq!(e.ipv6_state(), Some(AddressState::Duplicate));
    assert_eq!(e.counters().dad_conflicts, 1);
    assert_eq!(e.counters().last_conflict, Some(OTHER_MAC));
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    assert_eq!(e.udp6_send(h, b"x", DAD_MS * 5), Err(UdpError::Again));
    // An advertisement of the address by its holder.
    let mut e = engine();
    e.configure_ipv6(config6(), 0).unwrap();
    let claim = na(OTHER_MAC, OUR6, ALL_NODES, OUR6, false, true, Some(OTHER_MAC));
    assert_eq!(e.ingress(&claim, 10), Disposition::Dropped(Drop::NdConflict));
    assert_eq!(e.ipv6_state(), Some(AddressState::Duplicate));
}

#[test]
fn a_preferred_address_is_defended_not_given_up() {
    let mut e = engine6();
    let probe = ns(OTHER_MAC, [0; 16], solicited_node(OUR6), OUR6, None);
    assert_eq!(e.ingress(&probe, DAD_MS + 1), Disposition::Replied);
    assert_eq!(e.ipv6_state(), Some(AddressState::Preferred));
    assert_eq!(
        drain6(&mut e),
        vec![Seen6 {
            destination_mac: multicast_mac(ALL_NODES),
            source: OUR6,
            destination: ALL_NODES,
            hop: 255,
            body: Body6::Na { target: OUR6, solicited: false, override_flag: true, router: false, option: Some(OUR_MAC) },
        }]
    );
    // A later advertisement of our address is counted, never adopted.
    let claim = na(OTHER_MAC, OUR6, ALL_NODES, OUR6, false, true, Some(OTHER_MAC));
    assert_eq!(e.ingress(&claim, DAD_MS + 2), Disposition::Dropped(Drop::NdConflict));
    assert_eq!(e.ipv6_state(), Some(AddressState::Preferred));
}

#[test]
fn solicitation_for_us_is_answered_and_learned() {
    let mut e = engine6();
    let now = DAD_MS + 5;
    for (source, destination) in [(PEER6, solicited_node(OUR6)), (PEER_LL, solicited_node(OUR6)), (PEER6, OUR6)] {
        let solicit = ns(PEER_MAC, source, destination, OUR6, Some(PEER_MAC));
        assert_eq!(e.ingress(&solicit, now), Disposition::Replied, "{source:02x?}");
        assert_eq!(
            drain6(&mut e),
            vec![Seen6 {
                destination_mac: PEER_MAC,
                source: OUR6,
                destination: source,
                hop: 255,
                body: Body6::Na { target: OUR6, solicited: true, override_flag: true, router: false, option: Some(OUR_MAC) },
            }]
        );
    }
    assert_eq!(e.nd_entries(), 2);
    // Without the option, answered only to a cached neighbor.
    let solicit = ns(PEER_MAC, PEER6, OUR6, OUR6, None);
    assert_eq!(e.ingress(&solicit, now), Disposition::Replied);
    let solicit = ns(OTHER_MAC, OTHER6, OUR6, OUR6, None);
    assert_eq!(e.ingress(&solicit, now), Disposition::Dropped(Drop::ReplyUnresolved));
}

#[test]
fn solicitations_failing_validation_are_refused() {
    let mut e = engine6();
    let now = DAD_MS + 5;
    let cases: Vec<(&str, Vec<u8>, Drop)> = vec![
        ("not our target", ns(PEER_MAC, PEER6, solicited_node(OTHER6), OTHER6, Some(PEER_MAC)), Drop::Ipv6Destination),
        ("not our target, our group", ns(PEER_MAC, PEER6, OUR6, OTHER6, Some(PEER_MAC)), Drop::NdNotForUs),
        ("off-link source", ns(PEER_MAC, OFF6, solicited_node(OUR6), OUR6, Some(PEER_MAC)), Drop::NdOffLink),
        ("option not the sender", ns(PEER_MAC, PEER6, solicited_node(OUR6), OUR6, Some(OTHER_MAC)), Drop::NdInvalid),
        ("dad probe with option", ns(PEER_MAC, [0; 16], solicited_node(OUR6), OUR6, Some(PEER_MAC)), Drop::NdInvalid),
        ("dad probe to unicast", ns(PEER_MAC, [0; 16], OUR6, OUR6, None), Drop::NdInvalid),
        (
            "hop limit 254",
            icmp6_frame(PEER_MAC, PEER6, solicited_node(OUR6), 254, &Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
                target_addr: Ipv6Address::from(OUR6),
                lladdr: None,
            })),
            Drop::NdInvalid,
        ),
    ];
    for (label, frame, reason) in cases {
        assert_eq!(e.ingress(&frame, now), Disposition::Dropped(reason), "{label}");
    }
    assert!(drain6(&mut e).is_empty());
    assert_eq!(e.nd_entries(), 0);
    // The group's address in a unicast MAC, or the wrong group MAC.
    let mut frame = ns(PEER_MAC, PEER6, solicited_node(OUR6), OUR6, Some(PEER_MAC));
    frame[..6].copy_from_slice(&OUR_MAC);
    assert_eq!(e.ingress(&frame, now), Disposition::Dropped(Drop::Ipv6Destination));
    frame[..6].copy_from_slice(&multicast_mac(ALL_NODES));
    assert_eq!(e.ingress(&frame, now), Disposition::Dropped(Drop::Ipv6Destination));
}

#[test]
fn outbound_datagram_waits_for_nd_then_flows() {
    let mut e = engine6();
    let now = DAD_MS + 10;
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    e.udp6_send(h, b"query", now).unwrap();
    assert_eq!(
        drain6(&mut e),
        vec![Seen6 {
            destination_mac: multicast_mac(solicited_node(PEER6)),
            source: OUR6,
            destination: solicited_node(PEER6),
            hop: 255,
            body: Body6::Ns { target: PEER6, option: Some(OUR_MAC) },
        }]
    );
    // Retries are bounded by the ARP limits, then the frame is abandoned.
    let advert = na(PEER_MAC, PEER6, OUR6, PEER6, true, true, Some(PEER_MAC));
    assert_eq!(e.ingress(&advert, now + 1), Disposition::Consumed);
    assert_eq!(
        drain6(&mut e),
        vec![Seen6 {
            destination_mac: PEER_MAC,
            source: OUR6,
            destination: PEER6,
            hop: 64,
            body: Body6::Udp { source_port: 7000, destination_port: 5353, payload: b"query".to_vec() },
        }]
    );
    e.udp6_send(h, b"again", now + 2).unwrap();
    assert!(matches!(drain6(&mut e)[0].body, Body6::Udp { .. }));
}

#[test]
fn resolution_retries_are_bounded() {
    let mut e = engine6();
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    let start = DAD_MS;
    e.udp6_send(h, b"x", start).unwrap();
    let mut solicits = drain6(&mut e).len();
    let mut now = start;
    while let Some(at) = e.poll_at() {
        now = at.max(now + 1);
        e.tick(now);
        solicits += drain6(&mut e).len();
        assert!(now < start + 60_000, "resolution never gave up");
    }
    assert_eq!(solicits, usize::from(crate::Limits::standard().arp_attempts));
    assert_eq!(e.nd_entries(), 0);
    assert_eq!(e.counters().arp_abandoned, 1);
}

#[test]
fn advertisements_never_create_or_poison_entries() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    // Unsolicited, no entry: nothing is created.
    let advert = na(PEER_MAC, PEER6, OUR6, PEER6, true, true, Some(PEER_MAC));
    assert_eq!(e.ingress(&advert, now), Disposition::Dropped(Drop::NdUnsolicited));
    assert_eq!(e.nd_entries(), 0);
    let all = na(PEER_MAC, PEER6, ALL_NODES, PEER6, false, true, Some(PEER_MAC));
    assert_eq!(e.ingress(&all, now), Disposition::Dropped(Drop::NdUnsolicited));
    assert_eq!(e.nd_entries(), 0);
    // Learn the peer, then try to move it.
    learn_peer(&mut e, now);
    let refused: Vec<(&str, Vec<u8>, Drop)> = vec![
        ("unsolicited override", na(OTHER_MAC, PEER6, ALL_NODES, PEER6, false, true, Some(OTHER_MAC)), Drop::NdUnsolicited),
        ("solicited without override", na(OTHER_MAC, PEER6, OUR6, PEER6, true, false, Some(OTHER_MAC)), Drop::NdUnsolicited),
        ("proxy (target is not source)", na(OTHER_MAC, OTHER6, OUR6, PEER6, true, true, Some(OTHER_MAC)), Drop::NdInvalid),
        ("option not the sender", na(PEER_MAC, PEER6, OUR6, PEER6, true, true, Some(OTHER_MAC)), Drop::NdInvalid),
        ("off-link", na(OTHER_MAC, OFF6, OUR6, OFF6, true, true, Some(OTHER_MAC)), Drop::NdOffLink),
        ("solicited to multicast", na(OTHER_MAC, PEER6, ALL_NODES, PEER6, true, true, Some(OTHER_MAC)), Drop::NdInvalid),
    ];
    for (label, frame, reason) in refused {
        assert_eq!(e.ingress(&frame, now), Disposition::Dropped(reason), "{label}");
    }
    // Still the original MAC.
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    e.udp6_send(h, b"x", now).unwrap();
    assert_eq!(drain6(&mut e)[0].destination_mac, PEER_MAC);
    // A solicited, overriding answer from the sender itself does move it.
    let moved = na(OTHER_MAC, PEER6, OUR6, PEER6, true, true, Some(OTHER_MAC));
    assert_eq!(e.ingress(&moved, now), Disposition::Consumed);
    e.udp6_send(h, b"y", now).unwrap();
    assert_eq!(drain6(&mut e)[0].destination_mac, OTHER_MAC);
}

#[test]
fn echo_is_answered_to_unicast_from_known_neighbors_only() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    let echo = |destination| icmp6_frame(PEER_MAC, PEER6, destination, 64, &Icmpv6Repr::EchoRequest { ident: 7, seq_no: 9, data: b"ping" });
    assert_eq!(e.ingress(&echo(OUR6), now), Disposition::Dropped(Drop::ReplyUnresolved));
    learn_peer(&mut e, now);
    assert_eq!(e.ingress(&echo(OUR6), now), Disposition::Replied);
    assert_eq!(
        drain6(&mut e),
        vec![Seen6 {
            destination_mac: PEER_MAC,
            source: OUR6,
            destination: PEER6,
            hop: 64,
            body: Body6::EchoReply { ident: 7, seq_no: 9, data: b"ping".to_vec() },
        }]
    );
    assert_eq!(e.ingress(&echo(ALL_NODES), now), Disposition::Dropped(Drop::Icmpv6Multicast));
    let reply = icmp6_frame(PEER_MAC, PEER6, OUR6, 64, &Icmpv6Repr::EchoReply { ident: 7, seq_no: 9, data: b"x" });
    assert_eq!(e.ingress(&reply, now), Disposition::Dropped(Drop::IcmpUnsolicited));
    assert!(drain6(&mut e).is_empty());
}

#[test]
fn routers_and_redirects_are_refused() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    let rs = icmp6_frame(PEER_MAC, PEER_LL, ALL_NODES, 255, &Icmpv6Repr::Ndisc(NdiscRepr::RouterSolicit { lladdr: None }));
    let ra = icmp6_frame(
        PEER_MAC,
        PEER_LL,
        ALL_NODES,
        255,
        &Icmpv6Repr::Ndisc(NdiscRepr::RouterAdvert {
            hop_limit: 64,
            flags: NdiscRouterFlags::empty(),
            router_lifetime: smoltcp::time::Duration::from_secs(1800),
            reachable_time: smoltcp::time::Duration::from_millis(0),
            retrans_time: smoltcp::time::Duration::from_millis(0),
            lladdr: None,
            mtu: Some(1280),
            prefix_info: None,
        }),
    );
    let redirect = {
        // Type 137 to us, built raw: target and destination then nothing.
        let mut body = vec![137u8, 0, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&OTHER6);
        body.extend_from_slice(&PEER6);
        raw_icmp(PEER_LL, OUR6, 255, &body)
    };
    for frame in [rs, ra, redirect] {
        assert_eq!(e.ingress(&frame, now), Disposition::Dropped(Drop::Icmpv6Unsupported));
    }
    assert!(drain6(&mut e).is_empty());
    assert_eq!(e.nd_entries(), 0);
}

/// An ICMPv6 message with a correct checksum from raw bytes.
fn raw_icmp(source: [u8; 16], destination: [u8; 16], hop: u8, message: &[u8]) -> Vec<u8> {
    let mut ip = vec![0; 40 + message.len()];
    crate::wire6::write_ipv6(&mut ip, message.len(), 58, hop, source, destination);
    let (kind, code) = (message[0], message[1]);
    let rest: [u8; 4] = message[4..8].try_into().unwrap();
    crate::wire6::write_icmpv6(&mut ip[40..], source, destination, kind, code, rest, &message[8..]);
    ethernet6(mac_for(destination), PEER_MAC, &ip)
}

#[test]
fn extension_headers_are_refused_by_name_and_unanswered() {
    let mut e = engine6();
    learn_peer(&mut e, DAD_MS);
    for next in [0u8, 43, 44, 50, 51, 60, 135, 139, 140, 253, 254] {
        let mut frame = udp6_from_peer(5353, 7000, b"hello");
        frame[14 + 6] = next;
        assert_eq!(e.ingress(&frame, DAD_MS + 1), Disposition::Dropped(Drop::Ipv6Extension), "{next}");
    }
    assert!(drain6(&mut e).is_empty());
}

#[test]
fn unknown_next_header_gets_parameter_problem_to_unicast_only() {
    let mut e = engine6();
    learn_peer(&mut e, DAD_MS);
    let mut frame = udp6_from_peer(5353, 7000, b"hello");
    frame[14 + 6] = 132;
    assert_eq!(e.ingress(&frame, DAD_MS + 1), Disposition::Dropped(Drop::ProtocolUnsupported));
    let seen = drain6(&mut e);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body, Body6::Error { kind: 4, code: 1, rest: [0, 0, 0, 6], quote: frame[14..].to_vec() });
    let mut none = frame.clone();
    none[14 + 6] = 59;
    assert_eq!(e.ingress(&none, DAD_MS + 1), Disposition::Dropped(Drop::ProtocolUnsupported));
    assert!(drain6(&mut e).is_empty());
}

#[test]
fn sources_and_destinations_are_checked() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    learn_peer(&mut e, now);
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    let from = |source: [u8; 16], destination: [u8; 16]| ethernet6(mac_for(destination), PEER_MAC, &udp6_ip(source, destination, 5353, 7000, b"x"));
    let cases: Vec<(&str, Vec<u8>, Drop)> = vec![
        ("to another address", from(PEER6, OTHER6), Drop::Ipv6Destination),
        ("from ourselves", from(OUR6, OUR6), Drop::Ipv6Source),
        ("from multicast", from(ALL_NODES, OUR6), Drop::Ipv6Source),
        ("from unspecified", from([0; 16], OUR6), Drop::Ipv6Source),
        ("from loopback", from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], OUR6), Drop::Ipv6Source),
        ("to all-nodes", from(PEER6, ALL_NODES), Drop::UdpBroadcast),
        ("from a stranger", from(OTHER6, OUR6), Drop::UdpPeerMismatch),
    ];
    for (label, frame, reason) in cases {
        assert_eq!(e.ingress(&frame, now), Disposition::Dropped(reason), "{label}");
    }
    assert_eq!(e.udp6_pending(h), Ok(None));
    assert_eq!(e.ingress(&from(PEER6, OUR6), now), Disposition::Delivered);
    let mut buffer = [0u8; 8];
    assert_eq!(e.udp6_receive(h, &mut buffer), Ok(1));
}

#[test]
fn udp_contract_limits() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    for (port, peer, peer_port) in [(1023, PEER6, 53), (7000, PEER6, 0), (7000, OUR6, 53), (7000, OFF6, 53), (7000, ALL_NODES, 53), (7000, PEER_LL, 53)] {
        assert_eq!(e.udp6_open(port, peer, peer_port), Err(UdpError::Denied), "{port} {peer:02x?}");
    }
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    assert_eq!(e.udp6_open(7000, OTHER6, 5353), Err(UdpError::InUse));
    for port in 1..crate::Limits::standard().udp_endpoints as u16 {
        e.udp6_open(7000 + port, PEER6, 5353).unwrap();
    }
    assert_eq!(e.udp6_open(8000, PEER6, 5353), Err(UdpError::Exhausted));
    assert_eq!(e.udp6_send(h, &vec![0; MAX_DATAGRAM6 + 1], now), Err(UdpError::Oversize));
    // Mandatory checksum: zero is refused; corrupt is refused.
    learn_peer(&mut e, now);
    let mut zero = udp6_from_peer(5353, 7000, b"x");
    zero[14 + 46..14 + 48].fill(0);
    assert_eq!(e.ingress(&zero, now), Disposition::Dropped(Drop::UdpChecksum));
    let mut bad = udp6_from_peer(5353, 7000, b"x");
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(e.ingress(&bad, now), Disposition::Dropped(Drop::UdpChecksum));
    // Queue bound, oversize, TooSmall keeps the datagram.
    for _ in 0..crate::Limits::standard().udp_queue {
        assert_eq!(e.ingress(&udp6_from_peer(5353, 7000, b"abc"), now), Disposition::Delivered);
    }
    assert_eq!(e.ingress(&udp6_from_peer(5353, 7000, b"abc"), now), Disposition::Dropped(Drop::UdpQueueFull));
    let mut small = [0u8; 2];
    assert_eq!(e.udp6_receive(h, &mut small), Err(UdpError::TooSmall { needed: 3 }));
    assert_eq!(e.udp6_pending(h), Ok(Some(3)));
    e.udp6_close(h).unwrap();
    assert_eq!(e.udp6_pending(h), Err(UdpError::Stale));
    let big = udp6_from_peer(5353, 7001, &vec![1; MAX_DATAGRAM6 + 1]);
    assert_eq!(e.ingress(&big, now), Disposition::Dropped(Drop::Oversize));
}

#[test]
fn no_endpoint_gets_rate_limited_port_unreachable() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    learn_peer(&mut e, now);
    let frame = udp6_from_peer(5353, 9999, b"knock");
    assert_eq!(e.ingress(&frame, now), Disposition::Dropped(Drop::UdpNoEndpoint));
    let seen = drain6(&mut e);
    assert_eq!(seen[0].body, Body6::Error { kind: 1, code: 4, rest: [0; 4], quote: frame[14..].to_vec() });
    let burst = crate::Limits::standard().icmp_error_burst as usize;
    for _ in 0..burst * 3 {
        e.ingress(&frame, now);
    }
    assert_eq!(drain6(&mut e).len(), burst - 1);
    assert!(e.counters().icmp_errors_limited > 0);
}

/// Sends one datagram, reports its submission, and returns its exact IPv6
/// packet (what an error must quote).
fn sent_packet(e: &mut crate::Engine, h: crate::UdpHandle, payload: &[u8], now: u64) -> Vec<u8> {
    e.udp6_send(h, payload, now).unwrap();
    let frame = e.transmit().unwrap();
    e.submitted(&frame, now);
    frame[14..].to_vec()
}

fn error_from_peer(kind: u8, code: u8, rest: [u8; 4], quote: &[u8]) -> Vec<u8> {
    let mut message = vec![kind, code, 0, 0];
    message.extend_from_slice(&rest);
    message.extend_from_slice(quote);
    let mut frame = raw_icmp(PEER6, OUR6, 64, &message);
    frame[..6].copy_from_slice(&OUR_MAC);
    frame
}

#[test]
fn feedback_matches_exact_recent_quotes_once() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    learn_peer(&mut e, now);
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    let packet = sent_packet(&mut e, h, b"query", now);
    // An altered quote matches nothing.
    let mut altered = packet.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert_eq!(e.ingress(&error_from_peer(1, 4, [0; 4], &altered), now), Disposition::Dropped(Drop::Icmpv6Unmatched));
    // Undecodable: unreachable code 7, PTB with MTU 0, parameter problem.
    assert_eq!(e.ingress(&error_from_peer(1, 7, [0; 4], &packet), now), Disposition::Dropped(Drop::Icmpv6Unsupported));
    assert_eq!(e.ingress(&error_from_peer(2, 0, [0; 4], &packet), now), Disposition::Dropped(Drop::Icmpv6Unsupported));
    assert_eq!(e.ingress(&error_from_peer(4, 0, [0; 4], &packet), now), Disposition::Dropped(Drop::Icmpv6Unsupported));
    assert_eq!(e.udp6_feedback(h, now), Ok(None));
    // Packet too big is advice; a terminal unreachable replaces it.
    assert_eq!(e.ingress(&error_from_peer(2, 0, 1280u32.to_be_bytes(), &packet), now), Disposition::Consumed);
    let packet2 = sent_packet(&mut e, h, b"query2", now);
    assert_eq!(e.ingress(&error_from_peer(1, 4, [0; 4], &packet2), now + 1), Disposition::Consumed);
    assert_eq!(e.udp6_feedback(h, now + 1), Ok(Some(Report6 { kind: 1, code: 4, detail: 0 })));
    assert_eq!(e.udp6_feedback(h, now + 1), Ok(None));
    // Spent: the same quote again is unmatched.
    assert_eq!(e.ingress(&error_from_peer(1, 4, [0; 4], &packet2), now + 2), Disposition::Dropped(Drop::Icmpv6Unmatched));
    // Outside the window.
    let packet3 = sent_packet(&mut e, h, b"late", now + 10);
    let late = now + 10 + crate::Limits::standard().feedback_window_ms + 1;
    assert_eq!(e.ingress(&error_from_peer(3, 0, [0; 4], &packet3), late), Disposition::Dropped(Drop::Icmpv6Unmatched));
    // From another source than the peer.
    let packet4 = sent_packet(&mut e, h, b"other", late);
    let mut stranger = error_from_peer(1, 4, [0; 4], &packet4);
    stranger[14 + 8..14 + 24].copy_from_slice(&OTHER6);
    let message = stranger[14 + 40..].to_vec();
    let mut rebuilt = raw_icmp(OTHER6, OUR6, 64, &message);
    rebuilt[..6].copy_from_slice(&OUR_MAC);
    assert_eq!(e.ingress(&rebuilt, late), Disposition::Dropped(Drop::Icmpv6Unmatched));
}

#[test]
fn rewind_and_link_down_flush_neighbors_and_feedback() {
    let mut e = engine6();
    let now = DAD_MS + 100;
    learn_peer(&mut e, now);
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    let packet = sent_packet(&mut e, h, b"q", now);
    e.tick(now - 50);
    assert_eq!(e.nd_entries(), 0);
    learn_peer(&mut e, now - 50);
    assert_eq!(e.ingress(&error_from_peer(1, 4, [0; 4], &packet), now - 40), Disposition::Dropped(Drop::Icmpv6Unmatched));
    e.link_down();
    assert_eq!(e.nd_entries(), 0);
}

#[test]
fn a_flood_of_solicitations_stays_bounded() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    for i in 0..1000u16 {
        let mut source = PEER6;
        source[14..].copy_from_slice(&(i + 16).to_be_bytes());
        let mut mac = PEER_MAC;
        mac[4..].copy_from_slice(&i.to_be_bytes());
        e.ingress(&ns(mac, source, solicited_node(OUR6), OUR6, Some(mac)), now);
        while e.transmit().is_some() {}
    }
    assert!(e.nd_entries() <= crate::Limits::standard().arp_entries);
}

/// Kimi 17d37022 R1: an unsolicited NA (S=0, to all-nodes) must not resolve
/// a pending (INCOMPLETE) entry and release the queued frame to its MAC.
#[test]
fn an_unsolicited_advertisement_never_completes_a_pending_resolution() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    let h = e.udp6_open(7000, PEER6, 5353).unwrap();
    e.udp6_send(h, b"queued", now).unwrap();
    // Our NS went out; the datagram waits.
    assert!(drain6(&mut e).iter().all(|seen| matches!(seen.body, Body6::Ns { .. })));
    for (label, frame) in [
        ("S=0 to all-nodes", na(OTHER_MAC, PEER6, ALL_NODES, PEER6, false, true, Some(OTHER_MAC))),
        ("S=0 unicast", na(OTHER_MAC, PEER6, OUR6, PEER6, false, true, Some(OTHER_MAC))),
        ("S=0 without override", na(OTHER_MAC, PEER6, OUR6, PEER6, false, false, Some(OTHER_MAC))),
    ] {
        assert_eq!(e.ingress(&frame, now), Disposition::Dropped(Drop::NdUnsolicited), "{label}");
        assert!(drain6(&mut e).is_empty(), "{label}: nothing released");
    }
    // The solicited answer from the peer resolves it, to the peer's MAC.
    let answer = na(PEER_MAC, PEER6, OUR6, PEER6, true, true, Some(PEER_MAC));
    assert_eq!(e.ingress(&answer, now + 1), Disposition::Consumed);
    let sent = drain6(&mut e);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].destination_mac, PEER_MAC);
}

/// Kimi 17d37022 R2: only a fully valid NA for our tentative address fails
/// DAD; proxied, mislabelled or multicast-solicited ones are refused first.
#[test]
fn only_a_valid_advertisement_fails_dad() {
    let invalid: Vec<(&str, Vec<u8>, Drop)> = vec![
        ("proxy: source is another node", na(OTHER_MAC, OTHER6, ALL_NODES, OUR6, false, true, Some(OTHER_MAC)), Drop::NdInvalid),
        ("proxy: link-local source", na(OTHER_MAC, PEER_LL, ALL_NODES, OUR6, false, true, Some(OTHER_MAC)), Drop::NdInvalid),
        ("proxy: off-link source", na(OTHER_MAC, OFF6, ALL_NODES, OUR6, false, true, Some(OTHER_MAC)), Drop::NdInvalid),
        ("option not the sender", na(OTHER_MAC, OUR6, ALL_NODES, OUR6, false, true, Some(PEER_MAC)), Drop::NdInvalid),
        ("solicited to multicast", na(OTHER_MAC, OUR6, ALL_NODES, OUR6, true, true, Some(OTHER_MAC)), Drop::NdInvalid),
    ];
    for (label, frame, reason) in invalid {
        let mut e = engine();
        e.configure_ipv6(config6(), 0).unwrap();
        assert_eq!(e.ingress(&frame, 10), Disposition::Dropped(reason), "{label}");
        assert_eq!(e.ipv6_state(), Some(AddressState::Tentative), "{label}");
        assert_eq!(e.counters().dad_conflicts, 0, "{label}");
        e.tick(DAD_MS);
        assert_eq!(e.ipv6_state(), Some(AddressState::Preferred), "{label}");
    }
    // Valid claims, with and without the target link-layer option.
    for option in [Some(OTHER_MAC), None] {
        let mut e = engine();
        e.configure_ipv6(config6(), 0).unwrap();
        let claim = na(OTHER_MAC, OUR6, ALL_NODES, OUR6, false, true, option);
        assert_eq!(e.ingress(&claim, 10), Disposition::Dropped(Drop::NdConflict));
        assert_eq!(e.ipv6_state(), Some(AddressState::Duplicate));
    }
}

/// Every combination of NA fields against an independent statement of the
/// policy: which NAs fail DAD, and which resolve or move an entry (in each
/// neighbor state). The engine's verdict must be exactly the predicate's.
#[test]
fn advertisement_field_combinations_follow_the_policy() {
    const UNSPECIFIED: [u8; 16] = [0; 16];
    let sources = [PEER6, OTHER6, OUR6, OFF6, PEER_LL, UNSPECIFIED];
    let destinations = [OUR6, ALL_NODES, solicited_node(OUR6)];
    let targets = [PEER6, OUR6, OTHER6];
    let options = [None, Some(PEER_MAC), Some(OTHER_MAC)];
    let macs = [PEER_MAC, OTHER_MAC];
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Phase {
        Tentative,
        Incomplete,
        Known,
    }
    let mut checked = 0;
    for phase in [Phase::Tentative, Phase::Incomplete, Phase::Known] {
        for &source in &sources {
            for &destination in &destinations {
                for &target in &targets {
                    for solicited in [false, true] {
                        for override_flag in [false, true] {
                            for &option in &options {
                                for &mac in &macs {
                                    let mut e = engine();
                                    e.configure_ipv6(config6(), 0).unwrap();
                                    let now = DAD_MS + 1;
                                    let mut h = None;
                                    if phase != Phase::Tentative {
                                        e.tick(DAD_MS);
                                        while e.transmit().is_some() {}
                                        if phase == Phase::Known {
                                            learn_peer(&mut e, now);
                                        }
                                        let handle = e.udp6_open(7000, PEER6, 5353).unwrap();
                                        e.udp6_send(handle, b"q", now).unwrap();
                                        while e.transmit().is_some() {}
                                        h = Some(handle);
                                    }
                                    let frame = na(mac, source, destination, target, solicited, override_flag, option);
                                    let at = if phase == Phase::Tentative { 10 } else { now };
                                    let _ = e.ingress(&frame, at);
                                    // The policy, stated independently.
                                    let well_formed = !(destination[0] == 0xff && solicited) && source != UNSPECIFIED;
                                    let valid = well_formed
                                        && target == source
                                        && option.is_none_or(|o| o == mac)
                                        && config6().on_link(target);
                                    let conflict = valid && target == OUR6 && phase == Phase::Tentative;
                                    let want_state = if conflict {
                                        AddressState::Duplicate
                                    } else if phase == Phase::Tentative {
                                        AddressState::Tentative
                                    } else {
                                        AddressState::Preferred
                                    };
                                    let label = std::format!(
                                        "{phase:?} src {source:02x?} dst {destination:02x?} target {target:02x?} S {solicited} O {override_flag} opt {option:02x?} mac {mac:02x?}"
                                    );
                                    assert_eq!(e.ipv6_state(), Some(want_state), "{label}");
                                    if let Some(handle) = h {
                                        let moves = valid && solicited && target == PEER6;
                                        let want_mac = match phase {
                                            Phase::Incomplete if moves && option.is_some() => Some(mac),
                                            Phase::Incomplete => None,
                                            Phase::Known if moves && option.is_some_and(|o| o != PEER_MAC) && override_flag => Some(mac),
                                            Phase::Known => Some(PEER_MAC),
                                            Phase::Tentative => unreachable!(),
                                        };
                                        // Where would our next datagram go?
                                        let _ = drain6(&mut e);
                                        e.udp6_send(handle, b"r", now).unwrap();
                                        let sent: Vec<_> = drain6(&mut e)
                                            .into_iter()
                                            .filter(|seen| matches!(seen.body, Body6::Udp { .. }))
                                            .map(|seen| seen.destination_mac)
                                            .collect();
                                        match want_mac {
                                            None => assert!(sent.is_empty(), "{label}: released to {sent:02x?}"),
                                            Some(m) => assert_eq!(sent.last().copied(), Some(m), "{label}"),
                                        }
                                    }
                                    checked += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(checked, 3 * 6 * 3 * 3 * 2 * 2 * 3 * 2);
}

/// Every combination of NS fields against an independent statement of the
/// policy (RFC 4862 5.4.3 while tentative, RFC 4861 7.2.3 once preferred):
/// what fails DAD, what is defended, what is answered.
#[test]
fn solicitation_field_combinations_follow_the_policy() {
    const UNSPECIFIED: [u8; 16] = [0; 16];
    let mut checked = 0;
    for tentative in [true, false] {
        for source in [PEER6, OTHER6, OUR6, OFF6, PEER_LL, UNSPECIFIED] {
            for destination in [OUR6, solicited_node(OUR6), ALL_NODES] {
                for target in [OUR6, PEER6] {
                    for option in [None, Some(PEER_MAC), Some(OTHER_MAC)] {
                        for mac in [PEER_MAC, OTHER_MAC] {
                            let mut e = engine();
                            e.configure_ipv6(config6(), 0).unwrap();
                            let at = if tentative {
                                10
                            } else {
                                e.tick(DAD_MS);
                                DAD_MS + 1
                            };
                            while e.transmit().is_some() {}
                            let _ = e.ingress(&ns(mac, source, destination, target, option), at);
                            let replies = drain6(&mut e);
                            let probe = source == UNSPECIFIED;
                            let ours = target == OUR6 && source != OUR6;
                            let valid_probe = ours && probe && destination == solicited_node(OUR6) && option.is_none();
                            let answered = ours
                                && !probe
                                && !tentative
                                && option == Some(mac)
                                && config6().on_link(source);
                            let label = std::format!(
                                "tentative {tentative} src {source:02x?} dst {destination:02x?} target {target:02x?} opt {option:02x?} mac {mac:02x?}"
                            );
                            let want_state = match (tentative, valid_probe) {
                                (true, true) => AddressState::Duplicate,
                                (true, false) => AddressState::Tentative,
                                (false, _) => AddressState::Preferred,
                            };
                            assert_eq!(e.ipv6_state(), Some(want_state), "{label}");
                            let defended = valid_probe && !tentative;
                            match replies.as_slice() {
                                [] => assert!(!defended && !answered, "{label}: no reply"),
                                [reply] => {
                                    assert!(defended || answered, "{label}: unexpected {reply:?}");
                                    let (to, solicited) = if defended { (ALL_NODES, false) } else { (source, true) };
                                    assert_eq!(reply.destination, to, "{label}");
                                    assert!(
                                        matches!(reply.body, Body6::Na { target: OUR6, solicited: s, .. } if s == solicited),
                                        "{label}: {reply:?}"
                                    );
                                }
                                more => panic!("{label}: {more:?}"),
                            }
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(checked, 2 * 6 * 3 * 2 * 3 * 2);
}

// ---- The explicit route (the reference's `ipv6/routing`) ------------------

const ROUTER6: [u8; 16] = [0xfd, 0, 0, 0x15, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe];
const ROUTER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];
const ROUTE: crate::Route6 = crate::Route6 { router: ROUTER6, peer: OFF6 };

#[test]
fn a_route_follows_the_reference_rule_and_is_installed_once() {
    let mut unconfigured = engine();
    assert_eq!(unconfigured.configure_ipv6_route(ROUTE), Err(Ipv6Error::Denied));
    let mut e = engine6();
    let other_off = [0xfd, 0, 0, 0x99, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    for bad in [
        crate::Route6 { router: OUR6, ..ROUTE },
        crate::Route6 { router: OFF6, peer: other_off },
        crate::Route6 { router: [0; 16], ..ROUTE },
        crate::Route6 { router: ALL_NODES, ..ROUTE },
        crate::Route6 { router: PEER_LL, ..ROUTE },
        crate::Route6 { peer: PEER6, ..ROUTE },
        crate::Route6 { peer: PEER_LL, ..ROUTE },
        crate::Route6 { peer: ALL_NODES, ..ROUTE },
        crate::Route6 { peer: [0; 16], ..ROUTE },
        crate::Route6 { peer: OUR6, ..ROUTE },
    ] {
        assert_eq!(e.configure_ipv6_route(bad), Err(Ipv6Error::Denied), "{bad:?}");
    }
    assert_eq!(e.ipv6_route(), None);
    // No route: off-prefix peers are refused.
    assert_eq!(e.udp6_open(7000, OFF6, 53), Err(UdpError::Denied));
    assert_eq!(e.tcp6_connect(40_000, OFF6, 53, DAD_MS + 1), Err(crate::TcpError::Invalid));
    e.configure_ipv6_route(ROUTE).unwrap();
    assert_eq!(e.configure_ipv6_route(ROUTE), Err(Ipv6Error::InUse));
    assert_eq!(e.configure_ipv6_route(crate::Route6 { peer: other_off, ..ROUTE }), Err(Ipv6Error::InUse));
    assert_eq!(e.ipv6_route(), Some(ROUTE));
    // Only the routed peer is reachable off the prefix.
    assert_eq!(e.udp6_open(7000, other_off, 53), Err(UdpError::Denied));
    assert_eq!(e.tcp6_connect(40_000, other_off, 53, DAD_MS + 1), Err(crate::TcpError::Invalid));
    assert!(e.udp6_open(7000, OFF6, 53).is_ok());
    assert!(e.tcp6_connect(40_000, OFF6, 53, DAD_MS + 1).is_ok());
}

#[test]
fn the_routed_peer_is_reached_through_the_router_only() {
    let mut e = engine6();
    e.configure_ipv6_route(ROUTE).unwrap();
    let now = DAD_MS + 10;
    let h = e.udp6_open(7000, OFF6, 53).unwrap();
    e.udp6_send(h, b"routed", now).unwrap();
    // The router is resolved, never the peer.
    assert_eq!(
        drain6(&mut e),
        vec![Seen6 {
            destination_mac: multicast_mac(solicited_node(ROUTER6)),
            source: OUR6,
            destination: solicited_node(ROUTER6),
            hop: 255,
            body: Body6::Ns { target: ROUTER6, option: Some(OUR_MAC) },
        }]
    );
    // An advertisement for the peer itself resolves nothing.
    let peer_na = na(PEER_MAC, OFF6, OUR6, OFF6, true, true, Some(PEER_MAC));
    assert_eq!(e.ingress(&peer_na, now + 1), Disposition::Dropped(Drop::NdOffLink));
    assert!(drain6(&mut e).is_empty());
    let advert = na(ROUTER_MAC, ROUTER6, OUR6, ROUTER6, true, true, Some(ROUTER_MAC));
    assert_eq!(e.ingress(&advert, now + 2), Disposition::Consumed);
    // The held datagram: to the peer's address, at the router's MAC.
    assert_eq!(
        drain6(&mut e),
        vec![Seen6 {
            destination_mac: ROUTER_MAC,
            source: OUR6,
            destination: OFF6,
            hop: 64,
            body: Body6::Udp { source_port: 7000, destination_port: 53, payload: b"routed".to_vec() },
        }]
    );
    // The peer's reply arrives from the router and is delivered.
    let reply = ethernet6(OUR_MAC, ROUTER_MAC, &udp6_ip(OFF6, OUR6, 53, 7000, b"answer"));
    assert_eq!(e.ingress(&reply, now + 3), Disposition::Delivered);
    let mut buffer = [0; 64];
    assert_eq!(e.udp6_receive(h, &mut buffer), Ok(6));
    // Only own traffic takes the route: an echo request, or a datagram to
    // a closed port, from the routed peer gets no reply through it.
    let request = icmp6_frame(ROUTER_MAC, OFF6, OUR6, 63, &Icmpv6Repr::EchoRequest { ident: 1, seq_no: 1, data: b"ping" });
    assert_eq!(e.ingress(&request, now + 4), Disposition::Dropped(Drop::Ipv6Destination));
    let closed = ethernet6(OUR_MAC, ROUTER_MAC, &udp6_ip(OFF6, OUR6, 53, 7999, b"closed"));
    assert_eq!(e.ingress(&closed, now + 5), Disposition::Dropped(Drop::UdpNoEndpoint));
    assert!(drain6(&mut e).is_empty());
    // The same from an on-link neighbor is answered (the control).
    learn_peer(&mut e, now + 6);
    let request = icmp6_frame(PEER_MAC, PEER6, OUR6, 64, &Icmpv6Repr::EchoRequest { ident: 1, seq_no: 1, data: b"ping" });
    assert_eq!(e.ingress(&request, now + 7), Disposition::Replied);
    assert_eq!(drain6(&mut e)[0].destination, PEER6);
}

#[test]
fn udp_close_purges_only_the_spent_ipv6_generation() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    let old = e.udp6_open(7000, PEER6, 53).unwrap();
    let other = e.udp6_open(7001, PEER6, 53).unwrap();
    e.udp6_send(old, b"old", now).unwrap();
    e.udp6_send(other, b"live", now).unwrap();
    assert_eq!(e.udp6_send(other, b"blocked", now), Err(UdpError::Again));
    assert_eq!(drain6(&mut e).len(), 1);
    e.udp6_close(old).unwrap();
    let new = e.udp6_open(7000, PEER6, 53).unwrap();
    e.udp6_send(new, b"new", now).unwrap();
    assert_eq!(e.udp6_close(old), Err(UdpError::Stale));
    e.ingress(&na(PEER_MAC, PEER6, OUR6, PEER6, true, true, Some(PEER_MAC)), now);
    e.udp6_close(new).unwrap();
    let sent = drain6(&mut e);
    assert_eq!(sent.len(), 1);
    assert!(matches!(&sent[0].body, Body6::Udp { source_port: 7001, payload, .. } if payload == b"live"));
}

#[test]
fn dad_submission_requires_queue_space_without_discarding_ipv4() {
    use super::support::{OUR_IP, PEER_IP, arp_request};
    let mut e = engine();
    let arp = arp_request(PEER_MAC, PEER_IP, OUR_IP);
    let capacity = e.limits().tx_queue;
    for _ in 0..capacity {
        e.ingress(&arp, 100);
    }
    assert_eq!(e.tx_queued(), capacity);
    assert_eq!(e.configure_ipv6(config6(), 100), Err(Ipv6Error::Again));
    assert_eq!(e.ipv6_state(), None);
    for _ in 0..capacity {
        assert_eq!(&e.transmit().unwrap()[12..14], &[8, 6]);
    }
    e.configure_ipv6(config6(), 100).unwrap();
    assert_eq!(e.ipv6_state(), Some(AddressState::Tentative));
}

#[test]
fn dad_submission_must_leave_a_full_observation_window() {
    let mut e = engine();
    for submitted in [99, u64::MAX] {
        e.configure_ipv6(config6(), 100).unwrap();
        e.transmit().unwrap();
        assert!(!e.finish_dad_submission(100, Some(submitted)));
        assert_eq!(e.ipv6_state(), None);
    }
    e.configure_ipv6(config6(), 100).unwrap();
    e.transmit().unwrap();
    assert!(e.finish_dad_submission(100, Some(200)));
    e.tick(199 + DAD_MS);
    assert_eq!(e.ipv6_state(), Some(AddressState::Tentative));
    e.tick(200 + DAD_MS);
    assert_eq!(e.ipv6_state(), Some(AddressState::Preferred));
}

#[test]
fn dad_submission_rewind_restarts_only_an_uninterrupted_window() {
    let mut e = engine();
    assert_eq!(e.configure_ipv6(config6(), u64::MAX), Err(Ipv6Error::Again));
    e.configure_ipv6(config6(), 200).unwrap();
    e.transmit().unwrap();
    e.tick(100);
    assert_eq!(e.poll_at(), Some(100 + DAD_MS));
    e.tick(100 + DAD_MS);
    assert_eq!(e.ipv6_state(), Some(AddressState::Preferred));
}
