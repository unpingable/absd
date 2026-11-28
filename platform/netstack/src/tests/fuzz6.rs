//! Seeded mutation of IPv6 frames (N3). Oracle: smoltcp's parsers. Nothing
//! delivered to an endpoint may be something smoltcp rejects or reads
//! differently; every emitted frame parses; an accepted ND message was sent
//! with hop limit 255; state stays inside its bounds; nothing panics.

use std::vec::Vec;

use smoltcp::wire::Icmpv6Repr;

use super::support::{OUR_MAC, PEER_MAC, Rng};
use super::support6::*;
use crate::engine::DAD_MS;
use crate::wire6::solicited_node;
use crate::{Disposition, Limits};

fn bases() -> Vec<Vec<u8>> {
    let quoted = udp6_ip(OUR6, PEER6, 7002, 5353, b"query");
    let mut error = std::vec![1u8, 4, 0, 0, 0, 0, 0, 0];
    error.extend_from_slice(&quoted);
    let mut error_ip = std::vec![0; 40 + error.len()];
    crate::wire6::write_ipv6(&mut error_ip, error.len(), 58, 64, PEER6, OUR6);
    let rest: [u8; 4] = error[4..8].try_into().unwrap();
    crate::wire6::write_icmpv6(&mut error_ip[40..], PEER6, OUR6, 1, 4, rest, &error[8..]);
    std::vec![
        udp6_from_peer(5353, 7002, b"a datagram for the bound endpoint"),
        udp6_from_peer(5353, 7002, b""),
        udp6_from_peer(5353, 9999, b"closed port"),
        ns(PEER_MAC, PEER6, solicited_node(OUR6), OUR6, Some(PEER_MAC)),
        ns(PEER_MAC, [0; 16], solicited_node(OUR6), OUR6, None),
        na(PEER_MAC, PEER6, OUR6, PEER6, true, true, Some(PEER_MAC)),
        na(OTHER_MAC, OTHER6, ALL_NODES, OTHER6, false, true, Some(OTHER_MAC)),
        icmp6_frame(PEER_MAC, PEER6, OUR6, 64, &Icmpv6Repr::EchoRequest { ident: 1, seq_no: 2, data: b"ping" }),
        ethernet6(OUR_MAC, PEER_MAC, &error_ip),
    ]
}

/// Recomputes the upper-layer checksum (UDP or ICMPv6) after a header
/// mutation, so the mutation reaches the checks behind the checksum.
fn fix6(frame: &mut [u8]) {
    if frame.len() < 54 + 8 {
        return;
    }
    let source: [u8; 16] = frame[22..38].try_into().unwrap();
    let destination: [u8; 16] = frame[38..54].try_into().unwrap();
    let next = frame[20];
    let at = match next {
        17 => 6,
        58 => 2,
        6 if frame.len() >= 54 + 20 => 16,
        _ => return,
    };
    let length = usize::from(u16::from_be_bytes([frame[18], frame[19]])).min(frame.len() - 54);
    let body = &mut frame[54..54 + length];
    if body.len() < at + 2 {
        return;
    }
    body[at..at + 2].fill(0);
    let mut check = crate::wire6::checksum(source, destination, next, body);
    if next == 17 && check == 0 {
        check = 0xffff;
    }
    body[at..at + 2].copy_from_slice(&check.to_be_bytes());
}

fn mutate6(rng: &mut Rng, frame: &mut Vec<u8>) {
    for _ in 0..1 + rng.below(4) {
        match rng.below(9) {
            0 | 1 => {
                let at = rng.below(frame.len());
                frame[at] ^= 1 << rng.below(8);
            }
            2 => {
                let at = rng.below(frame.len());
                frame[at] = rng.next() as u8;
            }
            3 => {
                let at = rng.below(frame.len() + 1);
                frame.truncate(at);
            }
            4 => {
                for _ in 0..rng.below(64) {
                    frame.push(rng.next() as u8);
                }
            }
            // IPv6 header fields (next header, hop limit, addresses), then a
            // valid checksum.
            5 if frame.len() >= 54 => {
                let at = 14 + rng.below(40);
                frame[at] = rng.next() as u8;
                fix6(frame);
            }
            // The upper-layer header and ND body/options.
            6 | 7 if frame.len() >= 62 => {
                let at = 54 + rng.below((frame.len() - 54).min(40));
                frame[at] = rng.next() as u8;
                fix6(frame);
            }
            _ => fix6(frame),
        }
        if frame.is_empty() {
            return;
        }
    }
}

#[test]
fn mutated_ipv6_frames_deliver_only_what_smoltcp_accepts() {
    let mut rng = Rng(0x0156_0006);
    let bases = bases();
    let mut e = engine6();
    learn_peer(&mut e, DAD_MS);
    let mut handle = e.udp6_open(7002, PEER6, 5353).unwrap();
    let (mut delivered, mut dropped, mut nd_used) = (0, 0, 0);
    for round in 0..40_000u64 {
        let now = DAD_MS + round;
        let mut frame = bases[rng.below(bases.len())].clone();
        mutate6(&mut rng, &mut frame);
        let outcome = e.ingress(&frame, now);
        match outcome {
            Disposition::Delivered => {
                delivered += 1;
                let mut buffer = [0u8; 2048];
                let length = e.udp6_receive(handle, &mut buffer).unwrap();
                let seen = smoltcp6_received(&frame).unwrap_or_else(|| panic!("smoltcp rejects a delivered frame: {frame:02x?}"));
                assert_eq!((seen.source, seen.destination, seen.destination_mac), (PEER6, OUR6, OUR_MAC), "{frame:02x?}");
                match seen.body {
                    Body6::Udp { source_port, destination_port, payload } => {
                        assert_eq!((source_port, destination_port), (5353, 7002));
                        assert_eq!(&buffer[..length], &payload[..]);
                    }
                    other => panic!("delivered a non-UDP frame {other:?}"),
                }
            }
            Disposition::Replied | Disposition::Consumed => {
                // Anything used parses, and ND only with hop limit 255.
                let seen = smoltcp6_received(&frame).unwrap_or_else(|| panic!("smoltcp rejects a used frame: {frame:02x?}"));
                if matches!(seen.body, Body6::Ns { .. } | Body6::Na { .. }) {
                    nd_used += 1;
                    assert_eq!(seen.hop, 255, "{frame:02x?}");
                }
                if let Body6::Na { target, solicited, .. } = seen.body {
                    assert!(solicited && target == seen.source, "NA used: {frame:02x?}");
                }
            }
            Disposition::Dropped(_) => dropped += 1,
        }
        for emitted in drain6(&mut e) {
            assert!(emitted.source == OUR6, "{emitted:?}");
        }
        let limits = Limits::standard();
        assert!(e.nd_entries() <= limits.arp_entries);
        assert!(e.tx_queued() <= limits.tx_queue);
        e.tick(now);
        while e.udp6_receive(handle, &mut [0u8; 2048]).is_ok() {}
        if round % 5000 == 4999 {
            e.udp6_close(handle).unwrap();
            handle = e.udp6_open(7002, PEER6, 5353).unwrap();
        }
    }
    assert!(delivered > 1000, "{delivered}");
    assert!(dropped > 10_000, "{dropped}");
    assert!(nd_used > 500, "{nd_used}");
}

#[test]
fn random_bytes_as_ipv6_never_panic() {
    let mut rng = Rng(0x0156_0066);
    let mut e = engine6();
    for round in 0..20_000u64 {
        let length = rng.below(200);
        let mut frame: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
        if frame.len() >= 14 {
            frame[..6].copy_from_slice(&OUR_MAC);
            frame[6..12].copy_from_slice(&PEER_MAC);
            frame[12..14].copy_from_slice(&[0x86, 0xdd]);
        }
        if frame.len() > 14 {
            frame[14] = 0x60 | (frame[14] & 0x0f);
        }
        e.ingress(&frame, DAD_MS + round);
        while e.transmit().is_some() {}
    }
}
