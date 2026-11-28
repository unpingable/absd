//! Seeded mutation and flood properties. The oracle for every delivery is
//! smoltcp's parser (an independent implementation): nothing this engine
//! hands to an endpoint may be something smoltcp rejects or reads
//! differently. Every emitted frame must parse with smoltcp too.

use std::vec::Vec;

use smoltcp::wire::{
    ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol, Icmpv4Packet, Icmpv4Repr, Ipv4Packet,
    Ipv4Repr,
};

use super::support::*;
use crate::{Disposition, Engine, Limits, UdpHandle};

fn bases() -> Vec<Vec<u8>> {
    let mut quoted = from_peer(1, 2, b"12345678");
    quoted.truncate(14 + 28);
    std::vec![
        from_peer(5353, 7002, b"a datagram for the bound endpoint"),
        from_peer(5353, 7002, b""),
        from_peer(5353, 9999, b"closed port"),
        arp_request(PEER_MAC, PEER_IP, OUR_IP),
        arp_reply(PEER_MAC, PEER_IP),
        echo_request(OUR_IP, 1, 2, b"ping"),
        icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &quoted[14..]),
    ]
}

pub fn mutate(rng: &mut Rng, frame: &mut Vec<u8>) {
    for _ in 0..1 + rng.below(4) {
        match rng.below(8) {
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
            // Header fields that matter, then a valid checksum so the
            // mutation reaches the checks behind it.
            5 if frame.len() >= 34 => {
                let at = 14 + rng.below(20);
                frame[at] = rng.next() as u8;
                fix_ip(frame);
            }
            6 if frame.len() >= 42 => {
                let at = 34 + rng.below(8);
                frame[at] = rng.next() as u8;
                fix_ip(frame);
            }
            _ if frame.len() >= 34 => fix_ip(frame),
            _ => {}
        }
        if frame.is_empty() {
            return;
        }
    }
}

/// Every frame the engine emits parses with smoltcp.
fn check_emitted(engine: &mut Engine) {
    for frame in drain(engine) {
        let ethernet = EthernetFrame::new_checked(&frame[..]).expect("ethernet");
        match ethernet.ethertype() {
            EthernetProtocol::Arp => {
                ArpRepr::parse(&ArpPacket::new_checked(ethernet.payload()).expect("arp"))
                    .expect("arp repr");
            }
            EthernetProtocol::Ipv4 => {
                let ip = Ipv4Packet::new_checked(ethernet.payload()).expect("ipv4");
                let repr = Ipv4Repr::parse(&ip, &Default::default()).expect("ipv4 repr");
                assert_eq!(repr.src_addr.octets(), OUR_IP);
                match repr.next_header {
                    smoltcp::wire::IpProtocol::Icmp => {
                        let icmp = Icmpv4Packet::new_checked(ip.payload()).expect("icmp");
                        assert!(icmp.verify_checksum());
                        if icmp.msg_type() == smoltcp::wire::Icmpv4Message::EchoReply {
                            Icmpv4Repr::parse(&icmp, &Default::default()).expect("echo reply");
                        }
                    }
                    smoltcp::wire::IpProtocol::Udp => assert!(smoltcp_udp(&frame).is_some()),
                    smoltcp::wire::IpProtocol::Tcp => assert!(smoltcp_tcp(&frame).is_some()),
                    other => panic!("emitted {other}"),
                }
            }
            other => panic!("emitted ethertype {other}"),
        }
    }
}

fn check_bounds(engine: &Engine) {
    let limits = Limits::standard();
    assert!(engine.arp_entries() <= limits.arp_entries);
    assert!(engine.arp_queued() <= limits.arp_queue_total);
    assert!(engine.tx_queued() <= limits.tx_queue);
}

#[test]
fn mutated_frames_deliver_only_what_smoltcp_accepts() {
    let mut rng = Rng(0x0156_0001);
    let bases = bases();
    let mut engine = resolved_engine();
    let mut handle: UdpHandle = engine.udp_open(7002, PEER_IP, 5353).unwrap();
    let mut delivered = 0;
    let mut dropped = 0;
    for round in 0..40_000u64 {
        let mut frame = bases[rng.below(bases.len())].clone();
        mutate(&mut rng, &mut frame);
        let outcome = engine.ingress(&frame, round);
        if outcome == Disposition::Delivered {
            delivered += 1;
            let mut buffer = [0u8; 2048];
            let length = engine.udp_receive(handle, &mut buffer).unwrap();
            let (source, destination, sport, dport, payload) = smoltcp_udp(&frame)
                .unwrap_or_else(|| panic!("smoltcp rejects a delivered frame: {frame:02x?}"));
            assert_eq!(
                (source, destination, sport, dport),
                (PEER_IP, OUR_IP, 5353, 7002),
                "{frame:02x?}"
            );
            assert_eq!(&buffer[..length], &payload[..], "{frame:02x?}");
            assert_eq!(&frame[..6], &OUR_MAC);
        } else if matches!(outcome, Disposition::Dropped(_)) {
            dropped += 1;
        }
        check_emitted(&mut engine);
        check_bounds(&engine);
        engine.tick(round);
        // Keep the endpoint's queue drained and the binding alive.
        while engine.udp_receive(handle, &mut [0u8; 2048]).is_ok() {}
        if round % 5000 == 4999 {
            engine.udp_close(handle).unwrap();
            handle = engine.udp_open(7002, PEER_IP, 5353).unwrap();
        }
    }
    // The mix is not degenerate: both outcomes occur often.
    assert!(delivered > 1000, "{delivered}");
    assert!(dropped > 10_000, "{dropped}");
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x0156_0002);
    let mut engine = resolved_engine();
    let _ = engine.udp_open(7002, PEER_IP, 5353).unwrap();
    for round in 0..20_000u64 {
        let length = rng.below(1600);
        let mut frame: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
        // Half of them aimed at us as IPv4 or ARP so parsing goes deeper.
        if length >= 14 && rng.below(2) == 0 {
            frame[..6].copy_from_slice(&OUR_MAC);
            frame[6..12].copy_from_slice(&PEER_MAC);
            frame[12..14].copy_from_slice(if rng.below(2) == 0 { &[8, 0] } else { &[8, 6] });
            if length >= 34 && rng.below(2) == 0 {
                frame[14] = 0x45;
                fix_ip(&mut frame);
            }
        }
        let _ = engine.ingress(&frame, round);
        check_emitted(&mut engine);
        check_bounds(&engine);
    }
}

#[test]
fn arp_flood_keeps_every_bound() {
    let mut rng = Rng(0x0156_0003);
    let mut engine = engine();
    let handles: Vec<UdpHandle> = (0..4u16)
        .map(|i| {
            engine
                .udp_open(7000 + i, [198, 51, 100, 200 + i as u8], 53)
                .unwrap()
        })
        .collect();
    for round in 0..30_000u64 {
        let sender_ip = [198, 51, 100, rng.below(256) as u8];
        let sender_mac = [
            2,
            rng.next() as u8,
            rng.next() as u8,
            0,
            0,
            rng.next() as u8,
        ];
        let target = if rng.below(3) == 0 {
            OUR_IP
        } else {
            [198, 51, 100, rng.below(256) as u8]
        };
        let frame = if rng.below(2) == 0 {
            arp_request(sender_mac, sender_ip, target)
        } else {
            arp_frame(
                OUR_MAC,
                smoltcp::wire::ArpOperation::Reply,
                sender_mac,
                sender_ip,
                OUR_MAC,
                target,
            )
        };
        engine.ingress(&frame, round);
        if rng.below(50) == 0 {
            let h = handles[rng.below(handles.len())];
            let _ = engine.udp_send(h, b"x", round);
        }
        engine.tick(round);
        check_emitted(&mut engine);
        check_bounds(&engine);
    }
}

#[test]
fn oracle_rejects_what_it_must() {
    // The checker itself is checked: frames a correct engine must refuse
    // are refused by the oracle as well, so it cannot vouch for them.
    let mut bad_udp = from_peer(5353, 7002, b"x");
    *bad_udp.last_mut().unwrap() ^= 1;
    let mut bad_ip = from_peer(5353, 7002, b"x");
    bad_ip[22] ^= 1;
    let mut fragment = from_peer(5353, 7002, b"x");
    fragment[20] = 0x20;
    fix_ip(&mut fragment);
    for frame in [bad_udp, bad_ip, fragment] {
        assert!(smoltcp_udp(&frame).is_none());
        assert!(matches!(
            resolved_engine().ingress(&frame, 0),
            Disposition::Dropped(_)
        ));
    }
}
