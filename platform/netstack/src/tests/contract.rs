//! The unchanged native datagram contract on both engines: the same request
//! bytes through `absd_net::datagram::Session` must produce the same reply
//! bytes on `absd_net::Stack` (smoltcp reference) and on `NativeStack`.

use std::cell::RefCell;
use std::rc::Rc;
use std::vec::Vec;

use absd_net::datagram::{self as d, Address, Grant, Service, Session};
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol, Ipv4Address,
};

use super::link::*;
use super::support::*;
use crate::adapter::{Config, NativeStack};

/// Both engines, driven the same way.
pub trait Driven: Service {
    fn drive(&mut self);
}

impl Driven for absd_net::Stack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}

impl Driven for NativeStack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}

pub fn reference(
    wire: &Rc<RefCell<Wire>>,
    prefix_len: u8,
    gateway: Option<[u8; 4]>,
) -> absd_net::Stack<End> {
    absd_net::Stack::open(
        End {
            wire: wire.clone(),
            side: 0,
            mac: OUR_MAC,
        },
        absd_net::Config {
            address: Ipv4Address::from(OUR_IP),
            prefix_len,
            gateway: gateway.map(Ipv4Address::from),
            rx_buffer: 4096,
            tx_buffer: 4096,
        },
    )
    .unwrap()
}

pub fn native(
    wire: &Rc<RefCell<Wire>>,
    prefix_len: u8,
    gateway: Option<[u8; 4]>,
) -> NativeStack<End> {
    NativeStack::open_with(
        End {
            wire: wire.clone(),
            side: 0,
            mac: OUR_MAC,
        },
        Config {
            address: OUR_IP,
            prefix_len,
            gateway,
        },
        crate::Limits::standard(),
        crate::Secret::from_test_seed(42),
    )
    .unwrap()
}

/// Answers ARP for the peer and gateway and echoes every UDP datagram
/// addressed to the peer (ports swapped). Built and parsed with smoltcp.
pub fn echo_peer(wire: &Rc<RefCell<Wire>>) {
    let inbound: Vec<Vec<u8>> = wire.borrow_mut().queues[1].drain(..).collect();
    for frame in inbound {
        if let Some(reply) = answer_arp(&frame) {
            wire.borrow_mut().queues[0].push_back(reply);
        } else if let Some((source, destination, sport, dport, payload)) = smoltcp_udp(&frame)
            && destination == PEER_IP
        {
            let echo = udp_frame(OUR_MAC, PEER_MAC, PEER_IP, source, dport, sport, &payload);
            wire.borrow_mut().queues[0].push_back(echo);
        }
    }
}

/// An ARP reply for a request asking for the peer or gateway, if `frame` is one.
pub fn answer_arp(frame: &[u8]) -> Option<Vec<u8>> {
    let ethernet = EthernetFrame::new_checked(frame).ok()?;
    if ethernet.ethertype() != EthernetProtocol::Arp {
        return None;
    }
    let packet = ArpPacket::new_checked(ethernet.payload()).ok()?;
    let ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr,
        source_protocol_addr,
        target_protocol_addr,
        ..
    } = ArpRepr::parse(&packet).ok()?
    else {
        return None;
    };
    let (mac, ip) = match target_protocol_addr.octets() {
        PEER_IP => (PEER_MAC, PEER_IP),
        GATEWAY_IP => (GATEWAY_MAC, GATEWAY_IP),
        _ => return None,
    };
    Some(arp_frame(
        source_hardware_addr.0,
        ArpOperation::Reply,
        mac,
        ip,
        source_hardware_addr.0,
        source_protocol_addr.octets(),
    ))
}

fn request(op: u8, peer: Address, data: &[u8], length: u16) -> Vec<u8> {
    let mut bytes = std::vec![d::VERSION, op, 0, 0];
    bytes.extend_from_slice(&peer.ip);
    bytes.extend_from_slice(&peer.port.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

const PEER: Address = Address {
    ip: PEER_IP,
    port: 5353,
};
const NONE: Address = Address {
    ip: [0; 4],
    port: 0,
};

/// Runs one scripted session and returns every reply, byte for byte.
fn script<S: Driven>(stack: &mut S, wire: &Rc<RefCell<Wire>>) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    let mut session = Session::grant(
        stack,
        Grant {
            local_port: 7002,
            peer: PEER,
        },
    )
    .unwrap();
    let run = |stack: &mut S, session: &mut Session, bytes: Vec<u8>| {
        let mut reply = [0; d::MAX_MESSAGE];
        let length = session.request(stack, &bytes, &mut reply);
        reply[..length].to_vec()
    };
    let sent = b"native datagram contract";
    for bytes in [
        std::vec![1, 2, 3],                                        // short
        request(9, PEER, b"", 0),                                  // unknown op
        request(d::SEND, Address { port: 5354, ..PEER }, b"x", 1), // other peer
        request(d::SEND, PEER, b"xy", 1),                          // length mismatch
        request(
            d::SEND,
            PEER,
            &[0; d::MAX_DATAGRAM + 1],
            (d::MAX_DATAGRAM + 1) as u16,
        ),
        request(d::RECEIVE, NONE, b"", 64), // nothing yet
        request(d::RECEIVE, PEER, b"", 64), // RECEIVE names a peer
        request(d::SEND, PEER, sent, sent.len() as u16),
    ] {
        replies.push(run(stack, &mut session, bytes));
    }
    for _ in 0..50 {
        stack.drive();
        echo_peer(wire);
        wire.borrow_mut().now_ms += 1;
    }
    replies.push(run(stack, &mut session, request(d::RECEIVE, NONE, b"", 4)));
    replies.push(run(stack, &mut session, request(d::RECEIVE, NONE, b"", 64)));
    replies.push(run(stack, &mut session, request(d::RECEIVE, NONE, b"", 64)));
    replies.push(run(stack, &mut session, request(d::CLOSE, NONE, b"", 0)));
    replies.push(run(stack, &mut session, request(d::RECEIVE, NONE, b"", 64)));
    replies.push(run(stack, &mut session, request(d::CLOSE, NONE, b"", 0)));
    replies
}

#[test]
fn session_replies_identical_on_both_engines() {
    let wire_a = wire();
    let mut a = reference(&wire_a, 24, Some(GATEWAY_IP));
    let wire_b = wire();
    let mut b = native(&wire_b, 24, Some(GATEWAY_IP));
    let expected = script(&mut a, &wire_a);
    let actual = script(&mut b, &wire_b);
    assert_eq!(actual, expected);
    // Sanity: the echo actually came back through each engine.
    let echoed = &expected[9];
    assert_eq!(echoed[2], 0);
    assert_eq!(&echoed[12..], b"native datagram contract");
    assert_eq!(expected[8][2], d::Error::TooSmall { needed: 0 }.code());
}

fn class(result: Result<d::Endpoint, d::Error>) -> Option<d::Error> {
    result.err()
}

#[test]
fn grant_admission_matches_reference() {
    let mut rng = Rng(0x5eed_0156);
    let mut peers: Vec<[u8; 4]> = std::vec![
        [0, 0, 0, 0],
        [0, 1, 2, 3],
        [127, 0, 0, 1],
        [223, 255, 255, 255],
        [224, 0, 0, 1],
        [240, 0, 0, 1],
        [255; 4],
        OUR_IP,
        PEER_IP,
        GATEWAY_IP,
        REMOTE_IP,
        [198, 51, 100, 0],
        [198, 51, 100, 255],
        [198, 51, 100, 1],
        [198, 51, 100, 3],
        [198, 51, 101, 0],
        [198, 51, 99, 255],
        [198, 0, 0, 0],
        [198, 255, 255, 255],
    ];
    for _ in 0..200 {
        peers.push((rng.next() as u32).to_be_bytes());
    }
    let mut compared = 0;
    for (prefix, gateway) in [
        (24u8, Some(GATEWAY_IP)),
        (24, None),
        (8, None),
        (8, Some([198, 1, 1, 1])),
        (16, Some([198, 51, 0, 1])),
        (30, None),
        (1, None),
    ] {
        for &peer in &peers {
            for local_port in [0u16, 1023, 1024, 40000] {
                for port in [0u16, 53] {
                    let grant = Grant {
                        local_port,
                        peer: Address { ip: peer, port },
                    };
                    let wa = wire();
                    let wb = wire();
                    let expected = class(reference(&wa, prefix, gateway).datagram_bind(grant));
                    let actual = class(native(&wb, prefix, gateway).datagram_bind(grant));
                    assert_eq!(
                        actual, expected,
                        "prefix {prefix} gateway {gateway:?} grant {grant:?}"
                    );
                    compared += 1;
                }
            }
        }
    }
    assert!(compared > 10_000);
}

#[test]
fn table_limits_and_generations_match_reference() {
    fn run<S: Driven>(stack: &mut S) -> Vec<Option<d::Error>> {
        let mut out = Vec::new();
        let mut endpoints = Vec::new();
        for i in 0..9u16 {
            let result = stack.datagram_bind(Grant {
                local_port: 7000 + i,
                peer: PEER,
            });
            out.push(result.err());
            if let Ok(endpoint) = result {
                endpoints.push(endpoint);
            }
        }
        out.push(
            stack
                .datagram_bind(Grant {
                    local_port: 7000,
                    peer: PEER,
                })
                .err(),
        );
        out.push(stack.datagram_close(endpoints[2]).err());
        out.push(stack.datagram_close(endpoints[2]).err());
        out.push(stack.datagram_send(endpoints[2], PEER, b"x").err());
        let reused = stack
            .datagram_bind(Grant {
                local_port: 7100,
                peer: PEER,
            })
            .unwrap();
        out.push(stack.datagram_send(endpoints[2], PEER, b"x").err());
        out.push(stack.datagram_receive(reused, &mut [0; 8]).err());
        out
    }
    let (wa, wb) = (wire(), wire());
    let expected = run(&mut reference(&wa, 24, None));
    assert_eq!(run(&mut native(&wb, 24, None)), expected);
    assert_eq!(expected[8], Some(d::Error::Exhausted));
}

#[test]
fn link_loss_fences_with_one_terminal_reason_on_both() {
    fn run<S: Driven>(stack: &mut S, wire: &Rc<RefCell<Wire>>) -> Vec<Option<d::Error>> {
        let a = stack
            .datagram_bind(Grant {
                local_port: 7002,
                peer: PEER,
            })
            .unwrap();
        let b = stack
            .datagram_bind(Grant {
                local_port: 7003,
                peer: PEER,
            })
            .unwrap();
        let mut out = Vec::new();
        wire.borrow_mut().link_up = false;
        out.push(stack.datagram_send(a, PEER, b"x").err());
        out.push(stack.datagram_send(a, PEER, b"x").err());
        out.push(stack.datagram_receive(b, &mut [0; 8]).err());
        out.push(stack.datagram_receive(b, &mut [0; 8]).err());
        wire.borrow_mut().link_up = true;
        out.push(stack.datagram_send(a, PEER, b"x").err());
        let fresh = stack
            .datagram_bind(Grant {
                local_port: 7002,
                peer: PEER,
            })
            .unwrap();
        out.push(stack.datagram_send(fresh, PEER, b"x").err());
        wire.borrow_mut().disabled = true;
        out.push(stack.datagram_receive(fresh, &mut [0; 8]).err());
        wire.borrow_mut().disabled = false;
        wire.borrow_mut().refuse_read = true;
        let other = stack
            .datagram_bind(Grant {
                local_port: 7004,
                peer: PEER,
            })
            .unwrap();
        out.push(stack.datagram_send(other, PEER, b"x").err());
        out
    }
    let (wa, wb) = (wire(), wire());
    let expected = run(&mut reference(&wa, 24, None), &wa);
    assert_eq!(run(&mut native(&wb, 24, None), &wb), expected);
    assert_eq!(expected[0], Some(d::Error::LinkDown));
    assert_eq!(expected[1], Some(d::Error::Stale));
    assert_eq!(
        expected[2],
        Some(d::Error::LinkDown),
        "second endpoint keeps its reason"
    );
}

#[test]
fn wrong_source_flood_cannot_starve_the_grant() {
    let wire = wire();
    let mut stack = native(&wire, 24, None);
    let endpoint = stack
        .datagram_bind(Grant {
            local_port: 7002,
            peer: PEER,
        })
        .unwrap();
    {
        let mut w = wire.borrow_mut();
        for port in 1..=10u16 {
            w.queues[0].push_back(from_peer(5353 + port, 7002, b"spoof"));
        }
        w.queues[0].push_back(from_peer(5353, 7002, b"real"));
    }
    stack.poll();
    let mut buffer = [0; 16];
    assert_eq!(stack.datagram_receive(endpoint, &mut buffer), Ok((4, PEER)));
    assert_eq!(&buffer[..4], b"real");
    assert_eq!(stack.stats().udp_grant_dropped, 10);
}

#[test]
fn native_icmp_port_unreachable_reaches_the_grant() {
    let wire = wire();
    let mut stack = native(&wire, 24, None);
    let endpoint = stack
        .datagram_bind(Grant {
            local_port: 7002,
            peer: PEER,
        })
        .unwrap();
    stack.datagram_send(endpoint, PEER, b"q").unwrap();
    stack.poll();
    echo_peer(&wire); // ARP
    stack.poll();
    let sent = wire.borrow_mut().queues[1].pop_back().unwrap();
    wire.borrow_mut().queues[0].push_back(icmp_error(
        PEER_IP,
        PEER_MAC,
        3,
        3,
        [0; 4],
        &sent[14..14 + 28],
    ));
    stack.poll();
    assert_eq!(
        stack.datagram_receive(endpoint, &mut [0; 8]),
        Err(d::Error::Icmp(
            absd_net::icmp::Error::DestinationUnreachable { code: 3 }
        ))
    );
    assert_eq!(
        stack.datagram_receive(endpoint, &mut [0; 8]),
        Err(d::Error::Again)
    );
}

#[test]
fn oversized_frame_counted_at_the_link() {
    let wire = wire();
    let mut stack = native(&wire, 24, None);
    let _ = stack
        .datagram_bind(Grant {
            local_port: 7002,
            peer: PEER,
        })
        .unwrap();
    // The in-memory link refuses >1514 on send, so place it directly.
    let mut jumbo = from_peer(5353, 7002, &[0; 1472]);
    jumbo.push(0);
    stack.engine_for_tests().ingress(&jumbo, 0);
    assert_eq!(stack.counters().drop_count(crate::Drop::Oversize), 1);
}

#[test]
fn wait_never_spins_on_a_failed_link() {
    let wire = wire();
    let mut stack = native(&wire, 24, None);
    wire.borrow_mut().disabled = true;
    let before = wire.borrow().now_ms;
    stack.wait(10);
    assert_eq!(wire.borrow().pauses, 1);
    assert_eq!(wire.borrow().now_ms, before + 10);
    assert_eq!(stack.stats().link_errors, 1);
}

#[test]
fn receive_failure_retires_before_return_and_reports_once() {
    for wait in [false, true] {
        let w = wire();
        let mut stack = native(&w, 24, None);
        let grant = Grant { local_port: 7002, peer: PEER };
        let endpoint = stack.datagram_bind(grant).unwrap();
        w.borrow_mut().disable_on_receive = true;
        if wait {
            stack.wait(10);
        } else {
            stack.poll();
        }
        assert_eq!(stack.endpoint_count(), 0, "wait={wait}");
        w.borrow_mut().disabled = false;
        w.borrow_mut().disable_on_receive = false;
        assert_eq!(stack.datagram_send(endpoint, PEER, b"x"), Err(d::Error::DeviceFailed));
        assert_eq!(stack.datagram_send(endpoint, PEER, b"x"), Err(d::Error::Stale));
        let fresh = stack.datagram_bind(grant).unwrap();
        stack.datagram_send(fresh, PEER, b"ok").unwrap();
    }
}

#[test]
fn unresolved_neighbor_pressure_is_retryable_without_admission() {
    let w = wire();
    let mut stack = native(&w, 24, None);
    let bind = |port| Grant { local_port: port, peer: PEER };
    let other = stack.datagram_bind(bind(7002)).unwrap();
    let client = stack.datagram_bind(bind(7003)).unwrap();
    for _ in 0..crate::Limits::standard().arp_queue_per_entry {
        stack.datagram_send(other, PEER, b"busy").unwrap();
    }
    let before = stack.counters().udp_sent;
    assert_eq!(stack.datagram_send(client, PEER, b"query"), Err(d::Error::Again));
    assert_eq!(stack.counters().udp_sent, before);
    stack.datagram_close(other).unwrap();
    stack.datagram_send(client, PEER, b"query").unwrap();
    assert_eq!(stack.counters().udp_sent, before + 1);
    assert_eq!(stack.engine().arp_queued(), 1);
}

#[test]
fn paired_dns_requires_identical_peers_and_rolls_back_half_a_grant() {
    use absd_net::{dns::tcp::Session as Pair, stream as s, stream::channel::Handler};

    fn check<S: Service + s::Service>(stack: &mut S) {
        let udp = Grant { local_port: 7002, peer: PEER };
        let mut tcp = s::Grant {
            local_port: 7002,
            peer: PEER,
            connect_timeout_ms: 1000,
            lifetime_ms: 2000,
        };
        tcp.peer.port += 1;
        assert!(matches!(Pair::grant(stack, udp, tcp), Err(s::Error::Denied)));
        tcp.peer = PEER;
        let busy = stack.stream_grant(tcp).unwrap();
        assert!(matches!(Pair::grant(stack, udp, tcp), Err(s::Error::InUse)));
        let retry = stack.datagram_bind(udp).unwrap();
        stack.datagram_close(retry).unwrap();
        stack.stream_abort(busy).unwrap();
        let mut first = Pair::grant(stack, udp, tcp).unwrap();
        first.revoke(stack);
        let mut next = Pair::grant(stack, udp, tcp).unwrap();
        first.revoke(stack);
        assert_eq!(stack.datagram_bind(udp).err(), Some(d::Error::InUse));
        assert_eq!(stack.stream_grant(tcp).err(), Some(s::Error::InUse));
        next.revoke(stack);
    }

    check(&mut native(&wire(), 24, None));
    check(&mut reference(&wire(), 24, None));
}

#[test]
fn matched_mtu_then_payload_limit_and_expiry_on_both_engines() {
    fn check(stack: &mut impl Driven, wire: &Rc<RefCell<Wire>>) {
        let grant = stack.datagram_bind(Grant { local_port: 7002, peer: PEER }).unwrap();
        stack.datagram_send(grant, PEER, &[0; 1000]).unwrap();
        stack.drive();
        echo_peer(wire);
        stack.drive();
        let sent = wire.borrow_mut().queues[1].pop_back().unwrap();
        assert_eq!(sent.len(), 1042);
        wire.borrow_mut().queues[0].push_back(icmp_error(
            PEER_IP, PEER_MAC, 3, 4, [0, 0, 2, 64], &sent[14..42],
        ));
        stack.drive();
        assert_eq!(stack.datagram_receive(grant, &mut [0; 8]),
            Err(d::Error::Icmp(absd_net::icmp::Error::FragmentationNeeded { mtu: 576 })));
        let expires = wire.borrow().now_ms + absd_net::icmp::CEILING_MS;
        wire.borrow_mut().now_ms = expires - 1;
        assert_eq!(stack.datagram_send(grant, PEER, &[0; 549]),
            Err(d::Error::PathMtu { maximum: 548 }));
        stack.drive();
        assert!(wire.borrow().queues[1].is_empty());
        stack.datagram_send(grant, PEER, &[0; 548]).unwrap();
        stack.drive();
        wire.borrow_mut().now_ms = expires;
        stack.datagram_send(grant, PEER, &[0; 549]).unwrap();
    }
    let a = wire();
    check(&mut reference(&a, 24, None), &a);
    let b = wire();
    check(&mut native(&b, 24, None), &b);
}
