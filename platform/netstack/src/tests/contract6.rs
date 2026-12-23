//! The static on-link IPv6 datagram contract on both engines (N3): the same
//! request bytes through `absd_net::ipv6::session::Session` produce the
//! same reply bytes on `absd_net::Stack` (smoltcp reference) and on
//! `NativeStack`, against a peer built and parsed with smoltcp, including
//! ND, matched ICMPv6 feedback (unreachable and Packet Too Big), strangers,
//! exhaustion, link failure and clock rewind.

use std::cell::RefCell;
use std::rc::Rc;
use std::vec::Vec;

use absd_net::ipv6::session::{self as s6, Session};
use absd_net::ipv6::{self, Address, Config, Grant, Service};

use super::link::*;
use super::support::{OUR_MAC, PEER_MAC, Rng};
use super::support6::*;
use crate::adapter::NativeStack;
use crate::engine::DAD_MS;

pub trait Driven6: Service {
    fn drive(&mut self);
}

impl Driven6 for absd_net::Stack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}

impl Driven6 for NativeStack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}

const SCOPE: u32 = 1;

pub fn config() -> Config {
    Config { address: OUR6, prefix_len: 64, scope: SCOPE }
}

pub fn reference6(wire: &Rc<RefCell<Wire>>) -> absd_net::Stack<End> {
    let mut stack = super::contract::reference(wire, 24, None);
    stack.configure_ipv6(config()).unwrap();
    stack
}

pub fn native6(wire: &Rc<RefCell<Wire>>) -> NativeStack<End> {
    let mut stack = super::contract::native(wire, 24, None);
    stack.configure_ipv6(config()).unwrap();
    stack
}

/// The peer: answers NS for PEER6 (and OTHER6, as a stranger on the same
/// link), echoes UDP to PEER6, and records what our engine sent.
#[derive(Default)]
pub struct Peer6 {
    pub sent_udp: Vec<Vec<u8>>,
    pub echo: bool,
}

impl Peer6 {
    pub fn step(&mut self, wire: &Rc<RefCell<Wire>>) {
        let inbound: Vec<Vec<u8>> = wire.borrow_mut().queues[1].drain(..).collect();
        for frame in inbound {
            let Some(seen) = smoltcp6(&frame) else { continue };
            match seen.body {
                Body6::Ns { target, option: Some(mac) } if target == PEER6 || target == OTHER6 => {
                    let (our_mac, us) = if target == PEER6 { (PEER_MAC, PEER6) } else { (OTHER_MAC, OTHER6) };
                    let mut reply = na(our_mac, us, seen.source, us, true, true, Some(our_mac));
                    reply[..6].copy_from_slice(&mac);
                    wire.borrow_mut().queues[0].push_back(reply);
                }
                Body6::Udp { source_port, destination_port, payload } if seen.destination == PEER6 => {
                    self.sent_udp.push(frame[14..].to_vec());
                    if self.echo {
                        let echo = ethernet6(OUR_MAC, PEER_MAC, &udp6_ip(PEER6, seen.source, destination_port, source_port, &payload));
                        wire.borrow_mut().queues[0].push_back(echo);
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn settle<S: Driven6>(stack: &mut S, peer: &mut Peer6, wire: &Rc<RefCell<Wire>>, ms: u64) {
    for _ in 0..ms {
        stack.drive();
        peer.step(wire);
        stack.drive();
        wire.borrow_mut().now_ms += 1;
    }
}

fn request(op: u8, peer: Address, data: &[u8], length: u16) -> Vec<u8> {
    let mut bytes = std::vec![s6::VERSION, op, 0, s6::FAMILY];
    bytes.extend_from_slice(&peer.ip);
    bytes.extend_from_slice(&peer.scope.to_be_bytes());
    bytes.extend_from_slice(&peer.port.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

const PEER: Address = Address { ip: PEER6, port: 5353, scope: SCOPE };
const NONE: Address = Address { ip: [0; 16], port: 0, scope: 0 };

fn icmp_error_frame(kind: u8, code: u8, rest: [u8; 4], quote: &[u8]) -> Vec<u8> {
    let mut ip = std::vec![0; 40 + 8 + quote.len()];
    crate::wire6::write_ipv6(&mut ip, 8 + quote.len(), 58, 64, PEER6, OUR6);
    crate::wire6::write_icmpv6(&mut ip[40..], PEER6, OUR6, kind, code, rest, quote);
    ethernet6(OUR_MAC, PEER_MAC, &ip)
}

/// One scripted session; every reply, labelled, byte for byte.
fn script<S: Driven6>(stack: &mut S, wire: &Rc<RefCell<Wire>>) -> Vec<(&'static str, Vec<u8>)> {
    let mut log = Vec::new();
    let mut peer = Peer6 { echo: true, ..Default::default() };
    // Admission, before any traffic.
    let denied = |stack: &mut S, local_port, peer| stack.ipv6_bind(Grant { local_port, peer }).err();
    for (label, port, address) in [
        ("grant wrong scope", 7002, Address { scope: 2, ..PEER }),
        ("grant privileged port", 1023, PEER),
        ("grant zero peer port", 7002, Address { port: 0, ..PEER }),
        ("grant own address", 7002, Address { ip: OUR6, ..PEER }),
        ("grant off prefix", 7002, Address { ip: OFF6, ..PEER }),
        ("grant link-local peer", 7002, Address { ip: PEER_LL, ..PEER }),
        ("grant multicast peer", 7002, Address { ip: ALL_NODES, ..PEER }),
    ] {
        log.push((label, std::format!("{:?}", denied(stack, port, address)).into_bytes()));
    }
    let mut session = Session::grant(stack, Grant { local_port: 7002, peer: PEER }).unwrap();
    log.push(("grant in use", std::format!("{:?}", denied(stack, 7002, PEER)).into_bytes()));
    // Past the native engine's DAD (the reference does none).
    settle(stack, &mut peer, wire, DAD_MS + 10);
    let run = |stack: &mut S, session: &mut Session, bytes: Vec<u8>| {
        let mut reply = [0; s6::MAX_MESSAGE];
        let length = session.request(stack, &bytes, &mut reply);
        reply[..length].to_vec()
    };
    let sent = b"ipv6 datagram contract";
    for (label, bytes) in [
        ("short", std::vec![2, 2, 3]),
        ("unknown op", request(9, PEER, b"", 0)),
        ("send other peer", request(s6::SEND, Address { port: 5354, ..PEER }, b"x", 1)),
        ("send other scope", request(s6::SEND, Address { scope: 9, ..PEER }, b"x", 1)),
        ("send length mismatch", request(s6::SEND, PEER, b"xy", 1)),
        ("send oversize", request(s6::SEND, PEER, &[0; ipv6::MAX_DATAGRAM + 1], (ipv6::MAX_DATAGRAM + 1) as u16)),
        ("receive nothing", request(s6::RECEIVE, NONE, b"", 64)),
        ("receive names a peer", request(s6::RECEIVE, PEER, b"", 64)),
        ("feedback nothing", request(s6::FEEDBACK, NONE, b"", 0)),
        ("send", request(s6::SEND, PEER, sent, sent.len() as u16)),
    ] {
        log.push((label, run(stack, &mut session, bytes)));
    }
    settle(stack, &mut peer, wire, 20);
    log.push(("receive too small", run(stack, &mut session, request(s6::RECEIVE, NONE, b"", 4))));
    log.push(("receive", run(stack, &mut session, request(s6::RECEIVE, NONE, b"", 64))));
    log.push(("receive again", run(stack, &mut session, request(s6::RECEIVE, NONE, b"", 64))));
    // A stranger on the link sends to our port: never delivered.
    let stranger = ethernet6(OUR_MAC, OTHER_MAC, &udp6_ip(OTHER6, OUR6, 5353, 7002, b"stranger"));
    wire.borrow_mut().queues[0].push_back(stranger);
    settle(stack, &mut peer, wire, 5);
    log.push(("receive after stranger", run(stack, &mut session, request(s6::RECEIVE, NONE, b"", 64))));
    // Feedback: an error quoting exactly what was submitted.
    let quoted = peer.sent_udp.last().cloned().expect("the peer saw our datagram");
    let mut altered = quoted.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    wire.borrow_mut().queues[0].push_back(icmp_error_frame(1, 4, [0; 4], &altered));
    settle(stack, &mut peer, wire, 2);
    log.push(("feedback altered quote", run(stack, &mut session, request(s6::FEEDBACK, NONE, b"", 0))));
    peer.echo = false;
    log.push(("send for unreachable", run(stack, &mut session, request(s6::SEND, PEER, b"two", 3))));
    settle(stack, &mut peer, wire, 2);
    let quoted = peer.sent_udp.last().cloned().unwrap();
    wire.borrow_mut().queues[0].push_back(icmp_error_frame(1, 4, [0; 4], &quoted));
    settle(stack, &mut peer, wire, 2);
    log.push(("feedback unreachable", run(stack, &mut session, request(s6::FEEDBACK, NONE, b"", 0))));
    log.push(("feedback spent", run(stack, &mut session, request(s6::FEEDBACK, NONE, b"", 0))));
    log.push(("send for too big", run(stack, &mut session, request(s6::SEND, PEER, b"three", 5))));
    settle(stack, &mut peer, wire, 2);
    let quoted = peer.sent_udp.last().cloned().unwrap();
    wire.borrow_mut().queues[0].push_back(icmp_error_frame(2, 0, 1280u32.to_be_bytes(), &quoted));
    wire.borrow_mut().queues[0].push_back(icmp_error_frame(2, 0, 1280u32.to_be_bytes(), &quoted));
    settle(stack, &mut peer, wire, 2);
    log.push(("feedback too big", run(stack, &mut session, request(s6::FEEDBACK, NONE, b"", 0))));
    log.push(("feedback replay", run(stack, &mut session, request(s6::FEEDBACK, NONE, b"", 0))));
    log.push(("send for late error", run(stack, &mut session, request(s6::SEND, PEER, b"four", 4))));
    settle(stack, &mut peer, wire, 2);
    let quoted = peer.sent_udp.last().cloned().unwrap();
    settle(stack, &mut peer, wire, 1100);
    wire.borrow_mut().queues[0].push_back(icmp_error_frame(3, 0, [0; 4], &quoted));
    settle(stack, &mut peer, wire, 2);
    log.push(("feedback late", run(stack, &mut session, request(s6::FEEDBACK, NONE, b"", 0))));
    // A failed link send invalidates earlier correlation (`Feedback::lost`):
    // an error quoting a datagram sent before it is no longer matched.
    log.push(("send before loss", run(stack, &mut session, request(s6::SEND, PEER, b"five", 4))));
    settle(stack, &mut peer, wire, 2);
    let quoted = peer.sent_udp.last().cloned().unwrap();
    wire.borrow_mut().refuse_send = true;
    log.push(("send refused by link", run(stack, &mut session, request(s6::SEND, PEER, b"six", 3))));
    settle(stack, &mut peer, wire, 2);
    wire.borrow_mut().refuse_send = false;
    wire.borrow_mut().queues[0].push_back(icmp_error_frame(1, 4, [0; 4], &quoted));
    settle(stack, &mut peer, wire, 2);
    log.push(("feedback after loss", run(stack, &mut session, request(s6::FEEDBACK, NONE, b"", 0))));
    // Correlation resumes with the next successful send.
    log.push(("send after loss", run(stack, &mut session, request(s6::SEND, PEER, b"seven", 5))));
    settle(stack, &mut peer, wire, 2);
    let quoted = peer.sent_udp.last().cloned().unwrap();
    wire.borrow_mut().queues[0].push_back(icmp_error_frame(1, 4, [0; 4], &quoted));
    settle(stack, &mut peer, wire, 2);
    log.push(("feedback after recovery", run(stack, &mut session, request(s6::FEEDBACK, NONE, b"", 0))));
    // Exhaustion: eight endpoints in all.
    let mut extra = Vec::new();
    for port in 0..ipv6::MAX_ENDPOINTS as u16 {
        let result = stack.ipv6_bind(Grant { local_port: 8000 + port, peer: PEER });
        log.push(("exhaust", std::format!("{:?}", result.as_ref().err()).into_bytes()));
        if let Ok(endpoint) = result {
            extra.push(endpoint);
        }
    }
    for endpoint in extra {
        log.push(("close extra", std::format!("{:?}", stack.ipv6_close(endpoint)).into_bytes()));
    }
    log.push(("close", run(stack, &mut session, request(s6::CLOSE, NONE, b"", 0))));
    log.push(("receive after close", run(stack, &mut session, request(s6::RECEIVE, NONE, b"", 64))));
    log.push(("close again", run(stack, &mut session, request(s6::CLOSE, NONE, b"", 0))));
    // Link down fences; a bind reports it; recovery needs fresh grants.
    let mut live = Session::grant(stack, Grant { local_port: 7003, peer: PEER }).unwrap();
    wire.borrow_mut().link_up = false;
    log.push(("send link down", run(stack, &mut live, request(s6::SEND, PEER, b"x", 1))));
    log.push(("bind link down", std::format!("{:?}", denied(stack, 7004, PEER)).into_bytes()));
    wire.borrow_mut().link_up = true;
    log.push(("send after link up", run(stack, &mut live, request(s6::SEND, PEER, b"x", 1))));
    // Clock rewind fences too.
    let mut rewound = Session::grant(stack, Grant { local_port: 7005, peer: PEER }).unwrap();
    wire.borrow_mut().now_ms -= 10;
    log.push(("send after rewind", run(stack, &mut rewound, request(s6::SEND, PEER, b"x", 1))));
    log.push(("send after rewind again", run(stack, &mut rewound, request(s6::SEND, PEER, b"x", 1))));
    log
}

#[test]
fn ipv6_session_replies_identical_on_both_engines() {
    let wire_a = wire();
    let mut a = reference6(&wire_a);
    let expected = script(&mut a, &wire_a);
    let wire_b = wire();
    let mut b = native6(&wire_b);
    let observed = script(&mut b, &wire_b);
    assert_eq!(expected.len(), observed.len());
    for ((label, want), (_, got)) in expected.iter().zip(&observed) {
        assert_eq!(got, want, "step {label:?}: native {got:02x?} reference {want:02x?}");
    }
    // Not vacuous: the echo came back, and both kinds of feedback matched.
    let find = |label: &str| &expected.iter().find(|(l, _)| *l == label).unwrap().1;
    assert_eq!(&find("receive")[s6::HEADER..], b"ipv6 datagram contract");
    assert_eq!(find("receive too small")[2], ipv6::Error::TooSmall { needed: 0 }.code());
    assert_eq!(&find("feedback unreachable")[s6::HEADER..], &[1, 4, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&find("feedback too big")[s6::HEADER..], &[2, 0, 0, 0, 0, 0, 5, 0]);
    assert_eq!(find("feedback replay")[2], ipv6::Error::Again.code());
    assert_eq!(find("feedback late")[2], ipv6::Error::Again.code());
    assert_eq!(find("feedback after loss")[2], ipv6::Error::Again.code());
    assert_eq!(&find("feedback after recovery")[s6::HEADER..], &[1, 4, 0, 0, 0, 0, 0, 0]);
    assert_eq!(find("receive after stranger")[2], ipv6::Error::Again.code());
    assert_eq!(find("send link down")[2], ipv6::Error::LinkDown.code());
    assert_eq!(find("send after rewind")[2], ipv6::Error::Stale.code());
}

#[test]
fn ipv6_configuration_and_admission_match_reference() {
    let mut rng = Rng(0x5eed_0156_0006);
    let wire_a = wire();
    let mut a = super::contract::reference(&wire_a, 24, None);
    let wire_b = wire();
    let mut b = super::contract::native(&wire_b, 24, None);
    for bad in [
        Config { scope: 0, ..config() },
        Config { prefix_len: 0, ..config() },
        Config { prefix_len: 129, ..config() },
        Config { address: ALL_NODES, ..config() },
        Config { address: [0; 16], ..config() },
    ] {
        assert_eq!(a.configure_ipv6(bad), b.configure_ipv6(bad), "{bad:?}");
    }
    // Before configuration: denied on both.
    let grant = Grant { local_port: 7000, peer: PEER };
    assert_eq!(a.ipv6_bind(grant).err(), b.ipv6_bind(grant).err());
    a.configure_ipv6(config()).unwrap();
    b.configure_ipv6(config()).unwrap();
    assert_eq!(a.configure_ipv6(config()), b.configure_ipv6(config()));
    assert_eq!(a.ipv6_config(), b.ipv6_config());
    let mut peers: Vec<[u8; 16]> = std::vec![PEER6, OTHER6, OUR6, OFF6, PEER_LL, ALL_NODES, [0; 16]];
    for _ in 0..300 {
        let mut ip = PEER6;
        // Vary bytes around the /64 boundary and the leading bits.
        let at = [0usize, 1, 6, 7, 8, 15][rng.below(6)];
        ip[at] = rng.next() as u8;
        peers.push(ip);
    }
    let mut admitted = 0;
    for (i, ip) in peers.into_iter().enumerate() {
        let grant = Grant { local_port: 7000 + (i % 3000) as u16, peer: Address { ip, port: 53, scope: SCOPE } };
        let (ra, rb) = (a.ipv6_bind(grant), b.ipv6_bind(grant));
        assert_eq!(ra.as_ref().err(), rb.as_ref().err(), "{ip:02x?}");
        if let (Ok(ea), Ok(eb)) = (ra, rb) {
            admitted += 1;
            a.ipv6_close(ea).unwrap();
            b.ipv6_close(eb).unwrap();
        }
    }
    assert!(admitted > 20, "{admitted}");
}

#[test]
fn ipv6_configuration_holds_ipv4_reconfiguration_on_both_engines() {
    use absd_net::serve::Host;
    let wire_a = wire();
    let mut a = super::contract::reference(&wire_a, 24, None);
    let wire_b = wire();
    let mut b = super::contract::native(&wire_b, 24, None);
    let moved = absd_net::Config { address: core::net::Ipv4Addr::new(10, 0, 2, 16), ..absd_net::Config::qemu_user() };
    assert!(!Host::configuration_busy(&a) && !Host::configuration_busy(&b));
    assert_eq!(Host::reconfigure_ipv4(&mut a, moved), Ok(()));
    assert_eq!(Host::reconfigure_ipv4(&mut b, moved), Ok(()));
    a.configure_ipv6(config()).unwrap();
    b.configure_ipv6(config()).unwrap();
    // IPv6 is configured for the engine's life: IPv4 stays as it is.
    assert!(Host::configuration_busy(&a) && Host::configuration_busy(&b));
    let back = absd_net::Config::qemu_user();
    assert_eq!(Host::reconfigure_ipv4(&mut a, back), Err(absd_net::NetError::InUse));
    assert_eq!(Host::reconfigure_ipv4(&mut b, back), Err(absd_net::NetError::InUse));
}

// ---- The framed IPv6 datagram channel on both engines -------------------
//
// `ipv6::channel::Channel` is generic over the engine (#156 N3): the same
// framed requests produce the same framed replies on both engines, and the
// FEEDBACK guard holds a reply back across a failed link send by another
// endpoint (the generation the stamp names moves on), on both engines.

use super::stream_contract::TestPipe;
use absd_net::ipv6::channel::Channel;
use std::collections::VecDeque;

/// A pipe whose writes can be held (the consumer is not reading).
struct HeldPipe {
    inner: TestPipe,
    held: bool,
}

impl absd_net::datagram::channel::Pipe for HeldPipe {
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, i64> {
        self.inner.read(buffer)
    }
    fn write(&mut self, buffer: &[u8]) -> Result<Option<usize>, i64> {
        if self.held { Ok(None) } else { self.inner.write(buffer) }
    }
    fn now_ms(&self) -> u64 {
        self.inner.now_ms()
    }
}

fn framed<S: Driven6>(channel: &mut Channel, stack: &mut S, pipe: &mut HeldPipe, bytes: &[u8]) -> (bool, Vec<u8>) {
    pipe.inner.input.extend((bytes.len() as u16).to_be_bytes());
    pipe.inner.input.extend(bytes.iter().copied());
    for _ in 0..200 {
        if !channel.poll(stack, pipe) {
            return (false, Vec::new());
        }
        let out = &mut pipe.inner.output;
        if out.len() >= 2 {
            let length = usize::from(u16::from_be_bytes([out[0], out[1]]));
            if out.len() >= 2 + length {
                let reply = out[2..2 + length].to_vec();
                out.drain(..2 + length);
                return (channel.live(), reply);
            }
        }
        if pipe.held && pipe.inner.input.is_empty() {
            break;
        }
    }
    (channel.live(), Vec::new())
}

fn channel_script<S: Driven6>(stack: &mut S, wire: &Rc<RefCell<Wire>>, lose: bool) -> Vec<(&'static str, Vec<u8>)> {
    let mut log = Vec::new();
    let mut peer = Peer6 { echo: true, ..Default::default() };
    let mut channel = Channel::grant(stack, Grant { local_port: 7002, peer: PEER }).unwrap();
    settle(stack, &mut peer, wire, DAD_MS + 10);
    let mut pipe = HeldPipe {
        inner: TestPipe { wire: wire.clone(), input: VecDeque::new(), output: Vec::new() },
        held: false,
    };
    let mut record = |label, (live, reply): (bool, Vec<u8>)| {
        let mut bytes = std::vec![u8::from(live)];
        bytes.extend(reply);
        log.push((label, bytes));
    };
    record("send", framed(&mut channel, stack, &mut pipe, &request(s6::SEND, PEER, b"one", 3)));
    settle(stack, &mut peer, wire, 3);
    record("receive", framed(&mut channel, stack, &mut pipe, &request(s6::RECEIVE, NONE, b"", 64)));
    record("wrong peer", framed(&mut channel, stack, &mut pipe, &request(s6::SEND, Address { port: 9, ..PEER }, b"x", 1)));
    peer.echo = false;
    // An unreachable for a sent datagram, released normally.
    record("send for unreachable", framed(&mut channel, stack, &mut pipe, &request(s6::SEND, PEER, b"two", 3)));
    settle(stack, &mut peer, wire, 2);
    let quoted = peer.sent_udp.last().cloned().unwrap();
    wire.borrow_mut().queues[0].push_back(icmp_error_frame(1, 4, [0; 4], &quoted));
    settle(stack, &mut peer, wire, 2);
    record("feedback", framed(&mut channel, stack, &mut pipe, &request(s6::FEEDBACK, NONE, b"", 0)));
    // Another, whose FEEDBACK reply is held by the consumer; a failed link
    // send (an echo reply the link refuses) in between when `lose`.
    record("send for held", framed(&mut channel, stack, &mut pipe, &request(s6::SEND, PEER, b"three", 5)));
    settle(stack, &mut peer, wire, 2);
    let quoted = peer.sent_udp.last().cloned().unwrap();
    wire.borrow_mut().queues[0].push_back(icmp_error_frame(1, 4, [0; 4], &quoted));
    settle(stack, &mut peer, wire, 2);
    pipe.held = true;
    record("feedback held", framed(&mut channel, stack, &mut pipe, &request(s6::FEEDBACK, NONE, b"", 0)));
    // A second endpoint's send the link refuses, when `lose`.
    let mut other = Session::grant(stack, Grant { local_port: 7003, peer: PEER }).unwrap();
    if lose {
        wire.borrow_mut().refuse_send = true;
        let mut reply = [0; s6::MAX_MESSAGE];
        let n = other.request(stack, &request(s6::SEND, PEER, b"lost", 4), &mut reply);
        record("refused send", (true, reply[..n].to_vec()));
        stack.drive();
        wire.borrow_mut().refuse_send = false;
    }
    other.revoke(stack);
    pipe.held = false;
    let mut released = (channel.live(), Vec::new());
    for _ in 0..20 {
        if !channel.poll(stack, &mut pipe) {
            released = (false, Vec::new());
            break;
        }
        let out = &pipe.inner.output;
        if out.len() >= 2 && out.len() >= 2 + usize::from(u16::from_be_bytes([out[0], out[1]])) {
            released = (channel.live(), out[2..].to_vec());
            break;
        }
    }
    record("held reply released", released);
    log
}

#[test]
fn ipv6_channel_replies_and_feedback_guard_match_on_both_engines() {
    for lose in [false, true] {
        let wire_a = wire();
        let mut reference = reference6(&wire_a);
        let expected = channel_script(&mut reference, &wire_a, lose);
        let wire_b = wire();
        let mut native = native6(&wire_b);
        let observed = channel_script(&mut native, &wire_b, lose);
        assert_eq!(expected.len(), observed.len());
        for ((label, want), (_, got)) in expected.iter().zip(&observed) {
            assert_eq!(got, want, "lose={lose} step {label:?}: native {got:02x?} reference {want:02x?}");
        }
        let find = |label: &str| &expected.iter().find(|(l, _)| *l == label).unwrap().1;
        assert_eq!(find("receive")[0], 1);
        assert_eq!(&find("receive")[1 + s6::HEADER..], b"one");
        assert_eq!(find("feedback")[0], 1);
        assert_eq!(find("feedback")[3], 0, "feedback answered");
        let released = find("held reply released");
        if lose {
            // The guard: the reply named an older generation; the channel ends.
            assert_eq!(released.as_slice(), &[0], "revoked, nothing released");
        } else {
            assert_eq!(released[0], 1, "released, still live");
            assert!(released.len() > 1 + s6::HEADER, "{released:?}");
        }
    }
}

#[test]
fn feedback_cleanup_is_idempotent_and_stale_revoke_preserves_successor() {
    let link = wire();
    let mut stack = native6(&link);
    let grant = Grant { local_port: 7002, peer: PEER };
    assert!(stack.service_resources_idle());
    let mut first = Channel::grant(&mut stack, grant).unwrap();
    assert!(!stack.service_resources_idle());
    first.revoke(&mut stack);
    assert!(stack.service_resources_idle());
    let mut second = Channel::grant(&mut stack, grant).unwrap();
    first.revoke(&mut stack);
    assert_eq!(stack.ipv6_endpoint_count(), 1);
    assert!(!stack.service_resources_idle());
    second.revoke(&mut stack);
    second.revoke(&mut stack);
    assert!(stack.service_resources_idle());
}

#[test]
fn dad_submission_failure_keeps_address_unavailable_until_fresh_probe() {
    let wire = wire();
    let mut stack = super::contract::native(&wire, 24, None);
    wire.borrow_mut().refuse_send = true;
    assert_eq!(stack.configure_ipv6(config()), Err(ipv6::Error::Again));
    wire.borrow_mut().now_ms += DAD_MS + 1;
    stack.poll();
    assert_eq!(stack.engine().ipv6_state(), None);
    wire.borrow_mut().refuse_send = false;
    stack.configure_ipv6(config()).unwrap();
    assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Tentative));
    wire.borrow_mut().now_ms += DAD_MS;
    stack.poll();
    assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Preferred));
}

#[test]
fn dad_submission_tracks_the_solicitation_independently_of_queued_arp() {
    use super::support::{OUR_IP, PEER_IP, arp_request};
    for refused in [0x0806, 0x86dd] {
        let wire = wire();
        let mut stack = super::contract::native(&wire, 24, None);
        stack.engine_for_tests().ingress(&arp_request(PEER_MAC, PEER_IP, OUR_IP), 0);
        assert_eq!(stack.engine().tx_queued(), 1);
        wire.borrow_mut().refuse_ethertype = Some(refused);
        let result = stack.configure_ipv6(config());
        let w = wire.borrow();
        assert_eq!(w.captured.len(), 1);
        if refused == 0x0806 {
            assert_eq!(result, Ok(()));
            assert_eq!(&w.captured[0][12..14], &[0x86, 0xdd]);
        } else {
            assert_eq!(result, Err(ipv6::Error::Again));
            assert_eq!(&w.captured[0][12..14], &[8, 6]);
        }
    }
}

#[test]
fn dad_submission_requires_carrier_and_a_fresh_window_after_loss() {
    let wire = wire();
    let mut stack = super::contract::native(&wire, 24, None);
    wire.borrow_mut().link_up = false;
    assert_eq!(stack.configure_ipv6(config()), Err(ipv6::Error::LinkDown));
    assert_eq!(stack.engine().ipv6_state(), None);
    wire.borrow_mut().link_up = true;
    stack.configure_ipv6(config()).unwrap();
    wire.borrow_mut().link_up = false;
    wire.borrow_mut().now_ms += DAD_MS + 1;
    stack.poll();
    assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Tentative));
    wire.borrow_mut().link_up = true;
    wire.borrow_mut().refuse_send = true;
    stack.poll();
    wire.borrow_mut().refuse_send = false;
    stack.poll();
    assert_eq!(wire.borrow().captured.len(), 1);
    wire.borrow_mut().now_ms += DAD_MS;
    stack.poll();
    assert_eq!(wire.borrow().captured.len(), 2);
    wire.borrow_mut().now_ms += DAD_MS - 1;
    stack.poll();
    assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Tentative));
    wire.borrow_mut().now_ms += 1;
    stack.poll();
    assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Preferred));
}

#[test]
fn dad_submission_wait_observations_invalidate_the_old_deadline() {
    use super::support::{OUR_IP, PEER_IP, arp_request};
    for case in ["send", "receive", "down"] {
        let wire = wire();
        let mut stack = native6(&wire);
        match case {
            "send" => {
                stack.engine_for_tests().ingress(&arp_request(PEER_MAC, PEER_IP, OUR_IP), 0);
                wire.borrow_mut().refuse_send = true;
            }
            "receive" => wire.borrow_mut().disabled = true,
            _ => wire.borrow_mut().link_up = false,
        }
        stack.wait(1);
        {
            let mut w = wire.borrow_mut();
            w.disabled = false;
            w.link_up = true;
            w.refuse_send = false;
            w.now_ms += DAD_MS + 1;
        }
        stack.poll();
        assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Tentative), "{case}");
        wire.borrow_mut().now_ms += DAD_MS;
        stack.poll();
        assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Preferred), "{case}");
    }
}

#[test]
fn dad_observation_drains_a_queued_conflict_before_using_the_address() {
    for conflict in [true, false] {
        let wire = wire();
        let mut stack = native6(&wire);
        {
            let mut w = wire.borrow_mut();
            w.now_ms += DAD_MS;
            for _ in 0..crate::adapter::RX_BUDGET {
                w.queues[0].push_back(std::vec![0; 60]);
            }
            if conflict {
                w.queues[0].push_back(na(OTHER_MAC, OUR6, ALL_NODES, OUR6, false, true, Some(OTHER_MAC)));
            }
        }
        stack.poll();
        assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Tentative));
        stack.poll();
        let expected = if conflict { crate::AddressState::Duplicate } else { crate::AddressState::Preferred };
        assert_eq!(stack.engine().ipv6_state(), Some(expected));
    }
}

#[test]
fn dad_observation_restarts_on_new_misses_or_counter_reset_only() {
    for next in [9, 0, 8] {
        let wire = wire();
        wire.borrow_mut().rx_missed = 8;
        let mut stack = native6(&wire);
        wire.borrow_mut().rx_missed = next;
        wire.borrow_mut().now_ms += DAD_MS;
        stack.poll();
        if next != 8 {
            assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Tentative));
            assert_eq!(wire.borrow().captured.len(), 2);
            wire.borrow_mut().now_ms += DAD_MS;
            stack.poll();
        }
        assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Preferred));
    }
}

#[test]
fn dad_observation_requires_readable_counters_across_each_submission() {
    let wire = wire();
    let mut stack = super::contract::native(&wire, 24, None);
    wire.borrow_mut().refuse_read = true;
    assert_eq!(stack.configure_ipv6(config()), Err(ipv6::Error::LinkUnknown));
    wire.borrow_mut().refuse_read = false;
    wire.borrow_mut().miss_on_send = true;
    assert_eq!(stack.configure_ipv6(config()), Err(ipv6::Error::Again));
    assert_eq!(stack.engine().ipv6_state(), None);
    wire.borrow_mut().miss_on_send = false;
    stack.configure_ipv6(config()).unwrap();
    wire.borrow_mut().refuse_read = true;
    wire.borrow_mut().now_ms += DAD_MS;
    stack.poll();
    assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Tentative));
    wire.borrow_mut().refuse_read = false;
    wire.borrow_mut().miss_on_send = true;
    stack.poll();
    wire.borrow_mut().miss_on_send = false;
    wire.borrow_mut().now_ms += DAD_MS;
    stack.poll();
    assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Tentative));
    wire.borrow_mut().now_ms += DAD_MS;
    stack.poll();
    assert_eq!(stack.engine().ipv6_state(), Some(crate::AddressState::Preferred));
}
