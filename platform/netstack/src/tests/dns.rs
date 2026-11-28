//! The existing native DNS client (`absd_net::dns::Resolver` over the
//! `Datagram` pipe transport) through the unchanged `Channel`, on both
//! engines, against a scripted DNS peer built with smoltcp's emitters.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

use absd_net::datagram::{
    self as d, Address, Grant,
    channel::{Channel, Pipe, transact},
};
use absd_net::dns::{self, Datagram, Resolver};

use super::contract::{Driven, answer_arp, native, reference};
use super::link::*;
use super::support::*;
use crate::Drop;

const DNS_PORT: u16 = 5353;
const CLOSED_PORT: u16 = 9;

fn name_of(query: &[u8]) -> Option<(String, usize)> {
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let size = usize::from(*query.get(at)?);
        at += 1;
        if size == 0 {
            break;
        }
        labels.push(String::from_utf8(query.get(at..at + size)?.to_vec()).ok()?);
        at += size;
    }
    Some((labels.join("."), at + 4))
}

fn response(query: &[u8], rcode: u16, answers: &[&[u8]]) -> Vec<u8> {
    let (_, end) = name_of(query).unwrap();
    let mut out = query[..2].to_vec();
    out.extend_from_slice(&(0x8180 | rcode).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&query[12..end]);
    for answer in answers {
        out.extend_from_slice(answer);
    }
    out
}

fn a_record(address: [u8; 4]) -> Vec<u8> {
    let mut rr = std::vec![0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4];
    rr.extend_from_slice(&address);
    rr
}

/// The scripted resolver on the far side of the wire.
struct Peer {
    queries: Vec<String>,
    /// Ordinary answers emitted, by name.
    answered: Vec<String>,
}

impl Peer {
    fn serve(&mut self, wire: &Rc<RefCell<Wire>>) {
        let inbound: Vec<Vec<u8>> = wire.borrow_mut().queues[1].drain(..).collect();
        for frame in inbound {
            if let Some(reply) = answer_arp(&frame) {
                wire.borrow_mut().queues[0].push_back(reply);
                continue;
            }
            let Some((source, destination, sport, dport, query)) = smoltcp_udp(&frame) else {
                continue;
            };
            if destination != PEER_IP {
                continue;
            }
            if dport == CLOSED_PORT {
                // What Linux sends for a closed port.
                let reply = icmp_error(PEER_IP, PEER_MAC, 3, 3, [0; 4], &frame[14..14 + 28]);
                wire.borrow_mut().queues[0].push_back(reply);
                continue;
            }
            let Some((name, _)) = name_of(&query) else {
                continue;
            };
            self.queries.push(name.clone());
            let ok = response(&query, 0, &[&a_record([192, 0, 2, 9])]);
            let to_us = |payload: &[u8]| {
                udp_frame(OUR_MAC, PEER_MAC, PEER_IP, source, dport, sport, payload)
            };
            let mut frames: Vec<Vec<u8>> = Vec::new();
            match name.as_str() {
                "a.example" => frames.push(to_us(&ok)),
                "nx.example" => frames.push(to_us(&response(&query, 3, &[]))),
                "refused.example" => frames.push(to_us(&response(&query, 5, &[]))),
                "bad.example" => frames.push(to_us(&response(
                    &query,
                    0,
                    &[&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xff, 0xff]],
                ))),
                "absent.example" => {}
                "corrupt.example" => {
                    // Hostile copies of the answer first; then the answer.
                    let mut bad_udp = to_us(&ok);
                    *bad_udp.last_mut().unwrap() ^= 1;
                    let mut bad_ip = to_us(&ok);
                    bad_ip[22] ^= 1;
                    let mut truncated = to_us(&ok);
                    truncated.truncate(40);
                    let mut fragment = to_us(&ok);
                    fragment[20] = 0x20;
                    fix_ip(&mut fragment);
                    let spoof_port =
                        udp_frame(OUR_MAC, PEER_MAC, PEER_IP, source, dport + 1, sport, &ok);
                    let spoof_host = udp_frame(
                        OUR_MAC,
                        PEER_MAC,
                        [198, 51, 100, 66],
                        source,
                        dport,
                        sport,
                        &ok,
                    );
                    let other_mac = udp_frame(
                        [2, 4, 4, 4, 4, 4],
                        PEER_MAC,
                        PEER_IP,
                        source,
                        dport,
                        sport,
                        &ok,
                    );
                    let mut short_udp = to_us(&ok);
                    let short = (short_udp.len() - 34 - 1) as u16;
                    short_udp[38..40].copy_from_slice(&short.to_be_bytes());
                    frames.extend([
                        bad_udp,
                        bad_ip,
                        truncated,
                        fragment,
                        spoof_port,
                        spoof_host,
                        other_mac,
                        short_udp,
                        to_us(&ok),
                    ]);
                }
                "big.example" => {
                    // A reply too large for one frame arrives as two IPv4
                    // fragments; fragments are refused, so it never arrives.
                    let mut answers: Vec<Vec<u8>> = Vec::new();
                    for i in 0..120u8 {
                        answers.push(a_record([192, 0, 2, i]));
                    }
                    let refs: Vec<&[u8]> = answers.iter().map(Vec::as_slice).collect();
                    let whole = to_us(&response(&query, 0, &refs));
                    let ip = &whole[14..];
                    let mut first = whole[..14 + 20 + 1000].to_vec();
                    first[14 + 2..14 + 4].copy_from_slice(&1020u16.to_be_bytes());
                    first[14 + 6] = 0x20;
                    fix_ip(&mut first);
                    let mut second = whole[..14 + 20].to_vec();
                    second.extend_from_slice(&ip[20 + 1000..]);
                    let length = (20 + ip.len() - 20 - 1000) as u16;
                    second[14 + 2..14 + 4].copy_from_slice(&length.to_be_bytes());
                    second[14 + 6..14 + 8].copy_from_slice(&(1000u16 / 8).to_be_bytes());
                    fix_ip(&mut second);
                    frames.extend([first, second]);
                }
                _ => {}
            }
            if !frames.is_empty() && name != "big.example" {
                self.answered.push(name);
            }
            wire.borrow_mut().queues[0].extend(frames);
        }
    }
}

struct World<S: Driven> {
    stack: S,
    wire: Rc<RefCell<Wire>>,
    channel: Option<Channel>,
    to_holder: VecDeque<u8>,
    to_client: VecDeque<u8>,
    peer: Peer,
}

/// The NIC holder's side of the pipe.
struct HolderPipe<'a> {
    input: &'a mut VecDeque<u8>,
    output: &'a mut VecDeque<u8>,
    now_ms: u64,
}

impl Pipe for HolderPipe<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, i64> {
        if self.input.is_empty() {
            return Ok(None);
        }
        let n = buffer.len().min(self.input.len());
        for byte in buffer.iter_mut().take(n) {
            *byte = self.input.pop_front().unwrap();
        }
        Ok(Some(n))
    }
    fn write(&mut self, buffer: &[u8]) -> Result<Option<usize>, i64> {
        self.output.extend(buffer);
        Ok(Some(buffer.len()))
    }
    fn now_ms(&self) -> u64 {
        self.now_ms
    }
}

impl<S: Driven> World<S> {
    /// One millisecond of the whole system.
    fn pump(&mut self) {
        let now_ms = self.wire.borrow().now_ms;
        if let Some(channel) = &mut self.channel {
            let mut pipe = HolderPipe {
                input: &mut self.to_holder,
                output: &mut self.to_client,
                now_ms,
            };
            channel.poll(&mut self.stack, &mut pipe);
        }
        self.stack.drive();
        self.peer.serve(&self.wire);
        self.stack.drive();
        self.wire.borrow_mut().now_ms += 1;
    }
}

/// The DNS client's side: every call lets the world run.
struct ClientPipe<S: Driven>(Rc<RefCell<World<S>>>);

impl<S: Driven> Pipe for ClientPipe<S> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, i64> {
        let mut world = self.0.borrow_mut();
        world.pump();
        if world.to_client.is_empty() {
            return Ok(None);
        }
        let n = buffer.len().min(world.to_client.len());
        for byte in buffer.iter_mut().take(n) {
            *byte = world.to_client.pop_front().unwrap();
        }
        Ok(Some(n))
    }
    fn write(&mut self, buffer: &[u8]) -> Result<Option<usize>, i64> {
        let mut world = self.0.borrow_mut();
        world.to_holder.extend(buffer);
        world.pump();
        Ok(Some(buffer.len()))
    }
    fn now_ms(&self) -> u64 {
        self.0.borrow().wire.borrow().now_ms
    }
}

fn no_pause(_: u64) {}

fn world<S: Driven>(
    mut stack: S,
    wire: Rc<RefCell<Wire>>,
    peer_port: u16,
) -> Rc<RefCell<World<S>>> {
    let grant = Grant {
        local_port: 7002,
        peer: Address {
            ip: PEER_IP,
            port: peer_port,
        },
    };
    let channel = Channel::grant(&mut stack, grant).unwrap();
    Rc::new(RefCell::new(World {
        stack,
        wire,
        channel: Some(channel),
        to_holder: VecDeque::new(),
        to_client: VecDeque::new(),
        peer: Peer {
            queries: Vec::new(),
            answered: Vec::new(),
        },
    }))
}

fn resolver<S: Driven>(
    world: &Rc<RefCell<World<S>>>,
    port: u16,
) -> Resolver<Datagram<ClientPipe<S>>> {
    Resolver::new(
        Datagram::new(
            ClientPipe(world.clone()),
            Address { ip: PEER_IP, port },
            no_pause,
        ),
        0x4242,
    )
}

type Outcome = Result<[u8; 4], dns::Error>;
type Outcomes = Vec<(&'static str, Outcome)>;

fn first(result: Result<dns::Answer, dns::Error>) -> Outcome {
    result.map(|answer| answer.addresses[0])
}

/// The suite, in order, on one resolver; then a timeout on a fresh one.
fn suite<S: Driven>(stack: S, wire: Rc<RefCell<Wire>>) -> (Outcomes, Rc<RefCell<World<S>>>) {
    let world = world(stack, wire, DNS_PORT);
    let mut outcomes = Vec::new();
    let mut r = resolver(&world, DNS_PORT);
    for name in [
        "a.example",
        "nx.example",
        "refused.example",
        "bad.example",
        "corrupt.example",
        "a.example",
    ] {
        outcomes.push((name, first(r.lookup(name))));
    }
    // A request naming another peer is refused by the grant, not sent.
    let mut denied = [0u8; 12];
    denied[0] = d::VERSION;
    denied[1] = d::SEND;
    denied[4..8].copy_from_slice(&PEER_IP);
    denied[8..10].copy_from_slice(&(DNS_PORT + 1).to_be_bytes());
    let mut reply = [0; d::MAX_MESSAGE];
    transact(&mut ClientPipe(world.clone()), &denied, &mut reply, 1000).unwrap();
    outcomes.push((
        "denied",
        if reply[2] == d::Error::Denied.code() {
            Err(dns::Error::Refused)
        } else {
            Ok([0; 4])
        },
    ));
    outcomes.push(("big.example", first(r.lookup("big.example"))));
    outcomes.push(("after-timeout", first(r.lookup("a.example"))));
    (outcomes, world)
}

fn expected() -> Vec<(&'static str, Outcome)> {
    std::vec![
        ("a.example", Ok([192, 0, 2, 9])),
        ("nx.example", Err(dns::Error::NxDomain)),
        ("refused.example", Err(dns::Error::Refused)),
        ("bad.example", Err(dns::Error::Malformed)),
        ("corrupt.example", Ok([192, 0, 2, 9])),
        ("a.example", Ok([192, 0, 2, 9])),
        ("denied", Err(dns::Error::Refused)),
        ("big.example", Err(dns::Error::Timeout)),
        ("after-timeout", Err(dns::Error::Transport(d::Error::Stale))),
    ]
}

#[test]
fn dns_suite_on_native_engine() {
    let wire = wire();
    let (outcomes, world) = suite(native(&wire, 24, None), wire.clone());
    assert_eq!(outcomes, expected());
    let world = world.borrow();
    let c = world.stack.counters();
    // Each hostile copy of corrupt.example's answer was refused for its own reason.
    for reason in [
        Drop::UdpChecksum,
        Drop::Ipv4Checksum,
        Drop::Ipv4TotalLength,
        Drop::LinkDestination,
        Drop::UdpMalformed,
    ] {
        assert_eq!(c.drop_count(reason), 1, "{reason:?}");
    }
    assert_eq!(c.drop_count(Drop::UdpPeerMismatch), 2);
    // corrupt's fragment plus big's two fragments for each of its two sends.
    assert_eq!(c.drop_count(Drop::Ipv4Fragment), 5);
    assert_eq!(world.stack.stats().udp_grant_dropped, 2);
    // big.example was asked twice (the resolver's one retry), never delivered.
    assert_eq!(
        world
            .peer
            .queries
            .iter()
            .filter(|n| *n == "big.example")
            .count(),
        2
    );
}

#[test]
fn dns_suite_on_reference_engine() {
    let wire = wire();
    let (outcomes, _) = suite(reference(&wire, 24, None), wire.clone());
    assert_eq!(outcomes, expected());
}

#[test]
fn dns_timeout_and_icmp_on_both_engines() {
    fn run<S: Driven>(stack: S, wire: Rc<RefCell<Wire>>) -> (Outcome, Outcome) {
        let timed = world(stack, wire.clone(), DNS_PORT);
        let start = wire.borrow().now_ms;
        let timeout = first(resolver(&timed, DNS_PORT).lookup("absent.example"));
        let elapsed = wire.borrow().now_ms - start;
        assert!(
            (dns::LOOKUP_MS..dns::LOOKUP_MS + 50).contains(&elapsed),
            "{elapsed}"
        );
        let mut timed = Rc::try_unwrap(timed).ok().unwrap().into_inner();
        if let Some(mut channel) = timed.channel.take() {
            channel.revoke(&mut timed.stack);
        }
        let icmp = world(timed.stack, wire, CLOSED_PORT);
        let refused = first(resolver(&icmp, CLOSED_PORT).lookup("a.example"));
        (timeout, refused)
    }
    let unreachable = Err(dns::Error::Transport(d::Error::Icmp(
        absd_net::icmp::Error::DestinationUnreachable { code: 3 },
    )));
    let wire_n = wire();
    let native_result = run(native(&wire_n, 24, None), wire_n.clone());
    assert_eq!(native_result, (Err(dns::Error::Timeout), unreachable));
    let wire_r = wire();
    assert_eq!(
        run(reference(&wire_r, 24, None), wire_r.clone()),
        native_result
    );
}
