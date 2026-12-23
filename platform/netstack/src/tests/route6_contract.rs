//! The explicit IPv6 route (`absd_net::ipv6::routing`) on both engines
//! (N3), the reference's `ipv6/routing` tests as a differential: the same
//! configuration calls and request bytes on `absd_net::Stack` (smoltcp
//! reference) and on `NativeStack` give the same answers, against an
//! off-prefix peer that is smoltcp's own interface and sockets behind a
//! router fixture. The router answers ND for its two addresses, forwards
//! between the prefixes (MACs rewritten, hop limit decremented) and records
//! every Neighbor Solicitation it sees, so the test can show that only the
//! router is ever resolved, never the routed peer.

use std::cell::RefCell;
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec::Vec;

use absd_net::ipv6::routing::Route;
use absd_net::ipv6::session::{self as d6, Session as DatagramSession};
use absd_net::ipv6::stream::{self as s6, Grant, Session};
use absd_net::ipv6::{self, Address, Config, Service as _};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, Icmpv6Repr, IpAddress, IpCidr, Ipv6Address,
    NdiscNeighborFlags, NdiscRepr, RawHardwareAddress,
};

use super::contract6::{native6, reference6};
use super::link::*;
use super::support::OUR_MAC;
use super::support6::*;
use super::stream6_contract::request as stream_request;
use crate::adapter::NativeStack;
use crate::engine::DAD_MS;

const SCOPE: u32 = 1;
/// The router's address on our prefix and on the peer's.
const ROUTER6: [u8; 16] = [0xfd, 0, 0, 0x15, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe];
const ROUTER_FAR: [u8; 16] = [0xfd, 0, 0, 0x99, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe];
/// The routed peer (off our prefix) and another host beside it.
const FAR6: [u8; 16] = OFF6;
const STRANGER_FAR: [u8; 16] = [0xfd, 0, 0, 0x99, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
const ROUTER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];
const FAR_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x99];
/// The routed service: TCP and UDP echo on one port.
const ECHO: u16 = 7000;

const ROUTED: Address = Address { ip: FAR6, port: ECHO, scope: SCOPE };
const ROUTE: Route = Route { router: ROUTER6, peer: ROUTED };

pub trait Routed: ipv6::Service + s6::Service + s6::server::Service {
    fn drive(&mut self);
}
impl Routed for absd_net::Stack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}
impl Routed for NativeStack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}

// ---- The routed peer: smoltcp on the far wire --------------------------------

struct FarDevice(Rc<RefCell<Wire>>);

struct Rx(Vec<u8>);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Tx(Rc<RefCell<Wire>>);
impl phy::TxToken for Tx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, f: F) -> R {
        let mut frame = std::vec![0; length];
        let result = f(&mut frame);
        self.0.borrow_mut().queues[0].push_back(frame);
        result
    }
}

impl Device for FarDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx)> {
        let frame = self.0.borrow_mut().queues[1].pop_front()?;
        Some((Rx(frame), Tx(self.0.clone())))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx> {
        Some(Tx(self.0.clone()))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

/// smoltcp at FAR6/64, default route through the router, echoing TCP and
/// UDP on `ECHO`.
struct Far {
    device: FarDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp: Vec<SocketHandle>,
    udp: SocketHandle,
    accepted: usize,
}

impl Far {
    fn new(wire: &Rc<RefCell<Wire>>) -> Self {
        let mut device = FarDevice(wire.clone());
        let now = Instant::from_millis(wire.borrow().now_ms as i64);
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(FAR_MAC))),
            &mut device,
            now,
        );
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv6(Ipv6Address::from(FAR6)), 64))
                .unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::from(ROUTER_FAR))
            .unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let buffer = || udp::PacketBuffer::new(std::vec![udp::PacketMetadata::EMPTY; 8], std::vec![0; 8192]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(ECHO).unwrap();
        let udp = sockets.add(socket);
        let mut far = Self { device, iface, sockets, tcp: Vec::new(), udp, accepted: 0 };
        far.listen();
        far
    }

    fn listen(&mut self) {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(std::vec![0; 8192]),
            tcp::SocketBuffer::new(std::vec![0; 8192]),
        );
        socket.set_isn_secret([0x5a; 16]);
        socket.listen(ECHO).unwrap();
        self.tcp.push(self.sockets.add(socket));
    }

    fn step(&mut self) {
        let now = Instant::from_millis(self.device.0.borrow().now_ms as i64);
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        let socket = self.sockets.get_mut::<udp::Socket>(self.udp);
        let mut buffer = [0u8; 2048];
        while let Ok((n, meta)) = socket.recv_slice(&mut buffer) {
            let _ = socket.send_slice(&buffer[..n], meta.endpoint);
        }
        let mut listening = false;
        for &handle in &self.tcp {
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if socket.state() == tcp::State::Listen {
                listening = true;
                continue;
            }
            if socket.can_recv()
                && let Ok(n) = socket.recv_slice(&mut buffer)
                && n > 0
            {
                let _ = socket.send_slice(&buffer[..n]);
            }
            if !socket.may_recv() && socket.send_queue() == 0 && socket.state() == tcp::State::CloseWait {
                socket.close();
            }
        }
        if !listening {
            self.accepted += 1;
            self.listen();
        }
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }
}

// ---- The router ----------------------------------------------------------------

/// A router's solicited NA (R, S and O set) for `address`, to `to`.
fn router_na(address: [u8; 16], to: [u8; 16], to_mac: [u8; 6]) -> Vec<u8> {
    let mut frame = icmp6_frame(
        ROUTER_MAC,
        address,
        to,
        255,
        &Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::ROUTER | NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE,
            target_addr: Ipv6Address::from(address),
            lladdr: Some(RawHardwareAddress::from_bytes(&ROUTER_MAC)),
        }),
    );
    frame[..6].copy_from_slice(&to_mac);
    frame
}

/// The forwarded copy: next hop's MAC, the router's as source, one hop less.
fn forward(frame: &[u8], to_mac: [u8; 6]) -> Vec<u8> {
    let mut out = frame.to_vec();
    out[..6].copy_from_slice(&to_mac);
    out[6..12].copy_from_slice(&ROUTER_MAC);
    out[21] -= 1;
    out
}

#[derive(Default)]
struct Router {
    /// Targets of every NS our engine sent.
    solicited: Vec<[u8; 16]>,
    /// The IPv6 packets of our UDP datagrams as submitted (before the hop).
    submitted_udp: Vec<Vec<u8>>,
    /// Our packets that reached the peer through the router.
    forwarded: usize,
}

impl Router {
    fn step(&mut self, near: &Rc<RefCell<Wire>>, far: &Rc<RefCell<Wire>>) {
        let now = near.borrow().now_ms;
        far.borrow_mut().now_ms = now;
        let ours: Vec<Vec<u8>> = near.borrow_mut().queues[1].drain(..).collect();
        for frame in ours {
            let Some(seen) = smoltcp6(&frame) else { continue };
            if let Body6::Ns { target, option } = seen.body {
                self.solicited.push(target);
                if target == ROUTER6
                    && let Some(mac) = option
                {
                    near.borrow_mut().queues[0].push_back(router_na(ROUTER6, seen.source, mac));
                }
                continue;
            }
            if frame[..6] == ROUTER_MAC && same_prefix64(seen.destination, FAR6) && frame[21] > 1 {
                if matches!(seen.body, Body6::Udp { .. }) {
                    self.submitted_udp.push(frame[14..].to_vec());
                }
                self.forwarded += 1;
                far.borrow_mut().queues[1].push_back(forward(&frame, FAR_MAC));
            }
        }
        let theirs: Vec<Vec<u8>> = far.borrow_mut().queues[0].drain(..).collect();
        for frame in theirs {
            let Some(seen) = smoltcp6(&frame) else { continue };
            if let Body6::Ns { target, option: Some(mac) } = seen.body {
                if target == ROUTER_FAR {
                    far.borrow_mut().queues[1].push_back(router_na(ROUTER_FAR, seen.source, mac));
                }
                continue;
            }
            if frame[..6] == ROUTER_MAC && seen.destination == OUR6 && frame[21] > 1 {
                near.borrow_mut().queues[0].push_back(forward(&frame, OUR_MAC));
            }
        }
    }
}

fn same_prefix64(a: [u8; 16], b: [u8; 16]) -> bool {
    a[..8] == b[..8]
}

/// A packet from beyond the router (`source`, off our prefix) as it
/// arrives: the router's MAC, one hop spent.
fn routed_in(ip: Vec<u8>) -> Vec<u8> {
    let mut frame = ethernet6(OUR_MAC, ROUTER_MAC, &ip);
    frame[21] = 63;
    frame
}

fn icmp_error(source: [u8; 16], kind: u8, code: u8, quote: &[u8]) -> Vec<u8> {
    let mut ip = std::vec![0; 40 + 8 + quote.len()];
    crate::wire6::write_ipv6(&mut ip, 8 + quote.len(), 58, 64, source, OUR6);
    crate::wire6::write_icmpv6(&mut ip[40..], source, OUR6, kind, code, [0; 4], quote);
    ip
}

// ---- The script ------------------------------------------------------------------

struct Net {
    near: Rc<RefCell<Wire>>,
    far_wire: Rc<RefCell<Wire>>,
    far: Far,
    router: Router,
}

impl Net {
    fn new(near: Rc<RefCell<Wire>>) -> Self {
        let far_wire = wire();
        far_wire.borrow_mut().now_ms = near.borrow().now_ms;
        let far = Far::new(&far_wire);
        Self { near, far_wire, far, router: Router::default() }
    }

    fn step<E: Routed>(&mut self, engine: &mut E) {
        engine.drive();
        self.router.step(&self.near, &self.far_wire);
        self.far.step();
        self.router.step(&self.near, &self.far_wire);
        engine.drive();
        self.near.borrow_mut().now_ms += 1;
    }

    fn settle<E: Routed>(&mut self, engine: &mut E, ms: u64) {
        for _ in 0..ms {
            self.step(engine);
        }
    }
}

fn datagram(op: u8, peer: Address, data: &[u8], length: u16) -> Vec<u8> {
    let mut bytes = std::vec![d6::VERSION, op, 0, d6::FAMILY];
    bytes.extend_from_slice(&peer.ip);
    bytes.extend_from_slice(&peer.scope.to_be_bytes());
    bytes.extend_from_slice(&peer.port.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

const NONE: Address = Address { ip: [0; 16], port: 0, scope: 0 };

fn stream_grant(local_port: u16, peer: Address) -> Grant {
    Grant { local_port, peer, connect_timeout_ms: 2000, lifetime_ms: 30_000 }
}

fn server_grant(local_port: u16, peer: Address) -> s6::server::Grant {
    s6::server::Grant { local_port, peer, accept_timeout_ms: 2000, lifetime_ms: 30_000 }
}

fn shown<T: core::fmt::Debug>(value: T) -> Vec<u8> {
    std::format!("{value:?}").into_bytes()
}

fn script<E: Routed>(engine: &mut E, net: &mut Net) -> Vec<(String, Vec<u8>)> {
    let mut log: Vec<(String, Vec<u8>)> = Vec::new();
    let mut put = |label: &str, bytes: Vec<u8>| log.push((label.to_string(), bytes));
    // Authority: every malformed route is Denied and installs nothing.
    let peer = |ip, port, scope| Address { ip, port, scope };
    for (label, route) in [
        ("router is us", Route { router: OUR6, ..ROUTE }),
        ("router off prefix", Route { router: ROUTER_FAR, ..ROUTE }),
        ("router unspecified", Route { router: [0; 16], ..ROUTE }),
        ("router multicast", Route { router: ALL_NODES, ..ROUTE }),
        ("router link-local", Route { router: PEER_LL, ..ROUTE }),
        ("peer on prefix", Route { peer: peer(PEER6, ECHO, SCOPE), ..ROUTE }),
        ("peer link-local", Route { peer: peer(PEER_LL, ECHO, SCOPE), ..ROUTE }),
        ("peer multicast", Route { peer: peer(ALL_NODES, ECHO, SCOPE), ..ROUTE }),
        ("peer unspecified", Route { peer: peer([0; 16], ECHO, SCOPE), ..ROUTE }),
        ("peer is us", Route { peer: peer(OUR6, ECHO, SCOPE), ..ROUTE }),
        ("peer port zero", Route { peer: peer(FAR6, 0, SCOPE), ..ROUTE }),
        ("peer wrong scope", Route { peer: peer(FAR6, ECHO, 2), ..ROUTE }),
    ] {
        put(label, shown(engine.configure_ipv6_route(route)));
    }
    put("no route installed", shown(engine.ipv6_route()));
    // No route: the off-prefix peer is refused.
    let bind = |engine: &mut E, local_port, peer| engine.ipv6_bind(ipv6::Grant { local_port, peer }).map(|_| ());
    put("datagram before route", shown(bind(engine, 7002, ROUTED)));
    put("stream before route", shown(engine.ipv6_stream_grant(stream_grant(40_000, ROUTED)).map(|_| ())));
    // Installed only while no IPv6 grant is live.
    let mut onlink = DatagramSession::grant(engine, ipv6::Grant { local_port: 7009, peer: peer(PEER6, 53, SCOPE) }).unwrap();
    put("route under datagram grant", shown(engine.configure_ipv6_route(ROUTE)));
    onlink.revoke(engine);
    let mut onlink = Session::grant(engine, stream_grant(40_009, peer(PEER6, 53, SCOPE))).unwrap();
    put("route under stream grant", shown(engine.configure_ipv6_route(ROUTE)));
    onlink.revoke(engine);
    put("route", shown(engine.configure_ipv6_route(ROUTE)));
    put("route again", shown(engine.configure_ipv6_route(ROUTE)));
    put("another route", shown(engine.configure_ipv6_route(Route { peer: peer(STRANGER_FAR, ECHO, SCOPE), ..ROUTE })));
    put("route installed", shown(engine.ipv6_route()));
    // The route admits exactly one peer: its address, port and scope.
    for (label, address) in [
        ("datagram wrong port", peer(FAR6, ECHO + 1, SCOPE)),
        ("datagram wrong scope", peer(FAR6, ECHO, 2)),
        ("datagram other far host", peer(STRANGER_FAR, ECHO, SCOPE)),
    ] {
        put(label, shown(bind(engine, 7003, address)));
    }
    for (label, address) in [
        ("stream wrong port", peer(FAR6, ECHO + 1, SCOPE)),
        ("stream other far host", peer(STRANGER_FAR, ECHO, SCOPE)),
    ] {
        put(label, shown(engine.ipv6_stream_grant(stream_grant(40_001, address)).map(|_| ())));
    }
    // Inbound grants never name the routed peer.
    put("inbound routed peer", shown(engine.ipv6_stream_server_grant(server_grant(7005, ROUTED)).map(|_| ())));
    // A route alone sends nothing.
    net.settle(engine, DAD_MS + 10);
    put("solicited before any grant", shown(net.router.solicited.iter().filter(|t| **t != OUR6).count()));
    // UDP to the routed peer: the router is resolved, the peer's echo returns.
    let mut session = DatagramSession::grant(engine, ipv6::Grant { local_port: 7002, peer: ROUTED }).unwrap();
    let run = |engine: &mut E, session: &mut DatagramSession, bytes: Vec<u8>| {
        let mut reply = [0; d6::MAX_MESSAGE];
        let length = session.request(engine, &bytes, &mut reply);
        reply[..length].to_vec()
    };
    let sent = b"routed datagram";
    put("send", run(engine, &mut session, datagram(d6::SEND, ROUTED, sent, sent.len() as u16)));
    net.settle(engine, 30);
    put("receive echo", run(engine, &mut session, datagram(d6::RECEIVE, NONE, b"", 64)));
    put("receive again", run(engine, &mut session, datagram(d6::RECEIVE, NONE, b"", 64)));
    // Through the router, but not the routed tuple: never delivered.
    for (label, ip) in [
        ("other far host", udp6_ip(STRANGER_FAR, OUR6, ECHO, 7002, b"stranger")),
        ("routed peer wrong port", udp6_ip(FAR6, OUR6, ECHO + 9, 7002, b"wrong port")),
    ] {
        net.near.borrow_mut().queues[0].push_back(routed_in(ip));
        net.settle(engine, 3);
        put(label, run(engine, &mut session, datagram(d6::RECEIVE, NONE, b"", 64)));
    }
    // Feedback for a routed datagram comes from the peer itself, quoting
    // exactly what was submitted; the router's own error, or a quote with
    // the hop spent, is not matched.
    put("send for feedback", run(engine, &mut session, datagram(d6::SEND, ROUTED, b"two", 3)));
    net.settle(engine, 3);
    let quoted = net.router.submitted_udp.last().cloned().expect("the router forwarded our datagram");
    net.near.borrow_mut().queues[0].push_back(routed_in(icmp_error(ROUTER6, 1, 4, &quoted)));
    net.settle(engine, 2);
    put("feedback from the router", run(engine, &mut session, datagram(d6::FEEDBACK, NONE, b"", 0)));
    let mut spent = quoted.clone();
    spent[7] -= 1;
    net.near.borrow_mut().queues[0].push_back(routed_in(icmp_error(FAR6, 1, 4, &spent)));
    net.settle(engine, 2);
    put("feedback quoting the hop spent", run(engine, &mut session, datagram(d6::FEEDBACK, NONE, b"", 0)));
    net.near.borrow_mut().queues[0].push_back(routed_in(icmp_error(FAR6, 1, 4, &quoted)));
    net.settle(engine, 2);
    put("feedback from the peer", run(engine, &mut session, datagram(d6::FEEDBACK, NONE, b"", 0)));
    // TCP to the routed peer: connect, echo, half-close, EOF, close.
    let mut stream = Session::grant(engine, stream_grant(40_000, ROUTED)).unwrap();
    let call = |engine: &mut E, stream: &mut Session, op: u8, length: u16, payload: &[u8]| {
        let mut reply = [0u8; s6::MAX_MESSAGE];
        let n = stream.request(engine, &stream_request(op, ROUTED, length, payload), &mut reply);
        reply[..n].to_vec()
    };
    put("connect", call(engine, &mut stream, s6::CONNECT, 0, &[]));
    let mut status = Vec::new();
    for _ in 0..500 {
        status = call(engine, &mut stream, s6::STATUS, 0, &[]);
        if status[2] != 0 || (status.len() > s6::HEADER && status[s6::HEADER] & 1 != 0) {
            break;
        }
        net.step(engine);
    }
    put("connected", status);
    let text = b"routed stream over ipv6";
    put("write", call(engine, &mut stream, s6::WRITE, text.len() as u16, text));
    let mut echoed = Vec::new();
    for _ in 0..500 {
        let reply = call(engine, &mut stream, s6::READ, 1024, &[]);
        if reply[2] == 0 {
            echoed.extend_from_slice(&reply[s6::HEADER..]);
        }
        if echoed.len() >= text.len() {
            break;
        }
        net.step(engine);
    }
    put("echoed", echoed);
    put("shutdown write", call(engine, &mut stream, s6::SHUTDOWN_WRITE, 0, &[]));
    let mut last = Vec::new();
    for _ in 0..500 {
        last = call(engine, &mut stream, s6::READ, 1024, &[]);
        if last[2] == s6::Error::Eof.code() {
            break;
        }
        net.step(engine);
    }
    put("eof", last);
    put("close", call(engine, &mut stream, s6::CLOSE, 0, &[]));
    net.settle(engine, 50);
    put("peer accepted", shown(net.far.accepted));
    // Only the router was ever resolved.
    let others: Vec<[u8; 16]> = net.router.solicited.iter().copied().filter(|t| *t != OUR6 && *t != ROUTER6).collect();
    put("solicited other than the router", shown(others));
    put("router resolved", shown(net.router.solicited.contains(&ROUTER6)));
    // A link fault fences the routed grants; the route stays, once only.
    net.near.borrow_mut().link_up = false;
    put("send link down", run(engine, &mut session, datagram(d6::SEND, ROUTED, b"x", 1)));
    net.near.borrow_mut().link_up = true;
    put("send after link up", run(engine, &mut session, datagram(d6::SEND, ROUTED, b"x", 1)));
    put("route after fence", shown(engine.ipv6_route()));
    put("route again after fence", shown(engine.configure_ipv6_route(ROUTE)));
    // A clock rewind fences too; a fresh grant works afterwards.
    let mut rewound = DatagramSession::grant(engine, ipv6::Grant { local_port: 7004, peer: ROUTED }).unwrap();
    net.near.borrow_mut().now_ms -= 10;
    put("send after rewind", run(engine, &mut rewound, datagram(d6::SEND, ROUTED, b"x", 1)));
    net.settle(engine, 20);
    let mut fresh = DatagramSession::grant(engine, ipv6::Grant { local_port: 7006, peer: ROUTED }).unwrap();
    put("fresh send", run(engine, &mut fresh, datagram(d6::SEND, ROUTED, b"fresh", 5)));
    net.settle(engine, 30);
    put("fresh echo", run(engine, &mut fresh, datagram(d6::RECEIVE, NONE, b"", 64)));
    log
}

#[test]
fn both_engines_answer_the_explicit_ipv6_route_identically() {
    let near_a = wire();
    let mut reference = reference6(&near_a);
    let mut net_a = Net::new(near_a);
    let expected = script(&mut reference, &mut net_a);
    let near_b = wire();
    let mut native = native6(&near_b);
    let mut net_b = Net::new(near_b);
    let observed = script(&mut native, &mut net_b);
    assert_eq!(expected.len(), observed.len());
    for ((label, want), (_, got)) in expected.iter().zip(&observed) {
        assert_eq!(
            got,
            want,
            "step {label:?}: native {:?} reference {:?}",
            String::from_utf8_lossy(got),
            String::from_utf8_lossy(want)
        );
    }
    // Not vacuous: both routes carried traffic each way, through the router.
    let find = |label: &str| &expected.iter().find(|(l, _)| l == label).unwrap().1;
    assert_eq!(find("route"), b"Ok(())");
    assert_eq!(find("router is us"), b"Err(Denied)");
    assert_eq!(find("route under datagram grant"), b"Err(InUse)");
    assert_eq!(find("route again"), b"Err(InUse)");
    assert_eq!(find("datagram wrong port"), b"Err(Denied)");
    assert_eq!(find("inbound routed peer"), b"Err(Denied)");
    assert_eq!(&find("receive echo")[d6::HEADER..], b"routed datagram");
    assert_eq!(find("other far host")[2], ipv6::Error::Again.code());
    assert_eq!(find("routed peer wrong port")[2], ipv6::Error::Again.code());
    assert_eq!(find("feedback from the router")[2], ipv6::Error::Again.code());
    assert_eq!(find("feedback quoting the hop spent")[2], ipv6::Error::Again.code());
    assert_eq!(&find("feedback from the peer")[d6::HEADER..], &[1, 4, 0, 0, 0, 0, 0, 0]);
    assert_eq!(find("echoed"), b"routed stream over ipv6");
    assert_eq!(find("eof")[2], s6::Error::Eof.code());
    assert_eq!(find("peer accepted"), b"1");
    assert_eq!(find("solicited before any grant"), b"0");
    assert_eq!(find("solicited other than the router"), b"[]");
    assert_eq!(find("router resolved"), b"true");
    assert_eq!(find("send link down")[2], ipv6::Error::LinkDown.code());
    assert_eq!(find("send after rewind")[2], ipv6::Error::Stale.code());
    assert_eq!(&find("fresh echo")[d6::HEADER..], b"fresh");
    assert!(net_a.router.forwarded > 5 && net_b.router.forwarded > 5);
}

#[test]
fn a_route_needs_ipv6_on_both_engines() {
    let wire_a = wire();
    let mut a = super::contract::reference(&wire_a, 24, None);
    let wire_b = wire();
    let mut b = super::contract::native(&wire_b, 24, None);
    assert_eq!(a.configure_ipv6_route(ROUTE), Err(ipv6::Error::Denied));
    assert_eq!(b.configure_ipv6_route(ROUTE), Err(ipv6::Error::Denied));
    let config = Config { address: OUR6, prefix_len: 64, scope: SCOPE };
    a.configure_ipv6(config).unwrap();
    b.configure_ipv6(config).unwrap();
    assert_eq!(a.configure_ipv6_route(ROUTE), Ok(()));
    assert_eq!(b.configure_ipv6_route(ROUTE), Ok(()));
    assert_eq!(a.ipv6_route(), b.ipv6_route());
}

#[test]
fn revoked_routed_packets_do_not_follow_the_reused_port() {
    use absd_net::ipv6::Service as _;
    let near = wire();
    let mut stack = native6(&near);
    let mut net = Net::new(near);
    net.settle(&mut stack, DAD_MS + 10);
    let grant = ipv6::Grant { local_port: 7100, peer: ROUTED };
    assert_eq!(stack.ipv6_bind(grant), Err(ipv6::Error::Denied));
    stack.configure_ipv6_route(ROUTE).unwrap();
    let old = stack.ipv6_bind(grant).unwrap();
    let before = stack.stats().tx_frames;
    let ns = stack.counters().nd_solicits;
    stack.ipv6_send(old, ROUTED, b"one").unwrap();
    stack.ipv6_send(old, ROUTED, b"two").unwrap();
    assert_eq!(stack.ipv6_send(old, ROUTED, b"three"), Err(ipv6::Error::Again));
    assert_eq!(stack.stats().tx_frames, before + 1);
    assert_eq!(stack.counters().nd_solicits, ns + 1);
    stack.ipv6_close(old).unwrap();
    assert!(stack.service_resources_idle());
    let fresh = stack.ipv6_bind(grant).unwrap();
    assert_eq!(stack.ipv6_send(old, ROUTED, b"late"), Err(ipv6::Error::Stale));
    net.settle(&mut stack, 20);
    assert_eq!(net.router.solicited.last(), Some(&ROUTER6));
    assert!(net.router.submitted_udp.is_empty());
    stack.ipv6_send(fresh, ROUTED, b"fresh").unwrap();
    net.settle(&mut stack, 50);
    assert_eq!(net.router.submitted_udp.len(), 1);
    assert!(net.router.submitted_udp[0].ends_with(b"fresh"));
    stack.ipv6_close(fresh).unwrap();
    assert!(stack.service_resources_idle());
}
