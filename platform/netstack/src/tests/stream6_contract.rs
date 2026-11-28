//! The scoped IPv6 outbound stream grant contract on both engines (N3):
//! the same request bytes through `absd_net::ipv6::stream::Session` must
//! produce the same reply bytes on `absd_net::Stack` (smoltcp reference)
//! and on `NativeStack`, against a peer that is smoltcp's own interface and
//! TCP sockets on the other side of the in-memory wire (an echo service on
//! 7000, nothing on 7001, and an address nobody answers ND for). This is
//! the TCP-over-IPv6 differential. Steps that wait for the network record
//! only their final reply.

use std::cell::RefCell;
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec::Vec;

use absd_net::ipv6::Address;
use absd_net::ipv6::stream::{self as s6, Grant, Service, Session};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv6Address};

use super::contract6::{native6, reference6};
use super::link::*;
use super::support::PEER_MAC;
use super::support6::*;
use crate::adapter::NativeStack;
use crate::engine::DAD_MS;

const ECHO: u16 = 7000;
const CLOSED: u16 = 7001;
const SCOPE: u32 = 1;
const ABSENT6: [u8; 16] = [0xfd, 0, 0, 0x15, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77];

pub(super) trait Engine: Service + absd_net::ipv6::Service {
    fn drive(&mut self);
}
impl Engine for absd_net::Stack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}
impl Engine for NativeStack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}

// ---- The peer: smoltcp's interface on side 1 -------------------------------

struct PeerDevice {
    wire: Rc<RefCell<Wire>>,
}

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
        let mut wire = self.0.borrow_mut();
        if wire.link_up && !wire.disabled {
            wire.queues[0].push_back(frame);
        }
        result
    }
}

impl Device for PeerDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx)> {
        let frame = self.wire.borrow_mut().queues[1].pop_front()?;
        Some((Rx(frame), Tx(self.wire.clone())))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx> {
        Some(Tx(self.wire.clone()))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

/// smoltcp at PEER6 echoing on 7000 (one listening socket always ready),
/// closing after the client's FIN once its echo is sent.
pub(super) struct Peer {
    device: PeerDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    echo: Vec<SocketHandle>,
    pub(super) accepted: usize,
    /// Connections this peer dialled (the inbound-grant differential): they
    /// echo as the listening ones do.
    clients: Vec<SocketHandle>,
}

impl Peer {
    pub(super) fn new(wire: &Rc<RefCell<Wire>>) -> Self {
        let mut device = PeerDevice { wire: wire.clone() };
        let now = Instant::from_millis(wire.borrow().now_ms as i64);
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(PEER_MAC))),
            &mut device,
            now,
        );
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv6(Ipv6Address::from(PEER6)), 64))
                .unwrap();
        });
        let mut peer = Self {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            echo: Vec::new(),
            accepted: 0,
            clients: Vec::new(),
        };
        peer.listen();
        peer
    }

    fn listen(&mut self) {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(std::vec![0; 8192]),
            tcp::SocketBuffer::new(std::vec![0; 8192]),
        );
        socket.set_isn_secret([0x5a; 16]);
        socket.listen(ECHO).unwrap();
        self.echo.push(self.sockets.add(socket));
    }

    /// Dials `OUR6:port` from local port `from`; returns its index.
    pub(super) fn dial(&mut self, port: u16, from: u16) -> usize {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(std::vec![0; 8192]),
            tcp::SocketBuffer::new(std::vec![0; 8192]),
        );
        socket.set_isn_secret([0x5a; 16]);
        socket
            .connect(self.iface.context(), (Ipv6Address::from(OUR6), port), from)
            .unwrap();
        self.clients.push(self.sockets.add(socket));
        self.clients.len() - 1
    }

    /// A dialled connection's state, as smoltcp sees it.
    pub(super) fn client_state(&self, index: usize) -> tcp::State {
        self.sockets.get::<tcp::Socket>(self.clients[index]).state()
    }

    pub(super) fn step(&mut self) {
        let now = Instant::from_millis(self.device.wire.borrow().now_ms as i64);
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        let mut listening = false;
        for &handle in self.echo.iter().chain(&self.clients) {
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if socket.state() == tcp::State::Listen {
                listening = true;
                continue;
            }
            let mut buffer = [0u8; 2048];
            if socket.can_recv()
                && let Ok(n) = socket.recv_slice(&mut buffer)
                && n > 0
            {
                let _ = socket.send_slice(&buffer[..n]);
            }
            if !socket.may_recv()
                && socket.send_queue() == 0
                && socket.state() == tcp::State::CloseWait
            {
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

// ---- The script --------------------------------------------------------------

pub(super) fn request(op: u8, peer: Address, length: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = std::vec![s6::VERSION, op, 0, s6::FAMILY];
    bytes.extend_from_slice(&peer.ip);
    bytes.extend_from_slice(&peer.scope.to_be_bytes());
    bytes.extend_from_slice(&peer.port.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

pub(super) fn address(ip: [u8; 16], port: u16) -> Address {
    Address {
        ip,
        port,
        scope: SCOPE,
    }
}

fn grant(local_port: u16, peer: Address, connect: u64, lifetime: u64) -> Grant {
    Grant {
        local_port,
        peer,
        connect_timeout_ms: connect,
        lifetime_ms: lifetime,
    }
}

const STATUS_AT: usize = s6::HEADER;

fn error_code(reply: &[u8]) -> u8 {
    reply[2]
}

fn connected(reply: &[u8]) -> bool {
    reply[2] == 0 && reply.len() > STATUS_AT && reply[STATUS_AT] & 1 != 0
}

struct Run<'a, E: Engine> {
    engine: &'a mut E,
    peer: &'a mut Peer,
    wire: &'a Rc<RefCell<Wire>>,
    transcript: Vec<(String, Vec<u8>)>,
}

impl<E: Engine> Run<'_, E> {
    fn step(&mut self) {
        self.engine.drive();
        self.peer.step();
        self.engine.drive();
        self.wire.borrow_mut().now_ms += 1;
    }

    fn call(
        &mut self,
        session: &mut Session,
        op: u8,
        peer: Address,
        length: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut reply = [0u8; s6::MAX_MESSAGE];
        let n = session.request(self.engine, &request(op, peer, length, payload), &mut reply);
        reply[..n].to_vec()
    }

    fn record(
        &mut self,
        label: &str,
        session: &mut Session,
        op: u8,
        peer: Address,
        payload: &[u8],
    ) {
        let length = if op == s6::WRITE {
            payload.len() as u16
        } else {
            0
        };
        let reply = self.call(session, op, peer, length, payload);
        self.transcript.push((label.to_string(), reply));
    }

    fn until(
        &mut self,
        label: &str,
        session: &mut Session,
        op: u8,
        peer: Address,
        steps: usize,
        done: impl Fn(&[u8]) -> bool,
    ) -> Vec<u8> {
        let mut reply = Vec::new();
        for _ in 0..steps {
            reply = self.call(session, op, peer, 0, &[]);
            if done(&reply) {
                break;
            }
            self.step();
        }
        self.transcript.push((label.to_string(), reply.clone()));
        reply
    }

    /// Reads until `want` bytes or `stop` (an error code), recording the
    /// bytes and the last reply.
    fn read_all(
        &mut self,
        label: &str,
        session: &mut Session,
        peer: Address,
        want: usize,
        stop: u8,
    ) -> Vec<u8> {
        let mut got = Vec::new();
        let mut last = Vec::new();
        for _ in 0..1000 {
            last = self.call(session, s6::READ, peer, 1024, &[]);
            if last[2] == 0 {
                got.extend_from_slice(&last[s6::HEADER..]);
            }
            if got.len() >= want || (stop != 0 && last[2] == stop) {
                break;
            }
            self.step();
        }
        self.transcript.push((label.to_string(), got.clone()));
        self.transcript.push((std::format!("{label} last"), last));
        got
    }

    fn grant_result(&mut self, label: &str, g: Grant) -> Option<Session> {
        match Session::grant(self.engine, g) {
            Ok(s) => {
                self.transcript.push((label.to_string(), b"ok".to_vec()));
                Some(s)
            }
            Err(e) => {
                self.transcript
                    .push((label.to_string(), std::vec![e.code()]));
                None
            }
        }
    }
}

fn script<E: Engine>(
    engine: &mut E,
    peer: &mut Peer,
    wire: &Rc<RefCell<Wire>>,
) -> Vec<(String, Vec<u8>)> {
    let mut run = Run {
        engine,
        peer,
        wire,
        transcript: Vec::new(),
    };
    // Past the native engine's DAD (the reference does none).
    for _ in 0..DAD_MS + 10 {
        run.step();
    }
    let echo = address(PEER6, ECHO);
    // Admission: authority (Denied), then bounds (Invalid).
    for (label, g) in [
        (
            "wrong scope",
            grant(40_000, Address { scope: 2, ..echo }, 1000, 5000),
        ),
        ("privileged port", grant(1023, echo, 1000, 5000)),
        (
            "peer port zero",
            grant(40_000, address(PEER6, 0), 1000, 5000),
        ),
        (
            "own address",
            grant(40_000, address(OUR6, ECHO), 1000, 5000),
        ),
        ("off prefix", grant(40_000, address(OFF6, ECHO), 1000, 5000)),
        (
            "link-local peer",
            grant(40_000, address(PEER_LL, ECHO), 1000, 5000),
        ),
        (
            "multicast peer",
            grant(40_000, address(ALL_NODES, ECHO), 1000, 5000),
        ),
        ("connect too short", grant(40_000, echo, 99, 5000)),
        ("connect too long", grant(40_000, echo, 10_001, 20_000)),
        ("lifetime under connect", grant(40_000, echo, 1000, 999)),
        ("lifetime too long", grant(40_000, echo, 1000, 60_001)),
    ] {
        assert!(run.grant_result(label, g).is_none(), "{label}");
    }
    // Exhaustion: eight grants, the ninth refused, all revoked.
    let mut many: Vec<Session> = (0..8)
        .map(|i| {
            run.grant_result("table", grant(41_000 + i, echo, 1000, 5000))
                .unwrap()
        })
        .collect();
    assert!(
        run.grant_result("ninth", grant(41_100, echo, 1000, 5000))
            .is_none()
    );
    for s in &mut many {
        s.revoke(run.engine);
    }
    // One echo grant through its whole life.
    let mut a = run
        .grant_result("echo grant", grant(40_000, echo, 2000, 30_000))
        .unwrap();
    assert!(
        run.grant_result("port in use", grant(40_000, echo, 1000, 5000))
            .is_none()
    );
    run.record("write before connect", &mut a, s6::WRITE, echo, b"early");
    run.record("read before connect", &mut a, s6::READ, echo, &[]);
    run.record(
        "shutdown before connect",
        &mut a,
        s6::SHUTDOWN_WRITE,
        echo,
        &[],
    );
    run.record(
        "wrong peer port",
        &mut a,
        s6::STATUS,
        address(PEER6, 7002),
        &[],
    );
    run.record(
        "wrong peer scope",
        &mut a,
        s6::STATUS,
        Address { scope: 2, ..echo },
        &[],
    );
    run.record("connect", &mut a, s6::CONNECT, echo, &[]);
    run.until("connected", &mut a, s6::STATUS, echo, 500, connected);
    run.record("connect again", &mut a, s6::CONNECT, echo, &[]);
    run.record(
        "oversize write",
        &mut a,
        s6::WRITE,
        echo,
        &[0; s6::MAX_IO + 1],
    );
    run.record("empty write", &mut a, s6::WRITE, echo, &[]);
    run.record("write", &mut a, s6::WRITE, echo, b"hello, ipv6 contract");
    run.read_all("echoed", &mut a, echo, 20, 0);
    let pattern: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
    run.record("write 1000", &mut a, s6::WRITE, echo, &pattern);
    run.read_all("echoed 1000", &mut a, echo, 1000, 0);
    run.record("shutdown write", &mut a, s6::SHUTDOWN_WRITE, echo, &[]);
    run.record("shutdown again", &mut a, s6::SHUTDOWN_WRITE, echo, &[]);
    run.record("write after shutdown", &mut a, s6::WRITE, echo, b"late");
    run.read_all("eof", &mut a, echo, usize::MAX, s6::Error::Eof.code());
    run.until("peer finished", &mut a, s6::STATUS, echo, 200, |r| {
        r.len() > STATUS_AT && r[STATUS_AT] & 4 != 0
    });
    run.record("close", &mut a, s6::CLOSE, echo, &[]);
    run.record("status after close", &mut a, s6::STATUS, echo, &[]);
    run.record("close again", &mut a, s6::CLOSE, echo, &[]);
    // A closed port: the peer's RST ends the attempt.
    let refused = address(PEER6, CLOSED);
    let mut b = run
        .grant_result("closed grant", grant(40_001, refused, 2000, 30_000))
        .unwrap();
    run.record("connect closed", &mut b, s6::CONNECT, refused, &[]);
    run.until("refused", &mut b, s6::STATUS, refused, 500, |r| {
        error_code(r) != 0
    });
    run.record("write refused", &mut b, s6::WRITE, refused, b"x");
    b.revoke(run.engine);
    // Nobody answers: the connect deadline.
    let absent = address(ABSENT6, ECHO);
    let mut c = run
        .grant_result("absent grant", grant(40_002, absent, 300, 30_000))
        .unwrap();
    run.record("connect absent", &mut c, s6::CONNECT, absent, &[]);
    run.until("connect timeout", &mut c, s6::STATUS, absent, 1000, |r| {
        error_code(r) != 0
    });
    c.revoke(run.engine);
    // The lifetime bound on a connected grant.
    let mut d = run
        .grant_result("short grant", grant(40_003, echo, 200, 600))
        .unwrap();
    run.record("connect short", &mut d, s6::CONNECT, echo, &[]);
    run.until("short connected", &mut d, s6::STATUS, echo, 100, connected);
    run.until("lifetime", &mut d, s6::STATUS, echo, 1000, |r| {
        error_code(r) != 0
    });
    d.revoke(run.engine);
    run.record("revoked", &mut d, s6::STATUS, echo, &[]);
    // The IPv6 fence (the datagram contract's `ipv6_fence`) fences streams.
    let mut f = run
        .grant_result("fence grant", grant(40_004, echo, 2000, 30_000))
        .unwrap();
    run.record("connect fence", &mut f, s6::CONNECT, echo, &[]);
    run.until("fence connected", &mut f, s6::STATUS, echo, 500, connected);
    absd_net::ipv6::Service::ipv6_fence(run.engine);
    run.record("after ipv6 fence", &mut f, s6::STATUS, echo, &[]);
    assert!(
        run.grant_result("fence port free", grant(40_004, echo, 2000, 30_000))
            .is_some_and(|mut s| {
                s.revoke(run.engine);
                true
            })
    );
    // A link failure fences with its reason, once; the grant is then spent.
    let mut g = run
        .grant_result("link grant", grant(40_005, echo, 2000, 30_000))
        .unwrap();
    run.record("connect link", &mut g, s6::CONNECT, echo, &[]);
    run.until("link connected", &mut g, s6::STATUS, echo, 500, connected);
    run.wire.borrow_mut().link_up = false;
    run.record("link down", &mut g, s6::STATUS, echo, &[]);
    run.record("after link down", &mut g, s6::STATUS, echo, &[]);
    assert!(
        run.grant_result("grant while down", grant(40_006, echo, 2000, 30_000))
            .is_none()
    );
    run.wire.borrow_mut().link_up = true;
    // A clock rewind on a live grant.
    let mut h = run
        .grant_result("clock grant", grant(40_007, echo, 2000, 30_000))
        .unwrap();
    run.record("connect clock", &mut h, s6::CONNECT, echo, &[]);
    run.until("clock connected", &mut h, s6::STATUS, echo, 500, connected);
    run.wire.borrow_mut().now_ms -= 50;
    run.record("clock rewound", &mut h, s6::STATUS, echo, &[]);
    h.revoke(run.engine);
    run.transcript
}

#[test]
fn both_engines_answer_the_ipv6_stream_contract_identically() {
    let wire_a = wire();
    let mut reference = reference6(&wire_a);
    let mut peer_a = Peer::new(&wire_a);
    let expected = script(&mut reference, &mut peer_a, &wire_a);

    let wire_b = wire();
    let mut native = native6(&wire_b);
    let mut peer_b = Peer::new(&wire_b);
    let observed = script(&mut native, &mut peer_b, &wire_b);

    assert_eq!(expected.len(), observed.len());
    for ((label, want), (_, got)) in expected.iter().zip(&observed) {
        assert_eq!(
            got, want,
            "step {label:?}: native {got:02x?} reference {want:02x?}"
        );
    }
    // The script exercised what it claims (checked on the reference).
    let find = |label: &str| &expected.iter().find(|(l, _)| l == label).unwrap().1;
    assert_eq!(find("echoed").as_slice(), b"hello, ipv6 contract");
    assert_eq!(find("echoed 1000").len(), 1000);
    assert_eq!(error_code(find("eof last")), s6::Error::Eof.code());
    assert_eq!(error_code(find("refused")), s6::Error::Closed.code());
    assert_eq!(
        error_code(find("connect timeout")),
        s6::Error::Timeout.code()
    );
    assert_eq!(error_code(find("lifetime")), s6::Error::Timeout.code());
    assert_eq!(
        error_code(find("status after close")),
        s6::Error::Stale.code()
    );
    assert_eq!(
        error_code(find("after ipv6 fence")),
        s6::Error::Stale.code()
    );
    assert_eq!(error_code(find("link down")), s6::Error::LinkDown.code());
    assert_eq!(error_code(find("clock rewound")), s6::Error::Clock.code());
    assert_eq!(find("ninth").as_slice(), &[s6::Error::Exhausted.code()]);
    for label in [
        "wrong scope",
        "own address",
        "off prefix",
        "link-local peer",
        "multicast peer",
    ] {
        assert_eq!(
            find(label).as_slice(),
            &[s6::Error::Denied.code()],
            "{label}"
        );
    }
    // Both peers really carried the connections (smoltcp accepted them).
    assert_eq!(peer_a.accepted, peer_b.accepted);
    assert!(peer_b.accepted >= 5, "{}", peer_b.accepted);
}
