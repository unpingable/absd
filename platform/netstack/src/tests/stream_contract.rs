//! The unchanged native stream grant contract on both engines: the same
//! request bytes through `absd_net::stream::Session` must produce the same
//! reply bytes on `absd_net::Stack` (smoltcp reference) and `NativeStack`,
//! against a smoltcp peer on the other side of the in-memory wire (an echo
//! service on 7000, nothing on 7001, and an address nobody answers ARP for).
//! Steps that wait for the network record only their final reply.

use std::cell::RefCell;
use std::rc::Rc;
use std::vec::Vec;

use absd_net::datagram::{Address, MAX_MESSAGE};
use absd_net::stream::{self as st, Grant, Service, Session};
use absd_net::{NetError, Stack};
use smoltcp::wire::Ipv4Address;

use super::link::*;
use super::support::*;
use super::tcp_loop::reference_at;
use crate::adapter::{Config, NativeStack};

const ECHO: u16 = 7000;
const CLOSED: u16 = 7001;
const ABSENT: [u8; 4] = [198, 51, 100, 77];

trait Engine: Service {
    fn drive(&mut self);
}
impl Engine for Stack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}
impl Engine for NativeStack<End> {
    fn drive(&mut self) {
        self.poll();
    }
}

fn reference(wire: &Rc<RefCell<Wire>>) -> Stack<End> {
    reference_at(wire, 0, OUR_MAC, OUR_IP)
}

fn native(wire: &Rc<RefCell<Wire>>) -> NativeStack<End> {
    NativeStack::open_with(
        End {
            wire: wire.clone(),
            side: 0,
            mac: OUR_MAC,
        },
        Config {
            address: OUR_IP,
            prefix_len: 24,
            gateway: Some(GATEWAY_IP),
        },
        crate::Limits::standard(),
        crate::Secret::from_test_seed(7),
    )
    .unwrap()
}

/// The smoltcp echo peer on side 1.
struct Peer {
    stack: Stack<End>,
    listener: absd_net::Listener,
    connections: Vec<(absd_net::Connection, Vec<u8>, bool)>,
}

impl Peer {
    fn new(wire: &Rc<RefCell<Wire>>) -> Self {
        let mut stack = Stack::open(
            End {
                wire: wire.clone(),
                side: 1,
                mac: PEER_MAC,
            },
            absd_net::Config {
                address: Ipv4Address::from(PEER_IP),
                prefix_len: 24,
                gateway: None,
                rx_buffer: 8192,
                tx_buffer: 8192,
            },
        )
        .unwrap();
        let listener = stack.listen(ECHO, 4).unwrap();
        Self {
            stack,
            listener,
            connections: Vec::new(),
        }
    }

    fn step(&mut self) {
        self.stack.poll();
        while let Some(c) = self.stack.accept(self.listener) {
            self.connections.push((c, Vec::new(), false));
        }
        for (c, pending, closed) in &mut self.connections {
            if *closed {
                continue;
            }
            let mut buffer = [0u8; 2048];
            match self.stack.recv(*c, &mut buffer) {
                Ok(n) => pending.extend_from_slice(&buffer[..n]),
                Err(NetError::Finished) if pending.is_empty() => {
                    let _ = self.stack.close(*c);
                    *closed = true;
                    continue;
                }
                Err(_) => {}
            }
            if !pending.is_empty()
                && let Ok(n) = self.stack.send(*c, pending)
            {
                pending.drain(..n);
            }
        }
        self.stack.poll();
    }
}

fn request(op: u8, peer: Address, payload: &[u8]) -> Vec<u8> {
    let mut bytes = std::vec![st::VERSION, op, 0, 0];
    bytes.extend_from_slice(&peer.ip);
    bytes.extend_from_slice(&peer.port.to_be_bytes());
    bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn grant(local_port: u16, ip: [u8; 4], port: u16, connect: u64, lifetime: u64) -> Grant {
    Grant {
        local_port,
        peer: Address { ip, port },
        connect_timeout_ms: connect,
        lifetime_ms: lifetime,
    }
}

struct Run<'a, E: Engine> {
    engine: &'a mut E,
    peer: &'a mut Peer,
    wire: &'a Rc<RefCell<Wire>>,
    transcript: Vec<(String, Vec<u8>)>,
}

use std::string::{String, ToString};

impl<E: Engine> Run<'_, E> {
    fn step(&mut self) {
        self.engine.drive();
        self.peer.step();
        self.engine.drive();
        self.wire.borrow_mut().now_ms += 1;
    }

    fn call(&mut self, session: &mut Session, op: u8, peer: Address, payload: &[u8]) -> Vec<u8> {
        let mut reply = [0u8; MAX_MESSAGE];
        let n = session.request(self.engine, &request(op, peer, payload), &mut reply);
        reply[..n].to_vec()
    }

    fn record(&mut self, label: &str, session: &mut Session, op: u8, peer: Address, payload: &[u8]) {
        let reply = self.call(session, op, peer, payload);
        self.transcript.push((label.to_string(), reply));
    }

    /// Repeats `op` until `done` holds (at most `steps`), recording the last.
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
            reply = self.call(session, op, peer, &[]);
            if done(&reply) {
                break;
            }
            self.step();
        }
        self.transcript.push((label.to_string(), reply.clone()));
        reply
    }

    fn grant_result(&mut self, label: &str, g: Grant) -> Option<Session> {
        match Session::grant(self.engine, g) {
            Ok(s) => {
                self.transcript.push((label.to_string(), b"ok".to_vec()));
                Some(s)
            }
            Err(e) => {
                self.transcript.push((label.to_string(), std::vec![e.code()]));
                None
            }
        }
    }
}

fn error_code(reply: &[u8]) -> u8 {
    reply[2]
}

fn connected(reply: &[u8]) -> bool {
    reply[2] == 0 && reply.len() > 12 && reply[12] & 1 != 0
}

fn script<E: Engine>(engine: &mut E, peer: &mut Peer, wire: &Rc<RefCell<Wire>>) -> Vec<(String, Vec<u8>)> {
    let mut run = Run {
        engine,
        peer,
        wire,
        transcript: Vec::new(),
    };
    let echo = Address { ip: PEER_IP, port: ECHO };
    // Admission.
    for (label, g) in [
        ("privileged port", grant(80, PEER_IP, ECHO, 1000, 5000)),
        ("peer port zero", grant(40_000, PEER_IP, 0, 1000, 5000)),
        ("loopback peer", grant(40_000, [127, 0, 0, 1], ECHO, 1000, 5000)),
        ("own address", grant(40_000, OUR_IP, ECHO, 1000, 5000)),
        ("broadcast", grant(40_000, [198, 51, 100, 255], ECHO, 1000, 5000)),
        ("connect too short", grant(40_000, PEER_IP, ECHO, 99, 5000)),
        ("lifetime under connect", grant(40_000, PEER_IP, ECHO, 1000, 999)),
        ("lifetime too long", grant(40_000, PEER_IP, ECHO, 1000, 60_001)),
    ] {
        assert!(run.grant_result(label, g).is_none(), "{label}");
    }
    // Exhaustion: eight grants, the ninth refused, all revoked.
    let mut many: Vec<Session> = (0..8)
        .map(|i| run.grant_result("table", grant(41_000 + i, PEER_IP, ECHO, 1000, 5000)).unwrap())
        .collect();
    assert!(run.grant_result("ninth", grant(41_100, PEER_IP, ECHO, 1000, 5000)).is_none());
    for s in &mut many {
        s.revoke(run.engine);
    }
    // One echo grant through its whole life.
    let mut a = run.grant_result("echo grant", grant(40_000, PEER_IP, ECHO, 2000, 30_000)).unwrap();
    assert!(run.grant_result("port in use", grant(40_000, PEER_IP, ECHO, 1000, 5000)).is_none());
    run.record("write before connect", &mut a, st::WRITE, echo, b"early");
    run.record("read before connect", &mut a, st::READ, echo, &[]);
    run.record("wrong peer", &mut a, st::STATUS, Address { ip: PEER_IP, port: 7002 }, &[]);
    run.record("connect", &mut a, st::CONNECT, echo, &[]);
    run.until("connected", &mut a, st::STATUS, echo, 500, connected);
    run.record("oversize write", &mut a, st::WRITE, echo, &[0; st::MAX_IO + 1]);
    run.record("write", &mut a, st::WRITE, echo, b"hello, contract");
    // Read the echo back (READ with a 1024-byte request length).
    let mut echoed = Vec::new();
    for _ in 0..500 {
        let mut read = request(st::READ, echo, &[]);
        read[10..12].copy_from_slice(&1024u16.to_be_bytes());
        let mut reply = [0u8; MAX_MESSAGE];
        let n = a.request(run.engine, &read, &mut reply);
        if reply[2] == 0 {
            echoed.extend_from_slice(&reply[12..n]);
        }
        if echoed.len() >= 15 {
            break;
        }
        run.step();
    }
    run.transcript.push(("echoed".to_string(), echoed));
    run.record("shutdown write", &mut a, st::SHUTDOWN_WRITE, echo, &[]);
    run.record("write after shutdown", &mut a, st::WRITE, echo, b"late");
    let mut last = Vec::new();
    for _ in 0..500 {
        let mut read = request(st::READ, echo, &[]);
        read[10..12].copy_from_slice(&64u16.to_be_bytes());
        let mut reply = [0u8; MAX_MESSAGE];
        let n = a.request(run.engine, &read, &mut reply);
        last = reply[..n].to_vec();
        if error_code(&last) == st::Error::Eof.code() {
            break;
        }
        run.step();
    }
    run.transcript.push(("eof".to_string(), last));
    run.until("peer finished", &mut a, st::STATUS, echo, 200, |r| r.len() > 12 && r[12] & 4 != 0);
    run.record("close", &mut a, st::CLOSE, echo, &[]);
    run.record("status after close", &mut a, st::STATUS, echo, &[]);
    // A closed port: the peer's RST ends the attempt.
    let refused = Address { ip: PEER_IP, port: CLOSED };
    let mut b = run.grant_result("closed grant", grant(40_001, PEER_IP, CLOSED, 2000, 30_000)).unwrap();
    run.record("connect closed", &mut b, st::CONNECT, refused, &[]);
    run.until("refused", &mut b, st::STATUS, refused, 500, |r| error_code(r) != 0);
    b.revoke(run.engine);
    // Nobody answers: the connect deadline.
    let absent = Address { ip: ABSENT, port: ECHO };
    let mut c = run.grant_result("absent grant", grant(40_002, ABSENT, ECHO, 300, 30_000)).unwrap();
    run.record("connect absent", &mut c, st::CONNECT, absent, &[]);
    run.until("connect timeout", &mut c, st::STATUS, absent, 1000, |r| error_code(r) != 0);
    c.revoke(run.engine);
    // The lifetime bound on a connected grant.
    let mut d = run.grant_result("short grant", grant(40_003, PEER_IP, ECHO, 200, 600)).unwrap();
    run.record("connect short", &mut d, st::CONNECT, echo, &[]);
    run.until("short connected", &mut d, st::STATUS, echo, 100, connected);
    run.until("lifetime", &mut d, st::STATUS, echo, 1000, |r| error_code(r) != 0);
    d.revoke(run.engine);
    run.record("revoked", &mut d, st::STATUS, echo, &[]);
    run.transcript
}

#[test]
fn both_engines_answer_the_stream_contract_identically() {
    let wire_a = wire();
    let mut reference_engine = reference(&wire_a);
    let mut peer_a = Peer::new(&wire_a);
    let expected = script(&mut reference_engine, &mut peer_a, &wire_a);

    let wire_b = wire();
    let mut native_engine = native(&wire_b);
    let mut peer_b = Peer::new(&wire_b);
    let observed = script(&mut native_engine, &mut peer_b, &wire_b);

    assert_eq!(expected.len(), observed.len());
    for ((label, want), (_, got)) in expected.iter().zip(&observed) {
        assert_eq!(got, want, "step {label:?}: native {got:02x?} reference {want:02x?}");
    }
    // The script exercised what it claims (checked on the reference).
    let find = |label: &str| &expected.iter().find(|(l, _)| l == label).unwrap().1;
    assert_eq!(find("echoed").as_slice(), b"hello, contract");
    assert_eq!(error_code(find("refused")), st::Error::Closed.code());
    assert_eq!(error_code(find("connect timeout")), st::Error::Timeout.code());
    assert_eq!(error_code(find("lifetime")), st::Error::Timeout.code());
    assert_eq!(error_code(find("status after close")), st::Error::Stale.code());
    assert_eq!(find("ninth").as_slice(), &[st::Error::Exhausted.code()]);
}

// ---- Inbound grants (stream::server): LISTEN and ACCEPT -----------------

use absd_net::stream::server as sv;

const GRANTED_PORT: u16 = 44_000;
const SERVER_PORT: u16 = 43_000;

trait ServerEngine: sv::Service + Engine {}
impl ServerEngine for Stack<End> {}
impl ServerEngine for NativeStack<End> {}

/// The smoltcp peer as a client: dials, echoes what it reads, closes after
/// the server's FIN.
struct Client {
    stack: Stack<End>,
    connections: Vec<(absd_net::Connection, Vec<u8>, bool)>,
}

impl Client {
    fn new(wire: &Rc<RefCell<Wire>>) -> Self {
        let stack = Stack::open(
            End {
                wire: wire.clone(),
                side: 1,
                mac: PEER_MAC,
            },
            absd_net::Config {
                address: Ipv4Address::from(PEER_IP),
                prefix_len: 24,
                gateway: None,
                rx_buffer: 8192,
                tx_buffer: 8192,
            },
        )
        .unwrap();
        Self {
            stack,
            connections: Vec::new(),
        }
    }

    fn dial(&mut self, port: u16, from: u16) {
        let c = self.stack.connect(Ipv4Address::from(OUR_IP), port, from).unwrap();
        self.connections.push((c, Vec::new(), false));
    }

    fn step(&mut self) {
        self.stack.poll();
        for (c, pending, closed) in &mut self.connections {
            if *closed {
                continue;
            }
            let mut buffer = [0u8; 2048];
            match self.stack.recv(*c, &mut buffer) {
                Ok(n) => pending.extend_from_slice(&buffer[..n]),
                Err(NetError::Finished) if pending.is_empty() => {
                    let _ = self.stack.close(*c);
                    *closed = true;
                    continue;
                }
                Err(_) => {}
            }
            if !pending.is_empty()
                && let Ok(n) = self.stack.send(*c, pending)
            {
                pending.drain(..n);
            }
        }
        self.stack.poll();
    }
}

fn server_request(op: u8, peer: Address, length: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = std::vec![sv::VERSION, op, 0, 4];
    bytes.extend_from_slice(&peer.ip);
    bytes.extend_from_slice(&peer.port.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn server_script<E: ServerEngine>(engine: &mut E, client: &mut Client, wire: &Rc<RefCell<Wire>>) -> Vec<(String, Vec<u8>)> {
    let mut log: Vec<(String, Vec<u8>)> = Vec::new();
    let peer = Address { ip: PEER_IP, port: GRANTED_PORT };
    let step = |engine: &mut E, client: &mut Client| {
        engine.drive();
        client.step();
        engine.drive();
        wire.borrow_mut().now_ms += 1;
    };
    let call = |engine: &mut E, s: &mut sv::Session, op: u8, length: u16, payload: &[u8]| {
        let mut reply = [0u8; MAX_MESSAGE];
        let n = s.request(engine, &server_request(op, peer, length, payload), &mut reply);
        reply[..n].to_vec()
    };
    let grant = |local_port, ip, port, accept, lifetime| sv::Grant {
        local_port,
        peer: Address { ip, port },
        accept_timeout_ms: accept,
        lifetime_ms: lifetime,
    };
    for (label, g) in [
        ("off-link peer", grant(SERVER_PORT, REMOTE_IP, GRANTED_PORT, 2000, 30_000)),
        ("privileged port", grant(80, PEER_IP, GRANTED_PORT, 2000, 30_000)),
        ("accept too short", grant(SERVER_PORT, PEER_IP, GRANTED_PORT, 50, 30_000)),
    ] {
        let code = sv::Session::grant(engine, g).err().map_or(0, |e| e.code());
        log.push((label.to_string(), std::vec![code]));
    }
    let mut s = sv::Session::grant(engine, grant(SERVER_PORT, PEER_IP, GRANTED_PORT, 2000, 30_000)).unwrap();
    log.push(("status before listen".into(), call(engine, &mut s, st::STATUS, 0, &[])));
    log.push(("accept before listen".into(), call(engine, &mut s, sv::ACCEPT, 0, &[])));
    log.push(("connect on inbound".into(), call(engine, &mut s, st::CONNECT, 0, &[])));
    log.push(("write before accept".into(), call(engine, &mut s, st::WRITE, 3, b"abc")));
    log.push(("listen".into(), call(engine, &mut s, sv::LISTEN, 0, &[])));
    log.push(("listen again".into(), call(engine, &mut s, sv::LISTEN, 0, &[])));
    log.push(("authorized".into(), std::vec![u8::from(engine.stream_server_authorized(s_endpoint(&s), false))]));
    // A stranger first: its connection is filtered, never accepted.
    client.dial(SERVER_PORT, GRANTED_PORT + 1);
    for _ in 0..50 {
        step(engine, client);
    }
    log.push(("accept with only a stranger".into(), call(engine, &mut s, sv::ACCEPT, 0, &[])));
    // The stranger's own view: no SYN-ACK and no RST reached it; it is
    // still opening (both engines stay silent toward a filtered source).
    let stranger = client.connections[0].0;
    log.push(("stranger client state".into(), std::format!("{:?}", client.stack.state(stranger)).into_bytes()));
    client.dial(SERVER_PORT, GRANTED_PORT);
    let mut accepted = Vec::new();
    for _ in 0..500 {
        accepted = call(engine, &mut s, sv::ACCEPT, 0, &[]);
        if accepted[2] == 0 {
            break;
        }
        step(engine, client);
    }
    log.push(("accept".into(), accepted));
    log.push(("accept again".into(), call(engine, &mut s, sv::ACCEPT, 0, &[])));
    log.push(("write".into(), call(engine, &mut s, st::WRITE, 13, b"inbound hello")));
    let mut echoed = Vec::new();
    for _ in 0..500 {
        let reply = call(engine, &mut s, st::READ, 1024, &[]);
        if reply[2] == 0 {
            echoed.extend_from_slice(&reply[12..]);
        }
        if echoed.len() >= 13 {
            break;
        }
        step(engine, client);
    }
    log.push(("echoed".into(), echoed));
    log.push(("shutdown".into(), call(engine, &mut s, st::SHUTDOWN_WRITE, 0, &[])));
    let mut last = Vec::new();
    for _ in 0..500 {
        last = call(engine, &mut s, st::READ, 64, &[]);
        if last[2] == st::Error::Eof.code() {
            break;
        }
        step(engine, client);
    }
    log.push(("eof".into(), last));
    log.push(("close".into(), call(engine, &mut s, st::CLOSE, 0, &[])));
    log.push(("status after close".into(), call(engine, &mut s, st::STATUS, 0, &[])));
    // Nobody comes: the accept deadline.
    let mut t = sv::Session::grant(engine, grant(SERVER_PORT + 1, PEER_IP, GRANTED_PORT, 300, 30_000)).unwrap();
    log.push(("listen t".into(), call(engine, &mut t, sv::LISTEN, 0, &[])));
    let mut timeout = Vec::new();
    for _ in 0..1000 {
        timeout = call(engine, &mut t, sv::ACCEPT, 0, &[]);
        if timeout[2] != st::Error::Again.code() {
            break;
        }
        step(engine, client);
    }
    log.push(("accept timeout".into(), timeout));
    log.push(("authorized after timeout".into(), std::vec![u8::from(engine.stream_server_authorized(s_endpoint(&t), false))]));
    t.revoke(engine);
    // Kimi's REJECT of 890b5ac2, the IPv4 shape: a fenced grant's stale
    // session, revoked after a new grant took the same port in another
    // slot, must not release the new grant's exact-peer reservation.
    let reuse = SERVER_PORT + 2;
    let mut holder = sv::Session::grant(engine, grant(SERVER_PORT + 3, PEER_IP, GRANTED_PORT, 2000, 30_000)).unwrap();
    let mut old = sv::Session::grant(engine, grant(reuse, PEER_IP, GRANTED_PORT, 2000, 30_000)).unwrap();
    log.push(("reuse old listen".into(), call(engine, &mut old, sv::LISTEN, 0, &[])));
    // A link failure seen through the holder fences every stream grant;
    // the old session is not told (its terminal reply is never read).
    wire.borrow_mut().link_up = false;
    let reply = call(engine, &mut holder, st::STATUS, 0, &[]);
    log.push(("reuse fence".into(), std::vec![reply[2]]));
    wire.borrow_mut().link_up = true;
    holder.revoke(engine);
    let mut new = sv::Session::grant(engine, grant(reuse, PEER_IP, GRANTED_PORT, 2000, 30_000)).unwrap();
    assert_ne!(s_endpoint(&new).slot(), s_endpoint(&old).slot());
    // The stale grant's discard, as the strict channel's fence issues it.
    sv::Service::stream_server_discard(engine, s_endpoint(&old));
    old.revoke(engine);
    log.push(("reuse new listen".into(), call(engine, &mut new, sv::LISTEN, 0, &[])));
    let stranger_index = client.connections.len();
    client.dial(reuse, GRANTED_PORT + 11);
    for _ in 0..50 {
        step(engine, client);
    }
    log.push(("reuse accept with only a stranger".into(), call(engine, &mut new, sv::ACCEPT, 0, &[])));
    let stranger = client.connections[stranger_index].0;
    log.push(("reuse stranger client state".into(), std::format!("{:?}", client.stack.state(stranger)).into_bytes()));
    client.dial(reuse, GRANTED_PORT);
    let mut accepted = Vec::new();
    for _ in 0..500 {
        accepted = call(engine, &mut new, sv::ACCEPT, 0, &[]);
        if accepted[2] == 0 {
            break;
        }
        step(engine, client);
    }
    log.push(("reuse accept".into(), accepted));
    new.revoke(engine);
    log
}

fn s_endpoint(s: &sv::Session) -> st::Endpoint {
    s.endpoint()
}

#[test]
fn both_engines_answer_inbound_grants_identically() {
    let wire_a = wire();
    let mut reference_engine = reference(&wire_a);
    let mut client_a = Client::new(&wire_a);
    let expected = server_script(&mut reference_engine, &mut client_a, &wire_a);

    let wire_b = wire();
    let mut native_engine = native(&wire_b);
    let mut client_b = Client::new(&wire_b);
    let observed = server_script(&mut native_engine, &mut client_b, &wire_b);

    assert_eq!(expected.len(), observed.len());
    for ((label, want), (_, got)) in expected.iter().zip(&observed) {
        assert_eq!(got, want, "step {label:?}: native {got:02x?} reference {want:02x?}");
    }
    let find = |label: &str| &expected.iter().find(|(l, _)| l == label).unwrap().1;
    assert_eq!(find("echoed").as_slice(), b"inbound hello");
    assert_eq!(find("accept with only a stranger")[2], st::Error::Again.code());
    // Absolute, not only agreed: the filtered stranger is still opening.
    assert_eq!(find("stranger client state").as_slice(), b"Ok(SynSent)");
    assert_eq!(find("accept")[2], 0);
    assert_eq!(find("accept timeout")[2], st::Error::Timeout.code());
    assert_eq!(find("authorized").as_slice(), &[1]);
    assert_eq!(find("authorized after timeout").as_slice(), &[0]);
    assert_eq!(find("status after close")[2], st::Error::Stale.code());
    assert_ne!(find("reuse fence").as_slice(), &[0], "the fence happened");
    assert_eq!(find("reuse accept with only a stranger")[2], st::Error::Again.code());
    assert_eq!(find("reuse stranger client state").as_slice(), b"Ok(SynSent)");
    assert_eq!(find("reuse accept")[2], 0);
}


// ---- R8: the strict server channel's authority on both engines -------------

use absd_net::datagram::channel::Pipe;
use std::collections::VecDeque;

/// The consumer side of a channel: framed requests in, framed replies out.
pub(super) struct TestPipe {
    pub(super) wire: Rc<RefCell<Wire>>,
    pub(super) input: VecDeque<u8>,
    pub(super) output: Vec<u8>,
}

impl Pipe for TestPipe {
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, i64> {
        if self.input.is_empty() {
            return Ok(None);
        }
        let n = buffer.len().min(self.input.len());
        for (slot, byte) in buffer.iter_mut().zip(self.input.drain(..n)) {
            *slot = byte;
        }
        Ok(Some(n))
    }
    fn write(&mut self, buffer: &[u8]) -> Result<Option<usize>, i64> {
        self.output.extend_from_slice(buffer);
        Ok(Some(buffer.len()))
    }
    fn now_ms(&self) -> u64 {
        self.wire.borrow().now_ms
    }
}

/// One framed request through the strict channel: (channel still live,
/// the reply if one came).
fn through<E: ServerEngine>(
    channel: &mut sv::Channel,
    engine: &mut E,
    pipe: &mut TestPipe,
    request: &[u8],
) -> (bool, Option<Vec<u8>>) {
    pipe.input.extend((request.len() as u16).to_be_bytes());
    pipe.input.extend(request.iter().copied());
    for _ in 0..2_000 {
        if !channel.poll(engine, pipe) {
            return (false, None);
        }
        if pipe.output.len() >= 2 {
            let length = usize::from(u16::from_be_bytes([pipe.output[0], pipe.output[1]]));
            if pipe.output.len() >= 2 + length {
                let reply = pipe.output[2..2 + length].to_vec();
                pipe.output.drain(..2 + length);
                return (channel.live(), Some(reply));
            }
        }
    }
    (channel.live(), None)
}

#[derive(Clone, Copy, Debug)]
enum Boundary {
    WrongPeer,
    LinkDown,
    ClockRewind,
    LifetimeExpiry,
}

fn strict_scenario<E: ServerEngine>(engine: &mut E, client: &mut Client, wire: &Rc<RefCell<Wire>>, boundary: Boundary) -> Vec<(String, Vec<u8>)> {
    let mut log = Vec::new();
    // Well clear of zero, so a rewind is a rewind and never wraps.
    wire.borrow_mut().now_ms = 1_000;
    let peer = Address { ip: PEER_IP, port: GRANTED_PORT };
    let mut channel = sv::Channel::grant(
        engine,
        sv::Grant { local_port: SERVER_PORT, peer, accept_timeout_ms: 2_000, lifetime_ms: 3_000 },
    )
    .unwrap();
    let mut pipe = TestPipe { wire: wire.clone(), input: VecDeque::new(), output: Vec::new() };
    let mut record = |label: &str, (live, reply): (bool, Option<Vec<u8>>)| {
        let mut bytes = std::vec![u8::from(live)];
        bytes.extend(reply.unwrap_or_default());
        log.push((std::format!("{boundary:?} {label}"), bytes));
    };
    record("listen", through(&mut channel, engine, &mut pipe, &server_request(sv::LISTEN, peer, 0, &[])));
    client.dial(SERVER_PORT, GRANTED_PORT);
    let mut accepted = (true, None);
    for _ in 0..500 {
        engine.drive();
        client.step();
        engine.drive();
        wire.borrow_mut().now_ms += 1;
        accepted = through(&mut channel, engine, &mut pipe, &server_request(sv::ACCEPT, peer, 0, &[]));
        if accepted.1.as_ref().is_some_and(|r| r[2] == 0) || !accepted.0 {
            break;
        }
    }
    record("accept", accepted);
    match boundary {
        Boundary::WrongPeer => {
            let wrong = Address { ip: PEER_IP, port: GRANTED_PORT + 7 };
            record("wrong peer", through(&mut channel, engine, &mut pipe, &server_request(st::STATUS, wrong, 0, &[])));
        }
        Boundary::LinkDown => wire.borrow_mut().link_up = false,
        Boundary::ClockRewind => wire.borrow_mut().now_ms -= 5,
        Boundary::LifetimeExpiry => wire.borrow_mut().now_ms += 3_000,
    }
    // The authority decision itself, first, before any other call can
    // fence the grant by another route.
    let endpoint = channel.endpoint();
    let authorized = engine.stream_server_authorized(endpoint, false);
    record("authorized", (authorized, None));
    record("status after", through(&mut channel, engine, &mut pipe, &server_request(st::STATUS, peer, 0, &[])));
    record("status again", through(&mut channel, engine, &mut pipe, &server_request(st::STATUS, peer, 0, &[])));
    log
}

#[test]
fn strict_channel_authority_matches_across_boundaries() {
    for boundary in [Boundary::WrongPeer, Boundary::LinkDown, Boundary::ClockRewind, Boundary::LifetimeExpiry] {
        let wire_a = wire();
        let mut reference_engine = reference(&wire_a);
        let mut client_a = Client::new(&wire_a);
        let expected = strict_scenario(&mut reference_engine, &mut client_a, &wire_a, boundary);
        let wire_b = wire();
        let mut native_engine = native(&wire_b);
        let mut client_b = Client::new(&wire_b);
        let observed = strict_scenario(&mut native_engine, &mut client_b, &wire_b, boundary);
        assert_eq!(expected, observed, "{boundary:?}");
        // Not vacuous: the accept succeeded, and every boundary but a wrong
        // peer ends the channel.
        assert_eq!(expected[1].1[0..1], [1], "{boundary:?} accept: {:?}", expected[1]);
        assert!(expected[1].1.len() > 3 && expected[1].1[3] == 0, "{boundary:?} accept code: {:?}", expected[1]);
        let last = &expected.last().unwrap().1;
        match boundary {
            Boundary::WrongPeer => assert_eq!(last[0], 1, "still live"),
            _ => assert_eq!(last[0], 0, "{boundary:?} fenced the channel"),
        }
    }
}
