//! The scoped IPv6 inbound stream grant contract (`ipv6::stream::server`,
//! LISTEN/ACCEPT) on both engines (N3): the same request bytes through
//! `Session` and the strict `Channel` must produce the same reply bytes on
//! `absd_net::Stack` (smoltcp reference) and on `NativeStack`, with the
//! smoltcp interface on the other side of the wire dialling in. Covers
//! admission, the filtered stranger (its own client-side state), the echo
//! life, the accept deadline, the lifetime, link down, a clock rewind, the
//! IPv6 fence and exhaustion; then the strict channel's authority across a
//! wrong peer, link down, a clock rewind and lifetime expiry (R8's method).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec::Vec;

use absd_net::ipv6::Address;
use absd_net::ipv6::stream::{self as s6, server as sv6};

use super::contract6::{native6, reference6};
use super::link::*;
use super::stream6_contract::{Engine, Peer, address};
use super::stream_contract::TestPipe;
use super::support6::*;
use crate::adapter::NativeStack;
use crate::engine::DAD_MS;

const SERVER_PORT: u16 = 43_000;
const GRANTED_PORT: u16 = 44_000;

trait ServerEngine: sv6::Service + Engine {}
impl ServerEngine for absd_net::Stack<End> {}
impl ServerEngine for NativeStack<End> {}

fn server_request(op: u8, peer: Address, length: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = std::vec![sv6::VERSION, op, 0, sv6::FAMILY];
    bytes.extend_from_slice(&peer.ip);
    bytes.extend_from_slice(&peer.scope.to_be_bytes());
    bytes.extend_from_slice(&peer.port.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn sgrant(local_port: u16, peer: Address, accept: u64, lifetime: u64) -> sv6::Grant {
    sv6::Grant {
        local_port,
        peer,
        accept_timeout_ms: accept,
        lifetime_ms: lifetime,
    }
}

struct Run<'a, E: ServerEngine> {
    engine: &'a mut E,
    peer: &'a mut Peer,
    wire: &'a Rc<RefCell<Wire>>,
    log: Vec<(String, Vec<u8>)>,
}

impl<E: ServerEngine> Run<'_, E> {
    fn step(&mut self) {
        self.engine.drive();
        self.peer.step();
        self.engine.drive();
        self.wire.borrow_mut().now_ms += 1;
    }

    fn call(&mut self, s: &mut sv6::Session, op: u8, peer: Address, length: u16, payload: &[u8]) -> Vec<u8> {
        let mut reply = [0u8; sv6::MAX_MESSAGE];
        let n = s.request(self.engine, &server_request(op, peer, length, payload), &mut reply);
        reply[..n].to_vec()
    }

    fn record(&mut self, label: &str, s: &mut sv6::Session, op: u8, peer: Address, payload: &[u8]) -> Vec<u8> {
        let length = match op {
            s6::WRITE => payload.len() as u16,
            s6::READ => 1024,
            _ => 0,
        };
        let reply = self.call(s, op, peer, length, payload);
        self.log.push((label.to_string(), reply.clone()));
        reply
    }

    /// Repeats `op` (stepping the network between tries) until `done`.
    fn until(&mut self, label: &str, s: &mut sv6::Session, op: u8, peer: Address, steps: usize, done: impl Fn(&[u8]) -> bool) -> Vec<u8> {
        let mut reply = Vec::new();
        let length = if op == s6::READ { 1024 } else { 0 };
        for _ in 0..steps {
            reply = self.call(s, op, peer, length, &[]);
            if done(&reply) {
                break;
            }
            self.step();
        }
        self.log.push((label.to_string(), reply.clone()));
        reply
    }

    fn grant(&mut self, label: &str, g: sv6::Grant) -> Option<sv6::Session> {
        match sv6::Session::grant(self.engine, g) {
            Ok(s) => {
                self.log.push((label.to_string(), b"ok".to_vec()));
                Some(s)
            }
            Err(e) => {
                self.log.push((label.to_string(), std::vec![e.code()]));
                None
            }
        }
    }

    fn authorized(&mut self, label: &str, s: &sv6::Session) {
        let ok = self.engine.ipv6_stream_server_authorized(s.endpoint(), false);
        self.log.push((label.to_string(), std::vec![u8::from(ok)]));
    }

    /// LISTEN, the peer dials from `from`, ACCEPT until it succeeds.
    fn accepted(&mut self, tag: &str, s: &mut sv6::Session, port: u16, from: u16) -> Address {
        let peer = address(PEER6, from);
        self.record(&std::format!("{tag} listen"), s, sv6::LISTEN, peer, &[]);
        self.peer.dial(port, from);
        self.until(&std::format!("{tag} accept"), s, sv6::ACCEPT, peer, 500, |r| r[2] == 0);
        peer
    }
}

fn error_code(reply: &[u8]) -> u8 {
    reply[2]
}

fn script<E: ServerEngine>(engine: &mut E, peer: &mut Peer, wire: &Rc<RefCell<Wire>>) -> Vec<(String, Vec<u8>)> {
    let mut run = Run { engine, peer, wire, log: Vec::new() };
    // Past the native engine's DAD (the reference does none).
    for _ in 0..DAD_MS + 10 {
        run.step();
    }
    let granted = address(PEER6, GRANTED_PORT);
    // Admission: the on-prefix rule and authority (Denied), then bounds.
    for (label, g) in [
        ("off prefix", sgrant(SERVER_PORT, address(OFF6, GRANTED_PORT), 2000, 30_000)),
        ("link-local peer", sgrant(SERVER_PORT, address(PEER_LL, GRANTED_PORT), 2000, 30_000)),
        ("wrong scope", sgrant(SERVER_PORT, Address { scope: 2, ..granted }, 2000, 30_000)),
        ("own address", sgrant(SERVER_PORT, address(OUR6, GRANTED_PORT), 2000, 30_000)),
        ("privileged port", sgrant(80, granted, 2000, 30_000)),
        ("peer port zero", sgrant(SERVER_PORT, address(PEER6, 0), 2000, 30_000)),
        ("accept too short", sgrant(SERVER_PORT, granted, 50, 30_000)),
        ("accept too long", sgrant(SERVER_PORT, granted, 10_001, 30_000)),
        ("lifetime under accept", sgrant(SERVER_PORT, granted, 2000, 1999)),
        ("lifetime too long", sgrant(SERVER_PORT, granted, 2000, 60_001)),
    ] {
        assert!(run.grant(label, g).is_none(), "{label}");
    }
    // Exhaustion first (a retired slot's reuse differs, declared): eight
    // grants, the ninth refused, all revoked unused.
    let mut many: Vec<sv6::Session> = (0..8)
        .map(|i| run.grant("table", sgrant(45_000 + i, granted, 2000, 30_000)).unwrap())
        .collect();
    assert!(run.grant("ninth", sgrant(45_100, granted, 2000, 30_000)).is_none());
    for s in &mut many {
        s.revoke(run.engine);
    }
    // One inbound grant through its whole life.
    let mut a = run.grant("grant", sgrant(SERVER_PORT, granted, 2000, 30_000)).unwrap();
    assert!(run.grant("port in use", sgrant(SERVER_PORT, granted, 2000, 30_000)).is_none());
    run.record("status before listen", &mut a, s6::STATUS, granted, &[]);
    run.record("accept before listen", &mut a, sv6::ACCEPT, granted, &[]);
    run.record("connect on inbound", &mut a, s6::CONNECT, granted, &[]);
    run.record("write before accept", &mut a, s6::WRITE, granted, b"abc");
    run.record("read before accept", &mut a, s6::READ, granted, &[]);
    run.record("wrong peer port", &mut a, s6::STATUS, address(PEER6, GRANTED_PORT + 9), &[]);
    run.record("wrong peer scope", &mut a, s6::STATUS, Address { scope: 2, ..granted }, &[]);
    run.record("listen", &mut a, sv6::LISTEN, granted, &[]);
    run.record("listen again", &mut a, sv6::LISTEN, granted, &[]);
    run.authorized("authorized", &a);
    run.record("accept with nobody", &mut a, sv6::ACCEPT, granted, &[]);
    // A stranger first (the right address, the wrong port): filtered.
    let stranger = run.peer.dial(SERVER_PORT, GRANTED_PORT + 1);
    for _ in 0..50 {
        run.step();
    }
    run.record("accept with only a stranger", &mut a, sv6::ACCEPT, granted, &[]);
    // The stranger's own view: no SYN-ACK and no RST reached it.
    let state = std::format!("{:?}", run.peer.client_state(stranger)).into_bytes();
    run.log.push(("stranger client state".into(), state));
    run.peer.dial(SERVER_PORT, GRANTED_PORT);
    run.until("accept", &mut a, sv6::ACCEPT, granted, 500, |r| r[2] == 0);
    run.record("accept again", &mut a, sv6::ACCEPT, granted, &[]);
    run.record("oversize write", &mut a, s6::WRITE, granted, &[0; s6::MAX_IO + 1]);
    run.record("write", &mut a, s6::WRITE, granted, b"inbound ipv6 hello");
    let mut echoed = Vec::new();
    for _ in 0..500 {
        let reply = run.call(&mut a, s6::READ, granted, 1024, &[]);
        if reply[2] == 0 {
            echoed.extend_from_slice(&reply[sv6::HEADER..]);
        }
        if echoed.len() >= 18 {
            break;
        }
        run.step();
    }
    run.log.push(("echoed".into(), echoed));
    run.record("shutdown", &mut a, s6::SHUTDOWN_WRITE, granted, &[]);
    run.record("write after shutdown", &mut a, s6::WRITE, granted, b"late");
    run.until("eof", &mut a, s6::READ, granted, 500, |r| r[2] == s6::Error::Eof.code());
    run.record("close", &mut a, s6::CLOSE, granted, &[]);
    run.record("status after close", &mut a, s6::STATUS, granted, &[]);
    run.record("close again", &mut a, s6::CLOSE, granted, &[]);
    // Nobody comes: the accept deadline.
    let mut t = run.grant("accept-deadline grant", sgrant(SERVER_PORT + 1, granted, 300, 30_000)).unwrap();
    run.record("listen t", &mut t, sv6::LISTEN, granted, &[]);
    run.until("accept timeout", &mut t, sv6::ACCEPT, granted, 1000, |r| r[2] != s6::Error::Again.code());
    run.authorized("authorized after timeout", &t);
    run.record("status after timeout", &mut t, s6::STATUS, granted, &[]);
    t.revoke(run.engine);
    // The lifetime bound on an accepted grant.
    let mut u = run.grant("short grant", sgrant(SERVER_PORT + 2, address(PEER6, GRANTED_PORT + 2), 200, 600)).unwrap();
    let up = run.accepted("short", &mut u, SERVER_PORT + 2, GRANTED_PORT + 2);
    run.until("lifetime", &mut u, s6::STATUS, up, 1000, |r| error_code(r) != 0);
    run.record("after lifetime", &mut u, s6::STATUS, up, &[]);
    u.revoke(run.engine);
    // The lifetime before LISTEN.
    let mut l = run.grant("late-listen grant", sgrant(SERVER_PORT + 3, granted, 100, 150)).unwrap();
    for _ in 0..200 {
        run.step();
    }
    run.record("listen after lifetime", &mut l, sv6::LISTEN, granted, &[]);
    l.revoke(run.engine);
    // A link failure on an accepted grant fences with its reason, once.
    let mut v = run.grant("link grant", sgrant(SERVER_PORT + 4, address(PEER6, GRANTED_PORT + 4), 2000, 30_000)).unwrap();
    let vp = run.accepted("link", &mut v, SERVER_PORT + 4, GRANTED_PORT + 4);
    run.wire.borrow_mut().link_up = false;
    run.record("link down", &mut v, s6::STATUS, vp, &[]);
    run.record("after link down", &mut v, s6::STATUS, vp, &[]);
    assert!(run.grant("grant while down", sgrant(SERVER_PORT + 5, granted, 2000, 30_000)).is_none());
    run.wire.borrow_mut().link_up = true;
    v.revoke(run.engine);
    // A link failure on a listening grant reaches LISTEN/ACCEPT through
    // the grant's own boundary.
    let mut k = run.grant("link listen grant", sgrant(SERVER_PORT + 5, granted, 2000, 30_000)).unwrap();
    run.record("listen k", &mut k, sv6::LISTEN, granted, &[]);
    run.wire.borrow_mut().link_up = false;
    run.record("accept link down", &mut k, sv6::ACCEPT, granted, &[]);
    run.record("accept after link down", &mut k, sv6::ACCEPT, granted, &[]);
    run.wire.borrow_mut().link_up = true;
    k.revoke(run.engine);
    // A clock rewind on an accepted grant, and before LISTEN.
    let mut w = run.grant("clock grant", sgrant(SERVER_PORT + 6, address(PEER6, GRANTED_PORT + 6), 2000, 30_000)).unwrap();
    let wp = run.accepted("clock", &mut w, SERVER_PORT + 6, GRANTED_PORT + 6);
    run.wire.borrow_mut().now_ms -= 50;
    run.record("clock rewound", &mut w, s6::STATUS, wp, &[]);
    run.record("after clock rewound", &mut w, s6::STATUS, wp, &[]);
    w.revoke(run.engine);
    for _ in 0..100 {
        run.step();
    }
    let mut x = run.grant("clock listen grant", sgrant(SERVER_PORT + 7, granted, 2000, 30_000)).unwrap();
    run.wire.borrow_mut().now_ms -= 50;
    run.record("listen rewound", &mut x, sv6::LISTEN, granted, &[]);
    x.revoke(run.engine);
    for _ in 0..100 {
        run.step();
    }
    // The IPv6 fence (the datagram contract's `ipv6_fence`) fences inbound
    // grants with a Stale terminal error and frees the port.
    let mut y = run.grant("fence grant", sgrant(SERVER_PORT + 8, granted, 2000, 30_000)).unwrap();
    run.record("listen y", &mut y, sv6::LISTEN, granted, &[]);
    absd_net::ipv6::Service::ipv6_fence(run.engine);
    run.record("accept after fence", &mut y, sv6::ACCEPT, granted, &[]);
    run.record("status after fence", &mut y, s6::STATUS, granted, &[]);
    assert!(run.grant("fence port free", sgrant(SERVER_PORT + 8, granted, 2000, 30_000)).is_some_and(|mut s| {
        s.revoke(run.engine);
        true
    }));
    y.revoke(run.engine);
    stale_revocation_after_reuse(&mut run, granted);
    run.log
}

/// Kimi's REJECT of 890b5ac2: a fenced grant's stale session, revoked after
/// a new grant took the same port in another slot, must not release the new
/// grant's exact-peer reservation. The stranger stays filtered and the
/// granted peer is still accepted.
fn stale_revocation_after_reuse<E: ServerEngine>(run: &mut Run<'_, E>, granted: Address) {
    let port = SERVER_PORT + 10;
    let mut holder = run.grant("reuse holder", sgrant(SERVER_PORT + 9, granted, 2000, 30_000)).unwrap();
    let mut old = run.grant("reuse old grant", sgrant(port, granted, 2000, 30_000)).unwrap();
    run.record("reuse old listen", &mut old, sv6::LISTEN, granted, &[]);
    absd_net::ipv6::Service::ipv6_fence(run.engine);
    // The new grant for the same port and peer lands in the first vacant
    // slot (the holder's), not the old grant's.
    let mut new = run.grant("reuse new grant", sgrant(port, granted, 2000, 30_000)).unwrap();
    assert_ne!(new.endpoint().slot(), old.endpoint().slot());
    // Revoking the stale sessions afterwards.
    old.revoke(run.engine);
    holder.revoke(run.engine);
    run.record("reuse new listen", &mut new, sv6::LISTEN, granted, &[]);
    let stranger = run.peer.dial(port, GRANTED_PORT + 11);
    for _ in 0..50 {
        run.step();
    }
    run.record("reuse accept with only a stranger", &mut new, sv6::ACCEPT, granted, &[]);
    let state = std::format!("{:?}", run.peer.client_state(stranger)).into_bytes();
    run.log.push(("reuse stranger client state".into(), state));
    run.peer.dial(port, GRANTED_PORT);
    run.until("reuse accept", &mut new, sv6::ACCEPT, granted, 500, |r| r[2] == 0);
    new.revoke(run.engine);
}

#[test]
fn both_engines_answer_ipv6_inbound_grants_identically() {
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
        assert_eq!(got, want, "step {label:?}: native {got:02x?} reference {want:02x?}");
    }
    // The script exercised what it claims (checked on the reference).
    let find = |label: &str| &expected.iter().find(|(l, _)| l == label).unwrap().1;
    for label in ["off prefix", "link-local peer", "wrong scope", "own address", "privileged port"] {
        assert_eq!(find(label).as_slice(), &[s6::Error::Denied.code()], "{label}");
    }
    assert_eq!(find("accept too short").as_slice(), &[s6::Error::Invalid.code()]);
    assert_eq!(find("ninth").as_slice(), &[s6::Error::Exhausted.code()]);
    assert_eq!(find("port in use").as_slice(), &[s6::Error::InUse.code()]);
    assert_eq!(error_code(find("wrong peer port")), s6::Error::Denied.code());
    assert_eq!(find("authorized").as_slice(), &[1]);
    assert_eq!(error_code(find("accept with only a stranger")), s6::Error::Again.code());
    // Absolute, not only agreed: the filtered stranger is still opening.
    assert_eq!(find("stranger client state").as_slice(), b"SynSent");
    assert_eq!(error_code(find("accept")), 0);
    assert_eq!(find("echoed").as_slice(), b"inbound ipv6 hello");
    assert_eq!(error_code(find("eof")), s6::Error::Eof.code());
    assert_eq!(error_code(find("status after close")), s6::Error::Stale.code());
    assert_eq!(error_code(find("accept timeout")), s6::Error::Timeout.code());
    assert_eq!(find("authorized after timeout").as_slice(), &[0]);
    assert_eq!(error_code(find("short accept")), 0);
    assert_eq!(error_code(find("lifetime")), s6::Error::Stale.code());
    assert_eq!(error_code(find("listen after lifetime")), s6::Error::Stale.code());
    assert_eq!(error_code(find("link accept")), 0);
    assert_eq!(error_code(find("link down")), s6::Error::LinkDown.code());
    assert_eq!(error_code(find("accept link down")), s6::Error::LinkDown.code());
    assert_eq!(error_code(find("clock accept")), 0);
    assert_eq!(error_code(find("clock rewound")), s6::Error::Stale.code());
    assert_eq!(error_code(find("listen rewound")), s6::Error::Clock.code());
    assert_eq!(error_code(find("accept after fence")), s6::Error::Stale.code());
    assert_eq!(error_code(find("reuse accept with only a stranger")), s6::Error::Again.code());
    assert_eq!(find("reuse stranger client state").as_slice(), b"SynSent");
    assert_eq!(error_code(find("reuse accept")), 0);
    assert_eq!(error_code(find("status before listen")), s6::Error::Again.code());
    assert_eq!(error_code(find("write before accept")), s6::Error::Again.code());
    assert_eq!(error_code(find("listen again")), s6::Error::Invalid.code());
    assert_eq!(error_code(find("accept again")), s6::Error::Invalid.code());
    // Both peers dialled the same connections; none reached smoltcp's
    // listening side (the peer accepted nothing).
    assert_eq!(peer_a.accepted, peer_b.accepted);
}

// ---- R8 for IPv6: the strict server channel's authority on both engines ----

fn through<E: ServerEngine>(channel: &mut sv6::Channel, engine: &mut E, pipe: &mut TestPipe, request: &[u8]) -> (bool, Option<Vec<u8>>) {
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

fn strict_scenario<E: ServerEngine>(engine: &mut E, peer_side: &mut Peer, wire: &Rc<RefCell<Wire>>, boundary: Boundary) -> Vec<(String, Vec<u8>)> {
    let mut log = Vec::new();
    let step = |engine: &mut E, peer_side: &mut Peer| {
        engine.drive();
        peer_side.step();
        engine.drive();
        wire.borrow_mut().now_ms += 1;
    };
    // Past DAD, and well clear of zero so a rewind never wraps.
    for _ in 0..DAD_MS + 10 {
        step(engine, peer_side);
    }
    let peer = address(PEER6, GRANTED_PORT);
    let mut channel = sv6::Channel::grant(engine, sgrant(SERVER_PORT, peer, 2_000, 3_000)).unwrap();
    let mut pipe = TestPipe { wire: wire.clone(), input: VecDeque::new(), output: Vec::new() };
    let mut record = |label: &str, (live, reply): (bool, Option<Vec<u8>>)| {
        let mut bytes = std::vec![u8::from(live)];
        bytes.extend(reply.unwrap_or_default());
        log.push((std::format!("{boundary:?} {label}"), bytes));
    };
    record("listen", through(&mut channel, engine, &mut pipe, &server_request(sv6::LISTEN, peer, 0, &[])));
    peer_side.dial(SERVER_PORT, GRANTED_PORT);
    let mut accepted = (true, None);
    for _ in 0..500 {
        step(engine, peer_side);
        accepted = through(&mut channel, engine, &mut pipe, &server_request(sv6::ACCEPT, peer, 0, &[]));
        if accepted.1.as_ref().is_some_and(|r| r[2] == 0) || !accepted.0 {
            break;
        }
    }
    record("accept", accepted);
    match boundary {
        Boundary::WrongPeer => {
            let wrong = address(PEER6, GRANTED_PORT + 7);
            record("wrong peer", through(&mut channel, engine, &mut pipe, &server_request(s6::STATUS, wrong, 0, &[])));
        }
        Boundary::LinkDown => wire.borrow_mut().link_up = false,
        Boundary::ClockRewind => wire.borrow_mut().now_ms -= 5,
        Boundary::LifetimeExpiry => wire.borrow_mut().now_ms += 3_000,
    }
    // The authority decision itself, first, before any other call can
    // fence the grant by another route.
    let authorized = engine.ipv6_stream_server_authorized(channel.endpoint(), false);
    record("authorized", (authorized, None));
    record("status after", through(&mut channel, engine, &mut pipe, &server_request(s6::STATUS, peer, 0, &[])));
    record("status again", through(&mut channel, engine, &mut pipe, &server_request(s6::STATUS, peer, 0, &[])));
    log
}

#[test]
fn ipv6_strict_channel_authority_matches_across_boundaries() {
    for boundary in [Boundary::WrongPeer, Boundary::LinkDown, Boundary::ClockRewind, Boundary::LifetimeExpiry] {
        let wire_a = wire();
        let mut reference = reference6(&wire_a);
        let mut peer_a = Peer::new(&wire_a);
        let expected = strict_scenario(&mut reference, &mut peer_a, &wire_a, boundary);
        let wire_b = wire();
        let mut native = native6(&wire_b);
        let mut peer_b = Peer::new(&wire_b);
        let observed = strict_scenario(&mut native, &mut peer_b, &wire_b, boundary);
        assert_eq!(expected, observed, "{boundary:?}");
        // Not vacuous: the accept succeeded with code 0, and every boundary
        // but a wrong peer ends the channel.
        assert_eq!(expected[1].1[0..1], [1], "{boundary:?} accept: {:?}", expected[1]);
        assert!(expected[1].1.len() > 3 && expected[1].1[3] == 0, "{boundary:?} accept code: {:?}", expected[1]);
        let last = &expected.last().unwrap().1;
        match boundary {
            Boundary::WrongPeer => {
                assert_eq!(last[0], 1, "still live");
                assert_eq!(expected[2].1[3], s6::Error::Denied.code(), "wrong peer denied");
            }
            _ => {
                assert_eq!(last[0], 0, "{boundary:?} fenced the channel");
                assert_eq!(expected.iter().find(|(l, _)| l.ends_with("authorized")).unwrap().1, [0]);
            }
        }
    }
}

#[test]
fn ipv6_listener_releases_its_filter_before_port_reuse() {
    use absd_net::ipv6::stream::{Service as _, server::Service as _};
    let link = wire();
    let mut stack = native6(&link);
    link.borrow_mut().now_ms = DAD_MS + 1;
    stack.poll();
    assert_eq!(stack.stats().tx_frames, 1);
    let g = sgrant(SERVER_PORT, address(PEER6, GRANTED_PORT), 2000, 30_000);
    let old = stack.ipv6_stream_server_grant(g).unwrap();
    assert!(stack.engine().tcp6().unwrap().reserved(SERVER_PORT));
    assert_eq!(stack.engine().tcp6().unwrap().listener_count(), 0);
    stack.ipv6_stream_listen(old).unwrap();
    assert_eq!(stack.engine().tcp6().unwrap().listener_count(), 1);
    stack.ipv6_stream_abort(old).unwrap();
    assert!(stack.service_resources_idle());
    assert!(!stack.engine().tcp6().unwrap().reserved(SERVER_PORT));
    let fresh = stack.ipv6_stream_server_grant(g).unwrap();
    stack.ipv6_stream_server_discard(old);
    assert!(stack.engine().tcp6().unwrap().reserved(SERVER_PORT));
    stack.ipv6_stream_listen(fresh).unwrap();
    stack.ipv6_stream_fence();
    assert!(stack.service_resources_idle());
    assert!(!stack.engine().tcp6().unwrap().reserved(SERVER_PORT));
    assert_eq!(stack.stats().tx_frames, 1);
}
