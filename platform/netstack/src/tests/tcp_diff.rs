//! Differential TCP: one seeded peer script, played against the ABSD
//! engine (`NativeStack`) and against smoltcp (`absd_net::Stack`) as the
//! server, each behind the same generic serving code. The peer adapts to
//! each server's ISS, then sends the stream as random, overlapping,
//! duplicated, reordered and out-of-window segments, with stray ACKs and
//! RSTs; then repairs (the whole stream in order, then FIN).
//!
//! Externally required outcomes are compared, not segmentation or timing:
//! during the disorder each engine's delivered bytes are a prefix of the
//! true stream (never a wrong or repeated byte); after the repair both have
//! delivered exactly the stream and report the peer's FIN; an exact RST
//! then closes both. Where the RFCs allow a difference (how much
//! out-of-order data is held) the prefixes may differ in length.
//! Every frame either engine emits must parse with smoltcp's TCP parser.

use std::cell::RefCell;
use std::rc::Rc;
use std::vec::Vec;

use absd_net::NetError;
use absd_net::serve::Service;

use super::link::*;
use super::support::*;
use super::tcp_loop::{native_at, reference_at};

const PORT: u16 = 22;
const PEER_PORT: u16 = 40_000;

/// What one server did with the script.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    /// Bytes the application read before the repair phase.
    early: usize,
    /// Every byte the application read.
    stream: Vec<u8>,
    finished: bool,
    reset_closed: bool,
    /// The server application's own stream as the peer reassembled it from
    /// the server's segments (the send path).
    sent: Vec<u8>,
    /// What the server answered to each probe: out-of-window data, an ACK
    /// for unsent data, a SYN to a closed port.
    classes: Vec<&'static str>,
}

struct Server<S: Service> {
    listener: S::Listener,
    connection: Option<S::Connection>,
    stream: Vec<u8>,
    finished: bool,
    closed: bool,
    /// The application's outbound stream, written once sending is enabled.
    reply: Vec<u8>,
    written: usize,
    sending: bool,
}

impl<S: Service> Server<S> {
    fn step(&mut self, stack: &mut S) {
        stack.poll();
        if self.connection.is_none() {
            self.connection = stack.accept(self.listener);
        }
        if let Some(c) = self.connection {
            let mut buffer = [0u8; 4096];
            loop {
                match stack.recv(c, &mut buffer) {
                    Ok(0) => break,
                    Ok(n) => self.stream.extend_from_slice(&buffer[..n]),
                    Err(NetError::Finished) => {
                        self.finished = true;
                        break;
                    }
                    Err(_) => {
                        self.closed = true;
                        break;
                    }
                }
            }
            if self.sending
                && self.written < self.reply.len()
                && let Ok(n) = stack.send(c, &self.reply[self.written..])
            {
                self.written += n;
            }
        }
        stack.poll();
    }
}

/// The peer side of the wire: injects frames to side 0, collects side 1.
struct Peer {
    wire: Rc<RefCell<Wire>>,
    server_iss: u32,
    /// Highest acknowledgement the server sent.
    server_ack: u32,
    /// The server's outbound bytes by offset from its ISS + 1.
    outbound: Vec<Option<u8>>,
    /// A retransmission carried different bytes for an offset.
    conflict: bool,
}

impl Peer {
    fn inject(&self, frame: Vec<u8>) {
        self.wire.borrow_mut().queues[0].push_back(frame);
    }

    /// Takes every frame the server sent, checking each with smoltcp.
    fn collect(&mut self) -> Vec<Seen> {
        let frames: Vec<Vec<u8>> = self.wire.borrow_mut().queues[1].drain(..).collect();
        let mut seen = Vec::new();
        for frame in frames {
            if frame[12..14] == [8, 6] {
                continue;
            }
            let s = smoltcp_tcp(&frame).unwrap_or_else(|| panic!("unparsable: {frame:02x?}"));
            if let Some(ack) = s.ack {
                self.server_ack = ack;
            }
            if self.server_iss != 0 && !s.syn && s.sport == PORT && s.dport == PEER_PORT {
                let offset = s.seq.wrapping_sub(self.server_iss.wrapping_add(1)) as usize;
                for (i, byte) in s.payload.iter().enumerate() {
                    if let Some(slot) = self.outbound.get_mut(offset.wrapping_add(i)) {
                        self.conflict |= slot.is_some_and(|b| b != *byte);
                        *slot = Some(*byte);
                    }
                }
            }
            seen.push(s);
        }
        seen
    }

    fn tick(&self) {
        self.wire.borrow_mut().now_ms += 1;
    }

    fn contiguous(&self) -> usize {
        self.outbound.iter().take_while(|b| b.is_some()).count()
    }
}

/// How the server answered a probe (the segments it sent in response).
fn class(seen: &[Seen], expected_ack: u32) -> &'static str {
    if seen.iter().any(|s| s.rst) {
        "rst"
    } else if seen.iter().any(|s| s.ack == Some(expected_ack) && !s.syn) {
        "ack"
    } else {
        "silent"
    }
}

/// Steps the server and collects its answer to one injected probe.
fn probe<S: Service>(stack: &mut S, server: &mut Server<S>, peer: &mut Peer, frame: Vec<u8>) -> Vec<Seen> {
    peer.inject(frame);
    let mut seen = Vec::new();
    for _ in 0..3 {
        server.step(stack);
        seen.extend(peer.collect());
        peer.tick();
    }
    seen
}

const PEER_ISS: u32 = 0x7fff_f000;

fn play<S: Service>(
    stack: &mut S,
    wire: Rc<RefCell<Wire>>,
    script: &Script,
) -> Outcome {
    let mut server = Server::<S> {
        listener: stack.listen(PORT, 2).unwrap(),
        connection: None,
        stream: Vec::new(),
        finished: false,
        closed: false,
        reply: script.reply.clone(),
        written: 0,
        sending: false,
    };
    let mut peer = Peer {
        wire,
        server_iss: 0,
        server_ack: 0,
        outbound: std::vec![None; script.reply.len()],
        conflict: false,
    };
    peer.inject(arp_request(PEER_MAC, PEER_IP, OUR_IP));
    peer.inject(tcp_frame(PEER_PORT, PORT, PEER_ISS, 0, S, 16_384, Some(1460), b""));
    for _ in 0..5 {
        server.step(stack);
        for s in peer.collect() {
            if s.syn {
                peer.server_iss = s.seq;
            }
        }
        peer.tick();
    }
    assert_ne!(peer.server_iss, 0, "no SYN-ACK");
    let ours = PEER_ISS.wrapping_add(1);
    let theirs = peer.server_iss.wrapping_add(1);
    peer.inject(tcp_frame(PEER_PORT, PORT, ours, theirs, A, 16_384, None, b""));
    server.step(stack);
    peer.collect();
    assert!(server.connection.is_some(), "handshake did not complete");
    // Reply classes, before the server sends anything of its own.
    let mut classes = Vec::new();
    let far = probe(stack, &mut server, &mut peer,
        tcp_frame(PEER_PORT, PORT, ours.wrapping_add(1 << 30), theirs, A, 16_384, None, b"far"));
    classes.push(class(&far, ours));
    let unsent = probe(stack, &mut server, &mut peer,
        tcp_frame(PEER_PORT, PORT, ours, theirs.wrapping_add(100_000), A, 16_384, None, b""));
    classes.push(class(&unsent, ours));
    let closed = probe(stack, &mut server, &mut peer,
        tcp_frame(PEER_PORT + 1, PORT + 1, 77, 0, S, 16_384, None, b""));
    classes.push(class(&closed, 78));
    server.sending = true;

    for action in &script.actions {
        match *action {
            Action::Data { offset, length } => {
                let end = (offset + length).min(script.stream.len());
                let bytes = if offset < end {
                    &script.stream[offset..end]
                } else {
                    &[][..]
                };
                peer.inject(tcp_frame(
                    PEER_PORT,
                    PORT,
                    ours.wrapping_add(offset as u32),
                    theirs,
                    A,
                    16_384,
                    None,
                    bytes,
                ));
            }
            Action::Far { offset } => {
                peer.inject(tcp_frame(
                    PEER_PORT,
                    PORT,
                    ours.wrapping_add(offset),
                    theirs,
                    A,
                    16_384,
                    None,
                    b"far away bytes",
                ));
            }
            Action::StrayAck => {
                peer.inject(tcp_frame(
                    PEER_PORT,
                    PORT,
                    ours,
                    theirs.wrapping_add(100_000),
                    A,
                    16_384,
                    None,
                    b"",
                ));
            }
            Action::FarRst => {
                peer.inject(tcp_frame(
                    PEER_PORT,
                    PORT,
                    ours.wrapping_add(1 << 30),
                    0,
                    R,
                    0,
                    None,
                    b"",
                ));
            }
            Action::Wait => {}
        }
        server.step(stack);
        peer.collect();
        peer.tick();
        assert!(
            script.stream.starts_with(&server.stream),
            "delivered bytes are not a prefix of the stream"
        );
        assert!(!server.closed && !server.finished);
    }
    let early = server.stream.len();
    // Repair: the whole stream in order, then FIN.
    for chunk in (0..script.stream.len()).step_by(1000) {
        let end = (chunk + 1000).min(script.stream.len());
        peer.inject(tcp_frame(
            PEER_PORT,
            PORT,
            ours.wrapping_add(chunk as u32),
            theirs,
            A,
            16_384,
            None,
            &script.stream[chunk..end],
        ));
        server.step(stack);
        peer.collect();
        peer.tick();
    }
    let fin_seq = ours.wrapping_add(script.stream.len() as u32);
    // Acknowledge the server's stream as it is reassembled, until all of it
    // has arrived (bounded).
    for _ in 0..3000 {
        if peer.contiguous() == script.reply.len() {
            break;
        }
        let ack = theirs.wrapping_add(peer.contiguous() as u32);
        peer.inject(tcp_frame(PEER_PORT, PORT, fin_seq, ack, A, 16_384, None, b""));
        server.step(stack);
        peer.collect();
        peer.tick();
    }
    let acked = theirs.wrapping_add(peer.contiguous() as u32);
    peer.inject(tcp_frame(PEER_PORT, PORT, fin_seq, acked, A | F, 16_384, None, b""));
    for _ in 0..3 {
        server.step(stack);
        peer.collect();
        peer.tick();
    }
    // An exact reset now closes the connection.
    peer.inject(tcp_frame(
        PEER_PORT,
        PORT,
        fin_seq.wrapping_add(1),
        0,
        R,
        0,
        None,
        b"",
    ));
    server.step(stack);
    peer.collect();
    let reset_closed = server
        .connection
        .is_some_and(|c| matches!(stack.state(c), Ok(absd_net::TcpState::Closed)));
    assert!(!peer.conflict, "a retransmission changed bytes already sent");
    Outcome {
        early,
        stream: server.stream,
        finished: server.finished,
        reset_closed,
        sent: peer.outbound.iter().map_while(|b| *b).collect(),
        classes,
    }
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Data { offset: usize, length: usize },
    Far { offset: u32 },
    StrayAck,
    FarRst,
    Wait,
}

struct Script {
    stream: Vec<u8>,
    /// What the server application sends (within the initial windows).
    reply: Vec<u8>,
    actions: Vec<Action>,
}

fn script(seed: u64) -> Script {
    let mut rng = Rng(seed | 1);
    let length = 1 + rng.below(6000);
    let stream: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
    // Mostly progressing through the stream, with segments sent ahead
    // (out of order), behind (duplicates and overlaps) and at random.
    let mut cursor = 0usize;
    let mut actions = Vec::new();
    for _ in 0..rng.below(40) {
        let segment = 1 + rng.below(1460);
        actions.push(match rng.below(20) {
            0 => Action::Far {
                offset: 20_000 + rng.below(1 << 20) as u32,
            },
            1 => Action::StrayAck,
            2 => Action::FarRst,
            3 => Action::Wait,
            4..=7 => Action::Data {
                offset: (cursor + 1 + rng.below(3000)).min(length - 1),
                length: segment,
            },
            8..=10 => Action::Data {
                offset: rng.below(cursor.max(1)),
                length: segment,
            },
            11 => Action::Data {
                offset: rng.below(length),
                length: segment,
            },
            _ => {
                let offset = cursor.min(length - 1);
                cursor = (cursor + segment).min(length);
                Action::Data {
                    offset,
                    length: segment,
                }
            }
        });
    }
    let reply: Vec<u8> = (0..1 + rng.below(4000)).map(|_| rng.next() as u8).collect();
    Script {
        stream,
        reply,
        actions,
    }
}

#[test]
fn engines_agree_on_required_outcomes() {
    let mut early_diff = 0;
    let mut early_total = 0;
    for seed in 0..1500u64 {
        let script = script(0x0156_d1f0_0000 + seed);
        let wire_a = wire();
        let mut absd = native_at(&wire_a, 0, OUR_MAC, OUR_IP);
        let a = play(&mut absd, wire_a, &script);
        let wire_b = wire();
        let mut reference = reference_at(&wire_b, 0, OUR_MAC, OUR_IP);
        let b = play(&mut reference, wire_b, &script);
        assert_eq!(a.stream, script.stream, "absd stream, seed {seed}");
        assert_eq!(b.stream, script.stream, "smoltcp stream, seed {seed} (oracle)");
        assert!(a.finished && b.finished, "seed {seed}: {} {}", a.finished, b.finished);
        assert_eq!(a.reset_closed, b.reset_closed, "seed {seed}");
        assert_eq!(a.sent, script.reply, "absd send path, seed {seed}");
        assert_eq!(b.sent, script.reply, "smoltcp send path, seed {seed} (oracle)");
        assert_eq!(a.classes, b.classes, "reply classes, seed {seed}");
        // RFC 9293 3.10.7.4 and RFC 5961 5.2: ACK; 3.10.7.1: RST.
        assert_eq!(a.classes, ["ack", "ack", "rst"], "seed {seed}");
        assert!(a.reset_closed, "seed {seed}");
        early_total += a.early;
        if a.early != b.early {
            early_diff += 1;
        }
    }
    // Allowed (held out-of-order ranges differ), but recorded.
    std::eprintln!(
        "early prefix length differed in {early_diff} of 1500 scripts; {early_total} bytes \
         delivered during the disorder"
    );
    assert!(early_total > 100_000, "the disorder phase delivers data: {early_total}");
}

/// A server engine that damages what it delivers: the checker's own test.
struct Damaging<S> {
    inner: S,
    mode: u8,
    done: bool,
}

impl<S: Service> Service for Damaging<S> {
    type Listener = S::Listener;
    type Connection = S::Connection;
    fn poll(&mut self) -> bool {
        self.inner.poll()
    }
    fn wait(&mut self, ms: u64) {
        self.inner.wait(ms)
    }
    fn listen(&mut self, port: u16, backlog: usize) -> Result<S::Listener, NetError> {
        self.inner.listen(port, backlog)
    }
    fn unlisten(&mut self, l: S::Listener) -> Result<(), NetError> {
        self.inner.unlisten(l)
    }
    fn accept(&mut self, l: S::Listener) -> Option<S::Connection> {
        self.inner.accept(l)
    }
    fn state(&mut self, c: S::Connection) -> Result<absd_net::TcpState, NetError> {
        self.inner.state(c)
    }
    fn remote(&mut self, c: S::Connection) -> Result<Option<([u8; 4], u16)>, NetError> {
        self.inner.remote(c)
    }
    fn recv(&mut self, c: S::Connection, buffer: &mut [u8]) -> Result<usize, NetError> {
        let n = self.inner.recv(c, buffer)?;
        if n > 1 && !self.done {
            self.done = true;
            match self.mode {
                0 => buffer[0] ^= 1,
                _ => buffer[1] = buffer[0],
            }
        }
        Ok(n)
    }
    fn send(&mut self, c: S::Connection, bytes: &[u8]) -> Result<usize, NetError> {
        if self.mode == 2 && !self.done && bytes.len() > 1 {
            self.done = true;
            let mut damaged = bytes.to_vec();
            damaged[0] ^= 1;
            return self.inner.send(c, &damaged);
        }
        self.inner.send(c, bytes)
    }
    fn send_room(&mut self, c: S::Connection) -> Result<usize, NetError> {
        self.inner.send_room(c)
    }
    fn send_queue(&mut self, c: S::Connection) -> Result<usize, NetError> {
        self.inner.send_queue(c)
    }
    fn may_recv(&mut self, c: S::Connection) -> Result<bool, NetError> {
        self.inner.may_recv(c)
    }
    fn disable_nagle(&mut self, c: S::Connection) -> Result<(), NetError> {
        self.inner.disable_nagle(c)
    }
    fn disable_transport_timeout(&mut self, c: S::Connection) -> Result<(), NetError> {
        self.inner.disable_transport_timeout(c)
    }
    fn close_with_timeout(&mut self, c: S::Connection, ms: u64) -> Result<(), NetError> {
        self.inner.close_with_timeout(c, ms)
    }
    fn close(&mut self, c: S::Connection) -> Result<(), NetError> {
        self.inner.close(c)
    }
    fn abort(&mut self, c: S::Connection) -> Result<(), NetError> {
        self.inner.abort(c)
    }
    fn closing_count(&self) -> usize {
        self.inner.closing_count()
    }
}

#[test]
fn oracle_detects_damaged_delivery() {
    // The comparison is checked against engines that corrupt a received
    // byte, duplicate one, or corrupt a sent byte: each must be caught.
    let script = (0..64u64)
        .map(|seed| script(0x0156_d1f0_0000 + seed))
        .find(|s| s.stream.len() > 100 && s.reply.len() > 100)
        .expect("a long enough script");
    for mode in 0..3u8 {
        let wire = wire();
        let mut engine = Damaging {
            inner: native_at(&wire, 0, OUR_MAC, OUR_IP),
            mode,
            done: false,
        };
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let outcome = play(&mut engine, wire.clone(), &script);
            outcome.stream == script.stream && outcome.sent == script.reply
        }));
        assert!(!matches!(caught, Ok(true)), "damage mode {mode} went unnoticed");
    }
}
