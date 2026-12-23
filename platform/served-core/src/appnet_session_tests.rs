//! Host tests of the #225 sshd adapter: scope from channel holders (owner
//! ruling 4), the release handshake, framing failures, administrative
//! drain, DNS (random ids and ports, spoof filtering, entropy failure),
//! contention between principals, and real minting over an `absd_netstack::adapter::NativeStack`.
use super::*;
use absd_net::Link;
use absd_net::serve::{Host as _, Service as _};
use absd_net::stream::Service as _;
use absd_net::appnet::{CLOSE, Client, HELLO, Header, OPEN, RESOLVE, STREAM, decode, encode};
use absd_net::datagram::channel::Pipe as ClientPipe;
use std::collections::VecDeque;

// ------------------------------------------------------------- fakes

#[derive(Default)]
struct Pipe {
    writers: u64,
    requests: VecDeque<u8>,
    replies: Vec<u8>,
    reader_gone: bool,
    transfer_max: Option<usize>,
    reply_writes: Vec<usize>,
    client_reads: Vec<usize>,
}
#[derive(Clone, Default)]
struct FakeChannel(Rc<RefCell<Pipe>>);
impl Channel for FakeChannel {
    fn requests(&self) -> Result<(u64, u64), i64> {
        let p = self.0.borrow();
        Ok((p.requests.len() as u64, p.writers))
    }
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, i64> {
        let mut p = self.0.borrow_mut();
        let n = bytes.len().min(p.requests.len()).min(p.transfer_max.unwrap_or(usize::MAX));
        for b in &mut bytes[..n] {
            *b = p.requests.pop_front().unwrap();
        }
        Ok(n)
    }
    fn write(&mut self, bytes: &[u8]) -> Result<usize, i64> {
        let mut p = self.0.borrow_mut();
        if p.reader_gone {
            return Err(-32);
        }
        let n = bytes.len().min(p.transfer_max.unwrap_or(usize::MAX));
        p.replies.extend_from_slice(&bytes[..n]);
        p.reply_writes.push(n);
        Ok(n)
    }
    fn readiness_handle(&self) -> Option<u64> {
        Some(7)
    }
}
impl FakeChannel {
    fn shell_only() -> Self {
        let c = Self::default();
        c.0.borrow_mut().writers = 1;
        c
    }
    fn attach(&self) {
        self.0.borrow_mut().writers = 2;
    }
    fn detach(&self) {
        self.0.borrow_mut().writers = 1;
    }
    fn send(&self, frame: &[u8]) {
        let mut p = self.0.borrow_mut();
        p.requests.extend((frame.len() as u16).to_be_bytes());
        p.requests.extend(frame.iter().copied());
    }
    fn raw(&self, bytes: &[u8]) {
        self.0.borrow_mut().requests.extend(bytes.iter().copied());
    }
    /// Every whole reply frame written so far, without the scope HELLOs.
    fn replies(&self) -> Vec<Vec<u8>> {
        self.frames().into_iter().filter(|f| f[1] != absd_net::appnet::HELLO).collect()
    }
    fn frames(&self) -> Vec<Vec<u8>> {
        let mut p = self.0.borrow_mut();
        let mut out = Vec::new();
        let mut at = 0;
        while p.replies.len() >= at + 2 {
            let n = u16::from_be_bytes([p.replies[at], p.replies[at + 1]]) as usize;
            if p.replies.len() < at + 2 + n {
                break;
            }
            out.push(p.replies[at + 2..at + 2 + n].to_vec());
            at += 2 + n;
        }
        p.replies.drain(..at);
        out
    }
}

#[derive(Default)]
struct FakeNic {
    granted: Vec<Address>,
    live: usize,
    binds: Vec<(u16, Address)>,
    closed: Vec<usize>,
    sent: Vec<Vec<u8>>,
    inbound: VecDeque<(Vec<u8>, Address)>,
    stream_input: Option<VecDeque<u8>>,
    stream_reads: usize,
}
impl Nic for FakeNic {
    type Stream = Address;
    type Datagram = usize;
    fn grant(&mut self, peer: Address, _: u64) -> Result<Address, stream::Error> {
        self.granted.push(peer);
        self.live += 1;
        Ok(peer)
    }
    fn request(&mut self, _: &mut Address, inner: &[u8], reply: &mut [u8; datagram::MAX_MESSAGE]) -> usize {
        reply[..12].copy_from_slice(&inner[..12]);
        if inner[1] == stream::READ && let Some(body) = &mut self.stream_input {
            self.stream_reads += 1;
            let count = u16::from_be_bytes(inner[10..12].try_into().unwrap()) as usize;
            let n = count.min(body.len());
            reply[10..12].copy_from_slice(&(n as u16).to_be_bytes());
            if n == 0 {
                reply[2] = stream::Error::Eof.code();
            }
            for byte in &mut reply[12..12 + n] {
                *byte = body.pop_front().unwrap();
            }
            return 12 + n;
        }
        reply[10..12].copy_from_slice(&1u16.to_be_bytes());
        reply[12] = 1;
        13
    }
    fn revoke(&mut self, _: &mut Address) {
        self.live -= 1;
    }
    fn bind(&mut self, port: u16, peer: Address) -> Result<usize, datagram::Error> {
        self.binds.push((port, peer));
        Ok(self.binds.len())
    }
    fn send(&mut self, _: usize, _: Address, bytes: &[u8]) -> Result<(), datagram::Error> {
        self.sent.push(bytes.to_vec());
        Ok(())
    }
    fn receive(&mut self, _: usize, bytes: &mut [u8]) -> Result<(usize, Address), datagram::Error> {
        let (packet, from) = self.inbound.pop_front().ok_or(datagram::Error::Again)?;
        bytes[..packet.len()].copy_from_slice(&packet);
        Ok((packet.len(), from))
    }
    fn close(&mut self, endpoint: usize) {
        self.closed.push(endpoint);
    }
    fn now_ms(&self) -> u64 { 0 }
    fn local(&self) -> Option<([u8; 4], u8)> {
        Some(([10, 0, 2, 0], 24))
    }
}

type TestIssuer = Issuer<FakeChannel, Address, usize>;

const POLICY: &[u8] = b"absd-net-access/1\nresolver 10.0.2.3\nallow fixture.example 8080 in 10.0.2.0/24\nallow 10.0.2.2 8080\nconnections 1\nlookups 4\n";
const RESOLVER: Address = Address { ip: [10, 0, 2, 3], port: 53 };

fn policy() -> (Policy, String) {
    (Policy::parse(POLICY).unwrap(), String::new())
}
fn no_policy() -> (Policy, String) {
    (Policy::deny_all(), "no policy".into())
}
fn counter_entropy(bytes: &mut [u8]) -> Result<(), ()> {
    thread_local!(static N: std::cell::Cell<u16> = const { std::cell::Cell::new(0x5a5a) });
    let v = N.with(|n| {
        let v = n.get().wrapping_mul(25173).wrapping_add(13849);
        n.set(v);
        v
    });
    bytes.copy_from_slice(&v.to_be_bytes()[..bytes.len()]);
    Ok(())
}
fn no_entropy(_: &mut [u8]) -> Result<(), ()> {
    Err(())
}
fn header(op: u8, slot: u16, generation: u32) -> Header {
    Header { op, status: 0, slot, generation }
}
fn open_frame(ip: [u8; 4], port: u16, name: &str) -> Vec<u8> {
    let mut p = port.to_be_bytes().to_vec();
    p.extend_from_slice(&ip);
    p.push(name.len() as u8);
    p.extend_from_slice(name.as_bytes());
    encode(header(OPEN, 0, 0), &p)
}
fn status(reply: &[u8]) -> u8 {
    reply[2]
}
#[test]
fn lease_exposes_its_channels_readiness_handles() {
    let issuer: Rc<RefCell<TestIssuer>> = Rc::new(RefCell::new(Issuer::new(true, counter_entropy)));
    let channel = FakeChannel::shell_only();
    let lease = Lease::open(&issuer, Context::Remote, vec![channel]);
    assert_eq!(lease.readiness_handles(), vec![7]);
}

fn setup(entropy: fn(&mut [u8]) -> Result<(), ()>) -> (Rc<RefCell<TestIssuer>>, Lease<FakeChannel, Address, usize>, FakeChannel, FakeChannel) {
    let issuer = Rc::new(RefCell::new(Issuer::new(true, entropy)));
    let (a, b) = (FakeChannel::shell_only(), FakeChannel::shell_only());
    let lease = Lease::open(&issuer, Context::Remote, vec![a.clone(), b.clone()]);
    (issuer, lease, a, b)
}
fn pass(issuer: &Rc<RefCell<TestIssuer>>, nic: &mut FakeNic, now: u64) {
    issuer.borrow_mut().step(nic, true, false, now, &policy);
}
fn passes(issuer: &Rc<RefCell<TestIssuer>>, nic: &mut FakeNic, now: u64, count: usize) {
    for _ in 0..count {
        pass(issuer, nic, now);
    }
}
fn dns_answer(query: &[u8], records: &[[u8; 4]], ttl: u32) -> Vec<u8> {
    let qend = 12 + query[12..].iter().position(|&b| b == 0).unwrap() + 5;
    let mut p = query[..2].to_vec();
    p.extend_from_slice(&[0x81, 0x80, 0, 1]);
    p.extend_from_slice(&(records.len() as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0]);
    p.extend_from_slice(&query[12..qend]);
    for r in records {
        p.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&[0, 4]);
        p.extend_from_slice(r);
    }
    p
}

// ------------------------------------------------------------- tests

#[test]
fn scope_follows_the_channel_holders_not_anything_sent() {
    let mut nic = FakeNic::default();
    let (issuer, lease, chan, _) = setup(counter_entropy);
    // No command holds the channel: whatever is in it (the shell's, or a
    // command that came and went) is discarded, never interpreted.
    chan.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert!(nic.granted.is_empty() && chan.replies().is_empty());
    // A command attaches: its scope begins, its OPEN is served.
    chan.attach();
    chan.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(status(&chan.replies()[0]), 0);
    assert_eq!(nic.live, 1);
    // The shell's release request does not end a live scope; it waits.
    assert!(lease.submit_release(0));
    passes(&issuer, &mut nic, 0, 3);
    assert!(lease.take_answer().is_none());
    assert_eq!(nic.live, 1);
    // The command lets go (exit, kill): revoked, then the release answered.
    chan.detach();
    passes(&issuer, &mut nic, 0, 2);
    assert_eq!(nic.live, 0);
    assert_eq!(lease.take_answer().map(|a| a.0), Some(0));
    // A new command starts a fresh scope: the old grant handle is stale.
    chan.attach();
    let stale = encode(header(STREAM, 1, 1), &[1, absd_net::stream::STATUS, 0, 0, 10, 0, 2, 2, 0x1f, 0x90, 0, 0]);
    chan.send(&stale);
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(status(&chan.replies()[0]), Refusal::Stale as u8);
}

#[test]
fn a_command_cannot_reset_its_own_budget() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, chan, _) = setup(counter_entropy);
    chan.attach();
    // connections 1: a second OPEN is refused whatever frames come between,
    // including ones that look like control or scope messages.
    chan.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    for junk in [vec![0x41, 0x17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1], vec![0x41, 0x16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]] {
        chan.send(&junk);
        passes(&issuer, &mut nic, 0, 3);
    }
    chan.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    let replies = chan.replies();
    assert_eq!(replies.iter().map(|r| status(r)).collect::<Vec<_>>(),
        [0, Refusal::Malformed as u8, Refusal::Malformed as u8, Refusal::Connections as u8]);
    assert_eq!(nic.granted.len(), 1);
}

#[test]
fn framing_failures_poison_only_that_scope() {
    let mut nic = FakeNic::default();
    let (issuer, lease, a, b) = setup(counter_entropy);
    a.attach();
    b.attach();
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(nic.live, 1);
    // An impossible length: the scope ends (grant revoked), the rest is discarded.
    a.raw(&[0xff, 0xff, 1, 2, 3]);
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(nic.live, 0);
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert!(a.replies().iter().all(|r| status(r) == 0) && nic.granted.len() == 1, "nothing after the poison is served");
    // A partial frame that stalls past FRAME_MS poisons channel b, nothing else.
    b.raw(&[0, 20, 0x41, 2]);
    passes(&issuer, &mut nic, 0, 2);
    passes(&issuer, &mut nic, FRAME_MS, 2);
    b.raw(&[0; 18]);
    passes(&issuer, &mut nic, FRAME_MS, 2);
    assert!(b.replies().is_empty());
    // Embedded delimiters are just bytes: a frame whose payload contains a
    // length-looking prefix and a CRLF is one RESOLVE of an invalid name.
    a.detach();
    passes(&issuer, &mut nic, FRAME_MS, 2);
    a.attach();
    a.send(&encode(header(RESOLVE, 0, 0), b"\x00\x0cfixture.example\r\nHost: x"));
    passes(&issuer, &mut nic, FRAME_MS, 3);
    assert_eq!(status(&a.replies()[0]), Refusal::Malformed as u8);
    // Once the poisoned command lets go, the channel is reusable.
    b.detach();
    assert!(lease.submit_release(1));
    passes(&issuer, &mut nic, FRAME_MS, 2);
    assert_eq!(lease.take_answer().map(|a| a.0), Some(0));
}

#[test]
fn logout_revokes_and_a_dead_shell_ends_the_channel() {
    let mut nic = FakeNic::default();
    let (issuer, lease, a, _) = setup(counter_entropy);
    a.attach();
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(nic.live, 1);
    drop(lease);
    pass(&issuer, &mut nic, 0);
    assert_eq!(nic.live, 0);
    assert!(issuer.borrow().idle());
    // A shell that is gone (no writers at all) ends the scope too.
    let (issuer, _lease, a, _) = setup(counter_entropy);
    a.attach();
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    a.0.borrow_mut().writers = 0;
    pass(&issuer, &mut nic, 0);
    assert_eq!(nic.live, 0);
}

#[test]
fn administration_drains_then_fences_within_the_bound() {
    let mut nic = FakeNic::default();
    let (issuer, lease, a, _) = setup(counter_entropy);
    a.attach();
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    a.replies();
    // Shutdown or configuration: nothing new is admitted ...
    issuer.borrow_mut().step(&mut nic, true, true, 100, &policy);
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    for _ in 0..3 {
        issuer.borrow_mut().step(&mut nic, true, true, 100, &policy);
    }
    assert_eq!(status(&a.replies()[0]), Refusal::Unavailable as u8);
    // ... the live grant drains until DRAIN_MS, then is fenced.
    assert_eq!(nic.live, 1);
    issuer.borrow_mut().step(&mut nic, true, true, 100 + DRAIN_MS, &policy);
    assert_eq!(nic.live, 0);
    // A configuration request is held only while the issuer is busy, and
    // never longer than HOLD_MS.
    let (issuer, lease2, b, _) = setup(counter_entropy);
    b.attach();
    b.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert!(!lease2.configuration_may_proceed(0));
    assert!(issuer.borrow().hold_requested());
    issuer.borrow_mut().step(&mut nic, true, false, 0, &policy);
    issuer.borrow_mut().step(&mut nic, true, false, DRAIN_MS, &policy);
    assert_eq!(nic.live, 0, "the hold itself drains and fences");
    assert!(lease2.configuration_may_proceed(DRAIN_MS));
    issuer.borrow_mut().set_engine_busy(true);
    assert!(!lease2.configuration_may_proceed(DRAIN_MS + 1));
    assert!(lease2.configuration_may_proceed(DRAIN_MS + 1 + HOLD_MS), "bounded even if the engine lingers");
    drop(lease);
}

#[test]
fn link_loss_fences_at_once_and_forgets_resolutions() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _) = setup(counter_entropy);
    a.attach();
    a.send(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    passes(&issuer, &mut nic, 0, 3);
    nic.inbound.push_back((dns_answer(&nic.sent[0], &[[10, 0, 2, 2]], 60), RESOLVER));
    passes(&issuer, &mut nic, 1, 3);
    assert_eq!(status(&a.replies()[0]), 0);
    issuer.borrow_mut().step(&mut nic, false, false, 2, &policy);
    a.send(&open_frame([10, 0, 2, 2], 8080, "fixture.example"));
    passes(&issuer, &mut nic, 3, 3);
    assert_eq!(status(&a.replies()[0]), Refusal::NotResolved as u8);
}

#[test]
fn dns_uses_random_ids_and_ports_and_ignores_spoofs() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _) = setup(counter_entropy);
    a.attach();
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    a.replies();
    a.send(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(nic.binds.len(), 1);
    let (port, peer) = nic.binds[0];
    assert_eq!(peer, RESOLVER);
    assert!(port >= 1024);
    let query = nic.sent[0].clone();
    // Wrong id, wrong source address, wrong source port: ignored.
    let mut wrong_id = dns_answer(&query, &[[10, 0, 2, 66]], 60);
    wrong_id[1] ^= 0xff;
    nic.inbound.push_back((wrong_id, RESOLVER));
    nic.inbound.push_back((dns_answer(&query, &[[10, 0, 2, 66]], 60), Address { ip: [10, 0, 2, 9], port: 53 }));
    nic.inbound.push_back((dns_answer(&query, &[[10, 0, 2, 66]], 60), Address { ip: RESOLVER.ip, port: 5353 }));
    passes(&issuer, &mut nic, 1, 4);
    assert!(a.replies().is_empty(), "no spoof was accepted");
    // A matching answer outside the rule's range binds nothing.
    nic.inbound.push_back((dns_answer(&query, &[[93, 184, 216, 34], [10, 0, 2, 2]], 60), RESOLVER));
    passes(&issuer, &mut nic, 2, 3);
    let reply = a.replies().remove(0);
    assert_eq!((status(&reply), decode(&reply).unwrap().1), (0, &[10, 0, 2, 2][..]));
    // A second lookup gets a fresh id and a fresh source port.
    a.send(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    passes(&issuer, &mut nic, 3, 3);
    assert_eq!(nic.binds.len(), 2);
    assert_ne!(nic.sent.last().unwrap()[..2], query[..2]);
    assert_ne!(nic.binds[1].0, nic.binds[0].0);
}

#[test]
fn dns_fails_closed_without_entropy() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _) = setup(no_entropy);
    a.attach();
    a.send(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    passes(&issuer, &mut nic, 0, 4);
    assert_eq!(status(&a.replies()[0]), Refusal::Unavailable as u8);
    assert!(nic.sent.is_empty() && nic.binds.is_empty());
}

#[test]
fn one_principal_cannot_monopolize_the_resolver() {
    let mut nic = FakeNic::default();
    let issuer: Rc<RefCell<TestIssuer>> = Rc::new(RefCell::new(Issuer::new(true, counter_entropy)));
    let (a1, a2, b1) = (FakeChannel::shell_only(), FakeChannel::shell_only(), FakeChannel::shell_only());
    let _a = Lease::open(&issuer, Context::Remote, vec![a1.clone(), a2.clone()]);
    let _b = Lease::open(&issuer, Context::Local, vec![b1.clone()]);
    for c in [&a1, &a2, &b1] {
        c.attach();
        c.send(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    }
    passes(&issuer, &mut nic, 0, 4);
    // Each command has at most one lookup outstanding, so a session at most
    // two (its two channels: `net a | net b` both resolve); the queue is FIFO
    // and bounded, so B is served right after A's two.
    assert!(a1.replies().is_empty() && a2.replies().is_empty() && b1.replies().is_empty());
    for (t, c) in [(1, &a1), (2, &a2), (3, &b1)] {
        nic.inbound.push_back((dns_answer(nic.sent.last().unwrap(), &[[10, 0, 2, 2]], 60), RESOLVER));
        passes(&issuer, &mut nic, t, 4);
        assert_eq!(status(&c.replies()[0]), 0, "served in order");
    }
    // A command cannot queue a second lookup behind its own: its channel is
    // waiting for the first answer and reads nothing more meanwhile.
    a1.send(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    a1.send(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    passes(&issuer, &mut nic, 4, 4);
    assert_eq!(nic.binds.len(), 4, "one more lookup, not two");
    let state = issuer.borrow();
    assert!(state.lookup.is_some() && state.waiting.is_empty(), "the second RESOLVE is not even read until the first is answered");
}

#[test]
fn deny_all_and_no_nic_refuse_typed() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _) = setup(counter_entropy);
    a.attach();
    for _ in 0..2 {
        issuer.borrow_mut().step(&mut nic, true, false, 0, &no_policy);
    }
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(status(&a.replies()[0]), Refusal::NoPolicy as u8);
    let issuer: Rc<RefCell<TestIssuer>> = Rc::new(RefCell::new(Issuer::new(false, counter_entropy)));
    let c = FakeChannel::shell_only();
    let _lease = Lease::open(&issuer, Context::Local, vec![c.clone()]);
    c.attach();
    c.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(status(&c.replies()[0]), Refusal::Unavailable as u8);
}

#[test]
fn a_command_that_stops_reading_stalls_only_itself() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, b) = setup(counter_entropy);
    a.attach();
    b.attach();
    a.0.borrow_mut().reader_gone = true;
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    b.send(&encode(header(CLOSE, 9, 9), &[]));
    passes(&issuer, &mut nic, 0, 4);
    assert_eq!(status(&b.replies()[0]), Refusal::Stale as u8);
}

// #263: a reply used to wait for the pass after the one that produced it,
// so every request cost the requester two main-loop waits.
#[test]
fn a_reply_is_offered_in_the_pass_that_produced_it() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _b) = setup(counter_entropy);
    a.attach();
    pass(&issuer, &mut nic, 0);
    assert_eq!(a.frames().len(), 1, "the scope's HELLO");
    a.send(&encode(header(CLOSE, 9, 9), &[]));
    pass(&issuer, &mut nic, 1);
    let replies = a.replies();
    assert_eq!(replies.len(), 1, "one pass answers one ready request");
    assert_eq!(status(&replies[0]), Refusal::Stale as u8);
    // Still one bounded transfer per offer, and nothing is written twice.
    assert!(a.0.borrow().reply_writes.iter().all(|&n| n <= absd_net::appnet::CHANNEL_TRANSFER_BYTES));
    pass(&issuer, &mut nic, 2);
    assert!(a.frames().is_empty());
}

// The early offer is one transfer, not a drain: what a short pipe leaves
// goes out on later passes, whole and before the next request is looked at.
#[test]
fn a_short_reply_pipe_still_orders_replies_ahead_of_the_next_request() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _b) = setup(counter_entropy);
    a.attach();
    pass(&issuer, &mut nic, 0);
    a.frames();
    a.0.borrow_mut().transfer_max = Some(4);
    a.send(&encode(header(CLOSE, 9, 9), &[]));
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    pass(&issuer, &mut nic, 1);
    assert_eq!(a.0.borrow().replies.len(), 4, "one bounded transfer in the producing pass");
    assert!(nic.granted.is_empty());
    for now in 2..5 {
        assert!(nic.granted.is_empty(), "the next request waits for the whole reply");
        pass(&issuer, &mut nic, now);
    }
    let first = a.replies();
    assert_eq!((first.len(), first[0][1], status(&first[0])), (1, CLOSE, Refusal::Stale as u8));
    passes(&issuer, &mut nic, 5, 8);
    let second = a.replies();
    assert_eq!((second.len(), second[0][1], status(&second[0])), (1, OPEN, 0));
    assert_eq!(nic.granted.len(), 1);
}

// A requester that is gone gets nothing and holds nothing: the early offer
// drops the reply exactly as the next pass used to.
#[test]
fn an_early_offer_to_a_gone_reader_drops_the_reply_and_keeps_the_scope_rules() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _b) = setup(counter_entropy);
    a.attach();
    pass(&issuer, &mut nic, 0);
    a.frames();
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    a.0.borrow_mut().reader_gone = true;
    pass(&issuer, &mut nic, 1);
    assert!(a.0.borrow().replies.is_empty());
    assert_eq!((nic.granted.len(), nic.live), (1, 1));
    // The holder letting go still ends the scope and revokes its grant.
    a.detach();
    pass(&issuer, &mut nic, 2);
    assert_eq!(nic.live, 0);
}

// A real Stack (frames go nowhere): grants are minted and revoked in the engine.
struct Wire;
impl Link for Wire {
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 15]
    }
    // The production setting on the default NIC: the full receive burst.
    fn backend(&self) -> absd_net::NicBackend {
        absd_net::NicBackend::E1000
    }
    fn send(&mut self, _: &[u8]) -> Result<(), i64> {
        Ok(())
    }
    fn receive(&mut self, _: &mut [u8; absd_net::FRAME_MAX], _: u64) -> Result<Option<usize>, i64> {
        Ok(None)
    }
    fn now_ms(&self) -> u64 {
        0
    }
    fn pause(&self, _: u64) {}
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        // PREDICTABLE: this host test link has no entropy source.
        bytes.fill(0x5a);
        Ok(())
    }
}

#[test]
fn real_stack_grants_are_minted_and_revoked() {
    let mut stack = absd_netstack::adapter::NativeStack::open_net_with(Wire, absd_net::Config::qemu_user(), absd_netstack::Secret::from_test_seed(0x156)).unwrap();
    let mut cursor = 0u16;
    let issuer: Rc<RefCell<Issuer<FakeChannel, stream::Session, datagram::Endpoint>>> =
        Rc::new(RefCell::new(Issuer::new(true, counter_entropy)));
    let a = FakeChannel::shell_only();
    let lease = Lease::open(&issuer, Context::Remote, vec![a.clone()]);
    a.attach();
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    for _ in 0..3 {
        issuer.borrow_mut().step(&mut StackNic { stack: &mut stack, cursor: &mut cursor }, true, false, 0, &policy);
    }
    let reply = a.replies().remove(0);
    let (h, _) = decode(&reply).unwrap();
    assert_eq!(h.status, 0);
    assert!(stack.configuration_busy());
    let inner = [1, absd_net::stream::STATUS, 0, 0, 10, 0, 2, 2, 0x1f, 0x90, 0, 0];
    a.send(&encode(header(STREAM, h.slot, h.generation), &inner));
    for _ in 0..3 {
        issuer.borrow_mut().step(&mut StackNic { stack: &mut stack, cursor: &mut cursor }, true, false, 1, &policy);
    }
    let body = a.replies().remove(0);
    assert_eq!(decode(&body).unwrap().1[2], 0);
    assert_eq!(StackNic { stack: &mut stack, cursor: &mut cursor }.local(), Some(([10, 0, 2, 0], 24)));
    drop(lease);
    issuer.borrow_mut().step(&mut StackNic { stack: &mut stack, cursor: &mut cursor }, true, false, 2, &policy);
    assert!(!stack.configuration_busy());
}

/// The requester side of a fake channel: a real `Client` whose reads step
/// the issuer when nothing is waiting.
struct ClientSide {
    chan: FakeChannel,
    issuer: Rc<RefCell<TestIssuer>>,
    nic: Rc<RefCell<FakeNic>>,
    now: std::cell::Cell<u64>,
}
impl ClientPipe for ClientSide {
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, i64> {
        if self.chan.0.borrow().replies.is_empty() {
            self.now.set(self.now.get() + 1);
            self.issuer.borrow_mut().step(&mut *self.nic.borrow_mut(), true, false, 10 + self.now.get(), &policy);
        }
        let mut p = self.chan.0.borrow_mut();
        let n = buffer.len().min(p.replies.len()).min(p.transfer_max.unwrap_or(usize::MAX));
        if n == 0 {
            return Ok(None);
        }
        buffer[..n].copy_from_slice(&p.replies[..n]);
        p.replies.drain(..n);
        p.client_reads.push(n);
        Ok(Some(n))
    }
    fn write(&mut self, buffer: &[u8]) -> Result<Option<usize>, i64> {
        let max = self.chan.0.borrow().transfer_max.unwrap_or(usize::MAX);
        let n = buffer.len().min(max);
        self.chan.raw(&buffer[..n]);
        Ok(Some(n))
    }
    fn now_ms(&self) -> u64 {
        self.now.get()
    }
}

#[test]
fn bounded_appnet_transfer_preserves_body_and_refuses_late_reads() {
    let body: Vec<_> = (0..stream::MAX_IO + 113).map(|n| (n % 251) as u8).collect();
    for fragment in [1024, 7] {
        let nic = Rc::new(RefCell::new(FakeNic {
            stream_input: Some(body.iter().copied().collect()),
            ..FakeNic::default()
        }));
        let (issuer, _lease, channel, _) = setup(counter_entropy);
        channel.0.borrow_mut().transfer_max = Some(fragment);
        channel.attach();
        let side = ClientSide {
            chan: channel.clone(), issuer: issuer.clone(), nic: nic.clone(), now: std::cell::Cell::new(0),
        };
        let mut client = Client::attach(side, |_| {}, 1_000).unwrap();
        let peer = Address { ip: [10, 0, 2, 2], port: 8080 };
        let connection = client.open(None, peer).unwrap();
        {
            let mut pipe = channel.0.borrow_mut();
            pipe.reply_writes.clear();
            pipe.client_reads.clear();
        }
        let mut out = [0; stream::MAX_IO];
        let mut observed = Vec::new();
        let first = client.read(&connection, &mut out).unwrap();
        assert_eq!(first, stream::MAX_IO);
        observed.extend_from_slice(&out[..first]);
        if fragment == 1024 {
            let pipe = channel.0.borrow();
            assert_eq!(pipe.reply_writes.as_slice(), [1024, 26]);
            assert_eq!(pipe.client_reads.as_slice(), [1024, 26]);
        }
        let last = client.read(&connection, &mut out).unwrap();
        assert_eq!(last, 113);
        observed.extend_from_slice(&out[..last]);
        assert_eq!(client.read(&connection, &mut out), Err(appnet::Error::Stream(stream::Error::Eof)));
        let reads = nic.borrow().stream_reads;

        let fenced_at = 10 + client.now_ms();
        issuer.borrow_mut().step(&mut *nic.borrow_mut(), false, false, fenced_at, &policy);
        assert_eq!(nic.borrow().live, 0);
        assert_eq!(client.read(&connection, &mut out), Err(appnet::Error::Refused(Refusal::Stale, 0)));
        assert_eq!(nic.borrow().stream_reads, reads);
        assert_eq!(observed, body);
    }
}

#[test]
fn fetch_read_budget_preserves_http_body_with_fewer_pipe_transfers() {
    use absd_net::appnet::http::Response;

    fn exchange(body: &[u8], read_bytes: usize, transfer: usize) -> (usize, Vec<usize>, Vec<usize>) {
        let mut http = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        http.extend_from_slice(body);
        let nic = Rc::new(RefCell::new(FakeNic {
            stream_input: Some(http.into()),
            ..FakeNic::default()
        }));
        let (issuer, _lease, channel, _) = setup(counter_entropy);
        channel.0.borrow_mut().transfer_max = Some(transfer);
        channel.attach();
        let side = ClientSide {
            chan: channel.clone(), issuer, nic: nic.clone(), now: std::cell::Cell::new(0),
        };
        let mut client = Client::attach(side, |_| {}, 1_000).unwrap();
        let connection = client.open(None, Address { ip: [10, 0, 2, 2], port: 8080 }).unwrap();
        {
            let mut pipe = channel.0.borrow_mut();
            pipe.reply_writes.clear();
            pipe.client_reads.clear();
        }
        let mut response = Response::new();
        let mut chunk = vec![0; read_bytes];
        let mut actual = Vec::new();
        while !response.done() {
            let n = client.read(&connection, &mut chunk).unwrap();
            response.feed(&chunk[..n], &mut actual).unwrap();
        }
        assert_eq!(actual, body);
        let operations = nic.borrow().stream_reads;
        let pipe = channel.0.borrow();
        (operations, pipe.reply_writes.clone(), pipe.client_reads.clone())
    }

    let budget = appnet::STREAM_READ_SINGLE_TRANSFER_BYTES;
    let transfer = appnet::CHANNEL_TRANSFER_BYTES;
    let body: Vec<_> = (0..200_000).map(|n| (n % 251) as u8).collect();
    let (old_ops, old_writes, old_reads) = exchange(&body, stream::MAX_IO, transfer);
    let (new_ops, new_writes, new_reads) = exchange(&body, budget, transfer);
    eprintln!("200000 HTTP body bytes: stream reads {old_ops}->{new_ops}, reply transfers {}->{}, client reads {}->{}",
              old_writes.len(), new_writes.len(), old_reads.len(), new_reads.len());
    assert_eq!((old_ops, new_ops), (196, 201));
    assert_eq!(new_writes.len(), new_ops, "each response fits one issuer transfer");
    assert_eq!(new_writes[0], transfer);
    assert!(new_writes.len() < old_writes.len() && new_reads.len() < old_reads.len(),
            "reply writes {} -> {}, client reads {} -> {}",
            old_writes.len(), new_writes.len(), old_reads.len(), new_reads.len());
    let (_, above_writes, _) = exchange(&body[..2_500], budget + 1, transfer);
    assert_eq!(above_writes[..2], [transfer, 1]);
    exchange(&body[..2_500], budget, 7);
}

#[test]
fn review_r2_stale_replies_never_reach_the_next_command() {
    let nic = Rc::new(RefCell::new(FakeNic::default()));
    let issuer: Rc<RefCell<TestIssuer>> = Rc::new(RefCell::new(Issuer::new(true, counter_entropy)));
    let chan = FakeChannel::shell_only();
    let lease = Lease::open(&issuer, Context::Remote, vec![chan.clone()]);
    // Command 1 (hostile) queues requests and exits without reading replies.
    chan.attach();
    chan.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic.borrow_mut(), 0, 3);
    let first = chan.replies();
    let g1 = decode(&first[0]).unwrap().0;
    let inner = |op| vec![1, op, 0, 0, 10, 0, 2, 2, 0x1f, 0x90, 0, if op == absd_net::stream::READ { 16 } else { 0 }];
    chan.send(&encode(header(STREAM, g1.slot, g1.generation), &inner(absd_net::stream::CONNECT)));
    chan.send(&encode(header(STREAM, g1.slot, g1.generation), &inner(absd_net::stream::READ)));
    passes(&issuer, &mut nic.borrow_mut(), 1, 8);
    assert!(!chan.0.borrow().replies.is_empty(), "stale replies are in the pipe");
    chan.detach();
    assert!(lease.submit_release(0));
    passes(&issuer, &mut nic.borrow_mut(), 2, 2);
    assert_eq!(lease.take_answer().map(|a| a.0), Some(0));
    // Command 2 attaches: its client skips everything before its scope's HELLO.
    chan.attach();
    let side = ClientSide { chan: chan.clone(), issuer: issuer.clone(), nic: nic.clone(), now: std::cell::Cell::new(0) };
    let mut client = Client::attach(side, |_| {}, 1_000).expect("the scope's HELLO arrives");
    let c = client.open(None, Address { ip: [10, 0, 2, 2], port: 8080 }).unwrap();
    assert_eq!(c.slot, 1, "a fresh scope's first grant, not command 1's handle");
    assert_ne!(c.generation, g1.generation);
    assert_eq!(nic.borrow().live, 1, "command 1's grant was revoked at its end");
}

#[test]
fn every_scope_opens_with_hello_and_release_waits_for_an_empty_pipe() {
    let mut nic = FakeNic::default();
    let (issuer, lease, chan, _) = setup(counter_entropy);
    chan.attach();
    passes(&issuer, &mut nic, 0, 2);
    let frames = chan.frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(decode(&frames[0]).unwrap().0.op, HELLO);
    // More than one pass's discard of request bytes, then the command ends:
    // the release is answered only once the request pipe is empty, and the
    // trailing OPEN is never served in any scope.
    chan.raw(&[0u8; 3000]);
    chan.send(&open_frame([10, 0, 2, 2], 8080, ""));
    chan.detach();
    assert!(lease.submit_release(0));
    pass(&issuer, &mut nic, 1);
    assert!(lease.take_answer().is_none(), "bytes remain");
    passes(&issuer, &mut nic, 1, 4);
    assert_eq!(lease.take_answer().map(|a| a.0), Some(0));
    chan.attach();
    passes(&issuer, &mut nic, 2, 4);
    assert!(nic.granted.is_empty() && chan.replies().is_empty());
}

#[test]
fn a_lookup_ends_with_its_scope() {
    let mut nic = FakeNic::default();
    let issuer: Rc<RefCell<TestIssuer>> = Rc::new(RefCell::new(Issuer::new(true, counter_entropy)));
    let (a, b) = (FakeChannel::shell_only(), FakeChannel::shell_only());
    let _la = Lease::open(&issuer, Context::Remote, vec![a.clone()]);
    let _lb = Lease::open(&issuer, Context::Remote, vec![b.clone()]);
    a.attach();
    b.attach();
    a.send(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    passes(&issuer, &mut nic, 0, 3);
    b.send(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(nic.binds.len(), 1, "A's lookup is in flight, B's waits");
    // A's command ends: its lookup is dropped at once and B's runs.
    a.detach();
    passes(&issuer, &mut nic, 1, 3);
    assert_eq!(nic.binds.len(), 2);
    let sent = nic.sent.len();
    passes(&issuer, &mut nic, 800, 3);
    assert!(nic.sent.len() <= sent + 1, "only B's retry, never A's");
}

#[test]
fn only_one_holder_finishing_never_reopens_admission_for_the_other() {
    let mut nic = FakeNic::default();
    let issuer: Rc<RefCell<TestIssuer>> = Rc::new(RefCell::new(Issuer::new(true, counter_entropy)));
    let (a, b) = (FakeChannel::shell_only(), FakeChannel::shell_only());
    let la = Lease::open(&issuer, Context::Remote, vec![a.clone()]);
    let lb = Lease::open(&issuer, Context::Remote, vec![b.clone()]);
    a.attach();
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert!(!la.configuration_may_proceed(0));
    assert!(!lb.configuration_may_proceed(0));
    // A's hold times out and goes on; B still holds: admission stays withdrawn.
    assert!(la.configuration_may_proceed(HOLD_MS));
    assert!(issuer.borrow().hold_requested());
    drop(lb);
    assert!(!issuer.borrow().hold_requested());
}

#[test]
fn the_drain_deadline_is_one_global_deadline_hostile_churn_included() {
    let mut nic = FakeNic::default();
    let issuer: Rc<RefCell<TestIssuer>> = Rc::new(RefCell::new(Issuer::new(true, counter_entropy)));
    let chans: Vec<FakeChannel> = (0..3).map(|_| FakeChannel::shell_only()).collect();
    let _leases: Vec<_> = chans.iter().map(|c| Lease::open(&issuer, Context::Remote, vec![c.clone()])).collect();
    // Grants minted at different times before the drain.
    for (i, c) in chans.iter().enumerate() {
        c.attach();
        c.send(&open_frame([10, 0, 2, 2], 8080, ""));
        passes(&issuer, &mut nic, 300 * i as u64, 3);
    }
    assert_eq!(nic.live, 3);
    // Shutdown or configuration begins at t=1000. Hostile clients keep
    // closing, reopening and asking for more throughout: nothing new is
    // minted, and the deadline does not move.
    let start = 1_000;
    let mut t = start;
    while t < start + DRAIN_MS {
        for c in &chans {
            c.send(&open_frame([10, 0, 2, 2], 8080, ""));
        }
        issuer.borrow_mut().step(&mut nic, true, true, t, &policy);
        assert_eq!(nic.granted.len(), 3, "no grant minted while draining (t={t})");
        assert_eq!(nic.live, 3, "grants drain until the single deadline");
        t += 250;
    }
    issuer.borrow_mut().step(&mut nic, true, true, start + DRAIN_MS, &policy);
    assert_eq!(nic.live, 0, "every grant fenced at start + DRAIN_MS, not per grant");
    // A later configuration hold during the same drain does not restart it.
    let (issuer2, lease2, d, _) = setup(counter_entropy);
    d.attach();
    d.send(&open_frame([10, 0, 2, 2], 8080, ""));
    let mut nic2 = FakeNic::default();
    passes(&issuer2, &mut nic2, 0, 3);
    assert!(!lease2.configuration_may_proceed(100));
    issuer2.borrow_mut().step(&mut nic2, true, false, 100, &policy);
    assert!(!lease2.configuration_may_proceed(1_500));
    issuer2.borrow_mut().step(&mut nic2, true, false, 1_500, &policy);
    assert_eq!(nic2.live, 1);
    issuer2.borrow_mut().step(&mut nic2, true, false, 100 + DRAIN_MS, &policy);
    assert_eq!(nic2.live, 0, "the deadline set at the first hold");
}

// These controls exercise the real issuer and Broker with deterministic channel
// holders and an engine that does not expire endpoints on its own. Removing
// Broker quota admission or Broker expiry must fail the respective assertions.
fn capacity_control(second_at: u64, probe_at: u64, expire_at: Option<u64>) {
    let issuer = Rc::new(RefCell::new(TestIssuer::new(true, counter_entropy)));
    let wide = || (Policy::parse(b"absd-net-access/1\nallow 10.0.2.2 8080\nconnections 4\nopens 64\n").unwrap(), String::new());
    let mut nic = FakeNic::default();
    let mut leases = Vec::new();
    for (now, count) in [(0, 3), (second_at, 3)] {
        let channel = FakeChannel::shell_only();
        leases.push(Lease::open(&issuer, Context::Remote, vec![channel.clone()]));
        channel.attach();
        for _ in 0..count {
            channel.send(&open_frame([10, 0, 2, 2], 8080, ""));
        }
        for _ in 0..12 {
            issuer.borrow_mut().step(&mut nic, true, false, now, &wide);
        }
        let replies = channel.replies();
        assert_eq!(replies.len(), count);
        assert!(replies.iter().all(|reply| status(reply) == 0));
    }
    assert_eq!(issuer.borrow().grants(), 6);
    assert_eq!(nic.live, 6);
    let probe = FakeChannel::shell_only();
    leases.push(Lease::open(&issuer, Context::Remote, vec![probe.clone()]));
    probe.attach();
    probe.send(&open_frame([10, 0, 2, 2], 8080, ""));
    // Every pass uses exactly the same time: prompt refusal cannot depend on
    // allowing any existing grant to reach its thirty-second expiry.
    for _ in 0..12 {
        issuer.borrow_mut().step(&mut nic, true, false, probe_at, &wide);
    }
    let replies = probe.replies();
    assert_eq!(replies.len(), 1, "the further principal receives an immediate answer");
    assert_eq!(status(&replies[0]), Refusal::Quota as u8);
    assert_eq!(issuer.borrow().grants(), 6);
    assert_eq!(nic.live, 6);
    assert_eq!(nic.granted.len(), 6, "quota refusal never reaches the engine");

    if let Some(now) = expire_at {
        // External drip connections are not Broker grants. Keeping six such
        // fixture connections alive cannot keep A's expired authority alive.
        issuer.borrow_mut().step(&mut nic, true, false, now, &wide);
        assert_eq!(issuer.borrow().grants(), 3, "A expires while B is still live");
        assert_eq!(nic.live, 3);
        probe.send(&open_frame([10, 0, 2, 2], 8080, ""));
        for _ in 0..12 {
            issuer.borrow_mut().step(&mut nic, true, false, now, &wide);
        }
        let replies = probe.replies();
        assert_eq!(replies.len(), 1);
        assert_eq!(status(&replies[0]), 0, "C can mint after A's grant lifetime");
        assert_eq!(issuer.borrow().grants(), 4);
        assert_eq!(nic.live, 4);
        assert_eq!(nic.granted.len(), 7);
    }
}

#[test]
fn further_principal_gets_typed_quota_without_clock_advance() {
    capacity_control(1, 2, None);
}

#[test]
fn trace_aged_grants_expire_even_while_external_drips_remain() {
    capacity_control(27_700, 29_000, Some(31_340));
}

#[test]
fn application_grants_never_take_the_management_reserve() {
    let mut stack = absd_netstack::adapter::NativeStack::open_net_with(Wire, absd_net::Config::qemu_user(), absd_netstack::Secret::from_test_seed(0x156)).unwrap();
    let mut cursor = 0u16;
    let issuer: Rc<RefCell<Issuer<FakeChannel, stream::Session, datagram::Endpoint>>> =
        Rc::new(RefCell::new(Issuer::new(true, counter_entropy)));
    let wide = || (Policy::parse(b"absd-net-access/1\nallow 10.0.2.2 8080\nconnections 4\nopens 64\n").unwrap(), String::new());
    // Four sessions each try to hold their full quota (2 channels x 4).
    let mut keep = Vec::new();
    for _ in 0..4 {
        let (a, b) = (FakeChannel::shell_only(), FakeChannel::shell_only());
        keep.push(Lease::open(&issuer, Context::Remote, vec![a.clone(), b.clone()]));
        for c in [&a, &b] {
            c.attach();
            for _ in 0..4 {
                c.send(&open_frame([10, 0, 2, 2], 8080, ""));
            }
        }
        for _ in 0..12 {
            issuer.borrow_mut().step(&mut StackNic { stack: &mut stack, cursor: &mut cursor }, true, false, 0, &wide);
        }
    }
    // Application capacity is 6 of the 8 engine endpoints, whatever the demand.
    for _ in 0..40 {
        issuer.borrow_mut().step(&mut StackNic { stack: &mut stack, cursor: &mut cursor }, true, false, 1, &wide);
    }
    assert_eq!(issuer.borrow().grants(), absd_net::appnet::Limits::default().capacity);
    // The reserve stays usable by the system (document issuer, management),
    // and the SSH listener is outside the endpoint pool altogether.
    for port in [50_000, 50_001] {
        let grant = stream::Grant { local_port: port, peer: Address { ip: [10, 0, 2, 2], port: 443 }, connect_timeout_ms: 1000, lifetime_ms: 1000 };
        assert!(stack.stream_grant(grant).is_ok(), "reserved endpoint {port}");
    }
    // Proof the pool was otherwise full: one more is Exhausted.
    let grant = stream::Grant { local_port: 50_002, peer: Address { ip: [10, 0, 2, 2], port: 443 }, connect_timeout_ms: 1000, lifetime_ms: 1000 };
    assert_eq!(stack.stream_grant(grant).err(), Some(stream::Error::Exhausted));
    assert!(stack.listen(22, 4).is_ok());
}


// Adopted from the r3 review's probes: a second session's hold, and reattaching churn.
#[test]
fn review_r3_a_second_sessions_later_hold_does_not_extend_the_drain() {
    let mut nic = FakeNic::default();
    let issuer: Rc<RefCell<TestIssuer>> = Rc::new(RefCell::new(Issuer::new(true, counter_entropy)));
    let (a, b) = (FakeChannel::shell_only(), FakeChannel::shell_only());
    let la = Lease::open(&issuer, Context::Remote, vec![a.clone()]);
    let lb = Lease::open(&issuer, Context::Remote, vec![b.clone()]);
    for c in [&a, &b] {
        c.attach();
        c.send(&open_frame([10, 0, 2, 2], 8080, ""));
    }
    passes(&issuer, &mut nic, 0, 4);
    assert_eq!(nic.live, 2);
    assert!(!la.configuration_may_proceed(100));
    issuer.borrow_mut().step(&mut nic, true, false, 100, &policy);
    assert!(!lb.configuration_may_proceed(1_500));
    issuer.borrow_mut().step(&mut nic, true, false, 1_500, &policy);
    assert_eq!(nic.live, 2);
    issuer.borrow_mut().step(&mut nic, true, false, 100 + DRAIN_MS - 1, &policy);
    assert_eq!(nic.live, 2);
    issuer.borrow_mut().step(&mut nic, true, false, 100 + DRAIN_MS, &policy);
    assert_eq!(nic.live, 0, "fenced at the first hold's deadline, not the second's");
    // A link flap during the drain does not restart it either.
    drop((la, lb));
}

#[test]
fn review_r3_reattach_during_drain_mints_nothing_and_keeps_the_deadline() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, b) = setup(counter_entropy);
    a.attach();
    a.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    assert_eq!(nic.live, 1);
    let mut t = 1_000;
    issuer.borrow_mut().step(&mut nic, true, true, t, &policy);
    // b churns: attach (new scope), open, detach, again.
    while t < 1_000 + DRAIN_MS {
        b.attach();
        b.send(&open_frame([10, 0, 2, 2], 8080, ""));
        issuer.borrow_mut().step(&mut nic, true, true, t, &policy);
        issuer.borrow_mut().step(&mut nic, true, true, t, &policy);
        b.detach();
        issuer.borrow_mut().step(&mut nic, true, true, t, &policy);
        assert_eq!(nic.granted.len(), 1);
        assert_eq!(nic.live, 1);
        t += 100;
    }
    issuer.borrow_mut().step(&mut nic, true, true, 1_000 + DRAIN_MS, &policy);
    assert_eq!(nic.live, 0);
}

#[test]
fn first_open_audit_follows_holder_scopes_and_the_actual_decision() {
    let (issuer, _lease, channel, _) = setup(counter_entropy);
    let mut nic = FakeNic::default();
    channel.attach();
    channel.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 123, 12);
    assert_eq!(status(&channel.replies()[0]), 0);
    assert_eq!(issuer.borrow().leases[0].channels[0].scope_serial, Some(1));
    assert!(issuer.borrow().leases[0].channels[0].open_audited);
    // A repeated OPEN is a real Connections refusal, but emits no second
    // audit record and does not create a new holder-derived scope.
    channel.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 124, 12);
    assert_eq!(status(&channel.replies()[0]), Refusal::Connections as u8);
    assert_eq!(issuer.borrow().leases[0].channels[0].scope_serial, Some(1));
    channel.detach();
    passes(&issuer, &mut nic, 125, 2);
    channel.attach();
    channel.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 126, 12);
    assert_eq!(status(&channel.replies()[0]), 0);
    assert_eq!(issuer.borrow().leases[0].channels[0].scope_serial, Some(2));
    assert!(issuer.borrow().leases[0].channels[0].open_audited);
}

#[test]
fn first_open_audit_uses_expiry_time_and_does_not_refresh_authority() {
    let (issuer, _lease, channel, _) = setup(counter_entropy);
    let mut nic = FakeNic::default();
    channel.attach();
    channel.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 777, 12);
    assert_eq!(status(&channel.replies()[0]), 0);
    let another = FakeChannel::shell_only();
    let _another_lease = Lease::open(&issuer, Context::Remote, vec![another.clone()]);
    another.attach();
    another.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 30_777, 12);
    assert_eq!(status(&another.replies()[0]), 0);
    assert_eq!(nic.live, 1, "old grant expired before decision observation");
    assert_eq!(nic.granted.len(), 2);
    assert!(issuer.borrow().leases[1].channels[0].open_audited);
}

#[test]
fn first_open_audit_serial_exhaustion_does_not_reuse_a_scope_or_change_admission() {
    let (issuer, lease, channel, _) = setup(counter_entropy);
    assert_eq!(lease.id(), issuer.borrow().leases[0].id);
    issuer.borrow_mut().leases[0].channels[0].scope_serial = Some(u64::MAX);
    let mut nic = FakeNic::default();
    for now in [200, 201] {
        channel.attach();
        channel.send(&open_frame([10, 0, 2, 2], 8080, ""));
        passes(&issuer, &mut nic, now, 12);
        assert_eq!(status(&channel.replies()[0]), 0);
        assert_eq!(issuer.borrow().leases[0].channels[0].scope_serial, None);
        channel.detach();
        passes(&issuer, &mut nic, now, 2);
    }
    assert_eq!(nic.granted.len(), 2);
    assert_eq!(nic.live, 0);
}

#[test]
fn step_reports_actual_channel_progress_only() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, channel, _) = setup(counter_entropy);
    assert!(!issuer.borrow_mut().step(&mut nic, true, false, 0, &policy));
    channel.attach();
    channel.send(&open_frame([10, 0, 2, 2], 8080, ""));
    assert!(issuer.borrow_mut().step(&mut nic, true, false, 0, &policy));
    assert!(!issuer.borrow_mut().step(&mut nic, true, false, 0, &policy));
    channel.send(&open_frame([10, 0, 2, 2], 8080, ""));
    assert!(issuer.borrow_mut().step(&mut nic, true, false, 0, &policy));
    assert!(!issuer.borrow_mut().step(&mut nic, true, false, 0, &policy));
}

#[test]
fn reply_pipe_backpressure_is_not_progress() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, channel, _) = setup(counter_entropy);
    channel.attach();
    channel.0.borrow_mut().transfer_max = Some(0);
    assert!(issuer.borrow_mut().step(&mut nic, true, false, 0, &policy));
    assert!(!issuer.borrow_mut().step(&mut nic, true, false, 0, &policy));
    channel.0.borrow_mut().transfer_max = Some(1);
    assert!(issuer.borrow_mut().step(&mut nic, true, false, 0, &policy));
}

#[test]
fn a_complete_queued_request_is_not_split_across_sibling_work() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, channel, _) = setup(counter_entropy);
    channel.attach();
    channel.send(&open_frame([10, 0, 2, 2], 8080, ""));
    passes(&issuer, &mut nic, 0, 3);
    let grant = decode(&channel.replies()[0]).unwrap().0;
    let read = [1, absd_net::stream::READ, 0, 0, 10, 0, 2, 2, 0x1f, 0x90, 0, 16];
    channel.send(&encode(header(STREAM, grant.slot, grant.generation), &read));
    pass(&issuer, &mut nic, 100);
    assert!(channel.0.borrow().requests.is_empty(), "complete queued frame must be consumed before unrelated work");
    pass(&issuer, &mut nic, 100 + FRAME_MS + 863);
    assert_ne!(issuer.borrow().leases[0].channels[0].state, State::Poisoned);
    assert_eq!(nic.live, 1);
}

#[test]
fn an_incomplete_request_keeps_its_original_deadline_even_if_the_body_arrives_late() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, channel, _) = setup(counter_entropy);
    channel.attach();
    passes(&issuer, &mut nic, 0, 2);
    let frame = encode(header(RESOLVE, 0, 0), b"fixture.example");
    channel.raw(&(frame.len() as u16).to_be_bytes());
    pass(&issuer, &mut nic, 100);
    channel.raw(&frame);
    pass(&issuer, &mut nic, 100 + FRAME_MS);
    assert_eq!(issuer.borrow().leases[0].channels[0].state, State::Poisoned);
}

#[test]
fn a_pass_consumes_one_maximum_frame_and_leaves_the_next_frame_queued() {
    let mut nic = FakeNic::default();
    let (issuer, _lease, channel, _) = setup(counter_entropy);
    channel.attach();
    passes(&issuer, &mut nic, 0, 2);
    let maximum = encode(header(RESOLVE, 0, 0), &vec![b'x'; appnet::MAX_FRAME - appnet::HEADER]);
    channel.send(&maximum);
    let next = encode(header(CLOSE, 9, 9), &[]);
    channel.send(&next);
    pass(&issuer, &mut nic, 100);
    assert_eq!(channel.0.borrow().requests.len(), next.len() + 2);
    assert_ne!(issuer.borrow().leases[0].channels[0].state, State::Poisoned);
    passes(&issuer, &mut nic, 100, 2);
    let replies = channel.replies();
    assert_eq!(replies.len(), 2);
    assert_eq!(status(&replies[1]), Refusal::Stale as u8);
}

// ---- the interactive default through the real owner, store and issuer (slice 2a) ----

pub(crate) mod interactive_default {
    use super::*;
    use crate::config_apply_tests::net_access::{DENY, default_text};
    use crate::config_apply_tests::{RealStore, valid};
    use crate::config_owner::{Origin, Owner, Store};
    use crate::config_request::{NET_ACCESS, Request};
    use absd_fsd::net_status::{AppPolicy, Appnet};

    pub(super) const NAME: &str = "www.example.org";
    pub(super) const PUBLIC: [u8; 4] = [93, 184, 216, 34];

    pub(super) struct Machine {
        pub(super) store: RealStore,
        pub(super) owner: Owner,
        pub(super) issuer: Rc<RefCell<TestIssuer>>,
        pub(super) nic: FakeNic,
        pub(super) now: u64,
        /// The engine's IPv4 binding as the worker reads it each pass:
        /// (generation, the lease's resolver).
        pub(super) binding: (u64, Option<[u8; 4]>),
    }
    impl Machine {
        pub(super) fn fresh() -> Self {
            let mut store = RealStore::new();
            let owner = Owner::open_interactive(&mut store, valid(), &default_text());
            Self { store, owner, issuer: Rc::new(RefCell::new(Issuer::new(true, counter_entropy))), nic: FakeNic::default(), now: 0, binding: (0, None) }
        }
        /// A fresh machine whose network.conf says `address dhcp`, before
        /// any lease: the default the worker stores for it.
        pub(super) fn dhcp() -> Self {
            let mut store = RealStore::new();
            let mut legacy = valid();
            legacy.0[0] = b"address dhcp\n".to_vec();
            let owner = Owner::open_interactive(&mut store, legacy, absd_net::appnet::interactive_default_dhcp().as_bytes());
            Self { store, owner, issuer: Rc::new(RefCell::new(Issuer::new(true, counter_entropy))), nic: FakeNic::default(), now: 0, binding: (0, None) }
        }
        /// The engine installed another binding (acquire, renewal on other
        /// terms, expiry): what `Stack::install_binding` does to these two.
        pub(super) fn rebound(&mut self, resolver: Option<[u8; 4]>) {
            self.binding = (self.binding.0 + 1, resolver);
        }
        pub(super) fn resolver(&self) -> Address {
            self.binding.1.map_or(RESOLVER, |ip| Address { ip, port: 53 })
        }
        /// One pass, with exactly the inputs sshd's loop gives the issuer.
        pub(super) fn pass(&mut self) {
            let owner = &self.owner;
            let mut issuer = self.issuer.borrow_mut();
            let binding = self.binding;
            issuer.set_policy_epoch(owner.net_access_epoch);
            issuer.set_network_generation(binding.0);
            issuer.step(&mut self.nic, true, administrative_drain(false, false, owner.new_network_admission()), self.now, &|| policy_of(owner.net_access(), binding.1));
        }
        pub(super) fn passes(&mut self, count: usize) {
            for _ in 0..count {
                self.pass();
            }
        }
        pub(super) fn session(&self, context: Context) -> (Lease<FakeChannel, Address, usize>, FakeChannel) {
            let channel = FakeChannel::shell_only();
            (Lease::open(&self.issuer, context, vec![channel.clone()]), channel)
        }
        /// RESOLVE `NAME`, the resolver answering `answer`; the reply's status and addresses.
        pub(super) fn resolve(&mut self, channel: &FakeChannel, answer: &[[u8; 4]]) -> (u8, Vec<u8>) {
            let asked = self.nic.sent.len();
            channel.send(&encode(header(RESOLVE, 0, 0), NAME.as_bytes()));
            self.passes(3);
            if self.nic.sent.len() > asked {
                let query = self.nic.sent.last().unwrap().clone();
                let resolver = self.resolver();
                assert_eq!(self.nic.binds.last().unwrap().1, resolver, "the resolver in force");
                self.nic.inbound.push_back((dns_answer(&query, answer, 60), resolver));
                self.passes(3);
            }
            let replies = channel.replies();
            assert_eq!(replies.len(), 1, "one answer to one RESOLVE");
            (status(&replies[0]), decode(&replies[0]).unwrap().1.to_vec())
        }
        pub(super) fn open(&mut self, channel: &FakeChannel, ip: [u8; 4], port: u16, name: &str) -> u8 {
            channel.send(&open_frame(ip, port, name));
            self.passes(3);
            let replies = channel.replies();
            assert_eq!(replies.len(), 1, "one answer to one OPEN");
            status(&replies[0])
        }
        pub(super) fn sample(&self) -> Appnet {
            standing(self.owner.net_access(), self.owner.active_id, self.issuer.borrow().observation(self.now))
        }
        /// An operator's `config apply`, decided as sshd decides it: held while
        /// the issuer drains, then committed, then activated.
        pub(super) fn apply(&mut self, lease: &Lease<FakeChannel, Address, usize>, component: usize, bytes: &[u8]) -> u64 {
            let request = Request::Apply { revision: self.owner.state.unwrap().revision, replacements: vec![(component, bytes.to_vec())] }.encode();
            assert!(configuration_holds(&request));
            while !lease.configuration_may_proceed(self.now) {
                self.pass();
                self.now += 250;
            }
            let origin = Origin { session: 11, generation: self.owner.active_id, local: false };
            self.owner.request(&mut self.store, origin, Request::decode(&request).unwrap(), self.now, false).unwrap();
            self.pass();
            let target = self.owner.target().expect("committed").0;
            self.owner.applied(target);
            self.passes(2);
            target
        }
    }

    #[test]
    fn a_session_of_a_fresh_machine_reaches_port_443_of_a_public_name() {
        let mut m = Machine::fresh();
        for context in [Context::Remote, Context::Local] {
            let (_lease, channel) = m.session(context);
            channel.attach();
            m.pass();
            assert_eq!(m.resolve(&channel, &[PUBLIC]), (0, PUBLIC.to_vec()), "{context:?}");
            assert_eq!(m.open(&channel, PUBLIC, 443, NAME), 0, "{context:?}");
            assert_eq!(m.nic.granted.last(), Some(&Address { ip: PUBLIC, port: 443 }));
            channel.detach();
            m.passes(2);
        }
        assert_eq!(m.nic.granted.len(), 2);
    }

    #[test]
    fn the_default_is_ports_80_and_443_and_no_other() {
        let mut m = Machine::fresh();
        let (_lease, channel) = m.session(Context::Remote);
        channel.attach();
        m.pass();
        assert_eq!(m.resolve(&channel, &[PUBLIC]).0, 0);
        for port in [22, 8080, 8443] {
            assert_eq!(m.open(&channel, PUBLIC, port, NAME), Refusal::PortDenied as u8, "port {port}");
        }
        assert!(m.nic.granted.is_empty());
        // Plain HTTP, outbound, is in the default.
        assert_eq!(m.open(&channel, PUBLIC, 80, NAME), 0);
        assert_eq!(m.nic.granted, [Address { ip: PUBLIC, port: 80 }]);
    }

    #[test]
    fn the_default_covers_names_and_never_a_literal_address() {
        let mut m = Machine::fresh();
        let (_lease, channel) = m.session(Context::Remote);
        channel.attach();
        m.pass();
        for ip in [PUBLIC, [10, 0, 2, 2], [192, 168, 1, 1]] {
            assert_eq!(m.open(&channel, ip, 443, ""), Refusal::HostDenied as u8, "{ip:?}");
        }
        assert!(m.nic.granted.is_empty());
    }

    #[test]
    fn the_default_keeps_the_public_answers_filter() {
        let mut m = Machine::fresh();
        let (_lease, channel) = m.session(Context::Remote);
        channel.attach();
        m.pass();
        // The fake NIC's own network is 10.0.2.0/24; none of these binds.
        for private in [[10, 0, 2, 2], [127, 0, 0, 1], [192, 168, 1, 10], [172, 16, 3, 4], [169, 254, 1, 1]] {
            assert_eq!(m.resolve(&channel, &[private]).0, Refusal::AddressDenied as u8, "{private:?}");
            // Never-destinations are refused as such; the rest because nothing bound.
            let refused = if absd_net::appnet::never(private) { Refusal::AddressDenied } else { Refusal::NotResolved };
            assert_eq!(m.open(&channel, private, 443, NAME), refused as u8, "{private:?}");
        }
        assert!(m.nic.granted.is_empty());
    }

    #[test]
    fn services_and_boot_get_nothing_from_the_default() {
        let mut m = Machine::fresh();
        for context in [Context::Service, Context::Boot] {
            let (_lease, channel) = m.session(context);
            channel.attach();
            m.pass();
            assert_eq!(m.resolve(&channel, &[PUBLIC]), (Refusal::HostDenied as u8, Vec::new()), "{context:?}");
            assert_eq!(m.open(&channel, PUBLIC, 443, NAME), Refusal::HostDenied as u8, "{context:?}");
            channel.detach();
            m.passes(2);
        }
        assert!(m.nic.sent.is_empty() && m.nic.granted.is_empty(), "not even a DNS query");
    }

    #[test]
    fn a_machine_without_the_component_refuses_everything() {
        // The store an older sshd initialised: four components.
        let mut store = RealStore::new();
        let _earlier = Owner::open(&mut store, valid());
        let owner = Owner::open_interactive(&mut store, valid(), &default_text());
        let mut m = Machine { store, owner, issuer: Rc::new(RefCell::new(Issuer::new(true, counter_entropy))), nic: FakeNic::default(), now: 0, binding: (0, None) };
        let (_lease, channel) = m.session(Context::Remote);
        channel.attach();
        m.pass();
        assert_eq!(m.resolve(&channel, &[PUBLIC]).0, Refusal::NoPolicy as u8);
        assert_eq!(m.open(&channel, PUBLIC, 443, NAME), Refusal::NoPolicy as u8);
        assert!(m.nic.sent.is_empty() && m.nic.granted.is_empty());
        assert_eq!(m.sample().policy, AppPolicy::None);
    }

    #[test]
    fn the_sample_names_the_policy_source_and_counts_live_grants() {
        let mut m = Machine::fresh();
        let capacity = (absd_net::stream::MAX_ENDPOINTS - 2) as u16;
        assert_eq!(m.sample(), Appnet { policy: AppPolicy::Default, generation: 1, live: 0, capacity });
        let (lease, channel) = m.session(Context::Remote);
        channel.attach();
        m.pass();
        assert_eq!(m.resolve(&channel, &[PUBLIC]).0, 0);
        assert_eq!(m.open(&channel, PUBLIC, 443, NAME), 0);
        assert_eq!(m.sample(), Appnet { policy: AppPolicy::Default, generation: 1, live: 1, capacity });
        let target = m.apply(&lease, NET_ACCESS, DENY);
        assert_eq!(m.sample(), Appnet { policy: AppPolicy::File, generation: target, live: 0, capacity });
    }

    #[test]
    fn revoking_the_default_fences_the_grant_and_the_running_command_gets_nothing_more() {
        let mut m = Machine::fresh();
        let (lease, running) = m.session(Context::Remote);
        running.attach();
        m.pass();
        assert_eq!(m.resolve(&running, &[PUBLIC]).0, 0);
        assert_eq!(m.open(&running, PUBLIC, 443, NAME), 0);
        assert_eq!(m.nic.live, 1);
        let revoked = m.apply(&lease, NET_ACCESS, DENY);
        assert_eq!(m.nic.live, 0, "the grant is fenced");
        assert_eq!(m.store.call(&[absd_fsd::config::GET]).unwrap().state.unwrap().good, revoked);
        // The command that was running still holds its channel. Its scope began
        // under the default; it must not serve it one more lookup or connection.
        assert!(m.owner.new_network_admission(), "admission is open again, so only the policy stands in the way");
        let queries = m.nic.sent.len();
        assert_eq!(m.resolve(&running, &[PUBLIC]).0, Refusal::NoPolicy as u8);
        assert_eq!(m.open(&running, PUBLIC, 443, NAME), Refusal::NoPolicy as u8);
        assert_eq!((m.nic.sent.len(), m.nic.granted.len(), m.nic.live), (queries, 1, 0));
        // The next command reads the policy now in force and is refused by it.
        running.detach();
        m.passes(2);
        running.attach();
        m.pass();
        assert_eq!(m.resolve(&running, &[PUBLIC]).0, Refusal::HostDenied as u8);
        assert_eq!(m.open(&running, PUBLIC, 443, NAME), Refusal::HostDenied as u8);
        // So is a new session's.
        let (_other, next) = m.session(Context::Local);
        next.attach();
        m.pass();
        assert_eq!(m.resolve(&next, &[PUBLIC]).0, Refusal::HostDenied as u8);
        assert_eq!(m.nic.granted.len(), 1);
    }

    #[test]
    fn a_policy_change_retires_every_running_command_of_every_session() {
        // Two sessions; the first runs two commands at once (a pipeline of two
        // `net` stages). Every scope began under the default and each holds a
        // grant. After the revocation none of the three gets anything more.
        let mut m = Machine::fresh();
        let (first, second) = (FakeChannel::shell_only(), FakeChannel::shell_only());
        let lease = Lease::open(&m.issuer, Context::Remote, vec![first.clone(), second.clone()]);
        let (_other, third) = m.session(Context::Local);
        let running = [first, second, third];
        for channel in &running {
            channel.attach();
            m.pass();
            assert_eq!(m.resolve(channel, &[PUBLIC]).0, 0);
            assert_eq!(m.open(channel, PUBLIC, 443, NAME), 0);
        }
        assert_eq!(m.nic.live, 3);
        m.apply(&lease, NET_ACCESS, DENY);
        assert_eq!(m.nic.live, 0);
        assert!(m.owner.new_network_admission());
        let queries = m.nic.sent.len();
        for (at, channel) in running.iter().enumerate() {
            assert_eq!(m.resolve(channel, &[PUBLIC]).0, Refusal::NoPolicy as u8, "running command {at}");
            assert_eq!(m.open(channel, PUBLIC, 443, NAME), Refusal::NoPolicy as u8, "running command {at}");
        }
        assert_eq!((m.nic.sent.len(), m.nic.granted.len()), (queries, 3));
    }

    #[test]
    fn a_change_to_another_component_fences_but_keeps_the_policy_for_a_running_command() {
        // No change for the existing four: their apply drains and fences as
        // before, and a running command's scope is not stripped by it.
        let mut m = Machine::fresh();
        let (lease, running) = m.session(Context::Remote);
        running.attach();
        m.pass();
        assert_eq!(m.resolve(&running, &[PUBLIC]).0, 0);
        assert_eq!(m.open(&running, PUBLIC, 443, NAME), 0);
        m.apply(&lease, 3, b"renamed\n");
        assert_eq!((m.nic.live, m.owner.net_access_epoch), (0, 0));
        assert_eq!(m.resolve(&running, &[PUBLIC]).0, 0);
        assert_eq!(m.open(&running, PUBLIC, 443, NAME), 0);
        assert_eq!(m.nic.live, 1);
    }
}

// ---- one network lifecycle: lease, resolver and grants (SSH-optional r2, findings 4 and 5) ----

mod network_lifecycle {
    use super::interactive_default::*;
    use super::*;
    use crate::config_request::NET_ACCESS;

    const LEASED: [u8; 4] = [10, 0, 2, 4];
    const RENEWED: [u8; 4] = [192, 0, 2, 53];

    /// The next command on the channel: a new scope, which reads the
    /// policy and the binding in force when it begins.
    fn next_command(m: &mut Machine, channel: &FakeChannel) {
        channel.detach();
        m.passes(2);
        channel.attach();
        m.pass();
    }

    #[test]
    fn the_resolver_is_the_lease_in_force_at_every_transition() {
        let mut m = Machine::dhcp();
        let (_lease, channel) = m.session(Context::Local);
        channel.attach();
        m.pass();
        // Before any lease: the policy is installed, and there is no resolver.
        assert_eq!(m.resolve(&channel, &[PUBLIC]).0, Refusal::NoResolver as u8);
        // Acquired.
        m.rebound(Some(LEASED));
        next_command(&mut m, &channel);
        assert_eq!(m.resolve(&channel, &[PUBLIC]), (0, PUBLIC.to_vec()));
        assert_eq!(m.nic.binds.last().unwrap().1, Address { ip: LEASED, port: 53 });
        // Renewed with another resolver: the next lookup goes there.
        m.rebound(Some(RENEWED));
        next_command(&mut m, &channel);
        assert_eq!(m.resolve(&channel, &[PUBLIC]), (0, PUBLIC.to_vec()));
        assert_eq!(m.nic.binds.last().unwrap().1, Address { ip: RENEWED, port: 53 });
        // Expired: refused again, and nothing is sent to the old resolver.
        m.rebound(None);
        next_command(&mut m, &channel);
        let sent = m.nic.sent.len();
        assert_eq!(m.resolve(&channel, &[PUBLIC]).0, Refusal::NoResolver as u8);
        assert_eq!(m.nic.sent.len(), sent);
        // The stored policy never changed through any of it.
        assert_eq!(m.owner.net_access(), absd_net::appnet::interactive_default_dhcp().as_bytes());
        assert_eq!(m.owner.net_access_epoch, 0);
    }

    #[test]
    fn a_command_running_across_a_change_never_uses_the_earlier_resolver() {
        // A scope with no grant yet holds the earlier resolver all the same.
        let mut m = Machine::dhcp();
        m.rebound(Some(LEASED));
        let (_lease, channel) = m.session(Context::Remote);
        channel.attach();
        m.pass();
        for next in [Some(RENEWED), None] {
            m.rebound(next);
            let sent = m.nic.sent.len();
            assert_eq!(m.resolve(&channel, &[PUBLIC]).0, Refusal::NoPolicy as u8, "{next:?}");
            assert_eq!(m.nic.sent.len(), sent, "a query left for a resolver no longer in force");
        }
    }

    #[test]
    fn a_binding_change_retires_dns_in_flight_and_waiting() {
        // A generation change covers DNS-only renewal, address change
        // with the same resolver, and expiry while the link is still up.
        for next in [Some(RENEWED), Some(LEASED), None] {
            let mut m = Machine::dhcp();
            m.rebound(Some(LEASED));
            let (_first, first) = m.session(Context::Remote);
            let (_second, second) = m.session(Context::Local);
            for channel in [&first, &second] {
                channel.attach();
                m.pass();
                channel.send(&encode(header(RESOLVE, 0, 0), NAME.as_bytes()));
                m.passes(3);
            }
            assert_eq!(m.nic.sent.len(), 1);
            assert_eq!(m.nic.binds[0].1.ip, LEASED);
            assert_eq!(m.issuer.borrow().waiting.len(), 1);
            m.rebound(next);
            m.now += 750; // The in-flight request is ready to retry.
            m.passes(4);
            assert_eq!(m.nic.sent.len(), 1, "old resolver saw traffic after {next:?}");
            assert_eq!(m.nic.binds.len(), 1, "queued lookup opened a socket");
            assert_eq!(m.nic.closed, [1]);
            for channel in [&first, &second] {
                let replies = channel.replies();
                assert_eq!(replies.len(), 1);
                assert_eq!(status(&replies[0]), Refusal::Unavailable as u8);
            }
        }
    }

    #[test]
    fn an_ordinary_config_apply_keeps_the_leased_resolver() {
        // The defect: the leased resolver lived in a swapped copy of the
        // active policy, and any Apply put the stored text back.
        let mut m = Machine::dhcp();
        m.rebound(Some(LEASED));
        let (lease, channel) = m.session(Context::Remote);
        channel.attach();
        m.pass();
        assert_eq!(m.resolve(&channel, &[PUBLIC]).0, 0);
        m.apply(&lease, 3, b"renamed\n");
        assert_eq!(m.owner.net_access_epoch, 0);
        // The running command, and the next one.
        for _ in 0..2 {
            assert_eq!(m.resolve(&channel, &[PUBLIC]), (0, PUBLIC.to_vec()));
            assert_eq!(m.nic.binds.last().unwrap().1, Address { ip: LEASED, port: 53 });
            next_command(&mut m, &channel);
        }
        // Applying the policy itself, edited, as `config show | config apply` would.
        let text = m.owner.net_access().to_vec();
        m.apply(&lease, NET_ACCESS, &[&text[..], b"lookups 9\n"].concat());
        next_command(&mut m, &channel);
        assert_eq!(m.resolve(&channel, &[PUBLIC]), (0, PUBLIC.to_vec()));
        assert_eq!(m.nic.binds.last().unwrap().1, Address { ip: LEASED, port: 53 });
        // And a renewal after the applies is still followed.
        m.rebound(Some(RENEWED));
        next_command(&mut m, &channel);
        assert_eq!(m.resolve(&channel, &[PUBLIC]).0, 0);
        assert_eq!(m.nic.binds.last().unwrap().1, Address { ip: RENEWED, port: 53 });
    }

    #[test]
    fn grants_of_an_earlier_binding_are_retired_and_a_plain_renewal_retires_nothing() {
        let mut m = Machine::dhcp();
        m.rebound(Some(LEASED));
        let (_lease, channel) = m.session(Context::Remote);
        channel.attach();
        m.pass();
        for next in [Some(RENEWED), None, Some(LEASED)] {
            assert_eq!(m.resolve(&channel, &[PUBLIC]).0, 0);
            assert_eq!(m.open(&channel, PUBLIC, 443, NAME), 0);
            assert_eq!(m.nic.live, 1);
            // A renewal on the same terms does not move the generation.
            m.passes(4);
            assert_eq!(m.nic.live, 1);
            m.rebound(next);
            m.passes(2);
            assert_eq!(m.nic.live, 0, "a grant outlived the binding it was made under ({next:?})");
            if next.is_none() {
                m.rebound(Some(LEASED));
            }
            next_command(&mut m, &channel);
        }
    }

    #[test]
    fn a_policy_that_names_its_resolver_ignores_the_lease() {
        let mut m = Machine::fresh();
        let (_lease, channel) = m.session(Context::Remote);
        channel.attach();
        m.pass();
        m.binding = (1, Some(RENEWED));
        next_command(&mut m, &channel);
        let asked = m.nic.sent.len();
        channel.send(&encode(header(RESOLVE, 0, 0), NAME.as_bytes()));
        m.passes(3);
        assert!(m.nic.sent.len() > asked);
        assert_eq!(m.nic.binds.last().unwrap().1, RESOLVER, "the operator's resolver, not the lease's");
    }
}

// ---- the trust statement (appnet::TRUST) ----

fn trust_frame() -> Vec<u8> {
    encode(header(absd_net::appnet::TRUST, 0, 0), &[absd_net::appnet::TRUST_STATEMENT])
}

/// A new command on the channel (a new scope) sends `frame`; its reply.
fn in_a_new_scope(issuer: &Rc<RefCell<TestIssuer>>, nic: &mut FakeNic, a: &FakeChannel, frame: &[u8]) -> Vec<u8> {
    a.detach();
    passes(issuer, nic, 0, 2);
    a.attach();
    a.send(frame);
    passes(issuer, nic, 0, 4);
    a.replies().pop().expect("a reply")
}

#[test]
fn the_issuer_states_trust_from_its_own_source_and_grants_nothing_by_it() {
    use absd_net::appnet::{TRUST, TRUST_STATEMENT, Trust};
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _) = setup(counter_entropy);
    // No source set: no statement, and no default.
    assert_eq!(status(&in_a_new_scope(&issuer, &mut nic, &a, &trust_frame())), Refusal::Unavailable as u8);
    fn store() -> Option<Trust> {
        Some(Trust::RootStore)
    }
    fn pinned() -> Option<Trust> {
        Some(Trust::Pinned { profile: [3; 32], issuer: [4; 32] })
    }
    type Source = fn() -> Option<Trust>;
    let sources: [(Source, Trust); 2] = [(store, store().unwrap()), (pinned, pinned().unwrap())];
    for (source, stated) in sources {
        issuer.borrow_mut().set_trust_source(source);
        let reply = in_a_new_scope(&issuer, &mut nic, &a, &trust_frame());
        let (h, body) = absd_net::appnet::decode(&reply).unwrap();
        assert_eq!((h.op, h.status, Trust::decode(body)), (TRUST, 0, Some(stated)));
    }
    // Another statement version, or any other payload, is refused and not
    // answered with this one.
    for payload in [&[TRUST_STATEMENT + 1][..], &[], &[TRUST_STATEMENT, 0]] {
        let reply = in_a_new_scope(&issuer, &mut nic, &a, &encode(header(TRUST, 0, 0), payload));
        assert_eq!(status(&reply), Refusal::Malformed as u8, "{payload:?}");
    }
    // Nothing was looked up, bound or minted for any of it.
    assert!(nic.sent.is_empty() && nic.binds.is_empty());
    assert_eq!(issuer.borrow().grants(), 0);
}

#[test]
fn a_scope_gets_one_trust_statement_and_the_files_are_read_only_for_it() {
    use absd_net::appnet::{TRUST, TRUST_STATEMENT, Trust};
    use std::sync::atomic::{AtomicUsize, Ordering};
    static READS: AtomicUsize = AtomicUsize::new(0);
    fn counted() -> Option<Trust> {
        READS.fetch_add(1, Ordering::Relaxed);
        Some(Trust::RootStore)
    }
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _) = setup(counter_entropy);
    issuer.borrow_mut().set_trust_source(counted);
    // A malformed request reads nothing and does not use the scope's one statement.
    let reply = in_a_new_scope(&issuer, &mut nic, &a, &encode(header(TRUST, 0, 0), &[TRUST_STATEMENT + 1]));
    assert_eq!((status(&reply), READS.load(Ordering::Relaxed)), (Refusal::Malformed as u8, 0));
    a.send(&trust_frame());
    passes(&issuer, &mut nic, 0, 4);
    assert_eq!((status(&a.replies().pop().unwrap()), READS.load(Ordering::Relaxed)), (0, 1));
    // Asked again in the same scope: refused without another read.
    for _ in 0..3 {
        a.send(&trust_frame());
        passes(&issuer, &mut nic, 0, 4);
        assert_eq!((status(&a.replies().pop().unwrap()), READS.load(Ordering::Relaxed)), (Refusal::Quota as u8, 1));
    }
    // The next command on the channel is a new scope and is answered.
    assert_eq!(status(&in_a_new_scope(&issuer, &mut nic, &a, &trust_frame())), 0);
    assert_eq!(READS.load(Ordering::Relaxed), 2);
}

#[test]
fn the_statement_is_the_same_under_a_policy_that_refuses_everything() {
    use absd_net::appnet::Trust;
    let mut nic = FakeNic::default();
    let (issuer, _lease, a, _) = setup(counter_entropy);
    issuer.borrow_mut().set_trust_source(|| Some(Trust::Pinned { profile: [1; 32], issuer: [2; 32] }));
    a.attach();
    a.send(&trust_frame());
    for _ in 0..4 {
        issuer.borrow_mut().step(&mut nic, true, false, 0, &no_policy);
    }
    let reply = a.replies().pop().unwrap();
    assert_eq!(Trust::decode(absd_net::appnet::decode(&reply).unwrap().1), Some(Trust::Pinned { profile: [1; 32], issuer: [2; 32] }));
}

#[test]
fn trust_is_stated_from_both_files_or_neither_and_never_from_a_failed_read() {
    use crate::appnet_session::{TRUST_FILE_BYTES, trust_file, trust_of};
    use absd_net::appnet::Trust;
    use sha2::Digest;
    use std::io::{Error, ErrorKind};
    let missing = || Err(Error::from(ErrorKind::NotFound));
    let digest = |bytes: &[u8]| -> [u8; 32] { sha2::Sha256::digest(bytes).into() };
    assert_eq!(trust_of(missing(), missing()), Some(Trust::RootStore));
    assert_eq!(
        trust_of(Ok(b"profile".to_vec()), Ok(b"issuer".to_vec())),
        Some(Trust::Pinned { profile: digest(b"profile"), issuer: digest(b"issuer") })
    );
    // Half provisioned, in either half.
    assert_eq!(trust_of(Ok(b"profile".to_vec()), missing()), None);
    assert_eq!(trust_of(missing(), Ok(b"issuer".to_vec())), None);
    // A read that failed for any other reason is not an absence.
    for kind in [ErrorKind::PermissionDenied, ErrorKind::Other, ErrorKind::InvalidData, ErrorKind::TimedOut] {
        assert_eq!(trust_file(Err(Error::from(kind))), Err(()), "{kind:?}");
        assert_eq!(trust_of(Err(Error::from(kind)), missing()), None);
        assert_eq!(trust_of(missing(), Err(Error::from(kind))), None);
    }
    // Empty and oversized files are not a profile, and not an absence.
    assert_eq!(trust_file(Ok(Vec::new())), Err(()));
    assert_eq!(trust_file(Ok(vec![0; TRUST_FILE_BYTES + 1])), Err(()));
    assert!(matches!(trust_file(Ok(vec![0; TRUST_FILE_BYTES])), Ok(Some(_))));
    assert_eq!(trust_of(Ok(Vec::new()), missing()), None);
}
