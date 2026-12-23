//! The host loop: production `NativeStack` against the smoltcp reference
//! (`absd_net::Stack`) over the in-memory Ethernet wire, both roles, with
//! seeded loss, duplication, reordering and corruption between them. The
//! application code is generic over `absd_net::serve::Service`, so the
//! same server and client run on either engine. Checks: byte-exact echo,
//! clean close on both sides, no unexpected reset, bounded buffers.

use std::cell::RefCell;
use std::rc::Rc;
use std::vec::Vec;

use absd_net::serve::{self, Host, Ipv4State, Service, TcpTransport};
use absd_net::{NetError, TcpState};
use smoltcp::wire::Ipv4Address;

use super::link::*;
use super::support::*;
use crate::adapter::{Config, NativeStack};
use crate::{Limits, TcpHandle};

const SERVER_PORT: u16 = 22;
const CLIENT_PORT: u16 = 49_152;

/// Active open, which the serving trait does not cover.
pub trait Dial: Service {
    fn dial(&mut self, peer: [u8; 4], port: u16, local: u16) -> Self::Connection;
}

impl Dial for NativeStack<End> {
    fn dial(&mut self, peer: [u8; 4], port: u16, local: u16) -> TcpHandle {
        self.connect(peer, port, local).unwrap()
    }
}

impl Dial for absd_net::Stack<End> {
    fn dial(&mut self, peer: [u8; 4], port: u16, local: u16) -> absd_net::Connection {
        self.connect(Ipv4Address::from(peer), port, local).unwrap()
    }
}

pub fn native_at(wire: &Rc<RefCell<Wire>>, side: usize, mac: [u8; 6], ip: [u8; 4]) -> NativeStack<End> {
    let limits = Limits {
        tcp_rx_buffer: 16_384,
        tcp_tx_buffer: 16_384,
        ..Limits::standard()
    };
    NativeStack::open_with(
        End {
            wire: wire.clone(),
            side,
            mac,
        },
        Config {
            address: ip,
            prefix_len: 24,
            gateway: None,
        },
        limits,
        crate::Secret::from_test_seed(0x0156_0002 + side as u64),
    )
    .unwrap()
}

pub fn reference_at(
    wire: &Rc<RefCell<Wire>>,
    side: usize,
    mac: [u8; 6],
    ip: [u8; 4],
) -> absd_net::Stack<End> {
    absd_net::Stack::open(
        End {
            wire: wire.clone(),
            side,
            mac,
        },
        absd_net::Config {
            address: Ipv4Address::from(ip),
            prefix_len: 24,
            gateway: None,
            rx_buffer: 16_384,
            tx_buffer: 16_384,
        },
    )
    .unwrap()
}

#[test]
fn installed_ipv4_follows_only_successful_static_reconfiguration() {
    let wire = wire();
    let mut stack = native_at(&wire, 0, OUR_MAC, OUR_IP);
    let original = Host::config(&stack);
    let old_state = stack.effective_ipv4();
    assert_eq!(
        old_state,
        Some(Ipv4State {
            address: OUR_IP,
            prefix: 24,
            gateway: None,
        }),
    );
    let next = absd_net::Config {
        address: Ipv4Address::from([192, 0, 2, 20]),
        prefix_len: 26,
        gateway: Some(Ipv4Address::from([192, 0, 2, 1])),
        ..original
    };
    let listener = stack.listen(SERVER_PORT, 1).unwrap();
    assert_eq!(stack.reconfigure_ipv4(next), Err(NetError::InUse));
    assert_eq!(stack.effective_ipv4(), old_state);
    stack.unlisten(listener).unwrap();
    stack.reconfigure_ipv4(next).unwrap();
    assert_eq!(
        stack.effective_ipv4(),
        Some(Ipv4State {
            address: [192, 0, 2, 20],
            prefix: 26,
            gateway: Some([192, 0, 2, 1]),
        }),
    );
    stack.reconfigure_ipv4(original).unwrap();
    assert_eq!(stack.effective_ipv4(), old_state);
}

#[test]
fn offlink_ipv4_native_adapter_forwards_after_router_reply() {
    for (prefix, router) in [
        (24, GATEWAY_IP),
        (32, GATEWAY_IP),
        (31, GATEWAY_IP),
        (24, [192, 0, 2, 1]),
    ] {
        let wire = wire();
        let mut stack = native_at(&wire, 0, OUR_MAC, OUR_IP);
        let candidate = absd_net::Config {
            prefix_len: prefix,
            gateway: Some(Ipv4Address::from(router)),
            ..Host::config(&stack)
        };
        stack.reconfigure_ipv4(candidate).unwrap();
        assert_eq!(
            stack.engine().route(router),
            Ok(crate::NextHop::OnLink(router))
        );
        stack.connect(REMOTE_IP, SERVER_PORT, CLIENT_PORT).unwrap();
        stack.poll();
        assert_eq!(
            wire.borrow().captured.as_slice(),
            &[arp_request(OUR_MAC, OUR_IP, router)]
        );
        wire.borrow_mut().queues[0].push_back(arp_reply(GATEWAY_MAC, router));
        stack.poll();
        let wire = wire.borrow();
        let packet = &wire.captured[1];
        assert_eq!(&packet[..6], &GATEWAY_MAC);
        assert_eq!(&packet[30..34], &REMOTE_IP);
    }
}

/// Impairment applied to each frame in flight, in parts per thousand.
#[derive(Clone, Copy, Debug)]
pub struct Impair {
    pub loss: usize,
    pub duplicate: usize,
    pub reorder: usize,
    pub corrupt: usize,
}

pub const CLEAN: Impair = Impair {
    loss: 0,
    duplicate: 0,
    reorder: 0,
    corrupt: 0,
};

std::thread_local! {
    static TRACE: RefCell<std::collections::VecDeque<std::string::String>> = RefCell::new(Default::default());
}

pub fn dump() {
    TRACE.with(|t| {
        for l in t.borrow().iter() {
            std::eprintln!("{l}");
        }
    });
}

pub fn impair(wire: &Rc<RefCell<Wire>>, rng: &mut Rng, profile: Impair, stats: &mut [u64; 4]) {
    let mut wire = wire.borrow_mut();
    let now = wire.now_ms;
    for (side, queue) in wire.queues.iter().enumerate() {
        for frame in queue {
            if let Some(s) = smoltcp_tcp(frame) {
                let line = std::format!(
                    "{now} to{side} {}>{} seq={} ack={:?} syn={} fin={} rst={} win={} len={}",
                    s.sport, s.dport, s.seq, s.ack, s.syn, s.fin, s.rst, s.window, s.payload.len()
                );
                TRACE.with(|t| {
                    let mut t = t.borrow_mut();
                    t.push_back(line);
                    if t.len() > 60 {
                        t.pop_front();
                    }
                });

            }
        }
    }
    for queue in wire.queues.iter_mut() {
        let frames: Vec<Vec<u8>> = queue.drain(..).collect();
        let mut out: Vec<Vec<u8>> = Vec::new();
        for mut frame in frames {
            if rng.below(1000) < profile.loss {
                stats[0] += 1;
                continue;
            }
            if frame.len() > 40 && rng.below(1000) < profile.corrupt {
                let at = 34 + rng.below(frame.len() - 34);
                frame[at] ^= 1 << rng.below(8);
                stats[3] += 1;
            }
            if rng.below(1000) < profile.duplicate {
                out.push(frame.clone());
                stats[1] += 1;
            }
            out.push(frame);
            if out.len() >= 2 && rng.below(1000) < profile.reorder {
                let n = out.len();
                out.swap(n - 1, n - 2);
                stats[2] += 1;
            }
        }
        queue.extend(out);
    }
}

/// Echo server: one connection, echoes everything, closes at the peer's FIN.
pub struct EchoServer<S: Service> {
    listener: S::Listener,
    connection: Option<S::Connection>,
    pending: Vec<u8>,
    pub echoed: usize,
    pub finished: bool,
    pub closed: bool,
}

impl<S: Service> EchoServer<S> {
    pub fn new(stack: &mut S) -> Self {
        Self {
            listener: stack.listen(SERVER_PORT, 2).unwrap(),
            connection: None,
            pending: Vec::new(),
            echoed: 0,
            finished: false,
            closed: false,
        }
    }

    pub fn step(&mut self, stack: &mut S) {
        if self.connection.is_none() {
            self.connection = stack.accept(self.listener);
            if let Some(c) = self.connection {
                stack.disable_nagle(c).unwrap();
            }
        }
        let Some(c) = self.connection else { return };
        if self.closed {
            return;
        }
        let mut buffer = [0u8; 2048];
        if self.pending.len() < 8192 && !self.finished {
            match stack.recv(c, &mut buffer) {
                Ok(n) => self.pending.extend_from_slice(&buffer[..n]),
                Err(NetError::Finished) => self.finished = true,
                Err(e) => {
                    dump();
                    panic!("server recv: {e:?}")
                }
            }
        }
        if !self.pending.is_empty() {
            let n = stack.send(c, &self.pending).unwrap();
            self.pending.drain(..n);
            self.echoed += n;
        }
        if self.finished && self.pending.is_empty() {
            stack.close(c).unwrap();
            self.closed = true;
        }
    }
}

/// Client: sends `data`, reads the echo back, then closes.
pub struct EchoClient<S: Service> {
    connection: S::Connection,
    data: Vec<u8>,
    sent: usize,
    pub received: Vec<u8>,
    pub done: bool,
}

impl<S: Dial> EchoClient<S> {
    pub fn new(stack: &mut S, server: [u8; 4], data: Vec<u8>) -> Self {
        Self {
            connection: stack.dial(server, SERVER_PORT, CLIENT_PORT),
            data,
            sent: 0,
            received: Vec::new(),
            done: false,
        }
    }

    pub fn step(&mut self, stack: &mut S) {
        if self.done {
            return;
        }
        let c = self.connection;
        let state = stack.state(c).unwrap();
        if matches!(state, TcpState::SynSent | TcpState::SynReceived) {
            return;
        }
        if state == TcpState::Closed {
            dump();
            panic!("client connection failed");
        }
        if self.sent < self.data.len() {
            let end = (self.sent + 1500).min(self.data.len());
            self.sent += stack.send(c, &self.data[self.sent..end]).unwrap();
        }
        let mut buffer = [0u8; 2048];
        match stack.recv(c, &mut buffer) {
            Ok(n) => self.received.extend_from_slice(&buffer[..n]),
            Err(e) => panic!("client recv: {e:?}"),
        }
        if self.received.len() == self.data.len() {
            stack.close(c).unwrap();
            self.done = true;
        }
    }
}

fn payload(seed: u64, length: usize) -> Vec<u8> {
    let mut rng = Rng(seed | 1);
    (0..length).map(|_| rng.next() as u8).collect()
}

const SERVER_MAC: [u8; 6] = OUR_MAC;
const CLIENT_MAC: [u8; 6] = PEER_MAC;
const SERVER_IP: [u8; 4] = OUR_IP;
const CLIENT_IP: [u8; 4] = PEER_IP;

/// Runs one echo exchange to completion; returns (steps, impairment stats).
#[allow(clippy::too_many_arguments)]
pub fn run<S: Service, C: Dial>(
    wire: &Rc<RefCell<Wire>>,
    server: &mut S,
    client: &mut C,
    profile: Impair,
    seed: u64,
    length: usize,
    max_ms: u64,
    mut check: impl FnMut(&S, &C),
) -> (u64, [u64; 4]) {
    let data = payload(seed, length);
    let mut rng = Rng(seed ^ 0x5eed);
    let mut stats = [0u64; 4];
    let mut echo = EchoServer::new(server);
    assert_eq!(server.tcp_transport(SERVER_PORT, CLIENT_IP, CLIENT_PORT), None);
    let mut user = EchoClient::new(client, SERVER_IP, data.clone());
    let start = wire.borrow().now_ms;
    let mut observed_transport = false;
    loop {
        server.poll();
        echo.step(server);
        server.poll();
        impair(wire, &mut rng, profile, &mut stats);
        client.poll();
        user.step(client);
        client.poll();
        impair(wire, &mut rng, profile, &mut stats);
        check(server, client);
        observed_transport |=
            server.tcp_transport(SERVER_PORT, CLIENT_IP, CLIENT_PORT) == Some(TcpTransport::Live);
        let now = {
            let mut w = wire.borrow_mut();
            w.now_ms += 1;
            w.now_ms
        };
        if user.done && echo.closed && server.closing_count() == 0 && client.closing_count() == 0 {
            break;
        }
        assert!(
            now - start < max_ms,
            "{profile:?} seed {seed:#x}: stuck at sent {} received {} echoed {} finished {} \
             (server closing {}, client closing {})",
            user.sent,
            user.received.len(),
            echo.echoed,
            echo.finished,
            server.closing_count(),
            client.closing_count(),
        );
    }
    assert_eq!(user.received.len(), data.len());
    assert!(user.received == data, "echo differs ({profile:?}, seed {seed:#x})");
    assert!(observed_transport, "actual accepted socket was not observed");
    assert_ne!(server.tcp_transport(SERVER_PORT, CLIENT_IP, CLIENT_PORT), Some(TcpTransport::Live));
    (wire.borrow().now_ms - start, stats)
}

fn native_bound(stack: &NativeStack<End>) {
    let limits = Limits {
        tcp_rx_buffer: 16_384,
        tcp_tx_buffer: 16_384,
        ..Limits::standard()
    };
    let engine = stack.engine();
    assert!(engine.tcp().buffered() <= 2 * (limits.tcp_rx_buffer + limits.tcp_tx_buffer));
    assert!(engine.tx_queued() <= limits.tx_queue);
}

const PROFILES: [Impair; 5] = [
    CLEAN,
    Impair {
        loss: 30,
        ..CLEAN
    },
    Impair {
        duplicate: 50,
        reorder: 100,
        ..CLEAN
    },
    Impair {
        corrupt: 30,
        ..CLEAN
    },
    Impair {
        loss: 20,
        duplicate: 20,
        reorder: 50,
        corrupt: 10,
    },
];

#[test]
fn absd_server_smoltcp_client_echo_under_impairment() {
    for (i, profile) in PROFILES.into_iter().enumerate() {
        for seed in 0..3u64 {
            let wire = wire();
            let mut server = native_at(&wire, 0, SERVER_MAC, SERVER_IP);
            let mut client = reference_at(&wire, 1, CLIENT_MAC, CLIENT_IP);
            let (ms, stats) = run(
                &wire,
                &mut server,
                &mut client,
                profile,
                0x0156_1000 + (i as u64) * 16 + seed,
                100_000,
                600_000,
                |s, _| native_bound(s),
            );
            if i > 0 {
                assert!(stats.iter().sum::<u64>() > 0, "the impairment happened");
            }
            std::eprintln!("absd server {profile:?} seed {seed}: {ms} ms {stats:?}");
        }
    }
}

#[test]
fn smoltcp_server_absd_client_echo_under_impairment() {
    for (i, profile) in PROFILES.into_iter().enumerate() {
        for seed in 0..3u64 {
            let wire = wire();
            let mut server = reference_at(&wire, 0, SERVER_MAC, SERVER_IP);
            let mut client = native_at(&wire, 1, CLIENT_MAC, CLIENT_IP);
            let (ms, stats) = run(
                &wire,
                &mut server,
                &mut client,
                profile,
                0x0156_2000 + (i as u64) * 16 + seed,
                100_000,
                600_000,
                |_, c| native_bound(c),
            );
            std::eprintln!("absd client {profile:?} seed {seed}: {ms} ms {stats:?}");
        }
    }
}

#[test]
fn absd_to_absd_echo_under_impairment() {
    for (i, profile) in PROFILES.into_iter().enumerate() {
        let wire = wire();
        let mut server = native_at(&wire, 0, SERVER_MAC, SERVER_IP);
        let mut client = native_at(&wire, 1, CLIENT_MAC, CLIENT_IP);
        let (ms, _) = run(
            &wire,
            &mut server,
            &mut client,
            profile,
            0x0156_3000 + i as u64,
            200_000,
            600_000,
            |s, c| {
                native_bound(s);
                native_bound(c);
            },
        );
        std::eprintln!("absd pair {profile:?}: {ms} ms");
    }
}

#[test]
fn clean_transfer_is_not_timer_bound() {
    // 1 MB with no impairment completes without a single retransmission,
    // and in well under a second of simulated time per 100 KB.
    let wire = wire();
    let mut server = native_at(&wire, 0, SERVER_MAC, SERVER_IP);
    let mut client = reference_at(&wire, 1, CLIENT_MAC, CLIENT_IP);
    let (ms, _) = run(&wire, &mut server, &mut client, CLEAN, 7, 1_000_000, 60_000, |_, _| {});
    let counters = server.tcp_counters();
    assert_eq!(counters.retransmits + counters.fast_retransmits, 0, "{counters:?}");
    assert!(ms < 10_000, "{ms} ms");
    std::eprintln!("1 MB echo: {ms} ms {counters:?}");
}

#[test]
fn peer_reset_is_reported_truthfully() {
    let wire = wire();
    let mut server = native_at(&wire, 0, SERVER_MAC, SERVER_IP);
    let mut client = reference_at(&wire, 1, CLIENT_MAC, CLIENT_IP);
    let listener = Service::listen(&mut server, SERVER_PORT, 2).unwrap();
    let c = client.dial(SERVER_IP, SERVER_PORT, CLIENT_PORT);
    let mut accepted = None;
    for _ in 0..100 {
        server.poll();
        client.poll();
        accepted = accepted.or_else(|| Service::accept(&mut server, listener));
        wire.borrow_mut().now_ms += 1;
    }
    let s = accepted.expect("accepted");
    client.abort(c).unwrap();
    for _ in 0..10 {
        client.poll();
        server.poll();
        wire.borrow_mut().now_ms += 1;
    }
    assert_eq!(Service::state(&mut server, s).unwrap(), TcpState::Closed);
    assert_eq!(Service::recv(&mut server, s, &mut [0; 8]), Err(NetError::Closed));
    assert_eq!(server.tcp_error(s).unwrap(), Some(crate::TcpError::Reset));
}

#[test]
fn disabling_transport_timeout_preserves_unacked_data_and_recovers() {
    let wire = wire();
    let mut server = native_at(&wire, 0, SERVER_MAC, SERVER_IP);
    let mut client = reference_at(&wire, 1, CLIENT_MAC, CLIENT_IP);
    let listener = Service::listen(&mut server, SERVER_PORT, 2).unwrap();
    let remote = client.dial(SERVER_IP, SERVER_PORT, CLIENT_PORT);
    let mut accepted = None;
    for _ in 0..100 {
        server.poll();
        client.poll();
        accepted = accepted.or_else(|| Service::accept(&mut server, listener));
        wire.borrow_mut().now_ms += 1;
    }
    let local = accepted.expect("accepted");
    Service::disable_transport_timeout(&mut server, local).unwrap();
    Service::disable_transport_timeout(&mut client, remote).unwrap();
    Service::send(&mut server, local, b"unacked").unwrap();
    for _ in 0..150 {
        server.poll();
        client.poll();
        wire.borrow_mut().queues.iter_mut().for_each(|queue| queue.clear());
        wire.borrow_mut().now_ms += 1_000;
    }
    assert_eq!(Service::state(&mut server, local), Ok(TcpState::Established));
    for _ in 0..10_000 {
        server.poll();
        client.poll();
        if Service::send_queue(&mut server, local).unwrap() == 0 {
            break;
        }
        wire.borrow_mut().now_ms += 10;
    }
    assert_eq!(Service::send_queue(&mut server, local), Ok(0));
}

#[path = "../../../net/src/frame_policy.rs"]
#[allow(dead_code)]
mod frame_policy;

struct FilteredNativeEnd {
    inner: End,
    filter: Rc<RefCell<frame_policy::Filter>>,
}

impl absd_net::Link for FilteredNativeEnd {
    fn mac(&self) -> [u8; 6] {
        self.inner.mac()
    }
    fn backend(&self) -> absd_net::NicBackend {
        self.inner.backend()
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.filter
            .borrow_mut()
            .send(self.inner.now_ms(), frame, || self.inner.send(frame))
    }
    fn receive(
        &mut self,
        buffer: &mut [u8; absd_net::FRAME_MAX],
        timeout: u64,
    ) -> Result<Option<usize>, i64> {
        let clock = self.inner.wire.clone();
        self.filter.borrow_mut().read(
            buffer,
            timeout,
            || clock.borrow().now_ms,
            |buffer, wait| self.inner.receive(buffer, wait),
        )
    }
    fn now_ms(&self) -> u64 {
        self.inner.now_ms()
    }
    fn pause(&self, ms: u64) {
        self.inner.pause(ms);
    }
    fn read(&self) -> Option<absd_net::LinkReading> {
        self.inner.read()
    }
}

#[test]
fn filtered_native_time_wait_acknowledges_an_ordinary_duplicate_fin() {
    let wire = wire();
    let peer_ip = [10, 0, 2, 2];
    let filter = Rc::new(RefCell::new(frame_policy::Filter::new(SERVER_MAC)));
    let mut server = NativeStack::open_with(
        FilteredNativeEnd {
            inner: End {
                wire: wire.clone(),
                side: 0,
                mac: SERVER_MAC,
            },
            filter: filter.clone(),
        },
        Config {
            address: frame_policy::LOCAL,
            prefix_len: frame_policy::PREFIX,
            gateway: None,
        },
        Limits::standard(),
        crate::Secret::from_test_seed(0x157),
    )
    .unwrap();
    let mut client = reference_at(&wire, 1, CLIENT_MAC, peer_ip);
    let listener = server.listen(SERVER_PORT, 2).unwrap();
    let remote = client.dial(frame_policy::LOCAL, SERVER_PORT, CLIENT_PORT);
    let mut local = None;
    let poll = |server: &mut NativeStack<FilteredNativeEnd>| {
        server.poll();
        filter
            .borrow_mut()
            .reconcile_ssh(wire.borrow().now_ms, |peer, port| {
                server.tcp_transport(SERVER_PORT, peer, port)
            });
    };
    for _ in 0..100 {
        client.poll();
        poll(&mut server);
        wire.borrow_mut().now_ms += 1;
        local = local.or_else(|| server.accept(listener));
        if local.is_some() && client.state(remote) == Ok(TcpState::Established) {
            break;
        }
    }
    server
        .close(local.expect("ordinary admitted native connection"))
        .unwrap();
    let mut outgoing_fin = None;
    for _ in 0..100 {
        poll(&mut server);
        client.poll();
        if client.state(remote) == Ok(TcpState::CloseWait) {
            client.close(remote).unwrap();
            client.poll();
            outgoing_fin = wire.borrow().queues[0]
                .iter()
                .find(|frame| {
                    smoltcp_tcp(frame).is_some_and(|segment| {
                        segment.sport == CLIENT_PORT && segment.dport == SERVER_PORT && segment.fin
                    })
                })
                .cloned();
            break;
        }
        wire.borrow_mut().now_ms += 1;
    }
    let fin = outgoing_fin.expect("unmodified peer FIN captured from the in-memory wire");
    let segment = smoltcp_tcp(&fin).unwrap();
    let expected_ack = segment.seq.wrapping_add(segment.payload.len() as u32 + 1);
    poll(&mut server);
    assert_eq!(
        server.engine().tcp().live_count(),
        0,
        "local engine completed the close"
    );
    assert_eq!(
        server.engine().tcp().connection_count(),
        1,
        "local engine retained TIME-WAIT"
    );
    assert_eq!(
        server.tcp_transport(SERVER_PORT, peer_ip, CLIENT_PORT),
        Some(TcpTransport::TimeWait)
    );
    let sent = wire.borrow().captured.len();
    wire.borrow_mut().queues[0].push_back(fin);
    poll(&mut server);
    let captured = &wire.borrow().captured;
    assert_eq!(
        captured.len(),
        sent + 1,
        "native TIME-WAIT must send the duplicate FIN acknowledgement"
    );
    let ack = smoltcp_tcp(captured.last().unwrap()).expect("peer received a valid TCP frame");
    assert_eq!((ack.sport, ack.dport, ack.ack), (SERVER_PORT, CLIENT_PORT, Some(expected_ack)));
    assert!(!ack.fin && !ack.rst && !ack.syn && ack.payload.is_empty());
}

/// The most TCP payload one bulk sender had in a `open_net` server's NIC
/// queue at once, with data always queued and a reader that takes
/// everything on every pass. Both ends ask for 64 KiB buffers, as
/// `Config::qemu_user`. The first quarter of the transfer is not measured.
fn native_receive_burst(backend: absd_net::NicBackend) -> usize {
    const TOTAL: usize = 256 * 1024;
    let wire = wire();
    wire.borrow_mut().backend = backend;
    let config = |ip: [u8; 4]| absd_net::Config {
        address: Ipv4Address::from(ip),
        prefix_len: 24,
        gateway: None,
        rx_buffer: 64 * 1024,
        tx_buffer: 64 * 1024,
    };
    let end = |side, mac| End {
        wire: wire.clone(),
        side,
        mac,
    };
    let mut server = NativeStack::open_net_with(
        end(0, SERVER_MAC),
        config(SERVER_IP),
        crate::Secret::from_test_seed(0x0156_0263),
    )
    .unwrap();
    assert_eq!(
        Host::config(&server).rx_buffer,
        backend.rx_burst_frames() * 1460
    );
    assert_eq!(
        server.receive_burst(),
        (backend, backend.rx_burst_frames())
    );
    let mut client = absd_net::Stack::open(end(1, CLIENT_MAC), config(CLIENT_IP)).unwrap();
    let listener = server.listen(SERVER_PORT, 1).unwrap();
    let connection = client.dial(SERVER_IP, SERVER_PORT, CLIENT_PORT);
    let chunk = [0x5au8; 4096];
    let mut out = [0u8; 4096];
    let (mut accepted, mut sent, mut received, mut burst) = (None, 0usize, 0usize, 0usize);
    let started = wire.borrow().now_ms;
    while received < TOTAL {
        assert!(wire.borrow().now_ms - started < 600_000, "stalled at {received}");
        while sent < TOTAL {
            match client.send(connection, &chunk[..(TOTAL - sent).min(chunk.len())]) {
                Ok(n @ 1..) => sent += n,
                _ => break,
            }
        }
        client.poll();
        if received >= TOTAL / 4 {
            let queued = wire.borrow().queues[0]
                .iter()
                .map(|frame| frame.len().saturating_sub(54))
                .sum();
            burst = burst.max(queued);
        }
        server.poll();
        wire.borrow_mut().now_ms += 1;
        if accepted.is_none() {
            accepted = server.accept(listener);
        }
        if let Some(accepted) = accepted {
            while let Ok(n @ 1..) = server.recv(accepted, &mut out) {
                received += n;
            }
        }
    }
    burst
}

fn bulk_download_ticks<S: Service>(server: &mut S, client: &mut absd_net::Stack<End>, wire: &Rc<RefCell<Wire>>) -> u64 {
    const TOTAL: usize = 8 * 1024 * 1024;
    let listener = server.listen(SERVER_PORT, 1).unwrap();
    let connection = client.dial(SERVER_IP, SERVER_PORT, CLIENT_PORT);
    let chunk = [0x5au8; 4096];
    let mut out = [0u8; 8192];
    let (mut accepted, mut sent, mut received) = (None, 0usize, 0usize);
    let started = wire.borrow().now_ms;
    while received < TOTAL {
        assert!(wire.borrow().now_ms - started < 600_000, "stalled at {received}");
        if accepted.is_none() {
            accepted = server.accept(listener);
            if let Some(c) = accepted {
                server.disable_nagle(c).unwrap();
            }
        }
        if let Some(c) = accepted {
            while sent < TOTAL {
                match server.send(c, &chunk[..(TOTAL - sent).min(chunk.len())]) {
                    Ok(n @ 1..) => sent += n,
                    _ => break,
                }
            }
        }
        server.poll();
        client.poll();
        while let Ok(n @ 1..) = client.recv(connection, &mut out) {
            received += n;
        }
        wire.borrow_mut().now_ms += 1;
    }
    wire.borrow().now_ms - started
}

#[test]
fn native_bulk_download_paces_like_the_reference() {
    let config = |ip: [u8; 4]| absd_net::Config {
        address: Ipv4Address::from(ip),
        prefix_len: 24,
        gateway: None,
        rx_buffer: 64 * 1024,
        tx_buffer: 64 * 1024,
    };
    let end = |wire: &Rc<RefCell<Wire>>, side, mac| End { wire: wire.clone(), side, mac };
    let reference_wire = wire();
    let mut reference = absd_net::Stack::open(end(&reference_wire, 0, SERVER_MAC), config(SERVER_IP)).unwrap();
    let mut reference_client = absd_net::Stack::open(end(&reference_wire, 1, CLIENT_MAC), config(CLIENT_IP)).unwrap();
    let reference_ticks = bulk_download_ticks(&mut reference, &mut reference_client, &reference_wire);

    let native_wire = wire();
    let mut native = NativeStack::open_net_with(
        end(&native_wire, 0, SERVER_MAC),
        config(SERVER_IP),
        crate::Secret::from_test_seed(0x0156_0264),
    )
    .unwrap();
    let mut native_client = absd_net::Stack::open(end(&native_wire, 1, CLIENT_MAC), config(CLIENT_IP)).unwrap();
    let native_ticks = bulk_download_ticks(&mut native, &mut native_client, &native_wire);
    std::println!("reference={reference_ticks} native={native_ticks}");
    assert!(native_ticks <= reference_ticks * 5 / 4 + 50, "reference={reference_ticks} native={native_ticks}");
}

/// #263 on this engine: a sshd opened through `open_net` invites no more
/// than the backend's burst. On the RTL8125, the I219 and an unknown
/// backend a bulk sender never has more than one segment in the NIC queue;
/// on the e1000 it has more than one frame and at most eight segments.
/// Before the bound the 64 KiB buffer invited 45 frames into a 32-slot ring.
#[test]
fn open_net_holds_each_peer_to_the_backends_receive_burst() {
    use absd_net::NicBackend;
    for backend in [NicBackend::Rtl8125, NicBackend::I219, NicBackend::Unknown] {
        let burst = native_receive_burst(backend);
        assert!((1..=1460).contains(&burst), "{backend:?}: {burst}");
    }
    let burst = native_receive_burst(NicBackend::E1000);
    assert!(burst > absd_net::FRAME_MAX, "held to one frame: {burst}");
    assert!(burst <= absd_net::RX_BURST_FRAMES * 1460, "burst {burst}");
}

/// The bound is the smaller of the request and the burst, never under the
/// engine's 536-byte floor, and `reconfigure_ipv4` applies it again.
#[test]
fn net_rx_buffer_is_the_request_within_the_burst() {
    use crate::adapter::net_rx_buffer;
    use absd_net::NicBackend;
    assert_eq!(net_rx_buffer(NicBackend::E1000, 65_536), 8 * 1460);
    assert_eq!(net_rx_buffer(NicBackend::VirtioNet, 1 << 20), 8 * 1460);
    assert_eq!(net_rx_buffer(NicBackend::E1000, 8192), 8192);
    assert_eq!(net_rx_buffer(NicBackend::E1000, 100), 536);
    for backend in [NicBackend::Rtl8125, NicBackend::I219, NicBackend::Unknown] {
        assert_eq!(net_rx_buffer(backend, 65_536), 1460, "{backend:?}");
        assert_eq!(net_rx_buffer(backend, 100), 536, "{backend:?}");
    }
    let wire = wire();
    wire.borrow_mut().backend = NicBackend::Rtl8125;
    let mut stack = native_at(&wire, 0, OUR_MAC, OUR_IP);
    let opened = Host::config(&stack);
    assert_eq!(opened.rx_buffer, 16_384, "open_with takes its limits as given");
    assert_eq!(stack.receive_burst(), (NicBackend::Rtl8125, 12));
    stack
        .reconfigure_ipv4(absd_net::Config {
            rx_buffer: 65_536,
            ..opened
        })
        .unwrap();
    assert_eq!(Host::config(&stack).rx_buffer, 1460);
}
