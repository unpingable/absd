//! Host loop for SSH over the ABSD TCP engine (#156 N2), Linux only.
//!
//! ```text
//! ssh client --TCP(Linux)--> 127.0.0.1:LISTEN  [this process]
//!     client engine (smoltcp `absd_net::Stack`, or the ABSD engine)
//!         == in-memory Ethernet, optional seeded loss/dup/reorder/corrupt ==
//!     server engine: the ABSD engine (`NativeStack`) listening on :22
//! [this process] --TCP(Linux)--> 127.0.0.1:FORWARD (Linux absd-sshd)
//! ```
//!
//! Every SSH byte between client and server crosses one TCP connection of
//! the ABSD engine, accepted and served through `absd_net::serve::Service`
//! exactly as sshd uses it. The two Linux legs are loopback relays.
//!
//! Usage: tcp_bridge --listen PORT --forward PORT [--client-engine smoltcp|absd]
//!        [--loss N] [--duplicate N] [--reorder N] [--corrupt N] (per mille) [--seed S]
//! Prints `TCP BRIDGE READY ...` once listening, and a counter line every
//! five seconds and at exit (`--seconds` elapsed).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::rc::Rc;
use std::time::{Duration, Instant};

use absd_net::serve::Service;
use absd_net::{Link, NetError};
use absd_netstack::Limits;
use absd_netstack::adapter::{Config, NativeStack};

const SERVER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
const CLIENT_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const SERVER_IP: [u8; 4] = [198, 51, 100, 2];
const CLIENT_IP: [u8; 4] = [198, 51, 100, 1];
const SSH_PORT: u16 = 22;

struct Wire {
    queues: [VecDeque<Vec<u8>>; 2],
    start: Instant,
    rng: u64,
    loss: u64,
    duplicate: u64,
    reorder: u64,
    corrupt: u64,
    counts: [u64; 5],
}

impl Wire {
    fn next(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn chance(&mut self, per_mille: u64) -> bool {
        per_mille > 0 && self.next() % 1000 < per_mille
    }
}

struct End {
    wire: Rc<RefCell<Wire>>,
    side: usize,
    mac: [u8; 6],
}

impl Link for End {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    /// The smoltcp reference stack refuses to open without entropy (its ISN
    /// key; patches/smoltcp-0.14-absd-isn.patch). A host link fills a fixed
    /// pattern of its own, as absd-net's test links do.
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = (at as u8).wrapping_mul(29) ^ 0xa5 ^ self.mac[5];
        }
        Ok(())
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        if !(14..=absd_net::FRAME_MAX).contains(&frame.len()) {
            return Err(-22);
        }
        let mut w = self.wire.borrow_mut();
        w.counts[0] += 1;
        let (loss, duplicate, reorder, corrupt) = (w.loss, w.duplicate, w.reorder, w.corrupt);
        if w.chance(loss) {
            w.counts[1] += 1;
            return Ok(());
        }
        let mut frame = frame.to_vec();
        if frame.len() > 54 && w.chance(corrupt) {
            let at = 34 + (w.next() as usize) % (frame.len() - 34);
            frame[at] ^= 1 << (w.next() % 8);
            w.counts[4] += 1;
        }
        let queue = 1 - self.side;
        if w.chance(duplicate) {
            w.queues[queue].push_back(frame.clone());
            w.counts[2] += 1;
        }
        w.queues[queue].push_back(frame);
        if w.queues[queue].len() >= 2 && w.chance(reorder) {
            let n = w.queues[queue].len();
            w.queues[queue].swap(n - 1, n - 2);
            w.counts[3] += 1;
        }
        Ok(())
    }
    fn receive(&mut self, buffer: &mut [u8; absd_net::FRAME_MAX], _timeout: u64) -> Result<Option<usize>, i64> {
        let mut w = self.wire.borrow_mut();
        Ok(w.queues[self.side].pop_front().map(|frame| {
            buffer[..frame.len()].copy_from_slice(&frame);
            frame.len()
        }))
    }
    fn now_ms(&self) -> u64 {
        self.wire.borrow().start.elapsed().as_millis() as u64
    }
    fn pause(&self, _ms: u64) {}
}

/// One relayed SSH connection.
struct Pair<C: Copy, S: Copy> {
    /// The client engine's local port: the server side's remote port.
    port: u16,
    outer: TcpStream,
    client: C,
    server: Option<S>,
    inner: Option<TcpStream>,
    /// Bytes waiting for the next hop, each direction.
    up_to_engine: Vec<u8>,
    up_to_sshd: Vec<u8>,
    down_to_engine: Vec<u8>,
    down_to_client: Vec<u8>,
    outer_eof: bool,
    inner_eof: bool,
    client_closed: bool,
    server_closed: bool,
    done: bool,
}

fn read_some(stream: &mut TcpStream, out: &mut Vec<u8>, eof: &mut bool) -> bool {
    if *eof || out.len() >= 16_384 {
        return false;
    }
    let mut buffer = [0u8; 8192];
    match stream.read(&mut buffer) {
        Ok(0) => {
            *eof = true;
            true
        }
        Ok(n) => {
            out.extend_from_slice(&buffer[..n]);
            true
        }
        Err(e) if e.kind() == ErrorKind::WouldBlock => false,
        Err(_) => {
            *eof = true;
            true
        }
    }
}

fn write_some(stream: &mut TcpStream, data: &mut Vec<u8>) -> bool {
    if data.is_empty() {
        return false;
    }
    match stream.write(data) {
        Ok(n) => {
            data.drain(..n);
            n > 0
        }
        Err(e) if e.kind() == ErrorKind::WouldBlock => false,
        Err(_) => {
            data.clear();
            true
        }
    }
}

fn pump<E: Service>(engine: &mut E, c: E::Connection, out: &mut Vec<u8>, inbound: &mut Vec<u8>) -> (bool, bool) {
    // The reference refuses I/O while the handshake is in progress.
    if matches!(
        engine.state(c),
        Ok(absd_net::TcpState::SynSent | absd_net::TcpState::SynReceived)
    ) {
        return (false, false);
    }
    let mut moved = false;
    let mut finished = false;
    if !out.is_empty() {
        match engine.send(c, out) {
            Ok(n) => {
                out.drain(..n);
                moved |= n > 0;
            }
            Err(_) => finished = true,
        }
    }
    if inbound.len() < 16_384 {
        let mut buffer = [0u8; 4096];
        match engine.recv(c, &mut buffer) {
            Ok(n) => {
                inbound.extend_from_slice(&buffer[..n]);
                moved |= n > 0;
            }
            Err(NetError::Finished) | Err(_) => finished = true,
        }
    }
    (moved, finished)
}

trait Dial: Service {
    fn dial(&mut self, peer: [u8; 4], port: u16, local: u16) -> Result<Self::Connection, NetError>;
    fn fields(&self) -> String;
}

impl Dial for NativeStack<End> {
    fn dial(&mut self, peer: [u8; 4], port: u16, local: u16) -> Result<Self::Connection, NetError> {
        self.connect(peer, port, local)
    }
    fn fields(&self) -> String {
        format!("{:?}", self.tcp_counters())
    }
}

impl Dial for absd_net::Stack<End> {
    fn dial(&mut self, peer: [u8; 4], port: u16, local: u16) -> Result<Self::Connection, NetError> {
        self.connect(absd_net::Ipv4Address::from(peer), port, local)
    }
    fn fields(&self) -> String {
        format!("{:?}", self.stats())
    }
}

fn native(wire: &Rc<RefCell<Wire>>, side: usize, mac: [u8; 6], ip: [u8; 4]) -> NativeStack<End> {
    let limits = Limits {
        tcp_rx_buffer: 65_535,
        tcp_tx_buffer: 65_536,
        ..Limits::standard()
    };
    NativeStack::open_with(
        End { wire: wire.clone(), side, mac },
        Config { address: ip, prefix_len: 24, gateway: None },
        limits,
        absd_netstack::Secret::from_test_seed(0x0156_b41d ^ side as u64),
    )
    .expect("native stack")
}

fn serve<C: Dial>(listen: TcpListener, forward: u16, mut client: C, mut server: NativeStack<End>, wire: Rc<RefCell<Wire>>, seconds: Option<u64>) {
    let listener = Service::listen(&mut server, SSH_PORT, 8).expect("listen");
    let mut pairs: Vec<Pair<C::Connection, absd_netstack::TcpHandle>> = Vec::new();
    let mut next_port = 49_152u16;
    let started = Instant::now();
    let mut relayed = [0u64; 2];
    let mut reported = Instant::now();
    loop {
        if reported.elapsed() >= Duration::from_secs(5) {
            reported = Instant::now();
            report(&wire, relayed, &server, &client);
        }
        if seconds.is_some_and(|s| started.elapsed() >= Duration::from_secs(s)) {
            break;
        }
        let mut moved = client.poll() | server.poll();
        while let Ok((outer, _)) = listen.accept() {
            outer.set_nonblocking(true).unwrap();
            let _ = outer.set_nodelay(true);
            next_port = if next_port == u16::MAX { 49_152 } else { next_port + 1 };
            match client.dial(SERVER_IP, SSH_PORT, next_port) {
                Ok(c) => pairs.push(Pair {
                    port: next_port,
                    outer,
                    client: c,
                    server: None,
                    inner: None,
                    up_to_engine: Vec::new(),
                    up_to_sshd: Vec::new(),
                    down_to_engine: Vec::new(),
                    down_to_client: Vec::new(),
                    outer_eof: false,
                    inner_eof: false,
                    client_closed: false,
                    server_closed: false,
                    done: false,
                }),
                Err(e) => eprintln!("tcp_bridge: dial: {e:?}"),
            }
            moved = true;
        }
        // An accepted engine connection joins the pair whose client port it
        // came from.
        while let Some(s) = Service::accept(&mut server, listener) {
            let _ = server.disable_transport_timeout(s);
            let _ = server.disable_nagle(s);
            let remote = Service::remote(&mut server, s).ok().flatten();
            if let Some(pair) = pairs
                .iter_mut()
                .find(|p| p.server.is_none() && remote == Some((CLIENT_IP, p.port)))
            {
                let inner = TcpStream::connect(("127.0.0.1", forward)).expect("connect sshd");
                inner.set_nonblocking(true).unwrap();
                let _ = inner.set_nodelay(true);
                pair.server = Some(s);
                pair.inner = Some(inner);
            } else {
                let _ = Service::abort(&mut server, s);
            }
            moved = true;
        }
        for p in pairs.iter_mut() {
            // client side: Linux client <-> client engine
            moved |= read_some(&mut p.outer, &mut p.up_to_engine, &mut p.outer_eof);
            if !p.client_closed {
                let before = p.up_to_engine.len();
                let (m, finished) = pump(&mut client, p.client, &mut p.up_to_engine, &mut p.down_to_client);
                relayed[0] += (before - p.up_to_engine.len()) as u64;
                moved |= m;
                if p.outer_eof && p.up_to_engine.is_empty() || finished {
                    let _ = client.close(p.client);
                    p.client_closed = true;
                }
            }
            moved |= write_some(&mut p.outer, &mut p.down_to_client);
            // server side: ABSD engine <-> Linux sshd
            if let (Some(s), Some(inner), false) = (p.server, p.inner.as_mut(), p.server_closed) {
                let before = p.down_to_engine.len();
                let (m, finished) = pump(&mut server, s, &mut p.down_to_engine, &mut p.up_to_sshd);
                relayed[1] += (before - p.down_to_engine.len()) as u64;
                moved |= m;
                moved |= write_some(inner, &mut p.up_to_sshd);
                moved |= read_some(inner, &mut p.down_to_engine, &mut p.inner_eof);
                if (p.inner_eof && p.down_to_engine.is_empty()) || finished {
                    let _ = Service::close(&mut server, s);
                    let _ = inner.shutdown(std::net::Shutdown::Write);
                    p.server_closed = true;
                }
            }
            if p.client_closed && p.down_to_client.is_empty() && !p.done {
                let _ = p.outer.shutdown(std::net::Shutdown::Write);
                p.done = true;
            }
        }
        let before = pairs.len();
        pairs.retain(|p| !(p.done && p.server_closed));
        if pairs.len() != before {
            // A counter line after every finished connection, so the last
            // line covers every connection that ended.
            report(&wire, relayed, &server, &client);
            reported = Instant::now();
        }
        client.poll();
        server.poll();
        if !moved {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    report(&wire, relayed, &server, &client);
}

fn report<C: Dial>(wire: &Rc<RefCell<Wire>>, relayed: [u64; 2], server: &NativeStack<End>, client: &C) {
    let w = wire.borrow();
    println!(
        "TCP BRIDGE COUNTERS frames={} lost={} duplicated={} reordered={} corrupted={} to_server_engine={} \
         from_sshd={} server={:?} server_fields=[{}] client={}",
        w.counts[0], w.counts[1], w.counts[2], w.counts[3], w.counts[4], relayed[0], relayed[1],
        server.tcp_counters(), server.fields(), client.fields()
    );
    let _ = std::io::stdout().flush();
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut listen = 0u16;
    let mut forward = 0u16;
    let mut client_engine = String::from("smoltcp");
    let mut rates = [0u64; 4];
    let mut seed = 0x0156_5eedu64;
    let mut seconds = None;
    while let Some(arg) = args.next() {
        let mut value = || args.next().expect("value");
        match arg.as_str() {
            "--listen" => listen = value().parse().unwrap(),
            "--forward" => forward = value().parse().unwrap(),
            "--client-engine" => client_engine = value(),
            "--loss" => rates[0] = value().parse().unwrap(),
            "--duplicate" => rates[1] = value().parse().unwrap(),
            "--reorder" => rates[2] = value().parse().unwrap(),
            "--corrupt" => rates[3] = value().parse().unwrap(),
            "--seed" => seed = value().parse().unwrap(),
            "--seconds" => seconds = Some(value().parse().unwrap()),
            other => panic!("unknown argument {other}"),
        }
    }
    let wire = Rc::new(RefCell::new(Wire {
        queues: [VecDeque::new(), VecDeque::new()],
        start: Instant::now(),
        rng: seed | 1,
        loss: rates[0],
        duplicate: rates[1],
        reorder: rates[2],
        corrupt: rates[3],
        counts: [0; 5],
    }));
    // Fail closed: an engine name this program does not build is an error,
    // never a silent default.
    if !matches!(client_engine.as_str(), "smoltcp" | "absd") {
        eprintln!("tcp_bridge: unknown --client-engine {client_engine:?} (smoltcp or absd)");
        std::process::exit(2);
    }
    let server = native(&wire, 0, SERVER_MAC, SERVER_IP);
    let socket = TcpListener::bind(("127.0.0.1", listen)).expect("bind");
    socket.set_nonblocking(true).unwrap();
    println!(
        "TCP BRIDGE READY listen={} forward={forward} server=absd-netstack client={client_engine} loss={} duplicate={} reorder={} corrupt={} seed={seed}",
        socket.local_addr().unwrap().port(),
        rates[0], rates[1], rates[2], rates[3]
    );
    let _ = std::io::stdout().flush();
    match client_engine.as_str() {
        "absd" => {
            // READY above names the engine built here.
            let client = native(&wire, 1, CLIENT_MAC, CLIENT_IP);
            serve(socket, forward, client, server, wire, seconds)
        }
        "smoltcp" => {
            let client = absd_net::Stack::open(
                End { wire: wire.clone(), side: 1, mac: CLIENT_MAC },
                absd_net::Config {
                    address: absd_net::Ipv4Address::from(CLIENT_IP),
                    prefix_len: 24,
                    gateway: None,
                    rx_buffer: 64 * 1024,
                    tx_buffer: 64 * 1024,
                },
            )
            .expect("reference stack");
            serve(socket, forward, client, server, wire, seconds)
        }
        _ => unreachable!("validated above"),
    }
}
