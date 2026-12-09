//! Native accept path over real TCP stacks; all SYNs precede admission.
use super::*;
use absd_net::serve::{Host, Service};
use absd_net::{Link, Stack};
use absd_netstack::adapter::NativeStack;
use crate::conn::{ServerRunner, preauth_source_has_room};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

#[derive(Default)]
struct Wire {
    queues: [VecDeque<Vec<u8>>; 2],
    now: u64,
}
struct End(Rc<RefCell<Wire>>, usize);
impl Link for End {
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, self.1 as u8 + 1]
    }
    // The production setting on the default NIC: the full receive burst.
    fn backend(&self) -> absd_net::NicBackend {
        absd_net::NicBackend::E1000
    }
    fn now_ms(&self) -> u64 {
        self.0.borrow().now
    }
    fn pause(&self, ms: u64) {
        self.0.borrow_mut().now += ms;
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.0.borrow_mut().queues[1 - self.1].push_back(frame.to_vec());
        Ok(())
    }
    fn receive(
        &mut self,
        out: &mut [u8; absd_net::FRAME_MAX],
        _: u64,
    ) -> Result<Option<usize>, i64> {
        Ok(self.0.borrow_mut().queues[self.1].pop_front().map(|frame| {
            out[..frame.len()].copy_from_slice(&frame);
            frame.len()
        }))
    }
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        // PREDICTABLE: this host test link has no entropy source.
        bytes.fill(0x5a);
        Ok(())
    }
}
/// Admission runs on either engine as the server; the client is always the
/// smoltcp reference.
fn stack(end: End, config: absd_net::Config) -> Stack<End> {
    Stack::open(end, config).unwrap()
}
fn native(end: End, config: absd_net::Config) -> NativeStack<End> {
    NativeStack::open_net_with(end, config, absd_netstack::Secret::from_test_seed(0x0156)).unwrap()
}
fn step<S: Service>(wire: &Rc<RefCell<Wire>>, server: &mut S, client: &mut Stack<End>) {
    server.poll();
    client.poll();
    wire.borrow_mut().now += 1;
}
fn banner<S: Service>(server: &mut S, tcp: S::Connection) {
    let mut runner = ServerRunner::new_server_owned();
    drop(runner.progress().unwrap());
    let output = runner.output_buf();
    assert!(output.starts_with(b"SSH-2.0-"));
    assert_eq!(server.send(tcp, output).unwrap(), output.len());
}

#[test]
fn concurrent_clients_get_banner_or_explicit_source_refusal_and_capacity_recovers() {
    concurrent_clients(stack);
}

#[test]
fn concurrent_clients_on_the_absd_engine() {
    concurrent_clients(native);
}

fn concurrent_clients<S: Service + Host>(open: fn(End, absd_net::Config) -> S) {
    assert_eq!(PREAUTH_PER_SOURCE, 2, "preserve the documented source cap");
    for n in [
        PREAUTH_PER_SOURCE,
        crate::etc::Sshd::DEFAULT.max_connections,
    ] {
        let wire = Rc::new(RefCell::new(Wire::default()));
        let config = |last| absd_net::Config {
            address: Ipv4Address::new(10, 0, 2, last),
            prefix_len: 24,
            gateway: None,
            rx_buffer: 8192,
            tx_buffer: 8192,
        };
        let mut server = open(End(wire.clone(), 0), config(15));
        let mut client = Stack::open(End(wire.clone(), 1), config(2)).unwrap();
        let listener = server.listen(22, n).unwrap();
        let baseline = server.socket_count();
        let clients: Vec<_> = (0..n)
            .map(|i| {
                client
                    .connect(Ipv4Address::new(10, 0, 2, 15), 22, 40000 + i as u16)
                    .unwrap()
            })
            .collect();
        let mut accepted = Vec::new();
        let mut refusals = 0;
        // Complete all handshakes before servicing any of them.
        for _ in 0..100 {
            step(&wire, &mut server, &mut client);
        }
        while let Some((tcp, (source, _))) = accept(&mut server, listener, |peer| {
            let allowed = peer.is_some_and(|(source, _)| {
                preauth_source_has_room(
                    &source,
                    accepted.iter().map(|(_, source)| (source, false)),
                    PREAUTH_PER_SOURCE,
                )
            });
            if !allowed {
                refusals += 1;
            }
            allowed
        }) {
            accepted.push((tcp, source));
            banner(&mut server, tcp);
        }
        assert_eq!(accepted.len(), PREAUTH_PER_SOURCE);
        assert_eq!(refusals, n - PREAUTH_PER_SOURCE);
        let mut responses = vec![Vec::new(); n];
        let mut finished = vec![false; n];
        for _ in 0..100 {
            step(&wire, &mut server, &mut client);
            for (i, tcp) in clients.iter().enumerate() {
                let mut bytes = [0; 1024];
                match client.recv(*tcp, &mut bytes) {
                    Ok(count) => responses[i].extend_from_slice(&bytes[..count]),
                    Err(absd_net::NetError::Finished) => finished[i] = true,
                    Err(e) => panic!("client {i} lost its banner: {e:?}"),
                }
            }
        }
        for response in &responses {
            assert!(response.starts_with(b"SSH-2.0-"), "{response:?}");
        }
        assert_eq!(finished.iter().filter(|v| **v).count(), refusals);
        if refusals > 0 {
            let refused = responses
                .iter()
                .zip(&finished)
                .find(|(_, done)| **done)
                .unwrap()
                .0;
            // Stock OpenSSH must show the reason without -v. A packet-shaped
            // byte assertion alone could falsely pass on a malformed message.
            openssh_reports_refusal(refused.clone());
        }
        let (closed, _) = accepted.remove(0);
        server.close(closed).unwrap();
        for _ in 0..100 {
            step(&wire, &mut server, &mut client);
        }
        let replacement = client
            .connect(Ipv4Address::new(10, 0, 2, 15), 22, 41000)
            .unwrap();
        for _ in 0..100 {
            step(&wire, &mut server, &mut client);
        }
        let (tcp, peer) = accept(&mut server, listener, |peer| {
            peer.is_some_and(|(source, _)| {
                preauth_source_has_room(
                    &source,
                    accepted.iter().map(|(_, source)| (source, false)),
                    PREAUTH_PER_SOURCE,
                )
            })
        })
        .expect("source capacity must be reusable after close");
        accepted.push((tcp, peer.0));
        banner(&mut server, tcp);
        for _ in 0..100 {
            step(&wire, &mut server, &mut client);
        }
        let mut bytes = [0; 1024];
        let len = client.recv(replacement, &mut bytes).unwrap();
        assert!(bytes[..len].starts_with(b"SSH-2.0-Sunset"));
        for (tcp, _) in accepted {
            server.close(tcp).unwrap();
        }
        for tcp in clients.into_iter().chain([replacement]) {
            client.close(tcp).unwrap();
        }
        for _ in 0..100 {
            step(&wire, &mut server, &mut client);
        }
        wire.borrow_mut().now += 31_000;
        for _ in 0..100 {
            step(&wire, &mut server, &mut client);
        }
        assert_eq!(
            server.socket_count(),
            baseline,
            "refusals must release transport sockets"
        );
        assert_eq!(server.closing_count(), 0);
    }
}
#[test]
fn refused_peer_never_acks_releases_socket_after_two_seconds() {
    refused_peer_releases_socket(stack, false);
    refused_peer_releases_socket(native, false);
}

#[test]
fn refused_peer_acks_without_fin_releases_socket_after_two_seconds() {
    refused_peer_releases_socket(stack, true);
    refused_peer_releases_socket(native, true);
}

fn refused_peer_releases_socket<S: Service + Host>(open: fn(End, absd_net::Config) -> S, ack_reply: bool) {
    let wire = Rc::new(RefCell::new(Wire::default()));
    // Match native sshd's 64 KiB RX + 64 KiB TX allocation per socket.
    let mut config = absd_net::Config::qemu_user();
    let mut server = open(End(wire.clone(), 0), config);
    config.address = Ipv4Address::new(10, 0, 2, 2);
    let mut client = Stack::open(End(wire.clone(), 1), config).unwrap();
    let listener = server.listen(22, 1).unwrap();
    let baseline = server.socket_count();
    let tcp = client
        .connect(Ipv4Address::new(10, 0, 2, 15), 22, 42000)
        .unwrap();
    for _ in 0..100 {
        step(&wire, &mut server, &mut client);
    }
    let mut refused = 0;
    assert!(
        accept(&mut server, listener, |_| {
            refused += 1;
            false
        })
        .is_none()
    );
    assert_eq!(refused, 1, "a completed handshake must reach admission");
    let closed_at = wire.borrow().now;
    assert_eq!(server.closing_count(), 1);
    assert_eq!(server.socket_count(), baseline + 1);
    server.poll(); // emit the queued reply and FIN
    assert!(!wire.borrow().queues[1].is_empty());
    if ack_reply {
        for _ in 0..10 {
            client.poll();
            server.poll();
        }
        let mut response = [0; 1024];
        let n = client.recv(tcp, &mut response).unwrap();
        assert!(response[..n].starts_with(b"SSH-2.0-ABSD\r\n"));
        assert!(
            response[..n]
                .windows(63)
                .any(|part| part
                    == b"Too many unauthenticated connections from this source (limit 2)")
        );
        // Do not close: the peer ACKs but never sends its FIN.
    }
    // Otherwise the peer never polls after the handshake: no reply ACKs.
    // Drop all server traffic so no late peer cooperation can free it.
    wire.borrow_mut().queues[1].clear();
    wire.borrow_mut().now = closed_at + 1_999;
    server.poll();
    server.poll();
    assert_eq!(
        server.closing_count(),
        1,
        "allow time for the reply to drain"
    );
    assert_eq!(server.socket_count(), baseline + 1);
    wire.borrow_mut().queues[1].clear();
    wire.borrow_mut().now = closed_at + 2_000;
    server.poll(); // deadline abort
    server.poll(); // dispatch RST, then release
    assert_eq!(
        server.closing_count(),
        0,
        "refusal must not await peer close"
    );
    assert_eq!(server.socket_count(), baseline, "release both TCP buffers");
    // Ethernet / IPv4 / TCP: the closing socket must send RST before removal.
    assert!(
        wire.borrow().queues[1].iter().any(|frame| {
            frame.get(12..14) == Some(&[0x08, 0x00])
                && frame.get(23) == Some(&6)
                && frame.get(14).is_some_and(|ip| {
                    let tcp = 14 + usize::from(ip & 0x0f) * 4;
                    frame.get(tcp + 13).is_some_and(|flags| flags & 4 != 0)
                })
        }),
        "deadline must reset the refused peer before releasing the socket"
    );
}

fn openssh_reports_refusal(bytes: Vec<u8>) {
    openssh_reports_description(
        bytes,
        "Too many unauthenticated connections from this source (limit 2)",
    );
}

fn openssh_reports_description(bytes: Vec<u8>, expected: &str) {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        process::Command,
        time::Duration,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let worker = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut sock = loop {
            match listener.accept() {
                Ok((sock, _)) => break sock,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(e) => panic!("OpenSSH never connected: {e}"),
            }
        };
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.write_all(&bytes).unwrap();
        sock.shutdown(std::net::Shutdown::Write).unwrap();
        let mut discard = [0; 4096];
        while sock.read(&mut discard).is_ok_and(|n| n > 0) {}
    });
    let output = Command::new("/usr/bin/ssh")
        .args([
            "-F",
            "/dev/null",
            "-oBatchMode=yes",
            "-oConnectTimeout=3",
            "-p",
            &port.to_string(),
            "127.0.0.1",
        ])
        .output()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(output.status.code(), Some(255));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(expected),
        "{stderr}"
    );
}


#[test]
fn global_saturation_is_readable_and_does_not_disturb_existing_connections() {
    global_saturation(stack);
}

#[test]
fn global_saturation_on_the_absd_engine() {
    global_saturation(native);
}

fn global_saturation<S: Service + Host>(open: fn(End, absd_net::Config) -> S) {
    let wire = Rc::new(RefCell::new(Wire::default()));
    let config = |last| absd_net::Config {
        address: Ipv4Address::new(10, 0, 2, last),
        prefix_len: 24,
        gateway: None,
        rx_buffer: 8192,
        tx_buffer: 8192,
    };
    let mut server = open(End(wire.clone(), 0), config(15));
    let mut client = Stack::open(End(wire.clone(), 1), config(2)).unwrap();
    let listener = server.listen(22, 4).unwrap();
    let clients: Vec<_> = (0..4)
        .map(|n| {
            client
                .connect(Ipv4Address::new(10, 0, 2, 15), 22, 41000 + n)
                .unwrap()
        })
        .collect();
    for _ in 0..100 {
        step(&wire, &mut server, &mut client);
    }
    let existing: Vec<_> = (0..4).map(|_| server.accept(listener).unwrap()).collect();
    let extra = client
        .connect(Ipv4Address::new(10, 0, 2, 15), 22, 42000)
        .unwrap();
    for _ in 0..100 {
        step(&wire, &mut server, &mut client);
    }
    let mut reports = 0;
    refuse_global(&mut server, listener, 4, |_| reports += 1);
    assert_eq!(reports, 1);
    let mut response = Vec::new();
    for _ in 0..100 {
        step(&wire, &mut server, &mut client);
        let mut bytes = [0; 1024];
        if let Ok(n) = client.recv(extra, &mut bytes) {
            response.extend_from_slice(&bytes[..n]);
        }
    }
    assert!(
        response.starts_with(b"SSH-2.0-ABSD\r\n"),
        "no readable global refusal: {response:?}"
    );
    let packet = &response[b"SSH-2.0-ABSD\r\n".len()..];
    assert_eq!(packet[5], 1, "SSH_MSG_DISCONNECT");
    assert_eq!(u32::from_be_bytes(packet[6..10].try_into().unwrap()), 12);
    let len = u32::from_be_bytes(packet[10..14].try_into().unwrap()) as usize;
    let message = std::str::from_utf8(&packet[14..14 + len]).unwrap();
    assert_eq!(
        message,
        "Too many SSH connections (limit 4); close an existing session and retry"
    );
    assert_eq!(server.closing_count(), 1);
    let waiting = client
        .connect(Ipv4Address::new(10, 0, 2, 15), 22, 42001)
        .unwrap();
    for _ in 0..100 {
        step(&wire, &mut server, &mut client);
    }
    let retained = server.socket_count();
    for _ in 0..10 {
        refuse_global(&mut server, listener, 4, |_| {
            panic!("another refusal while closing")
        });
        assert_eq!(server.socket_count(), retained);
    }
    // The first peer ACKs bytes but never sends FIN. Its deadline must still
    // release the retained refusal and let the next queued peer get a reason.
    wire.borrow_mut().now += 2_001;
    server.poll();
    server.poll();
    assert_eq!(server.closing_count(), 0);
    refuse_global(&mut server, listener, 4, |_| reports += 1);
    assert_eq!(reports, 2);
    let mut next_response = Vec::new();
    for _ in 0..100 {
        step(&wire, &mut server, &mut client);
        let mut bytes = [0; 1024];
        if let Ok(n) = client.recv(waiting, &mut bytes) {
            next_response.extend_from_slice(&bytes[..n]);
        }
    }
    assert!(
        next_response
            .windows(message.len())
            .any(|part| part == message.as_bytes())
    );
    for &tcp in &existing {
        server.send(tcp, b"still-live").unwrap();
    }
    for _ in 0..100 {
        step(&wire, &mut server, &mut client);
    }
    for tcp in clients {
        let mut bytes = [0; 32];
        let n = client.recv(tcp, &mut bytes).unwrap();
        assert_eq!(&bytes[..n], b"still-live");
    }
    openssh_reports_description(response, "Too many SSH connections (limit 4)");
}
