//! The wire probe's own configuration and service code on the host
//! (`crate::services`, which src/bin/netstack_tcp_service_probe.rs runs):
//! every port served to a client, every end counted, and the limits fitting
//! the listeners (a probe that cannot open its ports fails here first).

use std::string::String;
use std::vec::Vec;

use absd_net::NetError;
use absd_net::serve::Service;

use super::link::*;
use super::common::*;
use crate::adapter::{Config, NativeStack};
use crate::services::{self, PORTS, Services};
use crate::{Limits, TcpHandle};

#[test]
fn probe_listeners_fit_its_limits() {
    let limits = services::limits();
    assert!(limits.valid());
    assert!(PORTS.len() <= limits.tcp_listeners, "{} ports, {} listeners", PORTS.len(), limits.tcp_listeners);
    let wire = wire();
    let mut stack = services::open(End { wire: wire.clone(), side: 0, mac: OUR_MAC }, crate::Secret::from_test_seed(1)).unwrap();
    Services::listen(&mut stack).expect("the probe opens every port");
    // And the refusal is named truthfully when a table is full.
    assert_eq!(Service::listen(&mut stack, 5000, 1), Err(NetError::Exhausted));
    assert_eq!(stack.listen6(5000, 1), Err(NetError::Exhausted));
    // The probe's IPv6 configuration is the one the engine accepts.
    assert_eq!(absd_net::ipv6::Service::ipv6_config(&stack), Some(services::config6()));
}

struct Case {
    connection: TcpHandle,
    send: Vec<u8>,
    sent: usize,
    shut: bool,
    received: Vec<u8>,
    done: bool,
}

#[test]
fn probe_services_serve_every_port() {
    let wire = wire();
    let mut server = services::open(End { wire: wire.clone(), side: 0, mac: OUR_MAC }, crate::Secret::from_test_seed(2)).unwrap();
    let mut serving = Services::listen(&mut server).unwrap();
    let mut client = NativeStack::open_with(
        End { wire: wire.clone(), side: 1, mac: PEER_MAC },
        Config { address: PEER_IP, prefix_len: 24, gateway: None },
        Limits { tcp_rx_buffer: 65_535, tcp_tx_buffer: 65_536, ..Limits::standard() },
        crate::Secret::from_test_seed(3),
    )
    .unwrap();
    let echo: Vec<u8> = (0..70_000u32).map(|i| (i * 13) as u8).collect();
    let mut cases: Vec<(u16, Case)> = Vec::new();
    let mut dial = |client: &mut NativeStack<End>, port: u16, local: u16, send: Vec<u8>| {
        let connection = client.connect(OUR_IP, port, local).unwrap();
        cases.push((port, Case { connection, send, sent: 0, shut: false, received: Vec::new(), done: false }));
    };
    dial(&mut client, 7, 50_007, echo.clone());
    dial(&mut client, 9, 50_009, std::vec![0; 70_000]);
    dial(&mut client, 19, 50_019, 100_000u32.to_be_bytes().to_vec());
    dial(&mut client, 13, 50_013, std::vec![1; 10_000]);
    let reset = client.connect(OUR_IP, 7, 50_077).unwrap();
    let mut reset_sent = false;
    let mut lines: Vec<String> = Vec::new();
    for _ in 0..200_000 {
        server.poll();
        serving.step(&mut server, &mut |line| lines.push(line));
        client.poll();
        for (_, case) in cases.iter_mut() {
            let c = case.connection;
            if case.done || Service::state(&mut client, c) == Ok(absd_net::TcpState::SynSent) {
                continue;
            }
            if case.sent < case.send.len() {
                case.sent += Service::send(&mut client, c, &case.send[case.sent..]).unwrap_or(0);
            } else if !case.shut {
                case.shut = client.shutdown_write(c).is_ok();
            }
            let mut buffer = [0u8; 8192];
            loop {
                match Service::recv(&mut client, c, &mut buffer) {
                    Ok(0) => break,
                    Ok(n) => case.received.extend_from_slice(&buffer[..n]),
                    Err(_) => {
                        case.done = true;
                        break;
                    }
                }
            }
        }
        if !reset_sent && Service::state(&mut client, reset) == Ok(absd_net::TcpState::Established) {
            let _ = Service::send(&mut client, reset, b"then a reset");
            client.poll();
            server.poll();
            serving.step(&mut server, &mut |line| lines.push(line));
            Service::abort(&mut client, reset).unwrap();
            reset_sent = true;
        }
        if cases.iter().all(|(_, c)| c.done) && serving.ends.reset == 1 && serving.open_count() == 0 {
            break;
        }
        wire.borrow_mut().now_ms += 1;
    }
    let get = |port| &cases.iter().find(|(p, _)| *p == port).unwrap().1;
    assert_eq!(get(7).received.len(), echo.len(), "echo length; ends {:?} lines {lines:?}", serving.ends);
    assert_eq!(get(7).received, echo, "echo");
    assert!(get(9).received.is_empty() && get(9).done, "discard");
    let source: Vec<u8> = (0..100_000u64).map(services::pattern).collect();
    assert_eq!(get(19).received, source, "source");
    assert_eq!(get(13).received, 10_000u64.to_be_bytes(), "count after half-close");
    assert_eq!(serving.ends, services::Ends { finished: 4, reset: 1, timeout: 0, other: 0 }, "{lines:?}");
    // The stop port ends the run.
    client.connect(OUR_IP, services::STOP_PORT, 50_004).unwrap();
    for _ in 0..200 {
        server.poll();
        serving.step(&mut server, &mut |line| lines.push(line));
        client.poll();
        wire.borrow_mut().now_ms += 1;
    }
    assert!(serving.stopped);
    assert_eq!(lines.len(), 5, "{lines:?}");
}

/// The same probe code over IPv6: the exact configuration `services::open`
/// gives the probe (dual stack), a client at the lab peer's IPv6 address.
#[test]
fn probe_services_serve_every_port_over_ipv6() {
    use absd_net::ipv6::Service as _;
    let wire = wire();
    let mut server = services::open(End { wire: wire.clone(), side: 0, mac: OUR_MAC }, crate::Secret::from_test_seed(4)).unwrap();
    let mut serving = Services::listen(&mut server).unwrap();
    let mut client = NativeStack::open_with(
        End { wire: wire.clone(), side: 1, mac: PEER_MAC },
        Config { address: PEER_IP, prefix_len: 24, gateway: None },
        Limits { tcp_rx_buffer: 65_535, tcp_tx_buffer: 65_536, ..Limits::standard() },
        crate::Secret::from_test_seed(5),
    )
    .unwrap();
    client
        .configure_ipv6(absd_net::ipv6::Config { address: services::PEER6, ..services::config6() })
        .unwrap();
    let mut lines: Vec<String> = Vec::new();
    // Both addresses past DAD.
    for _ in 0..crate::engine::DAD_MS + 10 {
        server.poll();
        client.poll();
        wire.borrow_mut().now_ms += 1;
    }
    let echo: Vec<u8> = (0..70_000u32).map(|i| (i * 11) as u8).collect();
    let mut cases: Vec<(u16, Case)> = Vec::new();
    let mut dial = |client: &mut NativeStack<End>, port: u16, local: u16, send: Vec<u8>| {
        let connection = client.connect6(services::GUEST6, port, local).unwrap();
        cases.push((port, Case { connection, send, sent: 0, shut: false, received: Vec::new(), done: false }));
    };
    dial(&mut client, 7, 50_007, echo.clone());
    dial(&mut client, 9, 50_009, std::vec![0; 70_000]);
    dial(&mut client, 19, 50_019, 100_000u32.to_be_bytes().to_vec());
    dial(&mut client, 13, 50_013, std::vec![1; 10_000]);
    let reset = client.connect6(services::GUEST6, 7, 50_077).unwrap();
    let mut reset_sent = false;
    for _ in 0..200_000 {
        server.poll();
        serving.step(&mut server, &mut |line| lines.push(line));
        client.poll();
        for (_, case) in cases.iter_mut() {
            let c = case.connection;
            if case.done || client.state6(c) == Ok(crate::TcpState::SynSent) {
                continue;
            }
            if case.sent < case.send.len() {
                case.sent += client.send6(c, &case.send[case.sent..]).unwrap_or(0);
            } else if !case.shut {
                case.shut = client.shutdown_write6(c).is_ok();
            }
            let mut buffer = [0u8; 8192];
            loop {
                match client.recv6(c, &mut buffer) {
                    Ok(0) => break,
                    Ok(n) => case.received.extend_from_slice(&buffer[..n]),
                    Err(_) => {
                        case.done = true;
                        break;
                    }
                }
            }
        }
        if !reset_sent && client.state6(reset) == Ok(crate::TcpState::Established) {
            let _ = client.send6(reset, b"then a reset");
            client.poll();
            server.poll();
            serving.step(&mut server, &mut |line| lines.push(line));
            client.abort6(reset).unwrap();
            reset_sent = true;
        }
        if cases.iter().all(|(_, c)| c.done) && serving.ends.reset == 1 && serving.open_count() == 0 {
            break;
        }
        wire.borrow_mut().now_ms += 1;
    }
    let get = |port| &cases.iter().find(|(p, _)| *p == port).unwrap().1;
    assert_eq!(get(7).received, echo, "echo; ends {:?} lines {lines:?}", serving.ends);
    assert!(get(9).received.is_empty() && get(9).done, "discard");
    let source: Vec<u8> = (0..100_000u64).map(services::pattern).collect();
    assert_eq!(get(19).received, source, "source");
    assert_eq!(get(13).received, 10_000u64.to_be_bytes(), "count after half-close");
    let expected = services::Ends { finished: 4, reset: 1, timeout: 0, other: 0 };
    assert_eq!((serving.ends, serving.ends6), (expected, expected), "{lines:?}");
    assert!(lines.iter().all(|line| line.contains("family=V6")), "{lines:?}");
    // The segments really were IPv6 (no IPv4 TCP on the wire).
    let captured = wire.borrow().captured.clone();
    assert!(captured.iter().any(|f| f[12..14] == [0x86, 0xdd] && f[20] == 6));
    assert!(!captured.iter().any(|f| f[12..14] == [0x08, 0x00] && f[23] == 6));
    // The stop port over IPv6 ends the run.
    client.connect6(services::GUEST6, services::STOP_PORT, 50_004).unwrap();
    for _ in 0..200 {
        server.poll();
        serving.step(&mut server, &mut |line| lines.push(line));
        client.poll();
        wire.borrow_mut().now_ms += 1;
    }
    assert!(serving.stopped);
    // Only the stop connection is still closing (its client never closes).
    assert_eq!(Services::closing(&server), 1);
}

#[test]
fn probe_udp6_echo_answers_only_its_granted_peer() {
    use absd_net::ipv6::{self, Service as _};
    let wire = wire();
    let mut server = services::open(End { wire: wire.clone(), side: 0, mac: OUR_MAC }, crate::Secret::from_test_seed(6)).unwrap();
    let mut echo = services::Udp6Echo::grant(&mut server).unwrap();
    let mut client = NativeStack::open_with(
        End { wire: wire.clone(), side: 1, mac: PEER_MAC },
        Config { address: PEER_IP, prefix_len: 24, gateway: None },
        Limits::standard(),
        crate::Secret::from_test_seed(7),
    )
    .unwrap();
    client.configure_ipv6(ipv6::Config { address: services::PEER6, ..services::config6() }).unwrap();
    let guest = ipv6::Address { ip: services::GUEST6, port: services::UDP6_PORT, scope: services::SCOPE6 };
    let granted = client.ipv6_bind(ipv6::Grant { local_port: services::UDP6_PEER_PORT, peer: guest }).unwrap();
    let wrong = client.ipv6_bind(ipv6::Grant { local_port: services::UDP6_PEER_PORT + 1, peer: guest }).unwrap();
    let run = |server: &mut NativeStack<End>, client: &mut NativeStack<End>, echo: &mut services::Udp6Echo, ms| {
        for _ in 0..ms {
            server.poll();
            echo.step(server);
            client.poll();
            wire.borrow_mut().now_ms += 1;
        }
    };
    run(&mut server, &mut client, &mut echo, crate::engine::DAD_MS + 10);
    let sizes = [1usize, 2, 100, 512, 1000, 1231, ipv6::MAX_DATAGRAM];
    let mut total = 0;
    for (i, &size) in sizes.iter().enumerate() {
        let payload: Vec<u8> = (0..size).map(|j| (i * 31 + j * 7) as u8).collect();
        client.ipv6_send(granted, guest, &payload).unwrap();
        run(&mut server, &mut client, &mut echo, 5);
        let mut buffer = [0u8; ipv6::MAX_DATAGRAM];
        assert_eq!(client.ipv6_receive(granted, &mut buffer), Ok((size, guest)), "size {size}");
        assert_eq!(&buffer[..size], payload.as_slice());
        total += size as u64;
    }
    // Another peer port: the guest's grant refuses it, nothing comes back.
    client.ipv6_send(wrong, guest, b"wrong port").unwrap();
    run(&mut server, &mut client, &mut echo, 20);
    let mut buffer = [0u8; 64];
    assert_eq!(client.ipv6_receive(wrong, &mut buffer), Err(ipv6::Error::Again));
    assert_eq!(
        (echo.received, echo.echoed, echo.bytes, echo.errors),
        (sizes.len() as u64, sizes.len() as u64, total, 0)
    );
    // Only IPv6 UDP carried it.
    let captured = wire.borrow().captured.clone();
    assert!(captured.iter().any(|f| f[12..14] == [0x86, 0xdd] && f[20] == 17));
    assert!(!captured.iter().any(|f| f[12..14] == [0x08, 0x00] && f[23] == 17));
}

#[test]
fn local_echo_shares_the_owner_and_retires_only_its_request() {
    use absd_net::serve::{EchoStatus::*, Host, LocalEcho::*};
    let wire = wire();
    let mut server = services::open(End { wire: wire.clone(), side: 0, mac: OUR_MAC }, crate::Secret::from_test_seed(2)).unwrap();
    let mut client = NativeStack::open_with(
        End { wire: wire.clone(), side: 1, mac: PEER_MAC },
        Config { address: PEER_IP, prefix_len: 24, gateway: Some(GATEWAY_IP) },
        Limits::standard(),
        crate::Secret::from_test_seed(3),
    ).unwrap();
    let start = |id| Start { id, peer: OUR_IP, until: 500 };
    assert_eq!(client.local_echo(Start {id:1,peer:REMOTE_IP,until:500}),Unavailable);
    assert_eq!(client.local_echo(start(1)),Pending);
    assert_eq!(client.local_echo(start(2)),Unavailable);
    assert_eq!(client.local_echo(Cancel(2)),Unavailable);
    assert_eq!(client.local_echo(Observe(1)),Pending);
    assert_eq!(client.local_echo(Cancel(1)),Unavailable);
    assert_eq!(client.engine().arp_queued(),0);
    for _ in 0..4 {client.poll();server.poll();}
    assert_eq!(client.local_echo(start(2)),Pending);
    for _ in 0..4 {client.poll();server.poll();}
    assert_eq!(client.local_echo(Observe(2)),Reply(0));
    assert_eq!(client.local_echo(Observe(2)),Unavailable);
    assert_eq!(client.local_echo(start(3)),Pending);
    wire.borrow_mut().now_ms=500;
    client.poll();
    assert_eq!(client.local_echo(Observe(3)),NoReply);
    assert_eq!(client.engine().tx_queued(),0);
}
