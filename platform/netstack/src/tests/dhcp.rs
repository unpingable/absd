//! Exercise the live managed link, plus the old peer during reference replay.
use super::{link::*, support::*};
use crate::adapter::NativeStack;
use absd_net::datagram::{Address, Grant, Service as Datagram};
use absd_net::dhcp::{
    managed::{self, Engine, Refusal},
    routes::CAPACITY,
};
use absd_net::serve::{Host, Service};
#[cfg(absd_reference_tests)]
use super::support::smoltcp_tcp as read_tcp;
use absd_net::{NetError, TcpState};
use std::{cell::RefCell, rc::Rc, vec, vec::Vec};

const ROUTER: [u8; 4] = [192, 0, 2, 1];
const RESOLVER: [u8; 4] = [198, 51, 100, 53];

fn reply(wire: &Rc<RefCell<Wire>>, kind: u8, prefix: u8, via: [u8; 4], routes: &[u8]) {
    reply_with_lease(wire, kind, prefix, via, routes, OUR_IP, RESOLVER);
}

fn reply_with_resolver(
    wire: &Rc<RefCell<Wire>>,
    kind: u8,
    prefix: u8,
    via: [u8; 4],
    routes: &[u8],
    resolver: [u8; 4],
) {
    reply_with_lease(wire, kind, prefix, via, routes, OUR_IP, resolver);
}

fn reply_with_lease(
    wire: &Rc<RefCell<Wire>>,
    kind: u8,
    prefix: u8,
    via: [u8; 4],
    routes: &[u8],
    address: [u8; 4],
    resolver: [u8; 4],
) {
    let mut wire = wire.borrow_mut();
    let sent = wire.captured.last().unwrap();
    assert!(
        sent[282..].windows(2).any(|w| w == [121, 3]),
        "request 121 before 3"
    );
    let mut b = vec![0; 240];
    b[..3].copy_from_slice(&[2, 1, 6]);
    b[4..8].copy_from_slice(&sent[46..50]);
    b[16..20].copy_from_slice(&address);
    b[28..34].copy_from_slice(&OUR_MAC);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend([53, 1, kind, 54, 4]);
    b.extend(PEER_IP);
    b.extend([1, 4]);
    b.extend((u32::MAX << (32 - prefix)).to_be_bytes());
    b.extend([3, 4]);
    b.extend(via);
    b.extend([6, 4]);
    b.extend(resolver);
    b.extend([51, 4, 0, 0, 0, 120]);
    if !routes.is_empty() {
        b.extend([121, routes.len() as u8]);
        b.extend(routes);
    }
    b.push(255);
    wire.queues[0].push_back(udp_frame(OUR_MAC, PEER_MAC, PEER_IP, address, 67, 68, &b));
}

fn exchange(mut stack: impl Engine + Service + Datagram, wire: &Rc<RefCell<Wire>>) {
    for (prefix, via, routes, destination, hop, gateway) in [
        (
            24,
            GATEWAY_IP,
            vec![],
            REMOTE_IP,
            GATEWAY_IP,
            Some(GATEWAY_IP),
        ),
        (24, ROUTER, vec![], REMOTE_IP, ROUTER, Some(ROUTER)),
        (32, ROUTER, vec![], REMOTE_IP, ROUTER, Some(ROUTER)),
        // Explicit direct host followed by default via that host, and
        // a more specific destination reached through a different router.
        (
            32,
            OUR_IP,
            vec![
                32, 192, 0, 2, 1, 0, 0, 0, 0, 0, 192, 0, 2, 1, 24, 203, 0, 113, 192, 0, 2, 2,
            ],
            REMOTE_IP,
            [192, 0, 2, 2],
            Some(ROUTER),
        ),
        (
            32,
            OUR_IP,
            vec![0, 192, 0, 2, 1, 24, 203, 0, 113, 192, 0, 2, 2],
            [10, 2, 3, 4],
            ROUTER,
            Some(ROUTER),
        ),
        (
            24,
            OUR_IP,
            vec![32, 198, 51, 100, 1, 192, 0, 2, 1],
            PEER_IP,
            ROUTER,
            None,
        ),
        (
            32,
            OUR_IP,
            vec![24, 203, 0, 113, 192, 0, 2, 1],
            REMOTE_IP,
            ROUTER,
            None,
        ),
    ] {
        let start = wire.borrow().now_ms;
        assert!(stack.effective_ipv4().is_none());
        stack.drive_dhcp().unwrap();
        reply(wire, 2, prefix, via, &routes);
        stack.poll();
        stack.drive_dhcp().unwrap();
        // Exactly CAPACITY destination entries plus a required /32 overflow.
        let mut full = Vec::new();
        for n in 1..=CAPACITY {
            full.extend([8, n as u8, 192, 0, 2, 1]);
        }
        reply(wire, 5, 32, via, &full);
        stack.poll();
        assert_eq!(stack.refusal(), Some(Refusal::TooManyRoutes));
        assert!(stack.effective_ipv4().is_none());
        reply(wire, 5, prefix, via, &routes);
        stack.poll();
        for delta in (0..=11500).step_by(100) {
            wire.borrow_mut().now_ms = start + delta;
            stack.drive_dhcp().unwrap();
        }
        assert_eq!(stack.refusal(), None);
        let ip = stack.effective_ipv4().unwrap();
        assert_eq!((ip.address, ip.prefix), (OUR_IP, prefix));
        assert_eq!(ip.gateway, gateway);
        let peer = Address {
            ip: destination,
            port: 7000,
        };
        let ep = stack
            .datagram_bind(Grant {
                local_port: 40000,
                peer,
            })
            .unwrap();
        stack.datagram_send(ep, peer, b"lease").unwrap();
        stack.poll();
        {
            let w = wire.borrow();
            let request = w.captured.last().unwrap();
            // The unknown target hardware field can be zero or broadcast.
            assert_eq!(&request[..32], &arp_request(OUR_MAC, OUR_IP, hop)[..32]);
            assert_eq!(&request[38..42], &hop);
        }
        wire.borrow_mut().queues[0].push_back(arp_reply(GATEWAY_MAC, hop));
        wire.borrow_mut().now_ms += 1001;
        stack.poll();
        {
            let w = wire.borrow();
            let packet = w.captured.last().unwrap();
            assert_eq!(&packet[..6], &GATEWAY_MAC);
            assert_eq!(&packet[12..14], &[8, 0]);
            assert_eq!(&packet[30..34], &destination);
            assert_eq!(&packet[42..], b"lease");
        }
        stack.datagram_close(ep).unwrap();
        wire.borrow_mut().now_ms = start + 120000;
        assert_eq!(stack.drive_dhcp().unwrap().phase, managed::Phase::Expired);
        assert!(stack.effective_ipv4().is_none());
        wire.borrow_mut().now_ms += 1001;
    }
}

#[test]
fn native_binding_tracks_acquisition_expiry_and_reacquisition() {
    let wire = wire();
    let mut stack = NativeStack::open_managed_with(
        End {
            wire: wire.clone(),
            side: 0,
            mac: OUR_MAC,
        },
        None,
        crate::Secret::from_test_seed(91),
    )
    .unwrap();
    assert_eq!(
        absd_net::serve::Host::ipv4_binding(&stack),
        absd_net::serve::Ipv4Binding {
            dhcp: true,
            ipv4: None,
            resolver: None,
            generation: 0,
        }
    );
    assert_eq!(stack.ipv4_source(), absd_net::serve::Ipv4Source::Dhcp);
    for generation in [1, 4] {
        let start = wire.borrow().now_ms;
        stack.drive_dhcp().unwrap();
        reply(&wire, 2, 24, ROUTER, &[]);
        stack.poll();
        stack.drive_dhcp().unwrap();
        reply(&wire, 5, 24, ROUTER, &[]);
        stack.poll();
        for delta in (0..=11500).step_by(100) {
            wire.borrow_mut().now_ms = start + delta;
            stack.drive_dhcp().unwrap();
        }
        assert_eq!(
            absd_net::serve::Host::ipv4_binding(&stack),
            absd_net::serve::Ipv4Binding {
                dhcp: true,
                ipv4: Some(absd_net::serve::Ipv4State {
                    address: OUR_IP,
                    prefix: 24,
                    gateway: Some(ROUTER),
                }),
                resolver: Some(RESOLVER),
                generation,
            }
        );
        let managed::Phase::Bound { renew_ms } = stack.drive_dhcp().unwrap().phase else {
            panic!("lease not bound");
        };
        wire.borrow_mut().now_ms = renew_ms;
        stack.drive_dhcp().unwrap();
        let renewed_resolver = [203, 0, 113, 53];
        reply_with_resolver(&wire, 5, 24, ROUTER, &[], renewed_resolver);
        stack.poll();
        stack.drive_dhcp().unwrap();
        assert_eq!(
            absd_net::serve::Host::ipv4_binding(&stack),
            absd_net::serve::Ipv4Binding {
                dhcp: true,
                ipv4: Some(absd_net::serve::Ipv4State {
                    address: OUR_IP,
                    prefix: 24,
                    gateway: Some(ROUTER),
                }),
                resolver: Some(renewed_resolver),
                generation: generation + 1,
            }
        );
        let expiry = stack.drive_dhcp().unwrap().expires_ms;
        wire.borrow_mut().now_ms = expiry;
        stack.drive_dhcp().unwrap();
        assert_eq!(
            absd_net::serve::Host::ipv4_binding(&stack),
            absd_net::serve::Ipv4Binding {
                dhcp: true,
                ipv4: None,
                resolver: None,
                generation: generation + 2,
            }
        );
        wire.borrow_mut().now_ms += 1001;
    }
}

fn handshake<S: Service>(
    stack: &mut S,
    wire: &Rc<RefCell<Wire>>,
    listener: S::Listener,
    address: [u8; 4],
    peer_port: u16,
    sequence: u32,
) -> (S::Connection, u32) {
    wire.borrow_mut().queues[0].push_back(arp_request(PEER_MAC, PEER_IP, address));
    stack.poll();
    wire.borrow_mut().queues[0].push_back(tcp_frame_to(
        address, peer_port, 22, sequence, 0, S, 8192, None, b"",
    ));
    stack.poll();
    let wire_bytes = wire.borrow();
    let response = wire_bytes
        .captured
        .iter()
        .rev()
        .find_map(|frame| read_tcp(frame))
        .unwrap();
    assert!(response.syn);
    assert_eq!(response.source, address);
    assert_eq!(response.destination, PEER_IP);
    drop(wire_bytes);
    wire.borrow_mut().queues[0].push_back(tcp_frame_to(
        address,
        peer_port,
        22,
        sequence + 1,
        response.seq + 1,
        A,
        8192,
        None,
        b"",
    ));
    stack.poll();
    (stack.accept(listener).unwrap(), response.seq + 1)
}

fn acquire_at(
    stack: &mut NativeStack<managed::Managed<End>>,
    wire: &Rc<RefCell<Wire>>,
    address: [u8; 4],
    start: u64,
) {
    wire.borrow_mut().now_ms = start;
    stack.drive_dhcp().unwrap();
    reply_with_lease(wire, 2, 24, ROUTER, &[], address, RESOLVER);
    stack.poll();
    stack.drive_dhcp().unwrap();
    reply_with_lease(wire, 5, 24, ROUTER, &[], address, RESOLVER);
    stack.poll();
    for delta in (0..=11500).step_by(100) {
        wire.borrow_mut().now_ms = start + delta;
        stack.drive_dhcp().unwrap();
    }
    assert_eq!(stack.effective_ipv4().unwrap().address, address);
}

#[test]
fn lease_loss_retires_connections_but_not_the_listener() {
    let wire = wire();
    let mut stack = NativeStack::open_managed_with(
        End {
            wire: wire.clone(),
            side: 0,
            mac: OUR_MAC,
        },
        None,
        crate::Secret::from_test_seed(92),
    )
    .unwrap();
    let start = wire.borrow().now_ms;
    stack.drive_dhcp().unwrap();
    reply(&wire, 2, 24, ROUTER, &[]);
    stack.poll();
    stack.drive_dhcp().unwrap();
    reply(&wire, 5, 24, ROUTER, &[]);
    stack.poll();
    for delta in (0..=11500).step_by(100) {
        wire.borrow_mut().now_ms = start + delta;
        stack.drive_dhcp().unwrap();
    }
    let listener = stack.listen(22, 4).unwrap();
    let (old, _) = handshake(&mut stack, &wire, listener, OUR_IP, 40_000, 100);
    wire.borrow_mut().queues[0].push_back(tcp_frame_to(OUR_IP, 40_001, 22, 200, 0, S, 8192, None, b""));
    stack.poll();
    assert!(stack.engine().tcp().live_count() > 1);

    let expiry = stack.drive_dhcp().unwrap().expires_ms;
    let from = wire.borrow().captured.len();
    wire.borrow_mut().now_ms = expiry;
    stack.drive_dhcp().unwrap();
    assert_eq!(stack.state(old), Ok(TcpState::Closed));
    assert_eq!(stack.send(old, b"x"), Err(NetError::Closed));
    let mut byte = [0];
    assert_eq!(stack.recv(old, &mut byte), Err(NetError::Closed));
    assert_eq!(
        stack.engine().tcp().live_count(),
        0,
        "backlog survived lease loss"
    );

    let replacement = [198, 51, 100, 20];
    let start = wire.borrow().now_ms + 1001;
    wire.borrow_mut().now_ms = start;
    stack.drive_dhcp().unwrap();
    reply_with_lease(&wire, 2, 24, ROUTER, &[], replacement, RESOLVER);
    stack.poll();
    stack.drive_dhcp().unwrap();
    reply_with_lease(&wire, 5, 24, ROUTER, &[], replacement, RESOLVER);
    stack.poll();
    for delta in (0..=11500).step_by(100) {
        wire.borrow_mut().now_ms = start + delta;
        stack.drive_dhcp().unwrap();
    }
    assert_eq!(stack.effective_ipv4().unwrap().address, replacement);
    assert_eq!(stack.engine().tcp().listener_count(), 1);
    assert!(wire.borrow().captured[from..].iter().all(|frame| {
        read_tcp(frame).is_none_or(|packet| packet.dport != 40_000 && packet.dport != 40_001)
    }));

    let (fresh, server_next) = handshake(&mut stack, &wire, listener, replacement, 40_002, 300);
    wire.borrow_mut().queues[0].push_back(tcp_frame_to(
        replacement,
        40_002,
        22,
        301,
        server_next,
        A,
        8192,
        None,
        b"ok",
    ));
    stack.poll();
    let mut bytes = [0; 2];
    assert_eq!(stack.recv(fresh, &mut bytes).unwrap(), 2);
    assert_eq!(&bytes, b"ok");
    wire.borrow_mut().link_up = false;
    stack.drive_dhcp().unwrap();
    assert!(
        stack.state(fresh).is_ok(),
        "carrier loss retired the connection"
    );
    let invalid = absd_net::Config {
        address: [224, 0, 0, 1].into(),
        prefix_len: 24,
        gateway: None,
        rx_buffer: 64 * 1024,
        tx_buffer: 64 * 1024,
    };
    assert_eq!(
        managed::Engine::install(&mut stack, invalid, Default::default(), None),
        Err(absd_net::NetError::Config)
    );
    assert!(stack.state(fresh).is_ok());
    wire.borrow_mut().link_up = true;
    let resumed = wire.borrow().now_ms + 1001;
    acquire_at(&mut stack, &wire, replacement, resumed);
    assert_eq!(stack.state(fresh), Ok(absd_net::TcpState::Established));
    let incompatible_from = wire.borrow().captured.len();
    wire.borrow_mut().link_up = false;
    stack.drive_dhcp().unwrap();
    let incompatible = [198, 51, 100, 30];
    wire.borrow_mut().link_up = true;
    let replaced = wire.borrow().now_ms + 1001;
    acquire_at(&mut stack, &wire, incompatible, replaced);
    assert_eq!(
        stack.state(fresh),
        Ok(absd_net::TcpState::Closed),
        "replacement address retained the old connection"
    );
    assert_eq!(stack.engine().tcp().listener_count(), 1);
    assert!(
        wire.borrow().captured[incompatible_from..]
            .iter()
            .all(|frame| { read_tcp(frame).is_none_or(|packet| packet.dport != 40_002) })
    );
    handshake(&mut stack, &wire, listener, incompatible, 40_003, 400);
}

#[test]
fn offlink_ipv4_managed_engines() {
    let w = wire();
    let end = || End {
        wire: w.clone(),
        side: 0,
        mac: OUR_MAC,
    };
    #[cfg(absd_reference_tests)]
    exchange(managed::open(end(), None).unwrap(), &w);
    exchange(
        NativeStack::open_managed_with(end(), None, crate::Secret::from_test_seed(386)).unwrap(),
        &w,
    );
}

fn arp_frames_since(wire: &Rc<RefCell<Wire>>, n: usize) -> Vec<Vec<u8>> {
    wire.borrow().captured[n..]
        .iter()
        .filter(|f| f[12..14] == [8, 6])
        .cloned()
        .collect()
}

/// Returns (answered router request, answered off-subnet non-router request,
/// arp target used after a poisoning attempt for a route destination).
fn review_probe(
    mut stack: impl Engine + Service + Datagram,
    wire: &Rc<RefCell<Wire>>,
) -> (bool, bool, [u8; 4]) {
    let start = wire.borrow().now_ms;
    stack.drive_dhcp().unwrap();
    // /32 lease, default via ROUTER (off-prefix), plus 203.0.113.0/24 via 192.0.2.2.
    let routes = [0u8, 192, 0, 2, 1, 24, 203, 0, 113, 192, 0, 2, 2];
    reply(wire, 2, 32, OUR_IP, &routes);
    stack.poll();
    stack.drive_dhcp().unwrap();
    reply(wire, 5, 32, OUR_IP, &routes);
    stack.poll();
    for delta in (0..=11500).step_by(100) {
        wire.borrow_mut().now_ms = start + delta;
        stack.drive_dhcp().unwrap();
    }
    assert_eq!(stack.refusal(), None);
    let ip = stack.effective_ipv4().unwrap();
    assert_eq!((ip.prefix, ip.gateway), (32, Some(ROUTER)));
    // 1. The default router asks who-has OUR_IP (as a real router does when
    //    its neighbor entry for us goes stale).
    let n = wire.borrow().captured.len();
    wire.borrow_mut().queues[0].push_back(arp_request(GATEWAY_MAC, ROUTER, OUR_IP));
    stack.poll();
    let answered_router = arp_frames_since(wire, n)
        .iter()
        .any(|f| f[..6] == GATEWAY_MAC && f[21] == 2 && f[28..32] == OUR_IP && f[38..42] == ROUTER);
    // 2. Some off-subnet non-router asks.
    let n = wire.borrow().captured.len();
    wire.borrow_mut().queues[0].push_back(arp_request(PEER_MAC, [203, 0, 113, 50], OUR_IP));
    stack.poll();
    let answered_other = !arp_frames_since(wire, n).is_empty();
    // 3. Poisoning: a reply claiming a route *destination* (203.0.113.7,
    //    covered by the /24 route) at PEER_MAC. A later send to it must
    //    resolve the route's next hop 192.0.2.2, not use PEER_MAC.
    let mut poison = arp_reply(PEER_MAC, REMOTE_IP);
    poison[0..6].copy_from_slice(&OUR_MAC);
    poison[32..38].copy_from_slice(&OUR_MAC);
    poison[38..42].copy_from_slice(&OUR_IP);
    wire.borrow_mut().queues[0].push_back(poison);
    stack.poll();
    let peer = Address {
        ip: REMOTE_IP,
        port: 7000,
    };
    let ep = stack
        .datagram_bind(Grant {
            local_port: 40001,
            peer,
        })
        .unwrap();
    let n = wire.borrow().captured.len();
    stack.datagram_send(ep, peer, b"x").unwrap();
    stack.poll();
    let w = wire.borrow();
    for f in &w.captured[n..] {
        assert_ne!(&f[..6], &PEER_MAC, "frame sent to poisoned MAC");
    }
    let target = w.captured[n..]
        .iter()
        .find(|f| f[12..14] == [8, 6])
        .map(|f| f[38..42].try_into().unwrap())
        .unwrap_or([0; 4]);
    (answered_router, answered_other, target)
}

#[cfg(absd_reference_tests)]
#[test]
fn review_offlink_router_arp_request_smoltcp() {
    let w = wire();
    let end = End {
        wire: w.clone(),
        side: 0,
        mac: OUR_MAC,
    };
    let (router, other, target) = review_probe(managed::open(end, None).unwrap(), &w);
    assert!(!other);
    assert_eq!(target, [192, 0, 2, 2]);
    assert!(
        router,
        "smoltcp does not answer the off-prefix router's ARP request"
    );
}

#[test]
fn review_offlink_router_arp_request_native() {
    let w = wire();
    let end = End {
        wire: w.clone(),
        side: 0,
        mac: OUR_MAC,
    };
    let stack =
        NativeStack::open_managed_with(end, None, crate::Secret::from_test_seed(7)).unwrap();
    let (router, other, target) = review_probe(stack, &w);
    assert!(!other);
    assert_eq!(target, [192, 0, 2, 2]);
    assert!(
        router,
        "native does not answer the off-prefix router's ARP request"
    );
}

mod lease_defense {
    use super::*;
    use absd_net::dhcp::managed::{Phase, Status};
    use absd_net::serve::{Host, Ipv4State};

    // The R3 reviewer's probe-sender case used this MAC and /32 lease.
    const PROBER: [u8; 6] = [2, 0, 0, 0, 0, 0x66];
    const ROUTES: &[u8] = &[0, 192, 0, 2, 1, 24, 203, 0, 113, 192, 0, 2, 2];
    const DEFEND_MS: u64 = 10_000;

    struct Fixture<S> {
        stack: S,
        wire: Rc<RefCell<Wire>>,
    }

    impl<S: Engine + Service> Fixture<S> {
        fn new(open: impl FnOnce(End) -> S) -> Self {
            let wire = wire();
            let stack = open(End {
                wire: wire.clone(),
                side: 0,
                mac: OUR_MAC,
            });
            Self { stack, wire }
        }

        fn start_probing(&mut self) {
            assert!(self.stack.effective_ipv4().is_none());
            assert_eq!(self.stack.drive_dhcp().unwrap().phase, Phase::Acquiring);
            reply(&self.wire, 2, 32, OUR_IP, ROUTES);
            self.stack.poll();
            self.stack.drive_dhcp().unwrap();
            reply(&self.wire, 5, 32, OUR_IP, ROUTES);
            self.stack.poll();
        }

        fn bind(&mut self) -> Status {
            self.start_probing();
            for _ in 0..=115 {
                let status = self.stack.drive_dhcp().unwrap();
                if matches!(status.phase, Phase::Bound { .. }) {
                    self.assert_bound();
                    return status;
                }
                self.advance(100);
            }
            panic!("DHCP fixture did not bind");
        }

        fn assert_bound(&self) {
            assert_eq!(
                self.stack.effective_ipv4(),
                Some(Ipv4State {
                    address: OUR_IP,
                    prefix: 32,
                    gateway: Some(ROUTER),
                }),
                "the DHCP address and route must survive"
            );
            assert_eq!(self.stack.refusal(), None);
        }

        fn advance(&mut self, ms: u64) {
            self.wire.borrow_mut().now_ms += ms;
        }

        fn receive(&mut self, frame: Vec<u8>) -> (Status, Vec<Vec<u8>>) {
            let from = self.wire.borrow().captured.len();
            self.wire.borrow_mut().queues[0].push_back(frame);
            self.stack.poll();
            let status = self.stack.drive_dhcp().unwrap();
            (status, self.wire.borrow().captured[from..].to_vec())
        }

        fn probe(&mut self, bound: Status) {
            let (status, frames) = self.receive(arp_request(PROBER, [0; 4], OUR_IP));
            self.assert_bound();
            assert_eq!(status, bound, "a probe cannot change the lease");
            assert!(
                frames.is_empty()
                    || matches!(frames.as_slice(), [frame] if
                        frame.len() >= 42 && frame[..6] == PROBER && frame[12..14] == [8, 6]
                            && frame[20..22] == [0, 2] && frame[28..32] == OUR_IP
                            && frame[38..42] == [0; 4]),
                "a probe may elicit only a unicast reply, got {frames:?}"
            );
        }

        fn defend(&mut self, claim: Vec<u8>, bound: Status) {
            let (status, frames) = self.receive(claim);
            self.assert_bound();
            assert_eq!(status, bound);
            assert_eq!(
                frames,
                [arp_request(OUR_MAC, OUR_IP, OUR_IP)],
                "expected exactly one broadcast ARP announcement"
            );
        }

        fn decline(&mut self, frame: Vec<u8>) {
            let (status, frames) = self.receive(frame);
            assert_eq!(
                status,
                Status {
                    phase: Phase::Conflict,
                    expires_ms: 0
                }
            );
            assert!(
                self.stack.effective_ipv4().is_none(),
                "lease still installed"
            );
            let [decline] = frames.as_slice() else {
                panic!("expected one DHCPDECLINE, got {frames:?}");
            };
            assert_eq!(decline.get(282..285), Some([53, 1, 4].as_slice()));
            assert_eq!(decline[287..291], OUR_IP);
            assert_eq!(decline[293..297], PEER_IP);
        }
    }

    macro_rules! cases {
        ($engine:ident, $open:expr) => {
            mod $engine {
                use super::*;

                #[test]
                fn single_probe_keeps_lease() {
                    let mut f = Fixture::new($open);
                    let bound = f.bind();
                    f.probe(bound);
                }

                // The R3 reviewer's probe-sender case, replayed as written:
                // bind by stepping the clock to 11.5 s, then inject one broadcast
                // probe. It printed a dropped lease on R3.
                #[test]
                fn reviewer_r3_probe_sender_keeps_lease() {
                    let mut f = Fixture::new($open);
                    let start = f.wire.borrow().now_ms;
                    f.start_probing();
                    for delta in (0..=11_500).step_by(100) {
                        f.wire.borrow_mut().now_ms = start + delta;
                        f.stack.drive_dhcp().unwrap();
                    }
                    f.assert_bound();
                    let bound = f.stack.drive_dhcp().unwrap();
                    // Keeps the lease, and is neither defended nor declined.
                    f.probe(bound);
                }

                #[test]
                fn repeated_probes_keep_lease() {
                    let mut f = Fixture::new($open);
                    let bound = f.bind();
                    for elapsed in [0, 1, 1, DEFEND_MS + 1, 1] {
                        f.advance(elapsed);
                        f.probe(bound);
                    }
                    // Probes must also leave room to defend the first claim.
                    f.defend(arp_reply(PROBER, OUR_IP), bound);
                }

                #[test]
                fn one_claim_defends() {
                    let mut f = Fixture::new($open);
                    let bound = f.bind();
                    let (status, frames) = f.receive(arp_reply(OUR_MAC, OUR_IP));
                    assert_eq!(status, bound);
                    assert!(frames.is_empty(), "our own MAC cannot trigger defense");
                    f.defend(arp_reply(PROBER, OUR_IP), bound);
                }

                #[test]
                fn close_claims_decline_and_restart() {
                    let mut f = Fixture::new($open);
                    let bound = f.bind();
                    f.defend(arp_reply(PROBER, OUR_IP), bound);
                    f.advance(DEFEND_MS - 1);
                    f.probe(bound);
                    f.decline(arp_request(PEER_MAC, OUR_IP, ROUTER));

                    f.advance(DEFEND_MS - 1);
                    assert_eq!(f.stack.drive_dhcp().unwrap().phase, Phase::Conflict);
                    let from = f.wire.borrow().captured.len();
                    f.advance(1);
                    assert_eq!(f.stack.drive_dhcp().unwrap().phase, Phase::Acquiring);
                    let wire = f.wire.borrow();
                    let [discover] = &wire.captured[from..] else {
                        panic!("expected one fresh DHCPDISCOVER");
                    };
                    assert_eq!(discover[282..285], [53, 1, 1]);
                }

                #[test]
                fn spaced_claims_each_defend() {
                    let mut f = Fixture::new($open);
                    let bound = f.bind();
                    f.defend(arp_request(PROBER, OUR_IP, ROUTER), bound);
                    f.advance(DEFEND_MS);
                    f.defend(arp_reply(PROBER, OUR_IP), bound);
                    f.advance(DEFEND_MS + 1);
                    f.defend(arp_reply(PEER_MAC, OUR_IP), bound);
                }

                #[test]
                fn acquisition_probe_and_claim_decline() {
                    for frame in [
                        arp_request(PROBER, [0; 4], OUR_IP),
                        arp_reply(PROBER, OUR_IP),
                    ] {
                        let mut f = Fixture::new($open);
                        f.start_probing();
                        f.decline(frame);
                    }
                }

                #[test]
                fn renewal_preserves_defense_window() {
                    let mut f = Fixture::new($open);
                    let bound = f.bind();
                    let Phase::Bound { renew_ms } = bound.phase else {
                        unreachable!();
                    };
                    let now = f.stack.now_ms();
                    f.advance(renew_ms - now - 1);
                    f.defend(arp_reply(PROBER, OUR_IP), bound);
                    f.advance(1);
                    assert_eq!(f.stack.drive_dhcp().unwrap().phase, Phase::Renewing);
                    reply(&f.wire, 5, 32, OUR_IP, ROUTES);
                    f.stack.poll();
                    let renewed = f.stack.drive_dhcp().unwrap();
                    assert!(renewed.expires_ms > bound.expires_ms);
                    f.decline(arp_reply(PROBER, OUR_IP));
                }

                #[test]
                fn refused_defense_send_keeps_lease_until_second_claim() {
                    let mut f = Fixture::new($open);
                    let bound = f.bind();
                    f.wire.borrow_mut().refuse_send = true;
                    let (status, frames) = f.receive(arp_reply(PROBER, OUR_IP));
                    f.assert_bound();
                    assert_eq!(status, bound);
                    assert!(frames.is_empty());
                    f.wire.borrow_mut().refuse_send = false;
                    f.decline(arp_reply(PROBER, OUR_IP));
                }
            }
        };
    }

    #[cfg(absd_reference_tests)]
    cases!(smoltcp, |end| managed::open(end, None).unwrap());
    cases!(native, |end| NativeStack::open_managed_with(
        end,
        None,
        crate::Secret::from_test_seed(9)
    )
    .unwrap());
}

#[test]
fn native_acquisition_refusals_retry_without_publishing_partial_state() {
    use absd_net::dhcp::ACQUIRE_MS;
    for case in ["silent", "duplicate-kind", "server-mismatch", "missing-ack"] {
        let wire = wire();
        let mut stack = NativeStack::open_managed_with(
            End {
                wire: wire.clone(),
                side: 0,
                mac: OUR_MAC,
            },
            None,
            crate::Secret::from_test_seed(91),
        )
        .unwrap();
        let empty = stack.ipv4_binding();
        let start = wire.borrow().now_ms;
        stack.drive_dhcp().unwrap();
        if case != "silent" {
            reply(&wire, 2, 24, ROUTER, &[]);
            // Change the DHCP payload, then regenerate the UDP checksum.
            {
                let mut w = wire.borrow_mut();
                let frame = w.queues[0].pop_front().unwrap();
                let mut b = frame[42..].to_vec();
                assert_eq!(&b[240..245], &[53, 1, 2, 54, 4]);
                if case == "duplicate-kind" {
                    b.splice(240..240, [53, 1, 2]);
                } else if case == "server-mismatch" {
                    b[248] ^= 1;
                }
                w.queues[0].push_back(udp_frame(OUR_MAC, PEER_MAC, PEER_IP, OUR_IP, 67, 68, &b));
            }
            stack.poll();
        }
        for delta in (0..=ACQUIRE_MS).step_by(100) {
            wire.borrow_mut().now_ms = start + delta;
            assert_eq!(stack.drive_dhcp().unwrap().phase, managed::Phase::Acquiring);
            assert_eq!(stack.ipv4_binding(), empty);
        }
        {
            let w = wire.borrow();
            let minimum = if case == "missing-ack" { 3 } else { 2 };
            assert!(w.captured.len() >= minimum, "{case}");
            for (i, frame) in w.captured.iter().enumerate() {
                let kind = if case == "missing-ack" && i > 0 { 3 } else { 1 };
                assert_eq!(&frame[282..285], &[53, 1, kind], "{case}");
            }
        }
        wire.borrow_mut().now_ms = start + ACQUIRE_MS + 1000;
        stack.drive_dhcp().unwrap();
        assert_eq!(
            &wire.borrow().captured.last().unwrap()[282..285],
            &[53, 1, 1]
        );
        reply(&wire, 2, 24, ROUTER, &[]);
        stack.poll();
        stack.drive_dhcp().unwrap();
        reply(&wire, 5, 24, ROUTER, &[]);
        stack.poll();
        for delta in (0..=11500).step_by(100) {
            wire.borrow_mut().now_ms = start + ACQUIRE_MS + 1000 + delta;
            stack.drive_dhcp().unwrap();
        }
        assert_eq!(stack.ipv4_binding().resolver, Some(RESOLVER), "{case}");
        assert_eq!(stack.ipv4_binding().ipv4.unwrap().address, OUR_IP);
    }
}
