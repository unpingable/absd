//! The production packet policy on the same link seam as the kernel NIC.
use super::*;
use crate::frame_policy::{Filter, SSH_PORT};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    /// The kernel refuses sends for lack of carrier; nothing arrives.
    NoCarrier,
    /// Frames still pass, but `nic_info` is refused.
    ObservationRefused,
}

struct PolicyEnd {
    inner: End,
    policy: Option<RefCell<Filter>>,
    fault: Rc<core::cell::Cell<Option<Fault>>>,
}

impl Link for PolicyEnd {
    fn mac(&self) -> [u8; 6] {
        self.inner.mac()
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        let down = self.fault.get() == Some(Fault::NoCarrier);
        let transmit = |inner: &mut End, frame: &[u8]| {
            if down { Err(NIC_NO_CARRIER) } else { inner.send(frame) }
        };
        match &mut self.policy {
            Some(policy) => policy
                .get_mut()
                .send(self.inner.now_ms(), frame, || transmit(&mut self.inner, frame)),
            None => transmit(&mut self.inner, frame),
        }
    }
    fn receive(
        &mut self,
        buffer: &mut [u8; FRAME_MAX],
        timeout: u64,
    ) -> Result<Option<usize>, i64> {
        let clock = self.inner.wire.clone();
        if self.fault.get() == Some(Fault::NoCarrier) {
            clock.borrow_mut().queues[self.inner.side].clear();
        }
        match &mut self.policy {
            Some(policy) => policy.get_mut().read(
                buffer,
                timeout,
                || clock.borrow().now_ms,
                |buffer, wait| self.inner.receive(buffer, wait),
            ),
            None => self.inner.receive(buffer, timeout),
        }
    }
    fn now_ms(&self) -> u64 {
        self.inner.now_ms()
    }
    fn pause(&self, ms: u64) {
        self.inner.pause(ms);
    }
    // As `NicLink::read`: every observation is shown to the policy.
    fn read(&self) -> Option<LinkReading> {
        let reading = match self.fault.get() {
            None => Some(LinkReading { link_up: true, disabled: false, rx_missed: 0 }),
            Some(Fault::NoCarrier) => Some(LinkReading { link_up: false, disabled: false, rx_missed: 0 }),
            Some(Fault::ObservationRefused) => None,
        };
        if let Some(policy) = &self.policy {
            policy
                .borrow_mut()
                .observe(reading.is_some_and(|reading| reading.link_up && !reading.disabled));
        }
        reading
    }
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        self.inner.fill_entropy(bytes)
    }
}

#[test]
fn real_tcp_arp_and_stream_through_profile_with_default_passthrough_control() {
    let guest_ip = Ipv4Address::from(crate::frame_policy::LOCAL);
    for enabled in [false, true] {
        let (wire, mut owner, mut peer) = filtered_pair(enabled);
        let admitted = owner.listen(SSH_PORT, 2).unwrap();
        let not_in_profile = owner.listen(2222, 2).unwrap();
        let peer_ssh = peer.connect(guest_ip, SSH_PORT, 50001).unwrap();
        let peer_other = peer.connect(guest_ip, 2222, 50002).unwrap();
        let mut ssh = None;
        let mut other = None;
        for _ in 0..1000 {
            peer.poll();
            owner_poll(&mut owner);
            wire.borrow_mut().now_ms += 1;
            ssh = ssh.or_else(|| owner.accept(admitted));
            other = other.or_else(|| owner.accept(not_in_profile));
        }
        let ssh = ssh.expect("admitted listener completes real TCP handshake");
        assert_eq!(other.is_some(), !enabled);
        assert_eq!(peer.state(peer_ssh).unwrap(), TcpState::Established);
        assert_eq!(
            peer.state(peer_other).unwrap() == TcpState::Established,
            !enabled
        );
        assert_eq!(peer.send(peer_ssh, b"private-peer").unwrap(), 12);
        for _ in 0..50 {
            peer.poll();
            owner_poll(&mut owner);
            wire.borrow_mut().now_ms += 1;
        }
        let mut output = [0; 12];
        assert_eq!(owner.recv(ssh, &mut output).unwrap(), 12);
        assert_eq!(&output, b"private-peer");
        if let Some(policy) = &owner.link().policy {
            let observed = policy.borrow().counters();
            assert!(observed.ingress_admitted >= 3);
            assert!(observed.egress_admitted >= 2);
            assert!(observed.ingress_dropped >= 1);
            assert_eq!(observed.egress_dropped, 0);
        }
    }
}

fn owner_poll(owner: &mut Stack<PolicyEnd>) {
    // sshd's watch samples the link on the same loop.
    let _ = owner.link().read();
    owner.poll();
    if let Some(policy) = &owner.link().policy {
        policy
            .borrow_mut()
            .reconcile_ssh(owner.link().now_ms(), |peer, port| {
                owner.tcp_transport(SSH_PORT, peer, port)
            });
    }
}

fn filtered_pair(enabled: bool) -> (Rc<RefCell<Wire>>, Stack<PolicyEnd>, Stack<End>) {
    let mac = [2, 0, 0, 0, 0, 15];
    let (wire, _, peer) = pair(0);
    let owner = Stack::open(
        PolicyEnd {
            inner: End {
                wire: wire.clone(),
                side: 0,
                mac,
            },
            policy: enabled.then(|| RefCell::new(Filter::new(mac))),
            fault: Rc::default(),
        },
        Config::qemu_user(),
    )
    .unwrap();
    (wire, owner, peer)
}

#[test]
fn idle_management_transport_preserves_ordinary_continuation() {
    for enabled in [false, true] {
        let (wire, mut owner, mut peer) = filtered_pair(enabled);
        let listen = owner.listen(SSH_PORT, 2).unwrap();
        let connection = peer
            .connect(
                Ipv4Address::from(crate::frame_policy::LOCAL),
                SSH_PORT,
                39001,
            )
            .unwrap();
        let mut management = None;
        for _ in 0..1000 {
            peer.poll();
            owner_poll(&mut owner);
            wire.borrow_mut().now_ms += 1;
            management = management.or_else(|| owner.accept(listen));
        }
        let management = management.expect("normal established management transport");
        owner.disable_transport_timeout(management).unwrap();
        peer.disable_transport_timeout(connection).unwrap();
        assert_eq!(owner.state(management).unwrap(), TcpState::Established);
        // The real owner polls sockets throughout the idle application interval.
        for _ in 0..121 {
            wire.borrow_mut().now_ms += 1_000;
            owner_poll(&mut owner);
            peer.poll();
        }
        assert_eq!(owner.state(management).unwrap(), TcpState::Established);
        assert_eq!(peer.state(connection).unwrap(), TcpState::Established);
        assert_eq!(peer.send(connection, b"uptime").unwrap(), 6);
        for _ in 0..1000 {
            peer.poll();
            owner_poll(&mut owner);
            wire.borrow_mut().now_ms += 1;
        }
        let mut bytes = [0; 6];
        let count = owner.recv(management, &mut bytes).unwrap();
        std::println!(
            "ordinary established flow filter={enabled} idle_ms=121000 continued_payload_bytes={count}"
        );
        assert_eq!(count, 6);
        assert_eq!(&bytes, b"uptime");
    }
}

#[test]
fn graceful_management_close_returns_listener_capacity() {
    for enabled in [false, true] {
        let (wire, mut owner, mut peer) = filtered_pair(enabled);
        let listen = owner.listen(SSH_PORT, 2).unwrap();
        let baseline = owner.socket_count();
        let mut accepted = 0;
        for round in 0..17 {
            let connection = peer
                .connect(
                    Ipv4Address::from(crate::frame_policy::LOCAL),
                    SSH_PORT,
                    39500 + round,
                )
                .unwrap();
            let mut management = None;
            for _ in 0..250 {
                peer.poll();
                owner_poll(&mut owner);
                wire.borrow_mut().now_ms += 1;
                management = management.or_else(|| owner.accept(listen));
                if management.is_some() && peer.state(connection).unwrap() == TcpState::Established
                {
                    break;
                }
            }
            let Some(management) = management else {
                break;
            };
            accepted += 1;
            peer.close(connection).unwrap();
            for _ in 0..1000 {
                peer.poll();
                owner_poll(&mut owner);
                wire.borrow_mut().now_ms += 1;
                if owner.state(management).is_ok() {
                    let mut bytes = [0; 1];
                    match owner.recv(management, &mut bytes) {
                        Err(NetError::Finished) => owner.close(management).unwrap(),
                        Ok(0) => (),
                        other => panic!("unexpected graceful close result {other:?}"),
                    }
                }
                if owner.socket_count() == baseline && peer.socket_count() == 0 {
                    break;
                }
            }
            assert_eq!(owner.socket_count(), baseline);
            assert_eq!(peer.socket_count(), 0);
        }
        let full = owner
            .link()
            .policy
            .as_ref()
            .map_or(0, |policy| policy.borrow().counters().state_full);
        std::println!(
            "ordinary closed connections filter={enabled} accepted={accepted} state_full={full} elapsed_ms={}",
            wire.borrow().now_ms
        );
        assert_eq!(accepted, 17);
        assert_eq!(full, 0);
    }
}

#[test]
fn close_linger_dispatches_the_reset_through_the_filter() {
    let (wire, mut owner, mut peer) = filtered_pair(true);
    let listener = owner.listen(SSH_PORT, 2).unwrap();
    let address = Ipv4Address::from(crate::frame_policy::LOCAL);
    let peer_socket = peer.connect(address, SSH_PORT, 39003).unwrap();
    let mut connection = None;
    for _ in 0..100 {
        peer.poll();
        owner_poll(&mut owner);
        wire.borrow_mut().now_ms += 1;
        connection = connection.or_else(|| owner.accept(listener));
        if connection.is_some() && peer.state(peer_socket) == Ok(TcpState::Established) {
            break;
        }
    }
    owner
        .close_with_timeout(connection.expect("established owner transport"), 5)
        .unwrap();
    owner_poll(&mut owner); // Dispatch FIN, but leave the peer quiet during the close deadline.
    wire.borrow_mut().now_ms += 6;
    owner_poll(&mut owner); // The close timer queues a reset after NIC dispatch.
    assert_eq!(owner.closing_count(), 1, "pending terminal dispatch");
    owner_poll(&mut owner); // Pending RST must reach the link.
    assert_eq!(owner.closing_count(), 0);
    peer.poll();
    assert_eq!(
        peer.state(peer_socket),
        Ok(TcpState::Closed),
        "peer must receive the pending reset"
    );
}

#[test]
fn established_management_session_continues_after_link_loss_and_recovery() {
    assert_eq!(crate::frame_policy::NO_CARRIER, NIC_NO_CARRIER);
    let guest_ip = Ipv4Address::from(crate::frame_policy::LOCAL);
    for enabled in [false, true] {
        for fault in [Fault::NoCarrier, Fault::ObservationRefused] {
            let (wire, mut owner, mut peer) = filtered_pair(enabled);
            let listen = owner.listen(SSH_PORT, 2).unwrap();
            let connection = peer.connect(guest_ip, SSH_PORT, 39100).unwrap();
            let mut management = None;
            for _ in 0..1000 {
                peer.poll();
                owner_poll(&mut owner);
                wire.borrow_mut().now_ms += 1;
                management = management.or_else(|| owner.accept(listen));
            }
            let management = management.expect("established management transport");
            assert_eq!(peer.state(connection).unwrap(), TcpState::Established);

            owner.link().fault.set(Some(fault));
            // Both sides have bytes in flight when the link fails.
            assert_eq!(owner.send(management, b"held").unwrap(), 4);
            assert_eq!(peer.send(connection, b"during").unwrap(), 6);
            for _ in 0..3_000 {
                peer.poll();
                owner_poll(&mut owner);
                wire.borrow_mut().now_ms += 1;
            }
            assert_eq!(owner.state(management).unwrap(), TcpState::Established);
            if fault == Fault::NoCarrier {
                assert_eq!(peer.recv(connection, &mut [0; 4]).unwrap(), 0, "no carrier, no delivery");
            }

            owner.link().fault.set(None);
            let (mut to_peer, mut to_owner) = (std::vec::Vec::new(), std::vec::Vec::new());
            let mut elapsed = 0;
            while elapsed < 60_000 && (to_peer.len() < 9 || to_owner.len() < 11) {
                if elapsed == 0 {
                    assert_eq!(owner.send(management, b"after").unwrap(), 5);
                    assert_eq!(peer.send(connection, b"again").unwrap(), 5);
                }
                peer.poll();
                owner_poll(&mut owner);
                wire.borrow_mut().now_ms += 1;
                elapsed += 1;
                let mut bytes = [0; 16];
                let count = peer.recv(connection, &mut bytes).unwrap();
                to_peer.extend_from_slice(&bytes[..count]);
                let count = owner.recv(management, &mut bytes).unwrap();
                to_owner.extend_from_slice(&bytes[..count]);
            }
            std::println!(
                "established flow across link loss filter={enabled} fault={fault:?} recovered_after_ms={elapsed}"
            );
            assert_eq!(to_peer, b"heldafter", "filter={enabled} fault={fault:?}");
            assert_eq!(to_owner, b"duringagain", "filter={enabled} fault={fault:?}");
            assert_eq!(owner.state(management).unwrap(), TcpState::Established);
            assert_eq!(peer.state(connection).unwrap(), TcpState::Established);
        }
    }
}
