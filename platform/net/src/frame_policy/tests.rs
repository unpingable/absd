use super::*;

const PEER: [u8; 4] = [10, 0, 2, 7];
const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
const PEER_MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x57];

fn v4<const N: usize>(
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    payload: [u8; N],
) -> [u8; 320] {
    let mut frame = [0; 320];
    let (from, to) = if source == LOCAL {
        (GUEST_MAC, PEER_MAC)
    } else {
        (PEER_MAC, GUEST_MAC)
    };
    frame[..6].copy_from_slice(&to);
    frame[6..12].copy_from_slice(&from);
    frame[12..14].copy_from_slice(&[8, 0]);
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&(20 + N as u16).to_be_bytes());
    frame[22] = 64;
    frame[23] = protocol;
    frame[26..30].copy_from_slice(&source);
    frame[30..34].copy_from_slice(&destination);
    frame[34..34 + N].copy_from_slice(&payload);
    frame
}

fn tcp(source: [u8; 4], destination: [u8; 4], from: u16, to: u16, flags: u8) -> [u8; 320] {
    let mut segment = [0; 20];
    segment[..2].copy_from_slice(&from.to_be_bytes());
    segment[2..4].copy_from_slice(&to.to_be_bytes());
    segment[12] = 5 << 4;
    segment[13] = flags;
    v4(source, destination, 6, segment)
}

fn udp(source: [u8; 4], destination: [u8; 4], from: u16, to: u16) -> [u8; 320] {
    let mut datagram = [0; 12];
    datagram[..2].copy_from_slice(&from.to_be_bytes());
    datagram[2..4].copy_from_slice(&to.to_be_bytes());
    datagram[4..6].copy_from_slice(&12u16.to_be_bytes());
    v4(source, destination, 17, datagram)
}

#[test]
fn admitted_ssh_has_exact_bounded_return_state() {
    let mut filter = Filter::new(GUEST_MAC);
    let syn = tcp(PEER, LOCAL, 50000, 22, SYN);
    let other = tcp(PEER, LOCAL, 50001, 23, SYN);
    let ack = tcp(PEER, LOCAL, 50000, 22, ACK);
    let syn_ack = tcp(LOCAL, PEER, 22, 50000, SYN | ACK);
    assert!(!filter.receive(0, &other));
    assert!(!filter.receive(0, &ack));
    assert!(filter.receive(0, &syn));
    assert!(!filter.receive(0, &ack));
    assert_eq!(filter.send(1, &syn_ack, || Err(-5)), Err(-5));
    assert!(!filter.receive(1, &ack));
    // The refused send ended the pending handshake: the reply is not sent
    // again until the peer's SYN is.
    assert_eq!(filter.send(2, &syn_ack, || panic!("no pending handshake")), Ok(()));
    assert!(filter.receive(2, &syn));
    assert_eq!(filter.send(2, &syn_ack, || Ok(())), Ok(()));
    assert!(filter.receive(3, &ack));
    assert!(!filter.receive(3, &tcp(PEER, LOCAL, 50001, 22, ACK)));
    assert!(!filter.receive(2 + TCP_IDLE_MS, &ack));
    assert_eq!(filter.counters().ingress_dropped, 6);
}

#[test]
fn dns_is_admitted_only_after_successful_private_egress() {
    let mut filter = Filter::new(GUEST_MAC);
    let query = udp(LOCAL, DNS, 54000, 53);
    let reply = udp(DNS, LOCAL, 53, 54000);
    let mut sends = 0;
    assert!(!filter.receive(0, &reply));
    assert_eq!(
        filter.send(0, &udp(LOCAL, PEER, 54000, 53), || {
            sends += 1;
            Ok(())
        }),
        Ok(())
    );
    assert_eq!(sends, 0);
    assert!(!filter.receive(0, &reply));
    assert_eq!(filter.send(1, &query, || Ok(())), Ok(()));
    assert!(filter.receive(1, &reply));
    assert!(!filter.receive(1, &udp(DNS, LOCAL, 53, 54001)));
    assert!(!filter.receive(1 + UDP_IDLE_MS, &reply));
    assert_eq!(filter.counters().egress_dropped, 1);
}

#[test]
fn required_arp_bootstrap_nd_and_pmtu_are_admitted() {
    let mut filter = Filter::new(GUEST_MAC);
    let mut arp = [0; 42];
    arp[..6].copy_from_slice(&[255; 6]);
    arp[6..12].copy_from_slice(&PEER_MAC);
    arp[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    arp[22..28].copy_from_slice(&PEER_MAC);
    arp[28..32].copy_from_slice(&PEER);
    arp[38..42].copy_from_slice(&LOCAL);
    assert!(filter.receive(0, &arp));

    let mut bootp = [0; 248];
    bootp[..8].copy_from_slice(&[1, 1, 6, 0, 0x12, 0x34, 0x56, 0x78]);
    bootp[28..34].copy_from_slice(&GUEST_MAC);
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
    let mut request = v4([0; 4], BROADCAST, 17, {
        // UDP header wraps the complete BOOTP message.
        let mut bytes = [0u8; 256];
        bytes[..8].copy_from_slice(&[0, 68, 0, 67, 1, 0, 0, 0]);
        bytes[8..].copy_from_slice(&bootp);
        bytes
    });
    request[..6].copy_from_slice(&[255; 6]);
    request[6..12].copy_from_slice(&GUEST_MAC);
    let mut response = request;
    response[6..12].copy_from_slice(&PEER_MAC);
    response[26..30].copy_from_slice(&GATEWAY);
    response[34..38].copy_from_slice(&[0, 67, 0, 68]);
    response[42] = 2;
    assert!(!filter.receive(0, &response));
    assert_eq!(filter.send(0, &request, || Ok(())), Ok(()));
    assert!(filter.receive(0, &response));
    response[46] ^= 1;
    assert!(!filter.receive(0, &response));

    let mut nd = [0; 78];
    nd[..6].copy_from_slice(&GUEST_MAC);
    nd[6..12].copy_from_slice(&PEER_MAC);
    nd[12..14].copy_from_slice(&[0x86, 0xdd]);
    nd[14] = 0x60;
    nd[19] = 24;
    nd[20] = 58;
    nd[21] = 255;
    nd[22..24].copy_from_slice(&[0xfe, 0x80]);
    nd[38..40].copy_from_slice(&[0xfe, 0x80]);
    nd[54] = 135;
    assert!(filter.receive(1, &nd));
    nd[21] = 64;
    assert!(!filter.receive(1, &nd));

    let mut ptb = [0; 110];
    ptb[..54].copy_from_slice(&nd[..54]);
    ptb[19] = 56;
    ptb[54] = 2;
    ptb[58..62].copy_from_slice(&1280u32.to_be_bytes());
    ptb[62..].copy_from_slice(&nd[14..62]);
    ptb[70..86].copy_from_slice(&nd[38..54]);
    assert!(filter.receive(1, &ptb));
    ptb[85] ^= 1;
    assert!(!filter.receive(1, &ptb));

    let query = udp(LOCAL, DNS, 54000, 53);
    let mut feedback = [0u8; 36];
    feedback[..2].copy_from_slice(&[3, 4]);
    feedback[6..8].copy_from_slice(&1400u16.to_be_bytes());
    feedback[8..].copy_from_slice(&query[14..42]);
    let pmtu = v4(GATEWAY, LOCAL, 1, feedback);
    assert!(!filter.receive(1, &pmtu));
    assert_eq!(filter.send(1, &query, || Ok(())), Ok(()));
    assert!(filter.receive(1, &pmtu));
}

#[test]
fn capacity_is_bounded_and_reset_does_not_retain_return_state() {
    let mut filter = Filter::new(GUEST_MAC);
    for i in 0..EGRESS_SLOTS as u16 {
        assert_eq!(
            filter.send(10, &udp(LOCAL, DNS, 50000 + i, 53), || Ok(())),
            Ok(())
        );
    }
    assert_eq!(
        filter.send(10, &udp(LOCAL, DNS, 51000, 53), || panic!("over capacity")),
        Ok(())
    );
    assert_eq!(filter.counters().state_full, 1);
    assert!(filter.receive(10, &tcp(PEER, LOCAL, 45000, SSH_PORT, SYN)));
    let prior_reply = udp(DNS, LOCAL, 53, 50000);
    assert!(filter.receive(10, &prior_reply));
    filter.reset();
    assert!(!filter.receive(10, &prior_reply));
    assert_eq!(
        filter.send(10, &udp(LOCAL, DNS, 50000, 53), || Ok(())),
        Ok(())
    );
    assert!(!filter.receive(9, &prior_reply));
    assert_eq!(parse_profile(b"qemu-private-v1\n"), Ok(true));
    assert_eq!(parse_profile(b"off\n"), Ok(false));
    assert!(parse_profile(b"qemu-private-v1\nextra\n").is_err());
    assert!(parse_profile(b"").is_err());
}

#[test]
fn discarded_input_is_drained_with_at_most_one_blocking_read() {
    let mut filter = Filter::new(GUEST_MAC);
    let rejected = udp(PEER, LOCAL, 25000, 25001);
    let admitted = tcp(PEER, LOCAL, 45000, SSH_PORT, SYN);
    let mut queue = [rejected, admitted].into_iter();
    let mut timeouts = std::vec::Vec::new();
    let mut buffer = [0u8; 320];
    let result = filter.read(
        &mut buffer,
        5,
        || 0,
        |buffer, timeout| {
            timeouts.push(timeout);
            Ok(queue.next().map(|frame| {
                *buffer = frame;
                frame.len()
            }))
        },
    );
    assert_eq!(result, Ok(Some(320)));
    assert_eq!(buffer, admitted);
    assert_eq!(timeouts, [5, 0]);

    let mut reads = 0;
    assert_eq!(
        filter.read(
            &mut buffer,
            5,
            || 0,
            |buffer, _| {
                reads += 1;
                *buffer = rejected;
                Ok(Some(rejected.len()))
            }
        ),
        Ok(None)
    );
    assert_eq!(reads, RECEIVE_BUDGET);
}

#[test]
fn engine_observation_cannot_enroll_or_restore_after_clock_rewind() {
    let mut filter = Filter::new(GUEST_MAC);
    let peer_port = 45000;
    let data = tcp(PEER, LOCAL, peer_port, SSH_PORT, ACK);
    let owns = |peer, port| (peer == PEER && port == peer_port).then_some(TcpTransport::Live);
    filter.reconcile_ssh(10, owns);
    assert!(!filter.receive(10, &data));

    assert!(filter.receive(11, &tcp(PEER, LOCAL, peer_port, SSH_PORT, SYN)));
    filter
        .send(
            11,
            &tcp(LOCAL, PEER, SSH_PORT, peer_port, SYN | ACK),
            || Ok(()),
        )
        .unwrap();
    filter.reconcile_ssh(12, owns);
    assert!(filter.receive(12, &data));
    filter.reconcile_ssh(11, owns);
    assert!(!filter.receive(11, &data));
}

#[test]
fn time_wait_control_is_limited_and_yields_to_a_new_management_syn() {
    let mut filter = Filter::new(GUEST_MAC);
    for port in 45000..45000 + SSH_SLOTS as u16 {
        assert!(filter.receive(1, &tcp(PEER, LOCAL, port, SSH_PORT, SYN)));
        filter
            .send(1, &tcp(LOCAL, PEER, SSH_PORT, port, SYN | ACK), || Ok(()))
            .unwrap();
    }
    filter.reconcile_ssh(2, |_, _| Some(TcpTransport::TimeWait));
    assert!(filter.receive(2, &tcp(PEER, LOCAL, 45000, SSH_PORT, FIN | ACK)));
    assert!(!filter.receive(2, &tcp(PEER, LOCAL, 45000, SSH_PORT, ACK)));
    assert!(filter.receive(3, &tcp(PEER, LOCAL, 46000, SSH_PORT, SYN)));
    assert_eq!(filter.counters().state_full, 0);
    assert!(!filter.receive(3, &tcp(PEER, LOCAL, 45000, SSH_PORT, FIN | ACK)));
}

#[test]
fn link_loss_keeps_only_admitted_management_tuples() {
    let losses: [fn(&mut Filter); 4] = [
        |filter| filter.observe(false),
        |filter| {
            let probe = tcp(LOCAL, PEER, SSH_PORT, 45000, ACK);
            assert_eq!(filter.send(2, &probe, || Err(NO_CARRIER)), Err(NO_CARRIER));
        },
        |filter| {
            let probe = tcp(LOCAL, PEER, SSH_PORT, 45000, ACK);
            assert_eq!(filter.send(2, &probe, || Err(-5)), Err(-5));
        },
        |filter| {
            let mut buffer = [0u8; 320];
            assert_eq!(filter.read(&mut buffer, 0, || 2, |_, _| Err(NO_CARRIER)), Err(NO_CARRIER));
        },
    ];
    for lose in losses {
        let mut filter = Filter::new(GUEST_MAC);
        // An established management session, a handshake still pending,
        // and return state for the owner's own DNS and TCP requests.
        assert!(filter.receive(1, &tcp(PEER, LOCAL, 45000, SSH_PORT, SYN)));
        filter.send(1, &tcp(LOCAL, PEER, SSH_PORT, 45000, SYN | ACK), || Ok(())).unwrap();
        assert!(filter.receive(1, &tcp(PEER, LOCAL, 45001, SSH_PORT, SYN)));
        filter.send(1, &udp(LOCAL, DNS, 50000, 53), || Ok(())).unwrap();
        filter.send(1, &tcp(LOCAL, PEER, 50001, 443, SYN), || Ok(())).unwrap();
        assert!(filter.receive(1, &udp(DNS, LOCAL, 53, 50000)));
        assert!(filter.receive(1, &tcp(PEER, LOCAL, 443, 50001, SYN | ACK)));

        lose(&mut filter);
        filter.observe(true);

        assert!(filter.receive(3, &tcp(PEER, LOCAL, 45000, SSH_PORT, ACK)), "established session stranded");
        filter.send(3, &tcp(LOCAL, PEER, SSH_PORT, 45000, ACK), || Ok(())).unwrap();
        assert!(!filter.receive(3, &tcp(PEER, LOCAL, 45001, SSH_PORT, ACK)), "pending handshake survived");
        assert!(!filter.receive(3, &udp(DNS, LOCAL, 53, 50000)), "DNS return state survived");
        assert!(!filter.receive(3, &tcp(PEER, LOCAL, 443, 50001, SYN | ACK)), "egress return state survived");
        // The peer's retransmitted SYN starts the pending handshake again.
        assert!(filter.receive(3, &tcp(PEER, LOCAL, 45001, SSH_PORT, SYN)));

        // The kept entry is still the engine's: gone when its socket is.
        filter.reconcile_ssh(4, |_, _| None);
        assert!(!filter.receive(4, &tcp(PEER, LOCAL, 45000, SSH_PORT, ACK)));
    }
}
