//! TCP over IPv6 on the engine (N3): the one state machine framed with the
//! IPv6 pseudo-header, every emitted segment read back by smoltcp's TCP
//! parser, MSS 1440 announced, Packet Too Big lowering it no further than
//! 1220, and ICMPv6 port unreachable refusing an opening connection.

use std::vec;
use std::vec::Vec;

use smoltcp::wire::{IpAddress, IpProtocol, Ipv6Address, Ipv6Packet, Ipv6Repr, TcpPacket, TcpRepr, TcpSeqNumber};

use super::support::{A, F, OUR_MAC, PEER_MAC, S};
use super::support6::*;
use crate::engine::DAD_MS;
use crate::wire6::{multicast_mac, solicited_node};
use crate::{Disposition, Drop, TcpError, TcpState};

/// A TCP segment from `source` to us, built with smoltcp's setters.
#[allow(clippy::too_many_arguments)]
fn tcp6_frame(source: [u8; 16], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, mss: Option<u16>, payload: &[u8]) -> Vec<u8> {
    let options = if mss.is_some() { 4 } else { 0 };
    let length = 20 + options + payload.len();
    let mut ip = vec![0; 40 + length];
    Ipv6Repr {
        src_addr: Ipv6Address::from(source),
        dst_addr: Ipv6Address::from(OUR6),
        next_header: IpProtocol::Tcp,
        payload_len: length,
        hop_limit: 64,
    }
    .emit(&mut Ipv6Packet::new_unchecked(&mut ip[..]));
    let mut tcp = TcpPacket::new_unchecked(&mut ip[40..]);
    tcp.set_src_port(sport);
    tcp.set_dst_port(dport);
    tcp.set_seq_number(TcpSeqNumber(seq as i32));
    tcp.set_ack_number(TcpSeqNumber(ack as i32));
    tcp.set_header_len((20 + options) as u8);
    tcp.set_fin(flags & F != 0);
    tcp.set_syn(flags & S != 0);
    tcp.set_rst(false);
    tcp.set_psh(false);
    tcp.set_ack(flags & A != 0);
    tcp.set_window_len(8192);
    tcp.set_urgent_at(0);
    if let Some(mss) = mss {
        let o = tcp.options_mut();
        o[0] = 2;
        o[1] = 4;
        o[2..4].copy_from_slice(&mss.to_be_bytes());
    }
    tcp.payload_mut().copy_from_slice(payload);
    tcp.fill_checksum(&IpAddress::Ipv6(Ipv6Address::from(source)), &IpAddress::Ipv6(Ipv6Address::from(OUR6)));
    ethernet6(OUR_MAC, PEER_MAC, &ip)
}

#[derive(Debug)]
struct Seg {
    seq: u32,
    ack: Option<u32>,
    syn: bool,
    fin: bool,
    rst: bool,
    mss: Option<u16>,
    payload: Vec<u8>,
    ip: Vec<u8>,
}

/// Every emitted frame must be IPv6/TCP that smoltcp accepts (checksum
/// verified), to the peer's MAC from our address.
fn drain_tcp6(e: &mut crate::Engine) -> Vec<Seg> {
    let mut out = Vec::new();
    while let Some(frame) = e.transmit() {
        let seen = smoltcp6(&frame).unwrap_or_else(|| panic!("smoltcp refuses {frame:02x?}"));
        assert_eq!((seen.source, seen.destination_mac), (OUR6, PEER_MAC));
        let Body6::Tcp(bytes) = seen.body else { panic!("not TCP: {seen:?}") };
        let packet = TcpPacket::new_checked(&bytes[..]).unwrap();
        let repr = TcpRepr::parse(
            &packet,
            &IpAddress::Ipv6(Ipv6Address::from(OUR6)),
            &IpAddress::Ipv6(Ipv6Address::from(seen.destination)),
            &Default::default(),
        )
        .unwrap_or_else(|e| panic!("smoltcp TCP refuses: {e:?}"));
        out.push(Seg {
            seq: repr.seq_number.0 as u32,
            ack: repr.ack_number.map(|n| n.0 as u32),
            syn: packet.syn(),
            fin: packet.fin(),
            rst: packet.rst(),
            mss: repr.max_seg_size,
            payload: repr.payload.to_vec(),
            ip: frame[14..].to_vec(),
        });
    }
    out
}

/// A passively opened, established connection: (engine, handle, our next
/// sequence number, the peer's next).
fn established() -> (crate::Engine, crate::TcpHandle, u32, u32) {
    let mut e = engine6();
    let now = DAD_MS + 1;
    learn_peer(&mut e, now);
    let listener = e.tcp6_listen(22, 2).unwrap();
    assert_eq!(e.ingress(&tcp6_frame(PEER6, 40_000, 22, 1000, 0, S, Some(1440), b""), now), Disposition::Consumed);
    let synack = drain_tcp6(&mut e);
    assert_eq!(synack.len(), 1);
    assert!(synack[0].syn && synack[0].ack == Some(1001));
    assert_eq!(synack[0].mss, Some(1440));
    let ours = synack[0].seq.wrapping_add(1);
    e.ingress(&tcp6_frame(PEER6, 40_000, 22, 1001, ours, A, None, b""), now);
    let h = e.tcp6_accept(listener).unwrap().expect("accepted");
    assert_eq!(e.tcp6().unwrap().state(h), Ok(TcpState::Established));
    (e, h, ours, 1001)
}

#[test]
fn passive_open_data_and_close_over_ipv6() {
    let (mut e, h, ours, theirs) = established();
    let now = DAD_MS + 2;
    assert_eq!(e.ingress(&tcp6_frame(PEER6, 40_000, 22, theirs, ours, A, None, b"hello v6"), now), Disposition::Delivered);
    let mut buffer = [0u8; 64];
    assert_eq!(e.tcp6_recv(h, &mut buffer, now), Ok(8));
    assert_eq!(&buffer[..8], b"hello v6");
    assert_eq!(e.tcp6_send(h, b"reply", now), Ok(5));
    let sent: Vec<Seg> = drain_tcp6(&mut e).into_iter().filter(|s| !s.payload.is_empty()).collect();
    assert_eq!(sent[0].payload, b"reply");
    assert_eq!(sent[0].seq, ours);
    e.tcp6_close(h, 1000, now).unwrap();
    assert!(drain_tcp6(&mut e).iter().any(|s| s.fin));
}

#[test]
fn active_open_waits_for_nd_and_announces_the_ipv6_mss() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    let h = e.tcp6_connect(50_000, PEER6, 80, now).unwrap();
    let solicit = drain6(&mut e);
    assert_eq!(solicit[0].destination_mac, multicast_mac(solicited_node(PEER6)));
    assert_eq!(e.ingress(&na(PEER_MAC, PEER6, OUR6, PEER6, true, true, Some(PEER_MAC)), now + 1), Disposition::Consumed);
    let syn = drain_tcp6(&mut e);
    assert!(syn[0].syn && syn[0].ack.is_none());
    assert_eq!(syn[0].mss, Some(1440));
    let iss = syn[0].seq;
    e.ingress(&tcp6_frame(PEER6, 80, 50_000, 7000, iss.wrapping_add(1), S | A, None, b""), now + 2);
    assert_eq!(e.tcp6().unwrap().state(h), Ok(TcpState::Established));
    // No MSS option from the peer: the IPv6 default, 1220 (RFC 9293 3.7.1).
    assert_eq!(e.tcp6_send(h, &[7; 4000], now + 3), Ok(4000));
    let data: Vec<Seg> = drain_tcp6(&mut e).into_iter().filter(|s| !s.payload.is_empty()).collect();
    assert!(data.iter().all(|s| s.payload.len() <= 1220), "{:?}", data.iter().map(|s| s.payload.len()).collect::<Vec<_>>());
    assert!(data.iter().any(|s| s.payload.len() == 1220));
    // Connect admission: on the prefix, usable, not ourselves.
    for peer in [OFF6, OUR6, ALL_NODES, PEER_LL] {
        assert_eq!(e.tcp6_connect(50_001, peer, 80, now), Err(TcpError::Invalid), "{peer:02x?}");
    }
}

#[test]
fn no_listener_resets_and_multicast_is_refused() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    learn_peer(&mut e, now);
    assert_eq!(e.ingress(&tcp6_frame(PEER6, 40_000, 23, 5, 0, S, None, b""), now), Disposition::Dropped(Drop::TcpNoConnection));
    let rst = drain_tcp6(&mut e);
    assert!(rst[0].rst && rst[0].ack == Some(6));
    // To all-nodes: refused before the table sees it.
    let mut frame = tcp6_frame(PEER6, 40_000, 23, 5, 0, S, None, b"");
    frame[14 + 24..14 + 40].copy_from_slice(&ALL_NODES);
    frame[..6].copy_from_slice(&multicast_mac(ALL_NODES));
    let ip = frame[14..].to_vec();
    let mut fixed = ip.clone();
    fixed[40 + 16..40 + 18].fill(0);
    let check = crate::wire6::checksum(PEER6, ALL_NODES, 6, &fixed[40..]);
    fixed[40 + 16..40 + 18].copy_from_slice(&check.to_be_bytes());
    let frame = ethernet6(multicast_mac(ALL_NODES), PEER_MAC, &fixed);
    assert_eq!(e.ingress(&frame, now), Disposition::Dropped(Drop::TcpBroadcast));
    assert!(drain_tcp6(&mut e).is_empty());
    // From a stranger with no neighbor entry: no reset (replies create no state).
    assert_eq!(e.ingress(&tcp6_frame(OTHER6, 40_000, 23, 5, 0, S, None, b""), now), Disposition::Dropped(Drop::TcpNoConnection));
    assert!(drain_tcp6(&mut e).is_empty());
}

fn icmp6_error(kind: u8, code: u8, rest: [u8; 4], quote: &[u8]) -> Vec<u8> {
    let quote = &quote[..quote.len().min(1232)];
    let mut ip = vec![0; 40 + 8 + quote.len()];
    crate::wire6::write_ipv6(&mut ip, 8 + quote.len(), 58, 64, PEER6, OUR6);
    crate::wire6::write_icmpv6(&mut ip[40..], PEER6, OUR6, kind, code, rest, quote);
    ethernet6(OUR_MAC, PEER_MAC, &ip)
}

#[test]
fn packet_too_big_lowers_the_mss_to_the_ipv6_floor() {
    let (mut e, h, _, _) = established();
    let now = DAD_MS + 2;
    assert_eq!(e.tcp6_send(h, &[1; 1440], now), Ok(1440));
    let big = drain_tcp6(&mut e).into_iter().find(|s| s.payload.len() == 1440).expect("a full segment");
    // A quote whose sequence number is not in flight is ignored.
    let mut stale = big.ip.clone();
    stale[44] ^= 0x80;
    assert_eq!(e.ingress(&icmp6_error(2, 0, 1400u32.to_be_bytes(), &stale), now), Disposition::Dropped(Drop::Icmpv6Unmatched));
    // MTU 1000 is below the IPv6 minimum: the floor is 1280 - 60 = 1220.
    assert_eq!(e.ingress(&icmp6_error(2, 0, 1000u32.to_be_bytes(), &big.ip), now), Disposition::Consumed);
    let resent: Vec<Seg> = drain_tcp6(&mut e).into_iter().filter(|s| !s.payload.is_empty()).collect();
    assert_eq!(resent[0].payload.len(), 1220);
    assert_eq!(resent[0].seq, big.seq);
    assert_eq!(e.tcp6().unwrap().counters().mss_reductions, 1);
}

#[test]
fn port_unreachable_refuses_an_opening_connection() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    learn_peer(&mut e, now);
    let h = e.tcp6_connect(50_000, PEER6, 80, now).unwrap();
    let syn = drain_tcp6(&mut e);
    assert_eq!(e.ingress(&icmp6_error(1, 4, [0; 4], &syn[0].ip), now + 1), Disposition::Consumed);
    assert_eq!(e.tcp6().unwrap().error(h), Ok(Some(TcpError::Refused)));
    // Other unreachable codes are soft.
    let h = e.tcp6_connect(50_001, PEER6, 80, now + 2).unwrap();
    let syn = drain_tcp6(&mut e);
    assert_eq!(e.ingress(&icmp6_error(1, 3, [0; 4], &syn[0].ip), now + 3), Disposition::Consumed);
    assert_eq!(e.tcp6().unwrap().error(h), Ok(None));
}

#[test]
fn parameter_problem_for_tcp_refuses_an_opening_connection() {
    let mut e = engine6();
    let now = DAD_MS + 1;
    learn_peer(&mut e, now);
    // Unrecognized next header at our Next Header field: the peer has no TCP.
    let h = e.tcp6_connect(50_000, PEER6, 80, now).unwrap();
    let syn = drain_tcp6(&mut e);
    assert_eq!(e.ingress(&icmp6_error(4, 1, 6u32.to_be_bytes(), &syn[0].ip), now + 1), Disposition::Consumed);
    assert_eq!(e.tcp6().unwrap().error(h), Ok(Some(TcpError::Refused)));
    // Another pointer or another code is not decoded: no effect.
    let h = e.tcp6_connect(50_001, PEER6, 80, now + 2).unwrap();
    let syn = drain_tcp6(&mut e);
    for (code, pointer) in [(1u8, 40u32), (0, 6), (2, 6)] {
        assert_eq!(
            e.ingress(&icmp6_error(4, code, pointer.to_be_bytes(), &syn[0].ip), now + 3),
            Disposition::Dropped(Drop::Icmpv6Unsupported),
            "code {code} pointer {pointer}"
        );
    }
    assert_eq!(e.tcp6().unwrap().error(h), Ok(None));
    assert_eq!(e.tcp6().unwrap().state(h), Ok(TcpState::SynSent));
}

#[test]
fn ipv6_link_budget_caps_active_and_passive_tcp_before_peer_negotiation() {
    for mtu in [0, 1279, 1501, usize::MAX] {
        let mut e = super::support::engine();
        assert!(e.configure_ipv6_tcp_mtu(config6(), 0, mtu).is_err());
        assert!(e.ipv6_config().is_none() && e.transmit().is_none());
        e.configure_ipv6(config6(), 0).unwrap();
    }
    for (mtu, peer, expected) in [(1280, 1440, 1220), (1400, 1440, 1340), (1500, 900, 900)] {
        for passive in [false, true] {
            let mut e = super::support::engine();
            e.configure_ipv6_tcp_mtu(config6(), 0, mtu).unwrap();
            assert!(e.configure_ipv6_tcp_mtu(config6(), 0, 1500).is_err());
            let now = DAD_MS + 1;
            e.tick(now);
            while e.transmit().is_some() {}
            learn_peer(&mut e, now);
            let h = if passive {
                let listener = e.tcp6_listen(22, 2).unwrap();
                e.ingress(&tcp6_frame(PEER6, 40_000, 22, 1000, 0, S, Some(peer), b""), now);
                let syn = drain_tcp6(&mut e);
                assert_eq!(syn[0].mss, Some((mtu - 60) as u16));
                e.ingress(&tcp6_frame(PEER6, 40_000, 22, 1001, syn[0].seq.wrapping_add(1), A, None, b""), now);
                e.tcp6_accept(listener).unwrap().unwrap()
            } else {
                let h = e.tcp6_connect(50_000, PEER6, 80, now).unwrap();
                let syn = drain_tcp6(&mut e);
                assert_eq!(syn[0].mss, Some((mtu - 60) as u16));
                e.ingress(&tcp6_frame(PEER6, 80, 50_000, 7000, syn[0].seq.wrapping_add(1), S | A, Some(peer), b""), now);
                h
            };
            assert_eq!(e.tcp6_send(h, &[7; 4000], now + 1), Ok(4000));
            let data = drain_tcp6(&mut e);
            assert_eq!(data.iter().map(|s| s.payload.len()).max(), Some(expected));
        }
    }
}
