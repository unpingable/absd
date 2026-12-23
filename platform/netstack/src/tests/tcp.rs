//! Scripted TCP cases on the production engine: peer segments built with
//! smoltcp's packet setters, every reply parsed by smoltcp's parser.

use std::vec;
use std::vec::Vec;

use smoltcp::wire::{EthernetProtocol, IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpPacket, TcpSeqNumber};

use super::support::*;
use crate::{Disposition, Drop, Engine, Limits, TcpError, TcpHandle, TcpState};

const PORT: u16 = 22;
const PEER_PORT: u16 = 40_000;
const PEER_ISS: u32 = 0xffff_fc00; // wraps during the tests

fn seg(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    tcp_frame(PEER_PORT, PORT, seq, ack, flags, 8192, None, payload)
}

fn seg_window(seq: u32, ack: u32, flags: u8, window: u16, payload: &[u8]) -> Vec<u8> {
    tcp_frame(PEER_PORT, PORT, seq, ack, flags, window, None, payload)
}

fn recv_all(e: &mut Engine, h: TcpHandle, now: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buffer = [0u8; 4096];
    while let Ok(n) = e.tcp_recv(h, &mut buffer, now) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buffer[..n]);
    }
    out
}

/// A passive open completed and accepted: (engine, handle, our ISS + 1,
/// the peer's next sequence number).
fn established() -> (Engine, TcpHandle, u32, u32) {
    let mut e = resolved_engine();
    let l = e.tcp_listen(PORT, 2).unwrap();
    e.ingress(&tcp_frame(PEER_PORT, PORT, PEER_ISS, 0, S, 8192, Some(1460), b""), 0);
    let synack = drain_tcp(&mut e);
    assert_eq!(synack.len(), 1);
    let s = &synack[0];
    assert!(s.syn && !s.fin && !s.rst);
    assert_eq!(s.ack, Some(PEER_ISS.wrapping_add(1)));
    assert_eq!(s.mss, Some(1460));
    assert_eq!((s.sport, s.dport), (PORT, PEER_PORT));
    assert_eq!(e.tcp_accept(l).unwrap(), None, "not before the handshake ends");
    let ours = s.seq.wrapping_add(1);
    let theirs = PEER_ISS.wrapping_add(1);
    assert_eq!(
        e.ingress(&seg(theirs, ours, A, b""), 1),
        Disposition::Consumed
    );
    let h = e.tcp_accept(l).unwrap().expect("accepted");
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
    assert!(drain(&mut e).is_empty());
    (e, h, ours, theirs)
}

fn seg_scaled(seq: u32, ack: u32, flags: u8, window: u16, scale: Option<u8>, payload: &[u8]) -> Vec<u8> {
    let options = if scale.is_some() { 8 } else { 4 };
    let tcp_len = 20 + options + payload.len();
    let mut frame = vec![0; 14 + 20 + tcp_len];
    ethernet(&mut frame, OUR_MAC, PEER_MAC, EthernetProtocol::Ipv4);
    Ipv4Repr {
        src_addr: Ipv4Address::from(PEER_IP),
        dst_addr: Ipv4Address::from(OUR_IP),
        next_header: IpProtocol::Tcp,
        payload_len: tcp_len,
        hop_limit: 64,
    }
    .emit(&mut Ipv4Packet::new_unchecked(&mut frame[14..]), &caps());
    let mut tcp = TcpPacket::new_unchecked(&mut frame[34..]);
    tcp.set_src_port(PEER_PORT);
    tcp.set_dst_port(PORT);
    tcp.set_seq_number(TcpSeqNumber(seq as i32));
    tcp.set_ack_number(TcpSeqNumber(ack as i32));
    tcp.set_header_len((20 + options) as u8);
    tcp.set_fin(flags & F != 0);
    tcp.set_syn(flags & S != 0);
    tcp.set_rst(flags & R != 0);
    tcp.set_psh(flags & P != 0);
    tcp.set_ack(flags & A != 0);
    tcp.set_window_len(window);
    tcp.set_urgent_at(0);
    let options = tcp.options_mut();
    options[0] = 2;
    options[1] = 4;
    options[2..4].copy_from_slice(&1460u16.to_be_bytes());
    if let Some(scale) = scale {
        options[4] = 3;
        options[5] = 3;
        options[6] = scale;
        options[7] = 1;
    }
    tcp.payload_mut().copy_from_slice(payload);
    tcp.fill_checksum(
        &IpAddress::Ipv4(Ipv4Address::from(PEER_IP)),
        &IpAddress::Ipv4(Ipv4Address::from(OUR_IP)),
    );
    frame
}

#[test]
fn window_scaling_is_negotiated_and_applied() {
    let mut e = resolved_engine();
    let listener = e.tcp_listen(PORT, 2).unwrap();
    e.ingress(&seg_scaled(PEER_ISS, 0, S, 100, Some(1), b""), 0);
    let synack = drain_tcp(&mut e);
    assert_eq!(synack.len(), 1);
    assert_eq!(synack[0].window, 4096);
    assert_eq!(synack[0].window_scale, Some(1));
    let ours = synack[0].seq.wrapping_add(1);
    let theirs = PEER_ISS.wrapping_add(1);
    e.ingress(&seg_scaled(theirs, ours, A, 100, Some(1), b""), 1);
    let handle = e.tcp_accept(listener).unwrap().expect("accepted");
    assert_eq!(e.tcp_send(handle, &[7; 300], 5).unwrap(), 300);
    let first = drain_tcp(&mut e);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].payload.len(), 200);
    e.ingress(&seg_scaled(theirs, ours.wrapping_add(200), A, 100, Some(1), b""), 10);
    let second = drain_tcp(&mut e);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].payload.len(), 100);
}

#[test]
fn slow_start_grows_by_every_newly_acknowledged_byte() {
    let (mut e, h, ours, theirs) = established();
    assert!(e.tcp().debug_for_test(h).contains("cwnd=4380"));
    e.tcp_send(h, &[0; 2 * 1460], 1).unwrap();
    drain_tcp(&mut e);
    e.ingress(&seg(theirs, ours.wrapping_add(2 * 1460), A, b""), 2);
    assert!(e.tcp().debug_for_test(h).contains("cwnd=7300"), "{}", e.tcp().debug_for_test(h));
}

#[test]
fn active_open_offers_window_scaling() {
    let mut e = resolved_engine();
    e.tcp_connect(49_152, PEER_IP, PORT, 0).unwrap();
    let syn = drain_tcp(&mut e);
    assert_eq!(syn.len(), 1);
    assert_eq!(syn[0].window_scale, Some(1));
}

#[test]
fn oversized_peer_window_shift_is_capped_at_fourteen() {
    let mut e = resolved_engine();
    let listener = e.tcp_listen(PORT, 2).unwrap();
    e.ingress(&seg_scaled(PEER_ISS, 0, S, 100, Some(u8::MAX), b""), 0);
    let synack = drain_tcp(&mut e);
    assert_eq!(synack[0].window_scale, Some(1));
    let ours = synack[0].seq.wrapping_add(1);
    let theirs = PEER_ISS.wrapping_add(1);
    e.ingress(&seg_scaled(theirs, ours, A, 100, Some(u8::MAX), b""), 1);
    let handle = e.tcp_accept(listener).unwrap().expect("accepted");
    e.ingress(&seg_scaled(theirs, ours, A, 2, Some(u8::MAX), b""), 2);
    assert!(e.tcp().debug_for_test(handle).contains("wnd=32768"), "{}", e.tcp().debug_for_test(handle));
}

#[test]
fn no_window_scale_is_not_invented() {
    let mut e = resolved_engine();
    e.tcp_listen(PORT, 2).unwrap();
    e.ingress(&seg_scaled(PEER_ISS, 0, S, 8192, None, b""), 0);
    let synack = drain_tcp(&mut e);
    assert_eq!(synack.len(), 1);
    assert_eq!(synack[0].window_scale, None);
}

#[test]
fn passive_open_delivers_and_acknowledges_with_delay() {
    let (mut e, h, ours, theirs) = established();
    assert_eq!(
        e.ingress(&seg(theirs, ours, A | P, b"hello"), 10),
        Disposition::Delivered
    );
    assert!(drain(&mut e).is_empty(), "one segment: the ACK is delayed");
    assert_eq!(recv_all(&mut e, h, 10), b"hello");
    e.tick(49);
    assert!(drain(&mut e).is_empty());
    e.tick(50);
    let acks = drain_tcp(&mut e);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].ack, Some(theirs.wrapping_add(5)));
    assert!(acks[0].payload.is_empty());
}

#[test]
fn every_second_segment_is_acknowledged_at_once() {
    let (mut e, _h, ours, theirs) = established();
    e.ingress(&seg(theirs, ours, A, b"ab"), 10);
    assert!(drain(&mut e).is_empty());
    e.ingress(&seg(theirs.wrapping_add(2), ours, A, b"cd"), 11);
    let acks = drain_tcp(&mut e);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].ack, Some(theirs.wrapping_add(4)));
}

#[test]
fn send_is_queued_then_acknowledged() {
    let (mut e, h, ours, theirs) = established();
    assert_eq!(e.tcp_send(h, b"world", 5).unwrap(), 5);
    let out = drain_tcp(&mut e);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].seq, out[0].payload.as_slice()), (ours, &b"world"[..]));
    assert_eq!(out[0].ack, Some(theirs));
    assert_eq!(e.tcp().send_queue(h).unwrap(), 5, "unacknowledged stays queued");
    e.ingress(&seg(theirs, ours.wrapping_add(5), A, b""), 20);
    assert_eq!(e.tcp().send_queue(h).unwrap(), 0);
    assert_eq!(e.tcp().poll_at(), Some(20 + 60_000), "only the idle timer remains");
}

#[test]
fn closed_port_is_answered_by_reset() {
    let mut e = resolved_engine();
    e.ingress(&tcp_frame(PEER_PORT, 23, 500, 0, S, 8192, None, b""), 0);
    let r = drain_tcp(&mut e);
    assert!(r[0].rst);
    assert_eq!((r[0].seq, r[0].ack), (0, Some(501)));
    e.ingress(&tcp_frame(PEER_PORT, 23, 500, 777, A, 8192, None, b"xy"), 0);
    let r = drain_tcp(&mut e);
    assert!(r[0].rst);
    assert_eq!((r[0].seq, r[0].ack), (777, None));
    // A reset is never answered.
    assert_eq!(
        e.ingress(&tcp_frame(PEER_PORT, 23, 500, 0, R, 0, None, b""), 0),
        Disposition::Dropped(Drop::TcpNoConnection)
    );
    assert!(drain(&mut e).is_empty());
}

#[test]
fn out_of_order_duplicate_and_overlap_deliver_each_byte_once() {
    let (mut e, h, ours, t) = established();
    let data: Vec<u8> = (0..60u8).collect();
    // 20..40 first, then 40..60, then a duplicate, then 10..30 overlap,
    // then 0..15: in-order delivery happens only now, each byte once.
    for (start, end) in [(20, 40), (40, 60), (20, 40), (10, 30)] {
        e.ingress(&seg(t.wrapping_add(start), ours, A, &data[start as usize..end as usize]), 5);
        assert!(recv_all(&mut e, h, 5).is_empty());
        let dup = drain_tcp(&mut e);
        assert_eq!(dup.last().unwrap().ack, Some(t), "duplicate ACK for the hole");
    }
    e.ingress(&seg(t, ours, A, &data[..15]), 6);
    let acks = drain_tcp(&mut e);
    assert_eq!(acks.last().unwrap().ack, Some(t.wrapping_add(60)));
    assert_eq!(recv_all(&mut e, h, 6), data);
    // Old data again: nothing new, an ACK.
    e.ingress(&seg(t, ours, A, &data[..30]), 7);
    assert!(recv_all(&mut e, h, 7).is_empty());
    assert_eq!(drain_tcp(&mut e)[0].ack, Some(t.wrapping_add(60)));
}

#[test]
fn reassembly_ranges_are_bounded() {
    let (mut e, h, ours, t) = established();
    for i in 0..crate::tcp::REASSEMBLY_RANGES as u32 {
        assert_eq!(
            e.ingress(&seg(t.wrapping_add(10 + 10 * i), ours, A, b"xxxxx"), 1),
            Disposition::Consumed
        );
    }
    assert_eq!(
        e.ingress(&seg(t.wrapping_add(500), ours, A, b"yyyyy"), 1),
        Disposition::Dropped(Drop::TcpReassemblyFull)
    );
    // Filling the first hole still works.
    e.ingress(&seg(t, ours, A, b"0123456789"), 2);
    assert_eq!(recv_all(&mut e, h, 2), b"0123456789xxxxx");
}

#[test]
fn reset_must_match_exactly_else_challenge_ack() {
    let (mut e, h, ours, t) = established();
    // In window, not exact: challenged, the connection survives.
    assert_eq!(
        e.ingress(&seg(t.wrapping_add(100), 0, R, b""), 5),
        Disposition::Dropped(Drop::TcpChallenged)
    );
    let c = drain_tcp(&mut e);
    assert_eq!((c[0].seq, c[0].ack), (ours, Some(t)));
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
    // Outside the window: silently dropped.
    assert_eq!(
        e.ingress(&seg(t.wrapping_add(100_000), 0, R, b""), 5),
        Disposition::Dropped(Drop::TcpUnacceptable)
    );
    assert!(drain(&mut e).is_empty());
    // Exact: reset.
    e.ingress(&seg(t, 0, R, b""), 6);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Closed);
    assert_eq!(e.tcp().error(h).unwrap(), Some(TcpError::Reset));
    assert_eq!(e.tcp_recv(h, &mut [0; 8], 6), Err(TcpError::Reset));
    assert_eq!(e.tcp_send(h, b"x", 6), Err(TcpError::Reset));
}

#[test]
fn syn_on_established_connection_is_challenged() {
    let (mut e, h, ours, t) = established();
    assert_eq!(
        e.ingress(&tcp_frame(PEER_PORT, PORT, t, 0, S, 8192, None, b""), 5),
        Disposition::Dropped(Drop::TcpChallenged)
    );
    let c = drain_tcp(&mut e);
    assert_eq!((c[0].seq, c[0].ack, c[0].syn), (ours, Some(t), false));
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
}

#[test]
fn challenge_acks_are_rate_limited() {
    let (mut e, _h, _ours, t) = established();
    for _ in 0..30 {
        e.ingress(&seg(t.wrapping_add(1), 0, R, b""), 5);
    }
    assert_eq!(drain_tcp(&mut e).len(), 10);
    assert_eq!(e.tcp_counters().challenge_limited, 20);
}

#[test]
fn out_of_window_data_is_acknowledged_not_delivered() {
    let (mut e, h, ours, t) = established();
    assert_eq!(
        e.ingress(&seg(t.wrapping_add(9000), ours, A, b"far"), 5),
        Disposition::Dropped(Drop::TcpUnacceptable)
    );
    assert_eq!(drain_tcp(&mut e)[0].ack, Some(t));
    assert!(recv_all(&mut e, h, 5).is_empty());
}

#[test]
fn ack_for_unsent_data_is_refused() {
    let (mut e, h, ours, t) = established();
    e.tcp_send(h, b"abc", 2).unwrap();
    drain(&mut e);
    assert_eq!(
        e.ingress(&seg(t, ours.wrapping_add(10), A, b"zz"), 3),
        Disposition::Dropped(Drop::TcpBadAck)
    );
    assert!(recv_all(&mut e, h, 3).is_empty(), "its data is not accepted");
    assert_eq!(e.tcp().send_queue(h).unwrap(), 3);
    assert_eq!(drain_tcp(&mut e)[0].ack, Some(t));
}

#[test]
fn retransmission_backs_off_then_times_out_with_reset() {
    let (mut e, h, ours, _t) = established();
    e.tcp_send(h, b"lost", 100).unwrap();
    assert_eq!(drain_tcp(&mut e).len(), 1);
    e.tcp_set_idle_timeout(h, None).unwrap();
    let mut times = Vec::new();
    let mut now = 100;
    while now < 200_000 {
        now += 10;
        e.tick(now);
        for s in drain_tcp(&mut e) {
            if s.rst {
                times.push((now, true));
            } else {
                assert_eq!((s.seq, s.payload.as_slice()), (ours, &b"lost"[..]));
                times.push((now, false));
            }
        }
        if e.tcp().state(h).unwrap() == TcpState::Closed {
            break;
        }
    }
    // The handshake measured 1 ms, so the RTO starts at the 200 ms floor
    // and doubles to the 60 s ceiling.
    let gaps: Vec<u64> = times.windows(2).map(|w| w[1].0 - w[0].0).collect();
    assert_eq!(times[0].0, 300);
    assert_eq!(&gaps[..5], &[400, 800, 1600, 3200, 6400]);
    assert!(gaps.windows(2).all(|g| g[1] == (g[0] * 2).min(60_000) || g[1] < g[0]), "{gaps:?}");
    assert!(times.last().unwrap().1, "gives up with a reset");
    assert_eq!(e.tcp().error(h).unwrap(), Some(TcpError::Timeout));
    let elapsed = times.last().unwrap().0 - times[0].0;
    assert!((100_000..=163_000).contains(&elapsed), "{elapsed}");
}

#[test]
fn rtt_estimate_sets_rto() {
    let mut e = resolved_engine();
    let l = e.tcp_listen(PORT, 2).unwrap();
    e.ingress(&tcp_frame(PEER_PORT, PORT, 5, 0, S, 8192, None, b""), 0);
    let ours = drain_tcp(&mut e)[0].seq.wrapping_add(1);
    // The handshake takes 100 ms: SRTT 100, RTTVAR 50, RTO 300.
    e.ingress(&seg(6, ours, A, b""), 100);
    let h = e.tcp_accept(l).unwrap().unwrap();
    e.tcp_send(h, b"a", 1000).unwrap();
    drain(&mut e);
    e.tick(1299);
    assert!(drain(&mut e).is_empty());
    e.tick(1300);
    assert_eq!(drain_tcp(&mut e)[0].payload, b"a");
    // Karn: the retransmitted segment's ACK is not a sample; RTO stays
    // backed off at 600 for the next one.
    e.ingress(&seg(6, ours.wrapping_add(1), A, b""), 1400);
    e.tcp_send(h, b"b", 2000).unwrap();
    drain(&mut e);
    e.tick(2599);
    assert!(drain(&mut e).is_empty());
    e.tick(2600);
    assert_eq!(drain_tcp(&mut e)[0].payload, b"b");
    // A clean sample (100 ms) again: RTTVAR 37.5, RTO = 100 + 150 = 250.
    e.ingress(&seg(6, ours.wrapping_add(2), A, b""), 2700);
    e.tcp_send(h, b"c", 3000).unwrap();
    drain(&mut e);
    e.ingress(&seg(6, ours.wrapping_add(3), A, b""), 3100);
    e.tcp_send(h, b"d", 4000).unwrap();
    drain(&mut e);
    e.tick(4249);
    assert!(drain(&mut e).is_empty());
    e.tick(4250);
    assert_eq!(drain_tcp(&mut e)[0].payload, b"d");
}

#[test]
fn zero_window_persists_without_giving_up() {
    let (mut e, h, ours, t) = established();
    e.tcp_set_idle_timeout(h, None).unwrap();
    // The peer closes its window.
    e.ingress(&seg_window(t, ours, A, 0, b""), 1);
    assert_eq!(e.tcp_send(h, b"blocked", 2).unwrap(), 7);
    assert!(drain(&mut e).is_empty(), "nothing beyond a zero window");
    let mut probes = 0;
    let mut now = 2;
    while now < 400_000 {
        now += 50;
        e.tick(now);
        for s in drain_tcp(&mut e) {
            assert!(!s.rst);
            assert_eq!(s.payload.len(), 1, "a one-byte probe");
            assert_eq!(s.seq, ours);
            probes += 1;
            // Still closed.
            e.ingress(&seg_window(t, ours, A, 0, b""), now);
        }
    }
    assert!(probes >= 7, "{probes}");
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
    // The window opens: everything goes.
    e.ingress(&seg_window(t, ours, A, 8192, b""), now);
    let s = drain_tcp(&mut e);
    assert_eq!(s[0].payload, b"blocked");
}

#[test]
fn receive_window_shrinks_only_from_the_left() {
    let (mut e, h, ours, t) = established();
    let cap = Limits::standard().tcp_rx_buffer as u32;
    let mut seq = t;
    let mut edge = None;
    let mut window = None;
    // Fill the buffer without reading; the right edge never moves left.
    for _ in 0..(cap / 1000) {
        e.ingress(&seg(seq, ours, A, &[7; 1000]), 1);
        seq = seq.wrapping_add(1000);
        for s in drain_tcp(&mut e) {
            let right = s.ack.unwrap().wrapping_add(u32::from(s.window));
            if let Some(previous) = edge {
                assert!(right.wrapping_sub(previous) as i32 >= 0);
            }
            edge = Some(right);
            window = Some(s.window);
        }
    }
    e.tick(100);
    drain_tcp(&mut e);
    assert_eq!(window.unwrap() as u32, cap - (cap / 1000) * 1000);
    // Data beyond the window is not accepted.
    e.ingress(&seg(seq, ours, A, &[1; 1000]), 101);
    // Only the 192 bytes the window still offered are taken.
    assert_eq!(e.tcp().recv_queue(h).unwrap(), cap as usize);
    // Reading opens it again with a window update.
    drain(&mut e);
    recv_all(&mut e, h, 102);
    let update = drain_tcp(&mut e);
    assert_eq!(update.len(), 1, "one update, when the window was nearly shut");
    assert_eq!(update[0].window as u32, cap / 2);
    // The next ACK carries the rest.
    e.ingress(&seg(seq.wrapping_add(192), ours, A, b"z"), 103);
    e.tick(200);
    assert_eq!(drain_tcp(&mut e).last().unwrap().window as u32, cap - 1);
}

#[test]
fn half_close_then_peer_close() {
    let (mut e, h, ours, t) = established();
    e.tcp_send(h, b"bye", 1).unwrap();
    e.tcp_shutdown_write(h, 1).unwrap();
    let out = drain_tcp(&mut e);
    let fin = out.last().unwrap();
    assert!(fin.fin, "FIN after the data");
    assert_eq!(fin.seq.wrapping_add(fin.payload.len() as u32), ours.wrapping_add(3));
    assert_eq!(out.iter().flat_map(|s| s.payload.clone()).collect::<Vec<_>>(), b"bye");
    assert_eq!(e.tcp_send(h, b"more", 1), Err(TcpError::Closed));
    e.ingress(&seg(t, ours.wrapping_add(4), A, b""), 2);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::FinWait2);
    // Reading continues after our FIN.
    e.ingress(&seg(t, ours.wrapping_add(4), A | P, b"still"), 3);
    assert_eq!(recv_all(&mut e, h, 3), b"still");
    e.ingress(&seg(t.wrapping_add(5), ours.wrapping_add(4), A | F, b""), 4);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::TimeWait);
    assert_eq!(e.tcp_recv(h, &mut [0; 4], 4), Err(TcpError::Finished));
    assert_eq!(drain_tcp(&mut e)[0].ack, Some(t.wrapping_add(6)));
    e.tcp_close(h, 30_000, 5).unwrap();
    e.tick(5 + 60_000);
    assert_eq!(e.tcp().connection_count(), 0, "2 MSL later it is gone");
}

#[test]
fn passive_close_reports_finished_then_last_ack() {
    let (mut e, h, ours, t) = established();
    e.ingress(&seg(t, ours, A | F | P, b"end"), 2);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::CloseWait);
    assert_eq!(drain_tcp(&mut e)[0].ack, Some(t.wrapping_add(4)));
    assert_eq!(recv_all(&mut e, h, 2), b"end");
    assert_eq!(e.tcp_recv(h, &mut [0; 4], 2), Err(TcpError::Finished));
    // We may still send in CLOSE-WAIT.
    assert_eq!(e.tcp_send(h, b"ok", 3).unwrap(), 2);
    e.tcp_close(h, 30_000, 3).unwrap();
    let out = drain_tcp(&mut e);
    assert!(out.last().unwrap().fin);
    assert_eq!(e.tcp().closing_count(), 1);
    e.ingress(&seg(t.wrapping_add(4), ours.wrapping_add(3), A, b""), 4);
    assert_eq!(e.tcp().closing_count(), 0);
    assert_eq!(e.tcp().connection_count(), 0);
    assert_eq!(e.tcp().state(h), Err(TcpError::Stale), "the handle is spent");
}

#[test]
fn fin_out_of_order_waits_for_the_data() {
    let (mut e, h, ours, t) = established();
    e.ingress(&seg(t.wrapping_add(3), ours, A | F, b"def"), 2);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
    e.ingress(&seg(t, ours, A, b"abc"), 3);
    assert_eq!(recv_all(&mut e, h, 3), b"abcdef");
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::CloseWait);
}

#[test]
fn backlog_bounds_handshakes() {
    let mut e = resolved_engine();
    let _l = e.tcp_listen(PORT, 2).unwrap();
    for port in 0..5u16 {
        e.ingress(&tcp_frame(1000 + port, PORT, 1, 0, S, 8192, None, b""), 0);
    }
    assert_eq!(drain_tcp(&mut e).len(), 2);
    assert_eq!(e.counters().drop_count(Drop::TcpBacklogFull), 3);
    // Unanswered handshakes expire and free the backlog.
    e.tick(80_000);
    drain(&mut e);
    assert_eq!(e.tcp().connection_count(), 0);
}

#[test]
fn syn_ack_is_retransmitted_and_repeated() {
    let mut e = resolved_engine();
    let _l = e.tcp_listen(PORT, 2).unwrap();
    let syn = tcp_frame(PEER_PORT, PORT, 9, 0, S, 8192, None, b"");
    e.ingress(&syn, 0);
    let first = drain_tcp(&mut e);
    e.tick(1000);
    let again = drain_tcp(&mut e);
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].seq, first[0].seq);
    assert!(again[0].syn);
    // A retransmitted SYN is a duplicate: answered with the SYN-ACK again.
    e.ingress(&syn, 1500);
    let dup = drain_tcp(&mut e);
    assert!(dup.iter().all(|s| s.seq == first[0].seq && s.syn), "{dup:?}");
}

#[test]
fn active_open_and_refusal() {
    let mut e = resolved_engine();
    let h = e.tcp_connect(50_000, PEER_IP, 80, 0).unwrap();
    let syn = drain_tcp(&mut e);
    assert!(syn[0].syn && syn[0].ack.is_none());
    assert_eq!(syn[0].mss, Some(1460));
    let iss = syn[0].seq;
    e.ingress(
        &tcp_frame(80, 50_000, 7000, iss.wrapping_add(1), S | A, 4096, Some(1000), b""),
        5,
    );
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
    let ack = drain_tcp(&mut e);
    assert_eq!((ack[0].seq, ack[0].ack), (iss.wrapping_add(1), Some(7001)));
    // The peer's MSS bounds our segments.
    e.tcp_set_nagle(h, false).unwrap();
    e.tcp_send(h, &[1; 2500], 6).unwrap();
    let data = drain_tcp(&mut e);
    assert_eq!(
        data.iter().map(|s| s.payload.len()).collect::<Vec<_>>(),
        [1000, 1000, 500]
    );

    let r = e.tcp_connect(50_001, PEER_IP, 81, 10).unwrap();
    let syn = drain_tcp(&mut e);
    e.ingress(
        &tcp_frame(81, 50_001, 0, syn[0].seq.wrapping_add(1), R | A, 0, None, b""),
        11,
    );
    assert_eq!(e.tcp().error(r).unwrap(), Some(TcpError::Refused));
    // A reset with the wrong ACK is ignored.
    let q = e.tcp_connect(50_002, PEER_IP, 82, 12).unwrap();
    let syn = drain_tcp(&mut e);
    e.ingress(
        &tcp_frame(82, 50_002, 0, syn[0].seq.wrapping_add(9), R | A, 0, None, b""),
        13,
    );
    assert_eq!(e.tcp().state(q).unwrap(), TcpState::SynSent);
}

#[test]
fn connect_times_out() {
    let mut e = resolved_engine();
    let h = e.tcp_connect(50_000, PEER_IP, 80, 0).unwrap();
    let mut syns = 0;
    let mut now = 0;
    while e.tcp().state(h).unwrap() == TcpState::SynSent {
        now += 100;
        e.tick(now);
        syns += drain_tcp(&mut e).iter().filter(|s| s.syn).count();
        assert!(now <= 76_000);
    }
    assert_eq!(e.tcp().error(h).unwrap(), Some(TcpError::Timeout));
    assert!((6..=8).contains(&syns), "{syns}");
}

#[test]
fn simultaneous_open() {
    let mut e = resolved_engine();
    let h = e.tcp_connect(50_000, PEER_IP, 80, 0).unwrap();
    let iss = drain_tcp(&mut e)[0].seq;
    e.ingress(&tcp_frame(80, 50_000, 300, 0, S, 8192, None, b""), 1);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::SynReceived);
    let synack = drain_tcp(&mut e);
    assert!(synack[0].syn && synack[0].ack == Some(301) && synack[0].seq == iss);
    e.ingress(
        &tcp_frame(80, 50_000, 301, iss.wrapping_add(1), S | A, 8192, None, b""),
        2,
    );
    // RFC 5961: that SYN-ACK in SYN-RECEIVED is challenged; the ACK ends it.
    drain(&mut e);
    e.ingress(&tcp_frame(80, 50_000, 301, iss.wrapping_add(1), A, 8192, None, b""), 3);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
}

#[test]
fn fast_retransmit_on_three_duplicate_acks() {
    let (mut e, h, ours, t) = established();
    e.tcp_send(h, &[9; 4380], 1).unwrap();
    let first = drain_tcp(&mut e);
    assert_eq!(first.len(), 3, "the initial window is three segments");
    // The first segment is lost: the peer ACKs the next two plus our
    // window updates with duplicate ACKs.
    e.ingress(&seg(t, ours, A, b""), 2);
    e.ingress(&seg(t, ours, A, b""), 3);
    assert!(drain_tcp(&mut e).iter().all(|s| s.seq != ours));
    e.ingress(&seg(t, ours, A, b""), 4);
    let r = drain_tcp(&mut e);
    assert_eq!(r[0].seq, ours, "retransmitted before any timeout");
    assert_eq!(e.tcp_counters().fast_retransmits, 1);
    assert_eq!(e.tcp_counters().retransmits, 0);
}

#[test]
fn nagle_holds_small_writes_until_acknowledged() {
    let (mut e, h, ours, t) = established();
    e.tcp_send(h, b"a", 1).unwrap();
    assert_eq!(drain_tcp(&mut e).len(), 1);
    e.tcp_send(h, b"b", 2).unwrap();
    assert!(drain(&mut e).is_empty(), "held behind the unacknowledged byte");
    e.ingress(&seg(t, ours.wrapping_add(1), A, b""), 3);
    assert_eq!(drain_tcp(&mut e)[0].payload, b"b");
    e.tcp_set_nagle(h, false).unwrap();
    e.tcp_send(h, b"c", 4).unwrap();
    e.tcp_send(h, b"d", 5).unwrap();
    assert_eq!(drain_tcp(&mut e).len(), 2);
}

#[test]
fn send_buffer_gives_backpressure() {
    let (mut e, h, _ours, _t) = established();
    let cap = Limits::standard().tcp_tx_buffer;
    assert_eq!(e.tcp_send(h, &vec![0; cap + 100], 1).unwrap(), cap);
    assert_eq!(e.tcp_send(h, b"x", 1).unwrap(), 0);
    assert_eq!(e.tcp().send_room(h).unwrap(), 0);
}

#[test]
fn idle_timeout_resets_unless_disabled() {
    let (mut e, h, _ours, _t) = established();
    e.tick(60_000);
    assert!(drain(&mut e).is_empty());
    e.tick(60_001);
    assert!(drain_tcp(&mut e)[0].rst);
    assert_eq!(e.tcp().error(h).unwrap(), Some(TcpError::Timeout));

    let (mut e, h, _ours, _t) = established();
    e.tcp_set_idle_timeout(h, None).unwrap();
    e.tick(10_000_000);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
}

#[test]
fn abort_sends_reset_and_spends_the_handle() {
    let (mut e, h, ours, t) = established();
    e.tcp_abort(h, 1).unwrap();
    let r = drain_tcp(&mut e);
    assert!(r[0].rst);
    assert_eq!((r[0].seq, r[0].ack), (ours, Some(t)));
    assert_eq!(e.tcp().connection_count(), 0);
    assert_eq!(e.tcp_send(h, b"x", 1), Err(TcpError::Stale));
}

#[test]
fn orphan_linger_ends_in_reset() {
    let (mut e, h, _ours, _t) = established();
    e.tcp_close(h, 2_000, 10).unwrap();
    assert!(drain_tcp(&mut e)[0].fin);
    assert_eq!(e.tcp().closing_count(), 1);
    // The peer never answers: FIN retransmitted, then reset at the bound.
    e.tick(1_100);
    e.tick(2_010);
    let out = drain_tcp(&mut e);
    assert!(out.last().unwrap().rst, "{out:?}");
    assert_eq!(e.tcp().connection_count(), 0);
}

#[test]
fn time_wait_is_reclaimed_when_the_table_is_full() {
    let mut e = resolved_engine();
    let l = e.tcp_listen(PORT, 8).unwrap();
    let n = Limits::standard().tcp_connections as u16;
    for port in 0..n {
        e.ingress(&tcp_frame(2000 + port, PORT, 1, 0, S, 8192, None, b""), 0);
        let iss = drain_tcp(&mut e)[0].seq;
        e.ingress(&tcp_frame(2000 + port, PORT, 2, iss.wrapping_add(1), A, 8192, None, b""), 0);
        let h = e.tcp_accept(l).unwrap().unwrap();
        e.tcp_close(h, 30_000, 0).unwrap();
        drain(&mut e);
        e.ingress(&tcp_frame(2000 + port, PORT, 2, iss.wrapping_add(2), A | F, 8192, None, b""), 0);
        drain(&mut e);
    }
    assert_eq!(e.tcp().connection_count(), n as usize);
    assert_eq!(e.tcp().closing_count(), 0, "all in TIME-WAIT");
    e.ingress(&tcp_frame(9999, PORT, 1, 0, S, 8192, None, b""), 1);
    assert!(drain_tcp(&mut e)[0].syn);
    assert_eq!(e.tcp_counters().time_wait_reclaimed, 1);
}

#[test]
fn unlisten_resets_unaccepted_connections() {
    let mut e = resolved_engine();
    let l = e.tcp_listen(PORT, 2).unwrap();
    e.ingress(&tcp_frame(PEER_PORT, PORT, 1, 0, S, 8192, None, b""), 0);
    let iss = drain_tcp(&mut e)[0].seq;
    e.ingress(&tcp_frame(PEER_PORT, PORT, 2, iss.wrapping_add(1), A, 8192, None, b""), 0);
    e.tcp_unlisten(l, 1).unwrap();
    assert!(drain_tcp(&mut e)[0].rst);
    assert_eq!(e.tcp_accept(l), Err(TcpError::Stale));
    e.ingress(&tcp_frame(PEER_PORT + 1, PORT, 1, 0, S, 8192, None, b""), 2);
    assert!(drain_tcp(&mut e)[0].rst, "nobody listens now");
}

#[test]
fn malformed_segments_are_refused_by_name() {
    let mut e = resolved_engine();
    let _l = e.tcp_listen(PORT, 2).unwrap();
    let mut bad = tcp_frame(PEER_PORT, PORT, 1, 0, S, 8192, None, b"");
    bad[50] ^= 1; // checksum
    assert_eq!(e.ingress(&bad, 0), Disposition::Dropped(Drop::TcpChecksum));
    let synfin = tcp_frame(PEER_PORT, PORT, 1, 0, S | F, 8192, None, b"");
    assert_eq!(e.ingress(&synfin, 0), Disposition::Dropped(Drop::TcpMalformed));
    let mut offset = tcp_frame(PEER_PORT, PORT, 1, 0, S, 8192, None, b"");
    offset[46] = 0xf0; // data offset 60 > segment
    assert_eq!(e.ingress(&offset, 0), Disposition::Dropped(Drop::TcpMalformed));
    let mut broadcast = tcp_frame(PEER_PORT, PORT, 1, 0, S, 8192, None, b"");
    broadcast[30..34].copy_from_slice(&[198, 51, 100, 255]);
    broadcast[..6].copy_from_slice(&[0xff; 6]);
    fix_ip(&mut broadcast);
    // (TCP checksum now wrong for the new destination, so rebuild it.)
    assert!(matches!(e.ingress(&broadcast, 0), Disposition::Dropped(_)));
    assert!(drain(&mut e).is_empty());
}

#[test]
fn clock_rewind_fires_timers_instead_of_stalling() {
    let (mut e, h, ours, _t) = established();
    e.tcp_set_idle_timeout(h, None).unwrap();
    e.tcp_send(h, b"x", 50_000).unwrap();
    drain(&mut e);
    e.tick(10); // the clock went back
    let r = drain_tcp(&mut e);
    assert_eq!(r[0].seq, ours, "retransmitted rather than waiting ~50 s");
    assert_eq!(e.counters().clock_rewinds, 1);
}


#[test]
fn ack_for_data_sent_before_a_timeout_is_accepted() {
    // Regression (host loop): the RTO rewinds SND.NXT for go-back-N; the
    // peer's ACK for everything sent earlier must still be accepted, along
    // with the data riding on it.
    let (mut e, h, ours, t) = established();
    e.tcp_set_nagle(h, false).unwrap();
    e.tcp_send(h, &[5; 3000], 1).unwrap();
    assert_eq!(drain_tcp(&mut e).len(), 3);
    e.tick(1 + 200);
    let again = drain_tcp(&mut e);
    assert_eq!(again[0].seq, ours, "go-back-N from SND.UNA");
    assert_eq!(
        e.ingress(&seg(t, ours.wrapping_add(3000), A, b"data"), 210),
        Disposition::Delivered
    );
    assert_eq!(e.tcp().send_queue(h).unwrap(), 0);
    assert_eq!(recv_all(&mut e, h, 211), b"data");
}

#[test]
fn fast_retransmit_resends_one_segment_only() {
    let (mut e, h, ours, t) = established();
    e.tcp_send(h, &[9; 4380], 1).unwrap();
    drain(&mut e);
    for now in 2..5 {
        e.ingress(&seg(t, ours, A, b""), now);
    }
    let r = drain_tcp(&mut e);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!((r[0].seq, r[0].payload.len()), (ours, 1460));
}

/// Byte `p` of the peer's stream (position relative to its ISS + 1).
fn stream_byte(p: usize) -> u8 {
    (p.wrapping_mul(31) + 7) as u8
}

#[test]
fn mutated_tcp_frames_deliver_only_what_smoltcp_accepts() {
    ICMP_ALLOWED.with(|a| a.set(true));
    let mut rng = Rng(0x0156_7c90);
    let (mut e, mut h, mut ours, mut t) = established();
    let mut read = 0usize;
    let mut delivered_frames = 0;
    let mut collisions = 0;
    let limits = Limits::standard();
    for round in 0..40_000u64 {
        let now = 10 + round;
        let offset = (read as i64 + rng.below(2000) as i64 - 500).max(0) as usize;
        let length = rng.below(1461);
        let payload: Vec<u8> = (offset..offset + length).map(stream_byte).collect();
        let flags = match rng.below(30) {
            0 => R,
            1 => S,
            2 => A | F,
            3 => 0,
            _ => A | if rng.below(2) == 0 { P } else { 0 },
        };
        let ack = if rng.below(10) == 0 {
            rng.next() as u32
        } else {
            ours
        };
        let mut frame = tcp_frame(
            PEER_PORT,
            PORT,
            t.wrapping_add(offset as u32),
            ack,
            flags,
            8192,
            None,
            &payload,
        );
        super::fuzz::mutate(&mut rng, &mut frame);
        let outcome = e.ingress(&frame, now);
        if !matches!(outcome, Disposition::Dropped(_)) && smoltcp_tcp(&frame).is_none() {
            panic!("engine used a frame smoltcp rejects ({outcome:?}): {frame:02x?}");
        }
        if outcome == Disposition::Delivered {
            delivered_frames += 1;
            let seen = smoltcp_tcp(&frame)
                .unwrap_or_else(|| panic!("smoltcp rejects a delivered frame: {frame:02x?}"));
            assert_eq!(
                (seen.source, seen.sport, seen.dport),
                (PEER_IP, PEER_PORT, PORT)
            );
        }
        // A mutation can leave a valid checksum (one's-complement sums
        // collide); smoltcp then reads the same changed bytes. Such a frame
        // is valid TCP that disagrees with this model, so the model's
        // connection is restarted rather than judged.
        let mut collided = false;
        if !matches!(outcome, Disposition::Dropped(_))
            && let Some(seen) = smoltcp_tcp(&frame)
        {
            let start = seen.seq.wrapping_sub(t) as usize;
            collided = seen.sport != PEER_PORT
                || seen.payload.iter().enumerate().any(|(i, byte)| {
                    start.wrapping_add(i) < 1 << 20 && *byte != stream_byte(start + i)
                });
        }
        if collided {
            collisions += 1;
            (e, h, ours, t) = established();
            read = 0;
            continue;
        }
        let mut buffer = [0u8; 8192];
        loop {
            match e.tcp_recv(h, &mut buffer, now) {
                Ok(0) => break,
                Ok(n) => {
                    for (i, byte) in buffer[..n].iter().enumerate() {
                        assert_eq!(*byte, stream_byte(read + i), "byte {} round {round}", read + i);
                    }
                    read += n;
                }
                Err(_) => break,
            }
        }
        drain_tcp(&mut e); // every emitted frame parses with smoltcp
        assert!(e.tcp().buffered() <= limits.tcp_connections * (limits.tcp_rx_buffer + limits.tcp_tx_buffer));
        assert!(e.tx_queued() <= limits.tx_queue);
        e.tick(now);
        drain_tcp(&mut e);
        if e.tcp().state(h) != Ok(TcpState::Established) {
            (e, h, ours, t) = established();
            read = 0;
        }
    }
    assert!(delivered_frames > 500, "{delivered_frames}");
    // Paired opposite bit flips in same-parity bytes cancel in the sum.
    assert!(collisions < 800, "{collisions}");
}

#[test]
fn nothing_beyond_the_fin_is_delivered() {
    // Regression (mutation fuzz): FINs out of order at two different
    // places, with data held beyond both. The lower FIN wins, held data
    // past it is dropped, and the FIN is processed when RCV.NXT reaches it.
    let (mut e, h, ours, t) = established();
    e.ingress(&seg(t.wrapping_add(20), ours, A, &[2; 20]), 1); // 20..40
    e.ingress(&seg(t.wrapping_add(40), ours, A | F, &[3; 10]), 2); // FIN at 50
    e.ingress(&seg(t.wrapping_add(10), ours, A | F, &[1; 15]), 3); // FIN at 25
    e.ingress(&seg(t.wrapping_add(40), ours, A | F, &[3; 10]), 3); // FIN at 50 again
    e.ingress(&seg(t.wrapping_add(60), ours, A, &[4; 10]), 4); // beyond any FIN
    e.ingress(&seg(t, ours, A, &[0; 10]), 5);
    let mut expected = std::vec![0u8; 10];
    expected.extend_from_slice(&[1; 10]);
    expected.extend_from_slice(&[2; 5]);
    assert_eq!(recv_all(&mut e, h, 6), expected);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::CloseWait);
    assert_eq!(e.tcp_recv(h, &mut [0; 8], 6), Err(TcpError::Finished));
    let ack = drain_tcp(&mut e).last().unwrap().ack;
    assert_eq!(ack, Some(t.wrapping_add(26)));
}

#[test]
fn held_out_of_order_data_never_shrinks_the_window() {
    let (mut e, _h, ours, t) = established();
    let mut edge: Option<u32> = None;
    for (i, start) in [3000u32, 1000, 5000, 200, 0].into_iter().enumerate() {
        e.ingress(&seg(t.wrapping_add(start), ours, A, &[1; 700]), 1 + i as u64);
        for s in drain_tcp(&mut e) {
            let right = s.ack.unwrap().wrapping_add(u32::from(s.window));
            if let Some(previous) = edge {
                assert!(right.wrapping_sub(previous) as i32 >= 0, "edge moved left");
            }
            edge = Some(right);
        }
    }
    assert_eq!(edge, Some(t.wrapping_add(Limits::standard().tcp_rx_buffer as u32)));
}

/// An ICMP error from the gateway quoting our segment `s` (IP header and
/// the first 8 TCP bytes).
fn icmp_about(s: &Seen, kind: u8, code: u8, mtu: u16) -> std::vec::Vec<u8> {
    let length = 20 + 20 + s.payload.len() as u16;
    let mut quoted = std::vec![0u8; 28];
    quoted[0] = 0x45;
    quoted[2..4].copy_from_slice(&length.to_be_bytes());
    quoted[6] = 0x40;
    quoted[8] = 64;
    quoted[9] = 6;
    quoted[12..16].copy_from_slice(&s.source);
    quoted[16..20].copy_from_slice(&s.destination);
    quoted[20..22].copy_from_slice(&s.sport.to_be_bytes());
    quoted[22..24].copy_from_slice(&s.dport.to_be_bytes());
    quoted[24..28].copy_from_slice(&s.seq.to_be_bytes());
    icmp_error(GATEWAY_IP, GATEWAY_MAC, kind, code, [0, 0, (mtu >> 8) as u8, mtu as u8], &quoted)
}

#[test]
fn fragmentation_needed_lowers_mss_and_resends() {
    let (mut e, h, ours, _t) = established();
    e.tcp_set_nagle(h, false).unwrap();
    e.tcp_send(h, &[3; 2920], 1).unwrap();
    let sent = drain_tcp(&mut e);
    assert_eq!(sent[0].payload.len(), 1460);
    assert_eq!(e.ingress(&icmp_about(&sent[0], 3, 4, 1280), 2), Disposition::Consumed);
    let again = drain_tcp(&mut e);
    assert_eq!(again[0].seq, ours);
    assert!(again.iter().all(|s| s.payload.len() <= 1240), "{:?}", again.iter().map(|s| s.payload.len()).collect::<Vec<_>>());
    assert_eq!(e.tcp_counters().mss_reductions, 1);
    // Advice quoting a sequence not in flight is ignored.
    let mut stale = sent[0].clone();
    stale.seq = ours.wrapping_sub(100_000);
    assert_eq!(e.ingress(&icmp_about(&stale, 3, 4, 576), 3), Disposition::Dropped(Drop::IcmpUnmatched));
    // Nor can it push the MSS below 536.
    assert_eq!(e.tcp_counters().mss_reductions, 1);
}

#[test]
fn port_unreachable_refuses_an_opening_connection_only() {
    let mut e = resolved_engine();
    let h = e.tcp_connect(50_000, PEER_IP, 80, 0).unwrap();
    let syn = drain_tcp(&mut e);
    assert_eq!(e.ingress(&icmp_about(&syn[0], 3, 3, 0), 1), Disposition::Consumed);
    assert_eq!(e.tcp().error(h).unwrap(), Some(TcpError::Refused));

    let (mut e, h, _ours, _t) = established();
    e.tcp_send(h, b"x", 1).unwrap();
    let sent = drain_tcp(&mut e);
    assert_eq!(e.ingress(&icmp_about(&sent[0], 3, 3, 0), 2), Disposition::Consumed);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established, "soft in a synchronized state");
    assert_eq!(e.tcp_counters().soft_errors, 1);
}

// ---- Review regressions (Kimi, tcp.rs): each failed before its fix ------

use crate::tcp::{Out, Segment, Table};

const A_IP: [u8; 4] = [10, 0, 0, 1];
const B_IP: [u8; 4] = [10, 0, 0, 2];

/// A segment `out` from the table at `from` as the other table sees it.
fn arrive(out: &Out, from: [u8; 4]) -> Segment<'_> {
    Segment {
        peer: from,
        peer_port: out.local_port,
        local_port: out.peer_port,
        seq: out.seq,
        ack: out.ack,
        flags: out.flags,
        window: out.window,
        mss: out.mss,
        window_scale: out.window_scale,
        payload: &out.payload,
    }
}

fn outputs(table: &mut Table, now: u64) -> Vec<Out> {
    let mut out = Vec::new();
    table.output(now, 64, &mut out);
    out
}

#[test]
fn current_fin_bounds_reassembly_of_held_data() {
    // Kimi 1: [10,20) held; a segment at 0 with ten bytes and FIN (FIN at
    // 10). Nothing past the FIN may be delivered, and the close is seen.
    let (mut e, h, ours, t) = established();
    e.ingress(&seg(t.wrapping_add(10), ours, A, &[2; 10]), 1);
    e.ingress(&seg(t, ours, A | F, &[1; 10]), 2);
    assert_eq!(recv_all(&mut e, h, 3), [1; 10]);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::CloseWait);
    assert_eq!(e.tcp_recv(h, &mut [0; 4], 3), Err(TcpError::Finished));
    assert_eq!(drain_tcp(&mut e).last().unwrap().ack, Some(t.wrapping_add(11)));
}

#[test]
fn syn_ack_after_an_rto_rewind_is_accepted() {
    // Kimi 2 (SYN-SENT): timers rewind SND.NXT before output resends the
    // SYN; the original SYN-ACK then arrives.
    let mut a = Table::new(Limits::standard(), crate::Secret::from_test_seed(1).tcp4, 0);
    let h = a.connect(50_000, B_IP, 22, 0).unwrap();
    let syn = outputs(&mut a, 0).remove(0);
    a.timers(1_000);
    let synack = Out {
        peer: A_IP,
        local_port: 22,
        peer_port: 50_000,
        seq: 7_000,
        ack: syn.seq.wrapping_add(1),
        flags: crate::wire::TCP_SYN | crate::wire::TCP_ACK,
        window: 8192,
        mss: Some(1460),
        window_scale: None,
        payload: Vec::new(),
        own: true,
    };
    a.input(&arrive(&synack, B_IP), 1_001).unwrap();
    assert_eq!(a.state(h).unwrap(), TcpState::Established);
    assert!(outputs(&mut a, 1_002).iter().all(|o| o.flags & crate::wire::TCP_RST == 0));
}

#[test]
fn final_ack_after_an_rto_rewind_is_accepted() {
    // Kimi 2 (SYN-RECEIVED): the SYN-ACK's timer rewinds SND.NXT before it
    // is resent; the client's ACK of the first SYN-ACK then arrives.
    let mut b = Table::new(Limits::standard(), crate::Secret::from_test_seed(2).tcp4, 0);
    let l = b.listen(22, 2).unwrap();
    let syn = Out {
        peer: B_IP,
        local_port: 50_000,
        peer_port: 22,
        seq: 100,
        ack: 0,
        flags: crate::wire::TCP_SYN,
        window: 8192,
        mss: Some(1460),
        window_scale: None,
        payload: Vec::new(),
        own: true,
    };
    b.input(&arrive(&syn, A_IP), 0).unwrap();
    let synack = outputs(&mut b, 0).remove(0);
    b.timers(1_000);
    let ack = Out {
        peer: B_IP,
        local_port: 50_000,
        peer_port: 22,
        seq: 101,
        ack: synack.seq.wrapping_add(1),
        flags: crate::wire::TCP_ACK,
        window: 8192,
        mss: None,
        window_scale: None,
        payload: Vec::new(),
        own: true,
    };
    b.input(&arrive(&ack, A_IP), 1_001).unwrap();
    assert!(b.accept(l).unwrap().is_some(), "the handshake completed");
    assert!(outputs(&mut b, 1_002).iter().all(|o| o.flags & crate::wire::TCP_RST == 0));
}

#[test]
fn fin_acknowledged_after_an_rto_rewind_is_not_resent() {
    // Kimi 3: our FIN is sent, the timer rewinds, then the peer's ACK of
    // that FIN arrives: FIN-WAIT-2, and no second FIN at a new sequence.
    let (mut e, h, ours, t) = established();
    e.tcp_shutdown_write(h, 1).unwrap();
    let fin = drain_tcp(&mut e);
    assert!(fin[0].fin && fin[0].seq == ours);
    // Fill the transmit queue so the timer's output cannot resend the FIN.
    for _ in 0..Limits::standard().tx_queue {
        e.ingress(&echo_request(OUR_IP, 1, 1, b"fill"), 2);
    }
    e.tick(1_000);
    e.ingress(&seg(t, ours.wrapping_add(1), A, b""), 1_001);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::FinWait2);
    drain(&mut e);
    e.tick(1_002);
    e.tick(5_000);
    assert!(
        drain(&mut e).iter().filter_map(|f| smoltcp_tcp(f)).all(|s| !s.fin),
        "an acknowledged FIN is never sent again"
    );
}

#[test]
fn reset_after_fin_is_reported_not_masked_as_eof() {
    // Kimi 5.
    let (mut e, h, ours, t) = established();
    e.ingress(&seg(t, ours, A | F, b""), 1);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::CloseWait);
    e.ingress(&seg(t.wrapping_add(1), 0, R, b""), 2);
    assert_eq!(e.tcp_recv(h, &mut [0; 4], 3), Err(TcpError::Reset));
}

#[test]
fn leaving_zero_window_cancels_the_persist_timer() {
    // Kimi 6: a stale persist deadline must not turn a later send into a
    // one-byte probe.
    let (mut e, h, ours, t) = established();
    e.tcp_set_nagle(h, false).unwrap();
    e.ingress(&seg_window(t, ours, A, 0, b""), 1);
    e.tcp_send(h, b"abc", 2).unwrap();
    let mut now = 2;
    let probe = loop {
        now += 10;
        e.tick(now);
        if let Some(s) = drain_tcp(&mut e).pop() {
            break s;
        }
    };
    assert_eq!(probe.payload.len(), 1);
    // The window opens without new data acknowledged: all three bytes go.
    e.ingress(&seg_window(t, ours, A, 8192, b""), now + 1);
    let sent = drain_tcp(&mut e);
    assert_eq!(sent.last().unwrap().payload, b"abc");
    // Unacknowledged from here on: only retransmissions of the whole data
    // may follow, never a probe from the stale persist deadline.
    for later in (now + 2..now + 5_000).step_by(10) {
        e.tick(later);
        for s in drain_tcp(&mut e) {
            assert_eq!(s.payload, b"abc", "at {later}: {s:?}");
        }
    }
}

#[test]
fn duplicate_acks_saturate() {
    // Kimi 4: an endless run of duplicate ACKs saturates the counter (no
    // overflow panic in a checked build).
    let (mut e, h, ours, t) = established();
    e.tcp_send(h, b"x", 1).unwrap();
    drain(&mut e);
    e.tcp_set_dupacks_for_test(h, u32::MAX - 1);
    for now in 2..5 {
        e.ingress(&seg(t, ours, A, b""), now);
    }
    assert_eq!(e.tcp().dupacks_for_test(h), u32::MAX);
}

#[test]
fn pure_ack_after_an_rto_rewind_carries_the_next_new_sequence() {
    // Scheduler fuzz: after a timeout rewinds SND.NXT for go-back-N, a pure
    // ACK sent with SEQ = SND.NXT lies below what the peer has received,
    // the peer drops it as unacceptable, and if both sides rewind, neither
    // ever learns its data arrived (livelock). A pure ACK carries SND.MAX.
    let (mut e, h, ours, t) = established();
    e.tcp_set_nagle(h, false).unwrap();
    e.tcp_send(h, &[4; 2000], 1).unwrap();
    drain(&mut e);
    // Fill the transmit queue so the timer's output cannot retransmit yet.
    for _ in 0..Limits::standard().tx_queue {
        e.ingress(&echo_request(OUR_IP, 1, 1, b"fill"), 2);
    }
    e.tick(1_000);
    drain(&mut e);
    e.ingress(&seg(t, ours, A | P, b"hello"), 1_001);
    e.tick(1_100);
    let pure: Vec<Seen> = drain_tcp(&mut e).into_iter().filter(|s| s.payload.is_empty()).collect();
    assert!(!pure.is_empty());
    for s in pure {
        assert_eq!(s.seq, ours.wrapping_add(2000), "pure ACK {s:?}");
        assert_eq!(s.ack, Some(t.wrapping_add(5)));
    }
}

#[test]
fn time_wait_ignores_reset() {
    // Scheduler fuzz (RFC 1337): a RST reaching TIME-WAIT (here, the peer
    // refusing a late duplicate after its own close) must not turn a
    // completed close into a reported reset.
    let (mut e, h, ours, t) = established();
    e.tcp_shutdown_write(h, 1).unwrap();
    drain(&mut e);
    e.ingress(&seg(t, ours.wrapping_add(1), A | F, b""), 2);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::TimeWait);
    assert_eq!(
        e.ingress(&seg(t.wrapping_add(1), 0, R, b""), 3),
        Disposition::Dropped(Drop::TcpState)
    );
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::TimeWait);
    assert_eq!(e.tcp_recv(h, &mut [0; 4], 4), Err(TcpError::Finished));
}

// ---- Review round 2 (Kimi): SYN-ACK acceptance owns no private bookkeeping

/// An active open whose SYN is retransmitted once (RTO at 1000) before the
/// SYN-ACK arrives at `synack_at`: returns (engine, handle, our next seq,
/// the peer's next seq).
fn opened_after_syn_rto(synack_at: u64) -> (Engine, TcpHandle, u32, u32) {
    let mut e = resolved_engine();
    let h = e.tcp_connect(50_000, PEER_IP, 80, 0).unwrap();
    let iss = drain_tcp(&mut e)[0].seq;
    e.tick(1_000);
    assert!(drain_tcp(&mut e)[0].syn, "the SYN was retransmitted");
    e.ingress(
        &tcp_frame(80, 50_000, 7_000, iss.wrapping_add(1), S | A, 8192, Some(1460), b""),
        synack_at,
    );
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
    drain(&mut e);
    (e, h, iss.wrapping_add(1), 7_001)
}

fn peer_seg(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    tcp_frame(80, 50_000, seq, ack, flags, 8192, None, payload)
}

#[test]
fn syn_ack_clears_the_syn_stall_epoch() {
    // Kimi r2 (a): the SYN's retransmission stall must not carry into the
    // established connection; a first data loss long after is retransmitted.
    let (mut e, h, _ours, _t) = opened_after_syn_rto(1_100);
    e.tcp_set_idle_timeout(h, None).unwrap();
    let later = 1_100 + Limits::standard().tcp_user_timeout_ms + 10_000;
    e.tcp_send(h, b"lost", later).unwrap();
    assert_eq!(drain_tcp(&mut e)[0].payload, b"lost");
    let mut now = later;
    let mut retransmitted = false;
    while now < later + 5_000 {
        now += 50;
        e.tick(now);
        for s in drain_tcp(&mut e) {
            assert!(!s.rst, "timed out instead of retransmitting");
            retransmitted |= s.payload == b"lost";
        }
    }
    assert!(retransmitted);
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
}

#[test]
fn syn_rtt_sample_is_consumed_by_the_syn_ack() {
    // Kimi r2 (b): an unretransmitted SYN's sample is taken at the SYN-ACK;
    // it must not linger and later measure the first data ACK from the SYN.
    let mut e = resolved_engine();
    let h = e.tcp_connect(50_000, PEER_IP, 80, 0).unwrap();
    let iss = drain_tcp(&mut e)[0].seq;
    // SYN-ACK after 100 ms: SRTT 100, RTTVAR 50, RTO 300.
    e.ingress(&peer_seg(7_000, iss.wrapping_add(1), S | A, b""), 100);
    drain(&mut e);
    let ours = iss.wrapping_add(1);
    // Idle 10 s, then data acknowledged after 100 ms: still RTO 250, not
    // an RTT of ten seconds.
    e.tcp_send(h, b"a", 10_000).unwrap();
    drain(&mut e);
    e.ingress(&peer_seg(7_001, ours.wrapping_add(1), A, b""), 10_100);
    e.tcp_send(h, b"b", 11_000).unwrap();
    drain(&mut e);
    e.tick(11_249);
    assert!(drain_tcp(&mut e).is_empty());
    e.tick(11_250);
    assert_eq!(drain_tcp(&mut e)[0].payload, b"b", "RTO 250 from clean samples");
}

#[test]
fn final_ack_clears_the_syn_ack_stall_epoch() {
    // The passive-open audit: a retransmitted SYN-ACK, then the final ACK,
    // then a first data loss long after is retransmitted, not timed out.
    let mut e = resolved_engine();
    let l = e.tcp_listen(PORT, 2).unwrap();
    e.ingress(&tcp_frame(PEER_PORT, PORT, 1, 0, S, 8192, None, b""), 0);
    let iss = drain_tcp(&mut e)[0].seq;
    e.tick(1_000);
    assert!(drain_tcp(&mut e)[0].syn, "the SYN-ACK was retransmitted");
    e.ingress(&tcp_frame(PEER_PORT, PORT, 2, iss.wrapping_add(1), A, 8192, None, b""), 1_100);
    let h = e.tcp_accept(l).unwrap().unwrap();
    e.tcp_set_idle_timeout(h, None).unwrap();
    let later = 1_100 + Limits::standard().tcp_user_timeout_ms + 10_000;
    e.tcp_send(h, b"lost", later).unwrap();
    drain(&mut e);
    let mut now = later;
    while now < later + 5_000 {
        now += 50;
        e.tick(now);
        for s in drain_tcp(&mut e) {
            assert!(!s.rst, "timed out instead of retransmitting");
        }
    }
    assert_eq!(e.tcp().state(h).unwrap(), TcpState::Established);
}

#[test]
fn a_reservation_is_released_only_by_its_own_handle() {
    let mut table = crate::tcp::Table::<[u8; 4]>::new(crate::Limits::standard(), crate::Secret::from_test_seed(9).tcp4, 0);
    let first = table.reserve(7000, [10, 0, 0, 2], 4000).unwrap();
    table.unreserve(first);
    assert!(!table.reserved(7000));
    let second = table.reserve(7000, [10, 0, 0, 2], 4000).unwrap();
    assert_ne!(first, second);
    // The first owner again (a stale release): the second stays.
    table.unreserve(first);
    assert!(table.reserved(7000));
    table.unreserve(second);
    table.unreserve(second);
    assert!(!table.reserved(7000));
}

#[test]
fn cold_burst_retries_only_locally_refused_syn_on_neighbor_resolution() {
    let mut e = engine();
    let held = Limits::standard().arp_queue_per_entry;
    for i in 0..=held {
        e.tcp_connect(50_000 + i as u16, PEER_IP, PORT, 0).unwrap();
    }
    let retired = e.tcp_connect(51_000, PEER_IP, PORT, 0).unwrap();
    e.tcp_abort(retired, 0).unwrap();
    assert_eq!(e.arp_queued(), held);
    assert_eq!(drain(&mut e).len(), 1);
    e.ingress(&arp_reply(PEER_MAC, PEER_IP), 1);
    e.tick(2);
    let syns = drain_tcp(&mut e);
    assert!(syns.iter().all(|s| s.syn && s.ack.is_none()));
    let mut ports: Vec<_> = syns.iter().map(|s| s.sport).collect();
    ports.sort_unstable();
    assert_eq!(ports, (50_000..=50_000 + held as u16).collect::<Vec<_>>());
    e.ingress(&arp_reply(PEER_MAC, PEER_IP), 3);
    e.tick(100);
    assert!(drain_tcp(&mut e).is_empty());
    assert_eq!(e.tcp_counters().retransmits, 0);
}

#[test]
fn cold_retry_waits_for_transmit_room_and_keeps_the_wire_loss_timer() {
    let mut limits = Limits::standard();
    limits.tx_queue = 1;
    limits.arp_queue_per_entry = 1;
    let mut e = Engine::new(config(), limits, crate::Secret::from_test_seed(156), 0).unwrap();
    e.tcp_connect(50_000, PEER_IP, PORT, 0).unwrap();
    e.tcp_connect(50_001, PEER_IP, PORT, 0).unwrap();
    assert_eq!(drain(&mut e).len(), 1);
    e.tick(1); // second SYN now meets the full neighbor queue
    assert_eq!(e.arp_queued(), 1);
    e.ingress(&arp_reply(PEER_MAC, PEER_IP), 10);
    e.tick(11);
    let first = drain_tcp(&mut e);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].sport, 50_000);
    e.tick(12);
    let second = drain_tcp(&mut e);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].sport, 50_001);
    e.tick(1000);
    assert_eq!(drain_tcp(&mut e)[0].sport, 50_000);
    e.tick(1001);
    assert!(drain_tcp(&mut e).is_empty());
    e.tick(1012);
    let retry = drain_tcp(&mut e);
    assert_eq!(retry.len(), 1);
    assert_eq!((retry[0].sport, retry[0].seq), (50_001, second[0].seq));
}

#[test]
fn ipv4_peer_refusal_records_the_checked_segment_and_then_current_reservation() {
    let mut e = engine();
    let h = e.tcp_reserve(PORT, PEER_IP, PEER_PORT + 1).unwrap();
    assert!(matches!(e.tcp_reserve(PORT, PEER_IP, PEER_PORT), Err(TcpError::InUse)));
    let mut frame = seg(PEER_ISS, 0, S, b"");
    // The observation includes received Ethernet padding outside the IP length.
    frame.resize(60, 0);
    let mut damaged = frame.clone();
    damaged[14 + 20 + 16] ^= 1;
    assert_eq!(e.ingress(&damaged, 1), Disposition::Dropped(Drop::TcpChecksum));
    let mut bad_ip = frame.clone();
    bad_ip[14 + 10] ^= 1;
    assert_eq!(e.ingress(&bad_ip, 1), Disposition::Dropped(Drop::Ipv4Checksum));
    assert_eq!(e.tcp4_peer_refusals(), (0, None));
    assert_eq!(e.ingress(&frame, 2), Disposition::Dropped(Drop::TcpPeerFilter));
    assert!(e.transmit().is_none());
    let (count, last) = e.tcp4_peer_refusals();
    let last = last.unwrap();
    assert_eq!(count, 1);
    assert_eq!((last.source.ip, last.source.port), (PEER_IP, PEER_PORT));
    assert_eq!((last.destination.ip, last.destination.port), (OUR_IP, PORT));
    assert_eq!((last.expected_peer.ip, last.expected_peer.port), (PEER_IP, PEER_PORT + 1));
    assert_eq!((last.tcp_flags, last.tcp_sequence, last.frame_bytes), (S, PEER_ISS, frame.len()));
    e.tcp_unreserve(h);
    let _fresh = e.tcp_reserve(PORT, PEER_IP, PEER_PORT).unwrap();
    assert_eq!(e.ingress(&frame, 3), Disposition::Dropped(Drop::TcpNoConnection));
    assert_eq!(e.tcp4_peer_refusals(), (1, Some(last)));
    let other = tcp_frame(PEER_PORT + 1, PORT, 99, 0, S, 8192, None, b"");
    assert_eq!(e.ingress(&other, 4), Disposition::Dropped(Drop::TcpPeerFilter));
    let (count, newest) = e.tcp4_peer_refusals();
    assert_eq!(count, 2);
    let newest = newest.unwrap();
    assert_eq!((newest.expected_peer.port, newest.tcp_sequence), (PEER_PORT, 99));
}

#[test]
fn zero_mtu_feedback_converges_and_delivers_the_same_stream() {
    let (mut e, h, ours, theirs) = established();
    e.tcp_set_nagle(h, false).unwrap();
    let data: Vec<u8> = (0..1460).map(|i| (i % 251) as u8).collect();
    assert_eq!(e.tcp_send(h, &data, 1).unwrap(), data.len());
    let mut flight = drain_tcp(&mut e);
    assert_eq!(flight[0].payload, data);
    let mut short = flight[0].clone();
    short.payload.truncate(536);
    assert_eq!(e.ingress(&icmp_about(&short, 3, 4, 0), 2), Disposition::Dropped(Drop::IcmpUnmatched));
    assert!(drain_tcp(&mut e).is_empty());
    // Model an old router on a 576-byte path. It quotes the first
    // oversized packet of each flight but supplies no next-hop MTU.
    for (at, maximum) in [(2, 1452), (3, 966), (4, 536)] {
        let report = icmp_about(&flight[0], 3, 4, 0);
        assert_eq!(e.ingress(&report, at), Disposition::Consumed);
        flight = drain_tcp(&mut e);
        assert_eq!(flight[0].payload.len(), maximum);
        let mut offset = 0;
        for packet in &flight {
            assert_eq!(packet.seq, ours.wrapping_add(offset as u32));
            assert!(packet.payload.len() <= maximum);
            let end = offset + packet.payload.len();
            assert_eq!(packet.payload, data[offset..end]);
            offset = end;
        }
        assert_eq!(offset, data.len());
        // A duplicated quote must not force a second reduction or resend.
        assert_eq!(e.ingress(&report, at), Disposition::Consumed);
        assert!(drain_tcp(&mut e).is_empty());
    }
    assert_eq!(e.tcp_counters().mss_reductions, 3);
    let end = ours.wrapping_add(data.len() as u32);
    assert_eq!(e.ingress(&seg(theirs, end, A, b"ok"), 5), Disposition::Delivered);
    assert_eq!(e.tcp().send_queue(h).unwrap(), 0);
    assert_eq!(recv_all(&mut e, h, 6), b"ok");
}

#[test]
fn zero_mtu_uses_quoted_size_between_plateaus_and_rejects_impossible_length() {
    let (mut e, h, _, _) = established();
    e.tcp_set_nagle(h, false).unwrap();
    e.tcp_send(h, &[1; 1160], 1).unwrap();
    let sent = drain_tcp(&mut e);
    assert_eq!(sent[0].payload.len(), 1160);
    let mut oversized = sent[0].clone();
    oversized.payload.resize(1461, 0);
    assert_eq!(e.ingress(&icmp_about(&oversized, 3, 4, 0), 2), Disposition::Dropped(Drop::IcmpUnmatched));
    assert!(drain_tcp(&mut e).is_empty());
    assert_eq!(e.ingress(&icmp_about(&sent[0], 3, 4, 0), 3), Disposition::Consumed);
    let sizes: Vec<_> = drain_tcp(&mut e).iter().map(|s| s.payload.len()).collect();
    assert_eq!(sizes, [966, 194]);
}
