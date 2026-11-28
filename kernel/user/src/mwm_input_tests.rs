extern crate absd_abi;
#[path = "mwm_input.rs"]
mod input;
use absd_abi::keyboard::{Baseline, Event, Identity, LossReason, Record};
use input::*;
const ID: Identity = Identity {
    seat: 1,
    attachment: 2,
    lease: 3,
};
fn baseline(keys: &[u8]) -> Baseline {
    let mut b = Baseline {
        modifiers: 0,
        keys: [0; 6],
        key_count: keys.len() as u8,
    };
    b.keys[..keys.len()].copy_from_slice(keys);
    b
}
fn rec(seq: u64, event: Event) -> [u8; 64] {
    Record::new(ID, seq, 100 + seq, event).unwrap().to_bytes()
}
fn sync(seq: u64, keys: &[u8]) -> [u8; 64] {
    rec(seq, Event::Sync(baseline(keys)))
}
fn press(seq: u64, key: u16) -> [u8; 64] {
    rec(
        seq,
        Event::Press {
            usage: key,
            modifiers: 0,
        },
    )
}
fn release(seq: u64, key: u16) -> [u8; 64] {
    rec(
        seq,
        Event::Release {
            usage: key,
            modifiers: 0,
        },
    )
}
#[derive(Default)]
struct Wire {
    bytes: Vec<u8>,
    space: usize,
    closed: bool,
    partial: bool,
    reader_gone: bool,
}
impl Writable for Wire {
    fn state(&mut self) -> Result<(usize, bool), InputError> {
        Ok((self.space, !self.reader_gone))
    }
    fn write(&mut self, b: &[u8]) -> Result<usize, InputError> {
        assert!(!self.closed);
        let n = if self.partial {
            b.len().min(13)
        } else {
            b.len()
        };
        assert!(n <= self.space);
        self.bytes.extend_from_slice(&b[..n]);
        self.space -= n;
        Ok(n)
    }
    fn close(&mut self) {
        self.closed = true;
    }
}
fn deliver(router: &mut FocusRouter, i: usize, receiver: &mut InputReceiver) -> Vec<Message> {
    let mut wire = Wire {
        space: 4096,
        ..Wire::default()
    };
    for _ in 0..4 {
        if router.flush(i, &mut wire) != Flush::Sent {
            break;
        }
    }
    let mut records = vec![];
    for raw in wire.bytes.chunks_exact(96) {
        let raw: [u8; 96] = raw.try_into().unwrap();
        records.push(Message::decode(raw).unwrap());
        receiver.bytes(&raw).unwrap();
    }
    records
}
#[test]
fn held_key_focus_cut() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    let mut a = InputReceiver::new(17);
    let mut b = InputReceiver::new(29);
    r.accept(sync(10, &[])).unwrap();
    deliver(&mut r, 0, &mut a);
    deliver(&mut r, 1, &mut b);
    assert!(a.active && a.known);
    assert!(!b.active);
    r.accept(press(11, 4)).unwrap();
    deliver(&mut r, 0, &mut a);
    assert_eq!(a.held, Some(baseline(&[4])));
    r.accept(press(12, 0x3f)).unwrap();
    deliver(&mut r, 0, &mut a);
    let messages = deliver(&mut r, 1, &mut b);
    assert!(!a.active && !a.known && a.held.is_none());
    assert_eq!(b.held, Some(baseline(&[4])));
    assert_eq!(
        r.focus(),
        Some(InputFocus {
            session: 29,
            epoch: 2
        })
    );
    assert!(
        messages
            .iter()
            .all(|m| !matches!(m.physical.map(Record::event), Some(Event::Press { .. })))
    );
    r.accept(release(13, 4)).unwrap();
    deliver(&mut r, 1, &mut b);
    assert_eq!(b.held, Some(baseline(&[])));
    r.accept(release(14, 0x3f)).unwrap();
    assert!(deliver(&mut r, 1, &mut b).is_empty());
}
#[test]
fn held_f6_at_claim_and_loss_never_switches_or_forwards() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    let mut a = InputReceiver::new(17);
    let mut b = InputReceiver::new(29);
    r.accept(sync(1, &[0x3f])).unwrap();
    deliver(&mut r, 0, &mut a);
    deliver(&mut r, 1, &mut b);
    assert_eq!(a.held, Some(baseline(&[])));
    r.accept(press(2, 0x3f)).unwrap();
    r.accept(release(3, 0x3f)).unwrap();
    assert!(deliver(&mut r, 1, &mut b).is_empty());
    r.accept(rec(
        4,
        Event::Lost {
            baseline: None,
            reason: LossReason::Malformed,
            omitted: 0,
        },
    ))
    .unwrap();
    deliver(&mut r, 0, &mut a);
    assert!(!a.known);
    r.accept(sync(5, &[0x3f])).unwrap();
    r.accept(release(6, 0x3f)).unwrap();
    deliver(&mut r, 0, &mut a);
    assert!(a.active && a.known);
    assert!(!b.active);
    r.accept(press(7, 0x3f)).unwrap();
    deliver(&mut r, 1, &mut b);
    assert!(b.active);
}
#[test]
fn first_read_lost_then_sync_restores_only_observed_baseline() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    let mut a = InputReceiver::new(17);
    r.accept(rec(
        130,
        Event::Lost {
            baseline: Some(baseline(&[4])),
            reason: LossReason::Overflow,
            omitted: 129,
        },
    ))
    .unwrap();
    assert!(r.accept(press(131, 5)).is_err());
    // A refused source stays refused: use the actual fresh consumer for the valid stream.
    let mut r = FocusRouter::new([17, 29]).unwrap();
    r.accept(rec(
        130,
        Event::Lost {
            baseline: Some(baseline(&[4])),
            reason: LossReason::Overflow,
            omitted: 129,
        },
    ))
    .unwrap();
    r.accept(sync(131, &[4])).unwrap();
    let msgs = deliver(&mut r, 0, &mut a);
    assert_eq!(a.held, Some(baseline(&[4])));
    assert_eq!(msgs.len(), 2);
    r.accept(press(132, 5)).unwrap();
    deliver(&mut r, 0, &mut a);
    assert_eq!(a.held, Some(baseline(&[4, 5])));
    assert!(r.accept(press(132, 6)).is_err());
}
#[test]
fn physical_identity_and_unexplained_sequence_gaps_refuse() {
    for bad in [
        press(4, 4),
        sync(1, &[]),
        Record::new(
            Identity { lease: 9, ..ID },
            3,
            0,
            Event::Sync(baseline(&[])),
        )
        .unwrap()
        .to_bytes(),
    ] {
        let mut r = FocusRouter::new([17, 29]).unwrap();
        r.accept(sync(2, &[])).unwrap();
        assert!(r.accept(bad).is_err());
    }
    let mut r = FocusRouter::new([17, 29]).unwrap();
    r.accept(sync(2, &[])).unwrap();
    r.accept(rec(
        9,
        Event::Lost {
            baseline: None,
            reason: LossReason::Overflow,
            omitted: 6,
        },
    ))
    .unwrap();
    r.accept(sync(10, &[])).unwrap();
}
#[test]
fn backpressure_replaces_unsent_edges_with_reset_and_latest_sync() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    let mut a = InputReceiver::new(17);
    r.accept(sync(1, &[])).unwrap();
    deliver(&mut r, 0, &mut a);
    let mut full = Wire::default();
    r.accept(press(2, 4)).unwrap();
    assert_eq!(r.flush(0, &mut full), Flush::Idle);
    r.accept(press(3, 5)).unwrap();
    r.accept(release(4, 4)).unwrap();
    let messages = deliver(&mut r, 0, &mut a);
    assert_eq!(
        messages.iter().map(|m| m.kind).collect::<Vec<_>>(),
        vec![Kind::ResetActive, Kind::Sync]
    );
    assert_eq!(a.held, Some(baseline(&[5])));
}
#[test]
fn focus_backpressure_purges_unsent_edges_and_one_survivor_keeps_focus() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    let mut a = InputReceiver::new(17);
    let mut b = InputReceiver::new(29);
    r.accept(sync(1, &[])).unwrap();
    deliver(&mut r, 0, &mut a);
    deliver(&mut r, 1, &mut b);
    r.accept(press(2, 4)).unwrap();
    r.select(29).unwrap();
    let msgs = deliver(&mut r, 0, &mut a);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].kind, Kind::ResetInactive);
    deliver(&mut r, 1, &mut b);
    assert!(b.active);
    r.retire(0);
    r.accept(press(3, 0x3f)).unwrap();
    assert!(deliver(&mut r, 1, &mut b).is_empty());
    assert!(b.active);
}
#[test]
fn partial_key_prefix_then_focus_cut_cannot_splice_and_eof_is_unknown() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    r.accept(sync(1, &[])).unwrap();
    let mut wire = Wire {
        space: 4096,
        partial: true,
        ..Wire::default()
    };
    assert_eq!(r.flush(0, &mut wire), Flush::Retired);
    assert!(wire.closed);
    assert_eq!(wire.bytes.len(), 13);
    r.select(29).unwrap();
    assert_eq!(r.flush(0, &mut wire), Flush::Retired);
    assert_eq!(wire.bytes.len(), 13);
    let mut a = InputReceiver::new(17);
    a.bytes(&wire.bytes).unwrap();
    a.end();
    assert!(!a.known && !a.active && a.held.is_none());
}
#[test]
fn full_pipe_then_reader_close_retires_input_only() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    r.accept(sync(1, &[])).unwrap();
    let mut wire = Wire::default();
    assert_eq!(r.flush(0, &mut wire), Flush::Idle);
    wire.reader_gone = true;
    assert_eq!(r.flush(0, &mut wire), Flush::Retired);
    assert!(wire.closed);
    let mut b = InputReceiver::new(29);
    deliver(&mut r, 1, &mut b);
    assert!(b.active && b.known);
}
#[test]
fn outer_epochs_sequences_reserved_fields_and_malformed_payload_refuse() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    r.accept(sync(1, &[])).unwrap();
    let mut w = Wire {
        space: 4096,
        ..Wire::default()
    };
    r.flush(0, &mut w);
    r.flush(0, &mut w);
    let first: [u8; 96] = w.bytes[..96].try_into().unwrap();
    let second: [u8; 96] = w.bytes[96..].try_into().unwrap();
    assert_eq!(&first[..8], b"MIK1\x01\x00\x02\x00");
    assert_eq!(&first[8..16], &17u64.to_le_bytes());
    assert_eq!(&first[16..24], &1u64.to_le_bytes());
    assert_eq!(&first[24..32], &1u64.to_le_bytes());
    assert_eq!(&first[32..], &[0; 64]);
    let mut a = InputReceiver::new(17);
    a.bytes(&first).unwrap();
    a.bytes(&second[..37]).unwrap();
    a.bytes(&second[37..]).unwrap();
    assert!(a.known);
    assert!(a.bytes(&second).is_err());
    assert!(!a.known && a.held.is_none());
    for offset in [0, 4, 6, 8, 16, 24, 32] {
        let mut bad = first;
        if offset == 16 {
            bad[16..24].fill(0)
        } else {
            bad[offset] ^= 0xff;
        }
        let mut a = InputReceiver::new(17);
        assert!(a.bytes(&bad).is_err(), "offset {offset}");
    }
}
#[test]
fn frame_tail_is_bounded_preserves_partial_prefix_and_keeps_input_turns() {
    let mut tail = FrameTail::new();
    tail.enqueue(&[7; 256]).unwrap();
    let mut w = Wire {
        space: 1000,
        partial: true,
        ..Wire::default()
    };
    assert!(tail.turn(&mut w).unwrap());
    assert!(tail.enqueue(&[9; 256]).is_err());
    let mut input = InputReceiver::new(17);
    input.bytes(&[b'M', b'I', b'K']).unwrap();
    for _ in 0..30 {
        if !tail.pending() {
            break;
        }
        tail.turn(&mut w).unwrap();
    }
    assert!(!tail.pending());
    assert_eq!(w.bytes, vec![7; 256]);
    input.end();
    assert!(!input.known);
}
#[test]
fn waits_are_indefinite_only_without_real_deadlines_and_buffered_work_never_sleeps() {
    assert_eq!(wait_ticks(50, None, false), Ok(0));
    assert_eq!(wait_ticks(50, Some(80), false), Ok(30));
    assert_eq!(wait_ticks(50, None, true), Ok(u64::MAX));
    assert_eq!(wait_ticks(80, Some(80), false), Ok(u64::MAX));
}

// Real kernel Seat/Reports are read-only dependencies, not a substitute queue model.
#[allow(dead_code)]
#[path = "../../src/keyboard.rs"]
mod seat;
#[allow(dead_code)]
#[path = "../../src/usb_keyboard.rs"]
mod usb_keyboard;
#[allow(dead_code)]
#[path = "../../src/xhci_ring.rs"]
mod xhci_ring;
pub use absd_abi::syscall;
#[test]
fn actual_seat_pre_first_read_flood_lost_sync_then_fresh_edges() {
    let mut seat = seat::Seat::<128>::new(7, 100);
    let mut reports = usb_keyboard::Reports::new();
    seat.observe(reports.observe(&[0; 8]).unwrap(), 10).unwrap();
    let d = seat.prepare_designation(100, 100).unwrap();
    seat.commit_designation(100, d).unwrap();
    let lease = seat.prepare_claim(100, d).unwrap();
    seat.commit_claim(100, lease).unwrap();
    for i in 1..=128 {
        let key = if i % 2 == 1 { 4 } else { 0 };
        seat.observe(
            reports.observe(&[0, 0, key, 0, 0, 0, 0, 0]).unwrap(),
            10 + i,
        )
        .unwrap();
    }
    let first = seat.read(100, lease).unwrap().unwrap();
    assert!(matches!(
        Record::from_bytes(first).unwrap().event(),
        Event::Lost {
            reason: LossReason::Overflow,
            ..
        }
    ));
    let mut r = FocusRouter::new([17, 29]).unwrap();
    r.accept(first).unwrap();
    while let Some(record) = seat.read(100, lease).unwrap() {
        r.accept(record).unwrap();
    }
    let mut a = InputReceiver::new(17);
    deliver(&mut r, 0, &mut a);
    assert!(a.known && a.active);
    assert_eq!(a.held, Some(baseline(&[])));
    seat.observe(reports.observe(&[0, 0, 5, 0, 0, 0, 0, 0]).unwrap(), 200)
        .unwrap();
    let edge = seat.read(100, lease).unwrap().unwrap();
    r.accept(edge).unwrap();
    deliver(&mut r, 0, &mut a);
    assert_eq!(a.held, Some(baseline(&[5])));
    assert!(r.accept(edge).is_err());
}
#[test]
fn lost_during_partial_write_never_reuses_retired_input_channel() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    let mut a = InputReceiver::new(17);
    r.accept(sync(1, &[])).unwrap();
    deliver(&mut r, 0, &mut a);
    r.accept(press(2, 4)).unwrap();
    let mut w = Wire {
        space: 1000,
        partial: true,
        ..Wire::default()
    };
    assert_eq!(r.flush(0, &mut w), Flush::Retired);
    r.accept(rec(
        3,
        Event::Lost {
            baseline: None,
            reason: LossReason::Malformed,
            omitted: 0,
        },
    ))
    .unwrap();
    r.accept(sync(4, &[])).unwrap();
    assert_eq!(r.flush(0, &mut w), Flush::Retired);
    assert_eq!(w.bytes.len(), 13);
    a.bytes(&w.bytes).unwrap();
    a.end();
    assert!(a.held.is_none() && !a.known);
}

#[test]
fn fresh_spawn_replaces_peer_channels_without_reacquiring_physical_lease() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    r.accept(sync(7, &[4, 0x3f])).unwrap();
    let mut a = InputReceiver::new(17);
    deliver(&mut r, 0, &mut a);
    r.retire(0);
    r.retire(1);
    r.replace_peers([41, 53]).unwrap();
    let mut c = InputReceiver::new(41);
    let mut d = InputReceiver::new(53);
    deliver(&mut r, 0, &mut c);
    deliver(&mut r, 1, &mut d);
    assert_eq!(c.held, Some(baseline(&[4])));
    r.accept(release(8, 0x3f)).unwrap();
    assert!(deliver(&mut r, 1, &mut d).is_empty());
    r.accept(release(9, 4)).unwrap();
    deliver(&mut r, 0, &mut c);
    assert_eq!(c.held, Some(baseline(&[])));
}

#[allow(dead_code)]
#[path = "mwm_successor.rs"]
mod frames;
struct FrameSource {
    records: std::collections::VecDeque<[u8; 256]>,
    used: usize,
}
impl frames::Stream for FrameSource {
    fn poll(&mut self, c: &mut frames::Consumer) -> Result<(), frames::End> {
        if let Some(record) = self.records.front() {
            self.used += c
                .bytes(&record[self.used..])
                .map_err(|_| frames::End::Malformed)?;
            if self.used == 256 {
                self.used = 0;
                self.records.pop_front();
            }
        }
        Ok(())
    }
}
struct FrameDisplay(usize);
impl frames::Sink for FrameDisplay {
    fn strip(
        &mut self,
        _sequence: u64,
        _row: usize,
        _pixels: &[u8],
    ) -> Result<(), frames::SinkError> {
        self.0 += 1;
        Ok(())
    }
    fn mask(&mut self) -> Result<(), frames::SinkError> {
        Ok(())
    }
}
fn frame_source(session: u64, count: u64) -> FrameSource {
    let payload = [7; frames::FRAME];
    let mut records = std::collections::VecDeque::new();
    for seq in 1..=count {
        records.push_back(frames::header(session, 1, seq, &payload));
        for chunk in 1..frames::CHUNKS {
            records.push_back(frames::chunk(session, 1, seq, chunk, &payload));
        }
        records.push_back(frames::trailer(session, 1, seq, 1));
    }
    records.push_back(frames::completion(session, 1, count));
    FrameSource { records, used: 0 }
}
#[test]
fn busy_frame_peers_full_input_and_focus_changes_make_fair_progress() {
    let mut clients = [frames::Consumer::new_const(), frames::Consumer::new_const()];
    clients[0].grant(17, 1).unwrap();
    clients[1].grant(29, 1).unwrap();
    let mut streams = [frame_source(17, 4), frame_source(29, 3)];
    let mut display = FrameDisplay(0);
    let mut pump = frames::Pump::new();
    let mut router = FocusRouter::new([17, 29]).unwrap();
    router.accept(sync(1, &[])).unwrap();
    let mut blocked = Wire::default();
    let mut b = InputReceiver::new(29);
    let mut physical = 1;
    for turn in 0..1300 {
        physical += 1;
        router
            .accept(if turn == 10 {
                press(physical, 0x3f)
            } else if turn == 11 {
                release(physical, 0x3f)
            } else if turn % 2 == 0 {
                press(physical, 4)
            } else {
                release(physical, 4)
            })
            .unwrap();
        pump.turn(&mut clients, &mut streams, &mut display).unwrap();
        assert_eq!(router.flush(0, &mut blocked), Flush::Idle);
        deliver(&mut router, 1, &mut b);
    }
    assert_eq!(clients[0].ledger.presented, 4);
    assert_eq!(clients[1].ledger.presented, 3);
    assert_eq!(pump.visits, [1300, 1300]);
    assert!(display.0 > 0 && b.active && b.known);
    assert_eq!(physical, 1301);
}

#[test]
fn applied_trace_observes_reset_before_sync_and_budget_is_finite() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    r.accept(sync(1, &[])).unwrap();
    let mut w = Wire {
        space: 4096,
        ..Wire::default()
    };
    r.flush(0, &mut w);
    r.flush(0, &mut w);
    let mut receiver = InputReceiver::new(17);
    let mut traces = vec![];
    receiver
        .bytes_with(&w.bytes, |state| traces.push(state.to_string()))
        .unwrap();
    assert_eq!(traces.len(), 2);
    assert!(traces[0].contains("kind=reset-active active=true known=false held=unknown"));
    assert!(traces[1].contains("kind=sync active=true known=true modifiers=00 keys=000000000000"));
    let mut b = TraceBudget::new(64);
    for _ in 0..64 {
        assert_eq!(b.take(), Trace::Emit);
    }
    assert_eq!(b.take(), Trace::Limit);
    for _ in 0..100 {
        assert_eq!(b.take(), Trace::Quiet);
    }
    let decoded = Record::from_bytes(press(2, 4)).unwrap();
    assert_eq!(
        PhysicalTrace(decoded).to_string(),
        "MWM INPUT RECORD seat=1 attachment=2 lease=3 sequence=2 kind=press"
    );
}

#[test]
fn malformed_keyboard_refusal_preserves_both_frame_peers() {
    let mut clients = [frames::Consumer::new_const(), frames::Consumer::new_const()];
    clients[0].grant(17, 1).unwrap();
    clients[1].grant(29, 1).unwrap();
    let mut streams = [frame_source(17, 2), frame_source(29, 2)];
    let mut display = FrameDisplay(0);
    let mut pump = frames::Pump::new();
    let mut router = FocusRouter::new([17, 29]).unwrap();
    router.accept(sync(1, &[])).unwrap();
    let mut a = InputReceiver::new(17);
    deliver(&mut router, 0, &mut a);
    assert!(a.known);
    let mut bad = press(2, 4);
    bad[63] = 1;
    assert!(router.accept(bad).is_err());
    deliver(&mut router, 0, &mut a);
    assert!(a.active && !a.known && a.held.is_none());
    for _ in 0..600 {
        pump.turn(&mut clients, &mut streams, &mut display).unwrap();
    }
    assert_eq!(clients[0].ledger.presented, 2);
    assert_eq!(clients[1].ledger.presented, 2);
    assert!(display.0 > 0);
}
#[test]
fn receiver_rejects_nonzero_stale_focus_epoch_after_a_delivered_cut() {
    let mut r = FocusRouter::new([17, 29]).unwrap();
    r.accept(sync(1, &[])).unwrap();
    let mut a = InputReceiver::new(17);
    let first = deliver(&mut r, 0, &mut a);
    r.select(29).unwrap();
    deliver(&mut r, 0, &mut a);
    let mut stale = first[1];
    stale.sequence = 4;
    let bytes = stale.encode().unwrap();
    assert!(a.bytes(&bytes).is_err());
    assert!(a.held.is_none() && !a.known);
}
