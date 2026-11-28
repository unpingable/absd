use crate as absd_fsd;
use alloc::{vec, vec::Vec};
use absd_fsd::delimit::{DELIMITER, Deframer, MAX_STUFFED, Requests, encode};
use absd_fsd::proto::{self, Frame};
use absd_fsd::{Inbox, Taken};

fn reply(seq: u64, payload: &[u8]) -> Vec<u8> {
    Frame::reply(0).bytes(payload).finish_seq(seq)
}
fn frames(inbox: &mut Inbox) -> Vec<(u64, Vec<u8>)> {
    let mut found = vec![];
    while let Ok(Taken::Frame { seq, body }) = inbox.take_exact() {
        found.push((seq, body[8..].to_vec()));
    }
    assert!(inbox.is_empty(), "only whole frames reach the inbox");
    found
}

#[test]
fn stuffed_frames_hold_no_delimiter_and_round_trip() {
    let mut payloads: Vec<Vec<u8>> = vec![vec![], vec![0; 700], vec![7; 700], (0..=255).cycle().take(3000).collect()];
    // Runs of non-zero bytes around the 254-byte block, ending the frame or not.
    for run in 230..=260 {
        payloads.push(vec![9; run]);
        payloads.push([vec![9; run], vec![0, 5]].concat());
    }
    payloads.push(vec![0xa5; proto::MAX_BODY - 8]);
    for payload in payloads {
        let frame = reply(0x0000_0005_0000_0001, &payload);
        let wire = encode(&frame);
        assert_eq!((wire[0], wire[wire.len() - 1]), (DELIMITER, DELIMITER));
        assert!(!wire[1..wire.len() - 1].contains(&DELIMITER), "a delimiter inside a stuffed frame");
        assert!(wire.len() - 2 <= MAX_STUFFED);
        // Delivered whole, and one byte at a time.
        for step in [wire.len(), 1] {
            let (mut reader, mut inbox) = (Deframer::new(), Inbox::new());
            for piece in wire.chunks(step) {
                reader.push(piece, &mut inbox).unwrap();
            }
            assert_eq!(frames(&mut inbox), [(0x0000_0005_0000_0001, payload.clone())]);
            assert_eq!(reader.tail(), None);
        }
    }
}

#[test]
fn a_new_reader_discards_only_what_precedes_its_first_boundary() {
    // The leftover holds a whole plain frame and a whole delimited one,
    // less its leading boundary: neither is ever parsed.
    let forged = reply(0x0000_0005_0000_0001, b"forged");
    let stuffed = encode(&forged);
    let leftover = [&forged[1..], &stuffed[1..stuffed.len() - 1]].concat();
    let leftover: Vec<u8> = leftover.into_iter().filter(|&byte| byte != DELIMITER).collect();
    let mut wire = leftover.clone();
    wire.push(DELIMITER);
    wire.extend(encode(&reply(0x0000_0004_0000_0009, b"late")));
    wire.extend(encode(&reply(0x0000_0005_0000_0001, b"own")));
    let (mut reader, mut inbox) = (Deframer::new(), Inbox::new());
    for piece in wire.chunks(5) {
        reader.push(piece, &mut inbox).unwrap();
    }
    assert_eq!(reader.tail(), Some(leftover.len() as u64));
    assert_eq!(frames(&mut inbox), [(0x0000_0004_0000_0009, b"late".to_vec()), (0x0000_0005_0000_0001, b"own".to_vec())]);
}

#[test]
fn after_its_first_boundary_a_reader_refuses_anything_but_whole_frames() {
    let good = encode(&reply(77, b"good"));
    let mut bad_check = reply(77, b"bad");
    *bad_check.last_mut().unwrap() ^= 1;
    let cut_block = good[..good.len() - 3].to_vec();
    for damaged in [encode(&bad_check), [cut_block, vec![DELIMITER]].concat(), vec![DELIMITER, 1, DELIMITER], b"\0xx\0".to_vec()] {
        let (mut reader, mut inbox) = (Deframer::new(), Inbox::new());
        reader.push(&good, &mut inbox).unwrap();
        assert_eq!(reader.push(&damaged, &mut inbox), Err(-74));
        assert_eq!(frames(&mut inbox), [(77, b"good".to_vec())], "nothing of a damaged run is delivered");
    }
    // A run longer than any stuffed frame, before or after the boundary.
    let long = vec![1u8; MAX_STUFFED + 1];
    assert_eq!(Deframer::new().push(&long, &mut Inbox::new()), Err(-74));
    let (mut reader, mut inbox) = (Deframer::new(), Inbox::new());
    reader.push(&[DELIMITER], &mut inbox).unwrap();
    assert_eq!(reader.push(&long, &mut inbox), Err(-74));
}

// The server's end.
fn request(pid: u64, count: u64) -> Vec<u8> {
    encode(&Frame::request(proto::op::SYNC).finish_seq((pid << 32) | count))
}
fn taken(inbox: &mut Inbox) -> Vec<u64> {
    let mut found = vec![];
    while let Ok(Taken::Frame { seq, .. }) = inbox.take_exact() {
        found.push(seq);
    }
    assert!(inbox.is_empty());
    found
}

#[test]
fn a_dead_holders_cut_request_is_dropped_and_its_successor_served() {
    let (mut reader, mut inbox) = (Requests::new(), Inbox::new());
    reader.push(&request(4, 1), &mut inbox);
    // Cut mid-frame; the payload holds a whole plain request.
    let forged = Frame::request(proto::op::UNLINK).bytes(b"/x").finish_seq((5 << 32) | 1);
    let cut = encode(&Frame::request(proto::op::WRITE_AT).bytes(&forged).finish_seq((4 << 32) | 2));
    reader.push(&cut[..cut.len() - 9], &mut inbox);
    assert_eq!(reader.take_damage(), None, "not damage until a boundary ends it");
    for piece in [request(5, 1), request(5, 2)].concat().chunks(3) {
        reader.push(piece, &mut inbox);
    }
    assert_eq!(reader.take_damage(), Some((1, cut.len() as u64 - 10, Some(4))));
    assert_eq!(reader.take_damage(), None, "reported once");
    assert_eq!(taken(&mut inbox), [(4 << 32) | 1, (5 << 32) | 1, (5 << 32) | 2]);
}

// A sequence word's PID is a claim. PID 4 writes a whole request claiming
// PID 5, then a damaged run, and dies: the real PID 5 is still served.
#[test]
fn a_claimed_pid_before_damage_refuses_nobody() {
    let (mut reader, mut inbox) = (Requests::new(), Inbox::new());
    let mut bad = Frame::request(proto::op::SYNC).finish_seq((5 << 32) | 8);
    *bad.last_mut().unwrap() ^= 1;
    for bytes in [request(5, 7), encode(&bad), request(5, 1), request(5, 2)] {
        reader.push(&bytes, &mut inbox);
    }
    assert_eq!(reader.take_damage(), Some((1, encode(&bad).len() as u64 - 2, Some(5))));
    assert_eq!(taken(&mut inbox), [(5 << 32) | 7, (5 << 32) | 1, (5 << 32) | 2]);
    // Damage before any whole request, and a run longer than any frame:
    // one damaged run each, no claim, and the next request is served.
    let (mut reader, mut inbox) = (Requests::new(), Inbox::new());
    reader.push(&[b"\0xx\0".to_vec(), vec![1u8; MAX_STUFFED + 5], request(5, 1)].concat(), &mut inbox);
    assert_eq!(reader.take_damage(), Some((2, MAX_STUFFED as u64 + 7, None)));
    assert_eq!(taken(&mut inbox), [(5 << 32) | 1]);
}
