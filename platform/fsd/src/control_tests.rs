use crate as absd_fsd;
use alloc::{vec, vec::Vec};
use absd_fsd::control::*;
use absd_fsd::proto::{self, Frame, op};

const PID: u64 = 7 << 32;
fn reply(seq: u64, status: i64, payload: &[u8]) -> Vec<u8> {
    let mut frame = Frame::reply(status).bytes(payload).finish();
    proto::stamp_seq(&mut frame, seq);
    frame
}
fn body(frame: &[u8]) -> Vec<u8> {
    frame[proto::HEADER..frame.len() - proto::TRAILER].to_vec()
}
fn report(executed_through: u64, last_reply: Vec<u8>) -> RebindReply {
    RebindReply { old_gen: 1, new_gen: 2, executed_through, last_reply, not_executed: vec![], partial_dropped: 0, fenced_frames: 0, fenced_bytes: 0, opens: vec![], root_rows: vec![] }
}

#[test]
fn i4_admission_requires_the_latched_pid_and_a_fresh_sequence() {
    let mut control = Control::new(Some(49));
    assert_eq!(control.admit(0), Err(REFUSED), "PID half zero");
    assert_eq!(control.admit(PID | 1), Ok(()));
    control.record(PID | 1, &reply(PID | 1, 0, b""));
    assert_eq!(control.admit(PID | 1), Err(REFUSED), "replayed seq");
    assert_eq!(control.admit((8 << 32) | 99), Err(REFUSED), "wrong PID with a higher seq");
    assert_eq!(control.admit(PID | 2), Ok(()));
}

#[test]
fn i3_the_record_names_the_last_frame_that_entered_a_handler_whatever_its_status() {
    // ok, validation refusal, partial change then error: all executed.
    for status in [0i64, -22, -5] {
        let mut control = Control::new(Some(49));
        control.admit(PID | 1).unwrap();
        control.record(PID | 1, &reply(PID | 1, 0, b"first"));
        control.admit(PID | 2).unwrap();
        let last = reply(PID | 2, status, b"second");
        control.record(PID | 2, &last);
        // A frame refused at admission never entered a handler: no record.
        assert!(control.admit((9 << 32) | 50).is_err());
        let rebind = Frame::request(op::REBIND).u64(1).finish();
        let (old, new, through, carried) = control.rebind(PID | 3, &body(&rebind), true).unwrap();
        assert_eq!((old, new, through), (1, 2, PID | 2));
        assert_eq!(carried, last, "status {status}");
        let report = report(through, carried);
        assert_eq!(resolve(Some(PID | 2), &report), Resolution::Reconciled(status, b"second".to_vec()));
        assert_eq!(resolve(Some(PID | 3), &report), Resolution::NotExecuted, "never dispatched");
        assert_eq!(resolve(Some(PID | 1), &report), Resolution::Contradiction, "an older seq still pending");
        assert_eq!(resolve(None, &report), Resolution::Clean);
    }
}

#[test]
fn i5_a_report_from_another_pid_or_a_mismatched_reply_is_a_contradiction() {
    // Another PID's record, whether its seq word sorts above or below ours.
    for other in [(8 << 32) | 5, (6 << 32) | 5] {
        let report = report(other, reply(other, 0, b""));
        assert_eq!(resolve(Some(PID | 5), &report), Resolution::Contradiction);
    }
    let wrong_reply = RebindReply { last_reply: reply(PID | 4, 0, b""), ..report_for(PID | 5) };
    assert_eq!(resolve(Some(PID | 5), &wrong_reply), Resolution::Contradiction);
}
fn report_for(through: u64) -> RebindReply {
    report(through, vec![])
}

#[test]
fn i4_rebind_names_the_current_generation_only_and_an_invalid_standby_retires() {
    let rebind = |generation| body(&Frame::request(op::REBIND).u64(generation).finish());
    // Old generation, wrong holders, or another op: the standby retires.
    for (frame, holders) in [(rebind(0), true), (rebind(1), false), (body(&Frame::request(op::STAT).finish()), true)] {
        let mut control = Control::new(Some(49));
        assert_eq!(control.rebind(PID | 1, &frame, holders), Err(REFUSED));
        assert_eq!(control.other(), Other::Retiring(2));
        assert_eq!(control.rebind(PID | 2, &rebind(1), true), Err(REFUSED), "a retiring pair cannot rebind");
        // RECYCLE is the one way back.
        assert_eq!(control.recycle(&body(&recycle_request(2)), true), Ok(3));
        assert_eq!(control.other(), Other::Standby(3));
        assert!(control.rebind(PID | 3, &rebind(1), true).is_ok());
        assert_eq!((control.primary_gen(), control.other()), (3, Other::Retiring(1)));
    }
    // A wrong-PID REBIND with a fresh-looking seq is refused too.
    let mut control = Control::new(Some(49));
    control.admit(PID | 1).unwrap();
    control.record(PID | 1, &reply(PID | 1, 0, b""));
    // The no-effect check the loop makes before any BUSY refuses it too.
    assert_eq!(control.rebind_valid((8 << 32) | 9, &rebind(1), true), Err(REFUSED));
    assert_eq!(control.rebind_valid(PID | 1, &rebind(1), true), Err(REFUSED), "a stale seq");
    assert_eq!(control.rebind_valid(PID | 2, &rebind(1), true), Ok((1, 2)));
    assert_eq!(control.other(), Other::Standby(2), "checking changed nothing");
    assert_eq!(control.rebind((8 << 32) | 9, &rebind(1), true), Err(REFUSED));
}

#[test]
fn i9_recycle_needs_quiet_and_the_exact_retiring_generation() {
    let mut control = Control::new(Some(49));
    let rebind = body(&Frame::request(op::REBIND).u64(1).finish());
    control.rebind(PID | 1, &rebind, true).unwrap();
    assert_eq!(control.recycle(&body(&recycle_request(2)), true), Err(REFUSED), "generation 2 is the primary now");
    assert_eq!(control.recycle(&body(&recycle_request(1)), false), Err(proto::status::BUSY));
    assert_eq!(control.other(), Other::Retiring(1));
    assert_eq!(control.recycle(&body(&recycle_request(1)), true), Ok(3));
    // Unlimited A/B: the next rebind names generation 2.
    let rebind = body(&Frame::request(op::REBIND).u64(2).finish());
    assert!(control.rebind(PID | 2, &rebind, true).is_ok());
    assert_eq!((control.primary_gen(), control.other()), (3, Other::Retiring(2)));
    // Without a provisioned standby nothing rebinds or recycles.
    let mut none = Control::new(None);
    assert!(!none.owns(49));
    assert_eq!(none.recycle(&body(&recycle_request(2)), true), Err(REFUSED));
}

#[test]
fn fence_is_cleared_only_by_rebind_and_identity_mismatch_fences() {
    let mut control = Control::new(Some(49));
    control.admit(PID | 1).unwrap();
    assert!(control.confirm_constructor(7));
    assert!(!control.confirm_constructor(8));
    assert_eq!(control.fenced(), Some(Fence::Identity));
    assert!(!control.fence(Fence::Malformed), "the first reason stays");
    control.rebind(PID | 2, &body(&Frame::request(op::REBIND).u64(1).finish()), true).unwrap();
    assert_eq!(control.fenced(), None);
}

#[test]
fn rebind_reply_round_trips_and_refuses_trailing_or_oversized_lists() {
    let reply = RebindReply {
        old_gen: 1, new_gen: 2, executed_through: PID | 4, last_reply: reply(PID | 4, 0, b"x"),
        not_executed: vec![PID | 5], partial_dropped: 3, fenced_frames: 2, fenced_bytes: 9, opens: vec![1, 2],
        root_rows: vec![CustodyRow { token: 112, row: 0, stage: 2 }],
    };
    let bytes = reply.payload();
    assert_eq!(RebindReply::decode(&bytes), Ok(reply.clone()));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(RebindReply::decode(&trailing).is_err());
    assert!(RebindReply::decode(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn listing_bound_is_exact_and_fence_counts_close_at_rebind() {
    assert!(Control::rebind_fits(MAX_LIST));
    assert!(!Control::rebind_fits(MAX_LIST + 1));
    let mut control = Control::new(Some(49));
    control.fence(Fence::Malformed);
    control.fenced_dropped(3, 10);
    control.fenced_dropped(2, 0);
    assert_eq!(control.fenced_counts(), (5, 10));
    control.rebind(PID | 1, &body(&Frame::request(op::REBIND).u64(1).finish()), true).unwrap();
    assert_eq!(control.fenced_counts_before_rebind(), (5, 10), "reported by this REBIND");
    assert_eq!(control.fenced_counts(), (0, 0), "a new transport starts with none");
    // More than the bound never decodes: a sender cannot smuggle a truncated list.
    let mut long = report(0, vec![]);
    long.not_executed = (0..=MAX_LIST as u64).collect();
    assert!(RebindReply::decode(&long.payload()).is_err());
}
