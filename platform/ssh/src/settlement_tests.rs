//! R20: settlement of the lost transport's sessions while a session child
//! is still running, and a CONTROL reply that arrives after its bound.
//! Native R19/R20 runs reset the machine when one late reply fenced
//! CONTROL (`-116`) and no later settlement read could be served.
use super::*;
use absd_fsd::generation::{Frame, Message};
use absd_fsd::proto::{HEADER, TRAILER, op};
use absd_fsd::settlement::Outcome;

const LATE: i64 = -110;
const FENCED: i64 = -116;

/// CONTROL as the runtime presents it: an exchange that times out fences
/// the channel until that exact conversation is reconciled.
pub(super) struct Control {
    pub(super) entries: Vec<Message>,
    /// Exchanges that will time out, each leaving its reply unsettled.
    pub(super) timeouts: usize,
    /// Whether reconciliation can settle the late reply (a timeout) or
    /// not (a transport failure, fenced for good).
    pub(super) reconcilable: bool,
    pub(super) fenced: bool,
    pub(super) unsettled: Option<(i64, Vec<u8>)>,
    pub(super) requests: usize,
    pub(super) reconciles: usize,
}
impl Control {
    pub(super) fn new(entries: Vec<Message>, timeouts: usize) -> Self {
        Self {
            entries,
            timeouts,
            reconcilable: true,
            fenced: false,
            unsettled: None,
            requests: 0,
            reconciles: 0,
        }
    }
    fn answer(&self, frame: &[u8]) -> (i64, Vec<u8>) {
        let body = &frame[HEADER..frame.len() - TRAILER];
        assert_eq!(body[0], op::SESSION_SEAL);
        let (action, index) = (body[1], body[2] as usize);
        let fence = Frame::decode(&body[3..]).unwrap();
        let count = self.entries.len();
        let message = match (action, index == count) {
            (0, true) => Message::Fence,
            (1, true) => Message::Sealed(count as u64),
            (_, false) => self.entries[index],
            _ => panic!("unexpected settlement action"),
        };
        let mut data = vec![action, index as u8, count as u8];
        data.extend(Frame { message, ..fence }.encode());
        (0, data)
    }
    pub(super) fn request(&mut self, frame: Vec<u8>, ticks: u64) -> Result<(i64, Vec<u8>), i64> {
        assert_eq!(ticks, 50);
        self.requests += 1;
        if self.fenced {
            return Err(FENCED);
        }
        let reply = self.answer(&frame);
        if self.timeouts > 0 {
            self.timeouts -= 1;
            self.fenced = true;
            self.unsettled = Some(reply);
            return Err(LATE);
        }
        Ok(reply)
    }
    pub(super) fn reconcile(&mut self, _ticks: u64) -> Result<(i64, Vec<u8>), i64> {
        self.reconciles += 1;
        if !self.reconcilable {
            return Err(-22);
        }
        let reply = self.unsettled.take().ok_or(-22)?;
        self.fenced = false;
        Ok(reply)
    }
}

fn peer() -> Peer {
    Peer {
        endpoint: 9,
        handle: 8,
        pid: 7,
        issuer: [20, 21],
    }
}

/// One owner pass: the settlement step exactly as the worker drives it.
fn pass(ledger: &mut Ledger, control: &mut Control, fenced: u64, now: u64) -> Option<bool> {
    settlement(
        fenced,
        now,
        || {
            ledger.collect_processes();
            ledger.step(|frame| {
                let control = core::cell::RefCell::new(&mut *control);
                settlement_exchange(
                    frame.finish(),
                    50,
                    |frame, ticks| control.borrow_mut().request(frame, ticks),
                    |ticks| control.borrow_mut().reconcile(ticks),
                    || Err(-22),
                )
            }) == Ok(Outcome::Complete)
        },
        || now,
    )
}

/// A session whose child is still running when the transport is lost.
pub(super) fn live_session() -> (Owner, absd_fsd::session::Permit, Ledger, Message) {
    let mut sessions = Owner::new(Some(generation([1; 32])));
    let permit = sessions.remote().unwrap();
    permit.legacy(&[7]).unwrap();
    let id = permit.request().unwrap().id;
    let ledger = sessions.seal(peer()).unwrap();
    (
        sessions,
        permit,
        ledger,
        Message::Released {
            start: id,
            slot: 7,
            incarnation: id,
        },
    )
}

#[test]
fn a_late_control_reply_is_reconciled_and_settlement_completes_after_the_child_is_cut() {
    let (_sessions, permit, mut ledger, member) = live_session();
    // Two late replies: the first read and the first read after reconcile.
    let mut control = Control::new(vec![member], 2);
    let fenced = 1_000;
    let mut now = fenced;
    let mut outcome = None;
    for step in 0..40 {
        now += 10;
        if step == 5 {
            // The owner's bounded hangup and kill reaped the session child.
            permit.process_ended();
        }
        outcome = pass(&mut ledger, &mut control, fenced, now);
        if outcome == Some(true) {
            break;
        }
        assert_eq!(
            outcome,
            Some(false),
            "settlement left its interval at {now}"
        );
    }
    assert_eq!(outcome, Some(true), "settlement never completed");
    assert_eq!(ledger.witnesses(), (true, true));
    assert!(now < fenced + 30_000);
    assert_eq!(control.reconciles, 2, "each late reply is reconciled once");
    assert!(control.unsettled.is_none() && !control.fenced);
}

#[test]
fn settlement_waits_for_the_running_child_even_when_the_file_server_is_done() {
    let (_sessions, permit, mut ledger, member) = live_session();
    let mut control = Control::new(vec![member], 0);
    let fenced = 1_000;
    for now in (fenced + 10..fenced + 200).step_by(10) {
        assert_eq!(pass(&mut ledger, &mut control, fenced, now), Some(false));
    }
    assert_eq!(ledger.witnesses(), (true, false));
    permit.process_ended();
    assert_eq!(
        pass(&mut ledger, &mut control, fenced, fenced + 210),
        Some(true)
    );
}

#[test]
fn an_unreconcilable_fence_sends_nothing_new_and_is_left_to_the_settlement_bound() {
    let (_sessions, permit, mut ledger, member) = live_session();
    permit.process_ended();
    let mut control = Control::new(vec![member], 1);
    control.reconcilable = false;
    let fenced = 1_000;
    assert_eq!(
        pass(&mut ledger, &mut control, fenced, fenced + 1),
        Some(false)
    );
    assert_eq!(control.requests, 1);
    for now in (fenced + 10..fenced + 30_000).step_by(1_000) {
        assert_eq!(pass(&mut ledger, &mut control, fenced, now), Some(false));
    }
    // Each pass tried the fenced channel once and then reconcile only.
    assert_eq!(control.requests, control.reconciles + 1);
    assert_eq!(
        pass(&mut ledger, &mut control, fenced, fenced + 30_000),
        None
    );
    assert!(!ledger.witnesses().0);
}

#[test]
fn a_reconcile_that_is_still_late_submits_no_new_request() {
    let mut requests = 0;
    let result = settlement_exchange(
        absd_fsd::proto::Frame::request(op::SESSION_SEAL)
            .bytes(&[0; 2 + absd_fsd::generation::SIZE])
            .finish(),
        50,
        |_, _| {
            requests += 1;
            Err(FENCED)
        },
        |_| Err(LATE),
        || Err(-22),
    );
    assert_eq!(result, Err(LATE));
    assert_eq!(requests, 1);
}

#[test]
fn the_worker_reads_settlement_through_the_reconciling_exchange() {
    let source = include_str!("absd.rs");
    let at = source.find("ledger.step(").expect("worker settlement step");
    let call = source[at..].split_once("})==Ok(").unwrap().0;
    assert!(
        call.contains("crate::split::settlement_exchange("),
        "{call}"
    );
    assert!(call.contains("fsd_client::reconcile_own_channel"), "{call}");
    assert!(call.contains("rebind_for_settlement"), "{call}");
    assert_eq!(call.matches("reconcile,rebind)").count(), 2, "{call}");
}

// Pins ported from the Opus R20 review probes (X1, X3 and X8 survived the
// lane tests): the reconcile reply is discarded, the same pass re-reads,
// and a Sealed count must equal the inventory.
fn forged(
    ledger: &Ledger,
    action: u8,
    index: u8,
    count: u8,
    message: Message,
    request_bump: u64,
) -> (i64, Vec<u8>) {
    let mut fence = ledger.fence();
    fence.request.id += request_bump;
    let mut data = vec![action, index, count];
    data.extend(Frame { message, ..fence }.encode());
    (0, data)
}

fn reread(
    ledger: &mut Ledger,
    action: u8,
    index: u8,
    count: u8,
    message: Message,
    request_bump: u64,
) -> Result<Outcome, i64> {
    let answer = forged(ledger, action, index, count, message, request_bump);
    via_reconcile(ledger, answer)
}

/// One pass whose first read is fenced and whose re-read returns `answer`.
fn via_reconcile(ledger: &mut Ledger, answer: (i64, Vec<u8>)) -> Result<Outcome, i64> {
    let mut calls = 0;
    ledger.step(|frame| {
        settlement_exchange(
            frame.finish(),
            50,
            |_, _| {
                calls += 1;
                if calls == 1 {
                    Err(FENCED)
                } else {
                    Ok(answer.clone())
                }
            },
            |_| Ok((0, vec![0xEE; 4])),
            || Err(-22),
        )
    })
}

#[test]
fn the_re_read_after_reconcile_is_validated_like_any_reply() {
    let (_s, permit, mut ledger, member) = live_session();
    permit.process_ended();
    // The re-read happens in the same pass: a correct reply advances now.
    assert!(reread(&mut ledger, 0, 1, 1, Message::Fence, 0).is_err());
    assert_eq!(
        reread(&mut ledger, 0, 0, 1, member, 0),
        Ok(Outcome::Unknown)
    );
    assert!(reread(&mut ledger, 0, 0, 1, member, 0).is_err());
    assert_eq!(
        reread(&mut ledger, 0, 1, 1, Message::Fence, 0),
        Ok(Outcome::Unknown)
    );
    // Another generation, an early Sealed and a duplicate receipt are refused.
    assert!(reread(&mut ledger, 1, 0, 1, member, 1).is_err());
    assert!(reread(&mut ledger, 1, 0, 1, Message::Sealed(1), 0).is_err());
    assert!(!ledger.witnesses().0);
    assert_eq!(
        reread(&mut ledger, 1, 0, 1, member, 0),
        Ok(Outcome::Unknown)
    );
    assert!(reread(&mut ledger, 1, 0, 1, member, 0).is_err());
    ledger.collect_processes();
    assert_eq!(
        reread(&mut ledger, 1, 1, 1, Message::Sealed(1), 0),
        Ok(Outcome::Complete)
    );
}

#[test]
fn a_sealed_reply_with_the_wrong_count_never_completes() {
    let (_s, permit, mut ledger, member) = live_session();
    permit.process_ended();
    for a in [
        forged(&ledger, 0, 0, 1, member, 0),
        forged(&ledger, 0, 1, 1, Message::Fence, 0),
        forged(&ledger, 1, 0, 1, member, 0),
    ] {
        assert_eq!(via_reconcile(&mut ledger, a), Ok(Outcome::Unknown));
    }
    ledger.collect_processes();
    assert!(reread(&mut ledger, 1, 1, 1, Message::Sealed(2), 0).is_err());
    assert!(!ledger.witnesses().0);
    assert_eq!(
        reread(&mut ledger, 1, 1, 1, Message::Sealed(1), 0),
        Ok(Outcome::Complete)
    );
}

#[test]
fn opus_reconcile_reply_is_never_the_answer() {
    let (_s, _permit, mut ledger, member) = live_session();
    let good = forged(&ledger, 0, 0, 1, member, 0);
    let mut n = 0;
    let r = ledger.step(|frame| {
        settlement_exchange(
            frame.finish(),
            50,
            |_, _| {
                n += 1;
                if n == 1 { Err(FENCED) } else { Err(LATE) }
            },
            move |_| Ok(good.clone()),
            || Err(-22),
        )
    });
    assert_eq!(r, Err(LATE));
    // The cursor did not move: inventory 0 is still the next read.
    assert_eq!(
        reread(&mut ledger, 0, 0, 1, member, 0),
        Ok(Outcome::Unknown)
    );
}

#[test]
fn a_sealed_reply_while_the_child_lives_stays_unknown() {
    let (_s, permit, mut ledger, member) = live_session();
    for a in [
        forged(&ledger, 0, 0, 1, member, 0),
        forged(&ledger, 0, 1, 1, Message::Fence, 0),
        forged(&ledger, 1, 0, 1, member, 0),
    ] {
        assert_eq!(via_reconcile(&mut ledger, a), Ok(Outcome::Unknown));
    }
    assert_eq!(
        reread(&mut ledger, 1, 1, 1, Message::Sealed(1), 0),
        Ok(Outcome::Unknown)
    );
    assert_eq!(ledger.witnesses(), (true, false));
    permit.process_ended();
    ledger.collect_processes();
    assert_eq!(
        ledger.step(|_| panic!("a complete ledger sends nothing")),
        Ok(Outcome::Complete)
    );
}

#[test]
fn rebind_recovers_only_the_same_receipt_after_hold_and_never_credits_the_old_answer() {
    use std::cell::{Cell, RefCell};
    let (_sessions, permit, mut ledger, member) = live_session();
    permit.process_ended();
    let mut control = Control::new(vec![member], 0);
    for _ in 0..2 {
        assert_eq!(pass(&mut ledger, &mut control, 0, 10), Some(false));
    }
    let cut = ledger.fence();
    let mut start = 0;
    let mut hold = None;
    let calls = Cell::new(0);
    let bound = Cell::new(false);
    let sent = RefCell::new(Vec::new());
    let mut step = |at| {
        settle_or_hold(
            &mut start,
            &mut hold,
            at,
            || {
                ledger.step(|frame| {
                    settlement_exchange(
                        frame.finish(),
                        50,
                        |frame, ticks| {
                            assert_eq!(ticks, 50);
                            if !bound.get() {
                                return Err(FENCED);
                            }
                            sent.borrow_mut().push(frame.clone());
                            Ok(control.answer(&frame))
                        },
                        |_| Err(FENCED),
                        || {
                            calls.set(calls.get() + 1);
                            if calls.get() == 1 {
                                return Err(-5);
                            }
                            bound.set(true);
                            Ok(())
                        },
                    )
                }) == Ok(Outcome::Complete)
            },
            || at,
        )
    };
    assert_eq!(step(20), Settle::Pending);
    assert_eq!(step(30_000), Settle::Held);
    assert_eq!(step(30_999), Settle::Waiting);
    assert_eq!(step(31_000), Settle::Rearmed);
    assert_eq!(calls.get(), 1);
    assert!(sent.borrow().is_empty());
    assert_eq!(step(31_001), Settle::Pending);
    assert_eq!(step(31_002), Settle::Complete);
    assert_eq!(calls.get(), 2);
    let sent = sent.into_inner();
    assert_eq!(sent.len(), 2);
    for (index, frame) in sent.iter().enumerate() {
        let body = &frame[HEADER..frame.len() - TRAILER];
        assert_eq!(body[..3], [op::SESSION_SEAL, 1, index as u8]);
        assert_eq!(Frame::decode(&body[3..]), Some(cut));
    }
    assert_eq!(ledger.witnesses(), (true, true));
}

#[test]
fn rebind_is_never_used_for_a_live_or_late_conversation() {
    for code in [-11, LATE, -22, FENCED] {
        let mut attempts = 0;
        let mut requests = 0;
        let result = settlement_exchange(
            absd_fsd::proto::Frame::request(op::SESSION_SEAL)
                .bytes(&[0; 2 + absd_fsd::generation::SIZE])
                .finish(),
            50,
            |_, _| {
                requests += 1;
                Err(FENCED)
            },
            |_| Err(code),
            || {
                attempts += 1;
                Err(-5)
            },
        );
        assert_eq!(requests, 1);
        let permanent = matches!(code, -22 | FENCED);
        assert_eq!(attempts, usize::from(permanent));
        assert_eq!(result, Err(if permanent { -5 } else { code }));
    }
}

#[test]
fn rebind_adapter_refuses_effectful_frames() {
    use absd_fsd::generation::SIZE;

    for (case, op, action, generation_len) in [
        ("SUCCESSOR at read length", op::SESSION_SEAL, 2, SIZE),
        ("short RECEIPT", op::SESSION_SEAL, 1, SIZE - 1),
        ("CONFIG", op::CONFIG, 0, SIZE),
        ("NOTICE", op::NOTICE, 0, SIZE),
        ("WRITE_AT", op::WRITE_AT, 0, SIZE),
    ] {
        let mut calls = 0;
        let result = settlement_exchange(
            absd_fsd::proto::Frame::request(op)
                .u8(action)
                .u8(0)
                .bytes(&[0; SIZE][..generation_len])
                .finish(),
            50,
            |_, _| {
                calls += 1;
                Err(FENCED)
            },
            |_| Err(FENCED),
            || Ok(()),
        );
        assert_eq!(calls, 0, "{case} reached the transport");
        assert_eq!(result, Err(-22), "{case} was accepted");
    }
}
