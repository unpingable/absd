//! The production runtime's in-place control-channel replacement (lane
//! fsd-release-20261120, RELEASE-CONTRACT.md 2.3 and 3.5): REBIND, RECYCLE,
//! orphan closes and custody, against a scripted file server. Only kernel
//! transfers are substituted; the runtime, its exact client and the REBIND
//! report codec are the real ones.
extern crate alloc;

#[allow(dead_code)]
#[path = "../../runtime/src/wire_kind.rs"]
mod wire_kind;
#[allow(dead_code)]
#[path = "../../runtime/src/fsd.rs"]
mod runtime_fsd;
#[allow(dead_code)]
#[path = "../../runtime/src/fsd_escrow.rs"]
mod fsd_escrow;

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use absd_fsd::control::{CustodyRow, RebindReply, Resolution, CONTRADICTION};
use absd_fsd::proto::{self, Frame, op, status};
use absd_fsd::{Inbox, Taken};

const OWN: (u64, u64) = (17, 18);
const STANDBY: (u64, u64) = (21, 22);
const PID: u64 = 7;

/// What the scripted server answers.
#[derive(Default)]
struct Server {
    tick: u64,
    written: BTreeMap<u64, Inbox>,
    replies: BTreeMap<u64, VecDeque<u8>>,
    frames: Vec<(u64, u8, u64, Vec<u8>)>,
    /// REBIND answer: Ok(report) or a status; None withholds it.
    rebind: Option<Result<RebindReply, i64>>,
    /// Withhold LEASE_ROOT replies (the request then times out, pending).
    withhold_reserve: bool,
    withhold_receipt: bool,
    /// Status per CLOSE handle (default 0); a missing reply withholds it.
    close_status: BTreeMap<u64, Option<i64>>,
    open_handle: i64,
    fail_read: Option<(u64, i64)>,
    delay_recycle: bool,
}
static SERVER: Mutex<Option<Server>> = Mutex::new(None);
static SERIAL: Mutex<()> = Mutex::new(());

fn with<T>(f: impl FnOnce(&mut Server) -> T) -> T { f(SERVER.lock().unwrap().as_mut().unwrap()) }
fn reply_to(server: &mut Server, reply_end: u64, seq: u64, frame: Vec<u8>) {
    let mut frame = frame;
    proto::stamp_seq(&mut frame, seq);
    server.replies.entry(reply_end).or_default().extend(frame);
}
fn serve(server: &mut Server, request_end: u64) {
    let reply_end = if request_end == OWN.0 { OWN.1 } else { STANDBY.1 };
    loop {
        let taken = server.written.entry(request_end).or_default().take_exact().expect("well-formed frames");
        let Taken::Frame { seq, body } = taken else { return };
        server.frames.push((request_end, body[0], seq, body.clone()));
        let reply = match body[0] {
            op::VERSION => Some(Frame::reply(0).bytes(&absd_fsd::version::encode(&absd_fsd::version::compiled())).finish()),
            op::REBIND => match &server.rebind {
                Some(Ok(report)) => Some(Frame::reply(0).bytes(&report.payload()).finish()),
                Some(Err(code)) => Some(Frame::reply(*code).finish()),
                None => None,
            },
            op::CLOSE => {
                let handle = u64::from_le_bytes(body[1..9].try_into().unwrap());
                server.close_status.get(&handle).copied().unwrap_or(Some(0)).map(|code| Frame::reply(code).finish())
            }
            op::OPEN => Some(Frame::reply(server.open_handle).finish()),
            op::RECYCLE if server.delay_recycle => None,
            op::RECYCLE => Some(Frame::reply(0).u64(if request_end == STANDBY.0 { 3 } else { 4 }).finish()),
            op::LEASE_ROOT if server.withhold_reserve => None,
            op::SESSION_SEAL if body[1] == 1 && server.withhold_receipt => None,
            op::LEASE_CUSTODY => { let mut rows = Vec::new(); absd_fsd::control::encode_rows(&mut rows, &[CustodyRow { token: 112, row: 0, stage: 2 }]); Some(Frame::reply(0).bytes(&rows).finish()) }
            _ => Some(Frame::reply(0).finish()),
        };
        if let Some(reply) = reply { reply_to(server, reply_end, seq, reply); }
    }
}

unsafe fn syscall3(number: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    match number {
        4 => PID as i64,
        36 => {
            let available = with(|s| s.replies.get(&a0).map_or(0, |q| q.len())) as u64;
            let info = unsafe { &mut *(a1 as *mut [u64; 4]) };
            *info = [available, 4096, 1, 1];
            0
        }
        21 => {
            let [address, length, _] = unsafe { core::ptr::read(a1 as *const [u64; 3]) };
            if a2 == 1 {
                let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, length as usize) };
                with(|s| { s.written.entry(a0).or_default().push(bytes); serve(s, a0); });
                length as i64
            } else {
                let bytes = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, length as usize) };
                with(|s| {
                    s.tick += 1;
                    if let Some((_, error)) = s.fail_read.take_if(|(end, _)| *end == a0) { return error; }
                    let queue = s.replies.entry(a0).or_default();
                    if queue.is_empty() { return -110; }
                    let count = bytes.len().min(queue.len());
                    for byte in &mut bytes[..count] { *byte = queue.pop_front().unwrap(); }
                    count as i64
                })
            }
        }
        other => panic!("unexpected syscall {other}"),
    }
}
fn ticks() -> u64 { with(|s| { s.tick += 1; s.tick }) }
unsafe fn __absd_std_stderr_write(_: *const u8, _: usize) -> i64 { panic!("stderr") }
fn __absd_std_exit(_: i32) -> ! { panic!("exit") }

/// A private-channel client with a standby, admitted by the real VERSION path.
fn client() -> std::sync::MutexGuard<'static, ()> {
    let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    *SERVER.lock().unwrap() = Some(Server { open_handle: 5, ..Server::default() });
    runtime_fsd::reset_for_tests();
    runtime_fsd::install(&[OWN]);
    runtime_fsd::install_standby(STANDBY);
    runtime_fsd::enable_private_channel().unwrap();
    runtime_fsd::check_server(0, false).unwrap();
    guard
}
fn report(executed_through: u64, last_reply: Vec<u8>, opens: Vec<u64>) -> RebindReply {
    RebindReply { old_gen: 1, new_gen: 2, executed_through, last_reply, not_executed: vec![], partial_dropped: 0, fenced_frames: 0, fenced_bytes: 0, opens, root_rows: vec![] }
}
fn frames(op: u8) -> Vec<(u64, u64, Vec<u8>)> { with(|s| s.frames.iter().filter(|f| f.1 == op).map(|f| (f.0, f.2, f.3.clone())).collect()) }
fn last_seq() -> u64 { with(|s| s.frames.last().unwrap().2) }

#[test]
fn busy_keeps_the_standby() {
    let _guard = client();
    with(|s| s.rebind = Some(Err(status::BUSY)));
    assert_eq!(runtime_fsd::rebind_private_channel(100).map(|_| ()), Err(status::BUSY));
    assert!(runtime_fsd::standby_available(), "a BUSY refusal changed nothing");
    // Any other refusal retires the standby.
    with(|s| s.rebind = Some(Err(-116)));
    assert_eq!(runtime_fsd::rebind_private_channel(100).map(|_| ()), Err(-116));
    assert!(!runtime_fsd::standby_available());
}

#[test]
fn a_timed_out_rebind_is_resumed_never_resent() {
    let _guard = client();
    assert_eq!(runtime_fsd::rebind_private_channel(20).map(|_| ()), Err(-110));
    let through = last_seq();
    with(|s| s.rebind = Some(Ok(report(through - 1, vec![], vec![]))));
    // The server's late reply to the one REBIND it got.
    let seq = frames(op::REBIND)[0].1;
    with(|s| { let payload = report(through - 1, vec![], vec![]).payload(); reply_to(s, STANDBY.1, seq, Frame::reply(0).bytes(&payload).finish()); });
    let (resolution, _) = runtime_fsd::rebind_private_channel(20).unwrap();
    assert_eq!(resolution, Resolution::Clean);
    assert_eq!(frames(op::REBIND).len(), 1, "the REBIND was resumed, never resent");
}

#[test]
fn a_would_block_rebind_keeps_the_exact_exchange() {
    let _guard = client();
    let through = last_seq();
    with(|s| s.fail_read = Some((STANDBY.1, status::AGAIN)));
    assert_eq!(
        runtime_fsd::rebind_private_channel(20).map(|_| ()),
        Err(status::AGAIN)
    );
    assert!(runtime_fsd::standby_available(), "AGAIN spent the standby");
    let seq = frames(op::REBIND)[0].1;
    with(|s| {
        let payload = report(through, vec![], vec![]).payload();
        reply_to(s, STANDBY.1, seq, Frame::reply(0).bytes(&payload).finish());
    });
    let (resolution, _) = runtime_fsd::rebind_private_channel(20).unwrap();
    assert_eq!(resolution, Resolution::Clean);
    assert_eq!(frames(op::REBIND).len(), 1);
}

#[test]
fn orphans_are_exactly_the_reported_handles_std_does_not_hold() {
    let _guard = client();
    assert_eq!(runtime_fsd::open(b"/home/operator/f", 1), 5, "std holds handle 5");
    let through = last_seq();
    with(|s| s.rebind = Some(Ok(report(through, vec![], vec![5, 6]))));
    runtime_fsd::rebind_private_channel(100).unwrap();
    let closed: Vec<u64> = frames(op::CLOSE).iter().map(|f| u64::from_le_bytes(f.2[1..9].try_into().unwrap())).collect();
    assert_eq!(closed, vec![6], "only the handle std does not hold is closed");
    assert!(frames(op::CLOSE).iter().all(|f| f.0 == STANDBY.0), "closed on the new channel");
    assert_eq!(runtime_fsd::orphans_open(), 0);
}

#[test]
fn a_failed_orphan_close_is_kept_and_retried() {
    let _guard = client();
    with(|s| { s.close_status.insert(6, Some(status::IO)); s.close_status.insert(8, None); });
    let through = last_seq();
    with(|s| s.rebind = Some(Ok(report(through, vec![], vec![6, 8]))));
    runtime_fsd::rebind_private_channel(30).unwrap();
    assert_eq!(runtime_fsd::orphans_open(), 2, "a refused close and an unanswered one stay unconfirmed");
    // The unanswered CLOSE is reconciled, never resent; the refused one is retried.
    with(|s| { s.close_status.insert(6, Some(0)); let seq = s.frames.iter().rev().find(|f| f.1 == op::CLOSE).unwrap().2; reply_to(s, STANDBY.1, seq, Frame::reply(0).finish()); });
    let left = runtime_fsd::close_orphans(30);
    assert_eq!(left, 0, "both confirmed");
    let closes = frames(op::CLOSE).iter().filter(|f| u64::from_le_bytes(f.2[1..9].try_into().unwrap()) == 8).count();
    assert_eq!(closes, 1, "the unanswered CLOSE was never resent");
}

#[test]
fn custody_token_only_for_an_executed_reserve() {
    for executed in [true, false] {
        let _guard = client();
        with(|s| s.withhold_reserve = true);
        let request = absd_fsd::lease_request::ReserveRequest { constructor: PID, token: 112, serial: 112, policy: absd_fsd::lease_request::Policy::Root(vec![proto::Mount::new(b"/tmp/a", true)]), cwd: None }.frame().unwrap();
        assert_eq!(runtime_fsd::request_on_within(0, request, 20).map(|_| ()), Err(-110), "the RESERVE is left pending");
        let seq = frames(op::LEASE_ROOT)[0].1;
        let (through, last) = if executed {
            let mut reply = Frame::reply(0).bytes(&[1]).finish(); proto::stamp_seq(&mut reply, seq); (seq, reply)
        } else { (seq - 1, vec![]) };
        with(|s| s.rebind = Some(Ok(report(through, last, vec![]))));
        let (resolution, _) = runtime_fsd::rebind_private_channel(100).unwrap();
        assert_eq!(matches!(resolution, Resolution::Reconciled(..)), executed);
        assert_eq!(runtime_fsd::take_rebind_custody(), executed.then_some(112), "executed={executed}");
        assert_eq!(runtime_fsd::take_rebind_custody(), None, "taken once");
    }
}

#[test]
fn an_old_generation_report_latches_the_client() {
    let _guard = client();
    let through = last_seq();
    with(|s| s.rebind = Some(Ok(RebindReply { old_gen: 7, ..report(through, vec![], vec![]) })));
    assert_eq!(runtime_fsd::rebind_private_channel(100).map(|_| ()), Err(CONTRADICTION));
    assert_eq!(runtime_fsd::request_on_within(0, Frame::request(op::SPACE).finish(), 20).map(|_| ()), Err(-116), "refused for good");
}

#[test]
fn recycle_drains_the_retiring_pair_and_restores_a_standby() {
    let _guard = client();
    let through = last_seq();
    with(|s| s.rebind = Some(Ok(report(through, vec![], vec![]))));
    runtime_fsd::rebind_private_channel(100).unwrap();
    assert!(!runtime_fsd::standby_available());
    // A stale reply left on the old pair is drained before RECYCLE.
    with(|s| s.replies.entry(OWN.1).or_default().extend([9u8; 40]));
    assert_eq!(runtime_fsd::recycle_private_channel(100), Ok(3));
    assert!(with(|s| s.replies.get(&OWN.1).is_none_or(|q| q.is_empty())), "drained");
    assert!(runtime_fsd::standby_available());
    let recycle = &frames(op::RECYCLE)[0];
    assert_eq!(recycle.0, STANDBY.0, "sent on the new primary");
    assert_eq!(u64::from_le_bytes(recycle.2[1..9].try_into().unwrap()), 1, "names the retiring generation");
}

#[test]
fn lost_rebind_reply_after_effect_never_restarts_either_request() {
    let _guard = client();
    with(|s| s.fail_read = Some((OWN.1, status::IO)));
    let config = Frame::request(op::CONFIG).bytes(b"change").finish();
    assert_eq!(
        runtime_fsd::request_on_within(0, config, 20),
        Err(status::IO)
    );
    assert_eq!(runtime_fsd::reconcile_own_channel(20), Err(-116));
    let seq = last_seq();
    let mut last = Frame::reply(0).finish();
    proto::stamp_seq(&mut last, seq);
    with(|s| {
        s.rebind = Some(Ok(report(seq, last, vec![])));
        s.fail_read = Some((STANDBY.1, status::IO));
    });
    assert_eq!(
        runtime_fsd::rebind_private_channel(20).map(|_| ()),
        Err(status::IO)
    );
    assert!(runtime_fsd::rebind_private_channel(20).is_err());
    assert_eq!(
        frames(op::REBIND).len(),
        1,
        "the standby may already be primary"
    );
    assert_eq!(frames(op::CONFIG).len(), 1);
    assert_eq!(
        runtime_fsd::request_on(0, Frame::request(op::NOTICE).finish()),
        Err(-116)
    );
}

#[test]
fn a_foreign_standby_generation_cannot_replace_the_fenced_pair() {
    let _guard = client();
    let through = last_seq();
    with(|s| {
        s.rebind = Some(Ok(RebindReply {
            new_gen: 9,
            ..report(through, vec![], vec![])
        }))
    });
    assert_eq!(
        runtime_fsd::rebind_private_channel(20).map(|_| ()),
        Err(CONTRADICTION)
    );
    assert_eq!(runtime_fsd::channels(), [OWN]);
    assert_eq!(
        runtime_fsd::request_on(0, Frame::request(op::SPACE).finish()),
        Err(-116)
    );
    assert!(!runtime_fsd::standby_available());
}

#[test]
fn a_malformed_rebind_success_latches_the_old_channel() {
    let _guard = client();
    assert_eq!(
        runtime_fsd::rebind_private_channel(20).map(|_| ()),
        Err(-110)
    );
    let seq = frames(op::REBIND)[0].1;
    // A successful envelope with no report cannot establish pair ownership.
    with(|s| reply_to(s, STANDBY.1, seq, Frame::reply(0).finish()));
    assert_eq!(
        runtime_fsd::rebind_private_channel(20).map(|_| ()),
        Err(CONTRADICTION)
    );
    assert_eq!(runtime_fsd::channels(), [OWN]);
    assert!(!runtime_fsd::standby_available());
    assert_eq!(
        runtime_fsd::request_on(0, Frame::request(op::SPACE).finish()),
        Err(-116),
        "malformed success left the old channel usable"
    );
    assert!(frames(op::SPACE).is_empty());
}

#[test]
fn two_fences_keep_held_files_and_never_credit_a_stale_reply_or_replay_an_effect() {
    let _guard = client();
    assert_eq!(runtime_fsd::open(b"/home/operator/f", 1), 5);
    for (generation, old, new, effect) in
        [(1, OWN, STANDBY, op::NOTICE), (2, STANDBY, OWN, op::CONFIG)]
    {
        with(|s| s.fail_read = Some((old.1, status::IO)));
        let request = Frame::request(effect).bytes(b"once").finish();
        assert_eq!(runtime_fsd::request_on(0, request), Err(status::IO));
        let seq = last_seq();
        assert_eq!(runtime_fsd::reconcile_own_channel(20), Err(-116));
        let mut last = Frame::reply(0).bytes(b"carried").finish();
        proto::stamp_seq(&mut last, seq);
        with(|s| {
            s.rebind = Some(Ok(RebindReply {
                old_gen: generation,
                new_gen: generation + 1,
                ..report(seq, last, vec![5])
            }))
        });
        let (resolution, _) = runtime_fsd::rebind_private_channel(20).unwrap();
        assert_eq!(resolution, Resolution::Reconciled(0, b"carried".to_vec()));
        assert_eq!(runtime_fsd::channels(), [new]);
        assert!(frames(op::CLOSE).is_empty());
        assert_eq!(runtime_fsd::read_at(5, 0, &mut [0; 8]), 0);
        assert_eq!(frames(op::READ_AT).last().unwrap().0, new.0);
        assert_eq!(frames(effect).len(), 1);
        assert!(
            with(|s| !s.replies[&old.1].is_empty()),
            "old answer still isolated"
        );
        assert_eq!(runtime_fsd::recycle_private_channel(20), Ok(generation + 2));
        if generation == 2 {
            // Even if a stale reply appears on the new wire, its old sequence cannot answer.
            with(|s| reply_to(s, new.1, seq, Frame::reply(0).finish()));
            assert_eq!(
                runtime_fsd::request_on(0, Frame::request(op::SPACE).finish()),
                Err(-74)
            );
            let through = last_seq();
            let mut stale = Frame::reply(0).finish();
            proto::stamp_seq(&mut stale, seq);
            with(|s| {
                s.rebind = Some(Ok(RebindReply {
                    old_gen: 3,
                    new_gen: 4,
                    ..report(through, stale, vec![])
                }))
            });
            assert_eq!(
                runtime_fsd::rebind_private_channel(20).map(|_| ()),
                Err(CONTRADICTION)
            );
            assert_eq!(
                runtime_fsd::channels(),
                [new],
                "contradiction cannot install a pair"
            );
            assert!(!runtime_fsd::standby_available());
        }
    }
}

#[test]
fn settlement_cannot_steal_late_orphan_close_or_recycle_replies() {
    let _guard = client();
    let through = last_seq();
    with(|s| {
        s.close_status.insert(6, None);
        s.rebind = Some(Ok(report(through, vec![], vec![6])));
    });
    runtime_fsd::rebind_private_channel(20).unwrap();
    let seq = last_seq();
    with(|s| reply_to(s, STANDBY.1, seq, Frame::reply(0).finish()));
    assert_eq!(runtime_fsd::reconcile_own_channel(20), Err(-11));
    assert_eq!(runtime_fsd::close_orphans(20), 0);
    assert_eq!(frames(op::CLOSE).len(), 1);
    with(|s| s.delay_recycle = true);
    assert_eq!(runtime_fsd::recycle_private_channel(20), Err(-110));
    let seq = last_seq();
    with(|s| reply_to(s, STANDBY.1, seq, Frame::reply(0).u64(3).finish()));
    assert_eq!(runtime_fsd::reconcile_own_channel(20), Err(-11));
    assert_eq!(runtime_fsd::recycle_private_channel(20), Ok(3));
    assert_eq!(frames(op::RECYCLE).len(), 1);
    assert!(runtime_fsd::standby_available());
}

#[test]
fn orphan_cleanup_leaves_a_pending_settlement_reply_with_its_owner() {
    use absd_fsd::generation::{self, Generation, Message, Peer, Request};

    let _guard = client();
    let through = last_seq();
    with(|s| {
        s.close_status.insert(6, Some(status::IO));
        s.rebind = Some(Ok(report(through, vec![], vec![6])));
        s.withhold_receipt = true;
    });
    runtime_fsd::rebind_private_channel(20).unwrap();
    assert_eq!(runtime_fsd::orphans_open(), 1);
    let closes = frames(op::CLOSE);
    assert_eq!(closes.len(), 1);

    let fence = generation::Frame {
        request: Request {
            generation: Generation {
                boot: [1; 32],
                service: 1,
                number: 1,
            },
            id: 1,
        },
        peer: Peer {
            endpoint: 1,
            handle: 1,
            pid: PID,
            issuer: [1, 1],
        },
        message: Message::Fence,
    };
    let receipt = Frame::request(op::SESSION_SEAL)
        .u8(1)
        .u8(0)
        .bytes(&fence.encode())
        .finish();
    assert_eq!(runtime_fsd::request_on_within(0, receipt, 20), Err(-110));
    let seq = frames(op::SESSION_SEAL)[0].1;
    assert_eq!(runtime_fsd::close_orphans(20), 1);
    assert_eq!(frames(op::CLOSE), closes, "cleanup sent a CLOSE");

    let payload = b"late receipt";
    with(|s| {
        s.close_status.insert(6, Some(0));
        reply_to(s, STANDBY.1, seq, Frame::reply(0).bytes(payload).finish());
    });
    // An in-flight orphan would return AGAIN and prevent this reconciliation.
    assert_eq!(
        runtime_fsd::reconcile_own_channel(20),
        Ok((0, payload.to_vec())),
        "cleanup claimed the pending settlement reply as its own"
    );
    assert_eq!(runtime_fsd::close_orphans(20), 0);
    assert_eq!(frames(op::CLOSE).len(), closes.len() + 1);
}

#[test]
fn rebind_closes_a_reported_orphan_after_the_old_close_never_executed() {
    let _guard = client();
    let through = last_seq();
    with(|s| {
        s.close_status.insert(6, Some(status::IO));
        s.rebind = Some(Ok(report(through, vec![], vec![6])));
    });
    runtime_fsd::rebind_private_channel(20).unwrap();
    assert_eq!(runtime_fsd::orphans_open(), 1);
    assert_eq!(runtime_fsd::recycle_private_channel(20), Ok(3));

    with(|s| s.close_status.insert(6, None));
    assert_eq!(runtime_fsd::close_orphans(20), 1);
    let closes = frames(op::CLOSE);
    assert_eq!(closes.len(), 2);
    let (old_end, seq, body) = &closes[1];
    assert_eq!(*old_end, STANDBY.0);

    with(|s| {
        s.close_status.insert(6, Some(0));
        s.rebind = Some(Ok(RebindReply {
            old_gen: 2,
            new_gen: 3,
            ..report(seq - 1, vec![], vec![6])
        }));
    });
    let (resolution, _) = runtime_fsd::rebind_private_channel(20).unwrap();
    assert_eq!(resolution, Resolution::NotExecuted);
    let closes = frames(op::CLOSE);
    assert_eq!(closes.len(), 3, "old CLOSE stalled cleanup after rebind");
    assert_eq!(closes[2].0, OWN.0);
    assert_eq!(&closes[2].2, body);
    assert_eq!(runtime_fsd::orphans_open(), 0);
}
