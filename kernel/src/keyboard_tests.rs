use super::*;
use crate::usb_keyboard::Reports;
use absd_abi::keyboard::{Baseline, Event, Identity, Record};

const INIT: u64 = 0x100_000001;
const A: u64 = 0x200_000002;
const B: u64 = 0x300_000002; // Same process slot, different full PID.

fn report<const N: usize>(seat: &mut Seat<N>, reports: &mut Reports, key: u8, tick: u64) {
    seat.observe(reports.observe(&[0, 0, key, 0, 0, 0, 0, 0]).unwrap(), tick)
        .unwrap();
}
fn designate<const N: usize>(seat: &mut Seat<N>, owner: u64) -> Designation {
    let d = seat.prepare_designation(INIT, owner).unwrap();
    seat.commit_designation(INIT, d).unwrap();
    d
}
fn claim<const N: usize>(seat: &mut Seat<N>, owner: u64, d: Designation) -> Lease {
    let l = seat.prepare_claim(owner, d).unwrap();
    seat.commit_claim(owner, l).unwrap();
    l
}
fn drain<const N: usize>(seat: &mut Seat<N>, owner: u64, l: Lease) -> std::vec::Vec<Record> {
    let mut out = std::vec::Vec::new();
    while let Some(bytes) = seat.read(owner, l).unwrap() {
        out.push(Record::from_bytes(bytes).unwrap());
    }
    out
}
fn baseline(key: u8) -> Baseline {
    Baseline {
        modifiers: 0,
        keys: [key, 0, 0, 0, 0, 0],
        key_count: u8::from(key != 0),
    }
}

#[test]
fn claim_requires_observation_and_first_changed_report_keeps_real_edges() {
    let mut s = Seat::<128>::new(7, INIT);
    let d = designate(&mut s, A);
    assert_eq!(s.prepare_claim(A, d), Err(Error::NotReady));
    let mut r = Reports::new();
    report(&mut s, &mut r, 4, 10);
    let l = claim(&mut s, A, d);
    let out = drain(&mut s, A, l);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].event(), Event::Sync(baseline(4)));
    assert_eq!(out[0].ticks(), 10);
    assert_eq!(
        out[0].identity(),
        Identity {
            seat: 7,
            attachment: 1,
            lease: 1
        }
    );
    report(&mut s, &mut r, 5, 11);
    assert_eq!(
        drain(&mut s, A, l)
            .iter()
            .map(|r| r.event())
            .collect::<std::vec::Vec<_>>(),
        [
            Event::Release {
                usage: 4,
                modifiers: 0
            },
            Event::Press {
                usage: 5,
                modifiers: 0
            }
        ]
    );
    report(&mut s, &mut r, 5, 12);
    assert!(!s.ready(A, l).unwrap());
}

#[test]
fn transient_loss_keeps_lease_but_never_invents_edges() {
    let mut s = Seat::<128>::new(7, INIT);
    let mut r = Reports::new();
    report(&mut s, &mut r, 4, 10);
    let d = designate(&mut s, A);
    let l = claim(&mut s, A, d);
    drain(&mut s, A, l);
    for reason in [
        LossReason::Malformed,
        LossReason::Rollover,
        LossReason::Unsupported,
    ] {
        r.invalidate_baseline();
        s.report_lost(reason, 11).unwrap();
        let out = drain(&mut s, A, l);
        assert_eq!(
            out[0].event(),
            Event::Lost {
                baseline: None,
                reason,
                omitted: 0
            }
        );
        report(&mut s, &mut r, 5, 12);
        assert_eq!(drain(&mut s, A, l)[0].event(), Event::Sync(baseline(5)));
    }
    report(&mut s, &mut r, 0, 13);
    assert_eq!(
        drain(&mut s, A, l)[0].event(),
        Event::Release {
            usage: 5,
            modifiers: 0
        }
    );
}

#[test]
fn whole_batch_overflow_discards_all_queued_and_incoming_edges() {
    let mut s = Seat::<128>::new(7, INIT);
    let mut r = Reports::new();
    report(&mut s, &mut r, 0, 0);
    let d = designate(&mut s, A);
    let l = claim(&mut s, A, d);
    // SYNC plus 127 edges fills exactly 128 entries.
    for i in 0..127 {
        report(&mut s, &mut r, if i % 2 == 0 { 4 } else { 0 }, i);
    }
    // One release + one press cannot fit: neither may survive as an edge.
    report(&mut s, &mut r, 5, 200);
    let out = drain(&mut s, A, l);
    assert_eq!(out.len(), 2);
    assert_eq!(
        out[0].event(),
        Event::Lost {
            baseline: Some(baseline(5)),
            reason: LossReason::Overflow,
            omitted: 130
        }
    );
    assert_eq!(out[1].event(), Event::Sync(baseline(5)));
    assert!(out[1].sequence() > out[0].sequence());
}

#[test]
fn repeated_invalid_overflow_has_no_sync_until_valid_observation() {
    let mut s = Seat::<4>::new(7, INIT);
    let mut r = Reports::new();
    report(&mut s, &mut r, 4, 0);
    let d = designate(&mut s, A);
    let l = claim(&mut s, A, d);
    for _ in 0..8 {
        s.report_lost(LossReason::Rollover, 1).unwrap();
    }
    let out = drain(&mut s, A, l);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].event(),
        Event::Lost {
            baseline: None,
            reason: LossReason::Overflow,
            omitted: 10
        }
    );
    r.invalidate_baseline();
    report(&mut s, &mut r, 5, 2);
    assert_eq!(drain(&mut s, A, l)[0].event(), Event::Sync(baseline(5)));
}

#[test]
fn failed_insertion_preflight_cannot_change_live_authority_or_queue() {
    let mut s = Seat::<4>::new(7, INIT);
    let mut r = Reports::new();
    report(&mut s, &mut r, 4, 0);
    let d = designate(&mut s, A);
    let l = s.prepare_claim(A, d).unwrap();
    // Handle table insertion fails; no commit, no event lease exists.
    assert_eq!(s.ready(A, l), Err(Error::Stale));
    assert_eq!(s.prepare_claim(A, d).unwrap(), l);
    s.commit_claim(A, l).unwrap();
    let candidate = s.prepare_designation(INIT, B).unwrap();
    assert!(s.ready(A, l).unwrap());
    assert_eq!(s.prepare_claim(B, candidate), Err(Error::Stale));
    s.commit_designation(INIT, candidate).unwrap();
    assert_eq!(s.read(A, l), Err(Error::Stale));
    assert_eq!(s.commit_claim(A, l), Err(Error::Stale));
}

#[test]
fn final_close_exit_revoke_and_fence_invalidate_every_old_alias() {
    for reason in [
        RetireReason::Revoke,
        RetireReason::OwnerExit,
        RetireReason::FinalReadClose,
        RetireReason::SourceFence,
    ] {
        let mut s = Seat::<4>::new(7, INIT);
        let mut r = Reports::new();
        report(&mut s, &mut r, 4, 0);
        let d = designate(&mut s, A);
        let l = claim(&mut s, A, d);
        s.add_reader(A, l).unwrap();
        match reason {
            RetireReason::FinalReadClose => {
                s.drop_reader(A, l).unwrap();
                assert!(s.ready(A, l).unwrap());
                s.drop_reader(A, l).unwrap();
            }
            RetireReason::OwnerExit => s.process_exit(A),
            RetireReason::SourceFence => s.source_fenced(LossReason::Malformed),
            _ => s.retire(reason),
        }
        assert_eq!(s.ready(A, l), Err(Error::Stale));
        assert_eq!(s.read(A, l), Err(Error::Stale));
        assert_eq!(s.prepare_claim(A, d), Err(Error::Stale));
        if reason == RetireReason::SourceFence {
            assert_eq!(s.prepare_designation(INIT, A), Err(Error::NotReady));
            s.recover_attachment().unwrap();
            r.fence();
        }
        let next = designate(&mut s, B);
        if reason == RetireReason::SourceFence {
            assert_eq!(s.prepare_claim(B, next), Err(Error::NotReady));
        }
        report(&mut s, &mut r, 5, 1);
        let new = claim(&mut s, B, next);
        assert_ne!(new, l);
        assert_eq!(s.drop_reader(A, l), Err(Error::Stale));
        assert_eq!(s.read(B, l), Err(Error::Stale));
        assert_eq!(s.prepare_claim(A, d), Err(Error::Stale));
        assert_eq!(drain(&mut s, B, new)[0].event(), Event::Sync(baseline(5)));
    }
}

#[test]
fn full_pid_and_original_init_identity_are_required() {
    let mut s = Seat::<4>::new(7, INIT);
    assert_eq!(
        s.prepare_designation(INIT as u32 as u64, A),
        Err(Error::Denied)
    );
    let mut r = Reports::new();
    report(&mut s, &mut r, 0, 0);
    let d = designate(&mut s, A);
    assert_eq!(s.prepare_claim(B, d), Err(Error::Denied));
    let l = claim(&mut s, A, d);
    assert_eq!(s.ready(B, l), Err(Error::Denied));
    s.process_exit(INIT);
    assert_eq!(s.read(A, l), Err(Error::Stale));
    assert_eq!(s.prepare_designation(INIT, A), Err(Error::Denied));
}

#[test]
fn prepared_proposals_cannot_survive_retirement_or_attachment_recovery() {
    let mut s = Seat::<4>::new(7, INIT);
    let old = s.prepare_designation(INIT, A).unwrap();
    s.retire(RetireReason::Revoke);
    assert_eq!(s.commit_designation(INIT, old), Err(Error::Stale));
    let d = designate(&mut s, A);
    let mut r = Reports::new();
    report(&mut s, &mut r, 4, 0);
    let l = s.prepare_claim(A, d).unwrap();
    s.source_fenced(LossReason::Unsupported);
    s.recover_attachment().unwrap();
    r.fence();
    report(&mut s, &mut r, 5, 1);
    assert!(s.readiness().is_none());
    assert_eq!(s.commit_claim(A, l), Err(Error::Stale));
    assert_eq!(s.commit_designation(INIT, old), Err(Error::Stale));
    let next = designate(&mut s, A);
    let new = claim(&mut s, A, next);
    let view = s.readiness().unwrap();
    assert_eq!(view.owner, A);
    assert_eq!(view.lease, new);
    assert!(view.source_live);
    assert_eq!(view.queued, 1);
    assert_eq!(drain(&mut s, A, new)[0].identity().attachment, 2);
}

#[test]
fn every_counter_exhaustion_purges_authority_without_wrapping() {
    // These inject the actual production fields immediately at their boundary.
    for counter in 0..5 {
        let mut s = Seat::<4>::new(7, INIT);
        let mut r = Reports::new();
        report(&mut s, &mut r, 4, 0);
        let d = designate(&mut s, A);
        let l = claim(&mut s, A, d);
        let result = match counter {
            0 => {
                s.designation_generation = u64::MAX;
                s.prepare_designation(INIT, B).map(|_| ())
            }
            1 => {
                s.retire(RetireReason::Revoke);
                let d = designate(&mut s, A);
                s.lease_epoch = u64::MAX;
                s.prepare_claim(A, d).map(|_| ())
            }
            2 => {
                s.sequence = u64::MAX - 1;
                let changed = r.observe(&[0, 0, 5, 0, 0, 0, 0, 0]).unwrap();
                s.observe(changed, 1) // Two edges cannot consume a single remaining sequence.
            }
            3 => {
                s.readers = u32::MAX;
                s.add_reader(A, l)
            }
            _ => {
                s.source_fenced(LossReason::Malformed);
                s.attachment = u64::MAX;
                s.recover_attachment()
            }
        };
        assert_eq!(result, Err(Error::Exhausted));
        assert!(s.readiness().is_none());
        assert_eq!(s.len, 0);
        assert_eq!(s.read(A, l), Err(Error::Stale));
        assert_eq!(s.prepare_designation(INIT, A), Err(Error::Exhausted));
        assert_eq!(s.recover_attachment(), Err(Error::Exhausted));
        assert_ne!(s.attachment, 0);
        assert_ne!(s.designation_generation, 0);
        assert_ne!(s.lease_epoch, 0);
    }
}

#[test]
fn sequence_exhaustion_during_claim_refuses_before_publication() {
    let mut s = Seat::<4>::new(7, INIT);
    let mut r = Reports::new();
    report(&mut s, &mut r, 4, 0);
    let d = designate(&mut s, A);
    let proposed = s.prepare_claim(A, d).unwrap();
    s.sequence = u64::MAX;
    assert_eq!(s.commit_claim(A, proposed), Err(Error::Exhausted));
    assert!(s.readiness().is_none());
    assert_eq!(s.len, 0);
}

#[test]
fn omission_debt_saturates_without_becoming_authority() {
    let mut s = Seat::<2>::new(7, INIT);
    let mut r = Reports::new();
    report(&mut s, &mut r, 4, 0);
    let d = designate(&mut s, A);
    let l = claim(&mut s, A, d);
    // Inject a previously saturated diagnostic marker through the actual encoder.
    s.queue[0] = Record::new(
        Identity {
            seat: 7,
            attachment: 1,
            lease: 1,
        },
        1,
        0,
        Event::Lost {
            baseline: None,
            reason: LossReason::Overflow,
            omitted: u32::MAX,
        },
    )
    .unwrap()
    .to_bytes();
    s.report_lost(LossReason::Rollover, 1).unwrap();
    s.report_lost(LossReason::Malformed, 2).unwrap();
    let out = drain(&mut s, A, l);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].event(),
        Event::Lost {
            baseline: None,
            reason: LossReason::Overflow,
            omitted: u32::MAX
        }
    );
    s.drop_reader(A, l).unwrap();
    assert_eq!(s.prepare_claim(A, d), Err(Error::Stale));
}

#[test]
fn maximum_report_batch_includes_both_modifier_edges_and_all_keys() {
    let mut s = Seat::<128>::new(7, INIT);
    let mut r = Reports::new();
    s.observe(r.observe(&[0, 0, 4, 5, 6, 7, 8, 9]).unwrap(), 1)
        .unwrap();
    let d = designate(&mut s, A);
    let l = claim(&mut s, A, d);
    drain(&mut s, A, l);
    s.observe(r.observe(&[255, 0, 10, 11, 12, 13, 14, 15]).unwrap(), 2)
        .unwrap();
    let out = drain(&mut s, A, l);
    assert_eq!(out.len(), 20);
    assert_eq!(
        out[0].event(),
        Event::Release {
            usage: 4,
            modifiers: 255
        }
    );
    assert_eq!(
        out[5].event(),
        Event::Release {
            usage: 9,
            modifiers: 255
        }
    );
    assert_eq!(
        out[6].event(),
        Event::Press {
            usage: 10,
            modifiers: 255
        }
    );
    assert_eq!(
        out[11].event(),
        Event::Press {
            usage: 15,
            modifiers: 255
        }
    );
    assert_eq!(
        out[12].event(),
        Event::Press {
            usage: 0xe0,
            modifiers: 255
        }
    );
    assert_eq!(
        out[19].event(),
        Event::Press {
            usage: 0xe7,
            modifiers: 255
        }
    );
    s.observe(r.observe(&[0, 0, 10, 11, 12, 13, 14, 15]).unwrap(), 3)
        .unwrap();
    let out = drain(&mut s, A, l);
    assert_eq!(out.len(), 8);
    assert_eq!(
        out[0].event(),
        Event::Release {
            usage: 0xe0,
            modifiers: 0
        }
    );
    assert_eq!(
        out[7].event(),
        Event::Release {
            usage: 0xe7,
            modifiers: 0
        }
    );
}

#[test]
fn production_queue_repeated_invalid_flood_preserves_unknown_baseline() {
    let mut s = Seat::<128>::new(7, INIT);
    let mut r = Reports::new();
    report(&mut s, &mut r, 0, 0);
    let d = designate(&mut s, A);
    let l = claim(&mut s, A, d);
    for _ in 0..256 {
        s.report_lost(LossReason::Rollover, 1).unwrap();
    }
    let out = drain(&mut s, A, l);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].event(),
        Event::Lost {
            baseline: None,
            reason: LossReason::Overflow,
            omitted: 258
        }
    );
}

#[test]
fn initial_self_and_uncommitted_child_designation_preserve_old_owner() {
    let mut s = Seat::<4>::new(7, INIT);
    let mut r = Reports::new();
    report(&mut s, &mut r, 4, 0);
    let self_d = designate(&mut s, INIT);
    let own = claim(&mut s, INIT, self_d);
    // The syscall layer's failed child-table insert never calls commit.
    let child = s.prepare_designation(INIT, A).unwrap();
    assert_eq!(s.prepare_claim(A, child), Err(Error::Stale));
    assert!(s.ready(INIT, own).unwrap());
    assert_eq!(
        drain(&mut s, INIT, own)[0].event(),
        Event::Sync(baseline(4))
    );
    s.process_exit(A);
    assert_eq!(s.ready(INIT, own), Ok(false));
}

// A bounded exploration of production transitions, not a separate model of
// handles, scheduling or hardware. Two full PIDs, two slots each, at most two
// admitted attachment/designation/lease generations, and a four-record queue.
// Retirement burns designation proposal generations; count published designations
// rather than excluding a valid successor merely because its number is three.
#[derive(Clone)]
struct Explore {
    seat: Seat<4>,
    designations: [Option<Designation>; 2],
    designation_commits: u8,
    aliases: [[Option<(Lease, bool)>; 2]; 2],
    previous: Option<[u8; 8]>,
}
impl Explore {
    fn assert_invariants(&self) {
        let s = &self.seat;
        assert!(s.len <= 4);
        if let Some(lease) = s.lease {
            assert_eq!(s.designation, Some(lease.designation));
            assert!(s.source_live && !s.exhausted && s.readers > 0);
            let actual_refs = self
                .aliases
                .iter()
                .flatten()
                .filter(|a| **a == Some((lease, true)))
                .count();
            assert_eq!(s.readers as usize, actual_refs);
            let mut sequence = 0;
            for i in 0..s.len {
                let record = Record::from_bytes(s.queue[(s.head + i) % 4]).unwrap();
                assert_eq!(
                    record.identity(),
                    Identity {
                        seat: 7,
                        attachment: lease.designation.attachment,
                        lease: lease.epoch
                    }
                );
                assert!(record.sequence() > sequence);
                sequence = record.sequence();
            }
        } else {
            assert_eq!(s.len, 0);
            assert_eq!(s.readers, 0);
        }
        for (p, pid) in [A, B].into_iter().enumerate() {
            for (lease, read) in self.aliases[p].iter().flatten() {
                if *read && Some(*lease) == s.lease {
                    assert_eq!(s.ready(pid, *lease), Ok(s.len != 0));
                } else if Some(*lease) != s.lease {
                    assert_eq!(s.ready(pid, *lease), Err(Error::Stale));
                }
                assert!(s.ready(if pid == A { B } else { A }, *lease).is_err());
            }
        }
    }

    fn step(&mut self, action: usize) {
        if action < 16 {
            let p = action / 8;
            let pid = [A, B][p];
            match action % 8 {
                0 => {
                    if let Ok(d) = self.seat.prepare_designation(INIT, pid)
                        && self.designation_commits < 2
                    {
                        self.seat.commit_designation(INIT, d).unwrap();
                        self.designation_commits += 1;
                        self.designations[p] = Some(d);
                    }
                }
                1 if self.aliases[p][0].is_none() => {
                    if let Some(d) = self.designations[p]
                        && let Ok(l) = self.seat.prepare_claim(pid, d)
                        && l.epoch <= 2
                    {
                        self.seat.commit_claim(pid, l).unwrap();
                        self.aliases[p][0] = Some((l, true));
                    }
                }
                2 | 3 if self.aliases[p][1].is_none() => {
                    if let Some((l, read)) = self.aliases[p][0]
                        && self.seat.ready(pid, l).is_ok()
                    {
                        let retained = read && action % 8 == 2;
                        if retained {
                            self.seat.add_reader(pid, l).unwrap();
                        }
                        self.aliases[p][1] = Some((l, retained));
                    }
                }
                4 | 5 => {
                    let slot = action % 8 - 4;
                    if let Some((l, true)) = self.aliases[p][slot].take() {
                        let before = (self.seat.lease, self.seat.readers, self.seat.len);
                        let result = self.seat.drop_reader(pid, l);
                        if result == Err(Error::Stale) {
                            assert_eq!((self.seat.lease, self.seat.readers, self.seat.len), before);
                        } else if before.1 == 1 {
                            assert!(self.seat.designation.is_none());
                        }
                    }
                }
                6 => {
                    let owned = self.seat.designation.is_some_and(|d| d.owner == pid);
                    self.seat.process_exit(pid);
                    if owned {
                        assert!(self.seat.designation.is_none());
                    }
                }
                7 => {
                    if let Some((l, true)) = self.aliases[p][0] {
                        let _ = self.seat.read(pid, l);
                    }
                }
                _ => {}
            }
        } else {
            match action {
                16 => {
                    self.seat.retire(RetireReason::Revoke);
                    assert!(self.seat.designation.is_none());
                }
                17 | 18 => {
                    let mut r = Reports::new();
                    if let Some(previous) = self.previous {
                        r.observe(&previous).unwrap();
                    }
                    let next = [0, 0, if action == 17 { 4 } else { 5 }, 0, 0, 0, 0, 0];
                    if self.seat.observe(r.observe(&next).unwrap(), 42).is_ok() {
                        self.previous = Some(next);
                    }
                }
                19 => {
                    let _ = self.seat.report_lost(LossReason::Malformed, 42);
                    self.previous = None;
                }
                20 => {
                    self.seat.source_fenced(LossReason::Unsupported);
                    self.previous = None;
                    assert!(self.seat.designation.is_none());
                }
                21 if self.seat.attachment < 2 => {
                    let _ = self.seat.recover_attachment();
                }
                _ => {}
            }
        }
        self.assert_invariants();
    }
}

#[test]
fn bounded_actual_seat_transition_exploration() {
    fn visit(state: &Explore, depth: usize, count: &mut u64) {
        if depth == 0 {
            return;
        }
        for action in 0..22 {
            let mut next = state.clone();
            next.step(action);
            *count += 1;
            visit(&next, depth - 1, count);
        }
    }
    let mut initial = Explore {
        seat: Seat::new(7, INIT),
        designations: [None; 2],
        designation_commits: 0,
        aliases: [[None; 2]; 2],
        previous: None,
    };
    initial.step(17);
    let mut count = 0;
    visit(&initial, 4, &mut count);
    assert_eq!(count, 245_410);
    // Start from an active owner as well, so each four-step suffix explores
    // alias/final-close/re-designation/reclaim and source fence/recovery races.
    initial.step(0);
    initial.step(1);
    visit(&initial, 4, &mut count);
    assert_eq!(count, 490_820);
}

#[test]
fn current_claim_view_validates_during_active_read_lease_but_not_after_retire() {
    let mut s = Seat::<4>::new(7, INIT);
    let mut r = Reports::new();
    report(&mut s, &mut r, 4, 0);
    let d = designate(&mut s, A);
    assert_eq!(s.validate_designation(A, d), Ok(()));
    let l = claim(&mut s, A, d);
    assert_eq!(s.prepare_claim(A, d), Err(Error::Busy));
    assert_eq!(s.validate_designation(A, d), Ok(()));
    assert_eq!(s.validate_designation(B, d), Err(Error::Denied));
    assert!(s.ready(A, l).unwrap());
    s.retire(RetireReason::Revoke);
    assert_eq!(s.validate_designation(A, d), Err(Error::Stale));
    let next = designate(&mut s, A);
    assert_eq!(s.validate_designation(A, d), Err(Error::Stale));
    assert_eq!(s.validate_designation(A, next), Ok(()));
}
