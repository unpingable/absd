use super::*;
use crate::{
    handle::{RIGHT_READ, RIGHT_WRITE},
    object::{PipeId, PipeTable},
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    vec::Vec,
};
pub(crate) struct End {
    id: PipeId,
    rights: u32,
    pipes: Rc<RefCell<std::boxed::Box<PipeTable>>>,
    live: Rc<Cell<usize>>,
}
impl Endpoint for End {
    fn pipe_id(&self) -> PipeId {
        self.id
    }
}
impl Drop for End {
    fn drop(&mut self) {
        self.pipes
            .borrow_mut()
            .release(
                self.id,
                self.rights & RIGHT_READ != 0,
                self.rights & RIGHT_WRITE != 0,
            )
            .unwrap();
        self.live.set(self.live.get() - 1);
    }
}
pub(crate) fn pair(
    pipes: &Rc<RefCell<std::boxed::Box<PipeTable>>>,
    live: &Rc<Cell<usize>>,
) -> [End; 2] {
    let mut p = pipes.borrow_mut();
    let request = p.create(RIGHT_READ).unwrap();
    let reply = p.create(RIGHT_WRITE).unwrap();
    p.retain(request, false, true).unwrap();
    p.retain(reply, true, false).unwrap();
    live.set(live.get() + 2);
    [
        End {
            id: request,
            rights: RIGHT_WRITE,
            pipes: pipes.clone(),
            live: live.clone(),
        },
        End {
            id: reply,
            rights: RIGHT_READ,
            pipes: pipes.clone(),
            live: live.clone(),
        },
    ]
}
pub(crate) fn close_servers(pipes: &Rc<RefCell<std::boxed::Box<PipeTable>>>, ids: [PipeId; 2]) {
    let mut p = pipes.borrow_mut();
    p.release(ids[0], true, false).unwrap();
    p.release(ids[1], false, true).unwrap();
}
// Older ready-pair schedules explicitly observe both recorded objects. This
// helper refuses PREPARING; new preparation tests must provide a full physical
// census rather than treating absent metadata as absence of temporary objects.
fn observed_pair_gone(
    view: View,
    pipes: &Rc<RefCell<std::boxed::Box<PipeTable>>>,
) -> Result<bool, ()> {
    Ok(view
        .pipes
        .is_some_and(|ids| ids.into_iter().all(|id| pipes.borrow().status(id).is_err())))
}
#[allow(clippy::type_complexity)]
fn setup() -> (
    EscrowTable<End>,
    IssuerIdentity,
    RootConstructorRef,
    AccountRef,
    Rc<RefCell<std::boxed::Box<PipeTable>>>,
    Rc<Cell<usize>>,
) {
    let mut t = EscrowTable::new();
    let issuer = t.enroll_issuer(10).unwrap();
    let root = t.enroll_constructor(issuer, 20).unwrap();
    let account = t.associate_account(root, Origin::Local, 100).unwrap();
    (
        t,
        issuer,
        root,
        account,
        Rc::new(RefCell::new(PipeTable::boxed_for_test())),
        Rc::new(Cell::new(0)),
    )
}
pub(crate) fn target(
    constructor: u64,
    process: u64,
    token: u64,
    account: AccountRef,
) -> ConstructionReservation {
    ConstructionReservation::new(TargetIdentity {
        constructor,
        process,
        token,
        account,
    })
}
#[test]
fn two_local_four_remote_associations_and_reused_pid_get_new_issues() {
    let mut t: EscrowTable<End> = EscrowTable::new();
    let issuer = t.enroll_issuer(10).unwrap();
    let root = t.enroll_constructor(issuer, 20).unwrap();
    let old = t.associate_account(root, Origin::Local, 100).unwrap();
    t.associate_account(root, Origin::Local, 101).unwrap();
    assert_eq!(
        t.associate_account(root, Origin::Local, 102),
        Err(Error::AccountCapacity)
    );
    for pid in 200..204 {
        t.associate_account(root, Origin::Remote, pid).unwrap();
    }
    assert_eq!(
        t.associate_account(root, Origin::Remote, 204),
        Err(Error::AccountCapacity)
    );
    assert_eq!(
        t.release_account(old, || false),
        Err(Error::RetirementPending)
    );
    t.release_account(old, || true).unwrap();
    let new = t.associate_account(root, Origin::Local, 100).unwrap();
    assert_ne!(old, new);
    assert_eq!(t.release_account(old, || true), Err(Error::Stale));
}
#[test]
fn duplicate_create_never_moves_twice_or_extends_deadline_and_retirement_is_real() {
    let (mut t, i, root, a, pipes, live) = setup();
    let source = SourceRef::Root(root, Origin::Local);
    let mut c = target(20, 100, 1, a);
    let key = t
        .create(i, source, &mut c, 1, [7; 32], 10, || {
            Ok(pair(&pipes, &live))
        })
        .unwrap();
    assert_eq!(live.get(), 2);
    assert_eq!(
        t.create(i, source, &mut c, 1, [7; 32], 100, || panic!(
            "duplicate move"
        )),
        Ok(key)
    );
    assert_eq!(t.status(20, 1, key).unwrap().deadline, 5010);
    assert_eq!(
        t.create(i, source, &mut c, 1, [8; 32], 100, || panic!(
            "changed move"
        )),
        Err(Error::Conflict)
    );
    assert_eq!(t.cancel(99, 1, key), Err(Error::Scope));
    assert_eq!(
        t.cancel(20, 1, key),
        Ok(Phase::Cancelled(CancelReason::Requested))
    );
    assert_eq!(live.get(), 0);
    assert_eq!(t.lease_count(a), 1);
    let v = t.status(20, 1, key).unwrap();
    assert_eq!(
        pipes.borrow().status(v.pipes.unwrap()[0]).unwrap().writers,
        0
    );
    assert_eq!(
        pipes.borrow().status(v.pipes.unwrap()[1]).unwrap().readers,
        0
    );
    assert_eq!(
        t.retire(i, key, true, |view| observed_pair_gone(view, &pipes)),
        Err(Error::RetirementPending)
    );
    close_servers(&pipes, v.pipes.unwrap());
    assert_eq!(
        t.retire(i, key, false, |view| observed_pair_gone(view, &pipes)),
        Err(Error::EffectsUnresolved)
    );
    t.retire(i, key, true, |view| observed_pair_gone(view, &pipes))
        .unwrap();
    assert_eq!(t.lease_count(a), 0);
    assert_eq!(
        t.create(i, source, &mut c, 1, [7; 32], 110, || panic!(
            "retired target recreated"
        )),
        Ok(key)
    );
    assert_eq!(t.status(20, 1, key).unwrap().phase, Phase::Retired);
}
#[test]
fn issuer_close_and_commit_have_one_winner() {
    let (mut t, i, root, a, pipes, live) = setup();
    let mut c = target(20, 100, 1, a);
    let key = t
        .create(
            i,
            SourceRef::Root(root, Origin::Local),
            &mut c,
            1,
            [1; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    t.close_issuer(i).unwrap();
    assert_eq!(live.get(), 0);
    assert_eq!(
        t.commit(i, &c, key, 1, |_| panic!("publish after close")),
        Err(Error::IssuerClosing)
    );
    let (mut t, i, root, a, pipes, live) = setup();
    let mut c = target(20, 100, 1, a);
    let mut receiver = Vec::new();
    let key = t
        .create(
            i,
            SourceRef::Root(root, Origin::Local),
            &mut c,
            1,
            [1; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    t.commit(i, &c, key, 1, |pair| {
        receiver.extend(pair);
        Ok(())
    })
    .unwrap();
    t.close_issuer(i).unwrap();
    assert_eq!(live.get(), 2);
    assert_eq!(t.cancel(20, 1, key), Ok(Phase::Committed));
    assert!(t.status(20, 1, key).unwrap().fenced);
    assert_eq!(
        t.commit(i, &c, key, 2, |_| panic!("second publish")),
        Err(Error::IssuerClosing)
    );
    drop(receiver);
    assert_eq!(live.get(), 0);
}
#[test]
fn fenced_child_source_does_not_block_independent_sibling_publication() {
    let (mut t, i, root, a, pipes, live) = setup();
    let mut receiver = Vec::new();
    let mut c = target(20, 100, 1, a);
    let r = t
        .create(
            i,
            SourceRef::Root(root, Origin::Local),
            &mut c,
            1,
            [1; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    t.commit(i, &c, r, 1, |pair| {
        receiver.extend(pair);
        Ok(())
    })
    .unwrap();
    let mut children = Vec::new();
    for (pid, token) in [(101, 2), (102, 3)] {
        let mut c = target(100, pid, token, a);
        let key = t
            .create(i, SourceRef::Lease(r), &mut c, token, [2; 32], 2, || {
                Ok(pair(&pipes, &live))
            })
            .unwrap();
        t.commit(i, &c, key, 3, |pair| {
            receiver.extend(pair);
            Ok(())
        })
        .unwrap();
        children.push(key);
    }
    let mut left = target(101, 103, 4, a);
    let l = t
        .create(
            i,
            SourceRef::Lease(children[0]),
            &mut left,
            4,
            [3; 32],
            4,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    let mut right = target(102, 104, 5, a);
    let q = t
        .create(
            i,
            SourceRef::Lease(children[1]),
            &mut right,
            5,
            [3; 32],
            4,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    t.fence_source(i, SourceRef::Lease(children[0])).unwrap();
    assert_eq!(
        t.status(101, 4, l).unwrap().phase,
        Phase::Cancelled(CancelReason::SourceFenced)
    );
    assert_eq!(t.status(102, 5, q).unwrap().phase, Phase::Ready);
    t.commit(i, &right, q, 5, |pair| {
        receiver.extend(pair);
        Ok(())
    })
    .unwrap();
    assert_eq!(t.status(102, 5, q).unwrap().phase, Phase::Committed);
    let mut wrong = target(101, 105, 6, a);
    assert_eq!(
        t.create(
            i,
            SourceRef::Lease(children[1]),
            &mut wrong,
            6,
            [3; 32],
            6,
            || panic!("foreign constructor move")
        ),
        Err(Error::Scope)
    );
}
#[test]
fn expiry_tombstone_reuse_and_target_abort_never_select_successor() {
    let (mut t, i, root, a, pipes, live) = setup();
    let mut receiver = Vec::new();
    let mut root_c = target(20, 100, 1, a);
    let r = t
        .create(
            i,
            SourceRef::Root(root, Origin::Local),
            &mut root_c,
            1,
            [1; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    t.commit(i, &root_c, r, 1, |pair| {
        receiver.extend(pair);
        Ok(())
    })
    .unwrap();
    let mut old = target(100, 101, 2, a);
    let key = t
        .create(i, SourceRef::Lease(r), &mut old, 2, [2; 32], 10, || {
            Ok(pair(&pipes, &live))
        })
        .unwrap();
    assert_eq!(t.expire(5009).unwrap(), 0);
    assert_eq!(t.expire(5010).unwrap(), 1);
    let view = t.status(100, 2, key).unwrap();
    close_servers(&pipes, view.pipes.unwrap());
    t.retire(i, key, false, |view| observed_pair_gone(view, &pipes))
        .unwrap();
    let mut new = target(100, 101, 3, a);
    let next = t
        .create(i, SourceRef::Lease(r), &mut new, 3, [3; 32], 5011, || {
            Ok(pair(&pipes, &live))
        })
        .unwrap();
    assert_ne!(key, next);
    assert_eq!(
        t.create(
            i,
            SourceRef::Lease(r),
            &mut old,
            2,
            [2; 32],
            5012,
            || panic!("old target recreated")
        ),
        Err(Error::Stale)
    );
    assert_eq!(t.cancel_target(old.target()).unwrap(), 0);
    assert_eq!(t.status(100, 3, next).unwrap().phase, Phase::Ready);
    assert_eq!(t.status(100, 2, next), Err(Error::Scope));
}
#[test]
fn charged_cancelled_rows_still_enforce_eight_per_account() {
    let (mut t, i, root, a, pipes, live) = setup();
    let mut receiver = Vec::new();
    let mut root_c = target(20, 100, 1, a);
    let r = t
        .create(
            i,
            SourceRef::Root(root, Origin::Local),
            &mut root_c,
            1,
            [1; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    t.commit(i, &root_c, r, 1, |pair| {
        receiver.extend(pair);
        Ok(())
    })
    .unwrap();
    let mut first = None;
    for token in 2..=8 {
        let mut c = target(100, 100 + token, token, a);
        let key = t
            .create(i, SourceRef::Lease(r), &mut c, token, [2; 32], 2, || {
                Ok(pair(&pipes, &live))
            })
            .unwrap();
        if token == 2 {
            first = Some(key);
        }
    }
    let mut ninth = target(100, 109, 9, a);
    assert_eq!(
        t.create(
            i,
            SourceRef::Lease(r),
            &mut ninth,
            9,
            [2; 32],
            3,
            || panic!("over-quota move")
        ),
        Err(Error::LeaseCapacity)
    );
    let key = first.unwrap();
    t.cancel(100, 2, key).unwrap();
    assert_eq!(t.lease_count(a), 8);
    assert_eq!(
        t.create(
            i,
            SourceRef::Lease(r),
            &mut ninth,
            9,
            [2; 32],
            3,
            || panic!("cancel freed charge early")
        ),
        Err(Error::LeaseCapacity)
    );
    let view = t.status(100, 2, key).unwrap();
    close_servers(&pipes, view.pipes.unwrap());
    t.retire(i, key, false, |view| observed_pair_gone(view, &pipes))
        .unwrap();
    t.create(i, SourceRef::Lease(r), &mut ninth, 9, [2; 32], 4, || {
        Ok(pair(&pipes, &live))
    })
    .unwrap();
    assert_eq!(t.lease_count(a), 8);
}
#[test]
fn failed_commit_returns_both_references_and_exact_abort_cancels_them() {
    let (mut t, i, root, a, pipes, live) = setup();
    let mut c = target(20, 100, 1, a);
    let key = t
        .create(
            i,
            SourceRef::Root(root, Origin::Local),
            &mut c,
            1,
            [1; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    assert_eq!(t.commit(i, &c, key, 1, Err), Err(Error::CommitRefused));
    assert_eq!(live.get(), 2);
    let mut wrong = c.target();
    wrong.token = 2;
    assert_eq!(t.cancel_target(wrong).unwrap(), 0);
    assert_eq!(t.cancel_target(c.target()).unwrap(), 1);
    assert_eq!(live.get(), 0);
    assert_eq!(
        t.status(20, 1, key).unwrap().phase,
        Phase::Cancelled(CancelReason::TargetAborted)
    );
}
#[test]
fn reconstructed_adapter_for_same_target_returns_recorded_reservation() {
    let (mut t, i, root, a, pipes, live) = setup();
    let source = SourceRef::Root(root, Origin::Local);
    let mut first = target(20, 100, 1, a);
    let key = t
        .create(i, source, &mut first, 1, [7; 32], 0, || {
            Ok(pair(&pipes, &live))
        })
        .unwrap();
    let mut rebuilt = ConstructionReservation::new(first.target());
    assert_eq!(
        t.create(i, source, &mut rebuilt, 1, [7; 32], 10, || panic!(
            "second pair for same verified target"
        )),
        Ok(key)
    );
    assert_eq!(live.get(), 2);
    assert_eq!(t.lease_count(a), 1);
    assert_eq!(rebuilt.reference(), Some(key));
}
#[test]
fn issuer_loss_retires_never_redeemed_child_but_not_unresolved_root_effects() {
    let (mut t, i, root, a, pipes, live) = setup();
    let mut receiver = Vec::new();
    let mut c = target(20, 100, 1, a);
    let r = t
        .create(
            i,
            SourceRef::Root(root, Origin::Local),
            &mut c,
            1,
            [1; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    t.commit(i, &c, r, 1, |pair| {
        receiver.extend(pair);
        Ok(())
    })
    .unwrap();
    let mut child = target(100, 101, 2, a);
    let q = t
        .create(i, SourceRef::Lease(r), &mut child, 2, [2; 32], 2, || {
            Ok(pair(&pipes, &live))
        })
        .unwrap();
    t.close_issuer(i).unwrap();
    assert_eq!(live.get(), 2);
    let view = t.status(100, 2, q).unwrap();
    close_servers(&pipes, view.pipes.unwrap());
    t.retire_cancelled_after_issuer_loss(q, |view| observed_pair_gone(view, &pipes))
        .unwrap();
    drop(receiver);
    let view = t.status(20, 1, r).unwrap();
    close_servers(&pipes, view.pipes.unwrap());
    assert_eq!(
        t.retire_cancelled_after_issuer_loss(r, |view| observed_pair_gone(view, &pipes)),
        Err(Error::EffectsUnresolved)
    );
    assert_eq!(t.lease_count(a), 1);
    assert_eq!(t.release_account(a, || true), Err(Error::RetirementPending));
}
#[test]
fn account_and_constructor_end_cancel_pending_without_rebinding_other_accounts() {
    let (mut t, i, root, a, pipes, live) = setup();
    let mut c = target(20, 100, 1, a);
    let r = t
        .create(
            i,
            SourceRef::Root(root, Origin::Local),
            &mut c,
            1,
            [1; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    assert_eq!(t.close_account(a).unwrap(), 1);
    assert_eq!(live.get(), 0);
    assert_eq!(
        t.status(20, 1, r).unwrap().phase,
        Phase::Cancelled(CancelReason::AccountClosed)
    );
    let mut another = target(20, 100, 2, a);
    assert_eq!(
        t.create(
            i,
            SourceRef::Root(root, Origin::Local),
            &mut another,
            2,
            [1; 32],
            1,
            || panic!("closing account move")
        ),
        Err(Error::AccountClosing)
    );
    let b = t.associate_account(root, Origin::Remote, 200).unwrap();
    let mut other = target(20, 200, 3, b);
    let q = t
        .create(
            i,
            SourceRef::Root(root, Origin::Remote),
            &mut other,
            3,
            [1; 32],
            1,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    assert_eq!(t.cancel_constructor(20).unwrap(), 1);
    assert_eq!(live.get(), 0);
    assert_eq!(
        t.status(20, 3, q).unwrap().phase,
        Phase::Cancelled(CancelReason::ConstructorGone)
    );
    assert_eq!(
        t.associate_account(root, Origin::Remote, 201),
        Err(Error::SourceFenced)
    );
}
#[test]
fn unknown_closure_clock_or_issue_exhaustion_never_releases_or_moves() {
    let (mut t, i, root, a, pipes, live) = setup();
    let source = SourceRef::Root(root, Origin::Local);
    let mut c = target(20, 100, 1, a);
    assert_eq!(
        t.create(i, source, &mut c, 1, [1; 32], u64::MAX, || panic!(
            "overflow move"
        )),
        Err(Error::ClockExhausted)
    );
    let key = t
        .create(i, source, &mut c, 1, [1; 32], 0, || Ok(pair(&pipes, &live)))
        .unwrap();
    t.cancel(20, 1, key).unwrap();
    let view = t.status(20, 1, key).unwrap();
    close_servers(&pipes, view.pipes.unwrap());
    assert_eq!(
        t.retire(i, key, true, |_| Err(())),
        Err(Error::ClosureUnknown)
    );
    assert_eq!(t.lease_count(a), 1);
    let mut next = target(20, 100, 2, a);
    t.next_issue = u64::MAX;
    assert_eq!(
        t.create(i, source, &mut next, 2, [2; 32], 0, || panic!(
            "issue overflow move"
        )),
        Err(Error::IssueExhausted)
    );
    assert_eq!(live.get(), 0);
}
#[test]
fn old_issuer_and_constructor_issues_never_revive_after_new_enrollment() {
    let mut t: EscrowTable<End> = EscrowTable::new();
    let old = t.enroll_issuer(10).unwrap();
    let root = t.enroll_constructor(old, 20).unwrap();
    t.close_issuer(old).unwrap();
    let next = t.enroll_issuer(11).unwrap();
    let new_root = t.enroll_constructor(next, 20).unwrap();
    assert_ne!(root, new_root);
    assert_eq!(t.close_issuer(old), Err(Error::Stale));
    assert_eq!(
        t.associate_account(root, Origin::Local, 100),
        Err(Error::Stale)
    );
    assert!(t.associate_account(new_root, Origin::Local, 100).is_ok());
}

#[test]
fn zero_wire_sequence_is_a_valid_opaque_request_identity() {
    let (mut t, i, root, a, pipes, live) = setup();
    let source = SourceRef::Root(root, Origin::Local);
    let mut c = target(20, 100, 1, a);
    let key = t
        .create(i, source, &mut c, 0, [1; 32], 0, || Ok(pair(&pipes, &live)))
        .unwrap();
    assert_eq!(t.status(20, 1, key).unwrap().serial, 0);
    assert_eq!(
        t.create(i, source, &mut c, 0, [1; 32], 1, || panic!(
            "duplicate zero serial"
        )),
        Ok(key)
    );
}

#[test]
fn all_six_accounts_can_hold_all_forty_eight_rows_without_endpoint_keepers() {
    let mut t = EscrowTable::new();
    let issuer = t.enroll_issuer(10).unwrap();
    let root = t.enroll_constructor(issuer, 20).unwrap();
    let pipes = Rc::new(RefCell::new(PipeTable::boxed_for_test()));
    let live = Rc::new(Cell::new(0));
    let mut receiver = Vec::new();
    let mut accounts = Vec::new();
    let mut serial = 1;
    let mut last = None;
    for slot in 0..6 {
        let pid = 100 + slot * 100;
        let origin = if slot < 2 {
            Origin::Local
        } else {
            Origin::Remote
        };
        let account = t.associate_account(root, origin, pid).unwrap();
        accounts.push(account);
        let mut c = target(20, pid, serial, account);
        let source = t
            .create(
                issuer,
                SourceRef::Root(root, origin),
                &mut c,
                serial,
                [1; 32],
                0,
                || Ok(pair(&pipes, &live)),
            )
            .unwrap();
        t.commit(issuer, &c, source, 1, |pair| {
            receiver.extend(pair);
            Ok(())
        })
        .unwrap();
        serial += 1;
        for child in 1..8 {
            let mut c = target(pid, pid + child, serial, account);
            last = Some(
                t.create(
                    issuer,
                    SourceRef::Lease(source),
                    &mut c,
                    serial,
                    [2; 32],
                    2,
                    || Ok(pair(&pipes, &live)),
                )
                .unwrap(),
            );
            serial += 1;
        }
        assert_eq!(t.lease_count(account), 8);
    }
    assert_eq!(
        accounts.iter().map(|&a| t.lease_count(a)).sum::<usize>(),
        48
    );
    assert_eq!(last.unwrap().slot, 47);
    assert_eq!(live.get(), 96);
    assert_eq!(pipes.borrow().live(), 96);
}

#[test]
fn issuer_install_failure_leaves_no_live_authority_and_never_reuses_issue() {
    let mut t = EscrowTable::<End>::new();
    let mut refused_issue = None;
    assert_eq!(
        t.enroll_issuer_with_install(10, |identity| {
            refused_issue = Some(identity.issue);
            Err(Error::State)
        }),
        Err(Error::State)
    );
    let issuer = t
        .enroll_issuer_with_install(10, |identity| {
            assert!(identity.issue > refused_issue.unwrap());
            Ok(())
        })
        .unwrap();
    let called = Cell::new(false);
    assert_eq!(
        t.enroll_issuer_with_install(11, |_| {
            called.set(true);
            Ok(())
        }),
        Err(Error::Conflict)
    );
    assert!(!called.get());
    assert!(t.enroll_constructor(issuer, 20).is_ok());
}

#[test]
fn actual_vector_refusal_returns_both_ends_to_pending_until_abort() {
    let (mut escrow, issuer, root, account, pipes, live) = setup();
    let mut construction = target(20, 100, 73, account);
    let key = escrow
        .create(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut construction,
            0,
            [9; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    let view = escrow.status(20, 73, key).unwrap();
    let before = view
        .pipes
        .unwrap()
        .map(|id| pipes.borrow().status(id).unwrap());
    let mut child = crate::handle::HandleTable::new(100);
    let reservation = child.reserve_fsd_pair().unwrap();
    assert_eq!(
        escrow.commit(issuer, &construction, key, 1, |ends| {
            let ids = ends.each_ref().map(|end| end.pipe_id());
            assert_eq!(
                child.install_fsd_pair_with_write(reservation, ids, |_| Err(())),
                Err(crate::handle::SpawnAttachError::Write)
            );
            Err(ends)
        }),
        Err(Error::CommitRefused)
    );
    assert!(child.owns_fsd_pair(reservation));
    assert_eq!(child.live_count(), 0);
    assert_eq!(live.get(), 2);
    assert_eq!(
        view.pipes
            .unwrap()
            .map(|id| pipes.borrow().status(id).unwrap()),
        before
    );
    assert_eq!(escrow.status(20, 73, key).unwrap().phase, Phase::Ready);
    escrow.cancel_target(construction.target()).unwrap();
    assert_eq!(live.get(), 0);
    assert_eq!(
        pipes
            .borrow()
            .status(view.pipes.unwrap()[0])
            .unwrap()
            .writers,
        0
    );
    assert_eq!(
        pipes
            .borrow()
            .status(view.pipes.unwrap()[1])
            .unwrap()
            .readers,
        0
    );
    close_servers(&pipes, view.pipes.unwrap());
    assert_eq!(pipes.borrow().live(), 0);
}

#[test]
fn refused_created_account_stamp_never_publishes_an_association() {
    let mut escrow = EscrowTable::<End>::new();
    let issuer = escrow.enroll_issuer(10).unwrap();
    let constructor = escrow.enroll_constructor(issuer, 20).unwrap();
    let mut refused = None;
    assert_eq!(
        escrow.associate_account_with_stamp(constructor, Origin::Local, 100, |account| {
            refused = Some(account);
            Err(Error::Scope)
        }),
        Err(Error::Scope)
    );
    let accepted = escrow
        .associate_account_with_stamp(constructor, Origin::Local, 100, |account| {
            assert!(account.issue > refused.unwrap().issue);
            Ok(())
        })
        .unwrap();
    assert_eq!(accepted.slot, refused.unwrap().slot);
    escrow
        .associate_account(constructor, Origin::Local, 101)
        .unwrap();
    assert_eq!(
        escrow.associate_account(constructor, Origin::Local, 102),
        Err(Error::AccountCapacity)
    );
}

#[test]
fn replaced_constructor_cannot_reuse_a_previous_account_association() {
    let (mut escrow, issuer, old, account, _, _) = setup();
    escrow.cancel_constructor(old.process).unwrap();
    let successor = escrow.enroll_constructor(issuer, old.process).unwrap();
    assert_ne!(old, successor);
    let mut construction = target(successor.process, account.root, 99, account);
    assert_eq!(
        escrow.create(
            issuer,
            SourceRef::Root(successor, Origin::Local),
            &mut construction,
            0,
            [1; 32],
            0,
            || panic!("successor moved into old association")
        ),
        Err(Error::Scope)
    );
}

#[test]
fn kernel_process_end_fences_only_its_account_then_constructor_and_issuer() {
    let (mut escrow, issuer, constructor, first, pipes, live) = setup();
    let second = escrow
        .associate_account(constructor, Origin::Local, 101)
        .unwrap();
    let mut a = target(20, 100, 1, first);
    let mut b = target(20, 101, 2, second);
    let a_key = escrow
        .create(
            issuer,
            SourceRef::Root(constructor, Origin::Local),
            &mut a,
            0,
            [1; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    let b_key = escrow
        .create(
            issuer,
            SourceRef::Root(constructor, Origin::Local),
            &mut b,
            0,
            [2; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    assert_eq!(live.get(), 4);
    escrow.fence_process(100, Some(first)).unwrap();
    assert_eq!(live.get(), 2);
    assert!(matches!(
        escrow.status(20, 1, a_key).unwrap().phase,
        Phase::Cancelled(_)
    ));
    assert_eq!(escrow.status(20, 2, b_key).unwrap().phase, Phase::Ready);
    escrow.fence_process(20, None).unwrap();
    assert_eq!(live.get(), 0);
    assert_eq!(escrow.current_constructor(), Err(Error::SourceFenced));
    escrow.fence_process(10, None).unwrap();
    assert_eq!(escrow.current_issuer(), Err(Error::IssuerClosing));
    assert_eq!(escrow.fence_process(10, None), Ok(0));
    close_servers(&pipes, escrow.status(20, 1, a_key).unwrap().pipes.unwrap());
    close_servers(&pipes, escrow.status(20, 2, b_key).unwrap().pipes.unwrap());
    assert_eq!(pipes.borrow().live(), 0);
    assert_eq!(escrow.lease_count(first), 1);
    assert_eq!(escrow.lease_count(second), 1);
}

#[test]
fn closed_account_retirement_requires_settled_leases_and_actual_consumers_gone() {
    let (mut escrow, issuer, constructor, account, pipes, live) = setup();
    let mut construction = target(20, 100, 81, account);
    let key = escrow
        .create(
            issuer,
            SourceRef::Root(constructor, Origin::Local),
            &mut construction,
            0,
            [4; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    escrow.close_account(account).unwrap();
    assert_eq!(
        escrow.retire_closed_accounts(|_| panic!("lease still charged")),
        0
    );
    let ids = escrow.status(20, 81, key).unwrap().pipes.unwrap();
    close_servers(&pipes, ids);
    assert_eq!(
        escrow.retire(issuer, key, false, |view| observed_pair_gone(view, &pipes)),
        Err(Error::EffectsUnresolved)
    );
    assert_eq!(
        escrow.retire_closed_accounts(|_| panic!("effects unresolved")),
        0
    );
    escrow
        .retire(issuer, key, true, |view| observed_pair_gone(view, &pipes))
        .unwrap();
    assert_eq!(
        escrow.retire_closed_accounts(|found| {
            assert_eq!(found, account);
            false
        }),
        0
    );
    assert_eq!(
        escrow.retire_closed_accounts(|found| {
            assert_eq!(found, account);
            true
        }),
        1
    );
    assert_eq!(
        escrow.retire_closed_accounts(|_| panic!("already retired")),
        0
    );
    let next = escrow
        .associate_account(constructor, Origin::Local, 100)
        .unwrap();
    assert_eq!(next.slot, account.slot);
    assert_ne!(next.issue, account.issue);
}

#[test]
fn active_account_is_never_retired_by_absent_consumers_alone() {
    let (mut escrow, _, _, _, _, _) = setup();
    assert_eq!(
        escrow.retire_closed_accounts(|_| panic!("open association")),
        0
    );
}

#[test]
fn logical_live_state_retains_revoked_but_unsettled_account_charges() {
    let mut escrow = EscrowTable::<End>::new();
    assert!(!escrow.has_live_state());
    let issuer = escrow.enroll_issuer(10).unwrap();
    assert!(escrow.has_live_state());
    let constructor = escrow.enroll_constructor(issuer, 20).unwrap();
    let account = escrow
        .associate_account(constructor, Origin::Local, 100)
        .unwrap();
    escrow.close_issuer(issuer).unwrap();
    escrow.close_account(account).unwrap();
    assert!(escrow.has_live_state());
    assert_eq!(escrow.retire_closed_accounts(|_| false), 0);
    assert!(escrow.has_live_state());
    assert_eq!(escrow.retire_closed_accounts(|_| true), 1);
    assert!(!escrow.has_live_state());
}

#[test]
fn target_metadata_matches_shared_six_word_golden() {
    let expected: std::vec::Vec<u8> = include_str!("../../tests/fixtures/fsd-target-v1.hex")
        .split_whitespace()
        .flat_map(|word| {
            (0..word.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&word[index..index + 2], 16).unwrap())
        })
        .collect();
    let target = TargetIdentity {
        constructor: 11,
        process: 12,
        token: 13,
        account: AccountRef {
            slot: 0,
            issue: 17,
            root: 12,
        },
    };
    assert_eq!(target.to_bytes().as_slice(), expected);
}

#[test]
fn preparing_charges_before_effects_and_finish_alone_establishes_ready() {
    let (mut table, issuer, root, account, pipes, live) = setup();
    let mut child = target(20, 100, 900, account);
    let source = SourceRef::Root(root, Origin::Local);
    let reference = table
        .prepare(issuer, source, &mut child, 7, [3; 32], 100)
        .unwrap();
    let before = table.status(20, 900, reference).unwrap();
    assert_eq!(before.phase, Phase::Preparing);
    assert_eq!(before.pipes, None);
    assert_eq!(table.lease_count(account), 1);
    assert_eq!(child.reference(), Some(reference));
    assert_eq!(live.get(), 0);
    assert_eq!(
        table.commit(issuer, &child, reference, 101, |_| panic!(
            "early publication"
        )),
        Err(Error::NotReady)
    );
    assert_eq!(table.status(20, 900, reference).unwrap(), before);
    let pair = pair(&pipes, &live);
    table
        .finish(issuer, reference, child.target(), [4; 32], 102, || Ok(pair))
        .unwrap();
    let ready = table.status(20, 900, reference).unwrap();
    assert_eq!(ready.phase, Phase::Ready);
    assert_eq!(ready.deadline, before.deadline);
    assert!(ready.pipes.is_some());
    table
        .finish(issuer, reference, child.target(), [4; 32], 103, || {
            panic!("second pair move")
        })
        .unwrap();
    assert_eq!(
        table.finish(issuer, reference, child.target(), [5; 32], 103, || panic!(
            "conflicting pair move"
        )),
        Err(Error::Conflict)
    );
    table.cancel(20, 900, reference).unwrap();
    assert_eq!(
        table.finish(issuer, reference, child.target(), [4; 32], 104, || panic!(
            "late pair move"
        )),
        Err(Error::NotPreparing)
    );
    assert!(matches!(
        table.status(20, 900, reference).unwrap().phase,
        Phase::Cancelled(_)
    ));
}

#[test]
fn r9_empty_endpoint_metadata_never_substitutes_for_physical_closure() {
    let (mut table, issuer, root, account, pipes, live) = setup();
    let mut child = target(20, 100, 901, account);
    let key = table
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut child,
            1,
            [0; 32],
            100,
        )
        .unwrap();
    let temporary = pair(&pipes, &live);
    let ids = [temporary[0].pipe_id(), temporary[1].pipe_id()];
    pipes.borrow_mut().retain(ids[0], false, false).unwrap();
    table.cancel(20, 901, key).unwrap();
    assert_eq!(table.status(20, 901, key).unwrap().pipes, None);
    let census = |view: View| {
        assert_eq!(view.reference, key);
        assert_eq!(view.target.account, account);
        Ok(pipes.borrow().live() == 0)
    };
    assert_eq!(
        table.retire(issuer, key, true, census),
        Err(Error::RetirementPending)
    );
    drop(temporary);
    close_servers(&pipes, ids);
    assert_eq!(live.get(), 0);
    assert_eq!(pipes.borrow().live(), 1);
    assert_eq!(
        table.retire(issuer, key, true, census),
        Err(Error::RetirementPending)
    );
    pipes.borrow_mut().release(ids[0], false, false).unwrap();
    assert_eq!(
        table.retire(issuer, key, false, census),
        Err(Error::EffectsUnresolved)
    );
    assert_eq!(table.lease_count(account), 1);
    table.retire(issuer, key, true, census).unwrap();
    assert_eq!(table.lease_count(account), 0);
}

#[test]
fn r9_expiry_cancels_preparing_or_ready_without_resetting_the_original_deadline() {
    for ready in [false, true] {
        let (mut table, issuer, root, account, pipes, live) = setup();
        let mut child = target(20, 100, 902, account);
        let key = table
            .prepare(
                issuer,
                SourceRef::Root(root, Origin::Local),
                &mut child,
                1,
                [0; 32],
                100,
            )
            .unwrap();
        let deadline = table.status(20, 902, key).unwrap().deadline;
        if ready {
            table
                .finish(issuer, key, child.target(), [0; 32], 101, || {
                    Ok(pair(&pipes, &live))
                })
                .unwrap();
        }
        assert_eq!(
            table.finish(issuer, key, child.target(), [0; 32], deadline, || panic!(
                "move after expiry"
            )),
            Err(Error::Expired)
        );
        assert_eq!(
            table.commit(issuer, &child, key, deadline, |_| panic!(
                "publish after expiry"
            )),
            Err(Error::Expired)
        );
        assert_eq!(
            table.prepare(
                issuer,
                SourceRef::Root(root, Origin::Local),
                &mut child,
                1,
                [0; 32],
                deadline + 1
            ),
            Ok(key)
        );
        let view = table.status(20, 902, key).unwrap();
        assert_eq!(view.deadline, deadline);
        assert_eq!(view.phase, Phase::Cancelled(CancelReason::Expired));
        if let Some(ids) = view.pipes {
            close_servers(&pipes, ids);
        }
        assert_eq!(pipes.borrow().live(), 0);
        assert_eq!(
            table.retire(issuer, key, false, |_| Ok(pipes.borrow().live() == 0)),
            Err(Error::EffectsUnresolved)
        );
        assert_eq!(table.lease_count(account), 1);
    }
}

#[test]
fn r9_cancelled_preparation_reuse_never_restarts_the_old_target() {
    let (mut table, issuer, root, account, pipes, _) = setup();
    let mut old = target(20, 100, 903, account);
    let key = table
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut old,
            1,
            [0; 32],
            100,
        )
        .unwrap();
    table.close_account(account).unwrap();
    assert_eq!(
        table.finish(issuer, key, old.target(), [0; 32], 101, || panic!(
            "late finish"
        )),
        Err(Error::NotPreparing)
    );
    assert_eq!(
        table.retire(issuer, key, false, |_| Ok(pipes.borrow().live() == 0)),
        Err(Error::EffectsUnresolved)
    );
    table
        .retire(issuer, key, true, |_| Ok(pipes.borrow().live() == 0))
        .unwrap();
    assert_eq!(table.retire_closed_accounts(|_| true), 1);
    let next_account = table.associate_account(root, Origin::Local, 101).unwrap();
    let mut next = target(20, 101, 904, next_account);
    let next_key = table
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut next,
            2,
            [1; 32],
            102,
        )
        .unwrap();
    assert_eq!(next_key.slot, key.slot);
    assert_ne!(next_key.issue, key.issue);
    assert_eq!(
        table.finish(issuer, key, old.target(), [0; 32], 103, || panic!(
            "stale move"
        )),
        Err(Error::Stale)
    );
    assert_eq!(
        table.prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut old,
            1,
            [0; 32],
            103
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        table.status(20, 904, next_key).unwrap().phase,
        Phase::Preparing
    );
    assert_eq!(table.lease_count(next_account), 1);
}

#[test]
fn r9_source_account_and_issuer_fences_cancel_preparing_and_ready() {
    for ready in [false, true] {
        for fence in 0..3 {
            let (mut table, issuer, root, account, pipes, live) = setup();
            let mut child = target(20, 100, 905, account);
            let source = SourceRef::Root(root, Origin::Local);
            let key = table
                .prepare(issuer, source, &mut child, 1, [0; 32], 100)
                .unwrap();
            if ready {
                table
                    .finish(issuer, key, child.target(), [0; 32], 101, || {
                        Ok(pair(&pipes, &live))
                    })
                    .unwrap();
            }
            let reason = match fence {
                0 => {
                    table.fence_source(issuer, source).unwrap();
                    CancelReason::SourceFenced
                }
                1 => {
                    table.close_account(account).unwrap();
                    CancelReason::AccountClosed
                }
                _ => {
                    table.close_issuer(issuer).unwrap();
                    CancelReason::IssuerClosed
                }
            };
            let view = table.status(20, 905, key).unwrap();
            assert_eq!(view.phase, Phase::Cancelled(reason));
            assert!(view.fenced);
            assert_eq!(
                table.finish(issuer, key, child.target(), [0; 32], 102, || panic!(
                    "finish crossed fence"
                )),
                Err(Error::NotPreparing)
            );
            assert_eq!(live.get(), 0);
            if let Some(ids) = view.pipes {
                close_servers(&pipes, ids);
            }
            assert_eq!(
                table.retire(issuer, key, false, |_| Ok(pipes.borrow().live() == 0)),
                Err(Error::EffectsUnresolved)
            );
            assert_eq!(table.lease_count(account), 1);
        }
    }
}

#[test]
fn r9_issuer_loss_before_or_after_each_temporary_allocation_keeps_root_charge() {
    use crate::object::{PipeCharge, PipeClass};
    for count in 0..=2 {
        let (mut table, issuer, root, account, pipes, live) = setup();
        let mut child = target(20, 100, 906, account);
        let key = table
            .prepare(
                issuer,
                SourceRef::Root(root, Origin::Local),
                &mut child,
                1,
                [0; 32],
                100,
            )
            .unwrap();
        let mut temporary = Vec::new();
        let mut servers = Vec::new();
        for _ in 0..count {
            let id = pipes
                .borrow_mut()
                .create_charged(
                    RIGHT_READ,
                    PipeCharge {
                        class: PipeClass::Fsd,
                        account: Some(account),
                        reservation: Some(key),
                    },
                )
                .unwrap();
            pipes.borrow_mut().retain(id, false, true).unwrap();
            live.set(live.get() + 1);
            temporary.push(End {
                id,
                rights: RIGHT_WRITE,
                pipes: pipes.clone(),
                live: live.clone(),
            });
            servers.push(id);
        }
        table.close_issuer(issuer).unwrap();
        assert_eq!(table.status(20, 906, key).unwrap().pipes, None);
        assert_eq!(
            table.finish(issuer, key, child.target(), [0; 32], 101, || panic!(
                "finish after issuer loss"
            )),
            Err(Error::NotPreparing)
        );
        let census = |view: View| {
            Ok(pipes
                .borrow()
                .lease_live(view.target.account, view.reference)
                == 0)
        };
        if count != 0 {
            assert_eq!(
                table.retire(issuer, key, true, census),
                Err(Error::RetirementPending)
            );
        }
        drop(temporary);
        for id in servers {
            pipes.borrow_mut().release(id, true, false).unwrap();
        }
        assert_eq!(pipes.borrow().lease_live(account, key), 0);
        assert_eq!(
            table.retire(issuer, key, false, census),
            Err(Error::EffectsUnresolved)
        );
        assert_eq!(table.lease_count(account), 1);
        table.retire(issuer, key, true, census).unwrap();
        assert_eq!(table.lease_count(account), 0);
    }
}

#[test]
fn r9_transport_allocation_eligibility_requires_live_preparing_scope_and_deadline() {
    let (mut table, issuer, root, account, pipes, live) = setup();
    let mut child = target(20, 100, 907, account);
    let key = table
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut child,
            1,
            [0; 32],
            100,
        )
        .unwrap();
    assert_eq!(
        table.preparing(issuer, key, 101).unwrap().target,
        child.target()
    );
    assert_eq!(
        table.preparing(
            issuer,
            ReservationRef {
                issue: key.issue + 1,
                ..key
            },
            101
        ),
        Err(Error::Stale)
    );
    table
        .finish(issuer, key, child.target(), [0; 32], 102, || {
            Ok(pair(&pipes, &live))
        })
        .unwrap();
    assert_eq!(table.preparing(issuer, key, 103), Err(Error::NotPreparing));
    table.cancel(20, 907, key).unwrap();
    assert_eq!(table.preparing(issuer, key, 104), Err(Error::NotPreparing));
    let (mut table, issuer, root, account, _, _) = setup();
    let mut child = target(20, 100, 908, account);
    let key = table
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut child,
            1,
            [0; 32],
            100,
        )
        .unwrap();
    assert_eq!(
        table.preparing(issuer, key, 100 + RESERVATION_TICKS),
        Err(Error::Expired)
    );
    assert_eq!(
        table.status(20, 908, key).unwrap().phase,
        Phase::Cancelled(CancelReason::Expired)
    );
    assert_eq!(table.lease_count(account), 1);
}

#[test]
fn reservation_reference_v1_matches_the_shared_runtime_vector() {
    let bytes: Vec<u8> = include_str!("../../tests/fixtures/fsd-reservation-v1.hex")
        .split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect();
    let reference = ReservationRef::from_bytes(&bytes).unwrap();
    assert_eq!(
        reference,
        ReservationRef {
            slot: 7,
            issue: 0x0102030405060708
        }
    );
    assert_eq!(reference.to_bytes().as_slice(), bytes.as_slice());
    for (slot, issue) in [(48u64, 1u64), (u64::MAX, 1), (7, 0)] {
        let raw: Vec<u8> = [slot, issue]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect();
        assert_eq!(ReservationRef::from_bytes(&raw), Err(Error::Invalid));
    }
    assert_eq!(
        ReservationRef::from_bytes(&bytes[..15]),
        Err(Error::Invalid)
    );
    let mut long = bytes;
    long.push(0);
    assert_eq!(ReservationRef::from_bytes(&long), Err(Error::Invalid));
}

#[test]
fn prepare_recovery_uses_recorded_tuple_after_stage_is_gone() {
    let (mut table, issuer, root, account, _, _) = setup();
    let source = SourceRef::Root(root, Origin::Local);
    let mut child = target(20, 100, 909, account);
    assert_eq!(
        table.recover_preparation(issuer, 20, 909, source, 1, [7; 32], 100),
        Ok(None)
    );
    let key = table
        .prepare(issuer, source, &mut child, 1, [7; 32], 100)
        .unwrap();
    let _ = child; // Slot owner is gone; only recorded metadata remains.
    let recovered = table
        .recover_preparation(issuer, 20, 909, source, 1, [7; 32], 101)
        .unwrap()
        .unwrap();
    assert_eq!(recovered.reference, key);
    assert_eq!(recovered.deadline, 100 + RESERVATION_TICKS);
    assert_eq!(
        table.recover_preparation(
            IssuerIdentity {
                issue: issuer.issue + 1,
                ..issuer
            },
            20,
            909,
            source,
            1,
            [7; 32],
            101
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        table.recover_preparation(
            issuer,
            20,
            909,
            SourceRef::Root(root, Origin::Remote),
            1,
            [7; 32],
            101
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        table.recover_preparation(issuer, 20, 909, source, 2, [7; 32], 101),
        Err(Error::Conflict)
    );
    assert_eq!(
        table.recover_preparation(issuer, 20, 909, source, 1, [8; 32], 101),
        Err(Error::Conflict)
    );
    let expired = table
        .recover_preparation(issuer, 20, 909, source, 1, [7; 32], 100 + RESERVATION_TICKS)
        .unwrap()
        .unwrap();
    assert_eq!(expired.phase, Phase::Cancelled(CancelReason::Expired));
    table.retire(issuer, key, true, |_| Ok(true)).unwrap();
    let retired = table
        .recover_preparation(issuer, 20, 909, source, 1, [7; 32], 99999)
        .unwrap()
        .unwrap();
    assert_eq!(retired.phase, Phase::Retired);
    assert_eq!(retired.reference, key);
    assert_eq!(table.lease_count(account), 0);
}

#[test]
fn root_preparation_source_comes_from_the_created_account() {
    let (mut table, issuer, root, account, _, _) = setup();
    let child = target(20, 100, 910, account);
    assert_eq!(
        table.root_preparation_source(child.target()),
        Ok(SourceRef::Root(root, Origin::Local))
    );
    let mut wrong = child.target();
    wrong.constructor = 21;
    assert_eq!(table.root_preparation_source(wrong), Err(Error::Scope));
    wrong = child.target();
    wrong.process = 101;
    assert_eq!(table.root_preparation_source(wrong), Err(Error::Scope));
    let remote = table.associate_account(root, Origin::Remote, 101).unwrap();
    assert_eq!(
        table.root_preparation_source(target(20, 101, 911, remote).target()),
        Ok(SourceRef::Root(root, Origin::Remote))
    );
    table.close_account(account).unwrap();
    assert_eq!(
        table.root_preparation_source(child.target()),
        Err(Error::AccountClosing)
    );
    table.close_issuer(issuer).unwrap();
    assert_eq!(
        table.root_preparation_source(target(20, 101, 911, remote).target()),
        Err(Error::IssuerClosing)
    );
}

#[test]
fn preparation_record_v1_matches_runtime_golden() {
    let (mut table, issuer, root, account, _, _) = setup();
    let mut child = target(20, 100, 912, account);
    let key = table
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut child,
            1,
            [0; 32],
            100,
        )
        .unwrap();
    let mut view = table.status(20, 912, key).unwrap();
    view.reference = ReservationRef {
        slot: 7,
        issue: 0x0102030405060708,
    };
    view.deadline = 5000;
    let expected: Vec<u8> = include_str!("../../tests/fixtures/fsd-prepared-v1.hex")
        .split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect();
    assert_eq!(view.preparation_bytes(true).as_slice(), expected.as_slice());
}

#[test]
fn commit_receipt_survives_retirement_without_confusing_ready_cancellation() {
    let (mut table, issuer, root, account, pipes, live) = setup();
    let mut child = target(20, 100, 913, account);
    let key = table
        .create(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut child,
            1,
            [0; 32],
            100,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    assert!(!table.status(20, 913, key).unwrap().ever_committed);
    assert_eq!(
        table.commit(issuer, &child, key, 101, Err),
        Err(Error::CommitRefused)
    );
    assert!(!table.status(20, 913, key).unwrap().ever_committed);
    let ids = table.status(20, 913, key).unwrap().pipes.unwrap();
    table
        .commit(issuer, &child, key, 102, |pair| {
            drop(pair);
            Ok(())
        })
        .unwrap();
    assert!(table.status(20, 913, key).unwrap().ever_committed);
    table.close_issuer(issuer).unwrap();
    close_servers(&pipes, ids);
    table
        .retire(issuer, key, true, |view| observed_pair_gone(view, &pipes))
        .unwrap();
    assert!(table.status(20, 913, key).unwrap().ever_committed);
    let (mut table, issuer, root, account, pipes, live) = setup();
    let mut child = target(20, 100, 914, account);
    let key = table
        .create(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut child,
            1,
            [0; 32],
            100,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    let ids = table.status(20, 914, key).unwrap().pipes.unwrap();
    table.cancel(20, 914, key).unwrap();
    close_servers(&pipes, ids);
    table
        .retire(issuer, key, true, |view| observed_pair_gone(view, &pipes))
        .unwrap();
    assert!(!table.status(20, 914, key).unwrap().ever_committed);
}

#[test]
fn indexed_observation_expires_only_the_selected_preparation_without_erasing_charge() {
    let (mut table, issuer, root, account, _, _) = setup();
    let mut child = target(20, 100, 915, account);
    let key = table
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut child,
            1,
            [4; 32],
            100,
        )
        .unwrap();
    assert_eq!(table.observe(issuer, 48, 100), Err(Error::Invalid));
    assert_eq!(
        table.observe(
            IssuerIdentity {
                issue: issuer.issue + 1,
                ..issuer
            },
            key.slot as usize,
            100
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        table
            .observe(issuer, key.slot as usize, 100 + RESERVATION_TICKS - 1)
            .unwrap()
            .unwrap()
            .phase,
        Phase::Preparing
    );
    let expired = table
        .observe(issuer, key.slot as usize, 100 + RESERVATION_TICKS)
        .unwrap()
        .unwrap();
    assert_eq!(expired.phase, Phase::Cancelled(CancelReason::Expired));
    assert!(expired.fenced);
    assert_eq!(expired.deadline, 100 + RESERVATION_TICKS);
    assert_eq!(table.lease_count(account), 1);
    assert_eq!(
        table
            .observe(issuer, key.slot as usize, 99999)
            .unwrap()
            .unwrap()
            .reference,
        key
    );
    assert_eq!(table.observe(issuer, 47, 99999), Ok(None));
    assert_eq!(
        table.retire(issuer, key, false, |_| Ok(true)),
        Err(Error::EffectsUnresolved)
    );
}

#[test]
fn status_record_v1_matches_shared_runtime_vector() {
    let (mut table, issuer, root, account, _, _) = setup();
    let mut child = target(20, 100, 916, account);
    let key = table
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut child,
            17,
            [4; 32],
            100,
        )
        .unwrap();
    let mut view = table.status(20, 916, key).unwrap();
    view.reference = ReservationRef {
        slot: 7,
        issue: 0x0102030405060708,
    };
    view.target = TargetIdentity {
        constructor: 11,
        process: 12,
        token: 13,
        account: AccountRef {
            slot: 0,
            issue: 17,
            root: 12,
        },
    };
    view.issuer = IssuerIdentity {
        process: 20,
        issue: 21,
    };
    view.source = SourceRef::Root(
        RootConstructorRef {
            process: 11,
            issue: 22,
        },
        Origin::Local,
    );
    view.deadline = 5000;
    let expected: Vec<u8> = include_str!("../../tests/fixtures/fsd-status-v1.hex")
        .split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect();
    assert_eq!(
        view.status_bytes(0, false, 1, false).as_slice(),
        expected.as_slice()
    );
}

#[test]
fn one_row_observation_does_not_expire_another_constructors_preparation() {
    let (mut table, issuer, root, account, pipes, live) = setup();
    let mut root_child = target(20, 100, 1000, account);
    let root_key = table
        .create(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut root_child,
            1,
            [0; 32],
            0,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    let root_pipes = table.status(20, 1000, root_key).unwrap().pipes.unwrap();
    let mut held = Vec::new();
    table
        .commit(issuer, &root_child, root_key, 1, |pair| {
            held.extend(pair);
            Ok(())
        })
        .unwrap();
    let other_account = table.associate_account(root, Origin::Local, 200).unwrap();
    let mut other = target(20, 200, 1001, other_account);
    let other_key = table
        .prepare(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut other,
            2,
            [2; 32],
            100,
        )
        .unwrap();
    let mut child = target(100, 101, 1002, account);
    let key = table
        .prepare(
            issuer,
            SourceRef::Lease(root_key),
            &mut child,
            3,
            [3; 32],
            100,
        )
        .unwrap();
    assert_eq!(
        table
            .observe(issuer, key.slot as usize, 100 + RESERVATION_TICKS)
            .unwrap()
            .unwrap()
            .phase,
        Phase::Cancelled(CancelReason::Expired)
    );
    assert_eq!(
        table.status(20, 1001, other_key).unwrap().phase,
        Phase::Preparing
    );
    assert_eq!(
        table.status(20, 1000, root_key).unwrap().phase,
        Phase::Committed
    );
    table.retire(issuer, key, false, |_| Ok(true)).unwrap();
    assert_eq!(
        table.status(100, 1002, key).unwrap().phase,
        Phase::Retired,
        "never-redeemed child transport retirement is independent of its Created record"
    );
    drop(held);
    close_servers(&pipes, root_pipes);
}

#[test]
fn scoped_cancel_distinguishes_committed_from_never_committed_transport() {
    let (mut table, issuer, root, account, pipes, live) = setup();
    let mut child = target(20, 100, 918, account);
    let key = table
        .create(
            issuer,
            SourceRef::Root(root, Origin::Local),
            &mut child,
            1,
            [0; 32],
            100,
            || Ok(pair(&pipes, &live)),
        )
        .unwrap();
    let mut held = Vec::new();
    table
        .commit(issuer, &child, key, 101, |pair| {
            held.extend(pair);
            Ok(())
        })
        .unwrap();
    assert_eq!(table.cancel(20, 918, key).unwrap(), Phase::Committed);
    assert!(table.status(20, 918, key).unwrap().ever_committed);
    table.fence_source(issuer, SourceRef::Lease(key)).unwrap();
    let view = table.status(20, 918, key).unwrap();
    assert!(view.fenced);
    assert_eq!(view.phase, Phase::Committed);
    drop(held);
    close_servers(&pipes, view.pipes.unwrap());
    assert_eq!(
        table.retire(issuer, key, false, |view| observed_pair_gone(view, &pipes)),
        Err(Error::EffectsUnresolved)
    );
    table
        .retire(issuer, key, true, |view| observed_pair_gone(view, &pipes))
        .unwrap();
    assert!(table.status(20, 918, key).unwrap().ever_committed);
}

/// diag-231 H1a: a target ending cancels its Preparing and Ready rows once,
/// a repeated end changes nothing, and a Committed row keeps today's fence.
#[test]
fn a_target_ending_cancels_pre_commit_rows_once_and_only_fences_committed() {
    let (mut t, i, root, _, pipes, live) = setup();
    let source = SourceRef::Root(root, Origin::Remote);
    let account =
        |t: &mut EscrowTable<End>, pid| t.associate_account(root, Origin::Remote, pid).unwrap();
    let mut preparing = target(20, 100, 1, account(&mut t, 100));
    let p = t
        .prepare(i, source, &mut preparing, 1, [1; 32], 100)
        .unwrap();
    let mut ready = target(20, 101, 2, account(&mut t, 101));
    let r = t
        .create(i, source, &mut ready, 2, [2; 32], 0, || {
            Ok(pair(&pipes, &live))
        })
        .unwrap();
    let mut committed = target(20, 102, 3, account(&mut t, 102));
    let c = t
        .create(i, source, &mut committed, 3, [3; 32], 0, || {
            Ok(pair(&pipes, &live))
        })
        .unwrap();
    let mut receiver = Vec::new();
    t.commit(i, &committed, c, 1, |pair| {
        receiver.extend(pair);
        Ok(())
    })
    .unwrap();
    assert_eq!(t.status(20, 1, p).unwrap().phase, Phase::Preparing);
    assert_eq!(t.status(20, 2, r).unwrap().phase, Phase::Ready);
    for (process, token, key) in [(100, 1, p), (101, 2, r)] {
        assert_eq!(t.fence_process(process, None), Ok(1));
        let first = t.status(20, token, key).unwrap();
        assert_eq!(first.phase, Phase::Cancelled(CancelReason::TargetAborted));
        assert!(first.fenced);
        assert_eq!(
            t.fence_process(process, None),
            Ok(0),
            "a repeated end cancels nothing"
        );
        assert_eq!(t.status(20, token, key).unwrap(), first);
    }
    assert_eq!(
        live.get(),
        2,
        "the Ready pair is released; the committed pair is held"
    );
    for _ in 0..2 {
        assert_eq!(
            t.fence_process(102, None),
            Ok(0),
            "a committed row is not cancelled"
        );
        let view = t.status(20, 3, c).unwrap();
        assert_eq!(view.phase, Phase::Committed);
        assert!(view.fenced, "a committed row keeps the fence");
    }
    drop(receiver);
}

/// `source` with comments and string literals blanked; newlines are kept.
fn escrow_code_only(source: &str) -> Vec<u8> {
    let bytes = source.as_bytes();
    let mut code = bytes.to_vec();
    let mut index = 0;
    while index < bytes.len() {
        let blank_until = if bytes[index..].starts_with(b"//") {
            bytes[index..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(bytes.len(), |end| index + end)
        } else if bytes[index..].starts_with(b"/*") {
            let end = source[index + 2..]
                .find("*/")
                .expect("unterminated block comment");
            index + 2 + end + 2
        } else if bytes[index] == b'"' {
            let mut end = index + 1;
            while bytes[end] != b'"' {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            end + 1
        } else {
            index += 1;
            continue;
        };
        for byte in &mut code[index..blank_until] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        index = blank_until;
    }
    code
}

/// diag-231 H1a structure check: every write of the escrow `fenced` field,
/// in any spelling, is one of the pinned writers below, and each `= true`
/// writer either cancels the row in the same step or is reached only for a
/// Committed/Retired row, so no Preparing/Ready row is ever fenced.
/// Comments and strings are ignored and whitespace is removed, so spacing,
/// trailing comments or compound assignment cannot hide a writer.
#[test]
fn every_escrow_fence_cancels_a_pre_commit_row() {
    let code = escrow_code_only(include_str!("../fsd_escrow.rs"));
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let squeeze = |bytes: &[u8]| -> std::string::String {
        bytes
            .iter()
            .filter(|b| !b.is_ascii_whitespace())
            .map(|&b| b as char)
            .collect()
    };
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(offset) = code[at..].windows(6).position(|w| w == b"fenced") {
        let start = at + offset;
        let end = start + 6;
        at = end;
        if (start > 0 && ident(code[start - 1])) || code.get(end).is_some_and(|&b| ident(b)) {
            continue;
        }
        let rest = squeeze(&code[end..(end + 8).min(code.len())]);
        // A `&mut` borrow of the field is a writer too, through any path.
        let statement = &code[code[..start]
            .iter()
            .rposition(|&b| b"{};".contains(&b))
            .map_or(0, |p| p + 1)..start];
        let prefix = squeeze(statement);
        let borrowed = prefix.rfind("&mut").is_some_and(|i| {
            prefix[i + 4..]
                .bytes()
                .all(|b| ident(b) || b".[]()".contains(&b))
        });
        let writes = (rest.starts_with('=') && !rest.starts_with("=="))
            || ["|=", "&=", "^="].iter().any(|op| rest.starts_with(op))
            || (rest.starts_with(':') && !rest.starts_with("::"))
            || borrowed;
        if !writes {
            continue;
        }
        // The enclosing item: the last `fn` or `struct` keyword before it.
        let head = &code[..start];
        let item = [b"fn ".as_slice(), b"struct ".as_slice()]
            .iter()
            .filter_map(|kw| {
                head.windows(kw.len())
                    .rposition(|w| w == *kw)
                    .map(|p| (p, kw.len()))
            })
            .max()
            .map(|(p, len)| {
                let name: Vec<u8> = code[p + len..]
                    .iter()
                    .copied()
                    .take_while(|&b| ident(b))
                    .collect();
                std::string::String::from_utf8(name).unwrap()
            })
            .unwrap();
        // The whole statement or field, between its delimiters.
        let from = head
            .iter()
            .rposition(|&b| b"{};,".contains(&b))
            .map_or(0, |p| p + 1);
        let to = end
            + code[end..]
                .iter()
                .position(|&b| b";,}".contains(&b))
                .unwrap();
        let line = code[..start].iter().filter(|&&b| b == b'\n').count() + 1;
        found.push((item, squeeze(&code[from..to]), from, to, line));
    }
    let pinned: Vec<(std::string::String, std::string::String)> = found
        .iter()
        .map(|(item, text, ..)| (item.clone(), text.clone()))
        .collect();
    let expected = [
        ("Row", "fenced:bool"),
        ("empty", "fenced:true"),
        ("View", "pubfenced:bool"),
        ("view", "fenced:row.fenced"),
        ("prepare", "fenced:false"),
        ("cancel_row", "row.fenced=true"),
        ("cancel_constructor", "self.rows[slot].fenced=true"),
        ("close_account", "self.rows[slot].fenced=true"),
        (
            "fence_source",
            "self.rows[reference.slotasusize].fenced=true",
        ),
        ("close_issuer", "self.rows[slot].fenced=true"),
    ];
    assert_eq!(
        pinned,
        expected.map(|(a, b)| (a.into(), b.into())).to_vec(),
        "the escrow fence writers changed; classify every new one here (lines {:?})",
        found.iter().map(|f| f.4).collect::<Vec<_>>()
    );
    // Each `= true` writer, by the code immediately around it.
    let squeezed_before = |from: usize| squeeze(&code[..from]);
    let squeezed_after = |to: usize| squeeze(&code[to..]);
    for (item, text, from, to, line) in &found {
        if !text.ends_with("=true") {
            continue;
        }
        let guard = match item.as_str() {
            // The row is already Cancelled; the function returned for any
            // phase other than Preparing/Ready.
            "cancel_row" => {
                let body = squeeze(&code[..*from]);
                body.ends_with("letpair=row.pair.take();row.phase=Phase::Cancelled(reason);")
                    && body.contains("fncancel_row(&mutself,slot:usize,reason:CancelReason)->Result<bool,Error>{letrow=&mutself.rows[slot];if!matches!(row.phase,Phase::Preparing|Phase::Ready){returnOk(false);}")
            }
            // Cancelled in the same step by the next statement.
            "close_account" => squeezed_after(*to).starts_with(";count+=self.cancel_row(slot,CancelReason::AccountClosed)?"),
            "close_issuer" => squeezed_after(*to).starts_with(";count+=self.cancel_row(slot,CancelReason::IssuerClosed)?"),
            // Only when cancel_row refused, i.e. the row was not Preparing/Ready.
            "cancel_constructor" => squeezed_before(*from)
                .ends_with("ifself.cancel_row(slot,CancelReason::TargetAborted)?{count+=1;}else{"),
            // Only behind the Committed/Retired check.
            "fence_source" => squeezed_before(*from)
                .ends_with("if!matches!(row.phase,Phase::Committed|Phase::Retired){returnErr(Error::SourceFenced);}"),
            // The empty row is Retired.
            "empty" => squeezed_before(*from).ends_with("phase:Phase::Retired,pair:None,ever_committed:false,"),
            _ => false,
        };
        assert!(
            guard,
            "unclassified fence in {item} at fsd_escrow.rs line {line}: {text}"
        );
    }
}
