//! #384 held settlement on the worker side. When the settlement interval
//! ends unconfirmed, the stable owner keeps the same sealed ledger (the
//! old custody) and, after a growing wait, re-arms a fresh interval bound
//! to that ledger's fence. Only idempotent reads of the same cut follow.
use super::settlement_tests::{Control, live_session};
use super::*;
use absd_fsd::settlement::{Ledger, Outcome};

/// One owner pass exactly as the worker drives it, hold included.
fn peer_pass(
    ledger: &mut Ledger,
    control: &mut Control,
    fenced: &mut u64,
    hold: &mut Option<Hold>,
    now: u64,
) -> Settle {
    settle_or_hold(
        fenced,
        hold,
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

#[test]
fn hold_waits_grow_to_a_cap_and_each_rearm_starts_a_full_interval() {
    let mut hold = Hold::begin(100);
    assert_eq!(hold.rearm(1_099), None);
    assert_eq!(hold.rearm(1_100), Some(1_100));
    // The new interval runs its full length before the next wait counts.
    let mut next = 1_100 + SETTLEMENT_TICKS + 2_000;
    assert_eq!(hold.rearm(next - 1), None);
    assert_eq!(hold.rearm(next), Some(next));
    for wait in [4_000, 8_000, 16_000, 30_000, 30_000, 30_000] {
        next += SETTLEMENT_TICKS + wait;
        assert_eq!(hold.rearm(next - 1), None);
        assert_eq!(hold.rearm(next), Some(next));
    }
    // Clock ends never wrap into an early rearm.
    let mut hold = Hold::begin(u64::MAX - 10);
    assert_eq!(hold.rearm(u64::MAX - 1), None);
    assert_eq!(hold.rearm(u64::MAX), Some(u64::MAX));
    assert_eq!(hold.rearm(u64::MAX), None);
}

#[test]
fn an_unconfirmed_interval_holds_the_same_ledger_and_a_rearmed_read_completes_it() {
    let (_sessions, permit, mut ledger, member) = live_session();
    permit.process_ended();
    // CONTROL is fenced and cannot be reconciled during the first interval.
    let mut control = Control::new(vec![member], 1);
    control.reconcilable = false;
    let mut fenced = 1_000;
    let mut hold = None;
    let mut now = fenced;
    let mut outcome = Settle::Pending;
    while now < fenced + SETTLEMENT_TICKS {
        now += 1_000;
        outcome = peer_pass(&mut ledger, &mut control, &mut fenced, &mut hold, now);
        if now < 1_000 + SETTLEMENT_TICKS {
            assert_eq!(outcome, Settle::Pending);
        }
    }
    assert_eq!(outcome, Settle::Held);
    assert!(hold.is_some() && !ledger.witnesses().0);
    // While waiting nothing is sent, not even a reconcile.
    let (requests, reconciles) = (control.requests, control.reconciles);
    assert_eq!(
        peer_pass(&mut ledger, &mut control, &mut fenced, &mut hold, now + 999),
        Settle::Waiting
    );
    assert_eq!(
        (control.requests, control.reconciles),
        (requests, reconciles)
    );
    // The runtime can settle the saved conversation again: the same
    // ledger completes in the re-armed interval with no new effect.
    control.reconcilable = true;
    let start = now + 1_000;
    assert_eq!(
        peer_pass(&mut ledger, &mut control, &mut fenced, &mut hold, start),
        Settle::Rearmed
    );
    assert_eq!(fenced, start);
    let mut outcome = Settle::Pending;
    for at in (start..start + 1_000).step_by(10) {
        outcome = peer_pass(&mut ledger, &mut control, &mut fenced, &mut hold, at);
        if outcome == Settle::Complete {
            break;
        }
        assert_eq!(outcome, Settle::Pending);
    }
    assert_eq!(outcome, Settle::Complete);
    assert_eq!(ledger.witnesses(), (true, true));
    assert!(control.unsettled.is_none() && !control.fenced);
}

#[test]
fn a_hold_that_never_reconciles_stays_held_and_sends_nothing_new() {
    let (_sessions, permit, mut ledger, member) = live_session();
    permit.process_ended();
    let mut control = Control::new(vec![member], 1);
    control.reconcilable = false;
    let mut fenced = 1_000;
    let mut hold = None;
    let mut seen = [0; 5];
    for now in (1_001..1_000 + 20 * SETTLEMENT_TICKS).step_by(500) {
        let outcome = peer_pass(&mut ledger, &mut control, &mut fenced, &mut hold, now);
        assert_ne!(outcome, Settle::Complete);
        seen[outcome as usize] += 1;
    }
    assert_eq!(seen[Settle::Held as usize], 1, "the hold is entered once");
    assert!(seen[Settle::Rearmed as usize] >= 3, "{seen:?}");
    // Only the first read reached the file server; every later pass tried
    // the fenced channel, then reconcile, and nothing else.
    assert_eq!(control.requests, control.reconciles + 1);
    assert!(!ledger.witnesses().0);
}

#[test]
fn the_worker_keeps_the_ledger_and_rearms_instead_of_dropping_custody() {
    let source = include_str!("absd.rs");
    let at = source
        .find("crate::split::settle_or_hold(")
        .expect("worker settlement drives the hold");
    let block = source[at..].split_once("platform_button(").unwrap().0;
    assert!(block.contains("Settle::Held"), "{block}");
    assert!(block.contains("Settle::Rearmed"), "{block}");
    assert!(!source.contains("SSH OFFLINE remote settlement unconfirmed"));
    assert!(!block.contains("retirement=None"), "{block}");
}

/// Opus R21 P3: a pass whose step completed but whose end edge fell after
/// the interval is not evidence. It starts the hold, reports no witness,
/// and the re-armed interval re-reads the completed ledger without sending.
#[test]
fn a_pass_that_ends_after_the_interval_reports_no_witness() {
    let (_sessions, permit, mut ledger, member) = live_session();
    permit.process_ended();
    let mut control = Control::new(vec![member], 0);
    let mut fenced = 1_000;
    let mut hold = None;
    let late = fenced + SETTLEMENT_TICKS;
    let outcome = settle_or_hold(
        &mut fenced,
        &mut hold,
        late - 1,
        || {
            ledger.collect_processes();
            let mut done = false;
            for _ in 0..4 {
                done = ledger.step(|frame| control.request(frame.finish(), 50))
                    == Ok(Outcome::Complete);
            }
            done
        },
        || late,
    );
    assert_eq!(ledger.witnesses(), (true, true), "the step did complete");
    assert_eq!(outcome, Settle::Held);
    assert!(!outcome.counts(), "a late pass must not report witnesses");
    for counted in [Settle::Pending, Settle::Complete] {
        assert!(counted.counts());
    }
    for uncounted in [Settle::Held, Settle::Waiting, Settle::Rearmed] {
        assert!(!uncounted.counts());
    }
    // The worker reports witnesses only through this predicate.
    let source = include_str!("absd.rs");
    let at = source.find("crate::split::settle_or_hold(").unwrap();
    let block = source[at..].split_once("platform_button(").unwrap().0;
    let report = block.find("bus.report(SEALED").unwrap();
    assert!(block[..report].contains("if result.counts(){"), "{block}");
    // The re-armed interval sends nothing and completes.
    let requests = control.requests;
    let start = late + HOLD_FIRST_WAIT;
    assert_eq!(
        peer_pass(&mut ledger, &mut control, &mut fenced, &mut hold, start),
        Settle::Rearmed
    );
    assert_eq!(
        peer_pass(&mut ledger, &mut control, &mut fenced, &mut hold, start + 1),
        Settle::Complete
    );
    assert_eq!(control.requests, requests);
}
