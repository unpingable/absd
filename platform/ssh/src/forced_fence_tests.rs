//! Qualification-only forced CONTROL fence (#384 native plan). Compiled
//! only with the `fault-qualification` feature; production builds carry
//! neither the code nor its marker (scripts/check-sshd-fault.py).
use super::forced_fence::*;
use super::settlement_tests::{Control, live_session};
use super::*;
use absd_fsd::settlement::{Ledger, Outcome};

fn forced_pass(
    ledger: &mut Ledger,
    control: &mut Control,
    forced: &Forced,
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
                qualification_exchange(
                    Some(forced),
                    now,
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
fn the_spec_is_exact_and_refuses_anything_else() {
    assert_eq!(
        parse("all:0"),
        Some(Spec {
            scope: Scope::All,
            ticks: 0
        })
    );
    assert_eq!(
        parse("receipts:35000"),
        Some(Spec {
            scope: Scope::Receipts,
            ticks: 35_000
        })
    );
    for bad in [
        "", "all", "all:", ":0", "every:0", "all:-1", "all:1x", "all:0:1", " all:0", "ALL:0",
    ] {
        assert_eq!(parse(bad), None, "{bad:?}");
    }
}

#[test]
fn an_all_scope_fence_never_reaches_the_file_server_and_holds() {
    let (_sessions, permit, mut ledger, member) = live_session();
    permit.process_ended();
    let mut control = Control::new(vec![member], 0);
    let mut fenced = 1_000;
    let forced = Forced::begin(
        Spec {
            scope: Scope::All,
            ticks: 0,
        },
        fenced,
    );
    let mut hold = None;
    let mut held = 0;
    for now in (1_001..1_000 + 5 * SETTLEMENT_TICKS).step_by(250) {
        let outcome = forced_pass(
            &mut ledger,
            &mut control,
            &forced,
            &mut fenced,
            &mut hold,
            now,
        );
        assert_ne!(outcome, Settle::Complete);
        held += (outcome == Settle::Held) as usize;
    }
    assert_eq!(held, 1);
    // Nothing reached CONTROL: not a request, not a reconcile.
    assert_eq!((control.requests, control.reconciles), (0, 0));
    assert_eq!(ledger.witnesses(), (false, true));
}

#[test]
fn a_receipts_scope_fence_lets_the_seal_form_and_withholds_only_receipts() {
    let (_sessions, permit, mut ledger, member) = live_session();
    permit.process_ended();
    let mut control = Control::new(vec![member], 0);
    let mut fenced = 1_000;
    let forced = Forced::begin(
        Spec {
            scope: Scope::Receipts,
            ticks: 0,
        },
        fenced,
    );
    let mut hold = None;
    for now in (1_001..1_000 + 3 * SETTLEMENT_TICKS).step_by(250) {
        assert_ne!(
            forced_pass(
                &mut ledger,
                &mut control,
                &forced,
                &mut fenced,
                &mut hold,
                now
            ),
            Settle::Complete
        );
    }
    // Both inventory reads (member, then fence) reached the file server.
    assert_eq!(control.requests, 2);
    assert_eq!(control.reconciles, 0);
    assert!(!ledger.witnesses().0);
}

#[test]
fn a_bounded_fence_releases_through_a_rearmed_interval() {
    let (_sessions, permit, mut ledger, member) = live_session();
    permit.process_ended();
    let mut control = Control::new(vec![member], 0);
    let mut fenced = 1_000;
    let forced = Forced::begin(
        Spec {
            scope: Scope::Receipts,
            ticks: 35_000,
        },
        fenced,
    );
    let mut hold = None;
    let mut seen = Vec::new();
    let mut done = None;
    for now in (1_001..1_000 + 4 * SETTLEMENT_TICKS).step_by(100) {
        let outcome = forced_pass(
            &mut ledger,
            &mut control,
            &forced,
            &mut fenced,
            &mut hold,
            now,
        );
        if seen.last() != Some(&outcome) {
            seen.push(outcome);
        }
        if outcome == Settle::Complete {
            done = Some(now);
            break;
        }
    }
    let done = done.expect("the bounded fence never released");
    assert!(
        done >= 1_000 + 35_000,
        "released inside the forced window at {done}"
    );
    assert!(
        seen.contains(&Settle::Held) && seen.contains(&Settle::Rearmed),
        "{seen:?}"
    );
    assert_eq!(ledger.witnesses(), (true, true));
}

#[test]
fn no_forced_spec_is_the_ordinary_exchange() {
    let (_sessions, permit, mut ledger, member) = live_session();
    permit.process_ended();
    ledger.collect_processes();
    let mut control = Control::new(vec![member], 0);
    let mut outcome = Ok(Outcome::Unknown);
    for _ in 0..4 {
        outcome = ledger.step(|frame| {
            let control = core::cell::RefCell::new(&mut control);
            qualification_exchange(
                None,
                0,
                frame.finish(),
                50,
                |frame, ticks| control.borrow_mut().request(frame, ticks),
                |ticks| control.borrow_mut().reconcile(ticks),
                || Err(-22),
            )
        });
    }
    assert_eq!(outcome, Ok(Outcome::Complete));
}

#[test]
fn the_worker_engages_the_force_only_through_the_qualification_exchange() {
    let source = include_str!("absd.rs");
    assert!(source.contains("#[cfg(feature=\"fault-qualification\")]"));
    let at = source.find("crate::split::settle_or_hold(").unwrap();
    let block = &source[at..at + 2_400];
    assert!(
        block.contains("crate::split::qualification_exchange("),
        "{block}"
    );
    assert!(source.contains("crate::split::forced_fence::MARKER"));
}

/// Opus R22 F5: a malformed build spec stops the worker; it is never read
/// as "no fence" (the `present` gate cannot tell, both texts are in the ELF).
#[test]
#[should_panic(expected = "bad spec")]
fn a_malformed_build_spec_is_refused_not_ignored() {
    from_build(Some("receipts"));
}

#[test]
fn the_build_spec_is_read_exactly() {
    assert_eq!(from_build(None), None);
    assert_eq!(
        from_build(Some("all:0")),
        Some(Spec {
            scope: Scope::All,
            ticks: 0
        })
    );
    let source = include_str!("split.rs");
    assert!(source.contains("from_build(option_env!(\"ABSD_SSHD_FORCE_FENCE\"))"));
}

/// Opus R22 F7: a bounded fence runs from the transport loss, not from boot.
#[test]
fn a_bounded_fence_is_timed_from_the_loss() {
    let receipt = {
        let mut frame = vec![0; absd_fsd::proto::HEADER];
        frame.extend([0, 1]);
        frame
    };
    let forced = Forced::begin(
        Spec {
            scope: Scope::Receipts,
            ticks: 100,
        },
        1_000,
    );
    assert!(forced.applies(&receipt, 1_000));
    assert!(forced.applies(&receipt, 1_099));
    assert!(!forced.applies(&receipt, 1_100));
    // The worker starts it at the loss tick it fenced the ledger with.
    let source = include_str!("absd.rs");
    let loss = source.find("let fenced=absd_runtime::ticks();").unwrap();
    let begin = source
        .find("crate::split::forced_fence::Forced::begin(spec,fenced)")
        .expect("the worker starts the fence at the loss");
    assert!(loss < begin && begin - loss < 2_000);
}

/// Opus R22 F9: the worker hands its fence to the exchange.
#[test]
fn the_worker_passes_its_fence_to_the_exchange() {
    let source = include_str!("absd.rs");
    assert!(
        source.contains(
            "crate::split::qualification_exchange(forced.as_ref(),absd_runtime::ticks(),"
        )
    );
    assert!(
        source.contains("forced=Some(crate::split::forced_fence::Forced::begin(spec,fenced));")
    );
}

/// The marker is one string in three places: this crate, the artifact
/// gate and the kernel build policy (which takes the gate's).
#[test]
fn the_marker_is_the_same_in_the_gates() {
    let gate = include_str!("../../scripts/check-sshd-fault.py");
    assert!(
        gate.contains(&format!("MARKER = b\"{MARKER}\"")),
        "check-sshd-fault.py"
    );
    let policy = include_str!("../../scripts/served_kernel.py");
    assert!(policy.contains("SSHD_FAULT_MARKER = SSHD_FAULT_GATE.MARKER"));
    assert!(
        !policy.contains("FORCED CONTROL FENCE\""),
        "served_kernel.py keeps no copy of its own"
    );
}

#[test]
fn rebind_arm_selects_only_the_first_receipt_for_transport_failure() {
    let spec = parse("rebind:0").expect("one forced read failure");
    assert_eq!(parse("rebind:1"), None);
    let forced = Forced::begin(spec, 1);
    let (_owner, _permit, mut ledger, member) = live_session();
    let mut control = Control::new(vec![member], 0);
    for index in 0..3 {
        ledger
            .step(|frame| {
                let frame = frame.finish();
                assert_eq!(forced.inject_read_error(&frame), index == 2);
                assert!(!forced.inject_read_error(&frame));
                assert!(!forced.applies(&frame, 2), "no synthetic fence");
                control.request(frame, 50)
            })
            .unwrap();
    }
}
