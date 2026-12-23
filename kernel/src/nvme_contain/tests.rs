extern crate std;
use super::*;

const ALL: [Step; 7] = [
    Step::Disabled,
    Step::Taken,
    Step::Prepared,
    Step::Exposed,
    Step::Admitted,
    Step::Armed,
    Step::Enabled,
];

#[test]
fn a_contained_controller_is_disabled_taken_exposed_and_admitted_before_it_arms() {
    let mut sequence = Sequence::new(true);
    for step in ALL {
        // Every later step is refused until this one is done.
        for later in ALL.iter().skip_while(|s| **s != step).skip(1) {
            let mut copy = sequence;
            assert!(!copy.advance(*later), "{later:?} before {step:?}");
        }
        assert!(sequence.advance(step), "{step:?}");
    }
    // Nothing repeats.
    for step in ALL {
        assert!(!sequence.advance(step));
    }
}

#[test]
fn bus_mastering_never_precedes_the_controller_disable() {
    let mut sequence = Sequence::new(true);
    assert!(!sequence.advance(Step::Armed));
    assert!(sequence.advance(Step::Disabled));
    assert!(!sequence.advance(Step::Armed));
    let mut bare = Sequence::new(false);
    assert!(!bare.advance(Step::Armed));
    assert!(bare.advance(Step::Disabled));
    assert!(!bare.advance(Step::Armed));
    assert!(bare.advance(Step::Prepared));
    assert!(bare.advance(Step::Armed));
    assert!(bare.advance(Step::Enabled));
}

#[test]
fn a_refused_domain_never_falls_back_to_an_uncontained_arm() {
    // Refused at the take, at the grant, and at admission.
    for refused_at in [Step::Taken, Step::Exposed, Step::Admitted] {
        let mut sequence = Sequence::new(true);
        for step in ALL.iter().take_while(|s| **s != refused_at) {
            assert!(sequence.advance(*step));
        }
        sequence.refuse();
        for step in ALL {
            assert!(
                !sequence.advance(step),
                "{step:?} accepted after a refusal at {refused_at:?}"
            );
        }
        assert!(sequence.contained());
    }
}

#[test]
fn the_uncontained_order_has_no_domain_steps() {
    let mut bare = Sequence::new(false);
    assert!(bare.advance(Step::Disabled));
    assert!(!bare.advance(Step::Taken));
    assert!(bare.advance(Step::Prepared));
    assert!(!bare.advance(Step::Exposed));
    assert!(!bare.exposed());
}

#[test]
fn exposure_starts_at_the_published_grant() {
    let mut sequence = Sequence::new(true);
    for step in [Step::Disabled, Step::Taken, Step::Prepared] {
        sequence.advance(step);
        assert!(!sequence.exposed());
        assert_eq!(
            undo(sequence.exposed()),
            &[Undo::Unpublished, Undo::Disable, Undo::ClearBusMaster]
        );
    }
    sequence.advance(Step::Exposed);
    assert!(sequence.exposed());
    // R1, R2, R3, then R4: the controller is stopped only once its domain
    // is blocked again.
    assert_eq!(
        undo(sequence.exposed()),
        &[
            Undo::Unpublished,
            Undo::Retire,
            Undo::BlockDte,
            Undo::Disable
        ]
    );
}

#[test]
fn only_a_live_domain_is_reported_or_counted_as_contained() {
    assert_eq!(containment(true, Some(5)), Containment::Contained(5));
    assert!(containment(true, Some(5)).counted());
    assert_eq!(containment(true, Some(5)).word("amd-vi"), "amd-vi");
    assert_eq!(containment(true, Some(5)).word("vt-d"), "vt-d");
    assert_eq!(containment(true, None).word("vt-d"), "not-live");
    assert_eq!(containment(true, None), Containment::NotLive);
    assert!(!containment(true, None).counted());
    assert_eq!(containment(false, None), Containment::Uncontained);
    assert!(!containment(false, Some(5)).counted());
}

const SETTLED: Settled = Settled {
    exposed: true,
    unit_usable: true,
    dte_blocked: true,
};

/// The three outcomes, and R4 only where settlement is established (Kimi
/// r1a; owner guidance 2026-12-04).
#[test]
fn r4_runs_only_on_a_usable_unit_after_a_settled_block() {
    assert!(may_stop(SETTLED));
    // Terminal entry, or a unit lost by the revoke's own invalidation.
    let lost_unit = Settled {
        unit_usable: false,
        ..SETTLED
    };
    assert!(!may_stop(lost_unit));
    // A failed bring-up whose block has not completed.
    let unsettled = Settled {
        dte_blocked: false,
        ..SETTLED
    };
    assert!(!may_stop(unsettled));
    // Never exposed: blocked since the unit came up, if the unit vouches.
    let never = Settled {
        exposed: false,
        dte_blocked: false,
        ..SETTLED
    };
    assert!(may_stop(never));
    assert!(!may_stop(Settled {
        unit_usable: false,
        ..never
    }));
}

#[test]
fn every_end_is_one_of_three_reported_outcomes() {
    // (i) stopped and settled: the only one that frees the pages for reuse.
    assert_eq!(outcome(SETTLED, true), Outcome::Stopped);
    assert!(Outcome::Stopped.pages_reusable());
    // (ii) blocked, the stop unconfirmed.
    assert_eq!(outcome(SETTLED, false), Outcome::Blocked);
    assert!(!Outcome::Blocked.pages_reusable());
    // (iii) lost or unconfirmed, even if a stop was somehow confirmed.
    for settled in [
        Settled {
            unit_usable: false,
            ..SETTLED
        },
        Settled {
            dte_blocked: false,
            ..SETTLED
        },
    ] {
        assert_eq!(outcome(settled, false), Outcome::Lost);
        assert_eq!(outcome(settled, true), Outcome::Lost);
    }
    assert!(!Outcome::Lost.pages_reusable());
    for end in [Outcome::Stopped, Outcome::Blocked, Outcome::Lost] {
        assert_eq!(Outcome::from_code(end.code()), end);
    }
    // An unset or unknown record never reads as stopped.
    assert_eq!(Outcome::from_code(0), Outcome::Lost);
    assert_eq!(
        [Outcome::Stopped, Outcome::Blocked, Outcome::Lost].map(Outcome::word),
        [
            "stopped-settled",
            "blocked-unresolved",
            "containment-unconfirmed"
        ]
    );
}

#[test]
fn nvme_has_no_reclaim_after_a_device_reported_stop() {
    use crate::stop_authority::{self, Custody, Path, Unit};

    let cust = Custody::Unenforced;
    let (reported, reclaim) = stop_authority::authorize(Path::NvmeAbandon, 0, cust)
        .unwrap()
        .for_set(0x1000)
        .finish(true, true, cust);
    assert_eq!(reported, Outcome::StoppedDeviceReported);
    assert!(reported.device_stopped());
    assert!(!stop_authority::may_reuse(
        true,
        reclaim.is_some(),
        Unit::Holding
    ));

    let cust = Custody::Enforced(SETTLED);
    let (stopped, reclaim) = stop_authority::authorize(Path::NvmeAbandon, 0, cust)
        .unwrap()
        .for_set(0x1000)
        .finish(true, true, cust);
    assert_eq!(stopped, Outcome::Stopped);
    assert!(stop_authority::may_reuse(
        true,
        reclaim.is_some(),
        Unit::Holding
    ));
}

fn code(source: &str) -> std::string::String {
    source
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<std::vec::Vec<_>>()
        .join("\n")
}

/// Kimi r1a, both findings, at the kernel's call sites: every R4 asks the
/// operator what is settled now (terminal included), and a failed
/// bring-up's R3 is the synchronous block, not a `poll` that may return
/// early. At d38b81d5 `terminal` reached `contain_stop()` unguarded and
/// `retire_exposed` used `poll`.
#[test]
fn every_r4_site_asks_the_operator_what_is_settled() {
    let operator = code(include_str!("../amdvi_hw/contain.rs"));
    let vtd = code(include_str!("../vtd_contain.rs"));
    let facade = code(include_str!("../contain.rs"));
    let driver = code(include_str!("../nvme.rs"));
    // Neither backend reaches the driver's R4: only the facade's `end`,
    // with what `contain::stop` decided (lane
    // generic-contain-consolidate-20261204).
    assert!(!operator.contains("crate::nvme::contain_stop("));
    assert!(!vtd.contains("crate::nvme::contain_stop("));
    assert_eq!(
        facade
            .matches("crate::nvme::contain_stop(function, decided)")
            .count(),
        1
    );
    // Every driver end asks the stop authority; R4 runs only inside the
    // token's `run`, and nothing in the driver writes Bus Master Enable
    // outside it (the takeover's permission aside).
    assert!(
        driver
            .contains("self.stop_with(crate::contain::stop(path, self.identity.pci), ready_limit)")
    );
    assert!(driver.contains("crate::contain::run(token.for_set(self.set_id()), pci, || {"));
    assert!(!driver.contains("pci::disable_dma("));
    assert!(!driver.contains("crate::contain::poll()"));
    assert_eq!(driver.matches("pci::clear_bus_master(").count(), 1);
    let execute = driver.split("fn execute(").nth(1).unwrap();
    let witness = execute.find("nvme_contain::completion_status(").unwrap();
    let unknown = execute.find("NvmeError::OutcomeUnknown(").unwrap();
    let advance = execute.find("queue.head = ").unwrap();
    assert!(witness < unknown && unknown < advance);
    assert!(execute[witness..unknown].contains("self.command_outcome_unknown("));
    assert!(
        driver
            .split("fn command_outcome_unknown(")
            .nth(1)
            .unwrap()
            .split("fn execute(")
            .next()
            .unwrap()
            .contains("retire_contained(self);")
    );

    // Granted pages are never reused after (ii) or (iii): a set is retained
    // from its exposure and given back only with outcome (i)'s reclaim.
    assert_eq!(driver.matches("RETAINED_SETS.fetch_and(").count(), 1);
    let release = driver.split("fn release_set(").nth(1).unwrap();
    assert!(
        release.find("reclaim.releases(").unwrap()
            < release.find("RETAINED_SETS.fetch_and(").unwrap()
    );
    let probe = driver
        .split_whitespace()
        .collect::<std::vec::Vec<_>>()
        .join(" ");
    assert!(probe.contains(
        "retain_set(set); if let Err(reason) = crate::contain::expose_result(Driver::Nvme, function, grant.pages())"
    ));
    // Steward ruling 2026-12-05 on outcome (iii), condition 3: the set's
    // reuse is decided by `may_reuse`, which also quarantines every set
    // ever exposed once the unit is lost.
    assert!(driver.contains("RETAINED_SETS.load(Ordering::Acquire) & (1 << set) == 0,"));
    assert!(driver.contains("EXPOSED_SETS.load(Ordering::Acquire) & (1 << set) != 0,"));
}

#[test]
fn unrelated_completion_supplies_no_command_status() {
    let word = (0x501 << 17) | (1 << 16) | 41;
    assert_eq!(completion_status(42, word), None);
    assert_eq!(completion_status(41, word), Some(0x501));
    assert_eq!(completion_status(42, (1 << 16) | 41), None);
}
