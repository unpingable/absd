//! The order a contained NVMe controller is brought up in, and what the
//! boot may say about it (lane nvme-contain-20261203). Pure: src/nvme.rs
//! advances a [`Sequence`] at each step and stops when it says no.
//!
//! Contained (an AMD-Vi `dma-contain` boot, automatic or explicit):
//!
//! 1. `Disabled`: CC.EN cleared and CSTS.RDY read 0 (the controller no
//!    longer runs any queue firmware left it), Bus Master Enable already
//!    off and the device's DTE blocked since the unit came up.
//! 2. `Taken`: the operator's take: scope, Bus Master Enable cleared and
//!    read back with the DTE still blocked, ordering corrected.
//! 3. `Prepared`: the set's queues zeroed, AQA/ASQ/ACQ programmed.
//! 4. `Exposed`: the grant (`nvme_grant`) published as the device's domain.
//! 5. `Admitted`: scope and ordering checked again.
//! 6. `Armed`: Bus Master Enable through `dma::arm`, which in contain mode
//!    arms only a function with a live registration.
//! 7. `Enabled`: CC.EN set, CSTS.RDY waited.
//!
//! Uncontained (the QEMU development profile, or an explicit experimental
//! selection where no contained path is operable): 1, 3, 6, 7.
//!
//! A refusal at any contained step ends the sequence: nothing after it is
//! accepted, so a refused domain is never followed by an uncontained arm.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Disabled,
    Taken,
    Prepared,
    Exposed,
    Admitted,
    Armed,
    Enabled,
}

const CONTAINED: [Step; 7] = [
    Step::Disabled,
    Step::Taken,
    Step::Prepared,
    Step::Exposed,
    Step::Admitted,
    Step::Armed,
    Step::Enabled,
];

const UNCONTAINED: [Step; 4] = [Step::Disabled, Step::Prepared, Step::Armed, Step::Enabled];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sequence {
    contained: bool,
    done: u8,
    refused: bool,
}

impl Sequence {
    pub const fn new(contained: bool) -> Self {
        Sequence {
            contained,
            done: 0,
            refused: false,
        }
    }

    fn order(&self) -> &'static [Step] {
        if self.contained {
            &CONTAINED
        } else {
            &UNCONTAINED
        }
    }

    /// Records `step` when it is the next one; false (recording nothing)
    /// when it is out of order or the sequence was refused.
    pub fn advance(&mut self, step: Step) -> bool {
        // Mutant: bus mastering is accepted before the controller's disable
        // completed.
        if cfg!(absd_mutant_nvme_contain_bme_before_disable) && step == Step::Armed && !self.refused
        {
            self.done = self.order().iter().position(|s| *s == step).unwrap_or(0) as u8 + 1;
            return true;
        }
        if self.refused || self.order().get(usize::from(self.done)) != Some(&step) {
            return false;
        }
        self.done += 1;
        true
    }

    /// A contained step was refused: nothing later is accepted.
    pub fn refuse(&mut self) {
        if cfg!(absd_mutant_nvme_contain_fallback_uncontained) && self.contained {
            // Mutant: a refused domain falls back to the uncontained order.
            self.contained = false;
            self.done = UNCONTAINED
                .iter()
                .position(|s| *s == Step::Armed)
                .unwrap_or(0) as u8;
            return;
        }
        self.refused = true;
    }

    /// The grant has been published: a later failure retires the target.
    pub fn exposed(&self) -> bool {
        self.contained && usize::from(self.done) > 3
    }

    pub fn contained(&self) -> bool {
        self.contained
    }
}

/// What the NVMe controller line says about containment, from what the
/// dma seam holds now: `live` is the function's registered domain, if any.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Containment {
    /// A live domain contains the function now.
    Contained(u16),
    /// The plan meant it contained and no domain is live: not counted.
    NotLive,
    /// Not a contained binding (the development profile or an explicit
    /// experimental selection).
    Uncontained,
}

pub fn containment(contained: bool, live: Option<u16>) -> Containment {
    match (contained, live) {
        (true, Some(domain)) => Containment::Contained(domain),
        // Mutant: a contained binding is reported as contained without a
        // live domain.
        (true, None) if cfg!(absd_mutant_nvme_contain_counts_not_live) => Containment::Contained(0),
        (true, None) => Containment::NotLive,
        (false, _) => Containment::Uncontained,
    }
}

impl Containment {
    /// `backend` names the unit holding the domain (`amd-vi`, `vt-d`): the
    /// line said `amd-vi` on a VT-d boot too, before (lane
    /// generic-contain-consolidate, found by the q35 smoke).
    pub fn word(self, backend: &'static str) -> &'static str {
        match self {
            Containment::Contained(_) => backend,
            Containment::NotLive => "not-live",
            Containment::Uncontained => "none",
        }
    }

    /// Counted as contained: only a live domain.
    pub fn counted(self) -> bool {
        matches!(self, Containment::Contained(_))
    }
}

/// What undoes a contained bring-up or a withdrawn controller, in order:
/// R1 the controller is not (or no longer) published, so nothing submits
/// to it; R2 Bus Master Enable cleared and the registration dropped (the
/// operator's `retire`); R3 the DTE blocked again (the operator's next
/// `poll`); R4 the bounded controller disable. `exposed`: the operator
/// published the grant. Before that the DTE never left the blocked form,
/// and only the disable and the bus-master clear apply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Undo {
    Unpublished,
    Retire,
    BlockDte,
    Disable,
    ClearBusMaster,
}

pub fn undo(exposed: bool) -> &'static [Undo] {
    if exposed {
        &[
            Undo::Unpublished,
            Undo::Retire,
            Undo::BlockDte,
            Undo::Disable,
        ]
    } else {
        &[Undo::Unpublished, Undo::Disable, Undo::ClearBusMaster]
    }
}

/// What the operator reports, the three outcomes and the R4 decision are
/// the one stop authority's (src/stop_authority.rs), shared by every driver
/// on both backends (lane generic-contain-consolidate-20261204).
pub use crate::stop_authority::{Outcome, Settled, may_stop, outcome};

/// A phase-valid completion supplies a status only for the submitted CID.
pub fn completion_status(identifier: u16, word: u32) -> Option<u16> {
    (word as u16 == identifier).then_some(((word >> 17) & 0x7ff) as u16)
}

#[cfg(test)]
mod tests;
