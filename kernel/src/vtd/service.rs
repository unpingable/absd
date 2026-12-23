//! The decisions of the running VT-d contain operator (the kernel's
//! `src/vtd_contain.rs`) that need no hardware: what a fault read-out
//! means, and which pages a target may be granted. They live here so host
//! tests and mutants reach them; the kernel side keeps only the register
//! access, the custody steps and the console.

use super::Fault;
use crate::amdvi::{self, Perm};

const PAGE: u64 = 4096;

/// Faults one read-out keeps for attribution. A unit has at most 256
/// records and there are at most eight units, so this can be exceeded: what
/// does not fit is counted and makes the read-out incomplete.
pub const MAX_READ: usize = 32;

/// One read-out of every unit's fault records.
#[derive(Clone, Copy, Debug)]
pub struct ReadOut {
    records: [(u8, Fault); MAX_READ],
    count: usize,
    uncounted: u64,
}

impl Default for ReadOut {
    fn default() -> ReadOut {
        ReadOut::new()
    }
}

impl ReadOut {
    pub const fn new() -> ReadOut {
        ReadOut {
            records: [(
                0,
                Fault {
                    requester: 0,
                    reason: 0,
                    address: 0,
                    write: false,
                },
            ); MAX_READ],
            count: 0,
            uncounted: 0,
        }
    }

    /// One record a unit held, in read order.
    pub fn push(&mut self, unit: u8, fault: Fault) {
        match self.records.get_mut(self.count) {
            Some(slot) => {
                *slot = (unit, fault);
                self.count += 1;
            }
            None => self.uncounted += 1,
        }
    }

    pub fn records(&self) -> &[(u8, Fault)] {
        &self.records[..self.count]
    }

    /// Records read and cleared but not kept.
    pub fn uncounted(&self) -> u64 {
        self.uncounted
    }

    /// The read-out does not hold every fault since the last one: a unit
    /// reported primary fault overflow (`overflow`), or more records were
    /// read than this keeps.
    pub fn dropped(&self, overflow: bool) -> bool {
        overflow || self.uncounted != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Next {
    Continue,
    /// Every target is stopped; the word is the console's reason.
    Terminal(&'static str),
}

/// What follows a read-out. `record_dropped` is sticky: true once any
/// read-out of this boot was incomplete ([`ReadOut::dropped`]).
///
/// A dropped record is terminal, as on AMD-Vi
/// (`amdvi::lifecycle::operator_log_terminal`): the fault that was not
/// recorded may be a target's, and a target that faults must be revoked.
/// The requester stays blocked either way; what is lost is the rule. A
/// unit with one fault record and a blocked master that faults without
/// pause overflows at once, and this ends that boot's targets.
pub fn after_read_out(record_dropped: bool, unit_lost: bool) -> Next {
    if unit_lost {
        return Next::Terminal("unit-failed");
    }
    if record_dropped && !cfg!(absd_mutant_vtd_overflow_not_terminal) {
        return Next::Terminal("fault-overflow");
    }
    Next::Continue
}

/// The forbidden transfer of `dma-contain-check` was blocked and recorded:
/// a fault from the target itself, at the canary page, as a write.
pub fn forbidden_fault(fault: &Fault, target: u16, canary: u64) -> bool {
    fault.requester == target && fault.address == canary && fault.write
}

/// Whether a target may be granted `pages` (identity IOVA): the AMD-Vi
/// grant rules (aligned, nonzero, below the limit, outside the interrupt
/// message range, readable or writable, none twice), none of them a frame
/// the operator holds (`held`: root, context and second-level tables,
/// invalidation queues and their status pages) or the canary page, and none
/// a page another target was granted (`others`). The word is the console's.
pub fn check_grant<'a>(
    pages: &[(u64, Perm)],
    held: &[u64],
    canary: u64,
    others: impl Iterator<Item = &'a [(u64, Perm)]>,
) -> Result<(), &'static str> {
    check_grant_within(pages, amdvi::MAX_GRANT, held, canary, others)
}

pub fn check_grant_within<'a>(
    pages: &[(u64, Perm)],
    limit: usize,
    held: &[u64],
    canary: u64,
    others: impl Iterator<Item = &'a [(u64, Perm)]>,
) -> Result<(), &'static str> {
    amdvi::check_grant_within(pages, limit, amdvi::IOVA_LIMIT, &[(canary, canary + PAGE)])
        .map_err(|_| "grant")?;
    // A device that can write a table frame of its own unit maps itself
    // anything.
    let over_held = pages
        .iter()
        .any(|&(page, _)| held.iter().any(|&frame| frame & !(PAGE - 1) == page));
    if over_held && !cfg!(absd_mutant_vtd_grant_over_tables) {
        return Err("grant");
    }
    for other in others {
        amdvi::check_disjoint(&[pages, other]).map_err(|_| "grant-overlap")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
