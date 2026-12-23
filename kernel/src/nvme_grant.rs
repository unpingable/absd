//! The NVMe driver's DMA surface as one IOMMU grant (lane
//! nvme-contain-20261203). Pure: the driver passes the physical addresses
//! of one buffer set (src/nvme.rs `dma_pages`, in its order); this returns
//! exactly those pages, each with the least access the controller needs,
//! or says why not.
//!
//! The driver hands the controller nothing else: the admin queue addresses
//! (ASQ/ACQ registers), the I/O queue addresses (Create I/O Completion and
//! Submission Queue, PRP1), and one PRP1 per Identify or data command, at
//! most one page so PRP2 stays zero. No PRP list, SGL, metadata pointer,
//! host memory buffer or controller memory buffer is ever set up. Data
//! never moves to or from a caller's memory: every transfer is staged
//! through the set's one bounce page and copied by the CPU. A host test
//! (`tests::the_driver_hands_the_controller_only_these_pages`) reads
//! src/nvme.rs and fails if a new address reaches the controller.
//!
//! What the controller does with each page (the NVM Express Base
//! Specification's queue model and PRP entries, from knowledge of the
//! specification, not re-read for this lane: unverified as to section text.
//! FreeBSD sys/dev/nvme/nvme_qpair.c maps its queues in one bidirectional
//! buffer, so it neither confirms nor contradicts the per-page directions):
//!
//! - Admin and I/O submission queues: read. The host produces entries; the
//!   controller fetches them and never writes a submission queue.
//! - Admin and I/O completion queues: write. The controller posts entries
//!   (phase tag included); the host consumes them. Nothing in the
//!   specification has the controller read a completion queue.
//! - Identify page: write (controller-to-host data of Identify).
//! - Bounce page: write for READ commands; read as well only when this boot
//!   can issue a WRITE (`writes`: a write-built kernel with either the
//!   storage picker or an explicit `nvme-write=` serial). FLUSH moves no data.
//!
//! A controller that reads where this grants write only faults on its first
//! access and is revoked (R1-R4): refused, never widened.

use crate::amdvi::{PAGE, Perm};

/// Pages in one buffer set: admin SQ, admin CQ, I/O SQ, I/O CQ, identify,
/// bounce (src/nvme.rs `dma_pages` order).
pub const PAGES: usize = 6;
/// The largest NVMe grant the operator accepts (`scope::Driver::grant_limit`).
pub const MAX_PAGES: usize = PAGES;

pub const ADMIN_SQ: usize = 0;
pub const ADMIN_CQ: usize = 1;
pub const IO_SQ: usize = 2;
pub const IO_CQ: usize = 3;
pub const IDENTIFY: usize = 4;
pub const BOUNCE: usize = 5;

/// Each page's role and access, in [`PAGES`] order; the bounce page's entry
/// is for a boot that cannot write (see [`bounce`]).
pub const ROLES: [(&str, Perm); PAGES] = [
    ("asq", Perm::READ),
    ("acq", Perm::WRITE),
    ("iosq", Perm::READ),
    ("iocq", Perm::WRITE),
    ("identify", Perm::WRITE),
    ("bounce", Perm::WRITE),
];

/// Only the controller's permission to fetch the data page. A namespace
/// stays read-only until its independent selection and identity checks.
pub fn write_capable(built: bool, serial: Option<&[u8]>, portable: bool) -> bool {
    built && (portable || serial.is_some_and(|name| !name.is_empty()))
}

/// The bounce page's access: written by READ, read by WRITE.
pub fn bounce(writes: bool) -> Perm {
    if writes {
        Perm::READ_WRITE
    } else {
        Perm::WRITE
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantError {
    /// Zero or not page-aligned.
    Address(u64),
    /// One page named twice.
    Duplicate(u64),
}

/// An NVMe grant: at most [`MAX_PAGES`] distinct, page-aligned pages.
#[derive(Clone, Copy, Debug)]
pub struct Grant {
    pages: [(u64, Perm); MAX_PAGES + 1],
    roles: [&'static str; MAX_PAGES + 1],
    len: usize,
}

impl Grant {
    pub fn pages(&self) -> &[(u64, Perm)] {
        &self.pages[..self.len]
    }

    pub fn role(&self, index: usize) -> &'static str {
        self.roles[..self.len][index]
    }

    fn push(&mut self, role: &'static str, page: u64, perm: Perm) -> Result<(), GrantError> {
        if page == 0 || !page.is_multiple_of(PAGE) {
            return Err(GrantError::Address(page));
        }
        if self.pages().iter().any(|&(other, _)| other == page) {
            return Err(GrantError::Duplicate(page));
        }
        self.pages[self.len] = (page, perm);
        self.roles[self.len] = role;
        self.len += 1;
        Ok(())
    }
}

/// The grant for one buffer set (`pages` in src/nvme.rs `dma_pages` order).
/// `writes`: this boot can issue a WRITE command.
pub fn grant(pages: &[u64; PAGES], writes: bool) -> Result<Grant, GrantError> {
    let mut grant = Grant {
        pages: [(0, Perm::READ); MAX_PAGES + 1],
        roles: [""; MAX_PAGES + 1],
        len: 0,
    };
    for (at, (&page, &(role, perm))) in pages.iter().zip(ROLES.iter()).enumerate() {
        // Mutant: the I/O completion queue, which every command's
        // completion is written to, is left out.
        if cfg!(absd_mutant_nvme_grant_missing_structure) && at == IO_CQ {
            continue;
        }
        let perm = if at == BOUNCE { bounce(writes) } else { perm };
        grant.push(role, page, perm)?;
    }
    // Mutant: one page past the set (the next set's admin queue) as well.
    if cfg!(absd_mutant_nvme_grant_extra_page) {
        grant.push("extra", pages[BOUNCE] + PAGE, Perm::READ_WRITE)?;
    }
    Ok(grant)
}

#[cfg(test)]
mod tests;
