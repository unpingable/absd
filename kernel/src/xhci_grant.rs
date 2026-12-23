//! The xHCI driver's DMA surface as one IOMMU grant (lane
//! xhci-contain-20261203). Pure: the driver passes the physical addresses of
//! its controller and four slot page sets (src/xhci.rs `pages()` order) and of the scratchpads the
//! controller asked for; this returns exactly those pages, each with the
//! least access the controller needs, or says why not.
//!
//! What the controller does with each structure (xHCI 1.2 section 4 and 6,
//! from knowledge, not re-read for this lane: unverified as to section
//! numbers):
//!
//! - DCBAA: read (slot 0 holds the scratchpad array pointer, slot N the
//!   output device context of slot N).
//! - Command ring: read (software produces, the controller consumes).
//! - Event ring: written by the controller; granted read-write, because a
//!   controller reading back its own event segment is not excluded by
//!   anything ABSD has verified.
//! - Event Ring Segment Table: read.
//! - Input context: read (Address Device, Configure Endpoint, Evaluate
//!   Context).
//! - Output (device) context: written and read by the controller.
//! - EP0 transfer ring and endpoint transfer ring: read.
//! - EP0 data and the first endpoint buffer: read-write for HID and EP0 IN.
//! - Three additional endpoint buffers: read-only for isochronous OUT.
//! - Scratchpad Buffer Array: read; scratchpad buffers: read-write
//!   (controller-private state).
//!
//! The Scratchpad Buffer Array is granted only when the controller asked for
//! scratchpads: with none, DCBAA slot 0 is zero and the controller has no
//! reason to read it.

use crate::amdvi::{PAGE, Perm};

/// Controller-wide and per-slot pages, in the driver's fixed order.
pub const CONTROLLER_PAGES: usize = 6;
pub const SLOT_PAGES: usize = 4 + crate::xhci_iso::PAYLOAD_PAGES;
pub const FIXED: usize = CONTROLLER_PAGES + crate::xhci_slots::SLOTS * SLOT_PAGES;
pub const SCRATCHPAD_ARRAY: usize = 5;
pub const MAX_SCRATCHPADS: usize = crate::xhci_scratch::POOL_PAGES;
pub const MAX_PAGES: usize = FIXED + MAX_SCRATCHPADS;

// Two dedicated output pages. A slot owns a complete 32-entry device
// context, even when only one interrupt endpoint is configured.
const OUTPUT_PAGES: u64 = 2;
pub const fn packed_slots(width: u64) -> u8 {
    assert!(matches!(width, 32 | 64));
    (OUTPUT_PAGES * PAGE / (32 * width)) as u8
}
pub const fn packed_context(slot: u8, width: u64) -> (u8, u64, u64) {
    assert!(slot > 0 && slot <= packed_slots(width));
    let size = 32 * width;
    let at = (slot - 1) as u64 * size;
    ((1 + at / PAGE) as u8, at % PAGE, size)
}
const _: () = {
    assert!(crate::xhci_slots::SLOTS >= OUTPUT_PAGES as usize);
    assert!(packed_slots(32) as usize * crate::xhci_ring::TRANSFER_RING_TRBS * 16 <= PAGE as usize);
    assert!(FIXED < u8::MAX as usize);
};

pub const CONTROLLER_ROLES: [(&str, Perm); CONTROLLER_PAGES] = [
    ("dcbaa", Perm::READ),
    ("command-ring", Perm::READ),
    ("event-ring", Perm::READ_WRITE),
    ("erst", Perm::READ),
    ("input-context", Perm::READ),
    ("scratchpad-array", Perm::READ),
];
pub const SLOT_ROLES: [(&str, Perm); SLOT_PAGES] = [
    ("device-context", Perm::READ_WRITE),
    ("ep0-ring", Perm::READ),
    ("ep0-data", Perm::READ_WRITE),
    ("endpoint-ring", Perm::READ),
    ("endpoint-buffer", Perm::READ_WRITE),
    ("endpoint-buffer-1", Perm::READ),
    ("endpoint-buffer-2", Perm::READ),
    ("endpoint-buffer-3", Perm::READ),
];
pub const SCRATCHPAD: (&str, Perm) = ("scratchpad", Perm::READ_WRITE);
const SCRATCHPAD_ROLE: u8 = FIXED as u8;

fn role(at: usize) -> (&'static str, Perm) {
    match at {
        FIXED => SCRATCHPAD,
        0..CONTROLLER_PAGES => CONTROLLER_ROLES[at],
        _ => {
            let page = (at - CONTROLLER_PAGES) % SLOT_PAGES;
            let page = if cfg!(absd_mutant_xhci_grant_roles_swapped) && matches!(page, 1 | 2) {
                3 - page
            } else {
                page
            };
            SLOT_ROLES[page]
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantError {
    /// More scratchpads than the pool holds.
    Scratchpads(usize),
    /// Zero or not page-aligned.
    Address(u64),
    /// One page named twice.
    Duplicate(u64),
}

/// An xHCI grant: at most [`MAX_PAGES`] distinct, page-aligned pages.
/// Roles are kept as indices (a fixed role index, or [`FIXED`] for a
/// scratchpad), not names, so the grant stays small on the boot stack.
#[derive(Clone, Copy, Debug)]
pub struct Grant {
    pages: [(u64, Perm); MAX_PAGES],
    roles: [u8; MAX_PAGES],
    len: usize,
}

impl Grant {
    pub fn pages(&self) -> &[(u64, Perm)] {
        &self.pages[..self.len]
    }

    /// Whether the grant gives the controller any scratchpad page: then the
    /// pool counts as exposed from this grant on, before its first install
    /// (Codex review r3, quarantine audit note A).
    pub fn exposes_scratchpads(&self) -> bool {
        // Mutant: exposure is counted only from the first install (the
        // `pool.installs() > 0` of 3a7a253c).
        !cfg!(absd_mutant_xhci_scratchpads_exposed_at_install)
            && self.roles[..self.len].contains(&SCRATCHPAD_ROLE)
    }

    pub fn role(&self, index: usize) -> &'static str {
        role(usize::from(self.roles[..self.len][index])).0
    }

    fn push(&mut self, role: u8, page: u64, perm: Perm) -> Result<(), GrantError> {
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

/// The grant for `fixed` (src/xhci.rs `pages()` order) and the first
/// `scratchpads.len()` pool pages the controller was given.
pub fn grant(fixed: &[u64; FIXED], scratchpads: &[u64]) -> Result<Grant, GrantError> {
    collect(fixed, scratchpads, false)
}

fn collect(fixed: &[u64; FIXED], scratchpads: &[u64], portable: bool) -> Result<Grant, GrantError> {
    if scratchpads.len() > MAX_SCRATCHPADS {
        return Err(GrantError::Scratchpads(scratchpads.len()));
    }
    let mut grant = Grant {
        pages: [(0, Perm::READ); MAX_PAGES],
        roles: [SCRATCHPAD_ROLE; MAX_PAGES],
        len: 0,
    };
    for (at, &page) in fixed.iter().enumerate() {
        // Packed consoles share EP0, data, IN ring and IN reports across
        // slots. Only the output context needs the second slot record.
        if portable
            && at >= CONTROLLER_PAGES
            && !matches!(at - CONTROLLER_PAGES, 0..=4 | SLOT_PAGES)
        {
            continue;
        }
        if cfg!(absd_mutant_xhci_omit_last_slot) && at >= FIXED - SLOT_PAGES {
            continue;
        }
        let (_, mut perm) = role(at);
        if at >= CONTROLLER_PAGES && (at - CONTROLLER_PAGES) % SLOT_PAGES >= 5 {
            if cfg!(absd_mutant_xhci_iso_missing_payload) {
                continue;
            }
            if cfg!(absd_mutant_xhci_iso_writable_payload) {
                perm = Perm::READ_WRITE;
            }
        }
        let used = at != SCRATCHPAD_ARRAY
            || !scratchpads.is_empty()
            || cfg!(absd_mutant_xhci_grant_extra_page);
        // Mutant: the EP0 data page, which enumeration writes, is left out.
        if !used || (cfg!(absd_mutant_xhci_grant_missing_structure) && at == CONTROLLER_PAGES + 2) {
            continue;
        }
        grant.push(at as u8, page, perm)?;
    }
    for &page in scratchpads {
        grant.push(SCRATCHPAD_ROLE, page, SCRATCHPAD.1)?;
    }
    Ok(grant)
}

/// The grant for a controller asking for `count` scratchpads out of `pool`
/// (the driver's pool pages, in order): refused, not shortened, when it asks
/// for more than the pool holds (review r1).
pub fn surface(fixed: &[u64; FIXED], pool: &[u64], count: usize) -> Result<Grant, GrantError> {
    surface_for(fixed, pool, count, false)
}
pub fn surface_for(
    fixed: &[u64; FIXED],
    pool: &[u64],
    count: usize,
    portable: bool,
) -> Result<Grant, GrantError> {
    let scratchpads = pool.get(..count).ok_or(GrantError::Scratchpads(count))?;
    collect(fixed, scratchpads, portable)
}

/// Page-table frames an xHCI grant can cost the operator, worst case, at
/// the host page-table depth `amdvi::MODE` (3 levels, 39-bit IOVA): one
/// root, one level-2 table per distinct 1 GiB region, one level-1 table per
/// distinct 2 MiB region. Every page here is in the kernel image, which is
/// identity-mapped below 1 GiB, so the bound is `2 + pages` and in practice
/// `2 + (2 MiB regions the image spans)`.
pub fn table_frames_bound(pages: usize) -> usize {
    2 + pages
}

#[cfg(test)]
mod tests;
