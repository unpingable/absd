//! Whether a function named in `dma-contain=` may be given a domain on a
//! VT-d machine (#117; docs/VTD.md). Pure, over the same facts the AMD-Vi
//! scope judges (`amdvi::scope::ScopeFacts`). Which unit governs the
//! function, and its reserved regions, are `select::plan`'s; this is about
//! the function itself: is it the kind of device the name means, and is its
//! requester identity its own bus, device and function.
//!
//! Where this differs from `amdvi::scope::admit_scope`, and why. All three
//! differences are part of OQ-3 and await the owner:
//!
//! - Identity is the name's class code (and Intel's vendor for `i219`), not
//!   one pinned device identity: the driver's own match stays the judge of
//!   which device identifiers it drives.
//! - A function on bus 0 is accepted without a root port above it and with
//!   other devices beside it: an Intel client's SATA, xHCI and Ethernet
//!   functions are root-complex functions. On any other bus the AMD-Vi shape
//!   is required unchanged.
//! - Other functions of the same device are accepted and counted, never
//!   judged: every PCH function has siblings. Each sibling is its own
//!   requester with no context entry, so it is blocked; that the device
//!   never issues a request under a sibling's identity is not verified
//!   (the residual the owner accepted for one AMD sibling on 2026-11-04).

use crate::amdvi::scope::{EXPRESS_ENDPOINT, EXPRESS_ROOT_PORT, ScopeFacts};
use crate::dma_contain::Name;

const CLASS_AHCI: u32 = 0x01_0601;
const CLASS_NVME: u32 = 0x01_0802;
const CLASS_XHCI: u32 = 0x0c_0330;
const CLASS_ETHERNET: u32 = 0x02_0000;
const VENDOR_INTEL: u16 = 0x8086;
const RTL8125: (u16, u16, u8) = (0x10ec, 0x8125, 0x05);
const HEADER_MULTIFUNCTION: u8 = 0x80;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Not the kind of device the name means.
    Identity,
    /// Not a plain endpoint header.
    Header,
    /// Below bus 0 and not a PCIe endpoint.
    PortType,
    /// Phantom functions: more requester identities than its own.
    Requester,
    /// Below bus 0 and not directly under a root port owning only its bus.
    Path,
    /// Below bus 0 with another device on the bus.
    Peers,
    /// ATS, PASID or page requests enabled.
    Translated,
    Sriov,
    /// A PCIe function whose extended capabilities cannot be read.
    ExtendedUnreadable,
    /// Below bus 0, and its root port lacks the ACS controls that route
    /// peer traffic through the root complex (the AMD-Vi rule).
    PeerRouting,
}

impl Refusal {
    pub fn word(self) -> &'static str {
        match self {
            Refusal::Identity => "identity",
            Refusal::Header => "header",
            Refusal::PortType => "port-type",
            Refusal::Requester => "requester",
            Refusal::Path => "path",
            Refusal::Peers => "peers",
            Refusal::Translated => "translated-traffic",
            Refusal::Sriov => "sr-iov",
            Refusal::ExtendedUnreadable => "extended-unreadable",
            Refusal::PeerRouting => "peer-routing",
        }
    }
}

/// What was admitted: the immutable facts, compared across observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    name: Name,
    vendor: u16,
    device: u16,
    class: u32,
    revision: u8,
    bus: u8,
    header_type: u8,
    siblings: u8,
}

impl Scope {
    /// Other functions of the device: blocked, their routing unverified.
    pub fn siblings(&self) -> u8 {
        self.siblings
    }
}

fn identity(name: Name, facts: &ScopeFacts) -> bool {
    match name {
        Name::Ahci => facts.class == CLASS_AHCI,
        Name::Nvme => facts.class == CLASS_NVME,
        Name::Xhci => facts.class == CLASS_XHCI,
        Name::Hda => facts.class == 0x04_0300,
        Name::IntelEth => facts.vendor == VENDOR_INTEL && facts.class == CLASS_ETHERNET,
        Name::Rtl8125 => {
            (facts.vendor, facts.device, facts.revision) == RTL8125 && facts.class == CLASS_ETHERNET
        }
    }
}

/// Whether `facts` may be given a domain under `name`.
pub fn admit(name: Name, facts: &ScopeFacts) -> Result<Scope, Refusal> {
    check(name, facts, true)
}

/// The planner has conventional PCI facts. Extended capabilities and ACS
/// are checked during take and rechecked before arm, after ECAM is mapped.
pub fn precheck(name: Name, facts: &ScopeFacts) -> Result<(), Refusal> {
    check(name, facts, false).map(|_| ())
}

fn check(name: Name, facts: &ScopeFacts, full: bool) -> Result<Scope, Refusal> {
    if facts.vendor == 0xffff
        || (!identity(name, facts) && !cfg!(absd_mutant_vtd_scope_any_identity))
    {
        return Err(Refusal::Identity);
    }
    if facts.header_type & !HEADER_MULTIFUNCTION != 0 {
        return Err(Refusal::Header);
    }
    if facts.phantom_supported != 0 || facts.phantom_enabled {
        return Err(Refusal::Requester);
    }
    if facts.bus != 0 && !cfg!(absd_mutant_vtd_scope_bridge_ignored) {
        // Anything between the function and the root complex could issue
        // requests under another identity: the AMD-Vi shape, unchanged.
        if facts.express_type != Some(EXPRESS_ENDPOINT) {
            return Err(Refusal::PortType);
        }
        let direct = facts.upstream.is_some_and(|port| {
            port.express_type == Some(EXPRESS_ROOT_PORT)
                && port.secondary == facts.bus
                && port.subordinate == facts.bus
                // Composition (bind-migrate r6 with vtd-contain be4807c4):
                // one bridge claims the bus and it sits on the root complex;
                // the shared fact reader now counts claimants instead of
                // finding no port. Mutant: the last matching bridge is the
                // path (shared with AMD-Vi scope).
                && ((port.claimants == 1 && port.root_bus == 0)
                    || cfg!(absd_mutant_bind_path_ambiguous))
        });
        if !direct {
            return Err(Refusal::Path);
        }
        if facts.peers {
            return Err(Refusal::Peers);
        }
        // Parity with AMD-Vi (lane generic-contain-consolidate-20261204):
        // a peer behind another root port reaches the target only through
        // the root complex, and so through the remapping unit, when this
        // port redirects. The operator turns the controls on at take
        // through the same ECAM write (`enable_peer_redirect`). Mutant:
        // VT-d skips the rule (the state at 6cb1e9d0).
        if full
            && !crate::amdvi::scope::root_port_redirects(facts)
            && !cfg!(absd_mutant_vtd_scope_acs_ignored)
        {
            return Err(Refusal::PeerRouting);
        }
    }
    // Extended capabilities exist only behind a PCIe capability.
    if full && facts.express_type.is_some() {
        let extended = facts.extended.map_err(|_| Refusal::ExtendedUnreadable)?;
        if extended.ats_enabled || extended.pasid_enabled || extended.pri_enabled {
            return Err(Refusal::Translated);
        }
        if extended.sriov_vfs_enabled {
            return Err(Refusal::Sriov);
        }
    }
    Ok(Scope {
        name,
        vendor: facts.vendor,
        device: facts.device,
        class: facts.class,
        revision: facts.revision,
        bus: facts.bus,
        header_type: facts.header_type,
        siblings: facts.siblings.iter().flatten().count() as u8,
    })
}

#[cfg(test)]
mod tests;
