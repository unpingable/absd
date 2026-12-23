//! Device scope for an operator-mode target (design section 4): whether a
//! named function may be given a domain. Pure, over facts the kernel reads.
//!
//! Two phases. [`admit_scope`] judges immutable facts, compared across
//! observations by comparing the [`Scope`] it returns; [`admit_ordering`]
//! judges Device Control, which the driver itself corrects.
//!
//! The operator establishes and verifies a hold for siblings without a domain.

use crate::amdvi::DeviceRefusal;
use crate::mcfg::{self, ExtError, ExtFacts};

/// PCIe capability Device/Port Type values.
pub const EXPRESS_ENDPOINT: u8 = 0;
pub const EXPRESS_ROOT_PORT: u8 = 4;

const CLASS_AHCI: u32 = 0x01_0601;
const CLASS_ETHERNET: u32 = 0x02_0000;
const CLASS_XHCI: u32 = 0x0c_0330;
/// Mass storage, non-volatile memory, NVM Express.
const CLASS_NVME: u32 = 0x01_0802;
const RTL8125_REVISION: u8 = 0x05;
const HEADER_MULTIFUNCTION: u8 = 0x80;
const DEVCTL_RELAXED_ORDERING: u16 = 1 << 4;
const DEVCTL_NO_SNOOP: u16 = 1 << 11;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Driver {
    Ahci,
    Rtl8125,
    /// Any xHCI (class 0C0330h): the driver is generic, so the identity is
    /// the class, and the physical shape and siblings decide (lane
    /// xhci-contain-20261203).
    Xhci,
    /// Any NVMe controller (class 010802h): the driver is generic, so the
    /// identity is the class, and the physical shape and siblings decide
    /// (lane nvme-contain-20261203).
    Nvme,
    Hda,
}

impl Driver {
    pub fn owner(self) -> &'static str {
        match self {
            Driver::Ahci => "ahci",
            Driver::Rtl8125 => "rtl8125",
            Driver::Xhci => "xhci",
            Driver::Nvme => "nvme",
            Driver::Hda => "hda",
        }
    }

    /// Pages this driver's grant may hold: the xHCI's surface includes up
    /// to 64 scratchpads (src/xhci_grant.rs); the NVMe driver's whole
    /// surface is one buffer set (`nvme_grant::MAX_PAGES`); every other
    /// driver keeps `amdvi::MAX_GRANT`.
    pub const fn grant_limit(self) -> usize {
        match self {
            Driver::Ahci | Driver::Rtl8125 => crate::amdvi::MAX_GRANT,
            Driver::Xhci => crate::xhci_grant::MAX_PAGES,
            Driver::Nvme => crate::nvme_grant::MAX_PAGES,
            Driver::Hda => crate::hda_codec::DMA_PAGES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeRefusal {
    Identity,
    Revision,
    Header,
    PortType,
    Requester,
    Path,
    Peers,
    Sibling,
    Translated,
    Sriov,
    ExtendedUnreadable,
    Ordering,
    Ivrs(DeviceRefusal),
    /// The root port above the target cannot be made to redirect peer
    /// traffic through the root complex (ACS absent or incomplete).
    PeerRouting,
}

impl ScopeRefusal {
    pub fn word(self) -> &'static str {
        match self {
            ScopeRefusal::Identity => "identity",
            ScopeRefusal::Revision => "revision",
            ScopeRefusal::Header => "header",
            ScopeRefusal::PortType => "port-type",
            ScopeRefusal::Requester => "requester",
            ScopeRefusal::Path => "path",
            ScopeRefusal::Peers => "peers",
            ScopeRefusal::Sibling => "sibling",
            ScopeRefusal::Translated => "translated-traffic",
            ScopeRefusal::Sriov => "sr-iov",
            ScopeRefusal::ExtendedUnreadable => "extended-unreadable",
            ScopeRefusal::Ordering => "ordering",
            ScopeRefusal::Ivrs(DeviceRefusal::Aliased(_) | DeviceRefusal::SharedRequester(_)) => {
                "shared-requester"
            }
            ScopeRefusal::Ivrs(_) => "ivrs",
            ScopeRefusal::PeerRouting => "peer-routing",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpstreamPort {
    pub express_type: Option<u8>,
    pub secondary: u8,
    pub subordinate: u8,
    /// Bridges whose bus range (secondary..=subordinate) contains the
    /// target's bus: one is a unique upstream path (Codex bind-migrate r5,
    /// blocking 2); two can produce the same facts as one.
    pub claimants: u8,
    /// The bus the port itself sits on: 0, directly on the root complex.
    pub root_bus: u8,
    /// The port's ACS Capability register, read through ECAM: `None` when
    /// not read (the read-only precheck maps nothing) or not present.
    pub acs_capability: Option<u16>,
}

/// Another function of the target's device. BARs are read, never sized.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SiblingFacts {
    pub function: u8,
    pub vendor: u16,
    pub device: u16,
    pub class: u32,
    pub bus_master: bool,
    /// I/O or memory decode on.
    pub decode: bool,
    pub bars_zero: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ScopeFacts {
    pub vendor: u16,
    pub device: u16,
    pub subsystem: u32,
    pub class: u32,
    pub revision: u8,
    pub header_type: u8,
    pub bus: u8,
    pub express_type: Option<u8>,
    /// Device Capabilities phantom functions supported.
    pub phantom_supported: u8,
    /// Device Control phantom functions enable.
    pub phantom_enabled: bool,
    pub upstream: Option<UpstreamPort>,
    /// Another device number answers on this bus.
    pub peers: bool,
    pub siblings: [Option<SiblingFacts>; 7],
    pub extended: Result<ExtFacts, ExtError>,
}

/// What was admitted: the immutable facts, for comparing observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    driver: Driver,
    vendor: u16,
    device: u16,
    class: u32,
    revision: u8,
    bus: u8,
    siblings: [Option<(u8, u16, u16, u32)>; 7],
    fixture: bool,
    trusted_storage: bool,
    express_type: Option<u8>,
    upstream: Option<UpstreamPort>,
}

impl Scope {
    pub fn trusted_storage(&self) -> bool {
        self.trusted_storage
    }

    /// Hardware admission, distinct from the qualification-only fixture.
    pub fn physical(&self) -> bool {
        !self.fixture
    }

    pub fn driver(&self) -> Driver {
        self.driver
    }

    pub fn siblings(&self) -> impl Iterator<Item = u8> + '_ {
        self.siblings
            .iter()
            .flatten()
            .map(|&(function, ..)| function)
    }
}

pub const HELD_COMMAND_BITS: u16 = 0b111;

/// Command bits the operator must actively clear before treating a sibling
/// as held. The remaining bits (including Interrupt Disable) are preserved.
pub fn hold_command(command: u16) -> u16 {
    if cfg!(absd_mutant_sibling_hold_bme) {
        command & !(HELD_COMMAND_BITS & !(1 << 2))
    } else {
        command & !HELD_COMMAND_BITS
    }
}

pub fn hold_entry() -> [u64; 4] {
    use crate::amdvi;
    if cfg!(absd_mutant_sibling_hold_dte) {
        amdvi::dte_translated(amdvi::BLOCKED_DOMAIN, 0x1000, 0x2000)
    } else {
        amdvi::dte_blocked(amdvi::BLOCKED_DOMAIN, amdvi::Interrupts::Abort)
    }
}

/// Read back the exact deny form, independent of how it was produced.
fn denies_all(dte: [u64; 4]) -> bool {
    dte == [1, u64::from(crate::amdvi::BLOCKED_DOMAIN), 1, 0]
}

pub fn hold_verified(command: u16, dte: [u64; 4]) -> bool {
    command & HELD_COMMAND_BITS == 0 && denies_all(dte)
}

/// A refusal before take can leave CPU register decoding enabled. This
/// is not a sibling hold or proof of settlement for any previous grant.
pub fn unused_requester(command: u16, dte: [u64; 4], independent: bool, occupied: bool) -> bool {
    independent && !occupied && command & 4 == 0 && denies_all(dte)
}

/// QEMU's emulated ICH9 AHCI, QEMU's qemu-xhci, or QEMU's `nvme`, on bus 0,
/// only in Q10 test builds. This limits where the form can run; it does not
/// prove an endpoint is emulated.
fn is_fixture(driver: Driver, facts: &ScopeFacts) -> bool {
    let form = match driver {
        Driver::Ahci => (0x8086, 0x2922, 0x1100_1af4, CLASS_AHCI),
        // QEMU's qemu-xhci.
        Driver::Xhci => (0x1b36, 0x000d, 0x1100_1af4, CLASS_XHCI),
        Driver::Nvme => (0x1b36, 0x0010, 0x1100_1af4, CLASS_NVME),
        Driver::Hda => {
            return (cfg!(feature = "contain-qemu-fixture") || cfg!(absd_mutant_scope_fixture_any))
                && facts.class == 0x04_0300
                && crate::bind_plan::qemu_hda_identity(
                    facts.vendor,
                    facts.device,
                    facts.subsystem,
                );
        }
        Driver::Rtl8125 => return false,
    };
    (cfg!(feature = "contain-qemu-fixture") || cfg!(absd_mutant_scope_fixture_any))
        && (facts.vendor, facts.device, facts.subsystem, facts.class) == form
}

fn identity(driver: Driver, facts: &ScopeFacts) -> Result<(), ScopeRefusal> {
    let expected = match driver {
        Driver::Ahci => {
            // Keep the AMD dummy-function exception confined to its
            // original controller family. Other AHCI devices must be alone.
            if facts.class != CLASS_AHCI
                || (facts.siblings.iter().any(Option::is_some)
                    && (facts.vendor, facts.device) != crate::bind_plan::AMD_FCH_AHCI_ID)
            {
                return Err(ScopeRefusal::Identity);
            }
            return Ok(());
        }
        Driver::Rtl8125 => (0x10ec, 0x8125, CLASS_ETHERNET),
        Driver::Hda => (0x1022, 0x15e3, 0x04_0300),
        Driver::Xhci => {
            return if facts.class == CLASS_XHCI {
                Ok(())
            } else {
                Err(ScopeRefusal::Identity)
            };
        }
        Driver::Nvme => {
            return if facts.class == CLASS_NVME {
                Ok(())
            } else {
                Err(ScopeRefusal::Identity)
            };
        }
    };
    if (facts.vendor, facts.device, facts.class) != expected {
        return Err(ScopeRefusal::Identity);
    }
    if driver == Driver::Rtl8125 && facts.revision != RTL8125_REVISION {
        return Err(ScopeRefusal::Revision);
    }
    Ok(())
}

/// The physical shape: everything the fixture form cannot have.
fn physical_shape(facts: &ScopeFacts) -> Result<(), ScopeRefusal> {
    conventional_shape(facts)?;
    extended_shape(facts)
}

/// The part of the physical shape conventional configuration space shows.
fn conventional_shape(facts: &ScopeFacts) -> Result<(), ScopeRefusal> {
    if facts.express_type != Some(EXPRESS_ENDPOINT) {
        return Err(ScopeRefusal::PortType);
    }
    if facts.phantom_supported != 0 || facts.phantom_enabled {
        return Err(ScopeRefusal::Requester);
    }
    let path_ok = facts.upstream.is_some_and(|port| {
        port.express_type == Some(EXPRESS_ROOT_PORT)
            && port.secondary == facts.bus
            && port.subordinate == facts.bus
            // Mutant: the last matching bridge is taken as the path.
            && ((port.claimants == 1 && port.root_bus == 0)
                || cfg!(absd_mutant_bind_path_ambiguous))
    });
    if !path_ok && !cfg!(absd_mutant_scope_path_ignored) {
        return Err(ScopeRefusal::Path);
    }
    if facts.peers && !cfg!(absd_mutant_scope_peers_ignored) {
        return Err(ScopeRefusal::Peers);
    }
    Ok(())
}

/// Whether the ACS Control register read back from the target's root port
/// holds every control peer isolation needs (Codex bind-migrate r6,
/// blocking 1): written by [`crate::amdvi`]'s operator at take, refused when
/// it does not latch.
pub fn acs_latched(control: u16) -> bool {
    // Mutant: the write is trusted without its read-back.
    cfg!(absd_mutant_bind_acs_unlatched) || control & mcfg::ACS_NEEDED == mcfg::ACS_NEEDED
}

/// Whether the target's root port implements every ACS control peer
/// isolation needs: one rule for both backends (VT-d's scope asks it too,
/// lane generic-contain-consolidate-20261204).
pub fn root_port_redirects(facts: &ScopeFacts) -> bool {
    let acs = facts.upstream.and_then(|port| port.acs_capability);
    acs.is_some_and(|capability| capability & mcfg::ACS_NEEDED == mcfg::ACS_NEEDED)
        || cfg!(absd_mutant_bind_acs_ignored)
}

/// The part only the extended capabilities (ECAM) show.
fn extended_shape(facts: &ScopeFacts) -> Result<(), ScopeRefusal> {
    // Peer traffic from a device behind another root port reaches the
    // target only through the root complex if the target's root port
    // implements Source Validation, P2P Request and Completion Redirect
    // and Upstream Forwarding (PCIe Base Specification, Access Control
    // Services, ACS Extended Capability); without them the
    // routing is unknown and the target is refused.
    if !root_port_redirects(facts) {
        return Err(ScopeRefusal::PeerRouting);
    }
    check_translation(facts)
}

fn check_translation(facts: &ScopeFacts) -> Result<(), ScopeRefusal> {
    let extended = facts
        .extended
        .map_err(|_| ScopeRefusal::ExtendedUnreadable)?;
    if (extended.ats_enabled && !cfg!(absd_mutant_scope_ats_ignored))
        || extended.pasid_enabled
        || extended.pri_enabled
    {
        return Err(ScopeRefusal::Translated);
    }
    if extended.sriov_vfs_enabled {
        return Err(ScopeRefusal::Sriov);
    }
    Ok(())
}

/// Whether `facts` may be given a domain for `driver`. `ivrs` is
/// `amdvi::admit_device`'s result for the function.
pub fn admit_scope(
    driver: Driver,
    facts: &ScopeFacts,
    ivrs: Result<(), DeviceRefusal>,
) -> Result<Scope, ScopeRefusal> {
    judge(driver, facts, ivrs, true, false, false)
}

/// [`admit_scope`] without the extended capabilities, which need the ECAM
/// page mapped: what the binding planner asks before anything is mapped or
/// enabled ("can this function be contained?"). Every refusal here is one
/// `admit_scope` makes too; `admit_scope` may still refuse on the extended
/// capabilities when the operator takes the function.
pub fn precheck(
    driver: Driver,
    facts: &ScopeFacts,
    ivrs: Result<(), DeviceRefusal>,
) -> Result<(), ScopeRefusal> {
    judge(driver, facts, ivrs, false, false, false).map(|_| ())
}

/// A console choice does not waive the IVRS requester check.
pub fn trusted_console_keyboard(
    facts: &ScopeFacts,
    ivrs: Result<(), DeviceRefusal>,
) -> Result<Scope, ScopeRefusal> {
    ivrs.map_err(ScopeRefusal::Ivrs)?;
    trusted_keyboard(facts)
}

/// A trusted controller still needs an ordinary endpoint header and a
/// usable DMA address format. No assertion about peer isolation is made.
pub fn trusted_keyboard(facts: &ScopeFacts) -> Result<Scope, ScopeRefusal> {
    judge(Driver::Xhci, facts, Ok(()), true, true, false)
}

/// Storage behind a requester-sharing bridge or an unverified root port. The caller
/// verifies IVRS ownership and group holds separately. Keep identity,
/// endpoint header, ordering and translation checks.
pub fn shared_storage(
    driver: Driver,
    facts: &ScopeFacts,
    extended: bool,
) -> Result<Scope, ScopeRefusal> {
    if !matches!(driver, Driver::Ahci | Driver::Nvme)
        || facts.bus == 0
        || facts.phantom_supported != 0
        || !matches!(facts.express_type, None | Some(0 | 1))
    {
        return Err(ScopeRefusal::Path);
    }
    judge(driver, facts, Ok(()), extended, true, true)
}

/// The storage inventory admits the AHCI class after the same path,
/// requester, IVRS and sibling checks. Explicit pilot words stay pinned.
pub fn storage_ahci(
    facts: &ScopeFacts,
    ivrs: Result<(), DeviceRefusal>,
    extended: bool,
) -> Result<Scope, ScopeRefusal> {
    judge(Driver::Ahci, facts, ivrs, extended, false, true)
}

/// A direct storage function shares the root complex with unrelated
/// devices. Like VT-d, rely on remapping by its own requester there.
/// Below a root port require a single path, no peer and redirected
/// traffic. Spare subordinate bus numbers are not additional devices.
fn storage_path(facts: &ScopeFacts, extended: bool) -> Result<(), ScopeRefusal> {
    if facts.vendor == 0xffff {
        return Err(ScopeRefusal::Identity);
    }
    if facts.phantom_supported != 0 || facts.phantom_enabled {
        return Err(ScopeRefusal::Requester);
    }
    // Endpoint, legacy endpoint or root complex integrated endpoint.
    match facts.express_type {
        None | Some(EXPRESS_ENDPOINT | 1) => (),
        Some(9) if facts.bus == 0 => (),
        _ => return Err(ScopeRefusal::PortType),
    }
    if facts.bus == 0 {
        if facts.upstream.is_some() {
            return Err(ScopeRefusal::Path);
        }
    } else {
        if !facts.upstream.is_some_and(|port| {
            port.express_type == Some(EXPRESS_ROOT_PORT)
                && port.root_bus == 0
                && port.claimants == 1
                && port.secondary == facts.bus
                && port.subordinate >= facts.bus
        }) {
            return Err(ScopeRefusal::Path);
        }
        if facts.peers {
            return Err(ScopeRefusal::Peers);
        }
        if extended && !root_port_redirects(facts) {
            return Err(ScopeRefusal::PeerRouting);
        }
    }
    if extended && facts.express_type.is_some() {
        check_translation(facts)?;
    }
    Ok(())
}

pub fn storage_nvme(
    facts: &ScopeFacts,
    ivrs: Result<(), DeviceRefusal>,
    extended: bool,
) -> Result<Scope, ScopeRefusal> {
    judge(Driver::Nvme, facts, ivrs, extended, false, true)
}

fn judge(
    driver: Driver,
    facts: &ScopeFacts,
    ivrs: Result<(), DeviceRefusal>,
    extended: bool,
    trusted: bool,
    storage: bool,
) -> Result<Scope, ScopeRefusal> {
    if driver == Driver::Hda && facts.siblings.iter().any(Option::is_some) {
        return Err(ScopeRefusal::Sibling);
    }
    let fixture = !storage && is_fixture(driver, facts);
    if !fixture
        && !(storage
            && driver == Driver::Ahci
            && facts.class == CLASS_AHCI
            && !crate::ahci_command::RST_RAID_IDS.contains(&(facts.vendor, facts.device)))
    {
        identity(driver, facts)?;
    }
    if facts.header_type & !HEADER_MULTIFUNCTION != 0 {
        return Err(ScopeRefusal::Header);
    }
    if fixture {
        if facts.bus != 0 {
            return Err(ScopeRefusal::Path);
        }
    } else if storage && !trusted {
        storage_path(facts, extended)?;
    } else if trusted {
        if facts.phantom_enabled {
            return Err(ScopeRefusal::Requester);
        }
        if extended && facts.express_type.is_some() {
            check_translation(facts)?;
        }
    } else if extended {
        physical_shape(facts)?;
    } else {
        conventional_shape(facts)?;
    }
    let siblings = facts
        .siblings
        .map(|found| found.map(|s| (s.function, s.vendor, s.device, s.class)));
    ivrs.map_err(ScopeRefusal::Ivrs)?;
    Ok(Scope {
        driver,
        vendor: facts.vendor,
        device: facts.device,
        class: facts.class,
        revision: facts.revision,
        bus: facts.bus,
        siblings,
        fixture,
        trusted_storage: storage && trusted,
        express_type: facts.express_type,
        upstream: facts.upstream,
    })
}

/// Relaxed Ordering and No Snoop must read clear in Device Control.
pub fn admit_ordering(device_control: u16) -> Result<(), ScopeRefusal> {
    if device_control & (DEVCTL_RELAXED_ORDERING | DEVCTL_NO_SNOOP) != 0 {
        return Err(ScopeRefusal::Ordering);
    }
    Ok(())
}

/// The order a driver takes a target through (design section 5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyStep {
    /// Scope admitted, nothing written.
    Eligible,
    /// Bus Master Enable read back clear, the DTE still blocked.
    BusMasterClear,
    /// Device Control corrected and read back.
    OrderingChecked,
    /// The DMA surface initialised, the device having no path to it.
    SurfaceReady,
    /// The translated DTE published and its invalidation completed.
    Exposed,
    /// Scope and ordering checked again; the driver may arm.
    Admitted,
}

/// Refuses a step out of order, so a grant cannot precede the clear.
#[derive(Clone, Copy, Debug)]
pub struct CustodySequence {
    done: u8,
}

const CUSTODY_ORDER: [CustodyStep; 6] = [
    CustodyStep::Eligible,
    CustodyStep::BusMasterClear,
    CustodyStep::OrderingChecked,
    CustodyStep::SurfaceReady,
    CustodyStep::Exposed,
    CustodyStep::Admitted,
];

impl CustodySequence {
    pub const NEW: Self = CustodySequence { done: 0 };

    pub fn advance(&mut self, step: CustodyStep) -> bool {
        let mutant = cfg!(absd_mutant_contain_grant_before_clear)
            && step == CustodyStep::Exposed
            && self.done >= 1;
        if CUSTODY_ORDER.get(self.done as usize) == Some(&step) || mutant {
            self.done = CUSTODY_ORDER.iter().position(|s| *s == step).unwrap_or(0) as u8 + 1;
            true
        } else {
            false
        }
    }

    pub fn admitted(&self) -> bool {
        self.done == CUSTODY_ORDER.len() as u8
    }

    /// From here the surface stays device-exposed for the rest of the boot.
    pub fn exposed(&self) -> bool {
        self.done >= 5
    }

    /// What a driver failure at this point leaves the operator to undo
    /// (lane xhci-contain-20261203, review r1): nothing before the take;
    /// the target dropped while its DTE never left the blocked form; a
    /// retirement once exposed.
    pub fn cleanup(&self) -> Cleanup {
        if cfg!(absd_mutant_xhci_contain_keep_custody) || self.done == 0 {
            Cleanup::Nothing
        } else if self.exposed() {
            Cleanup::Retire
        } else {
            Cleanup::DropTarget
        }
    }
}

/// See [`CustodySequence::cleanup`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cleanup {
    Nothing,
    DropTarget,
    Retire,
}

/// The refusal path's exceptions when clearing bus mastering: IOMMUs, host
/// bridges, the function holding the framebuffer and the bridges above it.
/// `class` is base class and subclass.
pub fn refusal_exempt(class: u32, is_display: bool, on_display_path: bool) -> bool {
    class == 0x0806
        || class == 0x0600
        || is_display
        || (on_display_path && !cfg!(absd_mutant_refusal_clears_display_path))
}

#[cfg(test)]
mod tests;
