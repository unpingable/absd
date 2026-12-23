//! What a `dma-contain=` request means on a machine described by a DMAR
//! (#117; rationale in docs/VTD.md). Pure, over a parsed [`Table`] and facts
//! the kernel reads: which remapping unit governs a named function, which
//! units are brought up, what happens to reserved memory regions, and which
//! live unit states are refused. Nothing here touches a register.
//!
//! The decisions follow the AMD-Vi operator (src/amdvi/scope.rs,
//! src/amdvi_hw/contain.rs) wherever the two architectures allow: every
//! requester is blocked unless named, a named function gets only its own
//! grant, a unit found translating is refused and never taken over, a table
//! with deviations is not used, segment 0 only. The two departures (a
//! graphics-only unit is left untouched; a region is kept for a function
//! that is not a target or is a trusted console) are reported in the plan.
//!
//! Register fields are written from memory of Intel D51397-016 revision
//! 4.1, sections 11.4.1 (VER), 11.4.2 (CAP), 11.4.3 (ECAP), 11.4.5 (GSTS)
//! and 11.4.16 (PMEN); the section numbers are unchecked (HOLES).
//!
//! Two field widths here differ from the macros of FreeBSD's BSD-licensed
//! driver (sys/x86/iommu/intel_reg.h), found by review and kept:
//! - CAP.ND is read as three bits (2:0). That header's DMAR_CAP_ND macro
//!   masks two (line 153), but its own DMAR_CAP_AFL is bit 3 (line 152),
//!   which leaves bit 2 to ND, and the driver's dmar_nd2mask() takes nd 0
//!   to 7 (intel_utils.c:70-85).
//! - CAP.FRO is read as ten bits (33:24). That header's DMAR_CAP_FRO macro
//!   masks nine (line 135), but its DMAR_CAP_SPS field starts at bit 34
//!   (line 130), which leaves bit 33 to FRO.
//!
//! Neither width has been confirmed in the Intel document. Were the
//! narrower readings right: the domain width could be overstated, which
//! does not matter for the first 15 nonzero DomainIDs; and the fault
//! registers could be looked for 2000h too high, which a one-page window
//! refuses (`register-range`) and a larger window would not catch. See
//! docs/VTD.md.

use crate::dmar::{Bdf, Buses, MAX_RMRRS, MAX_UNITS, PathError, ScopeKind, Table, Unit};

/// The registry holds one slot per named role plus USB, AHCI and NVMe banks. This bounds the plan
/// and retained grants together. Each unit must still admit its own
/// targets and firmware reservations before any translation is installed.
pub const MAX_TARGETS: usize = crate::dma_contain::Name::ALL.len() + crate::amdvi::USB_BANKS - 1
    + 2 * (crate::amdvi::STORAGE_BANKS - 1);
const _: () = assert!(MAX_TARGETS <= u16::BITS as usize);

/// Stable for the boot, including after failed activation or retirement.
/// A driver-local buffer index never selects another controller's authority.
pub fn target_slot(
    name: crate::dma_contain::Name,
    function: crate::pci_selection::Function,
    members: &[Option<crate::pci_selection::Function>; crate::amdvi::FAMILY_BANKS],
) -> Option<usize> {
    use crate::dma_contain::Name;
    match crate::amdvi::controller_bank(members, function)? {
        0 => Name::ALL.iter().position(|n| *n == name),
        bank if name == Name::Xhci && bank < crate::amdvi::USB_BANKS => {
            Some(Name::ALL.len() + bank - 1)
        }
        bank if name == Name::Ahci && bank < crate::amdvi::STORAGE_BANKS => {
            Some(Name::ALL.len() + crate::amdvi::USB_BANKS - 1 + bank - 1)
        }
        bank if name == Name::Nvme && bank < crate::amdvi::STORAGE_BANKS => {
            Some(MAX_TARGETS - crate::amdvi::STORAGE_BANKS + bank)
        }
        _ => None,
    }
}

/// Facts read from the machine, beside the bridge reader.
pub trait Facts: Buses {
    /// The function answers and is a display function
    /// ([`crate::bind_admit::is_display`] of its class code).
    fn display(&self, at: Bdf) -> bool;
    /// Every byte of `base..=limit` is firmware-reserved in the boot memory
    /// map: none of it is RAM the kernel may allocate.
    fn reserved(&self, base: u64, limit: u64) -> bool;
    /// Some byte of `base..=limit` is device memory the kernel knows of
    /// beyond what the DMAR itself and [`PLATFORM_DEVICE_MEMORY`] give:
    /// configuration space (ECAM), the boot framebuffer, the possible
    /// extent of a PCI memory BAR ([`bar_extents`]).
    fn device_memory(&self, base: u64, limit: u64) -> bool;
    /// The device/port type of the function's PCI Express capability;
    /// `None` when it has none (a conventional PCI function).
    fn express_type(&self, at: Bdf) -> Option<u8>;
    /// The processor's physical address width (CPUID 80000008h EAX[7:0]).
    fn physical_bits(&self) -> u8;
    /// Every function present on segment 0.
    fn each_function(&self, visit: &mut dyn FnMut(Bdf));
    /// How many function-number bits the function's phantom functions use
    /// (PCI Express Device Capabilities bits 4:3) when its Device Control
    /// register enables them (bit 9); 0 when it does not, or when the
    /// function has no PCI Express capability.
    fn phantom_bits(&self, at: Bdf) -> u8;
    /// The function's configuration header layout (header type bits 6:0):
    /// 0 for an endpoint, 1 for a PCI-to-PCI bridge. Any other layout (a
    /// CardBus bridge, or one this census does not know) has buses or
    /// registers below it that [`Buses`] cannot walk.
    fn header_type(&self, at: Bdf) -> u8;
    /// A device may be added below the bridge after this plan: a PCI
    /// Express port whose Slot Capabilities set Hot-Plug Capable, or a
    /// bridge with a Standard Hot-Plug Controller capability. A capability
    /// that cannot be read counts as hot-plug capable.
    fn hotplug_capable(&self, at: Bdf) -> bool;
    /// A PCI segment other than 0 the platform describes (MCFG): functions
    /// there are not enumerated, so nothing shows a unit covers them.
    fn other_segment(&self) -> Option<u16>;
}

/// The further requester IDs a PCI Express function with phantom functions
/// enabled may issue requests under (Codex vtd-contain round 4, item 1):
/// with `n` bits enabled, the top `n` bits of the function number are free,
/// so each function number sharing the function's low `3 - n` bits. The
/// specification gives the phantom numbers to unimplemented functions and
/// lets only the low-numbered functions use them; neither is relied on, so
/// the set may name a present sibling. FreeBSD's DMAR code
/// (sys/x86/iommu/intel_*.c, sys/dev/iommu, 58f13a88) has no phantom
/// handling to follow. A conventional function has none: its requests
/// carry its bridge's identity ([`requester_of`]).
pub fn phantoms(facts: &impl Facts, function: Bdf) -> impl Iterator<Item = Bdf> {
    let bits = if cfg!(absd_mutant_vtd_phantom_ignored) || facts.express_type(function).is_none() {
        0
    } else {
        facts.phantom_bits(function).min(3)
    };
    let low = 8u8 >> bits;
    (0..8u8)
        .filter(move |&number| {
            bits != 0 && number != function.function && number % low == function.function % low
        })
        .map(move |number| Bdf {
            function: number,
            ..function
        })
}

/// The kept regions a requester identity's domain gets must be exactly
/// those of every function whose requests arrive under it (owner ruling
/// 2026-12-04, "exactly the required, validated reserved mappings"; Codex
/// vtd-contain round 3, item 1). The functions are every present one that
/// [`requester_of`] maps to it and every function a kept row names with
/// it; each must need exactly the regions the domain holds, or a function
/// would reach a region that is not its own (one with none included).
/// A present function whose identity is unknown may be any of them.
fn exact_per_requester(plan: &Plan, facts: &impl Facts) -> Result<(), Refusal> {
    let rows = plan.regions();
    let needs = |function: Bdf| {
        rows.iter()
            .fold(0u32, |mask, &(region, action)| match action {
                RegionAction::Identity { function: f, .. } if f == function => mask | 1 << region,
                _ => mask,
            })
    };
    for &(region, action) in rows {
        let RegionAction::Identity { requester, .. } = action else {
            continue;
        };
        let domain = rows
            .iter()
            .fold(0u32, |mask, &(other, action)| match action {
                RegionAction::Identity { requester: r, .. } if r == requester => mask | 1 << other,
                _ => mask,
            });
        let mut exact = rows.iter().all(|&(_, action)| match action {
            RegionAction::Identity {
                function,
                requester: r,
                ..
            } if r == requester => needs(function) == domain,
            _ => true,
        });
        let mut unknown = false;
        facts.each_function(&mut |function| {
            match requester_of(facts, function) {
                Some(seen) if seen == requester => exact &= needs(function) == domain,
                Some(_) => {}
                None => unknown = true,
            }
            // A phantom identity the requester's domain answers to.
            if phantoms(facts, function).any(|phantom| phantom == requester) {
                exact &= needs(function) == domain;
            }
        });
        if unknown {
            return Err(Refusal::RmrrAlias { region });
        }
        if !exact && !cfg!(absd_mutant_vtd_shared_requester_unchecked) {
            return Err(Refusal::RmrrSharedRequester { region });
        }
    }
    Ok(())
}

/// Whether every byte of `base..base + window` is below `bits` physical
/// address bits: a register window above them cannot be mapped without
/// setting reserved bits of a page-table entry, which faults on the access
/// before the unit could be refused (Codex vtd-contain round 2, item 5).
/// The DMAR's own host address width does not bound the processor's.
pub fn reachable(base: u64, window: u64, bits: u8) -> bool {
    if cfg!(absd_mutant_vtd_unit_beyond_cpu_width) {
        return true;
    }
    let Some(last) = window
        .checked_sub(1)
        .and_then(|span| base.checked_add(span))
    else {
        return false;
    };
    bits < 64 && last >> bits == 0
}

/// PCI Express device/port type of a PCI Express to PCI/PCI-X bridge.
pub const EXPRESS_PCI_BRIDGE: u8 = 7;

/// The requester ID a remapping unit sees on DMA from `function`, after
/// every bridge between it and the root complex: FreeBSD's
/// `iommu_get_requester` (sys/dev/iommu/busdma_iommu.c, 58f13a88, lines
/// 108-243), the reference for this walk. A PCI Express function passes its
/// own identity up; a conventional function below a PCI Express to PCI
/// bridge is seen as that bridge's secondary bus, device 0, function 0; one
/// below a conventional PCI-to-PCI bridge as the bridge. A bridge without a
/// PCI Express capability whose own parent is PCI Express and not a PCI
/// bridge is taken as a PCI Express one that hides its capability (as the
/// reference does). Bus 0 is the root complex. `None`: a bus that no single
/// bridge claims, or a walk that does not reach bus 0, so the identity is
/// unknown.
pub fn requester_of(facts: &impl Facts, function: Bdf) -> Option<Bdf> {
    let mut requester = function;
    let mut at = function;
    // Each step moves to a bridge; a hierarchy is at most 255 buses deep.
    for _ in 0..256 {
        if at.bus == 0 {
            return Some(requester);
        }
        let bridge = facts.upstream(at.bus)?;
        if facts.express_type(at).is_some() {
            at = bridge;
            continue;
        }
        let above = match bridge.bus {
            0 => None,
            bus => Some(facts.upstream(bus)?),
        };
        let express_bridge = facts.express_type(bridge).is_some()
            || above
                .and_then(|above| facts.express_type(above))
                .is_some_and(|kind| kind != EXPRESS_PCI_BRIDGE);
        if express_bridge {
            requester = Bdf {
                bus: at.bus,
                device: 0,
                function: 0,
            };
            match above {
                Some(above) => at = above,
                None => return Some(requester),
            }
        } else {
            requester = bridge;
            at = bridge;
        }
    }
    None
}

/// The conventional x86 window holding the IOAPICs (FEC0_0000h), the HPET
/// (FED0_0000h), other chipset registers and the local APIC and interrupt
/// message range (FEE0_0000h..=FEEF_FFFFh). The memory map types it
/// reserved, and a device write into the last megabyte is an interrupt
/// request, not a memory write: no kept region may reach any of it.
pub const PLATFORM_DEVICE_MEMORY: (u64, u64) = (0xfec0_0000, 0xfeef_ffff);

/// What a function's memory BARs may decode, from their values alone
/// (`words` are the BAR dwords of its header, six for type 0 and two for
/// type 1; nothing is written to size them). A BAR is naturally aligned, so
/// one based at `B` decodes at most up to the lowest set bit of `B`: each
/// yielded `(base, last)` is that upper bound. I/O BARs, unassigned BARs and
/// a 64-bit BAR without its upper half yield nothing.
pub fn bar_extents(words: &[u32]) -> impl Iterator<Item = (u64, u64)> + '_ {
    let mut index = 0;
    core::iter::from_fn(move || {
        while index < words.len() {
            let low = words[index];
            index += 1;
            if low & 1 != 0 {
                continue;
            }
            let mut base = u64::from(low & !0xf);
            if (low >> 1) & 3 == 2 {
                let Some(high) = words.get(index) else {
                    continue;
                };
                index += 1;
                base |= u64::from(*high) << 32;
            }
            if base == 0 {
                continue;
            }
            let span = 1u64 << base.trailing_zeros();
            return Some((base, base.saturating_add(span - 1)));
        }
        None
    })
}

/// A kept region `base..=limit` would give a device an identity mapping
/// over device memory: a unit's own register window, the platform window,
/// or what the machine facts report.
fn over_device_memory(table: &Table, facts: &impl Facts, base: u64, limit: u64) -> bool {
    let overlaps = |first: u64, last: u64| first <= limit && base <= last;
    table
        .units()
        .iter()
        .any(|unit| overlaps(unit.base, unit.base.saturating_add(unit.window - 1)))
        || overlaps(PLATFORM_DEVICE_MEMORY.0, PLATFORM_DEVICE_MEMORY.1)
        || facts.device_memory(base, limit)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Via {
    /// An endpoint (or namespace) scope names the function.
    Explicit,
    /// A sub-hierarchy scope names a bridge above it.
    SubHierarchy,
    /// No scope names it; the INCLUDE_PCI_ALL unit takes the rest.
    IncludeAll,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Governing {
    pub unit: u8,
    pub via: Via,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The table has deviations; no named quirk admits any.
    Deviations,
    /// A requester scope of unit `unit` does not resolve, so what it covers
    /// is unknown.
    ScopePath {
        unit: u8,
        error: PathError,
    },
    /// Scopes of two units cover the function.
    Ambiguous,
    /// No scope covers the function and no unit is INCLUDE_PCI_ALL.
    NotCovered,
    /// The function is governed by a unit left untouched for graphics.
    GraphicsUnit,
    /// A reservation conflicts with an explicit or aliased target.
    RmrrTarget {
        region: u8,
    },
    RmrrPath {
        region: u8,
        error: PathError,
    },
    /// Functions sharing one requester identity need different reserved
    /// regions (one may need none): one domain cannot give each exactly its
    /// own ([`exact_per_requester`]).
    RmrrSharedRequester {
        region: u8,
    },
    /// A region's device reaches the units under a requester ID that is not
    /// its own (a bridge's), and that ID cannot be kept for it: it is not
    /// known, it is a target's, or another unit governs it.
    RmrrAlias {
        region: u8,
    },
    /// A region for everything below a bridge, under a unit to be enabled.
    RmrrSubHierarchy {
        region: u8,
    },
    /// A region to keep that the memory map does not show as reserved.
    RmrrNotReserved {
        region: u8,
    },
    /// More region scopes than a plan keeps.
    RegionLimit,
    TooManyTargets,
    DuplicateTarget,
    /// A region to keep overlaps device memory: a remapping unit's register
    /// window, the interrupt controller and message window, configuration
    /// space, the framebuffer or a PCI BAR. "Reserved" in the memory map
    /// does not tell these from firmware-owned RAM, and an identity mapping
    /// there hands the named device the registers that contain it.
    RmrrDeviceMemory {
        region: u8,
    },
    /// [`RegionPolicy::RefuseAny`]: the table has a reserved memory region.
    RegionsPresent,
    /// A graphics-only unit that would be left untouched is not independent
    /// of the units being activated ([`independent`]): owner ruling
    /// 2026-12-04, refuse rather than leave it.
    GraphicsDependent {
        unit: u8,
    },
    /// No unit is INCLUDE_PCI_ALL and a present function, or one of the
    /// identities its requests carry, is translated by no enabled unit and
    /// is not a display function of an untouched graphics unit
    /// ([`check_coverage`]): "every requester is blocked" would be false.
    UncoveredFunction {
        function: Bdf,
        cause: Uncovered,
    },
    /// No unit is INCLUDE_PCI_ALL and the platform describes a PCI segment
    /// other than 0, which no DMAR scope this parser keeps can name.
    UncoveredSegment {
        segment: u16,
    },
    /// The table holds a structure type this parser does not know: what it
    /// asks of the remapping hardware is unknown.
    UnknownStructure,
    /// A unit's register window reaches above the processor's physical
    /// address width ([`reachable`]).
    UnitAddress {
        unit: u8,
    },
    /// A function found bus-mastering behind a unit this plan enables is
    /// neither a target nor a kept region's: its ownership is not
    /// established, so its bus mastering is not cleared, and while the units
    /// come up one by one it could write the new tables ([`inherited`]).
    InheritedMaster {
        function: Bdf,
    },
    /// A region to keep for a function with phantom functions enabled
    /// ([`phantoms`]): its requests may arrive under identities the
    /// region's context does not cover.
    RmrrPhantom {
        region: u8,
    },
    /// A function's phantom identities include a target's: its requests
    /// could use the target's grant.
    Phantom {
        function: Bdf,
    },
}

impl Refusal {
    pub fn word(&self) -> &'static str {
        match self {
            Refusal::Deviations => "dmar-deviations",
            Refusal::ScopePath { .. } => "scope-path",
            Refusal::Ambiguous => "ambiguous-unit",
            Refusal::NotCovered => "not-covered",
            Refusal::GraphicsUnit => "graphics-unit",
            Refusal::RmrrTarget { .. } => "rmrr-target",
            Refusal::RmrrPath { .. } => "rmrr-path",
            Refusal::RmrrAlias { .. } => "rmrr-requester-alias",
            Refusal::RmrrSharedRequester { .. } => "rmrr-shared-requester",
            Refusal::RmrrSubHierarchy { .. } => "rmrr-sub-hierarchy",
            Refusal::RmrrNotReserved { .. } => "rmrr-not-reserved",
            Refusal::RegionLimit => "region-limit",
            Refusal::TooManyTargets => "too-many-targets",
            Refusal::DuplicateTarget => "duplicate-target",
            Refusal::RmrrDeviceMemory { .. } => "rmrr-over-device-memory",
            Refusal::RegionsPresent => "rmrr-present",
            Refusal::GraphicsDependent { .. } => "graphics-unit-not-independent",
            Refusal::UncoveredFunction { .. } | Refusal::UncoveredSegment { .. } => {
                "uncovered-function"
            }
            Refusal::UnknownStructure => "unknown-structure",
            Refusal::UnitAddress { .. } => "unit-beyond-cpu-address-width",
            Refusal::InheritedMaster { .. } => "inherited-bus-master",
            Refusal::RmrrPhantom { .. } => "rmrr-phantom-functions",
            Refusal::Phantom { .. } => "phantom-requester",
        }
    }
}

/// Why a function is not covered ([`check_coverage`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Uncovered {
    /// The function itself is translated by no enabled unit.
    Unit,
    /// Its requester identity after the bridges above it ([`requester_of`])
    /// is translated by no enabled unit, or the unit translating it is not
    /// the function's own.
    Alias,
    /// One of its phantom identities ([`phantoms`]) is translated by no
    /// enabled unit, or by a unit other than the function's own.
    Phantom,
    /// What lies at or below it cannot be enumerated: the walk from its bus
    /// to bus 0 is not one claiming bridge per bus with nested ranges, or
    /// its header is neither an endpoint's nor a PCI-to-PCI bridge's.
    Enumeration,
    /// It is a hot-plug capable bridge whose secondary..subordinate range is
    /// not wholly inside a sub-hierarchy scope of one enabled unit: a device
    /// added later would land outside translation.
    Hotplug(Option<(u8, u8)>),
}

impl Uncovered {
    pub fn word(&self) -> &'static str {
        match self {
            Uncovered::Unit => "no-unit",
            Uncovered::Alias => "requester-alias",
            Uncovered::Phantom => "phantom-requester",
            Uncovered::Enumeration => "not-enumerable",
            Uncovered::Hotplug(_) => "hotplug-range",
        }
    }
}

/// A refusal in line form: its word, then for an uncovered function or
/// segment what is uncovered (`uncovered-function pci=BB:DD.F cause=..`).
pub struct Line(pub Refusal);

impl core::fmt::Display for Line {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0.word())?;
        match self.0 {
            Refusal::UncoveredFunction {
                function,
                cause: Uncovered::Hotplug(range),
            } => {
                write!(
                    f,
                    " pci={:02x}:{:02x}.{} cause=hotplug-range. Whole-machine isolation unavailable. Hot-plug slot ",
                    function.bus, function.device, function.function
                )?;
                match range {
                    Some((first, last)) => write!(
                        f,
                        "buses {first:02x}-{last:02x} lack coverage for future devices."
                    ),
                    None => f.write_str("bus range is unknown."),
                }
            }
            Refusal::UncoveredFunction { function, cause } => write!(
                f,
                " pci={:02x}:{:02x}.{} cause={}",
                function.bus,
                function.device,
                function.function,
                cause.word()
            ),
            Refusal::UncoveredSegment { segment } => write!(f, " segment={segment:04x}"),
            _ => Ok(()),
        }
    }
}

/// Coverage without an INCLUDE_PCI_ALL unit (steward ruling 2026-12-04,
/// replacing the `no-include-all-unit` refusal): explicit device scopes are
/// a legitimate DMAR shape, and what "every requester is blocked" needs is
/// that every requester identity a present function can use is translated
/// by an enabled unit. Each function [`Facts::each_function`] gives on
/// segment 0 (the enumeration [`inherited`] uses, read inside this plan,
/// from which the registers are then written) must be:
///
/// - governed by an enabled unit through an endpoint scope, or through a
///   sub-hierarchy scope whose bridge's range holds its bus, resolved by
///   the parser's walk and nested bounds ([`governing`], as RMRR scopes
///   are); or
/// - a display function an untouched graphics unit names, under the
///   independence rule ([`independent`]), and nothing else such a unit
///   governs;
///
/// and its requester identity after its bridges and each phantom identity
/// must be governed by the same unit as the function. Fails closed: a
/// function whose walk to bus 0 is not established, a header this census
/// does not read, a hot-plug capable bridge whose bus range is not wholly
/// inside one enabled unit's sub-hierarchy scope, and a platform segment
/// other than 0 all refuse. With an INCLUDE_PCI_ALL unit nothing is checked
/// here: that unit takes every identity no scope names, today's rule.
///
/// Not seen by any of this: a function firmware hides from configuration
/// space (a disabled or hidden PCH function that still masters). The
/// include-all unit translated it; an explicit-scope plan does not. That
/// residual is disclosed, not closed.
fn check_coverage(table: &Table, facts: &impl Facts, units: &[UnitAction]) -> Result<(), Refusal> {
    if table.units().iter().any(|unit| unit.include_all) || cfg!(absd_mutant_vtd_uncovered_ignored)
    {
        return Ok(());
    }
    if let Some(segment) = facts.other_segment() {
        return Err(Refusal::UncoveredSegment { segment });
    }
    // The unit an identity's requests go to, when it is enabled; `None`
    // when no unit, or an untouched one, takes it.
    let enabled = |at: Bdf| match governing(table, facts, at) {
        Ok(found) if units[usize::from(found.unit)] == UnitAction::Enable => Ok(Some(found.unit)),
        Ok(_) | Err(Refusal::NotCovered) => Ok(None),
        Err(refusal) => Err(refusal),
    };
    // The graphics exception: the function is itself a display function an
    // untouched graphics unit governs. Its identities are checked by
    // `independent`, which refused the plan already if any other function
    // reaches that unit or the display's requests reach another.
    let untouched_display = |at: Bdf| {
        if cfg!(absd_mutant_vtd_graphics_covers_any) {
            return Ok(units.contains(&UnitAction::UntouchedGraphics));
        }
        Ok(facts.display(at)
            && matches!(governing(table, facts, at), Ok(found)
                if units[usize::from(found.unit)] == UnitAction::UntouchedGraphics))
    };
    let mut result = Ok(());
    facts.each_function(&mut |function| {
        if result.is_err() {
            return;
        }
        let uncovered = |cause| Err(Refusal::UncoveredFunction { function, cause });
        result = (|| {
            let walked = function.bus == 0 || crate::dmar::bus_bound(facts, function.bus).is_ok();
            if !walked || !matches!(facts.header_type(function), 0 | 1) {
                return uncovered(Uncovered::Enumeration);
            }
            let Some(requester) = requester_of(facts, function) else {
                return uncovered(Uncovered::Enumeration);
            };
            let Some(unit) = enabled(function)? else {
                if untouched_display(function)? {
                    return Ok(());
                }
                if facts.hotplug_capable(function) {
                    return uncovered(Uncovered::Hotplug(facts.bridge(function)));
                }
                return uncovered(Uncovered::Unit);
            };
            if requester != function && enabled(requester)? != Some(unit) {
                return uncovered(Uncovered::Alias);
            }
            for phantom in phantoms(facts, function) {
                if enabled(phantom)? != Some(unit) {
                    return uncovered(Uncovered::Phantom);
                }
            }
            if facts.hotplug_capable(function) && !cfg!(absd_mutant_vtd_hotplug_unchecked) {
                let Some((secondary, subordinate)) = facts.bridge(function) else {
                    return uncovered(Uncovered::Hotplug(None));
                };
                if !below_one_enabled(table, facts, units, secondary, subordinate)? {
                    return uncovered(Uncovered::Hotplug(Some((secondary, subordinate))));
                }
            }
            Ok(())
        })();
    });
    result
}

/// Whether `first..=last` lies wholly inside the bus range of one
/// sub-hierarchy scope of one enabled unit.
fn below_one_enabled(
    table: &Table,
    buses: &impl Buses,
    units: &[UnitAction],
    first: u8,
    last: u8,
) -> Result<bool, Refusal> {
    for (index, unit) in table.units().iter().enumerate() {
        if units[index] != UnitAction::Enable {
            continue;
        }
        for scope in unit.scopes.as_slice() {
            if scope.kind != ScopeKind::SubHierarchy {
                continue;
            }
            let resolved = scope.resolve(buses).map_err(|error| Refusal::ScopePath {
                unit: index as u8,
                error,
            })?;
            if resolved
                .below
                .is_some_and(|(low, high)| low <= first && first <= last && last <= high)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The unit that translates `target`'s requests: the one whose scope names
/// it, else the INCLUDE_PCI_ALL unit (8.3: that unit covers what no other
/// DRHD's scope does). Every requester scope of every unit is resolved
/// first, so a scope that cannot be walked never hides a second claim.
pub fn governing(table: &Table, buses: &impl Buses, target: Bdf) -> Result<Governing, Refusal> {
    let mut found: Option<Governing> = None;
    for (index, unit) in table.units().iter().enumerate() {
        let index = index as u8;
        for scope in unit.scopes.as_slice() {
            if !scope.kind.is_requester() {
                continue;
            }
            let resolved = scope
                .resolve(buses)
                .map_err(|error| Refusal::ScopePath { unit: index, error })?;
            if !resolved.covers(target) {
                continue;
            }
            let via = if scope.kind == ScopeKind::SubHierarchy {
                Via::SubHierarchy
            } else {
                Via::Explicit
            };
            match found {
                Some(earlier) if earlier.unit != index => return Err(Refusal::Ambiguous),
                Some(_) => {}
                None => found = Some(Governing { unit: index, via }),
            }
        }
    }
    let include_all = table
        .units()
        .iter()
        .position(|unit| unit.include_all)
        .map(|unit| Governing {
            unit: unit as u8,
            via: Via::IncludeAll,
        });
    if cfg!(absd_mutant_vtd_include_all_wins) && include_all.is_some() {
        return include_all.ok_or(Refusal::NotCovered);
    }
    found.or(include_all).ok_or(Refusal::NotCovered)
}

/// Resolves every requester scope of every unit; refuses one that does not
/// resolve, and two units whose resolved scopes overlap (one names a
/// function the other's covers, or two bridges' bus ranges intersect).
fn check_scopes(table: &Table, buses: &impl Buses) -> Result<(), Refusal> {
    let units = table.units();
    for (index, unit) in units.iter().enumerate() {
        for scope in unit.scopes.as_slice() {
            if !scope.kind.is_requester() {
                continue;
            }
            let mine = scope.resolve(buses).map_err(|error| Refusal::ScopePath {
                unit: index as u8,
                error,
            })?;
            for other in &units[..index] {
                for theirs in other.scopes.as_slice() {
                    if !theirs.kind.is_requester() {
                        continue;
                    }
                    // Resolved already, when its own unit was walked.
                    let Ok(theirs) = theirs.resolve(buses) else {
                        continue;
                    };
                    let ranges = match (mine.below, theirs.below) {
                        (Some(a), Some(b)) => a.0 <= b.1 && b.0 <= a.1,
                        _ => false,
                    };
                    if mine.covers(theirs.function) || theirs.covers(mine.function) || ranges {
                        return Err(Refusal::Ambiguous);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Whether a unit exists only for graphics: not INCLUDE_PCI_ALL, at least
/// one requester scope, and every requester scope an endpoint that is a
/// display function now. A scope naming an absent function does not count.
fn graphics_only(unit: &Unit, facts: &impl Facts) -> bool {
    if unit.include_all || cfg!(absd_mutant_vtd_graphics_enabled) {
        return false;
    }
    let mut any = false;
    for scope in unit.scopes.as_slice() {
        if !scope.kind.is_requester() {
            continue;
        }
        let display = scope.kind == ScopeKind::Endpoint
            && scope
                .resolve(facts)
                .is_ok_and(|resolved| facts.display(resolved.function));
        if !display {
            return false;
        }
        any = true;
    }
    any
}

/// Owner ruling 2026-12-04 (OQ-2): a graphics-only unit may be left
/// untouched only if it is genuinely independent of the units being
/// activated. Checked here: (a) no shared requester, each function its
/// scopes name reaches the units as itself ([`requester_of`]), not under an
/// identity another unit governs; (b) no shared reserved region, every
/// region naming one of its functions names nothing another unit governs;
/// (c) no device in the scope of both, which `check_scopes` already refuses
/// for every plan (`ambiguous-unit`). A scope that cannot be walked refuses.
fn independent(table: &Table, facts: &impl Facts, index: u8, unit: &Unit) -> Result<bool, Refusal> {
    let mine = |function: Bdf| governing(table, facts, function).map(|g| g.unit == index);
    for scope in unit.scopes.as_slice() {
        if !scope.kind.is_requester() {
            continue;
        }
        let function = scope
            .resolve(facts)
            .map_err(|error| Refusal::ScopePath { unit: index, error })?
            .function;
        match requester_of(facts, function) {
            Some(seen) if seen == function && mine(seen)? => {}
            _ => return Ok(false),
        }
        // Nothing else may arrive under the display's identity, as a
        // conventional device behind a PCI Express to PCI bridge does when
        // the display is that bus's device 0 function 0 (Codex vtd-contain
        // round 3, item 2). A function whose identity is unknown may.
        let mut alone = true;
        facts.each_function(&mut |other| {
            if other != function {
                match requester_of(facts, other) {
                    Some(seen) if seen != function => {}
                    _ => alone = false,
                }
                if phantoms(facts, other).any(|phantom| phantom == function) {
                    alone = false;
                }
            }
        });
        if !alone && !cfg!(absd_mutant_vtd_graphics_alias_unchecked) {
            return Ok(false);
        }
    }
    // A function whose phantom identities another unit governs would issue
    // requests both through this unit, untranslated, and through the other
    // (Codex vtd-contain round 4, item 1). Each identity must be governed
    // where its function is, or the two are not independent.
    let mut split = false;
    let mut failed = None;
    facts.each_function(&mut |function| {
        for phantom in phantoms(facts, function) {
            match (mine(function), mine(phantom)) {
                (Ok(a), Ok(b)) if a == b => {}
                (Ok(_), Ok(_)) => split = true,
                (Err(refusal), _) | (_, Err(refusal)) => failed = Some(refusal),
            }
        }
    });
    if let Some(refusal) = failed {
        return Err(refusal);
    }
    if split {
        return Ok(false);
    }
    for (region, rmrr) in table.rmrrs().iter().enumerate() {
        let region = region as u8;
        let mut ours = false;
        let mut theirs = false;
        for scope in rmrr.scopes.as_slice() {
            let resolved = scope
                .resolve(facts)
                .map_err(|error| Refusal::RmrrPath { region, error })?;
            if scope.kind == ScopeKind::Endpoint && mine(resolved.function)? {
                ours = true;
            } else {
                theirs = true;
            }
        }
        if ours && theirs {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitAction {
    /// Brought up with every requester blocked; targets it governs are then
    /// granted their domains.
    Enable,
    /// Departure: a graphics-only unit is not programmed or enabled. Its
    /// display function stays an uncontained bus master.
    UntouchedGraphics,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegionAction {
    /// `function` retains identity access to this validated region even
    /// when a polled console grant is added or withdrawn. `requester`
    /// is the identity its requests reach the unit with ([`requester_of`]),
    /// `function` itself unless a bridge takes them over; both get the
    /// region's context.
    Identity {
        unit: u8,
        function: Bdf,
        requester: Bdf,
    },
    /// The function is behind no unit this boot enables: nothing to map.
    Outside { function: Bdf },
}

/// What one boot does, decided before any register is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    units: [UnitAction; MAX_UNITS],
    unit_count: u8,
    targets: [(Bdf, Governing); MAX_TARGETS],
    target_count: u8,
    /// One entry per region scope, in table order: (region, action).
    regions: [(u8, RegionAction); MAX_REGION_SCOPES],
    region_count: u8,
    /// Every function an untouched graphics unit's scopes name: the
    /// exceptions the degraded isolation report names, by unit.
    untouched: [(u8, Bdf); MAX_UNTOUCHED],
    untouched_count: u8,
}

/// Display functions a plan leaves uncontained; more refuses the plan.
pub const MAX_UNTOUCHED: usize = 8;

/// Region scopes kept in a plan; a table with more is refused by limit.
pub const MAX_REGION_SCOPES: usize = MAX_RMRRS * 2;

impl Plan {
    pub fn units(&self) -> &[UnitAction] {
        &self.units[..usize::from(self.unit_count)]
    }

    pub fn targets(&self) -> &[(Bdf, Governing)] {
        &self.targets[..usize::from(self.target_count)]
    }

    pub fn regions(&self) -> &[(u8, RegionAction)] {
        &self.regions[..usize::from(self.region_count)]
    }

    /// (unit, function) for every function left uncontained by an
    /// untouched graphics unit.
    pub fn untouched(&self) -> &[(u8, Bdf)] {
        &self.untouched[..usize::from(self.untouched_count)]
    }

    /// Screen optional additions before settling inherited devices.
    /// Every supported unit has at least 15 usable IDs. Read CAP only
    /// above that minimum. This never substitutes for live admission.
    pub fn fits_domains(&self, mut cap: impl FnMut(usize) -> Option<u64>) -> bool {
        self.units().iter().enumerate().all(|(index, action)| {
            if *action != UnitAction::Enable {
                return true;
            }
            let demand = self.domains(index as u8);
            demand <= 15 || cap(index).is_some_and(|value| domain_width(value, demand).is_ok())
        })
    }

    /// DomainIDs `unit` needs: one per target it governs and one per
    /// distinct function keeping a region through it.
    pub fn domains(&self, unit: u8) -> u16 {
        let targets = self
            .targets()
            .iter()
            .filter(|(_, governing)| governing.unit == unit)
            .count();
        // One domain per requester identity: a function seen under a
        // bridge's identity shares that identity's domain.
        let kept = |action: &RegionAction| match *action {
            RegionAction::Identity {
                unit: at,
                requester,
                ..
            } if at == unit => Some(requester),
            _ => None,
        };
        let regions = self.regions();
        let keepers = regions
            .iter()
            .enumerate()
            .filter(|(index, (_, action))| {
                kept(action).is_some_and(|function| {
                    regions[..*index]
                        .iter()
                        .all(|(_, earlier)| kept(earlier) != Some(function))
                })
            })
            .count();
        (targets + keepers) as u16
    }
}

/// OQ-1, the owner's and unanswered: what a reserved memory region (RMRR)
/// does to a `dma-contain` boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegionPolicy {
    /// A function that is not a target keeps identity access to exactly its
    /// region, when the memory map types all of it reserved; a target named
    /// by a region is refused.
    KeepForNonTargets,
    /// Any region refuses the whole containment: the AMD-Vi IVMD rule. Every
    /// Intel client has regions, so this refuses every one.
    RefuseAny,
}

/// OQ-2, the owner's and unanswered: what happens to a graphics-only unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GraphicsPolicy {
    /// Not programmed, not enabled: the display stays an uncontained bus
    /// master, and the containment report says so.
    Untouched,
    /// Enabled deny-by-default like every other unit (the AMD-Vi meaning).
    DenyByDefault,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub regions: RegionPolicy,
    pub graphics: GraphicsPolicy,
}

/// The single point both owner questions are answered at. Owner ruling
/// 2026-12-04 (OWNER-QUEUE.md, closing OQ-1 and OQ-2): preserve exactly the
/// validated reserved mappings of affected devices and refuse where a
/// device's requirement or requester scope cannot be established
/// (`KeepForNonTargets`, with the alias, bridge and segment refusals); leave
/// a graphics-only unit untouched only if it is independent of the units
/// being activated ([`independent`]), and report the isolation degraded.
/// The alternatives stay host-tested.
pub const POLICY: Policy = Policy {
    regions: RegionPolicy::KeepForNonTargets,
    graphics: GraphicsPolicy::Untouched,
};

/// The plan for `targets` (none for the census boot) under [`POLICY`].
pub fn plan(table: &Table, facts: &impl Facts, targets: &[Bdf]) -> Result<Plan, Refusal> {
    plan_under(&POLICY, table, facts, targets)
}

/// The plan for `targets` under `policy`, or the first refusal.
/// All-or-nothing: a refusal means no unit is enabled for this boot.
pub fn plan_under(
    policy: &Policy,
    table: &Table,
    facts: &impl Facts,
    targets: &[Bdf],
) -> Result<Plan, Refusal> {
    build_plan(policy, table, facts, targets, None)
}

/// Only the discovered, polled console can keep its own validated USB
/// reservation alongside a temporary driver grant. Explicit words and
/// every other target retain the ordinary RMRR refusal.
pub fn console_plan(
    table: &Table,
    facts: &impl Facts,
    targets: &[Bdf],
    keyboard: Bdf,
) -> Result<Plan, Refusal> {
    build_plan(&POLICY, table, facts, targets, Some(keyboard))
}

fn build_plan(
    policy: &Policy,
    table: &Table,
    facts: &impl Facts,
    targets: &[Bdf],
    keyboard: Option<Bdf>,
) -> Result<Plan, Refusal> {
    if policy.regions == RegionPolicy::RefuseAny && !table.rmrrs().is_empty() {
        return Err(Refusal::RegionsPresent);
    }
    if !table.deviations().is_empty() && !cfg!(absd_mutant_vtd_deviations_ignored) {
        return Err(Refusal::Deviations);
    }
    if table.skipped.unknown != 0 && !cfg!(absd_mutant_vtd_unknown_structure_planned) {
        return Err(Refusal::UnknownStructure);
    }
    // Every requester scope of every unit resolves, and no two units claim
    // overlapping requesters, before any plan, the census included: which
    // unit translates which requester must be known for the whole machine,
    // not only for the functions a target or a region happens to ask about.
    if !cfg!(absd_mutant_vtd_scopes_checked_lazily) {
        check_scopes(table, facts)?;
    }
    // Every unit's window is mapped by some boot (census, observer or this
    // plan's), so every one is checked, enabled or not.
    for (index, unit) in table.units().iter().enumerate() {
        if !reachable(unit.base, unit.window, facts.physical_bits()) {
            return Err(Refusal::UnitAddress { unit: index as u8 });
        }
    }
    if targets.len() > MAX_TARGETS {
        return Err(Refusal::TooManyTargets);
    }
    let mut plan = Plan {
        units: [UnitAction::Enable; MAX_UNITS],
        unit_count: table.units().len() as u8,
        targets: [(
            Bdf {
                bus: 0,
                device: 0,
                function: 0,
            },
            Governing {
                unit: 0,
                via: Via::IncludeAll,
            },
        ); MAX_TARGETS],
        target_count: 0,
        regions: [(
            0,
            RegionAction::Outside {
                function: Bdf {
                    bus: 0,
                    device: 0,
                    function: 0,
                },
            },
        ); MAX_REGION_SCOPES],
        region_count: 0,
        untouched: [(
            0,
            Bdf {
                bus: 0,
                device: 0,
                function: 0,
            },
        ); MAX_UNTOUCHED],
        untouched_count: 0,
    };
    for (index, unit) in table.units().iter().enumerate() {
        if policy.graphics == GraphicsPolicy::Untouched && graphics_only(unit, facts) {
            plan.units[index] = UnitAction::UntouchedGraphics;
        }
    }
    // Coverage, from the facts this plan is built from and before any
    // register is written: with an INCLUDE_PCI_ALL unit every requester
    // identity is governed by some unit (that one is never left untouched),
    // so the only requesters this plan does not block are the display
    // functions of an untouched graphics unit, which the report names.
    // Without one, [`check_coverage`] shows the same of the explicit scopes
    // or refuses, naming the first function it cannot show it for. It runs
    // before the independence check, which walks the same functions and
    // would refuse an uncovered one under the graphics unit's name.
    check_coverage(table, facts, plan.units())?;
    for (index, unit) in table.units().iter().enumerate() {
        if plan.units[index] == UnitAction::UntouchedGraphics
            && !independent(table, facts, index as u8, unit)?
            && !cfg!(absd_mutant_vtd_graphics_dependence_ignored)
        {
            return Err(Refusal::GraphicsDependent { unit: index as u8 });
        }
        if plan.units[index] == UnitAction::UntouchedGraphics {
            for scope in unit.scopes.as_slice() {
                if !scope.kind.is_requester() {
                    continue;
                }
                let function = scope
                    .resolve(facts)
                    .map_err(|error| Refusal::ScopePath {
                        unit: index as u8,
                        error,
                    })?
                    .function;
                let slot = plan
                    .untouched
                    .get_mut(usize::from(plan.untouched_count))
                    .ok_or(Refusal::GraphicsDependent { unit: index as u8 })?;
                *slot = (index as u8, function);
                plan.untouched_count += 1;
            }
        }
    }
    for (index, &target) in targets.iter().enumerate() {
        if targets[..index].contains(&target) {
            return Err(Refusal::DuplicateTarget);
        }
        let governing = governing(table, facts, target)?;
        if plan.units[usize::from(governing.unit)] == UnitAction::UntouchedGraphics {
            return Err(Refusal::GraphicsUnit);
        }
        // Another function's phantom identity would reach the target's
        // grant (the target's own phantoms refuse in `scope::admit`).
        let mut alias = None;
        facts.each_function(&mut |other| {
            if other != target && phantoms(facts, other).any(|phantom| phantom == target) {
                alias = Some(other);
            }
        });
        if let Some(function) = alias {
            return Err(Refusal::Phantom { function });
        }
        plan.targets[index] = (target, governing);
        plan.target_count += 1;
    }
    for (region, rmrr) in table.rmrrs().iter().enumerate() {
        let region = region as u8;
        for scope in rmrr.scopes.as_slice() {
            let resolved = scope
                .resolve(facts)
                .map_err(|error| Refusal::RmrrPath { region, error })?;
            let function = resolved.function;
            if targets.iter().any(|target| resolved.covers(*target))
                && !cfg!(absd_mutant_vtd_rmrr_target_mapped)
            {
                if Some(function) != keyboard
                    || scope.kind != ScopeKind::Endpoint
                    || requester_of(facts, function) != Some(function)
                {
                    return Err(Refusal::RmrrTarget { region });
                }
                // Even a requester with identical reservation requirements
                // must not gain access to keyboard buffers.
                let mut shared = false;
                facts.each_function(&mut |other| {
                    shared |= other != function && requester_of(facts, other) == Some(function);
                });
                if shared {
                    return Err(Refusal::RmrrSharedRequester { region });
                }
            }
            // A region for a bridge's whole sub-hierarchy: what is below the
            // bridge is not a bounded list, and an enabled unit (the
            // INCLUDE_PCI_ALL one, or another whose scope names it, as
            // coverage requires) governs whatever below it no other unit
            // names, whatever governs the bridge itself. So the bridge's
            // own unit decides nothing: such a region is refused while any
            // unit is enabled, never `Outside`, or the region would be lost
            // for a device an enabled unit translates (Codex vtd-117 #3).
            // (The round-1 case, a bridge named by an endpoint scope of a
            // unit left untouched, no longer resolves: dmar.rs refuses an
            // endpoint scope that ends at a bridge.)
            if scope.kind == ScopeKind::SubHierarchy && plan.units().contains(&UnitAction::Enable) {
                return Err(Refusal::RmrrSubHierarchy { region });
            }
            // The identity the unit sees: a conventional device behind a
            // bridge is seen as the bridge, and a context for its own BDF
            // alone would keep nothing (Codex vtd-contain round 2, item 1).
            let requester = if cfg!(absd_mutant_vtd_rmrr_alias_ignored) {
                Some(function)
            } else {
                requester_of(facts, function)
            }
            .ok_or(Refusal::RmrrAlias { region })?;
            let governed = |at: Bdf| match governing(table, facts, at) {
                Ok(found) if plan.units[usize::from(found.unit)] == UnitAction::Enable => {
                    Ok(Some(found.unit))
                }
                Ok(_) | Err(Refusal::NotCovered) => Ok(None),
                Err(refusal) => Err(refusal),
            };
            let enabled = governed(function)?;
            if requester != function {
                // Every function below the bridge shares the identity: a
                // target among them would share the region's domain.
                if targets.iter().any(|&target| {
                    target == requester || requester_of(facts, target) == Some(requester)
                }) {
                    return Err(Refusal::RmrrTarget { region });
                }
                if governed(requester)? != enabled {
                    return Err(Refusal::RmrrAlias { region });
                }
            }
            let action = match enabled {
                None => RegionAction::Outside { function },
                Some(_) if scope.kind == ScopeKind::SubHierarchy => {
                    return Err(Refusal::RmrrSubHierarchy { region });
                }
                Some(unit) => {
                    // The region's context goes to one identity; requests
                    // under a phantom one would be blocked, and a context
                    // for each is not built (round 4, item 1).
                    if phantoms(facts, function).next().is_some() {
                        return Err(Refusal::RmrrPhantom { region });
                    }
                    if !facts.reserved(rmrr.base, rmrr.limit)
                        && !cfg!(absd_mutant_vtd_rmrr_any_memory)
                    {
                        return Err(Refusal::RmrrNotReserved { region });
                    }
                    if over_device_memory(table, facts, rmrr.base, rmrr.limit)
                        && !cfg!(absd_mutant_vtd_rmrr_device_memory)
                    {
                        return Err(Refusal::RmrrDeviceMemory { region });
                    }
                    RegionAction::Identity {
                        unit,
                        function,
                        requester,
                    }
                }
            };
            // No region is discarded. Every scope of every region ends here
            // as one row of the plan, Identity or Outside, or the plan was
            // refused above: that firmware handed the machine over does not
            // show a region is no longer needed (owner, 2026-12-03), so
            // nothing below this line may skip one.
            if cfg!(absd_mutant_vtd_rmrr_dropped) && matches!(action, RegionAction::Identity { .. })
            {
                continue;
            }
            // The parser keeps up to MAX_RMRRS regions of MAX_SCOPES scopes;
            // a plan keeps fewer, and refuses rather than drop one.
            let slot = plan
                .regions
                .get_mut(usize::from(plan.region_count))
                .ok_or(Refusal::RegionLimit)?;
            *slot = (region, action);
            plan.region_count += 1;
        }
    }
    exact_per_requester(&plan, facts)?;
    Ok(plan)
}

/// What a function found bus-mastering (an inherited master, `dma.rs`) gets
/// before any table is prepared or unit enabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Inherited {
    /// Behind a unit this boot leaves untouched: not translated before or
    /// after. Left on, and reported.
    Untouched,
    /// A display function behind a unit this boot enables, neither a target
    /// nor sharing a requester identity with one, and keeping no region:
    /// left as found (Bus Master Enable untouched) and given no context, so
    /// the unit blocks its DMA from enable on (`display=blocked`), as the
    /// AMD-Vi operator does with every display. Scanout a firmware console
    /// fetches from memory stops then.
    DisplayBlocked,
    /// No context for this requester's DMA after translation is enabled.
    /// BME remains as found. No claim is made about pre-enable traffic.
    Blocked,
}

/// Naming is not custody. Refuse a master that could reach a grant,
/// including a kept region. An independent requester gets no context
/// (Intel VT-d rev 5.0 §§9.1–9.2). Never clear BME without a stop.
pub fn inherited(
    plan: &Plan,
    table: &Table,
    facts: &impl Facts,
    function: Bdf,
) -> Result<Inherited, Refusal> {
    let target = plan.targets().iter().any(|(target, _)| *target == function);
    if target && cfg!(absd_mutant_vtd_named_inherited_quiesced) {
        return Ok(Inherited::Untouched);
    }
    // A target, or a display (below) that shares a requester with one,
    // refuses before its unit is asked about, as before the display rule.
    if target && !cfg!(absd_mutant_vtd_display_with_target) {
        return Err(Refusal::InheritedMaster { function });
    }
    let requester = requester_of(facts, function);
    let kept = plan.regions().iter().any(|(_, action)| match *action {
        RegionAction::Identity {
            function: kept,
            requester: seen,
            ..
        } => kept == function || Some(seen) == requester,
        RegionAction::Outside { .. } => false,
    });
    let governed = governing(table, facts, function)?;
    if plan.units()[usize::from(governed.unit)] != UnitAction::Enable {
        return Ok(Inherited::Untouched);
    }
    // One hardware policy with AMD-Vi (coordinator ruling 2026-12-04): a
    // firmware-left display master behind an enabled unit is blocked by
    // that unit, not refused. Not when it is a target, keeps a region, or
    // shares a requester identity with a target (its own, or a phantom
    // one, either way; an unknown identity may be a target's): the
    // target's grant would then reach it. Mutants: every display refused;
    // the display exception taken whatever it shares with a target.
    let shares = |target: Bdf| {
        let theirs = requester_of(facts, target);
        theirs.is_none()
            || requester.is_none()
            || theirs == requester
            || phantoms(facts, function).any(|p| p == target || Some(p) == theirs)
            || phantoms(facts, target).any(|p| p == function || Some(p) == requester)
    };
    let with_target = target
        || kept
        || requester.is_none()
        || plan.targets().iter().any(|&(target, _)| shares(target))
        || plan.regions().iter().any(|(_, action)| {
            matches!(*action,
            RegionAction::Identity { function, .. } if shares(function))
        });
    if facts.display(function)
        && (!with_target || cfg!(absd_mutant_vtd_display_with_target))
        && !cfg!(absd_mutant_vtd_display_refused)
    {
        return Ok(Inherited::DisplayBlocked);
    }
    if !with_target && !facts.display(function) {
        return Ok(Inherited::Blocked);
    }
    if target {
        return Err(Refusal::InheritedMaster { function });
    }
    // Codex vtd-contain r4 #2: a reserved region bounds its master only
    // once the unit translates; while the tables are built the master's
    // writes are untranslated and nothing bounds them. A master that keeps
    // a region behind a unit this boot enables is refused like any other
    // (before: admitted as `KeptRegion`, HOLES H29). Mutant: admitted.
    if kept && cfg!(absd_mutant_vtd_rmrr_master_admitted) {
        return Ok(Inherited::Untouched);
    }
    if cfg!(absd_mutant_vtd_inherited_master_admitted) {
        return Ok(Inherited::Untouched);
    }
    Err(Refusal::InheritedMaster { function })
}

/// A unit's registers as read, before anything is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Live {
    pub version: u32,
    pub cap: u64,
    pub ecap: u64,
    /// Global Status.
    pub status: u32,
    /// Protected Memory Enable; read only when CAP reports PLMR or PHMR,
    /// else zero.
    pub protected: u32,
}

pub const CAP_RWBF: u64 = 1 << 4;
pub const CAP_PLMR: u64 = 1 << 5;
pub const CAP_PHMR: u64 = 1 << 6;
pub const CAP_CM: u64 = 1 << 7;
pub const CAP_SAGAW_39: u64 = 1 << 9;
pub const CAP_SAGAW_48: u64 = 1 << 10;
pub const CAP_DWD: u64 = 1 << 54;
pub const CAP_DRD: u64 = 1 << 55;
/// Extended capability: the unit's accesses to its root, context and
/// second-level tables snoop the processor caches (FreeBSD intel_reg.h:178,
/// DMAR_ECAP_C). Clear: they read RAM, and every table write must be written
/// back before the unit may look ([`unit::Visible`](super::unit::Visible)).
pub const ECAP_C: u64 = 1;
/// Extended capability: the unit offers queued invalidation.
pub const ECAP_QI: u64 = 1 << 1;
pub const STATUS_TES: u32 = 1 << 31;
pub const STATUS_RTPS: u32 = 1 << 30;
pub const STATUS_QIES: u32 = 1 << 26;
pub const STATUS_IRES: u32 = 1 << 25;
/// GSTS.AFLS: advanced fault logging is enabled.
pub const STATUS_AFLS: u32 = 1 << 28;
pub const PROTECTED_PRS: u32 = 1;
/// PMEN.EPM: protected memory regions are requested enabled.
pub const PROTECTED_EPM: u32 = 1 << 31;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitRefusal {
    /// The version register reads zero or all ones: nothing answers.
    Absent,
    /// Translation is on: unknown tables, possibly live translations. Not
    /// taken over (as AMD-Vi `iommu-already-enabled`).
    TranslationActive,
    /// Firmware left queued invalidation on: the register-based interface
    /// this backend uses is then not available.
    QueuedInvalidationActive,
    /// Firmware left interrupt remapping on: enabling translation beside it
    /// is outside this backend, which claims nothing about interrupts.
    InterruptRemappingActive,
    /// A protected memory region is enabled.
    ProtectedMemoryActive,
    /// Firmware left advanced fault logging on: faults would go to a log
    /// this backend does not read (it polls the primary fault records only),
    /// and every Global Command write would carry the enable onward.
    AdvancedFaultLogActive,
    /// Neither 3-level (39-bit) nor 4-level (48-bit) second-level tables.
    AddressWidth,
    /// All 16 domain bits claimed where the context entry cannot hold more,
    /// or too few domains for the targets and kept regions.
    DomainWidth,
    /// The fault or invalidation registers lie outside the declared
    /// register window, or over the fixed registers.
    RegisterRange,
    RegisterOverlap,
    /// CAP.RWBF: the unit needs its write buffer flushed before every
    /// invalidation. Which way the flush status reads when the flush is
    /// done is not established (this code's first reading and the BSD
    /// reference wait for opposite values, and neither was checked against
    /// the Intel document), and a flush that returns early leaves stale
    /// entries cached. Refused until that is settled; nothing is guessed.
    WriteBuffer,
    /// The unit does not snoop its table walks (ECAP.C clear) and the
    /// processor cannot write a cache line back (no CLFLUSH, CPUID.01H:EDX
    /// bit 19): a table write might never reach what the unit reads.
    NoWriteBack,
}

impl UnitRefusal {
    pub fn word(&self) -> &'static str {
        match self {
            UnitRefusal::Absent => "unit-absent",
            UnitRefusal::TranslationActive => "translation-already-enabled",
            UnitRefusal::QueuedInvalidationActive => "queued-invalidation-enabled",
            UnitRefusal::InterruptRemappingActive => "interrupt-remapping-enabled",
            UnitRefusal::ProtectedMemoryActive => "protected-memory-enabled",
            UnitRefusal::AdvancedFaultLogActive => "advanced-fault-log-enabled",
            UnitRefusal::AddressWidth => "address-width",
            UnitRefusal::DomainWidth => "domain-width",
            UnitRefusal::RegisterRange => "register-range",
            UnitRefusal::RegisterOverlap => "register-overlap",
            UnitRefusal::WriteBuffer => "write-buffer-flush-unverified",
            UnitRefusal::NoWriteBack => "cpu-cannot-write-back",
        }
    }
}

/// What the register sequence and the table encoders need from one unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnitCaps {
    /// Host address width, from the DMAR.
    pub haw: u8,
    /// Second-level table levels used: 4 when the unit supports them, else 3.
    pub levels: u8,
    /// The unit offers queued invalidation, which is then the one used.
    pub qi: bool,
    /// Maximum guest address width: an IOVA must be below 2^mgaw.
    pub mgaw: u8,
    pub domain_bits: u8,
    /// IOTLB Invalidate register; the address register is eight bytes below.
    pub iotlb_offset: u64,
    pub fault_offset: u64,
    pub fault_records: u16,
    /// Caching mode: not-present entries may be cached and DID 0 is reserved.
    pub cm: bool,
    pub drd: bool,
    pub dwd: bool,
    /// ECAP.C: table walks snoop the processor caches.
    pub coherent: bool,
}

impl UnitCaps {
    /// The first IOVA or physical address a mapping may not reach.
    pub fn iova_limit(&self) -> u64 {
        1u64 << self.mgaw.min(if self.levels == 3 { 39 } else { 48 })
    }
}

fn domain_width(cap: u64, domains: u16) -> Result<u8, UnitRefusal> {
    let nd = (cap & 7) as u8;
    let domain_bits = 4 + nd * 2;
    // ND = 7 would be 18 bits; the context entry's DID field holds 16.
    if nd == 7 || u32::from(domains) >= (1u32 << domain_bits) {
        return Err(UnitRefusal::DomainWidth);
    }
    Ok(domain_bits)
}

/// Whether a unit as found can be brought up by this backend, needing
/// `domains` DomainIDs beside the reserved zero. Reads only.
pub fn admit_unit(
    live: &Live,
    haw: u8,
    window: u64,
    domains: u16,
) -> Result<UnitCaps, UnitRefusal> {
    if live.version == 0 || live.version == u32::MAX || live.cap == u64::MAX {
        return Err(UnitRefusal::Absent);
    }
    if live.status & STATUS_TES != 0 && !cfg!(absd_mutant_vtd_takeover) {
        return Err(UnitRefusal::TranslationActive);
    }
    if live.status & STATUS_QIES != 0 && !cfg!(absd_mutant_vtd_found_queue_admitted) {
        return Err(UnitRefusal::QueuedInvalidationActive);
    }
    if live.status & STATUS_IRES != 0 && !cfg!(absd_mutant_vtd_found_remapping_admitted) {
        return Err(UnitRefusal::InterruptRemappingActive);
    }
    if live.status & STATUS_AFLS != 0 && !cfg!(absd_mutant_vtd_afl_admitted) {
        return Err(UnitRefusal::AdvancedFaultLogActive);
    }
    // The BSD reference tests EPM and turns the regions off. This refuses
    // on either bit: whoever enabled them (a measured launch) decided what
    // DMA may not reach, and undoing that is not this code's to choose.
    if live.cap & (CAP_PLMR | CAP_PHMR) != 0
        && live.protected & (PROTECTED_PRS | PROTECTED_EPM) != 0
        && !cfg!(absd_mutant_vtd_protected_memory_ignored)
    {
        return Err(UnitRefusal::ProtectedMemoryActive);
    }
    if live.cap & CAP_RWBF != 0 && !cfg!(absd_mutant_vtd_rwbf_admitted) {
        return Err(UnitRefusal::WriteBuffer);
    }
    // Four levels where offered: what client units offer alone, so the one
    // emulated shape that offers both (q35 `aw-bits=48`) runs the same path.
    let levels = if live.cap & CAP_SAGAW_48 != 0 && !cfg!(absd_mutant_vtd_three_level_only) {
        4
    } else if live.cap & CAP_SAGAW_39 != 0 {
        3
    } else {
        return Err(UnitRefusal::AddressWidth);
    };
    let domain_bits = domain_width(live.cap, domains)?;
    let iotlb_base = ((live.ecap >> 8) & 0x3ff) * 16;
    let fault_offset = ((live.cap >> 24) & 0x3ff) * 16;
    let fault_records = (((live.cap >> 40) & 255) + 1) as u16;
    let iotlb_end = iotlb_base + 16;
    let fault_end = fault_offset + u64::from(fault_records) * 16;
    // The fixed registers this backend writes end below 0x68 (PMEN + 4);
    // 0xf0 keeps the variable blocks clear of the whole architectural set
    // the closed q35 profile also assumes.
    if (iotlb_base < 0xf0 || fault_offset < 0xf0 || iotlb_end > window || fault_end > window)
        && !cfg!(absd_mutant_vtd_register_range_unchecked)
    {
        return Err(UnitRefusal::RegisterRange);
    }
    if iotlb_base < fault_end && fault_offset < iotlb_end {
        return Err(UnitRefusal::RegisterOverlap);
    }
    Ok(UnitCaps {
        haw,
        levels,
        qi: live.ecap & ECAP_QI != 0,
        mgaw: (((live.cap >> 16) & 63) + 1) as u8,
        domain_bits,
        iotlb_offset: iotlb_base + 8,
        fault_offset,
        fault_records,
        cm: live.cap & CAP_CM != 0,
        drd: live.cap & CAP_DRD != 0,
        dwd: live.cap & CAP_DWD != 0,
        coherent: live.ecap & ECAP_C != 0,
    })
}

/// Which remapping backend a `dma-contain=` boot uses, from the ACPI tables
/// the root lists. Both or neither select nothing: the operator's existing
/// refusal (`unit=refused`, arms refused under `Enforced`) stands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    AmdVi,
    Vtd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendRefusal {
    Neither,
    Both,
}

impl BackendRefusal {
    pub fn word(&self) -> &'static str {
        match self {
            BackendRefusal::Neither => "no-ivrs-or-dmar",
            BackendRefusal::Both => "ivrs-and-dmar",
        }
    }
}

pub fn backend(ivrs: bool, dmar: bool) -> Result<Backend, BackendRefusal> {
    match (ivrs, dmar) {
        (true, false) => Ok(Backend::AmdVi),
        (false, true) => Ok(Backend::Vtd),
        (false, false) => Err(BackendRefusal::Neither),
        (true, true) if cfg!(absd_mutant_vtd_backend_both) => Ok(Backend::Vtd),
        (true, true) => Err(BackendRefusal::Both),
    }
}

/// Which operator a `dma-contain=` boot enters (src/contain.rs), from the
/// tables the root lists (`None`: the root could not be read).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    /// The AMD-Vi operator, with the same arguments as before VT-d existed;
    /// it refuses a missing or unreadable IVRS itself.
    AmdVi,
    /// The VT-d operator. `both`: the root lists an IVRS and a DMAR, and the
    /// VT-d operator prints the refusal (`ivrs-and-dmar`) and writes no
    /// register of either kind of unit.
    Vtd { both: bool },
}

pub fn route(tables: Option<Result<Backend, BackendRefusal>>) -> Route {
    match tables {
        Some(Ok(Backend::Vtd)) => Route::Vtd { both: false },
        Some(Err(BackendRefusal::Both)) if !cfg!(absd_mutant_vtd_both_routed_amd) => {
            Route::Vtd { both: true }
        }
        _ => Route::AmdVi,
    }
}

/// Whether every byte of `base..=limit` lies in rows of the boot memory map
/// typed reserved (`reserved` true), and none in a row of another type.
/// `rows` yields the map's (base, length, reserved) rows each time it is
/// called; they may be unordered. A gap the map does not describe is not
/// reserved.
pub fn reserved_in<I: Iterator<Item = (u64, u64, bool)>>(
    rows: impl Fn() -> I,
    base: u64,
    limit: u64,
) -> bool {
    if limit < base {
        return false;
    }
    let touches = |(start, length, _): &(u64, u64, bool)| {
        *length != 0 && *start <= limit && base <= start.saturating_add(length - 1)
    };
    if rows().any(|row| touches(&row) && !row.2) {
        return false;
    }
    let mut cursor = base;
    // Each pass moves the cursor past one row, so the row count bounds it.
    for _ in 0..rows().count() {
        let Some((start, length, _)) =
            rows().find(|row| touches(row) && row.0 <= cursor && cursor - row.0 < row.1)
        else {
            return false;
        };
        let last = start.saturating_add(length - 1);
        if last >= limit {
            return true;
        }
        cursor = last + 1;
    }
    false
}

#[cfg(test)]
mod tests;
