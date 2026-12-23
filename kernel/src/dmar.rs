//! Intel VT-d discovery: the ACPI DMAR table, parsed and checked against the
//! Intel Virtualization Technology for Directed I/O Architecture
//! Specification, D51397-016 revision 4.1, chapter 8 (8.1 DMAR header, 8.2
//! remapping structure types, 8.3 DRHD, 8.3.1 device scope, 8.4 RMRR,
//! 8.5 ATSR, 8.6 RHSA, 8.7 ANDD, 8.8 SATC). No QEMU or Linux implementation
//! is incorporated.
//!
//! Pure: the caller hands in the bytes `acpi::read_table` validated, and
//! everything here runs in host tests. Nothing is programmed, and no outcome
//! of [`parse`] is permission to program anything. The closed q35/EDU boot
//! (`vtd-enforce-test`, #117) keeps its own narrower parser in src/vtd.rs;
//! this module does not replace it or widen its claim.
//!
//! ## Two layers, as in src/ivrs.rs
//!
//! **Refused** (`Err`): the table cannot be relied on structurally, or it is
//! outside what is kept. Each refusal is [`Class::Malformed`] (breaks a
//! stated rule) or [`Class::Unsupported`] (valid, but more than this parser
//! keeps or a shape it will not choose a meaning for).
//!
//! **Not refused** (`Ok`): structurally valid. Nonzero reserved fields and
//! structures out of numerical order are [`Deviation`]s: recorded with the
//! byte offset, never silently ignored and never cleared. Whether a table
//! with deviations may be used is the consumer's decision
//! (`vtd::select`), not the parser's.
//!
//! ## What is kept
//!
//! - Header: signature, length, checksum, revision 1, host address width
//!   (32..=52 bits; the byte holds width minus one), flags (bits 2:0
//!   carried; bits 7:3 a deviation), reserved bytes 38..48 (a deviation).
//! - Every DRHD (type 0): flags (INCLUDE_PCI_ALL consumed; bits 7:1 a
//!   deviation), size (bits 3:0 give 2^N 4 KiB register pages; bits 7:4 a
//!   deviation), segment (0 only), register base, device scopes.
//! - Every RMRR (type 1): segment (0 only), base and inclusive limit, device
//!   scopes (at least one; PCI endpoint or sub-hierarchy only).
//! - Device scopes: type 1 endpoint, 2 sub-hierarchy, 3 IOAPIC, 4 HPET,
//!   5 ACPI namespace device; start bus and a path of 1..=[`MAX_PATH`]
//!   (device, function) hops. A path is resolved to a function only by
//!   [`Scope::resolve`], through the caller's bridge reader.
//! - ATSR, RHSA, ANDD, SATC and SIDP (types 2..=6) are bounded but not
//!   used: each must be at least its fixed part (8, 20, 9, 8 and 8 bytes, as
//!   ACPICA's actbl1.h lays them out, an ANDD with at least one name byte),
//!   and the device scopes after an ATSR's, SATC's or SIDP's fixed part
//!   must be whole scopes inside the structure; then they are counted. A
//!   later type is skipped by its length and counted as unknown, and
//!   `vtd::select` refuses to plan over it.
//!
//! Rules across structures: at least one DRHD; no two DRHDs with the same
//! base or overlapping register windows; at most one INCLUDE_PCI_ALL unit,
//! and it is the last DRHD (8.3); an INCLUDE_PCI_ALL unit lists only IOAPIC
//! and HPET scopes; no PCI path, IOAPIC or HPET named by two DRHDs.

pub const HEADER_BYTES: usize = 48;
pub const MAX_UNITS: usize = 8;
pub const MAX_RMRRS: usize = 8;
/// Device scopes kept per DRHD or RMRR.
pub const MAX_SCOPES: usize = 16;
/// Path hops kept per device scope: the start function and up to three
/// functions below bridges.
pub const MAX_PATH: usize = 4;
/// Deviations kept. A table with more is refused, so a returned list is
/// always complete.
pub const MAX_DEVIATIONS: usize = 16;

pub const DRHD_INCLUDE_PCI_ALL: u8 = 1;

const TYPE_DRHD: u16 = 0;
const TYPE_RMRR: u16 = 1;
const DRHD_HEADER: usize = 16;
const RMRR_HEADER: usize = 24;
const SCOPE_HEADER: usize = 6;

/// The fixed part of a structure type this parser bounds but does not use,
/// and whether device scopes follow it (actbl1.h: ACPI_DMAR_ATSR, _RHSA,
/// _ANDD, _SATC, _SIDP). An ANDD must hold at least one name byte.
fn other_fixed(kind: u16) -> Option<(usize, bool)> {
    match kind {
        2 | 5 | 6 => Some((8, true)),
        3 => Some((20, false)),
        4 => Some((9, false)),
        _ => None,
    }
}

/// Device scopes that are bounded but not kept: each at least a header and
/// one hop, of whole hops, inside `body`.
fn walk_scopes(body: &[u8], at: usize) -> Result<(), Error> {
    let mut offset = 0;
    while offset < body.len() {
        let rest = &body[offset..];
        let length = rest.get(1).map_or(0, |length| usize::from(*length));
        if rest.len() < SCOPE_HEADER
            || length < SCOPE_HEADER + 2
            || length & 1 != 0
            || length > rest.len()
        {
            return Err(Error::ScopeLength {
                offset: at + offset,
            });
        }
        offset += length;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    Malformed,
    Unsupported,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::Malformed => "malformed",
            Class::Unsupported => "unsupported",
        }
    }
}

/// Why a table is refused. `offset` is the byte offset in the table of the
/// structure or scope at fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Shorter than the header, or the length field is not the byte count.
    Length,
    Signature,
    Revision(u8),
    Checksum,
    /// Host address width outside 32..=52 bits.
    AddressWidth(u8),
    /// Fewer than four bytes remain for a structure header.
    StructureHeader {
        offset: usize,
    },
    /// A structure length of zero, below its type's fixed part, or past the
    /// end of the table.
    StructureLength {
        offset: usize,
        kind: u16,
    },
    UnitLimit {
        offset: usize,
    },
    RmrrLimit {
        offset: usize,
    },
    ScopeLimit {
        offset: usize,
    },
    PathLimit {
        offset: usize,
    },
    Segment {
        offset: usize,
        segment: u16,
    },
    /// Base zero, not 4 KiB aligned, or the register window leaves the host
    /// address width.
    RegisterBase {
        offset: usize,
    },
    DuplicateUnit {
        offset: usize,
    },
    OverlappingUnits {
        offset: usize,
    },
    /// A DRHD after the INCLUDE_PCI_ALL one, or a second INCLUDE_PCI_ALL.
    IncludeAllNotLast {
        offset: usize,
    },
    /// An INCLUDE_PCI_ALL unit naming a PCI or namespace scope.
    IncludeAllScope {
        offset: usize,
    },
    /// A scope length below eight, odd, or past the end of its structure.
    ScopeLength {
        offset: usize,
    },
    ScopeType {
        offset: usize,
        kind: u8,
    },
    /// A path hop with device above 31 or function above 7.
    ScopeAddress {
        offset: usize,
    },
    /// A scope type its structure cannot carry (IOAPIC or HPET in an RMRR).
    ScopeNotAllowed {
        offset: usize,
        kind: u8,
    },
    DuplicateScope {
        offset: usize,
    },
    /// Base or limit misaligned, limit not above base, or past the host
    /// address width.
    RmrrRange {
        offset: usize,
    },
    RmrrNoScope {
        offset: usize,
    },
    MissingUnit,
    DeviationLimit,
}

impl Error {
    pub fn class(&self) -> Class {
        match self {
            Error::Revision(_)
            | Error::UnitLimit { .. }
            | Error::RmrrLimit { .. }
            | Error::ScopeLimit { .. }
            | Error::PathLimit { .. }
            | Error::Segment { .. }
            | Error::DeviationLimit => Class::Unsupported,
            _ => Class::Malformed,
        }
    }

    pub fn word(&self) -> &'static str {
        match self {
            Error::Length => "length",
            Error::Signature => "signature",
            Error::Revision(_) => "revision",
            Error::Checksum => "checksum",
            Error::AddressWidth(_) => "address-width",
            Error::StructureHeader { .. } => "structure-header",
            Error::StructureLength { .. } => "structure-length",
            Error::UnitLimit { .. } => "unit-limit",
            Error::RmrrLimit { .. } => "rmrr-limit",
            Error::ScopeLimit { .. } => "scope-limit",
            Error::PathLimit { .. } => "path-limit",
            Error::Segment { .. } => "segment",
            Error::RegisterBase { .. } => "register-base",
            Error::DuplicateUnit { .. } => "duplicate-unit",
            Error::OverlappingUnits { .. } => "overlapping-units",
            Error::IncludeAllNotLast { .. } => "include-all-not-last",
            Error::IncludeAllScope { .. } => "include-all-scope",
            Error::ScopeLength { .. } => "scope-length",
            Error::ScopeType { .. } => "scope-type",
            Error::ScopeAddress { .. } => "scope-address",
            Error::ScopeNotAllowed { .. } => "scope-not-allowed",
            Error::DuplicateScope { .. } => "duplicate-scope",
            Error::RmrrRange { .. } => "rmrr-range",
            Error::RmrrNoScope { .. } => "rmrr-no-scope",
            Error::MissingUnit => "missing-unit",
            Error::DeviationLimit => "deviation-limit",
        }
    }
}

/// A field that breaks a "reserved, must be zero" or ordering rule without
/// making the structure unreadable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Field {
    HeaderFlags,
    HeaderReserved,
    DrhdFlags,
    DrhdSize,
    RmrrReserved,
    ScopeReserved,
    /// A nonzero enumeration ID on a PCI endpoint or sub-hierarchy scope.
    ScopeEnumerationId,
    /// A structure type lower than one before it (8.2: numerical order).
    StructureOrder,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deviation {
    pub offset: usize,
    pub field: Field,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bdf {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeKind {
    Endpoint,
    SubHierarchy,
    IoApic,
    Hpet,
    Namespace,
}

impl ScopeKind {
    /// Whether the scope names a PCI requester (a DMA source), as opposed
    /// to an interrupt source.
    pub fn is_requester(self) -> bool {
        matches!(
            self,
            ScopeKind::Endpoint | ScopeKind::SubHierarchy | ScopeKind::Namespace
        )
    }
}

/// One device scope entry (8.3.1). The path is firmware's, unresolved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub kind: ScopeKind,
    /// IOAPIC ID, HPET number or ACPI device number; zero for PCI scopes.
    pub enumeration_id: u8,
    pub start_bus: u8,
    /// Byte 2 as found: carried, never interpreted.
    pub flags: u8,
    path: [(u8, u8); MAX_PATH],
    hops: u8,
}

const NO_SCOPE: Scope = Scope {
    kind: ScopeKind::Endpoint,
    enumeration_id: 0,
    start_bus: 0,
    flags: 0,
    path: [(0, 0); MAX_PATH],
    hops: 0,
};

/// Reads the bus numbers of a PCI-to-PCI bridge: `Some((secondary,
/// subordinate))` when the function at `at` answers with a type 1 header,
/// `None` otherwise. The kernel implements it over configuration space;
/// tests script it.
pub trait Buses {
    fn bridge(&self, at: Bdf) -> Option<(u8, u8)>;
    /// The bridge whose secondary bus is `bus`, when exactly one claims it.
    fn upstream(&self, bus: u8) -> Option<Bdf>;
}

/// The last bus forwarded to `bus`: the subordinate bus of the bridge whose
/// secondary bus it is, after checking every bridge from there up to bus 0
/// (the root) lies inside its own parent's range (Codex vtd-contain round
/// 3, item 5: a scope that starts below the root keeps its ancestors'
/// bound). `StartBus` when the chain is not one bridge per bus up to bus 0,
/// or a range on it is not nested in its parent's.
pub fn bus_bound(buses: &impl Buses, bus: u8) -> Result<u8, PathError> {
    if cfg!(absd_mutant_dmar_start_bus_unbounded) {
        return Ok(u8::MAX);
    }
    let refused = PathError::StartBus { bus };
    let mut at = bus;
    let mut bound = u8::MAX;
    let mut child: Option<u8> = None;
    // Each step goes to a lower bus number (`ordered`), so 256 steps reach 0.
    for _ in 0..256 {
        if at == 0 {
            return Ok(bound);
        }
        let bridge = buses.upstream(at).ok_or(refused)?;
        let below = buses.bridge(bridge).ok_or(refused)?;
        if below.0 != at || !ordered(bridge.bus, below) {
            return Err(refused);
        }
        match child {
            Some(last) if last > below.1 => return Err(refused),
            Some(_) => {}
            None => bound = below.1,
        }
        child = Some(below.1);
        at = bridge.bus;
    }
    Err(refused)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathError {
    /// The function at hop `hop` must be a bridge and is not.
    NotBridge { hop: u8 },
    /// The bridge at hop `hop` reports a secondary bus not below its own
    /// bus, or a subordinate bus before its secondary.
    BusOrder { hop: u8 },
    /// The bridge at hop `hop` reports buses beyond its parent bridge's
    /// subordinate bus: the two readings of the hierarchy disagree, and
    /// neither range can be taken as what the bridge forwards.
    Nesting { hop: u8 },
    /// The scope's start bus is not reached from bus 0 through one bridge
    /// per bus, each inside its parent's range ([`bus_bound`]).
    StartBus { bus: u8 },
    /// An endpoint scope's last function (hop `hop`) is a bridge: the
    /// scope means one requester, but a bridge forwards a hierarchy's.
    EndpointBridge { hop: u8 },
}

/// A scope's path walked to a function.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resolved {
    pub function: Bdf,
    /// For a sub-hierarchy: the bridge's secondary..=subordinate buses.
    pub below: Option<(u8, u8)>,
}

impl Resolved {
    /// Whether `target` is the function, or on a bus below the bridge.
    pub fn covers(&self, target: Bdf) -> bool {
        self.function == target
            || self
                .below
                .is_some_and(|(first, last)| (first..=last).contains(&target.bus))
    }
}

fn ordered(bus: u8, buses: (u8, u8)) -> bool {
    buses.0 > bus && buses.1 >= buses.0
}

impl Scope {
    pub fn path(&self) -> &[(u8, u8)] {
        &self.path[..usize::from(self.hops)]
    }

    /// Walks the path from the start bus: each hop but the last must be a
    /// bridge, whose secondary bus the next hop is on (8.3.1), and whose
    /// buses lie inside its parent's. A sub-hierarchy's last function must
    /// be a bridge too; an endpoint's must not be.
    pub fn resolve(&self, buses: &impl Buses) -> Result<Resolved, PathError> {
        let mut bus = self.start_bus;
        // The last bus the bridge above `bus` forwards, from the bridges
        // above the start bus up to the root. An IOAPIC's or HPET's start
        // bus is its own source-id bus, not one a bridge forwards to.
        let mut last_bus = if self.kind.is_requester() {
            bus_bound(buses, bus)?
        } else {
            u8::MAX
        };
        let mut function = Bdf {
            bus,
            device: 0,
            function: 0,
        };
        // A bridge's range must lie inside its parent's (Codex vtd-contain
        // round 2): a wider one is not what the parent forwards.
        let nested = |below: (u8, u8), last_bus: u8| {
            below.1 <= last_bus || cfg!(absd_mutant_dmar_nested_range_unchecked)
        };
        for (hop, &(device, number)) in self.path().iter().enumerate() {
            let hop = hop as u8;
            if hop > 0 {
                let below = buses
                    .bridge(function)
                    .ok_or(PathError::NotBridge { hop: hop - 1 })?;
                if !ordered(bus, below) {
                    return Err(PathError::BusOrder { hop: hop - 1 });
                }
                if !nested(below, last_bus) {
                    return Err(PathError::Nesting { hop: hop - 1 });
                }
                bus = below.0;
                last_bus = below.1;
            }
            function = Bdf {
                bus,
                device,
                function: number,
            };
        }
        let last = self.hops - 1;
        let below = if self.kind == ScopeKind::SubHierarchy {
            let below = buses
                .bridge(function)
                .ok_or(PathError::NotBridge { hop: last })?;
            if !ordered(bus, below) {
                return Err(PathError::BusOrder { hop: last });
            }
            if !nested(below, last_bus) {
                return Err(PathError::Nesting { hop: last });
            }
            Some(below)
        } else {
            // An endpoint (or namespace device) that answers as a bridge is
            // not one requester: what is below it would be governed and
            // kept for under the bridge's own identity.
            if self.kind == ScopeKind::Endpoint
                && buses.bridge(function).is_some()
                && !cfg!(absd_mutant_dmar_endpoint_bridge_accepted)
            {
                return Err(PathError::EndpointBridge { hop: last });
            }
            None
        };
        Ok(Resolved { function, below })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scopes {
    items: [Scope; MAX_SCOPES],
    len: u8,
}

impl Scopes {
    const EMPTY: Scopes = Scopes {
        items: [NO_SCOPE; MAX_SCOPES],
        len: 0,
    };

    pub fn as_slice(&self) -> &[Scope] {
        &self.items[..usize::from(self.len)]
    }
}

/// One DMA remapping hardware unit definition (8.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unit {
    pub base: u64,
    /// Bytes of register space the table declares at `base`.
    pub window: u64,
    pub include_all: bool,
    pub scopes: Scopes,
}

/// One reserved memory region (8.4); `limit` is its last byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rmrr {
    pub base: u64,
    pub limit: u64,
    pub scopes: Scopes,
}

/// Structures skipped by length, by type.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Skipped {
    pub atsr: u8,
    pub rhsa: u8,
    pub andd: u8,
    pub satc: u8,
    pub sidp: u8,
    pub unknown: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Table {
    /// Host address width in bits.
    pub haw: u8,
    /// Header flags bits 2:0 (INTR_REMAP, X2APIC_OPT_OUT,
    /// DMA_CTRL_PLATFORM_OPT_IN_FLAG): carried, not interpreted.
    pub flags: u8,
    units: [Unit; MAX_UNITS],
    unit_count: u8,
    rmrrs: [Rmrr; MAX_RMRRS],
    rmrr_count: u8,
    pub skipped: Skipped,
    deviations: [Deviation; MAX_DEVIATIONS],
    deviation_count: u8,
}

impl Table {
    pub const EMPTY: Table = Table {
        haw: 0,
        flags: 0,
        units: [Unit {
            base: 0,
            window: 0,
            include_all: false,
            scopes: Scopes::EMPTY,
        }; MAX_UNITS],
        unit_count: 0,
        rmrrs: [Rmrr {
            base: 0,
            limit: 0,
            scopes: Scopes::EMPTY,
        }; MAX_RMRRS],
        rmrr_count: 0,
        skipped: Skipped {
            atsr: 0,
            rhsa: 0,
            andd: 0,
            satc: 0,
            sidp: 0,
            unknown: 0,
        },
        deviations: [Deviation {
            offset: 0,
            field: Field::HeaderFlags,
        }; MAX_DEVIATIONS],
        deviation_count: 0,
    };

    pub fn units(&self) -> &[Unit] {
        &self.units[..usize::from(self.unit_count)]
    }

    pub fn rmrrs(&self) -> &[Rmrr] {
        &self.rmrrs[..usize::from(self.rmrr_count)]
    }

    pub fn deviations(&self) -> &[Deviation] {
        &self.deviations[..usize::from(self.deviation_count)]
    }

    fn deviate(&mut self, offset: usize, field: Field) -> Result<(), Error> {
        let slot = self
            .deviations
            .get_mut(usize::from(self.deviation_count))
            .ok_or(Error::DeviationLimit)?;
        *slot = Deviation { offset, field };
        self.deviation_count += 1;
        Ok(())
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    let mut raw = [0; 8];
    raw.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(raw)
}

fn checksum(bytes: &[u8]) -> u8 {
    if cfg!(absd_mutant_dmar_skip_checksum) {
        return 0;
    }
    bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte))
}

/// The device scopes of one structure: `body` is the structure's bytes from
/// its first scope, at table offset `at`.
fn parse_scopes(table: &mut Table, body: &[u8], at: usize, rmrr: bool) -> Result<Scopes, Error> {
    let mut scopes = Scopes::EMPTY;
    let mut offset = 0;
    while offset < body.len() {
        let here = at + offset;
        let rest = &body[offset..];
        if rest.len() < SCOPE_HEADER {
            return Err(Error::ScopeLength { offset: here });
        }
        let length = usize::from(rest[1]);
        // At least one hop, whole hops, and inside the structure: a scope
        // can never reach bytes of the next structure or past the table.
        let inside = length <= rest.len() || cfg!(absd_mutant_dmar_scope_overrun);
        if length < SCOPE_HEADER + 2 || length & 1 != 0 || !inside {
            return Err(Error::ScopeLength { offset: here });
        }
        let kind = match rest[0] {
            1 => ScopeKind::Endpoint,
            2 => ScopeKind::SubHierarchy,
            3 => ScopeKind::IoApic,
            4 => ScopeKind::Hpet,
            5 => ScopeKind::Namespace,
            other => {
                return Err(Error::ScopeType {
                    offset: here,
                    kind: other,
                });
            }
        };
        if rmrr && !matches!(kind, ScopeKind::Endpoint | ScopeKind::SubHierarchy) {
            return Err(Error::ScopeNotAllowed {
                offset: here,
                kind: rest[0],
            });
        }
        let hops = (length - SCOPE_HEADER) / 2;
        if hops > MAX_PATH {
            return Err(Error::PathLimit { offset: here });
        }
        // Byte 2 is a flags byte in the table definition FreeBSD's ACPICA
        // carries (actbl1.h, ACPI_DMAR_DEVICE_SCOPE.Flags) and that driver
        // never reads it: it is carried here and decides nothing, since this
        // backend uses no feature a scope flag could qualify. Byte 3 is
        // reserved; nonzero is a deviation.
        if rest[3] != 0 && !cfg!(absd_mutant_dmar_scope_reserved_ignored) {
            table.deviate(here + 3, Field::ScopeReserved)?;
        }
        if matches!(kind, ScopeKind::Endpoint | ScopeKind::SubHierarchy) && rest[4] != 0 {
            table.deviate(here + 4, Field::ScopeEnumerationId)?;
        }
        let mut path = [(0, 0); MAX_PATH];
        for (hop, slot) in path.iter_mut().enumerate().take(hops) {
            let device = rest[SCOPE_HEADER + hop * 2];
            let function = rest[SCOPE_HEADER + hop * 2 + 1];
            if device > 31 || function > 7 {
                return Err(Error::ScopeAddress { offset: here });
            }
            *slot = (device, function);
        }
        let slot = scopes
            .items
            .get_mut(usize::from(scopes.len))
            .ok_or(Error::ScopeLimit { offset: here })?;
        *slot = Scope {
            kind,
            enumeration_id: rest[4],
            start_bus: rest[5],
            flags: rest[2],
            path,
            hops: hops as u8,
        };
        scopes.len += 1;
        offset += length;
    }
    Ok(scopes)
}

/// Whether two scopes of different DRHDs name the same thing: the same PCI
/// path, or the same IOAPIC or HPET.
fn same_subject(a: &Scope, b: &Scope) -> bool {
    match (a.kind, b.kind) {
        (ScopeKind::IoApic, ScopeKind::IoApic) | (ScopeKind::Hpet, ScopeKind::Hpet) => {
            a.enumeration_id == b.enumeration_id
        }
        (x, y) if x.is_requester() && y.is_requester() => {
            a.start_bus == b.start_bus && a.path() == b.path()
        }
        _ => false,
    }
}

fn parse_drhd(table: &mut Table, body: &[u8], at: usize) -> Result<(), Error> {
    let index = usize::from(table.unit_count);
    if index == MAX_UNITS {
        return Err(Error::UnitLimit { offset: at });
    }
    if table.units().last().is_some_and(|unit| unit.include_all)
        && !cfg!(absd_mutant_dmar_include_all_anywhere)
    {
        return Err(Error::IncludeAllNotLast { offset: at });
    }
    if body[4] & !DRHD_INCLUDE_PCI_ALL != 0 {
        table.deviate(at + 4, Field::DrhdFlags)?;
    }
    if body[5] & 0xf0 != 0 {
        table.deviate(at + 5, Field::DrhdSize)?;
    }
    let segment = u16_at(body, 6);
    if segment != 0 {
        return Err(Error::Segment {
            offset: at,
            segment,
        });
    }
    let base = u64_at(body, 8);
    let window = 4096u64 << (body[5] & 0x0f);
    let limit = 1u64 << table.haw;
    if base == 0 || base & 4095 != 0 || base >= limit || window > limit - base {
        return Err(Error::RegisterBase { offset: at });
    }
    for unit in table.units() {
        if unit.base == base {
            return Err(Error::DuplicateUnit { offset: at });
        }
        if base < unit.base + unit.window
            && unit.base < base + window
            && !cfg!(absd_mutant_dmar_overlap_ignored)
        {
            return Err(Error::OverlappingUnits { offset: at });
        }
    }
    let include_all = body[4] & DRHD_INCLUDE_PCI_ALL != 0;
    let scopes = parse_scopes(table, &body[DRHD_HEADER..], at + DRHD_HEADER, false)?;
    for scope in scopes.as_slice() {
        // An INCLUDE_PCI_ALL unit takes every function no other unit names,
        // so a PCI endpoint or bridge listed under it has no meaning this
        // parser will choose (FreeBSD's intel_drv.c never reads the list of
        // such a unit when matching a PCI path). IOAPIC, HPET and ACPI
        // namespace entries belong there and are kept.
        if include_all
            && matches!(scope.kind, ScopeKind::Endpoint | ScopeKind::SubHierarchy)
            && !cfg!(absd_mutant_dmar_include_all_pci_scope)
        {
            return Err(Error::IncludeAllScope { offset: at });
        }
        let earlier = table
            .units()
            .iter()
            .flat_map(|unit| unit.scopes.as_slice())
            .any(|other| same_subject(scope, other));
        let within = scopes
            .as_slice()
            .iter()
            .filter(|other| same_subject(scope, other))
            .count();
        if within > 1 || (earlier && !cfg!(absd_mutant_dmar_duplicate_scope)) {
            return Err(Error::DuplicateScope { offset: at });
        }
    }
    table.units[index] = Unit {
        base,
        window,
        include_all,
        scopes,
    };
    table.unit_count += 1;
    Ok(())
}

fn parse_rmrr(table: &mut Table, body: &[u8], at: usize) -> Result<(), Error> {
    let index = usize::from(table.rmrr_count);
    if index == MAX_RMRRS {
        return Err(Error::RmrrLimit { offset: at });
    }
    if body[4] != 0 || body[5] != 0 {
        table.deviate(at + 4, Field::RmrrReserved)?;
    }
    let segment = u16_at(body, 6);
    if segment != 0 {
        return Err(Error::Segment {
            offset: at,
            segment,
        });
    }
    let base = u64_at(body, 8);
    let limit = u64_at(body, 16);
    // 8.4: base and limit + 1 are 4 KiB aligned and the limit is above the
    // base; both lie inside the host address width.
    if base & 4095 != 0 || limit & 4095 != 4095 || limit <= base || limit >> table.haw != 0 {
        return Err(Error::RmrrRange { offset: at });
    }
    let scopes = parse_scopes(table, &body[RMRR_HEADER..], at + RMRR_HEADER, true)?;
    if scopes.len == 0 {
        return Err(Error::RmrrNoScope { offset: at });
    }
    table.rmrrs[index] = Rmrr {
        base,
        limit,
        scopes,
    };
    table.rmrr_count += 1;
    Ok(())
}

/// Parses `bytes` into `table`. On `Err` the contents of `table` are
/// unspecified and must not be used.
pub fn parse(bytes: &[u8], table: &mut Table) -> Result<(), Error> {
    *table = Table::EMPTY;
    if bytes.len() < HEADER_BYTES {
        return Err(Error::Length);
    }
    if &bytes[..4] != b"DMAR" {
        return Err(Error::Signature);
    }
    let mut length = [0; 4];
    length.copy_from_slice(&bytes[4..8]);
    if u32::from_le_bytes(length) as usize != bytes.len() {
        return Err(Error::Length);
    }
    if bytes[8] != 1 {
        return Err(Error::Revision(bytes[8]));
    }
    if checksum(bytes) != 0 {
        return Err(Error::Checksum);
    }
    let haw = bytes[36].wrapping_add(1);
    if !(32..=52).contains(&haw) || bytes[36] == u8::MAX {
        return Err(Error::AddressWidth(bytes[36]));
    }
    table.haw = haw;
    table.flags = bytes[37] & 7;
    if bytes[37] & !7 != 0 {
        table.deviate(37, Field::HeaderFlags)?;
    }
    if bytes[38..HEADER_BYTES].iter().any(|byte| *byte != 0) {
        table.deviate(38, Field::HeaderReserved)?;
    }
    let mut offset = HEADER_BYTES;
    let mut highest = 0u16;
    while offset < bytes.len() {
        let rest = &bytes[offset..];
        if rest.len() < 4 {
            return Err(Error::StructureHeader { offset });
        }
        let kind = u16_at(rest, 0);
        let length = usize::from(u16_at(rest, 2));
        let unchecked = cfg!(absd_mutant_dmar_other_structure_unchecked);
        let fixed = match (kind, other_fixed(kind)) {
            (TYPE_DRHD, _) => DRHD_HEADER,
            (TYPE_RMRR, _) => RMRR_HEADER,
            (_, Some((fixed, _))) if !unchecked => fixed,
            _ => 4,
        };
        // A zero or short length would stall or misread; a long one would
        // read past the checksummed table.
        if length < fixed || length > rest.len() {
            return Err(Error::StructureLength { offset, kind });
        }
        if kind < highest {
            table.deviate(offset, Field::StructureOrder)?;
        }
        highest = highest.max(kind);
        let body = &rest[..length];
        match kind {
            TYPE_DRHD => parse_drhd(table, body, offset)?,
            TYPE_RMRR => parse_rmrr(table, body, offset)?,
            other => {
                if let Some((fixed, true)) = other_fixed(other).filter(|_| !unchecked) {
                    walk_scopes(&body[fixed..], offset + fixed)?;
                }
                let count = match other {
                    2 => &mut table.skipped.atsr,
                    3 => &mut table.skipped.rhsa,
                    4 => &mut table.skipped.andd,
                    5 => &mut table.skipped.satc,
                    6 => &mut table.skipped.sidp,
                    _ => &mut table.skipped.unknown,
                };
                *count = count.saturating_add(1);
            }
        }
        offset += length;
    }
    if table.unit_count == 0 {
        return Err(Error::MissingUnit);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
