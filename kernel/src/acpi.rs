//! Read-only, fail-closed ACPI table reading (docs/x86-acpi-20261015).
//!
//! Pure parsing over a [`Memory`] that hands out physical byte ranges, so
//! the whole walk runs in host tests over a synthetic image. The kernel
//! supplies the physical access (src/acpi_boot.rs). Nothing here writes to
//! a table, interprets AML, or trusts a length or count it has not bounded.
//!
//! Policy: the RSDP and the root table (XSDT, else RSDT) must validate or
//! nothing is read. A listed table that fails its own length or checksum
//! check is refused alone and disclosed; MADT, FADT and DSDT are consumed
//! only when they validate, and only when exactly one MADT and one FADT are
//! listed. The \_S5 sleep type comes only from a root Name package reached
//! through bounded DSDT terms and explicit root scopes, with no other
//! occurrence of its name and plain integer sleep values.

/// The largest table read, the DSDT included.
pub const MAX_TABLE_BYTES: usize = 2 << 20;
/// The most tables a root table may list.
pub const MAX_TABLES: usize = 64;
pub const MAX_CPUS: usize = 256;
pub const MAX_IOAPICS: usize = 16;
pub const MAX_ISOS: usize = 32;
pub const HEADER_BYTES: usize = 36;

/// Physical memory as the walk sees it: `length` bytes at `physical`, or
/// `None` when the range cannot be reached (refused, unmapped, too large).
pub trait Memory {
    fn bytes(&mut self, physical: u64, length: usize) -> Option<&[u8]>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    RsdpLength,
    RsdpSignature,
    RsdpChecksum,
    RsdpExtendedLength,
    RsdpExtendedChecksum,
    RootAddress,
    Unreachable,
    Signature,
    TableLength,
    Checksum,
    RootEntries,
    TooManyTables,
    Duplicate,
    Missing,
    MadtEntry,
    MadtTooMany,
    MadtDuplicateApic,
    FadtLength,
}

fn sum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rsdp {
    pub revision: u8,
    pub rsdt: u32,
    /// Present only for revision 2 or later with a nonzero address.
    pub xsdt: Option<u64>,
}

/// Validates an RSDP copy (the body of a Multiboot2 ACPI old/new tag):
/// signature, the 20-byte checksum, and for revision 2 or later the
/// declared length and the extended checksum.
pub fn parse_rsdp(bytes: &[u8]) -> Result<Rsdp, Error> {
    let first = bytes.get(..20).ok_or(Error::RsdpLength)?;
    if &first[..8] != b"RSD PTR " {
        return Err(Error::RsdpSignature);
    }
    if sum(first) != 0 {
        return Err(Error::RsdpChecksum);
    }
    let revision = first[15];
    let rsdt = u32_at(first, 16).ok_or(Error::RsdpLength)?;
    let mut xsdt = None;
    if revision >= 2 {
        let length = u32_at(bytes, 20).ok_or(Error::RsdpExtendedLength)? as usize;
        if !(36..=bytes.len()).contains(&length) || length > 4096 {
            return Err(Error::RsdpExtendedLength);
        }
        if sum(&bytes[..length]) != 0 {
            return Err(Error::RsdpExtendedChecksum);
        }
        let address = u64_at(bytes, 24).ok_or(Error::RsdpExtendedLength)?;
        if address != 0 {
            xsdt = Some(address);
        }
    }
    Ok(Rsdp {
        revision,
        rsdt,
        xsdt,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
}

/// Reads and validates one table at `physical`: the header first, then the
/// whole declared length (bounded) and its checksum. `expected` checks the
/// signature when given. Returns the validated bytes.
pub fn read_table<'m, M: Memory>(
    memory: &'m mut M,
    physical: u64,
    expected: Option<&[u8; 4]>,
) -> Result<(Header, &'m [u8]), Error> {
    if physical == 0 {
        return Err(Error::RootAddress);
    }
    let length = {
        let head = memory
            .bytes(physical, HEADER_BYTES)
            .ok_or(Error::Unreachable)?;
        if expected.is_some_and(|sig| head[..4] != sig[..]) {
            return Err(Error::Signature);
        }
        u32_at(head, 4).ok_or(Error::TableLength)? as usize
    };
    if !(HEADER_BYTES..=MAX_TABLE_BYTES).contains(&length) {
        return Err(Error::TableLength);
    }
    let bytes = memory.bytes(physical, length).ok_or(Error::Unreachable)?;
    if bytes.len() != length {
        return Err(Error::TableLength);
    }
    if expected.is_some_and(|sig| bytes[..4] != sig[..]) {
        return Err(Error::Signature);
    }
    if sum(bytes) != 0 {
        return Err(Error::Checksum);
    }
    let header = Header {
        signature: [bytes[0], bytes[1], bytes[2], bytes[3]],
        length: length as u32,
        revision: bytes[8],
    };
    Ok((header, bytes))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableEntry {
    pub address: u64,
    /// The signature bytes as found, before validation (zero when the
    /// header could not be reached); only used to refuse by name.
    pub signature: [u8; 4],
    /// The validated header, or why the table was refused.
    pub header: Result<Header, Error>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Root {
    pub xsdt: bool,
    pub address: u64,
    pub count: usize,
    pub tables: [TableEntry; MAX_TABLES],
}

/// Reads the XSDT when the RSDP names one, else the RSDT, and validates
/// every table it lists. A bad root refuses the whole walk; a bad listed
/// table is refused alone (its entry carries the error).
pub fn read_root<M: Memory>(memory: &mut M, rsdp: &Rsdp) -> Result<Root, Error> {
    let mut root = Root::EMPTY;
    read_root_into(memory, rsdp, &mut root)?;
    Ok(root)
}

/// [`read_root`] into a caller's `root`, which a boot reader keeps off its
/// stack (a [`Root`] is over 4 KiB). On error `root` lists no table.
pub fn read_root_into<M: Memory>(
    memory: &mut M,
    rsdp: &Rsdp,
    root: &mut Root,
) -> Result<(), Error> {
    *root = Root::EMPTY;
    let (xsdt, address, signature, width) = match rsdp.xsdt {
        Some(address) => (true, address, b"XSDT", 8usize),
        None => (false, u64::from(rsdp.rsdt), b"RSDT", 4usize),
    };
    let count = {
        let (_, bytes) = read_table(memory, address, Some(signature))?;
        let body = &bytes[HEADER_BYTES..];
        if body.len() % width != 0 {
            return Err(Error::RootEntries);
        }
        let count = body.len() / width;
        if count > MAX_TABLES {
            return Err(Error::TooManyTables);
        }
        for (index, slot) in root.tables.iter_mut().enumerate().take(count) {
            slot.address = if width == 8 {
                u64_at(body, index * 8).ok_or(Error::RootEntries)?
            } else {
                u64::from(u32_at(body, index * 4).ok_or(Error::RootEntries)?)
            };
        }
        count
    };
    for slot in &mut root.tables[..count] {
        let address = slot.address;
        slot.signature = memory
            .bytes(address, 4)
            .filter(|_| address != 0)
            .map_or([0; 4], |raw| [raw[0], raw[1], raw[2], raw[3]]);
        slot.header = read_table(memory, address, None).map(|(header, _)| header);
    }
    root.xsdt = xsdt;
    root.address = address;
    root.count = count;
    Ok(())
}

impl Root {
    /// No table listed.
    pub const EMPTY: Root = Root {
        xsdt: false,
        address: 0,
        count: 0,
        tables: [TableEntry {
            address: 0,
            signature: [0; 4],
            header: Err(Error::Missing),
        }; MAX_TABLES],
    };

    pub fn entries(&self) -> &[TableEntry] {
        &self.tables[..self.count]
    }

    /// The one validated table with `signature`. Two listed tables with
    /// that signature refuse as ambiguous; a listed one that failed
    /// validation refuses with its error.
    pub fn find(&self, signature: &[u8; 4]) -> Result<u64, Error> {
        let mut found = None;
        for entry in self.entries() {
            if &entry.signature != signature {
                continue;
            }
            let header = entry.header?;
            if &header.signature != signature || found.replace(entry.address).is_some() {
                return Err(Error::Duplicate);
            }
        }
        found.ok_or(Error::Missing)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuKind {
    Xapic,
    X2apic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cpu {
    pub kind: CpuKind,
    pub uid: u32,
    pub apic: u32,
    pub flags: u32,
}

impl Cpu {
    pub fn enabled(&self) -> bool {
        self.flags & 1 != 0
    }
    pub fn online_capable(&self) -> bool {
        self.flags & 2 != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IoApic {
    pub id: u8,
    pub address: u32,
    pub gsi_base: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Override {
    pub bus: u8,
    pub source: u8,
    pub gsi: u32,
    pub flags: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Madt {
    pub lapic_address: u64,
    pub flags: u32,
    pub cpu_count: usize,
    pub cpus: [Cpu; MAX_CPUS],
    pub ioapic_count: usize,
    pub ioapics: [IoApic; MAX_IOAPICS],
    pub iso_count: usize,
    pub isos: [Override; MAX_ISOS],
    /// Entries of other types (NMI sources, LAPIC NMI, ...), counted only.
    pub other: usize,
    /// Processors listed twice, as a Local APIC (type 0) and a Local x2APIC
    /// (type 9) entry with one APIC ID; `cpus` holds each once, as xAPIC.
    pub pairs: usize,
}

impl Madt {
    /// No entry parsed.
    pub const EMPTY: Madt = Madt {
        lapic_address: 0,
        flags: 0,
        cpu_count: 0,
        cpus: [Cpu {
            kind: CpuKind::Xapic,
            uid: 0,
            apic: 0,
            flags: 0,
        }; MAX_CPUS],
        ioapic_count: 0,
        ioapics: [IoApic {
            id: 0,
            address: 0,
            gsi_base: 0,
        }; MAX_IOAPICS],
        iso_count: 0,
        isos: [Override {
            bus: 0,
            source: 0,
            gsi: 0,
            flags: 0,
        }; MAX_ISOS],
        other: 0,
        pairs: 0,
    };

    pub fn cpus(&self) -> &[Cpu] {
        &self.cpus[..self.cpu_count]
    }
    pub fn ioapics(&self) -> &[IoApic] {
        &self.ioapics[..self.ioapic_count]
    }
    pub fn isos(&self) -> &[Override] {
        &self.isos[..self.iso_count]
    }
    pub fn enabled(&self) -> usize {
        self.cpus().iter().filter(|cpu| cpu.enabled()).count()
    }
    pub fn online_capable(&self) -> usize {
        self.cpus()
            .iter()
            .filter(|cpu| !cpu.enabled() && cpu.online_capable())
            .count()
    }
    pub fn has_apic(&self, apic: u32) -> bool {
        self.cpus()
            .iter()
            .any(|cpu| cpu.apic == apic && (cpu.enabled() || cpu.online_capable()))
    }
}

/// Parses a validated MADT. Every entry must have exactly its type's
/// length (the ones this reader consumes) or at least two bytes (others),
/// must lie inside the table, and the counts are bounded. Two usable
/// processors with one APIC ID refuse, unless they are the xAPIC and x2APIC
/// descriptions of one processor (`push_cpu`).
pub fn parse_madt(bytes: &[u8]) -> Result<Madt, Error> {
    let mut madt = Madt::EMPTY;
    parse_madt_into(bytes, &mut madt)?;
    Ok(madt)
}

/// [`parse_madt`] into a caller's `madt`, which a boot reader keeps off its
/// stack (a [`Madt`] is over 4 KiB). On error `madt` is not a parsed table.
pub fn parse_madt_into(bytes: &[u8], madt: &mut Madt) -> Result<(), Error> {
    *madt = Madt::EMPTY;
    if bytes.len() < HEADER_BYTES + 8 || &bytes[..4] != b"APIC" {
        return Err(Error::MadtEntry);
    }
    madt.lapic_address = u64::from(u32_at(bytes, 36).ok_or(Error::MadtEntry)?);
    madt.flags = u32_at(bytes, 40).ok_or(Error::MadtEntry)?;
    let mut paired = [0u64; MAX_CPUS / 64];
    let mut offset = HEADER_BYTES + 8;
    while offset < bytes.len() {
        let kind = bytes[offset];
        let length = *bytes.get(offset + 1).ok_or(Error::MadtEntry)? as usize;
        if length < 2 {
            return Err(Error::MadtEntry);
        }
        let entry = bytes.get(offset..offset + length).ok_or(Error::MadtEntry)?;
        let exact = |want: usize| {
            if length == want {
                Ok(())
            } else {
                Err(Error::MadtEntry)
            }
        };
        match kind {
            0 => {
                exact(8)?;
                push_cpu(
                    madt,
                    &mut paired,
                    Cpu {
                        kind: CpuKind::Xapic,
                        uid: u32::from(entry[2]),
                        apic: u32::from(entry[3]),
                        flags: u32_at(entry, 4).ok_or(Error::MadtEntry)?,
                    },
                )?;
            }
            9 => {
                exact(16)?;
                push_cpu(
                    madt,
                    &mut paired,
                    Cpu {
                        kind: CpuKind::X2apic,
                        apic: u32_at(entry, 4).ok_or(Error::MadtEntry)?,
                        flags: u32_at(entry, 8).ok_or(Error::MadtEntry)?,
                        uid: u32_at(entry, 12).ok_or(Error::MadtEntry)?,
                    },
                )?;
            }
            1 => {
                exact(12)?;
                if madt.ioapic_count == MAX_IOAPICS {
                    return Err(Error::MadtTooMany);
                }
                madt.ioapics[madt.ioapic_count] = IoApic {
                    id: entry[2],
                    address: u32_at(entry, 4).ok_or(Error::MadtEntry)?,
                    gsi_base: u32_at(entry, 8).ok_or(Error::MadtEntry)?,
                };
                madt.ioapic_count += 1;
            }
            2 => {
                exact(10)?;
                if madt.iso_count == MAX_ISOS {
                    return Err(Error::MadtTooMany);
                }
                madt.isos[madt.iso_count] = Override {
                    bus: entry[2],
                    source: entry[3],
                    gsi: u32_at(entry, 4).ok_or(Error::MadtEntry)?,
                    flags: u16_at(entry, 8).ok_or(Error::MadtEntry)?,
                };
                madt.iso_count += 1;
            }
            5 => {
                exact(12)?;
                madt.lapic_address = u64_at(entry, 4).ok_or(Error::MadtEntry)?;
            }
            _ => madt.other += 1,
        }
        offset += length;
    }
    Ok(())
}

/// Two usable entries with one APIC ID refuse, except one Local APIC and
/// one Local x2APIC entry that agree on the enabled flag: firmware lists
/// some processors both ways, and that is one processor, kept as xAPIC.
fn push_cpu(madt: &mut Madt, paired: &mut [u64; MAX_CPUS / 64], cpu: Cpu) -> Result<(), Error> {
    let usable = |cpu: &Cpu| cpu.enabled() || cpu.online_capable();
    if usable(&cpu)
        && let Some(index) = madt
            .cpus()
            .iter()
            .position(|other| other.apic == cpu.apic && usable(other))
    {
        let other = madt.cpus[index];
        let mark = 1u64 << (index % 64);
        if other.kind == cpu.kind
            || other.enabled() != cpu.enabled()
            || paired[index / 64] & mark != 0
        {
            return Err(Error::MadtDuplicateApic);
        }
        paired[index / 64] |= mark;
        if cpu.kind == CpuKind::Xapic {
            madt.cpus[index] = cpu;
        }
        madt.pairs += 1;
        return Ok(());
    }
    if madt.cpu_count == MAX_CPUS {
        return Err(Error::MadtTooMany);
    }
    madt.cpus[madt.cpu_count] = cpu;
    madt.cpu_count += 1;
    Ok(())
}

/// An ACPI generic address structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Gas {
    pub space: u8,
    pub width: u8,
    pub offset: u8,
    pub access: u8,
    pub address: u64,
}

pub const SPACE_MEMORY: u8 = 0;
pub const SPACE_IO: u8 = 1;
pub const SPACE_PCI: u8 = 2;

fn gas_at(bytes: &[u8], offset: usize) -> Option<Gas> {
    let raw = bytes.get(offset..offset + 12)?;
    Some(Gas {
        space: raw[0],
        width: raw[1],
        offset: raw[2],
        access: raw[3],
        address: u64_at(raw, 4)?,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fadt {
    pub revision: u8,
    pub length: usize,
    pub flags: u32,
    pub dsdt: u32,
    pub x_dsdt: u64,
    pub sci: u16,
    pub smi_cmd: u32,
    pub acpi_enable: u8,
    pub pm1a_evt: u32,
    pub pm1b_evt: u32,
    pub pm1_evt_len: u8,
    pub x_pm1a_evt: Option<Gas>,
    pub x_pm1b_evt: Option<Gas>,
    pub pm1a_cnt: u32,
    pub pm1b_cnt: u32,
    pub pm1_cnt_len: u8,
    pub x_pm1a_cnt: Option<Gas>,
    pub x_pm1b_cnt: Option<Gas>,
    /// The reset register and value, when the table is long enough to hold
    /// them; `flags` bit 10 says whether firmware claims support.
    pub reset: Option<(Gas, u8)>,
}

pub const FADT_RESET_REG_SUP: u32 = 1 << 10;
pub const FADT_HW_REDUCED: u32 = 1 << 20;

/// Parses a validated FADT. Fields beyond the table's length are absent,
/// never read.
pub fn parse_fadt(bytes: &[u8]) -> Result<Fadt, Error> {
    if bytes.len() < 116 || &bytes[..4] != b"FACP" {
        return Err(Error::FadtLength);
    }
    let field32 = |offset| u32_at(bytes, offset).ok_or(Error::FadtLength);
    let flags = field32(112)?;
    let reset = match (gas_at(bytes, 116), bytes.get(128)) {
        (Some(gas), Some(&value)) => Some((gas, value)),
        _ => None,
    };
    let nonzero = |gas: Option<Gas>| gas.filter(|gas| gas.address != 0);
    Ok(Fadt {
        revision: bytes[8],
        length: bytes.len(),
        flags,
        dsdt: field32(40)?,
        x_dsdt: if bytes.len() >= 148 {
            u64_at(bytes, 140).unwrap_or(0)
        } else {
            0
        },
        sci: u16_at(bytes, 46).ok_or(Error::FadtLength)?,
        smi_cmd: field32(48)?,
        acpi_enable: bytes[52],
        pm1a_evt: field32(56)?,
        pm1b_evt: field32(60)?,
        pm1_evt_len: bytes[88],
        x_pm1a_evt: nonzero(gas_at(bytes, 148)),
        x_pm1b_evt: nonzero(gas_at(bytes, 160)),
        pm1a_cnt: field32(64)?,
        pm1b_cnt: field32(68)?,
        pm1_cnt_len: bytes[89],
        x_pm1a_cnt: nonzero(gas_at(bytes, 172)),
        x_pm1b_cnt: nonzero(gas_at(bytes, 184)),
        reset,
    })
}

/// Read-only PM counter from a validated FADT. Use the low 24 bits on
/// both widths. Require a complete dword within x86 System I/O space.
pub fn pm_timer_port(bytes: &[u8]) -> Option<u16> {
    let fadt = parse_fadt(bytes).ok()?;
    if fadt.flags & FADT_HW_REDUCED != 0 || bytes[91] != 4 {
        return None;
    }
    let mut port = u64::from(u32_at(bytes, 76)?);
    if let Some(gas) = gas_at(bytes, 208).filter(|g| g.address != 0) {
        if gas.space != SPACE_IO
            || gas.width != 32
            || gas.offset != 0
            || !matches!(gas.access, 0 | 3)
            || (port != 0 && port != gas.address)
        {
            return None;
        }
        port = gas.address;
    }
    let port = u16::try_from(port).ok()?;
    (port != 0 && port.checked_add(3).is_some()).then_some(port)
}

/// FADT IA-PC Boot Architecture Flags, bit 1: an 8042 keyboard controller
/// exists.
pub const IAPC_8042: u16 = 1 << 1;

/// The IAPC_BOOT_ARCH field (offset 109) of a validated FADT. `None` for a
/// table older than ACPI 2.0 (FADT revision below 3), where those bytes are
/// reserved and say nothing.
pub fn fadt_boot_architecture(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 116 || &bytes[..4] != b"FACP" || bytes[8] < 3 {
        return None;
    }
    u16_at(bytes, 109)
}

impl Fadt {
    /// The DSDT address. Both fields nonzero and different is ambiguous.
    pub fn dsdt_address(&self) -> Option<u64> {
        match (self.dsdt, self.x_dsdt) {
            (0, 0) => None,
            (legacy, 0) => Some(u64::from(legacy)),
            (0, x) => Some(x),
            (legacy, x) if u64::from(legacy) == x => Some(x),
            _ => None,
        }
    }
}

/// The only admitted FADT reset profile: QEMU Q35 byte I/O reset.
/// Private fields keep an unchecked firmware descriptor out of dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResetPlan {
    port: u16,
    value: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResetError {
    Disabled,
    Missing,
    UnsupportedFlag,
    Space,
    Width,
    Offset,
    Access,
    Address,
    Value,
    Walk,
}

/// Selects an immutable plan from a validated unique FADT. This does not
/// authorize reset, access the described register, or depend on S5 eligibility.
pub fn qemu_reset_plan(enabled: bool, fadt: Option<&Fadt>) -> Result<ResetPlan, ResetError> {
    if !enabled {
        return Err(ResetError::Disabled);
    }
    let fadt = fadt.ok_or(ResetError::Missing)?;
    let (gas, value) = fadt.reset.ok_or(ResetError::Missing)?;
    if fadt.flags & FADT_RESET_REG_SUP == 0 {
        return Err(ResetError::UnsupportedFlag);
    }
    if gas.space != SPACE_IO {
        return Err(ResetError::Space);
    }
    if gas.width != 8 {
        return Err(ResetError::Width);
    }
    if gas.offset != 0 {
        return Err(ResetError::Offset);
    }
    if gas.access > 1 {
        return Err(ResetError::Access);
    }
    // Compare the complete 64-bit address before narrowing it to an I/O port.
    if gas.address != 0xcf9 {
        return Err(ResetError::Address);
    }
    if value != 0x0f {
        return Err(ResetError::Value);
    }
    Ok(ResetPlan {
        port: gas.address as u16,
        value,
    })
}

/// Terminal operations consumed by the existing authorized reset caller.
/// Retire must return successfully before any later operation is reached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResetStep {
    Retire,
    DisableInterrupts,
    Unavailable(ResetError),
    Attempt,
    Drain,
    Write { port: u16, value: u8 },
    Wait,
    Returned,
    Chipset,
    Halt,
}

/// A separate development route for the two emulated host bridges.
/// The hypervisor bit alone says nothing about reset wiring.
pub fn virtual_cf9(hypervisor: bool, host_bridge: (u16, u16)) -> bool {
    hypervisor && matches!(host_bridge, (0x8086, 0x29c0 | 0x1237))
}

/// Try exactly one route. Never retry a returned FADT write through
/// another recipe for the same port.
pub fn reset_sequence(
    plan: impl FnOnce() -> Result<ResetPlan, ResetError>,
    chipset: impl FnOnce() -> bool,
    mut effect: impl FnMut(ResetStep),
) {
    effect(ResetStep::Retire);
    effect(ResetStep::DisableInterrupts);
    match plan() {
        Ok(plan) => {
            effect(ResetStep::Attempt);
            effect(ResetStep::Drain);
            effect(ResetStep::Write {
                port: plan.port,
                value: plan.value,
            });
            effect(ResetStep::Wait);
            effect(ResetStep::Returned);
        }
        Err(error) => {
            effect(ResetStep::Unavailable(error));
            if chipset() {
                effect(ResetStep::Chipset);
            }
        }
    }
    effect(ResetStep::Halt);
}

/// One operation of the legacy restart fallback (`legacy_reset_sequence`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyStep {
    /// Show that a restart is starting.
    Announce,
    Write {
        port: u16,
        value: u8,
    },
    /// Poll the 8042 status port until its input buffer is empty, at most
    /// `polls` reads.
    KeyboardReady {
        polls: u32,
    },
    /// Spin at most `cycles` time-stamp-counter cycles (and at most as many
    /// iterations) for the last write to take effect.
    Wait {
        cycles: u64,
    },
    /// Nothing has restarted the machine yet: tell the user, on serial and
    /// the screen, to hold the power button if it does not restart.
    NotTakingEffect,
    /// Last resort: load an empty IDT and raise a breakpoint.
    TripleFault,
    /// Still running: say restart failed, on serial and the screen, and halt
    /// with interrupts off for good.
    Failed,
}

/// The bound on each legacy wait: 2^32 TSC cycles, about one to four
/// seconds on current processors, as `device_wait` bounds a stalled clock.
pub const LEGACY_WAIT_CYCLES: u64 = 1 << 32;

/// Shown before the last resort, which may stop the processor without
/// restarting it.
pub const RESTART_NOT_TAKING_EFFECT: &str = "ABSD RESTART NOT TAKING EFFECT: if the computer does not restart, hold the power button for a few seconds to turn it off.\n";

/// Shown when even the last resort returned.
pub const RESTART_FAILED: &str =
    "ABSD RESTART FAILED: hold the power button for a few seconds to turn the computer off.\n";

/// The legacy restart, after the FADT attempt was unavailable or returned:
/// the reset control register (0xcf9: system reset, then hard reset), the
/// 8042 reset line, then a triple fault, each write followed by a bounded
/// wait. The user is told to hold the power button before the triple fault
/// (which may halt instead of restart) and again if it returns, so the
/// machine never stops silently with the screen showing only a restart.
pub fn legacy_reset_sequence(mut effect: impl FnMut(LegacyStep)) {
    let wait = LegacyStep::Wait {
        #[cfg(not(absd_mutant_legacy_reset_unbounded))]
        cycles: LEGACY_WAIT_CYCLES,
        #[cfg(absd_mutant_legacy_reset_unbounded)]
        cycles: u64::MAX,
    };
    effect(LegacyStep::Announce);
    effect(LegacyStep::Write {
        port: 0xcf9,
        value: 0x02,
    });
    effect(LegacyStep::Write {
        port: 0xcf9,
        value: 0x06,
    });
    effect(wait);
    effect(LegacyStep::KeyboardReady { polls: 0x1_0000 });
    effect(LegacyStep::Write {
        port: 0x64,
        value: 0xfe,
    });
    effect(wait);
    #[cfg(not(absd_mutant_legacy_reset_no_notice))]
    effect(LegacyStep::NotTakingEffect);
    effect(LegacyStep::TripleFault);
    effect(LegacyStep::Failed);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerError {
    HardwareReduced,
    Pm1aAbsent,
    Pm1Ambiguous,
    Pm1NotIo,
    Pm1Width,
}

/// The I/O ports of the PM1a and PM1b control registers. Only 16-bit
/// system I/O blocks are accepted; an extended block that disagrees with
/// the legacy one refuses.
pub fn pm1_ports(fadt: &Fadt) -> Result<(u16, Option<u16>), PowerError> {
    if fadt.flags & FADT_HW_REDUCED != 0 {
        return Err(PowerError::HardwareReduced);
    }
    if fadt.pm1_cnt_len != 2 {
        return Err(PowerError::Pm1Width);
    }
    let pick = |legacy: u32, x: Option<Gas>| -> Result<Option<u16>, PowerError> {
        let x = match x {
            None => None,
            Some(gas) => {
                if gas.space != SPACE_IO {
                    return Err(PowerError::Pm1NotIo);
                }
                if (gas.width != 16 && gas.width != 0) || gas.offset != 0 {
                    return Err(PowerError::Pm1Width);
                }
                Some(gas.address)
            }
        };
        let address = match (legacy, x) {
            (0, None) => return Ok(None),
            (legacy, None) => u64::from(legacy),
            (0, Some(x)) => x,
            (legacy, Some(x)) if u64::from(legacy) == x => x,
            _ => return Err(PowerError::Pm1Ambiguous),
        };
        u16::try_from(address)
            .ok()
            .filter(|&port| port <= 0xfffe)
            .map(Some)
            .ok_or(PowerError::Pm1NotIo)
    };
    let a = pick(fadt.pm1a_cnt, fadt.x_pm1a_cnt)?.ok_or(PowerError::Pm1aAbsent)?;
    let b = pick(fadt.pm1b_cnt, fadt.x_pm1b_cnt)?;
    Ok((a, b))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum S5Error {
    NotFound,
    Ambiguous,
    NotNamePackage,
    /// Unsupported encoding; offset includes the DSDT header.
    RootIdentity {
        opcode: u16,
        offset: usize,
    },
    PackageLength,
    Elements,
    ElementEncoding,
    Value,
}

/// SLP_TYPa and SLP_TYPb from a literal root Name(_S5_, Package(...)).
/// Walk the DSDT's root TermLists, entering only explicit Scope (\) bodies,
/// without evaluating AML (ACPI 6.5 chapter 20). Only known, bounded encodings can
/// establish the next term boundary. Unsupported terms anywhere refuse.
/// At most 64 root scopes may nest; deeper input refuses without recursion.
/// The conservative byte uniqueness check also refuses hidden occurrences;
/// it never establishes identity. The caller supplies a validated DSDT.
pub fn s5_sleep_types(dsdt: &[u8]) -> Result<(u8, u8), S5Error> {
    let body = dsdt.get(HEADER_BYTES..).ok_or(S5Error::NotFound)?;
    if body.windows(4).filter(|w| *w == b"_S5_").count() > 1 {
        return Err(S5Error::Ambiguous);
    }
    let mut found = None;
    let mut cursor = 0;
    let mut ends = [0; 64];
    let mut depth = 0;
    let mut end = body.len();
    while cursor < body.len() {
        if cursor == end {
            depth -= 1;
            end = ends[depth];
            continue;
        }
        // Keep indices relative to the DSDT body, but no operand may read
        // past this TermList. Pop restores the enclosing bound next time.
        let body = &body[..end];
        let (opcode, after_opcode) = aml_opcode(body, cursor)?;
        cursor = match opcode {
            0x08 => {
                let (value, root_s5) = aml_name(body, after_opcode)?;
                if root_s5 {
                    if body.get(value) != Some(&0x12) {
                        return Err(S5Error::NotNamePackage);
                    }
                    found = Some(s5_package(body, value + 1)?);
                }
                aml_data_end(body, value)?
            }
            0x06 => {
                let (second, _) = aml_name(body, after_opcode)?;
                aml_name(body, second)?.0
            }
            0x10 => {
                let (name, scope_end) = aml_package(body, after_opcode)?;
                let (terms, _) = aml_name(&body[..scope_end], name)?;
                if &body[name..terms] == b"\\\0" {
                    if depth == ends.len() {
                        return Err(S5Error::PackageLength);
                    }
                    ends[depth] = end;
                    depth += 1;
                    end = scope_end;
                    terms
                } else {
                    scope_end
                }
            }
            // Buffer, Package, VarPackage, Method, If, Else, While;
            // Field, Device, Processor, PowerResource, ThermalZone,
            // IndexField, BankField. Do not inspect their opaque bodies.
            0x11..=0x14 | 0xa0..=0xa2 | 0x5b81..=0x5b87 => aml_package(body, after_opcode)?.1,
            0x5b80 => {
                // OperationRegion has no PkgLength. Skip only integer
                // constants or NameStrings, without resolving references
                // or consuming method arguments. Expressions still refuse.
                let (space, _) = aml_name(body, after_opcode)?;
                let offset = aml_fixed_end(body, space, 1)?;
                let length = aml_integer_or_name_end(body, offset)?;
                aml_integer_or_name_end(body, length)?
            }
            0x15 | 0x5b01 | 0x5b02 => {
                // External (type, argument count), Mutex (flags), Event.
                let (end, _) = aml_name(body, after_opcode)?;
                let bytes = match opcode {
                    0x15 => 2,
                    0x5b01 => 1,
                    _ => 0,
                };
                aml_fixed_end(body, end, bytes)?
            }
            0xa3 => after_opcode, // Noop
            _ => return Err(aml_identity_error(body, cursor)),
        };
    }
    found.ok_or(S5Error::NotFound)
}

pub(crate) fn aml_opcode(body: &[u8], at: usize) -> Result<(u16, usize), S5Error> {
    let first = *body.get(at).ok_or(S5Error::PackageLength)?;
    if first == 0x5b {
        let second = *body
            .get(at + 1)
            .ok_or_else(|| aml_identity_error(body, at))?;
        Ok((0x5b00 | u16::from(second), at + 2))
    } else {
        Ok((u16::from(first), at + 1))
    }
}

pub(crate) fn aml_identity_error(body: &[u8], at: usize) -> S5Error {
    let first = body.get(at).copied().unwrap_or(0);
    let opcode = if first == 0x5b {
        body.get(at + 1).map_or(0x5b, |&b| 0x5b00 | u16::from(b))
    } else {
        u16::from(first)
    };
    S5Error::RootIdentity {
        opcode,
        offset: HEADER_BYTES + at,
    }
}

pub(crate) fn aml_fixed_end(body: &[u8], start: usize, length: usize) -> Result<usize, S5Error> {
    start
        .checked_add(length)
        .filter(|&end| end <= body.len())
        .ok_or(S5Error::PackageLength)
}

/// Skip a NameString, recognizing only a single root segment as _S5_.
/// Parent prefixes and multi-segment paths do not establish that identity.
pub(crate) fn aml_name(body: &[u8], start: usize) -> Result<(usize, bool), S5Error> {
    let mut at = start;
    let mut parent = false;
    if body.get(at) == Some(&0x5c) {
        at += 1;
    } else {
        while body.get(at) == Some(&0x5e) {
            parent = true;
            at += 1;
        }
    }
    let count = match body.get(at).ok_or(S5Error::PackageLength)? {
        0x00 => return Ok((at + 1, false)),
        0x2e => {
            at += 1;
            2
        }
        0x2f => {
            let count = usize::from(*body.get(at + 1).ok_or(S5Error::PackageLength)?);
            if count == 0 {
                return Err(aml_identity_error(body, at));
            }
            at += 2;
            count
        }
        _ => 1,
    };
    let end = aml_fixed_end(body, at, count * 4)?;
    for (i, &byte) in body[at..end].iter().enumerate() {
        if !(byte == b'_' || byte.is_ascii_uppercase() || (i % 4 != 0 && byte.is_ascii_digit())) {
            return Err(aml_identity_error(body, at + i));
        }
    }
    Ok((end, !parent && count == 1 && &body[at..end] == b"_S5_"))
}

fn aml_integer_end(body: &[u8], at: usize) -> Result<usize, S5Error> {
    let size = match body.get(at).ok_or(S5Error::PackageLength)? {
        0x00 | 0x01 | 0xff => 1,
        0x0a => 2,
        0x0b => 3,
        0x0c => 5,
        0x0e => 9,
        _ => return Err(aml_identity_error(body, at)),
    };
    aml_fixed_end(body, at, size)
}

pub(crate) fn aml_integer_or_name_end(body: &[u8], at: usize) -> Result<usize, S5Error> {
    match body.get(at).ok_or(S5Error::PackageLength)? {
        b'A'..=b'Z' | b'_' | 0x2e | 0x2f | 0x5c | 0x5e => Ok(aml_name(body, at)?.0),
        _ => aml_integer_end(body, at),
    }
}

pub(crate) fn aml_data_end(body: &[u8], at: usize) -> Result<usize, S5Error> {
    match body.get(at).ok_or(S5Error::PackageLength)? {
        // Revision is a two-byte data object; never evaluate its value.
        0x5b if body.get(at + 1) == Some(&0x30) => aml_fixed_end(body, at, 2),
        0x11..=0x13 => Ok(aml_package(body, at + 1)?.1),
        0x0d => {
            for (i, &byte) in body[at + 1..].iter().enumerate() {
                if byte == 0 {
                    return Ok(at + 2 + i);
                }
                if !byte.is_ascii() {
                    return Err(aml_identity_error(body, at));
                }
            }
            Err(S5Error::PackageLength)
        }
        _ => aml_integer_or_name_end(body, at),
    }
}

/// Return (payload start, package end); PkgLength includes its own bytes.
pub(crate) fn aml_package(body: &[u8], start: usize) -> Result<(usize, usize), S5Error> {
    let lead = *body.get(start).ok_or(S5Error::PackageLength)?;
    let follow = usize::from(lead >> 6);
    let length = if follow == 0 {
        usize::from(lead & 0x3f)
    } else {
        if lead & 0x30 != 0 {
            return Err(S5Error::PackageLength);
        }
        let mut length = usize::from(lead & 0x0f);
        for byte in 0..follow {
            let next = *body.get(start + 1 + byte).ok_or(S5Error::PackageLength)?;
            length |= usize::from(next) << (4 + 8 * byte);
        }
        length
    };
    if length < 1 + follow {
        return Err(S5Error::PackageLength);
    }
    let end = aml_fixed_end(body, start, length)?;
    Ok((start + 1 + follow, end))
}

pub(crate) fn s5_package(body: &[u8], start: usize) -> Result<(u8, u8), S5Error> {
    let (payload, end) = aml_package(body, start)?;
    let package = &body[payload..end];
    let mut cursor = 0;
    let elements = *package.get(cursor).ok_or(S5Error::PackageLength)?;
    if elements < 2 {
        return Err(S5Error::Elements);
    }
    cursor += 1;
    let mut values = [0u8; 2];
    for value in &mut values {
        let opcode = *package.get(cursor).ok_or(S5Error::PackageLength)?;
        let (number, size) = match opcode {
            0x00 => (0u64, 1usize),
            0x01 => (1, 1),
            0x0a => (
                u64::from(*package.get(cursor + 1).ok_or(S5Error::PackageLength)?),
                2,
            ),
            0x0b => (
                u64::from(u16_at(package, cursor + 1).ok_or(S5Error::PackageLength)?),
                3,
            ),
            0x0c => (
                u64::from(u32_at(package, cursor + 1).ok_or(S5Error::PackageLength)?),
                5,
            ),
            0x0e => (
                u64_at(package, cursor + 1).ok_or(S5Error::PackageLength)?,
                9,
            ),
            _ => return Err(S5Error::ElementEncoding),
        };
        if number > 7 {
            return Err(S5Error::Value);
        }
        *value = number as u8;
        cursor += size;
    }
    // The remaining elements must be whole integer constants that fill the
    // PkgLength exactly, no more than the declared count: two good values
    // followed by a truncated or unknown element are a malformed package.
    if !cfg!(absd_mutant_acpi_s5_package_suffix) {
        let mut count = 2u16;
        while cursor < package.len() {
            let size = match package[cursor] {
                0x00 | 0x01 => 1usize,
                0x0a => 2,
                0x0b => 3,
                0x0c => 5,
                0x0e => 9,
                _ => return Err(S5Error::ElementEncoding),
            };
            if package.len() - cursor < size {
                return Err(S5Error::PackageLength);
            }
            count += 1;
            if count > u16::from(elements) {
                return Err(S5Error::Elements);
            }
            cursor += size;
        }
    }
    Ok((values[0], values[1]))
}

/// The value written to a PM1 control register to enter a sleep state:
/// the current value with SLP_TYP replaced, and SLP_EN when `enable`.
pub fn pm1_sleep_value(current: u16, sleep_type: u8, enable: bool) -> u16 {
    let value = (current & !(0x7 << 10 | 1 << 13)) | (u16::from(sleep_type & 7) << 10);
    if enable { value | 1 << 13 } else { value }
}

/// The boot identity map's end: below it, tables are read in place.
pub const IDENTITY_LIMIT: u64 = 1 << 30;
/// The kernel's scratch view above the identity map: this many 2 MiB pages,
/// remapped per read, so one read may span at most 4 MiB of pages.
pub const WINDOW_PAGE: u64 = 2 << 20;
pub const WINDOW_PAGES: u64 = 2;
const PHYSICAL_LIMIT: u64 = 1 << 52;
pub const MEMORY_RESERVED: u32 = 2;
pub const MEMORY_ACPI_RECLAIM: u32 = 3;
pub const MEMORY_ACPI_NVS: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    /// Read through the identity map at the physical address.
    Identity,
    /// Map `pages` 2 MiB pages from `base` into the scratch view and read
    /// at `offset` within it.
    Window { base: u64, pages: u64, offset: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessError {
    Empty,
    /// The range crosses the end of the identity map.
    Straddle,
    /// The range needs more pages than the scratch view has.
    TooLong,
    NoMemoryMap,
    /// Some byte of the range is not typed reserved, ACPI reclaim or ACPI
    /// NVS by the Multiboot2 memory map (a BAR, RAM in use, or a hole).
    NotFirmwareMemory,
}

/// `(base, length, type)` rows of a whole Multiboot2 memory-map tag (type
/// 6), or none when its header is malformed.
pub fn memory_map_entries(tag: &[u8]) -> impl Iterator<Item = (u64, u64, u32)> + '_ {
    let entry_size = u32_at(tag, 8).map_or(0, |size| size as usize);
    let valid = tag.len() >= 16 && entry_size >= 24 && (tag.len() - 16).is_multiple_of(entry_size);
    let rows = if valid {
        (tag.len() - 16) / entry_size
    } else {
        0
    };
    (0..rows).filter_map(move |row| {
        let at = 16 + row * entry_size;
        Some((
            u64_at(tag, at)?,
            u64_at(tag, at + 8)?,
            u32_at(tag, at + 16)?,
        ))
    })
}

/// How the kernel may read `length` bytes at `physical`: in place below
/// the identity-map limit, or through the scratch view when the whole range
/// is firmware memory by the boot memory map. Everything else refuses.
pub fn admit(
    physical: u64,
    length: usize,
    memory_map: Option<&[u8]>,
) -> Result<Access, AccessError> {
    if physical == 0 || length == 0 {
        return Err(AccessError::Empty);
    }
    let end = physical
        .checked_add(length as u64)
        .filter(|&end| end <= PHYSICAL_LIMIT)
        .ok_or(AccessError::TooLong)?;
    if end <= IDENTITY_LIMIT {
        return Ok(Access::Identity);
    }
    if physical < IDENTITY_LIMIT {
        return Err(AccessError::Straddle);
    }
    let base = physical & !(WINDOW_PAGE - 1);
    let pages = (end - base).div_ceil(WINDOW_PAGE);
    if pages > WINDOW_PAGES {
        return Err(AccessError::TooLong);
    }
    let map = memory_map.ok_or(AccessError::NoMemoryMap)?;
    // Walk the range through firmware-typed rows; each step must advance.
    let mut cursor = physical;
    for _ in 0..memory_map_entries(map).count() {
        let next = memory_map_entries(map)
            .filter(|&(_, _, kind)| {
                matches!(
                    kind,
                    MEMORY_RESERVED | MEMORY_ACPI_RECLAIM | MEMORY_ACPI_NVS
                )
            })
            .filter_map(|(start, length, _)| Some((start, start.checked_add(length)?)))
            .find(|&(start, stop)| start <= cursor && cursor < stop)
            .map(|(_, stop)| stop);
        cursor = next.ok_or(AccessError::NotFirmwareMemory)?;
        if cursor >= end {
            return Ok(Access::Window {
                base,
                pages,
                offset: physical - base,
            });
        }
    }
    Err(AccessError::NotFirmwareMemory)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// A flat physical image starting at physical 0.
    struct Image(Vec<u8>);

    impl Memory for Image {
        fn bytes(&mut self, physical: u64, length: usize) -> Option<&[u8]> {
            let start = usize::try_from(physical).ok()?;
            self.0.get(start..start.checked_add(length)?)
        }
    }

    impl Image {
        fn put(&mut self, at: usize, bytes: &[u8]) {
            if self.0.len() < at + bytes.len() {
                self.0.resize(at + bytes.len(), 0);
            }
            self.0[at..at + bytes.len()].copy_from_slice(bytes);
        }
    }

    fn fix(bytes: &mut [u8], at: usize) {
        bytes[at] = 0;
        bytes[at] = 0u8.wrapping_sub(sum(bytes));
    }

    fn table(signature: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER_BYTES];
        bytes[..4].copy_from_slice(signature);
        let length = (HEADER_BYTES + body.len()) as u32;
        bytes[4..8].copy_from_slice(&length.to_le_bytes());
        bytes[8] = revision;
        bytes[10..16].copy_from_slice(b"ABSDTS");
        bytes.extend_from_slice(body);
        fix(&mut bytes, 9);
        bytes
    }

    fn rsdp_v2(xsdt: u64, rsdt: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 36];
        bytes[..8].copy_from_slice(b"RSD PTR ");
        bytes[15] = 2;
        bytes[16..20].copy_from_slice(&rsdt.to_le_bytes());
        bytes[20..24].copy_from_slice(&36u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&xsdt.to_le_bytes());
        bytes[8] = 0u8.wrapping_sub(sum(&bytes[..20]));
        fix(&mut bytes, 32);
        bytes
    }

    fn rsdp_v1(rsdt: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 20];
        bytes[..8].copy_from_slice(b"RSD PTR ");
        bytes[16..20].copy_from_slice(&rsdt.to_le_bytes());
        fix(&mut bytes, 8);
        bytes
    }

    fn madt_body(entries: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0xfee0_0000u32.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        for entry in entries {
            body.extend_from_slice(entry);
        }
        body
    }

    fn lapic(uid: u8, apic: u8, flags: u32) -> Vec<u8> {
        let mut entry = vec![0, 8, uid, apic];
        entry.extend_from_slice(&flags.to_le_bytes());
        entry
    }

    fn x2apic(apic: u32, flags: u32, uid: u32) -> Vec<u8> {
        let mut entry = vec![9, 16, 0, 0];
        entry.extend_from_slice(&apic.to_le_bytes());
        entry.extend_from_slice(&flags.to_le_bytes());
        entry.extend_from_slice(&uid.to_le_bytes());
        entry
    }

    fn ioapic(id: u8, address: u32, base: u32) -> Vec<u8> {
        let mut entry = vec![1, 12, id, 0];
        entry.extend_from_slice(&address.to_le_bytes());
        entry.extend_from_slice(&base.to_le_bytes());
        entry
    }

    fn iso(source: u8, gsi: u32, flags: u16) -> Vec<u8> {
        let mut entry = vec![2, 10, 0, source];
        entry.extend_from_slice(&gsi.to_le_bytes());
        entry.extend_from_slice(&flags.to_le_bytes());
        entry
    }

    fn fadt_body(dsdt: u32, pm1a: u32, pm1b: u32, length: usize) -> Vec<u8> {
        let mut table = vec![0u8; length];
        table[40..44].copy_from_slice(&dsdt.to_le_bytes());
        table[64..68].copy_from_slice(&pm1a.to_le_bytes());
        table[68..72].copy_from_slice(&pm1b.to_le_bytes());
        table[89] = 2;
        if length >= 129 {
            table[112..116].copy_from_slice(&FADT_RESET_REG_SUP.to_le_bytes());
            table[116] = SPACE_IO;
            table[117] = 8;
            table[120..128].copy_from_slice(&0xcf9u64.to_le_bytes());
            table[128] = 6;
        }
        table[HEADER_BYTES..].to_vec()
    }

    fn s5_dsdt(aml: &[u8]) -> Vec<u8> {
        table(b"DSDT", 2, aml)
    }

    const S5_QEMU: &[u8] = &[0x08, b'_', b'S', b'5', b'_', 0x12, 0x06, 0x04, 0, 0, 0, 0];

    /// A complete machine: RSDP v2 -> XSDT -> {FACP, APIC, junk}, DSDT.
    fn machine(cpus: u8) -> (Image, Vec<u8>) {
        let mut image = Image(vec![0; 0x10000]);
        let mut entries: Vec<Vec<u8>> = (0..cpus).map(|id| lapic(id, id, 1)).collect();
        entries.push(ioapic(0, 0xfec0_0000, 0));
        entries.push(iso(0, 2, 0));
        entries.push(iso(9, 9, 0xd));
        entries.push(vec![4, 6, 0xff, 0, 0, 1]);
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        image.put(0x2000, &table(b"APIC", 3, &madt_body(&refs)));
        image.put(
            0x3000,
            &table(b"FACP", 5, &fadt_body(0x4000, 0x604, 0, 244)),
        );
        image.put(0x4000, &s5_dsdt(S5_QEMU));
        let mut xsdt_body = Vec::new();
        for address in [0x3000u64, 0x2000] {
            xsdt_body.extend_from_slice(&address.to_le_bytes());
        }
        image.put(0x1000, &table(b"XSDT", 1, &xsdt_body));
        (image, rsdp_v2(0x1000, 0))
    }

    // These controls catch unchecked GAS narrowing, broadened tuple acceptance,
    // writes on refusal, and reset I/O reordered ahead of AP retirement.
    fn reset_fixture() -> Vec<u8> {
        let mut bytes = table(b"FACP", 5, &fadt_body(0, 0, 0, 129));
        bytes[128] = 0x0f;
        fix(&mut bytes, 9);
        bytes
    }

    fn reset_steps(bytes: &[u8], enabled: bool) -> Vec<ResetStep> {
        let (mut image, rsdp) = machine(1);
        let mut bytes = bytes.to_vec();
        fix(&mut bytes, 9);
        image.put(0x3000, &bytes);
        let root = read_root(&mut image, &parse_rsdp(&rsdp).unwrap()).unwrap();
        let address = root.find(b"FACP").unwrap();
        let (_, bytes) = read_table(&mut image, address, Some(b"FACP")).unwrap();
        let fadt = parse_fadt(bytes).unwrap();
        let mut steps = Vec::new();
        reset_sequence(
            || qemu_reset_plan(enabled, Some(&fadt)),
            || true,
            |step| steps.push(step),
        );
        steps
    }

    #[test]
    fn reset_q35_writes_once_after_retirement_then_halts_if_returned() {
        for access in [0, 1] {
            let mut bytes = reset_fixture();
            bytes[119] = access;
            let steps = reset_steps(&bytes, true);
            assert_eq!(
                steps,
                vec![
                    ResetStep::Retire,
                    ResetStep::DisableInterrupts,
                    ResetStep::Attempt,
                    ResetStep::Drain,
                    ResetStep::Write {
                        port: 0xcf9,
                        value: 0x0f
                    },
                    ResetStep::Wait,
                    ResetStep::Returned,
                    ResetStep::Halt,
                ]
            );
        }
    }

    #[test]
    fn reset_plan_is_loaded_only_after_retirement_and_interrupt_disable() {
        use std::cell::Cell;
        let disabled = Cell::new(false);
        reset_sequence(
            || {
                assert!(
                    disabled.get(),
                    "plan acquired before terminal interrupt disable"
                );
                Err(ResetError::Walk)
            },
            || false,
            |step| {
                if step == ResetStep::DisableInterrupts {
                    disabled.set(true);
                }
            },
        );
        let mut reached = Vec::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reset_sequence(
                || panic!("plan acquired after failed retirement"),
                || panic!("chipset before AP departure"),
                |step| {
                    reached.push(step);
                    if step == ResetStep::Retire {
                        panic!("missing retirement ACK");
                    }
                },
            );
        }));
        assert!(result.is_err());
        assert_eq!(reached, vec![ResetStep::Retire]);
    }

    #[test]
    fn reset_without_fadt_only_uses_known_virtual_chipsets() {
        for (hv, id, allowed) in [
            (false, (0x8086, 0x29c0), false),
            (true, (0x8086, 0x29c0), true),
            (true, (0x8086, 0x1237), true),
            (true, (0xffff, 0xffff), false),
        ] {
            let mut steps = Vec::new();
            reset_sequence(
                || Err(ResetError::Disabled),
                || virtual_cf9(hv, id),
                |s| steps.push(s),
            );
            assert_eq!(steps.contains(&ResetStep::Chipset), allowed);
            assert_eq!(steps.last(), Some(&ResetStep::Halt));
        }
    }

    #[test]
    fn reset_disabled_missing_short_and_unsupported_never_write() {
        let refuse = |selection| {
            let mut steps = Vec::new();
            reset_sequence(|| selection, || false, |step| steps.push(step));
            assert_eq!(steps.first(), Some(&ResetStep::Retire));
            assert_eq!(steps.get(1), Some(&ResetStep::DisableInterrupts));
            assert!(matches!(steps.get(2), Some(ResetStep::Unavailable(_))));
            assert_eq!(steps.len(), 4);
            assert_eq!(steps.last(), Some(&ResetStep::Halt));
            assert_eq!(steps.len(), 4);
        };
        let bytes = reset_fixture();
        let fadt = parse_fadt(&bytes).unwrap();
        assert_eq!(
            qemu_reset_plan(false, Some(&fadt)),
            Err(ResetError::Disabled)
        );
        refuse(qemu_reset_plan(false, Some(&fadt)));
        assert_eq!(qemu_reset_plan(true, None), Err(ResetError::Missing));
        refuse(qemu_reset_plan(true, None));
        for length in 116..129 {
            let short = parse_fadt(&bytes[..length]).unwrap();
            assert_eq!(
                qemu_reset_plan(true, Some(&short)),
                Err(ResetError::Missing)
            );
            refuse(qemu_reset_plan(true, Some(&short)));
        }
        let mut no_support = bytes.clone();
        no_support[112..116].copy_from_slice(&0u32.to_le_bytes());
        let fadt = parse_fadt(&no_support).unwrap();
        assert_eq!(
            qemu_reset_plan(true, Some(&fadt)),
            Err(ResetError::UnsupportedFlag)
        );
        refuse(qemu_reset_plan(true, Some(&fadt)));
        // Exhaust each one-byte field, including reserved values, independently.
        for (offset, accepted) in [
            (116, &[1][..]),
            (117, &[8][..]),
            (118, &[0][..]),
            (119, &[0, 1][..]),
            (128, &[15][..]),
        ] {
            for value in 0..=u8::MAX {
                if accepted.contains(&value) {
                    continue;
                }
                let mut altered = bytes.clone();
                altered[offset] = value;
                let fadt = parse_fadt(&altered).unwrap();
                assert!(
                    qemu_reset_plan(true, Some(&fadt)).is_err(),
                    "offset={offset} value={value}"
                );
                refuse(qemu_reset_plan(true, Some(&fadt)));
            }
        }
        for address in [
            0,
            1,
            0xcf7,
            0xcfa,
            0xffff,
            0x1_0cf9,
            u32::MAX as u64,
            0x1_0000_0cf9,
            u64::MAX,
        ] {
            let mut altered = bytes.clone();
            altered[120..128].copy_from_slice(&address.to_le_bytes());
            let fadt = parse_fadt(&altered).unwrap();
            assert_eq!(qemu_reset_plan(true, Some(&fadt)), Err(ResetError::Address));
            refuse(qemu_reset_plan(true, Some(&fadt)));
        }
    }

    #[test]
    fn full_walk_reads_topology_reset_and_s5() {
        let (mut image, rsdp) = machine(4);
        let rsdp = parse_rsdp(&rsdp).unwrap();
        assert_eq!(rsdp.xsdt, Some(0x1000));
        let root = read_root(&mut image, &rsdp).unwrap();
        assert!(root.xsdt);
        assert_eq!(root.entries().len(), 2);
        let madt_at = root.find(b"APIC").unwrap();
        let (_, bytes) = read_table(&mut image, madt_at, Some(b"APIC")).unwrap();
        let madt = parse_madt(bytes).unwrap();
        assert_eq!(madt.enabled(), 4);
        assert_eq!(madt.ioapics().len(), 1);
        assert_eq!(madt.isos().len(), 2);
        assert_eq!(madt.other, 1);
        assert!(madt.has_apic(3) && !madt.has_apic(4));
        let fadt_at = root.find(b"FACP").unwrap();
        let (_, bytes) = read_table(&mut image, fadt_at, Some(b"FACP")).unwrap();
        let fadt = parse_fadt(bytes).unwrap();
        assert_eq!(fadt.dsdt_address(), Some(0x4000));
        assert_eq!(pm1_ports(&fadt), Ok((0x604, None)));
        let (gas, value) = fadt.reset.unwrap();
        assert_eq!((gas.space, gas.address, value), (SPACE_IO, 0xcf9, 6));
        let (_, dsdt) = read_table(&mut image, 0x4000, Some(b"DSDT")).unwrap();
        assert_eq!(s5_sleep_types(dsdt), Ok((0, 0)));
    }

    #[test]
    fn rsdt_used_without_xsdt() {
        let (mut image, _) = machine(1);
        let mut body = Vec::new();
        for address in [0x2000u32, 0x3000] {
            body.extend_from_slice(&address.to_le_bytes());
        }
        image.put(0x5000, &table(b"RSDT", 1, &body));
        let rsdp = parse_rsdp(&rsdp_v1(0x5000)).unwrap();
        assert_eq!(rsdp.xsdt, None);
        let root = read_root(&mut image, &rsdp).unwrap();
        assert!(!root.xsdt);
        assert_eq!(root.find(b"APIC"), Ok(0x2000));
    }

    #[test]
    fn rsdp_refusals() {
        assert_eq!(parse_rsdp(&[0; 10]), Err(Error::RsdpLength));
        let mut bad = rsdp_v1(0x5000);
        bad[0] = b'X';
        assert_eq!(parse_rsdp(&bad), Err(Error::RsdpSignature));
        let mut bad = rsdp_v1(0x5000);
        bad[16] ^= 1;
        assert_eq!(parse_rsdp(&bad), Err(Error::RsdpChecksum));
        let mut bad = rsdp_v2(0x1000, 0);
        bad[24] ^= 1;
        assert_eq!(parse_rsdp(&bad), Err(Error::RsdpExtendedChecksum));
        // A v2 RSDP truncated to its v1 part, or claiming more than given.
        let good = rsdp_v2(0x1000, 0);
        assert_eq!(parse_rsdp(&good[..20]), Err(Error::RsdpExtendedLength));
        let mut long = good.clone();
        long[20..24].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(parse_rsdp(&long), Err(Error::RsdpExtendedLength));
    }

    #[test]
    fn table_refusals() {
        let (mut image, _) = machine(2);
        // Checksum.
        image.0[0x2000 + 50] ^= 0x40;
        assert_eq!(
            read_table(&mut image, 0x2000, Some(b"APIC")).map(|(h, _)| h),
            Err(Error::Checksum)
        );
        // Signature.
        assert_eq!(
            read_table(&mut image, 0x3000, Some(b"APIC")).map(|(h, _)| h),
            Err(Error::Signature)
        );
        // Length below the header, above the cap, and past the memory.
        for length in [10u32, (MAX_TABLE_BYTES + 1) as u32, 0xf000] {
            image.0[0x3004..0x3008].copy_from_slice(&length.to_le_bytes());
            assert!(read_table(&mut image, 0x3000, None).is_err());
        }
        assert_eq!(
            read_table(&mut image, 0, None).map(|(h, _)| h),
            Err(Error::RootAddress)
        );
        assert_eq!(
            read_table(&mut image, 0xfff0, None).map(|(h, _)| h),
            Err(Error::Unreachable)
        );
    }

    #[test]
    fn root_refusals() {
        let (mut image, rsdp) = machine(2);
        let rsdp = parse_rsdp(&rsdp).unwrap();
        // A bad listed table is refused alone; the walk continues.
        image.0[0x3000 + 60] ^= 1;
        let root = read_root(&mut image, &rsdp).unwrap();
        assert_eq!(root.entries()[0].header, Err(Error::Checksum));
        assert_eq!(root.entries()[0].signature, *b"FACP");
        assert_eq!(root.find(b"FACP"), Err(Error::Checksum));
        assert_eq!(root.find(b"HPET"), Err(Error::Missing));
        assert_eq!(root.find(b"APIC"), Ok(0x2000));
        // A ragged XSDT body refuses the whole walk.
        image.put(0x1000, &table(b"XSDT", 1, &[0; 12]));
        assert_eq!(
            read_root(&mut image, &rsdp).map(|r| r.count),
            Err(Error::RootEntries)
        );
        // Too many entries.
        image.put(0x1000, &table(b"XSDT", 1, &vec![0; 8 * (MAX_TABLES + 1)]));
        assert_eq!(
            read_root(&mut image, &rsdp).map(|r| r.count),
            Err(Error::TooManyTables)
        );
        // A duplicate MADT is ambiguous.
        let mut body = Vec::new();
        for address in [0x2000u64, 0x2000] {
            body.extend_from_slice(&address.to_le_bytes());
        }
        image.put(0x1000, &table(b"XSDT", 1, &body));
        let root = read_root(&mut image, &rsdp).unwrap();
        assert_eq!(root.find(b"APIC"), Err(Error::Duplicate));
        // A root with a bad checksum refuses.
        image.0[0x1000 + 40] ^= 1;
        assert_eq!(
            read_root(&mut image, &rsdp).map(|r| r.count),
            Err(Error::Checksum)
        );
    }

    fn madt(entries: &[Vec<u8>]) -> Vec<u8> {
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        table(b"APIC", 3, &madt_body(&refs))
    }

    #[test]
    fn madt_entries() {
        let parsed = parse_madt(&madt(&[
            lapic(0, 0, 1),
            lapic(1, 1, 0),
            lapic(2, 2, 2),
            x2apic(300, 1, 7),
            ioapic(1, 0xfec0_0000, 0),
            iso(0, 2, 0),
            vec![5, 12, 0, 0, 0, 0, 0xe0, 0xfe, 0, 0, 0, 0],
        ]))
        .unwrap();
        assert_eq!(parsed.cpus().len(), 4);
        assert_eq!(parsed.enabled(), 2);
        assert_eq!(parsed.online_capable(), 1);
        assert_eq!(parsed.cpus()[3].kind, CpuKind::X2apic);
        assert_eq!(parsed.cpus()[3].uid, 7);
        assert!(parsed.has_apic(300) && parsed.has_apic(2) && !parsed.has_apic(1));
        assert_eq!(parsed.lapic_address, 0xfee0_0000);
    }

    #[test]
    fn madt_refusals() {
        // Zero, short and overlong entries; a wrong length for a known type.
        for bad in [
            vec![7, 0],
            vec![7, 1],
            vec![0, 6, 0, 0, 1, 0],
            vec![1, 10, 0, 0, 0, 0, 0xc0, 0xfe, 0, 0],
            vec![7, 40, 0, 0],
        ] {
            let mut bytes = madt(&[lapic(0, 0, 1)]);
            bytes.extend_from_slice(&bad);
            let length = bytes.len() as u32;
            bytes[4..8].copy_from_slice(&length.to_le_bytes());
            fix(&mut bytes, 9);
            assert!(parse_madt(&bytes).is_err(), "{bad:?}");
        }
        // Duplicate usable APIC IDs, but a disabled duplicate is fine.
        assert_eq!(
            parse_madt(&madt(&[lapic(0, 0, 1), lapic(1, 0, 1)])).map(|m| m.cpu_count),
            Err(Error::MadtDuplicateApic)
        );
        assert!(parse_madt(&madt(&[lapic(0, 0, 1), lapic(1, 0, 0)])).is_ok());
        // Too many entries.
        let many: Vec<Vec<u8>> = (0..=MAX_IOAPICS as u8).map(|i| ioapic(i, 0, 0)).collect();
        assert_eq!(
            parse_madt(&madt(&many)).map(|m| m.cpu_count),
            Err(Error::MadtTooMany)
        );
        let many: Vec<Vec<u8>> = (0..=MAX_CPUS as u32).map(|i| x2apic(i, 0, i)).collect();
        assert_eq!(
            parse_madt(&madt(&many)).map(|m| m.cpu_count),
            Err(Error::MadtTooMany)
        );
    }

    #[test]
    fn fadt_fields_and_refusals() {
        // A revision-1 FADT has no reset register and no X fields.
        let short = table(b"FACP", 1, &fadt_body(0x4000, 0x604, 0, 116));
        let fadt = parse_fadt(&short).unwrap();
        assert_eq!(fadt.reset, None);
        assert_eq!(fadt.x_pm1a_cnt, None);
        assert_eq!(pm1_ports(&fadt), Ok((0x604, None)));
        assert_eq!(
            parse_fadt(&table(b"FACP", 1, &[0; 40])).map(|f| f.length),
            Err(Error::FadtLength)
        );
        let mut body = fadt_body(0x4000, 0x604, 0x608, 244);
        // X_PM1a agreeing with the legacy port is fine; disagreeing refuses.
        let put_x = |body: &mut Vec<u8>, at: usize, space: u8, width: u8, address: u64| {
            let at = at - HEADER_BYTES;
            body[at] = space;
            body[at + 1] = width;
            body[at + 4..at + 12].copy_from_slice(&address.to_le_bytes());
        };
        put_x(&mut body, 172, SPACE_IO, 16, 0x604);
        let fadt = parse_fadt(&table(b"FACP", 5, &body)).unwrap();
        assert_eq!(pm1_ports(&fadt), Ok((0x604, Some(0x608))));
        put_x(&mut body, 172, SPACE_IO, 16, 0x704);
        let fadt = parse_fadt(&table(b"FACP", 5, &body)).unwrap();
        assert_eq!(pm1_ports(&fadt), Err(PowerError::Pm1Ambiguous));
        put_x(&mut body, 172, SPACE_MEMORY, 16, 0x604);
        let fadt = parse_fadt(&table(b"FACP", 5, &body)).unwrap();
        assert_eq!(pm1_ports(&fadt), Err(PowerError::Pm1NotIo));
        put_x(&mut body, 172, SPACE_IO, 32, 0x604);
        let fadt = parse_fadt(&table(b"FACP", 5, &body)).unwrap();
        assert_eq!(pm1_ports(&fadt), Err(PowerError::Pm1Width));
        // Hardware-reduced and absent PM1a.
        let mut body = fadt_body(0x4000, 0, 0, 244);
        let fadt = parse_fadt(&table(b"FACP", 5, &body)).unwrap();
        assert_eq!(pm1_ports(&fadt), Err(PowerError::Pm1aAbsent));
        body[112 - HEADER_BYTES..116 - HEADER_BYTES]
            .copy_from_slice(&FADT_HW_REDUCED.to_le_bytes());
        let fadt = parse_fadt(&table(b"FACP", 5, &body)).unwrap();
        assert_eq!(pm1_ports(&fadt), Err(PowerError::HardwareReduced));
        // Disagreeing DSDT pointers are ambiguous.
        let mut body = fadt_body(0x4000, 0x604, 0, 244);
        body[140 - HEADER_BYTES..148 - HEADER_BYTES].copy_from_slice(&0x5000u64.to_le_bytes());
        let fadt = parse_fadt(&table(b"FACP", 5, &body)).unwrap();
        assert_eq!(fadt.dsdt_address(), None);
    }

    #[test]
    fn s5_refuses_buffer_bytes_as_root_identity() {
        // Name (BUF0, Buffer (11) { the finding's apparent Name(\\_S5_) }).
        // Buffer PkgLength = length byte + ByteConst size + 11 data bytes.
        let dsdt = s5_dsdt(&[
            0x08, b'B', b'U', b'F', b'0', 0x11, 0x0e, 0x0a, 0x0b, 0x08, 0x5c, b'_', b'S', b'5',
            b'_', 0x12, 0x04, 0x02, 0x00, 0x01,
        ]);
        assert!(s5_sleep_types(&dsdt).is_err());
    }

    #[test]
    fn s5_refuses_nonroot_scope_identity() {
        // Scope (\\_SB_) { Name (_S5_, Package (2) { Zero, One }) }.
        let dsdt = s5_dsdt(&[
            0x10, 0x10, 0x5c, b'_', b'S', b'B', b'_', 0x08, b'_', b'S', b'5', b'_', 0x12, 0x04,
            0x02, 0x00, 0x01,
        ]);
        assert!(s5_sleep_types(&dsdt).is_err());
    }

    #[test]
    fn s5_refuses_method_body_identity_even_with_root_prefix() {
        // Method (MTH0, 0) { Name (\\_S5_, Package (2) { Zero, One }) }.
        let dsdt = s5_dsdt(&[
            0x14, 0x11, b'M', b'T', b'H', b'0', 0x00, 0x08, 0x5c, b'_', b'S', b'5', b'_', 0x12,
            0x04, 0x02, 0x00, 0x01,
        ]);
        assert!(s5_sleep_types(&dsdt).is_err());
    }

    #[test]
    fn s5_accepts_later_root_name() {
        // A real root object reached by skipping a complete preceding Name.
        let mut aml = vec![0x08, b'N', b'U', b'M', b'0', 0x00];
        aml.extend_from_slice(S5_QEMU);
        assert_eq!(s5_sleep_types(&s5_dsdt(&aml)), Ok((0, 0)));
    }

    #[test]
    fn s5_walks_known_root_terms() {
        let mut terms: Vec<Vec<u8>> = vec![
            b"\x08STR0\x0dhello\0".to_vec(),
            b"\x08NUM0\x0effffffff".to_vec(),
            b"\x06\\NUM0\\ALS0".to_vec(),
            b"\x08\x2e_SB_NUM0\x01".to_vec(),
            b"\x08\x2f\x03_SB_PCI0NUM0\xff".to_vec(),
            b"\x08^NUM0\x0b\x00\x00".to_vec(),
            b"\x5b\x80REG0\x01\x0b\x00\x06\x0a\x02".to_vec(),
            b"\x5b\x01MTX0\x00".to_vec(),
            b"\x5b\x02EVT0".to_vec(),
            b"\x15EXT0\x08\x00".to_vec(),
            scope(b"\\_SB_", &[0xfe]),
        ];
        // Opaque package bodies need no evaluation. The embedded unknown byte
        // must never be treated as a root term. Exercise all length widths.
        for opcode in [
            0x11u16, 0x12, 0x13, 0x14, 0xa0, 0xa1, 0xa2, 0x5b81, 0x5b82, 0x5b83, 0x5b84, 0x5b85,
            0x5b86, 0x5b87,
        ] {
            for length in [
                &[2][..],
                &[0x43, 0][..],
                &[0x84, 0, 0][..],
                &[0xc5, 0, 0, 0][..],
            ] {
                let mut term = if opcode > 255 {
                    opcode.to_be_bytes().to_vec()
                } else {
                    vec![opcode as u8]
                };
                term.extend_from_slice(length);
                term.push(0xfe);
                terms.push(term);
            }
        }
        for value in [
            b"\x11\x03\x00\xfe".as_slice(),
            b"\x12\x02\x00",
            b"\x13\x02\x00",
        ] {
            let mut term = b"\x08OBJ0".to_vec();
            term.extend_from_slice(value);
            terms.push(term);
        }
        for term in terms {
            let mut aml = term.clone();
            aml.extend_from_slice(S5_QEMU);
            assert_eq!(s5_sleep_types(&s5_dsdt(&aml)), Ok((0, 0)), "{term:x?}");
            // Also prove that the whole TermList, after the candidate, is walked.
            let mut aml = S5_QEMU.to_vec();
            aml.extend_from_slice(&term);
            assert_eq!(s5_sleep_types(&s5_dsdt(&aml)), Ok((0, 0)), "{term:x?}");
        }
    }

    #[test]
    fn s5_operation_region_name_operands() {
        // Intel-style NVS region. Both operands are references, not evaluated.
        let mut aml = b"\x08PNVB\x0c\x00\x00\x10\x00\x08PNVL\x0b\x00\x10".to_vec();
        aml.extend_from_slice(b"\x5b\x80PNVA\x00PNVBPNVL");
        aml.extend_from_slice(S5_QEMU);
        assert_eq!(s5_sleep_types(&s5_dsdt(&aml)), Ok((0, 0)));
        for operands in [
            b"\\PNVB\x01".as_slice(),
            b"\x00^PNVL",
            b"\x2e_SB_PNVB\x2f\x02_SB_PNVL",
        ] {
            let mut term = b"\x5b\x80PNVA\x00".to_vec();
            term.extend_from_slice(operands);
            assert_s5_skips_exact_term(&term);
        }
        for truncated in [b"PNV".as_slice(), b"PNVBPNV", b"\\\x2e_SB_PNV"] {
            let mut term = b"\x5b\x80PNVA\x00".to_vec();
            term.extend_from_slice(truncated);
            let mut aml = scope(b"\\\0", &term);
            aml.extend_from_slice(S5_QEMU);
            assert_eq!(s5_sleep_types(&s5_dsdt(&aml)), Err(S5Error::PackageLength));
        }
        // Expressions (and Revision here) remain outside the operand subset.
        for operand in [b"\x72\x00\x01\x00".as_slice(), b"\x5b\x30", b"\x5b\xfe"] {
            for prefix in [b"\x5b\x80PNVA\x00".as_slice(), b"\x5b\x80PNVA\x00PNVB"] {
                let mut aml = S5_QEMU.to_vec();
                aml.extend_from_slice(prefix);
                let offset = HEADER_BYTES + aml.len();
                aml.extend_from_slice(operand);
                aml.push(1);
                let opcode = if operand[0] == 0x5b {
                    0x5b00 | u16::from(operand[1])
                } else {
                    u16::from(operand[0])
                };
                assert_eq!(
                    s5_sleep_types(&s5_dsdt(&aml)),
                    Err(S5Error::RootIdentity { opcode, offset })
                );
            }
        }
    }

    #[test]
    fn s5_name_reference_values() {
        for reference in [
            b"PNVB".as_slice(),
            b"\\PNVB",
            b"^^PNVB",
            b"\x2e_SB_PNVB",
            b"\\\x2f\x03_SB_PCI0PNVB",
        ] {
            let mut term = b"\x08REF0".to_vec();
            term.extend_from_slice(reference);
            assert_s5_skips_exact_term(&term);
            // The following parent bytes must not complete a truncated name.
            let mut aml = scope(b"\\\0", &term[..term.len() - 1]);
            aml.extend_from_slice(S5_QEMU);
            assert_eq!(s5_sleep_types(&s5_dsdt(&aml)), Err(S5Error::PackageLength));
        }
        assert_eq!(
            s5_sleep_types(&s5_dsdt(b"\x08_S5_PNVB")),
            Err(S5Error::NotNamePackage)
        );
    }

    #[test]
    fn s5_name_revision_value() {
        assert_s5_skips_exact_term(b"\x08REV0\x5b\x30");
        for (value, opcode) in [
            (b"\x5b".as_slice(), 0x5b),
            (b"\x5b\x31", 0x5b31),
            (b"\x5b\xfe", 0x5bfe),
        ] {
            let mut term = b"\x08REV0".to_vec();
            term.extend_from_slice(value);
            let mut aml = scope(b"\\\0", &term);
            aml.extend_from_slice(S5_QEMU);
            assert_eq!(
                s5_sleep_types(&s5_dsdt(&aml)),
                Err(S5Error::RootIdentity {
                    opcode,
                    offset: HEADER_BYTES + 9
                })
            );
        }
        assert_eq!(
            s5_sleep_types(&s5_dsdt(b"\x08_S5_\x5b\x30")),
            Err(S5Error::NotNamePackage)
        );
    }

    fn assert_s5_skips_exact_term(term: &[u8]) {
        for after in [false, true] {
            let mut aml = if after { S5_QEMU.to_vec() } else { vec![] };
            aml.extend_from_slice(term);
            if !after {
                aml.extend_from_slice(S5_QEMU);
            }
            assert_eq!(s5_sleep_types(&s5_dsdt(&aml)), Ok((0, 0)), "{term:x?}");
            let offset = HEADER_BYTES + aml.len();
            aml.extend_from_slice(b"\x5b\xfe");
            assert_eq!(
                s5_sleep_types(&s5_dsdt(&aml)),
                Err(S5Error::RootIdentity {
                    opcode: 0x5bfe,
                    offset
                })
            );
        }
    }

    // First-party encoding from ACPI grammar, not captured firmware bytes.
    fn scope(name: &[u8], terms: &[u8]) -> Vec<u8> {
        let payload = name.len() + terms.len();
        let mut aml = vec![0x10];
        if payload + 1 < 64 {
            aml.push((payload + 1) as u8);
        } else {
            let length = payload + 2;
            assert!(length < 4096);
            aml.extend_from_slice(&[0x40 | (length & 0xf) as u8, (length >> 4) as u8]);
        }
        aml.extend_from_slice(name);
        aml.extend_from_slice(terms);
        aml
    }

    #[test]
    fn s5_accepts_qemu_root_scope_layout() {
        // QEMU v8.2.2 hw/i386/acpi-build.c:1611-1636 places all three
        // literal sleep packages together inside Scope (\).
        let mut sleeps = b"\x08_S3_\x12\x06\x04\x01\x01\x00\x00".to_vec();
        sleeps.extend_from_slice(b"\x08_S4_\x12\x08\x04\x0a\x02\x0a\x02\x00\x00");
        sleeps.extend_from_slice(S5_QEMU);
        // build_dbg_aml's root-scope shape: SystemIO DBG region at 0x402,
        // a byte field and a method. Opaque method bodies are minimized.
        let mut debug = b"\x5b\x80DBG_\x01\x0b\x02\x04\x01".to_vec();
        debug.extend_from_slice(b"\x5b\x81\x0bDBG_\x01DBGB\x08");
        debug.extend_from_slice(b"\x14\x06DBUG\x01");
        let mut aml = scope(b"\\\0", &debug);
        // Q35 also emits root PICF and _PIC (one argument).
        aml.extend_from_slice(b"\x08PICF\x00\x14\x0c_PIC\x01\x70\x68PICF");
        aml.extend_from_slice(&scope(b"\\\0", &sleeps));
        aml.extend_from_slice(b"\x08NUM1\x01");
        assert_eq!(s5_sleep_types(&s5_dsdt(&aml)), Ok((0, 0)));
    }

    #[test]
    fn s5_root_scope_nesting_and_resumption() {
        let mut nested = S5_QEMU.to_vec();
        for _ in 0..64 {
            nested = scope(b"\\\0", &nested);
        }
        assert_eq!(s5_sleep_types(&s5_dsdt(&nested)), Ok((0, 0)));
        assert_eq!(
            s5_sleep_types(&s5_dsdt(&scope(b"\\\0", &nested))),
            Err(S5Error::PackageLength)
        );
        // Returning from empty/nested/sibling scopes must resume the parent.
        let mut siblings = scope(b"\\\0", &scope(b"\\\0", &[]));
        siblings.extend_from_slice(&scope(b"\\\0", S5_QEMU));
        siblings.extend_from_slice(&scope(b"\\\0", &[]));
        assert_eq!(s5_sleep_types(&s5_dsdt(&siblings)), Ok((0, 0)));
        for name in [b"\\_SB_".as_slice(), b"DEV0", b"\\\x2e_SB_PCI0"] {
            let hidden = scope(name, &scope(b"\\\0", S5_QEMU));
            assert_eq!(s5_sleep_types(&s5_dsdt(&hidden)), Err(S5Error::NotFound));
        }
    }

    #[test]
    fn s5_root_scope_unknown_location() {
        for unknown in [vec![0x70], vec![0x5b, 0xfe], vec![0x5b]] {
            for after in [false, true] {
                let mut terms = if after { S5_QEMU.to_vec() } else { vec![] };
                let offset = HEADER_BYTES + 8 + terms.len();
                terms.extend_from_slice(&unknown);
                // Keep the one-byte extended opcode truncated at scope end.
                let mut aml = scope(b"\\\0", &scope(b"\\\0", &terms));
                if !after {
                    aml.extend_from_slice(S5_QEMU);
                }
                let opcode = match unknown.as_slice() {
                    [0x70] => 0x70,
                    [0x5b, 0xfe] => 0x5bfe,
                    _ => 0x5b,
                };
                assert_eq!(
                    s5_sleep_types(&s5_dsdt(&aml)),
                    Err(S5Error::RootIdentity { opcode, offset })
                );
            }
        }
    }

    #[test]
    fn s5_root_scope_enforces_parent_bounds() {
        for truncated in [
            b"\x08NUM0\x0a".as_slice(), // integer byte lies outside scope
            b"\x08STR0\x0dtext",        // string terminator lies outside scope
            b"\x11\x04\x00",            // opaque package crosses scope end
            b"\x10\x06\\\0",            // child scope crosses parent end
            b"\x10\x02\\",              // root name crosses child end
        ] {
            let mut aml = scope(b"\\\0", truncated);
            aml.push(0); // tempting out-of-scope data; never consumed
            aml.extend_from_slice(S5_QEMU);
            assert_eq!(s5_sleep_types(&s5_dsdt(&aml)), Err(S5Error::PackageLength));
        }
    }

    #[test]
    fn s5_unknown_opcode_records_location() {
        for unknown in [vec![0x70], vec![0x5b, 0xfe]] {
            for prefix in [vec![], S5_QEMU.to_vec(), b"\x08NUM0\x00".to_vec()] {
                let offset = HEADER_BYTES + prefix.len();
                let opcode = if unknown.len() == 1 { 0x70 } else { 0x5bfe };
                let mut aml = prefix;
                aml.extend_from_slice(&unknown);
                if !aml.windows(4).any(|w| w == b"_S5_") {
                    aml.extend_from_slice(S5_QEMU);
                }
                assert_eq!(
                    format!("{:?}", s5_sleep_types(&s5_dsdt(&aml))),
                    format!("Err(RootIdentity {{ opcode: {opcode}, offset: {offset} }})")
                );
            }
        }
    }

    #[test]
    fn s5_walk_bounds_and_root_names() {
        let mut valid = b"\x08\\\x2f\x01_S5_".to_vec();
        valid.extend_from_slice(&S5_QEMU[5..]);
        assert_eq!(s5_sleep_types(&s5_dsdt(&valid)), Ok((0, 0)));
        for name in [b"\x08^_S5_".as_slice(), b"\x08\x2e_SB__S5_"] {
            let mut aml = name.to_vec();
            aml.extend_from_slice(&S5_QEMU[5..]);
            assert!(s5_sleep_types(&s5_dsdt(&aml)).is_err());
        }
        for bad in [
            b"\x10\x00".as_slice(),
            b"\x10\x41\x00",
            b"\x10\x50\x00",
            b"\x10\x3f",
            b"\x08STR0\x0dunterminated",
            b"\x08\x2f\x00",
            b"\x5b\x80REG0\x00\x70",
        ] {
            let mut aml = bad.to_vec();
            aml.extend_from_slice(S5_QEMU);
            assert!(s5_sleep_types(&s5_dsdt(&aml)).is_err(), "{bad:x?}");
        }
    }

    #[test]
    fn s5_initial_root_package() {
        let with = |aml: &[u8]| s5_sleep_types(&s5_dsdt(aml));
        assert_eq!(with(S5_QEMU), Ok((0, 0)));
        // Root-prefixed, byte-prefixed values, two-byte package length.
        assert_eq!(
            with(&[
                0x08, b'\\', b'_', b'S', b'5', b'_', 0x12, 0x49, 0x00, 0x04, 0x0a, 0x07, 0x0a,
                0x05, 0, 0
            ]),
            Ok((7, 5))
        );
        assert_eq!(
            with(&[
                0x08, b'_', b'S', b'5', b'_', 0x12, 0x06, 0x02, 0x0b, 0x05, 0x00, 0x01
            ]),
            Ok((5, 1))
        );
        // Absent, twice, a method, too few elements, a non-integer element,
        // a value wider than SLP_TYP, and truncated packages.
        assert_eq!(with(&[]), Err(S5Error::NotFound));
        assert_eq!(with(&[0x5b, 0x80]), Err(S5Error::PackageLength));
        let mut twice = S5_QEMU.to_vec();
        twice.extend_from_slice(S5_QEMU);
        assert_eq!(with(&twice), Err(S5Error::Ambiguous));
        assert_eq!(
            with(&[0x14, 0x08, b'_', b'S', b'5', b'_', 0x00, 0xa4, 0x00]),
            Err(S5Error::NotFound)
        );
        assert_eq!(
            with(&[0x08, b'_', b'S', b'5', b'_', 0x12, 0x04, 0x01, 0x0a, 0x05]),
            Err(S5Error::Elements)
        );
        assert_eq!(
            with(&[
                0x08, b'_', b'S', b'5', b'_', 0x12, 0x05, 0x02, 0x70, 0x00, 0x00
            ]),
            Err(S5Error::ElementEncoding)
        );
        assert_eq!(
            with(&[
                0x08, b'_', b'S', b'5', b'_', 0x12, 0x05, 0x02, 0x0a, 0x08, 0x00
            ]),
            Err(S5Error::Value)
        );
        assert_eq!(
            with(&[0x08, b'_', b'S', b'5', b'_', 0x12, 0x30, 0x02, 0x00, 0x00]),
            Err(S5Error::PackageLength)
        );
        assert_eq!(
            with(&[0x08, b'_', b'S', b'5', b'_', 0x12, 0x06, 0x02, 0x0a]),
            Err(S5Error::PackageLength)
        );
        assert_eq!(
            with(&[0x08, b'_', b'S', b'5', b'_', 0x12]),
            Err(S5Error::PackageLength)
        );
        assert_eq!(
            with(b"_S5_"),
            Err(S5Error::RootIdentity {
                opcode: 0x5f,
                offset: HEADER_BYTES
            })
        );
        assert_eq!(s5_sleep_types(&[0; 10]), Err(S5Error::NotFound));
    }

    fn memory_map(rows: &[(u64, u64, u32)]) -> Vec<u8> {
        let mut tag = vec![6, 0, 0, 0, 0, 0, 0, 0, 24, 0, 0, 0, 0, 0, 0, 0];
        for &(base, length, kind) in rows {
            tag.extend_from_slice(&base.to_le_bytes());
            tag.extend_from_slice(&length.to_le_bytes());
            tag.extend_from_slice(&kind.to_le_bytes());
            tag.extend_from_slice(&0u32.to_le_bytes());
        }
        let size = tag.len() as u32;
        tag[4..8].copy_from_slice(&size.to_le_bytes());
        tag
    }

    #[test]
    fn access_policy() {
        const G: u64 = 1 << 30;
        const M: u64 = 1 << 20;
        // q35 at -m 2G: tables at the top of low RAM, typed reserved, with
        // ordinary RAM below and the PCI hole above.
        let map = memory_map(&[
            (0x10_0000, 0x7fe0_0000 - 0x10_0000, 1),
            (0x7ffe_0000, 0x2_0000, MEMORY_RESERVED),
            (0x8000_0000, 2 * M, 1),
            (3 * G, 4 * M, MEMORY_ACPI_RECLAIM),
            (3 * G + 4 * M, 2 * M, MEMORY_ACPI_NVS),
            (5 * G, 8 * M, MEMORY_ACPI_RECLAIM),
        ]);
        let map = Some(map.as_slice());
        assert_eq!(admit(0x7fe_0040, 0x2000, map), Ok(Access::Identity));
        assert_eq!(admit(G - 36, 36, None), Ok(Access::Identity));
        assert_eq!(admit(0, 36, map), Err(AccessError::Empty));
        assert_eq!(admit(G, 0, map), Err(AccessError::Empty));
        assert_eq!(admit(G - 4, 36, map), Err(AccessError::Straddle));
        assert_eq!(
            admit(0x7ffe_0040, 0x2400, map),
            Ok(Access::Window {
                base: 0x7fe0_0000,
                pages: 1,
                offset: 0x1_e0040
            })
        );
        // Reserved row below 2 GiB but above 1 GiB.
        let low = memory_map(&[(0x7ffe_0000, 0x2_0000, MEMORY_RESERVED)]);
        assert_eq!(
            admit(0x7ffe_0040, 0x2400, Some(&low)),
            Ok(Access::Window {
                base: 0x7fe0_0000,
                pages: 1,
                offset: 0x1_e0040
            })
        );
        // Past the row's end, and with no memory map at all.
        assert_eq!(
            admit(0x7fff_f000, 0x2000, Some(&low)),
            Err(AccessError::NotFirmwareMemory)
        );
        assert_eq!(admit(0x7ffe_0040, 36, None), Err(AccessError::NoMemoryMap));
        // Usable RAM (or a BAR, absent from the map) is never mapped.
        assert_eq!(
            admit(0x8000_0000, 36, map),
            Err(AccessError::NotFirmwareMemory)
        );
        assert_eq!(admit(4 * G, 36, map), Err(AccessError::NotFirmwareMemory));
        // Adjacent reclaim and NVS rows cover one range across them; an
        // unaligned range spans two pages.
        assert_eq!(
            admit(3 * G + 3 * M, 2 << 20, map),
            Ok(Access::Window {
                base: 3 * G + 2 * M,
                pages: 2,
                offset: M
            })
        );
        // A range needing three pages is too long for the scratch view,
        // even inside firmware memory; the largest table never needs more
        // than two.
        assert_eq!(
            admit(5 * G + M, 4 << 20, Some(&memory_map(&[(5 * G, 8 * M, 3)]))),
            Err(AccessError::TooLong)
        );
        assert_eq!(admit(5 * G + M, MAX_TABLE_BYTES, map).map(|_| ()), Ok(()));
        // Overflow and the physical limit.
        assert_eq!(admit(u64::MAX - 8, 36, map), Err(AccessError::TooLong));
        // A malformed memory map has no rows.
        let mut bad = memory_map(&[(3 * G, 4 * M, 3)]);
        bad[8] = 20;
        assert_eq!(memory_map_entries(&bad).count(), 0);
        assert_eq!(
            admit(3 * G, 36, Some(&bad)),
            Err(AccessError::NotFirmwareMemory)
        );
        // A gap between rows refuses.
        let gap = memory_map(&[(3 * G, M, 3), (3 * G + 2 * M, M, 3)]);
        assert_eq!(
            admit(3 * G, (2 << 20) + 36, Some(&gap)),
            Err(AccessError::NotFirmwareMemory)
        );
    }

    #[test]
    fn pm1_value_keeps_other_bits() {
        assert_eq!(pm1_sleep_value(0x0001, 5, false), 0x1401);
        assert_eq!(pm1_sleep_value(0x3c01, 0, true), 0x2001);
        assert_eq!(pm1_sleep_value(0xffff, 7, true), 0xffff);
    }

    fn legacy_steps() -> Vec<LegacyStep> {
        let mut steps = Vec::new();
        legacy_reset_sequence(|step| steps.push(step));
        steps
    }

    /// The fallback never stops silently: the power-button notice comes after
    /// every reset write and before the last resort, the failure line comes
    /// last, and every wait is bounded.
    #[test]
    fn legacy_restart_tells_the_user_before_it_can_stop() {
        let steps = legacy_steps();
        let position = |wanted: LegacyStep| steps.iter().position(|&step| step == wanted);
        let notice = position(LegacyStep::NotTakingEffect).expect("power-button notice");
        let fault = position(LegacyStep::TripleFault).expect("triple fault");
        let last_write = steps
            .iter()
            .rposition(|step| matches!(step, LegacyStep::Write { .. }))
            .unwrap();
        assert!(last_write < notice && notice < fault);
        assert_eq!(steps.last(), Some(&LegacyStep::Failed));
        assert_eq!(steps.first(), Some(&LegacyStep::Announce));
        for step in &steps {
            if let LegacyStep::Wait { cycles } = step {
                assert!(*cycles <= LEGACY_WAIT_CYCLES, "unbounded wait {cycles}");
            }
            if let LegacyStep::KeyboardReady { polls } = step {
                assert!(*polls <= 0x1_0000);
            }
        }
        // Each reset write is followed by a bounded wait before the next
        // mechanism or the notice.
        for (index, step) in steps.iter().enumerate() {
            if *step
                == (LegacyStep::Write {
                    port: 0xcf9,
                    value: 0x06,
                })
                || *step
                    == (LegacyStep::Write {
                        port: 0x64,
                        value: 0xfe,
                    })
            {
                assert!(matches!(steps[index + 1], LegacyStep::Wait { .. }));
            }
        }
    }

    #[test]
    fn legacy_restart_messages_name_the_power_button() {
        for text in [RESTART_NOT_TAKING_EFFECT, RESTART_FAILED] {
            assert!(text.starts_with("ABSD RESTART "));
            assert!(text.contains("hold the power button"));
            assert!(text.ends_with('\n') && text.is_ascii());
        }
    }
}
