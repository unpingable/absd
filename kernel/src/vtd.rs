//! Bounded Q35-only VT-d table facts, not an execution or settlement proof.
//! Original implementation from Intel D51397-016 revision 4.1, sections
//! 8.1, 8.3, 8.3.1, 9.1, 9.3, 9.8 and 11.4.2-11.4.6.
//! No QEMU or Linux implementation is incorporated.

pub mod operator;
pub mod scope;
pub mod select;
pub mod service;
pub mod unit;

pub const MAX_DMAR_BYTES: usize = 4096;
pub const MAX_SCOPES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Requester {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dmar {
    pub haw: u8,
    pub register_base: u64,
    pub include_all: bool,
    endpoints: [u64; 4],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DmarError {
    Length,
    Signature,
    Revision,
    Checksum,
    Reserved,
    AddressWidth,
    MissingUnit,
    MultipleUnits,
    Segment,
    RegisterBase,
    UnsupportedStructure,
    ScopeLength,
    ScopeLimit,
    UnsupportedScope,
    ScopeAddress,
    DuplicateScope,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeError {
    NotRootEndpoint,
    NotCovered,
}

pub fn parse_dmar(data: &[u8]) -> Result<Dmar, DmarError> {
    if !(48..=MAX_DMAR_BYTES).contains(&data.len()) {
        return Err(DmarError::Length);
    }
    if &data[..4] != b"DMAR" {
        return Err(DmarError::Signature);
    }
    if u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize != data.len() {
        return Err(DmarError::Length);
    }
    if data[8] != 1 {
        return Err(DmarError::Revision);
    }
    if data.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) != 0 {
        return Err(DmarError::Checksum);
    }
    if data[37] & !7 != 0 || data[38..48].iter().any(|b| *b != 0) {
        return Err(DmarError::Reserved);
    }
    let haw = data[36].checked_add(1).ok_or(DmarError::AddressWidth)?;
    if !(12..=52).contains(&haw) {
        return Err(DmarError::AddressWidth);
    }
    let mut unit = None;
    let mut offset = 48;
    while offset < data.len() {
        let header = data.get(offset..offset + 4).ok_or(DmarError::Length)?;
        if u16::from_le_bytes([header[0], header[1]]) != 0 {
            // Includes RMRR: no unity mapping or reserved-memory exception.
            return Err(DmarError::UnsupportedStructure);
        }
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if len < 16 {
            return Err(DmarError::Length);
        }
        let end = offset.checked_add(len).ok_or(DmarError::Length)?;
        let drhd = data.get(offset..end).ok_or(DmarError::Length)?;
        if unit.is_some() {
            return Err(DmarError::MultipleUnits);
        }
        if drhd[4] & !1 != 0 || drhd[5] != 0 {
            return Err(DmarError::Reserved);
        }
        if drhd[6..8] != [0, 0] {
            return Err(DmarError::Segment);
        }
        let base = u64::from_le_bytes(drhd[8..16].try_into().unwrap());
        if base == 0 || base & 4095 != 0 || base >= (1u64 << haw) {
            return Err(DmarError::RegisterBase);
        }
        let mut declaration = Dmar {
            haw,
            register_base: base,
            include_all: drhd[4] & 1 != 0,
            endpoints: [0; 4],
        };
        let mut scope_offset = 16;
        let mut scope_count = 0;
        let mut ioapic = false;
        while scope_offset < drhd.len() {
            scope_count += 1;
            if scope_count > MAX_SCOPES {
                return Err(DmarError::ScopeLimit);
            }
            let header = drhd
                .get(scope_offset..scope_offset + 2)
                .ok_or(DmarError::ScopeLength)?;
            // Exactly one path hop. No bridge traversal or alias inference.
            if header[1] != 8 {
                return Err(DmarError::ScopeLength);
            }
            let scope = drhd
                .get(scope_offset..scope_offset + 8)
                .ok_or(DmarError::ScopeLength)?;
            if scope[2..4] != [0, 0] {
                return Err(DmarError::Reserved);
            }
            if scope[6] > 31 || scope[7] > 7 {
                return Err(DmarError::ScopeAddress);
            }
            match scope[0] {
                1 => {
                    if scope[4] != 0 {
                        return Err(DmarError::Reserved);
                    }
                    if scope[5] != 0 {
                        return Err(DmarError::ScopeAddress);
                    }
                    let devfn = usize::from(scope[6]) * 8 + usize::from(scope[7]);
                    let bit = 1u64 << (devfn % 64);
                    if declaration.endpoints[devfn / 64] & bit != 0 {
                        return Err(DmarError::DuplicateScope);
                    }
                    declaration.endpoints[devfn / 64] |= bit;
                }
                3 => {
                    // Q35's root-complex IOAPIC scope is ff:00.0.
                    // It contributes no PCI DMA grant or interrupt claim.
                    if scope[5..8] != [255, 0, 0] {
                        return Err(DmarError::ScopeAddress);
                    }
                    if ioapic {
                        return Err(DmarError::DuplicateScope);
                    }
                    ioapic = true;
                }
                _ => return Err(DmarError::UnsupportedScope),
            }
            scope_offset += 8;
        }
        unit = Some(declaration);
        offset = end;
    }
    unit.ok_or(DmarError::MissingUnit)
}

impl Dmar {
    pub fn covers_root_endpoint(&self, requester: Requester) -> Result<(), ScopeError> {
        if requester.bus != 0 || requester.device > 31 || requester.function > 7 {
            return Err(ScopeError::NotRootEndpoint);
        }
        let devfn = usize::from(requester.device) * 8 + usize::from(requester.function);
        if self.include_all || self.endpoints[devfn / 64] & (1 << (devfn % 64)) != 0 {
            Ok(())
        } else {
            Err(ScopeError::NotCovered)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Caps {
    pub haw: u8,
    pub mgaw: u8,
    pub domain_bits: u8,
    /// Actual invalidation register offset; the address register is eight bytes earlier.
    pub iotlb_offset: u64,
    pub fault_offset: u64,
    pub fault_records: u16,
    pub cm: bool,
    pub drd: bool,
    pub dwd: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapError {
    AddressWidth,
    UnsupportedWidth,
    DomainWidth,
    RegisterRange,
    RegisterOverlap,
    /// CAP.RWBF: the write-buffer flush's completion polarity is unverified
    /// (docs/VTD.md, top), so a unit that needs the flush is not used.
    WriteBuffer,
}

impl Caps {
    pub fn decode(cap: u64, ecap: u64, haw: u8, mmio_len: u64) -> Result<Self, CapError> {
        if !(12..=52).contains(&haw) {
            return Err(CapError::AddressWidth);
        }
        let mgaw = (((cap >> 16) & 63) + 1) as u8;
        if cap & (1 << 9) == 0 || mgaw < 39 {
            return Err(CapError::UnsupportedWidth);
        }
        let nd = (cap & 7) as u8;
        if nd == 7 {
            return Err(CapError::DomainWidth);
        }
        if cap & (1 << 4) != 0 && !cfg!(absd_mutant_vtd_closed_rwbf_admitted) {
            return Err(CapError::WriteBuffer);
        }
        let iotlb_base = ((ecap >> 8) & 0x3ff) * 16;
        let fault_offset = ((cap >> 24) & 0x3ff) * 16;
        let fault_records = (((cap >> 40) & 255) + 1) as u16;
        let iotlb_end = iotlb_base.checked_add(16).ok_or(CapError::RegisterRange)?;
        let fault_end = fault_offset
            .checked_add(u64::from(fault_records) * 16)
            .ok_or(CapError::RegisterRange)?;
        // Narrow profile: variable blocks must not overlap fixed registers.
        if iotlb_base < 0xf0 || fault_offset < 0x100 || iotlb_end > mmio_len || fault_end > mmio_len
        {
            return Err(CapError::RegisterRange);
        }
        if iotlb_base < fault_end && fault_offset < iotlb_end {
            return Err(CapError::RegisterOverlap);
        }
        Ok(Self {
            haw,
            mgaw,
            domain_bits: 4 + nd * 2,
            iotlb_offset: iotlb_base + 8,
            fault_offset,
            fault_records,
            cm: cap & (1 << 7) != 0,
            drd: cap & (1 << 55) != 0,
            dwd: cap & (1 << 54) != 0,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Perm {
    Read,
    Write,
    ReadWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryError {
    Alignment,
    PhysicalAddress,
    Iova,
    Domain,
}

fn physical(pa: u64, caps: &Caps) -> Result<(), EntryError> {
    if pa & 4095 != 0 {
        return Err(EntryError::Alignment);
    }
    if !(12..=52).contains(&caps.haw) || pa >= (1u64 << caps.haw) {
        return Err(EntryError::PhysicalAddress);
    }
    Ok(())
}

pub fn root_entry(context_pa: u64, caps: &Caps) -> Result<[u64; 2], EntryError> {
    physical(context_pa, caps)?;
    Ok([context_pa | 1, 0])
}

/// TT=00 (untranslated requests only), FPD=0, AW=001 (39 bits).
/// Domain zero is reserved by this profile, not used for an admitted target.
pub fn context_entry(slpt_pa: u64, did: u16, caps: &Caps) -> Result<[u64; 2], EntryError> {
    physical(slpt_pa, caps)?;
    if !(4..=16).contains(&caps.domain_bits)
        || did == 0
        || u32::from(did) >= (1u32 << caps.domain_bits)
    {
        return Err(EntryError::Domain);
    }
    Ok([slpt_pa | 1, (u64::from(did) << 8) | 1])
}

pub fn table_pointer(pa: u64, caps: &Caps) -> Result<u64, EntryError> {
    physical(pa, caps)?;
    Ok(pa | 3)
}

/// Only 4 KiB leaves. No superpage, pass-through, snoop or ATS bits.
pub fn leaf(pa: u64, perm: Perm, caps: &Caps) -> Result<u64, EntryError> {
    physical(pa, caps)?;
    let bits = match perm {
        Perm::Read => 1,
        Perm::Write => 2,
        Perm::ReadWrite => 3,
    };
    Ok(pa | bits)
}

pub fn indices39(iova: u64) -> Result<[usize; 3], EntryError> {
    if iova >= (1 << 39) {
        return Err(EntryError::Iova);
    }
    Ok([
        ((iova >> 30) & 511) as usize,
        ((iova >> 21) & 511) as usize,
        ((iova >> 12) & 511) as usize,
    ])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fault {
    pub requester: u16,
    pub reason: u8,
    pub address: u64,
    pub write: bool,
}

/// One primary record only, not a complete account of attempted DMA.
pub fn fault(low: u64, high: u64) -> Option<Fault> {
    if high & (1 << 63) == 0 {
        return None;
    }
    Some(Fault {
        requester: high as u16,
        reason: (high >> 32) as u8,
        address: low & !4095,
        write: high & (1 << 62) == 0,
    })
}

/// Where the closed q35 fixture's (`vtd-enforce-test`) EDU context stands,
/// for the one stop authority (Codex review r1 #4: before, the fixture had
/// no custody, so `contain::stop` gave it the `Unenforced` basis and
/// reported `stopped-settled` with its context live).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureContext {
    /// Published and invalidated: the EDU translates through it.
    Live,
    /// Withdrawn from memory and the unit's invalidation completed.
    Withdrawn,
    /// Withdrawn from memory; the invalidation did not complete.
    WithdrawnUnconfirmed,
}

/// What the fixture reports for its EDU (`stop_authority::Settled`): always
/// exposed; settled only once the context is withdrawn and confirmed, so a
/// live context never authorizes a stop.
pub const fn fixture_settled(context: FixtureContext) -> crate::stop_authority::Settled {
    crate::stop_authority::Settled {
        exposed: true,
        unit_usable: !matches!(context, FixtureContext::WithdrawnUnconfirmed),
        // Mutant: the live context counts as settled (8f187308's
        // `Unenforced` basis).
        dte_blocked: matches!(context, FixtureContext::Withdrawn)
            || cfg!(absd_mutant_vtd_fixture_settles_live),
    }
}

/// The fixture's next step toward its EDU's end (Codex review r2 (d)), on
/// every path, the failed ones included: a live context is withdrawn and
/// invalidated first, and only then is the stop authority asked. Before,
/// a failure after the arm asked with the context live, was refused, and
/// left the EDU translated with no R3 attempted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureStep {
    /// Not published: the EDU was never given the context.
    Nothing,
    /// R3 first: withdraw the context and invalidate.
    Withdraw,
    /// Withdrawn and confirmed: the stop authority decides the EDU's bit.
    AskAuthority,
    /// Withdrawn, invalidation not confirmed: the authority will refuse;
    /// the record says the cache is unconfirmed.
    Unconfirmed,
}

pub fn fixture_step(context: Option<FixtureContext>) -> FixtureStep {
    match context {
        None => FixtureStep::Nothing,
        // Mutant: a failure asks with the context still live (88062b62).
        Some(FixtureContext::Live) if cfg!(absd_mutant_vtd_fixture_error_skips_withdrawal) => {
            FixtureStep::AskAuthority
        }
        Some(FixtureContext::Live) => FixtureStep::Withdraw,
        Some(FixtureContext::Withdrawn) => FixtureStep::AskAuthority,
        Some(FixtureContext::WithdrawnUnconfirmed) => FixtureStep::Unconfirmed,
    }
}

/// Whether the fixture may read its EDU's registers on its way to the
/// stop authority (Codex review r3 #3): only once the withdrawal was
/// confirmed. After an unconfirmed one the device is left alone (steward
/// ruling 2026-12-05 on outcome (iii), condition 2), and its idleness is
/// recorded as not read.
pub fn fixture_reads_device(step: FixtureStep) -> bool {
    match step {
        FixtureStep::AskAuthority => true,
        // Mutant: the error path reads the EDU after an unconfirmed
        // withdrawal (3a7a253c).
        FixtureStep::Unconfirmed => cfg!(absd_mutant_vtd_fixture_reads_after_loss),
        FixtureStep::Nothing | FixtureStep::Withdraw => false,
    }
}

/// The record's `invalidation=` word for a failed register-based
/// invalidation (Codex review r3 #3): what the unit showed. A unit busy
/// before the request was never asked; a granularity or translation-state
/// answer is an answer, not a timeout. Only a bounded wait that ran out is
/// a timeout.
pub fn invalidation_word(error: &str) -> &'static str {
    // Mutant: every failure is reported as a timeout (3a7a253c).
    if cfg!(absd_mutant_vtd_invalidation_errors_collapsed) {
        return "timeout";
    }
    match error {
        "invalidation-busy" => "busy",
        "context-granularity" => "context-granularity",
        "iotlb-granularity" => "iotlb-granularity",
        "translation-state" => "translation-state",
        "bounded-wait" => "timeout",
        _ => "error",
    }
}

#[cfg(test)]
#[path = "vtd/tests.rs"]
mod tests;
