//! MCFG and PCIe extended capabilities (design section 4): enough to read
//! the facts legacy configuration space cannot show about a contained
//! function. Pure and read-only. A function whose extended space cannot be
//! read is reported as such, never as having no capabilities.

const HEADER_BYTES: usize = 44;
const ENTRY_BYTES: usize = 16;
const MAX_REGIONS: usize = 8;
const EXTENDED_START: u16 = 0x100;
const MAX_STEPS: usize = 64;
/// The last dword of a function's 4 KiB configuration space.
const LAST_DWORD: u16 = 0xffc;

const CAP_ATS: u16 = 0x000f;
const CAP_SRIOV: u16 = 0x0010;
const CAP_PRI: u16 = 0x0013;
const CAP_PASID: u16 = 0x001b;
const CAP_ACS: u16 = 0x000d;

/// ACS (PCIe Base Specification, ACS Extended Capability, capability ID
/// 000Dh): Source Validation (bit 0), P2P Request Redirect (bit 2), P2P
/// Completion Redirect (bit 3) and Upstream Forwarding (bit 4), the same
/// bit in the ACS Capability register (offset 04h) and the ACS Control
/// register (offset 06h). FreeBSD sys/dev/pci/pcireg.h has the same layout
/// (`PCIZ_ACS`, `PCIR_ACS_CAP`, `PCIR_ACS_CTL`, `PCIM_ACS_*`).
pub const ACS_NEEDED: u16 = 1 | (1 << 2) | (1 << 3) | (1 << 4);

/// A port's ACS capability: where its capability/control dword is, and the
/// two registers it holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Acs {
    /// Configuration offset of the ACS Capability (low half) and ACS
    /// Control (high half) dword.
    pub register: u16,
    pub capability: u16,
    pub control: u16,
}

/// The port's ACS capability, if it has one, by the same walk as
/// [`extended_facts`].
pub fn acs(mut read: impl FnMut(u16) -> u32) -> Result<Option<Acs>, ExtError> {
    let mut at = EXTENDED_START;
    for _ in 0..MAX_STEPS {
        let header = read(at);
        if header == 0xffff_ffff {
            return Err(ExtError::Unreadable);
        }
        if header == 0 {
            return Ok(None);
        }
        if header as u16 == CAP_ACS {
            let register = at + 4;
            if register > LAST_DWORD {
                return Err(ExtError::Malformed);
            }
            let value = read(register);
            return Ok(Some(Acs {
                register,
                capability: value as u16,
                control: (value >> 16) as u16,
            }));
        }
        let next = (header >> 20) as u16;
        if next == 0 {
            return Ok(None);
        }
        if next < EXTENDED_START || !next.is_multiple_of(4) {
            return Err(ExtError::Malformed);
        }
        at = next;
    }
    Err(ExtError::Malformed)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McfgError {
    Signature,
    Length,
    Checksum,
    Alignment,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtError {
    /// The header reads all ones: nothing answered.
    Unreadable,
    /// A next pointer below 100h, misaligned, or a list that does not end.
    Malformed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtFacts {
    pub ats_enabled: bool,
    pub pasid_enabled: bool,
    pub pri_enabled: bool,
    pub sriov_vfs_enabled: bool,
}

#[derive(Clone, Copy, Debug)]
struct Region {
    base: u64,
    start: u8,
    end: u8,
}

/// Segment 0's ECAM regions, and the first other segment the table names.
#[derive(Clone, Copy, Debug)]
pub struct Regions {
    regions: [Option<Region>; MAX_REGIONS],
    other_segment: Option<u16>,
}

impl Regions {
    /// A segment other than 0 the table describes: its functions are not
    /// reached through these regions, nor enumerated by this kernel.
    pub fn other_segment(&self) -> Option<u16> {
        self.other_segment
    }

    /// Some byte of `base..=limit` lies in the configuration space of a
    /// bus one of these regions describes.
    pub fn overlaps(&self, base: u64, limit: u64) -> bool {
        self.regions.iter().flatten().any(|region| {
            let first = region.base.saturating_add(u64::from(region.start) << 20);
            let last = region
                .base
                .saturating_add((u64::from(region.end) << 20) | 0xf_ffff);
            region.start <= region.end && first <= limit && base <= last
        })
    }

    /// The physical address of a function's 4 KiB configuration page. The
    /// MCFG base address is that of bus 0, whatever bus the region starts at.
    pub fn config_page(&self, bus: u8, device: u8, function: u8) -> Option<u64> {
        if device > 0x1f || function > 7 {
            return None;
        }
        let region = self
            .regions
            .iter()
            .flatten()
            .find(|r| r.start <= bus && bus <= r.end)?;
        region.base.checked_add(
            (u64::from(bus) << 20) | (u64::from(device) << 15) | (u64::from(function) << 12),
        )
    }

    /// The physical span `[start, end)` of each region's configuration
    /// pages: never device memory (src/pci_resources.rs).
    pub fn spans(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.regions.iter().flatten().map(|region| {
            (
                region.base.saturating_add(u64::from(region.start) << 20),
                region
                    .base
                    .saturating_add((u64::from(region.end) + 1) << 20),
            )
        })
    }
}

pub fn parse(table: &[u8]) -> Result<Regions, McfgError> {
    if table.len() < HEADER_BYTES {
        return Err(McfgError::Length);
    }
    if &table[..4] != b"MCFG" {
        return Err(McfgError::Signature);
    }
    let declared = u32::from_le_bytes([table[4], table[5], table[6], table[7]]) as usize;
    if declared > table.len()
        || declared < HEADER_BYTES
        || !(declared - HEADER_BYTES).is_multiple_of(ENTRY_BYTES)
    {
        return Err(McfgError::Length);
    }
    let body = &table[..declared];
    if body.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0 {
        return Err(McfgError::Checksum);
    }
    let mut regions = [None; MAX_REGIONS];
    let mut other_segment = None;
    let mut count = 0;
    for entry in body[HEADER_BYTES..].as_chunks::<ENTRY_BYTES>().0 {
        let segment = u16::from_le_bytes([entry[8], entry[9]]);
        if segment != 0 {
            other_segment = other_segment.or(Some(segment));
            continue;
        }
        if count == MAX_REGIONS {
            return Err(McfgError::Length);
        }
        let mut base = [0; 8];
        base.copy_from_slice(&entry[..8]);
        let base = u64::from_le_bytes(base);
        // ECAM is aligned to at least 1 MiB; the reader relies on this.
        if !base.is_multiple_of(1 << 20) {
            return Err(McfgError::Alignment);
        }
        regions[count] = Some(Region {
            base,
            start: entry[10],
            end: entry[11],
        });
        count += 1;
    }
    Ok(Regions {
        regions,
        other_segment,
    })
}

/// Walks the extended capability list through `read`, a dword read at a
/// configuration offset.
pub fn extended_facts(mut read: impl FnMut(u16) -> u32) -> Result<ExtFacts, ExtError> {
    let mut facts = ExtFacts {
        ats_enabled: false,
        pasid_enabled: false,
        pri_enabled: false,
        sriov_vfs_enabled: false,
    };
    let mut at = EXTENDED_START;
    for _ in 0..MAX_STEPS {
        let header = read(at);
        if header == 0xffff_ffff {
            if cfg!(absd_mutant_mcfg_unreadable_absent) {
                return Ok(facts);
            }
            return Err(ExtError::Unreadable);
        }
        if header == 0 {
            return Ok(facts);
        }
        let register = |offset: u16| {
            let register = at + offset;
            (register <= LAST_DWORD).then_some(register)
        };
        match header as u16 {
            CAP_ATS => {
                let at = register(4).ok_or(ExtError::Malformed)?;
                facts.ats_enabled = read(at) & (1 << 31) != 0;
            }
            CAP_PASID => {
                let at = register(4).ok_or(ExtError::Malformed)?;
                facts.pasid_enabled = read(at) & (1 << 16) != 0;
            }
            CAP_PRI => {
                let at = register(4).ok_or(ExtError::Malformed)?;
                facts.pri_enabled = read(at) & 1 != 0;
            }
            CAP_SRIOV => {
                let at = register(8).ok_or(ExtError::Malformed)?;
                facts.sriov_vfs_enabled = read(at) & 1 != 0;
            }
            _ => {}
        }
        let next = (header >> 20) as u16;
        if next == 0 {
            return Ok(facts);
        }
        if next < EXTENDED_START || !next.is_multiple_of(4) {
            return Err(ExtError::Malformed);
        }
        at = next;
    }
    Err(ExtError::Malformed)
}

#[cfg(test)]
mod tests;
