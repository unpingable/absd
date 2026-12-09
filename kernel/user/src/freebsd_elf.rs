//! Static, non-PIE FreeBSD/amd64 executables for the userspace FreeBSD
//! personality.
//!
//! The file format and the mapping of loads to declared regions are
//! `elf_image`'s. What is FreeBSD here: the OS/ABI byte, a fixed-address
//! executable placed where it was linked (so a low-base address space), no
//! interpreter and no dynamic section, and the FreeBSD ABI note whose
//! version the child's libc expects back in `AT_OSRELDATE`.

use crate::elf_image::{self, FileContent, MAX_LOADS, slice, u32_at};
use absd_abi::declared_image::Region;
use absd_abi::layout::{LOW_REGION_END, LOW_REGION_MIN};

const ELFOSABI_FREEBSD: u8 = 9;
const NT_FREEBSD_ABI_TAG: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Malformed,
    Unsupported,
    /// No FreeBSD ABI note: not something FreeBSD's toolchain linked.
    AbiNote,
}

impl From<elf_image::Error> for Error {
    fn from(error: elf_image::Error) -> Self {
        match error {
            elf_image::Error::Malformed => Self::Malformed,
            elf_image::Error::Unsupported => Self::Unsupported,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Image {
    pub entry: u64,
    /// Where the child sees its program header table (`AT_PHDR`).
    pub program_header: u64,
    pub program_header_entry: u64,
    pub program_header_count: u64,
    /// `__FreeBSD_version` the executable was built for.
    pub abi_version: u32,
    pub image_end: u64,
    pub regions: [Region; MAX_LOADS],
    pub sources: [FileContent; MAX_LOADS],
    pub region_count: usize,
}

impl Image {
    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.region_count]
    }

    pub fn sources(&self) -> &[FileContent] {
        &self.sources[..self.region_count]
    }
}

/// The version in the first `FreeBSD` note of type 1, if any.
fn abi_version(bytes: &[u8], layout: &elf_image::Layout) -> Result<Option<u32>, Error> {
    for header in layout
        .headers()
        .iter()
        .filter(|header| header.kind == elf_image::PT_NOTE)
    {
        let notes = slice(bytes, header.offset, header.file_bytes)?;
        let mut offset = 0_usize;
        while offset < notes.len() {
            if notes.len() - offset < 12 {
                return Err(Error::Malformed);
            }
            let names = u32_at(notes, offset)? as usize;
            let description = u32_at(notes, offset + 4)? as usize;
            let kind = u32_at(notes, offset + 8)?;
            let name_start = offset + 12;
            let desc_start = name_start
                .checked_add(names.checked_add(3).ok_or(Error::Malformed)? & !3)
                .ok_or(Error::Malformed)?;
            let next = desc_start
                .checked_add(description.checked_add(3).ok_or(Error::Malformed)? & !3)
                .ok_or(Error::Malformed)?;
            if next > notes.len() || next <= offset {
                return Err(Error::Malformed);
            }
            if kind == NT_FREEBSD_ABI_TAG
                && notes.get(name_start..name_start + names) == Some(b"FreeBSD\0")
                && description == 4
            {
                return Ok(Some(u32_at(notes, desc_start)?));
            }
            offset = next;
        }
    }
    Ok(None)
}

pub fn parse(bytes: &[u8]) -> Result<Image, Error> {
    let layout = elf_image::layout(
        bytes,
        elf_image::Expect {
            elf_type: elf_image::ET_EXEC,
            os_abi: ELFOSABI_FREEBSD,
        },
        elf_image::Placement {
            bias: 0,
            min: LOW_REGION_MIN,
            max: LOW_REGION_END,
        },
        &mut |header| match header.kind {
            // Not a static executable.
            elf_image::PT_DYNAMIC | elf_image::PT_INTERP => Err(elf_image::Error::Unsupported),
            elf_image::PT_GNU_STACK if header.flags & 1 != 0 => Err(elf_image::Error::Unsupported),
            _ => Ok(()),
        },
    )?;
    if layout.region_count == 0 {
        return Err(Error::Unsupported);
    }
    if !layout.entry_is_executable() {
        return Err(Error::Malformed);
    }
    let headers_size = layout.header_count as u64 * elf_image::PROGRAM_HEADER_BYTES;
    let program_header = layout
        .mapped_address(layout.headers_offset, headers_size)
        .ok_or(Error::Malformed)?;
    let abi_version = abi_version(bytes, &layout)?.ok_or(Error::AbiNote)?;
    Ok(Image {
        entry: layout.entry()?,
        program_header,
        program_header_entry: elf_image::PROGRAM_HEADER_BYTES,
        program_header_count: layout.header_count as u64,
        abi_version,
        image_end: layout.image_end,
        regions: layout.regions,
        sources: layout.sources,
        region_count: layout.region_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use absd_abi::declared_image::Permissions;
    use std::vec::Vec;

    fn fixture() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/fixtures/freebsd/sha256"
        ))
        .unwrap()
    }

    #[test]
    fn the_freebsd_fixture_is_four_loads_at_two_mebibytes() {
        let bytes = fixture();
        let image = parse(&bytes).unwrap();
        assert_eq!(image.entry, 0x22_d550);
        assert_eq!(image.program_header, 0x20_0040);
        assert_eq!(image.program_header_count, 10);
        assert_eq!(image.abi_version, 1_501_000);
        let regions = image.regions();
        assert_eq!(regions.len(), 4);
        assert_eq!(
            [
                (regions[0].start, regions[0].end, regions[0].permissions),
                (regions[1].start, regions[1].end, regions[1].permissions),
                (regions[2].start, regions[2].end, regions[2].permissions),
                (regions[3].start, regions[3].end, regions[3].permissions),
            ],
            [
                (0x20_0000, 0x22_d000, Permissions::READ),
                (0x22_d000, 0x2c_9000, Permissions::READ_EXECUTE),
                (0x2c_9000, 0x2c_b000, Permissions::READ_WRITE),
                (0x2c_b000, 0x3d_d000, Permissions::READ_WRITE),
            ]
        );
        assert_eq!(image.sources()[1].file_offset, 0x2_c550);
        assert_eq!(regions[1].content_address, 0x22_d550);
        assert_eq!(image.image_end, 0x3d_d000);
    }

    #[test]
    fn other_systems_and_dynamic_executables_are_refused() {
        let bytes = fixture();
        // A Linux or System V executable is not a FreeBSD one.
        let mut other = bytes.clone();
        other[7] = 0;
        assert_eq!(parse(&other), Err(Error::Malformed));
        // Position-independent.
        let mut pie = bytes.clone();
        pie[16] = 3;
        assert_eq!(parse(&pie), Err(Error::Malformed));
        // The first header is PT_PHDR; make it an interpreter request.
        let mut interp = bytes.clone();
        interp[64..68].copy_from_slice(&3_u32.to_le_bytes());
        assert_eq!(parse(&interp), Err(Error::Unsupported));
        let mut dynamic = bytes.clone();
        dynamic[64..68].copy_from_slice(&2_u32.to_le_bytes());
        assert_eq!(parse(&dynamic), Err(Error::Unsupported));
        // The note is the tenth header; without it this is not FreeBSD's.
        let mut unnoted = bytes.clone();
        let note = 64 + 9 * 56;
        assert_eq!(u32_at(&unnoted, note), Ok(elf_image::PT_NOTE));
        unnoted[note..note + 4].copy_from_slice(&0_u32.to_le_bytes());
        assert_eq!(parse(&unnoted), Err(Error::AbiNote));
        // No PT_GNU_STACK at all is accepted (FreeBSD's kernel defaults to a
        // non-executable stack); the ninth header is the fixture's.
        let mut stackless = bytes.clone();
        let stack = 64 + 8 * 56;
        assert_eq!(u32_at(&stackless, stack), Ok(elf_image::PT_GNU_STACK));
        stackless[stack..stack + 4].copy_from_slice(&0_u32.to_le_bytes());
        assert!(parse(&stackless).is_ok());
        // An executable one is refused.
        let mut executable = bytes.clone();
        executable[stack + 4..stack + 8].copy_from_slice(&7_u32.to_le_bytes());
        assert_eq!(parse(&executable), Err(Error::Unsupported));
        // An entry point in data.
        let mut entry = bytes.clone();
        entry[24..32].copy_from_slice(&0x2c_b380_u64.to_le_bytes());
        assert_eq!(parse(&entry), Err(Error::Malformed));
        // A segment moved below the low region's floor (the first load).
        let mut low = bytes;
        let load = 64 + 56;
        low[load + 16..load + 24].copy_from_slice(&0_u64.to_le_bytes());
        assert_eq!(parse(&low), Err(Error::Malformed));
    }
}
