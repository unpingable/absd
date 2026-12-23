//! ELF64 x86-64 loadable segments as declared-image regions.
//!
//! Shared by every personality that starts a child from an ELF file. It
//! knows the file format and the declared-image wire, and nothing about any
//! operating system: which ELF type and OS/ABI byte are acceptable, where
//! the image is placed, and what every non-load program header means are the
//! caller's (`Expect`, `Placement`, and the `other` visitor of [`layout`]).
//! The kernel parses no ELF; this runs in the supervisor.
//!
//! What it promises about an accepted file:
//! - every program header lies inside the file, and so does the file range
//!   of every segment;
//! - each `PT_LOAD` becomes one page-aligned `Kind::Image` region inside the
//!   placement window, readable, and never both writable and executable;
//! - no two regions share a page;
//! - a region's content is exactly the segment's file bytes at the
//!   segment's own address, and `sources` says where in the file they are.
//!
//! It does not promise that the entry point is executable or that the
//! program header table is mapped; [`Layout::entry_is_executable`] and
//! [`Layout::mapped_address`] answer those when the caller asks.

use absd_abi::declared_image::{Kind, Load, MAX_LOAD_BYTES, Permissions, Region};

pub const MAX_LOADS: usize = 4;
pub const MAX_PROGRAM_HEADERS: usize = 16;
pub const PROGRAM_HEADER_BYTES: u64 = 56;
const PAGE: u64 = 4096;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_GNU_STACK: u32 = 0x6474_e551;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not a well-formed file of the expected kind.
    Malformed,
    /// Well formed, but asks for something the caller does not provide.
    Unsupported,
}

/// What the caller's personality accepts in the ELF header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Expect {
    /// `e_type`: [`ET_EXEC`] or [`ET_DYN`].
    pub elf_type: u16,
    /// `e_ident[EI_OSABI]`.
    pub os_abi: u8,
}

/// Where the image goes: every address in the file is moved by `bias`, and
/// every region must then lie in `[min, max)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Placement {
    pub bias: u64,
    pub min: u64,
    pub max: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileContent {
    pub file_offset: u64,
    pub bytes: u64,
}

impl FileContent {
    pub const EMPTY: Self = Self {
        file_offset: 0,
        bytes: 0,
    };
}

/// One program header, addresses as the file states them (no bias).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProgramHeader {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub address: u64,
    pub file_bytes: u64,
    pub memory_bytes: u64,
    pub align: u64,
}

impl ProgramHeader {
    pub const EMPTY: Self = Self {
        kind: 0,
        flags: 0,
        offset: 0,
        address: 0,
        file_bytes: 0,
        memory_bytes: 0,
        align: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout<const LOADS: usize = MAX_LOADS> {
    /// `e_entry` as the file states it. [`Layout::entry`] applies the bias;
    /// that is a separate step so a caller can refuse a file for its own
    /// reasons first.
    pub raw_entry: u64,
    /// File offset, entry size and count of the program header table.
    pub headers_offset: u64,
    pub header_count: usize,
    /// End of the highest region (biased).
    pub image_end: u64,
    pub regions: [Region; LOADS],
    pub sources: [FileContent; LOADS],
    /// The `PT_LOAD` headers behind `regions`, in file order.
    pub loads: [ProgramHeader; LOADS],
    pub region_count: usize,
    pub headers: [ProgramHeader; MAX_PROGRAM_HEADERS],
    bias: u64,
}

impl<const LOADS: usize> Layout<LOADS> {
    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.region_count]
    }

    pub fn sources(&self) -> &[FileContent] {
        &self.sources[..self.region_count]
    }

    pub fn loads(&self) -> &[ProgramHeader] {
        &self.loads[..self.region_count]
    }

    pub fn headers(&self) -> &[ProgramHeader] {
        &self.headers[..self.header_count]
    }

    /// The address the child starts at.
    pub fn entry(&self) -> Result<u64, Error> {
        self.bias
            .checked_add(self.raw_entry)
            .ok_or(Error::Malformed)
    }

    /// Whether the entry point lies in an executable segment.
    pub fn entry_is_executable(&self) -> bool {
        let entry = self.raw_entry;
        self.loads().iter().any(|load| {
            load.flags & 1 != 0
                && load
                    .address
                    .checked_add(load.memory_bytes)
                    .is_some_and(|end| (load.address..end).contains(&entry))
        })
    }

    /// The biased address at which the child sees `length` file bytes at
    /// `file_offset`, if one segment's file-backed part holds all of them.
    pub fn mapped_address(&self, file_offset: u64, length: u64) -> Option<u64> {
        let end = file_offset.checked_add(length)?;
        self.loads().iter().find_map(|load| {
            let load_end = load.offset.checked_add(load.file_bytes)?;
            (file_offset >= load.offset && end <= load_end)
                .then(|| {
                    load.address
                        .checked_add(file_offset - load.offset)?
                        .checked_add(self.bias)
                })
                .flatten()
        })
    }

    /// The file offset of `length` bytes at unbiased `address`, which must
    /// lie in the file-backed part of one segment. The loader copies only
    /// `PT_LOAD` bytes, so this is the only place the child can see them.
    pub fn file_offset(&self, address: u64, length: u64) -> Result<u64, Error> {
        let end = address.checked_add(length).ok_or(Error::Malformed)?;
        for load in self.loads() {
            let load_end = load
                .address
                .checked_add(load.file_bytes)
                .ok_or(Error::Malformed)?;
            if address >= load.address && end <= load_end {
                return load
                    .offset
                    .checked_add(address - load.address)
                    .ok_or(Error::Malformed);
            }
        }
        Err(Error::Malformed)
    }
}

pub fn slice(bytes: &[u8], offset: u64, length: u64) -> Result<&[u8], Error> {
    let end = offset.checked_add(length).ok_or(Error::Malformed)?;
    let offset = usize::try_from(offset).map_err(|_| Error::Malformed)?;
    let end = usize::try_from(end).map_err(|_| Error::Malformed)?;
    bytes.get(offset..end).ok_or(Error::Malformed)
}

pub fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or(Error::Malformed)?
            .try_into()
            .unwrap(),
    ))
}

pub fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or(Error::Malformed)?
            .try_into()
            .unwrap(),
    ))
}

pub fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or(Error::Malformed)?
            .try_into()
            .unwrap(),
    ))
}

fn header(bytes: &[u8], index: usize, offset: u64) -> Result<ProgramHeader, Error> {
    let at = usize::try_from(offset)
        .ok()
        .and_then(|at| at.checked_add(index * 56))
        .ok_or(Error::Malformed)?;
    // Alignments of 4 GiB and more are refused.
    if u32_at(bytes, at + 52)? != 0 {
        return Err(Error::Malformed);
    }
    Ok(ProgramHeader {
        kind: u32_at(bytes, at)?,
        flags: u32_at(bytes, at + 4)?,
        offset: u64_at(bytes, at + 8)?,
        address: u64_at(bytes, at + 16)?,
        file_bytes: u64_at(bytes, at + 32)?,
        memory_bytes: u64_at(bytes, at + 40)?,
        align: u64_at(bytes, at + 48)?,
    })
}

fn permissions(flags: u32) -> Result<Permissions, Error> {
    if flags & !7 != 0 || flags & 3 == 3 {
        return Err(Error::Unsupported);
    }
    Ok(match flags & 7 {
        4 => Permissions::READ,
        5 => Permissions::READ_EXECUTE,
        6 => Permissions::READ_WRITE,
        _ => return Err(Error::Unsupported),
    })
}

/// Reads the ELF header and program headers of `bytes`.
///
/// Headers are visited in file order. A `PT_LOAD` becomes a region; every
/// other header is handed to `other`, whose error ends the parse at that
/// header, so a caller's refusals keep their place in the order.
pub fn layout(
    bytes: &[u8],
    expect: Expect,
    placement: Placement,
    other: &mut dyn FnMut(&ProgramHeader) -> Result<(), Error>,
) -> Result<Layout, Error> {
    layout_with_load_limit(bytes, expect, placement, other)
}

pub(crate) fn layout_with_load_limit<const LOADS: usize>(
    bytes: &[u8],
    expect: Expect,
    placement: Placement,
    other: &mut dyn FnMut(&ProgramHeader) -> Result<(), Error>,
) -> Result<Layout<LOADS>, Error> {
    if bytes.get(..16)
        != Some(&[
            0x7f,
            b'E',
            b'L',
            b'F',
            2,
            1,
            1,
            expect.os_abi,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ])
        || u16_at(bytes, 16)? != expect.elf_type
        || u16_at(bytes, 18)? != 62
        || u32_at(bytes, 20)? != 1
        || u16_at(bytes, 52)? != 64
        || u16_at(bytes, 54)? != 56
    {
        return Err(Error::Malformed);
    }
    let entry = u64_at(bytes, 24)?;
    let headers_offset = u64_at(bytes, 32)?;
    let header_count = u16_at(bytes, 56)? as usize;
    if header_count == 0 || header_count > MAX_PROGRAM_HEADERS {
        return Err(Error::Malformed);
    }
    let headers_size = header_count.checked_mul(56).ok_or(Error::Malformed)? as u64;
    let _ = slice(bytes, headers_offset, headers_size)?;
    let mut result = Layout {
        raw_entry: entry,
        headers_offset,
        header_count,
        image_end: 0,
        regions: [Region::EMPTY; LOADS],
        sources: [FileContent::EMPTY; LOADS],
        loads: [ProgramHeader::EMPTY; LOADS],
        region_count: 0,
        headers: [ProgramHeader::EMPTY; MAX_PROGRAM_HEADERS],
        bias: placement.bias,
    };
    for index in 0..header_count {
        let header = header(bytes, index, headers_offset)?;
        result.headers[index] = header;
        let _ = slice(bytes, header.offset, header.file_bytes)?;
        if header.kind != PT_LOAD {
            other(&header)?;
            continue;
        }
        let count = result.region_count;
        if count == LOADS
            || header.memory_bytes < header.file_bytes
            || header.memory_bytes == 0
            || header.align > 1
                && (!header.align.is_power_of_two()
                    || header.offset % header.align != header.address % header.align)
            || header.offset % PAGE != header.address % PAGE
        {
            return Err(Error::Malformed);
        }
        let start = header.address & !(PAGE - 1);
        let end = header
            .address
            .checked_add(header.memory_bytes)
            .and_then(|end| end.checked_add(PAGE - 1))
            .ok_or(Error::Malformed)?
            & !(PAGE - 1);
        let mapped_start = placement.bias.checked_add(start).ok_or(Error::Malformed)?;
        let mapped_end = placement.bias.checked_add(end).ok_or(Error::Malformed)?;
        if mapped_start < placement.min || mapped_end > placement.max || end <= start {
            return Err(Error::Malformed);
        }
        if result.regions[..count]
            .iter()
            .any(|old| mapped_start < old.end && old.start < mapped_end)
        {
            return Err(Error::Malformed);
        }
        let permissions = permissions(header.flags)?;
        result.regions[count] = Region {
            start: mapped_start,
            end: mapped_end,
            initial_start: mapped_start,
            permissions,
            kind: Kind::Image,
            // A segment with no file bytes has no content to place.
            content_address: if header.file_bytes == 0 {
                0
            } else {
                placement
                    .bias
                    .checked_add(header.address)
                    .ok_or(Error::Malformed)?
            },
            content_bytes: header.file_bytes,
        };
        result.sources[count] = FileContent {
            file_offset: header.offset,
            bytes: header.file_bytes,
        };
        result.loads[count] = header;
        result.region_count += 1;
        result.image_end = result.image_end.max(mapped_end);
    }
    Ok(result)
}

/// Copies `source` into declared region `region` of the image being built
/// under `token`, from content offset 0, in pieces the kernel accepts.
pub fn load_bytes(token: u64, region: u64, source: &[u8]) -> Result<(), crate::Error> {
    load_bytes_with(region, source, |request| {
        crate::declared::load(token, request)
    })
}

pub(crate) fn load_bytes_with(
    region: u64,
    source: &[u8],
    mut load: impl FnMut(&Load) -> Result<(), crate::Error>,
) -> Result<(), crate::Error> {
    let mut offset = 0;
    while offset < source.len() as u64 {
        let bytes = (source.len() as u64 - offset).min(MAX_LOAD_BYTES);
        load(&Load {
            region_index: region,
            content_offset: offset,
            source_address: source.as_ptr() as u64 + offset,
            bytes,
        })?;
        offset += bytes;
    }
    Ok(())
}

/// Copies every segment's file bytes from `file`, where segment `i` was
/// declared as region `first + i`.
pub fn load_sources(
    token: u64,
    sources: &[FileContent],
    file: &[u8],
    first: u64,
) -> Result<(), crate::Error> {
    for (index, source) in sources.iter().enumerate() {
        let content =
            slice(file, source.file_offset, source.bytes).map_err(|_| crate::Error::Invalid)?;
        load_bytes(token, first + index as u64, content)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    const WINDOW: Placement = Placement {
        bias: 0,
        min: 0x20_0000,
        max: 0x4000_0000,
    };
    const EXEC: Expect = Expect {
        elf_type: ET_EXEC,
        os_abi: 9,
    };

    /// (kind, flags, offset, address, file bytes, memory bytes, align)
    type Row = (u32, u32, u64, u64, u64, u64, u64);

    fn file(rows: &[Row]) -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x4000];
        bytes[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 9]);
        bytes[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x20_1010_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&(rows.len() as u16).to_le_bytes());
        for (index, row) in rows.iter().enumerate() {
            let at = 64 + index * 56;
            bytes[at..at + 4].copy_from_slice(&row.0.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&row.1.to_le_bytes());
            for (slot, value) in [row.2, row.3, row.3, row.4, row.5, row.6]
                .into_iter()
                .enumerate()
            {
                bytes[at + 8 + slot * 8..at + 16 + slot * 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        bytes
    }

    const ROWS: [Row; 4] = [
        (PT_LOAD, 4, 0, 0x20_0000, 0x400, 0x400, 0x1000),
        (PT_LOAD, 5, 0x1010, 0x20_1010, 0x800, 0x800, 0x1000),
        (PT_LOAD, 6, 0x2020, 0x20_3020, 0x100, 0x3000, 0x1000),
        (PT_GNU_STACK, 6, 0, 0, 0, 0, 0),
    ];

    fn accept(_: &ProgramHeader) -> Result<(), Error> {
        Ok(())
    }

    #[test]
    fn loads_become_page_aligned_regions_with_their_file_bytes() {
        let bytes = file(&ROWS);
        let mut seen = 0;
        let layout = layout(&bytes, EXEC, WINDOW, &mut |header| {
            assert_eq!(header.kind, PT_GNU_STACK);
            seen += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, 1);
        assert_eq!(layout.entry(), Ok(0x20_1010));
        assert!(layout.entry_is_executable());
        assert_eq!(layout.regions().len(), 3);
        assert_eq!(layout.headers().len(), 4);
        let text = layout.regions()[1];
        assert_eq!((text.start, text.end), (0x20_1000, 0x20_2000));
        assert_eq!(text.permissions, Permissions::READ_EXECUTE);
        assert_eq!(text.kind, Kind::Image);
        assert_eq!(
            (text.content_address, text.content_bytes),
            (0x20_1010, 0x800)
        );
        assert_eq!(
            layout.sources()[1],
            FileContent {
                file_offset: 0x1010,
                bytes: 0x800
            }
        );
        let data = layout.regions()[2];
        assert_eq!((data.start, data.end), (0x20_3000, 0x20_7000));
        assert_eq!(layout.image_end, 0x20_7000);
        // The header table is in the first segment, at its own offset.
        assert_eq!(layout.mapped_address(64, 4 * 56), Some(0x20_0040));
        assert_eq!(layout.mapped_address(0x3ff, 2), None);
        assert_eq!(layout.file_offset(0x20_1018, 8), Ok(0x1018));
        assert_eq!(layout.file_offset(0x20_3120, 1), Err(Error::Malformed));
    }

    #[test]
    fn a_bias_moves_every_address_and_the_window_bounds_the_result() {
        let mut bytes = file(&[
            (PT_LOAD, 5, 0, 0, 0x400, 0x400, 0x1000),
            (PT_LOAD, 6, 0x1000, 0x1000, 0, 0x1000, 0x1000),
        ]);
        bytes[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x10_u64.to_le_bytes());
        let pie = Expect {
            elf_type: ET_DYN,
            os_abi: 9,
        };
        let placed = Placement {
            bias: 0x80_0000_0000,
            min: 0x80_0000_0000,
            max: 0x80_0000_2000,
        };
        let layout = layout(&bytes, pie, placed, &mut accept).unwrap();
        assert_eq!(layout.entry(), Ok(0x80_0000_0010));
        assert_eq!(layout.regions()[0].start, 0x80_0000_0000);
        assert_eq!(layout.regions()[0].content_address, 0x80_0000_0000);
        // No file bytes: no content address either.
        assert_eq!(layout.regions()[1].content_address, 0);
        assert_eq!(layout.mapped_address(64, 56), Some(0x80_0000_0040));
        let tight = Placement {
            max: 0x80_0000_1000,
            ..placed
        };
        assert_eq!(
            super::layout(&bytes, pie, tight, &mut accept),
            Err(Error::Malformed)
        );
        // The same file below the window: nothing may land under `min`.
        assert_eq!(
            super::layout(&bytes, pie, WINDOW, &mut accept),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn the_header_must_be_the_expected_kind() {
        let bytes = file(&ROWS);
        for (expect, ok) in [
            (EXEC, true),
            (
                Expect {
                    elf_type: ET_DYN,
                    os_abi: 9,
                },
                false,
            ),
            (
                Expect {
                    elf_type: ET_EXEC,
                    os_abi: 0,
                },
                false,
            ),
        ] {
            assert_eq!(layout(&bytes, expect, WINDOW, &mut accept).is_ok(), ok);
        }
        for (at, value) in [(4, 1_u8), (5, 2), (6, 0), (8, 1), (18, 3), (54, 32)] {
            let mut bad = bytes.clone();
            bad[at] = value;
            assert_eq!(
                layout(&bad, EXEC, WINDOW, &mut accept),
                Err(Error::Malformed),
                "byte {at}"
            );
        }
        assert_eq!(
            layout(&bytes[..63], EXEC, WINDOW, &mut accept),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn hostile_segments_are_refused() {
        let cases: [(Row, Error); 9] = [
            // Writable and executable.
            (
                (PT_LOAD, 7, 0x1010, 0x20_1010, 0x800, 0x800, 0x1000),
                Error::Unsupported,
            ),
            // Not readable.
            (
                (PT_LOAD, 1, 0x1010, 0x20_1010, 0x800, 0x800, 0x1000),
                Error::Unsupported,
            ),
            // More file than memory.
            (
                (PT_LOAD, 5, 0x1010, 0x20_1010, 0x800, 0x400, 0x1000),
                Error::Malformed,
            ),
            // File range past the end of the file.
            (
                (PT_LOAD, 5, 0x3f00, 0x20_1f00, 0x800, 0x800, 0x1000),
                Error::Malformed,
            ),
            // Offset and address disagree within the page.
            (
                (PT_LOAD, 5, 0x1010, 0x20_1020, 0x800, 0x800, 0x1000),
                Error::Malformed,
            ),
            // Shares a page with the first segment.
            (
                (PT_LOAD, 5, 0x800, 0x20_0800, 0x100, 0x100, 0x1000),
                Error::Malformed,
            ),
            // Below the window: the kernel's own low megabytes.
            (
                (PT_LOAD, 5, 0x1010, 0x10_1010, 0x800, 0x800, 0x1000),
                Error::Malformed,
            ),
            // Above the window.
            (
                (PT_LOAD, 5, 0x1010, 0x4000_0010, 0x800, 0x800, 0x1000),
                Error::Malformed,
            ),
            // Wraps the address space.
            (
                (PT_LOAD, 5, 0x1010, u64::MAX - 0xfef, 0x800, 0x800, 0x1000),
                Error::Malformed,
            ),
        ];
        for (row, error) in cases {
            let mut rows = ROWS;
            rows[1] = row;
            assert_eq!(
                layout(&file(&rows), EXEC, WINDOW, &mut accept),
                Err(error),
                "{row:x?}"
            );
        }
        // A fifth segment is one too many.
        let many = [ROWS[0], ROWS[1], ROWS[2], ROWS[2], ROWS[2]];
        assert_eq!(
            layout(&file(&many), EXEC, WINDOW, &mut accept),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn the_callers_refusal_ends_the_parse_where_it_stands() {
        // The visitor's error wins over a later malformed segment.
        let rows = [
            ROWS[0],
            (PT_INTERP, 4, 0x100, 0x20_0100, 8, 8, 1),
            (PT_LOAD, 7, 0x1010, 0x20_1010, 0x800, 0x400, 0x1000),
        ];
        let refused = layout(&file(&rows), EXEC, WINDOW, &mut |header| {
            if header.kind == PT_INTERP {
                Err(Error::Unsupported)
            } else {
                Ok(())
            }
        });
        assert_eq!(refused, Err(Error::Unsupported));
        assert_eq!(
            layout(&file(&rows), EXEC, WINDOW, &mut accept),
            Err(Error::Malformed)
        );
        // An entry the bias cannot reach is not judged before the headers:
        // the visitor's refusal still comes first, and a caller that goes
        // on gets the error when it asks for the address.
        let mut bytes = file(&[ROWS[0], (PT_INTERP, 4, 0x100, 0x20_0100, 8, 8, 1)]);
        bytes[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
        let high = Placement {
            bias: 0x1000,
            min: 0x20_1000,
            max: 0x4000_0000,
        };
        let refused = layout(&bytes, EXEC, high, &mut |header| {
            if header.kind == PT_INTERP {
                Err(Error::Unsupported)
            } else {
                Ok(())
            }
        });
        assert_eq!(refused, Err(Error::Unsupported));
        let accepted = layout(&bytes, EXEC, high, &mut accept).unwrap();
        assert_eq!(accepted.entry(), Err(Error::Malformed));
        assert!(!accepted.entry_is_executable());
        // An entry outside every executable segment is the caller's to ask.
        let mut bytes = file(&ROWS);
        bytes[24..32].copy_from_slice(&0x20_3020_u64.to_le_bytes());
        assert!(
            !layout(&bytes, EXEC, WINDOW, &mut accept)
                .unwrap()
                .entry_is_executable()
        );
    }
}
