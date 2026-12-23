//! Bounded ELF64 parsing for the userspace Linux personality.
//!
//! The existing static PIE admission requires a pinned build ID and RELR.
//! A static ET_EXEC is loaded at its linked addresses in a low-base child.
//! Both use the common declared-image ELF segment validation.

use crate::elf_image::{self, ProgramHeader, slice, u32_at};
pub use crate::elf_image::{FileContent, MAX_LOADS, MAX_PROGRAM_HEADERS};
use absd_abi::declared_image::{MAX_REGIONS, Region};
use absd_abi::layout::{LOW_REGION_MIN, USER_IMAGE_MAX, USER_IMAGE_MIN};

pub const LOAD_BASE: u64 = USER_IMAGE_MIN;
/// Leave space for stack, heap, anonymous memory and two guard regions.
pub const MAX_EXEC_LOADS: usize = MAX_REGIONS - 5;
pub type StaticExecImage = Image<MAX_EXEC_LOADS>;
const PT_TLS: u32 = 7;
const ELFOSABI_GNU: u8 = 3;

pub const MAX_DYNAMIC_BYTES: u64 = 4096;
pub const MAX_RELR_BYTES: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Malformed,
    Unsupported,
    BuildId,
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
pub struct Image<const LOADS: usize = MAX_LOADS> {
    pub entry: u64,
    pub program_header: u64,
    pub program_header_entry: u64,
    pub program_header_count: u64,
    pub image_end: u64,
    pub relr_address: u64,
    pub relr_bytes: u64,
    pub regions: [Region; LOADS],
    pub sources: [FileContent; LOADS],
    pub region_count: usize,
}

impl<const LOADS: usize> Image<LOADS> {
    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.region_count]
    }

    pub fn sources(&self) -> &[FileContent] {
        &self.sources[..self.region_count]
    }
}

fn parse_dynamic(
    bytes: &[u8],
    header: ProgramHeader,
    layout: &elf_image::Layout,
) -> Result<(u64, u64), Error> {
    if header.file_bytes == 0
        || header.file_bytes > MAX_DYNAMIC_BYTES
        || !header.file_bytes.is_multiple_of(16)
        || header.memory_bytes != header.file_bytes
    {
        return Err(Error::Malformed);
    }
    // The tags are checked from `p_offset`, but the child's libc reads them
    // at `p_vaddr` in a load: refuse a file where those are different bytes.
    if layout.file_offset(header.address, header.file_bytes)? != header.offset {
        return Err(Error::Malformed);
    }
    let dynamic = slice(bytes, header.offset, header.file_bytes)?;
    let mut relr = None;
    let mut relr_size = None;
    let mut relr_entry = None;
    let mut terminated = false;
    for entry in dynamic.as_chunks::<16>().0 {
        let tag = u64::from_le_bytes(entry[..8].try_into().unwrap());
        let value = u64::from_le_bytes(entry[8..].try_into().unwrap());
        match tag {
            0 => {
                terminated = true;
                break;
            }
            1 | 2 | 17 | 18 | 22 | 23 => return Err(Error::Unsupported),
            7 | 8 if value != 0 => return Err(Error::Unsupported),
            30 if value & 4 != 0 => return Err(Error::Unsupported),
            35..=37 => {
                let slot = match tag {
                    36 => &mut relr,
                    35 => &mut relr_size,
                    _ => &mut relr_entry,
                };
                if slot.replace(value).is_some() {
                    return Err(Error::Malformed);
                }
            }
            _ => {}
        }
    }
    if !terminated {
        return Err(Error::Malformed);
    }
    let address = relr.ok_or(Error::Unsupported)?;
    let size = relr_size.ok_or(Error::Malformed)?;
    if relr_entry != Some(8)
        || size == 0
        || size > MAX_RELR_BYTES
        || size % 8 != 0
        || address % 8 != 0
    {
        return Err(Error::Malformed);
    }
    layout.file_offset(address, size)?;
    Ok((address, size))
}

fn parse_notes(
    bytes: &[u8],
    headers: &[ProgramHeader],
    expected_build_id: &[u8; 20],
) -> Result<(), Error> {
    let mut build_id = false;
    let mut baseline = false;
    let mut features = false;
    for header in headers.iter().filter(|header| header.kind == 4) {
        let notes = slice(bytes, header.offset, header.file_bytes)?;
        let mut offset = 0usize;
        while offset < notes.len() {
            if notes.len() - offset < 12 {
                return Err(Error::Malformed);
            }
            let names = u32_at(notes, offset)? as usize;
            let description = u32_at(notes, offset + 4)? as usize;
            let kind = u32_at(notes, offset + 8)?;
            let name_start = offset.checked_add(12).ok_or(Error::Malformed)?;
            let desc_start = name_start
                .checked_add(names.checked_add(3).ok_or(Error::Malformed)? & !3)
                .ok_or(Error::Malformed)?;
            let desc_end = desc_start
                .checked_add(description)
                .ok_or(Error::Malformed)?;
            let next = desc_start
                .checked_add(description.checked_add(3).ok_or(Error::Malformed)? & !3)
                .ok_or(Error::Malformed)?;
            if next > notes.len() || next <= offset {
                return Err(Error::Malformed);
            }
            let name = &notes[name_start..desc_start];
            if name.get(..4) == Some(b"GNU\0") {
                let desc = &notes[desc_start..desc_end];
                match kind {
                    3 => {
                        if build_id || desc != expected_build_id {
                            return Err(Error::BuildId);
                        }
                        build_id = true;
                    }
                    5 => {
                        let mut property = 0usize;
                        while property < desc.len() {
                            if desc.len() - property < 8 {
                                return Err(Error::Malformed);
                            }
                            let kind = u32_at(desc, property)?;
                            let size = u32_at(desc, property + 4)? as usize;
                            let start = property + 8;
                            let end = start.checked_add(size).ok_or(Error::Malformed)?;
                            if end > desc.len() {
                                return Err(Error::Malformed);
                            }
                            let value = &desc[start..end];
                            match (kind, value) {
                                (0xc0010001, [11, 0, 0, 0]) => features = true,
                                (0xc0010002, [1, 0, 0, 0]) => baseline = true,
                                (0xc0010001 | 0xc0010002, _) => return Err(Error::Unsupported),
                                _ => {}
                            }
                            property = start
                                .checked_add(size.checked_add(7).ok_or(Error::Malformed)? & !7)
                                .ok_or(Error::Malformed)?;
                        }
                    }
                    _ => {}
                }
            }
            offset = next;
        }
    }
    if !build_id {
        return Err(Error::BuildId);
    }
    if !baseline || !features {
        return Err(Error::Unsupported);
    }
    Ok(())
}

pub fn parse(bytes: &[u8], expected_build_id: &[u8; 20]) -> Result<Image, Error> {
    let mut dynamic = None;
    let mut gnu_stack = false;
    let layout = elf_image::layout(
        bytes,
        elf_image::Expect {
            elf_type: elf_image::ET_DYN,
            os_abi: 0,
        },
        elf_image::Placement {
            bias: LOAD_BASE,
            min: USER_IMAGE_MIN,
            max: USER_IMAGE_MAX,
        },
        &mut |header| {
            match header.kind {
                elf_image::PT_DYNAMIC if dynamic.replace(*header).is_some() => {
                    return Err(elf_image::Error::Unsupported);
                }
                elf_image::PT_INTERP => return Err(elf_image::Error::Unsupported),
                elf_image::PT_GNU_STACK => {
                    if header.flags & 1 != 0 {
                        return Err(elf_image::Error::Unsupported);
                    }
                    gnu_stack = true;
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    if layout.region_count == 0 || !gnu_stack {
        return Err(Error::Unsupported);
    }
    if !layout.entry_is_executable() {
        return Err(Error::Malformed);
    }
    // `AT_PHDR` is `LOAD_BASE + e_phoff`: true only if a load maps the header
    // table at the address equal to its file offset.
    let headers_size = layout.header_count as u64 * elf_image::PROGRAM_HEADER_BYTES;
    if layout.file_offset(layout.headers_offset, headers_size)? != layout.headers_offset {
        return Err(Error::Malformed);
    }
    let (relr_address, relr_bytes) =
        parse_dynamic(bytes, dynamic.ok_or(Error::Unsupported)?, &layout)?;
    parse_notes(bytes, layout.headers(), expected_build_id)?;
    Ok(Image {
        // Last, as before the loader was shared: every other refusal wins.
        entry: layout.entry()?,
        program_header: LOAD_BASE
            .checked_add(layout.headers_offset)
            .ok_or(Error::Malformed)?,
        program_header_entry: elf_image::PROGRAM_HEADER_BYTES,
        program_header_count: layout.header_count as u64,
        image_end: layout.image_end,
        relr_address,
        relr_bytes,
        regions: layout.regions,
        sources: layout.sources,
        region_count: layout.region_count,
    })
}

/// Parse an amd64 Linux static executable with no dynamic interpreter or
/// relocation table. A normal libc bootstraps TLS from the mapped program
/// headers; the supervisor does not relocate its template or initialize FS.
pub fn parse_static_exec(bytes: &[u8]) -> Result<StaticExecImage, Error> {
    let os_abi = match bytes.get(7).copied() {
        Some(abi @ (0 | ELFOSABI_GNU)) => abi,
        _ => return Err(Error::Malformed),
    };
    let mut tls = None;
    let mut stack = false;
    let layout = elf_image::layout_with_load_limit(
        bytes,
        elf_image::Expect {
            elf_type: elf_image::ET_EXEC,
            os_abi,
        },
        elf_image::Placement {
            bias: 0,
            min: LOW_REGION_MIN,
            max: crate::linux_stack::FIXED_STACK_TOP
                - crate::linux_stack::STACK_BYTES as u64
                - 4096,
        },
        &mut |header| {
            match header.kind {
                elf_image::PT_INTERP | elf_image::PT_DYNAMIC => {
                    return Err(elf_image::Error::Unsupported);
                }
                elf_image::PT_GNU_STACK => {
                    if stack || header.flags != 6 || header.file_bytes != 0 {
                        return Err(elf_image::Error::Unsupported);
                    }
                    stack = true;
                }
                PT_TLS if tls.replace(*header).is_some() => {
                    return Err(elf_image::Error::Malformed);
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    if !stack {
        return Err(Error::Unsupported);
    }
    if !layout.entry_is_executable() {
        return Err(Error::Malformed);
    }
    if let Some(tls) = tls
        && (!matches!(tls.flags, 4 | 6)
            || tls.file_bytes > tls.memory_bytes
            || tls.address < LOW_REGION_MIN
            || tls
                .address
                .checked_add(tls.memory_bytes)
                .is_none_or(|end| end > layout.image_end)
            || tls.align > 1
                && (!tls.align.is_power_of_two()
                    || tls.offset % tls.align != tls.address % tls.align)
            || tls.file_bytes != 0
                && layout.file_offset(tls.address, tls.file_bytes)? != tls.offset)
    {
        return Err(Error::Malformed);
    }
    let program_header = layout
        .mapped_address(
            layout.headers_offset,
            layout.header_count as u64 * elf_image::PROGRAM_HEADER_BYTES,
        )
        .ok_or(Error::Malformed)?;
    Ok(Image {
        entry: layout.entry()?,
        program_header,
        program_header_entry: elf_image::PROGRAM_HEADER_BYTES,
        program_header_count: layout.header_count as u64,
        image_end: layout.image_end,
        relr_address: 0,
        relr_bytes: 0,
        regions: layout.regions,
        sources: layout.sources,
        region_count: layout.region_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use absd_abi::declared_image::Kind;
    use absd_abi::layout::LOW_REGION_END;
    use std::vec;
    use std::vec::Vec;

    const BUILD_ID: [u8; 20] = [
        0x31, 0xc1, 0x46, 0xfe, 0x31, 0xab, 0x41, 0x75, 0xcd, 0xaa, 0xab, 0x21, 0xa6, 0x5e, 0x83,
        0xed, 0x7c, 0x66, 0xc9, 0x70,
    ];
    const DYNAMIC: usize = 0xfee08;
    const LOADS: [(u64, u64, u64, u64, u64, u32); 4] = [
        (0, 0, 0x3d8, 0x3d8, 0x1000, 4),
        (0x1000, 0x1000, 0xcb169, 0xcb169, 0x1000, 5),
        (0xcd000, 0xcd000, 0x2f0ec, 0x2f0ec, 0x1000, 4),
        (0xfc250, 0xfd250, 0x3108, 0x4e58, 0x1000, 6),
    ];

    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[allow(clippy::too_many_arguments)]
    fn program_header(
        bytes: &mut [u8],
        index: usize,
        kind: u32,
        flags: u32,
        offset: u64,
        address: u64,
        file_bytes: u64,
        memory_bytes: u64,
        align: u64,
    ) {
        let at = 64 + index * 56;
        put32(bytes, at, kind);
        put32(bytes, at + 4, flags);
        put64(bytes, at + 8, offset);
        put64(bytes, at + 16, address);
        put64(bytes, at + 24, address);
        put64(bytes, at + 32, file_bytes);
        put64(bytes, at + 40, memory_bytes);
        put64(bytes, at + 48, align);
    }

    fn fixed() -> Vec<u8> {
        let mut bytes = golden();
        put16(&mut bytes, 16, elf_image::ET_EXEC);
        bytes[7] = 3;
        put64(&mut bytes, 24, 0x41bc79);
        put16(&mut bytes, 56, 8);
        for (index, &(offset, address, file_bytes, memory_bytes, align, flags)) in
            LOADS.iter().enumerate()
        {
            program_header(
                &mut bytes,
                index,
                1,
                flags,
                offset,
                0x400000 + address,
                file_bytes,
                memory_bytes,
                align,
            );
        }
        // A fifth load uses the spare declared-image slots. The TLS BSS
        // can overlap ordinary data after the copied TLS template.
        program_header(&mut bytes, 4, 1, 6, 0, 0x600000, 0, 0x200000, 4096);
        program_header(&mut bytes, 5, 7, 4, 0xfc250, 0x4fd250, 32, 64, 8);
        program_header(&mut bytes, 6, elf_image::PT_GNU_STACK, 6, 0, 0, 0, 0, 16);
        program_header(
            &mut bytes, 7, 0x6474e552, 4, 0xfc250, 0x4fd250, 0x2db0, 0x2db0, 1,
        );
        bytes
    }

    #[test]
    fn fixed_images_use_their_linked_addresses_and_declared_load_capacity() {
        let image = parse_static_exec(&fixed()).unwrap();
        assert_eq!(image.entry, 0x41bc79);
        assert_eq!(image.program_header, 0x400040);
        assert_eq!(image.program_header_count, 8);
        assert_eq!(image.image_end, 0x800000);
        assert_eq!((image.relr_address, image.relr_bytes), (0, 0));
        assert_eq!(image.regions().len(), 5);
        assert_eq!(image.regions()[4].start, 0x600000);
        assert_eq!(image.sources()[4].bytes, 0);
        let mut stack = vec![0; crate::linux_stack::STACK_BYTES];
        let stack = crate::linux_stack::encode_static_exec(
            &image,
            &[],
            &[],
            b"/app",
            &[42; 16],
            stack.as_mut_slice().try_into().unwrap(),
        )
        .unwrap();
        assert!(stack.stack_pointer < LOW_REGION_END);
        assert!(stack.stack_pointer >= LOW_REGION_END - crate::linux_stack::STACK_BYTES as u64);
    }

    #[test]
    fn fixed_images_refuse_invalid_tls_and_unsupported_headers() {
        assert!(parse_static_exec(&fixed()).is_ok());
        for (word, bad) in [(1, 0xfc258), (2, 0x900000), (4, 65), (5, 16), (6, 3)] {
            let mut bytes = fixed();
            put64(&mut bytes, 64 + 5 * 56 + 8 * word, bad);
            assert!(parse_static_exec(&bytes).is_err(), "TLS word {word}");
        }
        for (index, kind, flags) in [
            (5, elf_image::PT_INTERP, 4),
            (5, elf_image::PT_DYNAMIC, 4),
            (6, elf_image::PT_GNU_STACK, 7),
            (7, 7, 4),
        ] {
            let mut bytes = fixed();
            put32(&mut bytes, 64 + index * 56, kind);
            put32(&mut bytes, 64 + index * 56 + 4, flags);
            assert!(parse_static_exec(&bytes).is_err(), "header {index}");
        }
        let mut bytes = fixed();
        put64(&mut bytes, 24, 0x400040);
        assert!(
            parse_static_exec(&bytes).is_err(),
            "entry in non-executable load"
        );
        let mut bytes = fixed();
        put64(&mut bytes, 64 + 4 * 56 + 16, LOW_REGION_END);
        assert!(
            parse_static_exec(&bytes).is_err(),
            "load outside low region"
        );
    }

    #[test]
    #[ignore = "requires a retained Linux ET_EXEC supplied by ABSD_LINUX_EXEC_ELF"]
    fn retained_static_exec() {
        let file = std::env::var_os("ABSD_LINUX_EXEC_ELF").expect("Linux executable path");
        let bytes = std::fs::read(file).expect("retained Linux executable");
        let image = parse_static_exec(&bytes).expect("static Linux ELF admitted");
        std::println!(
            "entry={:#x} phdr={:#x} image_end={:#x} load_pages={}",
            image.entry,
            image.program_header,
            image.image_end,
            image
                .regions()
                .iter()
                .map(|region| (region.end - region.start) / 4096)
                .sum::<u64>(),
        );
    }

    fn golden() -> Vec<u8> {
        let mut bytes = vec![0; 1_046_880];
        bytes[..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        put16(&mut bytes, 16, 3);
        put16(&mut bytes, 18, 62);
        put32(&mut bytes, 20, 1);
        put64(&mut bytes, 24, 0x1bc79);
        put64(&mut bytes, 32, 64);
        put64(&mut bytes, 40, 1_045_536);
        put16(&mut bytes, 52, 64);
        put16(&mut bytes, 54, 56);
        put16(&mut bytes, 56, 10);
        put16(&mut bytes, 58, 64);
        put16(&mut bytes, 60, 21);
        put16(&mut bytes, 62, 20);
        for (index, &(offset, address, file_bytes, memory_bytes, align, flags)) in
            LOADS.iter().enumerate()
        {
            program_header(
                &mut bytes,
                index,
                1,
                flags,
                offset,
                address,
                file_bytes,
                memory_bytes,
                align,
            );
        }
        program_header(&mut bytes, 4, 2, 6, 0xfee08, 0xffe08, 0x1a0, 0x1a0, 8);
        program_header(&mut bytes, 5, 4, 4, 0x270, 0x270, 0x30, 0x30, 8);
        program_header(&mut bytes, 6, 4, 4, 0x2a0, 0x2a0, 0x24, 0x24, 4);
        program_header(&mut bytes, 7, 0x6474e550, 4, 0x270, 0x270, 0x30, 0x30, 8);
        program_header(&mut bytes, 8, 0x6474e551, 6, 0, 0, 0, 0, 0x10);
        program_header(
            &mut bytes, 9, 0x6474e552, 4, 0xfc250, 0xfd250, 0x2db0, 0x2db0, 1,
        );
        let property = [
            4, 0, 0, 0, 0x20, 0, 0, 0, 5, 0, 0, 0, b'G', b'N', b'U', 0, 1, 0, 1, 0xc0, 4, 0, 0, 0,
            0x0b, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0xc0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        ];
        bytes[0x270..0x2a0].copy_from_slice(&property);
        bytes[0x2a0..0x2b0]
            .copy_from_slice(&[4, 0, 0, 0, 20, 0, 0, 0, 3, 0, 0, 0, b'G', b'N', b'U', 0]);
        bytes[0x2b0..0x2c4].copy_from_slice(&BUILD_ID);
        let dynamic = [
            (12, 0x1000),
            (13, 0xcc166),
            (25, 0xfd250),
            (27, 8),
            (26, 0xfd258),
            (28, 8),
            (0x6ffffef5, 0x2c8),
            (5, 0x300),
            (6, 0x2e8),
            (10, 1),
            (11, 24),
            (21, 0),
            (7, 0),
            (8, 0),
            (9, 24),
            (30, 8),
            (0x6ffffffb, 0x08000001),
            (36, 0x308),
            (35, 208),
            (37, 8),
            (0, 0),
        ];
        for (index, (tag, value)) in dynamic.into_iter().enumerate() {
            put64(&mut bytes, DYNAMIC + index * 16, tag);
            put64(&mut bytes, DYNAMIC + index * 16 + 8, value);
        }
        bytes
    }

    fn dynamic_tag(bytes: &mut [u8], index: usize, tag: u64) {
        put64(bytes, DYNAMIC + index * 16, tag);
    }

    fn dynamic_value(bytes: &mut [u8], index: usize, value: u64) {
        put64(bytes, DYNAMIC + index * 16 + 8, value);
    }

    #[test]
    #[ignore = "requires the explicitly assembled declared-image fixture"]
    fn assembled_declared_fixture_parses_with_one_relr_entry() {
        let path = std::env::var("ABSD_DECLARED_IMAGE_FIXTURE")
            .unwrap_or_else(|_| "../build/linux-l2/declared_image".into());
        let bytes = std::fs::read(path).unwrap();
        let build_id = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
        ];
        let image = parse(&bytes, &build_id).unwrap();
        assert_eq!(image.region_count, 4);
        assert_eq!(image.relr_bytes, 8);
        assert_eq!(image.entry, LOAD_BASE + 0x1000);
        assert_eq!(image.program_header_count, 10);
    }

    #[test]
    fn alpine_golden_emits_the_four_exact_declared_loads() {
        let image = parse(&golden(), &BUILD_ID).unwrap();
        assert_eq!(image.entry, LOAD_BASE + 0x1bc79);
        assert_eq!(image.program_header, LOAD_BASE + 64);
        assert_eq!(image.program_header_entry, 56);
        assert_eq!(image.program_header_count, 10);
        assert_eq!(image.image_end, LOAD_BASE + 0x103000);
        assert_eq!(image.relr_address, 0x308);
        assert_eq!(image.relr_bytes, 208);
        let expected = [
            (0, 0x1000, 4, 0, 0x3d8),
            (0x1000, 0xcd000, 5, 0x1000, 0xcb169),
            (0xcd000, 0xfd000, 4, 0xcd000, 0x2f0ec),
            (0xfd000, 0x103000, 6, 0xfc250, 0x3108),
        ];
        assert_eq!(image.region_count, 4);
        for (index, &(start, end, permissions, file_offset, content_bytes)) in
            expected.iter().enumerate()
        {
            let region = image.regions[index];
            assert_eq!(region.start, LOAD_BASE + start);
            assert_eq!(region.end, LOAD_BASE + end);
            assert_eq!(region.initial_start, LOAD_BASE + start);
            assert_eq!(region.permissions.bits(), permissions);
            assert_eq!(region.kind, Kind::Image);
            assert_eq!(
                region.content_address,
                LOAD_BASE + if index == 3 { 0xfd250 } else { start }
            );
            assert_eq!(region.content_bytes, content_bytes);
            assert_eq!(
                image.sources[index],
                FileContent {
                    file_offset,
                    bytes: content_bytes
                }
            );
        }
    }

    #[test]
    fn malformed_and_non_pie_inputs_are_refused() {
        for mutation in 0..6 {
            let mut bytes = golden();
            match mutation {
                0 => bytes[0] = 0,
                1 => put16(&mut bytes, 16, 2),
                2 => put16(&mut bytes, 18, 183),
                3 => put16(&mut bytes, 54, 55),
                4 => put16(&mut bytes, 56, 17),
                5 => put64(&mut bytes, 24, 0x3d8),
                _ => unreachable!(),
            }
            assert_eq!(parse(&bytes, &BUILD_ID), Err(Error::Malformed));
        }
    }

    #[test]
    fn an_unreachable_entry_is_the_last_refusal_not_the_first() {
        // With an interpreter request the file is unsupported, whatever its
        // entry; without one, an entry outside every load is malformed.
        let mut bytes = golden();
        put64(&mut bytes, 24, u64::MAX);
        assert_eq!(parse(&bytes, &BUILD_ID), Err(Error::Malformed));
        put32(&mut bytes, 64 + 4 * 56, 3);
        assert_eq!(parse(&bytes, &BUILD_ID), Err(Error::Unsupported));
    }

    #[test]
    fn interpreter_libraries_text_relocations_and_wx_are_refused() {
        for mutation in 0..4 {
            let mut bytes = golden();
            match mutation {
                0 => put32(&mut bytes, 64 + 4 * 56, 3),
                1 => dynamic_tag(&mut bytes, 0, 1),
                2 => dynamic_tag(&mut bytes, 0, 22),
                3 => put32(&mut bytes, 64 + 56 + 4, 7),
                _ => unreachable!(),
            }
            assert_eq!(parse(&bytes, &BUILD_ID), Err(Error::Unsupported));
        }
    }

    #[test]
    fn overlapping_file_ranges_and_bad_content_extents_are_refused() {
        for mutation in 0..4 {
            let mut bytes = golden();
            match mutation {
                0 => put64(&mut bytes, 64 + 2 * 56 + 16, 0x1000),
                1 => put64(&mut bytes, 64 + 32, u64::MAX - 4095),
                2 => put64(&mut bytes, 64 + 40, u64::MAX),
                3 => put64(&mut bytes, 64 + 3 * 56 + 40, 0x2000),
                _ => unreachable!(),
            }
            assert!(parse(&bytes, &BUILD_ID).is_err());
        }
    }

    #[test]
    fn relr_must_be_bounded_aligned_and_inside_a_file_backed_load() {
        for (index, value) in [(17, 0x102000), (18, 0), (18, 9), (18, 4097), (19, 16)] {
            let mut bytes = golden();
            dynamic_value(&mut bytes, index, value);
            assert!(parse(&bytes, &BUILD_ID).is_err());
        }
        let mut missing = golden();
        dynamic_tag(&mut missing, 17, 12);
        assert!(parse(&missing, &BUILD_ID).is_err());
    }

    #[test]
    fn dynamic_tags_must_be_the_bytes_the_child_sees_at_their_address() {
        // A clean decoy table elsewhere in the file: the launcher would vet
        // it while the child relocates from the table its load maps.
        let mut decoy = golden();
        let table = decoy[DYNAMIC..DYNAMIC + 0x1a0].to_vec();
        decoy[0x80000..0x80000 + 0x1a0].copy_from_slice(&table);
        dynamic_tag(&mut decoy, 0, 1);
        assert_eq!(parse(&decoy, &BUILD_ID).unwrap_err(), Error::Unsupported);
        program_header(&mut decoy, 4, 2, 6, 0x80000, 0xffe08, 0x1a0, 0x1a0, 8);
        assert_eq!(parse(&decoy, &BUILD_ID).unwrap_err(), Error::Malformed);
        // An address in no load, and one in a load's zero-filled tail.
        for address in [0x200000, 0xfd250 + 0x3108] {
            let mut bytes = golden();
            program_header(&mut bytes, 4, 2, 6, 0xfee08, address, 0x1a0, 0x1a0, 8);
            assert_eq!(parse(&bytes, &BUILD_ID).unwrap_err(), Error::Malformed);
        }
    }

    #[test]
    fn the_program_header_table_must_be_mapped_where_at_phdr_points() {
        assert_eq!(
            parse(&golden(), &BUILD_ID).unwrap().program_header,
            LOAD_BASE + 64
        );
        // The table moved past every load: `LOAD_BASE + e_phoff` is unmapped.
        let mut outside = golden();
        let table = outside[64..64 + 560].to_vec();
        let moved = 1_046_880 - 560;
        outside[moved..].copy_from_slice(&table);
        put64(&mut outside, 32, moved as u64);
        assert_eq!(parse(&outside, &BUILD_ID).unwrap_err(), Error::Malformed);
        // The table inside a load whose address is not its file offset.
        let mut shifted = golden();
        let moved = LOADS[3].0 as usize + 0x100;
        shifted[moved..moved + 560].copy_from_slice(&table);
        put64(&mut shifted, 32, moved as u64);
        assert_ne!(LOADS[3].0, LOADS[3].1);
        assert_eq!(parse(&shifted, &BUILD_ID).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn exact_build_id_baseline_notes_and_nonexecutable_stack_are_required() {
        let mut wrong_id = golden();
        wrong_id[0x2b0] ^= 1;
        assert_eq!(parse(&wrong_id, &BUILD_ID), Err(Error::BuildId));
        let mut wrong_isa = golden();
        wrong_isa[0x298] = 2;
        assert_eq!(parse(&wrong_isa, &BUILD_ID), Err(Error::Unsupported));
        let mut executable_stack = golden();
        put32(&mut executable_stack, 64 + 8 * 56 + 4, 7);
        assert_eq!(parse(&executable_stack, &BUILD_ID), Err(Error::Unsupported));
    }
}
