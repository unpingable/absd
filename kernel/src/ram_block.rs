//! The RAM block backend's pure parts: finding the boot module that holds the
//! image and moving sectors in and out of it (`block-module`,
//! docs/hardware/IGNER-CONTAINMENT.md "Served boot from RAM").
//!
//! Experimental profile (absd-coord docs/hardware/FUNCTIONAL-FIRST.md): a
//! served boot needs a block device, and a machine whose disk is not to be
//! touched has none. GRUB loads the operator image as a Multiboot2 module
//! (`module2 /boot/absd-operator.img absd-block`); `whole_ram::reserve`
//! already keeps every module's frames out of the allocator, so the image
//! is ordinary CPU-written RAM for the rest of the boot. No controller is
//! started, no DMA domain is created, and nothing written survives a halt:
//! the next boot starts from the stick's copy again.
//!
//! This module touches no memory itself. `find` reads the Multiboot2
//! information block it is given as bytes and names the module;
//! `read`/`write` copy sectors between a caller-supplied image slice and a
//! buffer, with the range checks the block layer relies on. Both are
//! tested on the host.

use crate::ram_plan::{ONE_GIB, TWO_MIB};
use crate::syscall::BLOCK_SECTOR_BYTES;

/// The module string the boot line's loader gives the image.
pub const MODULE_NAME: &[u8] = b"absd-block";

/// The module string for the dedicated release import input.
pub const BATCH_INPUT_MODULE_NAME: &[u8] = b"absd-import-batches";

/// The module as the loader reported it: physical `[start, end)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Module {
    pub start: u64,
    pub end: u64,
}

impl Module {
    /// Whole 512-byte sectors in the module.
    pub const fn sectors(self) -> u64 {
        (self.end - self.start) / BLOCK_SECTOR_BYTES as u64
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The information block is not a well-formed Multiboot2 tag list.
    Malformed,
    /// No module tag carries [`MODULE_NAME`].
    Missing,
    /// More than one module tag carries [`MODULE_NAME`].
    Duplicate,
    /// `end <= start`, or shorter than one sector.
    Empty,
    /// The length is not a whole number of sectors.
    Unaligned,
    /// Some part of the module has no installed kernel RAM mapping.
    Unmapped,
    /// The module overlaps the low megabyte (`admit`).
    OverlapsLowMemory,
    /// The module overlaps the kernel image (`admit`).
    OverlapsKernel,
    /// The module overlaps the Multiboot2 information block (`admit`).
    OverlapsBootInfo,
    /// The module overlaps the whole-RAM table block (`admit`).
    OverlapsTable,
    /// Some part of the module is not usable RAM in the memory map (`admit`).
    OutsideUsableRam,
}

impl Refusal {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Malformed => "malformed-boot-info",
            Self::Missing => "no-module",
            Self::Duplicate => "duplicate-module",
            Self::Empty => "empty",
            Self::Unaligned => "not-whole-sectors",
            Self::Unmapped => "outside-kernel-map",
            Self::OverlapsLowMemory => "overlaps-low-memory",
            Self::OverlapsKernel => "overlaps-kernel",
            Self::OverlapsBootInfo => "overlaps-boot-info",
            Self::OverlapsTable => "overlaps-table",
            Self::OutsideUsableRam => "outside-usable-ram",
        }
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let low = u32_at(bytes, at)?;
    let high = u32_at(bytes, at.checked_add(4)?)?;
    Some(u64::from(low) | (u64::from(high) << 32))
}

/// Walks the tags of a Multiboot2 information block (`info[0..4]` is its
/// total size; tags follow at offset 8, each padded to 8 bytes; type 0
/// ends the list), handing `f` each tag's type and body (the bytes after
/// the 8-byte header). The whole list must be well-formed and end in the
/// end tag, or nothing is believed.
/// A tag visitor: the tag's type and body.
type TagVisitor<'a> = dyn FnMut(u32, &[u8]) -> Result<(), Refusal> + 'a;

fn tags(info: &[u8], f: &mut TagVisitor<'_>) -> Result<(), Refusal> {
    let total = u32_at(info, 0).ok_or(Refusal::Malformed)? as usize;
    if total > info.len() || total < 8 {
        return Err(Refusal::Malformed);
    }
    // The structural rules (bounded tags, an end tag of exactly eight bytes
    // ending exactly at `total_size`, nothing after it) are the boot line
    // parser's; one implementation decides them for both readers.
    if crate::boot_line::find(&info[..total]) == crate::boot_line::BootLine::Malformed {
        return Err(Refusal::Malformed);
    }
    let mut offset = 8usize;
    loop {
        if offset.checked_add(8).is_none_or(|end| end > total) {
            return Err(Refusal::Malformed);
        }
        let kind = u32_at(info, offset).ok_or(Refusal::Malformed)?;
        let size = u32_at(info, offset + 4).ok_or(Refusal::Malformed)? as usize;
        if kind == 0 {
            return Ok(());
        }
        if size < 8 || offset.checked_add(size).is_none_or(|end| end > total) {
            return Err(Refusal::Malformed);
        }
        f(kind, &info[offset + 8..offset + size])?;
        offset = offset
            .checked_add((size + 7) & !7)
            .ok_or(Refusal::Malformed)?;
    }
}

/// The module named [`MODULE_NAME`] in a Multiboot2 information block.
/// Exactly one such module, non-empty, a whole number of sectors, inside
/// existing kernel RAM mappings. Above boot.S's first GiB, the caller must
/// confirm each touched 2 MiB page from the installed direct map (not just
/// the memory map or highest tracked frame). The callback receives an aligned
/// physical page base. Both mappings use physical == virtual addresses.
/// Where it lies relative to everything else the boot owns is `admit`'s question.
pub fn find(info: &[u8], direct_page_mapped: impl FnMut(u64) -> bool) -> Result<Module, Refusal> {
    find_named(info, MODULE_NAME, true, direct_page_mapped)
}

/// [`find`] for another module string: the native installer's payload
/// (`absd-install-payload`) is checked by the same rules, except that a byte
/// stream (`sectors == false`) need not be a whole number of sectors.
pub fn find_named(
    info: &[u8],
    wanted: &[u8],
    sectors: bool,
    mut direct_page_mapped: impl FnMut(u64) -> bool,
) -> Result<Module, Refusal> {
    let mut found = None;
    tags(info, &mut |kind, body| {
        if kind != 3 {
            return Ok(());
        }
        if body.len() < 8 {
            return Err(Refusal::Malformed);
        }
        let start = u64::from(u32_at(body, 0).ok_or(Refusal::Malformed)?);
        let end = u64::from(u32_at(body, 4).ok_or(Refusal::Malformed)?);
        let text = &body[8..];
        let name = text
            .iter()
            .position(|&byte| byte == 0)
            .map_or(text, |nul| &text[..nul]);
        if name == wanted {
            if found.is_some() {
                return Err(Refusal::Duplicate);
            }
            found = Some(Module { start, end });
        }
        Ok(())
    })?;
    let module = found.ok_or(Refusal::Missing)?;
    if module.end <= module.start
        || (sectors && module.end - module.start < BLOCK_SECTOR_BYTES as u64)
    {
        return Err(Refusal::Empty);
    }
    if sectors && !(module.end - module.start).is_multiple_of(BLOCK_SECTOR_BYTES as u64) {
        return Err(Refusal::Unaligned);
    }
    let mut page = module.start.max(ONE_GIB) / TWO_MIB * TWO_MIB;
    while page < module.end {
        if !direct_page_mapped(page) {
            return Err(Refusal::Unmapped);
        }
        page += TWO_MIB;
    }
    Ok(module)
}

/// Physical ranges `[start, end)` the boot owns besides the module: the
/// kernel image, the Multiboot2 information block and the whole-RAM table
/// block (`(0, 0)` when none was installed). The low megabyte is implied.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BootOwned {
    pub kernel: (u64, u64),
    pub boot_info: (u64, u64),
    pub table: (u64, u64),
}

/// Whether `[start, end)` lies entirely in usable (type 1) rows of the
/// memory map (tag 6), rows taken in any order and allowed to abut. A row
/// of any other type that intersects the range refuses it outright, and a
/// row whose range overflows makes the map malformed.
fn usable_covers(info: &[u8], start: u64, end: u64) -> Result<bool, Refusal> {
    let mut blocked = false;
    tags(info, &mut |kind, body| {
        if kind != 6 || body.len() < 8 {
            return Ok(());
        }
        let stride = u32_at(body, 0).ok_or(Refusal::Malformed)? as usize;
        if stride < 24 || !(body.len() - 8).is_multiple_of(stride) {
            return Err(Refusal::Malformed);
        }
        let mut at = 8;
        while at + stride <= body.len() {
            let base = u64_at(body, at).ok_or(Refusal::Malformed)?;
            let length = u64_at(body, at + 8).ok_or(Refusal::Malformed)?;
            let row_kind = u32_at(body, at + 16).ok_or(Refusal::Malformed)?;
            let row_end = base.checked_add(length).ok_or(Refusal::Malformed)?;
            if row_kind != 1 && length > 0 && base < end && start < row_end {
                blocked = true;
            }
            at += stride;
        }
        Ok(())
    })?;
    if blocked {
        return Ok(false);
    }
    let mut cursor = start;
    // Each pass advances the cursor to the end of a row that holds it; at
    // most one pass per row is ever needed, and the bound keeps a
    // malformed map from looping.
    for _ in 0..256 {
        if cursor >= end {
            return Ok(true);
        }
        let mut advanced = false;
        tags(info, &mut |kind, body| {
            if kind != 6 || body.len() < 8 {
                return Ok(());
            }
            let stride = u32_at(body, 0).ok_or(Refusal::Malformed)? as usize;
            if stride < 24 || !(body.len() - 8).is_multiple_of(stride) {
                return Err(Refusal::Malformed);
            }
            let mut at = 8;
            while at + stride <= body.len() {
                let base = u64_at(body, at).ok_or(Refusal::Malformed)?;
                let length = u64_at(body, at + 8).ok_or(Refusal::Malformed)?;
                let row_kind = u32_at(body, at + 16).ok_or(Refusal::Malformed)?;
                if row_kind == 1
                    && let Some(row_end) = base.checked_add(length)
                    && base <= cursor
                    && cursor < row_end
                {
                    cursor = row_end;
                    advanced = true;
                }
                at += stride;
            }
            Ok(())
        })?;
        if !advanced {
            return Ok(false);
        }
    }
    Ok(false)
}

fn overlaps(module: Module, range: (u64, u64)) -> bool {
    range.0 < range.1 && module.start < range.1 && range.0 < module.end
}

/// Defence in depth for a module `find` accepted: the frame allocator's
/// reservation treats frames that are already unavailable as fine, so a
/// module tag that overlapped the kernel, the boot block or memory the map
/// does not call usable would not be caught there, and block writes would
/// reach it. Refused here instead, before the device exists.
pub fn admit(module: Module, info: &[u8], owned: &BootOwned) -> Result<(), Refusal> {
    if overlaps(module, (0, 0x10_0000)) {
        return Err(Refusal::OverlapsLowMemory);
    }
    if overlaps(module, owned.kernel) {
        return Err(Refusal::OverlapsKernel);
    }
    if overlaps(module, owned.boot_info) {
        return Err(Refusal::OverlapsBootInfo);
    }
    if overlaps(module, owned.table) {
        return Err(Refusal::OverlapsTable);
    }
    if !usable_covers(info, module.start, module.end)? {
        return Err(Refusal::OutsideUsableRam);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The request does not lie within the image, or the buffer is not a
    /// whole number of sectors.
    OutOfRange,
}

/// The byte range of `buffer.len() / 512` sectors from `lba`, if it lies in
/// an image of `image_len` bytes.
fn span(image_len: usize, lba: u64, buffer_len: usize) -> Result<core::ops::Range<usize>, Error> {
    if buffer_len == 0 || !buffer_len.is_multiple_of(BLOCK_SECTOR_BYTES) {
        return Err(Error::OutOfRange);
    }
    let start = lba
        .checked_mul(BLOCK_SECTOR_BYTES as u64)
        .ok_or(Error::OutOfRange)?;
    let end = start
        .checked_add(buffer_len as u64)
        .ok_or(Error::OutOfRange)?;
    if end > image_len as u64 {
        return Err(Error::OutOfRange);
    }
    Ok(start as usize..end as usize)
}

/// Copies `buffer.len() / 512` sectors from `lba` of `image` into `buffer`.
pub fn read(image: &[u8], lba: u64, buffer: &mut [u8]) -> Result<(), Error> {
    let range = span(image.len(), lba, buffer.len())?;
    buffer.copy_from_slice(&image[range]);
    Ok(())
}

/// Copies `buffer.len() / 512` sectors from `buffer` to `lba` of `image`.
/// Nothing is written on a refused request.
pub fn write(image: &mut [u8], lba: u64, buffer: &[u8]) -> Result<(), Error> {
    let range = span(image.len(), lba, buffer.len())?;
    image[range].copy_from_slice(buffer);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const SECTOR: usize = BLOCK_SECTOR_BYTES;

    // Existing fixtures model a boot with only boot.S's first GiB mapped.
    fn find(info: &[u8]) -> Result<Module, Refusal> {
        super::find(info, |_| false)
    }

    #[test]
    fn two_gib_module_uses_only_existing_pages() {
        use crate::ram_plan::{ONE_GIB, TWO_MIB};
        let module = Module {
            start: ONE_GIB,
            end: 3 * ONE_GIB,
        };
        let block = info(&[
            module_tag(module.start as u32, module.end as u32, MODULE_NAME),
            memory_map(&[(MIB, 3 * ONE_GIB - MIB, 1)]),
        ]);
        let mut checked = Vec::new();
        assert_eq!(
            super::find(&block, |page| {
                checked.push(page);
                (ONE_GIB..3 * ONE_GIB).contains(&page)
            }),
            Ok(module)
        );
        assert_eq!(
            checked,
            (ONE_GIB..3 * ONE_GIB)
                .step_by(TWO_MIB as usize)
                .collect::<Vec<_>>()
        );
        assert_eq!(admit(module, &block, &OWNED), Ok(()));
        assert_eq!(module.sectors(), 4_194_304);
    }

    #[test]
    fn mapping_boundary_and_holes_are_checked() {
        use crate::ram_plan::{ONE_GIB, TWO_MIB};
        let one = |start, end, missing| {
            super::find(
                &info(&[module_tag(start as u32, end as u32, MODULE_NAME)]),
                |page| (ONE_GIB..2 * ONE_GIB).contains(&page) && page != missing,
            )
        };
        let module = Module {
            start: 2 * ONE_GIB - SECTOR as u64,
            end: 2 * ONE_GIB,
        };
        assert_eq!(one(module.start, module.end, 0), Ok(module));
        assert_eq!(
            one(module.start, module.end + SECTOR as u64, 0),
            Err(Refusal::Unmapped)
        );
        // First and last pages mapped, interior page missing/device-excluded.
        assert_eq!(
            one(ONE_GIB, ONE_GIB + 3 * TWO_MIB, ONE_GIB + TWO_MIB),
            Err(Refusal::Unmapped)
        );
        let crossing = Module {
            start: ONE_GIB - SECTOR as u64,
            end: ONE_GIB + SECTOR as u64,
        };
        assert_eq!(one(crossing.start, crossing.end, 0), Ok(crossing));
        assert_eq!(
            one(crossing.start, crossing.end, ONE_GIB),
            Err(Refusal::Unmapped)
        );
        assert_eq!(Refusal::Unmapped.name(), "outside-kernel-map");
    }

    #[test]
    fn mapped_high_module_boundary_io_recovers_after_refusal() {
        use crate::ram_plan::{ONE_GIB, TWO_MIB};
        // A sector-aligned module need not start on a mapping boundary.
        let start = 2 * ONE_GIB - 3 * SECTOR as u64;
        let end = 2 * ONE_GIB;
        let block = info(&[
            module_tag(start as u32, end as u32, MODULE_NAME),
            memory_map(&[(ONE_GIB, ONE_GIB, 1)]),
        ]);
        let module = super::find(&block, |page| page == 2 * ONE_GIB - TWO_MIB).unwrap();
        assert_eq!(admit(module, &block, &OWNED), Ok(()));
        let len = (module.end - module.start) as usize;
        let mut storage = vec![0xa5; len + 2 * SECTOR];
        let image = &mut storage[SECTOR..SECTOR + len];
        let first = [0x12; SECTOR];
        let last = [0x34; SECTOR];
        let mut back = [0; SECTOR];
        assert_eq!(write(image, 0, &first), Ok(()));
        assert_eq!(write(image, module.sectors() - 1, &last), Ok(()));
        let before = image.to_vec();
        assert_eq!(
            write(image, module.sectors(), &first),
            Err(Error::OutOfRange)
        );
        assert_eq!(image, before);
        assert_eq!(
            read(image, module.sectors(), &mut back),
            Err(Error::OutOfRange)
        );
        assert_eq!(read(image, 0, &mut back), Ok(()));
        assert_eq!(back, first);
        assert_eq!(read(image, module.sectors() - 1, &mut back), Ok(()));
        assert_eq!(back, last);
        assert_eq!(write(image, module.sectors() - 1, &first), Ok(()));
        assert_eq!(read(image, module.sectors() - 1, &mut back), Ok(()));
        assert_eq!(back, first);
        assert!(storage[..SECTOR].iter().all(|&byte| byte == 0xa5));
        assert!(storage[SECTOR + len..].iter().all(|&byte| byte == 0xa5));
    }

    fn tag(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(body);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        out
    }

    fn module_tag(start: u32, end: u32, name: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&start.to_le_bytes());
        body.extend_from_slice(&end.to_le_bytes());
        body.extend_from_slice(name);
        body.push(0);
        tag(3, &body)
    }

    fn info(tags: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; 8];
        for t in tags {
            out.extend_from_slice(t);
        }
        out.extend_from_slice(&tag(0, &[]));
        let total = out.len() as u32;
        out[..4].copy_from_slice(&total.to_le_bytes());
        out
    }

    #[test]
    fn the_named_module_is_found_among_other_tags() {
        let block = info(&[
            tag(1, b"durable=0 net fsd served block-module\0"),
            module_tag(0x0100_0000, 0x0900_0000, b"absd-block"),
            tag(6, &[24, 0, 0, 0, 0, 0, 0, 0]),
        ]);
        assert_eq!(
            find(&block),
            Ok(Module {
                start: 0x0100_0000,
                end: 0x0900_0000
            })
        );
        assert_eq!(find(&block).unwrap().sectors(), 262_144);
    }

    #[test]
    fn find_named_selects_only_its_own_module() {
        let block = info(&[
            module_tag(0x20_0000, 0x20_1000, b"absd-block"),
            module_tag(0x30_0000, 0x30_0400, b"absd-install-payload"),
        ]);
        assert_eq!(
            super::find_named(&block, b"absd-install-payload", false, |_| true),
            Ok(Module {
                start: 0x30_0000,
                end: 0x30_0400
            })
        );
        assert_eq!(
            find(&block),
            Ok(Module {
                start: 0x20_0000,
                end: 0x20_1000
            })
        );
        // A byte stream need not be whole sectors; the block image must.
        let odd = info(&[module_tag(0x30_0000, 0x30_0401, b"absd-install-payload")]);
        assert!(super::find_named(&odd, b"absd-install-payload", false, |_| true).is_ok());
        assert_eq!(
            super::find_named(&odd, b"absd-install-payload", true, |_| true),
            Err(Refusal::Unaligned)
        );
        assert_eq!(
            super::find_named(&block, b"absd-install", false, |_| true),
            Err(Refusal::Missing)
        );
    }

    #[test]
    fn a_short_batch_module_is_input_but_not_a_block_image() {
        let block = info(&[module_tag(0x30_0000, 0x30_000c, b"absd-import-batches")]);
        assert!(super::find_named(&block, b"absd-import-batches", false, |_| true).is_ok());
        assert_eq!(
            super::find_named(&block, b"absd-import-batches", true, |_| true),
            Err(Refusal::Empty)
        );
    }

    #[test]
    fn other_modules_are_not_the_image() {
        let block = info(&[module_tag(0x0100_0000, 0x0100_0400, b"something-else")]);
        assert_eq!(find(&block), Err(Refusal::Missing));
        let block = info(&[module_tag(0x0100_0000, 0x0100_0400, b"absd-block-two")]);
        assert_eq!(find(&block), Err(Refusal::Missing));
        assert_eq!(find(&info(&[])), Err(Refusal::Missing));
    }

    #[test]
    fn two_images_are_refused() {
        let block = info(&[
            module_tag(0x0100_0000, 0x0100_0400, b"absd-block"),
            module_tag(0x0200_0000, 0x0200_0400, b"absd-block"),
        ]);
        assert_eq!(find(&block), Err(Refusal::Duplicate));
    }

    #[test]
    fn module_shape_is_checked() {
        let one = |start, end| find(&info(&[module_tag(start, end, b"absd-block")]));
        assert_eq!(one(0x0100_0000, 0x0100_0000), Err(Refusal::Empty));
        assert_eq!(one(0x0100_0400, 0x0100_0000), Err(Refusal::Empty));
        assert_eq!(one(0x0100_0000, 0x0100_01ff), Err(Refusal::Empty));
        assert_eq!(one(0x0100_0000, 0x0100_0201), Err(Refusal::Unaligned));
        assert_eq!(
            one(0x3fff_fe00, 0x4000_0000),
            Ok(Module {
                start: 0x3fff_fe00,
                end: 0x4000_0000
            })
        );
        assert_eq!(one(0x3fff_fe00, 0x4000_0200), Err(Refusal::Unmapped));
    }

    #[test]
    fn malformed_information_blocks_are_refused_not_read() {
        assert_eq!(find(&[]), Err(Refusal::Malformed));
        assert_eq!(find(&[4, 0, 0, 0]), Err(Refusal::Malformed));
        // A total size beyond the bytes given.
        let mut block = info(&[module_tag(0x0100_0000, 0x0100_0400, b"absd-block")]);
        block[0] = block[0].wrapping_add(8);
        assert_eq!(find(&block), Err(Refusal::Malformed));
        // No end tag.
        let mut block = info(&[module_tag(0x0100_0000, 0x0100_0400, b"absd-block")]);
        let len = block.len();
        block.truncate(len - 8);
        block[..4].copy_from_slice(&((len - 8) as u32).to_le_bytes());
        assert_eq!(find(&block), Err(Refusal::Malformed));
        // A module tag too short to hold its addresses.
        let block = info(&[tag(3, &[1, 2, 3, 4])]);
        assert_eq!(find(&block), Err(Refusal::Malformed));
        // A tag size of zero would loop; it is refused.
        let mut block = info(&[module_tag(0x0100_0000, 0x0100_0400, b"absd-block")]);
        block[12..16].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(find(&block), Err(Refusal::Malformed));
    }

    /// A memory-map tag (type 6) with 24-byte rows: `(base, length, kind)`.
    fn memory_map(rows: &[(u64, u64, u32)]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&24u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        for &(base, length, kind) in rows {
            body.extend_from_slice(&base.to_le_bytes());
            body.extend_from_slice(&length.to_le_bytes());
            body.extend_from_slice(&kind.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
        }
        tag(6, &body)
    }

    const MIB: u64 = 1 << 20;
    const MODULE: Module = Module {
        start: 16 * MIB,
        end: 144 * MIB,
    };
    /// Kernel at 1 MiB..8 MiB, boot block at 9 MiB, table block at 512 MiB.
    const OWNED: BootOwned = BootOwned {
        kernel: (MIB, 8 * MIB),
        boot_info: (9 * MIB, 9 * MIB + 0x2000),
        table: (512 * MIB, 513 * MIB),
    };

    fn map_with(rows: &[(u64, u64, u32)]) -> Vec<u8> {
        info(&[
            module_tag(MODULE.start as u32, MODULE.end as u32, b"absd-block"),
            memory_map(rows),
        ])
    }

    /// The usual PC map: low RAM, a hole, then one usable row from 1 MiB.
    fn pc_map() -> Vec<u8> {
        map_with(&[
            (0, 0x9_fc00, 1),
            (0x9_fc00, 0x400, 2),
            (0xf_0000, 0x1_0000, 2),
            (MIB, 1023 * MIB, 1),
            (0xfffc_0000, 0x4_0000, 2),
        ])
    }

    #[test]
    fn a_module_in_usable_ram_beside_the_boot_is_admitted() {
        let map = pc_map();
        assert_eq!(find(&map), Ok(MODULE));
        assert_eq!(admit(MODULE, &map, &OWNED), Ok(()));
        // Rows that abut cover a module together, in either order.
        let split = map_with(&[
            (MIB, 63 * MIB, 1),
            (128 * MIB, 896 * MIB, 1),
            (64 * MIB, 64 * MIB, 1),
        ]);
        assert_eq!(admit(MODULE, &split, &OWNED), Ok(()));
        // Reaching exactly a boundary is not an overlap.
        let touching = BootOwned {
            kernel: (MIB, MODULE.start),
            boot_info: (MODULE.end, MODULE.end + 0x1000),
            ..OWNED
        };
        assert_eq!(admit(MODULE, &map, &touching), Ok(()));
    }

    #[test]
    fn a_module_over_the_low_megabyte_is_refused() {
        let map = pc_map();
        let low = Module {
            start: 0x8_0000,
            end: 0x8_0000 + 2 * MIB,
        };
        assert_eq!(admit(low, &map, &OWNED), Err(Refusal::OverlapsLowMemory));
        // Kernel and boot-info rules do not mask it: the low megabyte comes first.
        assert_eq!(
            admit(low, &map, &BootOwned::default()),
            Err(Refusal::OverlapsLowMemory)
        );
    }

    #[test]
    fn a_module_over_the_kernel_image_is_refused() {
        let map = pc_map();
        for (start, end) in [
            (MIB, 2 * MIB),                 // inside
            (7 * MIB, 20 * MIB),            // straddles the end
            (MIB, 8 * MIB + 512),           // contains it
            (8 * MIB - 512, 8 * MIB + 512), // one sector in
        ] {
            assert_eq!(
                admit(Module { start, end }, &map, &OWNED),
                Err(Refusal::OverlapsKernel),
                "{start:#x}..{end:#x}"
            );
        }
    }

    #[test]
    fn a_module_over_the_boot_information_block_is_refused() {
        let map = pc_map();
        let over = Module {
            start: 9 * MIB,
            end: 10 * MIB,
        };
        assert_eq!(admit(over, &map, &OWNED), Err(Refusal::OverlapsBootInfo));
        let around = Module {
            start: 8 * MIB + 512,
            end: 16 * MIB,
        };
        assert_eq!(admit(around, &map, &OWNED), Err(Refusal::OverlapsBootInfo));
    }

    #[test]
    fn a_module_over_the_table_block_is_refused() {
        let map = pc_map();
        let over = Module {
            start: 500 * MIB,
            end: 600 * MIB,
        };
        assert_eq!(admit(over, &map, &OWNED), Err(Refusal::OverlapsTable));
        // No table installed: (0, 0) never overlaps.
        assert_eq!(
            admit(
                over,
                &map,
                &BootOwned {
                    table: (0, 0),
                    ..OWNED
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn a_module_outside_usable_ram_is_refused() {
        // A reserved row inside the module's span.
        let holed = map_with(&[
            (MIB, 63 * MIB, 1),
            (64 * MIB, 4 * MIB, 2),
            (68 * MIB, 956 * MIB, 1),
        ]);
        assert_eq!(
            admit(MODULE, &holed, &OWNED),
            Err(Refusal::OutsideUsableRam)
        );
        // A gap between rows, even one byte.
        let gap = map_with(&[(MIB, 63 * MIB, 1), (64 * MIB + 1, 960 * MIB, 1)]);
        assert_eq!(admit(MODULE, &gap, &OWNED), Err(Refusal::OutsideUsableRam));
        // The module runs past the last usable row.
        let short = map_with(&[(MIB, 100 * MIB, 1)]);
        assert_eq!(
            admit(MODULE, &short, &OWNED),
            Err(Refusal::OutsideUsableRam)
        );
        // No memory map at all.
        let none = info(&[module_tag(
            MODULE.start as u32,
            MODULE.end as u32,
            b"absd-block",
        )]);
        assert_eq!(admit(MODULE, &none, &OWNED), Err(Refusal::OutsideUsableRam));
        // A usable row of another type number is not usable.
        let acpi = map_with(&[(MIB, 1023 * MIB, 3)]);
        assert_eq!(admit(MODULE, &acpi, &OWNED), Err(Refusal::OutsideUsableRam));
    }

    #[test]
    fn a_malformed_memory_map_admits_nothing() {
        let mut map = pc_map();
        // The module tag is first; the map tag's stride word follows its header.
        let module_len = module_tag(MODULE.start as u32, MODULE.end as u32, b"absd-block").len();
        let stride_at = 8 + module_len + 8;
        map[stride_at..stride_at + 4].copy_from_slice(&23u32.to_le_bytes());
        assert_eq!(admit(MODULE, &map, &OWNED), Err(Refusal::Malformed));
    }

    #[test]
    fn sectors_round_trip_and_stay_in_range() {
        let mut image = vec![0u8; 4 * SECTOR];
        let mut pattern = vec![0u8; 2 * SECTOR];
        for (index, byte) in pattern.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        assert_eq!(write(&mut image, 1, &pattern), Ok(()));
        let mut back = vec![0u8; 2 * SECTOR];
        assert_eq!(read(&image, 1, &mut back), Ok(()));
        assert_eq!(back, pattern);
        assert!(image[..SECTOR].iter().all(|&b| b == 0));
        assert!(image[3 * SECTOR..].iter().all(|&b| b == 0));
        let mut one = [0u8; SECTOR];
        assert_eq!(read(&image, 3, &mut one), Ok(()));
        assert_eq!(read(&image, 4, &mut one), Err(Error::OutOfRange));
        assert_eq!(read(&image, 3, &mut back), Err(Error::OutOfRange));
        assert_eq!(read(&image, u64::MAX, &mut one), Err(Error::OutOfRange));
        assert_eq!(
            read(&image, u64::MAX / 512, &mut one),
            Err(Error::OutOfRange)
        );
        assert_eq!(read(&image, 0, &mut [0u8; 100]), Err(Error::OutOfRange));
        assert_eq!(read(&image, 0, &mut []), Err(Error::OutOfRange));
    }

    #[test]
    fn a_refused_write_changes_nothing() {
        let mut image = vec![7u8; 2 * SECTOR];
        let pattern = vec![1u8; 2 * SECTOR];
        assert_eq!(write(&mut image, 1, &pattern), Err(Error::OutOfRange));
        assert_eq!(
            write(&mut image, 0, &pattern[..100]),
            Err(Error::OutOfRange)
        );
        assert!(image.iter().all(|&b| b == 7));
    }

    #[test]
    fn reserved_rows_over_a_usable_row_refuse_the_module() {
        let overlaid = map_with(&[(MIB, 1023 * MIB, 1), (64 * MIB, 4 * MIB, 2)]);
        assert_eq!(
            admit(MODULE, &overlaid, &OWNED),
            Err(Refusal::OutsideUsableRam)
        );
        let clean = map_with(&[(MIB, 1023 * MIB, 1), (2048 * MIB, 4 * MIB, 2)]);
        assert_eq!(admit(MODULE, &clean, &OWNED), Ok(()));
        let usable = map_with(&[(MIB, 1023 * MIB, 1)]);
        assert_eq!(admit(MODULE, &usable, &OWNED), Ok(()));
    }

    #[test]
    fn an_overflowing_map_row_refuses_the_module() {
        let map = map_with(&[(MIB, 1023 * MIB, 1), (u64::MAX - 10, 100, 2)]);
        assert_eq!(admit(MODULE, &map, &OWNED), Err(Refusal::Malformed));
        let map = map_with(&[(u64::MAX - 10, 100, 1), (MIB, 1023 * MIB, 1)]);
        assert_eq!(admit(MODULE, &map, &OWNED), Err(Refusal::Malformed));
    }

    #[test]
    fn an_early_end_tag_with_trailing_bytes_is_malformed() {
        let good = info(&[module_tag(0x0100_0000, 0x0100_0400, b"absd-block")]);
        assert!(find(&good).is_ok());
        // End tag, then trailing data inside total_size.
        let mut block = good.clone();
        block.extend_from_slice(&[0u8; 16]);
        let total = block.len() as u32;
        block[..4].copy_from_slice(&total.to_le_bytes());
        assert_eq!(find(&block), Err(Refusal::Malformed));
        // An oversized end tag.
        let mut block = info(&[module_tag(0x0100_0000, 0x0100_0400, b"absd-block")]);
        let at = block.len() - 8;
        block[at + 4..at + 8].copy_from_slice(&16u32.to_le_bytes());
        block.extend_from_slice(&[0u8; 8]);
        let total = block.len() as u32;
        block[..4].copy_from_slice(&total.to_le_bytes());
        assert_eq!(find(&block), Err(Refusal::Malformed));
    }
}
