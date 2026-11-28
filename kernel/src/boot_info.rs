//! Multiboot2 bootstrap mapping bounds and directory ownership.

use core::ops::Range;

/// Cover a complete, aligned Multiboot2 block with 2 MiB pages. The
/// exclusive end may be exactly 4 GiB; do the arithmetic in 64 bits.
pub fn page_range(address: u64, total_size: u32) -> Option<Range<u64>> {
    let end = address.checked_add(u64::from(total_size))?;
    if address == 0
        || !address.is_multiple_of(8)
        || total_size < 16
        || !total_size.is_multiple_of(8)
        || end > 1 << 32
    {
        return None;
    }
    const PAGE: u64 = 1 << 21;
    Some((address & !(PAGE - 1))..end.next_multiple_of(PAGE))
}

/// Only the three high directories reserved by boot.S may be extended by
/// whole_ram. Do not accept an unrelated owner just because it is present.
pub fn owns_directory(gib: u64, entry: u64, base: u64) -> bool {
    (1..4).contains(&gib)
        && entry & (1 | 0x80) == 1
        && entry & 0x000f_ffff_ffff_f000 == base + gib * 4096
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_and_boundary_ranges_cover_every_byte_only() {
        assert_eq!(page_range(0x811e9000, 4096), Some(0x81000000..0x81200000));
        assert_eq!(page_range(0x811ffff8, 16), Some(0x81000000..0x81400000));
        assert_eq!(page_range(0x3ffffff8, 16), Some(0x3fe00000..0x40200000));
        assert_eq!(page_range(0xbffffff8, 16), Some(0xbfe00000..0xc0200000));
        assert_eq!(page_range(0xfffffff0, 16), Some(0xffe00000..0x100000000));
        assert_eq!(
            page_range(0x81000000, 0x200000),
            Some(0x81000000..0x81200000)
        );
        assert_eq!(page_range(0x1000, 16), Some(0..0x200000));
    }

    #[test]
    fn malformed_extent_is_refused() {
        for (address, size) in [
            (0, 16),
            (0x1001, 16),
            (0x1000, 0),
            (0x1000, 8),
            (0x1000, 17),
            (0xfffffff8, 16),
            (0x100000000, 16),
            (u64::MAX - 7, 16),
            (0x1000, u32::MAX),
        ] {
            assert_eq!(page_range(address, size), None, "{address:#x}/{size}");
        }
    }

    #[test]
    fn takeover_accepts_only_exact_high_boot_directories() {
        let base = 0x200000;
        for gib in 1..4 {
            let entry = (base + gib * 4096) | 3;
            assert!(owns_directory(gib, entry, base));
            assert!(owns_directory(gib, entry | 0x20, base)); // hardware A bit
            assert!(!owns_directory(gib, entry & !1, base));
            assert!(!owns_directory(gib, entry | 0x80, base)); // huge PDPT leaf
            assert!(!owns_directory(gib, entry + 4096, base));
        }
        assert!(!owns_directory(0, base | 3, base));
        assert!(!owns_directory(4, (base + 4 * 4096) | 3, base));
    }
}
