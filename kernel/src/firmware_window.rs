//! Physical memory that firmware reads after a reset before it writes it.
//!
//! Guest RAM survives a warm reset: a host's system reset, the 0xcf9 reset
//! register, a keyboard-controller pulse or a triple fault all leave memory
//! as the kernel left it. Firmware that reads a fixed address before writing
//! it therefore sees the previous kernel's bytes there.
//!
//! edk2 OVMF (X64, MEMFD at 0x800000, OvmfPkg/Include/Fdf/MemFd.fdf.inc)
//! keeps its fixed-address pages in [0x800000, 0x820000): page tables, the
//! lockbox, the confidential-computing work area, SEV/SNP pages, the IGVM
//! parameter page (0x812000) and its HOB page (0x813000), and the SEC/PEI
//! temporary RAM. PlatformInitLib reads the IGVM page on every boot
//! (OvmfPkg/Library/PlatformInitLib/Igvm.c): `PlatformIgvmVpCount` takes the
//! u32 at 0x8120c0 as the boot CPU count when it lies in 1..=0xffff, and
//! `PlatformMaxCpuCountInitialization` then skips fw_cfg. MpInitLib's BSP
//! waits up to 0xffffffff microseconds (about 71 minutes) for that many
//! processors to check in. A stale 0x0d01 there made a four-CPU guest wait
//! for 3,328 application processors after every warm reset.
//!
//! The rule: no kernel byte, loaded or allocated, ever lies in a range
//! listed here. The linker script leaves the range out of every loaded
//! segment, boot checks that it did, and the frame allocator and the boot
//! table placement exclude it whatever the image size. The kernel never
//! writes the range, so what lies there is what firmware left.

/// A half-open physical range `[start, end)`.
pub type Range = (u64, u64);

/// Half-open physical ranges firmware may read after a reset before writing.
pub const RESET_READ: [(u64, u64); 1] = [(0x80_0000, 0x82_0000)];

/// Whether half-open ranges `a` and `b` share a byte.
pub const fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < a.1 && b.0 < b.1 && a.0 < b.1 && b.0 < a.1
}

/// The first `(loaded, window)` pair that overlaps, if any.
pub fn first_overlap(loaded: &[Range]) -> Option<(Range, Range)> {
    for &range in loaded {
        for &window in RESET_READ.iter() {
            if overlaps(range, window) {
                return Some((range, window));
            }
        }
    }
    None
}

/// The kernel's loaded image as two half-open ranges: from its start to the
/// end of read-only data, and from the start of writable data to its end.
/// The gap between them holds no loaded byte. Refuses (returns the overlap)
/// when either range reaches a reset-read window.
pub fn check_image(
    start: u64,
    read_only_end: u64,
    data_start: u64,
    end: u64,
) -> Result<(), (Range, Range)> {
    let loaded = [(start, read_only_end), (data_start, end)];
    #[cfg(absd_mutant_firmware_window_image_unchecked)]
    let loaded = [(start, start), (end, end)];
    match first_overlap(&loaded) {
        Some(found) => Err(found),
        None => Ok(()),
    }
}

/// The ranges boot reserves before any frame can be allocated: low memory,
/// the kernel image, the Multiboot2 block, and every reset-read window. The
/// windows are reserved on their own so their exclusion never depends on
/// where the image ends.
pub fn boot_owned(kernel: (u64, u64), info: (u64, u64)) -> [(u64, u64); 3 + RESET_READ.len()] {
    let mut ranges = [(0, 0); 3 + RESET_READ.len()];
    ranges[0] = (0, 0x10_0000);
    ranges[1] = kernel;
    ranges[2] = info;
    let mut index = 3;
    while index < ranges.len() {
        ranges[index] = RESET_READ[index - 3];
        #[cfg(absd_mutant_firmware_window_unreserved)]
        {
            ranges[index] = kernel;
        }
        #[cfg(absd_mutant_firmware_window_short)]
        {
            ranges[index].1 -= 0x1000;
        }
        index += 1;
    }
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{FrameAllocator, FrameOwner};

    const PAGE: u64 = 0x1000;
    const MIB: u64 = 0x10_0000;

    /// Addresses the captured OVMF PEI modules read at fixed addresses
    /// before writing them (PlatformPei and CpuMpPei disassembly, R1
    /// evidence), plus the SEC/PEI temporary RAM, from the firmware layout,
    /// not from `RESET_READ`.
    const FIRMWARE_READS: [(u64, u64); 9] = [
        (0x80_b000, 0x80_b020),          // work area header and fields
        (0x80_d148, 0x80_d158),          // SEV-ES work area fields
        (0x80_e000, 0x80_e004),          // SNP secrets page
        (0x81_2000, 0x81_2018),          // IGVM memory map entry 0
        (0x81_20c0, 0x81_20c4),          // IGVM VP count
        (0x81_3000, 0x81_3000 + 0x1000), // IGVM HOB page
        (0x81_4000, 0x82_0000),          // SEC/PEI temporary RAM
        (0x80_0000, 0x80_6000),          // reset-vector page tables
        (0x81_0000, 0x81_1000),          // SEV launch secret
    ];

    fn covered(range: (u64, u64), ranges: &[(u64, u64)]) -> bool {
        (range.0..range.1).all(|byte| ranges.iter().any(|r| r.0 <= byte && byte < r.1))
    }

    #[test]
    fn window_covers_every_firmware_read() {
        for read in FIRMWARE_READS {
            assert!(covered(read, &RESET_READ), "{read:x?} not in the window");
        }
    }

    #[test]
    fn overlap_is_half_open() {
        assert!(!overlaps((0x7f_f000, 0x80_0000), (0x80_0000, 0x82_0000)));
        assert!(overlaps((0x7f_f000, 0x80_0001), (0x80_0000, 0x82_0000)));
        assert!(!overlaps((0x82_0000, 0x83_0000), (0x80_0000, 0x82_0000)));
        assert!(overlaps((0x81_ffff, 0x83_0000), (0x80_0000, 0x82_0000)));
        assert!(!overlaps((0x81_0000, 0x81_0000), (0x80_0000, 0x82_0000)));
    }

    /// The image layouts R4 measured: K (918 read-only pages, reaches
    /// firmware) and L (919, hung) both loaded writable data over the
    /// window, so the old layout was unsafe whatever its page count.
    #[test]
    fn measured_r4_layouts_are_refused() {
        // K: .data 0x62f000.., end 0x10bb224. L: .data 0x630000.., end 0x10bb854.
        assert!(check_image(MIB, 0x62f000, 0x62f000, 0x10b_b224).is_err());
        assert!(check_image(MIB, 0x630000, 0x630000, 0x10b_b854).is_err());
        // The linker's layout: read-only below the window, data above it.
        assert!(check_image(MIB, 0x630000, 0x82_0000, 0x12b_b854).is_ok());
        // Read-only data reaching the window is refused too (its bytes are
        // nonzero and firmware would read them).
        assert!(check_image(MIB, 0x80_1000, 0x82_0000, 0x12b_b854).is_err());
    }

    /// Every image size: the allocator, given all RAM up to 64 MiB and the
    /// boot reservations, never hands out a frame in a window, whether the
    /// image ends below, inside or above it.
    #[test]
    fn no_frame_in_a_window_for_any_image_size() {
        let info = (0x3f0_0000, 0x3f0_2000);
        let mut ends: std::vec::Vec<u64> = (0..=48).map(|mib| MIB + mib * MIB).collect();
        for window in RESET_READ {
            for delta in [0, PAGE, 2 * PAGE] {
                ends.push(window.0 - delta);
                ends.push(window.0 + delta);
                ends.push(window.1 - delta);
                ends.push(window.1 + delta);
            }
        }
        for end in ends {
            let mut frames = FrameAllocator::new();
            frames.add_usable(0, 64 * MIB);
            for range in boot_owned((MIB, end), info) {
                assert!(frames.reserve(range.0, range.1));
            }
            while let Some(frame) = frames.allocate(FrameOwner::Kernel) {
                let at = frame.start_address();
                assert!(
                    first_overlap(&[(at, at + PAGE)]).is_none(),
                    "image end {end:#x}: frame {at:#x} lies in a reset-read window"
                );
            }
        }
    }

    /// The reservation covers each window whole, independently of the image.
    #[test]
    fn boot_owned_lists_each_window_whole() {
        for kernel_end in [2 * MIB, 0x80_1000, 0x81_f000, 32 * MIB] {
            let owned = boot_owned((MIB, kernel_end), (0x3f0_0000, 0x3f0_2000));
            for window in RESET_READ {
                assert!(owned.contains(&window), "end {kernel_end:#x}: {owned:x?}");
            }
        }
    }
}
