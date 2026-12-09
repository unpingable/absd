//! Permanent sparse identity mappings for the Multiboot2 information block.
//! BSP only, before any tag reader or device mapping. No allocator needed.

use absd_kernel::boot_info;
use core::sync::atomic::{AtomicU64, Ordering};

static START: AtomicU64 = AtomicU64::new(0);
static END: AtomicU64 = AtomicU64::new(0);

pub fn directories() -> u64 {
    unsafe extern "C" {
        static boot_directories: u8;
    }
    core::ptr::addr_of!(boot_directories) as u64
}

pub fn overlaps(start: u64, end: u64) -> bool {
    start < END.load(Ordering::Acquire) && START.load(Ordering::Acquire) < end
}

static INFO_START: AtomicU64 = AtomicU64::new(0);
static INFO_END: AtomicU64 = AtomicU64::new(0);

/// The 4 KiB pages holding the boot information block itself, `[start,
/// end)`; empty before `map_info`. Narrower than `overlaps`, whose 2 MiB
/// pages also cover ordinary RAM around the block.
pub fn info_pages() -> (u64, u64) {
    (
        INFO_START.load(Ordering::Acquire),
        INFO_END.load(Ordering::Acquire),
    )
}

/// boot.S has mapped the aligned header page; validate the extent before
/// mapping or reading the rest. Keep these pages even for non-usable rows.
/// An error carries the size if the header was safely read, otherwise None.
pub fn map_info(info: *const u8) -> Result<u32, Option<u32>> {
    // Reject null/misaligned pointers and room for less than a minimal
    // block before doing even the header read (boot.S mapped its page).
    boot_info::page_range(info as u64, 16).ok_or(None)?;
    let total = unsafe { core::ptr::read_unaligned(info.cast::<u32>()) };
    let pages = boot_info::page_range(info as u64, total).ok_or(Some(total))?;
    unsafe extern "C" {
        static boot_pml4: u8;
    }
    let pml4 = core::ptr::addr_of!(boot_pml4).cast::<u64>();
    let pdpt = (unsafe { core::ptr::read_volatile(pml4) } & crate::vm::ADDRESS_MASK) as *mut u64;
    let base = directories();
    for page in (pages.start.max(1 << 30)..pages.end).step_by(1 << 21) {
        let gib = page >> 30;
        let directory = base + gib * 4096;
        unsafe {
            core::ptr::write_volatile(pdpt.add(gib as usize), directory | 3);
            core::ptr::write_volatile(
                (directory as *mut u64).add(((page >> 21) & 511) as usize),
                page | 0x83 | (1 << 63),
            );
        }
    }
    // Flush paging-structure caches after filling sparse directories.
    unsafe {
        core::arch::asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags));
    }
    START.store(pages.start, Ordering::Release);
    END.store(pages.end, Ordering::Release);
    {
        let start = info as u64;
        INFO_START.store(start & !4095, Ordering::Release);
        INFO_END.store(
            (start + u64::from(total)).next_multiple_of(4096),
            Ordering::Release,
        );
    }
    Ok(total)
}
