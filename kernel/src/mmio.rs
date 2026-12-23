//! Kernel mappings for device memory.
//!
//! The boot page tables identity-map the first GiB and, above it, tracked
//! RAM (`whole_ram`) and the Multiboot info block, all write-back; device
//! ranges overlapping these are refused.
//! A framebuffer or a PCI BAR can be anywhere in the physical address space
//! (firmware often places 64-bit BARs far above 512 GiB), so device ranges
//! are mapped into a kernel window at 256..260 GiB virtual: 2 MiB
//! supervisor-only, non-executable device pages installed in the
//! shared boot PDPT. Every process address space points its PML4 entry 0
//! at that same PDPT, so the mapping is visible in every CR3 without
//! copying. Page directories come from a small static pool; mappings are
//! never removed, and a request inside a range already mapped with the same
//! attributes returns the existing address. One exception is the firmware
//! scratch view (`scratch_map`): two read-only write-back pages, taking no
//! region slot, remapped per firmware-table read and unmapped afterwards.

use core::arch::{asm, x86_64::__cpuid};
use core::sync::atomic::{AtomicU64, Ordering};

pub use crate::mmio_cache::Cache;
use crate::{mmio_cache::pat_with_write_combining, vm::ADDRESS_MASK};

const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const HUGE: u64 = 1 << 7;
const NO_EXECUTE: u64 = 1 << 63;
const TWO_MIB: u64 = 2 * 1024 * 1024;
const ONE_GIB: u64 = 1024 * 1024 * 1024;
/// The device window starts at PDPT index 256 of PML4 entry 0; one page
/// directory from the pool covers each GiB of it.
const WINDOW_FIRST_GIB: u64 = 256;
const DIRECTORY_POOL: usize = 4;
const WINDOW_BASE: u64 = WINDOW_FIRST_GIB * ONE_GIB;
const WINDOW_END: u64 = WINDOW_BASE + DIRECTORY_POOL as u64 * ONE_GIB;
/// Physical addresses a 2 MiB page entry can name.
const PHYSICAL_LIMIT: u64 = 1 << 52;
const REGIONS: usize = 8 + absd_kernel::xhci_ring::INSTALLER_CONTROLLERS;

const IA32_PAT: u32 = 0x277;
// Zero means no WC leaf has been installed. A WC table has a nonzero slot 7.
static FRAMEBUFFER_PAT: AtomicU64 = AtomicU64::new(0);

pub fn framebuffer_wc_active() -> bool {
    FRAMEBUFFER_PAT.load(Ordering::Acquire) != 0
}

fn pat_supported() -> bool {
    __cpuid(1).edx & (1 << 16) != 0
}

fn read_pat() -> u64 {
    let (low, high): (u32, u32);
    unsafe {
        asm!("rdmsr", in("ecx") IA32_PAT, out("eax") low, out("edx") high,
            options(nomem, nostack, preserves_flags));
    }
    u64::from(high) << 32 | u64::from(low)
}

/// Install the boot PAT on this CPU with interrupts disabled. The BSP has
/// no leaf selecting slot 7 yet, and an AP has never accessed that leaf.
/// Caches are written back before WRMSR and local translations are flushed
/// afterwards, including global entries if PGE is enabled.
fn write_pat(value: u64) {
    const PGE: u64 = 1 << 7;
    unsafe {
        asm!("wbinvd", options(nostack, preserves_flags));
        asm!("wrmsr", in("ecx") IA32_PAT, in("eax") value as u32,
            in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nostack, preserves_flags));
        if cr4 & PGE != 0 {
            asm!("mov cr4, {}", in(reg) cr4 & !PGE, options(nostack, preserves_flags));
        }
        asm!("mov {root}, cr3", "mov cr3, {root}", root = out(reg) _,
            options(nostack, preserves_flags));
        if cr4 & PGE != 0 {
            asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        }
    }
}

/// Called before an AP can report online or enter a drawing path.
pub fn sync_ap_pat() -> bool {
    let value = FRAMEBUFFER_PAT.load(Ordering::Acquire);
    if value == 0 {
        return true;
    }
    if !pat_supported() {
        return false;
    }
    if read_pat() != value {
        write_pat(value);
    }
    read_pat() == value
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError {
    /// The range overlaps the first GiB, which is already mapped write-back
    /// as RAM; an uncached alias would conflict with it.
    InFirstGigabyte,
    /// The range reaches beyond what a page entry can address.
    AbovePhysicalLimit,
    /// The device window or the region table is full.
    WindowFull,
    /// Part of the range is already mapped with other cache attributes.
    Conflict,
    Empty,
    Frozen,
    /// Part of the range is tracked RAM, direct-mapped write-back
    /// (`whole_ram`); an uncached alias would conflict with it.
    TrackedRam,
    /// A permanent bootstrap mapping covers the Multiboot information.
    BootInfo,
}

#[repr(C, align(4096))]
struct Directory([u64; 512]);

#[derive(Clone, Copy)]
struct Region {
    /// 2 MiB-aligned physical bounds.
    physical: u64,
    end: u64,
    virtual_base: u64,
    cache: Cache,
}

static mut POOL: [Directory; DIRECTORY_POOL] = [const { Directory([0; 512]) }; DIRECTORY_POOL];
static mut MAPPED: [Option<Region>; REGIONS] = [None; REGIONS];
/// Next free virtual address in the window.
static mut NEXT: u64 = WINDOW_BASE;
static FROZEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn freeze() {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    assert!(!FROZEN.swap(true, core::sync::atomic::Ordering::AcqRel));
    let before = snapshot();
    assert_eq!(map(1 << 51, 4096, Cache::Uncached), Err(MapError::Frozen));
    assert_eq!(snapshot(), before);
    crate::serial::write("SMP MMIO FROZEN new-map=refused\n");
}
/// Exact cursor/region count plus a diagnostic digest of mapping fields.
/// Hardware may set accessed/dirty bits after SIPI without changing a mapping.
/// Safety derives from the frozen write boundary, not digest collision odds.
pub fn snapshot() -> (u64, usize, u64) {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    let mut digest = 0u64;
    unsafe {
        let entries = core::ptr::addr_of!(POOL).cast::<u64>();
        for index in 0..DIRECTORY_POOL * 512 {
            // Page walkers update A/D concurrently with kernel execution.
            // Retain every software-controlled address/attribute bit.
            let entry = core::ptr::read_volatile(entries.add(index));
            digest = digest.rotate_left(7) ^ (entry & !((1 << 5) | (1 << 6)));
        }
        (
            NEXT,
            (*core::ptr::addr_of!(MAPPED)).iter().flatten().count(),
            digest,
        )
    }
}

fn boot_pdpt() -> *mut u64 {
    unsafe extern "C" {
        static boot_pml4: u8;
    }
    let pml4 = core::ptr::addr_of!(boot_pml4) as *const u64;
    (unsafe { core::ptr::read_volatile(pml4) } & ADDRESS_MASK) as *mut u64
}

/// Whether any device mapping covers part of physical `[start, end)`.
pub fn overlaps(start: u64, end: u64) -> bool {
    let regions = unsafe { &*core::ptr::addr_of!(MAPPED) };
    regions
        .iter()
        .flatten()
        .any(|region| start < region.end && region.physical < end)
}

/// Writes one 2 MiB page entry for `virtual_page` in the window, creating
/// its page directory from the pool on first use, and flushes it.
fn install(virtual_page: u64, value: u64) {
    let pdpt = boot_pdpt();
    let gib = virtual_page / ONE_GIB;
    let slot = unsafe { pdpt.add(gib as usize) };
    let mut entry = unsafe { core::ptr::read_volatile(slot) };
    if entry & PRESENT == 0 {
        // The kernel image is identity-mapped: the static's address is
        // its physical address.
        let directory =
            unsafe { core::ptr::addr_of_mut!(POOL[(gib - WINDOW_FIRST_GIB) as usize]) } as *mut u64;
        for index in 0..512 {
            unsafe { core::ptr::write_volatile(directory.add(index), 0) };
        }
        entry = directory as u64 | PRESENT | WRITABLE;
        unsafe { core::ptr::write_volatile(slot, entry) };
    }
    let directory = (entry & ADDRESS_MASK) as *mut u64;
    let index = ((virtual_page % ONE_GIB) / TWO_MIB) as usize;
    unsafe { core::ptr::write_volatile(directory.add(index), value) };
    crate::invalidate_page(virtual_page);
}

/// Pages in the firmware scratch view.
pub const SCRATCH_PAGES: u64 = 2;
/// Virtual base of the scratch view once taken, else 0.
static mut SCRATCH: u64 = 0;

/// The one remappable firmware view (src/acpi_boot.rs): `pages` 2 MiB
/// pages from the 2 MiB-aligned `physical`, present, read-only,
/// write-back and non-executable, replacing whatever the view showed
/// before. It takes `SCRATCH_PAGES` pages of window address space once and
/// no region slot. The physical range must lie above the first GiB and
/// must not overlap a device mapping (no cache-attribute alias).
/// `scratch_clear` unmaps it; both refuse after `freeze`.
pub fn scratch_map(physical: u64, pages: u64) -> Result<u64, MapError> {
    if pages == 0 || pages > SCRATCH_PAGES || !physical.is_multiple_of(TWO_MIB) {
        return Err(MapError::Empty);
    }
    let end = physical
        .checked_add(pages * TWO_MIB)
        .filter(|&end| end <= PHYSICAL_LIMIT)
        .ok_or(MapError::AbovePhysicalLimit)?;
    if physical < ONE_GIB {
        return Err(MapError::InFirstGigabyte);
    }
    if FROZEN.load(core::sync::atomic::Ordering::Acquire) {
        return Err(MapError::Frozen);
    }
    let regions = unsafe { &*core::ptr::addr_of!(MAPPED) };
    if regions
        .iter()
        .flatten()
        .any(|region| physical < region.end && region.physical < end)
    {
        return Err(MapError::Conflict);
    }
    let mut base = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(SCRATCH)) };
    if base == 0 {
        let next = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NEXT)) };
        let top = next
            .checked_add(SCRATCH_PAGES * TWO_MIB)
            .filter(|&top| top <= WINDOW_END)
            .ok_or(MapError::WindowFull)?;
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(NEXT), top);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(SCRATCH), next);
        }
        base = next;
    }
    for page in 0..SCRATCH_PAGES {
        let value = if page < pages {
            (physical + page * TWO_MIB) | PRESENT | HUGE | NO_EXECUTE
        } else {
            0
        };
        install(base + page * TWO_MIB, value);
    }
    Ok(base)
}

/// Unmaps the scratch view, if it was ever taken.
pub fn scratch_clear() {
    let base = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(SCRATCH)) };
    if base == 0 || FROZEN.load(core::sync::atomic::Ordering::Acquire) {
        return;
    }
    for page in 0..SCRATCH_PAGES {
        install(base + page * TWO_MIB, 0);
    }
}

/// Pages in the stop view.
pub const STOP_PAGES: u64 = 2;
/// Virtual base of the stop view once taken, else 0.
static mut STOP: u64 = 0;

/// Whether [`freeze`] has run: no mapping changes after it.
pub fn frozen() -> bool {
    FROZEN.load(core::sync::atomic::Ordering::Acquire)
}

/// The conditional quiesce's one-off register view (src/bind.rs; review
/// R2-S4): `[physical, physical + length)` mapped strong-uncacheable,
/// writable and non-executable, replacing whatever the view showed before.
/// It takes `STOP_PAGES` 2 MiB pages of window address space once and no
/// region slot, so a stop never costs a driver a mapping, and
/// [`stop_clear`] unmaps it after each stop, so no alias of a BAR outlives
/// the stop, failed or not. The same refusals as [`map`] (first GiB,
/// tracked RAM, boot information, a device mapping with other cache
/// attributes); an uncached mapping of the same range is an alias x86
/// permits. Refused after `freeze`.
pub fn stop_map(physical: u64, length: u64) -> Result<u64, MapError> {
    if length == 0 {
        return Err(MapError::Empty);
    }
    let end = physical
        .checked_add(length)
        .filter(|&end| end <= PHYSICAL_LIMIT)
        .ok_or(MapError::AbovePhysicalLimit)?;
    if physical < ONE_GIB {
        return Err(MapError::InFirstGigabyte);
    }
    let start = physical & !(TWO_MIB - 1);
    let end = end.next_multiple_of(TWO_MIB);
    let pages = (end - start) / TWO_MIB;
    if pages > STOP_PAGES {
        return Err(MapError::WindowFull);
    }
    if crate::early_boot::overlaps(start, end) {
        return Err(MapError::BootInfo);
    }
    if crate::whole_ram::overlaps_direct_map(start, end) {
        return Err(MapError::TrackedRam);
    }
    if frozen() {
        return Err(MapError::Frozen);
    }
    let regions = unsafe { &*core::ptr::addr_of!(MAPPED) };
    if regions.iter().flatten().any(|region| {
        start < region.end && region.physical < end && region.cache != Cache::Uncached
    }) {
        return Err(MapError::Conflict);
    }
    let mut base = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(STOP)) };
    if base == 0 {
        let next = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NEXT)) };
        let top = next
            .checked_add(STOP_PAGES * TWO_MIB)
            .filter(|&top| top <= WINDOW_END)
            .ok_or(MapError::WindowFull)?;
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(NEXT), top);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(STOP), next);
        }
        base = next;
    }
    for page in 0..STOP_PAGES {
        let value = if page < pages {
            (start + page * TWO_MIB)
                | PRESENT
                | WRITABLE
                | HUGE
                | NO_EXECUTE
                | Cache::Uncached.large_page_bits()
        } else {
            0
        };
        install(base + page * TWO_MIB, value);
    }
    Ok(base + (physical - start))
}

/// Unmaps the stop view, if it was ever taken.
pub fn stop_clear() {
    let base = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(STOP)) };
    if base == 0 || frozen() {
        return;
    }
    for page in 0..STOP_PAGES {
        install(base + page * TWO_MIB, 0);
    }
}

/// Maps `[physical, physical + length)` and returns the virtual address of
/// `physical`. Framebuffer WC requests fall back to UC- without PAT support.
pub fn map(physical: u64, length: u64, cache: Cache) -> Result<u64, MapError> {
    if length == 0 {
        return Err(MapError::Empty);
    }
    let end = physical
        .checked_add(length)
        .filter(|&end| end <= PHYSICAL_LIMIT)
        .ok_or(MapError::AbovePhysicalLimit)?;
    if physical < ONE_GIB {
        return Err(MapError::InFirstGigabyte);
    }
    let start = physical & !(TWO_MIB - 1);
    let end = end.next_multiple_of(TWO_MIB);
    if crate::early_boot::overlaps(start, end) {
        return Err(MapError::BootInfo);
    }
    if crate::whole_ram::overlaps_direct_map(start, end) {
        return Err(MapError::TrackedRam);
    }
    let cache = if cache == Cache::WriteCombining {
        Cache::framebuffer(pat_supported())
    } else {
        cache
    };
    let regions = unsafe { &mut *core::ptr::addr_of_mut!(MAPPED) };
    let overlapping = || {
        regions
            .iter()
            .flatten()
            .filter(move |region| start < region.end && region.physical < end)
    };
    if overlapping().any(|region| region.cache != cache) {
        return Err(MapError::Conflict);
    }
    if let Some(region) = overlapping().find(|region| region.physical <= start && end <= region.end)
    {
        return Ok(region.virtual_base + (physical - region.physical));
    }
    if FROZEN.load(core::sync::atomic::Ordering::Acquire) {
        return Err(MapError::Frozen);
    }
    // A larger request over part of an existing range gets its own alias
    // with the same attributes, which x86 permits.
    let slot = regions
        .iter()
        .position(Option::is_none)
        .ok_or(MapError::WindowFull)?;
    let base = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NEXT)) };
    let top = base
        .checked_add(end - start)
        .filter(|&top| top <= WINDOW_END)
        .ok_or(MapError::WindowFull)?;
    // Device mappings are created before AP startup. Only the framebuffer
    // requests WC, and no bootstrap, RAM or other MMIO leaf uses slot 7.
    if cache == Cache::WriteCombining && FRAMEBUFFER_PAT.load(Ordering::Relaxed) == 0 {
        crate::debug_assert_interrupts_disabled();
        let value = pat_with_write_combining(read_pat());
        write_pat(value);
        assert_eq!(read_pat(), value, "framebuffer PAT did not take");
        FRAMEBUFFER_PAT.store(value, Ordering::Release);
    }
    let attributes = PRESENT | WRITABLE | HUGE | NO_EXECUTE | cache.large_page_bits();
    let mut page = start;
    let mut virtual_page = base;
    while page < end {
        install(virtual_page, page | attributes);
        page += TWO_MIB;
        virtual_page += TWO_MIB;
    }
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(NEXT), top) };
    regions[slot] = Some(Region {
        physical: start,
        end,
        virtual_base: base,
        cache,
    });
    Ok(base + (physical - start))
}
