//! User address-space construction, mapping, and teardown.
//!
//! All page-table memory is reached through the kernel identity map: the
//! boot map of the first GiB plus the direct map of tracked RAM above it
//! (`whole_ram`), so every frame used here must come from the tracked
//! allocator, whose frames are all identity-mapped.
//!
//! Ownership: PML4 entry 0 of every user root points at the shared kernel
//! PDPT and is never owned by a process. PML4 entry 1, the PDPT, every page
//! directory, every page table, and every mapped user frame are owned by the
//! process whose PID tagged them, and `destroy` returns exactly those frames.
//! The region spans `USER_DIRECTORIES` directories (PDPT entries from 0);
//! directory 0 exists from `create`, others appear on first use. Leaf tables
//! are reached through those owned directory entries, never a side table.
//!
//! Low-base address spaces (`low-region` kernels, `create_low`): the same
//! owned hierarchy hangs from PML4 entry 0 instead of entry 1, and entry 0
//! therefore does NOT reference the kernel PDPT. The kernel PDPT is linked
//! only from supervisor entries: entry 0 of an ordinary root, and the alias
//! slot (`KERNEL_ALIAS_SLOT`) of every root. Every table reachable through a
//! user-accessible entry is a frame this module allocated to the process and
//! zeroed; no function copies a kernel entry into such a table or writes
//! through a table it did not reach from `space.directories`. A user mapping
//! therefore cannot name, replace or shadow a kernel-owned page at any
//! address, whatever the declared image asks for: at the kernel's own
//! identity addresses a low-base process simply sees its own pages.

use absd_kernel::frame_geometry::MAX_LEAF_TABLES;
use absd_kernel::layout::{
    KERNEL_ALIAS_SLOT, LOW_REGION_BASE, LOW_REGION_END, LOW_REGION_MIN, USER_DIRECTORIES,
    USER_REGION_BASE, USER_REGION_END,
};
use absd_kernel::memory::{
    ENTRY_NO_EXECUTE, ENTRY_PRESENT, ENTRY_USER, ENTRY_WRITABLE, Frame, FrameAllocator, FrameError,
    FrameOwner, PAGE_SIZE,
};
use absd_kernel::process::AddressSpace;

pub const PAGE_TABLE_ENTRIES: usize = 512;
pub const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
const USER_PML4_INDEX: usize = ((USER_REGION_BASE >> 39) & 0x1ff) as usize;
const LOW_PML4_INDEX: usize = ((LOW_REGION_BASE >> 39) & 0x1ff) as usize;

/// Whether `space` is a low-base address space. Read from the root itself:
/// only `create_low` makes PML4 entry 0 a user entry, so the layout is a
/// fact of the hierarchy and cannot disagree with a separately kept flag.
pub fn low_base(space: &AddressSpace) -> bool {
    cfg!(feature = "low-region")
        && space.root != 0
        && unsafe { core::ptr::read_volatile((space.root as *const u64).add(LOW_PML4_INDEX)) }
            & ENTRY_USER
            != 0
}

/// The user region of `space`: its base, its lowest mappable address and its
/// end. Leaf and directory indices count from the base.
pub(crate) fn extent(space: &AddressSpace) -> (u64, u64, u64) {
    if low_base(space) {
        (LOW_REGION_BASE, LOW_REGION_MIN, LOW_REGION_END)
    } else {
        (USER_REGION_BASE, USER_REGION_BASE, USER_REGION_END)
    }
}

/// The PML4 entry that holds `space`'s owned PDPT.
#[cfg(feature = "regions-measurement")]
fn user_slot(space: &AddressSpace) -> usize {
    if low_base(space) {
        LOW_PML4_INDEX
    } else {
        USER_PML4_INDEX
    }
}

/// Lab-only coherent committed hierarchy read, never an allocator peak.
///
/// # Safety
/// The caller serializes the actual allocator/hierarchy (BKL in the kernel).
/// Every table address is role/owner checked before dereferencing it.
#[cfg(feature = "regions-measurement")]
pub unsafe fn observe_hierarchy(
    frames: &FrameAllocator,
    space: &AddressSpace,
    identity: absd_kernel::process::Identity,
    plan: &absd_kernel::regions::RegionPlan,
) -> Result<absd_kernel::region_observer::Coverage, absd_kernel::region_observer::Error> {
    use absd_kernel::memory::FrameState;
    use absd_kernel::region_observer::{Coverage, Error};
    use absd_kernel::regions::Kind;
    frames.observe_snapshot(identity)?;
    if *space == AddressSpace::EMPTY {
        return Ok(Coverage::EMPTY);
    }
    let owner = u32::try_from(identity.pid).map_err(|_| Error::InvalidIdentity)?;
    let mut seen = [0u64; MAX_LEAF_TABLES + USER_DIRECTORIES + 2];
    let mut used = 0usize;
    fn table(
        frames: &FrameAllocator,
        owner: u32,
        address: u64,
        seen: &mut [u64],
        used: &mut usize,
    ) -> Result<(), Error> {
        if address == 0
            || !address.is_multiple_of(PAGE_SIZE)
            || frames.state(Frame(address)) != FrameState::Allocated(FrameOwner::PageTable(owner))
            || *used == seen.len()
            || seen[..*used].contains(&address)
        {
            return Err(Error::Inconsistent);
        }
        seen[*used] = address;
        *used += 1;
        Ok(())
    }
    fn link(entry: u64, address: u64) -> bool {
        entry & ADDRESS_MASK == address
            && entry & (ENTRY_PRESENT | ENTRY_USER | ENTRY_WRITABLE)
                == ENTRY_PRESENT | ENTRY_USER | ENTRY_WRITABLE
            && entry & (ENTRY_PAGE_SIZE | ENTRY_NO_EXECUTE) == 0
    }
    table(frames, owner, space.root, &mut seen, &mut used)?;
    table(frames, owner, space.pdpt, &mut seen, &mut used)?;
    for index in 0..PAGE_TABLE_ENTRIES {
        let entry = unsafe { read_entry(space.root, index) };
        if index == user_slot(space) {
            if !link(entry, space.pdpt) {
                return Err(Error::Inconsistent);
            }
        } else if entry & (ENTRY_PRESENT | ENTRY_USER) == ENTRY_PRESENT | ENTRY_USER {
            return Err(Error::Inconsistent);
        }
    }
    let mut coverage = Coverage::EMPTY;
    for directory_index in 0..PAGE_TABLE_ENTRIES {
        let entry = unsafe { read_entry(space.pdpt, directory_index) };
        let address = space.directories.get(directory_index).copied().unwrap_or(0);
        if address == 0 {
            if entry & ENTRY_PRESENT != 0 {
                return Err(Error::Inconsistent);
            }
            continue;
        }
        if !link(entry, address) {
            return Err(Error::Inconsistent);
        }
        table(frames, owner, address, &mut seen, &mut used)?;
        for leaf in 0..PAGE_TABLE_ENTRIES {
            let entry = unsafe { read_entry(address, leaf) };
            if entry & ENTRY_PRESENT == 0 {
                continue;
            }
            let leaf_address = entry & ADDRESS_MASK;
            if !link(entry, leaf_address) {
                return Err(Error::Inconsistent);
            }
            table(frames, owner, leaf_address, &mut seen, &mut used)?;
            coverage.leaves += 1;
            let mut present = 0;
            for page in 0..PAGE_TABLE_ENTRIES {
                let pte = unsafe { read_entry(leaf_address, page) };
                if pte & ENTRY_PRESENT == 0 {
                    continue;
                }
                let virtual_address = extent(space).0
                    + ((directory_index as u64) << 30)
                    + ((leaf as u64) << 21)
                    + (page as u64 * PAGE_SIZE);
                if pte & ENTRY_USER == 0
                    || !plan.allows(
                        virtual_address,
                        pte & ENTRY_WRITABLE != 0,
                        pte & ENTRY_NO_EXECUTE == 0,
                    )
                    || frames.state(Frame(pte & ADDRESS_MASK))
                        != FrameState::Allocated(FrameOwner::UserPage(owner))
                {
                    return Err(Error::Inconsistent);
                }
                present += 1;
                coverage.user_pages += 1;
                if plan.regions().iter().any(|r| {
                    r.kind() == Kind::Anonymous && (r.start()..r.end()).contains(&virtual_address)
                }) {
                    if coverage.heap_pages == 0 {
                        coverage.heap_low = virtual_address;
                    }
                    coverage.heap_pages += 1;
                    coverage.heap_high = virtual_address + PAGE_SIZE;
                }
            }
            if present != leaf_count(entry) {
                return Err(Error::Inconsistent);
            }
        }
    }
    if coverage.leaves != space.tables as u64 {
        return Err(Error::Inconsistent);
    }
    coverage.tables = used as u64;
    Ok(coverage)
}

/// The global frame allocator is serialized by the big kernel lock once the
/// kernel-only AP is admitted. The AP may touch it only in a bounded fixture
/// while holding that lock; no driver or ordinary AP scheduler path does.
static mut FRAMES: FrameAllocator = FrameAllocator::new();

/// # Safety
///
/// The returned reference must not outlive the current kernel entry, and the
/// caller must not hold two live references at once.
pub unsafe fn frames() -> &'static mut FrameAllocator {
    crate::kernel_lock::assert_current_owner();
    unsafe { &mut *core::ptr::addr_of_mut!(FRAMES) }
}

/// Fills one identity-mapped frame with zero, eight bytes at a time.
pub unsafe fn zero_frame(frame: Frame) {
    unsafe { fill_frame(frame, 0) }
}

/// Fills one identity-mapped frame with a repeated byte pattern.
pub unsafe fn fill_frame(frame: Frame, byte: u8) {
    let words = frame.start_address() as *mut u64;
    let word = u64::from_ne_bytes([byte; 8]);
    for index in 0..(PAGE_SIZE as usize / 8) {
        unsafe {
            core::ptr::write_volatile(words.add(index), word);
        }
    }
}

/// Page-table entry reads, counted only for the host fixture's search
/// bound (feature `vm-read-count`, never in a kernel build).
#[cfg(feature = "vm-read-count")]
pub static ENTRY_READS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

unsafe fn read_entry(table: u64, index: usize) -> u64 {
    #[cfg(feature = "vm-read-count")]
    ENTRY_READS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    unsafe { core::ptr::read_volatile((table as *const u64).add(index)) }
}

unsafe fn write_entry(table: u64, index: usize, value: u64) {
    unsafe {
        core::ptr::write_volatile((table as *mut u64).add(index), value);
    }
}

/// Builds an empty user address space for `pid`: a fresh PML4 whose entry 0
/// shares `kernel_pdpt` (supervisor only) and whose entry 1 leads to a
/// process-owned PDPT and first page directory.
///
/// # Safety
///
/// `kernel_pdpt` must be the physical address of the boot PDPT.
pub unsafe fn create(
    frames: &mut FrameAllocator,
    pid: u32,
    kernel_pdpt: u64,
) -> Option<AddressSpace> {
    let mut space = AddressSpace::EMPTY;
    let owner = FrameOwner::PageTable(pid);
    let root = frames.allocate(owner)?;
    space.root = root.start_address();
    let Some(pdpt) = frames.allocate(owner) else {
        unsafe { destroy(frames, &mut space, pid).ok()? };
        return None;
    };
    space.pdpt = pdpt.start_address();
    unsafe {
        zero_frame(root);
        zero_frame(pdpt);
        write_entry(space.root, 0, kernel_pdpt | ENTRY_PRESENT | ENTRY_WRITABLE);
        if cfg!(feature = "low-region") {
            write_entry(
                space.root,
                KERNEL_ALIAS_SLOT,
                kernel_pdpt | ENTRY_PRESENT | ENTRY_WRITABLE,
            );
        }
        write_entry(
            space.root,
            USER_PML4_INDEX,
            space.pdpt | ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_USER,
        );
    }
    if unsafe { directory(frames, &mut space, pid, 0) }.is_none() {
        unsafe { destroy(frames, &mut space, pid).ok()? };
        return None;
    }
    Some(space)
}

/// Builds an empty low-base address space for `pid`: a fresh PML4 whose
/// entry 0 leads to a process-owned PDPT and first page directory, and whose
/// only reference to `kernel_pdpt` is the supervisor alias slot. Entry 1 is
/// absent. The frame cost equals `create`'s.
///
/// The CPU must not run kernel code at identity addresses under this root;
/// the x86 entry and return paths leave and enter it only through the alias
/// (`split_root.S`).
///
/// # Safety
///
/// `kernel_pdpt` must be the physical address of the boot PDPT.
#[cfg(feature = "low-region")]
pub unsafe fn create_low(
    frames: &mut FrameAllocator,
    pid: u32,
    kernel_pdpt: u64,
) -> Option<AddressSpace> {
    let mut space = AddressSpace::EMPTY;
    let owner = FrameOwner::PageTable(pid);
    let root = frames.allocate(owner)?;
    unsafe { zero_frame(root) };
    space.root = root.start_address();
    let Some(pdpt) = frames.allocate(owner) else {
        unsafe { destroy(frames, &mut space, pid).ok()? };
        return None;
    };
    space.pdpt = pdpt.start_address();
    unsafe {
        zero_frame(pdpt);
        write_entry(
            space.root,
            KERNEL_ALIAS_SLOT,
            kernel_pdpt | ENTRY_PRESENT | ENTRY_WRITABLE,
        );
        write_entry(
            space.root,
            LOW_PML4_INDEX,
            space.pdpt | ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_USER,
        );
        // Negative control for the isolation fixture: the #155 defect, a low
        // user window laid over the kernel's own first-GiB tables.
        #[cfg(absd_mutant_low_root_shares_kernel)]
        {
            let kernel_directory = read_entry(kernel_pdpt, 0);
            write_entry(space.pdpt, 0, kernel_directory | ENTRY_USER);
            space.directories[0] = kernel_directory & ADDRESS_MASK;
            return Some(space);
        }
    }
    if unsafe { directory(frames, &mut space, pid, 0) }.is_none() {
        unsafe { destroy(frames, &mut space, pid).ok()? };
        return None;
    }
    Some(space)
}

/// The owned page directory for GiB `index` of the region, allocated and
/// linked into the PDPT on first use. None when no frame is available.
unsafe fn directory(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    index: usize,
) -> Option<u64> {
    if space.directories[index] == 0 {
        let frame = frames.allocate(FrameOwner::PageTable(pid))?;
        unsafe {
            zero_frame(frame);
            write_entry(
                space.pdpt,
                index,
                frame.start_address() | ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_USER,
            );
        }
        space.directories[index] = frame.start_address();
    }
    Some(space.directories[index])
}

/// Present entries of a leaf table, kept in bits 52-61 of the directory
/// entry that references it; the processor ignores those bits in an entry
/// that references a table, and every reader masks with `ADDRESS_MASK`.
/// User directories never map 2 MiB pages: in a PS=1 entry bits 59-62 are
/// protection-key bits. `leaf_link` and `adjust_leaf_count` refuse such an
/// entry outright rather than read or write a count in it.
const LEAF_COUNT_SHIFT: u32 = 52;
const LEAF_COUNT_MASK: u64 = 0x3ff << LEAF_COUNT_SHIFT;
/// PS: the entry maps a 2 MiB page instead of referencing a table.
const ENTRY_PAGE_SIZE: u64 = 1 << 7;
const ENTRY_EXECUTE_DISABLE: u64 = 1 << 63;

// The count must sit only in bits the processor ignores in a directory entry
// that references a page table (Intel SDM Vol. 3A 4.5, AMD APM Vol. 2 5.3):
// bits 52-62. Not the address (12-51), the flags (0-11) or XD (63).
const _: () = {
    assert!(LEAF_COUNT_MASK & ADDRESS_MASK == 0);
    assert!(LEAF_COUNT_MASK & 0xfff == 0);
    assert!(LEAF_COUNT_MASK & ENTRY_EXECUTE_DISABLE == 0);
    assert!(LEAF_COUNT_MASK & !(((1u64 << 63) - 1) & !((1u64 << 52) - 1)) == 0);
    assert!(ENTRY_NO_EXECUTE == ENTRY_EXECUTE_DISABLE);
    assert!(PAGE_TABLE_ENTRIES as u64 <= LEAF_COUNT_MASK >> LEAF_COUNT_SHIFT);
};

fn leaf_count(link: u64) -> u64 {
    (link & LEAF_COUNT_MASK) >> LEAF_COUNT_SHIFT
}

/// Adds `delta` to the present count of the leaf table for `leaf`, which
/// must exist.
unsafe fn adjust_leaf_count(space: &AddressSpace, leaf: usize, delta: i64) {
    let directory = space.directories[leaf / PAGE_TABLE_ENTRIES];
    let index = leaf % PAGE_TABLE_ENTRIES;
    let link = unsafe { read_entry(directory, index) };
    assert!(
        link & ENTRY_PAGE_SIZE == 0,
        "user directory entry maps a 2 MiB page"
    );
    let count = leaf_count(link).checked_add_signed(delta).unwrap();
    assert!(count <= PAGE_TABLE_ENTRIES as u64);
    unsafe {
        write_entry(
            directory,
            index,
            (link & !LEAF_COUNT_MASK) | count << LEAF_COUNT_SHIFT,
        )
    };
}

/// The directory entry referencing the leaf table covering `address`, if
/// that table exists.
unsafe fn leaf_link(space: &AddressSpace, address: u64) -> Option<u64> {
    let leaf = leaf_of(space, address)?;
    let directory = space.directories[leaf / PAGE_TABLE_ENTRIES];
    if directory == 0 {
        return None;
    }
    let entry = unsafe { read_entry(directory, leaf % PAGE_TABLE_ENTRIES) };
    assert!(
        entry & ENTRY_PAGE_SIZE == 0,
        "user directory entry maps a 2 MiB page"
    );
    (entry & ENTRY_PRESENT != 0).then_some(entry)
}

/// Leaf number (2 MiB unit) of an address in `space`'s user region.
fn leaf_of(space: &AddressSpace, address: u64) -> Option<usize> {
    let (base, minimum, end) = extent(space);
    (minimum..end)
        .contains(&address)
        .then(|| ((address - base) >> 21) as usize)
}

/// The owned leaf page table covering `address`, if one exists.
pub unsafe fn leaf_table(space: &AddressSpace, address: u64) -> Option<u64> {
    unsafe { leaf_link(space, address) }.map(|link| link & ADDRESS_MASK)
}

/// Raw leaf entry for validation and host-side transition observations.
#[allow(dead_code)]
pub unsafe fn leaf_entry(space: &AddressSpace, address: u64) -> u64 {
    let Some(table) = (unsafe { leaf_table(space, address) }) else {
        return 0;
    };
    unsafe { read_entry(table, ((address >> 12) & 0x1ff) as usize) }
}

/// Present entries in the leaf table covering `address` (zero without one).
/// Read only by the host fixture's count invariant.
#[allow(dead_code)]
pub unsafe fn leaf_mapped(space: &AddressSpace, address: u64) -> u64 {
    unsafe { leaf_link(space, address) }.map_or(0, leaf_count)
}

/// Why a page could not be mapped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError {
    /// Writable executable user pages are never admitted.
    BadPermissions,
    /// Unaligned or outside the user region.
    BadAddress,
    /// The page already has a mapping.
    AlreadyMapped,
    /// No page-table slot or no frame was available.
    NoMemory,
}

/// Exact additional data/leaf/directory frames for an unmapped range.
/// The caller retains allocator/address-space serialization through mapping.
///
/// # Safety
/// `space` is a valid owned hierarchy and remains serialized during this read.
unsafe fn mapping_cost(
    space: &AddressSpace,
    address: u64,
    pages: u64,
    include_data: bool,
) -> Result<usize, MapError> {
    let end = pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| address.checked_add(bytes))
        .ok_or(MapError::BadAddress)?;
    let (base, minimum, limit) = extent(space);
    if pages == 0 || !address.is_multiple_of(PAGE_SIZE) || address < minimum || end > limit {
        return Err(MapError::BadAddress);
    }
    let mut needed = if include_data {
        usize::try_from(pages).map_err(|_| MapError::BadAddress)?
    } else {
        0
    };
    let mut previous_leaf = usize::MAX;
    let mut previous_directory = usize::MAX;
    for page in (address..end).step_by(PAGE_SIZE as usize) {
        if unsafe { is_occupied(space, page) } {
            return Err(MapError::AlreadyMapped);
        }
        let leaf = ((page - base) >> 21) as usize;
        if leaf != previous_leaf {
            if unsafe { leaf_table(space, page) }.is_none() {
                needed += 1;
            }
            let directory = leaf / PAGE_TABLE_ENTRIES;
            if directory != previous_directory && space.directories[directory] == 0 {
                needed += 1;
            }
            previous_directory = directory;
            previous_leaf = leaf;
        }
    }
    Ok(needed)
}

/// Additional data and paging-table frames for an ordinary mapping.
///
/// # Safety
/// `space` is a valid owned hierarchy and remains serialized during this read.
pub unsafe fn mapping_frames(
    space: &AddressSpace,
    address: u64,
    pages: u64,
) -> Result<usize, MapError> {
    unsafe { mapping_cost(space, address, pages, true) }
}

/// Which page tables existed under a range before a mapping attempt: one
/// bit per leaf table and the directory array, taken by value. A copy of the
/// `AddressSpace` cannot stand in for this, because its directory pointers
/// still lead to the live tables the attempt goes on to change.
#[allow(dead_code)] // Supervised BACK only: compiled out without `linux-l1`.
#[derive(Clone, Copy)]
pub struct TableSnapshot {
    first: usize,
    last: usize,
    leaves: [u64; USER_DIRECTORIES * PAGE_TABLE_ENTRIES / 64],
    directories: [u64; USER_DIRECTORIES],
}

/// Records the tables under `pages` pages at `address`; `None` if the range
/// is empty or outside the user region.
///
/// # Safety
/// `space` is a valid owned hierarchy and remains serialized during this read.
#[allow(dead_code)] // Supervised BACK only: compiled out without `linux-l1`.
pub unsafe fn table_snapshot(
    space: &AddressSpace,
    address: u64,
    pages: u64,
) -> Option<TableSnapshot> {
    let end = pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| address.checked_add(bytes))?;
    let (base, minimum, limit) = extent(space);
    if pages == 0 || address < minimum || end > limit {
        return None;
    }
    // Leaf indices, not addresses stepped from an unaligned start: a range
    // touches every leaf from its first page's to its last page's.
    let first = ((address - base) >> 21) as usize;
    let last = ((end - 1 - base) >> 21) as usize;
    let mut leaves = [0; USER_DIRECTORIES * PAGE_TABLE_ENTRIES / 64];
    for leaf in first..=last {
        // Leaf 0 of a low-base space starts below the first mappable page;
        // any address inside the leaf names it.
        if unsafe { leaf_link(space, (base + ((leaf as u64) << 21)).max(minimum)) }.is_some() {
            leaves[leaf / 64] |= 1 << (leaf % 64);
        }
    }
    Some(TableSnapshot {
        first,
        last,
        leaves,
        directories: space.directories,
    })
}

/// Frees the leaf tables and directories a failed mapping created under the
/// snapshot's range, so the address space owns exactly the frames it did when
/// the snapshot was taken. Tables that existed then are left untouched.
///
/// # Safety
/// The caller holds allocator/address-space serialization, took `before` from
/// this `space` immediately before the failed operation, and has already
/// removed every data mapping that operation created.
#[allow(dead_code)] // Supervised BACK only: compiled out without `linux-l1`.
pub unsafe fn rollback_empty_tables(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    before: &TableSnapshot,
    owner: u32,
) {
    for leaf in before.first..=before.last {
        if before.leaves[leaf / 64] & (1 << (leaf % 64)) != 0 {
            continue;
        }
        let (base, minimum, _) = extent(space);
        let page = (base + ((leaf as u64) << 21)).max(minimum);
        let Some(link) = (unsafe { leaf_link(space, page) }) else {
            continue;
        };
        assert_eq!(leaf_count(link), 0, "rollback leaf still maps a page");
        let directory = space.directories[leaf / PAGE_TABLE_ENTRIES];
        unsafe { write_entry(directory, leaf % PAGE_TABLE_ENTRIES, 0) };
        frames
            .free(Frame(link & ADDRESS_MASK), FrameOwner::PageTable(owner))
            .expect("empty rollback leaf release");
        space.tables -= 1;
    }
    for index in before.first / PAGE_TABLE_ENTRIES..=before.last / PAGE_TABLE_ENTRIES {
        let directory = space.directories[index];
        // A directory that predates the attempt stays, empty or not.
        if before.directories[index] != 0 || directory == 0 {
            continue;
        }
        let empty = (0..PAGE_TABLE_ENTRIES)
            .all(|entry| unsafe { read_entry(directory, entry) } & ENTRY_PRESENT == 0);
        assert!(empty, "rollback directory still links a leaf");
        unsafe { write_entry(space.pdpt, index, 0) };
        frames
            .free(Frame(directory), FrameOwner::PageTable(owner))
            .expect("empty rollback directory release");
        space.directories[index] = 0;
    }
}

/// The leaf table that maps `address`, created (and charged) if absent.
/// Required data and new table frames are preflighted together before mutation.
/// Empty tables left by successful mappings remain charged until `destroy`.
unsafe fn ensure_leaf(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    writable: bool,
    executable: bool,
    include_data: bool,
) -> Result<u64, MapError> {
    let (base, minimum, limit) = extent(space);
    if !address.is_multiple_of(PAGE_SIZE) || !(minimum..limit).contains(&address) {
        return Err(MapError::BadAddress);
    }
    if writable && executable {
        return Err(MapError::BadPermissions);
    }
    let needed = unsafe { mapping_cost(space, address, 1, include_data) }?;
    if needed != 0 && !frames.can_allocate_pages(FrameOwner::UserPage(pid), needed) {
        return Err(MapError::NoMemory);
    }
    let leaf = ((address - base) >> 21) as usize;
    let table = match unsafe { leaf_table(space, address) } {
        Some(table) => table,
        None => {
            if space.tables >= MAX_LEAF_TABLES {
                return Err(MapError::NoMemory);
            }
            let directory = unsafe { directory(frames, space, pid, leaf / PAGE_TABLE_ENTRIES) }
                .ok_or(MapError::NoMemory)?;
            let table_frame = frames
                .allocate(FrameOwner::PageTable(pid))
                .ok_or(MapError::NoMemory)?;
            unsafe {
                zero_frame(table_frame);
                write_entry(
                    directory,
                    leaf % PAGE_TABLE_ENTRIES,
                    table_frame.start_address() | ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_USER,
                );
            }
            space.tables += 1;
            table_frame.start_address()
        }
    };
    Ok(table)
}

/// Maps one zeroed, process-owned frame at `address` and returns its physical
/// address. Refuses addresses outside the user region, unaligned addresses,
/// and already-mapped pages. At most `MAX_LEAF_TABLES` leaf tables are owned;
/// required data and new table frames are preflighted together before mutation.
/// Empty tables left by successful mappings remain charged until `destroy`.
///
/// # Safety
///
/// `space` must have been produced by `create` and have one exclusive CPU
/// owner. A bounded AP fixture may map its own active root under the kernel
/// lock; no remote CPU may use that root. Tracked frames are identity-mapped
/// (boot map and whole-RAM direct map), and reclamation waits for actual RSP/CR3/TSS departure ACK.
pub unsafe fn map_user_page(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    writable: bool,
    executable: bool,
) -> Result<u64, MapError> {
    #[cfg(feature = "executable-memory-experiment")]
    if cfg!(absd_mutant_exec_image_requires_grant) && executable {
        return Err(MapError::BadPermissions);
    }
    unsafe { map_user_page_marked(frames, space, pid, address, writable, executable, 0) }
}

/// Maps one runtime anonymous page. Only the anonymous map syscall uses this
/// entry point; image, stack, supervised, and foreign mappings stay unmarked.
pub unsafe fn map_anonymous_user_page(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    writable: bool,
    executable: bool,
) -> Result<u64, MapError> {
    unsafe {
        map_user_page_marked(
            frames,
            space,
            pid,
            address,
            writable,
            executable,
            absd_kernel::memory::ENTRY_RUNTIME_ANONYMOUS,
        )
    }
}

unsafe fn map_user_page_marked(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    writable: bool,
    executable: bool,
    marker: u64,
) -> Result<u64, MapError> {
    // ensure_leaf range-checks the address before the subtraction below.
    let table = unsafe { ensure_leaf(frames, space, pid, address, writable, executable, true) }?;
    let leaf = ((address - extent(space).0) >> 21) as usize;
    let page_index = ((address >> 12) & 0x1ff) as usize;
    if occupied(unsafe { read_entry(table, page_index) }) {
        return Err(MapError::AlreadyMapped);
    }
    let backing = frames
        .allocate(FrameOwner::UserPage(pid))
        .ok_or(MapError::NoMemory)?;
    let mut flags = ENTRY_PRESENT | ENTRY_USER | marker;
    if writable {
        flags |= ENTRY_WRITABLE;
    }
    if !executable {
        flags |= ENTRY_NO_EXECUTE;
    }
    unsafe {
        zero_frame(backing);
        write_entry(table, page_index, backing.start_address() | flags);
        adjust_leaf_count(space, leaf, 1);
    }
    Ok(backing.start_address())
}

/// The two original syscall 83 targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    ReadWrite,
    ReadExecute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnonymousProtection {
    Switch(Protection),
    #[cfg(feature = "executable-memory-experiment")]
    ReadOnly,
    #[cfg(feature = "executable-memory-experiment")]
    NoAccess,
}

impl AnonymousProtection {
    pub fn region_permissions(self) -> (bool, bool) {
        match self {
            Self::Switch(Protection::ReadWrite) => (true, false),
            Self::Switch(Protection::ReadExecute) => (false, true),
            #[cfg(feature = "executable-memory-experiment")]
            Self::ReadOnly | Self::NoAccess => (false, false),
        }
    }

    fn entry_flags(self) -> u64 {
        match self {
            Self::Switch(Protection::ReadWrite) => {
                ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_NO_EXECUTE
            }
            Self::Switch(Protection::ReadExecute) => ENTRY_PRESENT,
            #[cfg(feature = "executable-memory-experiment")]
            Self::ReadOnly if cfg!(absd_mutant_exec_read_only_writable) => {
                ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_NO_EXECUTE
            }
            #[cfg(feature = "executable-memory-experiment")]
            Self::ReadOnly => ENTRY_PRESENT | ENTRY_NO_EXECUTE,
            #[cfg(feature = "executable-memory-experiment")]
            Self::NoAccess => ENTRY_NO_EXECUTE,
        }
    }

    fn accepts(self, source: Self) -> bool {
        match (self, source) {
            (Self::Switch(target), Self::Switch(prior)) => prior != target,
            #[cfg(feature = "executable-memory-experiment")]
            _ => true,
        }
    }
}

const ANONYMOUS_PERMISSIONS: u64 = ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_NO_EXECUTE;

/// NONE retains the user bit and address of its owned frame in a
/// non-present leaf. Shared tombstones have a distinct tag.
fn private_no_access(entry: u64) -> bool {
    use absd_kernel::memory::ENTRY_SHARED;
    const TAG: u64 = ENTRY_USER | ENTRY_NO_EXECUTE;
    entry & ADDRESS_MASK != 0
        && entry & (TAG | ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_FOREIGN | ENTRY_SHARED) == TAG
}

fn protection(entry: u64) -> Option<AnonymousProtection> {
    match entry & ANONYMOUS_PERMISSIONS {
        flags if flags == ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_NO_EXECUTE => {
            Some(AnonymousProtection::Switch(Protection::ReadWrite))
        }
        ENTRY_PRESENT => Some(AnonymousProtection::Switch(Protection::ReadExecute)),
        #[cfg(feature = "executable-memory-experiment")]
        flags if flags == ENTRY_PRESENT | ENTRY_NO_EXECUTE => Some(AnonymousProtection::ReadOnly),
        #[cfg(feature = "executable-memory-experiment")]
        ENTRY_NO_EXECUTE if private_no_access(entry) => Some(AnonymousProtection::NoAccess),
        _ => None,
    }
}

unsafe fn anonymous_slot(
    frames: &FrameAllocator,
    space: &AddressSpace,
    pid: u32,
    address: u64,
    accepts: impl FnOnce(AnonymousProtection) -> bool,
) -> Result<(u64, usize, u64), MapError> {
    if !address.is_multiple_of(PAGE_SIZE) || !(USER_REGION_BASE..USER_REGION_END).contains(&address)
    {
        return Err(MapError::BadAddress);
    }
    let table = unsafe { leaf_table(space, address) }.ok_or(MapError::BadAddress)?;
    let index = ((address >> 12) & 0x1ff) as usize;
    let entry = unsafe { read_entry(table, index) };
    let shared_refusal = if cfg!(absd_mutant_exec_shared) {
        0
    } else {
        absd_kernel::memory::ENTRY_SHARED
    };
    if (entry & (ENTRY_PRESENT | ENTRY_USER) != (ENTRY_PRESENT | ENTRY_USER)
        && !private_no_access(entry))
        || entry & absd_kernel::memory::ENTRY_RUNTIME_ANONYMOUS == 0
        || entry & (ENTRY_FOREIGN | shared_refusal) != 0
    {
        return Err(MapError::BadAddress);
    }
    if !protection(entry).is_some_and(accepts) {
        return Err(MapError::BadPermissions);
    }
    let frame = Frame(entry & ADDRESS_MASK);
    if frame.0 == 0
        || frames.state(frame)
            != absd_kernel::memory::FrameState::Allocated(FrameOwner::UserPage(pid))
    {
        return Err(MapError::BadAddress);
    }
    Ok((table, index, entry))
}

#[cfg(test)]
unsafe fn check_anonymous_page(
    frames: &FrameAllocator,
    space: &AddressSpace,
    pid: u32,
    address: u64,
    expected: Protection,
) -> Result<(), MapError> {
    unsafe {
        anonymous_slot(frames, space, pid, address, |state| {
            state == AnonymousProtection::Switch(expected)
        })
    }
    .map(|_| ())
}

// Keep the original RW/RX test interface on the syscall's shared VM path.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
unsafe fn protect_anonymous_range(
    frames: &FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    pages: u64,
    expected: Protection,
    target: Protection,
    fence: impl FnMut(u64),
    mut publish: impl FnMut(Protection),
) -> Result<(), MapError> {
    if expected == target {
        return Err(MapError::BadAddress);
    }
    unsafe {
        set_anonymous_protection(
            frames,
            space,
            pid,
            address,
            pages,
            AnonymousProtection::Switch(target),
            fence,
            || publish(target),
        )
    }
}

/// All-or-nothing protection over a bounded range. The caller owns this
/// root exclusively and no other CPU can use its translations. Complete
/// the local fence after removing old permission and before installing new
/// access; for NONE also clear present before the fence.
#[allow(clippy::too_many_arguments)]
pub unsafe fn set_anonymous_protection(
    frames: &FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    pages: u64,
    target: AnonymousProtection,
    mut fence: impl FnMut(u64),
    mut publish: impl FnMut(),
) -> Result<(), MapError> {
    let end = pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| address.checked_add(bytes))
        .ok_or(MapError::BadAddress)?;
    if pages == 0
        || pages > absd_kernel::syscall::MAX_MAP_PAGES
        || !address.is_multiple_of(PAGE_SIZE)
        || address < USER_REGION_BASE
        || end > USER_REGION_END
    {
        return Err(MapError::BadAddress);
    }
    let accepts = |source| target.accepts(source);
    for page in (address..end).step_by(PAGE_SIZE as usize) {
        unsafe { anonymous_slot(frames, space, pid, page, accepts) }?;
    }
    let new_flags = target.entry_flags();
    for page in (address..end).step_by(PAGE_SIZE as usize) {
        let (table, index, entry) = unsafe { anonymous_slot(frames, space, pid, page, accepts) }
            .expect("anonymous protection preflight changed under serialization");
        let mut next = (entry & !ANONYMOUS_PERMISSIONS) | new_flags;
        if cfg!(absd_mutant_exec_skip_none) && new_flags & ENTRY_PRESENT == 0 {
            next = entry;
        }
        #[cfg(not(absd_mutant_exec_rwx))]
        let transition = (entry & !(ENTRY_WRITABLE | ENTRY_PRESENT))
            | ENTRY_NO_EXECUTE
            | (entry & next & ENTRY_PRESENT);
        #[cfg(absd_mutant_exec_rwx)]
        let transition = (entry | ENTRY_WRITABLE) & !ENTRY_NO_EXECUTE;
        unsafe { write_entry(table, index, transition) };
        #[cfg(not(absd_mutant_exec_skip_fence))]
        fence(page);
        publish();
        unsafe { write_entry(table, index, next) };
    }
    Ok(())
}

use absd_kernel::memory::ENTRY_FOREIGN;
#[cfg(feature = "udev-experiment")]
const ENTRY_WRITE_THROUGH: u64 = 1 << 3;
#[cfg(feature = "udev-experiment")]
const ENTRY_CACHE_DISABLE: u64 = 1 << 4;

/// What `map_foreign_page` is asked to map; the frame must be of that class.
#[cfg(feature = "udev-experiment")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Foreign {
    /// Device registers: not allocator RAM; mapped uncached.
    Device,
    /// A frame tagged `FrameOwner::Delegated` with this identifier.
    Delegated(u32),
}

/// Maps the physical page `physical`, which this process does not own, at
/// `address`: writable, never executable, uncached for device registers.
/// The caller has decided the process may reach that page; a frame that is
/// not of the stated class (the kernel image, the boot information block,
/// low memory, free, reserved, untracked or kernel-owned RAM, another
/// process's page) is refused before any change. `kernel_ranges` are as
/// for `user_frame_class`.
///
/// # Safety
///
/// As for `map_user_page`; `physical` must stay valid (or be MMIO) for the
/// life of the address space, because teardown does not reclaim it.
#[cfg(feature = "udev-experiment")]
pub unsafe fn map_foreign_page(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    physical: u64,
    class: Foreign,
    kernel_ranges: &absd_kernel::memory::KernelRanges,
) -> Result<(), MapError> {
    use absd_kernel::memory::UserFrameClass;
    if !physical.is_multiple_of(PAGE_SIZE) || physical & !ADDRESS_MASK != 0 {
        return Err(MapError::BadAddress);
    }
    let admitted = match (
        class,
        frames.user_frame_class(Frame(physical), kernel_ranges),
    ) {
        (Foreign::Device, Ok(UserFrameClass::Device)) => true,
        (Foreign::Delegated(id), Ok(UserFrameClass::Delegated(tag))) => id == tag,
        _ => false,
    };
    if !admitted {
        return Err(MapError::BadAddress);
    }
    let uncached = class == Foreign::Device;
    // ensure_leaf range-checks the address before the subtraction below.
    let table = unsafe { ensure_leaf(frames, space, pid, address, true, false, false) }?;
    let leaf = ((address - extent(space).0) >> 21) as usize;
    let page_index = ((address >> 12) & 0x1ff) as usize;
    if occupied(unsafe { read_entry(table, page_index) }) {
        return Err(MapError::AlreadyMapped);
    }
    let mut flags = ENTRY_PRESENT | ENTRY_USER | ENTRY_WRITABLE | ENTRY_NO_EXECUTE | ENTRY_FOREIGN;
    if uncached {
        flags |= ENTRY_CACHE_DISABLE | ENTRY_WRITE_THROUGH;
    }
    unsafe {
        write_entry(table, page_index, physical | flags);
        adjust_leaf_count(space, leaf, 1);
    }
    Ok(())
}

/// Removes one `map_foreign_page` mapping (revocation): the PTE is cleared
/// and nothing is freed, since the process never owned the page. Refuses
/// anything that is not a present foreign mapping. The caller flushes the
/// TLB entry.
///
/// # Safety
///
/// As for `unmap_user_page`.
#[cfg(feature = "udev-experiment")]
pub unsafe fn unmap_foreign_page(space: &mut AddressSpace, address: u64) -> Result<(), MapError> {
    let Some(table) = (unsafe { leaf_table(space, address) }) else {
        return Err(MapError::BadAddress);
    };
    let page_index = ((address >> 12) & 0x1ff) as usize;
    let entry = unsafe { read_entry(table, page_index) };
    if entry & ENTRY_PRESENT == 0 || entry & ENTRY_FOREIGN == 0 {
        return Err(MapError::BadAddress);
    }
    unsafe {
        write_entry(table, page_index, 0);
        adjust_leaf_count(space, ((address - extent(space).0) >> 21) as usize, -1);
    }
    Ok(())
}

/// Checks this address space against "user mappings never alias
/// kernel-owned pages", from the root the CPU walks: the only
/// user-accessible PML4 entry is the region's and leads to the recorded
/// PDPT; every present PDPT entry leads to the recorded directory of its
/// slot and none is recorded that is not linked; no large page; a private
/// leaf entry names a frame tagged `UserPage(pid)`; a foreign entry names a
/// delegated frame or, where `devices` allows it, a page that is not RAM by
/// the boot memory map (that such a page is the delegated function's
/// register page is the mapper's admission check, not established here).
/// None names a kernel range, low memory, free, reserved or untracked RAM,
/// a page table, a kernel stack or kernel memory. Returns the number of
/// leaf entries checked, or the first offending `(address, entry)`; for a
/// table-level fault the address is that of the region the entry spans.
/// A space with no root and nothing recorded has nothing to check.
///
/// # Safety
///
/// As for `translate`.
pub unsafe fn check_user_frames_as(
    frames: &FrameAllocator,
    space: &AddressSpace,
    pid: u32,
    kernel_ranges: &absd_kernel::memory::KernelRanges,
    devices: bool,
) -> Result<usize, (u64, u64)> {
    use absd_kernel::memory::UserFrameClass;
    if space.root == 0 {
        return if space.pdpt == 0 && space.directories.iter().all(|d| *d == 0) {
            Ok(0)
        } else {
            Err((0, 0))
        };
    }
    let base = extent(space).0;
    let region = ((base >> 39) & 0x1ff) as usize;
    for index in 0..PAGE_TABLE_ENTRIES {
        let entry = unsafe { read_entry(space.root, index) };
        let sound = if index == region {
            entry & (ENTRY_PRESENT | ENTRY_USER) == ENTRY_PRESENT | ENTRY_USER
                && entry & ADDRESS_MASK == space.pdpt
                && entry & ENTRY_PAGE_SIZE == 0
        } else {
            entry & ENTRY_PRESENT == 0 || entry & ENTRY_USER == 0
        };
        if !sound {
            return Err(((index as u64) << 39, entry));
        }
    }
    for index in 0..PAGE_TABLE_ENTRIES {
        let entry = unsafe { read_entry(space.pdpt, index) };
        let recorded = space.directories.get(index).copied().unwrap_or(0);
        let sound = if entry & ENTRY_PRESENT == 0 {
            recorded == 0
        } else {
            // User at every level: an entry without it would make what is
            // below a supervisor-only mapping of this process's frames.
            recorded != 0
                && entry & ADDRESS_MASK == recorded
                && entry & ENTRY_PAGE_SIZE == 0
                && entry & ENTRY_USER != 0
        };
        if !sound {
            return Err((base + ((index as u64) << 30), entry));
        }
    }
    let mut checked = 0;
    for slot in 0..USER_DIRECTORIES {
        let directory = space.directories[slot];
        if directory == 0 {
            continue;
        }
        for leaf in 0..PAGE_TABLE_ENTRIES {
            let link = unsafe { read_entry(directory, leaf) };
            if link & ENTRY_PRESENT == 0 {
                continue;
            }
            if link & ENTRY_PAGE_SIZE != 0 || link & ENTRY_USER == 0 {
                return Err((base + ((slot as u64) << 30) + ((leaf as u64) << 21), link));
            }
            for index in 0..PAGE_TABLE_ENTRIES {
                let entry = unsafe { read_entry(link & ADDRESS_MASK, index) };
                if entry & ENTRY_PRESENT == 0 && !private_no_access(entry) {
                    continue;
                }
                let class = frames.user_frame_class(Frame(entry & ADDRESS_MASK), kernel_ranges);
                let sound = entry & ENTRY_USER != 0
                    && match class {
                        Ok(UserFrameClass::Private(owner)) => {
                            entry & ENTRY_FOREIGN == 0 && owner == pid
                        }
                        Ok(UserFrameClass::Device) => devices && entry & ENTRY_FOREIGN != 0,
                        #[allow(unreachable_patterns)] // no other class without delegated-frames
                        Ok(_) => entry & ENTRY_FOREIGN != 0,
                        Err(_) => false,
                    };
                if !sound {
                    let address = base
                        + ((slot as u64) << 30)
                        + ((leaf as u64) << 21)
                        + ((index as u64) << 12);
                    return Err((address, entry));
                }
                checked += 1;
            }
        }
    }
    Ok(checked)
}

/// `check_user_frames_as` for a build that maps device pages.
///
/// # Safety
///
/// As for `translate`.
#[cfg_attr(not(feature = "udev-experiment"), allow(dead_code))] // host fixture
pub unsafe fn check_user_frames(
    frames: &FrameAllocator,
    space: &AddressSpace,
    pid: u32,
    kernel_ranges: &absd_kernel::memory::KernelRanges,
) -> Result<usize, (u64, u64)> {
    unsafe { check_user_frames_as(frames, space, pid, kernel_ranges, true) }
}

/// Whether `address` has a private mapping, including an unmap-able NONE page.
pub unsafe fn is_mapped(space: &AddressSpace, address: u64) -> bool {
    unsafe { private_entry(space, address) }.is_some()
}

#[cfg(feature = "executable-memory-experiment")]
pub unsafe fn page_is_executable(space: &AddressSpace, address: u64) -> bool {
    unsafe { leaf_table(space, address) }.is_some_and(|table| {
        let entry = unsafe { read_entry(table, ((address >> 12) & 0x1ff) as usize) };
        entry & (ENTRY_PRESENT | ENTRY_USER | ENTRY_NO_EXECUTE) == (ENTRY_PRESENT | ENTRY_USER)
    })
}

/// Whether a leaf entry occupies its address so that nothing may be placed
/// there. With memory objects a non-present tombstone occupies too, and a
/// shared page is occupied although `translate` does not see it.
#[inline(always)]
fn occupied(entry: u64) -> bool {
    #[cfg(feature = "memory-object-experiment")]
    return entry != 0;
    #[cfg(not(feature = "memory-object-experiment"))]
    return entry & ENTRY_PRESENT != 0 || private_no_access(entry);
}

/// Whether a new mapping at `address` must be refused as already mapped.
#[inline(always)]
unsafe fn is_occupied(space: &AddressSpace, address: u64) -> bool {
    occupied(unsafe { leaf_entry(space, address) })
}

// Unused by the example fixtures that include this file.
#[cfg(feature = "memory-object-experiment")]
#[allow(unused_imports)]
pub use shared::*;

/// Page-table entries for memory-object pages (docs/MEMORY-OBJECTS.md).
///
/// A shared page is `frame | PRESENT | USER | NO_EXECUTE | SHARED`, plus
/// `WRITABLE`; the frame is the object's, charged to its custodian, never
/// to this address space. The non-present value `USER | SHARED` holds the
/// address with no access: a mapped record whose protection is none, or a
/// revoked record's tombstone. Both forms count in the leaf's entry count.
/// Nothing here allocates or frees a data frame, and nothing here can make
/// an entry executable: there is no parameter for it.
#[cfg(feature = "memory-object-experiment")]
#[allow(dead_code)]
mod shared {
    use super::*;
    use absd_kernel::memory::ENTRY_SHARED;

    /// The no-access form: occupies the address, maps nothing.
    pub const SHARED_NO_ACCESS: u64 = ENTRY_USER | ENTRY_SHARED;

    fn entry_for(
        frame: u64,
        readable: bool,
        writable: bool,
        executable: bool,
    ) -> Result<u64, MapError> {
        if !frame.is_multiple_of(PAGE_SIZE) || frame & !ADDRESS_MASK != 0 || frame == 0 {
            return Err(MapError::BadAddress);
        }
        if (!readable && (writable || executable)) || (writable && executable) {
            return Err(MapError::BadPermissions);
        }
        if !readable {
            return Ok(SHARED_NO_ACCESS);
        }
        let mut entry = frame | ENTRY_PRESENT | ENTRY_USER | ENTRY_SHARED;
        if writable {
            entry |= ENTRY_WRITABLE;
        }
        if !executable {
            entry |= ENTRY_NO_EXECUTE;
        }
        Ok(entry)
    }

    /// The raw leaf entry at `address`, zero without a leaf table.
    pub unsafe fn leaf_entry(space: &AddressSpace, address: u64) -> u64 {
        unsafe { leaf_table(space, address) }.map_or(0, |table| unsafe {
            read_entry(table, ((address >> 12) & 0x1ff) as usize)
        })
    }

    /// New leaf and directory frames a shared mapping of `pages` pages at
    /// `address` needs. Refuses a range outside the user region and any
    /// range in which one entry is not exactly zero: a shared mapping never
    /// replaces a private page, a foreign page, another shared page or a
    /// tombstone.
    ///
    /// # Safety
    /// As for `mapping_frames`.
    pub unsafe fn shared_mapping_tables(
        space: &AddressSpace,
        address: u64,
        pages: u64,
    ) -> Result<usize, MapError> {
        unsafe { mapping_cost(space, address, pages, false) }
    }

    /// Writes one shared entry for `frame` at `address`, whose entry must
    /// be exactly zero. The leaf table is created (and charged to `pid` as
    /// a page table) if absent; the caller preflighted that with
    /// `shared_mapping_tables`. The data frame is not allocated, zeroed or
    /// charged here.
    ///
    /// # Safety
    /// As for `map_user_page`; `frame` is a frame of the mapped object.
    pub unsafe fn map_shared_page(
        frames: &mut FrameAllocator,
        space: &mut AddressSpace,
        pid: u32,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
    ) -> Result<(), MapError> {
        unsafe {
            map_shared_page_exec(
                frames, space, pid, address, frame, readable, writable, false,
            )
        }
    }

    /// Shared mapping with an explicit execute bit for the object-level
    /// authority layer. The per-PTE W^X check still applies.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn map_shared_page_exec(
        frames: &mut FrameAllocator,
        space: &mut AddressSpace,
        pid: u32,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
        executable: bool,
    ) -> Result<(), MapError> {
        if !address.is_multiple_of(PAGE_SIZE)
            || !(USER_REGION_BASE..USER_REGION_END).contains(&address)
        {
            return Err(MapError::BadAddress);
        }
        let entry = entry_for(frame, readable, writable, executable)?;
        let leaf = ((address - USER_REGION_BASE) >> 21) as usize;
        let table = match unsafe { leaf_table(space, address) } {
            Some(table) => table,
            None => {
                let new_directory = space.directories[leaf / PAGE_TABLE_ENTRIES] == 0;
                if space.tables >= MAX_LEAF_TABLES
                    || !frames.can_allocate_pages(
                        FrameOwner::PageTable(pid),
                        1 + usize::from(new_directory),
                    )
                {
                    return Err(MapError::NoMemory);
                }
                let directory = unsafe { directory(frames, space, pid, leaf / PAGE_TABLE_ENTRIES) }
                    .ok_or(MapError::NoMemory)?;
                let table_frame = frames
                    .allocate(FrameOwner::PageTable(pid))
                    .ok_or(MapError::NoMemory)?;
                unsafe {
                    zero_frame(table_frame);
                    write_entry(
                        directory,
                        leaf % PAGE_TABLE_ENTRIES,
                        table_frame.start_address() | ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_USER,
                    );
                }
                space.tables += 1;
                table_frame.start_address()
            }
        };
        let page_index = ((address >> 12) & 0x1ff) as usize;
        if unsafe { read_entry(table, page_index) } != 0 {
            return Err(MapError::AlreadyMapped);
        }
        unsafe {
            write_entry(table, page_index, entry);
            adjust_leaf_count(space, leaf, 1);
        }
        Ok(())
    }

    /// The leaf table and index of a shared entry (either form) at
    /// `address`; anything else, a private page included, is refused.
    unsafe fn shared_slot(space: &AddressSpace, address: u64) -> Result<(u64, usize), MapError> {
        if !address.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::BadAddress);
        }
        let table = unsafe { leaf_table(space, address) }.ok_or(MapError::BadAddress)?;
        let page_index = ((address >> 12) & 0x1ff) as usize;
        let entry = unsafe { read_entry(table, page_index) };
        if entry & ENTRY_SHARED == 0 || entry & ENTRY_USER == 0 {
            return Err(MapError::BadAddress);
        }
        Ok((table, page_index))
    }

    /// Rewrites the access of one shared entry. Flags only: no frame is
    /// allocated, freed or changed, and the entry count does not move.
    /// `frame` comes from the object's own list again, so a page that was
    /// set to no access gets its own contents back. The caller flushes.
    ///
    /// # Safety
    /// As for `map_shared_page`.
    pub unsafe fn protect_shared_page(
        space: &mut AddressSpace,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
    ) -> Result<(), MapError> {
        unsafe { protect_shared_page_exec(space, address, frame, readable, writable, false) }
    }

    /// Changes shared permissions, including execute when the caller's
    /// object-level policy admits it. Contents and accounting are untouched.
    pub unsafe fn protect_shared_page_exec(
        space: &mut AddressSpace,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
        executable: bool,
    ) -> Result<(), MapError> {
        let entry = entry_for(frame, readable, writable, executable)?;
        let (table, page_index) = unsafe { shared_slot(space, address) }?;
        unsafe { write_entry(table, page_index, entry) };
        Ok(())
    }

    /// Whether a shared entry is still the exact object frame a whole-range
    /// transition preflighted. No-access entries carry no frame to compare.
    pub unsafe fn shared_page_matches(space: &AddressSpace, address: u64, frame: u64) -> bool {
        let Ok((table, page_index)) = (unsafe { shared_slot(space, address) }) else {
            return false;
        };
        let entry = unsafe { read_entry(table, page_index) };
        if entry & ENTRY_PRESENT == 0 {
            entry == SHARED_NO_ACCESS
        } else {
            frame != 0 && entry & ADDRESS_MASK == frame && entry & ENTRY_FOREIGN == 0
        }
    }

    /// Ends access through one shared entry and keeps its address held
    /// (revocation). Nothing is freed. The caller flushes.
    ///
    /// # Safety
    /// As for `unmap_user_page`.
    pub unsafe fn tombstone_shared_page(
        space: &mut AddressSpace,
        address: u64,
    ) -> Result<(), MapError> {
        let (table, page_index) = unsafe { shared_slot(space, address) }?;
        unsafe { write_entry(table, page_index, SHARED_NO_ACCESS) };
        Ok(())
    }

    /// Removes one shared entry or tombstone and releases its address.
    /// Nothing is freed: the frame was never this address space's. Writes
    /// zero, which is what was there before the mapping. The caller flushes.
    ///
    /// # Safety
    /// As for `unmap_user_page`.
    pub unsafe fn unmap_shared_page(
        space: &mut AddressSpace,
        address: u64,
    ) -> Result<(), MapError> {
        let (table, page_index) = unsafe { shared_slot(space, address) }?;
        unsafe {
            write_entry(table, page_index, 0);
            adjust_leaf_count(space, ((address - USER_REGION_BASE) >> 21) as usize, -1);
        }
        Ok(())
    }
}

/// Lowest page-aligned address in `[base, end)` starting a run of `count`
/// unmapped pages, if any; `base` and `end` must be page-aligned and inside
/// the user region and `count` at least one, or there is none. Each leaf is looked up once. A leaf with no table
/// is a whole free run. A leaf with fewer free pages than the run still
/// needs can complete no run, so only its trailing free pages (read
/// backwards) carry into the next leaf. Other leaves are read in order. The
/// result is the same lowest run as a page-by-page search.
pub unsafe fn find_unmapped_run(
    space: &AddressSpace,
    base: u64,
    end: u64,
    count: u64,
) -> Option<u64> {
    // Enforced in every build: a caller passing unaligned bounds or a zero
    // count gets no run (map then refuses) instead of an unspecified one.
    if !base.is_multiple_of(PAGE_SIZE)
        || !end.is_multiple_of(PAGE_SIZE)
        || count == 0
        || base < extent(space).1
        || end > extent(space).2
    {
        return None;
    }
    let mut run_start = base;
    let mut run = 0;
    let mut page = base;
    while page < end {
        let stop = (((page >> 21) + 1) << 21).min(end);
        let pages = (stop - page) / PAGE_SIZE;
        let Some(link) = (unsafe { leaf_link(space, page) }) else {
            if run == 0 {
                run_start = page;
            }
            if run + pages >= count {
                return Some(run_start);
            }
            run += pages;
            page = stop;
            continue;
        };
        let table = link & ADDRESS_MASK;
        let first = ((page >> 12) & 0x1ff) as usize;
        let free = PAGE_TABLE_ENTRIES as u64 - leaf_count(link);
        if free < count - run {
            // Too few free pages to finish any run here (so not all 512 are
            // free): carry only the free pages at the end of the range.
            let mut trailing = 0;
            while trailing < pages
                && !occupied(unsafe { read_entry(table, first + (pages - 1 - trailing) as usize) })
            {
                trailing += 1;
            }
            if trailing < pages {
                run = trailing;
                run_start = stop - trailing * PAGE_SIZE;
            } else {
                if run == 0 {
                    run_start = page;
                }
                run += pages;
            }
            page = stop;
            continue;
        }
        for index in first..first + pages as usize {
            if occupied(unsafe { read_entry(table, index) }) {
                run = 0;
            } else {
                if run == 0 {
                    run_start = page;
                }
                run += 1;
                if run == count {
                    return Some(run_start);
                }
            }
            page += PAGE_SIZE;
        }
        // An unaligned base or end leaves part of a page, which holds no run.
        page = stop;
    }
    None
}

/// Removes one user mapping and returns its frame. The page table itself is
/// kept until the address space is destroyed. Refuses unmapped pages.
///
/// # Safety
///
/// `space` must have been produced by `create`. If it is the active CR3 the
/// caller must instead use `unmap_user_page_fenced`; this wrapper is only
/// for a never-executed root or one whose translations are already fenced.
#[allow(dead_code)] // Inactive-root host fixtures; runtime uses the fenced form.
pub unsafe fn unmap_user_page(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
) -> Result<(), FrameError> {
    // Only for a never-executed or already fully fenced address space.
    unsafe { unmap_user_page_fenced(frames, space, pid, address, |_, _| {}) }
}

/// Removes the PTE while retaining its frame charge, completes the caller's
/// translation fence, and then permits physical-frame reuse.
///
/// # Safety
/// The caller serializes this address space and completes every required
/// local/remote invalidation in `fence` before it returns. The callback may
/// inspect ownership but cannot allocate or free through its shared borrow.
pub unsafe fn unmap_user_page_fenced(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    fence: impl FnOnce(&FrameAllocator, u64),
) -> Result<(), FrameError> {
    let Some(table) = (unsafe { leaf_table(space, address) }) else {
        return Err(FrameError::NotAllocated);
    };
    let page_index = ((address >> 12) & 0x1ff) as usize;
    let entry = unsafe { read_entry(table, page_index) };
    if (entry & (ENTRY_PRESENT | ENTRY_USER) != (ENTRY_PRESENT | ENTRY_USER)
        && !private_no_access(entry))
        || entry & ENTRY_FOREIGN != 0
    {
        return Err(FrameError::NotAllocated);
    }
    // A memory-object page is not this process's to free: only `mem_unmap`
    // removes it, and it frees nothing.
    #[cfg(feature = "memory-object-experiment")]
    if entry & absd_kernel::memory::ENTRY_SHARED != 0 {
        return Err(FrameError::NotAllocated);
    }
    let frame = Frame(entry & ADDRESS_MASK);
    // Refuse a wrong owner before changing either the PTE or its count.
    match frames.state(frame) {
        absd_kernel::memory::FrameState::Allocated(owner) if owner == FrameOwner::UserPage(pid) => {
        }
        absd_kernel::memory::FrameState::Allocated(owner) => {
            return Err(FrameError::WrongOwner(owner));
        }
        _ => return Err(FrameError::NotAllocated),
    }
    unsafe {
        write_entry(table, page_index, 0);
        adjust_leaf_count(space, ((address - extent(space).0) >> 21) as usize, -1);
    }
    fence(frames, address);
    frames.free(frame, FrameOwner::UserPage(pid))?;
    Ok(())
}

unsafe fn private_entry(space: &AddressSpace, address: u64) -> Option<u64> {
    let table = unsafe { leaf_table(space, address) }?;
    let entry = unsafe { read_entry(table, ((address >> 12) & 0x1ff) as usize) };
    if (entry & (ENTRY_PRESENT | ENTRY_USER) != (ENTRY_PRESENT | ENTRY_USER)
        && !private_no_access(entry))
        || entry & ENTRY_FOREIGN != 0
    {
        return None;
    }
    // Rule E1: the kernel never reaches memory through a shared mapping.
    if entry & absd_kernel::memory::ENTRY_SHARED != 0 {
        return None;
    }
    Some(entry)
}

/// Preflight a supervised operation on an owned page, including NONE.
/// The caller serializes a valid hierarchy and the allocator.
#[allow(dead_code)] // Used by Linux supervision and its host fixture.
pub unsafe fn owns_private_page(
    frames: &FrameAllocator,
    space: &AddressSpace,
    owner: u32,
    address: u64,
) -> bool {
    unsafe { private_entry(space, address) }.is_some_and(|entry| {
        frames.state(Frame(entry & ADDRESS_MASK))
            == absd_kernel::memory::FrameState::Allocated(FrameOwner::UserPage(owner))
    })
}

/// Protect a range of private declared pages while its child is parked.
///
/// # Safety
/// The caller serializes the hierarchy and allocator, owns the child's
/// inactive root, and completes its translation fence before permitting the
/// child to resume. No CPU may use this root during the transaction.
#[allow(dead_code)] // Used by Linux supervision and its host fixture.
pub unsafe fn protect_declared(
    frames: &FrameAllocator,
    space: &mut AddressSpace,
    owner: u32,
    plan: &absd_kernel::regions::RegionPlan,
    range: core::ops::Range<u64>,
    permissions: absd_abi::declared_image::Permissions,
    fence: impl FnOnce(),
) -> Result<(), MapError> {
    use absd_abi::declared_image::Permissions;
    use absd_kernel::regions::Kind;

    let (_, minimum, limit) = extent(space);
    if range.start < minimum
        || range.end > limit
        || range.is_empty()
        || !range.start.is_multiple_of(PAGE_SIZE)
        || !range.end.is_multiple_of(PAGE_SIZE)
    {
        return Err(MapError::BadAddress);
    }
    let writable = permissions == Permissions::READ_WRITE;
    let executable = permissions == Permissions::READ_EXECUTE;
    for page in range.clone().step_by(PAGE_SIZE as usize) {
        if !plan.regions().iter().any(|region| {
            (region.start()..region.end()).contains(&page)
                && (!executable || region.kind() == Kind::Image)
                && region.permissions().allows(writable, executable)
        }) {
            return Err(MapError::BadPermissions);
        }
        if !unsafe { owns_private_page(frames, space, owner, page) } {
            return Err(MapError::BadAddress);
        }
    }
    let flags = match permissions {
        Permissions::NONE => ENTRY_NO_EXECUTE,
        Permissions::READ => ENTRY_PRESENT | ENTRY_NO_EXECUTE,
        Permissions::READ_WRITE => ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_NO_EXECUTE,
        Permissions::READ_EXECUTE => ENTRY_PRESENT,
        _ => return Err(MapError::BadPermissions),
    };
    for page in range.step_by(PAGE_SIZE as usize) {
        let table = unsafe { leaf_table(space, page) }.expect("preflighted declared page");
        let index = ((page >> 12) & 0x1ff) as usize;
        let entry = unsafe { read_entry(table, index) };
        unsafe { write_entry(table, index, (entry & !ANONYMOUS_PERMISSIONS) | flags) };
    }
    fence();
    Ok(())
}

/// Physical address backing an accessible private user virtual address.
pub unsafe fn translate(space: &AddressSpace, address: u64) -> Option<u64> {
    let entry = unsafe { private_entry(space, address) }?;
    (entry & ENTRY_PRESENT != 0).then(|| (entry & ADDRESS_MASK) + (address & (PAGE_SIZE - 1)))
}

/// Returns every frame owned by this address space and clears the record.
/// Works on partially built spaces, so failed loads reclaim cleanly.
///
/// # Safety
///
/// `space.root` must not be the active CR3. The caller must switch to the
/// boot page tables first.
pub unsafe fn destroy(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
) -> Result<usize, FrameError> {
    let mut released = 0;
    for slot in 0..USER_DIRECTORIES {
        let directory = space.directories[slot];
        if directory == 0 {
            continue;
        }
        for leaf in 0..PAGE_TABLE_ENTRIES {
            let link = unsafe { read_entry(directory, leaf) };
            if link & ENTRY_PRESENT == 0 {
                continue;
            }
            let table = link & ADDRESS_MASK;
            for index in 0..PAGE_TABLE_ENTRIES {
                let entry = unsafe { read_entry(table, index) };
                // A foreign page (device or retained DMA) is not the
                // process's to return.
                // Nor is a memory-object page: it is its custodian's.
                #[cfg(feature = "memory-object-experiment")]
                if entry & absd_kernel::memory::ENTRY_SHARED != 0 {
                    continue;
                }
                if (entry & ENTRY_PRESENT != 0 || private_no_access(entry))
                    && entry & ENTRY_FOREIGN == 0
                {
                    frames.free(Frame(entry & ADDRESS_MASK), FrameOwner::UserPage(pid))?;
                    released += 1;
                }
            }
            frames.free(Frame(table), FrameOwner::PageTable(pid))?;
            released += 1;
            unsafe { write_entry(directory, leaf, 0) };
            space.tables -= 1;
        }
        frames.free(Frame(directory), FrameOwner::PageTable(pid))?;
        released += 1;
        space.directories[slot] = 0;
    }
    debug_assert_eq!(space.tables, 0);
    for level in [&mut space.pdpt, &mut space.root] {
        if *level != 0 {
            frames.free(Frame(*level), FrameOwner::PageTable(pid))?;
            released += 1;
            *level = 0;
        }
    }
    space.heap_hint = 0;
    Ok(released)
}

#[cfg(test)]
mod tests {
    use super::*;
    use absd_kernel::layout::{USER_HEAP_BASE, USER_STACK_BASE};
    use absd_kernel::memory::{ENTRY_FOREIGN, ENTRY_RUNTIME_ANONYMOUS, ENTRY_SHARED, FrameState};
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::cell::RefCell;
    use std::ptr::NonNull;
    use std::vec::Vec;

    struct Arena {
        ptr: NonNull<u8>,
        layout: Layout,
    }

    impl Arena {
        fn new(pages: usize) -> Self {
            let layout =
                Layout::from_size_align(pages * PAGE_SIZE as usize, PAGE_SIZE as usize).unwrap();
            let ptr = NonNull::new(unsafe { alloc_zeroed(layout) }).expect("host arena");
            Self { ptr, layout }
        }

        fn pool(&self) -> FrameAllocator {
            let start = self.ptr.as_ptr() as u64;
            assert_eq!(start & !ADDRESS_MASK, 0);
            let mut frames = FrameAllocator::with_base(start);
            frames.add_usable(start, start + self.layout.size() as u64);
            frames
        }
    }

    impl Drop for Arena {
        fn drop(&mut self) {
            unsafe { dealloc(self.ptr.as_ptr(), self.layout) }
        }
    }

    struct World {
        _arena: Arena,
        frames: FrameAllocator,
        space: AddressSpace,
    }

    impl World {
        fn new() -> Self {
            let arena = Arena::new(64);
            let mut frames = arena.pool();
            let space = unsafe { create(&mut frames, 7, 0) }.unwrap();
            Self {
                _arena: arena,
                frames,
                space,
            }
        }

        fn map(&mut self, address: u64, anonymous: bool, writable: bool, executable: bool) {
            unsafe {
                if anonymous {
                    map_anonymous_user_page(
                        &mut self.frames,
                        &mut self.space,
                        7,
                        address,
                        writable,
                        executable,
                    )
                } else {
                    map_user_page(
                        &mut self.frames,
                        &mut self.space,
                        7,
                        address,
                        writable,
                        executable,
                    )
                }
            }
            .unwrap();
        }

        fn entry(&self, address: u64) -> u64 {
            unsafe { leaf_entry(&self.space, address) }
        }

        fn set_entry(&mut self, address: u64, value: u64) {
            let table = unsafe { leaf_table(&self.space, address) }.unwrap();
            let index = ((address >> 12) & 0x1ff) as usize;
            unsafe { write_entry(table, index, value) };
        }

        fn fill(&self, address: u64, byte: u8) {
            let physical = self.entry(address) & ADDRESS_MASK;
            unsafe { (physical as *mut u8).write(byte) };
        }

        fn byte(&self, address: u64) -> u8 {
            let physical = self.entry(address) & ADDRESS_MASK;
            unsafe { (physical as *const u8).read() }
        }
    }

    #[test]
    fn declared_protection_fences_after_install_and_preserves_the_frame() {
        use absd_abi::declared_image::Permissions as Wire;
        use absd_kernel::regions::{Kind, Permissions, Region, RegionPlan};
        use absd_kernel::user_memory::{UserMemoryError, check_user_range};

        let mut world = World::new();
        let base = USER_HEAP_BASE;
        let end = base + 2 * PAGE_SIZE;
        let mut plan = RegionPlan::EMPTY;
        plan.insert(Region::new(base, end, end, Permissions::READ_WRITE, Kind::Heap).unwrap())
            .unwrap();
        world.map(base, false, true, false);
        world.map(base + PAGE_SIZE, false, true, false);
        world.fill(base, 0xa5);
        let physical = world.entry(base) & ADDRESS_MASK;
        let allocated = world.frames.allocated_frames();
        let table = unsafe { leaf_table(&world.space, base) }.unwrap();
        let index = ((base >> 12) & 0x1ff) as usize;

        for (target, flags) in [
            (Wire::READ, ENTRY_PRESENT | ENTRY_NO_EXECUTE),
            (Wire::NONE, ENTRY_NO_EXECUTE),
            (
                Wire::READ_WRITE,
                ENTRY_PRESENT | ENTRY_WRITABLE | ENTRY_NO_EXECUTE,
            ),
        ] {
            let mut fenced = false;
            unsafe {
                protect_declared(
                    &world.frames,
                    &mut world.space,
                    7,
                    &plan,
                    base..end,
                    target,
                    || {
                        assert_eq!(read_entry(table, index) & ANONYMOUS_PERMISSIONS, flags);
                        assert_eq!(read_entry(table, index + 1) & ANONYMOUS_PERMISSIONS, flags);
                        fenced = true;
                    },
                )
            }
            .unwrap();
            assert!(fenced);
            assert_eq!(world.entry(base) & ADDRESS_MASK, physical);
            assert_eq!(world.byte(base), 0xa5);
            assert_eq!(world.frames.allocated_frames(), allocated);
            let writable = unsafe { check_user_range(&world.space, base, 1, true) };
            match target {
                Wire::READ => assert_eq!(writable, Err(UserMemoryError::NotWritable)),
                Wire::NONE => {
                    assert!(unsafe { check_user_range(&world.space, base, 1, false) }.is_err());
                    assert!(writable.is_err());
                    assert_eq!(
                        unsafe {
                            map_user_page(&mut world.frames, &mut world.space, 7, base, true, false)
                        },
                        Err(MapError::AlreadyMapped),
                    );
                }
                Wire::READ_WRITE => assert_eq!(writable, Ok(())),
                _ => unreachable!(),
            }
        }
        unsafe {
            protect_declared(
                &world.frames,
                &mut world.space,
                7,
                &plan,
                base..end,
                Wire::NONE,
                || {},
            )
            .unwrap();
            unmap_user_page(&mut world.frames, &mut world.space, 7, base).unwrap();
            destroy(&mut world.frames, &mut world.space, 7).unwrap()
        };
        assert_eq!(world.frames.allocated_frames(), 0);
    }

    #[test]
    fn declared_protection_refuses_late_holes_and_foreign_ownership_atomically() {
        use absd_abi::declared_image::Permissions as Wire;
        use absd_kernel::regions::{Kind, Permissions, Region, RegionPlan};

        let mut world = World::new();
        let base = USER_HEAP_BASE;
        let mut plan = RegionPlan::EMPTY;
        for (start, permissions) in [
            (base, Permissions::READ_WRITE),
            (base + PAGE_SIZE, Permissions::READ_EXECUTE),
        ] {
            plan.insert(
                Region::new(start, start + PAGE_SIZE, start, permissions, Kind::Image).unwrap(),
            )
            .unwrap();
        }
        world.map(base, false, true, false);
        let original = world.entry(base);
        for target in [Wire::READ, Wire::NONE] {
            assert_eq!(
                unsafe {
                    protect_declared(
                        &world.frames,
                        &mut world.space,
                        7,
                        &plan,
                        base..base + 2 * PAGE_SIZE,
                        target,
                        || panic!("fenced a refusal"),
                    )
                },
                Err(MapError::BadAddress),
            );
            assert_eq!(world.entry(base), original);
        }
        let late = base + PAGE_SIZE;
        world.map(late, false, false, true);
        let text = world.entry(late);
        let unowned = world.frames.allocate(FrameOwner::UserPage(8)).unwrap();
        for substituted in [
            text | ENTRY_FOREIGN,
            text | ENTRY_SHARED,
            (text & !ADDRESS_MASK) | unowned.0,
        ] {
            world.set_entry(late, substituted);
            assert_eq!(
                unsafe {
                    protect_declared(
                        &world.frames,
                        &mut world.space,
                        7,
                        &plan,
                        base..late + PAGE_SIZE,
                        Wire::READ,
                        || panic!("fenced a refusal"),
                    )
                },
                Err(MapError::BadAddress),
            );
            assert_eq!(world.entry(base), original);
            assert_eq!(world.entry(late), substituted);
        }
        world.set_entry(late, text);
        world.frames.free(unowned, FrameOwner::UserPage(8)).unwrap();
        assert_eq!(
            unsafe {
                protect_declared(
                    &world.frames,
                    &mut world.space,
                    7,
                    &plan,
                    base..late,
                    Wire::READ_EXECUTE,
                    || panic!("fenced a refusal"),
                )
            },
            Err(MapError::BadPermissions),
        );
        assert_eq!(
            unsafe {
                protect_declared(
                    &world.frames,
                    &mut world.space,
                    7,
                    &plan,
                    base..late + PAGE_SIZE,
                    Wire::READ_WRITE,
                    || panic!("fenced a refusal"),
                )
            },
            Err(MapError::BadPermissions),
        );
        assert_eq!(world.entry(base), original);
        assert_eq!(world.entry(late), text);
        unsafe {
            protect_declared(
                &world.frames,
                &mut world.space,
                7,
                &plan,
                base..late + PAGE_SIZE,
                Wire::READ,
                || {},
            )
            .unwrap();
            assert_ne!(world.entry(late) & ENTRY_NO_EXECUTE, 0);
            protect_declared(
                &world.frames,
                &mut world.space,
                7,
                &plan,
                late..late + PAGE_SIZE,
                Wire::READ_EXECUTE,
                || {},
            )
            .unwrap();
        }
        assert_eq!(world.entry(late), text);
    }

    fn assert_never_writable_executable(entry: u64) {
        assert!(
            entry & ENTRY_WRITABLE == 0 || entry & ENTRY_NO_EXECUTE != 0,
            "W+X entry {entry:#x}"
        );
    }

    #[test]
    fn anonymous_rw_rx_rw_preserves_contents_accounting_and_order() {
        let mut world = World::new();
        let base = USER_HEAP_BASE;
        world.map(base, true, true, false);
        world.map(base + PAGE_SIZE, true, true, false);
        world.fill(base, 0x41);
        world.fill(base + PAGE_SIZE, 0x42);
        let allocated = world.frames.allocated_frames();
        let events = RefCell::new(Vec::new());

        for (from, to) in [
            (Protection::ReadWrite, Protection::ReadExecute),
            (Protection::ReadExecute, Protection::ReadWrite),
        ] {
            let raw_space = &mut world.space as *mut AddressSpace as usize;
            unsafe {
                protect_anonymous_range(
                    &world.frames,
                    &mut world.space,
                    7,
                    base,
                    2,
                    from,
                    to,
                    |address| {
                        events.borrow_mut().push("fence");
                        let space = &*(raw_space as *const AddressSpace);
                        let entry = leaf_entry(space, address);
                        assert_never_writable_executable(entry);
                        assert_eq!(entry & ENTRY_WRITABLE, 0);
                        assert_ne!(entry & ENTRY_NO_EXECUTE, 0);
                    },
                    |state| {
                        events.borrow_mut().push(match state {
                            Protection::ReadWrite => "publish-rw",
                            Protection::ReadExecute => "publish-rx",
                        });
                        let space = &*(raw_space as *const AddressSpace);
                        assert_never_writable_executable(leaf_entry(space, base));
                    },
                )
            }
            .unwrap();
            assert_eq!(world.frames.allocated_frames(), allocated);
            assert_eq!(world.byte(base), 0x41);
            assert_eq!(world.byte(base + PAGE_SIZE), 0x42);
            for page in [base, base + PAGE_SIZE] {
                let entry = world.entry(page);
                assert_never_writable_executable(entry);
                assert_ne!(entry & ENTRY_RUNTIME_ANONYMOUS, 0);
                assert_eq!(entry & ENTRY_WRITABLE != 0, to == Protection::ReadWrite);
                assert_eq!(entry & ENTRY_NO_EXECUTE != 0, to == Protection::ReadWrite);
            }
        }
        assert_eq!(
            events.into_inner(),
            [
                "fence",
                "publish-rx",
                "fence",
                "publish-rx",
                "fence",
                "publish-rw",
                "fence",
                "publish-rw",
            ]
        );
    }

    #[test]
    fn every_bad_page_refuses_before_any_range_entry_changes() {
        let mut world = World::new();
        let base = USER_HEAP_BASE;
        world.map(base, true, true, false);
        world.map(base + PAGE_SIZE, false, true, false);
        let first = world.entry(base);
        let second = world.entry(base + PAGE_SIZE);
        assert_eq!(
            unsafe {
                protect_anonymous_range(
                    &world.frames,
                    &mut world.space,
                    7,
                    base,
                    2,
                    Protection::ReadWrite,
                    Protection::ReadExecute,
                    |_| panic!("no fence after refused preflight"),
                    |_| panic!("no publication after refused preflight"),
                )
            },
            Err(MapError::BadAddress)
        );
        assert_eq!(world.entry(base), first);
        assert_eq!(world.entry(base + PAGE_SIZE), second);

        for (address, pages) in [
            (base + 1, 1),
            (base, 0),
            (base, 65),
            (u64::MAX - PAGE_SIZE + 1, 2),
            (base + 2 * PAGE_SIZE, 1),
            (USER_STACK_BASE, 1),
        ] {
            assert_eq!(
                unsafe {
                    protect_anonymous_range(
                        &world.frames,
                        &mut world.space,
                        7,
                        address,
                        pages,
                        Protection::ReadWrite,
                        Protection::ReadExecute,
                        |_| {},
                        |_| {},
                    )
                },
                Err(MapError::BadAddress),
                "address={address:#x} pages={pages}"
            );
        }
    }

    #[test]
    fn foreign_shared_nonowned_and_wrong_state_pages_are_refused() {
        let mut world = World::new();
        let base = USER_HEAP_BASE;
        world.map(base, true, true, false);
        let original = world.entry(base);
        for marker in [ENTRY_FOREIGN, ENTRY_SHARED] {
            world.set_entry(base, original | marker);
            assert_eq!(
                unsafe {
                    check_anonymous_page(
                        &world.frames,
                        &world.space,
                        7,
                        base,
                        Protection::ReadWrite,
                    )
                },
                Err(MapError::BadAddress)
            );
            world.set_entry(base, original);
        }
        assert_eq!(
            unsafe {
                check_anonymous_page(
                    &world.frames,
                    &world.space,
                    7,
                    base,
                    Protection::ReadExecute,
                )
            },
            Err(MapError::BadPermissions)
        );
        world.set_entry(base, original & !ENTRY_RUNTIME_ANONYMOUS);
        assert_eq!(
            unsafe {
                check_anonymous_page(&world.frames, &world.space, 7, base, Protection::ReadWrite)
            },
            Err(MapError::BadAddress)
        );
        world.set_entry(base, original);
        let physical = original & ADDRESS_MASK;
        world
            .frames
            .free(Frame(physical), FrameOwner::UserPage(7))
            .unwrap();
        assert_eq!(
            unsafe {
                check_anonymous_page(&world.frames, &world.space, 7, base, Protection::ReadWrite)
            },
            Err(MapError::BadAddress)
        );
        assert_eq!(world.frames.state(Frame(physical)), FrameState::Free);
    }
}
