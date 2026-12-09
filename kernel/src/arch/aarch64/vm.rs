//! ARM 4 KiB user page tables; shared allocator ownership and bounded mappings.
use absd_kernel::layout::{USER_REGION_BASE, USER_REGION_END};
use absd_kernel::memory::{Frame, FrameAllocator, FrameError, FrameOwner, PAGE_SIZE};
const ENTRY_PRESENT: u64 = 1;
const ENTRY_USER: u64 = 1 << 6;
const ENTRY_NO_EXECUTE: u64 = 1 << 54;
use absd_kernel::process::AddressSpace;

pub const PAGE_TABLE_ENTRIES: usize = 512;
pub const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
const USER_PML4_INDEX: usize = ((USER_REGION_BASE >> 39) & 0x1ff) as usize;
// This ARM64 mapper keeps one directory; the #115 builder envelope is x86-only.
const _: () = assert!(absd_kernel::layout::USER_DIRECTORIES == 1);

/// The global frame allocator is serialized by the big kernel lock once the
/// kernel-only AP is admitted. The AP may touch it only in a bounded fixture
/// while holding that lock; no driver or ordinary AP scheduler path does.
/// The one tracked physical window starts here on every ARM64 platform so
/// far (QEMU virt's RAM base; inside the RK3568's first bank).
pub const FRAME_BASE: u64 = 0x4000_0000;
static mut FRAMES: FrameAllocator = FrameAllocator::with_base(FRAME_BASE);

/// # Safety
///
/// The returned reference must not outlive the current kernel entry, and the
/// caller must not hold two live references at once.
pub unsafe fn frames() -> &'static mut FrameAllocator {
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

unsafe fn read_entry(table: u64, index: usize) -> u64 {
    unsafe { core::ptr::read_volatile((table as *const u64).add(index)) }
}

unsafe fn write_entry(table: u64, index: usize, value: u64) {
    unsafe {
        core::ptr::write_volatile((table as *mut u64).add(index), value);
    }
}

/// Builds an empty user address space for `pid`: a fresh PML4 whose entry 0
/// shares `kernel_pdpt` (supervisor only) and whose entry 1 leads to a
/// process-owned PDPT and page directory.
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
    let Some(directory) = frames.allocate(owner) else {
        unsafe { destroy(frames, &mut space, pid).ok()? };
        return None;
    };
    space.directory = directory.start_address();
    unsafe {
        zero_frame(root);
        zero_frame(pdpt);
        zero_frame(directory);
        write_entry(space.root, 0, kernel_pdpt | 3);
        write_entry(space.root, USER_PML4_INDEX, space.pdpt | 3);
        write_entry(space.pdpt, 0, space.directory | 3);
    }
    Some(space)
}

/// Finds a leaf through the owned directory, without a per-process slot array.
/// # Safety
/// The space and its table frames must remain live under the caller's ownership.
pub unsafe fn leaf_table(space: &AddressSpace, address: u64) -> Option<u64> {
    if space.directory == 0 || !(USER_REGION_BASE..USER_REGION_END).contains(&address) {
        return None;
    }
    let link = unsafe { read_entry(space.directory, ((address >> 21) & 511) as usize) };
    (link & 3 == 3).then_some(link & ADDRESS_MASK)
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
pub unsafe fn mapping_frames(
    space: &AddressSpace,
    address: u64,
    pages: u64,
) -> Result<usize, MapError> {
    let end = pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| address.checked_add(bytes))
        .ok_or(MapError::BadAddress)?;
    if pages == 0
        || !address.is_multiple_of(PAGE_SIZE)
        || address < USER_REGION_BASE
        || end > USER_REGION_END
    {
        return Err(MapError::BadAddress);
    }
    let mut needed = usize::try_from(pages).map_err(|_| MapError::BadAddress)?;
    let mut previous_leaf = usize::MAX;
    let mut previous_directory = usize::MAX;
    for page in (address..end).step_by(PAGE_SIZE as usize) {
        if unsafe { is_mapped(space, page) } {
            return Err(MapError::AlreadyMapped);
        }
        let leaf = ((page - USER_REGION_BASE) >> 21) as usize;
        if leaf != previous_leaf {
            if unsafe { leaf_table(space, page) }.is_none() {
                needed += 1;
            }
            let directory = leaf / PAGE_TABLE_ENTRIES;
            if directory != previous_directory && space.directory == 0 {
                needed += 1;
            }
            previous_directory = directory;
            previous_leaf = leaf;
        }
    }
    Ok(needed)
}

/// Maps one zeroed, process-owned frame at `address` and returns its physical
/// address. Refuses addresses outside the user region, unaligned addresses,
/// and already-mapped pages.
///
/// # Safety
///
/// `space` must have been produced by `create` and have one exclusive CPU
/// owner. A bounded AP fixture may map its own active root under the kernel
/// lock; no remote CPU may use that root. Tracked frames are identity-mapped
/// below 256 MiB, and reclamation waits for actual RSP/CR3/TSS departure ACK.
pub unsafe fn map_user_page(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    writable: bool,
    executable: bool,
) -> Result<u64, MapError> {
    if !address.is_multiple_of(PAGE_SIZE) || !(USER_REGION_BASE..USER_REGION_END).contains(&address)
    {
        return Err(MapError::BadAddress);
    }
    if writable && executable {
        return Err(MapError::BadPermissions);
    }
    let needed = unsafe { mapping_frames(space, address, 1) }?;
    if !frames.can_allocate_pages(FrameOwner::UserPage(pid), needed) {
        return Err(MapError::NoMemory);
    }
    let directory_index = ((address >> 21) & 0x1ff) as usize;
    let link = unsafe { read_entry(space.directory, directory_index) };
    let table = if link & ENTRY_PRESENT != 0 {
        if link & 3 != 3 {
            return Err(MapError::BadAddress);
        }
        link & ADDRESS_MASK
    } else {
        if space.tables >= absd_kernel::frame_geometry::MAX_LEAF_TABLES {
            return Err(MapError::NoMemory);
        }
        let frame = frames
            .allocate(FrameOwner::PageTable(pid))
            .ok_or(MapError::NoMemory)?;
        unsafe {
            zero_frame(frame);
            write_entry(space.directory, directory_index, frame.start_address() | 3);
        }
        space.tables += 1;
        frame.start_address()
    };
    let page_index = ((address >> 12) & 0x1ff) as usize;
    if unsafe { read_entry(table, page_index) } & ENTRY_PRESENT != 0 {
        return Err(MapError::AlreadyMapped);
    }
    let backing = frames
        .allocate(FrameOwner::UserPage(pid))
        .ok_or(MapError::NoMemory)?;
    let mut flags = 3 | ENTRY_USER | (1 << 10) | (3 << 8) | (1 << 2) | (1 << 53);
    if !writable {
        flags |= 1 << 7;
    }
    if !executable {
        flags |= ENTRY_NO_EXECUTE;
    }
    unsafe {
        zero_frame(backing);
        write_entry(table, page_index, backing.start_address() | flags);
    }
    Ok(backing.start_address())
}

/// ARM64 shares anonymous mapping with the portable syscall layer. Runtime
/// protection transitions are not implemented here and syscall 83 refuses.
pub unsafe fn map_anonymous_user_page(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    address: u64,
    writable: bool,
    executable: bool,
) -> Result<u64, MapError> {
    unsafe { map_user_page(frames, space, pid, address, writable, executable) }
}

/// Whether `address` has a present user mapping in the owned tables.
pub unsafe fn is_mapped(space: &AddressSpace, address: u64) -> bool {
    unsafe { translate(space, address) }.is_some()
}

/// Lowest page-aligned address in `[base, end)` starting a run of `count`
/// unmapped pages, if any.
pub unsafe fn find_unmapped_run(
    space: &AddressSpace,
    base: u64,
    end: u64,
    count: u64,
) -> Option<u64> {
    let mut run_start = base;
    let mut run = 0;
    let mut page = base;
    while page < end {
        if unsafe { is_mapped(space, page) } {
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
    if entry & (ENTRY_PRESENT | ENTRY_USER) != (ENTRY_PRESENT | ENTRY_USER) {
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
    }
    fence(frames, address);
    frames.free(frame, FrameOwner::UserPage(pid))?;
    Ok(())
}

/// Physical address backing a user virtual address, via the owned tables.
pub unsafe fn translate(space: &AddressSpace, address: u64) -> Option<u64> {
    let table = unsafe { leaf_table(space, address) }?;
    let entry = unsafe { read_entry(table, ((address >> 12) & 0x1ff) as usize) };
    if entry & (ENTRY_PRESENT | ENTRY_USER) != (ENTRY_PRESENT | ENTRY_USER) {
        return None;
    }
    Some((entry & ADDRESS_MASK) + (address & (PAGE_SIZE - 1)))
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
    if space.directory != 0 {
        for leaf in 0..PAGE_TABLE_ENTRIES {
            let link = unsafe { read_entry(space.directory, leaf) };
            if link & ENTRY_PRESENT == 0 {
                continue;
            }
            assert_eq!(link & 3, 3, "user directory contains a block mapping");
            let table = link & ADDRESS_MASK;
            for index in 0..PAGE_TABLE_ENTRIES {
                let entry = unsafe { read_entry(table, index) };
                if entry & ENTRY_PRESENT != 0 {
                    frames.free(Frame(entry & ADDRESS_MASK), FrameOwner::UserPage(pid))?;
                    released += 1;
                }
            }
            frames.free(Frame(table), FrameOwner::PageTable(pid))?;
            released += 1;
            unsafe { write_entry(space.directory, leaf, 0) };
            space.tables -= 1;
        }
    }
    debug_assert_eq!(space.tables, 0);
    for level in [&mut space.directory, &mut space.pdpt, &mut space.root] {
        if *level != 0 {
            frames.free(Frame(*level), FrameOwner::PageTable(pid))?;
            released += 1;
            *level = 0;
        }
    }
    space.heap_hint = 0;
    Ok(released)
}
