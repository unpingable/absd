//! #115: frame admission over the actual x86 VM source (`src/vm.rs`) and
//! the actual frame allocator, for whichever layout this build selects.
//! Falsifies, on a host arena: a reservation caps data and page-table frames
//! together; an unreserved process cannot take reserved capacity; admission
//! refuses what the pool cannot back; teardown returns every frame and the
//! promise; a service charged `service_frames` maps its whole heap prefix and
//! can still grow its whole stack (review claude-kernel-review-01 B-1/B-2).
//! `map` mirrors `syscall_map` (lowest run from the hint up to
//! `heap_search_end`, all-or-nothing).
use absd_kernel::elf;
use absd_kernel::frame_geometry::{heap_search_end, service_frames};
use absd_kernel::layout::{
    SERVICE_HEAP_END, SERVICE_HEAP_PAGES, USER_HEAP_BASE, USER_HEAP_END, USER_IMAGE_MIN,
    USER_STACK_BASE, USER_STACK_PAGES, USER_STACK_TOP,
};
use absd_kernel::memory::{AdmissionError, FrameAllocator, PAGE_SIZE};
use absd_kernel::process::AddressSpace;
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;

mod kernel_lock {
    pub fn assert_current_owner() {
        panic!("global allocator is outside this serial host fixture");
    }
}
#[allow(dead_code)]
#[path = "../src/vm.rs"]
mod vm;

struct Arena {
    ptr: NonNull<u8>,
    layout: Layout,
}
impl Arena {
    fn new(pages: usize) -> Self {
        let layout =
            Layout::from_size_align(pages * PAGE_SIZE as usize, PAGE_SIZE as usize).unwrap();
        let ptr = NonNull::new(unsafe { alloc_zeroed(layout) }).expect("host arena allocation");
        Self { ptr, layout }
    }
    fn pool(&self) -> FrameAllocator {
        let start = self.ptr.as_ptr() as u64;
        let mut f = FrameAllocator::with_base(start);
        let frames = self.layout.size() / PAGE_SIZE as usize;
        if frames > absd_kernel::memory::MAX_TRACKED_FRAMES {
            // The whole-RAM tag table, as a large guest installs at boot.
            assert!(f.extend_tags(Box::leak(vec![0u32; frames].into_boxed_slice())));
        }
        f.add_usable(start, start + self.layout.size() as u64);
        f
    }
}
impl Drop for Arena {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) }
    }
}

/// `syscall_map` for one process: Some(base) or None (refused, rolled back).
unsafe fn map(
    f: &mut FrameAllocator,
    space: &mut AddressSpace,
    pid: u32,
    pages: u64,
) -> Option<u64> {
    let start = space.heap_hint.max(USER_HEAP_BASE);
    let end = heap_search_end(f.reservation(pid).is_some());
    let base = unsafe { vm::find_unmapped_run(space, start, end, pages) }?;
    let needed = unsafe { vm::mapping_frames(space, base, pages) }.ok()?;
    if !f.can_allocate_pages(absd_kernel::memory::FrameOwner::UserPage(pid), needed) {
        return None;
    }
    for index in 0..pages {
        if unsafe { vm::map_user_page(f, space, pid, base + index * PAGE_SIZE, true, false) }
            .is_err()
        {
            for undo in 0..index {
                unsafe { vm::unmap_user_page(f, space, pid, base + undo * PAGE_SIZE) }.unwrap();
            }
            return None;
        }
    }
    if base == start {
        space.heap_hint = base + pages * PAGE_SIZE;
    }
    Some(base)
}

/// Maps in 64-page calls, then single pages, until refused; returns pages.
unsafe fn fill(f: &mut FrameAllocator, space: &mut AddressSpace, pid: u32) -> u64 {
    let mut mapped = 0;
    for chunk in [64, 1] {
        while unsafe { map(f, space, pid, chunk) }.is_some() {
            mapped += chunk;
        }
    }
    mapped
}

/// Frames the address space itself holds: root, PDPT, directories, leaves.
fn table_frames(space: &AddressSpace) -> usize {
    2 + space.directories.iter().filter(|&&d| d != 0).count() + space.tables
}

fn main() {
    #[cfg(feature = "udev-experiment")]
    if std::env::args().any(|a| a == "--foreign-no-backing") {
        unsafe { foreign_mapping_charges_only_tables() };
        return;
    }
    if std::env::args().any(|a| a == "--growth-refusal") {
        unsafe { failed_growth_preserves_capacity_and_tables() };
        return;
    }
    if std::env::args().any(|a| a == "--unmap-fence") {
        unsafe { unmap_fence_precedes_frame_reuse() };
        return;
    }
    if std::env::args().any(|a| a == "--layout-cost") {
        println!(
            "REGION LAYOUT COST process={} process_table={} address_space={} allocator={} leaf_bound={}",
            core::mem::size_of::<absd_kernel::process::Process>(),
            core::mem::size_of::<absd_kernel::process::ProcessTable>(),
            core::mem::size_of::<AddressSpace>(),
            core::mem::size_of::<FrameAllocator>(),
            absd_kernel::frame_geometry::MAX_LEAF_TABLES
        );
        return;
    }
    #[cfg(not(feature = "builder-profile"))]
    if std::env::args().any(|a| a == "--shared-leaf") {
        unsafe { shared_leaf_permissions_and_rollback() };
        return;
    }
    #[cfg(not(feature = "builder-profile"))]
    if std::env::args().any(|a| a == "--dense-region") {
        unsafe { ordinary_dense_region_exceeds_64_mib() };
        return;
    }
    unsafe {
        #[cfg(not(feature = "builder-profile"))]
        ordinary_sparse_regions_exceed_old_leaf_limit();
        reservation_caps_data_and_tables();
        unreserved_cannot_take_reserved();
        admission_refuses_unbacked_promises();
        service_budget_backs_heap_prefix_and_whole_stack();
    }
    println!(
        "LARGE ENVELOPE ADMISSION OK heap_pages={} service_heap_pages={SERVICE_HEAP_PAGES}",
        (USER_HEAP_END - USER_HEAP_BASE) / PAGE_SIZE
    );
}

#[cfg(feature = "udev-experiment")]
unsafe fn foreign_mapping_charges_only_tables() {
    use absd_kernel::memory::KernelRanges;
    use vm::Foreign;

    let arena = Arena::new(5);
    let mut f = arena.pool();
    let free = f.free_frames();
    let mut space = unsafe { vm::create(&mut f, 7, 0) }.unwrap();
    let address = absd_kernel::layout::USER_REGION_BASE + 0x4000_0000;
    let device = 0xfe00_0000;
    let ranges = KernelRanges {
        kept: &[],
        ram: &[],
    };
    let map_device = |f: &mut FrameAllocator, space: &mut AddressSpace, address, physical| unsafe {
        vm::map_foreign_page(f, space, 7, address, physical, Foreign::Device, &ranges)
    };
    map_device(&mut f, &mut space, address, device)
        .expect("foreign mapping must not require a user-data frame");
    assert_eq!(f.frames_owned_by(7), 5);
    assert_eq!(f.free_frames(), 0);
    map_device(&mut f, &mut space, address + PAGE_SIZE, device + PAGE_SIZE)
        .expect("a second foreign page in the same leaf needs no free frames");
    assert_eq!(unsafe { vm::leaf_mapped(&space, address) }, 2);
    assert_eq!(f.frames_owned_by(7), 5);
    let next_leaf = address + (2 << 20);
    assert_eq!(
        map_device(&mut f, &mut space, next_leaf, device + 2 * PAGE_SIZE),
        Err(vm::MapError::NoMemory)
    );
    assert!(unsafe { vm::leaf_table(&space, next_leaf) }.is_none());
    assert_eq!(unsafe { vm::destroy(&mut f, &mut space, 7) }.unwrap(), 5);
    assert_eq!(f.free_frames(), free);
    println!("FOREIGN MAPPING CHARGES TABLES ONLY OK owned=5 restored={free}");
}

unsafe fn reservation_caps_data_and_tables() {
    let arena = Arena::new(4096);
    let mut f = arena.pool();
    let free = f.free_frames();
    let mut space = unsafe { vm::create(&mut f, 7, 0) }.unwrap();
    f.admit(7, 600).unwrap();
    let pages = unsafe { fill(&mut f, &mut space, 7) };
    let owned = f.frames_owned_by(7);
    // Every frame the process holds is inside its promise, and the data
    // pages plus every table it needed account for all of them.
    assert_eq!(f.reservation(7), Some((600, owned)));
    assert!(owned <= 600);
    assert_eq!(owned, pages as usize + table_frames(&space));
    // Refusal is bounded by the promise, not by the pool, which is far
    // from empty: the next page is refused and leaves the count in bounds.
    assert!(f.free_frames() > 3000);
    assert!(unsafe { map(&mut f, &mut space, 7, 1) }.is_none());
    assert!(f.frames_owned_by(7) <= 600);
    // Teardown returns every frame; only then may the promise retire.
    assert_eq!(f.retire_reservation(7), Err(AdmissionError::StillOwned));
    let released = unsafe { vm::destroy(&mut f, &mut space, 7) }.unwrap();
    assert_eq!(released, owned);
    assert_eq!(f.reservation(7), Some((600, 0)));
    f.retire_reservation(7).unwrap();
    assert_eq!(f.idle_reserved_frames(), 0);
    assert_eq!(f.free_frames(), free);
}

unsafe fn unreserved_cannot_take_reserved() {
    let arena = Arena::new(2048);
    let mut f = arena.pool();
    let free = f.free_frames();
    let mut admitted = unsafe { vm::create(&mut f, 7, 0) }.unwrap();
    f.admit(7, 900).unwrap();
    let idle = f.idle_reserved_frames();
    // An ordinary process fills everything it may take ...
    let mut ordinary = unsafe { vm::create(&mut f, 8, 0) }.unwrap();
    let taken = unsafe { fill(&mut f, &mut ordinary, 8) };
    assert!(taken > 0);
    // ... and stops with the admitted promise still idle and backed.
    assert_eq!(f.idle_reserved_frames(), idle);
    assert!(f.free_frames() >= idle);
    // The admitted process then maps up to its whole promise.
    let pages = unsafe { fill(&mut f, &mut admitted, 7) };
    assert_eq!(
        pages as usize + table_frames(&admitted),
        f.frames_owned_by(7)
    );
    assert!(
        900 - f.frames_owned_by(7) < 3,
        "promise left unused: {}",
        f.frames_owned_by(7)
    );
    // Both tear down independently and the pool is whole again.
    unsafe { vm::destroy(&mut f, &mut ordinary, 8) }.unwrap();
    unsafe { vm::destroy(&mut f, &mut admitted, 7) }.unwrap();
    f.retire_reservation(7).unwrap();
    assert_eq!(f.free_frames(), free);
}

unsafe fn admission_refuses_unbacked_promises() {
    let arena = Arena::new(1024);
    let mut f = arena.pool();
    let free = f.free_frames();
    f.admit(7, 600).unwrap();
    // Two independent promises may not exceed the pool together.
    assert_eq!(f.admit(9, free - 600 + 1), Err(AdmissionError::NoCapacity));
    f.admit(9, free - 600).unwrap();
    assert_eq!(f.admit(10, 1), Err(AdmissionError::NoCapacity));
    let accounting = f.admission_accounting();
    assert!(accounting.consistent && accounting.idle as usize == free);
    f.retire_reservation(9).unwrap();
    f.retire_reservation(7).unwrap();
    assert_eq!(f.idle_reserved_frames(), 0);
}

unsafe fn service_budget_backs_heap_prefix_and_whole_stack() {
    // The real catalog budget for an 87-page image (the fsd vector), the
    // image and initial stack mapped as the loader does, the heap filled as
    // `map` would, then the stack grown one fault at a time to its base.
    let mut image = elf::Image {
        entry: USER_IMAGE_MIN,
        segments: [elf::LoadSegment::EMPTY; elf::MAX_LOAD_SEGMENTS],
        segment_count: 1,
    };
    image.segments[0].virtual_address = USER_IMAGE_MIN;
    image.segments[0].memory_size = 87 * 4096;
    let budget = service_frames(&image).unwrap();
    let arena = Arena::new(budget + 4096);
    let mut f = arena.pool();
    let free = f.free_frames();
    let mut space = unsafe { vm::create(&mut f, 7, 0) }.unwrap();
    f.admit(7, budget).unwrap();
    for page in 0..87 {
        unsafe {
            vm::map_user_page(
                &mut f,
                &mut space,
                7,
                USER_IMAGE_MIN + page * PAGE_SIZE,
                false,
                true,
            )
        }
        .unwrap();
    }
    let mut stack = USER_STACK_TOP - USER_STACK_PAGES as u64 * PAGE_SIZE;
    for page in 0..USER_STACK_PAGES as u64 {
        unsafe { vm::map_user_page(&mut f, &mut space, 7, stack + page * PAGE_SIZE, true, false) }
            .unwrap();
    }
    // The heap stops exactly at the charged prefix, although the window
    // (and, under the envelope, the pool) continue.
    assert_eq!(unsafe { fill(&mut f, &mut space, 7) }, SERVICE_HEAP_PAGES);
    const _: () = assert!(SERVICE_HEAP_END <= USER_HEAP_END);
    // Every stack page the budget charged can still be faulted in.
    while stack > USER_STACK_BASE {
        stack -= PAGE_SIZE;
        unsafe { vm::map_user_page(&mut f, &mut space, 7, stack, true, false) }
            .unwrap_or_else(|e| panic!("stack growth at {stack:#x} refused: {e:?}"));
    }
    // What remains of the promise is the kernel stack, which this fixture
    // does not allocate.
    assert_eq!(
        budget - f.frames_owned_by(7),
        absd_kernel::layout::KERNEL_STACK_PAGES
    );
    unsafe { vm::destroy(&mut f, &mut space, 7) }.unwrap();
    f.retire_reservation(7).unwrap();
    assert_eq!(f.free_frames(), free);
}

#[cfg(not(feature = "builder-profile"))]
unsafe fn ordinary_sparse_regions_exceed_old_leaf_limit() {
    let arena = Arena::new(128);
    let mut f = arena.pool();
    f.admit(99, 96).unwrap();
    let mut space = unsafe { vm::create(&mut f, 99, 0) }.unwrap();
    // 43 leaves span 86 MiB, with actual readable/writable backing at each leaf
    // and unbacked holes between them. The raw mapper must charge every table.
    for index in 0..43u64 {
        let address = USER_HEAP_BASE + index * (2 << 20);
        let backing = unsafe { vm::map_user_page(&mut f, &mut space, 99, address, true, false) }
            .expect("ordinary region mapping must exceed 32 leaves with backing admitted");
        assert_eq!(unsafe { (backing as *const u64).read() }, 0);
        unsafe { (backing as *mut u64).write(index + 1) };
        assert_eq!(unsafe { vm::translate(&space, address) }, Some(backing));
        assert_eq!(unsafe { (backing as *const u64).read() }, index + 1);
        assert!(!unsafe { vm::is_mapped(&space, address + PAGE_SIZE) });
    }
    assert_eq!(space.tables, 43);
    assert_eq!(f.frames_owned_by(99), 43 + 43 + 3);
    assert_eq!(f.reservation(99), Some((96, 89)));
    assert_eq!(unsafe { vm::destroy(&mut f, &mut space, 99) }.unwrap(), 89);
    f.retire_reservation(99).unwrap();
    assert_eq!((f.free_frames(), f.idle_reserved_frames()), (128, 0));
    println!("ORDINARY SPARSE REGIONS OK leaves=43 data=43 tables=46 restored=128");
}

#[cfg(not(feature = "builder-profile"))]
unsafe fn ordinary_dense_region_exceeds_64_mib() {
    const PAGES: usize = 65 * 256;
    const LEAVES: usize = 33;
    const CHARGE: usize = PAGES + LEAVES + 3;
    let arena = Arena::new(CHARGE + 16);
    let mut f = arena.pool();
    f.admit(98, CHARGE).unwrap();
    let mut space = unsafe { vm::create(&mut f, 98, 0) }.unwrap();
    for page in 0..PAGES {
        let address = USER_HEAP_BASE + page as u64 * PAGE_SIZE;
        let backing = unsafe { vm::map_user_page(&mut f, &mut space, 98, address, true, false) }
            .unwrap_or_else(|error| {
                panic!(
                    "dense 65MiB refused page={page} owned={} held={:?}: {error:?}",
                    f.frames_owned_by(98),
                    f.reservation(98)
                )
            });
        assert_eq!(unsafe { (backing as *const u64).read() }, 0);
        unsafe { (backing as *mut u64).write(page as u64 + 1) };
    }
    for page in 0..PAGES {
        let address = USER_HEAP_BASE + page as u64 * PAGE_SIZE;
        let backing = unsafe { vm::translate(&space, address) }.unwrap();
        assert_eq!(unsafe { (backing as *const u64).read() }, page as u64 + 1);
    }
    assert_eq!((space.tables, f.frames_owned_by(98)), (LEAVES, CHARGE));
    assert_eq!(f.reservation(98), Some((CHARGE, CHARGE)));
    assert_eq!(
        unsafe { vm::destroy(&mut f, &mut space, 98) }.unwrap(),
        CHARGE
    );
    f.retire_reservation(98).unwrap();
    assert_eq!(
        (f.free_frames(), f.idle_reserved_frames()),
        (CHARGE + 16, 0)
    );
    println!(
        "ORDINARY DENSE REGION OK data_pages={PAGES} leaves={LEAVES} total_charge={CHARGE} restored={}",
        CHARGE + 16
    );
}

#[cfg(not(feature = "builder-profile"))]
unsafe fn shared_leaf_permissions_and_rollback() {
    let arena = Arena::new(16);
    let mut f = arena.pool();
    f.admit(97, 6).unwrap();
    let mut space = unsafe { vm::create(&mut f, 97, 0) }.unwrap();
    unsafe { vm::map_user_page(&mut f, &mut space, 97, USER_HEAP_BASE, false, true) }.unwrap();
    unsafe {
        vm::map_user_page(
            &mut f,
            &mut space,
            97,
            USER_HEAP_BASE + 2 * PAGE_SIZE,
            true,
            false,
        )
    }
    .unwrap();
    assert_eq!((space.tables, f.frames_owned_by(97)), (1, 6));
    assert!(!unsafe { vm::is_mapped(&space, USER_HEAP_BASE + PAGE_SIZE) });
    assert!(
        unsafe { absd_kernel::user_memory::check_user_range(&space, USER_HEAP_BASE, 8, false) }
            .is_ok()
    );
    assert!(
        unsafe { absd_kernel::user_memory::check_user_range(&space, USER_HEAP_BASE, 8, true) }
            .is_err()
    );
    assert!(
        unsafe {
            absd_kernel::user_memory::check_user_range(
                &space,
                USER_HEAP_BASE + 2 * PAGE_SIZE,
                8,
                true,
            )
        }
        .is_ok()
    );
    // An unbacked growth request cannot create a second charge or partial page.
    assert_eq!(
        unsafe {
            vm::map_user_page(
                &mut f,
                &mut space,
                97,
                USER_HEAP_BASE + PAGE_SIZE,
                true,
                false,
            )
        },
        Err(vm::MapError::NoMemory)
    );
    assert_eq!(
        (
            space.tables,
            f.frames_owned_by(97),
            f.idle_reserved_frames()
        ),
        (1, 6, 0)
    );
    unsafe { vm::unmap_user_page(&mut f, &mut space, 97, USER_HEAP_BASE) }.unwrap();
    assert_eq!(
        (
            space.tables,
            f.frames_owned_by(97),
            f.idle_reserved_frames()
        ),
        (1, 5, 1)
    );
    unsafe {
        vm::map_user_page(
            &mut f,
            &mut space,
            97,
            USER_HEAP_BASE + PAGE_SIZE,
            true,
            false,
        )
    }
    .unwrap();
    assert_eq!(
        (
            space.tables,
            f.frames_owned_by(97),
            f.idle_reserved_frames()
        ),
        (1, 6, 0)
    );
    assert_eq!(unsafe { vm::destroy(&mut f, &mut space, 97) }.unwrap(), 6);
    f.retire_reservation(97).unwrap();
    assert_eq!((f.free_frames(), f.idle_reserved_frames()), (16, 0));
    println!(
        "SHARED LEAF OK regions=2 leaves=1 permissions=checked failed_growth=unchanged unmap_remap=exact restored=16"
    );
}

/// The real mapper must remove the PTE, complete the caller's translation
/// fence, and only then return the backing frame to allocatable capacity.
unsafe fn unmap_fence_precedes_frame_reuse() {
    use absd_kernel::memory::{Frame, FrameOwner, FrameState};
    let arena = Arena::new(16);
    let mut frames = arena.pool();
    let mut space = unsafe { vm::create(&mut frames, 98, 0) }.unwrap();
    let backing =
        unsafe { vm::map_user_page(&mut frames, &mut space, 98, USER_HEAP_BASE, true, false) }
            .unwrap();
    let free_before = frames.free_frames();
    let table = unsafe { vm::leaf_table(&space, USER_HEAP_BASE) }.unwrap();
    let index = ((USER_HEAP_BASE >> 12) & 511) as usize;
    let mut fenced = false;
    unsafe {
        vm::unmap_user_page_fenced(
            &mut frames,
            &mut space,
            98,
            USER_HEAP_BASE,
            |held, address| {
                assert_eq!(address, USER_HEAP_BASE);
                assert_eq!(
                    core::ptr::read_volatile((table as *const u64).add(index)),
                    0
                );
                assert_eq!(
                    held.state(Frame(backing)),
                    FrameState::Allocated(FrameOwner::UserPage(98))
                );
                assert_eq!(held.free_frames(), free_before);
                fenced = true;
            },
        )
    }
    .unwrap();
    assert!(fenced);
    assert_eq!(frames.state(Frame(backing)), FrameState::Free);
    assert_eq!(frames.free_frames(), free_before + 1);
    unsafe { vm::destroy(&mut frames, &mut space, 98) }.unwrap();
    assert_eq!(frames.free_frames(), 16);
    println!(
        "UNMAP FENCE OK pte_removed_before_fence=true frame_held_until_fence=true restored=16"
    );
}

unsafe fn failed_growth_preserves_capacity_and_tables() {
    let arena = Arena::new(16);
    let mut frames = arena.pool();
    frames.admit(99, 4).unwrap();
    let mut space = unsafe { vm::create(&mut frames, 99, 0) }.unwrap();
    let before = (
        space,
        frames.free_frames(),
        frames.frames_owned_by(99),
        frames.reservation(99),
        frames.idle_reserved_frames(),
    );
    assert_eq!(
        unsafe { vm::map_user_page(&mut frames, &mut space, 99, USER_HEAP_BASE, true, false) },
        Err(vm::MapError::NoMemory)
    );
    assert_eq!(
        (
            space,
            frames.free_frames(),
            frames.frames_owned_by(99),
            frames.reservation(99),
            frames.idle_reserved_frames()
        ),
        before
    );
    assert!(unsafe { vm::leaf_table(&space, USER_HEAP_BASE) }.is_none());
    unsafe { vm::destroy(&mut frames, &mut space, 99) }.unwrap();
    frames.retire_reservation(99).unwrap();
    assert_eq!(frames.free_frames(), 16);
    frames.admit(100, 6).unwrap();
    let mut space = unsafe { vm::create(&mut frames, 100, 0) }.unwrap();
    let before = (
        space,
        frames.free_frames(),
        frames.frames_owned_by(100),
        frames.reservation(100),
        frames.idle_reserved_frames(),
    );
    assert!(unsafe { map(&mut frames, &mut space, 100, 3) }.is_none());
    assert_eq!(
        (
            space,
            frames.free_frames(),
            frames.frames_owned_by(100),
            frames.reservation(100),
            frames.idle_reserved_frames()
        ),
        before
    );
    unsafe { vm::destroy(&mut frames, &mut space, 100) }.unwrap();
    frames.retire_reservation(100).unwrap();
    assert_eq!(frames.free_frames(), 16);
    println!(
        "GROWTH REFUSAL OK descriptors_tables_ownership_reservation_unchanged=true restored=16"
    );
}
