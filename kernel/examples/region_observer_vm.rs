//! Actual x86 mapper and process-claim controls for lab observer checkpoints.
use absd_kernel::layout::{USER_HEAP_BASE, USER_HEAP_END};
use absd_kernel::memory::{Frame, FrameAllocator, FrameOwner, PAGE_SIZE};
use absd_kernel::process::{AddressSpace, ProcessTable};
use absd_kernel::regions::{Kind, Permissions, Region, RegionPlan};
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;

mod kernel_lock {
    pub fn assert_current_owner() {
        panic!("host fixture never uses the global allocator");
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
        Self {
            ptr: NonNull::new(unsafe { alloc_zeroed(layout) }).unwrap(),
            layout,
        }
    }
    fn pool(&self) -> Box<FrameAllocator> {
        let base = self.ptr.as_ptr() as u64;
        let mut frames = Box::new(FrameAllocator::with_base(base));
        frames.add_usable(base, base + self.layout.size() as u64);
        frames
    }
}
impl Drop for Arena {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

fn plan() -> RegionPlan {
    let mut plan = RegionPlan::EMPTY;
    plan.insert(
        Region::new(
            USER_HEAP_BASE,
            USER_HEAP_END,
            USER_HEAP_END,
            Permissions::READ_WRITE,
            Kind::Anonymous,
        )
        .unwrap(),
    )
    .unwrap();
    plan
}

fn coherent_and_transient_are_separate() {
    let arena = Arena::new(64);
    let mut f = arena.pool();
    let mut table = Box::new(ProcessTable::new());
    let index = table.claim(0, 0).unwrap();
    let p = &mut table.entries[index];
    let id = p.identity();
    f.observe_process_claim(index, p).unwrap();
    assert!(p.bind_regions(id, plan()));
    let mut space = unsafe { vm::create(&mut f, id.pid as u32, 0) }.unwrap();
    p.address_space = space;
    // A real successful ownership event can precede any committed PTE/link.
    let transient = f.allocate(FrameOwner::PageTable(id.pid as u32)).unwrap();
    f.free(transient, FrameOwner::PageTable(id.pid as u32))
        .unwrap();
    let coverage = unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.unwrap();
    let checkpoint = f.observe_checkpoint(id, coverage).unwrap();
    assert_eq!(checkpoint.coverage.leaves, 0);
    assert_eq!(checkpoint.coverage.heap_pages, 0);
    let snapshot = f.observe_snapshot(id).unwrap();
    assert_eq!(snapshot.peaks.tables.value, 4);
    assert_eq!(snapshot.coverage.leaves.value, 0);
    unsafe { vm::destroy(&mut f, &mut space, id.pid as u32) }.unwrap();
    p.address_space = space;
    f.observe_process_close(p).unwrap();
    println!("OBSERVER TRANSIENT OK allocator_table_peak=4 coherent_leaves=0");
}

fn distinct_leaf_and_heap_maxima_have_distinct_coherent_witnesses() {
    const PAGES: u64 = 65 * 1024 * 1024 / PAGE_SIZE;
    let arena = Arena::new(PAGES as usize + 128);
    let mut f = arena.pool();
    let mut table = Box::new(ProcessTable::new());
    let index = table.claim(0, 0).unwrap();
    let p = &mut table.entries[index];
    let id = p.identity();
    f.observe_process_claim(index, p).unwrap();
    assert!(p.bind_regions(id, plan()));
    let mut space = unsafe { vm::create(&mut f, id.pid as u32, 0) }.unwrap();
    p.address_space = space;
    for n in 0..PAGES {
        unsafe {
            vm::map_user_page(
                &mut f,
                &mut space,
                id.pid as u32,
                USER_HEAP_BASE + n * PAGE_SIZE,
                true,
                false,
            )
        }
        .unwrap();
    }
    let coverage = unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.unwrap();
    let first = f.observe_checkpoint(id, coverage).unwrap();
    assert_eq!(
        (first.coverage.heap_pages, first.coverage.leaves),
        (PAGES, 33)
    );
    for n in 0..PAGES {
        unsafe {
            vm::unmap_user_page(
                &mut f,
                &mut space,
                id.pid as u32,
                USER_HEAP_BASE + n * PAGE_SIZE,
            )
        }
        .unwrap();
    }
    let far = USER_HEAP_BASE + 70 * 1024 * 1024;
    unsafe { vm::map_user_page(&mut f, &mut space, id.pid as u32, far, true, false) }.unwrap();
    let coverage = unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.unwrap();
    let second = f.observe_checkpoint(id, coverage).unwrap();
    assert_eq!(
        (second.coverage.heap_pages, second.coverage.leaves),
        (1, 34)
    );
    let s = f.observe_snapshot(id).unwrap();
    assert_eq!(s.coverage.heap.value, PAGES);
    assert_eq!(s.coverage.heap.at, first);
    assert_eq!(s.coverage.leaves.value, 34);
    assert_eq!(s.coverage.leaves.at, second);
    assert_ne!(first.sequence, second.sequence);
    assert!(first.allocator_event < second.allocator_event);
    unsafe { vm::destroy(&mut f, &mut space, id.pid as u32) }.unwrap();
    p.address_space = space;
    f.observe_process_close(p).unwrap();
    assert_eq!(f.free_frames(), PAGES as usize + 128);
    println!(
        "OBSERVER COHERENT OK heap_peak_pages={PAGES} heap_witness_leaves=33 leaf_peak=34 leaf_witness_heap_pages=1 restored=true"
    );
}

fn coherent_negative_controls() {
    use absd_kernel::memory::{ENTRY_PRESENT, ENTRY_USER, ENTRY_WRITABLE};
    let arena = Arena::new(32);
    let mut f = arena.pool();
    let mut table = Box::new(ProcessTable::new());
    let slot = table.claim(0, 0).unwrap();
    let p = &mut table.entries[slot];
    let id = p.identity();
    f.observe_process_claim(slot, p).unwrap();
    assert!(p.bind_regions(id, plan()));
    let mut space = unsafe { vm::create(&mut f, id.pid as u32, 0) }.unwrap();
    unsafe {
        vm::map_user_page(
            &mut f,
            &mut space,
            id.pid as u32,
            USER_HEAP_BASE,
            true,
            false,
        )
    }
    .unwrap();
    let far = USER_HEAP_BASE + 4 * 1024 * 1024;
    unsafe { vm::map_user_page(&mut f, &mut space, id.pid as u32, far, true, false) }.unwrap();
    let coverage = unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.unwrap();
    assert_eq!(coverage.heap_pages, 2);
    let stale = absd_kernel::process::Identity {
        pid: id.pid,
        incarnation: id.incarnation + 1,
    };
    assert!(unsafe { vm::observe_hierarchy(&f, &space, stale, &p.region_plan) }.is_err());
    assert_eq!(
        coverage.heap_high - coverage.heap_low,
        4 * 1024 * 1024 + PAGE_SIZE
    );
    f.observe_checkpoint(id, coverage).unwrap();
    space.tables += 1;
    assert!(unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.is_err());
    space.tables -= 1;
    f.set_quota(Some(f.allocated_frames()));
    let before = f.observe_snapshot(id).unwrap();
    assert!(
        unsafe {
            vm::map_user_page(
                &mut f,
                &mut space,
                id.pid as u32,
                far + PAGE_SIZE,
                true,
                false,
            )
        }
        .is_err()
    );
    let unchanged = unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.unwrap();
    assert_eq!(unchanged, coverage);
    assert_eq!(f.observe_snapshot(id).unwrap(), before);
    f.set_quota(None);

    // Two directory entries pointing to the same owned leaf are not two
    // distinct leaves. Balance metadata/tag totals so that totals alone
    // cannot reject this deliberately substituted hierarchy.
    let directory = space.directories[0] as *mut u64;
    let first = ((USER_HEAP_BASE >> 21) & 511) as usize;
    let duplicate = first + 1;
    let old = unsafe { directory.add(duplicate).read() };
    assert_eq!(old, 0);
    let orphan = f.allocate(FrameOwner::PageTable(id.pid as u32)).unwrap();
    unsafe {
        directory.add(duplicate).write(directory.add(first).read());
    }
    space.tables += 1;
    assert!(unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.is_err());
    space.tables -= 1;
    unsafe {
        directory.add(duplicate).write(old);
    }
    f.free(orphan, FrameOwner::PageTable(id.pid as u32))
        .unwrap();

    // A readable zero-filled allocation is not an owned page-table frame.
    let substitute = f.allocate(FrameOwner::UserPage(id.pid as u32)).unwrap();
    unsafe {
        core::ptr::copy_nonoverlapping(space.root as *const u64, substitute.0 as *mut u64, 512);
    }
    let root = space.root;
    space.root = substitute.0;
    assert!(unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.is_err());
    space.root = root;
    f.free(substitute, FrameOwner::UserPage(id.pid as u32))
        .unwrap();
    let leaf = unsafe { vm::leaf_table(&space, USER_HEAP_BASE) }.unwrap();
    let at = ((USER_HEAP_BASE >> 12) & 511) as usize;
    let pte = unsafe { (leaf as *mut u64).add(at).read() };
    // Present writable/executable heap backing violates the real declaration.
    unsafe {
        (leaf as *mut u64)
            .add(at)
            .write((pte | ENTRY_PRESENT | ENTRY_USER | ENTRY_WRITABLE) & !(1u64 << 63));
    }
    assert!(unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.is_err());
    unsafe {
        (leaf as *mut u64).add(at).write(pte);
    }
    unsafe { vm::destroy(&mut f, &mut space, id.pid as u32) }.unwrap();
    p.address_space = space;
    f.observe_process_close(p).unwrap();
    assert_eq!(f.free_frames(), 32);
    println!(
        "OBSERVER NEGATIVES OK holes_not_span=true growth_refusal_unchanged=true duplicate_leaf_role_permissions=refused restored=true"
    );
}

fn transient_checkpoint_is_refused() {
    let arena = Arena::new(16);
    let mut f = arena.pool();
    let mut table = Box::new(ProcessTable::new());
    let slot = table.claim(0, 0).unwrap();
    let p = &mut table.entries[slot];
    let id = p.identity();
    f.observe_process_claim(slot, p).unwrap();
    assert!(p.bind_regions(id, plan()));
    let mut space = unsafe { vm::create(&mut f, id.pid as u32, 0) }.unwrap();
    let transient = f.allocate(FrameOwner::PageTable(id.pid as u32)).unwrap();
    let coverage = unsafe { vm::observe_hierarchy(&f, &space, id, &p.region_plan) }.unwrap();
    assert!(f.observe_checkpoint(id, coverage).is_err());
    assert!(f.observe_snapshot(id).is_err());
    // Measurement refusal does not change ordinary teardown behavior.
    f.free(transient, FrameOwner::PageTable(id.pid as u32))
        .unwrap();
    unsafe { vm::destroy(&mut f, &mut space, id.pid as u32) }.unwrap();
    assert_eq!(f.check_reclaimed(id.pid as u32), 0);
    assert_eq!(f.free_frames(), 16);
    println!(
        "OBSERVER INCOHERENT REFUSAL OK transient_owned_table_not_a_linked_leaf=true physical_cleanup_unchanged=true"
    );
}

fn main() {
    coherent_and_transient_are_separate();
    distinct_leaf_and_heap_maxima_have_distinct_coherent_witnesses();
    coherent_negative_controls();
    transient_checkpoint_is_refused();
    let _ = (Frame(0), AddressSpace::EMPTY);
}
