//! Host run of the production supervised BACK/RELEASE transaction
//! (`src/syscalls/region_back.rs`) over the actual x86 VM source
//! (`src/vm.rs`) and an owned host arena. Identity-mapped physical memory is
//! substituted by aligned host memory; no CR3 or TLB claim follows.
//!
//! With `--features vm-read-count` the page-table reads of each call are
//! counted, which is the cost bound: a placement reads nothing, and a whole
//! call reads in proportion to the pages it maps, never to the region.
//! Run: `cargo run --example l2_region_back --features vm-read-count`.
use absd_kernel::layout::{USER_REGION_END, USER_STACK_BASE};
use absd_kernel::memory::{FrameAllocator, PAGE_SIZE};
use absd_kernel::regions::{Kind, MAX_REGIONS, Permissions, Region, RegionPlan};
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;

mod kernel_lock {
    pub fn assert_current_owner() {
        panic!("global allocator is outside this serial host fixture");
    }
}
#[allow(dead_code)]
#[path = "../src/syscalls/region_back.rs"]
mod region_back;
#[allow(dead_code)]
#[path = "../src/vm.rs"]
mod vm;

use region_back::Error;

const OWNER: u32 = 1;
const LEAF: u64 = 2 << 20;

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
        assert_eq!(start & !vm::ADDRESS_MASK, 0);
        let mut f = FrameAllocator::with_base(start);
        f.add_usable(start, start + self.layout.size() as u64);
        f
    }
}
impl Drop for Arena {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) }
    }
}

/// One supervised child: an address space and a plan with one Anonymous
/// read-write region `[start, end)`, nothing backed.
struct Child {
    _arena: Arena,
    frames: FrameAllocator,
    space: absd_kernel::process::AddressSpace,
    plan: RegionPlan,
    start: u64,
    end: u64,
}
impl Child {
    fn new(arena_pages: usize, start: u64, end: u64) -> Self {
        let arena = Arena::new(arena_pages);
        let mut frames = arena.pool();
        let space = unsafe { vm::create(&mut frames, OWNER, 0) }.unwrap();
        let mut plan = RegionPlan::EMPTY;
        plan.insert(
            Region::new(start, end, end, Permissions::READ_WRITE, Kind::Anonymous).unwrap(),
        )
        .unwrap();
        Self {
            _arena: arena,
            frames,
            space,
            plan,
            start,
            end,
        }
    }
    fn back(&mut self, address: u64, pages: u64) -> Result<u64, Error> {
        self.back_failing(address, pages, None)
    }
    fn back_failing(
        &mut self,
        address: u64,
        pages: u64,
        fail_at: Option<u64>,
    ) -> Result<u64, Error> {
        unsafe {
            region_back::back(
                &mut self.frames,
                &mut self.space,
                &mut self.plan,
                OWNER,
                0,
                address,
                pages,
                fail_at,
                |_| {},
            )
        }
    }
    fn release(&mut self, address: u64, pages: u64) -> Result<(), Error> {
        unsafe {
            region_back::release(
                &mut self.frames,
                &mut self.space,
                &self.plan,
                OWNER,
                0,
                address,
                pages,
                |_| {},
            )
        }
    }
    /// The search this lane replaced (supervision.rs at 8cac565c): one
    /// candidate per page, each found by a page-table walk.
    fn page_by_page(&self, pages: u64) -> Option<u64> {
        let mut search = self.start;
        while let Some(candidate) =
            unsafe { vm::find_unmapped_run(&self.space, search, self.end, pages) }
        {
            let mut trial = self.plan;
            if trial
                .back(0, candidate, candidate + pages * PAGE_SIZE)
                .is_ok()
            {
                return Some(candidate);
            }
            search = candidate + PAGE_SIZE;
        }
        None
    }
    fn finish(mut self) {
        unsafe { vm::destroy(&mut self.frames, &mut self.space, OWNER) }.unwrap();
        assert_eq!(self.frames.allocated_frames(), 0);
    }
}

#[cfg(feature = "vm-read-count")]
fn reads<T>(operation: impl FnOnce() -> T) -> (T, u64) {
    use core::sync::atomic::Ordering;
    let before = vm::ENTRY_READS.load(Ordering::Relaxed);
    let result = operation();
    (result, vm::ENTRY_READS.load(Ordering::Relaxed) - before)
}
#[cfg(not(feature = "vm-read-count"))]
fn reads<T>(operation: impl FnOnce() -> T) -> (T, u64) {
    (operation(), 0)
}

/// The review's arrangement: the largest region a declaration can name
/// (229,376 pages), an empty leaf table left in every 2 MiB chunk as after a
/// large BACK and RELEASE, and a full backing history of released pages.
fn adversarial() -> Child {
    let mut child = Child::new(1024, USER_STACK_BASE, USER_REGION_END);
    let mut chunk = child.start;
    while chunk < child.end {
        unsafe {
            vm::map_user_page(
                &mut child.frames,
                &mut child.space,
                OWNER,
                chunk,
                true,
                false,
            )
            .unwrap();
            vm::unmap_user_page(&mut child.frames, &mut child.space, OWNER, chunk).unwrap();
        }
        chunk += LEAF;
    }
    // Sixteen single released pages, two pages apart, in the middle: every
    // run that is not adjacent to one of them needs a seventeenth extent.
    let middle = child.start + (child.end - child.start) / 2;
    for extent in 0..MAX_REGIONS as u64 {
        let page = middle + extent * 2 * PAGE_SIZE;
        assert_eq!(child.back(page, 1), Ok(page));
        child.release(page, 1).unwrap();
    }
    child
}

fn back_cost_is_bounded_by_the_request_not_by_the_region() {
    for pages in [1, 2, 16, 512] {
        let mut child = adversarial();
        assert_eq!((child.end - child.start) / PAGE_SIZE, 229_376);
        // The lowest acceptable run ends exactly at the first extent, half a
        // region up. The old search reached it one page-table walk per page.
        let middle = child.start + (child.end - child.start) / 2;
        let expected = middle - pages * PAGE_SIZE;
        if pages <= 16 {
            assert_eq!(child.page_by_page(pages), Some(expected));
        }
        // The address is decided from the plan alone: no table is read.
        let (placed, placement_reads) = reads(|| child.plan.place(0, pages));
        assert_eq!(placed, Some(expected));
        let allocated = child.frames.allocated_frames();
        let (result, call_reads) = reads(|| child.back(0, pages));
        assert_eq!(result, Ok(expected), "pages={pages}");
        assert_eq!(child.frames.allocated_frames(), allocated + pages as usize);
        if cfg!(feature = "vm-read-count") {
            assert_eq!(placement_reads, 0);
            // The confirming walk and the maps read a few entries per page.
            assert!(
                (1..=8 * pages + 64).contains(&call_reads),
                "pages={pages} read {call_reads} entries"
            );
        }
        // A released run stays in the history: it is not handed out again.
        child.release(expected, pages).unwrap();
        assert_eq!(child.back(expected, pages), Err(Error::Invalid));
        child.finish();
    }
}

fn a_search_with_no_placement_reads_no_page_table() {
    // A full history whose gaps are all one page: nothing larger fits
    // anywhere, which the old loop learned one page at a time.
    let start = USER_STACK_BASE;
    let mut child = Child::new(64, start, start + 64 * PAGE_SIZE);
    for extent in 0..MAX_REGIONS as u64 {
        let page = start + extent * 2 * PAGE_SIZE;
        assert_eq!(child.back(page, 1), Ok(page));
        child.release(page, 1).unwrap();
    }
    let allocated = child.frames.allocated_frames();
    let plan = child.plan;
    for pages in [34, 40, 64, 65, 512] {
        assert_eq!(child.page_by_page(pages), None);
        let (result, call_reads) = reads(|| child.back(0, pages));
        assert_eq!(result, Err(Error::NoMemory), "pages={pages}");
        if cfg!(feature = "vm-read-count") {
            assert_eq!(call_reads, 0, "pages={pages}");
        }
        assert_eq!(child.frames.allocated_frames(), allocated);
        assert_eq!(child.plan, plan);
    }
    // The run above the last extent is the only placement left for 33 pages.
    let above = start + 31 * PAGE_SIZE;
    assert_eq!(child.page_by_page(33), Some(above));
    assert_eq!(child.back(0, 33), Ok(above));
    child.finish();
}

#[cfg(all(test, feature = "frame-admission-core"))]
#[test]
fn declared_large_range_rolls_back_and_retries_with_the_account() {
    use absd_abi::declared_image::{Mutation, REGION_MUTATION_RANGE_VERSION};

    let start = USER_STACK_BASE;
    let pages = 1537;
    let end = start + pages * PAGE_SIZE;
    let mut child = Child::new(2048, start, end + PAGE_SIZE);
    let initial = child.frames.allocated_frames();
    let tables = unsafe { vm::mapping_frames(&child.space, start, pages) }.unwrap();
    child.frames.admit(OWNER, initial + tables).unwrap();
    assert_eq!(
        child.back(start, pages + 1),
        Err(Error::NoMemory),
        "the region fits, but the account has no spare frame",
    );
    let before = child.frames.reservation(OWNER);
    let plan = child.plan;
    let request = Mutation {
        version: REGION_MUTATION_RANGE_VERSION,
        operation: absd_abi::declared_image::REGION_MUTATION_BACK,
        region_index: 0,
        address: start,
        pages,
    };
    let request = Mutation::from_bytes(&request.to_bytes()).expect("large V2 mutation");
    assert_eq!(
        child.back_failing(request.address, request.pages, Some(pages - 1)),
        Err(Error::NoMemory),
    );
    assert_eq!(child.plan, plan);
    assert_eq!(child.frames.reservation(OWNER), before);
    assert_eq!(child.frames.allocated_frames(), initial);
    assert!(unsafe { vm::leaf_table(&child.space, start) }.is_none());
    assert_eq!(child.back(request.address, request.pages), Ok(start));
    assert_eq!(
        child.frames.reservation(OWNER),
        Some((initial + tables, initial + tables))
    );
    unsafe {
        vm::protect_declared(
            &child.frames,
            &mut child.space,
            OWNER,
            &child.plan,
            start..end,
            absd_abi::declared_image::Permissions::NONE,
            || {},
        )
        .unwrap();
    }
    assert_eq!(child.release(start, pages), Ok(()));
    assert_eq!(
        child.frames.allocated_frames(),
        initial + tables - pages as usize
    );
    child.finish();
}

/// A BACK that fails part-way returns every frame, including the leaf tables
/// the failed run created. The fixture's own modes only ever fail inside a
/// leaf that already exists, which is the one case that never leaked.
fn a_failed_back_returns_the_leaf_tables_it_created() {
    let start = USER_STACK_BASE;
    // (first page, pages, failing page index, a page mapped beforehand)
    for (offset, pages, fail_at, prefill) in [
        // A never-touched 2 MiB chunk: the first map creates its leaf.
        (3 * LEAF, 2, 1, None),
        // From the last page of an existing leaf into a fresh one.
        (4 * LEAF - PAGE_SIZE, 3, 2, Some(3 * LEAF)),
        // Three chunks from an unaligned start: the middle and last are new.
        (
            5 * LEAF - 2 * PAGE_SIZE,
            516,
            515,
            Some(4 * LEAF + PAGE_SIZE),
        ),
        // Entirely inside an existing leaf: nothing to free, as before.
        (3 * LEAF + 8 * PAGE_SIZE, 4, 3, Some(3 * LEAF)),
        // The very first map fails: no table was created at all.
        (9 * LEAF, 4, 0, None),
    ] {
        let mut child = Child::new(1200, start, start + 16 * LEAF);
        if let Some(prefill) = prefill {
            assert_eq!(child.back(start + prefill, 1), Ok(start + prefill));
        }
        let (allocated, tables, plan) = (
            child.frames.allocated_frames(),
            child.space.tables,
            child.plan,
        );
        for address in [start + offset, 0] {
            // Placement picks the region start or the run after the prefill;
            // both must roll back as exactly as the explicit address does.
            assert_eq!(
                child.back_failing(address, pages, Some(fail_at)),
                Err(Error::NoMemory),
                "offset={offset:#x}"
            );
            assert_eq!(
                (child.frames.allocated_frames(), child.space.tables),
                (allocated, tables),
                "offset={offset:#x} address={address:#x} leaked page-table frames"
            );
            assert_eq!(child.plan, plan);
        }
        // The same run then maps, and costs exactly its pages and new leaves.
        let needed = unsafe { vm::mapping_frames(&child.space, start + offset, pages) }.unwrap();
        assert_eq!(child.back(start + offset, pages), Ok(start + offset));
        assert_eq!(child.frames.allocated_frames(), allocated + needed);
        child.finish();
    }
}

/// Separate mutation records do not form a whole-range transaction. A
/// failed chunk is retryable; releasing a successful chunk cannot undo its
/// backing history for a whole-range retry.
fn chunked_back_preserves_earlier_commits_and_their_history() {
    let start = USER_STACK_BASE;
    let mut child = Child::new(1100, start, start + 2 * LEAF);
    assert_eq!(child.back(start, 512), Ok(start));
    let next = start + 512 * PAGE_SIZE;
    let allocated = child.frames.allocated_frames();
    let history = child.plan;
    assert_eq!(child.back_failing(next, 2, Some(1)), Err(Error::NoMemory));
    assert_eq!(child.frames.allocated_frames(), allocated);
    assert_eq!(child.plan, history);
    // Releasing the first record succeeds only if every earlier page survived.
    assert_eq!(child.release(start, 512), Ok(()));
    assert_eq!(child.plan, history);
    assert_eq!(child.back(start, 514), Err(Error::Invalid));
    assert_eq!(child.back(next, 2), Ok(next));
    child.finish();
}

/// Small deterministic generator; no external crates in this fixture.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn placement_is_the_same_lowest_run_the_page_by_page_search_found() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let start = USER_STACK_BASE + 3 * LEAF - 24 * PAGE_SIZE;
    for _ in 0..200 {
        // 48 pages straddling a leaf boundary.
        let mut child = Child::new(96, start, start + 48 * PAGE_SIZE);
        for _ in 0..40 {
            let pages = 1 + rng.next() % 6;
            let expected = child.page_by_page(pages);
            match rng.next() % 4 {
                0 => {
                    let address = start + (rng.next() % 48) * PAGE_SIZE;
                    if child.back(address, pages).is_ok() && rng.next().is_multiple_of(2) {
                        child.release(address, pages).unwrap();
                    }
                }
                _ => {
                    let result = child.back(0, pages);
                    assert_eq!(result.ok(), expected);
                    if let Ok(address) = result
                        && rng.next().is_multiple_of(3)
                    {
                        child.release(address, 1 + rng.next() % pages).unwrap();
                    }
                }
            }
        }
        child.finish();
    }
}

fn main() {
    back_cost_is_bounded_by_the_request_not_by_the_region();
    a_search_with_no_placement_reads_no_page_table();
    placement_is_the_same_lowest_run_the_page_by_page_search_found();
    a_failed_back_returns_the_leaf_tables_it_created();
    chunked_back_preserves_earlier_commits_and_their_history();
    println!(
        "L2 REGION BACK HOST OK placement=history-only search=page-by-page-equal rollback=exact reads={}",
        if cfg!(feature = "vm-read-count") {
            "counted"
        } else {
            "uncounted"
        }
    );
}
