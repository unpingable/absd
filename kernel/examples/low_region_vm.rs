//! #155 F1 regression: a user mapping must never name, replace or shadow a
//! kernel-owned page. Runs the actual x86 VM source (`src/vm.rs`) over an
//! owned host arena with a stand-in kernel hierarchy (PDPT, first-GiB
//! directory, one leaf table and an "IDT" frame), and tries the attack from
//! the #155 review: a declared image whose pages sit at the kernel's own
//! identity addresses, including the IDT page.
//!
//! Identity-mapped physical memory is substituted by aligned host memory; no
//! CR3, TLB or interrupt-delivery claim follows from this fixture. The entry
//! and return path is exercised by the guest fixture instead.
//!
//! Run: `cargo run --example low_region_vm --features low-region`.
//! Negative control: the same command with
//! `RUSTFLAGS='--cfg absd_mutant_low_root_shares_kernel'` must fail.
use absd_kernel::layout::{
    KERNEL_ALIAS_BASE, KERNEL_ALIAS_SLOT, LOW_REGION_END, LOW_REGION_MIN, USER_IMAGE_MIN,
    USER_REGION_BASE,
};
use absd_kernel::memory::{
    ENTRY_PRESENT, ENTRY_USER, ENTRY_WRITABLE, Frame, FrameAllocator, FrameOwner, FrameState,
    PAGE_SIZE,
};
use absd_kernel::process::AddressSpace;
use absd_kernel::user_memory::{copy_from_user, copy_to_user};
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

const OWNER: u32 = 7;
const ENTRIES: usize = 512;
/// Stand-in kernel layout: the kernel image occupies identity addresses
/// 1 MiB..2 MiB, and its IDT is the page at `IDT`.
const KERNEL_IMAGE: u64 = 0x10_0000;
const IDT: u64 = 0x10_5000;
const IDT_PATTERN: u8 = 0xa5;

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
    fn page(&self, index: usize) -> u64 {
        assert!(index * (PAGE_SIZE as usize) < self.layout.size());
        self.ptr.as_ptr() as u64 + index as u64 * PAGE_SIZE
    }
    fn pool(&self) -> FrameAllocator {
        let start = self.ptr.as_ptr() as u64;
        assert_eq!(start & !vm::ADDRESS_MASK, 0);
        let mut f = FrameAllocator::with_base(start);
        f.add_usable(start, start + self.layout.size() as u64);
        f
    }
    fn bytes(&self) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.layout.size()) }.to_vec()
    }
}
impl Drop for Arena {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) }
    }
}

unsafe fn entry(table: u64, index: usize) -> u64 {
    unsafe { core::ptr::read_volatile((table as *const u64).add(index)) }
}
unsafe fn set(table: u64, index: usize, value: u64) {
    unsafe { core::ptr::write_volatile((table as *mut u64).add(index), value) }
}

/// The kernel's own tables and frames. None of this memory belongs to the
/// frame pool, exactly as boot tables do not belong to a process.
struct Kernel {
    arena: Arena,
    pdpt: u64,
    idt_frame: u64,
}
impl Kernel {
    fn new() -> Self {
        // 0: PDPT, 1: first-GiB directory, 2: the leaf for 0..2 MiB,
        // 3..: kernel image frames 1 MiB..2 MiB (256 pages).
        let arena = Arena::new(3 + 256);
        let (pdpt, directory, leaf) = (arena.page(0), arena.page(1), arena.page(2));
        unsafe {
            set(pdpt, 0, directory | ENTRY_PRESENT | ENTRY_WRITABLE);
            set(directory, 0, leaf | ENTRY_PRESENT | ENTRY_WRITABLE);
            for page in 0..256 {
                let frame = arena.page(3 + page);
                set(
                    leaf,
                    (KERNEL_IMAGE / PAGE_SIZE) as usize + page,
                    frame | ENTRY_PRESENT | ENTRY_WRITABLE,
                );
            }
        }
        let idt_frame = arena.page(3 + ((IDT - KERNEL_IMAGE) / PAGE_SIZE) as usize);
        unsafe { core::ptr::write_bytes(idt_frame as *mut u8, IDT_PATTERN, PAGE_SIZE as usize) };
        Self {
            arena,
            pdpt,
            idt_frame,
        }
    }
    fn owns(&self, address: u64) -> bool {
        let start = self.arena.ptr.as_ptr() as u64;
        (start..start + self.arena.layout.size() as u64).contains(&address)
    }
}

/// What the CPU would do with `root` for `address`: the frame, and whether
/// ring 3 may use the translation (the user bit at every level).
unsafe fn walk(root: u64, address: u64) -> Option<(u64, bool)> {
    let mut table = root;
    let mut user = true;
    for shift in [39, 30, 21, 12] {
        let e = unsafe { entry(table, ((address >> shift) & 0x1ff) as usize) };
        if e & ENTRY_PRESENT == 0 {
            return None;
        }
        user &= e & ENTRY_USER != 0;
        table = e & vm::ADDRESS_MASK;
    }
    Some((table, user))
}

/// The structural invariant: every table and frame reachable from `root`
/// through user-accessible entries belongs to the process, and none of it is
/// kernel memory. Returns the number of user pages found.
unsafe fn assert_user_reach_is_owned(
    kernel: &Kernel,
    frames: &FrameAllocator,
    root: u64,
    user_slot: usize,
) -> usize {
    let table_owner = FrameState::Allocated(FrameOwner::PageTable(OWNER));
    let page_owner = FrameState::Allocated(FrameOwner::UserPage(OWNER));
    assert_eq!(frames.state(Frame(root)), table_owner);
    let mut pages = 0;
    for slot in 0..ENTRIES {
        let pml4e = unsafe { entry(root, slot) };
        if slot != user_slot {
            // The kernel PDPT may appear, but never user-accessible.
            assert!(
                pml4e & ENTRY_USER == 0,
                "PML4 entry {slot} is user-accessible"
            );
            if pml4e & ENTRY_PRESENT != 0 {
                assert_eq!(pml4e & vm::ADDRESS_MASK, kernel.pdpt);
            }
            continue;
        }
        assert!(pml4e & ENTRY_PRESENT != 0 && pml4e & ENTRY_USER != 0);
        let pdpt = pml4e & vm::ADDRESS_MASK;
        assert!(!kernel.owns(pdpt), "user PML4 entry names a kernel table");
        assert_eq!(frames.state(Frame(pdpt)), table_owner);
        for d in 0..ENTRIES {
            let pdpte = unsafe { entry(pdpt, d) };
            if pdpte & ENTRY_PRESENT == 0 {
                continue;
            }
            let directory = pdpte & vm::ADDRESS_MASK;
            assert!(!kernel.owns(directory), "user PDPT names a kernel table");
            assert_eq!(frames.state(Frame(directory)), table_owner);
            for l in 0..ENTRIES {
                let pde = unsafe { entry(directory, l) };
                if pde & ENTRY_PRESENT == 0 {
                    continue;
                }
                assert!(pde & (1 << 7) == 0, "user directory maps a large page");
                let leaf = pde & vm::ADDRESS_MASK;
                assert!(!kernel.owns(leaf), "user directory names a kernel table");
                assert_eq!(frames.state(Frame(leaf)), table_owner);
                for p in 0..ENTRIES {
                    let pte = unsafe { entry(leaf, p) };
                    if pte & ENTRY_PRESENT == 0 {
                        continue;
                    }
                    let frame = pte & vm::ADDRESS_MASK;
                    assert!(!kernel.owns(frame), "user page aliases a kernel frame");
                    assert_eq!(frames.state(Frame(frame)), page_owner);
                    pages += 1;
                }
            }
        }
    }
    pages
}

fn map(
    frames: &mut FrameAllocator,
    space: &mut AddressSpace,
    address: u64,
) -> Result<u64, vm::MapError> {
    unsafe { vm::map_user_page(frames, space, OWNER, address, true, false) }
}

fn main() {
    let kernel = Kernel::new();
    let before = kernel.arena.bytes();
    let arena = Arena::new(2048);
    let mut frames = arena.pool();
    let idle = frames.free_frames();

    // 1. An ordinary root shares the kernel PDPT at entry 0, supervisor-only,
    //    and refuses every address outside PML4 entry 1.
    let mut high = unsafe { vm::create(&mut frames, OWNER, kernel.pdpt) }.unwrap();
    assert!(!vm::low_base(&high));
    for address in [
        IDT,
        KERNEL_IMAGE,
        0x20_0000,
        LOW_REGION_MIN,
        0,
        KERNEL_ALIAS_BASE + IDT,
    ] {
        assert_eq!(
            map(&mut frames, &mut high, address),
            Err(vm::MapError::BadAddress),
            "ordinary root accepted {address:#x}"
        );
    }
    map(&mut frames, &mut high, USER_IMAGE_MIN).unwrap();
    unsafe {
        assert_eq!(
            entry(high.root, 0),
            kernel.pdpt | ENTRY_PRESENT | ENTRY_WRITABLE
        );
        assert_eq!(
            entry(high.root, KERNEL_ALIAS_SLOT),
            kernel.pdpt | ENTRY_PRESENT | ENTRY_WRITABLE
        );
        assert_eq!(
            assert_user_reach_is_owned(&kernel, &frames, high.root, 1),
            1
        );
        // Ring 3 cannot use the kernel's translation of its IDT.
        assert_eq!(walk(high.root, IDT), Some((kernel.idt_frame, false)));
        vm::destroy(&mut frames, &mut high, OWNER).unwrap();
    }
    assert_eq!(frames.free_frames(), idle);
    assert_eq!(
        kernel.arena.bytes(),
        before,
        "ordinary root changed kernel memory"
    );

    // 2. The attack. A low-base root accepts pages at the kernel's identity
    //    addresses, and they are the process's own pages in its own tables.
    let mut low = unsafe { vm::create_low(&mut frames, OWNER, kernel.pdpt) }.unwrap();
    assert!(vm::low_base(&low));
    unsafe {
        assert_eq!(
            entry(low.root, 1),
            0,
            "low-base root has an ordinary region"
        );
        assert_eq!(
            entry(low.root, KERNEL_ALIAS_SLOT),
            kernel.pdpt | ENTRY_PRESENT | ENTRY_WRITABLE
        );
        assert_ne!(entry(low.root, 0) & vm::ADDRESS_MASK, kernel.pdpt);
    }
    // Every page of the kernel image range, the IDT page among them, plus a
    // FreeBSD-style image at 2 MiB spanning two more leaves.
    let mut mapped = 0;
    let mut address = KERNEL_IMAGE;
    while address < KERNEL_IMAGE + (1 << 20) {
        let frame = map(&mut frames, &mut low, address).unwrap();
        assert!(!kernel.owns(frame), "low mapping returned a kernel frame");
        mapped += 1;
        address += PAGE_SIZE;
    }
    for address in [0x20_0000, 0x20_1000, 0x3f_f000, 0x40_0000, LOW_REGION_MIN] {
        map(&mut frames, &mut low, address).unwrap();
        mapped += 1;
    }
    // Forged gate descriptors written through the kernel's own copy path
    // land in the process's page, never in the kernel's IDT frame.
    let forged = [0x66_u8; PAGE_SIZE as usize];
    unsafe { copy_to_user(&low, IDT, &forged) }.unwrap();
    let mut seen = [0_u8; 16];
    unsafe { copy_from_user(&low, IDT, &mut seen) }.unwrap();
    assert_eq!(seen, [0x66; 16]);
    unsafe {
        let (user_frame, user) = walk(low.root, IDT).unwrap();
        assert!(user && user_frame != kernel.idt_frame && !kernel.owns(user_frame));
        // The kernel reaches its IDT through the alias, supervisor-only, and
        // the boot root's identity translation is what it always was.
        assert_eq!(
            walk(low.root, KERNEL_ALIAS_BASE + IDT),
            Some((kernel.idt_frame, false))
        );
        assert!(copy_from_user(&low, KERNEL_ALIAS_BASE + IDT, &mut seen).is_err());
        assert!(copy_to_user(&low, KERNEL_ALIAS_BASE + IDT, &forged).is_err());
        assert_eq!(
            assert_user_reach_is_owned(&kernel, &frames, low.root, 0),
            mapped
        );
    }
    assert_eq!(
        kernel.arena.bytes(),
        before,
        "low-base mapping changed kernel memory"
    );
    assert!(
        unsafe { std::slice::from_raw_parts(kernel.idt_frame as *const u8, PAGE_SIZE as usize) }
            .iter()
            .all(|byte| *byte == IDT_PATTERN)
    );

    // 3. A low-base root has one region. Everything else is refused.
    for address in [
        0,
        LOW_REGION_MIN - PAGE_SIZE,
        LOW_REGION_END,
        USER_REGION_BASE,
        USER_IMAGE_MIN,
        KERNEL_ALIAS_BASE + IDT,
    ] {
        assert_eq!(
            map(&mut frames, &mut low, address),
            Err(vm::MapError::BadAddress),
            "low-base root accepted {address:#x}"
        );
    }
    assert_eq!(
        map(&mut frames, &mut low, IDT),
        Err(vm::MapError::AlreadyMapped)
    );

    // 4. Unmapping a low page returns the process's frame and leaves no hole
    //    in anything the kernel uses; teardown returns every frame.
    unsafe {
        vm::unmap_user_page(&mut frames, &mut low, OWNER, IDT).unwrap();
        assert_eq!(walk(low.root, IDT), None);
        assert_eq!(
            walk(low.root, KERNEL_ALIAS_BASE + IDT),
            Some((kernel.idt_frame, false))
        );
        assert_eq!(
            assert_user_reach_is_owned(&kernel, &frames, low.root, 0),
            mapped - 1
        );
        vm::destroy(&mut frames, &mut low, OWNER).unwrap();
    }
    assert_eq!(
        frames.free_frames(),
        idle,
        "low-base teardown leaked frames"
    );
    assert_eq!(frames.frames_owned_by(OWNER), 0);
    assert_eq!(
        kernel.arena.bytes(),
        before,
        "low-base teardown changed kernel memory"
    );
    println!("LOW REGION VM OK attack_pages={mapped} kernel_bytes=unchanged idt=intact");
}
