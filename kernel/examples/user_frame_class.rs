//! Runs the actual x86 VM source (`src/vm.rs`) over an owned host arena and
//! checks "user mappings never alias kernel-owned pages": the leaf walker
//! accepts a sound address space and names an entry that reaches a
//! kernel-image, page-table, kernel, free or other-process frame. With
//! `udev-experiment` it also drives the foreign mapper: a delegated frame
//! maps only under its own identifier, a device page only when it is not
//! allocator RAM, and nothing else maps at all. Identity-mapped physical
//! memory is substituted by aligned host memory; no CR3, TLB or hardware
//! claim follows.
use absd_kernel::layout::USER_HEAP_BASE;
use absd_kernel::memory::{Frame, FrameAllocator, FrameOwner, KernelRanges, PAGE_SIZE};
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

const PAGES: usize = 96;
const PRESENT_USER: u64 = 0b101;
const BOOT_INFO: (u64, u64) = (0xbfe0_0000, 0xc000_0000);
/// A boot module in RAM beyond the allocator's tracked span.
const MODULE: (u64, u64) = (0x4000_0000, 0x4400_0000);

struct Arena {
    ptr: NonNull<u8>,
    layout: Layout,
}
impl Arena {
    fn new() -> Self {
        let layout =
            Layout::from_size_align(PAGES * PAGE_SIZE as usize, PAGE_SIZE as usize).unwrap();
        let ptr = NonNull::new(unsafe { alloc_zeroed(layout) }).expect("host arena allocation");
        Self { ptr, layout }
    }
    fn base(&self) -> u64 {
        self.ptr.as_ptr() as u64
    }
    /// Pages 8..12 of the arena stand in for the kernel image: reserved,
    /// as boot reserves the real one.
    fn image(&self) -> (u64, u64) {
        (self.base() + 8 * PAGE_SIZE, self.base() + 12 * PAGE_SIZE)
    }
    /// Pages 12..14 stand in for the allocator's own table: usable RAM
    /// that boot reserved, so by its tag alone it would read as a device.
    fn metadata(&self) -> (u64, u64) {
        (self.base() + 12 * PAGE_SIZE, self.base() + 14 * PAGE_SIZE)
    }
    /// The image, and a boot information block outside tracked RAM.
    fn kept(&self) -> [(u64, u64); 2] {
        [self.image(), BOOT_INFO]
    }
    /// The boot memory map's RAM: the arena and the module's row.
    fn ram(&self) -> [(u64, u64); 2] {
        [
            (self.base(), self.base() + self.layout.size() as u64),
            (MODULE.0 - PAGE_SIZE, MODULE.1 + PAGE_SIZE),
        ]
    }
    fn pool(&self) -> FrameAllocator {
        let start = self.base();
        assert_eq!(start & !vm::ADDRESS_MASK, 0);
        let mut f = FrameAllocator::with_base(start);
        f.add_usable(start, start + self.layout.size() as u64);
        let image = self.image();
        assert!(f.reserve(image.0, image.1));
        let metadata = self.metadata();
        assert!(f.reserve(metadata.0, metadata.1));
        f
    }
}
impl Drop for Arena {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) }
    }
}

unsafe fn poke(space: &absd_kernel::process::AddressSpace, address: u64, entry: u64) -> u64 {
    let table = unsafe { vm::leaf_table(space, address) }.unwrap() as *mut u64;
    let slot = unsafe { table.add(((address >> 12) & 0x1ff) as usize) };
    let old = unsafe { slot.read() };
    unsafe { slot.write(entry) };
    old
}

unsafe fn walker() {
    let arena = Arena::new();
    let image = arena.image();
    let (kept, ram) = (arena.kept(), arena.ram());
    let ranges = &KernelRanges {
        kept: &kept,
        ram: &ram,
    };
    let metadata = arena.metadata();
    let mut f = arena.pool();
    let mut space = unsafe { vm::create(&mut f, 1, 0) }.unwrap();
    let mut other = unsafe { vm::create(&mut f, 2, 0) }.unwrap();
    for page in 0..4 {
        let address = USER_HEAP_BASE + page * PAGE_SIZE;
        unsafe { vm::map_user_page(&mut f, &mut space, 1, address, true, false) }.unwrap();
    }
    let theirs =
        unsafe { vm::map_user_page(&mut f, &mut other, 2, USER_HEAP_BASE, true, false) }.unwrap();
    assert_eq!(
        unsafe { vm::check_user_frames(&f, &space, 1, ranges) },
        Ok(4)
    );
    // The same space read as another process's is unsound at its first page.
    assert_eq!(
        unsafe { vm::check_user_frames(&f, &space, 2, ranges) }.map_err(|e| e.0),
        Err(USER_HEAP_BASE)
    );
    let kernel = f.allocate(FrameOwner::Kernel).unwrap().start_address();
    let stack = f
        .allocate(FrameOwner::KernelStack(1))
        .unwrap()
        .start_address();
    let free = f.allocate(FrameOwner::Kernel).unwrap();
    f.free(free, FrameOwner::Kernel).unwrap();
    let victim = USER_HEAP_BASE + 2 * PAGE_SIZE;
    for (name, frame) in [
        ("image first", image.0),
        ("image last", image.1 - PAGE_SIZE),
        ("root table", space.root),
        (
            "leaf table",
            unsafe { vm::leaf_table(&space, victim) }.unwrap(),
        ),
        ("kernel", kernel),
        ("kernel stack", stack),
        ("free", free.start_address()),
        ("other process", theirs),
        ("low memory", 0x1000),
        ("boot information first", BOOT_INFO.0),
        ("boot information last", BOOT_INFO.1 - PAGE_SIZE),
        ("allocator table first", metadata.0),
        ("allocator table last", metadata.1 - PAGE_SIZE),
        ("untracked boot module first", MODULE.0),
        ("untracked boot module last", MODULE.1 - PAGE_SIZE),
    ] {
        // Private and foreign-marked alike: the frame decides.
        for marker in [0, absd_kernel::memory::ENTRY_FOREIGN] {
            let entry = frame | PRESENT_USER | marker;
            let old = unsafe { poke(&space, victim, entry) };
            assert_eq!(
                unsafe { vm::check_user_frames(&f, &space, 1, ranges) },
                Err((victim, entry)),
                "{name} marker={marker:#x}"
            );
            unsafe { poke(&space, victim, old) };
        }
    }
    // A device page (not allocator RAM) is sound only as a foreign entry.
    let device = 0xfe00_0000;
    let old = unsafe { poke(&space, victim, device | PRESENT_USER) };
    assert!(unsafe { vm::check_user_frames(&f, &space, 1, ranges) }.is_err());
    unsafe {
        poke(
            &space,
            victim,
            device | PRESENT_USER | absd_kernel::memory::ENTRY_FOREIGN,
        )
    };
    assert_eq!(
        unsafe { vm::check_user_frames(&f, &space, 1, ranges) },
        Ok(4)
    );
    // A build that maps no device page refuses that same foreign entry.
    assert_eq!(
        unsafe { vm::check_user_frames_as(&f, &space, 1, ranges, false) }.map_err(|e| e.0),
        Err(victim)
    );
    unsafe { poke(&space, victim, old) };
    assert_eq!(
        unsafe { vm::check_user_frames_as(&f, &space, 1, ranges, false) },
        Ok(4)
    );
    // The walk starts at the root the CPU uses. Each of these leaves the
    // recorded tables sound and is refused: a second user-accessible PML4
    // entry, a region entry that leads elsewhere, a PDPT entry nothing
    // records, a recorded directory that is not linked, and a large page.
    let word = |table: u64, index: usize| (table as *mut u64).wrapping_add(index);
    let swap = |slot: *mut u64, entry: u64| unsafe { slot.replace(entry) };
    let sound = |f: &FrameAllocator, space: &absd_kernel::process::AddressSpace| {
        unsafe { vm::check_user_frames_as(f, space, 1, ranges, false) }.is_ok()
    };
    let region = ((USER_HEAP_BASE >> 39) & 0x1ff) as usize;
    let stray = word(space.root, region + 1);
    let old = swap(stray, other.pdpt | PRESENT_USER);
    assert!(!sound(&f, &space));
    swap(stray, old);
    let link = word(space.root, region);
    let old = swap(link, other.pdpt | PRESENT_USER);
    assert!(!sound(&f, &space));
    swap(link, old);
    let unrecorded = word(space.pdpt, 511);
    let old = swap(unrecorded, other.directories[0] | PRESENT_USER);
    assert!(!sound(&f, &space));
    swap(unrecorded, old);
    let recorded = word(space.pdpt, 0);
    let old = swap(recorded, 0);
    assert!(!sound(&f, &space));
    swap(recorded, old);
    let leaf_index = ((USER_HEAP_BASE >> 21) & 0x1ff) as usize;
    let directory = space.directories[((USER_HEAP_BASE >> 30) & 0x1ff) as usize];
    let large = word(directory, leaf_index);
    let old = swap(large, unsafe { large.read() } | 1 << 7);
    assert!(!sound(&f, &space));
    swap(large, old);
    // An entry without the user bit at any level would make what is below
    // it a supervisor-only mapping of the process's frames: a PDPT entry,
    // a directory link, a leaf entry (executable, as the code page is).
    const USER: u64 = 1 << 2;
    let old = swap(recorded, unsafe { recorded.read() } & !USER);
    assert!(!sound(&f, &space));
    swap(recorded, old);
    let old = swap(large, unsafe { large.read() } & !USER);
    assert!(!sound(&f, &space));
    swap(large, old);
    let entry = unsafe { poke(&space, victim, 0) };
    unsafe { poke(&space, victim, entry & !USER & !(1 << 63)) };
    assert_eq!(
        unsafe { vm::check_user_frames_as(&f, &space, 1, ranges, false) }.map_err(|e| e.0),
        Err(victim)
    );
    unsafe { poke(&space, victim, entry) };
    assert!(sound(&f, &space));
    unsafe { vm::destroy(&mut f, &mut space, 1) }.unwrap();
    unsafe { vm::destroy(&mut f, &mut other, 2) }.unwrap();
}

#[cfg(feature = "udev-experiment")]
unsafe fn foreign_mapper() {
    use absd_kernel::memory::FrameState;
    use vm::{Foreign, MapError};
    let arena = Arena::new();
    let image = arena.image();
    let (kept, ram) = (arena.kept(), arena.ram());
    let ranges = &KernelRanges {
        kept: &kept,
        ram: &ram,
    };
    let metadata = arena.metadata();
    let mut f = arena.pool();
    let mut space = unsafe { vm::create(&mut f, 1, 0) }.unwrap();
    let mut other = unsafe { vm::create(&mut f, 2, 0) }.unwrap();
    let mine =
        unsafe { vm::map_user_page(&mut f, &mut space, 1, USER_HEAP_BASE, true, false) }.unwrap();
    let theirs =
        unsafe { vm::map_user_page(&mut f, &mut other, 2, USER_HEAP_BASE, true, false) }.unwrap();
    let region = f
        .allocate_contiguous(4, FrameOwner::Delegated(0x18))
        .unwrap()
        .start_address();
    assert!(region >= image.1 || region + 4 * PAGE_SIZE <= image.0);
    let kernel = f.allocate(FrameOwner::Kernel).unwrap().start_address();
    let free = f.allocate(FrameOwner::Kernel).unwrap();
    f.free(free, FrameOwner::Kernel).unwrap();
    let device = 0xfe00_0000;
    let window = USER_HEAP_BASE + 16 * PAGE_SIZE;
    let before = (f.free_frames(), f.allocated_frames());
    // Pre-create the leaf so a refusal can be shown to change nothing.
    unsafe {
        vm::map_foreign_page(
            &mut f,
            &mut space,
            1,
            window,
            device,
            Foreign::Device,
            ranges,
        )
    }
    .unwrap();
    let settled = (f.free_frames(), f.allocated_frames());
    assert_eq!(before.0 - settled.0, settled.1 - before.1);
    let mut next = window + PAGE_SIZE;
    for (name, frame) in [
        ("image first", image.0),
        ("image last", image.1 - PAGE_SIZE),
        ("root table", space.root),
        ("kernel", kernel),
        ("free", free.start_address()),
        ("own page", mine),
        ("other process", theirs),
        ("low memory", 0x1000),
        ("boot information first", BOOT_INFO.0),
        ("boot information last", BOOT_INFO.1 - PAGE_SIZE),
        ("allocator table first", metadata.0),
        ("allocator table last", metadata.1 - PAGE_SIZE),
        ("untracked boot module first", MODULE.0),
        ("untracked boot module last", MODULE.1 - PAGE_SIZE),
    ] {
        for class in [
            Foreign::Device,
            Foreign::Delegated(0x18),
            Foreign::Delegated(0),
        ] {
            assert_eq!(
                unsafe { vm::map_foreign_page(&mut f, &mut space, 1, next, frame, class, ranges) },
                Err(MapError::BadAddress),
                "{name} {class:?}"
            );
            assert!(!unsafe { vm::is_mapped(&space, next) });
        }
    }
    // Delegated frames map under their own identifier only, never as a
    // device page; a device page never maps as delegated.
    for class in [Foreign::Device, Foreign::Delegated(0x19)] {
        assert_eq!(
            unsafe { vm::map_foreign_page(&mut f, &mut space, 1, next, region, class, ranges) },
            Err(MapError::BadAddress)
        );
    }
    assert_eq!(
        unsafe {
            vm::map_foreign_page(
                &mut f,
                &mut space,
                1,
                next,
                device,
                Foreign::Delegated(0x18),
                ranges,
            )
        },
        Err(MapError::BadAddress)
    );
    assert_eq!((f.free_frames(), f.allocated_frames()), settled);
    for page in 0..4 {
        unsafe {
            vm::map_foreign_page(
                &mut f,
                &mut space,
                1,
                next,
                region + page * PAGE_SIZE,
                Foreign::Delegated(0x18),
                ranges,
            )
        }
        .unwrap();
        next += PAGE_SIZE;
    }
    assert_eq!((f.free_frames(), f.allocated_frames()), settled);
    // One private page, one device page, four delegated pages.
    assert_eq!(
        unsafe { vm::check_user_frames(&f, &space, 1, ranges) },
        Ok(6)
    );
    // Teardown returns the process's frames and leaves the delegation.
    unsafe { vm::destroy(&mut f, &mut space, 1) }.unwrap();
    unsafe { vm::destroy(&mut f, &mut other, 2) }.unwrap();
    assert_eq!(f.frames_owned_by(1), 0);
    for page in 0..4 {
        assert_eq!(
            f.state(Frame(region + page * PAGE_SIZE)),
            FrameState::Allocated(FrameOwner::Delegated(0x18))
        );
    }
    // A delegated frame is freed only by naming the delegation.
    assert!(f.free(Frame(region), FrameOwner::Kernel).is_err());
    assert!(f.free(Frame(region), FrameOwner::UserPage(0x18)).is_err());
    assert!(f.free(Frame(region), FrameOwner::Delegated(0x18)).is_ok());
}

fn main() {
    let _ = Frame(0);
    unsafe { walker() };
    #[cfg(feature = "udev-experiment")]
    unsafe {
        foreign_mapper()
    };
    println!(
        "USER FRAME CLASS OK walker=checked foreign-mapper={}",
        if cfg!(feature = "udev-experiment") {
            "checked"
        } else {
            "absent"
        }
    );
}
