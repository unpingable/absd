//! Page-table support for memory objects, on the real `src/vm.rs` over an
//! owned arena: identity-mapped physical memory is substituted by aligned
//! host memory; no CR3, TLB or hardware claim follows.
extern crate std;
use crate::layout::{USER_HEAP_BASE, USER_REGION_BASE};
use crate::memory::{
    ENTRY_NO_EXECUTE, ENTRY_PRESENT, ENTRY_SHARED, ENTRY_USER, ENTRY_WRITABLE, Frame, FrameError,
    FrameOwner, FrameState, PAGE_SIZE,
};
use crate::memory_object::tests::Arena;
use crate::user_memory::{check_user_range, copy_from_user, copy_to_user};
use crate::vm::{self, MapError};

const A: u64 = USER_HEAP_BASE;

#[test]
fn a_shared_page_is_mapped_without_charging_or_owning_its_frame() {
    let (_arena, mut f) = Arena::new(64);
    let mut space = unsafe { vm::create(&mut f, 1, 0) }.unwrap();
    let frame = f.allocate(FrameOwner::SharedPage(9)).unwrap().0;
    let owned = f.frames_owned_by(1);
    assert_eq!(unsafe { vm::shared_mapping_tables(&space, A, 2) }, Ok(1));
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, A, frame, true, false) }.unwrap();
    // One leaf table for the mapper; the data frame stays its custodian's.
    assert_eq!(f.frames_owned_by(1), owned + 1);
    assert_eq!(f.frames_owned_by(9), 1);
    assert_eq!(
        unsafe { vm::leaf_entry(&space, A) },
        frame | ENTRY_PRESENT | ENTRY_USER | ENTRY_NO_EXECUTE | ENTRY_SHARED
    );
    assert_eq!(unsafe { vm::leaf_mapped(&space, A) }, 1);
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, A + PAGE_SIZE, frame, true, true) }
        .unwrap();
    assert_eq!(f.frames_owned_by(1), owned + 1);
    let entry = unsafe { vm::leaf_entry(&space, A + PAGE_SIZE) };
    assert_ne!(entry & ENTRY_WRITABLE, 0);
    assert_ne!(entry & ENTRY_NO_EXECUTE, 0);
    // Refusals, each before any change.
    for (address, physical, readable, writable, expected) in [
        (A, frame, true, false, MapError::AlreadyMapped),
        (A + 1, frame, true, false, MapError::BadAddress),
        (
            USER_REGION_BASE - PAGE_SIZE,
            frame,
            true,
            false,
            MapError::BadAddress,
        ),
        (0x10_0000, frame, true, false, MapError::BadAddress),
        (
            A + 2 * PAGE_SIZE,
            frame + 1,
            true,
            false,
            MapError::BadAddress,
        ),
        (A + 2 * PAGE_SIZE, 0, true, false, MapError::BadAddress),
        (
            A + 2 * PAGE_SIZE,
            frame,
            false,
            true,
            MapError::BadPermissions,
        ),
    ] {
        assert_eq!(
            unsafe {
                vm::map_shared_page(&mut f, &mut space, 1, address, physical, readable, writable)
            },
            Err(expected),
            "{address:#x}"
        );
    }
    assert_eq!(unsafe { vm::leaf_entry(&space, A + 2 * PAGE_SIZE) }, 0);
    assert_eq!(unsafe { vm::leaf_mapped(&space, A) }, 2);
    assert_eq!(
        unsafe { vm::shared_mapping_tables(&space, A + PAGE_SIZE, 2) },
        Err(MapError::AlreadyMapped)
    );
}

#[test]
fn teardown_private_unmap_and_translate_leave_a_shared_frame_alone() {
    let (_arena, mut f) = Arena::new(64);
    let mut space = unsafe { vm::create(&mut f, 1, 0) }.unwrap();
    let frame = f.allocate(FrameOwner::SharedPage(9)).unwrap().0;
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, A, frame, true, true) }.unwrap();
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, A + PAGE_SIZE, frame, false, false) }
        .unwrap();
    unsafe { vm::map_user_page(&mut f, &mut space, 1, A + 2 * PAGE_SIZE, true, false) }.unwrap();
    // The private unmap path refuses both shared forms and changes nothing.
    for address in [A, A + PAGE_SIZE] {
        let before = unsafe { vm::leaf_entry(&space, address) };
        assert_eq!(
            unsafe { vm::unmap_user_page(&mut f, &mut space, 1, address) },
            Err(FrameError::NotAllocated)
        );
        assert_eq!(unsafe { vm::leaf_entry(&space, address) }, before);
        assert!(!unsafe { vm::is_mapped(&space, address) });
        assert_eq!(unsafe { vm::translate(&space, address) }, None);
    }
    // The shared unmap path refuses a private page and an empty one.
    for address in [A + 2 * PAGE_SIZE, A + 3 * PAGE_SIZE, A + 1] {
        assert_eq!(
            unsafe { vm::unmap_shared_page(&mut space, address) },
            Err(MapError::BadAddress)
        );
        assert_eq!(
            unsafe { vm::tombstone_shared_page(&mut space, address) },
            Err(MapError::BadAddress)
        );
        assert_eq!(
            unsafe { vm::protect_shared_page(&mut space, address, frame, true, false) },
            Err(MapError::BadAddress)
        );
    }
    assert!(unsafe { vm::is_mapped(&space, A + 2 * PAGE_SIZE) });
    // Destroying the address space returns the mapper's frames and no more.
    unsafe { vm::destroy(&mut f, &mut space, 1) }.unwrap();
    assert_eq!(f.check_reclaimed(1), 0);
    assert_eq!(
        f.state(Frame(frame)),
        FrameState::Allocated(FrameOwner::SharedPage(9))
    );
    assert_eq!(f.frames_owned_by(9), 1);
}

#[test]
fn both_shared_forms_occupy_their_address_for_every_placement_path() {
    let (_arena, mut f) = Arena::new(600);
    let mut space = unsafe { vm::create(&mut f, 1, 0) }.unwrap();
    let frame = f.allocate(FrameOwner::SharedPage(9)).unwrap().0;
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, A, frame, true, false) }.unwrap();
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, A + PAGE_SIZE, frame, true, false) }
        .unwrap();
    unsafe { vm::tombstone_shared_page(&mut space, A + PAGE_SIZE) }.unwrap();
    assert_eq!(
        unsafe { vm::leaf_entry(&space, A + PAGE_SIZE) },
        vm::SHARED_NO_ACCESS
    );
    assert_eq!(vm::SHARED_NO_ACCESS & ENTRY_PRESENT, 0);
    // A tombstone still counts in its leaf and is skipped by the search
    // `map` uses: private memory is never placed over a stale pointer.
    assert_eq!(unsafe { vm::leaf_mapped(&space, A) }, 2);
    let end = A + 64 * PAGE_SIZE;
    assert_eq!(
        unsafe { vm::find_unmapped_run(&space, A, end, 1) },
        Some(A + 2 * PAGE_SIZE)
    );
    // A dense leaf: the backward scan sees shared forms as occupied too.
    for page in 2..510 {
        unsafe { vm::map_user_page(&mut f, &mut space, 1, A + page * PAGE_SIZE, true, false) }
            .unwrap_or_else(|_| panic!("page {page}"));
    }
    unsafe {
        vm::map_shared_page(
            &mut f,
            &mut space,
            1,
            A + 511 * PAGE_SIZE,
            frame,
            true,
            false,
        )
    }
    .unwrap();
    unsafe { vm::tombstone_shared_page(&mut space, A + 511 * PAGE_SIZE) }.unwrap();
    assert_eq!(
        unsafe { vm::find_unmapped_run(&space, A, A + 1024 * PAGE_SIZE, 2) },
        Some(A + 512 * PAGE_SIZE)
    );
    assert_eq!(
        unsafe { vm::find_unmapped_run(&space, A, A + 1024 * PAGE_SIZE, 1) },
        Some(A + 510 * PAGE_SIZE)
    );
    for address in [A, A + PAGE_SIZE, A + 511 * PAGE_SIZE] {
        let before = unsafe { vm::leaf_entry(&space, address) };
        assert_eq!(
            unsafe { vm::map_user_page(&mut f, &mut space, 1, address, true, false) },
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(
            unsafe { vm::mapping_frames(&space, address, 1) },
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(
            unsafe { vm::map_shared_page(&mut f, &mut space, 1, address, frame, true, false) },
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(unsafe { vm::leaf_entry(&space, address) }, before);
    }
    // Unmapping writes zero and releases the address; nothing is freed.
    let allocated = f.allocated_frames();
    unsafe { vm::unmap_shared_page(&mut space, A + PAGE_SIZE) }.unwrap();
    unsafe { vm::unmap_shared_page(&mut space, A) }.unwrap();
    assert_eq!(unsafe { vm::leaf_entry(&space, A) }, 0);
    assert_eq!(f.allocated_frames(), allocated);
    assert_eq!(unsafe { vm::find_unmapped_run(&space, A, end, 2) }, Some(A));
}

#[test]
fn changing_protection_rewrites_flags_and_never_frees_or_moves_the_frame() {
    let (_arena, mut f) = Arena::new(64);
    let mut space = unsafe { vm::create(&mut f, 1, 0) }.unwrap();
    let frame = f.allocate(FrameOwner::SharedPage(9)).unwrap().0;
    unsafe { core::ptr::write_bytes(frame as *mut u8, 0x5a, PAGE_SIZE as usize) };
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, A, frame, true, true) }.unwrap();
    let allocated = f.allocated_frames();
    for (readable, writable) in [(false, false), (true, false), (false, false), (true, true)] {
        unsafe { vm::protect_shared_page(&mut space, A, frame, readable, writable) }.unwrap();
        let entry = unsafe { vm::leaf_entry(&space, A) };
        assert_eq!(entry & ENTRY_PRESENT != 0, readable);
        assert_eq!(entry & ENTRY_WRITABLE != 0, writable);
        assert_ne!(entry & ENTRY_SHARED, 0);
        if readable {
            assert_eq!(entry & vm::ADDRESS_MASK, frame);
            assert_ne!(entry & ENTRY_NO_EXECUTE, 0);
        }
        assert_eq!(f.allocated_frames(), allocated);
        assert_eq!(unsafe { vm::leaf_mapped(&space, A) }, 1);
        assert_eq!(
            f.state(Frame(frame)),
            FrameState::Allocated(FrameOwner::SharedPage(9))
        );
        let bytes = unsafe { core::slice::from_raw_parts(frame as *const u8, PAGE_SIZE as usize) };
        assert!(bytes.iter().all(|&byte| byte == 0x5a));
    }
    assert_eq!(
        unsafe { vm::protect_shared_page(&mut space, A, frame, false, true) },
        Err(MapError::BadPermissions)
    );
}

/// Rule E1 at the primitives every pointer-taking syscall goes through.
#[test]
fn kernel_copies_and_validation_refuse_shared_and_tombstone_pages() {
    let (_arena, mut f) = Arena::new(64);
    let mut space = unsafe { vm::create(&mut f, 1, 0) }.unwrap();
    let frame = f.allocate(FrameOwner::SharedPage(9)).unwrap().0;
    unsafe { core::ptr::write_bytes(frame as *mut u8, 0x77, PAGE_SIZE as usize) };
    // Layout: private, shared read-write, shared read-only, tombstone, private.
    let (private, rw, ro, tomb, tail) = (
        A,
        A + PAGE_SIZE,
        A + 2 * PAGE_SIZE,
        A + 3 * PAGE_SIZE,
        A + 4 * PAGE_SIZE,
    );
    unsafe { vm::map_user_page(&mut f, &mut space, 1, private, true, false) }.unwrap();
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, rw, frame, true, true) }.unwrap();
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, ro, frame, true, false) }.unwrap();
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, tomb, frame, true, false) }.unwrap();
    unsafe { vm::tombstone_shared_page(&mut space, tomb) }.unwrap();
    unsafe { vm::map_user_page(&mut f, &mut space, 1, tail, true, false) }.unwrap();
    let mut buffer = [0u8; 16];
    for (name, address) in [("read-write", rw), ("read-only", ro), ("tombstone", tomb)] {
        for writable in [false, true] {
            assert!(
                unsafe { check_user_range(&space, address, 16, writable) }.is_err(),
                "{name} validated (writable {writable})"
            );
        }
        assert!(
            unsafe { copy_from_user(&space, address + 8, &mut buffer) }.is_err(),
            "{name} read by the kernel"
        );
        assert_eq!(buffer, [0; 16], "{name} bytes reached the kernel");
        assert!(
            unsafe { copy_to_user(&space, address + 8, &[1; 16]) }.is_err(),
            "{name} written by the kernel"
        );
    }
    let shared = unsafe { core::slice::from_raw_parts(frame as *const u8, PAGE_SIZE as usize) };
    assert!(shared.iter().all(|&byte| byte == 0x77));
    // Straddling a private page and a shared one, from either side.
    for address in [rw - 8, tail - 8] {
        assert!(unsafe { check_user_range(&space, address, 16, false) }.is_err());
        assert!(unsafe { check_user_range(&space, address, 16, true) }.is_err());
        assert!(unsafe { copy_from_user(&space, address, &mut buffer) }.is_err());
    }
    // Private memory beside it is as usable as ever, also once the shared
    // mapping next to it is gone (a blocked transfer's saved address).
    unsafe { copy_to_user(&space, private + 8, &[9; 16]) }.unwrap();
    unsafe { vm::tombstone_shared_page(&mut space, rw) }.unwrap();
    unsafe { vm::unmap_shared_page(&mut space, ro) }.unwrap();
    unsafe { copy_from_user(&space, private + 8, &mut buffer) }.unwrap();
    assert_eq!(buffer, [9; 16]);
    unsafe { check_user_range(&space, tail, PAGE_SIZE as usize, true) }.unwrap();
}

/// Source check for rule E1: user memory is reached only through the three
/// primitives of `user_memory.rs` and `vm::translate`, which both refuse
/// shared entries. A new direct page-table read of user memory would have
/// to appear in one of these lists; add it only together with the refusal.
#[test]
fn no_new_direct_page_table_reader_of_user_memory_has_appeared() {
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::string::{String, ToString};
    fn visit(directory: &Path, files: &mut std::vec::Vec<(String, String)>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, files);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let name = path
                    .strip_prefix(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string();
                files.push((name, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    let mut files = std::vec::Vec::new();
    visit(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")),
        &mut files,
    );
    let containing = |needle: &str| -> BTreeSet<String> {
        files
            .iter()
            .filter(|(name, text)| {
                // The feature refuses to build for aarch64.
                !name.ends_with("_tests.rs")
                    && !name.contains("/tests")
                    && !name.starts_with("arch/aarch64/")
                    && text.contains(needle)
            })
            .map(|(name, _)| name.clone())
            .collect()
    };
    let set =
        |names: &[&str]| -> BTreeSet<String> { names.iter().map(|n| n.to_string()).collect() };
    // Callers of the owned-table translation: image loading into a child
    // under construction, one SMP fixture, and supervised release, which
    // uses it only to require a present private page before it unmaps
    // (both it and the unmap refuse a shared entry, so a supervisor cannot
    // release a supervised process's shared mapping).
    assert_eq!(
        containing("vm::translate("),
        set(&[
            "sched.rs",
            "smp_stopped_wake_fixture.rs",
            "syscalls/region_back.rs"
        ])
    );
    // Direct leaf-table readers outside vm.rs: one SMP fixture's own page.
    let mut leaf = containing("leaf_table(");
    leaf.remove("vm.rs");
    assert_eq!(leaf, set(&["smp_user.rs"]));
    // The landed kernel_map walker audits supervisor translations. user_frames
    // decodes the rejected address only to classify it in the fatal report.
    // Neither dereferences userspace bytes. Keep both explicit alongside the
    // pre-existing walkers so a new raw reader still fails the inventory.
    assert_eq!(
        containing("ADDRESS_MASK"),
        set(&[
            "arch/x86_64/runtime.rs",
            "arch/x86_64/user_memory.rs",
            "early_boot.rs",
            "kernel_map.rs",
            "main.rs",
            "mmio.rs",
            "smp_user.rs",
            "user_frames.rs",
            "user_memory.rs",
            "vm.rs",
            "whole_ram.rs",
        ])
    );
    // Both refusals are present where the entries are read.
    let text = |name: &str| &files.iter().find(|(n, _)| n == name).unwrap().1;
    assert!(
        text("arch/x86_64/user_memory.rs").contains("entry & crate::memory::ENTRY_SHARED != 0")
    );
    assert!(
        text("vm.rs")
            .contains("Rule E1: the kernel never reaches memory through a shared mapping.")
    );
}

#[test]
fn supervised_release_requires_private_pages_and_leaves_shared_aliases_intact() {
    use crate::regions::{Kind, Permissions, Region, RegionPlan};

    let (_arena, mut f) = Arena::new(64);
    let mut space = unsafe { vm::create(&mut f, 1, 0) }.unwrap();
    let shared = f.allocate(FrameOwner::SharedPage(9)).unwrap().0;
    unsafe { vm::map_shared_page(&mut f, &mut space, 1, A, shared, true, true) }.unwrap();
    let private =
        unsafe { vm::map_user_page(&mut f, &mut space, 1, A + PAGE_SIZE, true, false) }.unwrap();
    let mut plan = RegionPlan::EMPTY;
    plan.insert(
        Region::new(
            A,
            A + 2 * PAGE_SIZE,
            A + 2 * PAGE_SIZE,
            Permissions::READ_WRITE,
            Kind::Anonymous,
        )
        .unwrap(),
    )
    .unwrap();

    let before = unsafe { vm::leaf_entry(&space, A) };
    assert_eq!(
        unsafe {
            crate::region_back::release(&mut f, &mut space, &plan, 1, 0, A, 1, |_| {
                panic!("shared release reached invalidation")
            })
        },
        Err(crate::region_back::Error::Invalid)
    );
    assert_eq!(unsafe { vm::leaf_entry(&space, A) }, before);
    assert_eq!(
        f.state(Frame(shared)),
        FrameState::Allocated(FrameOwner::SharedPage(9))
    );

    let mut invalidated = 0;
    assert_eq!(
        unsafe {
            crate::region_back::release(&mut f, &mut space, &plan, 1, 0, A + PAGE_SIZE, 1, |_| {
                invalidated += 1
            })
        },
        Ok(())
    );
    assert_eq!(invalidated, 1);
    assert_eq!(unsafe { vm::leaf_entry(&space, A) }, before);
    assert_eq!(f.state(Frame(private)), FrameState::Free);
}

/// A second foreign page in an existing leaf needs no additional frame.
#[cfg(feature = "udev-experiment")]
#[test]
fn a_second_foreign_page_in_an_existing_leaf_maps() {
    use crate::memory::KernelRanges;
    use vm::Foreign;

    let (_arena, mut f) = Arena::new(64);
    let mut space = unsafe { vm::create(&mut f, 1, 0) }.unwrap();
    let device = 0xfe00_0000;
    let ranges = KernelRanges {
        kept: &[],
        ram: &[],
    };
    unsafe { vm::map_foreign_page(&mut f, &mut space, 1, A, device, Foreign::Device, &ranges) }
        .unwrap();
    assert_eq!(
        unsafe {
            vm::map_foreign_page(
                &mut f,
                &mut space,
                1,
                A + PAGE_SIZE,
                device + PAGE_SIZE,
                Foreign::Device,
                &ranges,
            )
        },
        Ok(())
    );
}
