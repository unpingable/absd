//! Actual ARM mapper/type source over host-owned aligned memory. No MMU,
//! translation-fence, CPU-departure or native ARM execution claim follows.
extern crate absd_kernel as kernel;
extern crate self as absd_kernel;
pub use kernel::{arch, frame_geometry, memory, syscall};
// The included mapper uses the ARM user window. The host kernel's x86
// feature set can enlarge its own window for device mappings or builders.
pub mod layout {
    pub use crate::kernel::layout::USER_REGION_BASE;
    pub const USER_DIRECTORIES: usize = 1;
    pub const USER_REGION_END: u64 = USER_REGION_BASE + ((USER_DIRECTORIES as u64) << 30);
    pub const USER_HEAP_BASE: u64 = USER_REGION_BASE + 0x1000_0000;
}
#[allow(dead_code)]
#[path = "../src/arch/aarch64/mod.rs"]
mod arm_arch;
pub mod process {
    pub use crate::arm_arch::{AddressSpace, PageTableSlot};
    pub use crate::kernel::process::MAX_USER_PAGE_TABLES;
}
#[allow(dead_code)]
#[path = "../src/arch/aarch64/vm.rs"]
mod arm_vm;

use memory::{FrameAllocator, PAGE_SIZE};
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;

fn main() {
    let bytes = core::mem::size_of::<arm_arch::AddressSpace>();
    assert!(
        bytes <= 64,
        "ARM copied address-space metadata grew with leaf bound: {bytes}"
    );
    let layout = Layout::from_size_align(128 * PAGE_SIZE as usize, PAGE_SIZE as usize).unwrap();
    let arena = NonNull::new(unsafe { alloc_zeroed(layout) }).unwrap();
    let base = arena.as_ptr() as u64;
    let mut frames = FrameAllocator::with_base(base);
    frames.add_usable(base, base + layout.size() as u64);
    frames.admit(96, 96).unwrap();
    let mut space = unsafe { arm_vm::create(&mut frames, 96, 0) }.unwrap();
    for index in 0..43u64 {
        let address = layout::USER_HEAP_BASE + index * (2 << 20);
        let page =
            unsafe { arm_vm::map_user_page(&mut frames, &mut space, 96, address, true, false) }
                .unwrap();
        unsafe { (page as *mut u64).write(index + 1) };
        assert_eq!(unsafe { arm_vm::translate(&space, address) }, Some(page));
        assert_eq!(unsafe { (page as *const u64).read() }, index + 1);
    }
    assert_eq!(frames.frames_owned_by(96), 89);
    assert_eq!(
        unsafe { arm_vm::destroy(&mut frames, &mut space, 96) }.unwrap(),
        89
    );
    frames.retire_reservation(96).unwrap();
    assert_eq!(
        (frames.free_frames(), frames.idle_reserved_frames()),
        (128, 0)
    );
    unsafe { dealloc(arena.as_ptr(), layout) };
    println!("ARM HOST REGIONS OK address_space_bytes={bytes} leaves=43 owned=89 restored=128");
}
