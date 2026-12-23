//! "User mappings never alias kernel-owned pages", checked on the live
//! tables in every build: every present user leaf entry of an address space
//! names a frame charged to that process, or, marked foreign, a delegated
//! frame or a device page; every level above it carries the user bit; and
//! the root's supervisor entries are the kernel's own subtree. Checked when
//! the address space is torn down through the scheduler, before anything is
//! restored or freed; a test-init kernel also checks the boot probe's own
//! address space, and a suite's report checks the processes still alive.
//! A violation panics.

mod checked {
    use absd_kernel::memory::{FrameAllocator, KernelRanges};
    use absd_kernel::process::{Process, ProcessState};
    use absd_kernel::udev_policy::RamMap;
    use core::sync::atomic::{AtomicU64, Ordering};

    /// The boot memory map's RAM. Written once by `init`, on the bootstrap
    /// processor, before any user address space exists.
    static mut RAM: RamMap = RamMap::EMPTY;
    static SPACES: AtomicU64 = AtomicU64::new(0);
    static ENTRIES: AtomicU64 = AtomicU64::new(0);
    /// Time-stamp counter cycles spent in the audit, for the cost line.
    static CYCLES: AtomicU64 = AtomicU64::new(0);
    /// Without a usable memory map nothing is taken for a device page.
    const ALL: [(u64, u64); 1] = [(0, u64::MAX)];

    // Retire the temporary RAM map before the rest of kernel_main runs.
    #[inline(never)]
    pub fn init(boot_info: &[u8]) {
        if let Some(ram) = RamMap::from_boot_info(boot_info) {
            unsafe { *core::ptr::addr_of_mut!(RAM) = ram };
        }
    }

    pub fn check(frames: &FrameAllocator, process: &Process) {
        check_space(frames, &process.address_space, process.pid as u32);
    }

    /// One address space, whoever tears it down. Device pages are admitted
    /// only in the build that maps them.
    pub fn check_space(
        frames: &FrameAllocator,
        space: &absd_kernel::process::AddressSpace,
        pid: u32,
    ) {
        unsafe extern "C" {
            static __kernel_start: u8;
            static __kernel_end: u8;
        }
        let started = unsafe { core::arch::x86_64::_rdtsc() };
        let kept = [
            (
                core::ptr::addr_of!(__kernel_start) as u64,
                core::ptr::addr_of!(__kernel_end) as u64,
            ),
            crate::early_boot::info_pages(),
        ];
        let rows = unsafe { (*core::ptr::addr_of!(RAM)).rows() };
        let ranges = KernelRanges {
            kept: &kept,
            ram: if rows.is_empty() { &ALL } else { rows },
        };
        // The supervisor half of this root is the kernel's own subtree.
        if space.root != 0
            && let Err((index, entry)) = crate::kernel_map::check_user_root(space.root)
        {
            panic!("KERNEL MAP UNSOUND user root pid={pid} index={index} entry={entry:#x}");
        }
        let devices = cfg!(feature = "udev-experiment");
        match unsafe { crate::vm::check_user_frames_as(frames, space, pid, &ranges, devices) } {
            Ok(entries) => {
                SPACES.fetch_add(1, Ordering::Relaxed);
                ENTRIES.fetch_add(entries as u64, Ordering::Relaxed);
                let spent = unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(started);
                CYCLES.fetch_add(spent, Ordering::Relaxed);
            }
            Err((address, entry)) => panic!(
                "FRAME ALIAS UNSOUND pid={pid} address={address:#x} entry={entry:#x} class={:?}",
                frames.user_frame_class(
                    absd_kernel::memory::Frame(entry & crate::vm::ADDRESS_MASK),
                    &ranges
                )
            ),
        }
    }

    #[cfg_attr(
        not(any(feature = "test-init", feature = "smp-user-test")),
        allow(dead_code)
    )] // only a suite reports
    pub fn report() {
        let frames = unsafe { crate::vm::frames() };
        for process in unsafe { &crate::sched::table().entries } {
            if matches!(
                process.state,
                ProcessState::Runnable | ProcessState::Running | ProcessState::Waiting
            ) {
                check(frames, process);
            }
        }
        crate::serial::write("FRAME ALIAS CHECK OK spaces=");
        crate::serial::decimal(SPACES.load(Ordering::Relaxed));
        crate::serial::write(" entries=");
        crate::serial::decimal(ENTRIES.load(Ordering::Relaxed));
        crate::serial::write(" kernel-frames=none\n");
        crate::serial::write("FRAME ALIAS COST tsc-cycles=");
        crate::serial::decimal(CYCLES.load(Ordering::Relaxed));
        crate::serial::write("\n");
    }
}

#[cfg(feature = "test-init")]
pub use checked::check_space;
pub use checked::{check, init, report};
