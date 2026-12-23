//! The kernel's own mappings: applies and checks `identity_plan`, and turns
//! on the CPU's supervisor protections.
//!
//! Invariant (the alias rule): no supervisor mapping is writable and
//! executable, and the only executable supervisor mappings are kernel text
//! and, during an application processor's start, the trampoline page
//! (`trampoline_page` states its lifetime and its limit). Text and
//! that page are never allocator frames, so no frame that is, was or can
//! become a user frame has a kernel-executable mapping; every such frame's
//! identity or direct-map alias is no-execute. Kernel read-only data is
//! read-only. Those aliases stay writable for data: the kernel reaches user
//! memory only through them (copies, image loading, zeroing).
//!
//! SMEP and SMAP are defence in depth on top: they act on the user bit of a
//! mapping, not on who owns the frame, so they do nothing for a supervisor
//! alias. They are enabled when CPUID reports them. The kernel never
//! dereferences a user virtual address, so it has no `stac`/`clac` window;
//! entry stubs clear a ring-3 AC (`clear_ac`, smp_epoch.S).

use absd_kernel::identity_plan::{self as plan, Entry, Image};
use absd_kernel::memory::{Frame, FrameAllocator, FrameState};
use core::arch::asm;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
/// Directory entries of the first GiB that need 4 KiB pages: the one with
/// low memory and the start of text, and at most one each for the end of
/// text and the end of read-only data.
const SPLIT_TABLES: usize = 3;

#[repr(C, align(4096))]
struct Tables([[u64; 512]; SPLIT_TABLES]);
static mut TABLES: Tables = Tables([[0; 512]; SPLIT_TABLES]);
/// The low page armed as the trampoline; zero when none is.
static TRAMPOLINE: AtomicU64 = AtomicU64::new(0);
/// One bit per initial APIC identifier whose CPU read CR0.WP back as set.
static WP_CPUS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Bit 0 SMEP, bit 1 SMAP: what the bootstrap processor enabled.
static ENABLED: AtomicU8 = AtomicU8::new(0);

fn image() -> Image {
    unsafe extern "C" {
        static __kernel_start: u8;
        static __text_end: u8;
        static __data_start: u8;
    }
    Image::new(
        core::ptr::addr_of!(__kernel_start) as u64,
        core::ptr::addr_of!(__text_end) as u64,
        core::ptr::addr_of!(__data_start) as u64,
    )
    .expect("kernel image bounds")
}

fn trampoline() -> Option<u64> {
    match TRAMPOLINE.load(Ordering::Acquire) {
        0 => None,
        page => Some(page),
    }
}

fn reload_root() {
    unsafe {
        asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags));
    }
}

/// Gives the first GiB its final permissions. Bootstrap processor, straight
/// after `protect_cpu` at the start of `kernel_main`: write protection is
/// already on (the tables written here are writable data), no frame is
/// allocated yet and no other CPU runs. Every entry keeps its
/// frame and only loses permissions, so the running kernel is undisturbed.
pub fn protect() {
    let image = image();
    let directory = crate::early_boot::directories() as *mut u64;
    let mut used = 0;
    for index in 0..512 {
        let base = index as u64 * plan::TWO_MIB;
        let entry = match image.entry(index) {
            Entry::Leaf(flags) => base | flags | plan::HUGE,
            Entry::Split => {
                assert!(used < SPLIT_TABLES, "kernel image needs more split tables");
                let table = unsafe { core::ptr::addr_of_mut!(TABLES.0[used]) } as *mut u64;
                used += 1;
                for page in 0..512u64 {
                    let address = base + page * plan::PAGE;
                    unsafe {
                        core::ptr::write_volatile(
                            table.add(page as usize),
                            address | image.page(address, None),
                        )
                    };
                }
                table as u64 | plan::PRESENT | plan::WRITABLE
            }
        };
        // Negative control (boot it; it must stop at KERNEL MAP UNSOUND): one
        // data leaf far from the image keeps the boot map's executable bit.
        // Negative control for the cache-bit refusal: PCD on that leaf.
        #[cfg(absd_mutant_identity_cache_bit)]
        let entry = if index == 100 { entry | 1 << 4 } else { entry };
        #[cfg(absd_mutant_identity_data_executable)]
        let entry = if index == 100 {
            entry & !plan::NO_EXECUTE
        } else {
            entry
        };
        unsafe { core::ptr::write_volatile(directory.add(index), entry) };
    }
    reload_root();
}

/// Turns on write protection for supervisor writes, and SMEP and SMAP when
/// CPUID reports them. Every CPU, before it can run user code.
pub fn protect_cpu() {
    crate::enable_write_protect();
    let leaf7 = if core::arch::x86_64::__cpuid(0).eax >= 7 {
        core::arch::x86_64::__cpuid_count(7, 0).ebx
    } else {
        0
    };
    let smep = leaf7 & (1 << 7) != 0;
    let smap = leaf7 & (1 << 20) != 0;
    unsafe {
        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nostack, preserves_flags));
        cr4 |= (u64::from(smep) << 20) | (u64::from(smap) << 21);
        asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
    }
    if crate::cpu::is_bootstrap_processor() {
        ENABLED.store(u8::from(smep) | (u8::from(smap) << 1), Ordering::Release);
    }
    // Read back: read-only means nothing at CPL 0 without CR0.WP.
    let cr0: u64;
    unsafe { asm!("mov {}, cr0", out(reg) cr0, options(nostack, preserves_flags)) };
    assert!(cr0 & (1 << 16) != 0, "CR0.WP did not take");
    let id = (core::arch::x86_64::__cpuid(1).ebx >> 24) as u64;
    WP_CPUS.fetch_or(1 << (id & 63), Ordering::AcqRel);
}

/// How many CPUs have confirmed CR0.WP (`protect_cpu` read it back).
pub fn write_protected_cpus() -> u32 {
    WP_CPUS.load(Ordering::Acquire).count_ones()
}

/// After every application processor of this boot has started: the
/// trampoline page is retired, so the only executable supervisor mappings
/// are kernel text again, and every CPU confirmed CR0.WP. Bootstrap
/// processor, holding the kernel lock.
pub fn after_ap_start(frames: &FrameAllocator) {
    use core::fmt::Write as _;
    assert!(
        trampoline().is_none(),
        "trampoline armed after the last start"
    );
    let summary = verify(frames);
    let cpus = write_protected_cpus();
    assert_eq!(cpus as usize, crate::cpu::count(), "a CPU without CR0.WP");
    let _ = writeln!(
        crate::serial::Serial,
        "KERNEL MAP AFTER AP START OK executable=text executable-pages={} trampoline=retired wp-cpus={cpus}",
        summary.executable_pages,
    );
}

/// The supervisor half of a user root: every present top-level entry that
/// is not the user region's leads to the kernel's own PDPT with the kernel
/// root's permissions, so the supervisor subtree under a user root is the
/// one `check` walks from the kernel's root, leaf for leaf. `Err` carries
/// the offending `(index, entry)`; a root with no such entry is refused.
pub fn check_user_root(root: u64) -> Result<(), (usize, u64)> {
    unsafe extern "C" {
        static boot_pml4: [u64; 512];
    }
    let read = |table: u64, index: usize| unsafe {
        core::ptr::read_volatile((table as *const u64).add(index))
    };
    let top = read(core::ptr::addr_of!(boot_pml4) as u64, 0);
    let mut supervisor = 0;
    for index in 0..512 {
        let entry = read(root, index);
        if entry & plan::PRESENT == 0 || entry & plan::USER != 0 {
            continue;
        }
        if entry & ADDRESS_MASK != top & ADDRESS_MASK
            || plan::permissions(entry) != plan::permissions(top)
        {
            return Err((index, entry));
        }
        supervisor += 1;
    }
    if supervisor == 0 {
        return Err((0, read(root, 0)));
    }
    Ok(())
}

pub fn smep() -> bool {
    ENABLED.load(Ordering::Acquire) & 1 != 0
}

pub fn smap() -> bool {
    ENABLED.load(Ordering::Acquire) & 2 != 0
}

/// Sets the one low page the application-processor trampoline occupies to
/// writable and no-execute (`executable` false: while the bootstrap
/// processor copies and patches it) or to read-only and executable (true:
/// before a start-up IPI). Never both. The bootstrap processor arms it; a
/// starting CPU has an empty TLB. After setting its PAT, the started CPU
/// retires the page before it can report online or failed, and the
/// bootstrap processor retires it again once it has that report, each
/// invalidating its own translation. The two writes are ordered by that
/// report, and no other CPU touches the page.
///
/// Limit: if the bootstrap processor abandons a start (a start-up timeout,
/// a panic in the start sequence, or a failure another CPU reports
/// meanwhile), it does not retire the page, because the starting CPU may
/// be executing it and cannot be shown to have stopped. The page can then
/// stay read-only and executable. What follows an abandoned start is only
/// terminal handling, on the bootstrap processor and on CPUs already
/// started, and possibly the late arrival of that CPU in `ap_kernel_main`,
/// which synchronizes PAT and retires the page before stopping or idling.
/// Normal boot does not
/// continue, no user code is dispatched, and the page is never armed or
/// used again. The page is reserved low memory, never an allocator frame,
/// never writable while executable, and every byte of it was written by
/// the installer (`ap::install_trampoline`).
pub fn trampoline_page(page: u64, executable: bool) {
    let image = image();
    assert!(page.is_multiple_of(plan::PAGE) && page < image.text().0 && page < plan::TWO_MIB);
    let directory = crate::early_boot::directories() as *const u64;
    let entry = unsafe { core::ptr::read_volatile(directory) };
    assert!(entry & plan::PRESENT != 0 && entry & plan::HUGE == 0);
    let table = (entry & ADDRESS_MASK) as *mut u64;
    let armed = executable.then_some(page);
    unsafe {
        core::ptr::write_volatile(
            table.add((page / plan::PAGE) as usize),
            page | image.page(page, armed),
        )
    };
    TRAMPOLINE.store(armed.unwrap_or(0), Ordering::Release);
    crate::invalidate_page(page);
    // A low-region kernel maps the same tables again at the alias.
    #[cfg(feature = "low-region")]
    crate::invalidate_page(page + absd_kernel::layout::KERNEL_ALIAS_BASE);
}

#[derive(Clone, Copy, Default)]
pub struct Summary {
    pub leaves: u64,
    pub executable_pages: u64,
    pub read_only_pages: u64,
}

/// Why the kernel's mappings break the alias rule.
#[derive(Clone, Copy, Debug)]
pub enum Unsound {
    /// A leaf or table entry `(address, entry)` with permissions the rule
    /// refuses: writable and executable, executable outside text, or user.
    Entry(u64, u64),
    /// An executable or read-only mapping of a frame the allocator owns or
    /// may hand out.
    AllocatorFrame(u64),
}

fn leaf(
    image: &Image,
    frames: &FrameAllocator,
    summary: &mut Summary,
    start: u64,
    bytes: u64,
    entry: u64,
) -> Result<(), Unsound> {
    let flags = plan::permissions(entry);
    // The frames this leaf names: the rule is about them, wherever the
    // leaf maps them.
    let physical = entry & ADDRESS_MASK & !(bytes - 1);
    // The identity GiB is ordinary write-back memory. The cache bits (PWT,
    // PCD, and PAT: bit 7 of a 4 KiB leaf, bit 12 of a larger one) select a
    // PAT entry, and the last one is write-combining; no leaf of the
    // identity map, split or not, may set any of them.
    let pat = if bytes == plan::PAGE { 1 << 7 } else { 1 << 12 };
    if start < plan::GIB && entry & (pat | 1 << 3 | 1 << 4) != 0 {
        return Err(Unsound::Entry(start, entry));
    }
    if !image.sound(start, physical, bytes, flags, trampoline()) {
        return Err(Unsound::Entry(start, entry));
    }
    let pages = bytes / plan::PAGE;
    summary.leaves += 1;
    if flags & plan::WRITABLE == 0 {
        // Executable or read-only: never a frame the allocator owns or may
        // hand out. Such a frame must not be executable, and the kernel
        // must be able to write it through its alias (copies, zeroing).
        for page in 0..pages {
            let address = physical + page * plan::PAGE;
            if !matches!(
                frames.state(Frame(address)),
                FrameState::Unavailable | FrameState::Untracked
            ) {
                return Err(Unsound::AllocatorFrame(address));
            }
        }
        if flags & plan::NO_EXECUTE == 0 {
            summary.executable_pages += pages;
        } else {
            summary.read_only_pages += pages;
        }
    }
    Ok(())
}

/// Walks every supervisor mapping reachable from the kernel's top-level
/// table (the identity map, the direct map of RAM, device windows and boot
/// information) and checks the alias rule on each leaf.
pub fn check(frames: &FrameAllocator) -> Result<Summary, Unsound> {
    unsafe extern "C" {
        static boot_pml4: [u64; 512];
    }
    let image = image();
    let mut summary = Summary::default();
    let table = |address: u64, index: usize| unsafe {
        core::ptr::read_volatile((address as *const u64).add(index))
    };
    // A table entry's permissions bind everything under it: a leaf is
    // writable only if every level is, and no-execute if any level is.
    let under = |parent: u64, child: u64| {
        let child = if parent & plan::WRITABLE == 0 {
            child & !plan::WRITABLE
        } else {
            child
        };
        child | (parent & plan::NO_EXECUTE)
    };
    let root = core::ptr::addr_of!(boot_pml4) as u64;
    let top = table(root, 0);
    if top & plan::PRESENT == 0 || top & plan::USER != 0 {
        return Err(Unsound::Entry(0, top));
    }
    let pdpt = top & ADDRESS_MASK;
    // Any other top-level entry of the kernel's root is the same table
    // again (the low-region alias), so its leaves are these leaves.
    for slot in 1..512 {
        let other = table(root, slot);
        if other & plan::PRESENT != 0
            && (other & ADDRESS_MASK != pdpt || plan::permissions(other) != plan::permissions(top))
        {
            return Err(Unsound::Entry((slot as u64) << 39, other));
        }
    }
    for gib in 0..512u64 {
        let entry = table(pdpt, gib as usize);
        if entry & plan::PRESENT == 0 {
            continue;
        }
        let entry = under(top, entry);
        let base = gib << 30;
        if entry & plan::USER != 0 {
            return Err(Unsound::Entry(base, entry));
        }
        if entry & plan::HUGE != 0 {
            leaf(&image, frames, &mut summary, base, plan::GIB, entry)?;
            continue;
        }
        for index in 0..512u64 {
            let entry2 = table(entry & ADDRESS_MASK, index as usize);
            if entry2 & plan::PRESENT == 0 {
                continue;
            }
            let entry2 = under(entry, entry2);
            let base2 = base + index * plan::TWO_MIB;
            if entry2 & plan::USER != 0 {
                return Err(Unsound::Entry(base2, entry2));
            }
            if entry2 & plan::HUGE != 0 {
                leaf(&image, frames, &mut summary, base2, plan::TWO_MIB, entry2)?;
                continue;
            }
            for page in 0..512u64 {
                let entry3 = table(entry2 & ADDRESS_MASK, page as usize);
                if entry3 & plan::PRESENT != 0 {
                    let address = base2 + page * plan::PAGE;
                    let entry3 = under(entry2, entry3);
                    leaf(&image, frames, &mut summary, address, plan::PAGE, entry3)?;
                }
            }
        }
    }
    Ok(summary)
}

/// Checks the rule against the allocator. A kernel whose own mappings
/// break the rule does not continue.
pub fn verify(frames: &FrameAllocator) -> Summary {
    match check(frames) {
        Ok(summary) => summary,
        Err(Unsound::Entry(address, entry)) => {
            panic!("KERNEL MAP UNSOUND entry address={address:#x} entry={entry:#x}")
        }
        Err(Unsound::AllocatorFrame(address)) => {
            panic!("KERNEL MAP UNSOUND allocator frame not writable data frame={address:#x}")
        }
    }
}

/// `verify`, and says what holds. Run as soon as the allocator and paging
/// work, before any boot mode branches away.
pub fn report(frames: &FrameAllocator) {
    use core::fmt::Write as _;
    let on = |enabled: bool| if enabled { "on" } else { "absent" };
    let summary = verify(frames);
    let (start, end) = image().text();
    let _ = writeln!(
        crate::serial::Serial,
        "KERNEL MAP OK writable-executable=none executable=text text={start:#x}..{end:#x} executable-pages={} read-only-pages={} leaves={} wp=on smep={} smap={}",
        summary.executable_pages,
        summary.read_only_pages,
        summary.leaves,
        on(smep()),
        on(smap()),
    );
}

#[cfg(feature = "test-init")]
core::arch::global_asm!(include_str!("kernel_map_probe.S"), options(att_syntax));

/// Negative and positive controls for the rule and for SMEP/SMAP, run once
/// at boot in a test-init kernel with interrupts off. Each forbidden access
/// must fault at the address it names with the error code of the protection
/// it tests; the kernel's own way of reaching user memory must keep working
/// under the user's root with SMAP on.
#[cfg(feature = "test-init")]
pub fn probe(frames: &mut FrameAllocator, kernel_pdpt: u64) {
    use absd_kernel::layout::USER_HEAP_BASE;
    use absd_kernel::memory::{FrameOwner, MAX_OWNER_ID};
    use absd_kernel::user_memory::{copy_from_user, copy_to_user};
    use core::fmt::Write as _;
    unsafe extern "C" {
        fn kernel_map_probe_read(address: u64, unused: u64);
        fn kernel_map_probe_write(address: u64, byte: u64);
        fn kernel_map_probe_execute(address: u64, unused: u64);
        static exception_stub_table: [u64; 32];
    }
    // Page-fault error codes: present, write, instruction fetch; never the
    // user bit, since every probe runs in ring 0.
    const READ: u64 = 0x01;
    const WRITE: u64 = 0x03;
    const FETCH: u64 = 0x11;
    #[derive(Clone, Copy, PartialEq)]
    enum Outcome {
        Completed,
        /// The fault the probe is for: at its address, for its cause.
        Refused,
        /// Some other fault.
        Other,
    }
    static mut DATA_RETURN: [u8; 16] = [0xc3; 16];
    let attempt = |access: unsafe extern "C" fn(u64, u64), address: u64, byte: u8, cause: u64| {
        crate::cpu::clear_page_fault_seen();
        unsafe { asm!("mov cr2, {}", in(reg) 0u64, options(nostack, preserves_flags)) };
        crate::cpu::arm_kernel_fault();
        unsafe { access(address, u64::from(byte)) };
        let seen = crate::cpu::page_fault_seen();
        crate::cpu::disarm_kernel_fault();
        if !seen {
            Outcome::Completed
        } else if crate::cpu::kernel_fault_cause() == (cause, address) {
            Outcome::Refused
        } else {
            Outcome::Other
        }
    };
    let word = |outcome: Outcome| match outcome {
        Outcome::Refused => "fault",
        Outcome::Completed => "NO-FAULT",
        Outcome::Other => "WRONG-FAULT",
    };
    let byte_at = |address: u64| unsafe { core::ptr::read_volatile(address as *const u8) };
    let (text, _) = image().text();
    let rodata = core::ptr::addr_of!(exception_stub_table) as u64;
    let data = core::ptr::addr_of!(DATA_RETURN) as u64;
    // Each store writes the byte already there, so one that is wrongly
    // permitted changes nothing before the probe reports it.
    let text_write = attempt(kernel_map_probe_write, text, byte_at(text), WRITE);
    let rodata_write = attempt(kernel_map_probe_write, rodata, byte_at(rodata), WRITE);
    let data_execute = attempt(kernel_map_probe_execute, data, 0, FETCH);
    // An allocator frame, as any user frame is: its kernel alias holds a
    // `ret`, and executing it must fault.
    let frame = frames.allocate(FrameOwner::Kernel).expect("probe frame");
    unsafe { crate::vm::fill_frame(frame, 0xc3) };
    let frame_execute = attempt(kernel_map_probe_execute, frame.start_address(), 0, FETCH);
    frames
        .free(frame, FrameOwner::Kernel)
        .expect("probe frame returns");
    // Controls: the same probes on permitted accesses complete.
    let control_read = attempt(kernel_map_probe_read, rodata, 0, READ);
    let control_write = attempt(kernel_map_probe_write, data, 0xc3, WRITE);
    let control_execute = attempt(kernel_map_probe_execute, text_return(), 0, FETCH);
    let controls = control_read == Outcome::Completed
        && control_write == Outcome::Completed
        && control_execute == Outcome::Completed;
    // A user address space with one writable page and one executable page
    // (a `ret`), loaded while the kernel touches both.
    let pid = MAX_OWNER_ID;
    let before = frames.allocated_frames();
    let mut space = unsafe { crate::vm::create(frames, pid, kernel_pdpt) }.expect("probe space");
    let user_data = USER_HEAP_BASE;
    let user_code = USER_HEAP_BASE + plan::PAGE;
    unsafe {
        crate::vm::map_user_page(frames, &mut space, pid, user_data, true, false)
            .expect("probe data");
        let backing = crate::vm::map_user_page(frames, &mut space, pid, user_code, false, true)
            .expect("probe code");
        crate::vm::fill_frame(Frame(backing), 0xc3);
    }
    let boot_root: u64;
    unsafe { asm!("mov {}, cr3", out(reg) boot_root, options(nostack, preserves_flags)) };
    unsafe { asm!("mov cr3, {}", in(reg) space.root, options(nostack, preserves_flags)) };
    // Under the user's root, with SMAP on: the kernel's own path to user
    // memory (software walk, then the supervisor alias) works, and the
    // same bytes by user address are refused.
    let mut round = [0u8; 8];
    let copied = unsafe { copy_to_user(&space, user_data + 5, b"absd-map") }.is_ok()
        && unsafe { copy_from_user(&space, user_data + 5, &mut round) }.is_ok()
        && &round == b"absd-map";
    // The mappings themselves permit all three accesses: with SMEP and
    // SMAP switched off in CR4 each completes. So a fault with them on is
    // theirs, not a missing permission in the fixture's own mapping.
    let cr4: u64;
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nostack, preserves_flags)) };
    const CR4_SMEP: u64 = 1 << 20;
    const CR4_SMAP: u64 = 1 << 21;
    let enabled = (cr4 & CR4_SMEP != 0) == smep() && (cr4 & CR4_SMAP != 0) == smap();
    unsafe {
        asm!("mov cr4, {}", in(reg) cr4 & !(CR4_SMEP | CR4_SMAP), options(nostack, preserves_flags))
    };
    let unprotected = attempt(kernel_map_probe_read, user_data + 5, 0, READ) == Outcome::Completed
        && attempt(kernel_map_probe_write, user_data + 5, b'a', WRITE) == Outcome::Completed
        && attempt(kernel_map_probe_execute, user_code, 0, FETCH) == Outcome::Completed;
    unsafe { asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags)) };
    let user_read = attempt(kernel_map_probe_read, user_data + 5, 0, READ);
    let user_write = attempt(kernel_map_probe_write, user_data + 5, b'a', WRITE);
    let user_execute = attempt(kernel_map_probe_execute, user_code, 0, FETCH);
    unsafe { asm!("mov cr3, {}", in(reg) boot_root, options(nostack, preserves_flags)) };
    // Not a process: its teardown is here, so its audit is too.
    crate::user_frames::check_space(frames, &space, pid);
    unsafe { crate::vm::destroy(frames, &mut space, pid) }.expect("probe space returns");
    let returned = frames.allocated_frames() == before;
    // With the protection on, exactly its fault; without it, the access
    // completes, as it did before this kernel.
    let expect = |enabled: bool, outcome: Outcome| match (enabled, outcome) {
        (true, Outcome::Refused) => "fault",
        (false, Outcome::Completed) => "absent",
        (true, Outcome::Completed) => "NO-FAULT",
        (false, Outcome::Refused) => "UNEXPECTED-FAULT",
        (_, Outcome::Other) => "WRONG-FAULT",
    };
    let agrees = |enabled: bool, outcome: Outcome| {
        outcome
            == if enabled {
                Outcome::Refused
            } else {
                Outcome::Completed
            }
    };
    let sound = text_write == Outcome::Refused
        && rodata_write == Outcome::Refused
        && data_execute == Outcome::Refused
        && frame_execute == Outcome::Refused
        && controls
        && copied
        && returned
        && enabled
        && unprotected
        && agrees(smap(), user_read)
        && agrees(smap(), user_write)
        && agrees(smep(), user_execute);
    let _ = writeln!(
        crate::serial::Serial,
        "KERNEL MAP PROBE {} text-write={} rodata-write={} data-execute={} frame-execute={} controls={} user-copy={} cr4={} unprotected={} smap-read={} smap-write={} smep-execute={} frames-returned={}",
        if sound { "OK" } else { "FAILED" },
        word(text_write),
        word(rodata_write),
        word(data_execute),
        word(frame_execute),
        if controls { "pass" } else { "FAULTED" },
        if copied { "ok" } else { "FAILED" },
        if enabled { "as-reported" } else { "DIFFERS" },
        if unprotected { "completes" } else { "FAULTED" },
        expect(smap(), user_read),
        expect(smap(), user_write),
        expect(smep(), user_execute),
        if returned { "yes" } else { "NO" },
    );
    crate::cpu::clear_page_fault_seen();
    if !sound {
        crate::exit_qemu(1);
    }
}

/// A `ret` in kernel text, for the execute control.
#[cfg(feature = "test-init")]
fn text_return() -> u64 {
    unsafe extern "C" {
        fn page_fault_recover();
    }
    page_fault_recover as *const () as u64
}
