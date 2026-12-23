//! Process runtime: spawn and load, context switching, sleeping and idling,
//! wait/reap, and fault disposition. Syscall handlers live in `syscalls`;
//! the end-of-boot evaluation in `suite`.
//!
//! Terminal cleanup always runs on the kernel entry stack with the boot page
//! tables active, so a process's own kernel stack and page tables are never
//! freed while in use. Only PID, parent, and outcome survive termination.

use crate::cpu;
use crate::serial;
#[path = "sched_rt.rs"]
mod rt_runtime;
#[path = "sched_session.rs"]
mod session;
#[path = "sched_staged.rs"]
pub(crate) mod staged;
use crate::suite::finish_process_suite;
use crate::syscalls::wake_readable_waiters;
use crate::syscalls::{release_object, retain_object, wake_console_readers, wake_nic_receivers};
use crate::vm;
pub(crate) use session::{begin_bound_end, progress_bound_ends};

pub(crate) use crate::arch_runtime::enter_kernel_context_and_reap;
use crate::arch_runtime::{assert_departed, enter_cpu_switch, resume_user_context, save_frame};
use absd_kernel::arch::ExecutionState;
use absd_kernel::elf::{self, ImageSource, PF_EXECUTE, PF_WRITE};
use absd_kernel::handle::{Object, RIGHT_READ, RIGHT_WRITE};
use absd_kernel::init_entry;
use absd_kernel::layout::{
    KERNEL_STACK_PAGES, USER_IMAGE_MAX, USER_IMAGE_MIN, USER_STACK_PAGES, USER_STACK_TOP,
};
use absd_kernel::memory::{Frame, FrameAllocator, FrameOwner, MAX_OWNER_ID, PAGE_SIZE};
use absd_kernel::object::{CellTable, PipeTable};
use absd_kernel::process::{
    AddressSpace, ClaimError, CreationRight, FpuState, KERNEL_PARENT, KernelCreator, MAX_PROCESSES,
    Process, ProcessState, ProcessTable, SpawnAbort, SpawnBinding, WaitKind, stack_growth_page,
};
use absd_kernel::syscall::{
    ERROR_AGAIN, ERROR_FAULT, ERROR_INVALID, ERROR_NO_CHILD, ERROR_NO_MEMORY, ERROR_NOT_FOUND,
    ERROR_PID_EXHAUSTED, ERROR_TIMEOUT, ERROR_TOO_MANY_HANDLES, MAX_SPAWN_HANDLES,
};
use absd_kernel::user_memory::{copy_from_user, copy_to_user};
use absd_kernel::user_program::{PROGRAMS, lookup, uses_multi_start};
#[cfg(feature = "test-init")]
pub(crate) use rt_runtime::arm_fixture as rt_arm_fixture;
pub(crate) use rt_runtime::{complete as rt_complete, flush as flush_rt_trace, make_runnable};

/// Init's machine handle: stop now, restart at the end of the boot, and
/// reset now without accounting.
const INIT_MACHINE_RIGHTS: u32 = (absd_kernel::syscall::MACHINE_RIGHT_STOP
    | absd_kernel::syscall::MACHINE_RIGHT_RESTART
    | absd_kernel::syscall::MACHINE_RIGHT_RECOVER) as u32;

/// `Process::program` for a child started by `spawn_image`.
pub(crate) const IMAGE_PROGRAM: usize = absd_kernel::program::IMAGE as usize;

pub(crate) const KERNEL_STACK_BYTES: u64 = KERNEL_STACK_PAGES as u64 * PAGE_SIZE;

/// Fresh kernel stacks are filled with this byte; the deepest overwritten
/// address at release time is the stack's high-water mark, and the lowest
/// page must never lose it (`absd_kernel::kernel_stack_guard`).
const KERNEL_STACK_CANARY: u8 = absd_kernel::kernel_stack_guard::CANARY;

/// Stops the machine if the process in `index` ever reached the red zone at
/// the bottom of its kernel stack. By then the stack may have run past its
/// base into another frame, so nothing from that process may reach user mode
/// or be reused. Called on syscall return, when the task leaves its CPU and
/// before its stack is released; never from deep in the stack it checks.
pub(crate) unsafe fn check_kernel_stack(index: usize, site: &str) {
    let (pid, base) = {
        let process = &unsafe { table() }.entries[index];
        (process.pid, process.task.kernel_stack_base)
    };
    unsafe { check_kernel_stack_at(pid, base, site) }
}

unsafe fn check_kernel_stack_at(pid: u64, base: u64, site: &str) {
    if base == 0 {
        return;
    }
    let zone = unsafe {
        core::slice::from_raw_parts(
            base as *const u8,
            absd_kernel::kernel_stack_guard::RED_ZONE_BYTES,
        )
    };
    if let Some(offset) = absd_kernel::kernel_stack_guard::breach(zone) {
        // The report is its own line, ahead of the panic path's output.
        serial::write("KERNEL STACK OVERFLOW pid=");
        serial::decimal(pid);
        serial::write(" site=");
        serial::write(site);
        serial::write(" red_zone_offset=");
        serial::decimal(offset as u64);
        serial::write(" stack_bytes=");
        serial::decimal(KERNEL_STACK_BYTES);
        serial::write("\n");
        panic!("kernel stack red zone breached");
    }
}

/// Qualification only (`kernel-stack-overflow-test`, test-init kernels):
/// PID 1's next syscall runs deliberately deep on its kernel stack, into the
/// red zone and no further, so the boot must end with the named report.
#[cfg(feature = "test-init")]
static mut KERNEL_STACK_OVERFLOW_TEST: bool = false;

#[cfg(feature = "test-init")]
pub fn arm_kernel_stack_overflow_test() {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(KERNEL_STACK_OVERFLOW_TEST), true) }
}

#[cfg(feature = "test-init")]
pub(crate) unsafe fn kernel_stack_overflow_fixture(index: usize) {
    use absd_kernel::kernel_stack_guard::{
        DIVE_LEVEL_BYTES, RED_ZONE_BYTES, breach, dive_floor, fnv1a,
    };
    let flag = core::ptr::addr_of_mut!(KERNEL_STACK_OVERFLOW_TEST);
    let (pid, base) = {
        let process = &unsafe { table() }.entries[index];
        (process.pid, process.task.kernel_stack_base)
    };
    if pid != 1 || base == 0 || !unsafe { core::ptr::read_volatile(flag) } {
        return;
    }
    unsafe { core::ptr::write_volatile(flag, false) };
    let floor = dive_floor(base);
    // The frame under the stack, usually this process's top user stack page.
    // It is read only where the boot identity map is known to cover it.
    let below = ((1 << 20) + PAGE_SIZE..=1 << 30)
        .contains(&base)
        .then(|| unsafe {
            core::slice::from_raw_parts((base - PAGE_SIZE) as *const u8, PAGE_SIZE as usize)
        });
    let before = below.map(fnv1a);
    let marker = 0u8;
    // The first level's frame must itself stay above the floor.
    let levels = if core::ptr::addr_of!(marker) as u64 > floor + 4 * DIVE_LEVEL_BYTES {
        unsafe { kernel_stack_dive(floor) }
    } else {
        0
    };
    let zone = unsafe { core::slice::from_raw_parts(base as *const u8, RED_ZONE_BYTES) };
    serial::write("KERNEL STACK OVERFLOW FIXTURE pid=1 levels=");
    serial::decimal(levels);
    serial::write(" level_bytes=");
    serial::decimal(DIVE_LEVEL_BYTES);
    serial::write(" lowest_offset=");
    match breach(zone) {
        Some(offset) => serial::decimal(offset as u64),
        None => serial::write("none"),
    }
    serial::write(match (before, below.map(fnv1a)) {
        (Some(before), Some(after)) if before == after => " below_base=unchanged\n",
        (Some(_), Some(_)) => " below_base=CHANGED\n",
        _ => " below_base=unobserved\n",
    });
}

#[cfg(feature = "test-init")]
unsafe extern "C" {
    /// Returns the number of levels entered. The caller's stack pointer must
    /// be more than one level above `floor`.
    fn kernel_stack_dive(floor: u64) -> u64;
}

// The fixture's recursion is assembly so that its frame is a fact, not a
// compiler's choice. Each level costs exactly DIVE_LEVEL_BYTES: the return
// address and a DIVE_FRAME_BYTES frame whose lowest quadword it writes. A
// level calls the next only if the next level's whole extent stays at or
// above `floor` (%rdi), so nothing is written below `floor`, and the deepest
// level's write is less than one level above it.
#[cfg(feature = "test-init")]
core::arch::global_asm!(
    ".global kernel_stack_dive",
    ".type kernel_stack_dive, @function",
    "kernel_stack_dive:",
    "    subq ${frame}, %rsp",
    "    movabsq $0x5a5a5a5a5a5a5a5a, %rax",
    "    movq %rax, (%rsp)",
    "    xorl %eax, %eax",
    "    leaq -{level}(%rsp), %rcx",
    "    cmpq %rdi, %rcx",
    "    jb 2f",
    "    call kernel_stack_dive",
    "2:",
    "    incq %rax",
    "    addq ${frame}, %rsp",
    "    ret",
    ".size kernel_stack_dive, . - kernel_stack_dive",
    frame = const absd_kernel::kernel_stack_guard::DIVE_FRAME_BYTES,
    level = const absd_kernel::kernel_stack_guard::DIVE_LEVEL_BYTES,
    options(att_syntax)
);

pub static mut PROCESSES: ProcessTable = ProcessTable::new();

/// Kernel-global cell objects, reference counted by process handles.
static mut CELLS: CellTable = CellTable::new();

/// Kernel-global pipes, reference counted by process handles.
static mut PIPES: PipeTable = PipeTable::new();

/// Final validation policy. PID 1 is always userspace init; its startup word
/// selects the suite or the child program appropriate to this mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootMode {
    Suite,
    #[cfg(feature = "test-init")]
    RtTest,
    #[cfg(feature = "test-init")]
    RtClass,
    Shell,
    /// Init runs `fuzz`: the kernel must survive random syscalls and reclaim.
    #[cfg(feature = "test-init")]
    Fuzz,
    /// Init launches the opt-in embedded multi-start workload through pipes.
    External,
    /// External-style workload plus the block device; `stop` is permitted.
    Durable,
    /// Init runs the kernel's NIC qualification program with the NIC.
    NetProbe,
    /// Init runs the hostile-userspace qualification battery; the kernel
    /// must contain every case and reclaim (docs/HOSTILE-USERSPACE.md).
    #[cfg(feature = "test-init")]
    Hostile,
    /// Controlled kernel-only AP ownership and stop-fence qualification.
    #[cfg(feature = "test-init")]
    SmpLifecycle,
    /// Stop a BSP spawner after Created child/handle installation.
    #[cfg(feature = "test-init")]
    SmpCreatedStop,
    /// Init runs the FPU/MXCSR state-isolation qualification
    /// (docs/HOSTILE-USERSPACE.md).
    #[cfg(feature = "test-init")]
    FpuTest,
}

static mut BOOT_MODE: BootMode = BootMode::Suite;
// #188 C1: the handoff-negative mutant is qualification-only; the
// departure assertion it exercises stays in every profile.
#[cfg(any(feature = "test-init", feature = "smp-user-test"))]
static mut HANDOFF_NEGATIVE: bool = false;

#[cfg(any(feature = "test-init", feature = "smp-user-test"))]
pub fn arm_handoff_negative() {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(HANDOFF_NEGATIVE), true) }
}

#[cfg(any(feature = "test-init", feature = "smp-user-test"))]
fn take_handoff_negative() -> bool {
    unsafe {
        let flag = core::ptr::addr_of_mut!(HANDOFF_NEGATIVE);
        let value = core::ptr::read_volatile(flag);
        core::ptr::write_volatile(flag, false);
        value
    }
}

pub fn set_boot_mode(mode: BootMode) {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(BOOT_MODE), mode);
    }
}

pub(crate) fn boot_mode() -> BootMode {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(BOOT_MODE)) }
}

#[derive(Default)]
pub struct RuntimeStats {
    pub preempts: u64,
    /// Timer preemptions from one fpu-mxcsr task directly to another: the
    /// fpu-test isolation tasks never block, so each crossed a timer switch.
    #[cfg(feature = "test-init")]
    pub fpu_peer_preempts: u64,
    pub writes: u64,
    pub unknown_refusals: u64,
    pub pointer_refusals: u64,
    pub handle_refusals: u64,
    pub wait_refusals: u64,
    pub spawns: u64,
    pub spawn_refusals: u64,
    pub exits: u64,
    pub faults: u64,
    pub kills: u64,
    pub reaps: u64,
    pub maps: u64,
    pub unmaps: u64,
    pub map_refusals: u64,
    pub transitions: u64,
    pub stale_transitions: u64,
    pub cell_refusals: u64,
    pub cell_waits: u64,
    pub cell_wakeups: u64,
    pub pipe_reads: u64,
    pub pipe_writes: u64,
    pub pipe_waits: u64,
    pub pipe_wakeups: u64,
    pub pipe_refusals: u64,
    pub sleeps: u64,
    pub timeouts: u64,
    pub idle_entries: u64,
    pub console_reads: u64,
    pub console_waits: u64,
    pub stack_grows: u64,
    /// Faults with crash-record capture off versus on (#231); counts only.
    pub crash_capture: absd_kernel::process::CrashCapture,
    /// Independent terminal-derived growth audit; private normal-suite state.
    pub stack_growth_audit: crate::stack_growth_audit::StackGrowthAudit,
    pub init_status: Option<i32>,
    pub frame_baseline: usize,
    #[cfg(target_arch = "x86_64")]
    retained_dma_frames: usize,
    /// Deepest kernel-stack use observed across every released process.
    pub kernel_stack_peak: u64,
}

#[cfg(target_arch = "x86_64")]
impl RuntimeStats {
    pub(crate) fn reclamation_frame_target(&self) -> usize {
        self.frame_baseline + self.retained_dma_frames
    }
}

pub static mut STATS: RuntimeStats = RuntimeStats {
    preempts: 0,
    #[cfg(feature = "test-init")]
    fpu_peer_preempts: 0,
    writes: 0,
    unknown_refusals: 0,
    pointer_refusals: 0,
    handle_refusals: 0,
    wait_refusals: 0,
    spawns: 0,
    spawn_refusals: 0,
    exits: 0,
    faults: 0,
    kills: 0,
    reaps: 0,
    maps: 0,
    unmaps: 0,
    map_refusals: 0,
    transitions: 0,
    stale_transitions: 0,
    cell_refusals: 0,
    cell_waits: 0,
    cell_wakeups: 0,
    pipe_reads: 0,
    pipe_writes: 0,
    pipe_waits: 0,
    pipe_wakeups: 0,
    pipe_refusals: 0,
    sleeps: 0,
    timeouts: 0,
    idle_entries: 0,
    console_reads: 0,
    console_waits: 0,
    stack_grows: 0,
    crash_capture: absd_kernel::process::CrashCapture::ZERO,
    stack_growth_audit: crate::stack_growth_audit::StackGrowthAudit::EMPTY,
    init_status: None,
    frame_baseline: 0,
    #[cfg(target_arch = "x86_64")]
    retained_dma_frames: 0,
    kernel_stack_peak: 0,
};

/// Physical address of the boot PDPT shared by every address space.
static mut KERNEL_PDPT: u64 = 0;

pub(crate) unsafe fn table() -> &'static mut ProcessTable {
    crate::kernel_lock::assert_current_owner();
    unsafe { &mut *core::ptr::addr_of_mut!(PROCESSES) }
}

pub(crate) unsafe fn cells() -> &'static mut CellTable {
    crate::kernel_lock::assert_current_owner();
    unsafe { &mut *core::ptr::addr_of_mut!(CELLS) }
}

pub(crate) unsafe fn pipes() -> &'static mut PipeTable {
    crate::kernel_lock::assert_current_owner();
    unsafe { &mut *core::ptr::addr_of_mut!(PIPES) }
}

/// Central end-of-boot reclamation check for every reference-counted object
/// table. New object kinds must join this one boundary.
pub(crate) unsafe fn object_tables_empty() -> bool {
    unsafe {
        let escrow_empty = crate::syscalls::fsd_escrow_empty();
        cells().live() == 0 && pipes().live() == 0 && escrow_empty
    }
}

pub(crate) unsafe fn stats() -> &'static mut RuntimeStats {
    crate::kernel_lock::assert_current_owner();
    unsafe { &mut *core::ptr::addr_of_mut!(STATS) }
}

/// Credits a successful post-init allocation that the driver retains
/// through shutdown. The boot baseline continues to anchor peak accounting.
#[cfg(target_arch = "x86_64")]
pub(crate) fn account_retained_dma_frames(count: usize) {
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    // The keyboard pump enters with no live borrow of runtime statistics.
    unsafe { stats().retained_dma_frames += count };
}

fn next_runnable(current: usize) -> Option<usize> {
    if crate::modern_smp::enabled() {
        crate::modern_smp::select(current, cpu::id(), true)
    } else if crate::smp_user::enabled() {
        crate::smp_user::next_runnable(current, cpu::id())
    } else {
        unsafe { table() }.next_runnable_after(current)
    }
}

/// Records the boot page-table roots and the frame-accounting baseline
/// against which reclamation is judged.
pub unsafe fn init() {
    unsafe {
        KERNEL_PDPT = crate::arch_runtime::kernel_table();
        stats().frame_baseline = vm::frames().allocated_frames();
    }
}
pub(crate) unsafe fn spawn_startup_actor(creator: &KernelCreator) -> u64 {
    unsafe { spawn_startup_actor_role(creator, 31) }
}
pub(crate) unsafe fn spawn_startup_actor_role(creator: &KernelCreator, role: u64) -> u64 {
    assert!(crate::smp_startup::active());
    crate::kernel_lock::assert_held(0);
    assert!(
        role == 31
            || (crate::smp_app_pressure::startup_mode() && crate::smp_app_pressure::role(role))
    );
    assert_eq!(cpu::current(), cpu::NO_TASK);
    assert!((1..cpu::count()).all(|c| crate::smp_user::calls_on(c) == 0));
    let pid = unsafe {
        spawn_with_arg(
            absd_kernel::program::SMP_USER as usize,
            creator.child_right(),
            role,
            init_entry::RootGrants::Withheld,
        )
    }
    .unwrap();
    let slot = unsafe { table() }.slot_of(pid).unwrap();
    unsafe { table() }.retire_keyboard_process(pid);
    // AP is parked until its command is published; no runnable consumer can
    // observe the actor before these qualification-only restrictions finish.
    loop {
        let closed = {
            let table = unsafe { table() };
            table.entries[slot].handles.take_any()
        };
        let Some(handle) = closed else { break };
        unsafe { release_object(handle.object, handle.rights) };
    }
    let p = &mut unsafe { table() }.entries[slot];
    p.may_spawn = false;
    p.task.context.set_argument(init_entry::MACHINE, 0);
    pid
}

/// Proves the bounded failure model of `spawn`: with a frame quota one
/// frame larger each time, a load fails at every allocation it makes (page
/// tables, image pages, stack pages, kernel stack) until it finally
/// succeeds. Every failure must return `NoMemory` and leave the
/// allocated-frame count and process table exactly as they were; the one
/// success is ended and must reclaim to baseline too. Runs before the first
/// real spawn.
#[cfg(feature = "spawn-exhaustion-probe")]
pub unsafe fn exhaustion_test(creator: &KernelCreator, program: usize) -> bool {
    let stack_audit_before = unsafe { stats().stack_growth_audit };
    let frames = unsafe { vm::frames() };
    let baseline = frames.allocated_frames();
    // Enough for every image page plus page tables and stacks: the bound
    // follows the program instead of assuming a small image.
    let image_pages = PROGRAMS[program].bytes.len().div_ceil(4096);
    let bound = image_pages + 64;
    let mut shortfall = 0;
    let ok = loop {
        frames.set_quota(Some(baseline + shortfall));
        // A construction probe, not init: the kernel's root grants stay
        // with the objects they name. The probe that fits is torn down
        // below, and a released maintenance-target handle would otherwise
        // retire the target before init exists (bob, 2026-11-09, case A).
        // The boot probe deliberately abandons one construction per quota.
        // Preserve its receipts on serial and in the ring. Its actual failure
        // and the single completion summary remain on the framebuffer.
        PROBING_QUOTA.store(true, core::sync::atomic::Ordering::Relaxed);
        let result = unsafe { spawn_probe(creator, program) };
        PROBING_QUOTA.store(false, core::sync::atomic::Ordering::Relaxed);
        let table = unsafe { table() };
        match result {
            Err(SpawnError::NoMemory)
                if frames.allocated_frames() == baseline && table.occupied_count() == 0 =>
            {
                shortfall += 1;
                if shortfall > bound {
                    serial::write("SPAWN EXHAUSTION FAILED: never succeeded\n");
                    break false;
                }
            }
            Ok(pid) => {
                // The load that fit is ended like a killed child.
                let Some(index) = table.slot_of(pid) else {
                    break false;
                };
                table.entries[index].state = ProcessState::Killed;
                unsafe { terminate(index) };
                // Leave no trace: the real first process must still be PID 1
                // and its status must not be confused with this one's.
                table.rewind_newest_pid(pid);
                unsafe {
                    let stats = stats();
                    stats.init_status = None;
                    stats.spawns -= 1;
                    stats.reaps -= 1;
                    // The construction probe never ran userspace. Its
                    // terminal row is diagnostic, not a real suite process.
                    stats.stack_growth_audit = stack_audit_before;
                }
                let reclaimed =
                    frames.allocated_frames() == baseline && table.occupied_count() == 0;
                if !reclaimed {
                    serial::write("SPAWN EXHAUSTION FAILED: success not reclaimed\n");
                }
                serial::write("SPAWN EXHAUSTION frames_per_process=");
                serial::decimal(shortfall as u64);
                serial::write("\n");
                break reclaimed;
            }
            _ => {
                serial::write("SPAWN EXHAUSTION FAILED at quota +");
                serial::decimal(shortfall as u64);
                serial::write("\n");
                break false;
            }
        }
    };
    frames.set_quota(None);
    ok
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpawnError {
    UnknownProgram,
    NoSlot,
    ProcessLimit,
    BindingRefused,
    PidExhausted,
    NoHandles,
    NoMemory,
    BadImage,
}

impl SpawnError {
    pub(crate) const fn code(self) -> i64 {
        match self {
            Self::UnknownProgram => ERROR_NOT_FOUND,
            Self::NoSlot | Self::ProcessLimit => ERROR_AGAIN,
            Self::BindingRefused => ERROR_INVALID,
            Self::PidExhausted => ERROR_PID_EXHAUSTED,
            Self::NoHandles => ERROR_TOO_MANY_HANDLES,
            Self::NoMemory => ERROR_NO_MEMORY,
            Self::BadImage => ERROR_INVALID,
        }
    }
}

/// Creates a runnable process from an embedded program image, building it
/// in place in its table slot. Every frame the loader touched is returned
/// and the slot released if any step fails. The aarch64 kernel starts init
/// through it; x86_64 passes init its boot mode (`spawn_with`) and probes
/// construction through `spawn_probe`.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub unsafe fn spawn(
    program: usize,
    right: CreationRight,
    root: init_entry::RootGrants,
) -> Result<u64, SpawnError> {
    unsafe { spawn_with_arg(program, right, 0, root) }
}

/// Creates and atomically activates a legacy-entry program with an explicit
/// startup argument. The kernel uses this to start init with its boot mode;
/// userspace spawn reaches the same build-then-activate boundary.
pub unsafe fn spawn_with_arg(
    program: usize,
    right: CreationRight,
    arg: u64,
    root: init_entry::RootGrants,
) -> Result<u64, SpawnError> {
    let pid = unsafe { spawn_with(program, right, None, arg, root, SpawnBinding::Inherit)? };
    unsafe { activate_spawn(pid) };
    Ok(pid)
}

pub use absd_kernel::handle::Transfer;

/// `spawn` plus the child's entry arguments: an optional duplicated handle
/// (`RSI`, or zero) and one argument word (`RDX`). The reference a
/// transferred cell handle carries is taken before the child can run.
pub unsafe fn spawn_with(
    program: usize,
    right: CreationRight,
    transfer: Option<Transfer>,
    arg: u64,
    root: init_entry::RootGrants,
    binding: SpawnBinding,
) -> Result<u64, SpawnError> {
    let one = [transfer.unwrap_or(Transfer::EMPTY)];
    let transfers = if transfer.is_some() { &one[..] } else { &[] };
    unsafe { spawn_transferred(program, right, transfers, arg, false, root, binding) }
}

/// Creates a child with an ordered, explicitly copy-only set of handles.
/// The child starts with `RSI` pointing to its ordered handle-value vector
/// near the top of its own stack and `RDX` holding the vector length.
pub unsafe fn spawn_many_copy(
    program: usize,
    right: CreationRight,
    transfers: &[Transfer],
    root: init_entry::RootGrants,
    binding: SpawnBinding,
) -> Result<u64, SpawnError> {
    if transfers.len() > MAX_SPAWN_HANDLES {
        return Err(SpawnError::NoHandles);
    }
    unsafe { spawn_transferred(program, right, transfers, 0, true, root, binding) }
}

#[cfg(feature = "frame-admission-v0")]
pub unsafe fn spawn_many_copy_reserved(
    program: usize,
    right: CreationRight,
    transfers: &[Transfer],
    total: usize,
    root: init_entry::RootGrants,
    binding: SpawnBinding,
) -> Result<u64, SpawnError> {
    let image = lookup(program).ok_or(SpawnError::UnknownProgram)?;
    if !uses_multi_start(program) {
        return Err(SpawnError::BadImage);
    }
    let parsed = elf::parse(image.bytes).map_err(|_| SpawnError::BadImage)?;
    let minimum =
        absd_kernel::frame_admission::construction_frames(&parsed).ok_or(SpawnError::BadImage)?;
    if total < minimum {
        return Err(SpawnError::BadImage);
    }
    unsafe {
        spawn_from_budget(
            program,
            image.bytes,
            right,
            transfers,
            0,
            true,
            Some(total),
            root,
            binding,
        )
    }
}

/// An image in the calling process's memory (`spawn_image`). The caller
/// has already checked that the whole range is mapped user memory; the
/// loader copies from it through the parent's page tables, a header or
/// one page at a time, so the image is never resident in kernel memory.
pub struct UserImage {
    pub space: AddressSpace,
    pub address: u64,
    pub length: usize,
}

impl ImageSource for UserImage {
    fn len(&self) -> usize {
        self.length
    }
    fn read(&self, offset: usize, out: &mut [u8]) -> Result<(), elf::ElfError> {
        if out.is_empty() {
            return Ok(());
        }
        if offset
            .checked_add(out.len())
            .is_none_or(|end| end > self.length)
        {
            return Err(elf::ElfError::HeaderTooSmall);
        }
        unsafe { copy_from_user(&self.space, self.address + offset as u64, out) }
            .map_err(|_| elf::ElfError::Unreadable)
    }
}

/// Creates a multi-start child from an image in the parent's memory, with
/// the same ordered handle copies as `spawn_many_copy`. The child is
/// recorded with the program index `IMAGE`.
pub unsafe fn spawn_image(
    image: &UserImage,
    right: CreationRight,
    transfers: &[Transfer],
    root: init_entry::RootGrants,
    binding: SpawnBinding,
) -> Result<u64, SpawnError> {
    if transfers.len() > MAX_SPAWN_HANDLES {
        return Err(SpawnError::NoHandles);
    }
    unsafe {
        spawn_from(
            IMAGE_PROGRAM,
            image,
            right,
            transfers,
            0,
            true,
            root,
            binding,
        )
    }
}

/// Experimental image admission shares the normal loader and teardown.
#[cfg(feature = "frame-reservation-experiment")]
pub unsafe fn spawn_image_reserved(
    image: &UserImage,
    right: CreationRight,
    transfers: &[Transfer],
    total: usize,
    root: init_entry::RootGrants,
    binding: SpawnBinding,
) -> Result<u64, SpawnError> {
    if transfers.len() > MAX_SPAWN_HANDLES {
        return Err(SpawnError::NoHandles);
    }
    unsafe {
        spawn_from_budget(
            IMAGE_PROGRAM,
            image,
            right,
            transfers,
            0,
            true,
            Some(total),
            root,
            binding,
        )
    }
}

unsafe fn spawn_transferred(
    program: usize,
    right: CreationRight,
    transfers: &[Transfer],
    arg: u64,
    vector_start: bool,
    root: init_entry::RootGrants,
    binding: SpawnBinding,
) -> Result<u64, SpawnError> {
    let Some(image) = lookup(program) else {
        return Err(SpawnError::UnknownProgram);
    };
    if uses_multi_start(program) != vector_start {
        return Err(SpawnError::BadImage);
    }
    unsafe {
        spawn_from(
            program,
            image.bytes,
            right,
            transfers,
            arg,
            vector_start,
            root,
            binding,
        )
    }
}

#[cfg(feature = "frame-reservation-experiment")]
pub unsafe fn spawn_reserved(
    program: usize,
    right: CreationRight,
    total: usize,
    transfer: Option<Transfer>,
    root: init_entry::RootGrants,
    binding: SpawnBinding,
) -> Result<u64, SpawnError> {
    let image = lookup(program).ok_or(SpawnError::UnknownProgram)?;
    let one = [transfer.unwrap_or(Transfer::EMPTY)];
    let transfers = if transfer.is_some() { &one[..] } else { &[] };
    unsafe {
        spawn_from_budget(
            program,
            image.bytes,
            right,
            transfers,
            0,
            uses_multi_start(program),
            Some(total),
            root,
            binding,
        )
    }
}

/// The kernel's own construction probe (`exhaustion_test`): built and
/// activated exactly as init is (`spawn_with_arg`, so the probe that fits
/// is a published, counted spawn the test can end like a killed child), and
/// torn down before init exists, so it receives none of the root grants.
/// Round 9's probe built through `spawn_from_budget` alone and skipped
/// activation; the test's spawn accounting then underflowed and the boot
/// ended before init (test host, 2026-11-09, importer boot).
#[cfg(feature = "spawn-exhaustion-probe")]
unsafe fn spawn_probe(creator: &KernelCreator, program: usize) -> Result<u64, SpawnError> {
    unsafe {
        spawn_with_arg(
            program,
            creator.child_right(),
            0,
            init_entry::RootGrants::Withheld,
        )
    }
}

// Keep this frame out of `staged::begin_inner`: the two together exceed the
// limit of `check-kernel-stack-frames`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
unsafe fn spawn_from<S: ImageSource + ?Sized>(
    program: usize,
    image: &S,
    right: CreationRight,
    transfers: &[Transfer],
    arg: u64,
    vector_start: bool,
    root: init_entry::RootGrants,
    binding: SpawnBinding,
) -> Result<u64, SpawnError> {
    unsafe {
        spawn_from_budget(
            program,
            image,
            right,
            transfers,
            arg,
            vector_start,
            None,
            root,
            binding,
        )
    }
}

// The budget and the root-grant choice are both facts of the spawn site.
#[allow(clippy::too_many_arguments)]
#[rustfmt::skip] unsafe fn spawn_from_budget<S: ImageSource + ?Sized>(
    program: usize,
    image: &S,
    right: CreationRight,
    transfers: &[Transfer],
    arg: u64,
    vector_start: bool,
    budget: Option<usize>,
    root_grants: init_entry::RootGrants,
    binding: SpawnBinding,
) -> Result<u64, SpawnError> {
    #[cfg(not(feature = "frame-admission-core"))]
    let _ = budget;
    let parent = right.parent();
    let table = unsafe { table() };
    // PID 0 is the kernel's single root grant to init. Every userspace child
    // derives its default console authority from console handles the parent
    // actually holds; parentage alone never mints console rights.
    let default_console_rights =
        absd_kernel::spawn_startup::default_console_rights(table, parent, root_grants);
    let parent_incarnation = table
        .slot_of(parent)
        .map_or(0, |index| table.entries[index].incarnation);
    let index = match table.claim_created(right, program, MAX_OWNER_ID as u64, binding) {
        Ok(index) => index,
        Err(ClaimError::Full) => {
            unsafe {
                stats().spawn_refusals += 1;
            }
            return Err(SpawnError::NoSlot);
        }
        Err(ClaimError::PidExhausted) => {
            unsafe {
                stats().spawn_refusals += 1;
            }
            return Err(SpawnError::PidExhausted);
        }
        Err(ClaimError::ProcessLimit) => {
            unsafe { stats().spawn_refusals += 1 };
            return Err(SpawnError::ProcessLimit);
        }
        Err(ClaimError::AccountReset | ClaimError::ParentClosing) => {
            unsafe { stats().spawn_refusals += 1 };
            return Err(SpawnError::BindingRefused);
        }
    };
    if crate::smp_app_pressure::bsp_mode() {
        crate::smp_app_pressure::bsp_occupied(
            table
                .entries
                .iter()
                .filter(|p| p.state != ProcessState::Empty)
                .count(),
        );
    }
    let process = &mut table.entries[index];
    let pid = process.pid;
    // Every caller that reaches here holds the spawn right, so the child
    // starts with it; the spawn syscalls clear it when asked.
    process.may_spawn = true;
    let frames = unsafe { vm::frames() }; #[cfg(feature = "builder-class-heap")] let budget = crate::builder_heap::construction_budget(budget, parent, program);
    #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::claim(frames, index, process);
    #[cfg(feature = "frame-admission-core")]
    if let Some(total) = budget
        && frames.admit(pid as u32, total).is_err()
    {
        #[cfg(feature = "builder-class-heap")] crate::builder_heap::construction_refused(frames, pid, parent, budget, "admit");
        #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::close(frames, process, None);
        table.refuse_construction(index, |child| write_spawn_aborted(child, frames.frames_owned_by(pid as u32), SpawnAbort::Abandoned));
        return Err(SpawnError::NoMemory);
    }
    if let Err(error) = unsafe { load_process(frames, process, image, default_console_rights) } {
        absd_kernel::spawn_transition::refuse(&mut KernelAbort(SpawnAbort::Abandoned), pid);
        #[cfg(feature = "builder-class-heap")] crate::builder_heap::construction_refused(frames, pid, parent, budget, "construct");
        return Err(error);
    }
    // The kernel's root grants to init, placed in its entry registers by
    // `init_entry` (the slots are named and bounded there): the block device
    // in a durable boot when one was probed (children only ever receive it as
    // a copied handle; a device not selected writable at boot is granted
    // read-only); the maintenance target, which belongs to init and never to
    // shell descendants, separate from the ordinary block handle and always
    // read-only; the NIC, probed only in a `net` boot, which init hands to
    // exactly one child at a time; and in every boot the machine object, the
    // authority to stop, restart or recover the machine, which reaches
    // another process only as a handle init chose to copy.
    // A root-parent process receives them only when its spawn site said
    // so, which is init's start alone (`init_entry::RootGrants`).
    let root = init_entry::eligible(parent, root_grants);
    let mut grants = init_entry::Grants::default();
    let block_rights =
        if root && boot_mode() == BootMode::Durable && crate::block::writable() {
            RIGHT_READ | RIGHT_WRITE
        } else {
            RIGHT_READ
        };
    if root
        && boot_mode() == BootMode::Durable
        && crate::block::sector_count().is_some()
        && let Ok(handle) = process.handles.insert(Object::Block(crate::block::ram_id()), block_rights)
    {
        grants.block = Some(handle);
    }
    if root
        && boot_mode() == BootMode::Durable
        && let Some(id) = crate::block::maintenance_id()
        && let Ok(handle) = process.handles.insert(Object::Block(id), RIGHT_READ)
    {
        grants.maintenance = Some(handle);
    }
    if root
        && matches!(boot_mode(), BootMode::Durable | BootMode::NetProbe)
        && crate::nic_device::present()
        && let Ok(handle) = process
            .handles
            .insert(Object::Nic, RIGHT_READ | RIGHT_WRITE)
    {
        grants.nic = Some(handle);
    }
    if root
        && let Ok(handle) = process.handles.insert(Object::Machine, INIT_MACHINE_RIGHTS)
    {
        grants.machine = Some(handle);
    }
    init_entry::place(&mut process.task.context, grants);
    let mut issued = [0u64; MAX_SPAWN_HANDLES];
    if absd_kernel::spawn_startup::install(process, transfers, &mut issued[..transfers.len()]).is_err() {
        absd_kernel::spawn_transition::refuse(&mut KernelAbort(SpawnAbort::Abandoned), pid);
        return Err(SpawnError::NoHandles);
    }
    if vector_start && !transfers.is_empty() {
        let byte_count = transfers.len() * core::mem::size_of::<u64>();
        let address = USER_STACK_TOP - byte_count as u64;
        let mut bytes = [0u8; MAX_SPAWN_HANDLES * core::mem::size_of::<u64>()];
        for (index, handle) in issued[..transfers.len()].iter().enumerate() {
            let offset = index * core::mem::size_of::<u64>();
            bytes[offset..offset + core::mem::size_of::<u64>()]
                .copy_from_slice(&handle.to_le_bytes());
        }
        if unsafe { copy_to_user(&process.address_space, address, &bytes[..byte_count]) }.is_err() {
            for &handle in &issued[..transfers.len()] {
                let _ = process.handles.close(handle);
            }
            absd_kernel::spawn_transition::refuse(&mut KernelAbort(SpawnAbort::Abandoned), pid);
            return Err(SpawnError::BadImage);
        }
        // Keep the startup vector above the initial stack pointer so the
        // entry stub's call cannot overwrite it.
        process.task.context.set_stack(address & !0xf);
        process.task.context.set_argument(1, address);
        process.task.context.set_argument(2, transfers.len() as u64);
    } else if vector_start {
        process.task.context.set_argument(1, 0);
        process.task.context.set_argument(2, 0);
    } else {
        process.task.context.set_argument(2, arg);
    }
    for (transfer, effective_handle) in transfers.iter().zip(issued.iter()) {
        if transfer.source_handle != 0 {
            let (object_kind, generation) = absd_kernel::authority_trace::object_identity(transfer.object);
            let retained = absd_kernel::authority_trace::delegation(
                absd_kernel::authority_trace::make_delegation(
                    parent,
                    process.parent,
                    process.pid,
                    transfer.source_handle,
                    *effective_handle,
                    object_kind,
                    generation,
                    transfer.rights,
                    transfer.rights,
                ),
                absd_kernel::authority_trace::Incarnations {
                    subject: parent_incarnation,
                    related: process.incarnation,
                },
                crate::syscalls::boot_identity().unwrap_or([0; 16]),
                now(),
            );
            if retained {
                process.handles.mark_traced(*effective_handle);
            }
        }
        unsafe { retain_object(transfer.object, transfer.rights) };
    }
    if !vector_start
        && let Some((index, _)) = transfers
            .iter()
            .enumerate()
            .find(|(_, transfer)| !transfer.as_console)
    {
        process.task.context.set_argument(1, issued[index]);
    }
    // #185: a console-shell boot's shell holds exactly one console handle.
    // Checked from the child's actual table before it can run; anything
    // more ends the boot instead of starting a privileged console.
    if boot_mode() == BootMode::Shell && program == absd_kernel::program::SHELL as usize {
        if !process.handles.holds_only_console() {
            serial::write("SHELL AUTHORITY REFUSED handles=");
            serial::decimal(process.handles.live_count() as u64);
            serial::write("\n");
            crate::exit_qemu(1);
        }
        serial::write("SHELL AUTHORITY handles=1 kinds=console\n");
    }
    #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::checkpoint(frames, process);
    Ok(pid)
}

/// Publishes a completely built child to the scheduler. Syscall callers do
/// this only after the parent's process handle has been installed.
#[rustfmt::skip] pub unsafe fn activate_spawn(pid: u64) {
    // K3: the shared sequence commits SPAWN OK and its SPAWN BINDING before
    // the child becomes runnable (host-tested in spawn_transition).
    let index = absd_kernel::spawn_transition::publish(&mut KernelSpawn, pid);
    let table = unsafe { table() };
    let process = &mut table.entries[index];
    #[cfg(feature = "test-init")]
    rt_runtime::configure(index, process, process.task.context.argument(2));
    crate::modern_smp::register(
        index,
        process,
        crate::smp_user::initial_placement(index, process),
    );
    crate::smp_app_scale::activated(index, process);
    crate::modern_smp::publish(process);
    crate::modern_smp::mutate_publication(process);
    unsafe { stats().spawns += 1 }; #[cfg(feature = "builder-class-heap")] crate::builder_heap::published(index, pid, process.parent, process.program);
    crate::smp_user::notify_runnable();
}

/// The kernel's effects for the shared spawn transitions.
struct KernelSpawn;

impl absd_kernel::spawn_transition::PublishEffects for KernelSpawn {
    fn table(&mut self) -> &mut ProcessTable {
        unsafe { table() }
    }

    fn prepare(&mut self, index: usize) {
        let process = unsafe { &mut table().entries[index] };
        assert_eq!(
            process.region_owner,
            Some(process.identity()),
            "publication without incarnation-bound regions"
        );
        assert!(
            !process.region_plan.regions().is_empty(),
            "publication without region declarations"
        );
        #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))]
        crate::region_measurement::checkpoint(unsafe { vm::frames() }, process);
        crate::smp_user::prepare_process(index, process);
        #[cfg(target_arch = "x86_64")]
        crate::smp_operator::publish(index, process);
    }

    /// `SPAWN OK`, then its `SPAWN BINDING` right after it, before any other
    /// record of the pid and before the child can run.
    fn spawn_ok(&mut self, index: usize) {
        let process = unsafe { &table().entries[index] };
        serial::write(
            absd_kernel::kernel_record::spawn_ok(
                process.pid,
                process.parent,
                program_name(process.program),
            )
            .as_str(),
        );
        serial::log_only(
            absd_kernel::kernel_record::spawn_binding(process.identity(), process.bound_root())
                .as_str(),
        );
    }
}

/// The catalog name of a program index, or `image` for a process started
/// from an image in its parent's memory.
pub(crate) fn program_name(program: usize) -> &'static str {
    PROGRAMS.get(program).map_or("image", |entry| entry.name)
}

/// #231: the only writer of `SPAWN ABORTED`, a never-published child's one
/// end record. Same form as `SPAWN OK`; the retirement continuation (reason
/// bound-end) and `abort_spawn` (drained/abandoned) are its two callers, and
/// `spawn_abort_reason` keeps them exclusive. Like `BOUND END TERMINAL`, it is
/// written only after the child's handles and frames are returned.
pub(crate) unsafe fn record_spawn_aborted(index: usize, reason: absd_kernel::process::SpawnAbort) {
    assert!(
        unsafe { table() }.parent_published(index),
        "SPAWN ABORTED before its parent's SPAWN OK"
    );
    let process = unsafe { &table().entries[index] };
    let owned = unsafe { vm::frames() }.frames_owned_by(process.pid as u32);
    write_spawn_aborted(process, owned, reason);
}

// Only the BSP runs the quota self-test, before any real user process.
static PROBING_QUOTA: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The one serial writer behind `record_spawn_aborted` and the construction
/// refusals (`ProcessTable::refuse_construction`); `owned` is the frame count
/// the caller's allocator reports for this pid.
fn write_spawn_aborted(process: &Process, owned: usize, reason: absd_kernel::process::SpawnAbort) {
    assert_eq!(
        process.handles.live_count(),
        0,
        "SPAWN ABORTED with live handles"
    );
    assert_eq!(owned, 0, "SPAWN ABORTED with owned frames");
    let record = absd_kernel::kernel_record::spawn_aborted(
        process.pid,
        process.parent,
        program_name(process.program),
        reason,
    );
    if PROBING_QUOTA.load(core::sync::atomic::Ordering::Relaxed) {
        serial::record_only(|| serial::write(record.as_str()));
    } else {
        serial::write(record.as_str());
    }
    serial::log_only(
        absd_kernel::kernel_record::spawn_binding(process.identity(), process.bound_root())
            .as_str(),
    );
}

/// `abort_spawn`'s effects, carrying the reason its record names.
struct KernelAbort(absd_kernel::process::SpawnAbort);

impl absd_kernel::spawn_transition::AbortEffects for KernelAbort {
    fn table(&mut self) -> &mut ProcessTable {
        unsafe { table() }
    }

    fn reason(&self) -> absd_kernel::process::SpawnAbort {
        self.0
    }

    fn fence(&mut self, index: usize) {
        unsafe { crate::syscalls::fence_fsd_process(index) };
    }

    fn release_handle(&mut self, index: usize, value: u64, handle: absd_kernel::handle::Handle) {
        unsafe { end_trace_edge(index, value, handle) };
        unsafe { release_object(handle.object, handle.rights) };
    }

    fn release_resources(&mut self, index: usize) -> bool {
        unsafe { release_resources(vm::frames(), table(), index) }
    }

    fn refuse_construction(&mut self, index: usize) {
        let table = unsafe { table() };
        let frames = unsafe { vm::frames() };
        let pid = table.entries[index].pid;
        let reason = self.0;
        table.refuse_construction(index, |child| {
            write_spawn_aborted(child, frames.frames_owned_by(pid as u32), reason)
        });
    }

    fn spawn_aborted(&mut self, index: usize) {
        unsafe { record_spawn_aborted(index, self.0) };
    }

    fn after_unclaim(&mut self) {
        unsafe { crate::syscalls::retire_fsd_accounts() };
    }
}

/// Abandons a fully built but unpublished child. Object references are
/// released one at a time, then all frames and the table claim are returned.
pub unsafe fn abort_spawn(pid: u64, reason: absd_kernel::process::SpawnAbort) {
    // The shared sequence fences the Created root's authority while its stamp
    // is present, releases every handle and frame, records, then unclaims.
    absd_kernel::spawn_transition::abort(&mut KernelAbort(reason), pid);
}

#[cfg(feature = "memory-object-experiment")]
unsafe fn retry_deferred_spawn_abort(current: usize) {
    let table = unsafe { table() };
    let pid = table.entries[current].pid;
    let reason = table.entries[current]
        .runtime_abort
        .expect("deferred spawn abort without its reason");
    absd_kernel::spawn_transition::retry_deferred_abort(&mut KernelAbort(reason), pid);
}

/// Closes the authority-trace edge, if still open, for one handle drained
/// from the ending incarnation in `index` (docs/OPERATOR-OBSERVATIONS.md,
/// "Authority event and summary records"). The entry still holds its PID
/// and incarnation here: both drains run before the slot is given back.
unsafe fn end_trace_edge(index: usize, value: u64, drained: absd_kernel::handle::Handle) {
    let table = unsafe { table() };
    let process = &table.entries[index];
    absd_kernel::authority_trace::end_edge(
        process.pid,
        process.incarnation,
        process.parent,
        value,
        drained,
        crate::syscalls::boot_identity().unwrap_or([0; 16]),
        now(),
    );
}

/// Staged ownership may race its already-sealed kernel retirement. Every
/// other present state still reaches abort_spawn's strict Created check.
pub(crate) unsafe fn discard_unpublished(pid: u64) {
    if let Some(reason) = unsafe { table() }.spawn_abort_reason(pid) {
        unsafe { abort_spawn(pid, reason) };
    }
}

/// Fills a `Created` entry: address space, image, stacks, and initial
/// context. On error the entry keeps whatever it allocated so the caller can
/// release it.
unsafe fn load_process<S: ImageSource + ?Sized>(
    frames: &mut FrameAllocator,
    process: &mut Process,
    bytes: &S,
    console_rights: u32,
) -> Result<(), SpawnError> {
    let owner = process.pid as u32;
    let image = elf::parse_source(bytes).map_err(|_| SpawnError::BadImage)?;
    #[cfg(feature = "frame-admission-core")]
    let reserved = frames.reservation(owner).is_some();
    #[cfg(not(feature = "frame-admission-core"))]
    let reserved = false;
    let heap_end = absd_kernel::frame_geometry::heap_search_end(reserved);
    #[cfg(feature = "builder-class-heap")]
    let heap_end =
        crate::builder_heap::construction_window_end(process.parent, process.program, heap_end);
    let regions = absd_kernel::regions::RegionPlan::native(&image, heap_end)
        .map_err(|_| SpawnError::BadImage)?;
    if !process.bind_regions(process.identity(), regions) {
        return Err(SpawnError::BadImage);
    }
    process.address_space =
        unsafe { vm::create(frames, owner, KERNEL_PDPT) }.ok_or(SpawnError::NoMemory)?;
    unsafe { populate(frames, process, &image, bytes)? };
    // When present, slot 0 is the default console and its opaque value reaches
    // the program in RDI. A process with no inherited console receives zero.
    process.task.context.set_argument(
        0,
        if console_rights == 0 {
            0
        } else {
            process
                .handles
                .insert(Object::Console, console_rights)
                .map_err(|_| SpawnError::BadImage)?
        },
    );
    Ok(())
}

#[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
unsafe fn refuse_declared(index: usize, error: SpawnError) -> SpawnError {
    let pid = unsafe { table() }.entries[index].pid;
    absd_kernel::spawn_transition::refuse(&mut KernelAbort(SpawnAbort::Abandoned), pid);
    error
}

#[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
pub(crate) unsafe fn construct_declared(
    right: CreationRight,
    declaration: &absd_kernel::declared_image::Declaration,
    reservation: absd_kernel::declared_image::Reservation,
    foreign: absd_kernel::foreign::ForeignState,
) -> Result<u64, SpawnError> {
    let begin = declaration.begin();
    let stack = declaration
        .plan()
        .regions()
        .iter()
        .find(|region| {
            region.kind() == absd_kernel::regions::Kind::Stack
                && (region.initial_start()..region.end()).contains(&begin.stack_pointer)
        })
        .ok_or(SpawnError::BadImage)?;
    let table = unsafe { table() };
    let index = match table.claim_created(
        right,
        IMAGE_PROGRAM,
        MAX_OWNER_ID as u64,
        SpawnBinding::Inherit,
    ) {
        Ok(index) => index,
        Err(ClaimError::Full) => return Err(SpawnError::NoSlot),
        Err(ClaimError::PidExhausted) => return Err(SpawnError::PidExhausted),
        Err(ClaimError::ProcessLimit) => return Err(SpawnError::ProcessLimit),
        Err(ClaimError::AccountReset | ClaimError::ParentClosing) => {
            return Err(SpawnError::BindingRefused);
        }
    };
    let process = &mut table.entries[index];
    let pid = process.pid;
    process.may_spawn = false;
    let frames = unsafe { vm::frames() };
    #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))]
    crate::region_measurement::claim(frames, index, process);
    #[cfg(feature = "frame-admission-core")]
    if reservation.admit(frames, pid as u32).is_err() {
        return Err(unsafe { refuse_declared(index, SpawnError::NoMemory) });
    }
    #[cfg(not(feature = "frame-admission-core"))]
    let _ = reservation;
    if !process.bind_regions(process.identity(), *declaration.plan()) {
        return Err(unsafe { refuse_declared(index, SpawnError::BadImage) });
    }
    // A low-base declaration gets a split root: its regions hang from PML4
    // entry 0 of a root that does not map the kernel there. An ordinary
    // declaration keeps the shared-kernel root. The plan decides, and vm
    // refuses any page outside the root's own region.
    #[cfg(feature = "low-region")]
    let created = if declaration.plan().low() {
        if crate::smp_user::enabled() {
            // Application processors have no split-root entry path.
            return Err(unsafe { refuse_declared(index, SpawnError::BadImage) });
        }
        unsafe { vm::create_low(frames, pid as u32, KERNEL_PDPT) }
    } else {
        unsafe { vm::create(frames, pid as u32, KERNEL_PDPT) }
    };
    #[cfg(not(feature = "low-region"))]
    let created = unsafe { vm::create(frames, pid as u32, KERNEL_PDPT) };
    process.address_space = match created {
        Some(space) => space,
        None => return Err(unsafe { refuse_declared(index, SpawnError::NoMemory) }),
    };
    for region in declaration.plan().regions() {
        let mut page = region.initial_start();
        while page < region.end() {
            if !process.region_allows(
                process.identity(),
                page,
                region.permissions().writable(),
                region.permissions().executable(),
            ) {
                return Err(unsafe { refuse_declared(index, SpawnError::BadImage) });
            }
            let mapped = unsafe {
                vm::map_user_page(
                    frames,
                    &mut process.address_space,
                    pid as u32,
                    page,
                    region.permissions().writable(),
                    region.permissions().executable(),
                )
            };
            match mapped {
                Ok(_) => {}
                Err(vm::MapError::NoMemory) => {
                    return Err(unsafe { refuse_declared(index, SpawnError::NoMemory) });
                }
                Err(_) => return Err(unsafe { refuse_declared(index, SpawnError::BadImage) }),
            }
            page += PAGE_SIZE;
        }
    }
    let kernel_stack =
        match frames.allocate_contiguous(KERNEL_STACK_PAGES, FrameOwner::KernelStack(pid as u32)) {
            Some(stack) => stack,
            None => return Err(unsafe { refuse_declared(index, SpawnError::NoMemory) }),
        };
    for page in 0..KERNEL_STACK_PAGES {
        unsafe {
            vm::fill_frame(
                Frame(kernel_stack.start_address() + page as u64 * PAGE_SIZE),
                KERNEL_STACK_CANARY,
            );
        }
    }
    let task = &mut process.task;
    task.tid = pid;
    task.fpu = FpuState::INITIAL;
    crate::arch_runtime::fresh_fpu(task);
    task.kernel_stack_base = kernel_stack.start_address();
    task.kernel_stack_top = kernel_stack.start_address() + KERNEL_STACK_BYTES;
    task.user_stack_top = stack.end();
    task.user_stack_bottom = stack.start();
    task.context = crate::arch_runtime::initial_context(begin.entry, begin.stack_pointer);
    task.context_valid = true;
    task.thread_pointer = begin.initial_thread_pointer;
    process.foreign = foreign;
    #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))]
    crate::region_measurement::checkpoint(frames, process);
    Ok(pid)
}

unsafe fn populate<S: ImageSource + ?Sized>(
    frames: &mut FrameAllocator,
    process: &mut Process,
    image: &elf::Image,
    bytes: &S,
) -> Result<(), SpawnError> {
    let owner = process.pid as u32;
    for segment in &image.segments[..image.segment_count] {
        let end = segment
            .virtual_address
            .checked_add(segment.memory_size as u64)
            .ok_or(SpawnError::BadImage)?;
        if segment.virtual_address < USER_IMAGE_MIN || end > USER_IMAGE_MAX {
            return Err(SpawnError::BadImage);
        }
        let start = segment.virtual_address & !(PAGE_SIZE - 1);
        let end = (end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let mut page = start;
        while page < end {
            let writable = segment.flags & PF_WRITE != 0;
            let executable = segment.flags & PF_EXECUTE != 0;
            if !process.region_allows(process.identity(), page, writable, executable) {
                return Err(SpawnError::BadImage);
            }
            let mapped = unsafe {
                vm::map_user_page(
                    frames,
                    &mut process.address_space,
                    owner,
                    page,
                    writable,
                    executable,
                )
            };
            match mapped {
                Ok(_) => {}
                Err(vm::MapError::NoMemory) => return Err(SpawnError::NoMemory),
                // Overlapping or misplaced segments are the image's fault.
                Err(_) => return Err(SpawnError::BadImage),
            }
            page += PAGE_SIZE;
        }
    }
    unsafe { copy_image_chunk(&process.address_space, image, 0, bytes)? };
    let user_stack_bottom = USER_STACK_TOP - USER_STACK_PAGES as u64 * PAGE_SIZE;
    for page in 0..USER_STACK_PAGES {
        if !process.region_allows(
            process.identity(),
            user_stack_bottom + page as u64 * PAGE_SIZE,
            true,
            false,
        ) {
            return Err(SpawnError::BadImage);
        }
        let mapped = unsafe {
            vm::map_user_page(
                frames,
                &mut process.address_space,
                owner,
                user_stack_bottom + page as u64 * PAGE_SIZE,
                true,
                false,
            )
        };
        if mapped.is_err() {
            return Err(SpawnError::NoMemory);
        }
    }
    let kernel_stack = frames
        .allocate_contiguous(KERNEL_STACK_PAGES, FrameOwner::KernelStack(owner))
        .ok_or(SpawnError::NoMemory)?;
    for page in 0..KERNEL_STACK_PAGES {
        unsafe {
            vm::fill_frame(
                Frame(kernel_stack.start_address() + page as u64 * PAGE_SIZE),
                KERNEL_STACK_CANARY,
            );
        }
    }
    let task = &mut process.task;
    task.tid = process.pid;
    task.fpu = FpuState::INITIAL;
    crate::arch_runtime::fresh_fpu(task);
    task.kernel_stack_base = kernel_stack.start_address();
    task.kernel_stack_top = kernel_stack.start_address() + KERNEL_STACK_BYTES;
    task.user_stack_top = USER_STACK_TOP;
    task.user_stack_bottom = user_stack_bottom;
    task.stack_growable = true;
    task.context = crate::arch_runtime::initial_context(image.entry, USER_STACK_TOP);
    task.context_valid = true;
    crate::arch_runtime::sync_executable(&process.address_space, image);
    Ok(())
}

/// Shared by ordinary and staged loading: translate once per destination
/// page and read directly into its frame through the kernel identity map.
unsafe fn copy_image_chunk<S: ImageSource + ?Sized>(
    space: &AddressSpace,
    image: &elf::Image,
    file_offset: usize,
    source: &S,
) -> Result<(), SpawnError> {
    absd_kernel::staged_spawn::copy_chunk(
        image,
        file_offset,
        source.len(),
        |offset, address, take| {
            let physical = unsafe { vm::translate(space, address) }.ok_or(SpawnError::BadImage)?;
            let destination = unsafe { core::slice::from_raw_parts_mut(physical as *mut u8, take) };
            source
                .read(offset, destination)
                .map_err(|_| SpawnError::BadImage)
        },
    )
}

#[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
pub(crate) unsafe fn copy_declared_chunk(
    space: &AddressSpace,
    address: u64,
    source: &UserImage,
) -> Result<(), SpawnError> {
    let mut offset = 0usize;
    while offset < source.length {
        let destination_address = address
            .checked_add(offset as u64)
            .ok_or(SpawnError::BadImage)?;
        let physical =
            unsafe { vm::translate(space, destination_address) }.ok_or(SpawnError::BadImage)?;
        let take = (PAGE_SIZE as usize - (destination_address as usize & (PAGE_SIZE as usize - 1)))
            .min(source.length - offset);
        let destination = unsafe { core::slice::from_raw_parts_mut(physical as *mut u8, take) };
        source
            .read(offset, destination)
            .map_err(|_| SpawnError::BadImage)?;
        offset += take;
    }
    Ok(())
}

/// Returns every frame a process owns: its address space and kernel stack.
/// Must not run while that process's CR3 or kernel stack is active.
#[rustfmt::skip] unsafe fn release_resources(frames: &mut FrameAllocator, table: &mut ProcessTable, current: usize) -> bool {
    #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] let mut observed_stack_used = None;
    // Each entry or keyboard borrow ends before the memory hook reuses the
    // one table borrow; all construction failures and terminal paths retire
    // before reclaiming.
    let pid = table.entries[current].pid;
    #[cfg(feature = "memory-object-experiment")]
    let runtime_exit_retry = table.entries[current].runtime_exit_pending;
    #[cfg(not(feature = "memory-object-experiment"))]
    let runtime_exit_retry = false;
    if !runtime_exit_retry && let Some(keyboard) = &mut table.keyboard { keyboard.process_exit(pid); }
    #[cfg(feature = "udev-experiment")]
    if !runtime_exit_retry { crate::syscalls::udev::process_exit(pid as u32); }
    #[cfg(feature = "memory-object-experiment")]
    if !unsafe { crate::syscalls::memory_object::process_exit(frames, table, current) } {
        table.entries[current].defer_runtime_exit();
        return true;
    }
    let process = &mut table.entries[current];
    #[cfg(feature = "frame-admission-v0")]
    {
        process.may_admit_frames = false;
        unsafe { crate::syscalls::retire_frame_bootstrap(process.pid) };
    }

    assert!(
        process.cpu_owner.is_none(),
        "reclaim while CPU owns address space"
    );
    assert!(
        !matches!(
            process.stop,
            absd_kernel::process::StopState::Requested | absd_kernel::process::StopState::Observed
        ),
        "reclaim before stop departure"
    );
    crate::smp_app_pressure::check_terminal_frames(process, frames);
    #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::before_reclaim(frames, process);
    #[cfg(all(feature = "entry-ac-check", feature = "low-region", target_arch = "x86_64"))] if vm::low_base(&process.address_space) { crate::entry_ac::report_low_root(); }
    #[cfg(target_arch = "x86_64")] crate::user_frames::check(frames, process); // Before the fixture's entry is restored: the checker sees what the process ran with.
    crate::smp_user::restore_fixture_page(process);
    #[cfg(target_arch = "x86_64")]
    if !process.is_retiring() {
        crate::smp_operator::terminal(process);
    }
    rt_runtime::remove(process);
    let owner = process.pid as u32; #[cfg(feature = "builder-class-heap")] crate::builder_heap::released(frames, owner, if process.task.kernel_stack_base != 0 { unsafe { kernel_stack_used(process.task.kernel_stack_base) } } else { 0 });
    if let Err(error) = unsafe { vm::destroy(frames, &mut process.address_space, owner) } {
        panic!(
            "address-space teardown for pid {} failed: {error:?}",
            process.pid
        );
    } #[cfg(feature = "udev-experiment")] crate::syscalls::udev::address_space_gone(owner); // On the brace's line to keep the addition to one line; the default build's line table is not preserved (the cfg lines above already shift it).
    if process.task.kernel_stack_base != 0 {
        unsafe { check_kernel_stack_at(process.pid, process.task.kernel_stack_base, "exit") };
        let used = unsafe { kernel_stack_used(process.task.kernel_stack_base) };
        #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] { observed_stack_used = Some(used); }
        let stats = unsafe { stats() };
        stats.kernel_stack_peak = stats.kernel_stack_peak.max(used);
        for page in 0..KERNEL_STACK_PAGES {
            let frame = Frame(process.task.kernel_stack_base + page as u64 * PAGE_SIZE);
            if let Err(error) = frames.free(frame, FrameOwner::KernelStack(owner)) {
                panic!(
                    "kernel-stack release for pid {} failed: {error:?}",
                    process.pid
                );
            }
        }
        process.task.kernel_stack_base = 0;
        process.task.kernel_stack_top = 0;
    }
    #[cfg(feature = "e24-init-census")]
    if frames.census().pid == owner && frames.reservation(owner).is_some() {
        crate::syscalls::census_line(frames, Some("RETIRE"));
    }
    #[cfg(feature = "frame-admission-core")]
    frames
        .retire_reservation(owner)
        .expect("reservation retired before frames returned");
    let remaining = frames.check_reclaimed(owner);
    if remaining != 0 {
        panic!(
            "pid {} still owns {remaining} frames after release",
            process.pid
        );
    }
    // Frames and reservations are retired before removing their declaration
    // owner. The process record itself remains until ordinary record custody
    // releases it; neither an old PID nor a retained stage can reuse this plan.
    #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::close(frames, process, observed_stack_used);
    process.region_owner = None;
    process.region_plan = absd_kernel::regions::RegionPlan::EMPTY;
    false
}

/// Bytes of a kernel stack that were ever written, judged by the lowest
/// address whose canary is gone. The stack is not in use when this runs.
unsafe fn kernel_stack_used(base: u64) -> u64 {
    let bytes = base as *const u8;
    for offset in 0..KERNEL_STACK_BYTES {
        if unsafe { core::ptr::read_volatile(bytes.add(offset as usize)) } != KERNEL_STACK_CANARY {
            return KERNEL_STACK_BYTES - offset;
        }
    }
    0
}

/// Runs the first runnable process. Never returns.
pub unsafe fn start() -> ! {
    absd_kernel::kernel_log::clock_ready();
    crate::syscalls::initialize_civil_time();
    serial::write("KLOG userspace handoff retained early message\n");
    unsafe {
        prepare_runnable();
        let Some(index) = next_runnable(MAX_PROCESSES - 1) else {
            finish_process_suite();
        };
        resume_process(index, 0)
    }
}

unsafe fn resume_process(index: usize, previous_pid: u64) -> ! {
    // Every ordinary and RT user return passes this entry.  The controlled
    // AP has its own CPL0-only descriptor set and may never touch BSP state.
    if !cpu::is_bootstrap_processor() && !crate::smp_user::enabled() {
        cpu::refuse_application_processor();
    }
    unsafe {
        if crate::smp_user::enabled() {
            crate::smp_user::assert_selection(index);
        }
        let table = table();
        cpu::set_current(index);
        let claim = table.entries[index].claim_cpu(cpu::id());
        #[cfg(target_arch = "x86_64")]
        table.entries[index].cpu_time.dispatch(now());
        crate::modern_smp::claimed(index, claim, &table.entries[index]);
        crate::smp_bench::dispatch();
        crate::smp_timer::reset_quantum();
        rt_runtime::dispatch(&mut table.entries[index], previous_pid);
        let process = &table.entries[index];
        // Negative control: resume with the outgoing CPU scratch image.
        #[cfg(not(absd_mutant_skip_fpu_restore))]
        if !crate::smp_fpu::skip_restore(process) {
            core::ptr::write_volatile(cpu::user_fpu(), process.task.fpu);
        }
        crate::smp_fpu::restore_negative(process);
        crate::smp_nway::restore_negative(index, process);
        crate::smp_timer::restore_negative();
        // The saved thread pointer is x86 FS base; no ARM64 call can set one.
        #[cfg(target_arch = "x86_64")]
        cpu::restore_thread_pointer(process.task.thread_pointer);
        crate::set_kernel_stack(process.task.kernel_stack_top);
        resume_user_context(
            process.task.context.as_ptr(),
            process.address_space.root,
            process.task.kernel_stack_top,
        )
    }
}

/// A controlled AP command invokes the actual ordinary/RT user-return
/// boundary with an invalid slot. The CPU identity guard must refuse before
/// any table access; this does not enter ring 3.
#[cfg(any(feature = "test-init", feature = "smp-user-test"))]
pub fn ap_resume_guard_negative() -> ! {
    assert!(!cpu::is_bootstrap_processor());
    unsafe { resume_process(usize::MAX, 0) }
}

/// Captures the interrupted register frame and the FXSAVE image the entry
/// stub stored before any Rust code could touch XMM state.
/// Save the task-owned trap frame, but keep the task non-runnable while this
/// CPU still uses its stack, CR3 and TSS.rsp0. Assembly then abandons every
/// task-stack call frame and enters `commit_cpu_switch` on CPU-owned storage.
pub(crate) unsafe fn switch_from_frame(frame: *mut u64, preempted: bool) -> ! {
    unsafe {
        let table = table();
        let current = cpu::current();
        save_frame(&mut table.entries[current], frame);
        crate::smp_fpu::saved(current, &table.entries[current], preempted);
        crate::smp_nway::saved(current, &table.entries[current], preempted);
        crate::smp_app_pressure::saved(current, &table.entries[current], preempted);
        crate::smp_app_scale::saved(current, &table.entries[current], preempted);
        crate::smp_user::blocked_frame(&table.entries[current]);
        rt_runtime::outgoing(&mut table.entries[current], preempted);
        if preempted
            && cpu::id() == 0
            && table.entries[current].class.rt().is_none()
            && table.entries[current].program == absd_kernel::program::RT_PROBE as usize
        {
            for process in &mut table.entries {
                if process.is_live()
                    && let Some(rt) = process.class.rt_mut()
                {
                    rt.normal_ticks += 1;
                }
            }
        }
        crate::smp_user::block_gap();
        cpu::set_pending_preempt(preempted);
        #[cfg(any(feature = "test-init", feature = "smp-user-test"))]
        if take_handoff_negative() {
            assert_departed(current);
        }
        enter_cpu_switch()
    }
}

/// This runs only after assembly has left the outgoing task's stack, CR3 and
/// TSS.rsp0. No outgoing trap-frame pointer crosses the handoff boundary.
#[unsafe(no_mangle)]
pub extern "C" fn commit_cpu_switch() -> ! {
    crate::debug_assert_interrupts_disabled();
    unsafe {
        let current = cpu::current();
        assert_departed(current);
        // Off the task's stack: a syscall that blocked or was preempted
        // never reached the syscall-return check.
        check_kernel_stack(current, "switch");
        let claim = table().entries[current]
            .cpu_owner
            .expect("switch without CPU owner");
        assert_eq!(claim.cpu, cpu::id());
        crate::smp_user::departure(current, claim);
        #[cfg(feature = "memory-object-experiment")]
        crate::syscalls::memory_object::cpu_departure(current);
        #[cfg(target_arch = "x86_64")]
        table().entries[current].cpu_time.depart(now());
        table().entries[current].depart_cpu(claim);
        crate::modern_smp::departed(current, claim);
        cpu::set_current(cpu::NO_TASK);
        let preempted = cpu::take_pending_preempt();
        if preempted {
            crate::smp_bench::preempt();
        }
        let previous_pid = table().entries[current].pid;
        if table().entries[current].stop == absd_kernel::process::StopState::Departed {
            finish_departed_stop(current, claim);
        }
        {
            let table = table();
            if table.entries[current].state == ProcessState::Running {
                table.entries[current].state = ProcessState::Runnable;
            }
            crate::modern_smp::publish(&table.entries[current]);
        }
        // Device progress and readable wakes reacquire the global table.
        #[cfg(target_arch = "x86_64")]
        if cpu::is_bootstrap_processor() {
            crate::contain::poll();
            crate::hda::service();
        }
        prepare_runnable();
        let Some(next) = next_runnable(current) else {
            idle_loop();
        };
        let table = table();
        if preempted && next != current {
            crate::smp_timer::switched(previous_pid, table.entries[next].pid);
            stats().preempts += 1;
            #[cfg(feature = "test-init")]
            {
                let fpu = absd_kernel::program::FPU_MXCSR as usize;
                if table.entries[current].program == fpu && table.entries[next].program == fpu {
                    stats().fpu_peer_preempts += 1;
                }
            }
            if stats().preempts <= 8 {
                serial::write("USER PREEMPT pid=");
                serial::decimal(previous_pid);
                serial::write(" -> pid=");
                serial::decimal(table.entries[next].pid);
                serial::write("\n");
            }
        }
        resume_process(next, previous_pid)
    }
}

/// Check hardware ownership at the publication/reclamation boundary, rather
/// than trusting a scheduler flag. The entry and transition stacks are both
/// CPU-owned and mapped by the boot root.
/// All selection paths resolve phase releases before ordinary hardware/time wakes.
unsafe fn prepare_runnable() {
    unsafe {
        #[cfg(feature = "linux-l1")]
        {
            absd_kernel::foreign::fail_unsupervised(table());
            crate::syscalls::reconcile_foreign_losses();
        }
        drain_ap_departures();
        #[cfg(feature = "memory-object-experiment")]
        for current in 0..MAX_PROCESSES {
            if table().entries[current].runtime_exit_pending
                && table().entries[current].pending_end.is_none()
            {
                terminate(current);
            }
        }
        progress_bound_ends();
        wake_sleepers();
        #[cfg(target_arch = "x86_64")]
        crate::syscalls::status::sample_load(table());
        // IRQ/device rings remain BSP-owned, including their waiter scans.
        // The AP can prepare ordinary object/time waits under serialization,
        // but must never read BSP interrupt input or enter a NIC controller.
        if cpu::is_bootstrap_processor() {
            // A silent i8042 must not suppress USB. Keep one event source.
            #[cfg(target_arch = "x86_64")]
            if !crate::ps2_keyboard::progress()
                || crate::xhci::pointer_runtime()
                || crate::xhci::keyboard_installed()
            {
                crate::xhci::keyboard_progress();
            }
            #[cfg(target_arch = "x86_64")]
            crate::acpi_boot::button_progress();
            // Queued console bytes leave at line rate between writes (no wait).
            crate::serial::pump();
            wake_readable_waiters();
            wake_console_readers();
            wake_nic_receivers();
            #[cfg(target_arch = "x86_64")]
            crate::syscalls::wake_nic_observer();
            #[cfg(feature = "udev-experiment")]
            crate::syscalls::udev::wake_waiter();
        }
        for entry in &table().entries {
            rt_runtime::assert_bridge(entry);
        }
        // Also reconciles handle retirement and a wake observed while the
        // waiter still owned its CPU claim before the context switch.
        // The BSP already scanned above, before consuming Console input.
        if !cpu::is_bootstrap_processor() {
            wake_readable_waiters();
        }
    }
}

/// Startup has no BSP userspace scheduler loop to service expired AP sleeps.
/// Drain only departure and time waits under serialization; device input scans
/// remain with the ordinary scheduler and the BSP's device continuations.
pub(crate) fn drain_startup() {
    assert!(crate::smp_startup::active());
    assert_eq!(cpu::id(), crate::kernel_lock::BSP);
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    unsafe {
        drain_ap_departures();
        progress_bound_ends();
        wake_sleepers();
    }
}

/// An AP IPI handler never mutates the process table. Its Release ACK is
/// consumed here under BKL, after the AP's assembly has left victim RSP,
/// CR3, TSS.rsp0 and callback frames. Exact token comparison prevents a
/// reused slot or a prior claim from authorizing reclamation.
unsafe fn drain_ap_departures() {
    if cpu::id() > 0 {
        return;
    }
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    while let Some(token) = crate::ap::poll_departed() {
        assert!(token.slot < MAX_PROCESSES);
        {
            let process = &mut unsafe { table() }.entries[token.slot];
            assert_eq!(process.pid, token.pid, "stale AP departure PID");
            assert_eq!(process.cpu_owner, Some(token.claim), "stale AP claim epoch");
            assert!(process.has_execution_claim());
            assert!(matches!(
                process.stop,
                absd_kernel::process::StopState::Requested
                    | absd_kernel::process::StopState::Observed
            ));
            #[cfg(target_arch = "x86_64")]
            process.cpu_time.depart(now());
            process.depart_cpu(token.claim);
        }
        crate::modern_smp::departed(token.slot, token.claim);
        unsafe { finish_departed_stop(token.slot, token.claim) };
        #[cfg(feature = "test-init")]
        if boot_mode() == BootMode::SmpLifecycle {
            crate::smp_fixture::on_drain(token);
        }
        crate::ap::complete_drain(token);
    }
}

/// Current tick of the ~1 kHz boot timer.
pub fn now() -> u64 {
    crate::timer_ticks.load(core::sync::atomic::Ordering::Relaxed)
}

/// Absolute wake tick for a relative timeout; zero means no deadline.
/// The wake tick is one past `now + timeout` so that at least `timeout`
/// full ticks elapse when representable. Larger intervals retain a
/// deadline at the final representable tick.
pub(crate) fn deadline(timeout: u64) -> Option<u64> {
    if timeout == 0 {
        return None;
    }
    Some(now().saturating_add(timeout).saturating_add(1))
}

/// Wakes every `Waiting` process whose deadline has passed: a sleep ends
/// with 0, a restarted syscall and an RT release with no result written,
/// any other wait is cut short with `-110` (`Process::timed_wake_result`).
unsafe fn wake_sleepers() {
    let tick = now();
    let table = unsafe { table() };
    if let Some(pid) = table.expired_bound_end(tick) {
        panic!("bound subtree did not reach terminal drain before PIT deadline pid={pid}");
    }
    // Release all tasks first; only then resolve coincident ordinary wakes.
    if cpu::is_bootstrap_processor() {
        for entry in table.entries.iter_mut() {
            rt_runtime::release_due(entry, tick);
        }
    }
    for entry in table.entries.iter_mut() {
        #[cfg(feature = "test-init")]
        if rt_runtime::pending_pid(entry.pid) {
            continue;
        }
        // CPU0 owns every RT phase/budget transition. An AP scan must not
        // roll the phase while CPU0 still executes the outgoing RT task.
        if !cpu::is_bootstrap_processor() && entry.class.rt().is_some() {
            continue;
        }
        if !entry.can_wake() {
            continue;
        }
        let Some(wake_at) = entry.wake_at else {
            continue;
        };
        if wake_at > tick {
            continue;
        }
        if entry.wait_kind == WaitKind::StopFence {
            panic!("remote stop did not reach departure ACK before PIT deadline");
        }
        let result = if entry.wait_kind == WaitKind::Readable {
            unsafe {
                stats().timeouts += 1;
            }
            Some(
                absd_kernel::readable_wait::timeout_completion(entry, tick)
                    .expect("readable deadline disagrees with timer scan"),
            )
        } else {
            let result = entry.timed_wake_result();
            if result == Some(ERROR_TIMEOUT) {
                unsafe {
                    stats().timeouts += 1;
                }
            }
            result
        };
        entry.clear_wait();
        if let Some(result) = result {
            entry.task.context.set_result((result as u64) as i64);
        }
        make_runnable(entry);
    }
}

/// Nothing is runnable. Halt until the timer wakes a sleeper or a timed
/// wait expires; if nothing can ever wake, the boot is over.
#[unsafe(no_mangle)]
pub extern "C" fn idle_loop() -> ! {
    unsafe {
        stats().idle_entries += 1;
        loop {
            #[cfg(target_arch = "x86_64")]
            if cpu::is_bootstrap_processor() {
                crate::contain::poll();
                crate::hda::service();
            }
            prepare_runnable();
            crate::smp_user::notify_runnable();
            if let Some(next) = next_runnable(MAX_PROCESSES - 1) {
                resume_process(next, 0);
            }
            // Copy the liveness decision out before any idle/stop callback;
            // terminal keyboard stop can retire the Seat and scan wakes.
            let (live_processes, live_waits) = {
                let table = table();
                let keyboard_ready = table
                    .keyboard
                    .as_ref()
                    .and_then(|a| a.seat.readiness())
                    .unwrap_or(absd_kernel::keyboard::KeyboardReady::NONE);
                let live_waits = table.entries.iter().any(|entry| {
                    entry.is_retiring()
                        || entry.state == ProcessState::Waiting
                            && (entry.wake_at.is_some()
                                || matches!(
                                    entry.wait_kind,
                                    WaitKind::Console | WaitKind::StopFence
                                )
                                || (entry.wait_kind == WaitKind::Readable
                                    && entry.wait_readable.is_some_and(|wait| {
                                        wait.has_live_input(
                                            &entry.handles,
                                            entry.pid,
                                            &keyboard_ready,
                                        )
                                    }))
                                || entry.class.rt().is_some())
                });
                (table.entries.iter().any(|p| p.is_live()), live_waits)
            };
            // Hardware deadlines/console input can wake tasks. RT phases
            // still advance while an ordinary RT blocking condition is pending.
            if crate::smp_user::enabled() && (cpu::id() > 0 || live_processes) {
                #[cfg(feature = "test-init")]
                if cpu::id() == 0 && boot_mode() == BootMode::RtClass {
                    rt_runtime::idle();
                }
                crate::smp_user::idle_wait();
                continue;
            }
            if !live_waits {
                #[cfg(target_arch = "x86_64")]
                if crate::xhci::keyboard_stop_before_finish() {
                    crate::kernel_lock::idle_wait();
                    continue;
                }
                finish_process_suite();
            }
            #[cfg(feature = "test-init")]
            if boot_mode() == BootMode::RtClass {
                rt_runtime::idle();
            }
            crate::kernel_lock::idle_wait();
        }
    }
}

/// Copies a terminal child's outcome to its parent, closes the parent's
/// handles to it, releases the slot, and returns its positive PID. Copy
/// failure remains an error even though the terminal child is still reaped.
/// `bytes` is the waiter's record length: only `OUTCOME_PC_BYTES` selects
/// the longer `wait_outcome_pc` record; anything else is the `wait` record.
pub(crate) unsafe fn deliver_outcome(
    child: usize,
    parent: usize,
    record: u64,
    bytes: usize,
) -> i64 {
    let table = unsafe { table() };
    let Some(outcome) = table.entries[child].outcome_record(bytes) else {
        return ERROR_NO_CHILD;
    };
    let child_pid = table.entries[child].pid;
    let parent_space = table.entries[parent].address_space;
    // copy_to_user copies page by page and is not all-or-nothing. Both
    // wait paths validated the whole record writable before reaping or
    // blocking, and a waiter blocked in its own wait cannot change its
    // mappings, so a partial record is not reachable today (HOLE, #231:
    // pre-existing for the 32-byte record; no atomic copy is claimed).
    let copied = unsafe { copy_to_user(&parent_space, record, outcome.as_bytes()) };
    let result = if copied.is_ok() {
        child_pid as i64
    } else {
        ERROR_FAULT
    };
    // Duplicated process handles may carry attenuation edges; each closes
    // as its handle goes.
    while let Some((value, handle)) = table.entries[parent].handles.take_process_issued(child_pid) {
        unsafe { end_trace_edge(parent, value, handle) };
    }
    // The exact wait settles the child: its frames and reservation went back
    // at its terminal disposition. A served transport's settlement may
    // become the one replacement grant (frame_admission.rs).
    #[cfg(feature = "frame-admission-v0")]
    unsafe {
        crate::syscalls::served_child_reaped(table.entries[parent].pid, child_pid)
    };
    #[cfg(target_arch = "x86_64")]
    crate::smp_operator::release(child, &table.entries[child]);
    table.release(child);
    unsafe {
        stats().reaps += 1;
    }
    result
}

/// Terminal disposition for the current process. Runs on the kernel entry
/// stack with the boot page tables active. Never returns.
/// Whether any live process still holds a handle to exactly `object`. The
/// caller has just taken one such handle out of its table, so a false answer
/// means that was the last reference in the system.
pub(crate) fn any_live_process_holds(object: Object) -> bool {
    unsafe { table() }
        .entries
        .iter()
        .any(|process| process.is_live() && process.handles.holds(object))
}

#[unsafe(no_mangle)]
pub extern "C" fn reap_current_and_schedule() -> ! {
    unsafe {
        let current = cpu::current();
        assert_departed(current);
        let claim = table().entries[current]
            .cpu_owner
            .expect("reap without CPU owner");
        assert_eq!(claim.cpu, cpu::id());
        crate::smp_user::departure(current, claim);
        #[cfg(feature = "memory-object-experiment")]
        crate::syscalls::memory_object::cpu_departure(current);
        #[cfg(target_arch = "x86_64")]
        table().entries[current].cpu_time.depart(now());
        table().entries[current].depart_cpu(claim);
        crate::modern_smp::departed(current, claim);
        cpu::set_current(cpu::NO_TASK);
        if table().entries[current].stop == absd_kernel::process::StopState::Departed {
            finish_departed_stop(current, claim);
        } else {
            terminate(current);
        }
        prepare_runnable();
        let Some(next) = next_runnable(current) else {
            idle_loop();
        };
        resume_process(next, 0)
    }
}

/// Only after the owner's departure may a requested stop publish a terminal
/// result and wake its caller. The caller carries the PID in its continuation,
/// so a released/reused victim slot is never used to resolve the fence.
unsafe fn finish_departed_stop(index: usize, claim: absd_kernel::process::CpuClaim) {
    if unsafe { table() }.entries[index].pending_end.is_some() {
        let process = &unsafe { table() }.entries[index];
        assert!(process.cpu_owner.is_none());
        assert_eq!(process.stop, absd_kernel::process::StopState::Departed);
        assert_eq!(process.pending_end.unwrap().stop_claim, Some(claim));
        unsafe { progress_bound_ends() };
        return;
    }
    let (pid, parent) = {
        let process = &mut unsafe { table() }.entries[index];
        assert!(process.cpu_owner.is_none());
        assert_eq!(process.stop, absd_kernel::process::StopState::Departed);
        let identity = (process.pid, process.parent);
        process.end_by_departed_stop();
        identity
    };
    unsafe { stats().kills += 1 };
    unsafe { terminate(index) };
    crate::smp_user::reclaimed(index, pid, claim);
    #[cfg(feature = "test-init")]
    if boot_mode() == BootMode::SmpCreatedStop && claim.cpu == crate::kernel_lock::BSP {
        crate::smp_fixture::on_bsp_spawner_departed(crate::ap::StopToken {
            slot: index,
            pid,
            claim,
        });
    }
    if let Some(parent_index) = unsafe { table() }.slot_of(parent) {
        let waiter = &mut unsafe { table() }.entries[parent_index];
        if waiter.state == ProcessState::Waiting
            && waiter.wait_kind == WaitKind::StopFence
            && waiter.wait_target == pid
            && waiter.stop == absd_kernel::process::StopState::Active
        {
            waiter.clear_wait();
            waiter.task.context.set_result(0);
            make_runnable(waiter);
        }
    }
}

/// Finishes a process that is already marked terminal and is not running:
/// returns its frames and object references, disposes of its children,
/// and either hands its outcome to a waiting parent, keeps the record for
/// a later `wait`, or drops it when the kernel is the parent.
pub(crate) unsafe fn terminate(current: usize) {
    unsafe {
        if table().entries[current].is_retiring() {
            #[cfg(feature = "memory-object-experiment")]
            if table().entries[current].runtime_exit_pending {
                if table().entries[current].pending_end.is_some() {
                    progress_bound_ends();
                } else if table().entries[current].runtime_abort.is_some() {
                    retry_deferred_spawn_abort(current);
                } else if let Some((pid, parent)) = drain_process_resources(current) {
                    finish_terminated_process(current, pid, parent);
                }
                return;
            }
            progress_bound_ends();
            return;
        }
        let pid = table().entries[current].pid;
        assert_eq!(
            table().entries[current].bound_account,
            0,
            "bound end bypassed continuation"
        );
        assert!(
            table().bound_child_record(pid).is_none(),
            "bound children bypassed continuation"
        );
        let Some((pid, parent)) = drain_process_resources(current) else {
            return;
        };
        finish_terminated_process(current, pid, parent);
    }
}

/// Physical destruction is separate from logical subtree completion.
unsafe fn drain_process_resources(current: usize) -> Option<(u64, u64)> {
    unsafe {
        // Check the live table before any teardown effect. Placement alone
        // cannot rule out a later grant of a BSP-owned handle.
        assert!(
            cpu::is_bootstrap_processor() || !table().entries[current].handles.has_bsp_authority(),
            "AP drain with BSP authority"
        );
        crate::syscalls::fence_fsd_process(current);
        staged::discard(current);
        let (pid, parent) = {
            let table = table();
            let frames = vm::frames();
            assert!(
                table.entries[current].cpu_owner.is_none(),
                "terminate while CPU-owned"
            );
            assert!(
                !matches!(
                    table.entries[current].stop,
                    absd_kernel::process::StopState::Requested
                        | absd_kernel::process::StopState::Observed
                ),
                "terminate before stop departure"
            );
            let pid = table.entries[current].pid;
            let parent = table.entries[current].parent;
            #[cfg(feature = "memory-object-experiment")]
            let runtime_exit_retry = table.entries[current].runtime_exit_pending;
            #[cfg(not(feature = "memory-object-experiment"))]
            let runtime_exit_retry = false;
            if !table.entries[current].is_terminal()
                && !runtime_exit_retry
                && !table.entries[current].pending_end.is_some_and(|end| {
                    table.entries[current].state == ProcessState::Terminating
                        && end.phase == absd_kernel::process::DrainPhase::Draining
                })
            {
                panic!("reap requested for live pid {pid}");
            }
            if !table.entries[current].is_retiring() {
                crate::smp_app_pressure::bsp_before_remove(current, &table.entries[current]);
                crate::smp_app_scale::before_remove(current, &table.entries[current]);
            }
            crate::modern_smp::remove(current);
            if release_resources(frames, table, current) {
                #[cfg(feature = "memory-object-experiment")]
                {
                    table.entries[current].defer_runtime_exit();
                    return None;
                }
                #[cfg(not(feature = "memory-object-experiment"))]
                unreachable!();
            }
            // A deferred attempt is not another terminal process. Account its
            // committed grow-down mappings once, after resource release succeeds.
            let process = &table.entries[current];
            let role = if process.program == absd_kernel::program::STACK_GROW as usize {
                crate::stack_growth_audit::Role::StackGrowProbe
            } else if process.program == absd_kernel::program::OVERFLOW as usize {
                crate::stack_growth_audit::Role::OverflowProbe
            } else {
                crate::stack_growth_audit::Role::Ordinary
            };
            stats().stack_growth_audit.record_stack(
                role,
                process.task.user_stack_top,
                process.task.user_stack_bottom,
                USER_STACK_PAGES as u64,
            );
            #[cfg(feature = "memory-object-experiment")]
            {
                table.entries[current].complete_runtime_exit();
                #[cfg(target_arch = "x86_64")]
                if runtime_exit_retry && !table.entries[current].is_retiring() {
                    crate::smp_operator::terminal(&table.entries[current]);
                }
            }
            (pid, parent)
        };
        // Generic release can reacquire the global table (keyboard authority
        // and pipe wakes). Keep only copied identities/handles across each
        // callback, then acquire a fresh table after the complete drain.
        loop {
            let closed = {
                let table = table();
                table.entries[current].handles.take_any_issued()
            };
            let Some((value, handle)) = closed else { break };
            end_trace_edge(current, value, handle);
            release_object(handle.object, handle.rights);
        }
        let table = table();
        if !table.entries[current].is_retiring() {
            crate::smp_app_pressure::bsp_after_release(current, &table.entries[current]);
            crate::smp_app_scale::reclaimed(&table.entries[current]);
        }

        Some((pid, parent))
    }
}

/// Called after physical destruction and final terminal publication. Bound
/// child records have already retired; ordinary unbound adoption is preserved.
unsafe fn finish_terminated_process(current: usize, pid: u64, parent: u64) {
    unsafe {
        let table = table();
        assert!(
            table.bound_child_record(pid).is_none(),
            "bound children at terminal publication"
        );
        // A live userspace init adopts orphans, including terminal children
        // that still need an outcome collected. If init is absent,
        // terminal, or itself exiting, preserve the kernel fallback.
        if table.reparent_children_to_live_init(pid).is_none() {
            for index in 0..MAX_PROCESSES {
                let child = &mut table.entries[index];
                if child.state == ProcessState::Empty || child.parent != pid {
                    continue;
                }
                assert_eq!(child.bound_account, 0, "bound child bypassed retirement");
                if child.is_terminal() {
                    #[cfg(target_arch = "x86_64")]
                    crate::smp_operator::release(index, &table.entries[index]);
                    table.release(index);
                    stats().reaps += 1;
                } else {
                    child.parent = KERNEL_PARENT;
                    child.parent_incarnation = 0;
                    child.crash_record = false;
                    child.crash_regs = absd_kernel::syscall::CrashRegs::NONE;
                }
            }
        }

        if parent == KERNEL_PARENT {
            if pid == 1 {
                stats().init_status = table.entries[current].exit_status.into();
                if table.entries[current].state != ProcessState::Exited {
                    stats().init_status = Some(-1);
                }
            }
            #[cfg(target_arch = "x86_64")]
            crate::smp_operator::release(current, &table.entries[current]);
            table.release(current);
            stats().reaps += 1;
        } else if let Some(waiter) = table.slot_of(parent) {
            let parent_entry = &table.entries[waiter];
            let awaited = parent_entry.is_waiting_for_child()
                && (parent_entry.wait_target == 0 || parent_entry.wait_target == pid);
            let (record, bytes) = parent_entry.child_wait_record();
            if awaited {
                let result = deliver_outcome(current, waiter, record, bytes);
                let parent_entry = &mut self::table().entries[waiter];
                parent_entry.clear_wait();
                parent_entry.task.context.set_result((result as u64) as i64);
                make_runnable(parent_entry);
            }
            // Otherwise the terminal record waits for the parent's `wait`.
        } else {
            #[cfg(target_arch = "x86_64")]
            crate::smp_operator::release(current, &table.entries[current]);
            table.release(current);
            stats().reaps += 1;
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn user_timer_schedule(frame: *mut u64) -> ! {
    // An application processor's timer entry was observed in ap_user_timer,
    // which calls this with the same frame.
    #[cfg(all(feature = "entry-ac-check", target_arch = "x86_64"))]
    if cpu::id() == 0 {
        crate::entry_ac::observe(
            crate::entry_ac::Path::Timer,
            unsafe { *frame.add(17) },
            true,
        );
    }
    crate::smp_measure::tag(crate::smp_measure::TIMER);
    crate::debug_assert_interrupts_disabled();
    unsafe { switch_from_frame(frame, true) }
}
pub(crate) fn ap_timer_rt_negative() {
    // Test-only deterministic attempt to violate BSP-owned RT progression.
    assert!(crate::smp_timer::enabled() && crate::cpu::id() > 0);
    let mut process = absd_kernel::process::Process::EMPTY;
    rt_runtime::release_due(&mut process, now());
}

/// Attempts the single permitted demand action: mapping the page directly
/// below a running process's user stack. Called from the page-fault entry
/// while the process CR3 and kernel stack are still active. Returning one
/// resumes the exact faulting frame; zero takes normal fault isolation.
#[unsafe(no_mangle)]
pub extern "C" fn user_stack_page_fault(
    frame_base: u64,
    address: u64,
    error: u64,
    user_rsp: u64,
) -> u64 {
    crate::smp_measure::tag(crate::smp_measure::FAULT);
    unsafe {
        let table = table();
        let current = cpu::current();
        let process = &mut table.entries[current];
        if process.state != ProcessState::Running
            || !process.task.stack_growable
            || !crate::arch_runtime::owns_fault_frame(frame_base, process)
        {
            return 0;
        }
        let Some(page) =
            stack_growth_page(error, address, user_rsp, process.task.user_stack_bottom)
        else {
            // #115 builder profile only: bounded init copy-fault registers
            // for native compiler diagnosis; every other build is unchanged.
            #[cfg(all(target_arch = "x86_64", feature = "builder-profile"))]
            if process.pid == 1 && address == u64::MAX {
                let frame = frame_base as *const u64;
                serial::write("SELFHOST COPY FAULT REGS");
                for (name, index) in [
                    (" rdi=", 10),
                    (" rsi=", 11),
                    (" rdx=", 12),
                    (" r8=", 9),
                    (" rbp=", 4),
                    (" rsp=", 19),
                ] {
                    serial::write(name);
                    serial::hex(core::ptr::read_volatile(frame.add(index)));
                }
                serial::write("\n");
                let rbp = core::ptr::read_volatile(frame.add(4));
                let mut words = [0u8; 64];
                if copy_from_user(&process.address_space, rbp, &mut words).is_ok() {
                    serial::write("SELFHOST COPY FAULT FRAME");
                    for word in words.as_chunks::<8>().0 {
                        serial::write(" ");
                        serial::hex(u64::from_le_bytes(*word));
                    }
                    serial::write("\n");
                    let caller_rbp = u64::from_le_bytes(words[..8].try_into().unwrap());
                    if let Some(start) = caller_rbp.checked_sub(0x50) {
                        let mut saved = [0u8; 80];
                        if copy_from_user(&process.address_space, start, &mut saved).is_ok() {
                            serial::write("SELFHOST COPY CALLER SLOTS start=");
                            serial::hex(start);
                            for word in saved.as_chunks::<8>().0 {
                                serial::write(" ");
                                serial::hex(u64::from_le_bytes(*word));
                            }
                            serial::write("\n");
                        }
                    }
                }
            }
            return 0;
        };
        if !process.region_allows(process.identity(), page, true, false) {
            return 0;
        }
        let owner = process.pid as u32;
        if vm::map_user_page(
            vm::frames(),
            &mut process.address_space,
            owner,
            page,
            true,
            false,
        )
        .is_err()
        {
            // A reserved process refused at its own reservation: name it
            // before the fault that follows (E24 headroom budgets).
            #[cfg(feature = "e24-headroom")]
            crate::syscalls::report_reservation_exhaustion(vm::frames());
            return 0;
        }
        process.task.user_stack_bottom = page;
        stats().stack_grows += 1;
        crate::invalidate_page(page);
        1
    }
}

/// First call of a ring-3 page-fault entry, on the bootstrap processor and
/// on an application processor, before the kernel lock and before any
/// branch that can leave the entry (a pending stop, a refusal, a resume).
/// The frame is fifteen general registers, the error code, then RIP, CS and
/// RFLAGS. Only an `entry-ac-check` kernel does anything here.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn user_pagefault_entry(frame_base: u64) {
    #[cfg(feature = "entry-ac-check")]
    crate::entry_ac::observe(
        crate::entry_ac::Path::PageFault,
        unsafe { *(frame_base as *const u64).add(18) },
        false,
    );
    #[cfg(not(feature = "entry-ac-check"))]
    let _ = frame_base;
}

/// The resumable page-fault path reaches this final serialized boundary
/// before restoring user state. A stop committed while a prior bounded
/// continuation yielded must leave on the terminal CPU-owned reaper path.
#[unsafe(no_mangle)]
pub extern "C" fn bsp_pagefault_stop_guard() {
    crate::kernel_lock::assert_held(cpu::id());
    unsafe {
        let current = cpu::current();
        let process = &mut table().entries[current];
        if process.stop != absd_kernel::process::StopState::Active {
            if process.pending_end.is_none() {
                process.state = ProcessState::Killed;
            }
            enter_kernel_context_and_reap();
        }
    }
}

/// Any ring-3 CPU exception. Entered on the kernel entry stack with the boot
/// CR3 loaded, so the faulting process's resources can be released at once.
#[unsafe(no_mangle)]
pub extern "C" fn user_exception(vector: u64, error: u64, rip: u64) -> ! {
    #[cfg(all(feature = "entry-ac-check", target_arch = "x86_64"))]
    crate::entry_ac::observe(
        crate::entry_ac::Path::Exception,
        cpu::crash_frame_flags(),
        false,
    );
    crate::smp_measure::tag(crate::smp_measure::FAULT);
    crate::debug_assert_interrupts_disabled();
    let address = crate::arch_runtime::fault_address(vector, rip);
    let fault = absd_kernel::arch::normalize_user_exception(vector, error, address);
    let disposition = absd_kernel::process::user_fault_disposition(fault)
        .expect("non-user metadata at userspace fault boundary");
    unsafe {
        let current = cpu::current();
        let bound = begin_bound_end(
            current,
            absd_kernel::syscall::Outcome::Faulted {
                vector,
                address,
                error,
            },
        );
        let table = table();
        if !bound && table.entries[current].end_outcome().is_none() {
            crate::syscalls::fence_fsd_process(current);
        }
        assert_eq!(disposition, ProcessState::Faulted);
        // Record contract 1 (U3): `ProcessTable::fault` decides from the
        // table's current outcome alone; a latched kill, exit or earlier fault
        // records nothing and leaves its fields, PC and crash record.
        let fault_record = table.fault(current, vector, address, error);
        let process = &mut table.entries[current];
        // Consume the stub's register spill on every fault, so it never
        // outlives this one. The PC (the parent's, through wait_outcome_pc;
        // serial keeps it to the builder profile below) and the crash record
        // (#231, opted-in children only) belong to the fault that is the
        // outcome; a later fault leaves the first one's in place.
        let regs = cpu::take_crash_regs();
        if fault_record.recorded {
            process.fault_pc = rip;
            stats().crash_capture.record(process, regs);
        }
        if fault_record.fixed {
            stats().faults += 1;
        }
        serial::presenter_ended(process.pid, process.parent, process.program);
        if fault_record.recorded {
            // Record contract: FAULT1, one whole line, right before USER FAULT.
            serial::write(absd_kernel::kernel_record::user_fault_kind(process.pid, fault).as_str());
            // #115 builder profile only: `USER FAULT PC` identifies the
            // instruction in the exact retained user ELF (record contract U6).
            absd_kernel::kernel_record::write_user_fault(
                process.pid,
                vector,
                address,
                error,
                cfg!(feature = "builder-profile").then_some(rip),
                serial::write,
            );
            if let Some(line) = &fault_record.cause {
                serial::write(line.as_str());
            }
        }
        reap_current_and_schedule()
    }
}
