//! Kernel side of the memory-object experiment (docs/MEMORY-OBJECTS.md):
//! the one object table and what the handle paths need from it. The tables
//! and the calls themselves are library code under host test.
use absd_kernel::memory::FrameAllocator;
use absd_kernel::memory_object::{Ended, Identity, MemoryId, MemoryObjects};
use absd_kernel::memory_object_calls::{self as calls, Kernel, Machine, Placement};
use absd_kernel::process::AddressSpace;
use absd_kernel::runtime_memory::{Publication, Request, Runtime};
use core::fmt::Write;
#[cfg(feature = "runtime-memory-smp-test")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU64, Ordering};

static mut OBJECTS: MemoryObjects = MemoryObjects::new();
static mut RUNTIME: Runtime = Runtime::new();

/// The Stage 1 boot bound: see `SingleCpuBoot`.
static BOOT: calls::SingleCpuBoot = calls::SingleCpuBoot::new();
static SHOOT: Publication = Publication::new();
static SHOOT_ATTEMPT: AtomicU64 = AtomicU64::new(0);
static SHOOT_WAITS: AtomicU64 = AtomicU64::new(0);
static ACK_ROOT: [AtomicU64; crate::cpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::cpu::MAX_CPUS];
static ACK_SEQUENCE: [AtomicU64; crate::cpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::cpu::MAX_CPUS];
#[cfg(feature = "runtime-memory-smp-test")]
static TEST_MISSING_ACK: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "runtime-memory-smp-test")]
pub(crate) fn induce_missing_ack_once() {
    TEST_MISSING_ACK.store(true, Ordering::Release);
}

/// From `start_kernel_only_ap`, the one place an application processor is
/// started, before it is started. Runs on the bootstrap CPU during boot,
/// before any process exists; it stops the kernel if an object exists.
pub(crate) fn application_processor_admitted() {
    BOOT.admit_application_processor(objects());
}

#[cfg(feature = "executable-memory-experiment")]
pub(super) fn single_cpu_boot() -> bool {
    BOOT.holds()
}

/// The object table. Serialized by the kernel lock, like the frame allocator.
pub(crate) fn objects() -> &'static mut MemoryObjects {
    crate::kernel_lock::assert_current_owner();
    unsafe { &mut *core::ptr::addr_of_mut!(OBJECTS) }
}

fn runtime() -> &'static mut Runtime {
    crate::kernel_lock::assert_current_owner();
    unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }
}

pub(crate) fn log_end(ended: Ended) {
    let _ = writeln!(
        crate::serial::Serial,
        "MEM END reason={} id={} generation={} custodian={} frames={} handles={} mappings={}",
        ended.reason.name(),
        ended.index,
        ended.generation,
        ended.custodian.pid,
        ended.frames,
        ended.handles,
        ended.mappings
    );
}

/// The reference a new handle holds (duplicate, spawn copy).
pub(crate) fn retain(id: MemoryId) {
    objects().retain_handle(id);
}

/// A handle is gone: close, or its holder's teardown. Ends an object that
/// now has no handle and no mapping.
pub(crate) unsafe fn release(id: MemoryId) {
    if let Some(ended) = unsafe { objects().release_handle(crate::vm::frames(), id) } {
        log_end(ended);
    }
}

/// Lock-free task-IPI half of the shootdown. Only a CPU named by this stable
/// request acts, and only on its current root; no mapper root is borrowed.
pub(crate) fn invalidation_ipi() {
    let cpu = crate::cpu::id() as usize;
    let Some(shootdown) = SHOOT.snapshot(cpu as u8) else {
        return;
    };
    for page in 0..shootdown.pages {
        crate::invalidate_page(shootdown.base + page * absd_kernel::memory::PAGE_SIZE);
    }
    crate::synchronize_instructions();
    #[cfg(feature = "runtime-memory-smp-test")]
    if TEST_MISSING_ACK.swap(false, Ordering::AcqRel) {
        let attempt = SHOOT_ATTEMPT.load(Ordering::Acquire);
        let start = unsafe { core::arch::x86_64::_rdtsc() };
        while SHOOT.active()
            && SHOOT.sequence() == shootdown.sequence
            && SHOOT_ATTEMPT.load(Ordering::Acquire) == attempt
            && unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) < 1 << 34
        {
            core::hint::spin_loop();
        }
        if SHOOT_ATTEMPT.load(Ordering::Acquire) == attempt {
            return;
        }
    }
    ACK_ROOT[cpu].store(shootdown.root, Ordering::Relaxed);
    ACK_SEQUENCE[cpu].store(shootdown.sequence, Ordering::Release);
    let start = unsafe { core::arch::x86_64::_rdtsc() };
    while SHOOT.active()
        && SHOOT.sequence() == shootdown.sequence
        && unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) < 1 << 30
    {
        core::hint::spin_loop();
    }
}

/// The processor and the page tables, as the library calls reach them.
struct Cpu;

fn placement(error: crate::vm::MapError) -> Placement {
    match error {
        crate::vm::MapError::AlreadyMapped => Placement::Occupied,
        _ => Placement::Bad,
    }
}

impl Machine for Cpu {
    fn single_cpu_boot(&self) -> bool {
        BOOT.holds()
    }
    fn on_bootstrap_cpu(&self) -> bool {
        crate::cpu::is_bootstrap_processor()
    }
    fn acknowledged_smp(&self) -> bool {
        cfg!(feature = "runtime-memory-smp") && crate::smp_user::enabled()
    }
    fn heap_search_end(&self, slot: usize, pid: u32, reserved: bool) -> u64 {
        let _ = (slot, pid);
        crate::heap_search_end!(slot, pid, reserved)
    }
    fn invalidate(&mut self, address: u64) {
        crate::invalidate_page(address);
    }
    fn log(&mut self, line: core::fmt::Arguments<'_>) {
        let _ = crate::serial::Serial.write_fmt(line);
        let _ = crate::serial::Serial.write_str("\n");
    }
    fn runtime_current_cpu(&self) -> u8 {
        crate::cpu::id()
    }
    fn runtime_flush_root(&mut self, root: u64, base: u64, pages: u64) {
        let previous: u64;
        unsafe {
            core::arch::asm!("mov {}, cr3", out(reg) previous, options(nostack, preserves_flags));
            core::arch::asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
        }
        for page in 0..pages {
            crate::invalidate_page(base + page * absd_kernel::memory::PAGE_SIZE);
        }
        crate::synchronize_instructions();
        unsafe {
            core::arch::asm!("mov cr3, {}", in(reg) previous, options(nostack, preserves_flags));
        }
    }
    fn runtime_publish(&mut self, request: Request, sequence: u64, waiting: u64, resume: bool) {
        if !resume {
            for cpu in 0..crate::cpu::MAX_CPUS {
                ACK_ROOT[cpu].store(0, Ordering::Relaxed);
                ACK_SEQUENCE[cpu].store(0, Ordering::Relaxed);
            }
        }
        SHOOT.publish(request, sequence, waiting, resume);
        SHOOT_WAITS.store(0, Ordering::Relaxed);
        SHOOT_ATTEMPT.fetch_add(1, Ordering::AcqRel);
        for cpu in 0..absd_kernel::runtime_memory::CPU_LIMIT {
            if waiting & (1u64 << cpu) != 0 {
                crate::ap::send_task_ipi(cpu as u8);
            }
        }
    }
    fn runtime_ack(&mut self, cpu: u8) -> Option<(u64, u64)> {
        let sequence = ACK_SEQUENCE[cpu as usize].load(Ordering::Acquire);
        if sequence == 0 {
            return None;
        }
        Some((ACK_ROOT[cpu as usize].load(Ordering::Relaxed), sequence))
    }
    fn runtime_wait(&mut self) -> bool {
        SHOOT_WAITS.fetch_add(1, Ordering::AcqRel) < 64
    }
    fn runtime_serialize(&mut self) {
        crate::synchronize_instructions();
    }
    fn runtime_complete(&mut self) {
        SHOOT.complete();
    }
    unsafe fn find_unmapped_run(
        &self,
        space: &AddressSpace,
        base: u64,
        end: u64,
        count: u64,
    ) -> Option<u64> {
        unsafe { crate::vm::find_unmapped_run(space, base, end, count) }
    }
    unsafe fn shared_mapping_tables(
        &self,
        space: &AddressSpace,
        address: u64,
        pages: u64,
    ) -> Result<usize, Placement> {
        unsafe { crate::vm::shared_mapping_tables(space, address, pages) }.map_err(placement)
    }
    unsafe fn map_shared_page(
        &mut self,
        frames: &mut FrameAllocator,
        space: &mut AddressSpace,
        pid: u32,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
    ) -> bool {
        unsafe {
            crate::vm::map_shared_page(frames, space, pid, address, frame, readable, writable)
        }
        .is_ok()
    }
    unsafe fn protect_shared_page(
        &mut self,
        space: &mut AddressSpace,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
    ) -> bool {
        unsafe { crate::vm::protect_shared_page(space, address, frame, readable, writable) }.is_ok()
    }
    unsafe fn tombstone_shared_page(&mut self, space: &mut AddressSpace, address: u64) -> bool {
        unsafe { crate::vm::tombstone_shared_page(space, address) }.is_ok()
    }
    unsafe fn unmap_shared_page(&mut self, space: &mut AddressSpace, address: u64) -> bool {
        unsafe { crate::vm::unmap_shared_page(space, address) }.is_ok()
    }
    #[cfg(feature = "executable-memory-experiment")]
    fn synchronize_instructions(&mut self) {
        crate::synchronize_instructions();
    }
    #[cfg(feature = "executable-memory-experiment")]
    unsafe fn map_shared_page_exec(
        &mut self,
        frames: &mut FrameAllocator,
        space: &mut AddressSpace,
        pid: u32,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
        executable: bool,
    ) -> bool {
        unsafe {
            crate::vm::map_shared_page_exec(
                frames, space, pid, address, frame, readable, writable, executable,
            )
        }
        .is_ok()
    }
    #[cfg(feature = "executable-memory-experiment")]
    unsafe fn protect_shared_page_exec(
        &mut self,
        space: &mut AddressSpace,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
        executable: bool,
    ) -> bool {
        unsafe {
            crate::vm::protect_shared_page_exec(
                space, address, frame, readable, writable, executable,
            )
        }
        .is_ok()
    }
    unsafe fn shared_page_matches(&self, space: &AddressSpace, address: u64, frame: u64) -> bool {
        unsafe { crate::vm::shared_page_matches(space, address, frame) }
    }
}

/// The private call block 0x7f90-0x7f97.
pub(crate) unsafe fn call(current: usize, number: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let mut wait_retry = false;
    let mut deadline = None;
    loop {
        let result = {
            let mut machine = Cpu;
            unsafe {
                Kernel {
                    table: crate::sched::table(),
                    frames: crate::vm::frames(),
                    objects: objects(),
                    machine: &mut machine,
                    runtime: runtime(),
                    wait_retry,
                }
                .call(current, number, a0, a1, a2)
            }
        };
        if result != calls::RUNTIME_WAIT_RETRY {
            return result;
        }
        let deadline = *deadline.get_or_insert_with(|| {
            crate::kernel_lock::cycles()
                .wrapping_add(absd_kernel::operator_policy::RETIREMENT_BOUND_TSC)
        });
        crate::kernel_lock::runtime_memory_wait(deadline);
        wait_retry = true;
    }
}

pub(crate) fn flush_before_return(current: usize) {
    if current == crate::cpu::NO_TASK {
        return;
    }
    unsafe {
        Kernel {
            table: crate::sched::table(),
            frames: crate::vm::frames(),
            objects: objects(),
            machine: &mut Cpu,
            runtime: runtime(),
            wait_retry: false,
        }
        .flush_before_return(current);
    }
}

pub(crate) fn cpu_departure(slot: usize) {
    unsafe {
        Kernel {
            table: crate::sched::table(),
            frames: crate::vm::frames(),
            objects: objects(),
            machine: &mut Cpu,
            runtime: runtime(),
            wait_retry: false,
        }
        .cpu_departure(slot);
    }
}

/// Memory-object part of a process's teardown, from `release_resources`:
/// before its address space is destroyed and before its handles drain.
/// Objects in its custody end, with every other mapper's entries replaced
/// by tombstones first; its own records go with its page tables.
///
/// `table` is the caller's one process-table borrow and `current` is the
/// exiting slot. The keyboard and entry borrows in the scheduler have ended;
/// this hook derives every process borrow from that same table in order.
///
/// Fence: Stage 1 replaces and invalidates entries locally because its boot
/// latch proves that no application processor started. The acknowledged-SMP
/// branch below uses transition records and can defer on either CPU. An
/// unacknowledged SMP boot with objects is always refused before reclamation.
pub(crate) unsafe fn process_exit(
    frames: &mut FrameAllocator,
    table: &mut absd_kernel::process::ProcessTable,
    current: usize,
) -> bool {
    let identity = table.entries[current].identity();
    let here = crate::cpu::id();
    let involved = objects().counts() != (0, 0);
    let mut cpu = Cpu;
    assert!(
        !involved || BOOT.holds() || cpu.acknowledged_smp(),
        "memory objects exist in an unacknowledged SMP boot"
    );
    if cpu.acknowledged_smp() {
        return Kernel {
            table,
            frames,
            objects: objects(),
            machine: &mut cpu,
            runtime: runtime(),
            wait_retry: false,
        }
        .process_exit_smp(current);
    }
    unsafe {
        calls::process_exit(objects(), frames, &mut cpu, identity, |who: Identity| {
            table
                .entries
                .iter_mut()
                .find(|entry| entry.pid == who.pid && entry.incarnation == who.incarnation)
                .map(|entry| {
                    assert!(
                        entry.cpu_owner.is_none_or(|claim| claim.cpu == here),
                        "memory object mapper pid {} is on another CPU during teardown of pid {}",
                        who.pid,
                        identity.pid
                    );
                    core::ptr::addr_of_mut!(entry.address_space)
                })
        })
    };
    true
}
