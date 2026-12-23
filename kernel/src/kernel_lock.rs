//! Single-owner kernel serialization for the BSP and the kernel-only AP.
//!
//! IRQs used for device progress do not acquire this lock. A driver that
//! sleeps for an interrupt publishes its BSP continuation, releases the lock,
//! waits, then reacquires and validates the continuation before touching
//! shared kernel state again. AP code cannot enter a device path.

use absd_kernel::process::{CpuClaim, StopState};
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

const FREE: u8 = u8::MAX;
pub const BSP: u8 = 0;
pub const FIXTURE_AP: u8 = 1;
const DEVICE_REACQUIRE_BOUND_TSC: u64 = 1 << 34;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitSite {
    None = 0,
    Ata = 1,
    Nvme = 2,
    NicProbe = 3,
    NicSend = 4,
    Idle = 5,
    InstallerUsb = 6,
}

static ACTIVE: AtomicBool = AtomicBool::new(false);
static OWNER: absd_kernel::owner_lock::OwnerLock = absd_kernel::owner_lock::OwnerLock::new();
static BSP_APIC_ID: AtomicU8 = AtomicU8::new(FREE);
static AP_APIC_ID: [AtomicU8; crate::cpu::MAX_CPUS] =
    [const { AtomicU8::new(FREE) }; crate::cpu::MAX_CPUS];
static BSP_WAIT: AtomicU8 = AtomicU8::new(WaitSite::None as u8);
static BSP_WAIT_SLOT: AtomicUsize = AtomicUsize::new(crate::cpu::NO_TASK);
static BSP_WAIT_PID: AtomicU64 = AtomicU64::new(0);
static BSP_WAIT_EPOCH: AtomicU64 = AtomicU64::new(0);
static WAIT_ENTERED: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];
static WAIT_PIT_PROGRESS: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];
static WAIT_REVALIDATED: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitEvidence {
    pub entered: u64,
    pub pit_progress: u64,
    pub revalidated: u64,
}

pub fn wait_evidence(site: WaitSite) -> WaitEvidence {
    let index = site as usize;
    assert!(index != 0 && index < WAIT_ENTERED.len());
    WaitEvidence {
        entered: WAIT_ENTERED[index].load(Ordering::Acquire),
        pit_progress: WAIT_PIT_PROGRESS[index].load(Ordering::Acquire),
        revalidated: WAIT_REVALIDATED[index].load(Ordering::Acquire),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WaitPin {
    slot: usize,
    pid: u64,
    claim: CpuClaim,
}

/// The process remains CPU-owned throughout a released-lock continuation;
/// stop may become Requested but reclamation must wait for its later hardware
/// departure. No `&mut Process` or table reference escapes this function.
fn current_wait_pin_on(cpu: u8) -> Option<WaitPin> {
    let slot = crate::cpu::current();
    if slot == crate::cpu::NO_TASK {
        return None;
    }
    let process = &unsafe { crate::sched::table() }.entries[slot];
    assert!(process.has_execution_claim());
    let claim = process.cpu_owner.expect("device wait without CPU owner");
    assert_eq!(claim.cpu, cpu);
    Some(WaitPin {
        slot,
        pid: process.pid,
        claim,
    })
}

fn current_wait_pin() -> Option<WaitPin> {
    current_wait_pin_on(BSP)
}

/// Bootstrap initialization runs alone with IF=0. Publish lock ownership
/// before admitting the AP; all later shared process/object mutation uses it.
pub fn activate_on_bsp() {
    assert!(crate::cpu::is_bootstrap_processor());
    assert!(!ACTIVE.load(Ordering::Relaxed));
    assert_eq!(OWNER.load(Ordering::Relaxed), FREE);
    let apic_id = local_apic_id();
    assert_ne!(apic_id, FREE, "BSP APIC ID collides with free sentinel");
    BSP_APIC_ID.store(apic_id, Ordering::Relaxed);
    OWNER.initialize(BSP);
    ACTIVE.store(true, Ordering::Release);
}

fn local_apic_id() -> u8 {
    (core::arch::x86_64::__cpuid(1).ebx >> 24) as u8
}

/// BSP records the one AP admitted for kernel-only fixtures before SIPI.
pub fn register_kernel_only_ap(id: u8) {
    assert_held(BSP);
    assert!(
        id > 0 && (id as usize) < crate::cpu::count(),
        "unadmitted AP APIC ID"
    );
    let apic = crate::cpu::apic_id(id);
    assert_ne!(apic, FREE, "AP APIC ID collides with free sentinel");
    assert_ne!(apic, BSP_APIC_ID.load(Ordering::Acquire));
    assert_eq!(AP_APIC_ID[id as usize].swap(apic, Ordering::AcqRel), FREE);
}

fn assert_cpu_identity(cpu: u8) {
    if !active() {
        assert_eq!(cpu, BSP);
        return;
    }
    let expected = match cpu {
        BSP => BSP_APIC_ID.load(Ordering::Acquire),
        cpu if (cpu as usize) < crate::cpu::count() => {
            AP_APIC_ID[cpu as usize].load(Ordering::Acquire)
        }
        _ => panic!("unregistered CPU"),
    };
    assert_ne!(expected, FREE, "unregistered CPU");
    assert_eq!(crate::cpu::id(), cpu, "kernel lock wrong CPU");
}

pub fn assert_current_owner() {
    if !active() {
        return;
    }
    let cpu = crate::cpu::id();
    assert_cpu_identity(cpu);
    assert_held(cpu);
}

pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

pub fn owner() -> Option<u8> {
    let owner = OWNER.load(Ordering::Acquire);
    (owner != FREE).then_some(owner)
}

pub fn bsp_wait_site() -> WaitSite {
    match BSP_WAIT.load(Ordering::Acquire) {
        0 => WaitSite::None,
        1 => WaitSite::Ata,
        2 => WaitSite::Nvme,
        3 => WaitSite::NicProbe,
        4 => WaitSite::NicSend,
        5 => WaitSite::Idle,
        6 => WaitSite::InstallerUsb,
        _ => panic!("invalid BSP wait site"),
    }
}

pub fn acquire(cpu: u8) {
    acquire_inner(cpu, None, None, None);
}

/// Uses the same ownership protocol, with a bound only for machine retirement.
pub fn acquire_for_retirement(start: u64) {
    acquire_inner(BSP, Some(start), None, None);
}

/// Pinned qualification/runtime continuations must fail closed on expiry:
/// protected state is inaccessible until this exact CPU owns the lock again.
pub fn acquire_until(cpu: u8, deadline: u64) {
    acquire_inner(cpu, None, None, Some(deadline));
}

fn check_deadline(deadline: Option<u64>) {
    assert!(
        deadline.is_none_or(before_deadline),
        "kernel lock continuation deadline expired"
    );
}

fn acquire_inner(
    cpu: u8,
    retirement_start: Option<u64>,
    device_start: Option<u64>,
    deadline: Option<u64>,
) {
    check_deadline(deadline);
    crate::smp_operator::check_bsp_failure(retirement_start);
    assert_cpu_identity(cpu);
    if !active() {
        assert_eq!(cpu, BSP, "AP cannot enter before kernel serialization");
        return;
    }
    // The retained kernel-only mapping continuation acquires with IF=1.
    // Only this measurement boot requires IF=0 to delimit completed spans.
    if crate::smp_bench::scale() || crate::smp_app_scale::enabled() {
        let flags: u64;
        unsafe {
            asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags));
        }
        assert_eq!(flags & (1 << 9), 0, "scale serialization requires IF clear");
    }
    assert_ne!(OWNER.load(Ordering::Relaxed), cpu, "recursive kernel lock");
    let mut attempt = crate::smp_measure::begin();
    let mut wait_start = None;
    loop {
        crate::smp_operator::check_bsp_failure(retirement_start);
        crate::smp_operator::check_stop();
        check_deadline(deadline);
        if device_start
            .is_some_and(|start| cycles().wrapping_sub(start) >= DEVICE_REACQUIRE_BOUND_TSC)
        {
            refuse_device_reacquire();
        }
        match OWNER.try_acquire(cpu) {
            Ok(_) => break,
            Err(owner) => {
                if attempt.epoch != 0 {
                    attempt.retries += 1;
                    attempt.contended |= owner != FREE;
                }
                if crate::smp_bench::mode() != 0 && wait_start.is_none() {
                    wait_start = Some(unsafe { core::arch::x86_64::_rdtsc() });
                }
                crate::smp_user::note_contention(cpu);
                core::hint::spin_loop();
            }
        }
    }
    crate::smp_operator::check_bsp_failure(retirement_start);
    check_deadline(deadline);
    crate::smp_measure::acquired(cpu, attempt);
    if let Some(start) = wait_start {
        crate::smp_bench::waited(
            cpu,
            unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start),
        );
    }
}

/// No protected state is available if an AP still owns the BKL. Keep the
/// published continuation and its CPU claim pinned and stop the BSP.
fn refuse_device_reacquire() -> ! {
    unsafe { asm!("cli", options(nomem, nostack)) };
    crate::serial::fatal_raw(b"DEVICE WAIT REFUSED reason=bkl-reacquire-timeout\n");
    crate::serial::fatal_restart_advice();
    // On the portable path drawing belongs to the BSP even without the BKL.
    // An AP user runtime can hold drawing authority, so leave its screen alone.
    if !crate::syscalls::user_smp_enabled() {
        crate::framebuffer::terminal_notice(
            "\nABSD stopped waiting for a device. Restart the computer.\n",
        );
    }
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) };
    }
}

pub fn release(cpu: u8) {
    assert_cpu_identity(cpu);
    if !active() {
        assert_eq!(cpu, BSP);
        return;
    }
    assert_eq!(
        OWNER.load(Ordering::Relaxed),
        cpu,
        "kernel lock owner mismatch"
    );
    crate::smp_measure::release(cpu);
    OWNER.release(cpu);
}

pub fn assert_held(cpu: u8) {
    if active() {
        assert_eq!(OWNER.load(Ordering::Acquire), cpu, "kernel lock absent");
    }
}

/// Called only by BSP user-entry stubs after the complete trap frame is
/// present, before any process-table or object access.
#[unsafe(no_mangle)]
pub extern "C" fn bsp_kernel_enter() {
    acquire(BSP);
}

/// Called by the final BSP return path after shared state and return data
/// have been committed. An owned task remains pinned until departure.
#[unsafe(no_mangle)]
pub extern "C" fn bsp_kernel_leave() {
    #[cfg(feature = "memory-object-experiment")]
    crate::syscalls::memory_object::flush_before_return(crate::cpu::current());
    release(BSP);
}

/// An uncalibrated cycle counter that does not depend on the timer tick
/// (`poll_gate`). The TSC is assumed present, as `device_wait` assumes.
pub fn cycles() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

pub fn before_deadline(deadline: u64) -> bool {
    cycles().wrapping_sub(deadline) >= (1 << 63)
}

/// PIC devices and the COM1 console belong to the BSP throughout this gate.
/// The AP has no device-call path even while the BSP has yielded its lock.
pub fn assert_bsp_device_access() {
    if !active() || crate::cpu::id() == BSP {
        return;
    }
    crate::cpu::refuse_application_processor();
}

/// A released-lock pre-issue poll must not turn a newly requested stop into
/// another device command. Boot-time probes have no process owner and cannot
/// receive a process stop.
pub fn current_stop_requested() -> bool {
    assert_held(BSP);
    let Some(pin) = current_wait_pin() else {
        return false;
    };
    let process = &unsafe { crate::sched::table() }.entries[pin.slot];
    assert!(matches!(
        process.stop,
        StopState::Active | StopState::Requested | StopState::Observed
    ));
    process.stop != StopState::Active
}

/// ATA IRQ or PIT progress, with a TSC backstop when both stop arriving.
pub fn wait_for_irq(site: WaitSite) -> bool {
    assert_eq!(site, WaitSite::Ata);
    let progress = wait_window(site, None, crate::device_wait::ata_interrupt);
    if !progress {
        crate::device_wait::report_stall();
    }
    progress
}

/// Tick-dependent polls must return even when no IRQ can wake HLT.
/// Preserve exactly the same resource pins and lock revalidation as IRQ waits.
pub fn poll_for_tick(site: WaitSite) -> bool {
    let progress = wait_window(site, None, crate::device_wait::tick);
    if !progress {
        crate::device_wait::report_stall();
    }
    progress
}

pub fn poll_installer_usb(wait: impl FnOnce() -> bool) -> bool {
    wait_window(WaitSite::InstallerUsb, None, wait)
}

/// Qualification only. Sample lock-free counters with IF set and the BKL
/// released, then restore IF clear before either reentry path.
pub fn wait_for_irq_until(site: WaitSite, deadline: u64, before_ap: u64, before_tick: u64) -> bool {
    let wait = || {
        unsafe { asm!("sti", options(nostack)) };
        let progress =
            absd_kernel::tick_wait::probe_progress(deadline, before_ap, before_tick, || {
                (crate::ap::lock_probe_count(), crate::sched::now(), cycles())
            });
        unsafe { asm!("cli", options(nostack)) };
        progress
    };
    if site == WaitSite::Idle {
        let mut progress = false;
        idle_window(Some(deadline), || progress = wait());
        progress
    } else {
        wait_window(site, Some(deadline), wait)
    }
}

fn reacquire(cpu: u8, deadline: Option<u64>) {
    if let Some(deadline) = deadline {
        acquire_until(cpu, deadline);
    } else {
        acquire(cpu);
    }
}

/// Keep the live task and device resources pinned across the BSP window.
/// No mutable process-table reference may cross this call. A caller deadline
/// and the device reacquisition bound both apply during contention.
fn wait_window(site: WaitSite, deadline: Option<u64>, wait: impl FnOnce() -> bool) -> bool {
    assert_bsp_device_access();
    assert!(site != WaitSite::None && site != WaitSite::Idle);
    if active() {
        assert_held(BSP);
        assert_eq!(bsp_wait_site(), WaitSite::None);
        let tick_before = crate::sched::now();
        WAIT_ENTERED[site as usize].fetch_add(1, Ordering::AcqRel);
        let pin = current_wait_pin();
        BSP_WAIT_SLOT.store(
            pin.map_or(crate::cpu::NO_TASK, |pin| pin.slot),
            Ordering::Relaxed,
        );
        BSP_WAIT_PID.store(pin.map_or(0, |pin| pin.pid), Ordering::Relaxed);
        BSP_WAIT_EPOCH.store(pin.map_or(0, |pin| pin.claim.epoch), Ordering::Relaxed);
        BSP_WAIT.store(site as u8, Ordering::Release);
        let ap_before = crate::smp_user::ap_calls();
        crate::smp_startup::snapshot_before_wait(site);
        release(BSP);
        #[cfg(feature = "smp-operator-controls")]
        crate::smp_operator::bsp_panic_control();
        crate::smp_user::device_window(site as usize, ap_before);
        let progress = wait();
        acquire_inner(BSP, None, Some(cycles()), deadline);
        crate::smp_measure::tag(crate::smp_measure::DEVICE);
        assert_eq!(bsp_wait_site(), site, "device continuation changed");
        assert_eq!(current_wait_pin(), pin, "device wait owner changed");
        if let Some(pin) = pin {
            let process = &unsafe { crate::sched::table() }.entries[pin.slot];
            // An already-issued command may complete after Requested. Its
            // owner remains pinned until the handler retires; the final
            // entry/return stop gate suppresses userspace resumption.
            assert!(matches!(
                process.stop,
                StopState::Active | StopState::Requested | StopState::Observed
            ));
        }
        assert_eq!(
            BSP_WAIT_SLOT.load(Ordering::Relaxed),
            pin.map_or(crate::cpu::NO_TASK, |pin| pin.slot)
        );
        assert_eq!(
            BSP_WAIT_PID.load(Ordering::Relaxed),
            pin.map_or(0, |pin| pin.pid)
        );
        assert_eq!(
            BSP_WAIT_EPOCH.load(Ordering::Relaxed),
            pin.map_or(0, |pin| pin.claim.epoch)
        );
        if crate::sched::now() > tick_before {
            WAIT_PIT_PROGRESS[site as usize].fetch_add(1, Ordering::AcqRel);
        }
        WAIT_REVALIDATED[site as usize].fetch_add(1, Ordering::AcqRel);
        BSP_WAIT.store(WaitSite::None as u8, Ordering::Release);
        return progress;
    }
    wait()
}

/// A bounded runtime-memory wait retains the caller's exact CPU claim while
/// allowing lock-free invalidation ACKs and ordinary interrupt progress.
#[cfg(feature = "memory-object-experiment")]
struct RuntimeWait(u64);

#[cfg(feature = "memory-object-experiment")]
impl absd_kernel::runtime_memory::WaitWindow for RuntimeWait {
    type Pin = Option<WaitPin>;

    fn current_cpu(&self) -> u8 {
        crate::cpu::id()
    }

    fn assert_held(&self, cpu: u8) {
        assert_held(cpu);
    }

    fn wait_pin(&self, cpu: u8) -> Self::Pin {
        current_wait_pin_on(cpu)
    }

    fn release(&mut self, cpu: u8) {
        release(cpu);
    }

    fn bounded_pause(&mut self) {
        unsafe { asm!("sti", "pause", "cli", options(nomem, nostack)) };
    }

    fn acquire(&mut self, cpu: u8) {
        acquire_until(cpu, self.0);
    }

    fn assert_wait_pin(&self, cpu: u8, pin: Self::Pin) {
        assert_eq!(
            current_wait_pin_on(cpu),
            pin,
            "runtime memory wait owner changed"
        );
    }
}

#[cfg(feature = "memory-object-experiment")]
pub fn runtime_memory_wait(deadline: u64) {
    absd_kernel::runtime_memory::runtime_memory_wait(&mut RuntimeWait(deadline));
}

/// Idle owns no task or device continuation. Returning from the interrupt
/// reacquires serialization before reading the run table or timers.
pub fn idle_wait() {
    idle_window(None, || {
        unsafe { asm!("sti", "hlt", "cli", options(nomem, nostack)) };
    });
}
fn idle_window(deadline: Option<u64>, wait: impl FnOnce()) {
    let tick_before = crate::sched::now();
    if active() {
        assert_held(BSP);
        assert_eq!(bsp_wait_site(), WaitSite::None);
        WAIT_ENTERED[WaitSite::Idle as usize].fetch_add(1, Ordering::AcqRel);
        BSP_WAIT.store(WaitSite::Idle as u8, Ordering::Release);
        release(BSP);
    }
    wait();
    if active() {
        reacquire(BSP, deadline);
        crate::smp_measure::tag(crate::smp_measure::IDLE);
        assert_eq!(bsp_wait_site(), WaitSite::Idle);
        if crate::sched::now() > tick_before {
            WAIT_PIT_PROGRESS[WaitSite::Idle as usize].fetch_add(1, Ordering::AcqRel);
        }
        WAIT_REVALIDATED[WaitSite::Idle as usize].fetch_add(1, Ordering::AcqRel);
        BSP_WAIT.store(WaitSite::None as u8, Ordering::Release);
    }
}

/// BKL-owned request publication precedes the AP IPI. The AP may observe it
/// without taking serialization, but only its post-pivot ACK permits drain.
pub fn signal_remote_stop(slot: usize, pid: u64, owner: CpuClaim) {
    if crate::smp_user::enabled() {
        assert_current_owner();
        crate::smp_user::signal_stop(slot, pid, owner);
    } else {
        assert_held(BSP);
        crate::ap::signal_stop(slot, pid, owner);
    }
}
