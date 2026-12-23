//! Four bounded, kernel-owned AP lifecycle cases.  These are qualification
//! fixtures, not an AP process scheduler or a userspace admission interface.

use crate::{ap, cpu, kernel_lock, sched, serial};
#[cfg(feature = "test-init")]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[cfg(feature = "test-init")]
#[path = "smp_stopped_wake_fixture.rs"]
mod stopped_wake;
#[cfg(feature = "test-init")]
pub(crate) use stopped_wake::stopped_pipe_wake_control;

#[cfg(feature = "test-init")]
#[path = "smp_created_stop_fixture.rs"]
mod created_stop;
#[cfg(feature = "test-init")]
pub(crate) use created_stop::{install_created_stop, on_bsp_spawner_departed, prepublication_gap};

#[cfg(feature = "test-init")]
#[path = "smp_lifecycle_drain_fixture.rs"]
mod lifecycle_drain;
#[cfg(feature = "test-init")]
pub(crate) use lifecycle_drain::on_drain;

#[cfg(feature = "test-init")]
#[path = "smp_lifecycle_fixture.rs"]
mod lifecycle;
#[cfg(feature = "test-init")]
pub(crate) use lifecycle::{after_publication, install, record_remote_request};

#[cfg(feature = "test-init")]
static EXPECTED_PID: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-init")]
static EXPECTED_SLOT: AtomicUsize = AtomicUsize::new(usize::MAX);
#[cfg(feature = "test-init")]
static NEXT_MODE: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "test-init")]
static DRAINED: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "test-init")]
static MAPPING_PIN: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "test-init")]
static CREATED_PID: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-init")]
static CREATED_ABORTED: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "test-init")]
static STOPPED_WAKE_REFUSED: AtomicUsize = AtomicUsize::new(0);
static WAIT_QUALIFICATION_REQUIRED: AtomicBool = AtomicBool::new(false);
static WAIT_CASES: AtomicUsize = AtomicUsize::new(0);
static DEVICE_FIRST_POLL_ARMED: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "test-init")]
static STOP_REQUEST_PID: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-init")]
static STOP_REQUEST_SLOT: AtomicUsize = AtomicUsize::new(usize::MAX);
#[cfg(feature = "test-init")]
static STOP_REQUEST_EPOCH: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-init")]
static STOP_REQUEST_TICK: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-init")]
static STOP_OBSERVED_BASE: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-init")]
static STOP_ACK_BASE: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-init")]
static STOP_TRACE_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "test-init")]
static MAX_STOP_FENCE_TICKS: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "test-init")]
pub fn stop_trace_count() -> usize {
    STOP_TRACE_COUNT.load(Ordering::Acquire)
}

#[cfg(feature = "test-init")]
pub fn max_stop_fence_ticks() -> u64 {
    MAX_STOP_FENCE_TICKS.load(Ordering::Acquire)
}

pub fn wait_sites_failed() -> bool {
    WAIT_QUALIFICATION_REQUIRED.load(Ordering::Acquire) && WAIT_CASES.load(Ordering::Acquire) != 5
}

/// Opt-in qualification only. The command paths call `device_first_poll`
/// after submitting real work, while their controller and transfer buffers
/// are still live. Probes happen before the AP starts and are not armed.
pub fn arm_device_first_polls() {
    kernel_lock::assert_held(kernel_lock::BSP);
    assert_eq!(cpu::current(), cpu::NO_TASK);
    assert_eq!(DEVICE_FIRST_POLL_ARMED.swap(0b1_0110, Ordering::AcqRel), 0);
}

pub fn device_first_poll(site: kernel_lock::WaitSite) {
    crate::smp_user::device_first_poll(site);
    let bit = match site {
        kernel_lock::WaitSite::Ata => 1 << 1,
        kernel_lock::WaitSite::Nvme => 1 << 2,
        kernel_lock::WaitSite::NicSend => 1 << 4,
        _ => panic!("invalid device first-poll site"),
    };
    if DEVICE_FIRST_POLL_ARMED.fetch_and(!bit, Ordering::AcqRel) & bit == 0 {
        return;
    }
    kernel_lock::assert_held(kernel_lock::BSP);
    assert_ne!(cpu::current(), cpu::NO_TASK, "device wait lacks task owner");
    let before = kernel_lock::wait_evidence(site);
    wait_for_probe(site);
    let after = kernel_lock::wait_evidence(site);
    assert!(after.entered > before.entered);
    assert_eq!(
        after.entered - before.entered,
        after.revalidated - before.revalidated
    );
    assert!(after.pit_progress > before.pit_progress);
    serial::write("SMP DEVICE_WAIT site=");
    serial::write(wait_site_name(site));
    serial::write(" mode=injected-first-poll entered=");
    serial::decimal(after.entered - before.entered);
    serial::write(" pit_progress=");
    serial::decimal(after.pit_progress - before.pit_progress);
    serial::write(" revalidated=");
    serial::decimal(after.revalidated - before.revalidated);
    serial::write(" ap_lock=1 owner=BSP completion=unchecked\n");
}

fn wait_for_probe(site: kernel_lock::WaitSite) {
    let before_ap = ap::lock_probe_count();
    let before_tick = sched::now();
    let deadline = ap::start_lock_probe();
    if !kernel_lock::wait_for_irq_until(site, deadline, before_ap, before_tick) {
        // Revalidated, but a device operation may still be outstanding.
        // End this boot without issuing another probe or resuming the task.
        serial::write("SMP WAIT REFUSED site=");
        serial::write(wait_site_name(site));
        serial::write(" ap_lock=");
        serial::decimal(ap::lock_probe_count() - before_ap);
        serial::write(" pit_ticks=");
        serial::decimal(sched::now() - before_tick);
        serial::write("\n");
        crate::exit_qemu(1);
    }
}

fn wait_site_name(site: kernel_lock::WaitSite) -> &'static str {
    match site {
        kernel_lock::WaitSite::Ata => "ata",
        kernel_lock::WaitSite::Nvme => "nvme",
        kernel_lock::WaitSite::NicProbe => "nic_probe",
        kernel_lock::WaitSite::NicSend => "nic_send",
        kernel_lock::WaitSite::Idle => "idle",
        kernel_lock::WaitSite::InstallerUsb => "installer_usb",
        kernel_lock::WaitSite::None => panic!("invalid wait qualification site"),
    }
}

/// Fixed local-VM substitution cases use each production wait boundary with
/// no device command outstanding. BSP releases serialization while polling with IF set;
/// the AP acquires it once, PIT advances, and BSP validates
/// the same continuation on reacquisition. Real device completions are
/// separately qualified with the ATA/NVMe/NIC test boots.
pub fn qualify_wait_sites() {
    WAIT_QUALIFICATION_REQUIRED.store(true, Ordering::Release);
    kernel_lock::assert_held(kernel_lock::BSP);
    assert_eq!(cpu::current(), cpu::NO_TASK);
    for site in [
        kernel_lock::WaitSite::Ata,
        kernel_lock::WaitSite::Nvme,
        kernel_lock::WaitSite::NicProbe,
        kernel_lock::WaitSite::NicSend,
        kernel_lock::WaitSite::Idle,
    ] {
        let before = kernel_lock::wait_evidence(site);
        wait_for_probe(site);
        let after = kernel_lock::wait_evidence(site);
        assert!(after.entered > before.entered);
        assert_eq!(
            after.entered - before.entered,
            after.revalidated - before.revalidated
        );
        assert!(after.pit_progress > before.pit_progress);
        assert_eq!(kernel_lock::owner(), Some(kernel_lock::BSP));
        WAIT_CASES.fetch_add(1, Ordering::AcqRel);
        serial::write("SMP WAIT site=");
        serial::write(wait_site_name(site));
        serial::write(" mode=synthetic entered=");
        serial::decimal(after.entered - before.entered);
        serial::write(" pit_progress=");
        serial::decimal(after.pit_progress - before.pit_progress);
        serial::write(" ap_lock=1 owner=BSP\n");
    }
}

#[cfg(feature = "test-init")]
pub fn created_aborted() -> usize {
    CREATED_ABORTED.load(Ordering::Acquire)
}

#[cfg(feature = "test-init")]
pub fn stopped_wake_refused() -> usize {
    STOPPED_WAKE_REFUSED.load(Ordering::Acquire)
}

#[cfg(feature = "test-init")]
pub fn drained() -> usize {
    DRAINED.load(Ordering::Acquire)
}

#[cfg(feature = "test-init")]
pub fn mapping_pin() -> bool {
    MAPPING_PIN.load(Ordering::Acquire)
}
