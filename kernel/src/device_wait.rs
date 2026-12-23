//! Bounded replacement for HLT in tick-dependent device polls.
use core::sync::atomic::{AtomicBool, Ordering};

static REPORTED: AtomicBool = AtomicBool::new(false);

/// Caller has IF clear. Return with IF clear, including failure. The BSP
/// kernel-lock adapter releases/revalidates ownership around this window.
pub fn tick() -> bool {
    unsafe { core::arch::asm!("sti", options(nostack)) };
    let progress = absd_kernel::tick_wait::progress(
        || {
            (crate::timer_ticks.load(Ordering::Relaxed), unsafe {
                core::arch::x86_64::_rdtsc()
            })
        },
        core::hint::spin_loop,
    );
    unsafe { core::arch::asm!("cli", options(nostack)) };
    progress
}

/// An ATA IRQ or a PIT tick permits another status poll. Sample both with
/// IF clear so an interrupt already pending when we open the window counts.
pub fn ata_interrupt() -> bool {
    let sample = || {
        (
            (
                crate::timer_ticks.load(Ordering::Relaxed),
                crate::block::interrupts(),
            ),
            crate::kernel_lock::cycles(),
        )
    };
    let start = sample();
    unsafe { core::arch::asm!("sti", options(nostack)) };
    let progress = absd_kernel::tick_wait::progress_from(start, sample, core::hint::spin_loop);
    unsafe { core::arch::asm!("cli", options(nostack)) };
    progress
}

/// Emit after reacquiring the kernel lock; serial retains the line in KLOG.
pub fn report_stall() {
    if !REPORTED.swap(true, Ordering::Relaxed) {
        crate::serial::write(
            "DEVICE WAIT observation=tick-progress-unproven decision=refuse outcome=clock-stalled bound=4294967296-tsc-cycles\n",
        );
    }
}
