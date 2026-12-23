//! One immutable BSP timebase for protected installer waits, polling and scans.
use core::arch::{asm, x86_64::__cpuid};
use core::sync::atomic::{AtomicU64, Ordering};

static PER_MS: AtomicU64 = AtomicU64::new(0);
static PM_PORT: AtomicU64 = AtomicU64::new(0);
static RATED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn calibrate_installer(port: Option<u16>) {
    if let Some(port) = port {
        let read = || {
            let value: u32;
            // Only the checked, unique FADT's System I/O dword, before AP startup.
            unsafe {
                asm!("in eax, dx", in("dx") port, out("eax") value, options(nostack, preserves_flags));
            }
            value
        };
        if let Some(rate) = absd_kernel::tick_wait::pm_tsc_per_ms(read, crate::tsc_ordered) {
            PM_PORT.store(u64::from(port), Ordering::Relaxed);
            PER_MS.store(rate, Ordering::Release);
            return;
        }
    }
    if __cpuid(0).eax >= 0x15 {
        let leaf = __cpuid(0x15);
        let hz = (u64::from(leaf.ecx) * u64::from(leaf.ebx)).checked_div(u64::from(leaf.eax));
        if set_hz(hz) {
            RATED.store(true, Ordering::Relaxed);
        }
    }
}

pub fn set_hz(hz: Option<u64>) -> bool {
    let Some(hz @ 10_000_000..=10_000_000_000) = hz else {
        return false;
    };
    PER_MS.store(hz.div_ceil(1000), Ordering::Release);
    true
}

pub fn installer_clock_ready() -> bool {
    PER_MS.load(Ordering::Acquire) != 0
}

pub(super) fn milliseconds() -> Option<u64> {
    let rate = PER_MS.load(Ordering::Acquire);
    (rate != 0).then(|| crate::tsc_ordered() / rate)
}

pub fn describe_clock() {
    use core::fmt::Write;
    let port = PM_PORT.load(Ordering::Relaxed);
    if port != 0 {
        let _ = writeln!(
            crate::serial::Serial,
            "USB clock: TSC (ACPI PM timer {port:#x})"
        );
    } else if RATED.load(Ordering::Relaxed) {
        crate::serial::write("USB clock: TSC (CPUID)\n");
    } else {
        crate::serial::write("USB clock: TSC (PIT calibration)\n");
    }
}

// Inside the BSP device wait window. The iteration limit also bounds a
// stopped TSC. Do not treat exhaustion as a completed USB delay.
pub(super) fn wait() -> bool {
    let start = milliseconds();
    unsafe { asm!("sti", options(nostack)) };
    let mut advanced = false;
    for _ in 0..1_000_000 {
        if milliseconds() != start {
            advanced = true;
            break;
        }
        core::hint::spin_loop();
    }
    unsafe { asm!("cli", options(nostack)) };
    advanced
}
