//! Test machinery only (`arm64-serial-stall-fixture`, never in a release): the
//! console reports "no room" (PL011 FR.TXFF set, DW-APB LSR.THRE clear), as a
//! UART whose consumer has stopped does, from the `AFTER`-th byte written for
//! `MS` milliseconds of the generic counter (0: for the rest of the boot).
//! QEMU's PL011 cannot model this: it never sets TXFF, and a stalled chardev
//! blocks the vCPU thread inside QEMU (`qemu_chr_fe_write_all`), whatever the
//! guest does. The real status register is still read on every check.
//! Build-time parameters: `ABSD_ARM_SERIAL_STALL_AFTER` (default 2048) and
//! `ABSD_ARM_SERIAL_STALL_MS` (default 0).
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

const fn parse(text: Option<&str>, default: u64) -> u64 {
    let Some(text) = text else { return default };
    let bytes = text.as_bytes();
    let mut value = 0u64;
    let mut index = 0;
    while index < bytes.len() {
        assert!(bytes[index].is_ascii_digit());
        value = value * 10 + (bytes[index] - b'0') as u64;
        index += 1;
    }
    value
}
const AFTER: u64 = parse(option_env!("ABSD_ARM_SERIAL_STALL_AFTER"), 2048);
const MS: u64 = parse(option_env!("ABSD_ARM_SERIAL_STALL_MS"), 0);
static WRITTEN: AtomicU64 = AtomicU64::new(0);
/// Counter value when the stall began; 0 before it.
static START: AtomicU64 = AtomicU64::new(0);

fn counter() -> (u64, u64) {
    let (now, freq): (u64, u64);
    unsafe {
        asm!("isb", "mrs {}, cntpct_el0", out(reg) now);
        asm!("mrs {}, cntfrq_el0", out(reg) freq);
    }
    (now, freq)
}

/// One byte reached the data register.
pub fn wrote() {
    // Before translation only the BSP writes. Avoid an exclusive access
    // to Device memory, just as the early console does.
    let written = if unsafe { crate::BOOT_ROOT == 0 } {
        let next = WRITTEN.load(Ordering::Relaxed) + 1;
        WRITTEN.store(next, Ordering::Relaxed);
        next
    } else {
        WRITTEN.fetch_add(1, Ordering::Relaxed) + 1
    };
    if written == AFTER {
        START.store(counter().0.max(1), Ordering::Relaxed);
    }
}

/// The injected consumer stall is in effect now.
pub fn stalled() -> bool {
    let start = START.load(Ordering::Relaxed);
    if start == 0 {
        return false;
    }
    let (now, freq) = counter();
    MS == 0 || now.wrapping_sub(start) < MS * freq / 1000
}
