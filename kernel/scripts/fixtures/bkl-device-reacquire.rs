use core::arch::asm;
use std::cell::{Cell, RefCell};
use std::sync::atomic::Ordering;
#[path = "OWNER_LOCK_SOURCE"]
mod owner_lock;
use owner_lock::{FREE, OwnerLock};

thread_local! {
    static OWNER: OwnerLock = const { OwnerLock::new() };
    static NOW: Cell<u64> = const { Cell::new(u64::MAX - 1) };
    static TRIES: Cell<u64> = const { Cell::new(0) };
    static INTERRUPTS_DISABLED: Cell<bool> = const { Cell::new(false) };
    static AP_CONSOLE: Cell<bool> = const { Cell::new(false) };
    static SCREEN: RefCell<String> = const { RefCell::new(String::new()) };
    static UART_PRESENT: Cell<bool> = const { Cell::new(true) };
    static RAW: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static UART: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static RELEASE: Cell<bool> = const { Cell::new(false) };
}
const BSP: u8 = 0;
fn active() -> bool { true }
fn assert_cpu_identity(cpu: u8) { assert_eq!(cpu, BSP); }

mod smp_bench {
    pub fn scale() -> bool { false }
    pub fn mode() -> u8 { 0 }
    pub fn waited(_: u8, _: u64) { unreachable!(); }
}
mod smp_app_scale { pub fn enabled() -> bool { false } }
mod smp_measure {
    pub struct Attempt { pub epoch: u64, pub retries: u64, pub contended: bool }
    pub fn begin() -> Attempt { Attempt { epoch: 0, retries: 0, contended: false } }
    pub fn acquired(_: u8, _: Attempt) {}
}
mod smp_operator {
    pub fn check_bsp_failure(_: Option<u64>) {}
    pub fn check_stop() {}
}
mod smp_user {
    pub fn note_contention(_: u8) {
        let tries = super::TRIES.get() + 1;
        super::TRIES.set(tries);
        if tries == 2 && super::RELEASE.get() {
            super::OWNER.with(|lock| lock.release(1));
        }
        assert!(tries < 8, "reacquisition kept spinning past its bound");
    }
}
fn cycles() -> u64 {
    let now = NOW.get();
    NOW.set(now.wrapping_add(1 << 32));
    now
}
mod syscalls {
    pub fn user_smp_enabled() -> bool { super::AP_CONSOLE.get() }
}
mod framebuffer {
    pub fn terminal_notice(text: &str) {
        assert!(super::INTERRUPTS_DISABLED.get());
        assert!(!super::AP_CONSOLE.get());
        super::SCREEN.with_borrow_mut(|screen| screen.push_str(text));
    }
}
mod serial {
    pub fn fatal_restart_advice() {}
    pub fn fatal_raw(text: &[u8]) {
        assert!(super::INTERRUPTS_DISABLED.get());
        super::RAW.with_borrow_mut(|raw| raw.extend_from_slice(text));
        if super::UART_PRESENT.get() {
            super::UART.with_borrow_mut(|uart| uart.extend_from_slice(text));
        }
    }
}
fn disable_interrupts() {
    INTERRUPTS_DISABLED.set(true);
}
struct Halt;
fn halt() -> ! {
    assert!(INTERRUPTS_DISABLED.get());
    OWNER.with(|lock| assert_eq!(lock.load(Ordering::Acquire), 1));
    std::panic::panic_any(Halt);
}

REFUSAL

ACQUIRE
INNER
fn device_reacquire(deadline: Option<u64>) {
    DEVICE_REACQUIRE
}

const REFUSED: &[u8] = b"DEVICE WAIT REFUSED reason=bkl-reacquire-timeout\n";

fn refuse_with_ap_owning_lock() {
    OWNER.with(|lock| lock.initialize(1));
    let stopped = std::panic::catch_unwind(|| device_reacquire(None)).expect_err("timeout must halt");
    assert!(stopped.is::<Halt>());
    assert_eq!(RAW.take(), REFUSED);
}

#[test]
fn silent_lock_owner_preserves_ownership_and_refuses_on_screen_without_uart() {
    UART_PRESENT.set(false);
    refuse_with_ap_owning_lock();
    assert!(UART.take().is_empty());
    assert_eq!(
        SCREEN.take(),
        "\nABSD stopped waiting for a device. Restart the computer.\n",
    );
}

#[test]
fn ap_console_authority_keeps_refusal_on_raw_path() {
    AP_CONSOLE.set(true);
    refuse_with_ap_owning_lock();
    assert_eq!(UART.take(), REFUSED);
    assert!(SCREEN.take().is_empty());
}

#[test]
fn owner_releases_before_the_bound() {
    OWNER.with(|lock| lock.initialize(1));
    RELEASE.set(true);
    device_reacquire(None);
    assert_eq!(OWNER.with(|lock| lock.load(Ordering::Acquire)), BSP);
    assert!(RAW.take().is_empty());
    assert!(SCREEN.take().is_empty());
}

#[test]
#[should_panic(expected = "kernel lock continuation deadline expired")]
fn earlier_caller_deadline_stops_a_contended_device_wait_across_wrap() {
    OWNER.with(|lock| lock.initialize(1));
    // Cycle reads advance by 2^32. The caller expires after one failed
    // acquisition, before the separate device bound can fire.
    let deadline = NOW.get().wrapping_add(4 << 32);
    device_reacquire(Some(deadline));
}
