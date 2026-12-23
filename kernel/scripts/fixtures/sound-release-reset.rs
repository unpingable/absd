#![allow(dead_code)]
extern crate self as absd_kernel;
use core::ptr::{addr_of, addr_of_mut, read_volatile};
use std::cell::Cell;
use std::fmt::Write;

mod serial {
    pub struct Serial;
    impl std::fmt::Write for Serial {
        fn write_str(&mut self, _: &str) -> std::fmt::Result { Ok(()) }
    }
}

static TIMER_TSC_CYCLES: u64 = 1;
thread_local! {
    static RESET_WORKS: Cell<bool> = const { Cell::new(false) };
    static RESET_WRITES: Cell<u64> = const { Cell::new(0) };
    static STATUS_READS: Cell<u64> = const { Cell::new(0) };
    static FENCED: Cell<Option<bool>> = const { Cell::new(None) };
    static TSC: Cell<u64> = const { Cell::new(0) };
}

fn tsc_ordered() -> u64 {
    let tsc = TSC.get() + 50;
    TSC.set(tsc);
    tsc
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { Absent, Unsupported, Device, Timeout, Full }
#[derive(Clone, Copy)]
struct Common { address: u64 }
#[derive(Clone, Copy)]
struct Capabilities { common: Common }
struct Driver {
    caps: Option<Capabilities>,
    function: Option<u8>,
    failed: bool,
    stopping: bool,
    running: bool,
    stream: u32,
}
static mut DRIVER: Driver = Driver {
    caps: Some(Capabilities { common: Common { address: 0x100 } }),
    function: Some(7), failed: false, stopping: false, running: true, stream: 1,
};
impl Driver {
    fn poll(&mut self) -> Result<(), Error> { Ok(()) }
    fn control(&mut self, command: &[u32; 2], _: usize) -> Result<(), Error> {
        assert_eq!(command[1], 1);
        if command[0] == wire::RELEASE { Err(Error::Timeout) } else { Ok(()) }
    }
}
mod wire {
    pub const STOP: u32 = 1;
    pub const RELEASE: u32 = 2;
    pub fn command(kind: u32, stream: u32) -> [u32; 2] { [kind, stream] }
}
struct Queue;
impl Queue {
    fn outstanding(&self) -> usize { 0 }
}
fn queue(_: usize) -> Queue { Queue }

fn w8(address: u64, value: u8) {
    assert_eq!((address, value), (0x114, 0));
    RESET_WRITES.set(RESET_WRITES.get() + 1);
}
fn r8(address: u64) -> u8 {
    assert_eq!(address, 0x114);
    assert_ne!(RESET_WRITES.get(), 0);
    STATUS_READS.set(STATUS_READS.get() + 1);
    if RESET_WORKS.get() { 0 } else { 15 }
}
mod kernel_lock {
    pub fn assert_bsp_device_access() {}
}
mod stop_authority {
    pub enum Path { SoundStop }
}
mod contain {
    pub fn fence(_: super::stop_authority::Path, function: u8, idle: bool) {
        assert_eq!(function, 7);
        assert_eq!(super::FENCED.replace(Some(idle)), None);
    }
}

// BOUNDED
// QUARANTINE
// STOP

#[test]
fn release_expiry_fences_with_the_observed_reset_result() {
    for confirmed in [true, false] {
        RESET_WORKS.set(confirmed);
        RESET_WRITES.set(0);
        STATUS_READS.set(0);
        FENCED.set(None);
        let driver = unsafe { &mut *addr_of_mut!(DRIVER) };
        driver.failed = false;
        driver.stopping = false;
        driver.running = true;
        assert_eq!(stop(), Err(Error::Timeout));
        assert_eq!(RESET_WRITES.get(), 1);
        assert_eq!(FENCED.get(), Some(confirmed), "fence lacks the actual reset witness");
        assert!(STATUS_READS.get() > 0);
        let driver = unsafe { &*addr_of!(DRIVER) };
        assert!(driver.failed && driver.stopping && !driver.running);
    }
}
