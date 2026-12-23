use std::{
    arch::asm,
    cell::Cell as Clock,
    sync::atomic::{AtomicU64, Ordering},
};
static NOW: AtomicU64 = AtomicU64::new(0);
fn time() -> u64 {
    NOW.load(Ordering::Relaxed)
}
fn set_time(tick: u64) {
    NOW.store(tick, Ordering::Relaxed);
}
fn before_deadline(end: u64) -> bool {
    time() < end
}
fn timeout_before(end: u64) -> Result<u64, Error> {
    remaining_wait(end, u64::MAX)
}
fn yield_now() {
    NOW.fetch_add(1, Ordering::Relaxed);
}
#[derive(Debug, PartialEq, Eq)]
enum Error {
    Timeout,
    Invalid,
    Again,
}
#[derive(Clone, Copy)]
struct Child(u64);
impl Child {
    fn raw(self) -> u64 {
        self.0
    }
}
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Killed,
    Exited(u64),
}
#[derive(Clone, Copy)]
struct Console;
impl Console {
    fn line(self, _: std::fmt::Arguments<'_>) -> Result<(), Error> {
        Ok(())
    }
}

mod readiness {
    use super::*;
    pub(crate) struct Cell;
    impl Cell {
        fn read(self: &Self) -> Result<(u64, u64), Error> {
            Ok((time(), if time() >= 1200 { 40 } else { 1 }))
        }
        fn wait_change_timeout(&self, _: u64, ticks: u64) -> Result<u64, Error> {
            set_time(time() + 400.min(ticks + 1));
            Ok(time())
        }
    }
    // INCLUDE readiness
    #[test]
    fn wrong_versions_use_one_window() {
        set_time(0);
        assert_eq!(until(Cell, 40), Err(Error::Timeout));
        assert_eq!(time(), 1001);
    }
}

mod console {
    use super::*;
    // INCLUDE console
    #[test]
    fn same_console_trap_keeps_original_deadline() {
        let first = write_deadline(10, 7, None);
        assert_eq!(first, 18);
        let last = write_deadline(18, 7, Some(first));
        assert_eq!(last, first);
    }
}

mod dma {
    use super::*;
    struct Regs;
    fn fresh_deadline() -> PollDeadline {
        PollDeadline::new(0, time(), 601, 100)
    }
    impl Regs {
        fn stop_engine(&self, limit: PollDeadline) -> bool {
            set_time(75);
            !limit.expired(0, time())
        }
        fn stop_fis(&self, limit: PollDeadline) -> bool {
            set_time(100);
            !limit.expired(0, time())
        }
        // INCLUDE dma
    }
    #[test]
    fn second_stop_hop_uses_first_hops_window() {
        set_time(0);
        // PIT never moved. CR cleared in time; FR cleared at expiry.
        assert!(!Regs.stop_engines(fresh_deadline()));
        let wrapped = PollDeadline::new(u64::MAX - 1, 0, 4, 10);
        assert!(!wrapped.expired(1, 0));
        assert!(wrapped.expired(2, 0));
    }
}

mod command {
    use super::*;
    use std::cell::UnsafeCell;
    use std::sync::atomic::{AtomicBool, Ordering, fence};

    const PX_CI: u64 = 1;
    const PX_IS: u64 = 2;
    const PX_TFD: u64 = 3;
    const COMMAND_TICKS: u64 = 10;
    static LAST_SUBMITTED: AtomicBool = AtomicBool::new(false);
    static PRETEND_TIMEOUT: AtomicBool = AtomicBool::new(false);
    thread_local! {
        static HEADER: UnsafeCell<[u32; 4]> = const { UnsafeCell::new([0; 4]) };
        static TABLE: UnsafeCell<[u32; 64]> = const { UnsafeCell::new([0; 64]) };
        static ACK: Clock<Option<u32>> = const { Clock::new(None) };
    }

    #[derive(Clone, Copy)]
    struct Op;
    #[derive(Debug, PartialEq)]
    enum Completion { Done, Timeout }

    mod rules {
        use super::*;
        pub const TFD_BSY: u32 = 0x80;
        pub const TFD_DRQ: u32 = 8;
        pub const IS_TFES: u32 = 1 << 30;
        pub const IS_PCS: u32 = 1 << 6;
        pub const IS_PRCS: u32 = 1 << 22;
        pub fn header_dw0(_: Op) -> u32 { 0 }
        pub fn register_fis(_: Op) -> [u8; 20] { [0; 20] }
        pub fn prdt_dbc(_: Op) -> Option<u32> { None }
        pub fn judge(_: Op, issued_clear: bool, _: u32, _: u32, _: u32) -> Completion {
            if issued_clear { Completion::Done } else { Completion::Timeout }
        }
    }

    struct Regs;
    impl Regs {
        fn read(&self, register: u64) -> u32 {
            u32::from(register == PX_CI && time() <= COMMAND_TICKS)
        }
        fn write(&self, register: u64, value: u32) {
            assert_eq!(register, PX_IS);
            assert_eq!(ACK.replace(Some(value)), None);
        }
        fn poll(&self, deadline: PollDeadline, done: impl Fn(&Regs) -> bool) -> bool {
            assert!(!done(self));
            set_time(COMMAND_TICKS);
            assert!(deadline.expired(time(), time()));
            set_time(COMMAND_TICKS + 1);
            false
        }
    }

    fn list(_: usize) -> u64 { HEADER.with(|header| header.get() as u64) }
    fn table(_: usize) -> u64 { TABLE.with(|table| table.get() as u64) }
    fn zero(address: u64, bytes: usize) {
        unsafe { (address as *mut u8).write_bytes(0, bytes) };
    }
    fn link_session_check(_: &Regs) -> Result<(), ()> { Ok(()) }
    fn poll_deadline(ticks: u64) -> PollDeadline { PollDeadline::new(time(), time(), ticks, ticks) }

    type AhciError = ();
    struct InstallerGuard<'a>(&'a ());
    impl InstallerGuard<'_> {
        fn submit(&mut self, _: &Regs) -> Result<(), AhciError> { unreachable!() }
    }
    impl Regs {
        fn try_write(&self, register: u64, value: u32) -> bool {
            assert_eq!((register, value), (PX_CI, 1));
            true
        }
    }
    // INCLUDE command
    #[test]
    fn late_ahci_completion_does_not_authorize_success() {
        for scan in [false, true] {
            storage_scan::MODE.set(Some(scan));
            set_time(0);
            assert_eq!(issue(&Regs, 0, Op, 0, None), Ok((Completion::Timeout, true)));
            assert!(LAST_SUBMITTED.load(Ordering::Relaxed));
            let mask = if scan { !(rules::IS_PCS | rules::IS_PRCS) } else { u32::MAX };
            assert_eq!(ACK.take(), Some(mask));
        }
        storage_scan::MODE.set(None);
    }
}

struct ForeignRequestV3;
mod foreign {
    use super::*;
    pub fn read(_: u64) -> Result<ForeignRequestV3, Error> {
        Err(Error::Again)
    }
    // INCLUDE foreign
    #[test]
    fn foreign_idle_poll_reaches_outer_deadline() {
        set_time(0);
        assert!(matches!(next_request(Child(1), 12), Err(Error::Timeout)));
        assert_eq!(time(), 11);
    }
}

mod probe {
    use super::*;
    fn kill(_: Child) -> Result<(), Error> {
        assert_eq!(time(), 5001);
        set_time(5002);
        Ok(())
    }
    fn wait_timeout(_: Option<Child>, ticks: u64) -> Result<Outcome, Error> {
        match time() {
            0 => {
                assert_eq!(ticks, 5000);
                set_time(ticks + 1);
                Err(Error::Timeout)
            }
            5002 => {
                assert_eq!(ticks, 1000);
                Ok(Outcome::Killed)
            }
            _ => panic!("unexpected wait"),
        }
    }
    // INCLUDE probe
    #[test]
    fn missing_child_outcome_triggers_bounded_stop() {
        set_time(0);
        assert_eq!(wait_probe(Child(1), 5000), Err(Error::Timeout));
        assert_eq!(time(), 5002);
    }
}

mod broker {
    use super::*;
    const RECLAIM_TICKS: u64 = 1000;
    const MAX_BROKERED: usize = 2;
    #[derive(Clone, Copy)]
    struct Brokered {
        active: bool,
        child: Child,
        requester: usize,
        channel: Option<usize>,
        pid: u64,
        slot: u8,
    }
    struct Requester {
        active: bool,
        open: bool,
    }
    struct Stats {
        reclaimed: u64,
    }
    struct Broker {
        brokered: [Brokered; 2],
        requesters: [Requester; 2],
        stats: Stats,
    }
    const fn entry(pid: u64, requester: usize, channel: Option<usize>) -> Brokered {
        Brokered {
            active: true,
            child: Child(pid),
            requester,
            channel,
            pid,
            slot: 0,
        }
    }
    static mut BROKER: Broker = Broker {
        brokered: [entry(1, 0, Some(1)), entry(2, 1, None)],
        requesters: [const {
            Requester {
                active: true,
                open: true,
            }
        }; 2],
        stats: Stats { reclaimed: 0 },
    };
    fn broker() -> &'static mut Broker {
        unsafe { &mut *core::ptr::addr_of_mut!(BROKER) }
    }
    fn kill(_: Child) -> Result<(), Error> {
        Ok(())
    }
    fn discard_requester(id: usize) {
        broker().requesters[id].active = false;
    }
    fn status_of(_: Outcome) -> i64 {
        -1
    }
    fn wait_timeout(child: Option<Child>, ticks: u64) -> Result<Outcome, Error> {
        assert_eq!(child.unwrap().raw(), 2);
        assert_eq!(ticks, 6);
        set_time(time() + ticks + 1);
        Err(Error::Timeout)
    }
    // INCLUDE broker
    #[test]
    fn recursive_retirement_spends_remaining_window() {
        set_time(100);
        assert_eq!(close_requester(Console, 0, 107), Err("broker cleanup reap"));
        assert_eq!(time(), 107);
        assert!(broker().brokered.iter().all(|child| child.active));
        assert_eq!(broker().brokered[0].channel, Some(1));
        assert_eq!(broker().stats.reclaimed, 0);
    }
}

mod durable {
    use super::*;
    use std::fmt::Write;
    type LineBuffer = String;
    #[derive(Debug, PartialEq, Eq)]
    struct InitFailure(&'static str, u64);
    impl InitFailure {
        fn during_generation(step: &'static str, generation: u64) -> Self {
            Self(step, generation)
        }
    }
    impl From<&'static str> for InitFailure {
        fn from(step: &'static str) -> Self {
            Self(step, 0)
        }
    }
    pub(crate) struct Cell;
    impl Cell {
        fn create(_: u64) -> Result<Self, Error> {
            Ok(Self)
        }
        fn raw(&self) -> u64 {
            1
        }
    }
    struct SpawnHandleCopy;
    impl SpawnHandleCopy {
        fn new(_: u64, _: u64) -> Self {
            Self
        }
    }
    const RIGHT_READ: u64 = 1;
    const RIGHT_WRITE: u64 = 2;
    const EXTERNAL_INPUT: &[u8] = b"";
    const BATCH_INPUT_SELECTOR: &[u8] = b"batch";
    const EXTERNAL_READER_PRESENT: bool = false;
    const ENROLL_STREAM: bool = false;
    enum Party {
        Worker(u64),
    }
    mod program {
        pub const EXTERNAL_WORKLOAD: u64 = 1;
        pub const DURABLE_WORKER_ABORT_STATUS: u64 = 41;
        pub const DURABLE_MAX_GENERATIONS: u64 = 4;
        pub fn durable_replacement_step(s: u64) -> u64 {
            s + 1
        }
    }
    mod broker {
        use super::*;
        pub struct Stats {
            pub requests: u64,
            pub dropped: u64,
            pub started: u64,
            pub refused: u64,
            pub exited: u64,
            pub reclaimed: u64,
        }
        pub fn enabled() -> bool {
            false
        }
        pub fn check_policy() -> Result<(), &'static str> {
            unreachable!()
        }
        pub fn close_worker(_: Console) -> Result<(), &'static str> {
            unreachable!()
        }
        pub fn idle() -> bool {
            unreachable!()
        }
        pub fn stats() -> Stats {
            unreachable!()
        }
    }
    fn reserve_multicore_service() -> Result<(), &'static str> {
        Ok(())
    }
    fn worker_nic() -> u64 {
        0
    }
    fn external_wait_ticks(_: Party, _: bool) -> u64 {
        100
    }
    fn no_live_descendant(end: u64) -> Result<(), &'static str> {
        assert_eq!(end, 100);
        Ok(())
    }
    fn run_reader(_: Console, _: u64, _: u64) -> Result<(), &'static str> {
        unreachable!()
    }
    fn close(_: u64) -> Result<(), Error> {
        Ok(())
    }
    fn external_line(_: Console, _: &LineBuffer) -> Result<(), &'static str> {
        unreachable!()
    }
    fn run_external_with(
        _: Console,
        _: bool,
        _: u64,
        _: &[SpawnHandleCopy],
        _: &[u8],
        Party::Worker(generation): Party,
        deadline: Option<u64>,
    ) -> Result<Outcome, &'static str> {
        assert_eq!(deadline, Some(100));
        if generation == 1 {
            set_time(90);
            return Ok(Outcome::Exited(program::DURABLE_WORKER_ABORT_STATUS));
        }
        assert_eq!(generation, 2);
        assert_eq!(time(), 90);
        Err("external workload deadline")
    }
    // INCLUDE durable
    #[test]
    fn replacement_inherits_remaining_workload_window() {
        set_time(0);
        assert_eq!(
            run_durable(Console, 1, 1, 1),
            Err(InitFailure("external workload deadline", 2))
        );
    }
}

mod smp_operator {
    pub fn check_bsp_failure(_: Option<u64>) {}
    pub fn check_stop() {}
}
mod smp_bench {
    pub fn scale() -> bool {
        false
    }
    pub fn mode() -> u8 {
        0
    }
    pub fn waited(_: u8, _: u64) {}
}
mod smp_app_scale {
    pub fn enabled() -> bool {
        false
    }
}
mod smp_user {
    pub fn note_contention(_: u8) {}
}
mod smp_measure {
    pub struct Attempt {
        pub epoch: u64,
        pub retries: u64,
        pub contended: bool,
    }
    pub fn begin() -> Attempt {
        Attempt {
            epoch: 0,
            retries: 0,
            contended: false,
        }
    }
    pub fn acquired(_: u8, _: Attempt) {}
}
mod lock {
    use super::*;
    fn active() -> bool {
        true
    }
    fn assert_cpu_identity(_: u8) {}
    const BSP: u8 = 0;
    const FREE: u8 = 255;
    struct Owner;
    static OWNER: Owner = Owner;
    impl Owner {
        fn load(&self, _: Ordering) -> u8 {
            1
        }
        fn try_acquire(&self, _: u8) -> Result<(), u8> {
            yield_now();
            if time() < 5 { Err(1) } else { Ok(()) }
        }
    }
    const DEVICE_REACQUIRE_BOUND_TSC: u64 = 100;
    fn cycles() -> u64 { time() }
    fn refuse_device_reacquire() -> ! { panic!("device reacquire expired") }
    // INCLUDE lock
    #[test]
    fn contention_consumes_continuation_budget() {
        set_time(0);
        assert!(std::panic::catch_unwind(|| acquire_inner(0, None, Some(0), Some(3))).is_err());
        assert_eq!(time(), 3);
    }
}

mod mwm {
    use super::*;
    // INCLUDE mwm
    #[test]
    fn late_ack_cannot_begin_trailing_poll() {
        let now = Clock::new(0);
        let reads = Clock::new(0);
        let read = |bytes: &mut [u8], ticks| {
            reads.set(reads.get() + 1);
            if reads.get() == 1 {
                assert_eq!(ticks, 9);
                now.set(9);
                bytes[..3].copy_from_slice(b"GO\n");
                Ok(3)
            } else {
                now.set(10);
                Err("timeout")
            }
        };
        assert_eq!(
            wait_ack_until_with(read, || now.get(), 10),
            Err("acknowledgement timeout")
        );
        assert_eq!(reads.get(), 1);
    }
}

mod wrap {
    fn cycles() -> u64 { super::time() }
    // INCLUDE wrap
    #[test]
    fn deadline_order_survives_counter_wrap() {
        super::set_time(u64::MAX - 1);
        assert!(before_deadline(2));
        super::set_time(1);
        assert!(before_deadline(2));
        super::set_time(2);
        assert!(!before_deadline(2));
        super::set_time(3);
        assert!(!before_deadline(2));
    }
}

// The shared stop/TFD window exercises bare takeover. Fail if the
// fixture starts exercising the protected scan or an incomplete stop.
mod storage_scan {
    thread_local! { pub static MODE: super::Clock<Option<bool>> = const { super::Clock::new(None) }; }
    pub fn requested() -> bool { MODE.get().expect("scan mode only for command issue") }
}
mod contain { pub fn stop_incomplete() { unreachable!() } }

mod ahci_windows {
    use super::*;
    mod absd_kernel { pub mod counter_deadline { pub use crate::PollDeadline; } }
    use core::sync::atomic::AtomicBool;
    const STOP_TICKS: u64 = 10;
    const COMMAND_TICKS: u64 = 10;
    const PX_CMD: u64 = 0;
    const PX_CLB: u64 = 1;
    const PX_CLBU: u64 = 2;
    const PX_FB: u64 = 3;
    const PX_FBU: u64 = 4;
    const PX_SERR: u64 = 5;
    const PX_IS: u64 = 6;
    const PX_TFD: u64 = 7;
    const PX_CI: u64 = 8;
    const PX_IE: u64 = 9;
    const PX_SIG: u64 = 10;
    const PX_SSTS: u64 = 11;
    const PX_FBS: u64 = 12;
    const SCTL: u64 = 13;
    const PX_SACT: u64 = 14;
    const FBS_EN: u32 = 1;
    mod serial {
        pub fn write(_: &str) { unreachable!() }
        pub fn decimal(_: u64) { unreachable!() }
    }
    const CMD_ST: u32 = 1;
    const CMD_FRE: u32 = 2;
    const CMD_CR: u32 = 4;
    const CMD_FR: u32 = 8;
    pub const TFD_BSY: u32 = 0x80;
    pub const TFD_DRQ: u32 = 8;
    const IS_TFES: u32 = 0x40000000;
    const TFD_ERR: u32 = 1;
    const ATA_IDENTIFY_DEVICE: u8 = 0xec;
    static PRETEND_STUCK_STOP: AtomicBool = AtomicBool::new(false);
    static BUFFERS_RETIRED: AtomicBool = AtomicBool::new(false);
    #[repr(align(4))]
    struct Buffer([u8; 512]);
    static mut COMMAND_LIST: Buffer = Buffer([0; 512]);
    static mut RECEIVED_FIS: Buffer = Buffer([0; 512]);
    static mut COMMAND_TABLE: Buffer = Buffer([0; 512]);
    static mut DATA: Buffer = Buffer([0; 512]);
    mod facts {
        #[derive(Debug, PartialEq, Eq, Clone, Copy)]
        pub enum AhciStop { Quiescent, FailedBeforeCommand, FailedAfterCommand }
        pub struct Action { pub restore_bases: bool, pub buffers_reusable: bool }
        pub fn ahci_after_stop(stop: AhciStop) -> Action {
            let stopped = stop == AhciStop::Quiescent;
            Action { restore_bases: stopped, buffers_reusable: stopped }
        }
    }
    fn poll_deadline(ticks: u64) -> PollDeadline { PollDeadline::new(time(), time(), ticks, ticks) }
    fn poll_expired(deadline: PollDeadline) -> bool { deadline.expired(time(), time()) }

    #[derive(Default)]
    struct Hba { stopping: Clock<u32>, dma_writes: Clock<u32> }
    impl Hba {
        fn port(&self, _: u64, offset: u64) -> u64 { offset }
        fn read(&self, register: u64) -> u32 {
            if register != PX_CMD { return 0; }
            match self.stopping.get() {
                0 => CMD_ST | CMD_FRE | CMD_CR | CMD_FR,
                1 => { set_time(8); CMD_FRE | CMD_FR }
                2 => { set_time(10); 0 }
                _ => 0,
            }
        }
        fn write(&self, register: u64, _: u32) {
            if register == PX_CMD {
                self.stopping.set(self.stopping.get() + 1);
            } else if matches!(register, PX_CLB | PX_CLBU | PX_FB | PX_FBU) {
                self.dma_writes.set(self.dma_writes.get() + 1);
            }
        }
        // INCLUDE hba_wait
    }
    // INCLUDE identify
    #[test]
    fn identify_stop_window_precedes_dma_base_replacement() {
        set_time(0);
        let hba = Hba::default();
        assert_eq!(identify(&hba, 0),
                   Err(("FIS receive did not stop (FR); bases untouched", false,
                        facts::AhciStop::FailedBeforeCommand)));
        assert_eq!(hba.dma_writes.get(), 0);
    }

    #[derive(Debug, PartialEq)]
    struct Saved { clb: (u32, u32), fb: (u32, u32), cmd: u32, ie: u32 }
    #[derive(Debug, PartialEq)]
    enum Acquire { Running, Busy(Saved), StopFailed, NoSignature(Saved) }
    mod rules {
        pub use super::{TFD_BSY, TFD_DRQ};
        #[derive(PartialEq)]
        pub enum InitialFis { Identify, Release }
        pub fn initial_fis(_: u32, _: bool, _: u32) -> InitialFis { unreachable!() }
        pub enum AcquirePlan { Refuse, Take, StopThenTake }
        pub fn acquire_plan(_: bool, _: u32) -> AcquirePlan { AcquirePlan::StopThenTake }
    }
    const DMA_PAGES: usize = 2;
    const PAGE: usize = 4096;
    fn list(_: usize) -> u64 { 0 }
    fn received(_: usize) -> u64 { 0 }
    fn page(_: usize, _: usize) -> u64 { 0 }
    fn zero(_: u64, _: usize) {}

    #[derive(Default)]
    struct Regs { index: u64, engine: Clock<u32>, started: Clock<bool> }
    impl Regs {
        fn read(&self, register: u64) -> u32 {
            match (register, self.engine.get()) {
                (PX_CMD, 0) => CMD_ST | CMD_FRE,
                (PX_CMD, 1) => { set_time(4); CMD_FRE },
                (PX_CMD, 2) => { set_time(8); 0 },
                (PX_TFD, _) => { set_time(10); 0 },
                _ => 0,
            }
        }
        fn write(&self, register: u64, value: u32) {
            if register == PX_CMD {
                self.engine.set(self.engine.get() + 1);
                self.started.set(value & CMD_ST != 0);
            }
        }
        // INCLUDE regs_poll
        // INCLUDE regs_clear
        // INCLUDE regs_stop_engine
        // INCLUDE regs_stop_fis
        // INCLUDE regs_stop_engines
    }
    fn reset_port(_: &Regs) -> bool { panic!("ordinary acquisition never resets the port") }
    // INCLUDE block_acquire
    #[test]
    fn task_file_wait_uses_engine_stop_window() {
        set_time(0);
        let regs = Regs::default();
        assert!(matches!(acquire(&regs, 0, false, true, false), Err(Acquire::Busy(_))));
        assert!(!regs.started.get(), "ST set after the TFD deadline");
    }
    #[test]
    fn expired_poll_does_not_read_mmio() {
        set_time(10);
        let limit = PollDeadline::new(0, 0, 10, 10);
        let reads = Clock::new(0);
        assert!(!Regs::default().poll(limit, |_| { reads.set(reads.get() + 1); true }));
        assert_eq!(reads.get(), 0);
    }
}

fn debug_assert_interrupts_disabled() {}
fn out(_: &str) {}
fn number(_: u64) {}
static BOOT_ROOT: u64 = 0;
mod cpu {
    pub fn id() -> u8 { 0 }
    pub fn count() -> usize { 3 }
}
unsafe fn psci(_: u64, _: u64, _: u64, _: u64) -> u64 {
    arm::CPU_ON.fetch_add(1, Ordering::Relaxed);
    set_time(time() + 3);
    0
}
mod litmus {
    pub fn primary() { unreachable!() }
}
mod kernel_lock {
    pub fn activate() {}
    pub fn release(_: u8) {}
    pub fn acquire_until(_: u8, end: u64) {
        assert!(super::time() < end, "ARM lock deadline");
    }
}
mod virtio {
    pub fn counter() -> u64 { super::time() }
    pub fn frequency() -> u64 { 1 }
}
mod arm {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    struct Owner;
    const BSP: u8 = 0;
    static OWNER: Owner = Owner;
    impl Owner {
        fn load(&self, _: Ordering) -> u8 { 1 }
        fn try_acquire(&self, _: u8) -> Result<(), ()> {
            yield_now();
            if time() < 5 { Err(()) } else { Ok(()) }
        }
        fn release(&self, _: u8) {}
    }
    fn active() -> bool { true }
    // INCLUDE arm_lock
    #[test]
    fn arm_contention_checks_before_next_attempt() {
        set_time(0);
        assert!(std::panic::catch_unwind(|| acquire_inner(0, Some(3))).is_err());
        assert_eq!(time(), 3);
    }
    static GO: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static CASE: AtomicUsize = AtomicUsize::new(0);
    static DONE: AtomicU64 = AtomicU64::new(0);
    static FLAG: AtomicU64 = AtomicU64::new(0);
    static REFS: AtomicU64 = AtomicU64::new(2);
    static DATA: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static RESULT: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static SEEN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static TICKET_DEADLINE: AtomicU64 = AtomicU64::new(0);
    static LOCK: Owner = Owner;
    // INCLUDE arm_ticket_wait
    // INCLUDE arm_ticket
    #[test]
    fn arm_litmus_wait_rejects_late_ready_before_read() {
        set_time(30);
        assert!(std::panic::catch_unwind(|| wait_until(30, || true)).is_err());
    }
    #[test]
    fn secondary_refuses_an_expired_primary_ticket() {
        set_time(30);
        CASE.store(2, Ordering::Relaxed);
        TICKET_DEADLINE.store(30, Ordering::Relaxed);
        GO[1].store(1, Ordering::Release);
        assert!(std::panic::catch_unwind(|| secondary(1)).is_err());
        assert_eq!(DONE.load(Ordering::Acquire), 0);
    }

    static HALT: AtomicBool = AtomicBool::new(false);
    static ROOT: AtomicU64 = AtomicU64::new(0);
    static READY: AtomicBool = AtomicBool::new(false);
    static ONLINE: [AtomicBool; 3] = [const { AtomicBool::new(false) }; 3];
    static PARKED: [AtomicBool; 3] = [const { AtomicBool::new(true) }; 3];
    static IPIS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    static TIMERS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    pub static CPU_ON: AtomicU64 = AtomicU64::new(0);
    fn enabled() -> bool { true }
    fn arm_secondary_entry() {}
    fn send_ipi(_: u8, _: u8) { set_time(3); }
    // The model checks the ordering of CPU_ON and the deadline. The
    // actual cache maintenance and DAIF operations require ARM native.
    macro_rules! asm { ($($args:tt)*) => {{}}; }
    // INCLUDE arm_start
    // INCLUDE arm_park
    #[test]
    fn arm_cpu_on_budget_precedes_next_psci_call() {
        set_time(0);
        CPU_ON.store(0, Ordering::Relaxed);
        assert!(std::panic::catch_unwind(bring_up).is_err());
        assert_eq!(CPU_ON.load(Ordering::Relaxed), 1);
    }
    #[test]
    fn arm_park_and_reacquire_share_the_window() {
        set_time(0);
        assert!(std::panic::catch_unwind(park).is_err());
        assert!(HALT.load(Ordering::Acquire));
    }
}
