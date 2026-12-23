#![allow(dead_code)]

use std::cell::Cell;
mod storage_scan {
    std::thread_local! { pub static SCAN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    pub fn requested() -> bool { SCAN.get() }
}
mod ahci_command {
    // LINK_CHANGED
    // AHCI_CONSTANTS
    #[derive(Clone, Copy, Debug, PartialEq)]
    // OP_ENUM
    // OP_IMPL
    #[derive(Clone, Copy, Debug, PartialEq)]
    // COMPLETION
}
mod ahci_block {
    use super::Completion;
    pub use super::writes_complete;

    #[derive(Debug)]
    pub enum Refusal {
        Unused,
    }
    #[derive(Debug)]
    // AHCI_ERROR
}
mod block {
    pub const WRITES_BUILT: bool = true;
    use super::{ahci_block, ahci_command};
    #[derive(Debug)]
    // BLOCK_ERROR
    // AHCI_MAPPING
    pub fn errno(error: ahci_block::AhciError) -> i64 {
        super::block_error(ahci_error(error))
    }
}
use ahci_block::AhciError;
use ahci_command::{Completion, Op};

// ABI_ERRORS
// SYSCALL_MAPPING
#[derive(Debug)]
// USER_ERROR
// USER_MAPPING

static mut COMPLETED: u64 = 0;
static mut FLUSHES: u64 = 0;
struct InstallerGuard<'a>(std::marker::PhantomData<&'a ()>);
impl InstallerGuard<'_> {
    fn check(&mut self, _: Option<()>) -> Result<(), AhciError> {
        Ok(())
    }
}

static WRITE_UNCERTAIN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static UNFLUSHED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static BUFFERS_RETIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
// The write records are global to the boot, as in the kernel.
static BOOT: std::sync::Mutex<()> = std::sync::Mutex::new(());
use std::sync::atomic::Ordering;
// WRITES_COMPLETE
mod serial {
    std::thread_local! { pub static SAID: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) }; }
    pub fn write(text: &str) { SAID.with_borrow_mut(|said| said.push_str(text)); }
    pub fn hardware_notice(args: std::fmt::Arguments<'_>) { write(&args.to_string()); }
    pub fn finish_output() {}
    pub fn tx_dropped() -> u64 { 0 }
    pub fn hardware_diagnostic(args: std::fmt::Arguments<'_>, notice: &str) {
        let text = args.to_string();
        assert!(text.contains("partial") && text.contains("will not retry"));
        assert_eq!(notice, "A disk write may have completed only partly. It will not be retried automatically.\n");
    }
}

#[derive(Clone, Copy)]
struct Regs {
    index: u64,
    read_only: bool,
    reaches_ci: bool,
    link_lost: bool,
    after_issue: &'static Cell<bool>,
}
impl Regs {
    fn stop_fis(&self, _: PollDeadline) -> bool { true }
}
fn unissued() -> &'static Cell<bool> { Box::leak(Box::new(Cell::new(false))) }

// The stop itself settles: only the write records are under test.
type PollDeadline = ();
enum Path { AhciRetire }
mod rules {
    pub fn retain_unsettled(retired: &std::sync::atomic::AtomicBool, settled: bool) {
        if !settled { retired.store(true, super::Ordering::Relaxed); }
    }
}
mod contain {
    pub fn stop(_: super::Path, _: ()) -> Result<(), bool> { Ok(()) }
    pub fn run(_: (), _: (), stop: impl FnOnce() -> bool) -> (bool, ()) { (stop(), ()) }
    pub fn stops_complete() -> bool { true }
    pub fn stops_allow_exit() -> bool { true }
}
fn engine_stop(_: &Regs, _: PollDeadline) -> bool { true }

// The kernel's last power-off decision, over the real write records.
mod absd_kernel {
    pub mod serial_tx {
        // EXIT_PLAN
    }
}
mod xhci { pub fn keyboard_quiet_at_exit() -> bool { true } }
mod framebuffer {
    pub fn fault_colors() {}
    pub fn notice(_: &str, _: u64) {}
}
const MANUAL_OFF: &str = "MANUAL OFF\n";
fn debug_exit(_: u32) {}
fn poweroff_with_screen(_: bool) { panic!("power off"); }
fn terminal_halt(code: u32, _: Option<&str>, _: bool) -> ! { panic!("halt {code}"); }
// FINISH_HALT

struct Identity { pci: () }

struct Port {
    identity: Identity,
    regs: Regs,
    set: usize,
    retired: bool,
    dirty: bool,
}

impl Port {
    // EXECUTE
    // RETIRE_PORT
    fn recover(&mut self, failed: Completion, uncertain: bool) -> AhciError {
        self.retire_port(None, ());
        assert_eq!(uncertain, self.regs.reaches_ci && !self.regs.read_only);
        AhciError::Command(failed)
    }
    fn retire_for_link(&mut self, _: bool) {
        self.retire_port(None, ());
    }
}
fn issue(
    regs: &Regs, _: usize, _: Op, _: u64, _: Option<&mut InstallerGuard<'_>>,
) -> Result<(Completion, bool), AhciError> {
    assert!(!regs.after_issue.replace(true), "retried the AHCI command");
    Ok((if regs.index == 2 { Completion::Done } else { Completion::Timeout }, regs.reaches_ci))
}
fn bounce(_: usize) -> u64 {
    0
}
fn link_session_check(regs: &Regs) -> Result<(), AhciError> {
    if regs.link_lost && regs.after_issue.get() {
        Err(AhciError::LinkChanged)
    } else {
        Ok(())
    }
}

#[test]
fn distinguishes_unknown_write_from_unissued_write_or_read_timeout() {
    let _boot = BOOT.lock().unwrap_or_else(|held| held.into_inner());
    unsafe { COMPLETED = 0 };
    for (op, reaches_ci, link_lost, expected) in [
        (Op::Write { lba: 2, sectors: 1 }, true, false, -117),
        (Op::Write { lba: 2, sectors: 1 }, true, true, -117),
        (Op::Write { lba: 2, sectors: 1 }, false, false, -5),
        (Op::Read { lba: 2, sectors: 1 }, true, false, -5),
    ] {
        let mut port = Port {
            identity: Identity { pci: () },
            regs: Regs { index: 1, read_only: op.reads_only(), reaches_ci, link_lost, after_issue: unissued() },
            set: 0,
            retired: false,
            dirty: false,
        };
        WRITE_UNCERTAIN.store(false, Ordering::Relaxed);
        let errno = block::errno(port.execute(op, None).expect_err("reported late media I/O as done"));
        assert_eq!(errno, expected, "wrong result for {op:?}, reached_ci={reaches_ci}");
        assert_eq!(WRITE_UNCERTAIN.load(Ordering::Relaxed), expected == -117);
        if reaches_ci && matches!(op, Op::Write { .. }) {
            assert_eq!(format!("{:?}", Error::from_code(errno)), "WriteUncertain");
        }
        assert!(port.retired, "lost command must still retire the port");
        assert_eq!(unsafe { *core::ptr::addr_of!(COMPLETED) }, 0);
    }

    let mut port = Port {
        identity: Identity { pci: () },
        regs: Regs { index: 2, read_only: false, reaches_ci: true, link_lost: false, after_issue: unissued() },
        set: 0, retired: false, dirty: false,
    };
    port.execute(Op::Write { lba: 2, sectors: 1 }, None).unwrap();
    assert!(port.dirty);
    port.regs.after_issue.set(false);
    port.execute(Op::Flush, None).unwrap();
    assert!(!port.dirty && !port.retired);
}

/// Ends the boot through the production decision: whether it switched the
/// computer off, and what it said.
fn end_boot() -> (String, String) {
    serial::SAID.take();
    let end = std::panic::catch_unwind(|| finish_halt(0, true, None, false, false)).unwrap_err();
    let end = end.downcast_ref::<String>().cloned()
        .or_else(|| end.downcast_ref::<&str>().map(|s| s.to_string())).unwrap();
    (end, serial::SAID.take())
}

#[test]
fn a_port_retired_by_a_failed_read_keeps_its_unflushed_write() {
    let _boot = BOOT.lock().unwrap_or_else(|held| held.into_inner());
    // Retired after the write by a failed read, or by a lost link; and the
    // two-sided control, where the flush completed before the same failure.
    for (flushed, link_lost) in [(false, false), (false, true), (true, false), (true, true)] {
        WRITE_UNCERTAIN.store(false, Ordering::Relaxed);
        UNFLUSHED.store(false, Ordering::Relaxed);
        let mut port = Port {
            identity: Identity { pci: () },
            regs: Regs { index: 2, read_only: false, reaches_ci: true, link_lost: false, after_issue: unissued() },
            set: 0, retired: false, dirty: false,
        };
        port.execute(Op::Write { lba: 2, sectors: 1 }, None).unwrap();
        if flushed {
            port.regs.after_issue.set(false);
            port.execute(Op::Flush, None).unwrap();
        }
        port.regs = Regs { index: 1, read_only: true, reaches_ci: true, link_lost, after_issue: unissued() };
        port.execute(Op::Read { lba: 2, sectors: 1 }, None).expect_err("the read failed");
        assert!(port.retired);
        assert!(!WRITE_UNCERTAIN.load(Ordering::Relaxed), "the write itself completed");

        let (end, said) = end_boot();
        assert_eq!(writes_complete(), flushed, "link_lost={link_lost}");
        assert_eq!(end, if flushed { "power off" } else { "halt 3" });
        assert_eq!(said.contains("MANUAL OFF"), flushed, "{said}");
        assert_eq!(said.contains("AHCI FLUSH MISSING"), !flushed, "{said}");
        assert_eq!(said.contains("Power-off refused"), !flushed, "{said}");
    }
    UNFLUSHED.store(false, Ordering::Relaxed);
}

// Drive the actual reset sequence with a port that always echoes SControl.
// Its final ATA signature can be identical to the one left by firmware.
mod reset {
    use super::ahci_command as rules;
    use std::cell::Cell;
    // PORT_CONSTANTS
    mod absd_kernel {
        pub mod storage_fence {
            // RESET_RULES
        }
    }
    mod serial {
        pub fn write_now(args: std::fmt::Arguments<'_>) {
            print!("{args}");
        }
        pub fn hardware_diagnostic(args: std::fmt::Arguments<'_>, notice: &str) {
            print!("{args}");
            assert_eq!(notice, "The SATA disk did not respond to a reset.\n");
        }
    }
    std::thread_local! { static CLOCK: Cell<u64> = const { Cell::new(0) }; }
    fn tsc() -> u64 {
        let now = CLOCK.get();
        CLOCK.set(now + TSC_PER_TICK_BACKSTOP / 8);
        now
    }
    // This fake poll consumes a tick budget. The deadline fixture checks elapsed time.
    fn poll_deadline(ticks: u64) -> u64 { ticks }
    struct Regs {
        phase: Cell<usize>,
        serr: u32,
        transient: Option<(u32, u32)>,
        tfd: [u32; 3],
        sig: [u32; 3],
        det: [u32; 3],
    }
    impl Regs {
        fn poll(&self, bound: u64, mut done: impl FnMut(&Regs) -> bool) -> bool {
            (0..bound).any(|_| done(self))
        }
        fn read(&self, reg: u64) -> u32 {
            let i = self.phase.get();
            if i == 1 && let Some((tfd, det)) = self.transient {
                let eighth = CLOCK.get() / (TSC_PER_TICK_BACKSTOP / 8);
                if (3..=6).contains(&eighth) {
                    match reg {
                        PX_TFD => return tfd,
                        PX_SSTS => return 0x110 | det,
                        _ => (),
                    }
                }
            }
            match reg {
                SCTL => 0x300 | u32::from(i == 1),
                PX_SERR => self.serr,
                PX_IS => 0,
                PX_CMD => CMD_FR | CMD_FRE,
                PX_SSTS => 0x110 | self.det[i],
                PX_TFD => self.tfd[i],
                PX_SIG => self.sig[i],
                PX_CI | PX_SACT | PX_FBS => 0,
                _ => panic!("unexpected read {reg:x}"),
            }
        }
        fn try_write(&self, reg: u64, value: u32) -> bool {
            match (self.phase.get(), reg, value) {
                (0, SCTL, 0x301) => self.phase.set(1),
                (1, SCTL, 0x300) => self.phase.set(2),
                (2, PX_SERR | PX_IS, u32::MAX) => (),
                _ => panic!("unexpected write {reg:x} <- {value:x}"),
            }
            true
        }
    }
    // RESET_PORT
    #[test]
    fn pre_reset_latch_prevents_the_control_write() {
        crate::storage_scan::SCAN.set(true);
        for serr in [rules::SERR_DIAG_N, rules::SERR_DIAG_X, 0] {
            let r = Regs { phase: Cell::new(0), serr, transient: None,
                tfd: [0x130,0x7f,0x130], sig: [0x101;3], det: [3;3] };
            assert_eq!(reset_port(&r), serr == 0);
            assert_eq!(r.phase.get(), if serr == 0 { 2 } else { 0 });
        }
    }

    #[test]
    fn observe_a_transient_inside_the_hold_with_equal_endpoints() {
        for (tfd, det, expected) in [(0x7f, 3, true), (0x130, 0, true),
                                     (0x80, 3, true), (0xff, 3, false), (0x50, 1, false)] {
            CLOCK.set(0);
            let r = Regs {
                phase: Cell::new(0), serr: 0, transient: Some((tfd, det)),
                tfd: [0x130; 3], sig: [0x101; 3], det: [3; 3],
            };
            assert_eq!(reset_port(&r), expected, "pulse TFD={tfd:x} DET={det}");
            assert_eq!(r.phase.get(), 2);
        }
    }

    #[test]
    fn reset_must_distinguish_a_latched_signature_from_a_fresh_one() {
        let check = |tfd, sig, det| {
            let r = Regs { phase: Cell::new(0), serr: 0, transient: None, tfd, sig, det };
            let result = reset_port(&r);
            assert_eq!(r.phase.get(), 2);
            result
        };
        let ready = [0x130; 3];
        let ata = [0x101; 3];
        let online = [3; 3];
        assert!(!check(ready, ata, online), "stale reset signature");
        assert!(check([0x50, 0x50, 0x130], ata, online));
        assert!(check(ready, [0, 0, 0x101], online));
        assert!(check([0x130, 0x7f, 0x130], ata, online));
        assert!(check(ready, ata, [3, 0, 3]));
        assert!(check([0x130, 0x80, 0x130], ata, online));
        assert!(!check([0x130, u32::MAX, 0x130], ata, online));
        assert!(!check([0x50, 0x7f, 0x1b0], ata, online));
        assert!(!check(ready, ata, [3, 0, 1]));
    }
}
