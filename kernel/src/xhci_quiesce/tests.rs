extern crate std;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

use super::*;
use crate::xhci_legacy::model::{Behaviour, FIRMWARE_SMIS, Firmware};
use crate::xhci_legacy::{LEGSUP_BIOS_OWNED, LEGSUP_OS_OWNED, SMI_ENABLES};

/// Every write the sequence makes, in order, with the tick it was made at.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Op {
    Usbcmd(u32),
    BusMasterOff,
    Request,
    Withdraw,
    Control(u32),
}

type Log = Rc<RefCell<Vec<(u64, Op)>>>;

/// Firmware's side of USB Legacy Support (the model the kernel's own
/// qualification uses), on the bench's clock.
struct Legacy {
    firmware: Firmware,
    now: Rc<Cell<u64>>,
    log: Log,
    stalled: bool,
    /// The OS-semaphore clear is lost: logged, but firmware never sees it.
    withdrawal_lost: bool,
    /// After a (lost) withdrawal, USBLEGSUP reads all-ones.
    unreadable_after_withdrawal: bool,
    withdrawn: bool,
}

impl LegacyAccess for Legacy {
    fn read_legsup(&mut self) -> u32 {
        if self.withdrawn && self.unreadable_after_withdrawal {
            return u32::MAX;
        }
        self.firmware.read_legsup(self.now.get())
    }
    fn request_os(&mut self) {
        self.log.borrow_mut().push((self.now.get(), Op::Request));
        self.firmware.write_legsup_byte(3, 1, self.now.get());
    }
    fn withdraw_os(&mut self) {
        self.log.borrow_mut().push((self.now.get(), Op::Withdraw));
        self.withdrawn = true;
        if !self.withdrawal_lost {
            self.firmware.write_legsup_byte(3, 0, self.now.get());
        }
    }
    fn read_control(&mut self) -> u32 {
        self.firmware.read_control(self.now.get())
    }
    fn write_control(&mut self, value: u32) {
        self.log
            .borrow_mut()
            .push((self.now.get(), Op::Control(value)));
        self.firmware.write_control(value, self.now.get());
    }
    fn now(&mut self) -> u64 {
        self.now.get()
    }
    fn pause(&mut self) -> bool {
        if self.stalled {
            return false;
        }
        self.now.set(self.now.get() + 1);
        true
    }
}

/// A controller: Run/Stop, HCHalted after `halt_ticks` (never: None),
/// HCRST taking `reset_ticks` (never: None), CNR until a tick, error bits.
struct Bench {
    now: Rc<Cell<u64>>,
    log: Log,
    legacy: Option<Legacy>,
    running: bool,
    /// Other USBCMD bits, kept across a Run/Stop clear.
    other: u32,
    halt_ticks: Option<u64>,
    halt_asked: Option<u64>,
    reset_ticks: Option<u64>,
    reset_asked: Option<u64>,
    not_ready_until: u64,
    errors: u32,
    gone: bool,
    bus_master: bool,
    bus_master_stuck: bool,
    stalled: bool,
    /// Bus mastering cleared while the controller did not read halted.
    bme_before_halt: bool,
}

impl Bench {
    fn new(running: bool) -> Bench {
        Bench {
            now: Rc::new(Cell::new(1000)),
            log: Rc::new(RefCell::new(Vec::new())),
            legacy: None,
            running,
            other: if running { 1 << 2 } else { 0 },
            halt_ticks: Some(3),
            halt_asked: None,
            reset_ticks: Some(5),
            reset_asked: None,
            not_ready_until: 0,
            errors: 0,
            gone: false,
            bus_master: true,
            bus_master_stuck: false,
            stalled: false,
            bme_before_halt: false,
        }
    }

    fn with_firmware(mut self, behaviour: Behaviour) -> Bench {
        self.legacy = Some(Legacy {
            firmware: Firmware::new(behaviour),
            now: self.now.clone(),
            log: self.log.clone(),
            stalled: false,
            withdrawal_lost: false,
            unreadable_after_withdrawal: false,
            withdrawn: false,
        });
        self
    }

    fn tick(&self) -> u64 {
        self.now.get()
    }

    fn advance(&mut self) {
        let now = self.tick();
        if let (Some(asked), Some(ticks)) = (self.halt_asked, self.halt_ticks)
            && now.wrapping_sub(asked) >= ticks
        {
            self.running = false;
            self.halt_asked = None;
        }
        if let (Some(asked), Some(ticks)) = (self.reset_asked, self.reset_ticks)
            && now.wrapping_sub(asked) >= ticks
        {
            self.reset_asked = None;
            self.other = 0;
            self.errors = 0;
        }
    }

    fn halted_now(&mut self) -> bool {
        self.advance();
        !self.running
    }

    fn ops(&self) -> Vec<Op> {
        self.log.borrow().iter().map(|&(_, op)| op).collect()
    }

    fn violations(&self) -> u32 {
        self.legacy.as_ref().map_or(0, |l| l.firmware.violations)
    }
}

impl Registers for Bench {
    fn read_usbcmd(&mut self) -> u32 {
        if self.gone {
            return u32::MAX;
        }
        self.advance();
        self.other
            | u32::from(self.running)
            | if self.reset_asked.is_some() {
                USBCMD_RESET
            } else {
                0
            }
    }
    fn write_usbcmd(&mut self, value: u32) {
        let now = self.tick();
        self.log.borrow_mut().push((now, Op::Usbcmd(value)));
        if let Some(legacy) = self.legacy.as_mut() {
            legacy.firmware.controller_write("usbcmd", 0, now);
        }
        self.advance();
        if value & USBCMD_RESET != 0 {
            assert!(!self.running, "reset written to a running controller");
            self.reset_asked = Some(now);
            return;
        }
        if value & USBCMD_RUN == 0 && self.running {
            self.halt_asked.get_or_insert(now);
        }
        self.other = value & !USBCMD_RUN;
    }
    fn read_usbsts(&mut self) -> u32 {
        if self.gone {
            return u32::MAX;
        }
        self.advance();
        let not_ready = self.tick() < self.not_ready_until || self.reset_asked.is_some();
        u32::from(!self.running) | self.errors | if not_ready { USBSTS_NOT_READY } else { 0 }
    }
    fn now(&mut self) -> u64 {
        self.tick()
    }
    fn pause(&mut self) -> bool {
        if self.stalled {
            return false;
        }
        self.now.set(self.tick() + 1);
        true
    }
    fn legacy(&mut self) -> Option<&mut dyn LegacyAccess> {
        self.legacy.as_mut().map(|l| l as &mut dyn LegacyAccess)
    }
    fn clear_bus_master(&mut self) {
        let now = self.tick();
        self.log.borrow_mut().push((now, Op::BusMasterOff));
        if let Some(legacy) = self.legacy.as_mut() {
            legacy
                .firmware
                .controller_write("pci bus master off", 4, now);
        }
        if !self.halted_now() {
            self.bme_before_halt = true;
        }
        if !self.bus_master_stuck {
            self.bus_master = false;
        }
    }
    fn bus_master(&mut self) -> bool {
        self.bus_master
    }
}

const PLAN: Plan = Plan {
    handoff_ticks: 1000,
    ready_ticks: 1000,
    halt_ticks: 200,
    reset_ticks: 1000,
    spins: 4,
    reset: false,
};

const RESET: Plan = Plan {
    reset: true,
    ..PLAN
};

fn unresolved(outcome: Outcome) -> Unresolved {
    match outcome {
        Outcome::Unresolved(why) => why,
        other => panic!("expected unresolved, got {other:?}"),
    }
}

#[test]
fn a_running_controller_without_firmware_is_halted_and_confirmed() {
    let mut b = Bench::new(true);
    let Outcome::Quiesced(q) = quiesce(&mut b, PLAN) else {
        panic!("not quiesced");
    };
    assert!(q.halted_by_absd && !q.reset && q.handoff.is_none());
    assert_eq!(q.found.usbcmd, 1 | (1 << 2));
    // Run/Stop cleared with the rest written back as read; nothing else.
    assert_eq!(b.ops(), vec![Op::Usbcmd(1 << 2)]);
    assert!(halted(q.usbsts) && q.usbcmd & USBCMD_RUN == 0);
}

#[test]
fn reset_follows_the_halt_and_is_awaited() {
    let mut b = Bench::new(true);
    let Outcome::Quiesced(q) = quiesce(&mut b, RESET) else {
        panic!("not quiesced");
    };
    assert!(q.reset);
    assert_eq!(b.ops(), vec![Op::Usbcmd(1 << 2), Op::Usbcmd(USBCMD_RESET)]);
    assert_eq!(q.usbcmd, 0);
}

#[test]
fn a_halted_controller_is_confirmed_without_a_write() {
    let mut b = Bench::new(false);
    let Outcome::Quiesced(q) = quiesce(&mut b, PLAN) else {
        panic!("not quiesced");
    };
    assert!(!q.halted_by_absd);
    assert!(b.ops().is_empty());
}

#[test]
fn a_function_reading_all_ones_is_unresolved_untouched() {
    let mut b = Bench::new(true);
    b.gone = true;
    assert_eq!(
        unresolved(quiesce(&mut b, RESET)),
        Unresolved::NotResponding
    );
    assert!(b.ops().is_empty());
    assert_eq!(b.tick(), 1000);
}

#[test]
fn firmware_that_releases_hands_over_before_any_controller_write() {
    let mut b = Bench::new(true).with_firmware(Behaviour::Delayed(30));
    let Outcome::Quiesced(q) = quiesce(&mut b, RESET) else {
        panic!("not quiesced");
    };
    let done = q.handoff.expect("handoff recorded");
    assert_eq!(done.waited, 30);
    assert_eq!(done.smi_after & SMI_ENABLES, 0);
    let ops = b.ops();
    assert_eq!(ops[0], Op::Request);
    assert!(matches!(ops[1], Op::Control(_)));
    assert_eq!(&ops[2..], &[Op::Usbcmd(1 << 2), Op::Usbcmd(USBCMD_RESET)]);
    assert_eq!(b.violations(), 0);
}

#[test]
fn firmware_that_never_releases_is_retained_and_untouched() {
    let mut b = Bench::new(true).with_firmware(Behaviour::Never);
    let Outcome::FirmwareRetained(r) = quiesce(&mut b, RESET) else {
        panic!("not retained");
    };
    assert!(matches!(r.error, HandoffError::FirmwareRetained { .. }));
    assert_eq!(
        r.legsup & (LEGSUP_BIOS_OWNED | LEGSUP_OS_OWNED),
        LEGSUP_BIOS_OWNED
    );
    // The request and its withdrawal; no SMI or controller write.
    assert_eq!(b.ops(), vec![Op::Request, Op::Withdraw]);
    assert_eq!(b.violations(), 0);
    assert!(b.running);
    // Bounded: the handoff limit plus one tick.
    assert_eq!(b.tick(), 1000 + PLAN.handoff_ticks + 1);
    let l = b.legacy.as_mut().unwrap();
    assert_eq!(l.firmware.read_control(l.now.get()), FIRMWARE_SMIS);
}

#[test]
fn contradictory_or_stuck_handoffs_are_unresolved_untouched() {
    for behaviour in [
        Behaviour::ClearsOs,
        Behaviour::SmiStuck,
        Behaviour::Reacquire(1),
    ] {
        let mut b = Bench::new(true).with_firmware(behaviour);
        let why = unresolved(quiesce(&mut b, RESET));
        assert!(
            matches!(why, Unresolved::Handoff { .. }),
            "{behaviour:?}: {why:?}"
        );
        assert!(
            !b.ops()
                .iter()
                .any(|op| matches!(op, Op::Usbcmd(_) | Op::BusMasterOff)),
            "{behaviour:?} touched the controller"
        );
        assert!(b.running);
        assert_eq!(b.violations(), 0);
    }
}

#[test]
fn ownership_lost_before_the_halt_stops_the_sequence() {
    // Firmware takes the controller back at the first re-check after the
    // handoff returned: no controller write follows.
    let mut b = Bench::new(true).with_firmware(Behaviour::Reacquire(2));
    assert!(matches!(
        unresolved(quiesce(&mut b, RESET)),
        Unresolved::OwnershipLost(HandoffError::Lost { .. })
    ));
    assert!(!b.ops().iter().any(|op| matches!(op, Op::Usbcmd(_))));
    assert_eq!(b.violations(), 0);
}

#[test]
fn a_controller_that_never_halts_is_unresolved_after_one_write() {
    let mut b = Bench::new(true);
    b.halt_ticks = None;
    assert_eq!(
        unresolved(quiesce(&mut b, RESET)),
        Unresolved::Halt(StepError::Timeout("halt"))
    );
    // The Run/Stop clear only: no reset of a running controller, nothing
    // after the verdict.
    assert_eq!(b.ops(), vec![Op::Usbcmd(1 << 2)]);
    assert_eq!(b.tick(), 1000 + PLAN.halt_ticks + 1);
}

#[test]
fn a_reset_that_never_completes_is_unresolved_after_it() {
    let mut b = Bench::new(true);
    b.reset_ticks = None;
    assert_eq!(
        unresolved(quiesce(&mut b, RESET)),
        Unresolved::Reset(StepError::Timeout("reset"))
    );
    assert_eq!(b.ops(), vec![Op::Usbcmd(1 << 2), Op::Usbcmd(USBCMD_RESET)]);
}

#[test]
fn controller_not_ready_that_never_clears_is_unresolved_untouched() {
    let mut b = Bench::new(true);
    b.not_ready_until = u64::MAX;
    assert_eq!(
        unresolved(quiesce(&mut b, RESET)),
        Unresolved::NotReady(StepError::Timeout("controller not ready"))
    );
    assert!(b.ops().is_empty());
    // A CNR that clears within the bound is waited for.
    let mut b = Bench::new(true);
    b.not_ready_until = 1050;
    assert!(matches!(quiesce(&mut b, PLAN), Outcome::Quiesced(_)));
    assert_eq!(b.log.borrow()[0].0, 1050);
}

#[test]
fn a_stalled_clock_is_not_a_completed_wait() {
    let mut b = Bench::new(true);
    b.halt_ticks = Some(10);
    b.stalled = true;
    assert_eq!(
        unresolved(quiesce(&mut b, RESET)),
        Unresolved::Halt(StepError::ClockStalled)
    );
    assert_eq!(b.ops(), vec![Op::Usbcmd(1 << 2)]);
}

#[test]
fn a_halted_controller_reporting_an_error_is_not_idle() {
    let mut b = Bench::new(true);
    b.errors = USBSTS_HOST_CONTROLLER_ERROR;
    assert!(matches!(
        unresolved(quiesce(&mut b, PLAN)),
        Unresolved::NotIdle { usbsts, .. } if usbsts & USBSTS_HOST_CONTROLLER_ERROR != 0
    ));
    // The reset clears it, and the controller is then idle.
    let mut b = Bench::new(true);
    b.errors = USBSTS_HOST_CONTROLLER_ERROR;
    assert!(matches!(quiesce(&mut b, RESET), Outcome::Quiesced(_)));
}

#[test]
fn unbound_clears_bus_mastering_only_after_the_halt_is_read() {
    let mut b = Bench::new(true).with_firmware(Behaviour::Release);
    let done = unbound(&mut b, RESET);
    assert!(matches!(done.outcome, Outcome::Quiesced(_)));
    assert_eq!(done.bus_master, BusMaster::Cleared);
    assert!(!done.degrades_isolation());
    assert!(!b.bme_before_halt);
    assert_eq!(b.ops().last(), Some(&Op::BusMasterOff));
    assert_eq!(
        b.ops().iter().filter(|op| **op == Op::BusMasterOff).count(),
        1
    );
    assert_eq!(b.violations(), 0);
}

#[test]
fn unbound_leaves_everything_it_could_not_quiesce() {
    let never_halts = {
        let mut b = Bench::new(true);
        b.halt_ticks = None;
        b
    };
    let cases = [
        Bench::new(true).with_firmware(Behaviour::Never),
        Bench::new(true).with_firmware(Behaviour::SmiStuck),
        never_halts,
    ];
    for mut b in cases {
        let done = unbound(&mut b, RESET);
        assert!(!matches!(done.outcome, Outcome::Quiesced(_)));
        assert_eq!(done.bus_master, BusMaster::Left);
        assert!(done.degrades_isolation());
        assert!(b.bus_master);
        assert!(!b.ops().contains(&Op::BusMasterOff));
        assert!(!b.ops().contains(&Op::Usbcmd(USBCMD_RESET)));
        assert_eq!(b.violations(), 0);
    }
}

#[test]
fn unbound_reports_a_stuck_or_already_clear_bus_master() {
    let mut b = Bench::new(true);
    b.bus_master_stuck = true;
    let done = unbound(&mut b, PLAN);
    assert_eq!(done.bus_master, BusMaster::Stuck);
    assert!(done.degrades_isolation());
    let mut b = Bench::new(false);
    b.bus_master = false;
    let done = unbound(&mut b, PLAN);
    assert_eq!(done.bus_master, BusMaster::WasClear);
    assert!(!done.degrades_isolation());
    assert!(b.ops().is_empty());
}

#[test]
fn the_bound_drivers_steps_write_what_they_did_before() {
    // `halt` writes USBCMD back as read with Run/Stop clear, `reset` writes
    // HCRST alone, `ready` writes nothing: the driver's own sequences.
    let mut b = Bench::new(true);
    b.other = (1 << 2) | (1 << 3);
    assert_eq!(ready(&mut b, 10, 4), Ok(()));
    assert!(b.ops().is_empty());
    assert_eq!(halt(&mut b, 10, 4), Ok(()));
    assert_eq!(reset(&mut b, 10, 4), Ok(()));
    assert_eq!(
        b.ops(),
        vec![Op::Usbcmd((1 << 2) | (1 << 3)), Op::Usbcmd(USBCMD_RESET)]
    );
    // A halt past its bound: exactly one tick over.
    let mut b = Bench::new(true);
    b.halt_ticks = None;
    assert_eq!(halt(&mut b, 10, 4), Err(StepError::Timeout("halt")));
    assert_eq!(b.tick(), 1011);
}

/// The firmware model on its own clock, with each pause moving the clock
/// `step` ticks (1: an ordinary tick; more: a tick jump across a pause).
fn timed(behaviour: Behaviour, step: u64) -> (Jump, Log) {
    let log: Log = Rc::new(RefCell::new(Vec::new()));
    let legacy = Legacy {
        firmware: Firmware::new(behaviour),
        now: Rc::new(Cell::new(1000)),
        log: log.clone(),
        stalled: false,
        withdrawal_lost: false,
        unreadable_after_withdrawal: false,
        withdrawn: false,
    };
    (Jump { legacy, step }, log)
}

struct Jump {
    legacy: Legacy,
    step: u64,
}

impl LegacyAccess for Jump {
    fn read_legsup(&mut self) -> u32 {
        self.legacy.read_legsup()
    }
    fn request_os(&mut self) {
        self.legacy.request_os();
    }
    fn withdraw_os(&mut self) {
        self.legacy.withdraw_os();
    }
    fn read_control(&mut self) -> u32 {
        self.legacy.read_control()
    }
    fn write_control(&mut self, value: u32) {
        self.legacy.write_control(value);
    }
    fn now(&mut self) -> u64 {
        self.legacy.now()
    }
    fn pause(&mut self) -> bool {
        let now = self.legacy.now.get();
        self.legacy.now.set(now + self.step);
        true
    }
}

#[test]
fn a_release_read_at_the_bound_is_accepted() {
    let (mut access, log) = timed(Behaviour::Delayed(10), 1);
    let done = handoff(&mut access, 10).unwrap();
    assert_eq!(done.waited, 10);
    assert!(!log.borrow().iter().any(|&(_, op)| op == Op::Withdraw));
}

#[test]
fn a_release_first_read_one_tick_past_the_bound_is_refused() {
    let (mut access, log) = timed(Behaviour::Delayed(11), 1);
    let error = handoff(&mut access, 10).unwrap_err();
    assert!(
        matches!(error, HandoffError::FirmwareRetained { waited: 11, .. }),
        "{error:?}"
    );
    // The request is withdrawn; SMI enables untouched.
    let ops: Vec<Op> = log.borrow().iter().map(|&(_, op)| op).collect();
    assert_eq!(ops, vec![Op::Request, Op::Withdraw]);
}

#[test]
fn a_release_first_read_after_a_tick_jump_is_refused() {
    let (mut access, log) = timed(Behaviour::Delayed(5), 50);
    let error = handoff(&mut access, 10).unwrap_err();
    assert!(
        matches!(error, HandoffError::FirmwareRetained { waited: 50, .. }),
        "{error:?}"
    );
    let ops: Vec<Op> = log.borrow().iter().map(|&(_, op)| op).collect();
    assert_eq!(ops, vec![Op::Request, Op::Withdraw]);
}

#[test]
fn ownership_rechecks_after_an_in_time_release_are_not_aged_out() {
    // Released at the bound; the re-reads that follow happen past it.
    let (mut access, _) = timed(Behaviour::Delayed(10), 1);
    assert!(handoff(&mut access, 10).is_ok());
    let (mut access, _) = timed(Behaviour::Release, 1);
    assert_eq!(handoff(&mut access, 0).unwrap().waited, 0);
}

/// A timed-out handoff whose withdrawal is lost: the OS-semaphore clear is
/// ignored, so USBLEGSUP still shows the OS request set (with or without a
/// late firmware release), or the register reads all-ones after it. ABSD
/// cannot tell who owns the controller, so it is `Unresolved`, never
/// `FirmwareRetained`, and nothing is written after the withdrawal: no
/// second withdrawal, no SMI or USBCMD write, no Bus Master Enable change.
#[test]
fn a_lost_withdrawal_is_unresolved_and_nothing_follows_it() {
    let cases = [
        (Behaviour::Never, false, "indeterminate-request-outstanding"),
        // Firmware releases after the bound, to the request it still sees.
        (
            Behaviour::Delayed(1500),
            false,
            "indeterminate-request-outstanding",
        ),
        (Behaviour::Never, true, "indeterminate-unreadable"),
    ];
    for (behaviour, unreadable, label) in cases {
        let lost = |b: &mut Bench| {
            let legacy = b.legacy.as_mut().unwrap();
            legacy.withdrawal_lost = true;
            legacy.unreadable_after_withdrawal = unreadable;
        };
        let mut b = Bench::new(true).with_firmware(behaviour);
        lost(&mut b);
        let outcome = quiesce(&mut b, RESET);
        assert!(!outcome.quiesced(), "{behaviour:?}");
        let Outcome::Unresolved(Unresolved::Handoff { error, custody }) = outcome else {
            panic!("{behaviour:?} unreadable={unreadable}: {outcome:?}");
        };
        assert!(matches!(error, HandoffError::FirmwareRetained { .. }));
        assert_eq!(custody, label);
        assert_eq!(b.ops(), vec![Op::Request, Op::Withdraw]);
        assert!(b.running);
        assert_eq!(b.tick(), 1000 + PLAN.handoff_ticks + 1);

        // The non-binding path leaves bus mastering on.
        let mut b = Bench::new(true).with_firmware(behaviour);
        lost(&mut b);
        let done = unbound(&mut b, RESET);
        assert!(matches!(
            done.outcome,
            Outcome::Unresolved(Unresolved::Handoff { .. })
        ));
        assert_eq!(done.bus_master, BusMaster::Left);
        assert!(done.degrades_isolation());
        assert!(b.bus_master);
        assert_eq!(b.ops(), vec![Op::Request, Op::Withdraw]);
    }
}

/// Composition (bind-migrate H30): the non-binding is the binding
/// planner's xHCI stop sequence, and it is a confirmed stop only when it
/// quiesced. Firmware that keeps the controller, a stuck handoff and a
/// controller that never halts are not stops.
#[test]
fn only_a_quiesced_non_binding_is_a_confirmed_stop() {
    let mut b = Bench::new(true).with_firmware(Behaviour::Release);
    assert_eq!(unbound(&mut b, RESET).stop_result(), Ok(()));
    let never_halts = {
        let mut b = Bench::new(true);
        b.halt_ticks = None;
        b
    };
    let cases = [
        Bench::new(true).with_firmware(Behaviour::Never),
        Bench::new(true).with_firmware(Behaviour::SmiStuck),
        never_halts,
    ];
    for mut b in cases {
        let done = unbound(&mut b, RESET);
        assert!(done.stop_result().is_err(), "{:?}", done.outcome);
    }
}
