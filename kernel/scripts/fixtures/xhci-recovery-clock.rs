#![allow(dead_code)]
use std::cell::Cell;
const STOP_TSC: u64 = 1 << 34;
const PORT_POWER_TICKS: u64 = 20;
thread_local! {
    static TICKS: Cell<u64> = const { Cell::new(3) };
    static TSC: Cell<u64> = const { Cell::new(0) };
}
fn ticks() -> u64 { TICKS.get() }
fn tsc() -> u64 { TSC.get() }

#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase { Fenced, Halting, Draining, Running, Recovering, Watching, Quarantined }
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step { Scan, Watch(u8), WatchPowerWait(u8) }
#[derive(Debug, PartialEq)]
enum XhciError { Timeout(&'static str) }
struct Pending { tsc: u64 }
struct Recovery { step: Step, pending: Option<Pending> }
struct Runtime {
    phase: Phase,
    phase_tsc: u64,
    phase_tick: u64,
    last_tick: Option<u64>,
    recovery: Option<Recovery>,
    slot_command: Option<Pending>,
}
fn report(_: &str, _: XhciError) {}
impl Runtime {
    fn quarantine(&mut self) {
        self.phase = Phase::Quarantined;
    }
    fn stop_expired(&self) -> bool { self.expired() }
    fn expired(&self) -> bool {
        tsc().wrapping_sub(self.phase_tsc) > STOP_TSC
    }
}
impl Recovery {
    // CLOCK_STALL
    fn advance(&mut self, _: &mut Runtime, step: Step) {
        self.step = step;
    }
    fn watch_power(&mut self, r: &mut Runtime) -> Result<(), XhciError> {
        match self.step {
            // POWER_WAIT
            _ => unreachable!(),
        }
        Ok(())
    }
}

mod serial { pub fn write(_: &str) {} }

#[test]
fn stop_deadline_does_not_need_another_tick() {
    for phase in [Phase::Fenced, Phase::Halting, Phase::Draining] {
        let mut r = runtime(phase, Step::Scan);
        TSC.set(10 + STOP_TSC);
        pump_once(&mut r);
        assert_eq!(r.phase, phase);
        TSC.set(11 + STOP_TSC);
        pump_once(&mut r);
        assert_eq!(r.phase, Phase::Quarantined);
    }
}

fn pump_once(runtime: &mut Runtime) {
    // THROTTLE
    unreachable!("scenario must use a repeated PIT tick");
}

fn runtime(phase: Phase, step: Step) -> Runtime {
    Runtime {
        phase, phase_tsc: 10, phase_tick: 3, last_tick: Some(3),
        recovery: Some(Recovery { step, pending: None }),
        slot_command: None,
    }
}

#[test]
fn expired_transaction_quarantines_even_on_a_repeated_tick() {
    // Installed discovery also runs while siblings are live.
    for phase in [Phase::Recovering, Phase::Running] {
        let mut r = runtime(phase, Step::Scan);
        r.recovery.as_mut().unwrap().pending = Some(Pending { tsc: 20 });
        TSC.set(20 + STOP_TSC);
        pump_once(&mut r);
        assert_eq!(r.phase, phase);
        TSC.set(21 + STOP_TSC);
        pump_once(&mut r);
        assert_eq!(r.phase, Phase::Quarantined);
    }
}

#[test]
fn power_settle_has_a_bound_and_idle_port_watch_does_not() {
    TSC.set(11 + STOP_TSC);
    let mut waiting = runtime(Phase::Watching, Step::WatchPowerWait(1));
    let mut recovery = waiting.recovery.take().unwrap();
    assert_eq!(
        recovery.watch_power(&mut waiting),
        Err(XhciError::Timeout("keyboard watch port power"))
    );
    waiting.recovery = Some(recovery);
    pump_once(&mut waiting);
    assert_eq!(waiting.phase, Phase::Quarantined);

    let mut idle = runtime(Phase::Watching, Step::Watch(1));
    pump_once(&mut idle);
    assert_eq!(idle.phase, Phase::Watching);
}

#[test]
fn secondary_command_times_out_even_when_the_pit_is_stalled() {
    let mut r = runtime(Phase::Running, Step::Scan);
    // Legacy secondary commands never run with local discovery active.
    r.recovery = None;
    r.slot_command = Some(Pending { tsc: 30 });
    TSC.set(30 + STOP_TSC);
    pump_once(&mut r);
    assert_eq!(r.phase, Phase::Running);
    TSC.set(31 + STOP_TSC);
    pump_once(&mut r);
    assert_eq!(r.phase, Phase::Quarantined);
}

mod exhaustion {
    use std::fmt::Write;

    #[path = "@RESTART_BUDGET@"]
    mod restart_budget;
    use restart_budget::{Window, XHCI, backoff};

    // DMA_BUDGET_TYPE
    static DMA_BUDGET: SetBudget = SetBudget::new();

    mod serial {
        use std::{cell::RefCell, fmt};

        thread_local! {
            pub static OUTPUT: RefCell<String> = const { RefCell::new(String::new()) };
        }

        pub struct Serial;

        impl fmt::Write for Serial {
            fn write_str(&mut self, message: &str) -> fmt::Result {
                write(message);
                Ok(())
            }
        }

        pub fn hardware_notice(args: fmt::Arguments<'_>) {
            write(&args.to_string());
        }

        pub fn write(message: &str) {
            OUTPUT.with_borrow_mut(|out| out.push_str(message));
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Phase { Clean }

    struct Controller {
        round: u32,
        dma_granted: bool,
    }

    struct Runtime {
        phase: Phase,
        recover: bool,
        shutdown: bool,
        cleanable: bool,
        successors: Window<{ XHCI.limit as usize }>,
        successor_due: Option<u64>,
        controller: Controller,
    }

    // POLL_SUCCESSOR

    fn start_successor(_: &mut Runtime) {
        panic!("exhausted DMA budget reached successor construction");
    }

    #[test]
    fn aged_period_cannot_reopen_exhausted_dma_custody() {
        for expected in 0..DMA_SETS {
            assert_eq!(DMA_BUDGET.reserve(|_| Some(())).map(|(id, ())| id.index()), Ok(expected));
        }
        let mut window = Window::new(XHCI);
        for tick in 1..=XHCI.limit {
            window.charge(tick);
        }
        assert!(window.full());
        let now = XHCI.period + 1;
        let mut runtime = Runtime {
            phase: Phase::Clean,
            recover: true,
            shutdown: false,
            cleanable: true,
            successors: window,
            successor_due: Some(now),
            controller: Controller { round: DMA_SETS as u32, dma_granted: false },
        };

        poll_successor(&mut runtime, now);

        assert_eq!(runtime.successors.used() as u64, XHCI.limit - 1);
        assert!(!runtime.recover);
        assert_eq!(runtime.successor_due, None);
        assert_eq!(runtime.controller.round, DMA_SETS as u32);
        assert_eq!(runtime.phase, Phase::Clean);
        assert_eq!(DMA_BUDGET.reserve(|_| Some(())), Err(SetError::Budget));
        serial::OUTPUT.with_borrow(|out| assert_eq!(
            out,
            "USB KEYBOARD RECOVERY REFUSED reason=dma-retained-budget-exhausted remaining=0 statics=retained\nUSB restart unavailable. Old buffers must stay reserved and no fresh memory remains. Use another input device or cold boot.\n",
        ));
    }
}

#[path = "@SRC@/xhci_ring.rs"]
mod xhci_ring;
#[path = "@SRC@/usb_keyboard.rs"]
mod hid;
mod contain {
    pub fn active() -> bool { false }
}

// A running uncontained keyboard with a powered port and no slot command.
// Stop at the boundary to MMIO. Fenced enters stop_step, Quarantined cannot.
mod transfer_fault {
    use super::{hid, xhci_ring as rules};
    use hid::Input;
    mod xhci_irq {
        pub enum Error { Drain, Readback, Interrupters { count: u8 } }
    }
    enum XhciError {
        TransferRoute(()), ControllerError(u32), Malformed(rules::Malformed),
        Timeout(()), Unexpected(()), EventStorm, StaleSlot(u8), OwnershipLost(()),
        Keyboard(hid::Error), Interrupt(xhci_irq::Error), Refused(()), UnsupportedSpeed(u8),
    }
    #[derive(Debug, PartialEq)]
    enum Phase { Running, Recovering, Watching, Fenced, Quarantined }
    struct Slots;
    impl Slots { fn quarantined(&self) -> bool { false } }
    struct Layout { max_ports: u8, port_power_control: bool }
    struct Controller { slots: Slots, layout: Layout }
    impl Controller {
        fn ownership_holds(&self) -> Result<(), ()> { Ok(()) }
        fn portsc(&self, port: u8) -> u8 { port }
        fn read32(&self, _: u8) -> u32 { rules::PORTSC_PP }
    }
    struct Recovery;
    impl Recovery { fn current_port(&self) -> u8 { 1 } }
    struct Runtime {
        input: Input,
        phase: Phase, controller: Controller, port: u8,
        recovery: Option<Recovery>, slot_command: Option<()>,
    }
    impl Runtime {
        fn quarantine(&mut self) { self.phase = Phase::Quarantined; }
        fn fence_power(&self, _: u8, _: &str) { panic!("powered port") }
        fn fence_input(&mut self, reason: &str) {
            assert_eq!(reason, "runtime fault");
            self.phase = Phase::Fenced;
        }
    }
    fn dispatch(error: XhciError) -> Phase {
        let runtime = &mut Runtime {
            input: Input::Keyboard,
            phase: Phase::Running, port: 1, recovery: None, slot_command: None,
            controller: Controller {
                slots: Slots, layout: Layout { max_ports: 1, port_power_control: true },
            },
        };
        // DISPATCH
        std::mem::replace(&mut runtime.phase, Phase::Running)
    }
    fn matched_completion(code: u8, residual: u32) -> Phase {
        let event = rules::Event::Transfer {
            trb: 16, code, residual, slot: 2, endpoint: 3, event_data: false,
        };
        dispatch(XhciError::Keyboard(hid::completion(event, 16, 2, 3).unwrap_err()))
    }
    #[test]
    fn trb_error_quarantines() {
        assert_eq!(matched_completion(5, 8), Phase::Quarantined, "TRB Error (5)");
    }
    #[test]
    fn unsolicited_stopped_quarantines() {
        assert_eq!(matched_completion(26, 8), Phase::Quarantined, "Stopped (26)");
    }
    #[test]
    fn device_faults_enter_rebuild_but_integrity_faults_quarantine() {
        let malformed = rules::decode([0; 4]).unwrap_err();
        assert_eq!(dispatch(XhciError::Malformed(malformed)), Phase::Quarantined);
        for (code, residual, trb, expected) in [
            (3, 8, 16, Phase::Fenced), (4, 8, 16, Phase::Fenced),
            (6, 8, 16, Phase::Fenced), (13, 4, 16, Phase::Fenced),
            (6, 8, 32, Phase::Quarantined),
            (1, 1, 16, Phase::Quarantined),
        ] {
            let event = rules::Event::Transfer {
                trb, code, residual, slot: 2, endpoint: 3, event_data: false,
            };
            let error = hid::completion(event, 16, 2, 3).unwrap_err();
            assert_eq!(dispatch(XhciError::Keyboard(error)), expected, "{error:?}");
        }
        for code in [0, 2, 17, 19, 27, 28, 224, 255] {
            assert_eq!(matched_completion(code, 8), Phase::Quarantined, "completion code {code}");
        }
    }
}
