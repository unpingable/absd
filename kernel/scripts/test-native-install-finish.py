#!/usr/bin/env python3
"""Run the installer's terminal path with a recording console and simulated halt."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def item(source, signature):
    start = source.index(signature)
    return source[start:source.index("\n}\n", start) + 3]


def between(source, start, end):
    offset = source.index(start)
    return source[offset:source.index(end, offset)]


def dispatch(binding):
    # Exercise the live branch bodies with device/status reporting stubbed.
    # Select by surrounding syntax so a changed predicate still compiles.
    reconnect = binding[binding.index("        if listening {\n"):]
    written = binding[binding.index('command @ (b"why" | b"written" | b"alibi")'):]
    confirmation = binding[binding.index('b"install" | b"yes" => {'):]
    return "".join([
        "fn reconnect(uncertain: Option<WriteUncertainty>) {\n"
        "let prepared = Err(()); let (lost, posture, interactive, containment_refusal) = (true, ProtectedPosture, true, None);\n",
        between(reconnect, "        if lost {\n", "        if discarded_line"),
        "}\n",
        "fn written(command: &[u8], uncertain: Option<WriteUncertainty>) {\n"
        "let (report_posture, boot_refusal, last_command_refusal) = (|| {}, None::<&str>, None::<&str>);\n"
        "let (posture, interactive, words, received) = (ProtectedPosture, true, (), false);\n"
        "let prepared: Result<((), (), (), (), (u8, &'static str)), ()> = Err(());\n",
        written[written.index("{") + 1:written.index("let report_posture =")],
        between(written, 'if matches!(command, b"written" | b"alibi") {',
                "\n                            }\n                            b\"exit\""),
        "}\n",
        "fn confirmation_refused(uncertain: Option<WriteUncertainty>, reason: &'static str) {\n"
        "let mut last_command_refusal = None;\n"
        "match Err::<(), _>(reason) {\n",
        between(confirmation, 'Err("write-outcome-uncertain") => {',
                "\n                                }\n                            }"),
        "Ok(()) => unreachable!(),\n}\n}\n",
    ])


# The kernel binary is not linked into host tests. Keep both sides of the
# finish_protected -> finish call, including the decision to defer the check.
HARNESS = r'''
use std::cell::{Cell, RefCell};
use std::fmt::Write;
use serial::Serial;

thread_local! {
    static TRACE: RefCell<String> = RefCell::default();
    static SCREEN: RefCell<String> = RefCell::default();
    static MUTED: Cell<bool> = const { Cell::new(false) };
    static HAS_ID: Cell<bool> = const { Cell::new(true) };
    static LOW_MARGIN: Cell<bool> = const { Cell::new(false) };
    static STOPPED: Cell<bool> = const { Cell::new(true) };
    static EXIT_STATUS: Cell<u32> = const { Cell::new(0) };
    static S5_ARMED: Cell<bool> = const { Cell::new(true) };
    static CALIBRATED_MS: Cell<Option<u64>> = const { Cell::new(None) };
    static CLOCK_TICK: Cell<bool> = const { Cell::new(false) };
    // Serial and screen writes and the S5 request, in the order they happen.
    static EVENTS: RefCell<Vec<(&'static str, String)>> = RefCell::default();
}

fn screen_put(text: &str) {
    SCREEN.with_borrow_mut(|s| s.push_str(text));
    event("screen", text);
}
fn event(kind: &'static str, text: &str) {
    EVENTS.with_borrow_mut(|e| e.push((kind, text.to_string())));
}
fn tsc_ordered() -> u64 { unreachable!("fixture supplies the calibrated clock") }

struct ProtectedPosture;
impl ProtectedPosture {
    fn eligibility(&self) -> Result<(), &'static str> { Err("no-block-device: storage-binding-refused") }
    fn qualification_refusal(&self) -> Option<&'static str> { Some("containment-unavailable") }
    fn set_preflight(&mut self, state: Result<(), &'static str>) {
        assert_eq!(state, Err("write-outcome-uncertain"));
    }
}
fn summarize_target(_: &ProtectedPosture) -> &'static str { "ordinary target summary\n" }
fn boot_consent_summary(_: &str, _: &()) -> &'static str { unreachable!() }
fn report_status(_: &Result<((), (), (), (), (u8, &'static str)), ()>, _: &ProtectedPosture, _: bool, _: Option<&str>) {}
fn report_token(_: u8) { unreachable!() }
fn refuse_command(slot: &mut Option<&'static str>, reason: &'static str) {
    *slot = Some(reason);
    serial::write("ordinary refusal\n");
}

mod serial {
    pub struct Serial;
    impl std::fmt::Write for Serial {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            write(text);
            Ok(())
        }
    }
    // This fixture checks finish ordering in mirror mode. The quiet and
    // diagnostic routes use the actual serial implementation in test-serial-tx.
    pub use self::{Serial as UserText, write as user_line};
    // The kernel's own stop record is covered by test-serial-tx.
    pub fn stop_reason_shown() {}
    pub fn write(text: &str) {
        super::TRACE.with_borrow_mut(|s| s.push_str(text));
        super::EVENTS.with_borrow_mut(|e| e.push(("serial", text.to_string())));
        if !super::MUTED.get() { super::screen_put(text); }
    }
    pub fn finish_output() {}
    pub fn settle_line() { super::event("serial drained", ""); }
    pub fn record_only(f: impl FnOnce()) {
        let old = super::MUTED.replace(true);
        f();
        super::MUTED.set(old);
    }
}
mod xhci {
    pub struct InstallerDiscovery { pub refusal: Option<&'static str> }
    pub fn installer_watching() -> bool { false }
    pub fn milliseconds() -> Option<u64> {
        let value = super::CALIBRATED_MS.get();
        if super::CLOCK_TICK.get() {
            let ms = value.expect("test clock");
            super::event("clock", &ms.to_string());
            super::CALIBRATED_MS.set(Some(ms + 1));
        }
        value
    }
}
mod storage_scan {
    pub fn requested() -> bool { true }
    pub fn strict() -> bool { true }
    pub fn direct() -> bool { false }
    pub fn stop_direct() { unreachable!() }
}
mod ahci_block {
    pub fn withdraw_installer_port() { super::serial::write("withdraw\n"); }
}
mod contain {
    pub fn stops_complete() -> bool {
        super::serial::write("check stop\n");
        super::STOPPED.get()
    }
}
fn report_boot_stack() {
    serial::write("check stack\n");
    if LOW_MARGIN.get() {
        serial::write("BOOT STACK MARGIN FAILED\n");
        display_exit_status(1, None);
        exit_qemu(1);
    }
}
fn halt_with_verdict(code: u32, _: &str) -> ! {
    serial::write("halt\n");
    exit_qemu(code)
}
// Substitute pixels and observe the fence instruction in the real drawing
// routine. Ordinary console bytes that precede the final text use screen_put.
mod framebuffer {
    #[cfg(shutdown_callback)]
    use std::sync::atomic::{Ordering, compiler_fence};

    #[cfg(shutdown_callback)]
    struct TextConsole<'a>(std::marker::PhantomData<&'a ()>);
    #[cfg(shutdown_callback)]
    impl TextConsole<'_> {
        fn write_bytes(&mut self, _: &mut [u8], bytes: &[u8]) {
            super::screen_put(std::str::from_utf8(bytes).unwrap());
        }
    }
    #[cfg(shutdown_callback)]
    struct State { console: TextConsole<'static>, pixels: [u8; 0] }
    #[cfg(shutdown_callback)]
    impl State {
        fn drawing_parts(&mut self) -> (&mut TextConsole<'static>, &mut [u8]) {
            (&mut self.console, &mut self.pixels)
        }
    }

    // The harness runs serially, just as on the terminal BSP.
    #[cfg(shutdown_callback)]
    static mut STATE: Option<State> = Some(State { console: TextConsole(std::marker::PhantomData), pixels: [] });
    #[cfg(shutdown_callback)]
    static mut DRAW_STATUS: DrawStatus = DrawStatus::Idle;
    #[cfg(shutdown_callback)]
    fn draw_status() -> DrawStatus {
        unsafe { std::ptr::read_volatile(&raw const DRAW_STATUS) }
    }
    #[cfg(shutdown_callback)]
    fn set_draw_status(status: DrawStatus) {
        unsafe { std::ptr::write_volatile(&raw mut DRAW_STATUS, status) }
    }
    pub fn put(byte: u8) { super::screen_put(&char::from(byte).to_string()); }
    pub fn notice(text: &str, value: u64) { super::screen_put(&format!("{text}{value}\n")); }
    #[allow(unused_macros)]
    macro_rules! observed_fence {
        ("sfence", $($tail:tt)*) => {{
            // Keep the real fence, with the original safety requirements.
            core::arch::asm!("sfence", $($tail)*);
            super::event("fence", "");
        }};
    }
    @DRAWING@
}
mod acpi_boot {
    use super::serial::{Serial, write, finish_output as serial_finish_output};
    use std::fmt::Write;
    use std::sync::atomic::Ordering;

    struct Armed;
    impl Armed {
        fn load(&self, _: Ordering) -> bool { super::S5_ARMED.get() }
    }
    static ARMED: Armed = Armed;

    #[derive(Clone, Copy)]
    struct PowerOff { pm1a: u16, pm1b: Option<u16>, typ_a: u8, typ_b: u8 }
    static POWER: Option<PowerOff> = Some(PowerOff { pm1a: 0x604, pm1b: None, typ_a: 5, typ_b: 0 });
    fn inw(_: u16) -> u16 { 0 }
    fn outw(_: u16, value: u16) { super::event("pm1 write", &value.to_string()); }
    // The kernel enters here with interrupts disabled. Host tests run in
    // user mode and replace the privileged instruction.
    macro_rules! asm { ("cli", $($tail:tt)*) => {{ let _ = std::ptr::read_volatile(&0u8); }}; }
    mod acpi { @PM1_VALUE@ }
    @POWEROFF@
}
mod syscalls {
    pub fn boot_identity() -> Option<[u8;16]> {
        super::HAS_ID.get().then_some([1;16])
    }
}

#[test]
fn portable_install_preserves_success_without_promising_local_startup() {
    HAS_ID.set(false);
    let trace = finish_trace(0);
    assert!(trace.contains("INSTALL INSTALLED flush-readback-complete"));
    for output in [trace, SCREEN.take()] {
        assert!(output.contains("RDRAND") && output.contains("compatible computer"), "{output}");
        assert!(!output.contains("press the power button again"), "{output}");
    }
}

fn exit_installed(contained: bool, message: &str, local_boot: bool) -> ! {
    assert_eq!(local_boot, HAS_ID.get());
    assert!(contained);
    let code = EXIT_STATUS.get();
    display_exit_status(code, Some(message));
    exit_qemu(code)
}
fn exit_qemu(code: u32) -> ! { std::panic::panic_any(code) }

fn finish_trace(expected_exit: u32) -> String {
    let halt = std::panic::catch_unwind(|| {
        finish_protected(Outcome::Installed, &mut ProtectedPosture, &mut None);
    }).expect_err("expected a terminal outcome");
    assert_eq!(halt.downcast_ref::<u32>(), Some(&expected_exit));
    TRACE.take()
}

const INSTALLED: &str = concat!(
    "ABSD is installed. Remove the installation USB stick or disc.\n",
    "To start ABSD, hold the power button until the computer switches off, then press the power button again.\n",
);
const COMMITTED: &str = concat!(
    "withdraw\ncheck stop\n",
    "INSTALL INSTALLED flush-readback-complete remove-install-media cold-boot\n",
    "ABSD is installed. Remove the installation USB stick or disc.\n",
    "To start ABSD, hold the power button until the computer switches off, then press the power button again.\n",
    "ABSD is installed on the disk.\n",
    "check stack\n",
);

#[test]
fn strict_disk_refusal_names_the_menu_choice() {
    let message = target_summary(&ProtectedPosture, None, true, false, false);
    assert!(message.contains("Restart and choose Install ABSD"), "{message}");
}

#[test]
fn incomplete_pci_inventory_explains_the_limit_before_suggesting_a_policy_change() {
    for absent in [true, false] {
        let message = target_summary(&ProtectedPosture, None, absent, false, true);
        assert!(message.contains("Too many PCI functions"), "{message}");
        assert!(message.contains("restart"), "{message}");
        assert!(!message.contains("choose Install ABSD"), "{message}");
    }
}

#[test]
fn detected_uart_does_not_imply_an_attached_terminal() {
    serial_notice(false, false);
    assert!(TRACE.take().is_empty());
    serial_notice(false, true);
    assert!(TRACE.take().contains("You can also use the serial port."));
    assert!(SCREEN.take().is_empty());
    serial_notice(true, true);
    assert!(SCREEN.take().contains("Serial connection ready."));
}

#[test]
fn strict_keyboard_refusal_without_uart() {
    for why in ["xhci-containment-required", "unit-unavailable", "xhci-vtd-trust-required"] {
        for no_iommu in [true, false] {
            describe_missing_usb_keyboard(&xhci::InstallerDiscovery { refusal: Some(why) }, no_iommu);
            let message = SCREEN.take();
            assert!(!message.contains("serial"), "{message}");
            if no_iommu {
                assert!(message.contains("Restart and choose Install ABSD"), "{message}");
            }
        }
    }
}

#[test]
fn keyboard_refusals_without_uart_name_a_next_step() {
    let cases = [
        (Some("xhci-containment-required"), "The installer could not limit which memory the USB controller can access."),
        (Some("unit-unavailable"), "The installer could not limit which memory the USB controller can access."),
        (Some("xhci-vtd-trust-required"), "This USB controller requires the trusted device mode."),
        (Some("shared-requester"), "The USB controller cannot be isolated from another device."),
        (Some("sibling-boot-display"), "The USB controller cannot be isolated from the display."),
        (Some("xhci-vtd-unplanned"), "VT-d setup did not select this USB controller."),
        (Some("xhci-bus-master-active"), "The USB controller still has memory access enabled."),
        (Some("not-named"), "The installer does not support this USB controller."),
        (Some("controller-limit"), "There are more USB controllers than the installer can use."),
        (Some("xhci-startup-failed"), "The installer could not start the USB keyboard."),
        (Some("unknown"), "The installer cannot use this USB controller safely."),
        (None, "No supported USB keyboard was found."),
    ];
    let mut mismatches = Vec::new();
    for (refusal, reason) in cases {
        describe_missing_usb_keyboard(&xhci::InstallerDiscovery { refusal }, false);
        let screen = SCREEN.take();
        let expected = format!("{reason} Try a round-plug (PS/2) keyboard, or restart and try another USB port.\n");
        if screen != expected {
            mismatches.push((refusal, screen, expected));
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[test]
fn uncertain_erase_explains_the_same_effect_on_screen_and_serial() {
    for (timed_out, cause) in [
        (false, "The installer could not confirm a disk write"),
        (true, "The disk did not answer in time"),
    ] {
        let expected = format!(
            "{cause} while erasing the disk.\nSome parts of the disk may have changed. It is safe to list disks here."
        );
        let failure = WriteUncertainty { step: "erase", timed_out };
        let mut remembered = None;
        finish_protected(Outcome::Uncertain(failure), &mut ProtectedPosture, &mut remembered);
        assert_eq!(remembered, Some(failure));
        let screen = SCREEN.take();
        let trace = TRACE.take();
        assert!(screen.contains(&expected), "{screen}");
        assert!(trace.contains(&expected), "{trace}");
        assert!(trace.contains("INSTALL EFFECT UNCERTAIN step=erase"));
        assert!(screen.contains("Restart the installer"), "{screen}");
        report_uncertain(remembered.unwrap());
        assert!(SCREEN.take().contains(&expected));
        assert!(TRACE.take().contains(&expected));
    }
}

const FAILURE: WriteUncertainty = WriteUncertainty { step: "erase", timed_out: true };

fn assert_uncertain_output() {
    let trace = TRACE.take();
    let screen = SCREEN.take();
    for output in [&trace, &screen] {
        assert!(!output.contains(NO_WRITES_THIS_RUN), "{output}");
        assert!(!output.contains("ordinary target summary"), "{output}");
        assert!(output.contains("The disk did not answer in time while erasing the disk."), "{output}");
        assert!(output.contains("Some parts of the disk may have changed."), "{output}");
    }
    assert!(trace.contains("INSTALL EFFECT UNCERTAIN step=erase"));
}

#[test]
fn written_and_alibi_only_claim_no_writes_without_latched_uncertainty() {
    for command in [b"written".as_slice(), b"alibi"] {
        written(command, None);
        assert!(TRACE.take().contains("INSTALL EFFECT no-commit-attempted"));
        let guidance = SCREEN.take();
        assert!(guidance.contains(NO_WRITES_THIS_RUN));
        assert!(guidance.contains("It is safe to reinstall on the same disk to start over."));
        assert!(guidance.contains("Only the disk you choose and confirm will be erased."));
        written(command, Some(FAILURE));
        let trace = TRACE.take();
        assert!(!trace.contains("INSTALL EFFECT no-commit-attempted"), "{trace}");
        assert!(!trace.contains(NO_WRITES_THIS_RUN), "{trace}");
        let screen = SCREEN.take();
        assert!(!screen.contains(NO_WRITES_THIS_RUN), "{screen}");
    }
}

#[test]
fn why_written_and_alibi_repeat_the_uncertain_result() {
    for command in [b"why".as_slice(), b"written", b"alibi"] {
        written(command, None);
        assert!(SCREEN.take().contains("ordinary target summary"));
        TRACE.take();
        written(command, Some(FAILURE));
        assert_uncertain_output();
    }
}

#[test]
fn refused_install_confirmation_repeats_the_uncertain_result() {
    confirmation_refused(Some(FAILURE), "write-outcome-uncertain");
    assert_uncertain_output();
}

#[test]
fn restart_screen_keeps_the_uncertain_result_instead_of_a_target_summary() {
    reconnect(None);
    assert!(SCREEN.take().contains("ordinary target summary"));
    TRACE.take();
    reconnect(Some(FAILURE));
    assert_uncertain_output();
}

#[test]
fn inspection_completion_keeps_boot_verdicts_off_screen() {
    let verdict = "DURABLE WORKLOAD OK\nABSD BOOT OK\n";
    report_workload_success("DURABLE", true);
    assert_eq!(TRACE.take(), verdict);
    assert!(SCREEN.take().is_empty());
    report_workload_success("DURABLE", false);
    assert_eq!(TRACE.take(), verdict);
    assert_eq!(SCREEN.take(), verdict);
}

const TURNING_OFF: &str =
    "The computer is turning off. The disk still needs recovery.\nKeep it offline and ask for help before writing to it.\n";
const S5: &str = "ACPI S5 POWEROFF pm1a=0x604 slp-typa=5 pm1b=0x0 slp-typb=0\n";
const S5_FAILED: &str = "ACPI S5 POWEROFF FAILED fallback=halt\n";
const MANUAL_POWER: &str =
    "The computer could not switch itself off. You can now switch it off with the power button.\n";

fn shutdown_trace(inspection: bool) -> Vec<(&'static str, String)> {
    EVENTS.take();
    TRACE.take();
    SCREEN.take();
    CALIBRATED_MS.set(Some(100));
    CLOCK_TICK.set(true);
    poweroff_with_screen(inspection);
    CLOCK_TICK.set(false);
    let expected_serial = if inspection { TURNING_OFF } else { "" };
    assert_eq!(TRACE.take(), format!("{expected_serial}{S5}{S5_FAILED}"));
    EVENTS.take()
}

fn assert_local_shutdown(inspection: bool) {
    let events = shutdown_trace(inspection);
    let position = |kind, text: &str| {
        events.iter().position(|(k, t)| *k == kind && t == text)
            .unwrap_or_else(|| panic!("missing {kind} event {text:?}"))
    };
    if !inspection {
        assert!(!events.iter().any(|(k,t)| *k == "screen" && t.contains("Shutting down")),
                "late S5 callback must not restart shutdown advice after the safe notice");
    }
    let draw = position("screen", if inspection { TURNING_OFF } else { "" });
    let fence = position("fence", "");
    let clock_start = position("clock", "100");
    let deadline = position("clock", "2100");
    let sleep = position("pm1 write", &(5u16 << 10).to_string());
    let s5 = position("pm1 write", &((5u16 << 10) | (1 << 13)).to_string());
    assert!(position("serial drained", "") < draw);
    assert_eq!(fence, draw + 1);
    assert_eq!(clock_start, fence + 1);
    assert_eq!(sleep, deadline + 1);
    assert!(sleep < s5);
    let screen = SCREEN.take();
    if inspection {
        assert_eq!(screen, format!("{TURNING_OFF}{MANUAL_POWER}"));
    } else {
        assert_eq!(screen, format!("{S5}{S5_FAILED}"));
    }
}

#[test]
fn inspection_poweroff_says_what_happens_before_s5() {
    assert_local_shutdown(true);
}

#[test]
fn ordinary_poweroff_says_what_happens_before_s5() {
    assert_local_shutdown(false);
}

#[test]
fn unattended_s5_skips_the_screen_confirmation_and_dwell() {
    for inspection in [false, true] {
        let events = shutdown_trace(inspection);
        assert!(events.iter().any(|(kind, _)| *kind == "pm1 write"));
        assert!(!events.iter().any(|(kind, _)| matches!(*kind, "fence" | "clock")));
        let screen = SCREEN.take();
        let expected = if inspection { MANUAL_POWER.to_string() } else { format!("{S5}{S5_FAILED}") };
        assert_eq!(screen, expected);
    }
}

#[test]
fn unarmed_inspection_poweroff_never_claims_to_turn_off() {
    S5_ARMED.set(false);
    poweroff_with_screen(true);
    assert_eq!(TRACE.take(), "");
    assert_eq!(SCREEN.take(), MANUAL_POWER);
    assert!(!EVENTS.take().iter().any(|(kind, _)| matches!(*kind, "pm1 write" | "fence" | "clock")));
    S5_ARMED.set(true);
}

struct ScriptEnd;

struct OfferRun {
    /// Some(polls left unread) when it restarted; None when it read past
    /// the script without restarting.
    restarted: Option<usize>,
    /// Polls before the offer was first shown.
    shown_after: usize,
}

/// Runs the offer over timed polls `(ms, input)`, the clock taking each
/// poll's time.
fn offer_over(steps: &[(u64, RestartInput)]) -> OfferRun {
    offer_held(steps, UP)
}

/// The decoder's view of [main, keypad] Enter before the offer.
const UP: [bool; 2] = [false, false];
const DOWN: [bool; 2] = [true, true];

fn offer_held(steps: &[(u64, RestartInput)], held: [bool; 2]) -> OfferRun {
    EVENTS.take();
    TRACE.take();
    SCREEN.take();
    let clock = Cell::new(0u64);
    let next = Cell::new(0usize);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        offer_restart(
            true,
            || {
                let Some(&(time, input)) = steps.get(next.get()) else {
                    std::panic::panic_any(ScriptEnd)
                };
                next.set(next.get() + 1);
                clock.set(time);
                EVENTS.with_borrow_mut(|e| e.push(("poll", String::new())));
                input
            },
            Some(|| clock.get()),
            held,
        )
    }));
    std::panic::set_hook(hook);
    let restarted = match result {
        Ok(restarted) => {
            assert!(restarted);
            Some(steps.len() - next.get())
        }
        Err(payload) => {
            assert!(payload.is::<ScriptEnd>(), "offer panicked");
            None
        }
    };
    let events = EVENTS.take();
    let shown_after = events.iter().position(|(sink, _)| *sink != "poll").expect("offer shown");
    assert_eq!(TRACE.take(), RESTART_OFFER);
    assert_eq!(SCREEN.take(), RESTART_OFFER);
    OfferRun { restarted, shown_after }
}

use RestartInput::{Keyboard as K, Nothing as N, Serial as S};

/// The offer is up after 40 ms of silence.
fn settled(rest: &[(u64, RestartInput)]) -> Vec<(u64, RestartInput)> {
    let mut steps = vec![(0, N), (40, N)];
    steps.extend_from_slice(rest);
    steps
}

/// One key event at `t`: the main key, or the keypad key with its E0.
fn key(t: u64, keypad: bool, code: u8) -> Vec<(u64, RestartInput)> {
    if keypad { vec![(t, K(0xe0)), (t, K(code))] } else { vec![(t, K(code))] }
}

fn keys(events: &[(u64, u8)], keypad: bool) -> Vec<(u64, RestartInput)> {
    events.iter().flat_map(|&(t, code)| key(t, keypad, code)).collect()
}

#[test]
fn install_restart_offer_restarts_on_a_fresh_key_press() {
    for keypad in [false, true] {
        let run = offer_over(&settled(&key(100, keypad, 0x1c)));
        assert_eq!(run.shown_after, 2);
        assert_eq!(run.restarted, Some(0), "keypad {keypad}");
    }
}

#[test]
fn install_restart_offer_restarts_on_a_fresh_serial_enter() {
    for enter in [b'\r', b'\n'] {
        assert_eq!(offer_over(&settled(&[(200, S(enter))])).restarted, Some(0));
    }
}

#[test]
fn install_restart_offer_discards_the_confirming_enter() {
    let stale = [(0, K(0x1c)), (1, K(0x9c)), (2, S(b'\r')), (3, S(b'\n')), (40, N)];
    let run = offer_over(&stale);
    assert_eq!(run.shown_after, 5);
    assert_eq!(run.restarted, None);
    let mut steps = stale.to_vec();
    steps.push((300, K(0x1c)));
    assert_eq!(offer_over(&steps).restarted, Some(0));
}

#[test]
fn install_restart_offer_drains_until_input_is_quiet() {
    // A key sent a millisecond after the controller was emptied is still
    // stale: the discard waits for silence, not the first empty poll.
    let run = offer_over(&[(0, K(0x9c)), (1, N), (2, K(0x1c)), (10, N), (45, N)]);
    assert_eq!(run.shown_after, 5);
    assert_eq!(run.restarted, None);
}

/// Enter (or keypad Enter) held: optionally its press at 0 in the discard,
/// then the first repeat after `delay` and one every 92 ms for 3 s more.
fn held_enter(keypad: bool, press_seen: bool, delay: u64) -> Vec<(u64, RestartInput)> {
    let mut steps = if press_seen { key(0, keypad, 0x1c) } else { vec![] };
    steps.push((40, N));
    let mut t = delay;
    while t < delay + 3000 {
        steps.extend(key(t, keypad, 0x1c));
        steps.extend((5..92).step_by(5).map(|gap| (t + gap, N)));
        t += 92;
    }
    steps
}

#[test]
fn install_restart_offer_ignores_auto_repeat_at_any_delay() {
    for keypad in [false, true] {
        for delay in [600, 1000, 1500, 5000] {
            // The press reached the decoder before the offer, or the discard.
            assert_eq!(offer_held(&held_enter(keypad, false, delay), DOWN).restarted, None);
            assert_eq!(offer_held(&held_enter(keypad, true, delay), UP).restarted, None);
        }
    }
}

#[test]
fn install_restart_offer_restarts_on_press_release_press() {
    for keypad in [false, true] {
        let first = settled(&keys(&[(100, 0x1c)], keypad));
        assert_eq!(offer_held(&first, DOWN).restarted, None, "keypad {keypad}");
        let again = settled(&keys(&[(100, 0x1c), (200, 0x9c), (300, 0x1c)], keypad));
        assert_eq!(offer_held(&again, DOWN).restarted, Some(0), "keypad {keypad}");
    }
}

#[test]
fn install_restart_offer_takes_a_release_seen_in_the_discard() {
    for keypad in [false, true] {
        let mut steps = key(0, keypad, 0x9c);
        steps.push((40, N));
        steps.extend(key(300, keypad, 0x1c));
        assert_eq!(offer_held(&steps, DOWN).restarted, Some(0), "keypad {keypad}");
    }
}

#[test]
fn install_restart_offer_releases_only_the_key_whose_break_arrived() {
    // The main Enter's 9C does not release the keypad Enter, nor E0 9C
    // the main one.
    for keypad in [false, true] {
        let mut steps = settled(&key(100, !keypad, 0x9c));
        steps.extend(key(200, keypad, 0x1c));
        assert_eq!(offer_held(&steps, DOWN).restarted, None, "keypad {keypad}");
    }
}

#[test]
fn install_restart_offer_never_releases_a_key_by_time() {
    let steps = settled(&[(100_000, K(0x1c))]);
    assert_eq!(offer_held(&steps, DOWN).restarted, None);
}

#[test]
fn install_restart_offer_only_enter_release_ends_a_hold() {
    // Releasing another key while Enter repeats does not make it fresh.
    let steps = [(0, K(0x1c)), (40, N), (300, K(0x9e)), (400, K(0x1c))];
    assert_eq!(offer_over(&steps).restarted, None);
}

#[test]
fn install_restart_offer_ignores_other_keys() {
    for code in [0x9e, 0x1e] {
        assert_eq!(offer_over(&settled(&[(100, K(code))])).restarted, None, "{code:#x}");
    }
}

#[test]
fn install_restart_offer_counts_a_line_ending_once() {
    // CR LF within 5 ms: the CR restarts and the LF is never needed.
    assert_eq!(offer_over(&settled(&[(200, S(b'\r')), (203, S(b'\n'))])).restarted, Some(1));
    // When the CR is too soon after other serial input, its LF is too.
    let soon = [(0, S(b'x')), (40, N), (100, S(b'\r')), (103, S(b'\n'))];
    assert_eq!(offer_over(&soon).restarted, None);
}

#[test]
fn install_restart_offer_takes_an_lf_only_enter_after_a_stale_cr() {
    let steps = [(0, S(b'\r')), (40, N), (500, S(b'\n'))];
    assert_eq!(offer_over(&steps).restarted, Some(0));
}

#[test]
fn install_restart_offer_ignores_a_continuous_enter_stream() {
    let serial: Vec<_> = (0..200).map(|t| (t, S(b'\r'))).collect();
    let run = offer_over(&serial);
    // The discard is capped; the stream still cannot restart.
    assert_eq!(run.shown_after, RESTART_STALE_LIMIT);
    assert_eq!(run.restarted, None);
    let keys: Vec<_> = (0..200).flat_map(|t| [(t, K(0x1c)), (t, K(0x9c))]).collect();
    assert_eq!(offer_over(&keys).restarted, None);
    // Once the stream stops, a fresh Enter works.
    let mut steps = serial.clone();
    steps.extend([(300, N), (400, S(b'\r'))]);
    assert_eq!(offer_over(&steps).restarted, Some(0));
}

#[test]
fn install_restart_offer_needs_silence_before_enter() {
    let typed = settled(&[(200, S(b'y')), (210, K(0x1c))]);
    assert_eq!(offer_over(&typed).restarted, None);
}

#[test]
fn install_restart_offer_is_not_shown_without_input() {
    assert!(!offer_restart(false, || panic!("polled with no input"), Some(|| 0), UP));
    assert_eq!(TRACE.take(), "");
    assert_eq!(SCREEN.take(), "");
}

#[test]
fn install_restart_offer_polls_both_inputs_fairly() {
    let mut serial = vec![b'\r'];
    let mut poll = alternate_restart_input(|| Some(0x1e), || serial.pop());
    let first: Vec<_> = (0..2).map(|_| poll()).collect();
    assert!(first.contains(&S(b'\r')), "{first:?}");
    let mut keys = vec![0x1e];
    let mut poll = alternate_restart_input(|| keys.pop(), || Some(b'x'));
    let first: Vec<_> = (0..2).map(|_| poll()).collect();
    assert!(first.contains(&K(0x1e)), "{first:?}");
}

/// A CR every `period` ms from 0 until 3 s, as a terminal repeats a held
/// key, with empty polls every 5 ms between.
fn serial_repeat(period: u64) -> Vec<(u64, RestartInput)> {
    let mut steps = vec![];
    let mut t = 0;
    while t < 3000 {
        steps.push((t, S(b'\r')));
        steps.extend((5..period).step_by(5).map(|gap| (t + gap, N)));
        t += period;
    }
    steps
}

#[test]
fn install_restart_offer_ignores_serial_repeat() {
    for period in [25, 40, 100, 140] {
        assert_eq!(offer_over(&serial_repeat(period)).restarted, None, "period {period}");
    }
}

#[test]
fn install_restart_offer_takes_serial_enter_after_serial_quiet() {
    let mut steps = serial_repeat(40);
    let last = steps.iter().rev().find(|(_, input)| *input != N).unwrap().0;
    steps.extend([(last + 140, N), (last + 151, S(b'\r'))]);
    assert_eq!(offer_over(&steps).restarted, Some(0));
    // 149 ms is not enough.
    let mut steps = serial_repeat(40);
    steps.extend([(last + 100, N), (last + 149, S(b'\r'))]);
    assert_eq!(offer_over(&steps).restarted, None);
}

#[test]
fn install_restart_offer_needs_a_calibrated_clock() {
    CALIBRATED_MS.set(None);
    assert!(!offer_restart(true, || panic!("polled without a clock"), restart_clock(), UP));
    assert_eq!(TRACE.take(), "");
    assert_eq!(SCREEN.take(), "");
    CALIBRATED_MS.set(Some(7));
    let mut clock = restart_clock().expect("calibrated clock");
    assert_eq!(clock(), 7);
}

#[test]
fn install_restart_offer_is_complete_on_its_own() {
    finish_trace(0);
    let screen = SCREEN.take();
    assert!(screen.contains("hold the power button until the computer switches off"), "{screen}");
    assert!(RESTART_OFFER.contains("press Enter to restart"));
    assert!(RESTART_OFFER.contains("hold the power button until the computer switches off, then press it again."));
    assert!(!RESTART_OFFER.contains("above"));
}

#[test]
fn installed_screen_says_how_to_start_the_installed_system() {
    finish_trace(0);
    let screen = SCREEN.take();
    let last = screen.lines().rev().take(2).collect::<Vec<_>>();
    assert!(
        last[0].contains("hold the power button until the computer switches off, then press the power button again"),
        "{screen}"
    );
    assert!(last[1].contains("Remove the installation USB stick or disc."), "{screen}");
    assert!(!screen.contains("and restart."), "{screen}");
}

#[test]
fn installed_before_stack_check_and_success() {
    assert_eq!(finish_trace(0), COMMITTED);
    let screen = SCREEN.take();
    assert!(screen.ends_with(&format!("check stack\n{INSTALLED}")), "{screen}");
}

#[test]
fn late_exit_failure_keeps_the_failure_status_on_screen() {
    EXIT_STATUS.set(3);
    assert_eq!(finish_trace(3), COMMITTED);
    assert!(SCREEN.take().ends_with("check stack\nABSD HALT code=3\n"));
}

#[test]
fn fatal_stack_check_preserves_installed_report() {
    LOW_MARGIN.set(true);
    let trace = finish_trace(1);
    let screen = SCREEN.take();
    assert!(screen.ends_with("ABSD is installed on the disk.\ncheck stack\nBOOT STACK MARGIN FAILED\nABSD HALT code=1\n"), "{screen}");
    assert!(!screen.contains("Remove the installation"));
    assert_eq!(trace, format!("{COMMITTED}BOOT STACK MARGIN FAILED\n"));
}

#[test]
fn failed_stop_reports_incomplete_before_fatal_stack_check() {
    STOPPED.set(false);
    LOW_MARGIN.set(true);
    let trace = finish_trace(1);
    assert!(trace.starts_with("withdraw\ncheck stop\nINSTALL INCOMPLETE device-stop\n"), "{trace}");
    assert!(!trace.contains("INSTALLED"));
    assert!(trace.contains("Installation did not finish."));
    let screen = SCREEN.take();
    assert!(!screen.contains("ABSD is installed"));
    assert!(screen.ends_with("BOOT STACK MARGIN FAILED\nABSD HALT code=1\n"), "{screen}");
    assert!(trace.ends_with("check stack\nBOOT STACK MARGIN FAILED\n"));
}
'''


DWELL_TEST = r"""
#[test]
fn shutdown_dwell_work_is_bounded_without_an_advancing_clock() {
    for (clock, spins) in [(None, 10_000_000), (Some(400), 1_000_000)] {
        let mut pauses = 0;
        wait_for_shutdown_confirmation(|| clock, || pauses += 1);
        assert_eq!(pauses, spins);
    }
    let mut readings = [Some(400), Some(401), Some(399)].into_iter();
    let mut pauses = 0;
    wait_for_shutdown_confirmation(|| readings.next().unwrap(), || pauses += 1);
    assert_eq!(pauses, 2);
}
"""


# The accepted offer, run from the production ending to the reset request.
# A finished install abandoned nothing. Recovery still says that it did.
RESTART_TEST = r"""
use std::cell::RefCell;
thread_local! { static TRACE: RefCell<String> = const { RefCell::new(String::new()) }; }
fn trace(text: &str) { TRACE.with_borrow_mut(|trace| trace.push_str(text)); }
mod serial {
    pub fn finish_output() {}
    pub fn tx_dropped() -> u64 { 0 }
    pub fn diagnostics_visible() -> bool { false }
    pub fn fatal_restart_advice() { super::trace("restart advice\n"); }
    pub fn installer_serial_received() -> bool { true }
    pub fn take_stopped_byte() -> Option<u8> { None }
    pub fn emergency_line(text: &str) { super::trace(text); }
}
mod framebuffer { pub fn fault_colors() { super::trace("fault colors\n"); } }
mod ps2_keyboard {
    pub fn live() -> bool { true }
    pub fn take_stopped_byte() -> Option<u8> { None }
    pub fn enter_held() -> [bool; 2] { [false; 2] }
}
fn display_exit_status(code: u32, message: Option<&str>) {
    trace(&format!("status {code} {}\n", message.unwrap_or("")));
}
fn debug_exit(_: u32) {}
fn alternate_restart_input<K, S>(_: K, _: S) {}
fn restart_clock() {}
fn offer_restart<P, C>(_: bool, _: P, _: C, _: [bool; 2]) -> bool { true }
fn attempt_reset(orderly: bool) -> ! { trace(&format!("reset orderly={orderly}\n")); panic!() }
fn run(end: fn()) -> String {
    std::panic::catch_unwind(end).unwrap_err();
    TRACE.take()
}
#[test]
fn restart_after_an_install_reports_no_abandoned_work() {
    assert_eq!(run(|| terminal_halt(0, Some("installed"), true)),
               "status 0 installed\nreset orderly=true\n");
}
#[test]
fn forced_recovery_still_reports_abandoned_work() {
    let trace = run(|| machine_reset());
    assert!(trace.contains("Work was abandoned"), "{trace}");
    assert!(trace.ends_with("reset orderly=false\n"), "{trace}");
}
"""


def main():
    binding = (ROOT / "src/native_install.rs").read_text()
    engine = (ROOT / "src/native_installer.rs").read_text()
    exit_path = (ROOT / "src/main.rs").read_text()
    suite = (ROOT / "src/suite.rs").read_text()
    acpi = (ROOT / "src/acpi_boot.rs").read_text()
    framebuffer = (ROOT / "src/framebuffer.rs").read_text()
    drawing = ""
    shutdown = ""
    if "fn show_shutdown_confirmation(" in exit_path:
        drawing = (
            "#[derive(Clone, Copy, PartialEq, Eq)]\n"
            + item(framebuffer, "enum DrawStatus {")
            + item(framebuffer, "fn with_drawing(").replace("core::arch::asm!", "observed_fence!")
            + item(framebuffer, "pub fn terminal_text(")
        )
        shutdown = (
            between(exit_path, "static SHUTDOWN_TSC_PER_MS:", "\n\n")
            + "\n"
            + item(exit_path, "fn shutdown_milliseconds(")
            + item(exit_path, "fn show_shutdown_confirmation(")
            + item(exit_path, "fn wait_for_shutdown_confirmation(")
            + DWELL_TEST
        )
    harness = (
        HARNESS.replace("@DRAWING@", drawing)
        .replace("@PM1_VALUE@", item((ROOT / "src/acpi.rs").read_text(), "pub fn pm1_sleep_value("))
        .replace("@POWEROFF@", "".join(
            item(acpi, signature).replace("crate::serial::", "super::serial::")
            for signature in ("fn opt_port(", "pub fn poweroff_armed(", "pub fn poweroff_if_armed(")
        ))
    )
    # The offer's wiring in exit_with_screen: only after a successful
    # install's exit, only with input someone has used, and a fresh Enter
    # resets the machine.
    wiring = (
        "    debug_exit(code);\n"
        "    if restart_offer\n"
        "        && code == 0\n"
        "        && offer_restart(\n"
        "            ps2_keyboard::live() || serial::installer_serial_received(),\n"
        "            alternate_restart_input(ps2_keyboard::take_stopped_byte, serial::take_stopped_byte),\n"
        "            restart_clock(),\n"
        "            ps2_keyboard::enter_held(),\n"
        "        )\n"
        "    {\n"
        "        attempt_reset(true)\n"
        "    }\n"
    )
    exit_body = item(exit_path, "fn terminal_halt(")
    for caller, callee in (("exit_with_screen", "finish_halt"), ("finish_halt", "terminal_halt")):
        body = item(exit_path, f"fn {caller}(")
        if not re.search(rf"{callee}\(\s*code,\s*(?:false,\s*)?success_message,\s*(?:inspection_shutdown,\s*)?restart_offer,?\s*\)", body):
            raise SystemExit(f"{caller}: restart offer not forwarded")
    if exit_body.count(wiring) != 1:
        raise SystemExit("exit_with_screen: restart offer wiring changed")
    if "exit_with_screen(0, Some(message), false, local_boot)" not in item(exit_path, "pub(crate) fn exit_installed("):
        raise SystemExit("exit_installed no longer offers a restart")
    if len(re.findall(r"exit_with_screen\((?:[^()]|\([^()]*\))*, (?:true|local_boot)\)", exit_path)) != 1:
        raise SystemExit("restart offered from another exit")
    source = "".join([
        harness,
        shutdown,
        "#[derive(PartialEq)]\n",
        item(engine, "pub enum Outcome {"),
        item(engine, "impl Outcome {"),
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        item(engine, "pub struct WriteUncertainty {"),
        item(engine, "impl WriteUncertainty {"),
        item(binding, "fn report_uncertain("),
        between(binding, "pub(crate) const NO_WRITES_THIS_RUN:", "\n\n"),
        dispatch(binding),
        "fn serial_notice(attached: bool, uart_detected: bool) {"
        "struct Input { serial: bool } let input = Input { serial: attached };",
        binding[binding.index("    if input.serial {"):binding.index("    if attended && keep_port.is_some()")],
        "}\n",
        r"""
mod status_scope {
    use super::{serial, TRACE};
    use std::fmt::Write;
    type Prepared = ((), (), (), (), (u32, &'static str));
    struct ProtectedPosture;
    impl ProtectedPosture {
        fn eligibility(&self) -> Result<(), &'static str> { Ok(()) }
        fn qualification_refusal(&self) -> Option<&'static str> { None }
    }
    mod storage_scan {
        pub fn direct() -> bool { false }
        pub fn unverified_port() -> bool { false }
        pub fn shared() -> bool { true }
    }
    #[test]
    fn shared_peer_affects_qualification_but_only_selected_disk_sets_scope() {
        for scope in ["protected-target", "shared-target"] {
            let prepared = Ok(((), (), (), (), (1, scope)));
            report_status(&prepared, &ProtectedPosture, true, None);
            assert_eq!(TRACE.take(), format!(
                "INSTALLABLE yes scope={scope} consent=required\nQUALIFIED no reason=shared-requester\n"));
        }
    }
""",
        item(binding, "fn report_status("),
        "}\n",
        item(binding, "fn target_summary("),
        item(binding, "fn describe_missing_usb_keyboard("),
        item(binding, "fn finish("),
        item(binding, "fn finish_protected("),
        item(exit_path, "fn display_exit_status("),
        between(exit_path, "const INSPECTION_POWEROFF:", "\n\n"), "\n",
        item(exit_path, "fn poweroff_with_screen("),
        between(exit_path, "const RESTART_OFFER:", "\n\n"), "\n",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n",
        item(exit_path, "enum RestartInput {"),
        between(exit_path, "const RESTART_STALE_LIMIT:", "\n\n"), "\n",
        item(exit_path, "struct RestartGate {"),
        item(exit_path, "impl RestartGate {"),
        item(exit_path, "fn offer_restart("),
        item(exit_path, "fn alternate_restart_input("),
        item(exit_path, "fn restart_clock("),
        item(suite, "fn report_workload_success("),
    ])
    with tempfile.TemporaryDirectory() as work:
        rust = Path(work) / "finish.rs"
        rust.write_text(source)
        binary = rust.with_suffix("")
        for local_console in ("1", "0"):
            profile = {"ABSD_LOCAL_CONSOLE": local_console}
            cfg = ["--cfg", "shutdown_callback"] if drawing else []
            subprocess.run(["rustc", "--edition=2024", "--test", *cfg, rust, "-o", binary],
                           cwd=ROOT, env=os.environ | profile, check=True)
            tests = (["--skip", "unattended_s5"] if local_console == "1"
                     else ["unattended_s5_skips_the_screen_confirmation_and_dwell", "--exact"])
            subprocess.run([binary, "--test-threads=1", *tests], check=True, timeout=10)
        halt = 'asm!("cli", "hlt", options(nomem, nostack));'
        if exit_body.count(halt) != 1:
            raise SystemExit("terminal_halt: halt loop changed")
        rust = Path(work) / "restart.rs"
        rust.write_text(RESTART_TEST + exit_body.replace(halt, 'unreachable!("halted");')
                        + item(exit_path, "pub(crate) fn machine_reset("))
        binary = rust.with_suffix("")
        subprocess.run(["rustc", "--edition=2024", "--test", "-Aunused_unsafe", rust, "-o", binary],
                       cwd=ROOT, check=True)
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
