#!/usr/bin/env python3
"""Exercise the actual serial transmitter with controlled port readiness."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent


def degraded_notice_sources():
    # Use the production output paths without invoking PCI discovery or AHCI I/O.
    bind = (ROOT / "src/bind.rs").read_text()
    network = bind.index("serial::write_now(", bind.index("request.select_installed("))
    ahci = (ROOT / "src/ahci_block.rs").read_text()
    start = ahci.index("    if local && !enforced {", ahci.index("fn port_candidate("))
    return bind[network:bind.index("\n        }", network)], ahci[start:ahci.index("    let fixture =", start)]


def display_notice_source():
    contain = (ROOT / "src/contain.rs").read_text()
    start = contain.index("pub fn notice_display_blocked(")
    return contain[start:contain.index("\n}\n", start) + 2]


def installer_sources():
    # Exercise the actual producers with a ready keyboard and a synthetic disk.
    binding = (ROOT / "src/native_install.rs").read_text()
    engine = (ROOT / "src/native_installer.rs").read_text()
    scan = (ROOT / "src/storage_scan.rs").read_text()

    def item(source, signature):
        start = source.index(signature)
        return source[start:source.index("\n}", start) + 2]

    return "\n".join([
        item(engine, "pub struct ConsoleInput {"), item(engine, "impl ConsoleInput {"),
        item(engine, "pub enum Echo {"), item(binding, "fn echo("),
        item(binding, "fn command_prompt("), item(binding, "fn offer_prompt("),
        binding.split("crate::framebuffer::clear();", 1)[1].split("if let Some(list)", 1)[0],
        item(engine, "pub enum DiskSummary {"), item(engine, "impl core::fmt::Display for DiskSummary {"),
        'struct Disk { summary: DiskSummary } let c = Disk { summary: DiskSummary::Unknown };',
        next(line for line in scan.splitlines() if '"  {}.", c.summary' in line),
        "offer_prompt(ConsoleInput { ps2: false, usb: true, serial: false }, false);",
        "echo(Echo::Byte(b'h')); echo(Echo::Erase);",
    ])


def recoverable_faults_never_take_the_fatal_path():
    """Ring-3 exceptions are the process's failure (user_exception); only ring-0
    faults, double faults and panics enter the fatal serial ending."""
    boot = (ROOT / "src/boot.S").read_text()
    common = boot[boot.index("exception_common:"):boot.index("spurious_interrupt_stub")]
    assert common.index("call user_exception") < common.index("call kernel_exception_report")
    assert "testb $3, 24(%rsp)" in common
    sched = (ROOT / "src/sched.rs").read_text()
    start = sched.index('pub extern "C" fn user_exception(')
    end = sched.index("\n}\n", start)
    for word in ("enter_fatal", "fatal_raw", "exit_qemu", "kernel_exception_report"):
        assert word not in sched[start:end], word
    # Calls only: not the definition, not the wrappers' `ENDING.enter_fatal()`.
    call = r"(?<![\w.])enter_fatal\(\);"
    sites = []
    for path in sorted((ROOT / "src").rglob("*.rs")):
        if "arch" in path.relative_to(ROOT / "src").parts:
            continue
        for m in re.finditer(call, path.read_text()):
            sites.append(path.name)
    assert sorted(sites) == ["main.rs", "main.rs", "serial.rs"], sites
    # aarch64: kernel faults are panics (EL0 faults go to user_exception);
    # only the panic writer and raw fatal output enter the fatal ending.
    arm = ROOT / "src/arch/aarch64"
    arm_sites = [p.name for p in sorted(arm.glob("*.rs")) for m in re.finditer(call, p.read_text())]
    assert arm_sites == ["serial.rs", "serial.rs"], arm_sites
    arm_serial = (arm / "serial.rs").read_text()
    for fn in ("pub(crate) fn panic_writer(", "pub(crate) fn fatal_raw("):
        body = arm_serial[arm_serial.index(fn):]
        assert "    enter_fatal();" in body[:body.index("\n}\n")], fn
    kernel = (arm / "kernel.rs").read_text()
    users = [p.name for p in sorted(arm.glob("*.rs")) if "panic_writer(" in p.read_text() or "fatal_raw(" in p.read_text()]
    assert users == ["kernel.rs", "serial.rs"], users
    handler = kernel[kernel.index("#[panic_handler]"):]
    assert "serial::panic_writer();" in handler[:handler.index("\n}\n")]
    main_rs = (ROOT / "src/main.rs").read_text()
    for fn in ("fn panic(", 'fn kernel_exception_report('):
        body = main_rs[main_rs.index(fn):]
        body = body[:body.index("\n}\n")]
        assert "serial::enter_fatal();" in body, fn


def deferred_screen_drains_after_leaving_managed_mode():
    """A fatal vector must reach the non-windowing renderer before any drain."""
    for name in ("vtd_contain.rs", "amdvi_hw/contain.rs"):
        source = (ROOT / "src" / name).read_text()
        fatal = source[source.index("pub fn fatal()"):].split("\n}\n", 1)[0]
        assert "serial::flush_screen()" not in fatal, name
    main = (ROOT / "src/main.rs").read_text()
    for fn in ("fn panic(", 'fn kernel_exception_report('):
        body = main[main.index(fn):].split("\n}\n", 1)[0]
        assert body.index("smp_operator::fatal_guard()") < body.index("framebuffer::abandon_draw()"), fn
        assert body.index("serial::emergency_presentation()") < body.index("serial::flush_screen()"), fn


STOP_REASON_CONTROLS = {
    "stop-reason-not-held": ("stop-reason-quiet", "    hidden().hold();\n"),
    "stop-reason-not-recorded": ("stop-reason-quiet", "        Output::Diagnostic => hidden().push(byte),\n"),
    "stop-reason-repeats-screen": ("stop-reason-shown", "        Output::User => hidden().shown(),\n"),
}


def main():
    recoverable_faults_never_take_the_fatal_path()
    deferred_screen_drains_after_leaving_managed_mode()
    source = (ROOT / "src/serial.rs").read_text()
    control = os.environ.get("ABSD_SERIAL_ROUTE_CONTROL", "")
    if control == "purge-stale-level":
        start = source.index("pub fn purge_keyboard_input()")
        end = source.index("pub fn input_counts(", start)
        body = source[start:end]
        publish = "        INPUT_READABLE.store(ring.available() != 0, core::sync::atomic::Ordering::Release);\n"
        assert body.count(publish) == 1
        source = source[:start] + body.replace(publish, "") + source[end:]
    # #145 follow-up controls for case record-log-only: each must turn it RED.
    log_only = "pub fn log_only(s: &str) {\n    for byte in s.bytes() {\n"
    if control in ("log-only-reaches-console", "log-only-drops"):
        assert source.count(log_only) == 1
        source = source.replace(log_only, log_only + ("        display_byte_out(byte, Output::User);\n" if control == "log-only-reaches-console"
                                                      else "        if true { continue; }\n"))
    # Controls for the stop-reason cases, see `stop_reason_controls_red`.
    if control in STOP_REASON_CONTROLS:
        _, old = STOP_REASON_CONTROLS[control]
        assert source.count(old) == 1
        source = source.replace(old, re.sub(r"hidden\(\)[^;,]*", "()", old))
    if control == "always-mirror":
        assert source.count("CONSOLE_DIAG.load(Ordering::Relaxed)") == 1
        source = source.replace("CONSOLE_DIAG.load(Ordering::Relaxed)", "true")
    if control == "legacy":
        gate="if !MANAGED_PRESENTATION.load(Ordering::Acquire) {"
        assert source.count(gate)==1
        source=source.replace(gate,"if true {")
    if control in ("s1", "s2"):
        caller = "pub fn console_write(" if control == "s1" else "fn publish_byte("
        start = source.index(caller)
        end = source.index("\n}\n", start)
        body = source[start:end]
        enqueue = "        tx().enqueue(byte);\n        if draw {\n"
        assert body.count(enqueue) == 1
        source = source[:start] + body.replace(enqueue, "        if draw {\n            tx().enqueue(byte);\n") + source[end:]
    main_source=(ROOT/"src/main.rs").read_text()
    panic_source=main_source[main_source.index("#[panic_handler]"):main_source.index("// The host Rust target's")]
    panic_source=panic_source.replace("#[panic_handler]","").replace("info: &PanicInfo","info: &str")
    start=main_source.index('pub extern "C" fn kernel_exception_report(')
    fault_source=main_source[start:main_source.index("use serial::{decimal as serial_decimal",start)]
    privileged='''    let cr2: u64;
    unsafe {
        asm!("mov {}, cr2", out(reg) cr2, options(nostack, preserves_flags));
    }'''
    assert fault_source.count(privileged)==1
    fault_source=fault_source.replace(privileged,"    let cr2=0xdeadu64;")
    if control == "muted-panic": panic_source=panic_source.replace("serial::emergency_presentation();","")
    if control == "muted-fault": fault_source=fault_source.replace("serial::emergency_presentation();","")
    old_out = '''    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }'''
    old_in = '''    let value: u8;
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    }
    value'''
    assert source.count(old_out) == source.count(old_in) == 1
    source = source.replace(old_out, "    crate::ports::write(port, value)")
    source = source.replace(old_in, "    crate::ports::read(port)")
    with tempfile.TemporaryDirectory(prefix="absd-serial-tx-") as temporary:
        work = Path(temporary)
        (work / "serial.rs").write_text(source + "\npub(crate) fn harness_pacing() -> bool { pacing() }\n")
        fixture = r'''
#![allow(dead_code, unused_imports)]
extern crate self as absd_kernel;
pub use absd_abi::{program, syscall};
#[path = "CONSOLE_INPUT"] pub mod console_input;
#[path = "KEYBOARD_STATE"] pub mod keyboard;
#[path = "KEYBOARD_CONTROL"] pub mod keyboard_control;
#[path = "USB_KEYBOARD"] pub mod usb_keyboard;
#[path = "XHCI_RING"] pub mod xhci_ring;
#[path = "HANDLE"] pub mod handle;
#[path = "OBJECT"] pub mod object;
#[path = "FSD_ESCROW"] pub mod fsd_escrow;
#[path = "KERNEL_LOG"] pub mod kernel_log;
#[path = "SERIAL_TX"] pub mod serial_tx;
#[path = "SERIAL_PACE"] pub mod serial_pace;
#[path = "DEFER_LOG"] pub mod defer_log;
#[path = "PRESENTATION"] pub mod console_presentation;
#[path = "BOOT_LINE"] mod boot_line;
#[path = "STOP_REASON"] pub mod stop_reason;
mod process { pub const KERNEL_PARENT: u64 = 0; }
// Hardware containment is outside this host presentation fixture.
mod contain { pub fn fatal() {} }
mod sched {
    // Fixed at 42 except in the pacing cases, which move it to calibrate.
    pub static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(42);
    pub fn now() -> u64 { NOW.load(std::sync::atomic::Ordering::Relaxed) }
}
/// B3 pacing cases: calibrate the TSC over 256 fixture ticks and enter
/// managed presentation, so console writes are paced.
/// `calibrate_ms`: real time across the 256 fixture ticks; it sets the TSC
/// cycles per tick and so the savings cap (a tiny cap lets a backlog build).
fn paced(handles: &mut handle::HandleTable, calibrate_ms: u64) -> u64 {
    use std::sync::atomic::Ordering;
    sched::NOW.store(0, Ordering::Relaxed);
    serial::pump();
    std::thread::sleep(std::time::Duration::from_millis(calibrate_ms));
    sched::NOW.store(256, Ordering::Relaxed);
    serial::pump();
    let console = handles.insert(handle::Object::Console, handle::RIGHT_WRITE).unwrap();
    serial::presentation_request(1, 0, 0, handles, console, 1, 0).unwrap();
    console
}
fn tick(now: u64) {
    sched::NOW.store(now, std::sync::atomic::Ordering::Relaxed);
    // Let the TSC move so the pacing balance refills.
    std::thread::sleep(std::time::Duration::from_millis(2));
}
fn network_degraded() {
    struct Address { bus: u8, device: u8, function: u8 }
    struct Selected { driver: &'static str, at: Address }
    let nic = Selected { driver: "fixture", at: Address { bus: 18, device: 22, function: 3 } };
    NETWORK_DEGRADED_SOURCE
}
fn disk_candidate(local: bool, enforced: bool) {
    DISK_DEGRADED_SOURCE
}
#[derive(Clone, Copy)]
struct Function { bus: u8, device: u8, function: u8 }
DISPLAY_NOTICE_SOURCE
mod serial;
mod smp_user { pub fn enabled() -> bool { false } }
mod kernel_lock {
    pub const BSP: usize = 0;
    pub fn assert_current_owner() {}
    pub fn active() -> bool { std::env::args().nth(1).as_deref() != Some("ps2-standalone") }
    pub fn assert_bsp_device_access() {}
    pub fn assert_held(_: usize) {}
}
fn debug_assert_interrupts_disabled() {}
mod framebuffer {
    // The real interrupted writer is covered by framebuffer-reentry.
    // Both fatal entry points must abandon it before emitting the detail.
    pub static ABANDONED: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    pub fn abandon_draw() { ABANDONED.set(BYTES.lock().unwrap().len()).unwrap(); }
    pub const MEASURE_MANAGED_DRAWING: bool = false;
    pub fn managed_irq_cycles() -> u64 { 0 }
    pub fn managed_draw_cycles() -> u64 { 0 }
    pub fn terminal_foreground(_: bool) {}
    pub fn draw_failed() -> bool { false }
    pub fn managed_drawing() -> bool { true }
    pub fn managed_terminal(_: bool) {}
    pub static BATCHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    pub fn write(bytes: &[u8], _: bool) {
        BATCHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        BYTES.lock().unwrap().extend_from_slice(bytes);
    }
    pub static BYTES: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
    pub fn put(byte: u8) { BYTES.lock().unwrap().push(byte); }
    pub fn fault_colors() {}
    pub fn fatal_text(bytes: &[u8]) { BYTES.lock().unwrap().extend_from_slice(bytes); }
}
mod mmio { pub fn framebuffer_wc_active() -> bool { false } }
mod ports {
    use std::sync::{Mutex, atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering}};
    pub static READY: AtomicBool = AtomicBool::new(false);
    pub static READY_STATUS: AtomicU8 = AtomicU8::new(0x60);
    pub static READS: AtomicU64 = AtomicU64::new(0);
    /// Nonzero: a slow but working line, ready on every Nth status read.
    pub static READY_EVERY: AtomicU64 = AtomicU64::new(0);
    pub static BYTES: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    pub static RX: Mutex<std::collections::VecDeque<u8>> = Mutex::new(std::collections::VecDeque::new());
    pub fn read(port: u16) -> u8 {
        if port == 0x3f8 { return RX.lock().unwrap().pop_front().expect("UART RX byte"); }
        assert_eq!(port, 0x3fd);
        let n = READS.fetch_add(1, Ordering::Relaxed) + 1;
        if !RX.lock().unwrap().is_empty() { return 0x61; }
        let every = READY_EVERY.load(Ordering::Relaxed);
        if every != 0 { return if n % every == 0 { 0x60 } else { 0 }; }
        if READY.load(Ordering::Relaxed) { READY_STATUS.load(Ordering::Relaxed) } else { 0 }
    }
    pub fn write(port: u16, byte: u8) {
        assert_eq!(port, 0x3f8);
        BYTES.lock().unwrap().push(byte);
    }
}
use serial::{Serial, write as serial_write, decimal as serial_decimal, hex as serial_hex};
use std::fmt::Write;
mod smp_operator { pub fn fatal_guard() {} }
mod cpu { pub fn begin_fault_report()->bool {true} }
fn exit_qemu(code:u32)->! {
    assert_eq!(framebuffer::ABANDONED.get(), Some(&0));
    serial::finish_output();
    let expected=match code {1=>b"ABSD PANIC: fatal detail survives".as_slice(),2=>b"KERNEL FAULT vector=14 error=0x0000000000000007 rip=0x000000000000feed cr2=0x000000000000dead".as_slice(),_=>panic!("unexpected exit")};
    if !ports::BYTES.lock().unwrap().windows(expected.len()).any(|w|w==expected) {
        eprintln!("fatal UART detail was muted");std::process::exit(1);
    }
    if !framebuffer::BYTES.lock().unwrap().windows(expected.len()).any(|w|w==expected) {
        eprintln!("fatal framebuffer detail was muted");std::process::exit(1);
    }
    std::process::exit(0)
}
FATAL_HANDLERS
fn main() {
    use std::sync::atomic::Ordering;
    let case = std::env::args().nth(1).unwrap();
    // Existing mirror-specific cases select the diagnostic boot.
    if !matches!(case.as_str(), "quiet-installer" | "quiet-local-console" | "paced-quiet" |
        "quiet-panic-detail" | "quiet-kernel-fault-detail" | "quiet-raw-detail" | "display-blocked-quiet" |
        "stop-reason-missing-ack" | "stop-reason-quiet" | "stop-reason-shown" |
        "network-degraded-quiet" | "disk-degraded-quiet") {
        serial::set_diagnostics_visible(true);
    }
    match case.as_str() {
        "quiet-installer" => {
            ports::READY.store(true, Ordering::Relaxed);
            let line = b"native-install dma-contain=storage halt-on-exit install-payload=12345678 install-overwrite=GUIDED";
            serial::set_diagnostics_visible(boot_line::has_option(line, console_presentation::DIAGNOSTIC_WORD));
            serial::defer_screen();
            serial::write("boot diagnostic\n");
            serial::flush_screen();
            INSTALLER_SOURCES
            serial::record_only(|| serial::write("INSTALL INPUT RECEIVED\n"));
            serial::finish_output();
            let ui = "ABSD Installer\n\n  No disk layout found.\n\nReady. Type help to see your choices.\ninstall> h\x08 \x08";
            assert_eq!(*ports::BYTES.lock().unwrap(), format!("boot diagnostic\n{ui}INSTALL INPUT RECEIVED\n").as_bytes());
            assert_eq!(std::str::from_utf8(&framebuffer::BYTES.lock().unwrap()).unwrap(), ui);
        }
        "quiet-local-console" | "legacy-local-console" => {
            ports::READY.store(true, Ordering::Relaxed);
            serial::defer_screen();
            // Kernel records use multiple writes, including separate numbers.
            serial::write("SMP OPERATOR ADMITTED cpus=");
            serial::decimal(2);
            serial::byte_out(b'\n');
            let service = b"LOGD READY written=2\n";
            assert_eq!(serial::console_write(service, true), Some(service.len()));
            serial::flush_screen();
            // User output does not become diagnostic by matching its spelling.
            let typed = b"LOGD READY (user output)\n";
            assert_eq!(serial::console_write(typed, false), Some(typed.len()));
            serial::emergency_presentation();
            serial::record_only(|| serial::write("DMA STOP outcome=stop-unconfirmed\n"));
            serial::finish_output();
            let expected = b"SMP OPERATOR ADMITTED cpus=2\nLOGD READY written=2\nLOGD READY (user output)\nDMA STOP outcome=stop-unconfirmed\n";
            assert_eq!(*ports::BYTES.lock().unwrap(), expected);
            assert_eq!(serial::evidence().0, expected.len() as u64);
            let screen = framebuffer::BYTES.lock().unwrap();
            if case == "quiet-local-console" {
                assert_eq!(*screen, b"LOGD READY (user output)\n");
            } else {
                assert_eq!(*screen, b"SMP OPERATOR ADMITTED cpus=2\nLOGD READY written=2\nLOGD READY (user output)\n");
            }
            let record = kernel_log::LOG.read(0).unwrap().record.unwrap();
            assert_eq!(record.text(), b"SMP OPERATOR ADMITTED cpus=2");
            let record = kernel_log::LOG.read(record.sequence + 1).unwrap().record.unwrap();
            assert_eq!(record.text(), b"DMA STOP outcome=stop-unconfirmed");
        }
        "network-degraded-quiet" | "network-degraded-diag" |
        "disk-degraded-quiet" | "disk-degraded-diag" => {
            ports::READY.store(true, Ordering::Relaxed);
            let (diagnostic, notice) = if case.starts_with("network") {
                network_degraded();
                ("NETWORK DEGRADED no IOMMU reported. fixture at 12:16.3 may access all memory by DMA.\n",
                 "Network running without memory protection for this card.\n")
            } else {
                disk_candidate(false, false);
                disk_candidate(true, true);
                disk_candidate(true, false);
                ("AHCI RECOVERY DEGRADED no IOMMU reported. Controller uncontained. DMA isolation unavailable.\n",
                 "Disk running without memory protection for this controller.\n")
            };
            serial::finish_output();
            assert_eq!(*ports::BYTES.lock().unwrap(), diagnostic.as_bytes(), "DEGRADED COM1 record");
            let record = kernel_log::LOG.read(0).unwrap().record.unwrap();
            assert_eq!(record.text(), diagnostic.trim_end().as_bytes(), "DEGRADED kernel log record");
            let screen = if case.ends_with("quiet") { notice } else { diagnostic };
            let shown = framebuffer::BYTES.lock().unwrap();
            assert_eq!(std::str::from_utf8(&shown).unwrap(), screen, "{case} screen");
        }
        "display-blocked-quiet" | "display-blocked-diag" => {
            // Scanout can keep working behind the unit, and there may be no
            // serial port: claim neither a dead screen nor a serial reader.
            ports::READY.store(true, Ordering::Relaxed);
            serial::boot_step("| Starting ABSD: checking hardware");
            notice_display_blocked(Function { bus: 18, device: 22, function: 3 });
            serial::finish_output();
            let record = "DMA CONTAIN DISPLAY display=blocked pci=12:16.3 bme=on-left-as-found grant=none\n\
                          NOTICE: the firmware console on display 12:16.3 may stop once the IOMMU unit is enabled; this boot continues.\n";
            assert_eq!(std::str::from_utf8(&ports::BYTES.lock().unwrap()).unwrap(), record);
            let screen = if case.ends_with("quiet") {
                "| Starting ABSD: checking hardware\nEnabling device memory protection. The firmware display may freeze here.\n"
            } else {
                record
            };
            assert_eq!(std::str::from_utf8(&framebuffer::BYTES.lock().unwrap()).unwrap(), screen);
        }
        "stop-reason-missing-ack" => {
            ports::READY.store(true, Ordering::Relaxed);
            serial::note_installed_menu();
            serial::write("SMP RETIREMENT REFUSED cpu=3 reason=missing-ack\n");
            serial::hold_stop_reason();
            let before = framebuffer::BYTES.lock().unwrap().len();
            serial::fatal_restart_advice();
            let shown = framebuffer::BYTES.lock().unwrap();
            assert_eq!(std::str::from_utf8(&shown[before..]).unwrap(),
                       "A processor stopped working. Restart the computer and choose \"ABSD with one processor\".\nReason: SMP RETIREMENT REFUSED cpu=3 reason=missing-ack\nThe system stopped after an error. Restart the computer.\n");
        }
        "stop-reason-quiet" | "stop-reason-installed-diag" | "stop-reason-diag" | "stop-reason-shown" => {
            ports::READY.store(true, Ordering::Relaxed);
            if case == "stop-reason-installed-diag" { serial::note_installed_menu(); }
            let shown = case == "stop-reason-shown";
            serial::write("older record\n");
            serial::write("BLOCK DEVICE FAILED: Device\n");
            if shown { serial::user_line("Plain text.\n"); }
            serial::hold_stop_reason();
            serial::write("later shutdown record\n");
            let before = framebuffer::BYTES.lock().unwrap().len();
            let sent = serial::evidence().0;
            serial::fatal_restart_advice();
            let reason = if matches!(case.as_str(), "stop-reason-quiet" | "stop-reason-installed-diag") {
                "ABSD could not use its disk.\nReason: BLOCK DEVICE FAILED: Device\n"
            } else {
                ""
            };
            let screen = framebuffer::BYTES.lock().unwrap();
            assert_eq!(std::str::from_utf8(&screen[before..]).unwrap(),
                       format!("{reason}The system stopped after an error. Restart the computer.\n"));
            assert_eq!(serial::evidence().0, sent, "the screen text must not reach COM1");
        }
        "paced-quiet" | "paced-diag" => {
            let mut handles = handle::HandleTable::new(1);
            paced(&mut handles, 30);
            assert!(serial::harness_pacing(), "served pacing was not active");
            let service = b"LOGD READY written=2\n";
            let kernel = "KERNEL served diagnostic\n";
            let user = b"absd$ ";
            assert_eq!(serial::console_write(service, true), Some(service.len()));
            // The E24 observer can publish a kernel byte while init owns
            // presentation. Its path goes through publish_byte.
            serial::com1_write(kernel);
            assert_eq!(serial::console_write(user, false), Some(user.len()));
            ports::READY.store(true, Ordering::Relaxed);
            let expected = [service.as_slice(), kernel.as_bytes(), user.as_slice()].concat();
            let screen_bytes = if case == "paced-quiet" { user.as_slice() } else { &expected };
            for now in 257..289 {
                tick(now);
                serial::pump();
                if framebuffer::BYTES.lock().unwrap().len() == screen_bytes.len() { break; }
            }
            let evidence = serial::evidence();
            let uart = ports::BYTES.lock().unwrap();
            assert_eq!(*uart, expected, "paced UART bytes differ");
            assert_eq!(serial::tx_dropped(), 0);
            assert_eq!(evidence.0, expected.len() as u64);
            let mut entries = Vec::new();
            let mut cursor = 0;
            while let Some(record) = kernel_log::LOG.read(cursor).unwrap().record {
                entries.push(record);
                cursor = record.sequence + 1;
            }
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].text(), b"KERNEL served diagnostic");
            println!("{uart:?} {evidence:?} {entries:?}");
            assert_eq!(*framebuffer::BYTES.lock().unwrap(), screen_bytes);
        }
        "quiet-raw-detail" | "diag-raw-detail" => {
            ports::READY_STATUS.store(0xff, Ordering::Relaxed);
            ports::READY.store(true, Ordering::Relaxed);
            let reason = b"DEVICE WAIT REFUSED reason=bkl-reacquire-timeout\n";
            serial::fatal_raw(reason);
            assert_eq!(*ports::BYTES.lock().unwrap(), reason);
            assert_eq!(*framebuffer::BYTES.lock().unwrap(), reason);
        }
        "ps2-standalone" => {
            // The same inactive lock covers early USB posting and a
            // standalone i8042 console for its entire running lifetime.
            assert_eq!(serial::local_keyboard(0, b"early"), 0);
            assert_eq!(serial::keyboard_input(b"early"), 0);
            // One keyboard's report can arrive while another is set up.
            assert_eq!(serial::keyboard_input_from(console_input::Source::usb(0, 1), b"early"), 0);
            assert!(!serial::input_readable());
            let command = b"hello-b\n";
            for byte in command {
                assert_eq!(serial::keyboard_from(console_input::Source::Ps2, &[*byte]), 1);
                assert!(serial::input_readable());
            }
            let mut out = [0; 16];
            assert_eq!(serial::take_input(&mut out), command.len());
            assert_eq!(&out[..command.len()], command);
            assert!(!serial::input_readable());
        }
        "keyboard-purge" => {
            assert!(!serial::input_readable());
            assert_eq!(serial::keyboard_input(b"keys"), 4);
            assert!(serial::input_readable());
            assert_eq!(serial::purge_keyboard_input(), 4);
            let usb = console_input::Source::usb(0, 1);
            assert_eq!(serial::keyboard_input_from(usb, b"keys"), 4);
            assert!(serial::input_readable(), "USB report input must work once the lock is active");
            serial::purge_installer_input(usb.usb_bit());
            assert!(!serial::input_readable(), "purging the last keyboard byte must clear readiness");
            assert_eq!(serial::purge_keyboard_input(), 0);
            ports::RX.lock().unwrap().extend(b"uart".iter().copied());
            unsafe { serial::drain_input(); }
            assert!(serial::input_readable());
            assert_eq!(serial::keyboard_input(b"keys"), 4);
            assert_eq!(serial::purge_keyboard_input(), 4);
            assert!(serial::input_readable(), "purge must preserve UART readiness");
            let mut out = [0; 16];
            assert_eq!(serial::take_input(&mut out), 4);
            assert_eq!(&out[..4], b"uart");
            assert!(!serial::input_readable());
            assert_eq!(serial::input_counts(console_input::Source::Keyboard), (12, 0));
            assert_eq!(serial::input_counts(console_input::Source::Serial), (4, 0));
            assert_eq!(serial::input_dropped(), 0);
            assert!(ports::BYTES.lock().unwrap().is_empty());
            assert!(framebuffer::BYTES.lock().unwrap().is_empty());
        }
        "transient" => {
            // An unready UART costs at most two status reads per byte: no spin.
            serial::write("boot");
            assert_eq!(ports::READS.load(Ordering::Relaxed), 7);
            assert!(ports::BYTES.lock().unwrap().is_empty());
            assert_eq!(serial::tx_dropped(), 0, "transient unready bytes must remain pending");
            ports::READY.store(true, Ordering::Relaxed);
            serial::write("!");
            assert_eq!(*ports::BYTES.lock().unwrap(), b"boot!");
            assert_eq!(serial::tx_dropped(), 0);
        }
        "scheduler-pump" => {
            // Queued bytes leave from the scheduler's pump without further output.
            serial::write("boot");
            ports::READY.store(true, Ordering::Relaxed);
            serial::pump();
            assert_eq!(*ports::BYTES.lock().unwrap(), b"boot");
            assert_eq!(serial::tx_dropped(), 0);
        }
        "terminal-ready" => {
            serial::write("boot");
            ports::READY.store(true, Ordering::Relaxed);
            serial::finish_output();
            assert_eq!(*ports::BYTES.lock().unwrap(), b"boot");
            assert_eq!(serial::tx_dropped(), 0);
        }
        "nonterminal-keeps-pending" => {
            serial::write("boot");
            serial::finish_output();
            assert_eq!(serial::tx_dropped(), 0, "an ordinary flush discards nothing");
            assert_eq!(ports::READS.load(Ordering::Relaxed), 8);
            ports::READY.store(true, Ordering::Relaxed);
            serial::finish_output();
            assert_eq!(*ports::BYTES.lock().unwrap(), b"boot");
        }
        "terminal-stalled" => {
            serial::write("boot");
            serial::enter_fatal();
            serial::finish_output();
            assert_eq!(serial::tx_dropped(), 4);
            // Seven ordinary reads, one 100k-read stalled wait, one last check.
            assert_eq!(ports::READS.load(Ordering::Relaxed), 7 + 100_000 + 1);
            serial::write("late");
            serial::finish_output();
            assert_eq!(serial::tx_dropped(), 8, "terminal accounting counts each byte once");
            assert!(ports::READS.load(Ordering::Relaxed) <= 100_008 + 8, "a stalled terminal does not wait again");
            assert!(ports::BYTES.lock().unwrap().is_empty());
        }
        "orderly-stalled" => {
            // An orderly end (exit, power-off, reset) with a stalled consumer
            // spends only the short orderly budget, never the fatal one.
            serial::write("boot");
            serial::enter_orderly();
            serial::finish_output();
            serial::settle_line();
            let reads = ports::READS.load(Ordering::Relaxed);
            assert!(reads <= 7 + 20_000 + 3, "orderly end waited {reads} reads");
            assert!(reads >= 20_000, "orderly drain was not attempted: {reads}");
            assert_eq!(serial::tx_dropped(), 4, "undelivered bytes are counted");
        }
        "fatal-not-lowered" => {
            // A fatal end that reaches exit_qemu's orderly marking keeps the
            // fatal budget; an orderly end later turned fatal gets it too.
            serial::enter_fatal();
            serial::enter_orderly();
            serial::write("boot");
            serial::finish_output();
            assert_eq!(ports::READS.load(Ordering::Relaxed), 7 + 100_000 + 1);
        }
        "running-no-wait" => {
            // Before any ending, the line settle and flushes never wait.
            serial::write("boot");
            serial::finish_output();
            serial::settle_line();
            assert!(ports::READS.load(Ordering::Relaxed) <= 9);
            assert_eq!(serial::tx_dropped(), 0);
        }
        "fatal-budget-shared" => {
            // A slow line (ready every 1000th read) never trips the stall
            // limit; two CPUs' fatal output together still stops at the one
            // cumulative budget, and undelivered bytes are counted.
            ports::READY_EVERY.store(1000, Ordering::Relaxed);
            let line = [b'x'; 1000];
            let threads: Vec<_> = (0..2).map(|_| std::thread::spawn(move || {
                for _ in 0..12 { serial::fatal_uart(&line); }
            })).collect();
            for t in threads { t.join().unwrap(); }
            let reads = ports::READS.load(Ordering::Relaxed);
            let sent = ports::BYTES.lock().unwrap().len() as u64;
            assert!(reads <= 10_000_000 + 2 * 12 * 1000 + 100, "budget not shared: {reads} reads");
            assert!(sent < 24_000 && sent > 5_000, "{sent} sent");
            assert_eq!(serial::tx_dropped(), 24_000 - sent, "every undelivered fatal byte is counted");
        }
        "overflow" => {
            let cap = serial_tx::CAPACITY;
            for n in 0..cap + 44 { serial::byte_out((n % 251) as u8); }
            assert_eq!(serial::tx_dropped(), 44);
            assert!(ports::READS.load(Ordering::Relaxed) <= 2 * (cap as u64 + 44));
            ports::READY.store(true, Ordering::Relaxed);
            serial::byte_out(b'!');
            let mut expected: Vec<u8> = (0..cap).map(|n| (n % 251) as u8).collect();
            expected.push(b'!');
            assert_eq!(*ports::BYTES.lock().unwrap(), expected);
            serial::finish_output();
            assert_eq!(serial::tx_dropped(), 44);
        }
        "absent-status" => {
            ports::READY_STATUS.store(0xff, Ordering::Relaxed);
            ports::READY.store(true, Ordering::Relaxed);
            serial::write("absent");
            serial::finish_output();
            assert_eq!(*ports::BYTES.lock().unwrap(), b"absent");
            assert_eq!(serial::tx_dropped(), 0);
            assert_eq!(ports::READS.load(Ordering::Relaxed), 6);
        }
        "digest-boundary" => {
            serial::write("boot");
            let (count, _) = serial::evidence();
            assert_eq!(count, 4);
            assert_eq!(serial::tx_dropped(), 0, "pending prefix bytes are not loss");
            ports::READY.store(true, Ordering::Relaxed);
            serial::write("EVIDENCE\n");
            assert_eq!(*ports::BYTES.lock().unwrap(), b"bootEVIDENCE\n", "the prefix precedes the line");
        }
        "wrap" => {
            let mut expected = Vec::new();
            for round in 0..32 {
                ports::READY.store(false, Ordering::Relaxed);
                for n in 0..16 {
                    let byte = ((round * 16 + n) % 251) as u8;
                    serial::byte_out(byte);
                    expected.push(byte);
                }
                ports::READY.store(true, Ordering::Relaxed);
                serial::byte_out(b'|');
                expected.push(b'|');
            }
            serial::finish_output();
            assert_eq!(*ports::BYTES.lock().unwrap(), expected);
            assert_eq!(serial::tx_dropped(), 0);
        }
        "keyboard-notice" => {
            use handle::{HandleTable, Object, RIGHT_WRITE};
            ports::READY.store(true, Ordering::Relaxed);
            let mut handles = HandleTable::new(1);
            let console = handles.insert(Object::Console, RIGHT_WRITE).unwrap();
            for mode in [0, 1] {
                serial::presentation_request(1, 0, 0, &handles, console, mode, 0).unwrap();
                if mode == 1 { serial::write("private detail\n"); }
                serial::report_keyboard_loss(1 << 63);
                serial::report_keyboard_loss(0);
                serial::report_keyboard_gain();
                serial::finish_output();
                let expected = b"\nA USB keyboard stopped responding. Another USB keyboard is available. Keep using it. Restart the computer if the keyboard that stopped does not come back.\n\nUSB keyboard input stopped responding. Restart the computer if the keyboard does not come back.\n\nUSB keyboard input is available.\n";
                for sink in [&ports::BYTES, &framebuffer::BYTES] {
                    let mut bytes = sink.lock().unwrap();
                    assert_eq!(bytes.as_slice(), expected, "presentation mode {mode}");
                    bytes.clear();
                }
            }
        }
        "managed-output" => {
            use handle::{HandleTable, Object, RIGHT_WRITE};
            ports::READY.store(true, Ordering::Relaxed);
            let mut handles=HandleTable::new(1);
            let console=handles.insert(Object::Console,RIGHT_WRITE).unwrap();
            serial::presentation_request(1,0,0,&handles,console,1,0).unwrap();
            for &b in b"J1 boot-id-prefix" { serial::console_write(&[b], false); }
            serial::presenter_ended(18,1,0);
            serial::write("USER EXIT pid=18 status=0\n");
            for &b in b"-suffix logs output\nabsd$ " { serial::console_write(&[b], false); }
            serial::finish_output();
            let expected=b"J1 boot-id-prefix-suffix logs output\nabsd$ ";
            assert_eq!(*ports::BYTES.lock().unwrap(),expected);
            assert_eq!(*framebuffer::BYTES.lock().unwrap(),expected);
            assert_eq!(serial::evidence().0,expected.len() as u64);
            let record=kernel_log::LOG.read(0).unwrap().record.unwrap();
            assert_eq!(record.text(),b"USER EXIT pid=18 status=0");
            assert!(kernel_log::LOG.read(record.sequence+1).unwrap().record.is_none());
            serial::presentation_request(1,0,0,&handles,console,0,0).unwrap();
            serial::write("LEGACY\n");
            assert!(ports::BYTES.lock().unwrap().ends_with(b"LEGACY\n"));
        }
        "managed-before-calibration" => {
            use handle::{HandleTable, Object, RIGHT_WRITE};
            ports::READY.store(true, Ordering::Relaxed);
            let mut handles = HandleTable::new(1);
            let console = handles.insert(Object::Console, RIGHT_WRITE).unwrap();
            serial::presentation_request(1, 0, 0, &handles, console, 1, 0).unwrap();
            assert_eq!(serial::console_write(b"managed", false), Some(7));
            assert_eq!(*ports::BYTES.lock().unwrap(), b"managed");
            assert_eq!(*framebuffer::BYTES.lock().unwrap(), b"managed");
            assert_eq!(framebuffer::BATCHES.load(Ordering::Relaxed), 1, "managed write was not batched");
        }
        "managed-authority" => {
            use handle::{HandleTable,Object,RIGHT_READ,RIGHT_WRITE};
            use console_presentation::RequestError;
            ports::READY.store(true,Ordering::Relaxed);
            let mut handles=HandleTable::new(1);
            let console=handles.insert(Object::Console,RIGHT_WRITE).unwrap();
            let readonly=handles.insert(Object::Console,RIGHT_READ).unwrap();
            let diag=handles.insert(Object::Diagnostics,RIGHT_READ).unwrap();
            let mut pipes=object::PipeTable::new();
            let pipe=handles.insert(Object::Pipe(pipes.create(RIGHT_WRITE).unwrap()),RIGHT_WRITE).unwrap();
            let stale=handles.insert(Object::Console,RIGHT_WRITE).unwrap();
            handles.close(stale).unwrap();
            serial::presentation_request(1,0,0,&handles,console,1,0).unwrap();
            for (pid,parent,program) in [(2,1,0),(1,1,0),(1,0,7)] {
                assert_eq!(serial::presentation_request(pid,parent,program,&handles,console,0,0),Err(RequestError::Rights));
            }
            assert_eq!(serial::presentation_request(1,0,0,&handles,console,4,0),Err(RequestError::Invalid));
            assert_eq!(serial::presentation_request(1,0,0,&handles,console,0,1),Err(RequestError::Invalid));
            for handle in [0,readonly,diag,pipe,stale] {
                assert!(matches!(serial::presentation_request(1,0,0,&handles,handle,0,0),Err(RequestError::Handle(_))));
            }
            serial::write("USER EXIT remains hidden after refused setters\n");
            serial::console_write(&[b'!'], false);
            assert_eq!(*ports::BYTES.lock().unwrap(),b"!");
        }
        "managed-emergency" | "presenter-ended" => {
            use handle::{HandleTable,Object,RIGHT_WRITE};
            use std::fmt::Write;
            ports::READY.store(true,Ordering::Relaxed);
            let mut handles=HandleTable::new(1);
            let console=handles.insert(Object::Console,RIGHT_WRITE).unwrap();
            serial::presentation_request(1,0,0,&handles,console,1,0).unwrap();
            serial::write("normal hidden\n");
            if std::env::args().nth(1).as_deref()==Some("presenter-ended") {
                serial::presenter_ended(1,0,0);
            } else {
                serial::fatal_raw(b"RAW EMERGENCY\n");
                assert_eq!(*ports::BYTES.lock().unwrap(),b"RAW EMERGENCY\n");
                serial::emergency_presentation();
            }
            write!(serial::Serial,"KERNEL FAULT vector={} detail={}\n",14,"preserved").unwrap();
            assert!(ports::BYTES.lock().unwrap().ends_with(b"KERNEL FAULT vector=14 detail=preserved\n"));
            assert!(framebuffer::BYTES.lock().unwrap().ends_with(b"KERNEL FAULT vector=14 detail=preserved\n"));
        }
        "panic-detail" | "kernel-fault-detail" | "quiet-panic-detail" | "quiet-kernel-fault-detail" => {
            use handle::{HandleTable,Object,RIGHT_WRITE};
            ports::READY.store(true,Ordering::Relaxed);
            let mut handles=HandleTable::new(1);
            let console=handles.insert(Object::Console,RIGHT_WRITE).unwrap();
            serial::presentation_request(1,0,0,&handles,console,1,0).unwrap();
            if case.ends_with("panic-detail") {panic("fatal detail survives");}
            kernel_exception_report(14,7,0xfeed);
        }
        "managed-pending-prefix" => {
            use handle::{HandleTable,Object,RIGHT_WRITE};
            serial::write("old pending notice");
            let mut handles=HandleTable::new(1);
            let console=handles.insert(Object::Console,RIGHT_WRITE).unwrap();
            serial::presentation_request(1,0,0,&handles,console,1,0).unwrap();
            assert_eq!(serial::tx_dropped(),0,"queued notices are kept, not discarded");
            ports::READY.store(true,Ordering::Relaxed);
            for &b in b"new UI" { serial::console_write(&[b], false); }
            assert_eq!(*ports::BYTES.lock().unwrap(),b"old pending noticenew UI","old notices precede the UI");
        }
        "record-log-only" => {
            // #145 follow-up: SPAWN BINDING's evidence channel is the kernel
            // log. Written as activate_spawn writes it (SPAWN OK through the
            // serial writer, then its binding through log_only), it is an
            // inferred SPAWN entry in order, and COM1, the screen and the
            // console digest never see it.
            ports::READY.store(true, Ordering::Relaxed);
            serial::write("SPAWN OK pid=7 parent=1 program=sh\n");
            BINDING_WRITER("SPAWN BINDING pid=7 incarnation=9 root=none\n");
            serial::write("USER EXIT pid=7 status=0\n");
            serial::finish_output();
            let console = b"SPAWN OK pid=7 parent=1 program=sh\nUSER EXIT pid=7 status=0\n";
            assert_eq!(*ports::BYTES.lock().unwrap(), console, "COM1 carries SPAWN BINDING");
            assert_eq!(*framebuffer::BYTES.lock().unwrap(), console, "the screen carries SPAWN BINDING");
            assert_eq!(serial::evidence().0, console.len() as u64, "the console digest counts SPAWN BINDING");
            let mut entries = Vec::new();
            let mut cursor = 0;
            while let Some(record) = kernel_log::LOG.read(cursor).unwrap().record {
                assert_eq!(record.flags, kernel_log::INFERRED, "a whole kernel-written entry: {record:?}");
                entries.push((String::from_utf8(record.source().to_vec()).unwrap(),
                              String::from_utf8(record.text().to_vec()).unwrap(), record.severity));
                cursor = record.sequence + 1;
            }
            let want = [("SPAWN", "SPAWN OK pid=7 parent=1 program=sh"),
                        ("SPAWN", "SPAWN BINDING pid=7 incarnation=9 root=none"),
                        ("USER", "USER EXIT pid=7 status=0")];
            let want: Vec<_> = want.iter().map(|(s, t)| (s.to_string(), t.to_string(), 6)).collect();
            assert_eq!(entries, want, "the kernel log does not hold SPAWN BINDING in order");
        }
        "pacing-entry-backpressure" => {
            // A backlog queued unpaced while COM1 is busy survives entry to
            // pacing; writes are held back until COM1 has been seen busy for
            // the whole stall limit, never on a stale timestamp.
            for _ in 0..3000 { serial::console_write(&[b'u'], false); }
            let mut handles = handle::HandleTable::new(1);
            paced(&mut handles, 256); // a realistic cap: every pump tries COM1
            let line = [b'p'; 256];
            tick(1_000);
            assert_eq!(serial::console_write(&line, false), None, "stalled on entry to pacing");
            tick(1_100);
            assert_eq!(serial::console_write(&line, false), None, "stalled before the limit");
            tick(1_101);
            assert_eq!(serial::console_write(&line, false), Some(256), "the stall rule after the limit");
            assert!(ports::BYTES.lock().unwrap().is_empty(), "a busy COM1 took bytes");
        }
        "release-reclaim-stall" => {
            // A managed release and reclaim between pumps, with COM1 busy and
            // its queue over the limit after a genuine stall: the first write
            // after reclaim must start a fresh busy interval, not reuse the
            // expired one.
            for _ in 0..3000 { serial::console_write(&[b'u'], false); }
            let mut handles = handle::HandleTable::new(1);
            let console = paced(&mut handles, 256); // a realistic cap: every pump tries COM1
            let line = [b'p'; 256];
            tick(1_000);
            assert_eq!(serial::console_write(&line, false), None);
            tick(1_101);
            assert_eq!(serial::console_write(&line, false), Some(256), "a genuine stall");
            serial::presentation_request(1, 0, 0, &handles, console, 0, 0).unwrap();
            serial::presentation_request(1, 0, 0, &handles, console, 1, 0).unwrap();
            tick(1_102);
            assert_eq!(serial::console_write(&line, false), None, "reclaim reused the expired interval");
            tick(1_202);
            assert_eq!(serial::console_write(&line, false), None, "stalled before a fresh limit");
            tick(1_203);
            assert_eq!(serial::console_write(&line, false), Some(256), "the stall rule after a fresh limit");
        }
        "button-fallback-screen" => {
            // The ACPI power-button fallback's terminal record with a paced
            // screen backlog: no queued UI byte is drawn before or inside it,
            // and COM1 carries everything in order.
            ports::READY.store(true, Ordering::Relaxed);
            let mut handles = handle::HandleTable::new(1);
            paced(&mut handles, 0);
            tick(1_000);
            let mut queued = 0;
            while serial::console_write(&[b'q'; 256], false) == Some(256) { queued += 256; }
            let drawn = framebuffer::BYTES.lock().unwrap().len();
            assert!(queued > drawn + 1024, "no screen backlog: queued {queued}, drawn {drawn}");
            let line = "ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop\n";
            serial::emergency_line(line);
            let screen = framebuffer::BYTES.lock().unwrap().clone();
            assert_eq!(screen.len(), drawn + line.len(), "old screen bytes drawn with the record");
            assert!(screen.ends_with(line.as_bytes()));
            serial::finish_output();
            let com1 = ports::BYTES.lock().unwrap().clone();
            assert!(com1.ends_with(line.as_bytes()));
            assert_eq!(com1.len(), queued + line.len(), "COM1 lost or reordered bytes");
            assert_eq!(serial::tx_dropped(), 0);
        }
        "repeat-claim-noop" => {
            // A managed-presentation request while already managed renders
            // nothing outside the pacing balance.
            ports::READY.store(true, Ordering::Relaxed);
            let mut handles = handle::HandleTable::new(1);
            let console = paced(&mut handles, 0);
            tick(1_000);
            while serial::console_write(&[b'r'; 256], false) == Some(256) {}
            let before = (ports::BYTES.lock().unwrap().len(), framebuffer::BYTES.lock().unwrap().len());
            serial::presentation_request(1, 0, 0, &handles, console, 1, 0).unwrap();
            let after = (ports::BYTES.lock().unwrap().len(), framebuffer::BYTES.lock().unwrap().len());
            assert_eq!(before, after, "a repeated claim rendered outside the balance");
        }
        other => panic!("unknown case: {other}"),
    }
}
'''.replace("CONSOLE_INPUT", str(ROOT / "src/console_input.rs"))
        fixture = fixture.replace("FATAL_HANDLERS", panic_source + fault_source)
        fixture = fixture.replace("BOOT_LINE", str(ROOT / "src/boot_line.rs"))
        fixture = fixture.replace("INSTALLER_SOURCES", installer_sources())
        network, disk = degraded_notice_sources()
        fixture = fixture.replace("NETWORK_DEGRADED_SOURCE", network).replace("DISK_DEGRADED_SOURCE", disk)
        fixture = fixture.replace("DISPLAY_NOTICE_SOURCE", display_notice_source())
        # Control binding-on-console: the boot writer's old console print.
        fixture = fixture.replace("BINDING_WRITER", "serial::write" if control == "binding-on-console" else "serial::log_only")
        for marker, path in [("KEYBOARD_STATE", "src/keyboard.rs"), ("KEYBOARD_CONTROL", "src/keyboard_control_types.rs"), ("USB_KEYBOARD", "src/usb_keyboard.rs"), ("XHCI_RING", "src/xhci_ring.rs"), ("HANDLE", "src/handle.rs"), ("OBJECT", "src/object.rs"), ("FSD_ESCROW", "src/fsd_escrow.rs"),
                             ("KERNEL_LOG", "src/kernel_log.rs"), ("SERIAL_TX", "src/serial_tx.rs"), ("SERIAL_PACE", "src/serial_pace.rs"), ("DEFER_LOG", "src/defer_log.rs"), ("PRESENTATION", "src/console_presentation.rs"), ("STOP_REASON", "src/stop_reason.rs")]:
            fixture = fixture.replace(marker, str(ROOT / path))
        (work / "fixture.rs").write_text(fixture)
        subprocess.run(["rustc", "--edition=2024", "--crate-name", "absd_abi", "--crate-type=rlib",
                        "-O", str(ROOT / "abi/src/lib.rs"), "-o", str(work / "libabsd_abi.rlib")], check=True)
        binary = work / "fixture"
        subprocess.run(["rustc", "--edition=2024", "--cfg", 'feature="e24-init-census"', "-O", str(work / "fixture.rs"),
                        "--extern", f"absd_abi={work}/libabsd_abi.rlib",
                        "-o", str(binary)], cwd=ROOT, check=True)
        cases = ["quiet-installer", "quiet-local-console", "legacy-local-console", "paced-quiet", "paced-diag",
                 "network-degraded-quiet", "network-degraded-diag", "disk-degraded-quiet", "disk-degraded-diag",
                 "display-blocked-quiet", "display-blocked-diag",
                 "stop-reason-missing-ack", "stop-reason-quiet", "stop-reason-installed-diag", "stop-reason-diag", "stop-reason-shown",
                 "quiet-panic-detail", "quiet-kernel-fault-detail", "quiet-raw-detail", "diag-raw-detail", "transient", "scheduler-pump", "terminal-ready", "nonterminal-keeps-pending", "terminal-stalled", "orderly-stalled", "fatal-not-lowered", "running-no-wait", "fatal-budget-shared", "overflow",
                 "absent-status", "digest-boundary", "wrap", "managed-output", "managed-authority",
                 "managed-emergency", "presenter-ended", "managed-pending-prefix", "panic-detail", "kernel-fault-detail", "keyboard-purge", "ps2-standalone",
                 "record-log-only", "pacing-entry-backpressure", "button-fallback-screen", "repeat-claim-noop", "release-reclaim-stall"]
        if chosen:=os.environ.get("ABSD_SERIAL_CASE"):
            assert chosen in cases
            cases=[chosen]
        paced = {}
        for case in cases:
            result = subprocess.run([str(binary), case], check=True, timeout=15, stdout=subprocess.PIPE)
            if case.startswith("paced-"):
                paced[case] = result.stdout
        if len(paced) == 2:
            assert paced["paced-quiet"] == paced["paced-diag"], "UART, evidence or log differ"
            print("PACED CONSOLE PAIR OK: same UART bytes, evidence digest and count, and log")
    print(f"SERIAL TX HOST TEST OK cases={len(cases)}")


def binding_controls_red():
    """#145 follow-up: each control on case record-log-only must fail it: the
    boot writer's old console print, a log_only that also reaches the
    console, and a log_only that leaves the kernel log without the entry."""
    for control in ("binding-on-console", "log-only-reaches-console", "log-only-drops"):
        env = dict(os.environ, ABSD_SERIAL_ROUTE_CONTROL=control, ABSD_SERIAL_CASE="record-log-only")
        result = subprocess.run([sys.executable, "-I", __file__], env=env, capture_output=True, text=True, timeout=900)
        assert result.returncode != 0, f"control {control} survived case record-log-only"
        lines = result.stderr.splitlines()
        at = next((n for n, line in enumerate(lines) if " panicked at " in line), None)
        assert at is not None and at + 1 < len(lines), f"control {control} failed without the case's assertion:\n{result.stderr}"
        print(f"RED {control}: {lines[at + 1].strip()}")
    print("SERIAL TX BINDING CONTROLS RED count=3")


def stop_reason_controls_red():
    """Each disabled line must fail its case, so a quiet screen cannot lose
    the reason, show a later record instead, or repeat a shown message."""
    for control, (case, _) in STOP_REASON_CONTROLS.items():
        env = dict(os.environ, ABSD_SERIAL_ROUTE_CONTROL=control, ABSD_SERIAL_CASE=case)
        result = subprocess.run([sys.executable, "-I", __file__], env=env, capture_output=True, text=True, timeout=900)
        assert result.returncode != 0, f"control {control} survived case {case}"
        assert " panicked at " in result.stderr, f"control {control}:\n{result.stderr}"
    print(f"SERIAL TX STOP REASON CONTROLS RED count={len(STOP_REASON_CONTROLS)}")


if __name__ == "__main__":
    main()
    if not os.environ.get("ABSD_SERIAL_ROUTE_CONTROL") and not os.environ.get("ABSD_SERIAL_CASE"):
        binding_controls_red()
        stop_reason_controls_red()
