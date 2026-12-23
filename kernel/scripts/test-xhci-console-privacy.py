#!/usr/bin/env python3
"""Check display output and diagnostic call sites that handle xHCI key data."""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

# Guard the actual decode and delivery sites as well as the formatter. Check
# complete call arguments, so changing a permitted counter to a report byte
# is caught too. The keyboard input queue and ordinary keyboard observer are
# delivery paths. This source check does not trace arbitrary helper calls.
DIAGNOSTIC = re.compile(
    r"\b(?:serial::\w+(?<!keyboard_input)(?<!keyboard_input_from)"
    r"|display::\w+|\w+\.stage|report|framebuffer::\w+"
    r"|(?:write|writeln|print|println|eprint|eprintln|format|format_args|panic|dbg)!)\([^;]*?\);",
    re.S,
)


def calls(source, start, end=None):
    body = source.split(start, 1)[1]
    if end is not None:
        body = body.split(end, 1)[0]
    return ["".join(call.split()) for call in DIAGNOSTIC.findall(body)]


def check_report_paths(inputs, keyboard):
    assert calls(inputs, 'let mut packet = [0; STRIDE];') == [
        'display::event(c.function,slot,k,decoded.as_ref().map(|d|d.pressed),accepted,);',
        r'serial::write("USBKEYBOARDSLOTRETIREDDEVICE-REPORTEDpool=reserved\n");',
        'display::forget(self.function,port,child);',
        'display::led(c.function,slot,k);',
        r'serial::write("USBkeyboardLEDsunavailable.Inputremainsenabled.\n");',
    ], "unexpected diagnostic at the report-protocol delivery site"
    assert calls(keyboard, 'let mut bytes = [0; hid::REPORT_BYTES];', 'fn stop_step(') == [
        'display::pointer_report(generation,event);',
        'framebuffer::key_modes();',
        'serial::write("USBKEYBOARDENQUEUEDbytes=");',
        'serial::decimal(acceptedasu64);',
        'serial::input_counts(absd_kernel::console_input::Source::Keyboard);',
        'serial::write("total=");',
        'serial::decimal(total);',
        'serial::write("dropped=");',
        'serial::decimal(dropped);',
        r'serial::write("\n");',
        'serial::write("USBKEYBOARDPROGRESStick=");',
        'serial::decimal(ticks());',
        'serial::write("events=");',
        'serial::decimal(consumedasu64);',
        'serial::write("acknowledged=");',
        'serial::decimal(self.controller.events.seen());',
        r'serial::write("\n");',
    ], "unexpected diagnostic at the boot-protocol delivery site"


inputs = (ROOT / 'src/xhci_inputs.rs').read_text()
keyboard = (ROOT / 'src/xhci_keyboard.rs').read_text()
check_report_paths(inputs, keyboard)
for mutated in (
    (inputs.replace('let decoded =', 'serial::hex(u64::from(packet[2])); let decoded =', 1), keyboard),
    (inputs, keyboard.replace('serial::decimal(accepted as u64);', 'serial::decimal(bytes[2] as u64);', 1)),
):
    assert mutated != (inputs, keyboard)
    try:
        check_report_paths(*mutated)
    except AssertionError:
        pass
    else:
        raise AssertionError("raw report diagnostic escaped the privacy check")

HARNESS = r'''
use std::fmt::Write;

const INSTALLER_CONTROLLERS: usize = 4;
const OP_USBCMD: u64 = 0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum XhciError {
    OwnershipLost(()), Refused(Refusal), Timeout(&'static str), Command { kind: u8, code: u8 },
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Refusal { Contain(()) }
struct Controller { function: pci::Function, layout: Layout }
struct Layout { max_ports: u8, port_power_control: bool }
impl Controller {
    fn status(&self) -> u32 { unreachable!() }
    fn read32(&self, _: u64) -> u32 { unreachable!() }
    fn operational(&self, _: u64) -> u64 { unreachable!() }
}
fn protected_installer() -> bool { unreachable!() }
struct DeviceDescriptor { class: u8, subclass: u8, protocol: u8, vendor: u16, product: u16 }

mod contain {
    pub fn device_touch_allowed(_: super::pci::Function) -> bool { unreachable!() }
}

mod rules {
    pub const PORTSC_CCS: u32 = 1;
    pub fn port_speed(_: u32) -> u8 { unreachable!() }
    pub fn port_power_ready(_: u32, _: bool) -> bool { unreachable!() }
    pub fn speed_name(_: u8) -> &'static str { "high" }
}

mod pci {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Function { pub bus: u8, pub device: u8, pub function: u8 }
    pub const XHCI: Function = Function { bus: 4, device: 11, function: 0 };
    pub fn each(mut f: impl FnMut(Function)) { f(XHCI); }
    pub fn read32(_: Function, _: u8) -> u32 { 0x0c033000 }
    pub fn ids(_: Function) -> (u16, u16) { (0x1111, 0x2222) }
}

extern crate self as absd_kernel;
mod usb_keyboard {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Keyboard { pub interface: u8, pub endpoint: Endpoint }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Endpoint { pub address: u8, pub interval: u8, pub packet: u16 }
    impl Endpoint { pub fn dci(self) -> u8 { 3 } }
}

mod framebuffer {
    use std::cell::RefCell;
    thread_local! { pub static TEXT: RefCell<String> = RefCell::default(); }
    pub fn line_number() -> Option<u64> { Some(1) }
    pub fn replace_line(_: u64, text: &[u8]) {
        TEXT.with_borrow_mut(|s| s.push_str(std::str::from_utf8(text).unwrap()));
    }
}

mod serial {
    use std::cell::{Cell, RefCell};
    thread_local! {
        pub static LOG: RefCell<String> = RefCell::default();
        static MUTED: Cell<bool> = const { Cell::new(false) };
    }
    pub struct Serial;
    impl std::fmt::Write for Serial {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            write(text);
            Ok(())
        }
    }
    pub fn write(text: &str) {
        LOG.with_borrow_mut(|s| s.push_str(text));
        if !MUTED.get() {
            super::framebuffer::TEXT.with_borrow_mut(|s| s.push_str(text));
        }
    }
    pub fn record_only(record: impl FnOnce()) {
        assert!(!MUTED.replace(true));
        record();
        MUTED.set(false);
    }
}

#[path = "xhci_display.rs"]
mod display;

fn main() {
    let f = pci::XHCI;
    let k = usb_keyboard::Keyboard {
        interface: 0,
        endpoint: usb_keyboard::Endpoint { address: 0x81, interval: 2, packet: 8 },
    };
    display::begin(f);
    display::device(f, 2, 0, 3, DeviceDescriptor {
        class: 3, subclass: 1, protocol: 1, vendor: 0x3333, product: 0x4444,
    });
    display::posted(f, 2, 0, 1, k, 8);
    display::details();
    let initial_screen = framebuffer::TEXT.take();
    serial::LOG.take();

    for (index, report) in [[2, 0, 4, 5, 6, 7, 8, 9], [2, 0, 10, 11, 12, 13, 14, 15]].into_iter().enumerate() {
        display::event(f, 1, k, Some(true), 3);
        display::led(f, 1, k);
        display::consumed(1);
        let live_screen = framebuffer::TEXT.take();
        let live_log = serial::LOG.take();
        display::details();
        let screen = framebuffer::TEXT.take();
        let log = serial::LOG.take();
        let hex: String = report.iter().map(|byte| format!("{byte:02x}")).collect();
        for output in [&live_screen, &live_log, &screen, &log] {
            assert!(!output.contains(&hex), "HID report bytes reached diagnostics");
        }
        assert!(live_screen.is_empty() && live_log.is_empty(), "an input event emitted diagnostics");
        assert!(screen.is_empty(), "requested diagnostics reached the display");
        let count = index + 1;
        assert!(log.contains(&format!(
            " events={count} decoded={count} queued={} LED={count}\n", count * 3
        )), "missing report counters in {log:?}");
        assert!(log.contains(&format!("USB console bytes read={count}\n")));
    }
    assert!(initial_screen.is_empty(), "startup diagnostics reached the display");
    assert!(display::installer_usb_responded());
}
'''


with tempfile.TemporaryDirectory(prefix="absd-xhci-console-") as directory:
    work = Path(directory)
    (work / "xhci_display.rs").write_bytes((ROOT / "src/xhci_display.rs").read_bytes())
    harness = work / "privacy.rs"
    harness.write_text(HARNESS)
    executable = work / "privacy"
    subprocess.run(
        ["rustc", "--edition=2024", "-A", "dead_code", harness, "-o", executable],
        check=True, cwd=ROOT,
    )
    subprocess.run([executable], check=True)
    print("xHCI diagnostic privacy PASS")
