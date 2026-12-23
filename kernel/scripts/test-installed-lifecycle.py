"""Exercise the installed decision points with synthetic console and PCI facts."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def item(source, declaration):
    start = source.index(declaration)
    return source[start:source.index('\n}\n', start) + 3]


block = (ROOT / 'src/block.rs').read_text()
installed = block.split('let installed = ', 1)[1].split(';', 1)[0]
local_nvme = block.split('fence: if ', 1)[1].split(' {', 1)[0]
nvme = (ROOT / 'src/nvme.rs').read_text()
degraded = nvme.split('let degraded = ', 1)[1].split(';', 1)[0]
binding = (ROOT / 'src/bind.rs').read_text()
serial = binding.split('let mut serials =', 1)[1].split(';', 1)[1].split('}', 1)[0]
console = (ROOT / 'user/src/local_console.rs').read_text()
installer = (ROOT / 'src/native_install.rs').read_text()
# Check the exact user_line literal, including the break before the option.
assert r"Some devices may be able to access more memory than ABSD assigns them.\nTo require limits, restart and choose Require device memory protection.\n" in installer
engine = (ROOT / 'src/native_installer.rs').read_text()
main = (ROOT / 'src/main.rs').read_text()
serial_tx = (ROOT / 'src/serial_tx.rs').read_text()
scope = (ROOT / 'src/amdvi_hw/contain.rs').read_text()
prompt = console[console.index('pub enum Recovery {'):]
exit_arm = installer.split('b"exit" => {', 1)[1].split('\n                            }', 1)[0]
# Run the real exit routing through the status decision, then capture the status.
finish_halt = item(main, 'fn finish_halt(').split('    serial::finish_output();', 1)[0]
exit_path = ''.join(item(main, declaration) for declaration in (
    'pub(crate) fn halt_with_verdict(', 'pub(crate) fn exit_qemu(', 'fn exit_with_screen(',
)) + finish_halt + '    let _ = success_message;\n    std::panic::panic_any(code)\n}'
outcome_status = item(engine, 'pub enum Outcome {') + item(engine, 'impl Outcome {')
# Keep the complete scan, including any outer gate and the insertion predicate.
scan = scope[scope.index('let mut siblings = [None; 7];'):]
scan = scan.split('let extended = ', 1)[0]
fixture = r"""
mod absd_user {
    thread_local! { pub static NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
    pub fn time() -> u64 { NOW.with(|v| v.get()) }
}
enum Error { Timeout, Lost }
#[derive(Clone, Copy)]
pub struct Console(&'static [u8], u64);
impl Console {
    fn write_str(self, text: &str) -> Result<(), Error> {
        DISPLAY.with(|s| s.borrow_mut().push_str(text));
        Ok(())
    }
    fn read_timeout(self, buf: &mut [u8], _:u64) -> Result<usize, Error> {
        if DISPLAY.with(|d| d.borrow().ends_with("diagnostics> ")) { return Err(Error::Lost); }
        absd_user::NOW.with(|v| v.set(v.get().wrapping_add(self.1)));
        if self.0 == b"lost" { return Err(Error::Lost); }
        if self.0.is_empty() { return Err(Error::Timeout); }
        buf[..self.0.len()].copy_from_slice(self.0);
        Ok(self.0.len())
    }
}
thread_local! { static DISPLAY: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) }; }
#[path = "ROUTER_PATH"] mod router;
use router::{Action, Router};
struct Snapshot;
impl Snapshot { fn new() -> Self { Self } fn restart(&mut self) {} }
fn kernel_snapshot(_: Console, _: &mut Snapshot, _: bool) { unreachable!() }
PROMPT
#[test] fn managed_recovery_lines_start_at_the_left_margin() {
    let _ = confirm_recovery(Console(b"recover\r", 1));
    DISPLAY.with(|display| {
        let text = display.borrow();
        assert!(text.contains("interrupted shutdown") && text.contains("recover"));
        // In managed VT mode LF only indexes down, including at the wrap margin.
        assert!(!text.replace("\r\n", "").contains('\n'), "{text:?}");
    });
}
#[test] fn consent_before_deadline_only() {
    absd_user::NOW.with(|v|v.set(u64::MAX-10));
    assert!(matches!(confirm_recovery(Console(b"recover\r", 11)), Ok(Recovery::Resume)));
    DISPLAY.with(|d| d.borrow_mut().clear());
    assert!(confirm_recovery(Console(b"stop\r", 11)).is_err());
    DISPLAY.with(|d| d.borrow_mut().clear());
    assert!(confirm_recovery(Console(b"recover\r", 60_000)).is_err());
    DISPLAY.with(|d| d.borrow_mut().clear());
    assert!(confirm_recovery(Console(b"", 100)).is_err());
    DISPLAY.with(|d| d.borrow_mut().clear());
    assert!(confirm_recovery(Console(b"invalid\n", 100)).is_err());
}
// A contained requester bypasses the degraded binding filter. Exercise
// the actual block predicates even with writable, reset-checked media.
#[test] fn contained_nvme_respects_fence_declarations() {
    mod gpt {
        #[derive(PartialEq)]
        pub struct Guid(pub u8);
        impl Guid { pub const ZERO: Self = Self(0); }
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Declaration { None, Controller, External, Invalid }
    struct Identity { writable: bool, reset_checked: bool }
    let identity = Identity { writable: true, reset_checked: true };
    for declaration in [Declaration::None, Declaration::Controller,
                        Declaration::External, Declaration::Invalid] {
        let partition = Some(gpt::Guid(1));
        let nvme_write = Some(b"serial");
        let installed = INSTALLED_NVME;
        assert_eq!(installed, declaration == Declaration::None);
        assert_eq!(LOCAL_NVME, declaration == Declaration::None);
    }
}
#[test] fn one_well_formed_write_serial() {
    fn valid(words: &[&[u8]]) -> bool {
        let mut serials = words.iter().copied();
        VALID_SERIAL
    }
    assert!(valid(&[b"a"]));
    assert!(valid(&[&[1;20]]));
    assert!(!valid(&[]) && !valid(&[b""]) && !valid(&[&[1;21]]));
    assert!(!valid(&[b"a",b"a"]));
}
mod dma_policy {
    pub struct Policy { pub owner: u8 }
    pub const NVME: Policy = Policy { owner: 1 };
}
mod bind {
    pub fn installed_uncontained(f: u8) -> bool { f != 1 }
    pub fn binds(_: u8, f: u8) -> bool { f != 2 }
}
thread_local! { static CASE: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }
mod contain {
    pub fn enforced(f: u8) -> bool { f == 3 }
    pub fn remapper_identity_lost() -> bool { super::CASE.get() == 4 }
    pub fn stops_complete() -> bool { true }
    pub fn stops_allow_exit() -> bool { true }
}
mod dma {
    pub fn enforced() -> bool { super::CASE.get() == 5 }
}
#[test] fn degraded_before_any_session_check() {
    for function in 0..=6 {
        CASE.set(function);
        let contained = function == 6;
        let degraded = DEGRADED;
        assert_eq!(degraded, function == 0);
    }
}
mod ahci_block {
    thread_local! {
        pub static DIRTY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static UNFLUSHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    pub fn set_dirty(dirty: bool) {
        DIRTY.set(dirty);
        UNFLUSHED.set(false);
    }
    pub fn withdraw_installer_port() { UNFLUSHED.set(UNFLUSHED.get() || DIRTY.get()); }
    pub fn writes_complete() -> bool { !UNFLUSHED.get() }
    pub fn shutdown() {}
}
mod xhci { pub fn keyboard_quiet_at_exit() -> bool { true } }
mod nvme { pub fn shutdown() {} }
mod serial {
    pub fn flush_screen() {}
    pub fn hardware_notice(_: std::fmt::Arguments) {}
    pub fn write(_: &str) {}
    pub fn hold_stop_reason() {}
    pub fn stop_reason_shown() {}
}
mod framebuffer {
    pub fn notice(_: &str, _: u64) {}
    pub fn fault_colors() {}
}
extern crate self as absd_kernel;
mod serial_tx { STOPPED_EXIT_CODE }
static mut HALT_ON_EXIT: bool = false;
const MANUAL_OFF: &str = "";
fn retire_devices() {}
type WriteUncertainty = ();
OUTCOME_STATUS
EXIT_PATH
#[test] fn installer_exit_needs_flush() {
    for dirty in [false, true] {
        for uncertain in [None, Some(())] {
            ahci_block::set_dirty(dirty);
            let keep_port = Some(());
            let exit = std::panic::catch_unwind(|| { EXIT_ARM });
            let status = *exit.unwrap_err().downcast::<u32>().unwrap();
            assert_eq!(status, if dirty || uncertain.is_some() { 3 } else { 0 },
                       "dirty={dirty} uncertain={uncertain:?}");
        }
    }
}
mod sibling_scan {
    #[derive(Clone, Copy)]
    struct Function { function: u8, present: u8 }
    mod pci {
        pub(super) fn ids(function: super::Function) -> (u16, u16) {
            let vendor = if function.present & (1 << function.function) != 0 {
                1
            } else {
                0xffff
            };
            (vendor, 0)
        }
    }
    fn sibling_facts(function: Function) -> u8 { function.function }
    fn gather(function: Function, header_type: u8, class_rev: u32) -> [Option<u8>; 7] {
        let _ = (header_type, class_rev);
        SIBLING_SCAN
        siblings
    }
    #[test] fn gather_includes_non_usb_siblings() {
        for class_rev in [0x01060100u32, 0x0c033000] {
            for header_type in [0, 0x80] {
                for number in 0..8 {
                    let selected = 1 << number;
                    for present in [selected, selected | 0b1000_0011, u8::MAX] {
                        let function = Function { function: number, present };
                        let siblings: Vec<_> = gather(function, header_type, class_rev)
                            .into_iter().flatten().collect();
                        let expected: Vec<_> = (0..8).filter(|&peer| {
                            peer != number && present & (1 << peer) != 0
                        }).collect();
                        assert_eq!(siblings, expected,
                                   "class={class_rev:#x} header={header_type:#x} function={number} present={present:#010b}");
                    }
                }
            }
        }
    }
}
"""
with tempfile.TemporaryDirectory() as work:
    src = Path(work) / 'test.rs'
    src.write_text(fixture.replace('PROMPT', prompt).replace('ROUTER_PATH', str(ROOT / 'user/src/console_router.rs')).replace('EXIT_ARM', exit_arm)
                   .replace('EXIT_PATH', exit_path).replace('OUTCOME_STATUS', outcome_status)
                   .replace('STOPPED_EXIT_CODE', item(serial_tx, 'pub fn stopped_exit_code('))
                   .replace('SIBLING_SCAN', scan).replace('INSTALLED_NVME', installed)
                   .replace('LOCAL_NVME', local_nvme).replace('DEGRADED', degraded)
                   .replace('VALID_SERIAL', serial))
    subprocess.run(['rustc','--edition=2024','--test',src,'-o',src.with_suffix('')],check=True)
    subprocess.run([src.with_suffix('')],check=True,timeout=5)
