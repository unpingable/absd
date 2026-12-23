#!/usr/bin/env python3
"""Run the binding gate of the direct USB console with synthetic platform facts."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def item(source, declaration, end="\n}\n"):
    start = source.index(declaration)
    return source[start:source.index(end, start) + len(end)]


binding = (ROOT / "src/bind.rs").read_text()
admit = (ROOT / "src/bind_admit.rs").read_text()
fixture = r"""
#![allow(dead_code)]
extern crate self as absd_kernel;
use std::cell::Cell;
thread_local! {
    static REMAPPER: Cell<bool> = const { Cell::new(false) };
    static POLLED: Cell<bool> = const { Cell::new(false) };
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Under { TrustedKeyboard, TrustedStorage }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Why { ConsoleClosed, NotThisDriver, NotContainTarget, NotSelected }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate { Today, Arm(Under), Refuse(Why) }
#[derive(PartialEq)]
enum Ivrs { Valid, Absent }
struct Platform { ivrs: Ivrs }
struct Facts { platform: Platform }
fn facts() -> Option<Facts> { Some(Facts { platform: Platform { ivrs: Ivrs::Absent } }) }
fn selection_live(_: pci::Function) -> bool { true }
fn contain_boot_refuses(_: &str, _: bool) -> bool { false }
fn refuse_line(_: &str, _: pci::Function, _: Why) {}
mod pci {
    pub type Function = u16;
    pub fn requester(at: u16) -> u16 { at }
}
mod dma { pub fn enforced() -> bool { false } }
mod contain {
    pub fn active() -> bool { false }
    pub fn unit_up() -> bool { super::REMAPPER.get() }
    pub fn remapper_identity_lost() -> bool { false }
    pub fn bare_keyboard(_: u16) -> bool { super::POLLED.get() }
}
mod amdvi_hw { pub mod contain { pub fn translation_disabled() -> bool { false } } }
mod storage_scan { pub fn direct_endpoint(_: u16, _: &str) -> bool { false } }
pub mod dma_policy { pub struct Row { pub owner: &'static str } pub const XHCI: Row = Row { owner: "xhci" }; }
mod bind_plan { pub use super::Under; pub const TABLE: () = (); }
mod bind_admit {
    use super::{Facts, Gate, Under, Why};
    pub fn direct_usb(_: &Facts, _: u16, fenced: bool, _: bool) -> bool { !fenced }
    // What the planner answers for a controller no boot word selects.
    pub fn consult(_: (), _: Option<&Facts>, _: &str, _: u16, _: bool) -> Gate {
        Gate::Refuse(Why::NotSelected)
    }
    CONSOLE_ARM
}
BINDING

const USB: u16 = 0x15;
const OTHER: u16 = 0x16;
const ARM: Gate = Gate::Arm(Under::TrustedKeyboard);
const CLOSED: Gate = Gate::Refuse(Why::ConsoleClosed);

// One sequence: the permission is one static for the boot.
#[test]
fn a_trusted_console_arms_once_and_only_its_own_controller() {
    // No direct console yet: the planner and the polled console decide.
    assert_eq!(gate(USB, "xhci", false), Gate::Refuse(Why::NotSelected));
    POLLED.set(true);
    assert_eq!(gate(USB, "xhci", false), ARM);
    POLLED.set(false);

    revoke_console();
    assert!(trust_console(USB));
    assert_eq!(refusal("xhci", USB), None);
    assert_eq!(gate(USB, "xhci", false), ARM, "the trusted console got no DMA");
    assert_eq!(gate(USB, "xhci", false), CLOSED, "one permission per arm");

    assert!(trust_console(USB));
    assert_eq!(gate(OTHER, "xhci", false), CLOSED);
    assert_eq!(gate(USB, "xhci", false), ARM);

    // A remapper that came up after the permission was given withdraws it.
    assert!(trust_console(USB));
    REMAPPER.set(true);
    assert_eq!(gate(USB, "xhci", false), CLOSED);
    assert!(!trust_console(USB));
    REMAPPER.set(false);
    assert_eq!(gate(USB, "xhci", false), CLOSED);

    // No other route reopens a retired console. Other drivers never ask.
    POLLED.set(true);
    assert_eq!(gate(USB, "xhci", false), CLOSED);
    assert_eq!(gate(USB, "nvme", false), Gate::Refuse(Why::NotSelected));
}
"""
fixture = fixture.replace("CONSOLE_ARM", item(admit, "pub struct ConsoleArm(", ";\n")
                          + item(admit, "impl ConsoleArm {"))
fixture = fixture.replace("BINDING", "\n".join((
    item(binding, "static TRUSTED_USB:", ";\n"),
    *(item(binding, name) for name in (
        "pub fn revoke_console(", "pub fn trust_console(", "pub fn gate(", "pub fn refusal(")),
)))
with tempfile.TemporaryDirectory(prefix="console-arm-") as work:
    source, binary = Path(work) / "fixture.rs", Path(work) / "fixture"
    source.write_text(fixture)
    subprocess.run(["rustc", "--edition=2024", "--test", source, "-o", binary], check=True)
    subprocess.run([binary], check=True, timeout=10)
