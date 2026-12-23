#!/usr/bin/env python3
"""Run the console's USB selection and group checks on synthetic PCI functions.

The controller shares its device with other functions, as on ordinary
machines. With device trust it is contained alone and the neighbours are
left as they are. With strict isolation the neighbours must be held.
"""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def item(source, declaration, end="\n}\n"):
    start = source.index(declaration)
    return source[start:source.index(end, start) + len(end)]


main = (ROOT / "src/main.rs").read_text()
contain = (ROOT / "src/amdvi_hw/contain.rs").read_text()
take = item(contain, "pub fn take(")
start = take.index("        // Only downstream devices have a root port to redirect.")
# The steps of `take` between the observed scope and the new target.
steps = take[start:take.index("        let peers = &PEERS[slot];")]

fixture = r"""
#![allow(dead_code, unused_variables)]
extern crate self as absd_kernel;
use std::cell::{Cell, RefCell};
use std::fmt::Write;
pub mod pci_selection { #[derive(Debug)] pub struct Error; }
pub mod dma_contain {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Bdf { pub bus: u8, pub device: u8, pub function: u8 }
    pub enum Backend { AmdVi }
}
pub mod bind_admit {
    pub struct Selected { pub driver: &'static str }
    pub struct Request { pub selected: Vec<Selected> }
    pub struct Found { pub at: crate::Function, pub class: u32 }
    pub struct Facts<'a> { pub functions: &'a [Found], pub request: Request }
}
pub mod amdvi {
    use crate::{Function, Operator};
    pub mod scope {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Driver { Ahci, Xhci, Nvme }
        pub fn hold_verified(command: u16, _: ()) -> bool { command & 7 == 0 }
    }
    pub fn forwarding_bridge(_: u16, _: u16, _: u32, _: u8, _: u32) -> bool { false }
}
use amdvi::scope::{self, Driver};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Function { bus: u8, device: u8, function: u8 }
#[derive(Clone, Copy)]
pub struct Scope { driver: Driver, siblings: u8 }
impl Scope {
    fn driver(&self) -> Driver { self.driver }
    fn physical(&self) -> bool { true }
    fn trusted_storage(&self) -> bool { false }
    fn siblings(&self) -> impl Iterator<Item = u8> + '_ { (0..8).filter(|n| self.siblings & 1 << n != 0) }
}
pub struct Operator { unit: (), devtab: () }
static OPERATOR: Operator = Operator { unit: (), devtab: () };
fn operator() -> Option<&'static Operator> { Some(&OPERATOR) }
thread_local! {
    static PEERS: Cell<Option<Function>> = const { Cell::new(None) };
    static TRUSTED: Cell<Option<u16>> = const { Cell::new(None) };
    static MASTERING: Cell<bool> = const { Cell::new(false) };
    static TRANSLATED: Cell<bool> = const { Cell::new(true) };
    static HELD: Cell<u8> = const { Cell::new(0) };
    static SAID: RefCell<String> = const { RefCell::new(String::new()) };
}
struct Serial;
impl Write for Serial {
    fn write_str(&mut self, text: &str) -> std::fmt::Result { SAID.with_borrow_mut(|s| s.push_str(text)); Ok(()) }
}
struct Id(u16);
impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{:04x}", self.0) }
}
fn devid(f: Function) -> u16 { u16::from(f.bus) << 8 | u16::from(f.device) << 3 | u16::from(f.function) }
fn sibling_of(f: Function, function: u8) -> Function { Function { function, ..f } }
fn trusted_requester(_: Function) -> Option<u16> { TRUSTED.get() }
fn console_requester(_: (), f: Function) -> Option<u16> { Some(devid(f)) }
fn shared_storage_id(_: (), _: Function) -> Option<u16> { None }
fn keyboard_peers_quiet(_: &Operator, _: Function, _: u16) -> bool { true }
fn admitted_sibling(_: &Operator, _: Function) -> bool { false }
fn read_dte(_: (), _: Function) {}
fn translation_enabled() -> bool { TRANSLATED.get() }
fn upstream_function(_: u8) -> Option<(Function, ())> { None }
mod hw { pub fn identity_lost() -> bool { false } }
fn enable_peer_redirect(_: u8) -> Result<(), &'static str> { writeln!(Serial, "root port redirected").map_err(|_| "") }
// The neighbour at function 0 is the display that shows the console.
fn hold_sibling(_: Function, other: Function, _: bool) -> Result<(), &'static str> {
    if other.function == 0 { return Err("sibling-boot-display"); }
    HELD.set(HELD.get() | 1 << other.function);
    Ok(())
}
mod pci {
    use super::*;
    pub use super::Function;
    pub fn bus_master(_: Function) -> bool { MASTERING.get() }
    pub fn held(f: Function) -> bool { HELD.get() & 1 << f.function != 0 }
    pub fn command(_: Function) -> u16 { 0 }
    pub fn read32(_: Function, _: u8) -> u32 { 0 }
}
mod serial { pub fn write(_: &str) {} }
// The scope rules alone, as `scope::judge` answers for each function.
mod contain {
    use super::*;
    pub fn containable(_: dma_contain::Backend, _: Driver, at: Function) -> Result<(), &'static str> {
        if at.bus == 9 { Err("peers") } else { Ok(()) }
    }
}
mod amdvi_hw {
    pub mod contain {
        use crate::{Function, PEERS};
        pub fn select_console_peers(at: Function) -> bool { PEERS.set(Some(at)); true }
        pub fn console_peers(at: Function) -> bool { PEERS.get() == Some(at) }
        pub fn has_siblings(at: Function) -> bool { at.device == 0 }
    }
}
use amdvi_hw::contain::console_peers;

CONSOLE_TARGET
ESTABLISH_GROUP
GROUP_HOLDS
fn take(driver: Driver, function: Function, observed: Scope) -> Result<(), &'static str> {
    let (op, shared, requester) = (&OPERATOR, None::<u16>, devid(function));
    STEPS
    Ok(())
}

const XHCI: u32 = 0x0c0330;
const SHARED: Function = Function { bus: 6, device: 0, function: 3 };
const PEERED: Function = Function { bus: 9, device: 1, function: 0 };
const ALONE: Function = Function { bus: 7, device: 1, function: 0 };
fn choose(functions: &[Function], named: Option<Function>, permissive: bool) -> Option<dma_contain::Bdf> {
    PEERS.set(None);
    let functions: Vec<_> = functions.iter().map(|&at| bind_admit::Found { at, class: XHCI }).collect();
    console_target(&bind_admit::Facts { functions: &functions, request: bind_admit::Request { selected: vec![] } },
                   Ok(named), permissive)
}
fn bdf(f: Function) -> Option<dma_contain::Bdf> {
    Some(dma_contain::Bdf { bus: f.bus, device: f.device, function: f.function })
}
fn scope_of(siblings: u8) -> Scope { Scope { driver: Driver::Xhci, siblings } }

#[test]
fn device_trust_takes_a_controller_beside_the_display() {
    assert_eq!(choose(&[SHARED], None, true), bdf(SHARED));
    assert!(console_peers(SHARED), "the neighbours must be trusted, not turned off");
    assert_eq!(take(Driver::Xhci, SHARED, scope_of(0b10001)), Ok(()));
    assert_eq!(HELD.get(), 0, "a neighbour was turned off");
    let said = SAID.take();
    assert!(said.contains("Neighboring devices are trusted"), "{said}");
    assert!(!said.contains("root port"), "{said}");
    assert!(group_holds(&OPERATOR, SHARED, scope_of(0b10001)));
}

#[test]
fn device_trust_still_needs_a_quiet_controller_and_a_live_remapper() {
    assert_eq!(choose(&[SHARED], None, true), bdf(SHARED));
    MASTERING.set(true);
    assert_eq!(take(Driver::Xhci, SHARED, scope_of(1)), Err("console-not-quiesced"));
    MASTERING.set(false);
    TRANSLATED.set(false);
    assert_eq!(take(Driver::Xhci, SHARED, scope_of(1)), Err("console-not-quiesced"));
    assert!(SAID.take().is_empty());
}

#[test]
fn a_controller_of_its_own_is_preferred_and_keeps_full_isolation() {
    assert_eq!(choose(&[SHARED, PEERED, ALONE], None, true), bdf(ALONE));
    assert!(!console_peers(ALONE));
    assert_eq!(take(Driver::Xhci, ALONE, scope_of(0)), Ok(()));
    let said = SAID.take();
    assert!(said.contains("root port redirected") && !said.contains("trusted"), "{said}");
    // The trusted form is for the selected controller only.
    assert_eq!(choose(&[PEERED], None, true), bdf(PEERED));
    assert!(!group_holds(&OPERATOR, SHARED, scope_of(0b10)));
}

#[test]
fn strict_isolation_or_a_named_controller_never_trusts_a_neighbour() {
    for (named, permissive) in [(None, false), (Some(SHARED), true), (Some(SHARED), false)] {
        assert_eq!(choose(&[SHARED], named, permissive), bdf(SHARED));
        assert!(!console_peers(SHARED));
        assert_eq!(take(Driver::Xhci, SHARED, scope_of(0b10001)), Err("sibling-boot-display"));
        assert!(!group_holds(&OPERATOR, SHARED, scope_of(0b10000)));
        // Without a display beside it the neighbour is held.
        assert_eq!(take(Driver::Xhci, SHARED, scope_of(0b10000)), Ok(()));
        assert!(group_holds(&OPERATOR, SHARED, scope_of(0b10000)));
        HELD.set(0);
        assert!(!SAID.take().contains("trusted"));
    }
    assert_eq!(choose(&[PEERED], None, false), None);
}
"""
for name, source in {
    "CONSOLE_TARGET": item(main, "fn console_target("),
    "ESTABLISH_GROUP": item(contain, "fn establish_group("),
    "GROUP_HOLDS": item(contain, "fn group_holds("),
    "STEPS": steps.replace("super::identity_lost", "hw::identity_lost"),
}.items():
    assert fixture.count("\n" + name) + fixture.count("    " + name) == 1, name
    fixture = fixture.replace(name, source.replace("crate::serial::", "serial::"))
with tempfile.TemporaryDirectory(prefix="console-peers-") as work:
    source, binary = Path(work) / "fixture.rs", Path(work) / "fixture"
    source.write_text(fixture)
    subprocess.run(["rustc", "--edition=2024", "--test", source, "-o", binary], check=True)
    subprocess.run([binary], check=True, timeout=10)
