#!/usr/bin/env python3
"""Behavioural bypass mutants for the shared xHCI event consumer.

Each mutant is a working local interrupt-credit check or raw event
consumption at one wait site (init wait, runtime pump, recovery poll).
Module privacy in src/xhci_events.rs and src/xhci_irq.rs must make every
one of them fail to compile, with the expected privacy error. The
unmutated copy must check cleanly (positive control).

usage: test-xhci-credit-privacy.py --work DIR
"""
from pathlib import Path
import os
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

# (name, file, anchor, old, new, expected compiler error code)
MUTANTS = [
    ("runtime-snapshot-variable-compare", "src/xhci_keyboard.rs", "fn running(",
     "        let mut consumed = 0;\n",
     "        let seen = xhci_interrupt::STATE.snapshot();\n"
     "        if seen.count == 0 && self.controller.event_available() {\n"
     "            return Ok(());\n        }\n        let mut consumed = 0;\n", "E0616"),
    ("recovery-private-baseline", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n",
     "        if xhci_interrupt::STATE.credit_baseline() == 0 && c.event_available() {\n"
     "            return Ok(None);\n        }\n"
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n", "E0624"),
    ("init-wait-raw-consumption", "src/xhci.rs", "fn wait_event(",
     "let next = match self.next_event() {",
     "let next = match events::take(self, true).map(|e| e.map_or(Next::Empty, Next::Event)) {", "E0603"),
    ("init-wait-own-acknowledge", "src/xhci.rs", "fn wait_event(",
     "let next = match self.next_event() {",
     "xhci_interrupt::STATE.acknowledge();\n            let next = match self.next_event() {", "E0624"),
    ("runtime-dequeue-state", "src/xhci_keyboard.rs", "fn running(",
     "        let mut consumed = 0;\n",
     "        let _ = self.controller.events.consumer.dequeue();\n        let mut consumed = 0;\n", "E0616"),
    ("recovery-credit-state", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n",
     "        let _ = c.events.credit.streak();\n"
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n", "E0609"),
    # Round 2: the raw ring is owned by the leaf module, not by xhci.
    ("runtime-names-event-ring", "src/xhci_keyboard.rs", "fn running(",
     "        let mut consumed = 0;\n",
     "        let _ = unsafe { core::ptr::addr_of_mut!(events::EVENT_RING) };\n        let mut consumed = 0;\n",
     "E0603"),
    ("init-own-consumer-on-raw-ring", "src/xhci.rs", "fn wait_event(",
     "let next = match self.next_event() {",
     "let own = absd_kernel::xhci_ring::Consumer::new(EVENT_RING_TRBS);\n"
     "            if own.owned(unsafe { core::ptr::read_volatile(word(core::ptr::addr_of_mut!(events::EVENT_RING), 12)) }) {\n"
     "                return Ok((0, 0));\n            }\n"
     "            let next = match self.next_event() {", "E0603"),
    ("recovery-names-erst", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n",
     "        let _ = unsafe { core::ptr::addr_of_mut!(events::ERST) };\n"
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n", "E0603"),
    # Round 2: no Credit outside the event ring, so no acknowledge without consumption.
    ("forged-credit-rearm", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n",
     "        xhci_irq::Credit::new().rearm(&xhci_interrupt::STATE, false, || ());\n"
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n", "E0624"),
    ("defaulted-credit-rearm", "src/xhci_keyboard.rs", "fn running(",
     "        let mut consumed = 0;\n",
     "        let mut forged: xhci_irq::Credit = Default::default();\n"
     "        forged.rearm(&xhci_interrupt::STATE, false, || ());\n        let mut consumed = 0;\n",
     "E0277"),
    ("cloned-credit", "src/xhci.rs", "fn wait_event(",
     "let next = match self.next_event() {",
     "fn dup(c: &xhci_irq::Credit) -> xhci_irq::Credit {\n                c.clone()\n            }\n"
     "            let next = match self.next_event() {", "E0308"),
]

# Round 3: no address of the ring or segment table, and no event-ring
# register access, outside xhci_events.
ADDRESS_MUTANTS = [
    # Kimi round 3's exact address-based bypass.
    ("address-bypass-dma-pages", "src/xhci.rs", "fn wait_event(",
     "let next = match self.next_event() {",
     "let ring = events::dma_pages()[0] as *mut Page;\n"
     "            let own = absd_kernel::xhci_ring::Consumer::new(EVENT_RING_TRBS);\n"
     "            if own.owned(unsafe { core::ptr::read_volatile(word(ring, 12)) }) {\n"
     "                return Ok((0, 0));\n            }\n"
     "            let next = match self.next_event() {", "E0425"),
    ("address-bypass-ring-page-pointer", "src/xhci_keyboard.rs", "fn running(",
     "        let mut consumed = 0;\n",
     "        let _ring: *mut Page = events::RING.pointer();\n        let mut consumed = 0;\n", "E0624"),
    ("address-bypass-ring-page-field", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n",
     "        let _ = events::SEGMENT_TABLE.0;\n"
     "        let ep0 = page(core::ptr::addr_of_mut!(EP0_RING));\n", "E0616"),
    ("erdp-write-named-register", "src/xhci.rs", "fn wait_event(",
     "let next = match self.next_event() {",
     "self.write64(self.interrupter0(IR_ERDP), 0);\n"
     "            let next = match self.next_event() {", "E0425"),
    ("erdp-write-ring-writer", "src/xhci_keyboard.rs", "fn running(",
     "        let mut consumed = 0;\n",
     "        self.controller.ring_write64(self.controller.interrupter0(0x18), 0);\n"
     "        let mut consumed = 0;\n", "E0624"),
]
MUTANTS += ADDRESS_MUTANTS
# Not compile-time: a write through Controller::write32/write64 with a
# literal event-ring offset compiles and panics at the write
# ("event-ring register written outside the event ring"). Raw unsafe MMIO
# from Controller.registers is outside what Rust privacy can stop.

# Not a compile-time property: State::claim_credit is a lib method, so a
# second claim compiles. Only the first claim gets the Credit (host test
# credit_is_claimed_once; the event ring claims at its first use and a
# later claim elsewhere returns None), and only these files may call it.
CLAIMERS = {"src/xhci_irq.rs", "src/xhci_events.rs"}


def check(tree, target, log):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    with open(log, "wb") as out:
        return subprocess.run(["sh", "scripts/kernel-cargo.sh", "check", "--bin", "absd-kernel",
                               "--message-format", "short"],
                              cwd=tree, env=env, stdout=out, stderr=subprocess.STDOUT).returncode


def claimers(root):
    found = subprocess.run(["git", "grep", "-l", "claim_credit", "--", "src"], cwd=root,
                           capture_output=True, text=True).stdout.split()
    return set(found)


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "--work":
        raise SystemExit(__doc__)
    work = Path(sys.argv[2]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    files = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, check=True,
                           capture_output=True).stdout.decode().split("\0")
    tree = work / "tree"
    pristine = {}
    for name in files:
        if not name or name.startswith("docs/") or not (ROOT / name).is_file():
            continue
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, tree / name)
    for _, path, *_ in MUTANTS:
        pristine[path] = (tree / path).read_text()
    extra = claimers(ROOT) - CLAIMERS
    if extra:
        raise SystemExit(f"xhci-credit-privacy: claim_credit called outside the event ring: {sorted(extra)}")
    print("xhci-credit-privacy: claim_credit only in " + ", ".join(sorted(CLAIMERS)))
    if check(tree, work / "target-control", work / "control.log") != 0:
        raise SystemExit(f"privacy control: unmutated tree does not check ({work / 'control.log'})")
    print("xhci-credit-privacy: unmutated tree checks")
    for name, path, anchor, old, new, code in MUTANTS:
        text = pristine[path]
        at = text.index(anchor)
        hit = text.index(old, at)
        (tree / path).write_text(text[:hit] + new + text[hit + len(old):])
        log = work / f"{name}.log"
        try:
            status = check(tree, work / f"target-{name}", log)
        finally:
            (tree / path).write_text(text)
        output = log.read_text(errors="replace")
        if status == 0:
            raise SystemExit(f"xhci-credit-privacy: {name} compiled ({log})")
        if f"error[{code}]" not in output:
            raise SystemExit(f"xhci-credit-privacy: {name} failed without {code} ({log})")
        first = next(line for line in output.splitlines() if f"error[{code}]" in line)
        print(f"xhci-credit-privacy: {name} refused: {first}")
    print(f"xhci-credit-privacy: {len(MUTANTS)} bypass mutants fail to compile")


if __name__ == "__main__":
    main()
