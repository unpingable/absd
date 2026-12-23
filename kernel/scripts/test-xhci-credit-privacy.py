#!/usr/bin/env -S python3 -I
"""Behavioural bypass mutants for the shared xHCI event consumer.

Each mutant is a working local interrupt-credit check or raw event
consumption at one wait site (init wait, runtime pump, recovery poll).
Module privacy in src/xhci_events.rs and src/xhci_irq.rs must make every
one of them fail to compile, with the expected privacy error. The
unmutated copy must check cleanly (positive control).

usage: test-xhci-credit-privacy.py --work DIR
"""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

# (name, file, anchor, old, new, expected compiler error code)
MUTANTS = [
    ("runtime-snapshot-variable-compare", "src/xhci_keyboard.rs", "fn running(",
     "        let mut consumed = 0;\n",
     "        let seen = xhci_interrupt::STATE.snapshot();\n"
     "        if seen.count == 0 && self.controller.event_available() {\n"
     "            return Ok(());\n        }\n        let mut consumed = 0;\n", "E0616"),
    ("recovery-private-baseline", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let bounds = c.transfer_bounds(p.wait);\n",
     "        if xhci_interrupt::STATE.credit_baseline() == 0 && c.event_available() {\n"
     "            return Ok(None);\n        }\n"
     "        let bounds = c.transfer_bounds(p.wait);\n", "E0624"),
    ("init-wait-raw-consumption", "src/xhci.rs", "fn wait_event(",
     "let next = match self.next_event() {",
     "let next = match events::take(self, true, false).map(|e| e.map_or(Next::Empty, Next::Event)) {", "E0603"),
    ("init-wait-own-acknowledge", "src/xhci.rs", "fn wait_event(",
     "let next = match self.next_event() {",
     "xhci_interrupt::STATE.acknowledge();\n            let next = match self.next_event() {", "E0624"),
    ("runtime-dequeue-state", "src/xhci_keyboard.rs", "fn running(",
     "        let mut consumed = 0;\n",
     "        let _ = self.controller.events.consumer.dequeue();\n        let mut consumed = 0;\n", "E0616"),
    ("recovery-credit-state", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let bounds = c.transfer_bounds(p.wait);\n",
     "        let _ = c.events.credit.streak();\n"
     "        let bounds = c.transfer_bounds(p.wait);\n", "E0609"),
    # Round 2: the raw ring role and pointer belong to the event leaf.
    ("runtime-names-event-ring", "src/xhci_keyboard.rs", "fn running(",
     "        let mut consumed = 0;\n",
     "        let _ = events::RING.0;\n        let mut consumed = 0;\n",
     "E0616"),
    ("init-own-consumer-on-raw-ring", "src/xhci.rs", "fn wait_event(",
     "let next = match self.next_event() {",
     "let ring = events::RING.in_set(self.set()).pointer();\n"
     "            let own = absd_kernel::xhci_ring::Consumer::new(EVENT_RING_TRBS);\n"
     "            if own.owned(unsafe { core::ptr::read_volatile(word(ring, 12)) }) {\n"
     "                return Ok((0, 0));\n            }\n"
     "            let next = match self.next_event() {", "E0624"),
    ("recovery-names-erst", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let bounds = c.transfer_bounds(p.wait);\n",
     "        let _ = events::SEGMENT_TABLE.in_set(c.set()).pointer();\n"
     "        let bounds = c.transfer_bounds(p.wait);\n", "E0624"),
    # Round 2: no Credit outside the event ring, so no acknowledge without consumption.
    ("forged-credit-rearm", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let bounds = c.transfer_bounds(p.wait);\n",
     "        xhci_irq::Credit::new().rearm(&xhci_interrupt::STATE, false, || ());\n"
     "        let bounds = c.transfer_bounds(p.wait);\n", "E0624"),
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
     "        let _ring: *mut Page = events::RING.in_set(self.controller.set()).pointer();\n        let mut consumed = 0;\n", "E0624"),
    ("address-bypass-ring-page-field", "src/xhci_keyboard_recovery.rs", "fn poll(",
     "        let bounds = c.transfer_bounds(p.wait);\n",
     "        let _ = events::SEGMENT_TABLE.0;\n"
     "        let bounds = c.transfer_bounds(p.wait);\n", "E0616"),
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


def compile_mutants(command, scratch):
    """Run inside Cargo's workspace wrapper, with the binary's real build
    environment, flags, externs and embedded images. Only this crate changes.
    Invoke rustc directly for each variant, without Cargo freshness decisions
    or incremental state, and never write mutant results into the control."""
    if any("incremental=" in arg for arg in command):
        raise SystemExit("privacy mutants require non-incremental rustc")
    output = command.index("--out-dir") + 1
    for name, path, anchor, old, new, _ in MUTANTS:
        source = Path(path)
        text = source.read_text()
        hit = text.index(old, text.index(anchor))
        target = scratch / name
        target.mkdir()
        command[output] = str(target)
        try:
            source.write_text(text[:hit] + new + text[hit + len(old):])
            with (scratch.parent / f"{name}.log").open("wb") as log:
                result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                                        close_fds=False, env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
        finally:
            source.write_text(text)
        if result.returncode != 1:
            raise SystemExit(f"{name}: expected rustc rejection, got {result.returncode}")
    (scratch / "complete").touch()


def wrapper(command):
    if ("src/main.rs" not in command or "--crate-type" not in command
            or command[command.index("--crate-type") + 1] != "bin"):
        os.execvp(command[0], command)
    # Keep the jobserver descriptors that Cargo passed to rustc.
    subprocess.run(command, check=True, close_fds=False)
    compile_mutants(command, Path(os.environ["PRIVACY_SCRATCH"]))


def verify(work, tree):
    for name, path, anchor, old, new, code in MUTANTS:
        text = (tree / path).read_text()
        hit = text.index(old, text.index(anchor))
        first = text.count("\n", 0, hit) + 1
        log = work / f"{name}.log"
        for line in log.read_text().splitlines():
            diagnostic = json.loads(line)
            if diagnostic.get("level") != "error" or (diagnostic.get("code") or {}).get("code") != code:
                continue
            if any(span["is_primary"] and span["file_name"] == path
                   and first <= span["line_start"] <= first + new.rstrip("\n").count("\n")
                   for span in diagnostic["spans"]):
                print(f"xhci-credit-privacy: {name} refused: {code} {diagnostic['message']}")
                break
        else:
            raise SystemExit(f"xhci-credit-privacy: {name} missing {code} at mutation ({log})")


def claimers(root):
    result = subprocess.run(["git", "grep", "-l", "claim_credit", "--", "src"], cwd=root,
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("xhci-credit-privacy: claim_credit search failed or empty")
    return set(result.stdout.split())


def check(work, scratch):
    files = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, check=True,
                           capture_output=True).stdout.decode().split("\0")
    tree = scratch / "tree"
    for name in files:
        if not name or name.startswith("docs/") or not (ROOT / name).is_file():
            continue
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, tree / name)
    extra = claimers(ROOT) - CLAIMERS
    if extra:
        raise SystemExit(f"xhci-credit-privacy: claim_credit called outside the event ring: {sorted(extra)}")
    print("xhci-credit-privacy: claim_credit only in " + ", ".join(sorted(CLAIMERS)))
    env = dict(os.environ, CARGO_TARGET_DIR=str(scratch / "control"), CARGO_INCREMENTAL="0",
               RUSTC_WORKSPACE_WRAPPER=str(Path(__file__).resolve()), PRIVACY_SCRATCH=str(scratch))
    with (work / "control.log").open("wb") as log:
        result = subprocess.run(["sh", "scripts/kernel-cargo.sh", "check", "--bin", "absd-kernel",
                                 "--message-format", "short"],
                                cwd=tree, env=env, stdout=log, stderr=subprocess.STDOUT)
    if result.returncode or not (scratch / "complete").exists():
        raise SystemExit(f"privacy control or compiler wrapper failed ({work / 'control.log'})")
    print("xhci-credit-privacy: unmutated tree checks")
    verify(work, tree)
    print(f"xhci-credit-privacy: {len(MUTANTS)} bypass mutants fail to compile")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--work":
        work = Path(sys.argv[2]).resolve()
        work.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            check(work, Path(scratch))
    elif "PRIVACY_SCRATCH" in os.environ:
        wrapper(sys.argv[1:])
    else:
        raise SystemExit(__doc__)
