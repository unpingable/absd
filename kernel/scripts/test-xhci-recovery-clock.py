#!/usr/bin/env python3
"""Check the xHCI pump's actual repeated-tick and watch-power decisions."""

import argparse
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remove-dma-guard", action="store_true")
    args = parser.parse_args()
    pump = (ROOT / "src/xhci_keyboard.rs").read_text()
    recovery = (ROOT / "src/xhci_keyboard_recovery.rs").read_text()
    throttle_start = pump.index("    let now = ticks();", pump.index("pub(super) fn progress("))
    throttle_end = pump.index("    runtime.last_tick = Some(now);", throttle_start)
    throttle = pump[throttle_start:throttle_end].replace(
        "unsafe { core::arch::x86_64::_rdtsc() }", "crate::tsc()"
    )
    # Run the actual progress error arm, through its fence/quarantine call.
    dispatch = pump.index('        if crate::contain::active()', pump.index('report("USB KEYBOARD FAILED ", error);', throttle_end))
    dispatch_end = pump.index("\n    }\n}", dispatch)
    start = recovery.index("            Step::WatchPowerWait(port) => {")
    end = recovery.index("\n        }\n        Ok(())", start)
    clock = ""
    if "    pub(super) fn clock_stalled(" in recovery:
        start_clock = recovery.index("    pub(super) fn clock_stalled(")
        end_clock = recovery.index("\n    }", start_clock) + len("\n    }")
        clock = recovery[start_clock:end_clock]
        clock = clock.replace("pub(super) ", "")
        clock = clock.replace("unsafe { core::arch::x86_64::_rdtsc() }", "crate::tsc()")
    start_poll = recovery.index("pub(super) fn poll_successor(")
    end_poll = recovery.index("\nfn start_successor(", start_poll)
    poll = recovery[start_poll:end_poll]
    if args.remove_dma_guard:
        guard = poll.index("    if !runtime.controller.dma_granted")
        charge = poll.index("    runtime.successors.charge(now);", guard)
        poll = poll[:guard] + poll[charge:]
    scratch = (ROOT / "src/xhci_scratch.rs").read_text()
    budget = scratch[scratch.index("pub const DMA_SETS:"):scratch.index("/// Pages in a set's pool:")]
    source = (
        (ROOT / "scripts/fixtures/xhci-recovery-clock.rs").read_text()
        .replace("@SRC@", str(ROOT / "src"))
        .replace("        // DISPATCH", pump[dispatch:dispatch_end])
        .replace("    // THROTTLE", throttle)
        .replace("            // POWER_WAIT", recovery[start:end])
        .replace("    // CLOCK_STALL", clock)
        .replace("@RESTART_BUDGET@", str(ROOT / "abi/src/restart_budget.rs"))
        .replace("    // DMA_BUDGET_TYPE", "use std::sync::atomic::{AtomicUsize, Ordering};\n" + budget)
        .replace("    // POLL_SUCCESSOR", poll)
    )
    with tempfile.TemporaryDirectory(prefix="xhci-recovery-clock-") as work:
        fixture = Path(work) / "fixture.rs"
        binary = Path(work) / "fixture"
        fixture.write_text(source)
        subprocess.run(["rustc", "--edition=2024", "--test", fixture, "-o", binary], check=True)
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
