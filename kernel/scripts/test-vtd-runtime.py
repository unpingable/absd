#!/usr/bin/env python3
"""Exercise actual VT-d runtime UART/poll helpers without MMIO or a guest."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent

# Test-only code compiled next to unchanged extracted production definitions.
TSC_EXPIRY_TEST = r"""
#[test]
fn zero_cycle_budget_expires_after_first_unsuccessful_poll() {
    let mut calls = 0;
    assert_eq!(
        wait_bound(1_000_000, 0, || { calls += 1; false }),
        Err("bounded-wait")
    );
    assert_eq!(calls, 1);
}
"""
TSC_EXPIRY_BRANCH = "        if tsc().wrapping_sub(start) >= cycles {\n            break;\n        }\n"


def extract(source, start, end):
    if source.count(start) != 1 or source.count(end) != 1:
        raise SystemExit(f"expected unique runtime helper boundaries: {start!r}, {end!r}")
    first, last = source.index(start), source.index(end)
    if first >= last:
        raise SystemExit("runtime helper boundaries out of order")
    return source[first:last]


def main():
    source = (ROOT / "src/vtd_hw.rs").read_text()
    # Compile these exact production definitions and their adjacent tests.
    # Future dependencies fail compilation rather than selecting substitute code.
    body = "\n".join((
        extract(source, "fn tsc()", "\nfn fence()"),
        extract(source, "fn wait_bound(", "\nfn word("),
        extract(source, "mod uart_ack {", "\nfn barrier("),
    ))
    compiler = os.environ.get("RUSTC", "rustc")
    subprocess.run([compiler, "--version"], check=True)
    print("production-helper-sha256=" + hashlib.sha256(body.encode()).hexdigest(), flush=True)
    with tempfile.TemporaryDirectory(prefix="absd-vtd-runtime-") as scratch:
        rust = Path(scratch) / "runtime_helpers.rs"
        binary = Path(scratch) / "runtime_helpers"
        rust.write_text(body + TSC_EXPIRY_TEST)
        subprocess.run([compiler, "--edition=2024", "--test", str(rust), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True, timeout=30)
        if body.count(TSC_EXPIRY_BRANCH) != 1:
            raise SystemExit("expected exactly one production TSC expiry branch")
        mutant = body.replace(TSC_EXPIRY_BRANCH, "", 1) + TSC_EXPIRY_TEST
        print("tsc-removal-mutant-sha256=" + hashlib.sha256(mutant.encode()).hexdigest(), flush=True)
        rust.write_text(mutant)
        subprocess.run([compiler, "--edition=2024", "--test", str(rust), "-o", str(binary)], check=True)
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        failed = [line for line in result.stdout.splitlines()
                  if line.startswith("test ") and line.endswith(" ... FAILED")]
        expected = ["test zero_cycle_budget_expires_after_first_unsuccessful_poll ... FAILED"]
        if result.returncode != 101 or failed != expected:
            raise SystemExit("TSC branch removal did not fail only the expiry control as expected\n"
                             + result.stdout + result.stderr)
        print(f"EXPECTED RED: TSC-removal mutant exit={result.returncode}")
        print(result.stdout, end="")
        print(result.stderr, end="")
    print("PASS VT-d runtime host helpers and TSC-removal negative control (no MMIO/hardware claim)")


if __name__ == "__main__":
    main()
