#!/usr/bin/env python3
"""Exercise the external worker abort's exact wait, I/O release and pending report."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    init = (ROOT / "user/src/bin/init.rs").read_text()
    abort = init[init.index("fn external_abort_outcome("):init.index("fn live_input_refused(")]
    if "fn abort_cycles(" in init:
        first = init.index("const EXTERNAL_ABORT_TSC_BOUND:")
        end = init.index("fn abort_cycles(", first)
        abort = init[first:end] + "fn abort_cycles() -> u64 { TSC.get() }\n" + abort
    guard = init[init.index("struct CapturedPipe("):init.index("fn service_outcome(")]
    call = ("external_abort_outcome((), child, input, true, output, stderr, known)"
            if "console: Console" in abort else
            "external_abort_outcome(child, input, true, output)")
    if "-> Outcome {" in abort:
        call = f"Some({call})"
    fixture = (ROOT / "scripts/fixtures/external-abort-custody.rs").read_text()
    source = fixture.replace("// ABORT", abort + guard).replace("todo!() // CALL", call)
    with tempfile.TemporaryDirectory(prefix="external-abort-custody-") as work:
        binary = Path(work) / "fixture"
        rust = binary.with_suffix(".rs")
        rust.write_text(source)
        subprocess.run(["rustc", "--edition=2024", "--test", rust, "-o", binary], check=True)
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
