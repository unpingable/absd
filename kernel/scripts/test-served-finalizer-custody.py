#!/usr/bin/env python3
"""Exercise the finalizer and the served shutdown decision with a scripted wait."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    init = (ROOT / "user/src/bin/init.rs").read_text()
    program = (ROOT / "abi/src/program.rs").read_text()
    policy = program[program.index("#[derive", program.index("/// Why a served boot")):
                     program.index("/// What init does with a post-ready failure")]
    end = init[init.index("    if stream_failed {", init.index("fn end_served(")):
               init.index("/// Init's one private inspection")]
    boundary = end.index("\n}\n")
    body, helpers = end[:boundary], end[boundary+3:]
    # Extract the shutdown call chain, independent of adjacent rescue UI code.
    def function(name):
        start = init.index(f"\nfn {name}(") + 1
        return init[start:init.index("\n}\n", start) + 3]

    finalizer = "".join(function(name) for name in
                        ("finalize_file_server", "run_private_fsd", "private_child"))
    capture_owner = init[init.index("struct CapturedPipe("):
                         init.index("fn service_outcome(")]
    fixture = (ROOT / "scripts/fixtures/served-finalizer-custody.rs").read_text()
    source = (fixture.replace("// POLICY", policy)
              .replace("todo!() // END", body)
              .replace("// FINALIZER", helpers + capture_owner + finalizer))
    with tempfile.TemporaryDirectory(prefix="served-finalizer-custody-") as work:
        binary = Path(work) / "fixture"
        rust = binary.with_suffix(".rs")
        rust.write_text(source)
        subprocess.run(["rustc", "--edition=2024", "--test", rust, "-o", binary], check=True)
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
