#!/usr/bin/env python3
"""Run the real served file-server wait while unrelated children keep exiting."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    init = (ROOT / "user/src/bin/init.rs").read_text()
    start = init.index("    let (server_status, server_failure) =", init.index("fn end_served("))
    end = init.index("    let logs = finish_fsd_logs(", start)
    wait = init[init.index("fn remaining_wait("):init.index("/// The end of a served boot.")]
    anchor = init[init.index("static mut FSD_STOP_DEADLINE:"):init.index("/// Retain the worker")]
    template = (ROOT / "scripts/fixtures/served-stop-deadline.rs").read_text()
    with tempfile.TemporaryDirectory(prefix="served-stop-deadline-") as work:
        source = Path(work) / "fixture.rs"
        binary = Path(work) / "fixture"
        source.write_text(template.replace("    // WAIT", init[start:end]) + wait + anchor)
        subprocess.run(
            ["rustc", "--edition=2024", "--test", source, "-o", binary],
            check=True,
        )
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
