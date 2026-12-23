#!/usr/bin/env python3
"""Exercise the actual MWM cleanup when reporting or a child wait fails."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    def user_source(name):
        return (ROOT / "user/src" / name).read_text()

    session = user_source("mwm_session_guest.rs")
    first = session.index("        let mut cleanup = Ok(());")
    cleanup = session[first:session.index("        scenario?;", first)]
    gen1 = user_source("mwm_coordinator_g1.rs")
    abort = gen1[gen1.index("fn abort("):gen1.index("fn census(")]
    call = ("abort(Console, Some(Child(11)), Some(Pipe(21)))"
            if "console: Console" in abort else "abort(Child(11), Pipe(21))")
    fixture = (ROOT / "scripts/fixtures/mwm-retirement-follow-through.rs").read_text()
    pending = ROOT / "user/src/mwm_pending_stop.rs"
    pending_source = pending.read_text() if pending.is_file() else ""
    source = (fixture.replace("todo!() // CLEANUP", cleanup + "\ncleanup")
              .replace("// ABORT", abort).replace("todo!(); // CALL", f"let _ = {call};")
              .replace("// PENDING", pending_source))
    with tempfile.TemporaryDirectory(prefix="mwm-retirement-follow-through-") as work:
        binary = Path(work) / "fixture"
        rust = binary.with_suffix(".rs")
        rust.write_text(source)
        subprocess.run(["rustc", "--edition=2024", "--test", rust, "-o", binary], check=True)
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
