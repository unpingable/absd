#!/usr/bin/env python3
"""Exercise the actual AMD-Vi self-check with a stalled EDU command."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    driver = (ROOT / "src/amdvi_hw.rs").read_text()
    start = driver.index("    let fill =", driver.index("pub fn enforce_test("))
    end = driver.index("    let target = session.device(0).target;", start)
    lifetime = driver.index("fn lifetime_check(")
    lifetime_start = driver.index("        fence();", lifetime)
    lifetime_end = driver.index("\n    }\n    let _ = writeln!(", lifetime_start)
    template = (ROOT / "scripts/fixtures/amdvi-edu-timeout.rs").read_text()
    with tempfile.TemporaryDirectory(prefix="amdvi-edu-timeout-") as work:
        source = Path(work) / "fixture.rs"
        binary = Path(work) / "fixture"
        source.write_text(
            template.replace("    // SELFCHECK", driver[start:end])
            .replace("    // LIFETIME", driver[lifetime_start:lifetime_end])
        )
        subprocess.run(
            ["rustc", "--edition=2024", "--test", source, "-o", binary],
            check=True,
        )
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
