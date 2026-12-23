#!/usr/bin/env python3
"""Run init's actual broker teardown with a failed kill and reap."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    broker = (ROOT / "user/src/init_broker.rs").read_text()
    start = broker.index("fn discard_requester(")
    end = broker.index("pub fn stats(", start)
    template = (ROOT / "scripts/fixtures/broker-reclaim.rs").read_text()
    with tempfile.TemporaryDirectory(prefix="broker-reclaim-") as work:
        source = Path(work) / "fixture.rs"
        binary = Path(work) / "fixture"
        source.write_text(template.replace("// RECLAIM", broker[start:end]))
        subprocess.run(
            ["rustc", "--edition=2024", "--test", source, "-o", binary],
            check=True,
        )
        subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    main()
