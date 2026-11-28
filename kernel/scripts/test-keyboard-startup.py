#!/usr/bin/env python3
"""Actual kernel user codec with the shared foreground startup vector."""
from pathlib import Path
import subprocess
import tempfile
ROOT = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="absd-keyboard-startup-") as temporary:
    binary = Path(temporary) / "test"
    subprocess.run(["rustc", "--edition=2024", "--test", "-Adead_code",
                    str(ROOT / "scripts/fixtures/keyboard-startup.rs"), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
