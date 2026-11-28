#!/usr/bin/env python3
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import os

subprocess.run([
    "cargo", "+1.95.0", "test", "--manifest-path", str(ROOT / "tests/Cargo.toml"),
    "--test", "authpath_shell", "--offline", "--release",
    "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(ROOT / ".host-target"),
], cwd=ROOT, check=True, env={**{k: v for k, v in os.environ.items() if k != "RUSTFLAGS"}, "RUSTC_BOOTSTRAP": "1"})
