#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent
UTILS_COMMIT = "ed288eefc9d7322f4ff7c1aaf19b5a779a9e9542"
UTILS_TREE = "044f72892095f4907c50a809213b0b0bab2a4f12"
source = subprocess.check_output([
    "/bin/sh", "-ec", "root=$1; . \"$2\"; absd_source UTILS",
    "sh", str(ROOT), str(ROOT / "scripts/inputs.sh"),
], text=True).strip()
staged = ROOT / "target/absd-utils-source"
shutil.rmtree(staged, ignore_errors=True)
staged.mkdir(parents=True)
subprocess.run([
    "/bin/sh", "-ec", ". \"$1\"; absd_stage_input Utils \"$2\" \"$3\" \"$4\" \"$5\"",
    "sh", str(ROOT / "scripts/inputs.sh"), source, UTILS_COMMIT, UTILS_TREE, str(staged),
], check=True)
env = {key: value for key, value in os.environ.items() if key != "RUSTFLAGS"}
env["RUSTC_BOOTSTRAP"] = "1"
subprocess.run([
    "cargo", "+1.95.0", "test", "--manifest-path", str(ROOT / "tests/Cargo.toml"),
    "--test", "owe", "--offline", "--release", "--target", "x86_64-unknown-linux-gnu",
    "--target-dir", str(ROOT / ".host-target"),
], cwd=ROOT, check=True, env=env)
