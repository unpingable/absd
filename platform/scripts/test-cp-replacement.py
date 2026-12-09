#!/usr/bin/env python3
"""Compile and exercise the actual cp file-copy path on the host."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="absd-cp-replacement-") as work:
    binary = Path(work) / "cp-test"
    subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--test",
                    str(ROOT / "src/bin/cp.rs"), "-o", str(binary)], check=True)
    subprocess.run([str(binary), "--nocapture"], check=True)

    command = Path(work) / "cp"
    subprocess.run(["rustc", "+1.95.0", "--edition", "2024",
                    str(ROOT / "src/bin/cp.rs"), "-o", str(command)], check=True)
    source = Path(work) / "source"
    source.mkdir()
    (source / "file").write_bytes(b"content\n")
    for flag in ("-R", "-r"):
        destination = Path(work) / flag
        subprocess.run([command, flag, source, destination], check=True)
        assert (destination / "file").read_bytes() == b"content\n"
