#!/usr/bin/env python3
"""Run the Linux personality device and DSP tests in a locked host fixture."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import absd_inputs


def main():
    kernel = absd_inputs.source("KERNEL")
    if kernel is None:
        sys.exit("Linux personality host tests require the paired kernel checkout")

    with tempfile.TemporaryDirectory(prefix="absd-linux-personality-host.") as temporary:
        work = Path(temporary)
        stage = work / "stage"
        subprocess.run(["sh", str(HERE / "build-linux-personality.sh"), "--stage-only",
                        str(kernel), str(stage)], check=True)

        app = stage / "app"
        # The native main links ABSD's _start, which conflicts with the host
        # CRT. The tests live in these production modules and use host doubles
        # for child memory and playback.
        (app / "main.rs").write_text("#![allow(dead_code)]\nmod devices;\nmod dsp;\n")
        env = dict(os.environ)
        env.pop("RUSTFLAGS", None)
        subprocess.run(["cargo", "+1.95.0", "test", "--release", "--offline", "--locked",
                        "-p", "linux-personality", "--target", "x86_64-unknown-linux-gnu",
                        "--target-dir", str(work / "target")], cwd=app, env=env, check=True)


if __name__ == "__main__":
    main()
