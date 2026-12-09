#!/usr/bin/env python3
"""Exercise ABSD's actual patch-derived split_paths implementation on the host."""
import argparse
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    patch = (ROOT / "patches/rust-1.95.0-absd-std.patch").read_text()
    section = patch.split("+++ b/library/std/src/sys/pal/absd/os.rs\n", 1)[1]
    section = section.split("\ndiff --git ", 1)[0]
    source = "\n".join(line[1:] for line in section.splitlines() if line.startswith("+"))
    items = source[source.index("pub struct SplitPaths"):source.index("pub fn current_exe")]
    items += source[source.index("pub fn temp_dir()"):source.index("pub fn home_dir()")]
    proof = work / "proof.rs"
    proof.write_text(
        "#![feature(never_type)]\n#![allow(unused_imports)]\n"
        "pub use std::{env, error, ffi, fmt, marker, path, slice};\n"
        "use ffi::{OsStr, OsString}; use marker::PhantomData; use path::PathBuf;\n"
        + items + "\n" + (ROOT / "tests/std_paths.rs").read_text()
    )
    env = dict(os.environ, RUSTC_BOOTSTRAP="1")
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", str(proof),
                    "-o", str(work / "proof")], env=env, check=True)
    for value in (None, "/tmp/session-17", "", "relative-scratch"):
        test_env = dict(os.environ, ABSD_EXPECT_TEMP="/tmp" if value is None else value)
        if value is None:
            test_env.pop("TMPDIR", None)
        else:
            test_env["TMPDIR"] = value
        print(f"TMPDIR case: {value!r}", flush=True)
        subprocess.run([str(work / "proof"), "--nocapture"], env=test_env, check=True, timeout=15)


if __name__ == "__main__":
    main()
