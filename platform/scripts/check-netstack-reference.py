#!/usr/bin/env python3
"""Optional host comparison of the working engine against the frozen #156 control.

The engine, tests and support paths use the working tree. The control's API,
manifest, lock and patches are historical. No production stage uses this script.
"""
import argparse
from contextlib import contextmanager
import shutil
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CONTROL = "f0ef0eaf1af0ef832bf71134e77e68d45247ad3a"


@contextmanager
def reference_suite(target):
    with tempfile.TemporaryDirectory(prefix="absd-reference-") as scratch:
        work = Path(scratch)
        archive = work / "inputs.tar"
        subprocess.run([
            "git", "--no-replace-objects", "-C", str(ROOT), "archive", "--format=tar",
            "--output", str(archive), CONTROL, "Cargo.toml", "Cargo.lock", "net",
            "netstack/Cargo.toml", "scripts/stage-smoltcp.sh",
            "patches/smoltcp-0.14-absd-tcp-isn.patch",
            "patches/smoltcp-0.14-absd-ipv4.patch",
        ], check=True)
        subprocess.run(["tar", "-xf", str(archive)], cwd=work, check=True)
        (work / "target").mkdir()
        for name in ("runtime", "broker", "fs", "fsd", "sqlite", "release", "sftp",
                     "vendor", "target/absd-utils-source", "src", "fixtures"):
            (work / name).symlink_to(ROOT / name, target_is_directory=True)
        shutil.copytree(ROOT / "netstack/src", work / "netstack/src")
        subprocess.run(["sh", "scripts/stage-smoltcp.sh"], cwd=work, check=True)
        env = os.environ.copy()
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        env["RUSTFLAGS"] = "--cfg absd_reference_tests --check-cfg=cfg(absd_reference_tests)"
        print(f"Current netstack against historical absd-net {CONTROL}", flush=True)
        command = [
            "cargo", "+1.95.0", "test", "--offline", "--locked", "--release", "--lib",
            "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(target or work / "build"),
            "-p", "absd-netstack",
            "--", "--format", "pretty",
        ]
        yield work, command, env


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    args = parser.parse_args()
    target = args.target_dir.resolve() if args.target_dir else None
    with reference_suite(target) as (work, command, env):
        result = subprocess.run(command, cwd=work, env=env, stdout=subprocess.PIPE, text=True)
        print(result.stdout, end="")
        if result.returncode:
            return result.returncode
        # A passing native-only run cannot establish a differential result.
        for case in ("contract::session_replies_identical_on_both_engines",
                     "contract6::ipv6_session_replies_identical_on_both_engines",
                     "tcp_diff::engines_agree_on_required_outcomes"):
            if f"test tests::{case} ... ok" not in result.stdout.splitlines():
                raise SystemExit(f"Missing comparison witness: {case}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
