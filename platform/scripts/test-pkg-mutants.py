#!/usr/bin/env python3
"""Build and run the host-side deliberate package mutants M2 and M3."""
import argparse
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(argv, cwd, log, env=None):
    with log.open("a") as stream:
        return subprocess.run(argv, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT, text=True).returncode


def source_copy(destination):
    destination.mkdir()
    archive = destination / "source.tar"
    with archive.open("wb") as stream:
        subprocess.run(["git", "archive", "HEAD"], cwd=ROOT, stdout=stream, check=True)
    shutil.unpack_archive(archive, destination / "source")
    archive.unlink()
    source = destination / "source"
    (source / "target").mkdir()
    shutil.copytree(ROOT / "target/absd-utils-source", source / "target/absd-utils-source")
    return source


def replace_once(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise RuntimeError(f"mutant anchor is not unique in {path}: {old[:60]!r}")
    path.write_text(text.replace(old, new, 1))


def m2(source):
    path = source / "src/pkg_store.rs"
    replace_once(path,
        'RunDisposition::Running => return Err(invalid("running: artifact has a live run reference")),',
        'RunDisposition::Running => {},')
    replace_once(path,
        'RunDisposition::PendingStart => pending_start = true,',
        'RunDisposition::PendingStart => {},')


def m3(source):
    path = source / "src/pkg_archive.rs"
    replace_once(path, 'fn package_path(path: &str) -> bool {\n    let mut parts = path.split(\'/\');',
                 'fn package_path(path: &str) -> bool {\n    if path == "root/../outside" { return true; }\n    let mut parts = path.split(\'/\');')
    replace_once(path, "if header[156] != b'0' && header[156] != 0 {",
                 "if header[156] != b'0' && header[156] != 0 && header[156] != 2 {")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, help="explicit fresh evidence directory")
    parser.add_argument("pkg", type=Path, nargs="?")
    args = parser.parse_args()
    if args.work is None:
        host_target = ROOT / ".host-target"
        host_target.mkdir(exist_ok=True)
        args.work = Path(tempfile.mkdtemp(prefix="pkg-mutants-host.", dir=host_target))
    else:
        try:
            args.work.mkdir(parents=True)
        except FileExistsError:
            raise SystemExit("mutant work directory must be fresh") from None
    print(f"PACKAGE HOST MUTANTS EVIDENCE {args.work}", flush=True)
    pkg = args.pkg
    if pkg is None:
        build_host_pkg = runpy.run_path(str(ROOT / "scripts/test-pkg.py"))["build_host_pkg"]
        pkg = build_host_pkg(args.work / "production-target")
    failures = []
    cases = [
        ("M2", m2, ["PackageTest.test_live_running_record_refuses_removal_until_clean_exit",
                    "PackageTest.test_pending_start_and_unknown_references_fail_closed"]),
        ("M3", m3, ["PackageTest.test_hostile_archives_refuse_with_zero_store_mutation"]),
    ]
    for name, mutate, tests in cases:
        case = args.work / name
        source = source_copy(case)
        mutate(source)
        log = case / "build-and-test.log"
        env = dict(os.environ, CARGO_HOME=os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")),
                   CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="2")
        binary = case / "target/x86_64-unknown-linux-gnu/debug/pkg"
        build = run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--bin", "pkg",
                     "--target", "x86_64-unknown-linux-gnu", "--target-dir", case / "target"], source, log, env)
        if build != 0:
            failures.append(f"{name}: INVALID build")
            continue
        mutant = run([sys.executable, "-B", "-I", source / "scripts/test-pkg.py", binary, *tests], source, log)
        if mutant == 0:
            failures.append(f"{name}: SURVIVED (oracle passed)")
        production = run([sys.executable, "-B", "-I", ROOT / "scripts/test-pkg.py", pkg.resolve(), *tests], ROOT, log)
        if production != 0:
            failures.append(f"{name}: unmutated control failed")
        print(f"{name}: " + ("FAIL-BEFORE/PASS-AFTER" if not any(item.startswith(name) for item in failures) else "FAIL"), flush=True)
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("PACKAGE HOST MUTANTS OK M2 M3")
    return 0


if __name__ == "__main__":
    sys.exit(main())
