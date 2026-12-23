#!/usr/bin/env python3
"""Every Cargo package with tests is run by the gate (absd-coord #187).

Enumerates the platform's Cargo packages that contain Rust tests and checks
that each is exercised by a `cargo test` step in scripts/check-all.sh or its
served host driver. For the SSH packages (ssh/ and below), also checks
scripts/run-ssh-matrix.sh.
A package tested some other way, or deliberately not in the gate, is listed
in EXCLUDED with its reason. Fails naming every package that no step runs.

  test_cargo_test_inventory.py [--root DIR]
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]

# Trees that are not platform packages: imported upstream code and
# build/stage output.
SKIPPED_TREES = ("vendor/", "pins/", "target/")

# Packages with tests that check-all does not run with a direct `cargo test`
# step. `via` is text that must appear in check-all.sh (the step that tests
# them some other way), or None when they are deliberately outside the gate.
EXCLUDED = {
    "absd-std-probe": (
        "the root package builds for ABSD only; its host-testable sources are "
        "compiled into host fixture crates by check-all's scripts",
        "scripts/test-logs-jsonl.py"),
    "health-observation-host-tests": (
        "tests/ is a host fixture workspace driven by its scripts",
        "scripts/test-health-observation.py"),
    "absd-runtime": (
        "[lib] test = false (no_std); its test modules run through "
        "check-runtime-allocator.sh and test-foreground-runtime.py",
        "scripts/check-runtime-allocator.sh"),
    "absd-netstack": (
        "its `cargo test` step is scripts/check-netstack.sh, a script check-all "
        "calls so the step stays a simple command",
        "scripts/check-netstack.sh"),
    "linux-personality": (
        "the device and DSP tests use a disposable Cargo test entry without "
        "the native runtime's executable entry point",
        "scripts/test-linux-personality.py"),
    "absd-native-tls-fixture": (
        "opt-in TLS fixture workspace that needs the external ring stage; "
        "not in check-all at base either (pre-existing gap)", None),
    "absd-native-quic-fixture": (
        "opt-in QUIC fixture workspace that needs the external ring stage; "
        "not in check-all at base either (pre-existing gap)", None),
}

TEST_ATTR = re.compile(r"#\[(?:test|cfg\(test\))\]")


def tracked_files(root):
    if (root / ".git").exists():
        out = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
        return sorted(os.fsdecode(p) for p in out.split(b"\0") if p)
    files = []
    for directory, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d != "target" and not d.startswith((".git", ".staged", ".host-target"))]
        files += [(Path(directory) / n).relative_to(root).as_posix() for n in names]
    return sorted(files)


def packages(root):
    """{directory: package name} for every package with tests."""
    files = [f for f in tracked_files(root) if not f.startswith(SKIPPED_TREES)]
    names = {}
    for f in files:
        if Path(f).name == "Cargo.toml":
            package = tomllib.loads((root / f).read_text()).get("package")
            if package:
                names[Path(f).parent.as_posix()] = package["name"]
    with_tests = set()
    for f in files:
        if not f.endswith(".rs"):
            continue
        owner = Path(f).parent
        while owner.as_posix() not in names and owner.as_posix() != ".":
            owner = owner.parent
        if owner.as_posix() in names and TEST_ATTR.search((root / f).read_text(errors="replace")):
            with_tests.add(owner.as_posix())
    return {d: names[d] for d in with_tests}


def tested(root, script):
    """Package names a script runs with `cargo test`, read from its steps
    `(cd "$root/DIR" && ... cargo ... test ... [-p NAME]...)`."""
    text = (root / script).read_text().replace("\\\n", " ")
    covered = set()
    for line in text.splitlines():
        if line.lstrip().startswith("#") or not re.search(r"\bcargo\b.*\btest\b", line):
            continue
        place = re.search(r'cd "\$root/?([^"]*)"', line)
        if not place:
            continue
        directory = place.group(1) or "."
        selected = re.findall(r"(?:-p|--package)\s+([A-Za-z0-9_-]+)", line)
        if selected:
            covered.update(selected)
            continue
        manifest = tomllib.loads((root / directory / "Cargo.toml").read_text())
        if "package" in manifest:
            covered.add(manifest["package"]["name"])
        if "--bin" in line.split():
            continue
        # Default members of that workspace run too.
        for member in manifest.get("workspace", {}).get("default-members", []):
            member_manifest = root / directory / member / "Cargo.toml"
            covered.add(tomllib.loads(member_manifest.read_text())["package"]["name"])
    return covered


def problems(root):
    found = packages(root)
    check_all = (root / "scripts/check-all.sh").read_text()
    in_check_all = tested(root, "scripts/check-all.sh")
    if '"$root/scripts/check-served-host.sh"' in map(str.strip, check_all.splitlines()):
        in_check_all.update(tested(root, "scripts/check-served-host.sh"))
    in_matrix = tested(root, "scripts/run-ssh-matrix.sh")
    out = []
    for directory, name in sorted(found.items()):
        if name in EXCLUDED:
            reason, via = EXCLUDED[name]
            if via is not None and via not in check_all:
                out.append(f"{name} ({directory}) is excluded as tested by {via}, which check-all.sh no longer runs")
            continue
        if name not in in_check_all:
            out.append(f"{name} ({directory}) has tests that no `cargo test` step in scripts/check-all.sh or its host driver runs")
        if (directory == "ssh" or directory.startswith("ssh/")) and name not in in_matrix:
            out.append(f"{name} ({directory}) is an SSH package whose tests scripts/run-ssh-matrix.sh does not run")
    for name in sorted(set(EXCLUDED) - set(found.values())):
        out.append(f"EXCLUDED names {name}, which is not a package with tests; remove the entry")
    return out, found


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    root = parser.parse_args().root.resolve()
    out, found = problems(root)
    for line in out:
        print(f"CARGO TEST INVENTORY MISSING {line}", file=sys.stderr)
    if out:
        return 1
    print(f"CARGO TEST INVENTORY OK packages={len(found)} excluded={len(EXCLUDED)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
