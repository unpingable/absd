#!/usr/bin/env python3
"""Make the next staged-std drift loud: one pin, checked against stage-library.sh and a fresh recomputation.

The native TLS/QUIC fixture tools pinned the c354 std (2251 files) inline, three times. The std patch moved on,
stage-library.sh was re-pinned, and every fixture tool refused, unnoticed, until someone ran one by hand. They
now share scripts/staged_std.py. This test fails with "re-pin needed: <old> -> <new>" when that pin differs
from stage-library.sh's literal or from the identity a fresh staging of the toolchain library and
patches/rust-1.95.0-absd-std.patch produces. It also requires all three tools to use only the shared pin, and
to take the shared worktree ring lock before staging.

Usage: test-staged-std-pin.py [--mutants]
The recomputation needs the Rust 1.95.0 toolchain's rust-src (ABSD_RUST_TOOLCHAIN, as stage-library.sh); a
missing toolchain is a failure, not a skip.
"""
import ast
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parent.parent
SHARED = "scripts/staged_std.py"
STAGE_LIBRARY = "scripts/stage-library.sh"
TOOLS = ["scripts/check-native-tls-ipv6-host.py", "scripts/build-native-tls-fixture.py",
         "scripts/build-native-quic-fixture.py"]
C354 = "c35493ccdf6cb87a81767902413ad4487caa1bff401d5ccecb1cce9e7a18760c"
OVERRIDES = {}  # path -> mutated text, for --mutants
_RECOMPUTED = {}


def read(path):
    return OVERRIDES.get(path, (ROOT / path).read_text())


def shared_module():
    module = types.ModuleType("staged_std")
    exec(compile(read(SHARED), SHARED, "exec"), module.__dict__)
    return module


def describe(value):
    return f"{value['sha256']} ({value['files']} files, {value['bytes']} bytes)"


def stage_library_pin():
    text = read(STAGE_LIBRARY)
    found = {
        "sha256": re.search(r'test "\$staged_hash" = \\\n\s*([0-9a-f]{64})', text),
        "files": re.search(r'test "\$staged_files" -eq (\d+)', text),
        "bytes": re.search(r'test "\$staged_bytes" -eq (\d+)', text),
    }
    missing = [key for key, match in found.items() if match is None]
    if missing:
        raise AssertionError(f"{STAGE_LIBRARY} no longer states its staged identity ({missing}); update this test")
    return {"sha256": found["sha256"].group(1), "files": int(found["files"].group(1)), "bytes": int(found["bytes"].group(1))}


def recomputed():
    """Stage the library exactly as stage-library.sh does, in a scratch directory, and compute its identity."""
    if "value" in _RECOMPUTED:
        return _RECOMPUTED["value"]
    toolchain = Path(os.environ.get("ABSD_RUST_TOOLCHAIN") or
                     Path.home() / ".rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu")
    source = toolchain / "lib/rustlib/src/rust/library"
    if not (source / "std/src/lib.rs").is_file():
        raise AssertionError(f"Rust 1.95.0 rust-src missing at {source}; set ABSD_RUST_TOOLCHAIN")
    with tempfile.TemporaryDirectory(prefix="absd-std-pin-") as temporary:
        rust = Path(temporary) / "rust"
        rust.mkdir()
        shutil.copytree(source, rust / "library", symlinks=True)
        shutil.copytree(ROOT / "vendor/rustc-literal-escaper", rust / "library/rustc-literal-escaper", symlinks=True)
        env = {**os.environ, "GIT_CEILING_DIRECTORIES": temporary}
        patch = str(ROOT / "patches/rust-1.95.0-absd-std.patch")
        for args in (["--check"], [], ["--reverse", "--check"]):
            subprocess.run(["git", "apply", *args, patch], cwd=rust, env=env, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        shutil.copyfile(ROOT / "pins/library.Cargo.lock", rust / "library/Cargo.lock")
        _RECOMPUTED["value"] = shared_module().identity(rust / "library")
    return _RECOMPUTED["value"]


class StagedStdPin(unittest.TestCase):
    def test_pin_matches_stage_library(self):
        pinned, stage = shared_module().PINNED, stage_library_pin()
        self.assertEqual(pinned, stage, f"re-pin needed: {describe(pinned)} -> {describe(stage)} "
                                        f"({SHARED} PINNED must equal {STAGE_LIBRARY}'s checked identity)")

    def test_pin_matches_recomputed(self):
        pinned, fresh = shared_module().PINNED, recomputed()
        self.assertEqual(pinned, fresh, f"re-pin needed: {describe(pinned)} -> {describe(fresh)} "
                                        f"(fresh staging of the toolchain library and the std patch)")

    def test_tools_use_shared_pin(self):
        for path in TOOLS:
            text = read(path)
            with self.subTest(tool=path):
                self.assertIn('spec_from_file_location("staged_std", ROOT / "scripts/staged_std.py")', text)
                self.assertIn("staged_std.require_pinned(library)", text)
                literals = {node.value for node in ast.walk(ast.parse(text))
                            if isinstance(node, ast.Constant) and isinstance(node.value, str)}
                for identity in (C354, shared_module().PINNED["sha256"]):
                    self.assertNotIn(identity, literals, f"{path} pins a std identity of its own; use {SHARED}")

    def test_tools_lock_before_staging(self):
        marks = {TOOLS[0]: 'stage_command = ["python3", str(ROOT / "scripts/stage-native-tls-fixture.py")',
                 TOOLS[1]: 'subprocess.run(["python3", str(ROOT / "scripts/stage-native-tls-fixture.py")',
                 TOOLS[2]: 'subprocess.run(["python3", str(ROOT / "scripts/stage-native-tls-fixture.py")'}
        for path, staging in marks.items():
            text = read(path)
            with self.subTest(tool=path):
                lock = text.find("ring_lock = staged_std.hold_ring_lock(ROOT)")
                stage = text.find(staging)
                self.assertGreaterEqual(stage, 0, f"{path}: staging call not found; update this test")
                self.assertTrue(0 <= lock < stage, f"{path} must take the worktree ring lock before staging the ring")

    def test_lock_refuses_while_held_then_acquires(self):
        module = shared_module()
        with tempfile.TemporaryDirectory(prefix="absd-ring-lock-") as root:
            lock = Path(root) / module.RING_LOCK
            lock.parent.mkdir(parents=True)
            holder = subprocess.Popen(
                [sys.executable, "-I", "-c",
                 "import fcntl,sys,time; f=open(sys.argv[1],'a'); fcntl.flock(f, fcntl.LOCK_EX); "
                 "print('held', flush=True); time.sleep(30)", str(lock)],
                stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(holder.stdout.readline().strip(), "held")
                with self.assertRaises(SystemExit) as refused:
                    module.hold_ring_lock(root, wait_s=1, interval_s=0.1)
                self.assertIn("nothing touched", str(refused.exception))
            finally:
                holder.kill()
                holder.wait()
            handle = module.hold_ring_lock(root, wait_s=5, interval_s=0.1)
            handle.close()

    def test_mismatch_names_both_identities(self):
        module = shared_module()
        with tempfile.TemporaryDirectory(prefix="absd-std-id-") as library:
            (Path(library) / "x").write_text("x")
            with self.assertRaises(module.Mismatch) as mismatch:
                module.require_pinned(library)
            self.assertIn(module.PINNED["sha256"], str(mismatch.exception))
            self.assertIn(module.identity(library)["sha256"], str(mismatch.exception))


MUTANTS = {
    # name: (path, defect, the test that must fail)
    "pin-stale": (SHARED, lambda s: s.replace('"files": 2252', '"files": 2251', 1), "test_pin_matches_recomputed"),
    "stage-library-moved": (STAGE_LIBRARY, lambda s: s.replace("-eq 45935602", "-eq 45935603", 1),
                            "test_pin_matches_stage_library"),
    "helper-own-literal": (TOOLS[0], lambda s: s.replace(
        'std_sha = staged_std.require_pinned(library)["sha256"]',
        'std_sha = "' + C354 + '"', 1), "test_tools_use_shared_pin"),
    "quic-own-literal": (TOOLS[2], lambda s: s.replace(
        'spec_from_file_location("staged_std", ROOT / "scripts/staged_std.py")',
        'spec_from_file_location("staged_std", ROOT / "scripts/other.py")', 1), "test_tools_use_shared_pin"),
    "tls-builder-no-lock": (TOOLS[1], lambda s: s.replace("    ring_lock = staged_std.hold_ring_lock(ROOT)", "    pass  #", 1),
                            "test_tools_lock_before_staging"),
    "helper-lock-after-staging": (TOOLS[0], lambda s: s.replace(
        "    ring_lock = staged_std.hold_ring_lock(ROOT)", "    ring_lock = None", 1).replace(
        "    records = []\n", "    records = []\n    ring_lock = staged_std.hold_ring_lock(ROOT)\n", 1),
        "test_tools_lock_before_staging"),
    "lock-noop": (SHARED, lambda s: s.replace(
        "fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)", "pass", 1),
        "test_lock_refuses_while_held_then_acquires"),
    "mismatch-silent": (SHARED, lambda s: s.replace("if found != PINNED:", "if False:", 1),
                        "test_mismatch_names_both_identities"),
}


def run_tests(names=None):
    loader = unittest.TestLoader()
    suite = (unittest.TestSuite(loader.loadTestsFromName(f"StagedStdPin.{n}", sys.modules[__name__]) for n in names)
             if names else loader.loadTestsFromTestCase(StagedStdPin))
    with open(os.devnull, "w") as sink:
        return unittest.TextTestRunner(stream=sink, verbosity=0).run(suite)


def mutants():
    failures = 0
    for name, (path, mutate, pinned) in MUTANTS.items():
        original = (ROOT / path).read_text()
        mutated = mutate(original)
        if mutated == original:
            print(f"MUTANT {name}: ERROR (defect did not apply)")
            failures += 1
            continue
        OVERRIDES[path] = mutated
        try:
            result = run_tests([pinned])
            killed = not result.wasSuccessful() and not result.errors
            crashed = bool(result.errors)
        except Exception as error:  # A crash is not a kill.
            print(f"MUTANT {name}: ERROR ({error!r})")
            failures += 1
            continue
        finally:
            OVERRIDES.pop(path, None)
        if crashed:
            print(f"MUTANT {name}: ERROR (test raised: {result.errors[0][1].strip().splitlines()[-1]})")
            failures += 1
            continue
        print(f"MUTANT {name}: {'RED (killed by ' + pinned + ')' if killed else 'SURVIVED'}")
        failures += not killed
    baseline = run_tests()
    print(f"BASELINE: {'GREEN' if baseline.wasSuccessful() else 'FAIL'}")
    return 0 if failures == 0 and baseline.wasSuccessful() else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--mutants"]:
        raise SystemExit(mutants())
    if sys.argv[1:]:
        raise SystemExit(__doc__)
    unittest.main(argv=[sys.argv[0]])
