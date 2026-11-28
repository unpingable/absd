#!/usr/bin/env python3
"""Keep check-native-tls-ipv6-host.py's binary inventory equal to tls/Cargo.toml.

The helper refuses to run when the manifest's [[bin]] set differs from its BINS
("TLS binary inventory changed; review this helper"). That guard is right, but
it only fires when someone runs the helper by hand, so a fifth binary
(https_document) left it refusing unnoticed. This check fails at check-all time
instead. It also runs the helper's real guard in a scratch tree, both ways, and
requires the helper to stage the utils input runtime now compiles.

Usage: test-native-tls-check-inventory.py [--mutants]
--mutants applies each named defect to a copy of the helper and requires the
test it is pinned to to fail, then requires the unmodified copy to pass.
"""
import ast
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "scripts/check-native-tls-ipv6-host.py"
MANIFEST = ROOT / "tls/Cargo.toml"
GUARD = "TLS binary inventory changed; review this helper"
NEXT = "stage the established ABSD standard-library source first"
# The helper under test; --mutants points this at a modified copy.
SOURCE = {"text": None}


def helper_text():
    return SOURCE["text"] if SOURCE["text"] is not None else HELPER.read_text()


def helper_bins(text):
    """The literal BINS set, read without importing or running the helper."""
    for node in ast.parse(text).body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "BINS"):
            return set(ast.literal_eval(node.value))
    raise LookupError("helper has no literal BINS assignment")


def manifest_bins(text):
    return {entry["name"] for entry in tomllib.loads(text).get("bin", [])}


def run_guard(manifest_text):
    """Run the helper's real argument checks in a scratch tree; return (code, stderr)."""
    with tempfile.TemporaryDirectory(prefix="absd-tls-inventory-") as temporary:
        tree = Path(temporary) / "tree"
        (tree / "scripts").mkdir(parents=True)
        (tree / "tls").mkdir()
        (tree / "scripts/check-native-tls-ipv6-host.py").write_text(helper_text())
        shutil.copy(ROOT / "scripts/staged_std.py", tree / "scripts/staged_std.py")
        (tree / "tls/Cargo.toml").write_text(manifest_text)
        cargo = Path(temporary) / "cargo"
        cargo.mkdir()
        # No .staged-sysroot exists, so a passing inventory stops at the next refusal.
        result = subprocess.run(
            [sys.executable, "-B", "-I", str(tree / "scripts/check-native-tls-ipv6-host.py"),
             "--stage", str(Path(temporary) / "stage"), "--cargo-home", str(cargo),
             "--work", str(Path(temporary) / "work")],
            capture_output=True, text=True, timeout=60)
        return result.returncode, result.stderr


def manifest_with(names):
    return "[package]\nname = \"x\"\nversion = \"0.1.0\"\n\n" + "".join(
        f"[[bin]]\nname = \"{name}\"\npath = \"src/bin/{name}.rs\"\n\n" for name in sorted(names))


class Inventory(unittest.TestCase):
    def test_bins_match_manifest(self):
        self.assertEqual(helper_bins(helper_text()), manifest_bins(MANIFEST.read_text()),
                         "update BINS in check-native-tls-ipv6-host.py (and review it) to match tls/Cargo.toml")

    def test_guard_refuses_drift(self):
        names = manifest_bins(MANIFEST.read_text()) | {"added_binary"}
        code, stderr = run_guard(manifest_with(names))
        self.assertEqual(code, 2, stderr)
        self.assertIn(GUARD, stderr)

    def test_guard_accepts_real_manifest(self):
        code, stderr = run_guard(MANIFEST.read_text())
        self.assertNotIn(GUARD, stderr)
        self.assertIn(NEXT, stderr)

    def test_stages_utils_before_check(self):
        # runtime includes absd-utils sources; without staging, every check fails reading authpath.rs.
        tree = ast.parse(helper_text())
        utils = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "utils_command" for t in node.targets)]
        self.assertTrue(utils and "scripts/stage-utils.sh" in ast.unparse(utils[0].value), "helper must stage utils")
        stage = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "stage_result" for t in node.targets)]
        self.assertTrue(stage and isinstance(stage[0].value, ast.IfExp)
                        and ast.unparse(stage[0].value.test) == "utils_result.returncode == 0",
                        "ring staging and the check must run only after utils staging succeeded")


MUTANTS = {
    # name: (defect applied to the helper source, the test that must fail)
    "drop-https-document": (lambda s: s.replace('"https_document", ', "", 1), "test_bins_match_manifest"),
    "guard-removed": (lambda s: s.replace('parser.error("TLS binary inventory changed; review this helper")', "pass", 1),
                      "test_guard_refuses_drift"),
    "utils-unchecked": (lambda s: s.replace("if utils_result.returncode == 0 else", "if True else", 1),
                        "test_stages_utils_before_check"),
    "utils-not-staged": (lambda s: s.replace('"scripts/stage-utils.sh"', '"scripts/stage-library.sh"', 1),
                         "test_stages_utils_before_check"),
    "guard-always": (lambda s: s.replace("!= BINS:", "!= BINS or True:", 1), "test_guard_accepts_real_manifest"),
}


def run_tests(names=None):
    loader = unittest.TestLoader()
    suite = (unittest.TestSuite(loader.loadTestsFromName(f"Inventory.{n}", sys.modules[__name__]) for n in names)
             if names else loader.loadTestsFromTestCase(Inventory))
    return unittest.TextTestRunner(stream=open(os.devnull, "w"), verbosity=0).run(suite)


def mutants():
    original = HELPER.read_text()
    failures = 0
    for name, (mutate, pinned) in MUTANTS.items():
        mutated = mutate(original)
        if mutated == original:
            print(f"MUTANT {name}: ERROR (defect did not apply)")
            failures += 1
            continue
        SOURCE["text"] = mutated
        try:
            result = run_tests([pinned])
            killed = not result.wasSuccessful()
        except Exception as error:  # A crash is not a kill.
            print(f"MUTANT {name}: ERROR ({error!r})")
            failures += 1
            continue
        finally:
            SOURCE["text"] = None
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
