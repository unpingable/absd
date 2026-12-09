#!/usr/bin/env python3
"""scripts/mutant_verdict.py against real pytest reports and cargo test logs.

pytest cases run real pytest (python3 -I -m pytest) on tiny generated test files, so the junit shapes are
pytest's own: a collection error from a broken import must be INVALID, a fixture error INVALID, the expected
failure KILLED, another test's failure WRONG. cargo cases are logs in cargo's format: a compile error is
INVALID even when its source excerpt contains the expected test's text, and a named `... FAILED` with
`test result: FAILED` (and cargo's own `error: test failed` line) is KILLED.

Usage: test-mutant-verdict.py [--mutants]
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parent.parent
HELPER = "scripts/mutant_verdict.py"
STORAGE = "scripts/storage-fence-resume-mutants.sh"
OVERRIDE = {}


def verdict_module():
    module = types.ModuleType("mutant_verdict")
    exec(compile(OVERRIDE.get(HELPER, (ROOT / HELPER).read_text()), HELPER, "exec"), module.__dict__)
    return module


_REPORTS = {}


def pytest_report(name, files, select=()):
    """Run real pytest in a scratch dir; return (junit text, rc). Cached per name."""
    if name in _REPORTS:
        return _REPORTS[name]
    with tempfile.TemporaryDirectory(prefix="absd-verdict-") as temporary:
        base = Path(temporary)
        (base / "scripts").mkdir()
        for path, text in files.items():
            (base / path).write_text(text)
        junit = base / "report.xml"
        result = subprocess.run([sys.executable, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                                 f"--junitxml={junit}", *select], cwd=base, capture_output=True, text=True, timeout=120)
        _REPORTS[name] = (junit.read_text() if junit.exists() else "", result.returncode)
    return _REPORTS[name]


MODULE = "def double(x):\n    return 2 * x\n"
TESTS = ("import sys, pathlib\nsys.path.insert(0, str(pathlib.Path(__file__).parent))\nimport mod\n\n"
         "def test_double():\n    assert mod.double(2) == 4\n\n"
         "def test_other():\n    assert mod.double(0) == 0\n")

COMPILE_ERROR_LOG = """   Compiling absd-fsd v0.1.0 (/x/fsd)
error[E0308]: mismatched types
   --> src/write_guard.rs:88:35
    |
88  |         Err(Refusal::Unfenced(Previous::Failed))
    |             consumption_and_charge_boundaries NotReady
error: could not compile `absd-fsd` (lib test) due to 1 previous error
"""
FAILED_LOG = """   Compiling absd-fsd v0.1.0 (/x/fsd)
    Finished `release` profile [optimized] target(s) in 9.10s
     Running unittests src/lib.rs (target/release/deps/absd_fsd-1)

running 1 test
test write_guard::tests::consumption_and_charge_boundaries ... FAILED

failures:

---- write_guard::tests::consumption_and_charge_boundaries stdout ----
thread 'write_guard::tests::consumption_and_charge_boundaries' panicked at src/write_guard.rs:301:9:
assertion failed: NotReady

failures:
    write_guard::tests::consumption_and_charge_boundaries

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 41 filtered out; finished in 0.01s

error: test failed, to rerun pass `-p absd-fsd --lib`
"""
OK_LOG = """running 1 test
test write_guard::tests::consumption_and_charge_boundaries ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 41 filtered out; finished in 0.01s
"""
OTHER_FAILED_LOG = FAILED_LOG.replace("consumption_and_charge_boundaries", "some_other_test")


class Verdict(unittest.TestCase):
    def judge_pytest(self, name, files, select=(), expected=()):
        junit, rc = pytest_report(name, files, select)
        return verdict_module().pytest_verdict(junit, rc, expected)[0]

    def test_pytest_pass_control_survives(self):
        self.assertEqual(self.judge_pytest("pass", {"scripts/mod.py": MODULE, "scripts/test_mod.py": TESTS}), "SURVIVED")

    def test_pytest_expected_failure_killed(self):
        files = {"scripts/mod.py": MODULE.replace("2 * x", "3 * x"), "scripts/test_mod.py": TESTS}
        self.assertEqual(self.judge_pytest("fail", files, expected=["scripts/test_mod.py::test_double"]), "KILLED")
        self.assertEqual(self.judge_pytest("fail", files, expected=["test_double"]), "KILLED")

    def test_pytest_other_failure_wrong(self):
        files = {"scripts/mod.py": MODULE.replace("2 * x", "3 * x"), "scripts/test_mod.py": TESTS}
        self.assertEqual(self.judge_pytest("fail", files, expected=["test_other"]), "WRONG")

    def test_pytest_import_break_invalid(self):
        files = {"scripts/mod.py": "def double(x)\n    return 2 * x\n", "scripts/test_mod.py": TESTS}
        self.assertEqual(self.judge_pytest("syntax", files, expected=["test_double"]), "INVALID")

    def test_pytest_collection_error_beside_real_failure_invalid(self):
        # --continue-on-collection-errors: pytest exits 1, and the report holds the expected failure AND a
        # collection error. The exit code alone would read it as a kill.
        files = {"scripts/mod.py": MODULE.replace("2 * x", "3 * x"), "scripts/test_mod.py": TESTS,
                 "scripts/test_broken.py": "import no_such_module_for_verdict\n\ndef test_never():\n    pass\n"}
        junit, rc = pytest_report("collect-and-fail", files, ["--continue-on-collection-errors"])
        self.assertEqual(rc, 1)
        self.assertEqual(verdict_module().pytest_verdict(junit, rc, ["test_double"])[0], "INVALID")

    def test_pytest_fixture_error_invalid(self):
        tests = TESTS + "\nimport pytest\n@pytest.fixture\ndef broken():\n    raise RuntimeError('fixture')\n\ndef test_uses(broken):\n    pass\n"
        files = {"scripts/mod.py": MODULE.replace("2 * x", "3 * x"), "scripts/test_mod.py": tests}
        self.assertEqual(self.judge_pytest("fixture", files, expected=["test_double"]), "INVALID")

    def test_pytest_nothing_selected_invalid(self):
        files = {"scripts/mod.py": MODULE, "scripts/test_mod.py": TESTS}
        self.assertEqual(self.judge_pytest("empty", files, select=["-k", "no_such_test"]), "INVALID")

    def test_pytest_all_skipped_invalid(self):
        # Exit 0 with every test skipped: nothing exercised, so not a pass control either.
        files = {"scripts/test_skip.py": "import pytest\n\n@pytest.mark.skip(reason='x')\ndef test_a():\n    pass\n"}
        junit, rc = pytest_report("skipped", files)
        self.assertEqual(rc, 0)
        self.assertEqual(verdict_module().pytest_verdict(junit, rc)[0], "INVALID")

    def test_cargo_compile_error_invalid(self):
        verdict = verdict_module().cargo_verdict(COMPILE_ERROR_LOG, 101, ["consumption_and_charge_boundaries"])[0]
        self.assertEqual(verdict, "INVALID")

    def test_cargo_build_error_beside_named_failure_invalid(self):
        # A log that holds the expected FAILED and a compile error (e.g. two invocations in one log) is refused.
        verdict = verdict_module().cargo_verdict(FAILED_LOG + COMPILE_ERROR_LOG, 101, ["consumption_and_charge_boundaries"])[0]
        self.assertEqual(verdict, "INVALID")

    def test_cargo_named_failure_killed(self):
        verdict = verdict_module().cargo_verdict(FAILED_LOG, 101, ["consumption_and_charge_boundaries"])[0]
        self.assertEqual(verdict, "KILLED")

    def test_cargo_other_failure_wrong(self):
        verdict = verdict_module().cargo_verdict(OTHER_FAILED_LOG, 101, ["consumption_and_charge_boundaries"])[0]
        self.assertEqual(verdict, "WRONG")

    def test_cargo_zero_tests_invalid(self):
        zero = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 2 ignored; 0 measured; 42 filtered out; finished in 0.00s\n"
        self.assertEqual(verdict_module().cargo_verdict(zero, 0)[0], "INVALID")

    def test_pytest_malformed_error_count_invalid(self):
        junit = ('<testsuites><testsuite name="pytest" errors="x" failures="0">'
                 '<testcase classname="scripts.test_a" name="test_b"/></testsuite></testsuites>')
        try:
            verdict = verdict_module().pytest_verdict(junit, 0)[0]
        except Exception as error:  # A crashing helper is the defect this guards against.
            self.fail(f"helper crashed instead of refusing: {error!r}")
        self.assertEqual(verdict, "INVALID")

    def storage_judge(self, expect, verdict_exit, verdict_line):
        """Run the storage script's own judge() on one helper outcome; return judge's exit status."""
        source = OVERRIDE.get(STORAGE, (ROOT / STORAGE).read_text())
        function = re.search(r"^judge\(\) \{\n.*?^\}\n", source, re.M | re.S).group(0)
        with tempfile.TemporaryDirectory(prefix="absd-storage-judge-") as scratch:
            Path(scratch, "case.log").write_text("log\n")
            return subprocess.run(["sh", "-c", function + 'judge "$1" case "$2" "$3"', "judge", expect,
                                   str(verdict_exit), verdict_line], env={**os.environ, "scratch": scratch},
                                  capture_output=True, text=True).returncode

    def test_storage_judge_refuses_crashed_helper(self):
        # A helper that dies with a Python exception exits 1 and prints no verdict: never a pass.
        with tempfile.TemporaryDirectory(prefix="absd-crash-") as temporary:
            crash = Path(temporary) / "crash.py"
            crash.write_text("raise ValueError('helper crashed')\n")
            result = subprocess.run([sys.executable, "-I", str(crash)], capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertNotEqual(self.storage_judge("pass", result.returncode, result.stdout.strip()), 0)
        self.assertNotEqual(self.storage_judge("fail", 0, ""), 0)
        self.assertNotEqual(self.storage_judge("pass", 1, "VERDICT INVALID pytest exit 2"), 0)

    def test_storage_judge_accepts_wellformed_verdicts(self):
        self.assertEqual(self.storage_judge("pass", 1, "VERDICT SURVIVED 9 passed"), 0)
        self.assertEqual(self.storage_judge("fail", 0, "VERDICT KILLED failed: scripts/test_x.py::test_y"), 0)

    def test_cargo_pass_survives(self):
        self.assertEqual(verdict_module().cargo_verdict(OK_LOG, 0, ["consumption_and_charge_boundaries"])[0], "SURVIVED")

    def test_cli_exit_codes(self):
        incomplete = FAILED_LOG.split("\ntest result:", 1)[0]
        cases = (
            (OK_LOG, 0, "SURVIVED", 1),
            (FAILED_LOG, 101, "KILLED", 0),
            (COMPILE_ERROR_LOG, 101, "INVALID", 2),
            (FAILED_LOG, 124, "INVALID", 2),  # Timeout after a complete failure summary.
            (FAILED_LOG, -9, "INVALID", 2),   # A direct subprocess was killed.
            (incomplete, 101, "INVALID", 2),
            (OTHER_FAILED_LOG, 101, "WRONG", 3),
        )
        with tempfile.TemporaryDirectory(prefix="absd-verdict-cli-") as temporary:
            log = Path(temporary) / "c.log"
            for text, rc, verdict, verdict_exit in cases:
                with self.subTest(rc=rc, verdict=verdict, verdict_exit=verdict_exit):
                    log.write_text(text)
                    # The real command line, by its literal path (no mutant targets this test).
                    result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/mutant_verdict.py"),
                                             "cargo", "--log", str(log), "--rc", str(rc),
                                             "--expect", "consumption_and_charge_boundaries"],
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, verdict_exit, result.stdout + result.stderr)
                    self.assertTrue(result.stdout.startswith(f"VERDICT {verdict} "), result.stdout)


STORAGE_MUTANTS = {
    # The old judge: any exit 1 is a pass, any exit 0 a kill, whatever the helper printed.
    "storage-judge-trusts-exit": (lambda s: s.replace('        "pass:1:VERDICT SURVIVED "?*|"fail:0:VERDICT KILLED "?*)',
                                                      '        pass:1:*|fail:0:*)', 1),
                                  "test_storage_judge_refuses_crashed_helper"),
}

MUTANTS = {
    "collection-errors-ignored": (lambda s: s.replace("if errors or declared:", "if False:", 1),
                                  "test_pytest_collection_error_beside_real_failure_invalid"),
    "fixture-errors-ignored": (lambda s: s.replace(
        'errors = [(_node(case), case.find("error").get("message", "")) for case in cases if case.find("error") is not None]',
        "errors = []", 1).replace('declared = sum(int(suite.get("errors", "0")) for suite in suites)', "declared = 0", 1),
        "test_pytest_fixture_error_invalid"),
    "any-failure-kills": (lambda s: s.replace("    if missing:\n        return \"WRONG\", f\"expected failure(s) missing: {', '.join(missing)}; failed instead: {', '.join(failed[:4])}\"\n    extra",
                                              "    extra", 1), "test_pytest_other_failure_wrong"),
    "build-error-ignored": (lambda s: s.replace("    if build:\n", "    if False:\n", 1), "test_cargo_build_error_beside_named_failure_invalid"),
    "cargo-any-failure-kills": (lambda s: s.replace("    if missing:\n        return \"WRONG\", f\"expected failure(s) missing: {', '.join(missing)}; failed instead: {', '.join(failed[:4])}\"\n    return \"KILLED\"",
                                                    "    return \"KILLED\"", 1), "test_cargo_other_failure_wrong"),
    "test-failed-line-is-build-error": (lambda s: s.replace("^error\\[E\\d{4}\\]|", "^error: |^error\\[E\\d{4}\\]|", 1),
                                        "test_cargo_named_failure_killed"),
    "cargo-zero-tests-survive": (lambda s: s.replace("    if executed == 0:\n", "    if False:\n", 1),
                                 "test_cargo_zero_tests_invalid"),
    "error-count-crashes": (lambda s: s.replace("    except ValueError:\n", "    except KeyError:\n", 1),
                            "test_pytest_malformed_error_count_invalid"),
    "no-tests-ok": (lambda s: s.replace('        return "INVALID", "no test ran"', '        return "SURVIVED", "no test ran"', 1),
                    "test_pytest_all_skipped_invalid"),
}


def run_tests(names=None):
    loader = unittest.TestLoader()
    suite = (unittest.TestSuite(loader.loadTestsFromName(f"Verdict.{n}", sys.modules[__name__]) for n in names)
             if names else loader.loadTestsFromTestCase(Verdict))
    with open(os.devnull, "w") as sink:
        return unittest.TextTestRunner(stream=sink, verbosity=0).run(suite)


def mutants():
    # The unmutated self-test first: a mutant "killed" by a test that already fails proves nothing.
    baseline = run_tests()
    print(f"BASELINE: {'GREEN' if baseline.wasSuccessful() else 'FAIL'}")
    if not baseline.wasSuccessful():
        return 1
    failures = 0
    cases = [(HELPER, name, mutate, pinned) for name, (mutate, pinned) in MUTANTS.items()]
    cases += [(STORAGE, name, mutate, pinned) for name, (mutate, pinned) in STORAGE_MUTANTS.items()]
    for path, name, mutate, pinned in cases:
        original = (ROOT / path).read_text()
        mutated = mutate(original)
        if mutated == original:
            print(f"MUTANT {name}: ERROR (defect did not apply)")
            failures += 1
            continue
        OVERRIDE[path] = mutated
        try:
            result = run_tests([pinned])
        finally:
            OVERRIDE.pop(path, None)
        if result.errors:
            print(f"MUTANT {name}: ERROR (test raised: {result.errors[0][1].strip().splitlines()[-1]})")
            failures += 1
            continue
        killed = not result.wasSuccessful()
        print(f"MUTANT {name}: {'RED (killed by ' + pinned + ')' if killed else 'SURVIVED'}")
        failures += not killed
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--mutants"]:
        raise SystemExit(mutants())
    if sys.argv[1:]:
        raise SystemExit(__doc__)
    unittest.main(argv=[sys.argv[0]])
