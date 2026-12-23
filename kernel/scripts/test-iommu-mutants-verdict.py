#!/usr/bin/env python3
"""scripts/iommu-mutants.py's verdict against cargo-format logs, and its table against the tree.

A compile error is INVALID even when its source excerpt names the expected test; the expected test's
`... FAILED` with `test result: FAILED` (and cargo's own `error: test failed` line) is KILLED; another test's
failure is WRONG; an all-ok run SURVIVED; a log with no test verdict INVALID. Every pinned mutant must still have
a cfg site in src/, and `make iommu-mutants` must run the script.

Usage: test-iommu-mutants-verdict.py [--mutants]
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = "scripts/iommu-mutants.py"
OVERRIDE = {}
MUTANT = "absd_mutant_amdvi_counter_read"
TEST = "amdvi::tests::counter_configuration_is_read_only_after_its_prerequisites"


def script():
    module = types.ModuleType("iommu_mutants")
    module.__dict__["__file__"] = str(ROOT / SCRIPT)
    exec(compile(OVERRIDE.get(SCRIPT, (ROOT / SCRIPT).read_text()), SCRIPT, "exec"), module.__dict__)
    return module


COMPILE_ERROR = f"""   Compiling absd-kernel v0.1.0 (/x)
error[E0425]: cannot find value `counter` in this scope
   --> src/amdvi.rs:812:9
    |
812 |         counter // {TEST}
error: could not compile `absd-kernel` (lib test) due to 1 previous error
"""
FAILED = f"""     Running unittests src/lib.rs (target/debug/deps/absd_kernel-1)

running 3 tests
test {TEST} ... FAILED
test amdvi::tests::device_table_entries_are_bit_exact ... ok

failures:

---- {TEST} stdout ----
thread '{TEST}' panicked at src/amdvi.rs:900:5:
assertion failed: refused

failures:
    {TEST}

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 900 filtered out; finished in 0.01s

error: test failed, to rerun pass `--lib`
"""
OK = f"""running 1 test
test {TEST} ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 900 filtered out; finished in 0.01s
"""


class Verdict(unittest.TestCase):
    def judge(self, text, rc):
        module = script()
        return module.judge(text, rc, module.EXPECTED[MUTANT])[0]

    def test_compile_error_invalid(self):
        self.assertEqual(self.judge(COMPILE_ERROR, 101), "INVALID")

    def test_compile_error_beside_named_failure_invalid(self):
        self.assertEqual(self.judge(FAILED + COMPILE_ERROR, 101), "INVALID")

    def test_named_failure_killed(self):
        self.assertEqual(self.judge(FAILED, 101), "KILLED")

    def test_other_failure_wrong(self):
        self.assertEqual(self.judge(FAILED.replace(TEST, "amdvi::tests::some_other_test"), 101), "WRONG")

    def test_all_ok_survives(self):
        self.assertEqual(self.judge(OK, 0), "SURVIVED")

    def test_zero_tests_invalid(self):
        zero = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 901 filtered out; finished in 0.00s\n"
        self.assertEqual(self.judge(zero, 0), "INVALID")

    def test_expected_tests_exist(self):
        sources = "\n".join(path.read_text(errors="replace") for path in (ROOT / "src").rglob("*.rs"))
        for name, tests in script().EXPECTED.items():
            for test in tests:
                with self.subTest(mutant=name, test=test):
                    self.assertTrue(re.search(rf"\bfn {re.escape(test.rsplit('::', 1)[-1])}\b", sources),
                                    f"{name}: expected test {test} has no fn in src/")

    def test_baseline_runs_before_mutants(self):
        source = OVERRIDE.get(SCRIPT, (ROOT / SCRIPT).read_text())
        main = source[source.index("def main("):]
        baseline = main.find('judge(log.read_text(errors="replace"), rc, [])')
        loop = main.find("    for name in names:")
        self.assertTrue(0 <= baseline < loop, "the unmutated baseline must run, and before the mutants")

    def test_no_verdict_invalid(self):
        self.assertEqual(self.judge("   Compiling absd-kernel v0.1.0 (/x)\nKilled\n", 137), "INVALID")

    def test_table_names_live_cfg_sites(self):
        sources = "\n".join(path.read_text(errors="replace") for path in (ROOT / "src").rglob("*.rs"))
        expected = script().EXPECTED
        self.assertEqual(len(expected), 339)
        for name, tests in expected.items():
            with self.subTest(mutant=name):
                self.assertTrue(tests, f"{name} names no expected test")
                self.assertTrue(re.search(rf"\b{name}\b", sources), f"{name} has no cfg site in src/")

    def test_make_target_runs_script(self):
        makefile = (ROOT / "Makefile").read_text()
        target = makefile[makefile.index("\niommu-mutants:\n"):]
        self.assertTrue(target.split("\n\n", 1)[0].endswith("\tpython3 -I scripts/iommu-mutants.py"))

    def test_judge_cli(self):
        log = ROOT / "build/iommu-verdict-test.log"
        log.parent.mkdir(exist_ok=True)
        try:
            for text, rc, want in ((FAILED, 101, 0), (COMPILE_ERROR, 101, 1), (OK, 0, 1)):
                log.write_text(text)
                result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/iommu-mutants.py"), "--judge",
                                         str(log), MUTANT, str(rc)], capture_output=True, text=True)
                self.assertEqual(result.returncode, want, result.stdout + result.stderr)
        finally:
            log.unlink(missing_ok=True)


MUTANTS = {
    "build-error-ignored": (lambda s: s.replace("    if build:\n", "    if False:\n", 1),
                            "test_compile_error_beside_named_failure_invalid"),
    "any-failure-kills": (lambda s: s.replace("    if not expected or missing:\n", "    if not expected:\n", 1),
                          "test_other_failure_wrong"),
    "no-verdict-survives": (lambda s: s.replace('        return "INVALID", f"no `test result:` line (exit {rc})"',
                                                '        return "SURVIVED", "no verdict"', 1), "test_no_verdict_invalid"),
    "zero-tests-survive": (lambda s: s.replace("    if executed == 0:\n", "    if False:\n", 1), "test_zero_tests_invalid"),
    "baseline-skipped": (lambda s: s.replace('    verdict, detail = judge(log.read_text(errors="replace"), rc, [])\n    if verdict != "SURVIVED":',
                                              '    verdict, detail = "SURVIVED", "skipped"\n    if verdict != "SURVIVED":', 1),
                         "test_baseline_runs_before_mutants"),
    "test-failed-line-is-build-error": (lambda s: s.replace('re.compile(r"^error\\[E', 're.compile(r"^error: |^error\\[E', 1),
                                        "test_named_failure_killed"),
    "expected-emptied": (lambda s: s.replace('"absd_mutant_amdvi_counter_read": ["amdvi::tests::counter_configuration_is_read_only_after_its_prerequisites"]',
                                             '"absd_mutant_amdvi_counter_read": []', 1), "test_table_names_live_cfg_sites"),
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
    original = (ROOT / SCRIPT).read_text()
    failures = 0
    for name, (mutate, pinned) in MUTANTS.items():
        mutated = mutate(original)
        if mutated == original:
            print(f"MUTANT {name}: ERROR (defect did not apply)")
            failures += 1
            continue
        OVERRIDE[SCRIPT] = mutated
        try:
            result = run_tests([pinned])
        finally:
            OVERRIDE.pop(SCRIPT, None)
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
