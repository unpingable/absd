#!/usr/bin/env python3
"""scripts/boot-mutant-verdict.py against serial logs shaped like the test host observation run (8e3e1d69).

Host-only: no QEMU. Each mutant's pinned rejection is KILLED; an escape (status 3 + ABSD BOOT OK) SURVIVED;
INIT PROFILE REFUSED, an empty log and a hang (124) INVALID; another failing init check, a kernel panic, the
wrong status, or FRAME OWNER CHECK OK beside the FAILED line WRONG. `make mutants` must list exactly the pinned
mutants and judge each boot with the script.

Usage: test-boot-mutant-verdict.py [--mutants]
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
SCRIPT = "scripts/boot-mutant-verdict.py"
OVERRIDE = {}

PRELUDE = ["ABSD kernel", "FRAME OWNER CHECK OK", "FAULT1 pid=5 kind=permission access=write user=1 address=0x0000000000100000",
           "USER FAULT pid=5 vector=14 address=0x0000000000100000 error=0x0000000000000007"]
RIGHTS = PRELUDE + ["USER EXIT pid=20 status=89", "init: FAILED at readonly outcome", "USER EXIT pid=1 status=99",
                    "USER PROCESS SUITE FAILED"]
WRITABLE = PRELUDE + ["init: FAILED at hello-a outcome", "USER PROCESS SUITE FAILED"]
OWNER = ["ABSD kernel", "FRAME OWNER CHECK FAILED"]
PASSING = PRELUDE + ["USER PROCESS SUITE OK", "ABSD BOOT OK"]


def module():
    namespace = types.ModuleType("boot_mutant_verdict")
    exec(compile(OVERRIDE.get(SCRIPT, (ROOT / SCRIPT).read_text()), SCRIPT, "exec"), namespace.__dict__)
    return namespace


def text(lines):
    return "\n".join(lines) + "\n"


class Verdict(unittest.TestCase):
    def judge(self, mutant, status, lines):
        return module().judge(f"absd_mutant_{mutant}", status, text(lines))[0]

    def test_pinned_rejections_killed(self):
        self.assertEqual(self.judge("no_rights_check", 7, RIGHTS), "KILLED")
        self.assertEqual(self.judge("ignore_writable", 7, WRITABLE), "KILLED")
        self.assertEqual(self.judge("free_any_owner", 7, OWNER), "KILLED")

    def test_escape_survives(self):
        self.assertEqual(self.judge("no_rights_check", 3, PASSING), "SURVIVED")

    def test_vacuous_profile_refusal_invalid(self):
        self.assertEqual(self.judge("no_rights_check", 7, ["ABSD kernel", "INIT PROFILE REFUSED"]), "INVALID")

    def test_hang_invalid(self):
        self.assertEqual(self.judge("ignore_writable", 124, PRELUDE), "INVALID")

    def test_empty_log_invalid(self):
        self.assertEqual(self.judge("free_any_owner", 7, []), "INVALID")

    def test_other_init_check_wrong(self):
        # The rights mutant caught by the writable check is not evidence for the rights check.
        self.assertEqual(self.judge("no_rights_check", 7, WRITABLE), "WRONG")

    def test_other_init_check_beside_pinned_wrong(self):
        # An earlier, unrelated check failing first is WRONG even when the pinned line also appears.
        self.assertEqual(self.judge("no_rights_check", 7, PRELUDE + ["init: FAILED at hello-a outcome"] + RIGHTS[len(PRELUDE):]), "WRONG")

    def test_panic_wrong(self):
        self.assertEqual(self.judge("no_rights_check", 7, RIGHTS[:-1] + ["ABSD PANIC: page fault in kernel", RIGHTS[-1]]), "WRONG")

    def test_other_status_wrong(self):
        self.assertEqual(self.judge("free_any_owner", 1, OWNER), "WRONG")

    def test_owner_ok_beside_failed_wrong(self):
        self.assertEqual(self.judge("free_any_owner", 7, ["FRAME OWNER CHECK OK", "FRAME OWNER CHECK FAILED"]), "WRONG")

    def test_make_target_matches_pins(self):
        makefile = (ROOT / "Makefile").read_text()
        target = makefile[makefile.index("\nmutants:\n"):].split("\n\n", 1)[0]
        listed = re.search(r"for mutant in ([^;]+); do", target).group(1).split()
        self.assertEqual(listed, list(module().PINS))
        self.assertIn('python3 -I scripts/boot-mutant-verdict.py "$$mutant" "$$status" "$$log"', target)
        self.assertNotIn("rejected (qemu status", target)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory(prefix="absd-boot-verdict-") as temporary:
            log = Path(temporary) / "serial.log"
            for lines, status, want in ((RIGHTS, 7, 0), (WRITABLE, 7, 1), (PASSING, 3, 1)):
                log.write_text(text(lines))
                result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/boot-mutant-verdict.py"),
                                         "absd_mutant_no_rights_check", str(status), str(log)], capture_output=True, text=True)
                self.assertEqual(result.returncode, want, result.stdout + result.stderr)


MUTANTS = {
    "any-rejection-kills": (lambda s: s.replace("    if other:\n", "    if False:\n", 1), "test_other_init_check_beside_pinned_wrong"),
    "profile-refusal-counts": (lambda s: s.replace('    if any("INIT PROFILE REFUSED" in line for line in lines):\n',
                                                   "    if False:\n", 1), "test_vacuous_profile_refusal_invalid"),
    "hang-counts": (lambda s: s.replace("    if status == 124:\n", "    if False:\n", 1), "test_hang_invalid"),
    "crash-counts": (lambda s: s.replace("    if crash:\n", "    if False:\n", 1), "test_panic_wrong"),
    "status-ignored": (lambda s: s.replace('    if status != pin["status"]:\n', "    if False:\n", 1), "test_other_status_wrong"),
    "forbid-ignored": (lambda s: s.replace("    if present:\n", "    if False:\n", 1), "test_owner_ok_beside_failed_wrong"),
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
