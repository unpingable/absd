#!/usr/bin/env python3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECK = ROOT / "scripts/check-runtime-memory-smp-order.py"
FIXTURES = ROOT / "tests/fixtures"


def check(lines):
    with tempfile.NamedTemporaryFile("w", encoding="utf-8") as stream:
        stream.write("\n".join(lines) + "\n")
        stream.flush()
        return subprocess.run(
            [sys.executable, "-I", str(CHECK), stream.name],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )


def valid_lines():
    return [
        "SPAWN OK pid=2 parent=1 program=external-workload",
        "SPAWN OK pid=3 parent=2 program=external-workload",
        "MEM CREATE id=0 generation=0 pages=1 custodian=3 scope=creator",
        "SPAWN OK pid=4 parent=3 program=external-workload",
        "MEM TRANSITION COMPLETE root=0x1000 id=0 mapper=4 kind=revoke",
        "MEM END PENDING id=0 frames=2",
        "MEM END reason=custodian-ended id=0 generation=0 custodian=3 frames=2 handles=2 mappings=2",
        "USER FAULT pid=4 vector=14 address=0x1000 error=0x4",
    ]


class RuntimeMemorySmpOrderTests(unittest.TestCase):
    def test_end_may_follow_fence_and_precede_fault(self):
        result = check(valid_lines())
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("end-before-fault=yes", result.stdout)

    def test_end_may_also_follow_fault(self):
        lines = valid_lines()
        lines[6], lines[7] = lines[7], lines[6]
        result = check(lines)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("end-before-fault=no", result.stdout)

    def test_end_before_revocation_completion_is_refused(self):
        lines = valid_lines()
        complete = lines.pop(4)
        lines.insert(6, complete)
        result = check(lines)
        self.assertNotEqual(result.returncode, 0)

    def test_end_before_pending_is_refused(self):
        lines = valid_lines()
        lines[5], lines[6] = lines[6], lines[5]
        result = check(lines)
        self.assertNotEqual(result.returncode, 0)

    def test_missing_fault_is_refused(self):
        result = check(valid_lines()[:-1])
        self.assertNotEqual(result.returncode, 0)

    def test_fault_before_revocation_is_refused(self):
        lines = valid_lines()
        fault = lines.pop()
        lines.insert(0, fault)
        result = check(lines)
        self.assertNotEqual(result.returncode, 0)

    def test_fault_from_another_pid_is_refused(self):
        lines = valid_lines()
        lines[7] = lines[7].replace("pid=4", "pid=99")
        result = check(lines)
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_unrelated_completion_cannot_replace_the_mapper_revocation(self):
        lines = valid_lines()
        complete = lines.pop(4)
        lines.insert(4, "MEM TRANSITION COMPLETE root=0x2000")
        lines.insert(7, complete)
        result = check(lines)
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_retained_s2r7_guest_log_lacks_identity_and_is_refused(self):
        log = FIXTURES / "runtime-memory-s2r7-s3.serial.txt"
        result = subprocess.run(
            [sys.executable, "-I", str(CHECK), str(log)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("identified revocation completion", result.stdout)

    def test_retained_s2r8_guest_log_lacks_identity_and_is_refused(self):
        log = FIXTURES / "runtime-memory-s2r8-s3.serial.txt"
        result = subprocess.run(
            [sys.executable, "-I", str(CHECK), str(log)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("identified revocation completion", result.stdout)


if __name__ == "__main__":
    unittest.main()
