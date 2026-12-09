import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts/check-executable-memory-serial.py"

SPAWNS = """SPAWN OK pid=2 parent=1 program=external-workload
SPAWN OK pid=3 parent=2 program=external-workload
SPAWN OK pid=4 parent=2 program=external-workload
"""
FAULTS = """USER FAULT pid=3 vector=14 address=0x0000008010000000 error=0x0000000000000004
USER FAULT pid=4 vector=14 address=0x0000008010000000 error=0x0000000000000007
"""
VALID = SPAWNS + FAULTS + "USER EXIT pid=2 status=0\n"


class ExecutableMemorySerialTest(unittest.TestCase):
    def check(self, text):
        with tempfile.TemporaryDirectory() as directory:
            serial = pathlib.Path(directory) / "serial.log"
            serial.write_text(text)
            return subprocess.run(
                ["python3", "-I", str(CHECKER), str(serial)],
                capture_output=True,
                text=True,
            )

    def assert_refused(self, text, diagnostic):
        result = self.check(text)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(diagnostic, result.stderr)

    def test_exact_none_and_ro_faults_and_parent_survival(self):
        result = self.check(VALID)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_malformed_fault_record_is_rejected(self):
        none_fault = FAULTS.splitlines(keepends=True)[0]
        for record in [
            none_fault.replace("pid=", "pid:"),
            "USER FAULT\n",
            " " + none_fault,
        ]:
            with self.subTest(record=record):
                self.assert_refused(VALID + record, "malformed USER FAULT record")

    def test_duplicate_manager_or_probe_pid_is_rejected(self):
        for old, new in [("3", "2"), ("4", "2"), ("4", "3"), ("4", "03")]:
            with self.subTest(old=old, new=new):
                self.assert_refused(
                    VALID.replace(f"pid={old} ", f"pid={new} "),
                    "manager and fault probes must have distinct PIDs",
                )

    def test_missing_fault_record_is_rejected(self):
        ro_fault = FAULTS.splitlines(keepends=True)[1]
        self.assert_refused(
            VALID.replace(ro_fault, ""), "fault records differ (1 found, 2 expected)"
        )

    def test_extra_fault_record_is_rejected(self):
        none_fault = FAULTS.splitlines(keepends=True)[0]
        self.assert_refused(
            VALID + none_fault, "fault records differ (3 found, 2 expected)"
        )

    def test_altered_fault_vector_is_rejected(self):
        self.assert_refused(
            VALID.replace("vector=14", "vector=13", 1),
            "fault records differ (2 found, 2 expected)",
        )

    def test_wrong_fault_records_or_parent_outcome_are_rejected(self):
        for label, text in [
            ("none fault remained present", VALID.replace("00000004", "00000005")),
            ("RO write fault was not present", VALID.replace("00000007", "00000006")),
            ("wrong fault address", VALID.replace("8010000000", "8010001000")),
            ("parent failed", VALID.replace("pid=2 status=0", "pid=2 status=1")),
        ]:
            with self.subTest(label=label):
                result = self.check(text)
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
