#!/usr/bin/env python3
"""Exercise the real Make oracle with serial/worker fixtures; never boot QEMU."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUTHORITY = """MACHINE RECOVER TEST handing recover-only handle
SPAWN OK pid=2 parent=1 program=machine-probe
SERVED RECOVERY CENSUS processes=2 cells=0 pipes=0
MACHINE RECOVER RESET pid=2
"""
ATTEMPT = "ACPI RESET ATTEMPT port=0xcf9 value=0x0f\n"


class MachineRecoverOracle(unittest.TestCase):
    def test_markers_decide_before_exit_status(self):
        # Removing the attempt requirement or any fallback/distress veto must
        # make this test fail. The clean case prevents a reject-all oracle.
        cases = [
            ("clean ACPI reset", AUTHORITY + ATTEMPT, "", 0, True),
            ("exit zero without attempt", AUTHORITY, "", 0, False),
            ("fallback only", AUTHORITY + "ACPI RESET UNAVAILABLE reason=Disabled fallback=legacy\n", "", 0, False),
        ]
        for marker in (
            "ACPI RESET UNAVAILABLE reason=Missing fallback=legacy",
            "ACPI RESET RETURNED fallback=legacy",
            "ACPI RESET REFUSED reason=Walk fallback=legacy",
            "ABSD RESTART code=0",
            "ABSD PANIC: reset failure",
            "ABSD PANIC emergency path",
            "KERNEL FAULT vector=14 error=0x0",
        ):
            cases.append((marker, AUTHORITY + ATTEMPT + marker + "\n", "", 0, False))
        for marker in ("ABSD PANIC emergency path", "KERNEL FAULT vector=14"):
            cases.append(("worker " + marker, AUTHORITY + ATTEMPT, marker + "\n", 0, False))
        for status in (3, 7, 124):
            cases.append((f"exit {status}", AUTHORITY + ATTEMPT, "", status, False))
        with tempfile.TemporaryDirectory(prefix="absd-machine-recover-") as directory:
            work = Path(directory)
            (work / "build").mkdir()
            (work / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
            producer = work / "fixture-qemu"
            producer.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
import sys
args = sys.argv[1:]
serial = args[args.index('-serial') + 1]
Path(serial.removeprefix('file:')).write_text(os.environ['FIXTURE_SERIAL'])
sys.stderr.write(os.environ['FIXTURE_WORKER'])
sys.exit(int(os.environ['FIXTURE_EXIT']))
""")
            producer.chmod(0o755)
            for name, serial, worker, status, expected in cases:
                with self.subTest(name=name):
                    result = subprocess.run(
                        ["make", "--no-print-directory", "-f", str(ROOT / "Makefile"),
                         "-o", "machine-recover-iso", "machine-recover-test", f"QEMU={producer}"],
                        cwd=work, env=dict(os.environ, FIXTURE_SERIAL=serial,
                                           FIXTURE_WORKER=worker, FIXTURE_EXIT=str(status)),
                        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    )
                    self.assertEqual(result.returncode == 0, expected, result.stdout)


if __name__ == "__main__":
    unittest.main()
