"""Check served release preflight at the wrapper and FSD startup."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]


class ServedReleasePreflight(unittest.TestCase):
    def run_wrapper(self, selected):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "platform"
            scripts = root / "scripts"
            scripts.mkdir(parents=True)
            for source in SCRIPTS.glob("*.py"):
                (scripts / source.name).symlink_to(source)
            shutil.copyfile(SCRIPTS / "run-served-matrix.sh", scripts / "run-served-matrix.sh")
            shutil.copyfile(SCRIPTS / "inputs.sh", scripts / "inputs.sh")
            (scripts / "served-matrix.py").unlink()
            (scripts / "served-matrix.py").write_text("print('TEST REACHED MATRIX; NO BOOT')\n")
            kernel = Path(directory) / "disposable-kernel"
            kernel.mkdir()
            (kernel / "Makefile").touch()
            for name in ("sshd.elf", "absd-fsd.elf", "absd-fsd-regenerate.elf", "sshtest.elf",
                         "fsd-probe.elf", "fixture-import.elf", "commands/absd-sh", "commands/cat"):
                target = root / name
                target.parent.mkdir(exist_ok=True)
                target.touch()
            (root / "commands/release").write_bytes(b"synthetic compiled id: absd-preview-2\0")
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith("ABSD_")}
            env.update(ABSD_PROFILE="core", ABSD_KERNEL_RUN=str(kernel), ABSD_SKIP_BUILD="1")
            if selected is not None:
                env["ABSD_RELEASE_ID"] = selected
            return subprocess.run(["sh", str(scripts / "run-served-matrix.sh")],
                                  env=env, text=True, capture_output=True)

    def test_mismatched_or_unset_id_refuses_before_matrix(self):
        for selected in (None, "different-release"):
            with self.subTest(selected=selected):
                result = self.run_wrapper(selected)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("was not built with ABSD_RELEASE_ID=", result.stderr)
                self.assertNotIn("TEST REACHED MATRIX", result.stdout)

    def test_matching_id_reaches_nonbooting_matrix(self):
        result = self.run_wrapper("absd-preview-2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("TEST REACHED MATRIX; NO BOOT", result.stdout)

    def test_fsd_release_entry_is_read_only_until_compatible(self):
        with tempfile.TemporaryDirectory(prefix="fsd-release-entry-") as directory:
            work = Path(directory)
            env = dict(os.environ, CARGO_TARGET_DIR=str(work / "targets"))
            result = subprocess.run(
                [sys.executable, "-I", str(SCRIPTS / "test-fsd-release-entry.py"),
                 "--work", str(work), "--mutants"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
