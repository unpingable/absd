#!/usr/bin/env python3
"""Import isolated shell entrypoints without executing their main functions."""

import os
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parent
ENTRYPOINTS = (
    "storage-fence-matrix.py",
    "storage-fence-updates.py",
    "test_document_notices.py",
    "test_p2_boot_binding.py",
    "test_public_source_identity.py",
    "test_served_kernel.py",
    "test_ssh_owner_samples.py",
    "test_storage_fence_guest.py",
    # These entries already obtain the trusted path from served-matrix.
    "link-matrix.py",
    "survival-recovery.py",
)


class IsolatedEntrypoints(unittest.TestCase):
    def test_q01_ipv6_helpers_load_with_real_content_pins(self):
        # Mirror the native script directory for its ordinary sibling imports.
        # Do not mock sha(): a second-order stale pin must refuse this load.
        program = f"""import runpy, sys
sys.path.insert(0, {str(SCRIPTS)!r})
q01 = runpy.run_path({str(SCRIPTS / 'native-quic-q01.py')!r}, run_name='q01_pin_probe')
for index, filename in enumerate(q01['IPV6_PINS']):
    q01['ipv6_helper']('q01_pin_probe_' + str(index), filename)
"""
        result = subprocess.run([sys.executable, "-I", "-c", program],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_smp_iso_check_imports_under_isolated_optimized_python(self):
        spec = importlib.util.spec_from_file_location("isolated_iso_fixture", SCRIPTS / "test_p2_boot_binding.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        with tempfile.TemporaryDirectory(prefix="absd-isolated-cpus-") as temporary:
            image = Path(temporary) / "operator.iso"
            for count in (2, 4, 6):
                grub = fixture.SERVED.replace(b"served nvme", f"served smp-operator={count} nvme".encode())
                image.write_bytes(fixture.iso(b"kernel fixture", grub))
                result = subprocess.run(
                    [sys.executable, "-I", "-O", str(SCRIPTS / "operator_cpus.py"),
                     "check", str(image), "unused-qemu"], capture_output=True, text=True,
                    env=dict(os.environ, ABSD_OPERATOR_CPUS=str(count), PYTHONOPTIMIZE="1"))
                with self.subTest(cpus=count):
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_media_dispatch_resolves_delayed_import_without_running_producer(self):
        program = f"""import importlib.util, sys
spec = importlib.util.spec_from_file_location('isolated_media_probe', {str(SCRIPTS / 'media.py')!r})
media = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = media
spec.loader.exec_module(media)
media.kernel = lambda args: print('isolated dispatch reached')
raise SystemExit(media.main(['kernel', '--work', 'unused-no-producer']))
"""
        result = subprocess.run([sys.executable, "-I", "-c", program],
                                capture_output=True, text=True,
                                env=dict(os.environ, PYTHONOPTIMIZE="1"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "isolated dispatch reached")

    def test_local_imports_work_without_running_main(self):
        for filename in ENTRYPOINTS:
            with self.subTest(entrypoint=filename):
                program = ("import runpy; runpy.run_path("
                           f"{str(SCRIPTS / filename)!r}, run_name='oracle_import_probe')")
                result = subprocess.run(
                    [sys.executable, "-I", "-c", program], capture_output=True, text=True,
                    timeout=20, env=dict(os.environ, PYTHONOPTIMIZE="1"))
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
