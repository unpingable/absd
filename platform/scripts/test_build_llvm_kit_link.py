#!/usr/bin/env python3
"""build-llvm-kit.sh checks ABSD_NATIVE_LINK_KIT and ABSD_NATIVE_LINK_POSIX
before it builds anything: a link kit without a BUILT-FROM commit, without
its archives, or one variable without the other is refused, never recorded
as an empty provenance line."""
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/build-llvm-kit.sh"
KIT_FILES = ("absd-c.ld", "lib/libc.a", "lib/libm.a", "lib/libabs.a", "lib/libabs_builtins.a", "lib/crt0.o")


class LinkKitChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.kit = self.dir / "kit"
        for name in KIT_FILES:
            (self.kit / name).parent.mkdir(parents=True, exist_ok=True)
            (self.kit / name).write_bytes(b"x")
        (self.kit / "BUILT-FROM").write_text("commit " + "0258024f" * 5 + "\ndirty no\n")
        self.posix = self.dir / "libabsd-posix.a"
        self.posix.write_bytes(b"!<arch>\n")

    def tearDown(self):
        self.tmp.cleanup()

    def run_native(self, **env):
        given = {k: v for k, v in os.environ.items() if not k.startswith("ABSD_")}
        # A kit that is not this checkout's: anything past the link-kit check refuses on it.
        given.update(ABSD_CKIT=str(self.dir / "no-kit"), ABSD_LLVM_BUILD=str(self.dir / "out"), **env)
        return subprocess.run(["sh", str(SCRIPT), "native"], env=given, capture_output=True, text=True, timeout=60)

    def refused(self, needle, **env):
        result = self.run_native(**env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(needle, result.stderr)
        self.assertFalse((self.dir / "out").exists())

    def test_one_variable_alone_is_refused(self):
        self.refused("set both", ABSD_NATIVE_LINK_KIT=str(self.kit))
        self.refused("set both", ABSD_NATIVE_LINK_POSIX=str(self.posix))

    def test_kit_without_built_from_commit_is_refused(self):
        (self.kit / "BUILT-FROM").unlink()
        self.refused("BUILT-FROM names no commit", ABSD_NATIVE_LINK_KIT=str(self.kit), ABSD_NATIVE_LINK_POSIX=str(self.posix))
        (self.kit / "BUILT-FROM").write_text("dirty no\n")
        self.refused("BUILT-FROM names no commit", ABSD_NATIVE_LINK_KIT=str(self.kit), ABSD_NATIVE_LINK_POSIX=str(self.posix))

    def test_kit_missing_an_archive_is_refused(self):
        (self.kit / "lib/libabs.a").unlink()
        self.refused("lib/libabs.a absent", ABSD_NATIVE_LINK_KIT=str(self.kit), ABSD_NATIVE_LINK_POSIX=str(self.posix))

    def test_missing_adapter_is_refused(self):
        self.refused("no archive", ABSD_NATIVE_LINK_KIT=str(self.kit), ABSD_NATIVE_LINK_POSIX=str(self.dir / "absent.a"))

    def test_a_complete_link_kit_passes_this_check(self):
        result = self.run_native(ABSD_NATIVE_LINK_KIT=str(self.kit), ABSD_NATIVE_LINK_POSIX=str(self.posix))
        self.assertNotEqual(result.returncode, 0)  # refused later, on the non-checkout ABSD_CKIT
        self.assertNotIn("ABSD_NATIVE_LINK", result.stderr)


if __name__ == "__main__":
    unittest.main()
