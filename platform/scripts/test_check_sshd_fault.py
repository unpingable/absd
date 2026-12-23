#!/usr/bin/env python3
"""Self-test for check-sshd-fault.py on synthetic ELF bytes."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("gate", Path(__file__).with_name("check-sshd-fault.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class Gate(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def elf(self, name, body):
        path = Path(self.dir.name, name)
        path.write_bytes(b"\x7fELF" + body)
        return path

    def test_absent_accepts_ordinary_and_refuses_the_marker(self):
        gate.check("absent", self.elf("ok", b"ordinary"))
        with self.assertRaisesRegex(ValueError, "production sshd carries"):
            gate.check("absent", self.elf("armed", b".." + gate.MARKER + b".."))

    def test_present_requires_marker_and_the_exact_spec(self):
        armed = self.elf("armed", gate.MARKER + b"\0receipts:35000\0")
        gate.check("present", armed, "receipts:35000")
        with self.assertRaisesRegex(ValueError, "does not carry spec"):
            gate.check("present", armed, "all:0")
        with self.assertRaisesRegex(ValueError, "lacks the forced"):
            gate.check("present", self.elf("plain", b"receipts:35000"), "receipts:35000")
        for bad in ("", "all", "every:0", "all:x"):
            with self.assertRaises(ValueError):
                gate.check("present", armed, bad)

    def test_rebind_requires_the_one_shot_spec(self):
        armed = self.elf("armed", gate.MARKER + b"\0rebind:0\0")
        gate.check("present", armed, "rebind:0")
        with self.assertRaises(ValueError):
            gate.check("present", self.elf("bad", gate.MARKER + b"rebind:1"), "rebind:1")

    def test_not_an_elf_is_refused(self):
        path = Path(self.dir.name, "text")
        path.write_bytes(b"not elf")
        with self.assertRaisesRegex(ValueError, "not an ELF"):
            gate.check("absent", path)


if __name__ == "__main__":
    unittest.main()
