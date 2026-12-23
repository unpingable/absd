"""Offline controls for ordinary console media and completion."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ordinary_input as oi


class OrdinaryInput(unittest.TestCase):
    def test_local_first_boot_is_explicit(self):
        import operator_image as oi
        import hashlib
        record = dict(oi.local_login_files("unused", first_boot=True))["/ssh/local-login"]
        self.assertEqual(hashlib.sha256(record).hexdigest(),
                         "4befa0e1b16d8685ef930bfb824a1f705c359bde4f7a0ff51371c8d8c27eebbc")
        with self.assertRaises(oi.Failed):
            oi.local_login_files("unused", verifier="unused", first_boot=True)
        with self.assertRaisesRegex(oi.Failed, "no-SSH.*first-boot"):
            oi.local_login_files("unused", ssh=False, first_boot=True)

    def test_missing_facilities(self):
        for case in oi.CASES:
            with self.subTest(case=case):
                argv = oi.devices(case)
                line = oi.words(case)
                self.assertIn("local-input", line)
                self.assertNotIn("dev-vm", line)
                self.assertNotIn("install-consent", line)
                self.assertEqual("strict-isolation" in line, case == "strict")
                self.assertEqual("i8042=off" in argv[1], case not in oi.PS2)
                self.assertIn("q35,kernel-irqchip=split", argv[1])
                self.assertEqual("acpi=off" in argv[1], case == "no-acpi")
                self.assertEqual("msix=off" in str(argv), case == "msi")
                self.assertEqual("amd-iommu,dma-remap=on,intremap=on" in argv, case == "mapped")
                self.assertEqual("usb-hub" in str(argv), case == "hub")
                self.assertEqual("id=empty" in str(argv), case == "second")
                self.assertEqual("usb-kbd" in str(argv), case != "late")
                self.assertEqual("dma-uncontained=" in line, case in oi.EXPLICIT)

    def test_echo_and_early_exit_are_insufficient(self):
        records = oi.expected("default")
        good = b"\n".join(records) + b"\n"
        oi.judge("default", good)
        for record in records:
            with self.assertRaises(ValueError):
                oi.judge("default", good.replace(record, b"> hello-b"))
        for suffix in (b"ABSD PANIC", b"KERNEL FAULT vector=14", b"USB KEYBOARD QUARANTINED",
                       b"USB KEYBOARD ENQUEUED bytes=1", b"stop=unconfirmed"):
            with self.assertRaises(ValueError):
                oi.judge("default", good + suffix)
        for case in ("strict", "stale"):
            data = b"\n".join(oi.expected(case))
            oi.judge(case, data)
            with self.assertRaises(ValueError):
                oi.judge(case, b"USB KEYBOARD READY\n" + data)


if __name__ == "__main__":
    unittest.main()
