"""Offline checks. No guest or media is started here."""
import hashlib
import json
import pathlib
import tempfile
from types import SimpleNamespace
from unittest import mock
import runpy
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import negcap as n
import test_native_installer as fixtures

installer = runpy.run_path(str(HERE / "native-installer-e2e.py"))
pilot = installer["builder"]


class MissingFacilities(unittest.TestCase):
    def test_machine(self):
        self.assertEqual(set(n.CELLS), {"shared", "no-acpi", "msi", "second", "default"})
        for case in n.CELLS:
            words = n.boot_words(case)
            self.assertNotIn("dev-vm", words)
            self.assertEqual("dma-uncontained=xhci@00:08.1" in words, case not in ("default", "second"))
            args = n.console(case)
            self.assertEqual(args[args.index("-M")+1].split(",")[:3],
                             ["q35", "kernel-irqchip=split", "i8042=off"])
            self.assertNotIn("iommu", " ".join(args))
            self.assertIn("host,-rdrand,-rdseed", args)
            self.assertEqual("acpi=off" in " ".join(args), case == "no-acpi")
            self.assertIn("usb-kbd,id=kbd,bus=xhci.0,port=1", args)
            if case == "msi":
                self.assertIn("nec-usb-xhci,id=xhci,addr=08.1,msi=on,msix=off", args)
            else:
                self.assertIn("qemu-xhci,id=xhci,addr=08.1", args)
            self.assertIn("VGA,id=gpu,addr=08.0,multifunction=on", args)
            self.assertEqual("qemu-xhci,id=empty,addr=06.0" in args, case == "second")

    def test_observations(self):
        census = (b"ACPI ROOT kind=RSDT address=0x123 tables=1\n"
                  b"ACPI TABLE sig=FACP address=0x345 length=116 revision=1\nACPI OK\n")
        good = (census + b"BIND FACTS fns=5 planned=5 hv-bit=yes dev-vm=off exp=on sel=1\n"
                b"FRAMEBUFFER CONSOLE OK width=800 height=600 pitch=3200\n"
                b"DMA ISOLATION DEGRADED exceptions: xhci@00:08.1 state=uncontained selected=yes\n"
                b"USB KEYBOARD READY\nshell: hello-b exited 0\nUSB KEYBOARD STATE Clean\n"
                b"USB KEYBOARD QUIET late=0\nSHELL SESSION OK\nABSD BOOT OK\n")
        n.observe(good, "shared")
        for line in good.splitlines(True):
            with self.subTest(line=line), self.assertRaises(RuntimeError):
                n.observe(good.replace(line, b""), "shared")
        for bad in [good.replace(b"dev-vm=off", b"dev-vm=on(assumed)"),
                    good.replace(b"shell: hello-b exited 0", b"> hello-b"),
                    good.replace(b"08.1", b"08.0"), good + b"KERNEL FAULT vector=14",
                    good + b"ABSD PANIC", good + b"USB KEYBOARD FAILED",
                    good.replace(b"FACP", b"DMAR"), good.replace(b"FACP", b"IVRS"),
                    good.replace(b"tables=1", b"tables=2")]:
            with self.assertRaises(RuntimeError):
                n.observe(bad, "shared")
        with self.assertRaises(RuntimeError):
            n.observe(good, "default")

    def test_expected_gaps(self):
        self.assertEqual(set(n.EXPECTED_GAPS), {"default", "second"})
        for case in n.EXPECTED_GAPS:
            with self.subTest(case=case), self.assertRaisesRegex(RuntimeError, f"XPASS {case}"):
                n.console_result(case)

    def test_frames(self):
        a = b"P6\n2 1\n255\n" + bytes([1, 2, 3, 0, 0, 0])
        n.frames(a, a[:-1]+b"a")
        for b in (a, a[:-1], a.replace(b"2 1", b"1 2"), bytes(len(a))):
            with self.assertRaises(RuntimeError):
                n.frames(a, b)

    def test_pilot(self):
        argv = installer["command"]("qemu", "code", "vars", "t", "abc", "media", "other",
                                    "serial", "trace", negcap=True)
        self.assertIn("q35,kernel-irqchip=split,i8042=off", argv)
        self.assertEqual(argv[argv.index("-cpu") + 1], "host,-rdrand,-rdseed")
        normal = installer["command"]("qemu", "code", "vars", "t", "abc")
        self.assertEqual(normal[normal.index("-cpu") + 1], "max,vendor=GenuineIntel,+rdrand")
        self.assertIn("ide-hd,drive=target,bus=ide.0,serial=abc,bootindex=1", argv)
        self.assertIn("ide-hd,drive=other,bus=ide.1,serial=abc", argv)
        self.assertIn("usb-storage,bus=mediausb.0,drive=install-media,bootindex=0", argv)
        self.assertNotIn("ich9-ahci", " ".join(argv))
        self.assertNotIn("iommu", " ".join(argv))
        self.assertNotIn("dma-uncontained", pilot.config("abc", 1))
        for commit in [True, False]:
            text = pilot.config("abc", 1, commit, negcap=True)
            self.assertEqual("install-consent=" in text, commit)
            self.assertIn("dma-experimental dma-uncontained=ahci@00:1f.2", text)
            self.assertNotIn("dev-vm", text)

    def test_disk_evidence(self):
        trust = b"DMA ISOLATION DEGRADED exceptions: ahci@00:1f.2 state=uncontained selected=yes\n"
        stop = (b"AHCI PORT WITHDRAWN reason=installer-verdict outcome=stopped-device-reported"
                b" buffers=retained bme-readback=clear\n")
        write = b"INSTALL INSTALLED flush-readback-complete remove-install-media cold-boot\n"
        cold = b"DURABLE status=0 frames=0 block_errors=0 ticks=42\nDURABLE WORKLOAD OK\nABSD BOOT OK\n"
        n.check_disk(trust+write+stop, "INSTALL INSTALLED ")
        n.check_disk(trust+cold, "INSTALL PERSIST VERIFIED")
        for bad in (write+stop, trust+write, trust+write+stop+b"INSTALL REFUSED consent\n",
                    trust+write+stop.replace(b"clear", b"on")):
            with self.assertRaises(RuntimeError):
                n.check_disk(bad, "INSTALL INSTALLED ")
        with self.assertRaises(RuntimeError):
            n.check_disk(trust+cold.replace(b"errors=0", b"errors=1"), "INSTALL PERSIST VERIFIED")

    def test_eight_offline_commands(self):
        fixture = fixtures.ApparatusTests()
        mod = fixture.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            artifact, work = root/"artifact", root/"work"
            fixture.artifact_fixture(artifact)
            path = artifact/"PLAN.json"
            plan = json.loads(path.read_text())
            plan.update(negcap=True, policy="whole-disk-blank-only", sectors=6291456,
                        installed_kernel_line="durable=0 "+n.DISK_WORDS)
            path.write_text(json.dumps(plan))
            args = SimpleNamespace(artifact=artifact, work=work, execute=False, qemu="unused",
                                   ovmf_code=path, ovmf_vars=path,
                                   expected_plan_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            with mock.patch.object(mod.builder, "iso") as iso, mock.patch.object(mod, "run_qemu") as run:
                mod.prepare(args)
            run.assert_not_called()
            self.assertIn(n.DISK_WORDS, iso.call_args.args[2])
            cases = json.loads((work/"COMMANDS.json").read_text())
            self.assertEqual([c["case"] for c in cases], ["inspect", "wrong", "ambiguous",
                             "nonempty", "install", "repeat", "cold-first", "cold-second"])
            for c in cases:
                argv = c["argv"]
                self.assertEqual(argv[:2], ["/usr/local/bin/vm-admit", "run"])
                self.assertIn(n.MACHINE, argv)
                self.assertEqual(argv[argv.index("-cpu") + 1], "host,-rdrand,-rdseed")
                self.assertIn("kvm", argv)
                self.assertEqual("usb-storage" in " ".join(argv), not c["case"].startswith("cold-"))

    def test_worker(self):
        for marker in [b"ABSD PANIC", b"KERNEL FAULT vector=", b"INSTALL INCOMPLETE"]:
            with self.assertRaises(RuntimeError):
                n.clean(b"ABSD BOOT OK\n" + marker)

    def test_lease(self):
        cmd = n.lease("shared", "a"*40, HERE, HERE/"qmp", ["qemu-system-x86_64", "-accel", "kvm"])
        self.assertEqual(cmd[:2], ["/usr/local/bin/vm-admit", "run"])
        self.assertEqual(cmd[cmd.index("--")+1:], ["qemu-system-x86_64", "-accel", "kvm"])
        self.assertIn("--qmp", cmd)


if __name__ == "__main__":
    unittest.main()
