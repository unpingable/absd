import hashlib
import pathlib
import shlex
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def run(*args, env=None):
    completed = subprocess.run(
        ["nice", "-n", "10", "taskset", "-c", "0,1,6,7", *args],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    if completed.returncode:
        raise AssertionError(f"command failed ({completed.returncode}): {' '.join(args)}\n{completed.stdout}")
    return completed.stdout


USB_KEYBOARD_REFUSALS = (
    "smp-ap-rt-refuse",
    "smp-ap-user-refuse",
    "smp-created-stop",
    "smp-kernel-only",
    "smp-lifecycle",
    "smp-operator",
    "smp-user-bench",
    "smp-user-pressure",
    "smp-user-startup",
    "smp-user-test",
    "xhci-controller",
    "xhci-probe",
)


def assert_admitted_boot_options(options):
    normalized = {option.split("=", 1)[0] for option in options}
    if "usb-keyboard" not in normalized:
        return
    refused = sorted(normalized.intersection(USB_KEYBOARD_REFUSALS))
    if refused:
        raise AssertionError(f"USB KEYBOARD REFUSED combination=ap-or-probe: {', '.join(refused)}")


def iso_boot_options(iso):
    with tempfile.TemporaryDirectory() as tmp:
        config = pathlib.Path(tmp) / "grub.cfg"
        run(
            "xorriso",
            "-osirrox",
            "on",
            "-indev",
            str(iso),
            "-extract",
            "/boot/grub/grub.cfg",
            str(config),
        )
        for line in config.read_text().splitlines():
            if line.strip().startswith("multiboot2 "):
                return shlex.split(line.strip())[2:]
    raise AssertionError("ISO has no multiboot2 command")


class MwmBuildTests(unittest.TestCase):
    def test_usb_keyboard_refused_combinations(self):
        for option in USB_KEYBOARD_REFUSALS:
            with self.subTest(option=option), self.assertRaisesRegex(AssertionError, "ap-or-probe"):
                assert_admitted_boot_options(["mwm-demo", "usb-keyboard", option])

    def test_protocol_and_experiment_elf_iso_identities(self):
        run("make", "mwm-protocol-test", "mwm-demo-iso", "mwm-fault-iso")
        receipts = {}
        for phase in ("demo", "fault"):
            lines = (ROOT / f"build/mwm/{phase}.sha256").read_text().splitlines()
            self.assertEqual(len(lines), 4)
            records = []
            for line in lines:
                digest, name = line.split(maxsplit=1)
                path = pathlib.Path(name.lstrip("*"))
                if not path.is_absolute():
                    path = ROOT / path
                self.assertTrue(path.is_file(), path)
                self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())
                records.append((digest, path))
            self.assertEqual(records[0][1].name, "mwm.elf")
            self.assertEqual(records[1][1].name, "init.elf")
            self.assertNotEqual(records[0][0], records[1][0])
            self.assertEqual(records[0][1].read_bytes()[:5], b"\x7fELF\x02")
            self.assertEqual(records[1][1].read_bytes()[:5], b"\x7fELF\x02")
            self.assertEqual(records[3][1], ROOT / f"build/mwm/{phase}.iso")
            receipts[phase] = records
        self.assertEqual(receipts["demo"][2][0], receipts["fault"][2][0])
        self.assertNotEqual(receipts["demo"][3][0], receipts["fault"][3][0])

    def test_ordinary_userspace_build_has_no_mwm_elf_or_route(self):
        run("sh", "scripts/build-user.sh", "build/mwm-default/user")
        self.assertFalse((ROOT / "build/mwm-default/user/mwm.elf").exists())
        init = (ROOT / "build/mwm-default/user/init.elf").read_bytes()
        self.assertNotIn(b"MWM LAST CLOSE MASK", init)
        self.assertNotIn(b"MWM SUCCESSOR OPEN", init)

    def test_session_and_stock_selection(self):
        run("sh", "scripts/build-user.sh", "build/mwm-default/user")
        self.assertFalse((ROOT / "build/mwm-default/user/mwm_session_client.elf").exists())
        init = (ROOT / "build/mwm-default/user/init.elf").read_bytes()
        self.assertNotIn(b"MWM SESSION", init)
        run("make", "mwm-session-iso")
        self.assertTrue((ROOT / "build/session/session.iso").is_file())
        lines = (ROOT / "build/session/artifacts.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 3)
        records = []
        for line in lines:
            digest, name = line.split(maxsplit=1)
            path = pathlib.Path(name.lstrip("*"))
            if not path.is_absolute():
                path = ROOT / path
            self.assertTrue(path.is_file(), path)
            self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())
            records.append((digest, path))
        self.assertEqual(records[0][1].name, "mwm_session_client.elf")
        self.assertEqual(records[1][1].name, "absd-kernel")
        self.assertEqual(records[2][1], ROOT / "build/session/session.iso")
        self.assertNotEqual(records[0][0], records[1][0])
        assert_admitted_boot_options(iso_boot_options(records[2][1]))


if __name__ == "__main__":
    unittest.main()
