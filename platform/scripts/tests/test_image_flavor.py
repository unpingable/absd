#!/usr/bin/env python3
"""The image selection is read from bytes (scripts/image_flavor.py)."""
from pathlib import Path
import hashlib
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import image_flavor as flavor  # noqa: E402

NEUTRAL = b"\x00SERVED READY boot=\x00SERVED NET \x00"
NO_SSH_WORKER = b"\x7fELF" + NEUTRAL + b"SERVED RECOVERY streak=\x00"
SSH_WORKER = NO_SSH_WORKER + b"SSH LISTENING port=\x00sshd: \x00sunset\x00/ssh/host_ed25519_seed\x00"
MANIFEST = "platform p\nkernel k\nworker absd-served-no-ssh.elf\niso 00\nfile aa /etc/hostname\n"


class Programs(unittest.TestCase):
    def test_a_worker_is_identified_by_its_bytes_not_its_name(self):
        flavor.worker(NO_SSH_WORKER, ssh=False, name="absd-served-no-ssh.elf")
        flavor.worker(SSH_WORKER, ssh=True, name="absd-served.elf")
        # The stale or mis-staged cases: each selection's file holding the other's ELF.
        with self.assertRaisesRegex(flavor.Refused, "absd-served-no-ssh.elf: 'sshd'"):
            flavor.worker(SSH_WORKER, ssh=False, name="absd-served-no-ssh.elf")
        with self.assertRaisesRegex(flavor.Refused, "no SSH listener line"):
            flavor.worker(NO_SSH_WORKER, ssh=True, name="absd-served.elf")
        with self.assertRaisesRegex(flavor.Refused, "not a served worker"):
            flavor.worker(b"\x7fELF something else", ssh=False)

    def test_every_forbidden_name_is_found_in_any_position(self):
        for bad in (b"sshd", b"SSHD", b"Sshd", b"service.sshd", b"/var/log/sshd.0", b"Sunset", b"libsunset",
                    b"absd-sftp", b"/ssh/authorized_keys", b"/ssh/host_ed25519_seed", b"SSH LISTENING port=22",
                    b"SSH RECOVERY streak=0", b"SSH NET link=up", b"LOCAL READY boot="):
            with self.subTest(bad=bad), self.assertRaises(flavor.Refused):
                flavor.program("x", b"prefix\x00" + bad + b"\x00suffix")
        for good in (b"SERVED READY", b"SERVED NET link=up", b"ssh-ed25519", b"/ssh", b"served: network",
                     b"service.served", b"/accounts/local-login", b"SSH", b"an SSH session"):
            with self.subTest(good=good):
                flavor.program("x", good)

    def test_the_short_name_counts_as_text_and_not_as_chance_bytes(self):
        # The first native build's ISO held these bytes in binary data.
        chance = bytes.fromhex("0075ff0e8a7239462873481b9a") + b"SShD" + bytes.fromhex("01ff0372e1")
        self.assertEqual(flavor.findings(chance), [])
        # Unprintable neighbours that are not both NUL, or a spelling nobody writes.
        for noise in (b"\x00\x01sshd\xff\xfe", b"\x01sShd is text\x00", b"\x00sshd:\x01", b"\x90\x90SSHD\x90\x90",
                      b"\x01sshd\x00"):
            with self.subTest(noise=noise):
                self.assertEqual(flavor.findings(noise), [])
        # Text, at the edge of the rule and at either end of the run.
        for text in (b"sshd", b"\x00sshd\x00\x00\x00\x00", b"\x00sshd: \x00", b"\x07sshd 123\x07", b"\x00123 sshd\x00", b"\x00/etc/sshd.conf\x00", b"\x00sshd\nssh\x00",
                     b"usage: svc status sshd"):
            with self.subTest(text=text):
                self.assertEqual([name for name, _, _ in flavor.findings(text)], ["sshd"])
        # The longer names are counted wherever they are.
        for anywhere in (b"\x00sunset\x00", b"\x01/ssh/x\x00", b"\xffSuNsEt\xff"):
            with self.subTest(anywhere=anywhere):
                self.assertTrue(flavor.findings(anywhere))

    def test_the_one_declared_exception_is_exact(self):
        flavor.program("absd-fsd-no-ssh.elf", b"\x00/ssh/local-login\x00/accounts/local-login\x00")
        # String constants in an ELF have no terminator, so the exception is
        # a prefix; every other path under /ssh/ is still refused.
        for near in (b"/ssh/local", b"/ssh/local-logi", b"/ssh/local_login", b"/ssh/authorized_keys"):
            with self.subTest(near=near), self.assertRaises(flavor.Refused):
                flavor.program("x", near)


class Image(unittest.TestCase):
    def out(self, *, manifest=MANIFEST, iso=b"ISO" + NO_SSH_WORKER, disk=b"DISK", files=None):
        temp = tempfile.TemporaryDirectory(prefix="image-flavor-")
        self.addCleanup(temp.cleanup)
        out = Path(temp.name)
        (out / "MANIFEST").write_text(manifest.replace("iso 00\n", f"iso {hashlib.sha256(iso).hexdigest()}\n"))
        (out / "absd-operator.iso").write_bytes(iso)
        (out / "absd-operator.img").write_bytes(disk)
        files = {"/etc/hostname": b"absd\n", "/accounts/local-login": b"ABSD-LOCAL-1 operator " + b"0" * 64 + b"\n",
                 "/releases/dev/bin/absd-sh": b"\x7fELF svc status served"} if files is None else files
        return out, (lambda image: files)

    def test_a_whole_no_ssh_image_passes_and_counts_what_it_read(self):
        out, tree = self.out()
        self.assertEqual(flavor.no_ssh_image(out, tree), 6)
        self.assertTrue(flavor.is_no_ssh(out))

    def test_one_stray_reference_anywhere_fails_the_image(self):
        cases = {
            "a command built with the stock selection": dict(files={"/releases/dev/bin/absd-sh": b"\x7fELF svc status sshd"}),
            "a rendered manual page": dict(files={"/releases/dev/share/man/cat8/afterboot.0": b"edit /etc/sshd.conf"}),
            "an SSH credential file": dict(files={"/ssh/authorized_keys": b"ssh-ed25519 AAAA"}),
            "the SSH worker in the ISO": dict(iso=b"ISO" + SSH_WORKER),
            "an init built with the stock selection in the ISO": dict(iso=b"ISO" + NO_SSH_WORKER + b"service=sshd state="),
            "bytes outside any file on the disk": dict(disk=b"DISK\x00/ssh/host_ed25519_seed"),
            "an ISO without the worker": dict(iso=b"ISO only"),
            "a manifest naming the SSH worker": dict(manifest=MANIFEST.replace("absd-served-no-ssh.elf", "absd-served.elf")),
            "a manifest with no worker": dict(manifest="platform p\n"),
            "a manifest that gained sshd.conf": dict(manifest=MANIFEST + "file bb /etc/sshd.conf\n"),
            "a manifest that gained keys": dict(manifest=MANIFEST + "file bb /ssh/authorized_keys\n"),
        }
        for name, change in cases.items():
            with self.subTest(name=name):
                out, tree = self.out(**change)
                with self.assertRaises(flavor.Refused):
                    flavor.no_ssh_image(out, tree)

    def test_an_ssh_image_is_not_taken_for_a_no_ssh_one(self):
        out, _ = self.out(manifest=MANIFEST.replace("absd-served-no-ssh.elf", "absd-served.elf"))
        self.assertFalse(flavor.is_no_ssh(out))
        (out / "MANIFEST").unlink()
        self.assertFalse(flavor.is_no_ssh(out))


if __name__ == "__main__":
    unittest.main()
