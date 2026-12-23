#!/usr/bin/env python3
"""Exercise operator composition and the real HTTPS host peer without an importer boot."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operator_image as image
import release_record

REVISION = "1" * 40
TREE = "2" * 40
PAYLOAD = b"new private executable"

class PrivateHttpsFetchTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="absd-https-operator-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        notice = Path("cports/awk/awk.LICENSE")
        (self.root / notice.parent).mkdir(parents=True)
        shutil.copyfile(Path(__file__).resolve().parent.parent / notice, self.root / notice)
        (self.root / "tls").mkdir()
        (self.root / "targets").mkdir()
        (self.root / "tls/Cargo.lock").write_bytes(b"lock")
        (self.root / "targets/x86_64-unknown-absd.json").write_bytes(b"target")
        commands = self.root / "commands"
        commands.mkdir()
        for name in image.NATIVE + ["absd-sh", "sh", "why"]:
            (commands / name).write_bytes(b"command")
        ports = self.root / "ports"
        ports.mkdir()
        for name in image.RUST_PORTS:
            (ports / name).write_bytes(b"port")
        self.cports = {name: b"cport" for name in set(image.PORTS) - set(image.RUST_PORTS)}
        self.binary = self.root / "https-fetch.elf"
        self.binary.write_bytes(PAYLOAD)
        self.record_path = self.root / "fetch-receipt.json"
        self.record = {
            "schema_version": 1, "source_revision": REVISION, "source_tree": TREE,
            "tracked_dirty": False, "untracked_source": False, "root_der": None,
            "service_selectors": None, "reused_client_sha256": None,
            "cargo_lock_sha256": self.digest(b"lock"), "target_sha256": self.digest(b"target"),
            "application": {"schema": "absd-https-fetch-build/1", "fixture_selectors": False},
            "outputs": {"https_fetch": {"path": str(self.binary), "sha256": self.digest(PAYLOAD), "bytes": len(PAYLOAD)}},
        }
        manual = self.root / "manpages"
        (manual / "cat1").mkdir(parents=True)
        (manual / "cat1/https-fetch.0").write_bytes(b"HTTPS-FETCH(1) private manual\n")
        (manual / "whatis").write_bytes(b"https-fetch(1) - download through a provisioned grant\n")

    @staticmethod
    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def files(self, private=None):
        self.record_path.write_text(json.dumps(self.record))
        with (
            mock.patch.dict(image.os.environ, {}, clear=True),
            mock.patch.object(image, "c_ports_installed", return_value=self.cports),
            mock.patch.object(image.native_c, "files", return_value=[]),
            mock.patch.object(image.manual_coverage, "check"),
            mock.patch.object(image.subprocess, "check_output", side_effect=[f"{REVISION}\n{TREE}\n", ""]),
        ):
            if private is None:
                return dict(image.system_files(self.root))
            return dict(image.system_files(self.root, private_https_fetch_receipt=private))

    def test_default_does_not_install_private_artifact_or_manual(self):
        files = self.files()
        self.assertNotIn("/bin/https-fetch", files)
        self.assertNotIn("/share/man/cat1/https-fetch.0", files)
        self.assertNotIn(b"https-fetch(1)", files["/share/man/whatis"])

    def test_opt_in_installs_only_the_receipted_client_and_manual_in_release_layout(self):
        files = self.files(self.record_path)
        self.assertEqual(files["/bin/https-fetch"], PAYLOAD)
        self.assertIn("/share/man/cat1/https-fetch.0", files)
        self.assertIn(b"https-fetch(1)", files["/share/man/whatis"])
        self.assertTrue(all(not name.startswith("/etc/") for name in files))
        layout = dict(release_record.release_layout(list(files.items()), "dev"))
        self.assertEqual(layout[release_record.physical("/bin/https-fetch", "dev")], PAYLOAD)

    def test_release_and_earlier_option_names_select_the_same_receipt(self):
        for flag in ("--https-fetch-receipt", "--private-https-fetch-receipt"):
            with self.subTest(flag=flag), mock.patch.object(image, "build") as build, mock.patch.object(
                    sys, "argv", ["operator_image.py", "build", "--kernel", "kernel", "--authorized-keys", "keys",
                                  flag, str(self.record_path), "out"]):
                image.main()
                self.assertEqual(build.call_args.kwargs["private_https_fetch_receipt"], self.record_path)

    def test_real_https_fetch_peer(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory(prefix="absd-https-fetch-peer-") as temporary:
            work = Path(temporary)
            ring = root / "tls/tree/ring"
            previous = ring.readlink() if ring.is_symlink() else None
            try:
                subprocess.run([
                    sys.executable, "-I", str(root / "scripts/stage-native-tls-fixture.py"),
                    "--stage", str(work / "ring"),
                    "--cargo-home", os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")),
                ], check=True)
                env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"))
                subprocess.run([
                    "cargo", "+1.95.0", "test", "--manifest-path", str(root / "tls/Cargo.toml"),
                    "--target", "x86_64-unknown-linux-gnu", "--locked", "--offline", "-j2",
                    "--lib", "--no-run",
                ], env=env, check=True)
                candidates = [
                    path for path in (work / "target/x86_64-unknown-linux-gnu/debug/deps").glob(
                        "absd_native_tls_fixture-*")
                    if path.is_file() and os.access(path, os.X_OK)
                ]
                self.assertEqual(len(candidates), 1, candidates)
                (work / "peer").mkdir()
                subprocess.run([
                    sys.executable, "-I", str(root / "scripts/test-https-fetch-peer.py"),
                    str(candidates[0]), "--scratch", str(work / "peer"),
                ], check=True)
                # As https-fetch is built: the compiled-in root store is the pinned one.
                pinned = subprocess.run([
                    "cargo", "+1.95.0", "test", "--manifest-path", str(root / "tls/Cargo.toml"),
                    "--target", "x86_64-unknown-linux-gnu", "--locked", "--offline", "-j2",
                    "--lib", "--features", "root-store", "roots::tests",
                ], env=env, check=True, capture_output=True, text=True)
                self.assertIn("the_compiled_store_is_the_pinned_one ... ok", pinned.stdout)
                self.assertIn("test result: ok. 2 passed", pinned.stdout)
            finally:
                if ring.is_symlink() and ring.readlink() == work / "ring/ring":
                    ring.unlink()
                    if previous is not None:
                        ring.symlink_to(previous, target_is_directory=True)

    def test_mismatched_source_fixture_controls_and_changed_binary_are_refused(self):
        for key, value in (("source_tree", "3"*40), ("tracked_dirty", True), ("root_der", {})):
            with self.subTest(key=key):
                original = self.record[key]
                self.record[key] = value
                with self.assertRaisesRegex(image.Failed, "HTTPS fetch receipt"):
                    self.files(self.record_path)
                self.record[key] = original
        self.binary.write_bytes(b"replaced")
        with self.assertRaisesRegex(image.Failed, "HTTPS fetch receipt"):
            self.files(self.record_path)

if __name__ == "__main__":
    unittest.main()
