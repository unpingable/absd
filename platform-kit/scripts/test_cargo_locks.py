#!/usr/bin/env python3
"""Exercise the lock gate with real, offline, dependency-free Cargo graphs."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

GATE = Path(__file__).with_name("check-cargo-locks.py")


class CargoLocks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="absd-lock-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "source"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def package(self, name):
        path = self.root / name
        (path / "src").mkdir(parents=True)
        (path / "src/lib.rs").write_text("")
        (path / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n[workspace]\n')
        subprocess.run(["cargo", "+1.95.0", "generate-lockfile", "--offline"],
                       cwd=path, check=True, capture_output=True)
        return path

    def gate(self):
        return subprocess.run(["python3", "-B", "-I", str(GATE), "--root", str(self.root)],
                              capture_output=True, text=True)

    def test_discovers_new_contexts_and_does_not_rewrite_locks(self):
        first = self.package("first")
        second = self.package("second")
        before = {p: (p / "Cargo.lock").read_bytes() for p in (first, second)}
        result = self.gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("contexts=2", result.stdout)
        self.assertIn("second/Cargo.lock", result.stdout)
        for path, data in before.items():
            self.assertEqual((path / "Cargo.lock").read_bytes(), data)

    def test_stale_edge_refuses_and_keeps_source_unchanged(self):
        app = self.package("app")
        self.package("dep")
        with (app / "Cargo.toml").open("a") as out:
            out.write('[dependencies]\ndep = { path = "../dep" }\n')
        before = (app / "Cargo.lock").read_bytes()
        result = self.gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("app/Cargo.lock", result.stdout + result.stderr)
        self.assertIn("--locked", result.stderr)
        self.assertNotIn("ABSD CARGO LOCKS OK", result.stdout)
        self.assertEqual((app / "Cargo.lock").read_bytes(), before)

    def test_unmapped_pin_refuses(self):
        self.package("app")
        pins = self.root / "pins"
        pins.mkdir()
        (pins / "future.Cargo.lock").write_text("version = 4\n")
        result = self.gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unmapped lock: pins/future.Cargo.lock", result.stderr)

    def test_missing_manifest_refuses(self):
        app = self.package("app")
        (app / "Cargo.toml").unlink()
        result = self.gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing manifest: app/Cargo.toml", result.stderr)

    def test_only_noncontexts_cannot_pass_without_running_metadata(self):
        pins = self.root / "pins"
        pins.mkdir()
        (pins / "library.Cargo.lock").write_text("version = 4\n")
        result = self.gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no maintained Cargo contexts", result.stderr)

    def test_shadow_lock_cannot_pass_as_its_parent_workspace(self):
        outer = self.package("outer")
        member = outer / "member"
        (member / "src").mkdir(parents=True)
        (member / "src/lib.rs").write_text("")
        (member / "Cargo.toml").write_text(
            '[package]\nname = "member"\nversion = "0.1.0"\nedition = "2024"\n')
        with (outer / "Cargo.toml").open("a") as out:
            out.write('members = ["member"]\n')
        subprocess.run(["cargo", "+1.95.0", "generate-lockfile", "--offline"],
                       cwd=outer, check=True, capture_output=True)
        (member / "Cargo.lock").write_text("version = 4\n")
        result = self.gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("metadata uses another lock: outer/member/Cargo.lock", result.stderr)


if __name__ == "__main__":
    unittest.main()
