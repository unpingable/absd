#!/usr/bin/env python3
"""Focused refusal checks needing neither a C kit nor fetched inputs."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

CLI = Path(__file__).with_name("ports-collection.py")


class CollectionTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.out = self.work / "stage"

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-I", CLI, *args], capture_output=True, text=True,
        )

    def build(self, name="sponge", target="x86_64-unknown-absd"):
        return self.cli(
            "build", name, "--target", target, "--distfiles", self.work,
            "--kit", self.work / "unavailable-kit", "--output", self.out,
        )

    def refused(self, result, diagnostic):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(diagnostic, result.stderr)

    def test_rejects_unknown_entry_and_target_before_output(self):
        self.refused(self.build(name="sqlite"), "invalid choice")
        self.refused(self.build(target="x86_64-unknown-linux-gnu"), "invalid choice")
        self.assertFalse(self.out.exists())

    def test_bad_source_refuses_before_build_or_stage(self):
        archive = self.work / "sbase/dl/sbase-0.1.tar.gz"
        archive.parent.mkdir(parents=True)
        archive.write_bytes(b"wrong bytes")
        for name in ("sponge", "cal", "tsort", "fold", "cols", "rev", "mktemp", "pathchk",
                     "basename", "sha512sum", "yes", "dd", "sha1sum"):
            with self.subTest(name=name):
                self.refused(self.build(name=name), "sbase-0.1.tar.gz: SHA-256 mismatch")
                self.assertFalse(self.out.exists())

    def test_neatvi_only_reads_its_own_distfile_pin_before_build(self):
        archive = self.work / "neatvi/dl/5f4a7d2f619ac808c1fa8a5d40c907032596ff55"
        archive.parent.mkdir(parents=True)
        archive.write_bytes(b"wrong Neatvi archive")
        self.refused(self.build(name="neatvi"), f"{archive.name}: SHA-256 mismatch")
        self.assertFalse(self.out.exists())

    def test_awk_only_reads_its_own_distfile_pin_before_build(self):
        archive = self.work / "awk/dl/20260426"
        archive.parent.mkdir(parents=True)
        archive.write_bytes(b"wrong Awk archive")
        self.refused(self.build(name="awk"), f"{archive.name}: SHA-256 mismatch against PIN")
        self.assertFalse(self.out.exists())

    def test_lua_refuses_a_modified_distfile_before_build_or_stage(self):
        pins = CLI.parent.parent / "cports/programs.tsv"
        release, = [row.split("\t")[1] for row in pins.read_text().splitlines()
                    if row.startswith("lua\t")]
        archive = self.work / "lua" / "dl" / f"lua-{release}.tar.gz"
        archive.parent.mkdir(parents=True)
        archive.write_bytes(b"wrong Lua archive")
        self.refused(self.build(name="lua"), f"{archive.name}: SHA-256 mismatch")
        self.assertFalse(self.out.exists())

    def test_stager_rejects_duplicate_active_pin_before_creating_roots(self):
        stager = self.work / "scripts/stage-cports.sh"
        stager.parent.mkdir()
        stager.write_bytes(CLI.with_name(stager.name).read_bytes())
        table = self.work / "cports/programs.tsv"
        table.parent.mkdir()
        pins = (CLI.parent.parent / "cports/programs.tsv").read_text()
        zlib, = [row for row in pins.splitlines() if row.startswith("zlib\t")]
        table.write_text(f"{pins.rstrip()}\n{zlib}\n")
        upstream = self.work / "upstream"
        env = dict(os.environ, ABSD_CPORTS_BUILD=str(self.out),
                   ABSD_CPORTS_UPSTREAM=str(upstream))
        for args in ((), ("--describe",)):
            with self.subTest(args=args):
                result = subprocess.run(
                    ["sh", stager, *args], env=env, capture_output=True, text=True,
                )
                self.refused(result, "duplicate active program: zlib")
                self.assertEqual(result.stdout, "")
                self.assertFalse(self.out.exists())
                self.assertFalse(upstream.exists())

    def stub_checkout(self, source_record, stamp=None):
        """Build cal with a private copy of the CLI beside a stub
        c_kit_source.py and one sbase pin naming an archive written here."""
        for name in ("checkout", "distfiles", "kit"):
            shutil.rmtree(self.work / name, ignore_errors=True)
        root = self.work / "checkout"
        (root / "scripts").mkdir(parents=True)
        (root / "userland").mkdir()
        cli = root / "scripts" / CLI.name
        cli.write_bytes(CLI.read_bytes())
        (root / "scripts/c_kit_source.py").write_text(
            "import sys\nif sys.argv[1] == 'source':\n    print(%r)\n" % json.dumps(source_record))
        archive = self.work / "distfiles/sbase/dl/sbase-0.1.tar.gz"
        archive.parent.mkdir(parents=True)
        archive.write_bytes(b"stub archive")
        digest = hashlib.sha256(b"stub archive").hexdigest()
        (root / "userland/PIN").write_text(
            f"sbase\t0.1\thttps://example.invalid/{archive.name}\t{digest}\tstub\n")
        kit = self.work / "kit"
        kit.mkdir()
        if stamp is not None:
            (kit / "BUILT-FROM").write_text(stamp)
        return subprocess.run(
            [sys.executable, "-B", "-I", cli, "build", "cal", "--target", "x86_64-unknown-absd",
             "--distfiles", self.work / "distfiles", "--kit", kit, "--output", self.out],
            capture_output=True, text=True,
        )

    def refused_in_one_line(self, result, diagnostic):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, f"ports-collection: {diagnostic}\n")
        self.assertEqual([path.name for path in self.work.iterdir()
                          if path.name.startswith(".ports-collection-")], [])
        self.assertFalse(self.out.exists())

    def test_incomplete_source_record_is_refused_without_traceback(self):
        for record in ({}, {"commit": "0" * 40}, {"dirty": "no"}, ["no"]):
            with self.subTest(record=record):
                result = self.stub_checkout(record)
                self.refused_in_one_line(result, "c_kit_source.py returned an unexpected source record")

    def test_kit_stamp_naming_an_absent_archive_is_refused_without_traceback(self):
        result = self.stub_checkout({"commit": "0" * 40, "dirty": "no"},
                                    stamp=f"source stub\nlib/libc.a {'0' * 64}\n")
        self.refused_in_one_line(result, "lib/libc.a: C kit archive named in BUILT-FROM is missing")

    def test_any_other_missing_field_is_a_refusal_line(self):
        spec = importlib.util.spec_from_file_location("ports_collection", CLI)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        def missing(path, expected):
            raise KeyError("artifact")
        with mock.patch.object(module, "verify", missing), \
                mock.patch.object(sys, "argv", [str(CLI), "verify", str(self.out), "0" * 64]), \
                self.assertRaises(SystemExit) as refusal:
            module.main()
        self.assertEqual(refusal.exception.code, "ports-collection: required field 'artifact' is missing")

    def test_existing_destination_is_preserved(self):
        self.out.mkdir()
        marker = self.out / "keep"
        marker.write_bytes(b"prior stage")
        self.refused(self.build(), "output already exists")
        self.assertEqual(list(self.out.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b"prior stage")

    def test_verify_requires_expected_identity_and_complete_manifest(self):
        self.out.mkdir()
        manifest = self.out / "ARTIFACT.json"
        data = json.dumps({"schema_version": 1}).encode()
        manifest.write_bytes(data)
        self.refused(self.cli("verify", self.out, "0" * 64), "artifact identity differs")
        self.refused(
            self.cli("verify", self.out, hashlib.sha256(data).hexdigest()),
            "invalid artifact manifest",
        )

    def fixture_stage(self, entry, upstream_notice):
        files = {
            f"bin/{entry}": 0o755,
            f"notices/{upstream_notice}": 0o644,
            "notices/Apache-2.0.txt": 0o644,
            "notices/COPYING.picolibc": 0o644,
            "notices/llvm-project.LICENSE": 0o644,
        }
        manifest = {}
        for relative, mode in files.items():
            path = self.out / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            data = relative.encode()
            path.write_bytes(data)
            path.chmod(mode)
            manifest[relative] = {
                "mode": mode, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            }
        record = {
            "entry": entry, "target": "x86_64-unknown-absd",
            "schema_version": 1, "files": manifest,
        }
        if entry == "minigzip":
            record["build_variant"] = "stock"
        data = json.dumps(record).encode()
        (self.out / "ARTIFACT.json").write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def test_verify_binds_the_complete_stage(self):
        identity = self.fixture_stage("minigzip", "zlib.LICENSE")
        verified = self.cli("verify", self.out, identity)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        extra = self.out / "bin/extra"
        extra.touch()
        self.refused(self.cli("verify", self.out, identity), "unexpected or missing staged entries")
        extra.unlink()
        exe = self.out / "bin/minigzip"
        exe.chmod(0o644)
        self.refused(self.cli("verify", self.out, identity), "unexpected staged mode")
        exe.chmod(0o755)
        exe.write_bytes(b"changed")
        self.refused(self.cli("verify", self.out, identity), "staged bytes differ")

    def test_verify_binds_lua_notice_and_executable(self):
        identity = self.fixture_stage("lua", "lua.LICENSE")
        verified = self.cli("verify", self.out, identity)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        notice = self.out / "notices/lua.LICENSE"
        notice.rename(notice.with_name("zlib.LICENSE"))
        self.refused(self.cli("verify", self.out, identity), "unexpected or missing staged entries")
        notice.with_name("zlib.LICENSE").rename(notice)
        notice.write_bytes(b"changed notice")
        self.refused(self.cli("verify", self.out, identity), "staged bytes differ")
        notice.write_bytes(b"notices/lua.LICENSE")
        (self.out / "bin/lua").unlink()
        self.refused(self.cli("verify", self.out, identity), "unexpected or missing staged entries")

    def test_verify_rejects_manifest_symlink(self):
        self.out.mkdir()
        outside = self.work / "outside"
        outside.write_bytes(b"{}")
        (self.out / "ARTIFACT.json").symlink_to(outside)
        self.refused(
            self.cli("verify", self.out, hashlib.sha256(b"{}").hexdigest()),
            "expected a regular file",
        )

    def test_zlib_fastest_is_minigzip_only_and_supplies_the_recipe_flag(self):
        result = self.cli(
            "build", "sponge", "--target", "x86_64-unknown-absd", "--distfiles", self.work,
            "--kit", self.work / "kit", "--output", self.out, "--zlib-fastest",
        )
        self.refused(result, "--zlib-fastest is only valid for minigzip")
        spec = importlib.util.spec_from_file_location("ports_collection_variant", CLI)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        from types import SimpleNamespace
        env = {}
        module.apply_zlib_variant(SimpleNamespace(entry="minigzip", zlib_fastest=True), env)
        self.assertEqual(env["ZLIB_EXTRA_FLAGS"], "-DFASTEST")
        env = {}
        module.apply_zlib_variant(SimpleNamespace(entry="minigzip", zlib_fastest=False), env)
        self.assertNotIn("ZLIB_EXTRA_FLAGS", env)

    def test_verify_rejects_an_unrecorded_minigzip_variant(self):
        identity = self.fixture_stage("minigzip", "zlib.LICENSE")
        path = self.out / "ARTIFACT.json"
        record = json.loads(path.read_text())
        record["build_variant"] = "unknown"
        data = json.dumps(record).encode()
        path.write_bytes(data)
        self.refused(self.cli("verify", self.out, hashlib.sha256(data).hexdigest()), "invalid minigzip build variant")


if __name__ == "__main__":
    unittest.main()
