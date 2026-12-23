#!/usr/bin/env python3
"""Exercise the generic native package producer through its CLI."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts/package-artifact.py"
sys.path.insert(0, str(ROOT / "scripts"))
import restricted_input


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class ProducerTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.stage = self.work / "stage"

    def make_stage(self, marker=b""):
        files = {
            "bin/minigzip": (0o755, b"\x7fELF-stock-minigzip\n"),
            "notices/zlib.LICENSE": (0o644, b"zlib license\n" + marker),
            "notices/Apache-2.0.txt": (0o644, b"Apache\n"),
            "notices/COPYING.picolibc": (0o644, b"Picolibc\n"),
            "notices/llvm-project.LICENSE": (0o644, b"LLVM\n"),
        }
        records = {}
        for relative, (mode, data) in files.items():
            path = self.stage / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
            records[relative] = {"mode": mode, "bytes": len(data), "sha256": sha256(data)}
        receipt = {
            "schema_version": 1, "entry": "minigzip", "target": "x86_64-unknown-absd",
            "platform_commit": "c0dbcca691bbafcf29757827b524eb2f4d70180d",
            "distfiles": [{"source": "zlib", "version": "1.3.2", "sha256": "0" * 64}],
            "delivery": "standalone staged ELF", "coupling": "ABSD POSIX adapter",
            "runtime": "unobserved for this staged identity", "kit": {"files": {}},
            "host_tools": {}, "target_tools": {"clang": "18"}, "posix_sha256": "1" * 64,
            "gated_elf_sha256": records["bin/minigzip"]["sha256"],
            "matching_clean_target_rounds": 2, "build_variant": "stock", "files": records,
        }
        data = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
        (self.stage / "ARTIFACT.json").write_bytes(data)
        return sha256(data)

    def arguments(self, output, version="1.3.2-stock"):
        return [
            sys.executable, "-B", "-I", CLI, "ports", "--stage", self.stage,
            "--receipt-sha256", sha256((self.stage / "ARTIFACT.json").read_bytes()), "--output", output, "--version", version,
            "--source", "zlib 1.3.2 declared source", "--toolchain", "clang 18 declared toolchain",
            "--release", "dev", "--kernel-abi", "2", "--app-abi", "1", "--c-abi", "2",
            "--fsd-protocol", "3", "--fs-format", "2",
        ]

    def produce(self, output, version="1.3.2-stock", expected=0):
        result = subprocess.run(self.arguments(output, version), capture_output=True, text=True)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def read_package(self, path):
        raw = path.read_bytes()
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw)), mode="r:", format=tarfile.USTAR_FORMAT) as archive:
            members = {member.name: archive.extractfile(member).read() for member in archive if member.isfile()}
            self.assertTrue(all(member.isfile() for member in archive))
        manifest = tomllib.loads(members["absd-package.toml"].decode())
        return raw, members, manifest

    def test_ports_package_is_deterministic_and_binds_declared_receipt(self):
        receipt_id = self.make_stage()
        first = self.work / "first.tgz"
        second = self.work / "second.tgz"
        one = self.produce(first)
        self.produce(second)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(one.stdout.strip(), f"PACKAGE ARTIFACT sha256={sha256(first.read_bytes())}")
        raw, members, manifest = self.read_package(first)
        self.assertEqual(raw[4:8], bytes(4))
        self.assertEqual(manifest["receipt_sha256"], receipt_id)
        self.assertEqual(sha256(members["root/ARTIFACT.json"]), receipt_id)
        self.assertEqual(manifest["entrypoint"], "root/bin/minigzip")
        self.assertEqual(manifest["authority"], "stdio-only")
        self.assertEqual(manifest["publisher"], "unauthenticated")
        self.assertFalse(manifest["restricted_input"])
        for relative, expected in manifest["files"].items():
            self.assertEqual(sha256(members[relative]), expected)
        restricted_input.require_publishable_bytes(raw, "ordinary package")

    def test_variant_changes_artifact_identity_without_changing_input_receipt(self):
        self.make_stage()
        stock = self.work / "stock.tgz"
        fastest = self.work / "fastest.tgz"
        self.produce(stock)
        self.produce(fastest, "1.3.2-fastest")
        _, stock_members, _ = self.read_package(stock)
        _, fastest_members, _ = self.read_package(fastest)
        self.assertNotEqual(sha256(stock_members["absd-package.toml"]), sha256(fastest_members["absd-package.toml"]))
        self.assertEqual(stock_members["root/ARTIFACT.json"], fastest_members["root/ARTIFACT.json"])

    def test_changed_stage_is_refused_without_publishing_output(self):
        self.make_stage()
        output = self.work / "changed.tgz"
        (self.stage / "bin/minigzip").write_bytes(b"changed after receipt")
        result = self.produce(output, expected=1)
        self.assertIn("staged bytes differ", result.stderr)
        self.assertFalse(output.exists())

    def test_independent_producer_uses_the_same_archive_contract(self):
        executable = self.work / "witness"
        executable.write_bytes(b"\x7fELF-independent-witness")
        receipt = self.work / "INDEPENDENT.json"
        receipt.write_bytes(b'{"declared":"independent"}\n')
        notice = self.work / "NOTICE"
        notice.write_bytes(b"independent notice\n")
        output = self.work / "witness.tgz"
        result = subprocess.run([
            sys.executable, "-B", "-I", CLI, "independent", "--executable", executable,
            "--receipt", receipt, "--receipt-sha256", sha256(receipt.read_bytes()),
            "--notice", notice, "--output", output, "--name", "pkg-authority-witness",
            "--version", "1", "--source", "declared independent source",
            "--toolchain", "declared independent toolchain", "--release", "dev",
            "--kernel-abi", "2", "--app-abi", "1", "--c-abi", "2",
            "--fsd-protocol", "3", "--fs-format", "2",
        ], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        _, members, manifest = self.read_package(output)
        self.assertEqual(manifest["name"], "pkg-authority-witness")
        self.assertEqual(manifest["entrypoint"], "root/bin/pkg-authority-witness")
        self.assertEqual(members["root/notices/NOTICE"], b"independent notice\n")
        self.assertEqual(manifest["receipt_sha256"], sha256(receipt.read_bytes()))

    def test_restricted_input_is_marked_and_still_not_publishable(self):
        self.make_stage(restricted_input.MARKER)
        output = self.work / "restricted.tgz"
        self.produce(output)
        raw, _, manifest = self.read_package(output)
        self.assertTrue(manifest["restricted_input"])
        self.assertTrue(restricted_input._gzip_marker_present(raw))
        with self.assertRaises(restricted_input.Refused):
            restricted_input.require_publishable_bytes(raw, "restricted package")


if __name__ == "__main__":
    unittest.main()
