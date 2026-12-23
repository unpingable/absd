#!/usr/bin/env python3
"""Run native package parser and store contracts through the host pkg binary."""
import argparse
import fcntl
import gzip
from hashlib import sha256
import io
import json
import os
import resource
from pathlib import Path
import select
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import unittest.mock
import zlib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-absd"
HOST = "x86_64-unknown-linux-gnu"


def build_host_pkg(target_dir, unit_tests=False):
    target_dir = target_dir.resolve()
    env = {key: value for key, value in os.environ.items() if key not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
    if not all((ROOT / path).is_file() for path in (
        "target/absd-utils-source/Cargo.toml",
    )):
        subprocess.run(["sh", "scripts/stage-utils.sh"], cwd=ROOT, env=env, check=True)
    args = ["--offline", "--locked", "--release", "--target", HOST, "--target-dir", target_dir]
    binaries = ["--bin", "pkg"]
    if unit_tests:
        binaries.extend(["--bin", "ls"])
    subprocess.run(["cargo", "+1.95.0", "build", *args, *binaries], cwd=ROOT, env=env, check=True)
    if unit_tests:
        subprocess.run(["cargo", "+1.95.0", "test", *args, "--bin", "pkg"], cwd=ROOT, env=env, check=True)
    return target_dir / HOST / "release/pkg"


def digest(data):
    return sha256(data).hexdigest()


def elf(revision=1):
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    image = 0x8000400000
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1,
                         image, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 4096, image, image, 1, 1, 4096)
    return (header + load).ljust(4096, bytes(1)) + bytes([revision])


def manifest(program, **changes):
    receipt = b'{"declared":"ports receipt"}\n'
    values = {
        "format": "1", "name": '"minigzip"', "version": '"1.3.2-stock"',
        "target": f'"{TARGET}"', "profile": '"operator"', "entrypoint": '"root/bin/minigzip"',
        "release": '"dev"', "kernel_abi": "2", "app_abi": "1", "c_abi": "2",
        "fsd_protocol": "3", "fs_format": "2", "provider": '"static-absd-stdio"',
        "authority": '"stdio-only"', "publisher": '"unauthenticated"',
        "source": '"declared zlib source"', "receipt": '"root/ARTIFACT.json"',
        "receipt_sha256": f'"{digest(receipt)}"', "toolchain": '"declared clang 18"',
        "restricted_input": "false",
    }
    values.update(changes)
    lines = [f"{key} = {value}" for key, value in values.items()]
    lines += ["", "[files]", f'"root/bin/minigzip" = "{digest(program)}"',
              f'"root/ARTIFACT.json" = "{digest(receipt)}"']
    return ("\n".join(lines) + "\n").encode(), receipt


def declare(metadata, name, data):
    return metadata + f'{json.dumps(name)} = "{digest(data)}"\n'.encode()


def ustar(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        for entry in entries:
            name, mode, data = entry[:3]
            info = tarfile.TarInfo(name)
            info.mode = mode
            if len(entry) > 3:
                info.type = entry[3]
            if len(entry) > 4:
                info.uid = entry[4]
            if info.isfile():
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            else:
                info.size = 0
                archive.addfile(info)
    return output.getvalue()


class PackageTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.case = Path(temporary.name)
        self.home = self.case / "operator"
        self.home.mkdir()
        self.store = self.home / ".pkg"

    def pkg(self, *args, code=0):
        result = subprocess.run([BINARY, *map(str, args)], text=True, capture_output=True,
                                env={**os.environ, "ABSD_PKG_TEST_HOME": str(self.home)})
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result

    def package(self, name="stock.tgz", program=None, manifest_bytes=None, extra=(), raw=None):
        program = elf() if program is None else program
        metadata, receipt = (manifest(program) if manifest_bytes is None else (manifest_bytes, b'{"declared":"ports receipt"}\n'))
        path = self.case / name
        if raw is None:
            entries = [("absd-package.toml", 0o644, metadata),
                       ("root/bin/minigzip", 0o755, program),
                       ("root/ARTIFACT.json", 0o644, receipt), *extra]
            raw = gzip.compress(ustar(entries), mtime=0)
        path.write_bytes(raw)
        return path, digest(raw), digest(metadata)

    def install(self, name="stock.tgz", **kwargs):
        archive, transfer, artifact = self.package(name, **kwargs)
        result = self.pkg("install", archive, transfer)
        self.assertEqual(result.stdout.strip(), artifact)
        return artifact

    def install_variant(self, revision, label):
        program = elf(revision)
        metadata = manifest(program, version=json.dumps(label))[0]
        return self.install(f"{label}.tgz", program=program, manifest_bytes=metadata)

    def selection(self):
        return (self.store / "profiles/operator/minigzip").read_bytes()

    def snapshot(self):
        if not self.store.exists():
            return None
        return {str(path.relative_to(self.store)): (stat.S_IFMT(path.lstat().st_mode), path.read_bytes() if path.is_file() else b"")
                for path in self.store.rglob("*")}

    def test_inspect_before_install(self):
        archive, transfer, artifact = self.package()
        preview = self.pkg("inspect", archive).stdout
        self.assertEqual(preview, self.pkg("inspect", archive, transfer).stdout)
        self.assertIn(f"archive-sha256 {transfer}", preview)
        self.assertIn("publisher unauthenticated", preview)
        self.assertIn("entrypoint root/bin/minigzip", preview)
        self.assertFalse(self.pkg("inspect", archive, "0" * 64, code=1).stdout)
        self.assertFalse(self.store.exists())
        self.pkg("install", archive, transfer)
        self.assertTrue(preview.startswith(self.pkg("info", artifact).stdout))

    def test_install_inspect_and_readback(self):
        artifact = self.install()
        self.assertTrue((self.store / "format").read_bytes() == b"1\n")
        listing = self.pkg("list").stdout
        self.assertEqual(listing, f"minigzip 1.3.2-stock {artifact}\n")
        info = self.pkg("info", artifact).stdout
        self.assertIn("entrypoint root/bin/minigzip", info)
        self.assertIn("declared-source declared zlib source", info)
        self.assertIn("declared-toolchain declared clang 18", info)
        self.assertIn("publisher unauthenticated", info)
        self.assertIn("restricted-input false", info)
        self.assertEqual(self.pkg("status").stdout, "clean\n")
        self.pkg("verify", self.case / "stock.tgz", digest((self.case / "stock.tgz").read_bytes()))
        self.assertFalse((self.store / "profiles/operator/minigzip").exists())

    def data_package(self, name="data.tgz", mode=0o644, payload=None, **changes):
        fixture = os.environ.get("ABSD_PKG_TEST_FREEDOOM_ZIP")
        if payload is not None:
            data = payload
        elif fixture:
            with zipfile.ZipFile(fixture) as release:
                data = release.read("freedoom-0.13.0/freedoom1.wad")
            self.assertEqual(digest(data), "7323bcc168c5a45ff10749b339960e98314740a734c30d4b9f3337001f9e703d")
        else:
            data = (b"IWAD" + bytes(range(256)) * 112481)[:28795076]
        if payload is None:
            self.assertEqual(len(data), 28795076)
        entry = "root/data/freedoom1.wad"
        values = dict(kind='"data"', name='"freedoom"', entrypoint='""',
                      authority='"none"', provider='"data"')
        values.update(changes)
        metadata, receipt = manifest(b"", **values)
        metadata = b"\n".join(line for line in metadata.split(b"\n")
                               if not line.startswith(b'"root/bin/minigzip"'))
        metadata = declare(metadata, entry, data)
        raw = gzip.compress(ustar([("absd-package.toml", 0o644, metadata),
                                   (entry, mode, data),
                                   ("root/ARTIFACT.json", 0o644, receipt)]), mtime=0)
        archive, transfer, artifact = self.package(name, raw=raw, manifest_bytes=metadata)
        return archive, transfer, artifact, entry, digest(data)

    def test_large_data_install_is_verified_and_cannot_run(self):
        archive, transfer, artifact, entry, expected = self.data_package()
        self.assertEqual(self.pkg("verify", archive, transfer).stdout.strip(), artifact)
        self.assertEqual(self.pkg("install", archive, transfer).stdout.strip(), artifact)
        payload = self.store / "artifacts" / artifact / entry
        self.assertEqual(digest(payload.read_bytes()), expected)
        self.assertFalse(payload.stat().st_mode & 0o111)
        self.assertIn("authority none", self.pkg("info", artifact).stdout)
        self.pkg("select", "freedoom", artifact)
        before = self.snapshot()
        denied = self.pkg("run", "freedoom", code=1)
        self.assertIn("data package is not executable", denied.stderr)
        self.assertEqual(self.snapshot(), before)
        self.pkg("deselect", "freedoom")
        self.pkg("remove", artifact)
        self.assertEqual(self.pkg("list").stdout, "")

    def test_data_executable_declarations_refuse_without_mutation(self):
        for changes, diagnostic in (
            (dict(mode=0o755, payload=b"data"), "unexpected payload file mode"),
            (dict(entrypoint='"root/bin/other"', payload=b"data"), "invalid package artifact kind"),
            (dict(authority='"stdio-only"', payload=b"data"), "invalid package artifact kind"),
            (dict(payload=elf()), "data package contains an ELF object"),
        ):
            with self.subTest(changes=changes):
                archive, transfer, *_ = self.data_package(**changes)
                refused = self.pkg("install", archive, transfer, code=1)
                self.assertIn(diagnostic, refused.stderr)
                self.assertFalse(self.store.exists())

    def test_graphical_package_needs_the_managed_shell(self):
        metadata, _ = manifest(elf(), authority='"graphical"',
                               provider='"static-absd-foreground"')
        artifact = self.install(manifest_bytes=metadata)
        self.pkg("select", "minigzip", artifact)
        before = self.snapshot()
        refused = self.pkg("run", "minigzip", code=1)
        self.assertIn("minigzip: graphical foreground authority", refused.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_over_quota_refuses_before_staging(self):
        archive, transfer, *_ = self.data_package()
        with unittest.mock.patch.dict(os.environ, {"ABSD_PKG_TEST_STORE_BYTES": "1048576"}):
            refused = self.pkg("install", archive, transfer, code=1)
        self.assertIn("package store quota", refused.stderr)
        self.assertFalse(self.store.exists())

        self.install()
        before = self.snapshot()
        # The WAD, manifest and receipt fit by themselves. The installed
        # program pushes the aggregate over the same block-rounded quota.
        data_bytes = ((28795076 + 4095) // 4096 + 2) * 4096
        with unittest.mock.patch.dict(os.environ, {"ABSD_PKG_TEST_STORE_BYTES": str(data_bytes)}):
            refused = self.pkg("install", archive, transfer, code=1)
        self.assertIn("package store quota", refused.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_interrupted_ingest_recovers_and_can_retry(self):
        self.install()
        archive, transfer, artifact, *_ = self.data_package()
        before = self.snapshot()
        def limit_output():
            resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
        result = subprocess.run([BINARY, "install", archive, transfer], preexec_fn=limit_output,
                                env={**os.environ, "ABSD_PKG_TEST_HOME": str(self.home)},
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, -signal.SIGXFSZ, result.stdout + result.stderr)
        self.assertTrue((self.store / "pending-install").is_dir())
        self.assertFalse((self.store / "artifacts" / artifact).exists())
        self.pkg("recover")
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.pkg("install", archive, transfer).stdout.strip(), artifact)

    def test_duplicate_install_requires_complete_readback(self):
        artifact = self.install()
        archive = self.case / "stock.tgz"
        self.pkg("install", archive, digest(archive.read_bytes()))
        payload = self.store / "artifacts" / artifact / "root/bin/minigzip"
        payload.write_bytes(elf(2))
        self.pkg("info", artifact, code=1)
        self.pkg("install", archive, digest(archive.read_bytes()), code=1)

    def test_list_reports_a_corrupt_artifact_and_shows_other_entries(self):
        one = self.install_variant(1, "1.3.2-stock")
        two = self.install_variant(2, "1.3.2-fastest")
        (self.store / "artifacts" / one / "root/bin/minigzip").write_bytes(b"corrupt")
        result = self.pkg("list", code=1)
        self.assertIn(two, result.stdout)
        self.assertNotIn(one, result.stdout)
        self.assertIn(one, result.stderr)

    def test_wrong_transfer_digest_never_creates_store(self):
        archive, _, _ = self.package()
        self.pkg("install", archive, "0" * 64, code=1)
        self.assertFalse(self.store.exists())

    def test_hostile_archives_refuse_with_zero_store_mutation(self):
        good_manifest, receipt = manifest(elf())
        valid = [("absd-package.toml", 0o644, good_manifest),
                 ("root/bin/minigzip", 0o755, elf()), ("root/ARTIFACT.json", 0o644, receipt)]
        link = tarfile.TarInfo("root/bin/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "minigzip"
        cases = {
            "traversal": [("absd-package.toml", 0o644, declare(good_manifest, "root/../outside", b"bad")),
                          ("root/bin/minigzip", 0o755, elf()), ("root/ARTIFACT.json", 0o644, receipt),
                          ("root/../outside", 0o644, b"bad")],
            "absolute": [("absd-package.toml", 0o644, declare(good_manifest, "/root/bin/absolute", b"bad")),
                         ("root/bin/minigzip", 0o755, elf()), ("root/ARTIFACT.json", 0o644, receipt),
                         ("/root/bin/absolute", 0o644, b"bad")],
            "symlink": [("absd-package.toml", 0o644, declare(good_manifest, "root/bin/link", b"")),
                        ("root/bin/minigzip", 0o755, elf()), ("root/ARTIFACT.json", 0o644, receipt),
                        ("root/bin/link", 0o644, b"", tarfile.SYMTYPE)],
            "explicit-directory": valid + [("root/bin", 0o755, b"", tarfile.DIRTYPE)],
            "owner": [valid[0], ("root/bin/minigzip", 0o755, elf(), tarfile.REGTYPE, 1), valid[2]],
            "mode": [valid[0], ("root/bin/minigzip", 0o777, elf()), valid[2]],
            "undeclared-extra": valid + [("root/extra", 0o644, b"extra")],
            "duplicate": valid + [("root/bin/minigzip", 0o755, elf())],
        }
        # Keep manifest construction independent for the hash mismatch case.
        mismatch = manifest(elf())[0].replace(digest(elf()).encode(), b"0" * 64)
        cases["bad-file-hash"] = [("absd-package.toml", 0o644, mismatch), valid[1], valid[2]]
        for name, entries in cases.items():
            with self.subTest(name=name):
                raw = gzip.compress(ustar(entries), mtime=0)
                archive, transfer, _ = self.package(f"{name}.tgz", raw=raw)
                self.pkg("install", archive, transfer, code=1)
                self.assertFalse(self.store.exists())

    def test_gzip_header_trailer_and_expansion_refusals(self):
        archive, transfer, _ = self.package()
        good = archive.read_bytes()
        damaged = {
            "crc": good[:-8] + bytes([good[-8] ^ 1]) + good[-7:],
            "isize": good[:-1] + bytes([good[-1] ^ 1]),
            "trailing": good + b"trailing",
            "missing-fname": good[:3] + bytes([good[3] | 8]) + good[4:],
            "bad-extra": good[:3] + bytes([good[3] | 4]) + good[4:10] + b"\x04\x00RI" + good[10:],
        }
        for name, raw in damaged.items():
            with self.subTest(name=name):
                path = self.case / f"{name}.tgz"
                path.write_bytes(raw)
                self.pkg("install", path, digest(raw), code=1)
                self.assertFalse(self.store.exists())
        inflated = gzip.compress((good_manifest := manifest(elf())[0]) + bytes(4 << 20), mtime=0)
        path = self.case / "expansion.tgz"
        path.write_bytes(inflated)
        self.pkg("install", path, digest(inflated), code=1)
        self.assertFalse(self.store.exists())

    def test_tar_checksum_and_manifest_contradictions(self):
        raw_tar = bytearray(ustar([("absd-package.toml", 0o644, manifest(elf())[0]),
                                  ("root/bin/minigzip", 0o755, elf()),
                                  ("root/ARTIFACT.json", 0o644, b'{"declared":"ports receipt"}\n')]))
        raw_tar[0] ^= 1
        raw = gzip.compress(raw_tar, mtime=0)
        archive, transfer, _ = self.package("checksum.tgz", raw=raw)
        self.pkg("install", archive, transfer, code=1)
        self.assertFalse(self.store.exists())
        duplicate_key = manifest(elf())[0].replace(b"\n[files]", b'\nname = "duplicate"\n\n[files]')
        nested = manifest(elf())[0] + b'[files.nested]\nkey = "value"\n'
        wrong_abi = manifest(elf(), kernel_abi="99")[0]
        for name, metadata in (("duplicate-key", duplicate_key), ("nested", nested), ("wrong-abi", wrong_abi)):
            with self.subTest(name=name):
                archive, transfer, _ = self.package(f"{name}.tgz", manifest_bytes=metadata)
                self.pkg("install", archive, transfer, code=1)
                self.assertFalse(self.store.exists())

    def test_invalid_elf_and_store_format_fail_closed(self):
        archive, transfer, _ = self.package("bad-elf.tgz", program=b"not an ELF")
        self.pkg("install", archive, transfer, code=1)
        self.assertFalse(self.store.exists())
        self.store.mkdir()
        (self.store / "format").write_bytes(b"99\n")
        self.pkg("list", code=1)
        self.assertEqual((self.store / "format").read_bytes(), b"99\n")

    def test_recover_repairs_empty_format_only_under_store_lock(self):
        self.store.mkdir()
        marker = self.store / "format"
        marker.write_bytes(b"2\n")
        for command in ("status", "list", "recover"):
            result = self.pkg(command, code=1)
            self.assertIn("unsupported package store format", result.stderr)
        self.assertEqual(marker.read_bytes(), b"2\n")

        marker.write_bytes(b"")
        with (self.store / "lock").open("wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            before = self.snapshot()
            self.assertIn("package store is busy", self.pkg("recover", code=1).stderr)
            self.assertEqual(self.snapshot(), before)

        self.pkg("recover")
        self.assertEqual(marker.read_bytes(), b"1\n")
        self.assertEqual(self.pkg("status").stdout, "clean\n")
        self.assertEqual(self.pkg("list").stdout, "")

    def test_missing_format_does_not_reinitialize_an_existing_store(self):
        self.install()
        (self.store / "format").unlink()
        before = self.snapshot()
        self.pkg("recover", code=1)
        self.assertEqual(self.snapshot(), before)

    def test_list_info_and_status_do_not_mutate_a_read_only_store(self):
        artifact = self.install()
        for path in sorted(self.store.rglob("*"), reverse=True):
            path.chmod(0o444 if path.is_file() else 0o555)
        self.store.chmod(0o555)
        def restore():
            for path in self.store.rglob("*"):
                if path.is_dir():
                    path.chmod(0o755)
            self.store.chmod(0o755)
        self.addCleanup(restore)
        before = self.snapshot()
        self.assertIn(artifact, self.pkg("list").stdout)
        self.assertIn("minigzip", self.pkg("info", artifact).stdout)
        self.assertEqual(self.pkg("status").stdout, "clean\n")
        self.assertEqual(self.snapshot(), before)

    def test_select_rollback_forget_previous_and_deselect(self):
        one = self.install_variant(1, "1.3.2-stock")
        two = self.install_variant(2, "1.3.2-fastest")
        self.pkg("select", "minigzip", one)
        self.assertEqual(self.selection(), f"{one}\n\n".encode())
        self.pkg("select", "minigzip", two)
        self.assertEqual(self.selection(), f"{two}\n{one}\n".encode())
        self.pkg("select", "minigzip", two)
        self.assertEqual(self.selection(), f"{two}\n{one}\n".encode())
        self.pkg("rollback", "minigzip")
        self.assertEqual(self.selection(), f"{one}\n{two}\n".encode())
        self.pkg("forget-previous", "minigzip")
        self.assertEqual(self.selection(), f"{one}\n\n".encode())
        self.pkg("rollback", "minigzip", code=1)
        self.pkg("select", "minigzip", two)
        self.pkg("deselect", "minigzip")
        self.assertFalse((self.store / "profiles/operator/minigzip").exists())
        for artifact in (one, two):
            self.assertIn(artifact, self.pkg("list").stdout)

    def test_selection_refuses_wrong_artifact_or_malformed_record(self):
        one = self.install_variant(1, "1.3.2-stock")
        self.pkg("select", "other", one, code=1)
        self.assertFalse((self.store / "profiles/operator/other").exists())
        self.pkg("select", "minigzip", "0" * 64, code=1)
        self.pkg("select", "minigzip", one)
        before = self.selection()
        for raw in (b"partial", (one + "\n").encode(), (one + "\n" + one + "\n").encode()):
            (self.store / "profiles/operator/minigzip").write_bytes(raw)
            self.pkg("forget-previous", "minigzip", code=1)
            (self.store / "profiles/operator/minigzip").write_bytes(before)
        self.assertEqual(self.selection(), before)

    def test_recognized_pending_state_recovers_under_next_mutation_lock(self):
        one = self.install_variant(1, "1.3.2-stock")
        two = self.install_variant(2, "1.3.2-fastest")
        self.pkg("select", "minigzip", one)
        pending = self.store / "pending-selection"
        pending.write_bytes(f"{two}\n{one}\n".encode())
        self.pkg("forget-previous", "minigzip")
        self.assertFalse(pending.exists())
        self.assertEqual(self.selection(), f"{one}\n\n".encode())
        pending.mkdir()
        result = self.pkg("select", "minigzip", two, code=1)
        self.assertIn("pkg status", result.stderr)
        self.assertTrue(pending.is_dir())
        self.assertEqual(self.selection(), f"{one}\n\n".encode())
        pending.rmdir()
        self.pkg("recover")
        self.pkg("select", "minigzip", two)
        self.assertEqual(self.selection(), f"{two}\n{one}\n".encode())

    def test_pending_install_recovery_preserves_unrecognized_objects(self):
        artifact = self.install()
        committed = self.store / "artifacts" / artifact
        stage = self.store / "pending-install"
        (stage / "root/bin").mkdir(parents=True)
        (stage / "absd-package.toml").write_bytes((committed / "absd-package.toml").read_bytes())
        (stage / "root/bin/minigzip").write_bytes(b"partial")
        unexpected = stage / "unrelated"
        unexpected.write_bytes(b"keep")
        self.pkg("recover", code=1)
        self.assertEqual(unexpected.read_bytes(), b"keep")
        unexpected.unlink()
        self.pkg("recover")
        self.assertFalse(stage.exists())
        self.assertIn(artifact, self.pkg("list").stdout)

    def test_lock_contention_and_holder_death_release_without_stale_lockfile(self):
        one = self.install_variant(1, "1.3.2-stock")
        two = self.install_variant(2, "1.3.2-fastest")
        lock_path = self.store / "lock"
        identity = lock_path.stat().st_ino
        with lock_path.open("r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.pkg("select", "minigzip", one, code=1)
            self.assertIn("busy", result.stderr)
            fcntl.flock(lock, fcntl.LOCK_UN)
        self.pkg("select", "minigzip", one)
        holder = subprocess.Popen([
            sys.executable, "-c",
            "import fcntl,sys,time; f=open(sys.argv[1],'r+'); fcntl.flock(f,fcntl.LOCK_EX); print('held',flush=True); time.sleep(60)",
            str(lock_path),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(holder.stdout.readline().strip(), "held")
        self.pkg("select", "minigzip", two, code=1)
        holder.kill()
        self.assertEqual(holder.wait(timeout=10), -9)
        holder.stdout.close()
        holder.stderr.close()
        self.pkg("select", "minigzip", two)
        self.assertEqual(lock_path.stat().st_ino, identity)
        self.assertEqual(self.selection(), f"{two}\n{one}\n".encode())

    def test_linux_interrupted_install_reopens_to_valid_state(self):
        self.install_variant(1, "1.3.2-stock")
        self.install_variant(2, "1.3.2-fastest")
        archive = self.case / "1.3.2-fastest.tgz"
        env = {**os.environ, "ABSD_PKG_TEST_HOME": str(self.home)}
        for _ in range(4):
            process = subprocess.Popen([BINARY, "install", archive, digest(archive.read_bytes())], env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            time.sleep(0.001)
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=10)
            self.pkg("recover")
            self.pkg("install", archive, digest(archive.read_bytes()))

    def pending_hook(self, prefix):
        preload = self.case / "pkg-pending-open.so"
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", preload,
                        ROOT / "scripts/fixtures/pkg-pending-open.c", "-ldl"], check=True)
        return {**os.environ, "ABSD_PKG_TEST_HOME": str(self.home), "LD_PRELOAD": str(preload),
                "ABSD_PKG_TEST_STOP_CREATE": str(self.store / prefix)}

    def wait_for_pending_stop(self, process):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and process.poll() is None:
            _, status = os.waitpid(process.pid, os.WNOHANG | os.WUNTRACED)
            if os.WIFSTOPPED(status):
                self.assertEqual(os.WSTOPSIG(status), signal.SIGSTOP)
                return
            time.sleep(0.005)
        self.fail("pkg never stopped between create and write")

    def kill_after_pending_create(self, prefix, args):
        env = self.pending_hook(prefix)
        with subprocess.Popen([BINARY, *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                self.wait_for_pending_stop(process)
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=10)
        self.assertEqual(process.returncode, -signal.SIGKILL)

    def test_kill_inside_format_creation_window(self):
        self.kill_after_pending_create("format", ["recover"])
        marker = self.store / "format"
        pending = self.store / "format.pending"
        self.assertFalse(marker.exists())
        self.assertEqual(pending.read_bytes(), b"")
        before = self.snapshot()
        self.assertIn("pending format", self.pkg("status").stdout)
        self.assertEqual(self.snapshot(), before)
        artifact = self.install()
        self.assertEqual(marker.read_bytes(), b"1\n")
        self.assertFalse(pending.exists())
        self.assertIn(artifact, self.pkg("list").stdout)

    def test_kill_inside_pending_selection_window(self):
        one = self.install_variant(1, "1.3.2-stock")
        two = self.install_variant(2, "1.3.2-fastest")
        self.pkg("select", "minigzip", one)
        before = self.selection()
        self.kill_after_pending_create("pending-selection", ["select", "minigzip", two])
        pending = self.store / "pending-selection"
        self.assertEqual(pending.read_bytes(), b"")
        self.assertEqual(self.selection(), before)
        self.assertIn("discarded uncommitted pending selection", self.pkg("recover").stderr)
        self.assertFalse(pending.exists())
        self.assertEqual(self.selection(), before)
        self.pkg("select", "minigzip", two)
        self.assertEqual(self.selection(), f"{two}\n{one}\n".encode())

    def test_kill_inside_pending_start_window(self):
        artifact = self.install()
        self.pkg("select", "minigzip", artifact)
        self.kill_after_pending_create("runs/", ["run", "minigzip"])
        (pending,) = (self.store / "runs").iterdir()
        self.assertEqual(pending.read_bytes(), b"")
        self.assertTrue(pending.name.startswith(".pending-"), pending)
        self.assertIn("discarded uncommitted run record", self.pkg("recover").stderr)
        self.pkg("deselect", "minigzip")
        self.pkg("remove", artifact)

    def stopped_or_exited(self, process):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            # WNOWAIT leaves an exit for Popen to collect with its real status.
            info = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WSTOPPED | os.WNOHANG | os.WNOWAIT)
            if info is not None:
                return info.si_code == os.CLD_STOPPED
            time.sleep(0.005)
        self.fail("pkg neither stopped nor exited")

    def test_reused_launcher_pid_launches_beside_a_stale_start(self):
        artifact = self.install()
        self.pkg("select", "minigzip", artifact)
        runner, log = self.runner(status=0)
        env = dict(self.pending_hook("runs/"), ABSD_PKG_TEST_RUNNER=str(runner), ABSD_PKG_TEST_LOG=str(log))
        with subprocess.Popen([BINARY, "run", "minigzip"], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as process:
            try:
                self.wait_for_pending_stop(process)
                # A killed earlier launcher with this PID left its starting reference.
                stale = self.seed_run(artifact, parent=process.pid)
                process.send_signal(signal.SIGCONT)
                while self.stopped_or_exited(process):
                    process.send_signal(signal.SIGCONT)
                stdout, stderr = process.communicate(timeout=10)
            finally:
                if process.poll() is None:
                    process.kill()
        self.assertEqual(process.returncode, 0, stdout + stderr)
        self.assertEqual("pkg: child exit 0\n", stderr)
        self.assertEqual(json.loads(log.read_text()), [])
        self.assertEqual(sorted((self.store / "runs").iterdir()), [stale])
        self.assertIn(f"pending-start {artifact} {stale.name}", self.pkg("status").stdout)
        self.pkg("recover")
        self.assertTrue(stale.exists())
        self.pkg("deselect", "minigzip")
        result = self.pkg("remove", artifact, code=1)
        self.assertIn("pending-start", result.stderr)
        self.assertTrue((self.store / "artifacts" / artifact).exists())

    def test_hard_registration_error_settles_child_before_returning(self):
        artifact = self.install()
        self.pkg("select", "minigzip", artifact)
        runner, log = self.runner(status=0, delay=30)
        env = dict(self.pending_hook("runs"), ABSD_PKG_TEST_FAIL_REGISTER="1",
                   ABSD_PKG_TEST_RUNNER=str(runner), ABSD_PKG_TEST_LOG=str(log))
        with subprocess.Popen([BINARY, "run", "minigzip"], env=env, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as process:
            child_fd = None
            try:
                self.wait_for_pending_stop(process)
                (pid,) = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
                child_fd = os.pidfd_open(int(pid))
                process.send_signal(signal.SIGCONT)
                self.assertEqual(process.wait(timeout=5), 1)
                self.assertEqual(select.select([child_fd], [], [], 0)[0], [child_fd],
                                 "pkg returned while its child was still alive")
            finally:
                if process.poll() is None:
                    process.kill()
                if child_fd is not None:
                    if not select.select([child_fd], [], [], 0)[0]:
                        signal.pidfd_send_signal(child_fd, signal.SIGKILL)
                    os.close(child_fd)
        self.assertFalse(list((self.store / "runs").iterdir()))

    def seed_run(self, artifact, state="starting", boot=None, parent=999999, child=(888888, 777777)):
        boot = boot or Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
        pid, incarnation = (0, 0) if state == "starting" else child
        run_id = f"{boot[:16]}-{parent}-{artifact[:16]}"
        raw = (f"v1\nboot {boot}\nartifact {artifact}\nstate {state}\n"
               f"pid {pid}\nparent {parent}\nincarnation {incarnation}\n").encode()
        (self.store / "runs" / run_id).write_bytes(raw)
        return self.store / "runs" / run_id

    def test_adopted_live_child_keeps_its_running_reference(self):
        artifact = self.install()
        with subprocess.Popen(["sleep", "30"]) as child:
            try:
                stat = Path(f"/proc/{child.pid}/stat").read_text()
                incarnation = int(stat[stat.rfind(")") + 1:].split()[19])
                # The launcher died and the child was adopted: same PID and
                # incarnation, another parent.
                record = self.seed_run(artifact, state="running", parent=999999,
                                       child=(child.pid, incarnation))
                self.pkg("recover")
                self.assertTrue(record.exists())
                self.assertIn(f"running {artifact}", self.pkg("status").stdout)
                result = self.pkg("remove", artifact, code=1)
                self.assertIn("running", result.stderr)
                self.assertTrue((self.store / "artifacts" / artifact).exists())
            finally:
                child.kill()
        self.pkg("recover")
        self.assertFalse(record.exists())
        self.pkg("remove", artifact)

    def test_exec_refusal_releases_the_starting_reference(self):
        artifact = self.install()
        self.pkg("select", "minigzip", artifact)
        refused = self.run_with_runner(self.case / "absent-runner", self.case / "runner.json",
                                       "run", "minigzip")
        self.assertEqual(refused.returncode, 1, refused.stderr)
        self.assertIn("spawn selected package child", refused.stderr)
        self.assertNotIn("pending-start", self.pkg("status").stdout)
        self.pkg("deselect", "minigzip")
        self.pkg("remove", artifact)

    def runner(self, status=7, delay=0.25):
        path = self.case / "runner.py"
        log = self.case / "runner.json"
        wait = "sys.stdin.buffer.read()" if delay is None else f"time.sleep({delay})"
        path.write_text(
            "#!/usr/bin/python3\nimport json,os,sys,time\n"
            "json.dump(sys.argv[1:],open(os.environ['ABSD_PKG_TEST_LOG'],'w'))\n"
            f"print('runner stdout',flush=True)\n{wait}\n"
            f"sys.exit({status})\n"
        )
        path.chmod(0o755)
        return path, log

    def run_with_runner(self, runner, log, *args):
        env = {**os.environ, "ABSD_PKG_TEST_HOME": str(self.home),
               "ABSD_PKG_TEST_RUNNER": str(runner), "ABSD_PKG_TEST_LOG": str(log)}
        return subprocess.run([BINARY, *args], env=env, capture_output=True, text=True, timeout=10)

    def test_run_records_arguments_exit_status_and_unlocked_selection(self):
        one = self.install_variant(1, "1.3.2-stock")
        two = self.install_variant(2, "1.3.2-fastest")
        self.pkg("select", "minigzip", one)
        runner, log = self.runner(delay=None)
        env = {**os.environ, "ABSD_PKG_TEST_HOME": str(self.home),
               "ABSD_PKG_TEST_RUNNER": str(runner), "ABSD_PKG_TEST_LOG": str(log)}
        with subprocess.Popen([BINARY, "run", "minigzip", "--", "alpha", "two words"], env=env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as process:
            self.wait_for_registered_run()
            records = [path for path in (self.store / "runs").iterdir()
                       if not path.name.startswith(".pending-")]
            self.assertEqual(len(records), 1)
            running = records[0].read_text()
            self.assertIn("state running", running)
            self.assertRegex(running, r"pid [1-9][0-9]*\nparent [1-9][0-9]*\nincarnation [1-9][0-9]*")
            self.pkg("select", "minigzip", two)
            stdout, stderr = process.communicate(timeout=10)
        self.assertEqual(json.loads(log.read_text()), ["alpha", "two words"])
        self.assertEqual(process.returncode, 7, stdout + stderr)
        self.assertEqual(stdout, "runner stdout\n")
        self.assertIn("pkg: child exit 7", stderr)
        self.assertEqual(list((self.store / "runs").glob("*")), [])
        self.assertEqual(self.selection(), f"{two}\n{one}\n".encode())

    def test_read_only_run_refuses_before_spawn_without_untracked_fallback(self):
        one = self.install_variant(1, "1.3.2-stock")
        self.pkg("select", "minigzip", one)
        runner, log = self.runner()
        for path in sorted(self.store.rglob("*"), reverse=True):
            path.chmod(0o444 if path.is_file() else 0o555)
        self.store.chmod(0o555)
        def restore():
            for path in self.store.rglob("*"):
                if path.is_dir():
                    path.chmod(0o755)
            self.store.chmod(0o755)
        self.addCleanup(restore)
        result = self.run_with_runner(runner, log, "run", "minigzip")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("run reference", result.stderr)
        self.assertIn("writable operator store", result.stderr)
        self.assertFalse(log.exists())
        self.assertEqual(list((self.store / "runs").glob("*")), [])

    def test_pkg_failure_is_not_reported_as_a_child_exit(self):
        self.install()
        result = self.pkg("run", "minigzip", code=1)
        self.assertIn("pkg:", result.stderr)
        self.assertNotIn("child exit", result.stderr)

    def test_selected_and_rollback_references_gate_old_version_removal(self):
        one = self.install_variant(1, "1.3.2-stock")
        two = self.install_variant(2, "1.3.2-fastest")
        canary = self.home / "canary"
        canary.write_bytes(b"outside package store")
        self.pkg("select", "minigzip", one)
        result = self.pkg("remove", one, code=1)
        self.assertIn("selected", result.stderr)
        self.pkg("select", "minigzip", two)
        result = self.pkg("remove", one, code=1)
        self.assertIn("rollback", result.stderr)
        self.assertIn("forget-previous minigzip", result.stderr)
        self.pkg("forget-previous", "minigzip")
        self.pkg("remove", one)
        self.assertFalse((self.store / "artifacts" / one).exists())
        self.assertTrue((self.store / "artifacts" / two).exists())
        self.assertEqual(canary.read_bytes(), b"outside package store")
        self.assertEqual(self.selection(), f"{two}\n\n".encode())

    def wait_for_registered_run(self):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with (self.store / "lock").open("r+") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    if any("state running" in record.read_text()
                           for record in (self.store / "runs").iterdir()
                           if not record.name.startswith(".pending-")):
                        return
            time.sleep(0.005)
        self.fail("no committed running record after the package store lock was released")

    def test_live_running_record_refuses_removal_until_clean_exit(self):
        artifact = self.install_variant(1, "1.3.2-stock")
        self.pkg("select", "minigzip", artifact)
        runner, log = self.runner(status=0, delay=None)
        env = {**os.environ, "ABSD_PKG_TEST_HOME": str(self.home),
               "ABSD_PKG_TEST_RUNNER": str(runner), "ABSD_PKG_TEST_LOG": str(log)}
        with subprocess.Popen([BINARY, "run", "minigzip"], env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            self.wait_for_registered_run()
            self.pkg("deselect", "minigzip")
            result = self.pkg("remove", artifact, code=1)
            self.assertIn("running", result.stderr)
            self.assertTrue((self.store / "artifacts" / artifact).exists())
            stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stdout + stderr)
        self.pkg("remove", artifact)
        self.assertFalse((self.store / "artifacts" / artifact).exists())

    def test_pending_start_and_unknown_references_fail_closed(self):
        artifact = self.install()
        pending = self.seed_run(artifact)
        torn = pending.with_name(".pending-" + pending.name)
        torn.write_bytes(b"v1\n")
        self.assertIn("discarded uncommitted run record", self.pkg("recover").stderr)
        self.assertFalse(torn.exists())
        result = self.pkg("remove", artifact, code=1)
        self.assertIn("pending-start", result.stderr)
        self.assertTrue((self.store / "artifacts" / artifact).exists())
        pending.unlink()
        malformed = self.store / "runs/malformed"
        malformed.write_bytes(b"not a run record")
        self.pkg("select", "minigzip", artifact)
        runner, log = self.runner(status=0)
        self.assertEqual(self.run_with_runner(runner, log, "run", "minigzip").returncode, 0)
        self.pkg("deselect", "minigzip")
        result = self.pkg("remove", artifact, code=1)
        self.assertIn("reference-unknown", result.stderr)
        self.assertTrue((self.store / "artifacts" / artifact).exists())
        malformed.unlink()
        self.pkg("remove", artifact)

    def test_running_refusal_takes_precedence_over_older_pending_start(self):
        artifact = self.install_variant(1, "1.3.2-stock")
        self.pkg("select", "minigzip", artifact)
        self.seed_run(artifact, parent=1)
        runner, log = self.runner(status=0, delay=None)
        env = {**os.environ, "ABSD_PKG_TEST_HOME": str(self.home),
               "ABSD_PKG_TEST_RUNNER": str(runner), "ABSD_PKG_TEST_LOG": str(log)}
        with subprocess.Popen([BINARY, "run", "minigzip"], env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            self.wait_for_registered_run()
            self.pkg("deselect", "minigzip")
            result = self.pkg("remove", artifact, code=1)
            contents = {path.name: path.read_text() for path in (self.store / "runs").glob("*")}
            self.assertIn("running", result.stderr + repr(contents))
            self.assertNotIn("pending-start", result.stderr)
            stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stdout + stderr)
        self.pkg("recover")

    def test_pending_remove_recovery_deletes_only_recognized_tree(self):
        artifact = self.install()
        canary = self.home / "canary"
        canary.write_bytes(b"preserve")
        pending_root = self.store / "pending-remove"
        pending_root.mkdir()
        (self.store / "artifacts" / artifact).rename(pending_root / artifact)
        unexpected = pending_root / artifact / "unrecognized"
        unexpected.write_bytes(b"keep")
        self.pkg("recover", code=1)
        self.assertEqual(unexpected.read_bytes(), b"keep")
        unexpected.unlink()
        pending = pending_root / artifact
        receipt = pending / "root/ARTIFACT.json"
        original = receipt.read_bytes()
        receipt.write_bytes(b"changed")
        self.pkg("recover", code=1)
        self.assertEqual(receipt.read_bytes(), b"changed")
        receipt.write_bytes(original)
        # A partial removal keeps the manifest until every payload is gone.
        (pending / "root/bin/minigzip").unlink()
        self.pkg("recover")
        self.assertFalse((pending_root / artifact).exists())
        self.assertFalse(pending_root.exists())
        (pending_root / artifact).mkdir(parents=True)
        self.pkg("recover")
        self.assertFalse(pending_root.exists())
        self.assertEqual(canary.read_bytes(), b"preserve")

    def test_other_boot_run_record_is_collected_before_removal(self):
        artifact = self.install()
        stale = self.seed_run(artifact, state="running", boot="00" * 16)
        self.pkg("recover")
        self.assertFalse(stale.exists())
        self.pkg("remove", artifact)
        self.assertFalse((self.store / "artifacts" / artifact).exists())

    def test_linux_interrupted_remove_recovers_without_touching_canary(self):
        artifact = self.install()
        canary = self.home / "canary"
        canary.write_bytes(b"stable")
        env = {**os.environ, "ABSD_PKG_TEST_HOME": str(self.home)}
        for index in range(6):
            if not (self.store / "artifacts" / artifact).exists():
                break
            process = subprocess.Popen([BINARY, "remove", artifact], env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            time.sleep(index * 0.0005)
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=10)
            self.pkg("recover")
            self.assertEqual(canary.read_bytes(), b"stable")
        if (self.store / "artifacts" / artifact).exists():
            self.pkg("remove", artifact)
        self.assertFalse((self.store / "artifacts" / artifact).exists())
        self.assertFalse((self.store / "pending-remove").exists())
        self.assertEqual(canary.read_bytes(), b"stable")


if __name__ == "__main__":
    if len(sys.argv) == 1 or sys.argv[1] == "--build-host":
        parser = argparse.ArgumentParser()
        parser.add_argument("--build-host", action="store_true")
        parser.add_argument("--target-dir", type=Path, default=ROOT / ".host-target/pkg")
        options, remaining = parser.parse_known_args()
        sys.argv[1:] = remaining
        BINARY = build_host_pkg(options.target_dir, unit_tests=True)
        subprocess.run([sys.executable, "-B", "-I", ROOT / "scripts/test-pkg-native-rehearsal.py",
                        "--pkg", BINARY, "--ls", BINARY.with_name("ls")], cwd=ROOT, check=True)
    else:
        BINARY = Path(sys.argv.pop(1)).resolve()
        if not BINARY.is_file() or not os.access(BINARY, os.X_OK):
            raise SystemExit(f"missing host pkg executable: {BINARY}; build it from the current checkout first")
    unittest.main()
