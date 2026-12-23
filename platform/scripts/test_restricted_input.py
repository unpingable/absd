#!/usr/bin/env python3
"""Host controls for restricted-input artifact marking and publication refusal."""

import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import pathlib
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
import operator_image as oi
import restricted_input as ri
import operator_boot_binding as ob
from test_p2_boot_binding import iso as iso_image


MARKER = (b"ABSD-RESTRICTED-INPUT\0alpine-busybox-static-1.38.0-r8\0"
          b"d49461299bd396c94798049581d5765285537fb21b2f68eb7d372767c28207f1")
BUSYBOX_NOTE = bytes.fromhex(
    "040000001400000003000000474e550031c146fe31ab4175cdaaab21a65e83ed7c66c970")
ADMITTED = pathlib.Path(os.environ.get("ABSD_LINUX_L2_INPUTS", here.parent.parent / "inputs/alpine"))


def admitted_input(name, digest):
    path = ADMITTED / name
    if not path.is_file():
        raise unittest.SkipTest(f"SKIP: admitted input is absent: {path}")
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise AssertionError(f"admitted input has the wrong sha256: {path}")
    return path


def upstream_input(name, digest):
    root = pathlib.Path(os.environ.get("ABSD_PREVIEW3_UPSTREAM", "/absent-preview3-upstream"))
    path = root / name
    if not path.is_file():
        raise unittest.SkipTest(f"SKIP: pinned upstream input is absent: {path}")
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise AssertionError(f"pinned upstream input has the wrong sha256: {path}")
    return path


def tar_bytes(files):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, payload in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return output.getvalue()


class RestrictedInputTest(unittest.TestCase):
    def test_fixed_marker_and_build_id_fingerprint(self):
        self.assertEqual(ri.MARKER, MARKER)
        self.assertEqual(ri.BUSYBOX_NOTE, BUSYBOX_NOTE)
        self.assertEqual(len(BUSYBOX_NOTE), 36)

    def test_marking_is_carried_into_output_bytes_exactly_once(self):
        marked = ri.carry_marker(b"supervisor\0image")
        self.assertEqual(marked, b"supervisor\0image" + MARKER)
        self.assertEqual(ri.carry_marker(marked), marked)

    def test_raw_detection_spans_read_chunks_and_clean_bytes_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            for needle in (MARKER, BUSYBOX_NOTE):
                path = pathlib.Path(directory) / "renamed.iso"
                path.write_bytes(b"prefix" + needle + b"suffix")
                self.assertIsNotNone(ri.restricted_reason_path(path, chunk_size=7))
                with self.assertRaisesRegex(ri.Refused, "restricted_input"):
                    ri.require_publishable_path(path, chunk_size=7)
            clean = pathlib.Path(directory) / "clean.iso"
            clean.write_bytes(b"native image without the restricted fingerprint")
            self.assertIsNone(ri.restricted_reason_path(clean, chunk_size=7))
            ri.require_publishable_path(clean, chunk_size=7)

    def test_compressed_l2_container_requires_its_own_marker(self):
        packed = gzip.compress(BUSYBOX_NOTE)
        self.assertNotIn(BUSYBOX_NOTE, packed)
        with self.assertRaisesRegex(ri.Refused, "missing restricted-input marker"):
            ri.require_l2_bytes(packed)
        marked = ri.carry_marker(packed)
        self.assertEqual(gzip.decompress(marked), BUSYBOX_NOTE)
        ri.require_l2_bytes(marked)
        with self.assertRaisesRegex(ri.Refused, "restricted_input"):
            ri.require_publishable_bytes(marked)

    def test_gzip_payload_marker_is_not_container_metadata(self):
        packed = gzip.compress(MARKER, compresslevel=0)
        self.assertIn(MARKER, packed)
        with self.assertRaisesRegex(ri.Refused, "missing restricted-input marker"):
            ri.require_l2_bytes(packed)
        marked = ri.carry_marker(packed)
        ri.require_l2_bytes(marked)
        self.assertEqual(gzip.decompress(marked), MARKER)
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "image.gz"
            path.write_bytes(packed)
            with self.assertRaisesRegex(ri.Refused, "missing restricted-input marker"):
                ri.require_l2_path(path)
            path.write_bytes(marked)
            ri.require_l2_path(path)

    def test_marker_writer_refuses_a_container_it_cannot_keep_readable(self):
        for packed in (lzma.compress(BUSYBOX_NOTE), bz2.compress(BUSYBOX_NOTE),
                       b"PK\x05\x06" + bytes(18), b"7z\xbc\xaf\x27\x1c" + bytes(8),
                       b"\x04\x22\x4d\x18" + bytes(8)):
            with self.subTest(format=packed[:6]), self.assertRaisesRegex(ri.Refused, "unsupported compressed container"):
                ri.carry_marker(packed)
            with self.assertRaisesRegex(ri.Refused, "unsupported compressed container"):
                ri.require_l2_bytes(packed)
            with self.assertRaisesRegex(ri.Refused, "unsupported compressed container"):
                ri.require_l2_bytes(packed + MARKER)

    def test_compressed_publishable_inputs_are_recursively_scanned(self):
        for packed in (gzip.compress(BUSYBOX_NOTE), lzma.compress(BUSYBOX_NOTE)):
            with self.subTest(format=packed[:6]):
                with self.assertRaisesRegex(ri.Refused, "restricted_input"):
                    ri.require_publishable_bytes(packed, "packed")
        ri.require_publishable_bytes(gzip.compress(b"clean native bytes"), "clean.gz")
        ri.require_publishable_bytes(lzma.compress(b"clean native bytes"), "clean.xz")

    def test_nested_tar_and_concatenated_gzip_segments_are_scanned(self):
        def tar_bytes(payload):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode="w") as archive:
                member = tarfile.TarInfo("member")
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
            return output.getvalue()

        nested = gzip.compress(tar_bytes(lzma.compress(BUSYBOX_NOTE)))
        with self.assertRaisesRegex(ri.Refused, "restricted_input"):
            ri.require_publishable_bytes(nested, "nested.tar.gz")
        segments = gzip.compress(tar_bytes(b"clean")) + gzip.compress(tar_bytes(BUSYBOX_NOTE))
        with self.assertRaisesRegex(ri.Refused, "restricted_input"):
            ri.require_publishable_bytes(segments, "segments.apk")

    def test_opaque_or_damaged_compressed_input_is_refused(self):
        for packed in (bz2.compress(b"clean"), b"PK\x05\x06" + bytes(18),
                       b"\x28\xb5\x2f\xfd" + b"opaque", gzip.compress(b"clean")[:-3],
                       lzma.compress(b"clean")[:-3]):
            with self.subTest(format=packed[:6]), self.assertRaisesRegex(ri.Refused, "compressed"):
                ri.require_publishable_bytes(packed, "opaque")

    def test_pinned_upstream_exemption_is_bound_to_the_existing_archive_pins(self):
        root = here.parent
        pins = set()
        for line in (root / "userland/PIN").read_text().splitlines():
            if line and not line.startswith("#"):
                pins.add(line.split("\t")[3])
        for line in (root / "c/picolibc/PIN").read_text().splitlines():
            if line.startswith("picolibc\t"):
                pins.add(line.split("\t")[2])
        pins.add(json.loads((root / "cports/pdpmake/UPSTREAM.json").read_text())["archive_sha256"])
        self.assertEqual(ri.PINNED_UPSTREAM_ARCHIVE_SHA256, pins)

    def test_real_pinned_upstream_archives_and_their_notices_tar_pass(self):
        archives = [
            upstream_input("toybox/dl/toybox-0.8.15.tar.gz",
                           "44e2bab43dfe2c171743297631ce558c6d9ed38b87a66fd751cef617574b375e"),
            upstream_input("sbase/dl/sbase-0.1.tar.gz",
                           "86f6bb67bcc7df3ba7a3f11da72eaeb2cf58c23e9a35a7dbcd316395d934c634"),
            upstream_input("picolibc-posix/dl/picolibc-1.8.12.tar.xz",
                           "64e8c412e1c40fa6eb1a72d2b5cdbcbfe6ceca4cbea454edbad54557ffc747fa"),
        ]
        for path in archives:
            with self.subTest(path=path.name):
                ri.require_publishable_path(path)
        notices = pathlib.Path(os.environ.get("ABSD_PREVIEW3_C_NOTICES", "/absent-preview3-c-notices"))
        if not notices.is_file():
            raise unittest.SkipTest(f"SKIP: real C notices tar is absent: {notices}")
        ri.require_publishable_path(notices)

    def test_nonpinned_archive_with_the_same_opaque_member_is_refused(self):
        opaque = bz2.compress(b"deliberately opaque")
        packed = gzip.compress(tar_bytes({"fixture.bz2": opaque}))
        with self.assertRaisesRegex(ri.Refused, "opaque compressed input"):
            ri.require_publishable_bytes(packed, "nonpinned.tar.gz")

    def test_pinned_archive_is_still_raw_scanned(self):
        path = upstream_input("toybox/dl/toybox-0.8.15.tar.gz",
                              "44e2bab43dfe2c171743297631ce558c6d9ed38b87a66fd751cef617574b375e")
        with self.assertRaisesRegex(ri.Refused, "restricted_input"):
            ri.require_publishable_bytes(path.read_bytes() + MARKER, "changed-toybox.tar.gz")

    def test_decompression_member_and_total_caps_fail_closed(self):
        with mock.patch.object(ri, "MAX_MEMBER_BYTES", 64):
            with self.assertRaisesRegex(ri.Refused, "per-member decompression cap"):
                ri.require_publishable_bytes(gzip.compress(bytes(65)), "member.gz")
        segments = gzip.compress(bytes(40)) + gzip.compress(bytes(40))
        with mock.patch.object(ri, "MAX_MEMBER_BYTES", 64), \
                mock.patch.object(ri, "MAX_TOTAL_EXPANDED_BYTES", 70):
            with self.assertRaisesRegex(ri.Refused, "total decompression cap"):
                ri.require_publishable_bytes(segments, "total.gz")

    def test_zstd_decompression_is_bounded_before_output_is_materialized(self):
        module = mock.Mock()
        module.ZstdFile.return_value = io.BytesIO(bytes(65))
        with mock.patch.object(ri.importlib, "import_module", return_value=module), \
                mock.patch.object(ri, "MAX_MEMBER_BYTES", 64):
            with self.assertRaisesRegex(ri.Refused, "per-member decompression cap"):
                ri.require_publishable_bytes(b"\x28\xb5\x2f\xfdpacked", "member.zst")

    def test_boot_source_nesting_counts_one_level_per_container(self):
        packed = gzip.compress(b"clean native bytes")
        packed = gzip.compress(tar_bytes({"file.gz": packed}))
        packed = tar_bytes({"inner.tar.gz": packed})
        packed = tar_bytes({"middle.tar": packed})
        packed = gzip.compress(tar_bytes({"outer.tar": packed}))
        ri.require_publishable_bytes(packed, "boot-sources.tar.gz")

    def test_truncated_nested_tar_is_refused(self):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as archive:
            member = tarfile.TarInfo("clean")
            member.size = 512
            archive.addfile(member, io.BytesIO(bytes(512)))
        damaged = output.getvalue()[:900]
        with self.assertRaisesRegex(ri.Refused, "damaged tar"):
            ri.require_publishable_bytes(damaged, "truncated.tar")
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "truncated.tar"
            path.write_bytes(damaged)
            with self.assertRaisesRegex(ri.Refused, "damaged tar"):
                ri.require_publishable_path(path)

    def test_unknown_tar_member_type_is_refused(self):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as archive:
            member = tarfile.TarInfo("unknown")
            member.type = b"?"
            member.size = 7
            archive.addfile(member, io.BytesIO(b"payload"))
        with tarfile.open(fileobj=io.BytesIO(output.getvalue()), mode="r:") as archive:
            with self.assertRaisesRegex(ri.Refused, "tar member type"):
                ri.require_publishable_tar(archive)

    def test_tree_git_exemption_is_opt_in_and_limited_to_repository_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for name in (".git/payload", "tree/.git/payload"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(BUSYBOX_NOTE)
            with self.assertRaisesRegex(ri.Refused, "restricted_input"):
                ri.require_publishable_tree(root, git_dir=root / ".git")
            (root / "tree/.git/payload").unlink()
            ri.require_publishable_tree(root, git_dir=root / ".git")
            with self.assertRaisesRegex(ri.Refused, "restricted_input"):
                ri.require_publishable_tree(root)

    def test_tree_walks_symlinked_directories_and_refuses_loops(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "elsewhere").mkdir()
            (root / "elsewhere/payload").write_bytes(BUSYBOX_NOTE)
            (root / "ports").symlink_to(root / "elsewhere", target_is_directory=True)
            with self.assertRaisesRegex(ri.Refused, "restricted_input"):
                ri.require_publishable_tree(root)
            (root / "elsewhere/payload").write_bytes(b"clean")
            ri.require_publishable_tree(root)
            (root / "elsewhere/loop").symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ri.Refused, "symlink loop"):
                ri.require_publishable_tree(root)

    def test_admitted_executable_and_apk_are_refused(self):
        executable = admitted_input(
            "package/bin/busybox.static", "d49461299bd396c94798049581d5765285537fb21b2f68eb7d372767c28207f1")
        data = executable.read_bytes()
        self.assertEqual(data.count(ri.BUSYBOX_NOTE), 1)
        with self.assertRaisesRegex(ri.Refused, "restricted_input"):
            ri.require_publishable_bytes(lzma.compress(data), "disk.img.xz")
        apk = admitted_input(
            "busybox-static-1.38.0-r8.apk", "6ac13bb66059f2eb1cbc7bf4ba2b030a1e4dc6456e3982150843dbba59d01c3f")
        with self.assertRaisesRegex(ri.Refused, "restricted_input"):
            ri.require_publishable_path(apk)

    def test_real_kernel_iso_path_checks_l2_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            kernel, work = root / "kernel", root / "work"
            worker, fixture = root / "worker", root / "fixture.iso"
            kernel.mkdir()
            work.mkdir()
            # Pass 709c7c232's payload check so both cases reach L2 admission.
            worker.write_bytes(b"\x7fELF fixture worker")
            # A real step-0 ISO: kernel_iso checks its boot line first.
            image = iso_image(b"\x7fELF unmarked L2 kernel", ob.durable_grub(ob.durable_boot_line(0, "")))
            fixture.write_bytes(image)
            (kernel / "Makefile").write_text(
                "durable-iso:\n"
                "\t@mkdir -p build/durable\n"
                "\t@cp \"$$RESTRICTED_FIXTURE\" build/durable/absd-durable-0.iso\n")
            env = {"ABSD_LINUX_L2_BUSYBOX": "pinned-private-input", "RESTRICTED_FIXTURE": str(fixture)}
            with mock.patch.dict(os.environ, env):
                with self.assertRaisesRegex(ri.Refused, "missing restricted-input marker"):
                    oi.kernel_iso(kernel, 0, worker, work=work)
                fixture.write_bytes(ri.carry_marker(image))
                built = oi.kernel_iso(kernel, 0, worker, work=work)
                ri.require_l2_path(built)


if __name__ == "__main__":
    unittest.main()
