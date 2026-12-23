#!/usr/bin/env python3
"""Small-file release boundary controls; reported large sizes are injected.

Real sparse filesystem validation is in test_operator_geometry_resume.py. Actual destination writes are
observed here, and creation stops at truncate before allocating a large file.
"""
import builtins
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import absd_fs
import absd_image
import test_storage_fence_resume as fixture

spec = importlib.util.spec_from_file_location("release_geometry_test_subject", HERE / "release.py")
rel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rel)
SMALL = 128 << 20
DEFAULT = 256 << 20
MEDIUM = 536870912
LARGE = 2147483648


class BoundaryReached(Exception):
    pass


@contextlib.contextmanager
def observed_size(path, size):
    """Keep the fixture tiny while injecting only its observed st_size."""
    original = Path.stat
    def stat(subject, *args, **kwargs):
        result = original(subject, *args, **kwargs)
        if subject == path:
            fields = list(result)
            fields[6] = size
            return os.stat_result(fields)
        return result
    with mock.patch.object(Path, "stat", stat):
        yield


class GeometryRelease(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="release-geometry-small-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.backup = self.root / "backup"
        self.backup.mkdir()
        self.image = self.backup / rel.IMAGE
        self.image.write_bytes(b"small observed-size fixture\n")
        self.out = self.root / "destination"

    def test_restore_clone_grows_the_committed_image_and_leaves_the_backup(self):
        files = dict(rel.rr.release_layout([("/bin/tool", b"tool")], "release"))
        files.update(rel.storage_fence_state.fresh_files())
        files["/home/operator/note"] = b"site data"
        sectors = SMALL // absd_fs.SECTOR
        with mock.patch.multiple(fixture, DEVICE_SECTORS=sectors, FS_FIRST=sectors // 2,
                                 FS_SECTORS=sectors // 2), \
                mock.patch.object(fixture.sfr, "IMAGE_BYTES", SMALL):
            fixture.build_image(self.image, files, mtimes={"/home/operator/note": 149},
                                directories=["/home/operator/empty"])
        log = absd_image.region_of_kind(absd_image.parse_layout(self.image, sectors), absd_image.KIND_LOG)
        absd_image.write_bytes(self.image, log.offset, b"region witness")
        digest = rel.sha256_file(self.image)
        (self.backup / "backup.toml").write_text(f'''
[backup]
target = "source"
[disk]
image_sha256 = "{digest}"
fs_format = 2
fs_id = 7
commit_sequence = 11
[release]
selected = "release"
[identity]
host_key_fingerprint = "fixture"
''')
        iso = self.backup / "releases" / "release" / rel.ISO
        iso.parent.mkdir(parents=True)
        iso.write_bytes(b"served ISO fixture")
        colliding = self.args(disk_profile="256m")
        colliding.target = str(self.backup)
        colliding.replace = True
        with self.assertRaisesRegex(rel.Failed, "separate from its backup"):
            rel.cmd_restore(colliding)
        self.assertEqual(rel.sha256_file(self.image), digest)
        argv = ["release.py", "restore", "--clone", "--disk-profile", "256m",
                "--target", str(self.out), "--target-identity", "migrated",
                "--release", "release", "--kernel", "kernel", "--key", "key", str(self.backup)]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(rel, "Release", return_value=SimpleNamespace(id="release")), \
                mock.patch.object(rel, "check_kernel"), mock.patch.object(rel, "host_key_support"), \
                mock.patch.object(rel, "build_select_cache"), mock.patch.object(rel, "clone_identity") as clone:
            rel.main()
        clone.assert_called_once()
        image = self.out / rel.IMAGE
        self.assertEqual(rel.sha256_file(self.image), digest)
        self.assertEqual(image.stat().st_size, 256 << 20)
        self.assertLess(image.stat().st_blocks * 512, 1 << 20)
        self.assertEqual(rel.oi.tree(image), files)
        receipt, = (self.out / "receipts").glob("restore-release-*.toml")
        restored = rel.read_toml_flat(receipt)["restore"]
        self.assertEqual(restored["source_image_sha256"], digest)
        self.assertEqual(restored["image_sha256"], rel.sha256_file(image))
        grown_sectors = image.stat().st_size // absd_fs.SECTOR
        region = absd_fs.fs_region(image, grown_sectors)
        committed = absd_fs.select(region)
        self.assertEqual((committed["fs_id"], committed["seq"]), (7, 11))
        paths = absd_fs.tree(region, committed)
        self.assertEqual(paths["/home/operator/note"]["mtime"], 149)
        self.assertTrue(paths["/home/operator/empty"]["dir"])
        grown_log = absd_image.region_of_kind(absd_image.parse_layout(image, grown_sectors), absd_image.KIND_LOG)
        self.assertNotEqual(log.offset, grown_log.offset)
        self.assertEqual(absd_image.read_bytes(image, grown_log.offset, 14), b"region witness")

    def args(self, **values):
        return SimpleNamespace(**dict(backup=str(self.backup), target=str(self.out),
            release="release", kernel="kernel", key="key", clone=True,
            replace=False, target_identity="target", **values))

    def parse_install(self, *extra):
        with mock.patch.object(sys, "argv", ["release.py", "install", "--release", "release",
                "--kernel", "kernel", "--target", str(self.out), "--target-identity", "target", *extra]), \
                mock.patch.object(rel, "cmd_install", side_effect=BoundaryReached) as command:
            with self.assertRaises(BoundaryReached):
                rel.main()
        return command.call_args.args[0]

    def test_install_parser_default_and_all_explicit_profiles(self):
        self.assertIsNone(getattr(self.parse_install(), "disk_profile", None))
        for profile in ("128m", "256m", "512m", "2g"):
            with self.subTest(profile=profile):
                self.assertEqual(self.parse_install("--disk-profile", profile).disk_profile, profile)
        self.assertFalse(self.out.exists())

    def test_invalid_or_irrelevant_profile_flags_have_no_effects(self):
        commands = ["install", "stage", "migrate"]
        for name in commands:
            argv = ["release.py", name, "--target", str(self.out), "--disk-profile",
                    "unknown" if name == "install" else "2g"]
            if name == "install":
                argv += ["--release", "release", "--kernel", "kernel", "--target-identity", "target"]
            with self.subTest(command=name), mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    mock.patch.object(rel, "cmd_" + name, side_effect=AssertionError("dispatched")) as dispatch:
                with self.assertRaises(SystemExit) as error:
                    rel.main()
                self.assertEqual(error.exception.code, 2)
                dispatch.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_invalid_python_profile_precedes_release_reads_and_destination_creation(self):
        args = self.args(disk_profile="unknown")
        with mock.patch.object(rel, "Release", side_effect=AssertionError("release read")) as release:
            with self.assertRaises(rel.Failed):
                rel.cmd_install(args)
        release.assert_not_called()
        self.assertFalse(self.out.exists())
        target = rel.Target(self.out)
        source = mock.Mock()
        source.verified_tree_files.side_effect = AssertionError("release read")
        with self.assertRaises(rel.Failed):
            rel.install(args, source, "kernel", target, lambda _: None)
        source.verified_tree_files.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_install_selects_size_at_real_creation_boundary_without_large_allocation(self):
        # Existing Python callers without disk_profile retain oi.IMAGE_BYTES.
        for profile, expected in ((None, 4096), ("128m", SMALL), ("256m", DEFAULT), ("512m", MEDIUM), ("2g", LARGE)):
            with self.subTest(profile=profile):
                self.out.mkdir(exist_ok=True)
                target = rel.Target(self.out)
                target.image.write_bytes(b"existing destination remains unchanged")
                source = mock.Mock(id="release")
                source.verified_tree_files.return_value = [("/ssh/authorized_keys", b"public\n")]
                source.verified_site_defaults.return_value = []
                args = self.args(**({} if profile is None else {"disk_profile": profile}))
                sizes = []
                real_open = builtins.open
                class Probe:
                    def __init__(self, handle): self.handle = handle
                    def __enter__(self): return self
                    def __exit__(self, *exc): self.handle.close()
                    def truncate(self, size):
                        sizes.append(size)
                        raise BoundaryReached
                def opening(path, mode="r", *rest, **kwargs):
                    handle = real_open(path, mode, *rest, **kwargs)
                    return Probe(handle) if Path(path).name == "install.img" and mode == "xb" else handle
                with mock.patch.object(rel.oi, "IMAGE_BYTES", 4096), \
                        mock.patch.object(rel, "build_select_cache", return_value="cache"), \
                        mock.patch.object(rel, "import_files", side_effect=AssertionError("import reached")) as importer, \
                        mock.patch.object(builtins, "open", opening):
                    with self.assertRaises(BoundaryReached):
                        rel.install(args, source, "kernel", target, lambda _: None)
                self.assertEqual(sizes, [expected])
                importer.assert_not_called()
                self.assertEqual(target.image.read_bytes(), b"existing destination remains unchanged")
                self.assertEqual(sorted(p.name for p in self.out.iterdir()), [rel.IMAGE])

    def test_stage_allows_exact_profiles_before_capacity_or_tree_reads(self):
        target = SimpleNamespace(image=self.image, tree=lambda: {})
        for size in (SMALL, DEFAULT, MEDIUM, LARGE):
            with self.subTest(size=size), observed_size(self.image, size), \
                    mock.patch.object(rel.em, "import_plan", return_value=[]), \
                    mock.patch.object(rel.em, "check_import_capacity", return_value={"peak_extra_blocks": 0, "free_blocks": 1}):
                source = mock.Mock(id="release")
                source.verified_tree_files.return_value = []
                rel.refuse_other_geometry(target, source)
                source.verified_tree_files.assert_not_called()
        self.assertEqual(self.image.read_bytes(), b"small observed-size fixture\n")

    def test_stage_plans_against_the_existing_disk_size_before_import(self):
        logical = [(f"/bin/{name}", b"x" * (24 << 20)) for name in ("a", "b")]
        files = rel.rr.release_layout(logical, "next", select=False)
        source = mock.Mock(id="next", fields={"fs_format": 2})
        source.verified_tree_files.return_value = files
        self.out.mkdir()
        target = rel.Target(self.out)
        installed = dict(rel.rr.release_layout([("/bin/tool", b"tool")], "release"))
        installed.update(rel.storage_fence_state.fresh_files())
        for size, entries in ((SMALL, files), (SMALL, [("/releases/next/bin/tiny", b"ok")]),
                              (DEFAULT, files)):
            with self.subTest(size=size, entries=len(entries)):
                sectors = size // absd_fs.SECTOR
                with mock.patch.multiple(fixture, DEVICE_SECTORS=sectors, FS_FIRST=sectors // 2,
                                         FS_SECTORS=sectors // 2), \
                        mock.patch.object(fixture.sfr, "IMAGE_BYTES", size):
                    fixture.build_image(target.image, installed)
                digest = rel.sha256_file(target.image)
                source.verified_tree_files.return_value = entries
                with mock.patch.object(rel, "can_batch_import", return_value=False), \
                        mock.patch.object(rel, "prepare_release_select_cache", side_effect=BoundaryReached) as prepare:
                    rel.refuse_other_geometry(target, source)
                    if size == SMALL and entries is files:
                        with self.assertRaisesRegex(
                                rel.Failed, r"peak_extra_blocks=18177 free_blocks=16313: .*image_bytes=134217728"
                                r".*restore --clone --disk-profile 256m"):
                            rel.stage(target, source, lambda _: None, lambda phase: None)
                        prepare.assert_not_called()
                    else:
                        with self.assertRaises(BoundaryReached):
                            rel.stage(target, source, lambda _: None, lambda phase: None)
                        prepare.assert_called_once()
                self.assertEqual(rel.sha256_file(target.image), digest)

    def test_stage_refuses_legacy_and_intermediate_sizes_without_writes(self):
        target = SimpleNamespace(image=self.image, tree=lambda: {})
        source = mock.Mock(id="release")
        source.verified_tree_files.return_value = []
        for size in (64 << 20, SMALL + 512, MEDIUM - 512, MEDIUM + 512, LARGE - 512, LARGE + 512):
            with self.subTest(size=size), observed_size(self.image, size), \
                    mock.patch.object(rel.em, "import_plan", return_value=[]), \
                    mock.patch.object(rel.em, "check_import_capacity", return_value={"peak_extra_blocks": 2, "free_blocks": 1}):
                with self.assertRaisesRegex(rel.Failed, "image_size:.*Nothing was written"):
                    rel.refuse_other_geometry(target, source)
        self.assertEqual(self.image.read_bytes(), b"small observed-size fixture\n")

    def test_recovery_snapshot_preserves_legacy_bound_and_admits_only_exact_profiles(self):
        args = self.args()
        for size in (4096, SMALL, DEFAULT, MEDIUM, LARGE):
            with self.subTest(size=size), mock.patch.object(rel, "disk_sectors", return_value=size // 512), \
                    mock.patch.object(rel.recovery_point, "validate", return_value="validated") as validate, \
                    mock.patch.object(rel, "refuse_in_use") as refuse:
                self.assertEqual(rel.recovery_snapshot(args), "validated")
                self.assertEqual(validate.call_args.kwargs["image_bytes"], size)
                self.assertEqual(validate.call_args.kwargs["device_sectors"], size // 512)
                refuse.assert_called_once()
        with mock.patch.object(rel.oi, "IMAGE_BYTES", 4096), \
                mock.patch.object(rel, "disk_sectors", return_value=8), \
                mock.patch.object(rel.recovery_point, "validate", return_value="legacy"), \
                mock.patch.object(rel, "refuse_in_use"):
            self.assertEqual(rel.recovery_snapshot(args), "legacy")

    def test_recovery_refuses_other_large_sizes_before_validator(self):
        for size in (SMALL + 512, MEDIUM - 512, MEDIUM + 512, LARGE - 512, LARGE + 512):
            with self.subTest(size=size), mock.patch.object(rel, "disk_sectors", return_value=size // 512), \
                    mock.patch.object(rel.recovery_point, "validate", side_effect=AssertionError("validation reached")) as validate:
                with self.assertRaisesRegex(rel.Failed, "recovery_point_member_size"):
                    rel.recovery_snapshot(self.args())
                validate.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_large_recovery_does_not_bypass_validation_failure(self):
        with mock.patch.object(rel, "disk_sectors", return_value=LARGE // 512), \
                mock.patch.object(rel.recovery_point, "validate", side_effect=rel.recovery_point.Refused("identity mismatch")), \
                mock.patch.object(rel, "refuse_in_use") as refuse:
            with self.assertRaisesRegex(rel.Failed, "identity mismatch"):
                rel.recovery_snapshot(self.args())
            refuse.assert_not_called()

    def test_clone_allows_exact_profiles_only_before_release_and_destination_effects(self):
        for size in (SMALL, DEFAULT, MEDIUM, LARGE, 64 << 20, SMALL + 512, MEDIUM - 512, MEDIUM + 512, LARGE - 512, LARGE + 512):
            with self.subTest(size=size), observed_size(self.image, size), \
                    mock.patch.object(rel, "validate_backup", return_value=({}, {}, "release")), \
                    mock.patch.object(rel, "Release", side_effect=BoundaryReached) as release:
                if size in (SMALL, DEFAULT, MEDIUM, LARGE):
                    with self.assertRaises(BoundaryReached): rel.cmd_restore(self.args())
                    release.assert_called_once()
                else:
                    with self.assertRaisesRegex(rel.Failed, "image_size"):
                        rel.cmd_restore(self.args())
                    release.assert_not_called()
            self.assertFalse(self.out.exists())
            self.assertEqual(self.image.read_bytes(), b"small observed-size fixture\n")


if __name__ == "__main__":
    unittest.main()
