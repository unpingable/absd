#!/usr/bin/env python3
"""Fresh operator-image profile selection, without importer guests."""
import contextlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import operator_image as oi


class OperatorGeometryWrapper(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        scripts = self.root / "platform" / "scripts"
        scripts.mkdir(parents=True)
        for name in ("build-operator-image.sh", "inputs.sh"):
            shutil.copy2(pathlib.Path(oi.__file__).with_name(name), scripts / name)
        self.wrapper = scripts / "build-operator-image.sh"
        kernel = self.root / "kernel-run"
        kernel.mkdir()
        (kernel / "Makefile").write_text("# fixture; builds are forbidden\n")
        self.calls = self.root / "calls"
        blocked = '#!/bin/sh\nprintf "%s\\n" "$0" >> "$WRAPPER_CALLS"\nexit 97\n'
        for name in ("prepare-and-build.sh", "build-ports.sh"):
            path = scripts / name
            path.write_text(blocked)
            path.chmod(0o755)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        python = bin_dir / "python3"
        python.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >> "$WRAPPER_CALLS"\n')
        python.chmod(0o755)
        for name in ("make", "cargo", "rustc", "qemu-system-x86_64"):
            path = bin_dir / name
            path.write_text(blocked)
            path.chmod(0o755)
        self.env = dict(os.environ, ABSD_KERNEL_RUN=str(kernel), ABSD_KERNEL_SOURCE="",
                        ABSD_KERNEL_PROTECTED="", ABSD_PROFILE="core", ABSD_SKIP_BUILD="0",
                        ABSD_QEMU=str(bin_dir / "qemu-system-x86_64"), WRAPPER_CALLS=str(self.calls),
                        PATH=str(bin_dir) + os.pathsep + os.environ["PATH"])
        self.out = self.root / "output with spaces"

    def run_wrapper(self, *arguments):
        return subprocess.run([str(self.wrapper), *arguments, str(self.out)],
                              env=self.env, capture_output=True, text=True, timeout=10)

    def assert_refused_before_consumers(self, run, message):
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertIn(message, run.stderr)
        self.assertFalse(self.calls.exists(), "refusal reached a build or Python consumer")
        self.assertFalse(self.out.exists())

    def test_invalid_profile_refuses_before_build_or_python(self):
        run = self.run_wrapper("--authorized-keys", "key path", "--disk-profile", "192m")
        self.assert_refused_before_consumers(run, "--disk-profile must be 128m, 256m, 512m or 2g")

    def test_reconfigure_profile_refuses_before_consumers(self):
        run = self.run_wrapper("--reconfigure", "--etc", "etc path", "--disk-profile", "2g")
        self.assert_refused_before_consumers(run, "--disk-profile is for fresh construction, not reconfigure")

    def test_default_forwards_no_profile_flag(self):
        self.env["ABSD_SKIP_BUILD"] = "1"
        run = self.run_wrapper("--authorized-keys", "key path")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), [
            "-I", str(self.wrapper.with_name("operator_image.py")), "build", "--kernel",
            self.env["ABSD_KERNEL_RUN"], "--qemu",
            self.env["ABSD_QEMU"] + " -cpu max,vendor=GenuineIntel,+rdrand",
            "--authorized-keys", "key path", str(self.out)])
        self.assertFalse(self.out.exists())

    def test_profile_and_enrollment_reach_actual_cli_with_literal_paths(self):
        self.env["ABSD_SKIP_BUILD"] = "1"
        capture = self.root / "parsed arguments.json"
        python = pathlib.Path(self.env["PATH"].split(os.pathsep)[0]) / "python3"
        python.write_text(
            f"#!{sys.executable}\n"
            "import importlib.util, json, pathlib, sys\n"
            f"spec = importlib.util.spec_from_file_location('actual_operator_cli', {oi.__file__!r})\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            "def capture_build(*args, **kwargs):\n"
            f"    pathlib.Path({str(capture)!r}).write_text(json.dumps(dict(args=args, kwargs=kwargs)))\n"
            "module.build = capture_build\n"
            "sys.argv = sys.argv[2:] if sys.argv[1] == '-I' else sys.argv[1:]\n"
            "module.main()\n"
        )
        for profile in ("512m", "2g"):
            for flag, keyword in (("--local-token-file", "local_token_file"),
                                  ("--local-login-verifier", "local_login_verifier")):
                with self.subTest(profile=profile, flag=flag):
                    run = self.run_wrapper("--authorized-keys", "key path", "--etc", "etc path",
                                           "--disk-profile", profile, flag, "enrollment path")
                    self.assertEqual(run.returncode, 0, run.stderr)
                    parsed = json.loads(capture.read_text())
                    self.assertEqual(parsed["args"][:4],
                                     [self.env["ABSD_KERNEL_RUN"], str(self.out), "key path", "etc path"])
                    self.assertEqual(parsed["kwargs"], {
                        "release_id": None, "disk_profile": profile,
                        "local_token_file": "enrollment path" if keyword == "local_token_file" else None,
                        "local_login_verifier": "enrollment path" if keyword == "local_login_verifier" else None,
                        "maintenance_inspector": False, "acpi_poweroff": True,
                        "private_https_fetch_receipt": None, "ssh": True,
                    })
                    self.assertFalse(self.out.exists())
                    self.assertFalse(self.calls.exists(), "CLI parsing reached a build consumer")
        # The opt-out reaches the actual CLI; the default above arms ACPI S5.
        run = self.run_wrapper("--authorized-keys", "key path", "--no-acpi-poweroff")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIs(json.loads(capture.read_text())["kwargs"]["acpi_poweroff"], False)
        run = self.run_wrapper("--reconfigure", "--etc", "etc path", "--no-acpi-poweroff")
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertIn("--no-acpi-poweroff apply only to fresh construction", run.stderr)
        digest = "3" * 64
        run = self.run_wrapper("--authorized-keys", "key path", "--disk-profile", "512m",
                               "--absd-games", "package with spaces.tgz", digest)
        self.assertEqual(run.returncode, 0, run.stderr)
        parsed = json.loads(capture.read_text())
        self.assertEqual(parsed["kwargs"]["absd_games"], ["package with spaces.tgz", digest])
        self.assertEqual(parsed["kwargs"]["disk_profile"], "512m")
        run = self.run_wrapper("--reconfigure", "--etc", "etc path",
                               "--absd-games", "package with spaces.tgz", digest)
        self.assert_refused_before_consumers(run, "--absd-games is for fresh construction")


class OperatorGeometry(unittest.TestCase):
    def test_build_capacity_uses_the_selected_sparse_image_size(self):
        # Two files of this size put the append peak above 64 MiB but
        # below 128 MiB. Stop before producing the first importer ISO.
        payload = [(f"/bin/{name}", b"x" * (24 << 20)) for name in ("a", "b")]
        ready = "fixture reached ISO preparation"
        for profile, size, files, error in (
                (None, 256 << 20, payload, ready),
                ("128m", 128 << 20, payload, r"import_capacity peak_extra_blocks=\d+ free_blocks=16318"),
                ("128m", 128 << 20, [("/bin/a", b"small")], ready)):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                keys = root / "keys"
                keys.write_text("ssh-ed25519 AAAA fixture\n")
                # ea4ce6970 checks the selected worker before sizing the import.
                (root / "absd-served.elf").write_bytes(b"\x7fELF SERVED READY boot=0 SSH LISTENING port=22")
                out = root / "out"
                with mock.patch.dict(os.environ, {"ABSD_OPERATOR_CPUS": "1"}), \
                        mock.patch.object(oi, "system_files", return_value=files), \
                        mock.patch.object(oi, "etc_files", return_value=[]), \
                        mock.patch.object(oi, "local_login_files", return_value=[]), \
                        mock.patch.object(oi, "kernel_iso", side_effect=oi.Failed("fixture reached ISO preparation")) as iso:
                    with self.assertRaisesRegex(oi.Failed, error):
                        oi.build(root, out, keys, root=root, disk_profile=profile, log=lambda _: None)
                self.assertEqual(iso.called, error == ready)
                info = (out / oi.IMAGE).stat()
                self.assertEqual(info.st_size, size)
                control = out / "sparse-control.img"
                with control.open("xb") as stream:
                    stream.truncate(size)
                self.assertLessEqual(info.st_blocks, control.stat().st_blocks)
                self.assertFalse((out / oi.ISO).exists())

    def test_profiles_allow_legacy_and_default_to_256m(self):
        import operator_geometry as geometry
        self.assertEqual(geometry.DEFAULT_PROFILE, "256m")
        self.assertEqual(geometry.image_bytes("128m"), 128 << 20)
        self.assertEqual(geometry.image_bytes("2g"), 2 << 30)
        self.assertEqual(geometry.image_bytes("512m"), 512 << 20)
        self.assertEqual(oi.IMAGE_BYTES, 256 << 20)
        for size in (128 << 20, 256 << 20, 512 << 20, 2 << 30):
            self.assertTrue(geometry.is_writable_size(size))
        for size in (0, 64 << 20, 192 << 20, (512 << 20) - 512, (512 << 20) + 512, (2 << 30) - 512, (2 << 30) + 512):
            self.assertFalse(geometry.is_writable_size(size))
        for profile in ("", "64m", "192m", "2048", "2G", " 2g", "2g\n"):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                geometry.image_bytes(profile)

    def test_native_c_toolchain_needs_the_2g_profile(self):
        import operator_geometry as geometry
        native = ["/bin/sh", "/share/absd-clang/bin/cc1-fe-o0"]
        geometry.require_native_c_profile(native, "2g")
        geometry.require_native_c_profile(["/bin/sh", "/share/doc/README"], None)
        geometry.require_native_c_profile(["/bin/sh"], "512m")
        for profile in (None, "128m", "512m"):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "needs --disk-profile 2g"):
                geometry.require_native_c_profile(native, profile)
        # The release layout prefixes paths; the toolchain is still found.
        with self.assertRaisesRegex(ValueError, "needs --disk-profile 2g"):
            geometry.require_native_c_profile(["/releases/dev/share/absd-clang/lib/libc.a"], "512m")
        # Existing disks (stage, migrate) are judged by their size.
        self.assertEqual([geometry.profile_of_size(n) for n in (128 << 20, 512 << 20, 2 << 30, 64 << 20)],
                         ["128m", "512m", "2g", None])
        geometry.require_native_c_profile(native, geometry.profile_of_size(2 << 30))
        with self.assertRaisesRegex(ValueError, "needs --disk-profile 2g, not 256m"):
            geometry.require_native_c_profile(native, geometry.profile_of_size(64 << 20))

    def test_native_c_image_below_2g_refuses_before_creating_output(self):
        for profile in (None, "512m"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory, \
                    mock.patch.dict(os.environ, {"ABSD_NATIVE_C_TOOLCHAIN": directory, "ABSD_OPERATOR_CPUS": "1"}):
                out = pathlib.Path(directory) / "out"
                with self.assertRaisesRegex(oi.Failed, "needs --disk-profile 2g"):
                    oi.build(directory, out, "missing-keys", disk_profile=profile)
                self.assertFalse(out.exists())

    @unittest.skipUnless(os.environ.get("ABSD_NATIVE_C_TOOLCHAIN"),
                         "requires built ports/commands and pinned #197 materials")
    def test_native_composition_headroom_512m_short_2g_fits(self):
        # #121 audit D2: with the audited payload the native composition
        # imports into 512 MiB but leaves too little successor headroom;
        # 2 GiB fits with a wide margin. require_native_c_profile refuses
        # 512m up front; this measures the reason on the real bytes.
        import operator_geometry as geometry
        import test_storage_fence_resume as fixture
        logical = oi.system_files()
        self.assertIn("/share/absd-clang/bin/cc1-fe-o0", dict(logical))
        site = (oi.etc_files() + [("/ssh/authorized_keys", b"ssh-ed25519 AAAA fixture\n"),
                ("/ssh/local-login", b"ABSD-LOCAL-1 operator " + b"0" * 64 + b"\n")]
                + oi.ssh_absd.storage_fence_state.fresh_files())
        for profile in ("512m", "2g"):
            size = geometry.image_bytes(profile)
            sectors = size // 512
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                image = pathlib.Path(directory) / "composition.img"
                with image.open("wb") as stream:
                    stream.truncate(size)
                files = oi.release_record.release_layout(logical, "dev") + site
                oi.em.check_import_capacity(image, oi.em.import_plan(files))
                with mock.patch.multiple(fixture, DEVICE_SECTORS=sectors,
                                         FS_FIRST=sectors // 2, FS_SECTORS=sectors // 2), \
                        mock.patch.object(fixture.sfr, "IMAGE_BYTES", size):
                    fixture.build_image(image, dict(files))
                if profile == "512m":
                    with self.assertRaisesRegex(oi.Failed, "successor_headroom"):
                        oi.check_successor_headroom(image, logical)
                else:
                    capacity = oi.check_successor_headroom(image, logical)
                    need = capacity["peak_extra_blocks"] + -(-capacity["peak_extra_blocks"] // 4)
                    self.assertGreaterEqual(capacity["free_blocks"], need)
                    print("2g #197 host capacity:", capacity, "margin_blocks=", capacity["free_blocks"] - need)
                self.assertEqual(image.stat().st_size, size, "refusal must not shrink the image")

    def test_unknown_profile_refuses_before_creating_output(self):
        with tempfile.TemporaryDirectory() as directory:
            out = pathlib.Path(directory) / "out"
            with self.assertRaisesRegex(ValueError, "profile"):
                oi.build(directory, out, "missing-keys", disk_profile="192m")
            self.assertFalse(out.exists())

    def test_explicit_profile_controls_new_image_and_default_call_stays_compatible(self):
        import operator_geometry as geometry
        for profile, expected in ((None, 8192), ("512m", 16384), ("2g", 4096)):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                out = root / "out"
                keys = root / "keys"
                keys.write_text("ssh-ed25519 AAAA fixture\n")

                def imported(kernel, image, *args, **kwargs):
                    self.assertEqual(image.stat().st_size, expected)
                    self.assertEqual(image.stat().st_mode & 0o777, 0o600)
                    self.assertTrue(kwargs["fresh"])
                    raise oi.Failed("profile fixture reached importer")

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.dict(os.environ, {"ABSD_OPERATOR_CPUS": "1"}))
                    stack.enter_context(mock.patch.dict(geometry.PROFILES, {"512m": 16384, "2g": 4096}))
                    for name, value in (("IMAGE_BYTES", 8192), ("system_files", lambda root, private_https_fetch_receipt=None, release_id=None, ssh=True, native_readback=None: []),
                                        ("etc_files", lambda *args, **kwargs: []), ("import_boots", imported),
                                        # A synthetic tree has no programs to read the selection from.
                                        ("check_selection", lambda root, ssh: (pathlib.Path(root) / "absd-served.elf", pathlib.Path(root) / "absd-fsd.elf", pathlib.Path(root) / "absd-logd.elf"))):
                        stack.enter_context(mock.patch.object(oi, name, value))
                    with self.assertRaisesRegex(oi.Failed, "fixture reached importer"):
                        kwargs = {} if profile is None else {"disk_profile": profile}
                        oi.build(root, out, keys, root=root, release_id="dev", **kwargs)
                self.assertFalse((out / oi.ISO).exists())
                self.assertFalse((out / "MANIFEST").exists())

    def test_cli_exposes_only_supported_profile_choices(self):
        help_run = subprocess.run([sys.executable, oi.__file__, "build", "--help"],
                                  capture_output=True, text=True)
        self.assertEqual(help_run.returncode, 0, help_run.stderr)
        self.assertIn("--disk-profile {128m,256m,512m,2g}", help_run.stdout)
        self.assertIn("512m (256 MiB filesystem)", " ".join(help_run.stdout.split()))
        with tempfile.TemporaryDirectory() as directory:
            out = pathlib.Path(directory) / "out"
            bad = subprocess.run([sys.executable, oi.__file__, "build", "--kernel", directory,
                                  "--authorized-keys", "missing", "--disk-profile", "192m", str(out)],
                                 capture_output=True, text=True)
            self.assertEqual(bad.returncode, 2, bad.stderr)
            self.assertFalse(out.exists())

    def test_headroom_refusal_does_not_mislabel_a_large_image_as_128_mib(self):
        with mock.patch.object(oi, "tree", return_value={}), \
                mock.patch.object(oi.em, "check_import_capacity",
                                  return_value={"peak_extra_blocks": 100, "free_blocks": 124}):
            with self.assertRaises(oi.Failed) as caught:
                oi.check_successor_headroom(pathlib.Path("unused-image"), [], "dev")
        self.assertIn("needs 125", str(caught.exception))
        self.assertNotIn("128 MiB", str(caught.exception))

    def test_shell_wrapper_forwards_profile_with_literal_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            kernel = root / "kernel"
            kernel.mkdir()
            (kernel / "Makefile").write_text("# fixture\n")
            tool = root / "python3"
            tool.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n")
            tool.chmod(0o755)
            env = dict(os.environ, ABSD_KERNEL_RUN=str(kernel), ABSD_SKIP_BUILD="1",
                       PATH=str(root) + os.pathsep + os.environ["PATH"])
            out = root / "output with spaces"
            for profile in ("128m", "256m", "512m", "2g"):
                run = subprocess.run([str(pathlib.Path(oi.__file__).with_name("build-operator-image.sh")),
                                      "--authorized-keys", "key path", "--disk-profile", profile, str(out)],
                                     env=env, capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stderr)
                args = run.stdout.splitlines()
                self.assertIn("--disk-profile", args)
                self.assertEqual(args[args.index("--disk-profile") + 1], profile)
                self.assertEqual(args[-1], str(out))
                self.assertIn("key path", args)


if __name__ == "__main__":
    unittest.main()
