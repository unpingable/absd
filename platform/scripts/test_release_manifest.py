#!/usr/bin/env python3
"""Unit tests for scripts/release_manifest.py over a tiny fake release:
manifest determinism, verify (intact, corrupted, unrecorded), the ISO's
extracted contents, the kernel comparison (bytes, compared stripped,
differs), the toolchain comparison, and the fingerprint's agreement with
scripts/verify-inputs.sh's shell pipeline.

    python3 scripts/test_release_manifest.py
"""

import contextlib
import io
import os
import json
from unittest.mock import patch
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
import release_manifest as rm  # noqa: E402
import served_kernel

ELF = pathlib.Path("/bin/true")
RESTRICTED_MARKER = (b"ABSD-RESTRICTED-INPUT\0alpine-busybox-static-1.38.0-r8\0"
                     b"d49461299bd396c94798049581d5765285537fb21b2f68eb7d372767c28207f1")
BUSYBOX_NOTE = bytes.fromhex(
    "040000001400000003000000474e550031c146fe31ab4175cdaaab21a65e83ed7c66c970")
FAKE_TOOLCHAIN = {
    "toolchain.rustc": {"commit_hash": "a" * 40, "release": "1.95.0"},
    "toolchain.kernel_rustc": {"commit_hash": "b" * 40, "rustup_toolchain": "stable"},
    "toolchain.host": {"xorriso": "xorriso 1.5.6"},
}


def git(path, *args):
    subprocess.run(["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True,
                   capture_output=True)


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())


def build_id_flipped(src, dest, text_too=False):
    """A copy of the ELF `src` whose GNU build-id differs (and, with
    text_too, one byte of .text)."""
    data = bytearray(src.read_bytes())
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    sections = [struct.unpack_from("<IIQQQQ", data, shoff + i * shentsize) for i in range(shnum)]
    stroff = sections[shstrndx][4]
    for name, kind, _, _, offset, size in sections:
        label = bytes(data[stroff + name:data.index(b"\0", stroff + name)])
        if label == b".note.gnu.build-id":
            namesz, descsz, _ = struct.unpack_from("<III", data, offset)
            desc = offset + 12 + ((namesz + 3) & ~3)
            data[desc] ^= 0xFF
        if text_too and label == b".text":
            data[offset + size // 2] ^= 0xFF
    dest.write_bytes(bytes(data))
    dest.chmod(0o755)


def make_iso(kernel, cfg, out, work):
    import kernel_artifacts
    debug, manifest = kernel_artifacts.sidecars(out)
    shutil.copyfile(kernel, debug)
    record = dict(schema=kernel_artifacts.SCHEMA, transformation=["objcopy", "--strip-debug"],
                  original=kernel_artifacts.identity(debug), debug=kernel_artifacts.identity(debug),
                  boot=kernel_artifacts.identity(kernel))
    manifest.write_text(json.dumps(record))
    tree = pathlib.Path(work) / ("iso-" + out.stem)
    write(tree / "boot" / "absd-kernel", kernel.read_bytes())
    write(tree / "boot" / "grub" / "grub.cfg", cfg)
    subprocess.run(["xorriso", "-as", "mkisofs", "-r", "-o", str(out), str(tree)], check=True, capture_output=True)


class DocumentConfigurationTest(unittest.TestCase):
    def test_disabled_and_unbound_installed_app(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            root = pathlib.Path(directory)
            self.assertEqual(rm.document_configuration(root, root), {"enabled": False})
            write(root / "tree/bin/https-document", b"app")
            with self.assertRaisesRegex(rm.Failed, "without ABSD_HTTPS_DOCUMENT=1"):
                rm.document_configuration(root, root)

    def test_receipt_binds_selection_bytes_source_and_stage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            platform, release, stage = root / "platform", root / "release", root / "stage"
            write(platform / "commands/https-document", b"app")
            write(release / "tree/bin/https-document", b"app")
            write(platform / "tls/Cargo.lock", b"lock")
            write(platform / "targets/x86_64-unknown-absd.json", b"target")
            write(stage / "STAGE.json", '{"ring": "pinned"}')
            receipt = {"application": {"schema": "absd-https-document-build/1", "fixture_selectors": False},
                       "source_revision": "revision", "source_tree": "tree", "tracked_dirty": False,
                       "untracked_source": False, "ring_stage": {"ring": "pinned"},
                       "outputs": {"https_document": {"sha256": rm.sha256_bytes(b"app"), "bytes": 3}},
                       "cargo_lock_sha256": rm.sha256_bytes(b"lock"),
                       "target_sha256": rm.sha256_bytes(b"target"), "staged_std_source_sha256": "a" * 64}
            path = root / "receipt.json"
            path.write_text(json.dumps(receipt))
            env = {"ABSD_HTTPS_DOCUMENT": "1", "ABSD_TLS_STAGE": str(stage),
                   "ABSD_HTTPS_DOCUMENT_RECEIPT": str(path)}
            def identity(_, *args):
                return "tree" if args[-1] == "HEAD^{tree}" else "revision"
            with patch.dict(os.environ, env, clear=True), patch.object(rm, "git", side_effect=identity):
                selected = rm.document_configuration(platform, release)
                self.assertTrue(selected["enabled"])
                self.assertEqual(selected["build_receipt_sha256"], rm.sha256_file(path))
                for field, value in (("source_revision", "other"), ("tracked_dirty", True),
                                     ("ring_stage", {})):
                    changed = dict(receipt, **{field: value})
                    path.write_text(json.dumps(changed))
                    with self.assertRaises(rm.Failed):
                        rm.document_configuration(platform, release)
                path.write_text(json.dumps(receipt))
                write(release / "tree/bin/https-document", b"changed")
                with self.assertRaises(rm.Failed):
                    rm.document_configuration(platform, release)


@unittest.skipUnless(shutil.which("xorriso") and shutil.which(rm.STRIP) and ELF.is_file(), "needs xorriso, "
                     f"{rm.STRIP}, and an ELF at {ELF}")
class ReleaseManifestTest(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp(prefix="test-release-manifest-"))
        self.platform = self.work / "platform"
        self.kernel = self.work / "kernel"
        self.release = self.work / "release"
        p = self.platform
        write(p / "scripts" / "verify-inputs.sh",
              'test "$(git -C "$pulse" rev-parse HEAD)" = \\\n    ' + "1" * 40 + ' || fail\n')
        write(p / ".cargo" / "config.toml",
              '[unstable]\nbuild-std = ["core"]\n[target.x86_64-unknown-absd]\nrustflags = ["-C", "x"]\n')
        for name in ("scripts/rustc-staged.sh", "scripts/prepare-and-build.sh", "user-linker.ld",
                     "patches/rust-1.95.0-absd-std.patch", "pins/library.Cargo.lock", "targets/x.json"):
            write(p / name, name)
        write(p / "commands" / "ls", b"\x7fELF ls")
        write(p / "sshd.elf", ELF.read_bytes())
        write(p / "manpages" / "man1" / "ls.1", "LS(1)\n")
        git(p, "init", "-q")
        git(p, "add", ".")
        git(p, "commit", "-q", "-m", "platform")
        write(self.kernel / "Makefile", "durable-iso:\n")
        git(self.kernel, "init", "-q")
        git(self.kernel, "add", ".")
        git(self.kernel, "commit", "-q", "-m", "kernel")
        r = self.release
        write(r / "tree" / "bin" / "ls", (p / "commands" / "ls").read_bytes())
        write(r / "tree" / "share" / "man" / "man1" / "ls.1", "LS(1)\n")
        write(r / "sshd.elf", ELF.read_bytes())
        write(r / "release", "absd-release 1\nrelease=t1\nkernel_abi=1\nfsd_protocol=2\nfs_format=2\napp_abi=1\n"
                             "check=0\n")
        self.cfg = "set timeout=0\n"
        import kernel_artifacts
        debug, manifest = kernel_artifacts.sidecars(r / rm.ISO)
        shutil.copyfile(ELF, debug)
        boot = self.work / "kernel.boot"
        subprocess.run(["objcopy", "--strip-debug", str(debug), str(boot)], check=True)
        record = dict(schema=kernel_artifacts.SCHEMA, transformation=["objcopy", "--strip-debug"],
                      original=kernel_artifacts.identity(debug), debug=kernel_artifacts.identity(debug),
                      boot=kernel_artifacts.identity(boot))
        manifest.write_text(json.dumps(record))
        make_iso(boot, self.cfg, r / rm.ISO, self.work)

    def tearDown(self):
        shutil.rmtree(self.work)

    def build(self, **kwargs):
        return rm.build(self.release, self.platform, self.kernel, partial=True, built="2026-10-02T00:00:00Z",
                        toolchain=FAKE_TOOLCHAIN, components=None, **kwargs)

    def test_transport_requires_a_recorded_artifact(self):
        with self.assertRaises(rm.Failed):
            self.build(make_vars={"SSH_TRANSPORT_ELF": "ssh-transport.elf"})
        write(self.release / "ssh-transport.elf", ELF.read_bytes())
        doc = tomllib.loads(self.build(make_vars={"SSH_TRANSPORT_ELF": "ssh-transport.elf"}))
        self.assertEqual(doc["artifacts"]["iso"]["embedded_transport"], "ssh-transport.elf")

    def test_manifest_binds_original_full_and_boot_artifacts(self):
        doc = tomllib.loads(self.build())
        self.assertEqual(doc["artifacts"]["kernel"]["schema"], "absd-kernel-boot/1")
        self.assertEqual(doc["artifacts"]["kernel"]["original_sha256"], rm.sha256_file(
            self.release / (rm.ISO + ".kernel.debug")))
        (self.release / (rm.ISO + ".kernel.debug")).write_bytes(b"substituted")
        with self.assertRaises((ValueError, rm.Failed)):
            self.build()

    def test_manifest_is_deterministic_and_parses(self):
        first = self.build()
        second = self.build()
        self.assertEqual(first, second)
        doc = tomllib.loads(first)
        self.assertEqual(doc["release"]["id"], "t1")
        self.assertEqual(doc["release"]["built"], "2026-10-02T00:00:00Z")
        self.assertEqual(doc["identity"]["fs_format"], 2)
        self.assertEqual(doc["filesystem"]["formats_accepted"], [2])
        files = doc["artifacts"]["files"]
        self.assertEqual(list(files), sorted(files))
        self.assertEqual(files["tree/bin/ls"]["origin"], "commands/ls")
        self.assertEqual(files["tree/share/man/man1/ls.1"]["origin"], "manpages/man1/ls.1")
        self.assertEqual(files["release"]["origin"], "release tool")
        self.assertEqual(doc["source"]["kernel_tree_clean"], True)
        self.assertEqual(doc["source"]["coordination_pins"]["pulse_commit"], "1" * 40)
        self.assertEqual(doc["build"]["rustflags"], ["-C", "x"])
        self.assertEqual(doc["build"]["kernel_image"]["EXTERNAL_KERNEL_FEATURES"], served_kernel.RELEASE_FEATURES)
        self.assertEqual(doc["build"]["kernel_image"]["ABSD_LOCAL_CONSOLE"], "1")
        self.assertEqual(doc["build"]["kernel_image"]["EXTERNAL_INPUT_sha256"], rm.sha256_bytes(b""))
        self.assertEqual(doc["schema"], "absd-release-manifest/3")
        self.assertEqual(doc["artifacts"]["iso"]["boot/absd-kernel"], rm.sha256_file(ELF))
        self.assertEqual(doc["artifacts"]["iso"]["boot/grub/grub.cfg"], rm.sha256_bytes(self.cfg.encode()))
        self.assertNotIn(rm.MANIFEST, files)

    def test_manifest_binds_the_profile_to_the_copied_iso(self):
        iso = self.release / rm.ISO
        recorded = self.kernel / "build/durable/absd-durable-0.iso"
        write(recorded, iso.read_bytes())
        for profile in ("0", "1"):
            with self.subTest(profile=profile):
                served_kernel.record_built_profile(recorded, profile)
                doc = tomllib.loads(self.build())
                self.assertEqual(doc["build"]["kernel_image"]["ABSD_FSD_ACCOUNTED"], profile)
                with self.assertRaisesRegex(rm.Failed, "disagrees with the ISO"):
                    self.build(make_vars={"ABSD_FSD_ACCOUNTED": "0" if profile == "1" else "1"})
        with iso.open("ab") as image:
            image.write(b"changed ISO bytes")
        with self.assertRaisesRegex(rm.Failed, "unrecorded"):
            self.build(make_vars={"ABSD_FSD_ACCOUNTED": "1"})

    def test_manifest_build_refuses_marked_release_before_writing(self):
        with (self.release / rm.ISO).open("ab") as image:
            image.write(RESTRICTED_MARKER)
        with self.assertRaisesRegex(rm.Failed, "restricted_input"):
            self.build()
        self.assertFalse((self.release / rm.MANIFEST).exists())

    def test_manifest_verify_refuses_marked_iso_before_iso_extraction(self):
        self.build()
        with (self.release / rm.ISO).open("ab") as image:
            image.write(RESTRICTED_MARKER)
        with patch.object(rm, "iso_contents", wraps=rm.iso_contents) as extract:
            problems = rm.verify(self.release)
            extract.assert_not_called()
        self.assertTrue(any("restricted_input" in problem for problem in problems), problems)

    def test_reconstruction_refuses_restricted_iso_before_receipt(self):
        self.build()
        for name, payload in (("marked", RESTRICTED_MARKER), ("raw", BUSYBOX_NOTE)):
            with self.subTest(kind=name):
                iso = self.work / f"restricted-{name}.iso"
                shutil.copyfile(self.release / rm.ISO, iso)
                for suffix in (".kernel.debug", ".kernel.json"):
                    shutil.copyfile(str(self.release / rm.ISO) + suffix, str(iso) + suffix)
                with iso.open("ab") as image:
                    image.write(payload)
                receipt = self.work / f"restricted-{name}.toml"
                with patch.object(rm, "kernel_artifacts", wraps=rm.kernel_artifacts) as extract:
                    result = rm.main(["compare", "--manifest", str(self.release / rm.MANIFEST),
                                      "--platform-root", str(self.platform), "--iso", str(iso),
                                      "--receipt", str(receipt)])
                    self.assertEqual(result, 1)
                    extract.assert_not_called()
                self.assertFalse(receipt.exists())

    def test_recorded_features_equal_the_effective_served_build(self):
        # Exercise the live builder prefix with a real make, never a compiler.
        write(self.kernel / "Makefile", 'durable-iso:\n\t@printf \'%s\\n\' "$(EXTERNAL_KERNEL_FEATURES)"\n')
        result = subprocess.run([*served_kernel.kernel_make(release=True), "--no-print-directory", "-C", str(self.kernel),
                                 "durable-iso"], env=dict(os.environ, EXTERNAL_KERNEL_FEATURES="ambient-feature"),
                                check=True, capture_output=True, text=True)
        doc = tomllib.loads(self.build())
        self.assertEqual(doc["build"]["kernel_image"]["EXTERNAL_KERNEL_FEATURES"], result.stdout.strip())

    def test_build_cli_checks_the_recorded_feature_override(self):
        manifest = self.release / rm.MANIFEST
        base_args = ["build", "--kernel", str(self.kernel), "--platform", str(self.platform), "--partial"]
        for features, forbidden in (("frame-admission-v0,udev-experiment", "udev-experiment"),
                                    ("frame-admission-v0 e24-headroom", "e24-headroom"),
                                    ("absd-kernel/arm64-serial-stall-fixture", "arm64-serial-stall-fixture"),
                                    ("frame-admission-v0,smp-operator", None)):
            with self.subTest(features=features), patch.object(rm, "toolchain_tables", return_value=FAKE_TOOLCHAIN), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
                result = rm.main([*base_args, "--kernel-make-var", f"EXTERNAL_KERNEL_FEATURES={features}",
                                  str(self.release)])
                if forbidden:
                    self.assertEqual(result, 1, errors.getvalue())
                    self.assertIn(forbidden, errors.getvalue())
                    self.assertFalse(manifest.exists())
                else:
                    self.assertEqual(result, 0, errors.getvalue())
                    self.assertEqual(rm.load(manifest)["build"]["kernel_image"]["EXTERNAL_KERNEL_FEATURES"], features)
            manifest.unlink(missing_ok=True)

    def test_verify_intact_corrupt_and_unrecorded(self):
        self.build()
        self.assertEqual(rm.verify(self.release), [])
        write(self.release / "tree" / "bin" / "ls", b"\x7fELF LS")
        write(self.release / "stray", "x")
        problems = rm.verify(self.release)
        self.assertIn("digest mismatch tree/bin/ls", problems)
        self.assertIn("unrecorded file stray", problems)
        (self.release / "sshd.elf").unlink()
        self.assertIn("missing sshd.elf", rm.verify(self.release))

    def test_verify_detects_a_changed_iso_kernel(self):
        self.build()
        build_id_flipped(ELF, self.work / "k2", text_too=True)
        make_iso(self.work / "k2", self.cfg, self.release / rm.ISO, self.work)
        problems = rm.verify(self.release)
        self.assertIn(f"digest mismatch {rm.ISO}:boot/absd-kernel", problems)
        self.assertIn(f"digest mismatch {rm.ISO}:kernel_normalized", problems)

    def test_reconstruction_refuses_missing_or_substituted_full_artifact(self):
        self.build()
        debug = self.release / (rm.ISO + ".kernel.debug")
        debug.unlink()
        with self.assertRaises((ValueError, rm.Failed)):
            rm.compare(self.release / rm.MANIFEST, self.platform, self.release / rm.ISO)

    def test_compare_kernel_bytes_stripped_and_differs(self):
        self.build()
        manifest = self.release / rm.MANIFEST
        results, ok = rm.compare(manifest, self.platform, self.release / rm.ISO)
        self.assertTrue(ok)
        self.assertEqual(results[rm.ISO]["kernel"], "identical")
        self.assertEqual(results["tree/bin/ls"]["result"], "identical")
        self.assertEqual(results["release"]["result"], "not rebuilt")

        build_id_flipped(ELF, self.work / "k-path", text_too=False)
        make_iso(self.work / "k-path", self.cfg, self.work / "rebuilt.iso", self.work)
        results, ok = rm.compare(manifest, self.platform, self.work / "rebuilt.iso")
        self.assertTrue(ok)
        self.assertEqual(results[rm.ISO]["kernel"], "identical when compared stripped")
        self.assertTrue(results[rm.ISO]["kernel_method"].startswith("compared stripped"))

        build_id_flipped(ELF, self.work / "k-text", text_too=True)
        make_iso(self.work / "k-text", self.cfg, self.work / "other.iso", self.work)
        results, ok = rm.compare(manifest, self.platform, self.work / "other.iso")
        self.assertFalse(ok)
        self.assertEqual(results[rm.ISO]["kernel"], "differs")

        write(self.platform / "commands" / "ls", b"\x7fELF other")
        results, ok = rm.compare(manifest, self.platform, self.release / rm.ISO)
        self.assertFalse(ok)
        self.assertEqual(results["tree/bin/ls"]["result"], "differs")
        rm.write_receipt(self.work / rm.RECEIPT, manifest, results, ok, [], {"note": "x"})
        receipt = tomllib.loads((self.work / rm.RECEIPT).read_text())
        self.assertEqual(receipt["reconstruction"]["result"], "not reconstructed")
        self.assertEqual(receipt["files"]["tree/bin/ls"]["result"], "differs")

    def test_toolchain_mismatches_are_named(self):
        doc = tomllib.loads(rm.toml_dump({"toolchain.kernel_rustc": {"commit_hash": "b" * 40},
                                          "toolchain.host": {"xorriso": "xorriso 1.5.6", "qemu": "8.2.2"}}))
        here = {"toolchain.kernel_rustc": {"commit_hash": "c" * 40},
                "toolchain.host": {"xorriso": "xorriso 1.5.6", "qemu": "9.0"}}
        problems = rm.toolchain_mismatches(doc, here)
        self.assertEqual(len(problems), 2)
        self.assertTrue(problems[0].startswith("toolchain.kernel_rustc.commit_hash"))
        self.assertTrue(problems[1].startswith("toolchain.host.qemu"))
        self.assertEqual(rm.toolchain_mismatches(doc, {"toolchain.kernel_rustc": {"commit_hash": "b" * 40},
                                                       "toolchain.host": {"xorriso": "xorriso 1.5.6",
                                                                          "qemu": "8.2.2"}}), [])

    def test_fingerprint_matches_the_shell_pipeline(self):
        base = self.work / "src"
        write(base / "library" / "b" / "x.rs", "x")
        write(base / "library" / "a.rs", "a")
        write(base / "library" / "B.rs", "B")
        shell = subprocess.run("find library -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | "
                               "sha256sum | awk '{print $1}'", shell=True, cwd=base, check=True,
                               capture_output=True, text=True).stdout.strip()
        self.assertEqual(rm.tree_fingerprint(base, "library"), (shell, 3, 3, 0))
        dot = subprocess.run("find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | "
                             "awk '{print $1}'", shell=True, cwd=base / "library", check=True,
                             capture_output=True, text=True).stdout.strip()
        self.assertEqual(rm.dot_tree_hash(base / "library"), dot)

    def test_toml_strings_round_trip(self):
        doc = {"t": {"plain": 'a "quoted" \\ value', "list": ["x", "y"], "inline": {"b": 1, "a": True},
                     "dotted.key": "v"}}
        self.assertEqual(tomllib.loads(rm.toml_dump(doc))["t"],
                         {"plain": 'a "quoted" \\ value', "list": ["x", "y"], "inline": {"a": True, "b": 1},
                          "dotted.key": "v"})


class ReconstructionFeaturesTest(unittest.TestCase):
    """Execute the real reconstruction script with a tiny source repository.

    Only toolchain preflight/comparison and rustc identity are fixture tools.
    Git cloning, the shell recipe and make run normally; no kernel is built.
    """
    def reconstruction(self, directory, features, document=False, local_console="1", fsd_profile=None,
                       block_device="nvme", ambient=None, transport=""):
        root = pathlib.Path(directory)
        tools = root / "fixture-tools" / "scripts"
        tools.mkdir(parents=True)
        shutil.copyfile(here / "reconstruct-release.sh", tools / "reconstruct-release.sh")
        write(tools / "served_kernel.py", 'raise SystemExit("replay must not substitute the current policy defaults")\n')
        write(tools / "release_manifest.py", f'import pathlib, sys, tomllib\nSCRIPTS = {str(here)!r}\n' + '''
if sys.argv[1] == "compare":
    iso = pathlib.Path(sys.argv[sys.argv.index("--iso") + 1])
    manifest = pathlib.Path(sys.argv[sys.argv.index("--manifest") + 1])
    expected = tomllib.loads(manifest.read_text())["build"]["kernel_image"]["EXTERNAL_KERNEL_FEATURES"]
    assert iso.read_text() == expected + "\\n", (iso.read_text(), expected)
    pathlib.Path(sys.argv[sys.argv.index("--receipt") + 1]).write_text("compared\\n")
elif sys.argv[1] != "toolchain-check":
    sys.path.insert(0, SCRIPTS)
    import release_manifest
    sys.exit(release_manifest.main())
''')
        source = root / "kernel source"
        write(source / "Makefile", 'BLOCK_DEVICE ?= ata\n'
              'BLOCK_SELECT = nvme-write=absd\n'
              'ifeq ($(BLOCK_DEVICE),ahci)\nBLOCK_SELECT = ahci-write=absd\nendif\n'
              'DURABLE_BOOT_LINE = durable=$(DURABLE_STEP) $(DURABLE_OPTIONS) $(BLOCK_SELECT)\n'
              'DURABLE_MODULE ?=\n'
              'durable-iso:\n\t@mkdir -p build/durable\n'
              '\t@printf \'%s\\n\' "$(EXTERNAL_KERNEL_FEATURES)" > build/durable/absd-durable-0.iso\n'
              '\t@printf \'%s\\n\' "$(LOGD_ELF)" "$(LOGD_FAULT)" > build/durable/logger.flags\n'
              '\t@printf \'%s\\n\' "$(SSH_TRANSPORT_ELF)" > build/durable/transport.flag\n'
              '\t@printf \'%s\\n\' "$(ABSD_LOCAL_CONSOLE)" > build/durable/local-console.flag\n'
              '\t@printf \'%s\\n\' "$(BLOCK_DEVICE)" > build/durable/block-device.flag\n'
              '\t@printf \'%s\\n\' "$(DURABLE_BOOT_LINE)" "$(DURABLE_MODULE)" > build/durable/boot.flags\n'
              '\t@printf \'%s\\n\' "$(ABSD_FSD_ACCOUNTED)" > build/durable/fsd-profile.flag\n')
        git(source, "init", "-q")
        git(source, "add", ".")
        git(source, "commit", "-q", "-m", "fixture")
        revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        binaries = root / "bin"
        write(binaries / "rustc", '#!/bin/sh\nprintf \'commit-hash: ' + "b" * 40 + '\\n\'\n')
        (binaries / "rustc").chmod(0o755)
        products = root / "products"
        products.mkdir()
        variables = dict(rm.KERNEL_MAKE)
        if block_device is None:
            variables.pop("BLOCK_DEVICE", None)
        else:
            variables["BLOCK_DEVICE"] = block_device
        if transport is None:
            variables.pop("SSH_TRANSPORT_ELF")
        else:
            variables["SSH_TRANSPORT_ELF"] = transport
        if features is None:
            variables.pop("EXTERNAL_KERNEL_FEATURES")
        else:
            variables["EXTERNAL_KERNEL_FEATURES"] = features
        if local_console is None:
            variables.pop("ABSD_LOCAL_CONSOLE", None)
        else:
            variables["ABSD_LOCAL_CONSOLE"] = local_console
        if fsd_profile is not None:
            variables["ABSD_FSD_ACCOUNTED"] = fsd_profile
        variables["EXTERNAL_INPUT_sha256"] = rm.sha256_bytes(b"")
        doc = {"schema": rm.SCHEMA, "release": {"id": "fixture"},
               "source": {"kernel_commit": revision, "kernel_repository": str(source),
                          "platform_commit": "c" * 40, "platform_repository": str(products)},
               "build": {"platform_root": str(root / "unused-platform"), "kernel_root": str(root / "unused-kernel")},
               "build.kernel_image": variables, "toolchain.kernel_rustc": {"commit_hash": "b" * 40}}
        options = []
        if document:
            stage = root / 'TLS stage'
            write(stage / 'STAGE.json', '{"ring": "pinned"}')
            digest = rm.sha256_bytes(b'{"ring":"pinned"}')
            doc['build.https_document'] = {'enabled': True, 'ring_stage_sha256': digest}
            doc['artifacts.files'] = {'tree/bin/https-document': {'sha256': 'a' * 64}}
            options = ['--tls-stage', str(stage)]
        manifest = root / "manifest.toml"
        manifest.write_text(rm.toml_dump(doc))
        clone = root / "replayed kernel"
        work = root / "work"
        env = dict(os.environ, PATH=str(binaries) + os.pathsep + os.environ["PATH"],
                   EXTERNAL_KERNEL_FEATURES="ambient-feature", ABSD_LOCAL_CONSOLE="ambient-invalid",
                   ABSD_FSD_ACCOUNTED="ambient-invalid", MAKEFLAGS="-e")
        env.update(ambient or {})
        result = subprocess.run(["sh", str(tools / "reconstruct-release.sh"), "--workdir", str(work),
                                 "--kernel-dir", str(clone), "--platform-products", str(products), *options, str(manifest)],
                                env=env, capture_output=True, text=True)
        return result, clone, work

    def test_pre_split_manifest_has_no_transport(self):
        with tempfile.TemporaryDirectory() as directory:
            result, clone, _ = self.reconstruction(directory, served_kernel.RELEASE_FEATURES, transport=None)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((clone / "build/durable/transport.flag").read_text(), "\n")

    def test_reconstruction_replays_allowed_features_without_substituting_defaults(self):
        for features in (served_kernel.RELEASE_FEATURES, "fixture-feature,other-feature", ""):
            with self.subTest(features=features), tempfile.TemporaryDirectory() as directory:
                result, clone, work = self.reconstruction(directory, features)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((clone / "build/durable/absd-durable-0.iso").read_text(), features + "\n")
                self.assertEqual((work / "reconstruction-receipt.toml").read_text(), "compared\n")

    def test_forbidden_feature_selection_refuses_before_cloning_or_building(self):
        for features, forbidden in (("frame-admission-v0,udev-experiment", "udev-experiment"),
                                    ("frame-admission-v0 e24-headroom", "e24-headroom"),
                                    ("absd-kernel/e24-init-census", "e24-init-census")):
            with self.subTest(features=features), tempfile.TemporaryDirectory() as directory:
                result, clone, work = self.reconstruction(directory, features)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(forbidden, result.stderr)
                self.assertFalse(clone.exists())
                self.assertFalse(work.exists())

    def test_reconstruction_replays_explicit_profiles_and_defaults_only_absence(self):
        for profile, expected in ((None, "0"), ("0", "0"), ("1", "1")):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                result, clone, _ = self.reconstruction(directory, served_kernel.RELEASE_FEATURES,
                                                      fsd_profile=profile)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((clone / "build/durable/fsd-profile.flag").read_text(), expected + "\n")

    def test_reconstruction_refuses_unrecorded_profile_and_forbidden_accounted_features(self):
        for profile, features, reason in (("unrecorded", served_kernel.RELEASE_FEATURES, "ABSD_FSD_ACCOUNTED"),
                                          ("", served_kernel.RELEASE_FEATURES, "ABSD_FSD_ACCOUNTED"),
                                          ("1", "frame-admission-v0,e24-headroom", "e24-headroom")):
            with self.subTest(profile=profile, features=features), tempfile.TemporaryDirectory() as directory:
                result, clone, work = self.reconstruction(directory, features, fsd_profile=profile)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)
                self.assertFalse(clone.exists())
                self.assertFalse(work.exists())

    def test_logger_policy_is_recorded_and_replayed(self):
        self.assertEqual(rm.KERNEL_MAKE["LOGD_ELF"], "absd-logd.elf")
        self.assertEqual(rm.KERNEL_MAKE["LOGD_FAULT"], "0")
        with tempfile.TemporaryDirectory() as directory:
            result, clone, _ = self.reconstruction(directory, served_kernel.RELEASE_FEATURES)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((clone / "build/durable/logger.flags").read_text().splitlines(),
                             [str(pathlib.Path(directory) / "products/absd-logd.elf"), "0"])

    def test_local_console_policy_is_recorded_and_replayed_without_ambient_defaults(self):
        self.assertEqual(rm.KERNEL_MAKE["ABSD_LOCAL_CONSOLE"], "1")
        for flag in ("0", "1"):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as directory:
                result, clone, _ = self.reconstruction(directory, served_kernel.RELEASE_FEATURES, local_console=flag)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((clone / "build/durable/local-console.flag").read_text(), flag + "\n")

    def test_operator_disk_selection_is_recorded_and_replayed(self):
        self.assertEqual(rm.KERNEL_MAKE["BLOCK_DEVICE"], "nvme")
        for recorded, expected, ambient in (
                ("nvme", "nvme", {"BLOCK_DEVICE": "ahci"}),
                (None, "ata", {"BLOCK_DEVICE": "ahci"}),
                (None, "ata", {"BLOCK_DEVICE": "ahci", "MAKEFLAGS": "-e BLOCK_DEVICE=ahci",
                               "BLOCK_SELECT": "ahci-write=ambient", "DURABLE_BOOT_LINE": "ambient",
                               "DURABLE_MODULE": "ambient.img"}),
        ):
            with self.subTest(recorded=recorded, ambient=ambient), tempfile.TemporaryDirectory() as directory:
                result, clone, _ = self.reconstruction(directory, served_kernel.RELEASE_FEATURES,
                                                       block_device=recorded, ambient=ambient)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((clone / "build/durable/block-device.flag").read_text(), expected + "\n")
                self.assertEqual((clone / "build/durable/boot.flags").read_text(),
                                 "durable=0 net fsd served nvme-write=absd\n\n")

    def test_unrecorded_or_invalid_console_policy_refuses_before_cloning(self):
        for flag in (None, "yes", "2", ""):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as directory:
                result, clone, work = self.reconstruction(directory, served_kernel.RELEASE_FEATURES, local_console=flag)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("ABSD_LOCAL_CONSOLE", result.stderr)
                self.assertFalse(clone.exists())
                self.assertFalse(work.exists())

    def test_enabled_app_preflight_accepts_exact_stage_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            result, _, _ = self.reconstruction(directory, served_kernel.RELEASE_FEATURES, document=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unbound_app_and_missing_or_wrong_stage_refused_before_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest = root / 'manifest.toml'
            stage = root / 'stage'
            write(stage / 'STAGE.json', '{"ring": "wrong"}')
            cases = [({}, [], 'selection disagree'),
                     ({'enabled': True, 'ring_stage_sha256': 'a' * 64}, [], '--tls-stage'),
                     ({'enabled': True, 'ring_stage_sha256': 'a' * 64}, ['--tls-stage', str(stage)], 'differs')]
            for config, options, reason in cases:
                manifest.write_text(rm.toml_dump({'schema': rm.SCHEMA, 'build.https_document': config,
                                                 'artifacts.files': {'tree/bin/https-document': {'sha256': 'b' * 64}}}))
                result = subprocess.run(['sh', str(here / 'reconstruct-release.sh'), *options, str(manifest)],
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)
                self.assertNotIn('RELEASE TOOLCHAIN', result.stdout + result.stderr)

    def test_a_v1_manifest_is_sent_to_its_own_platform_commit(self):
        # The accepted candidate 8 release's manifest (absd-release-manifest/1,
        # no recorded feature selection), retained as a fixture.
        candidate8 = here / "testdata" / "candidate8-release-manifest-v1.toml"
        recorded = tomllib.loads(candidate8.read_text())
        self.assertEqual(recorded["schema"], "absd-release-manifest/1")
        with tempfile.TemporaryDirectory() as directory:
            work, clone = pathlib.Path(directory) / "work", pathlib.Path(directory) / "kernel"
            result = subprocess.run(["sh", str(here / "reconstruct-release.sh"), "--workdir", str(work),
                                     "--kernel-dir", str(clone), "--platform-products", directory, str(candidate8)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("reconstruct a /1 manifest with reconstruct-release.sh at its own platform commit "
                          f"({recorded['source']['platform_commit']})", result.stderr)
            self.assertNotIn("RELEASE TOOLCHAIN", result.stdout + result.stderr)
            self.assertFalse(work.exists())
            self.assertFalse(clone.exists())

    def test_unknown_or_missing_schema_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            for schema in ("absd-release-manifest/999", None):
                manifest = pathlib.Path(directory) / "manifest.toml"
                doc = {"release": {"id": "x"}} if schema is None else {"schema": schema, "release": {"id": "x"}}
                manifest.write_text(rm.toml_dump(doc))
                result = subprocess.run(["sh", str(here / "reconstruct-release.sh"), str(manifest)],
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unsupported manifest schema" if schema else "manifest has no schema", result.stderr)

    def test_missing_feature_selection_refuses_before_cloning_or_building(self):
        with tempfile.TemporaryDirectory() as directory:
            result, clone, work = self.reconstruction(directory, None)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("manifest lacks build.kernel_image.EXTERNAL_KERNEL_FEATURES", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(clone.exists())
            self.assertFalse(work.exists())


if __name__ == "__main__":
    unittest.main()
