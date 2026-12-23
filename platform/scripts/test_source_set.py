#!/usr/bin/env python3
"""Exercise the source-set producer and the same consumer binary used on ABSD."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import unittest

PRODUCER = Path(__file__).with_name("make-source-set.py").resolve()
MEMBER = "platform/src/bin/sha256sum.rs"
SOURCE = b"// source at the installed revision\n"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value) + "\n")
    return sha(path.read_bytes())


class SourceSet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if "ABSD_SOURCE_SET_TOOL" in os.environ:
            cls.tool = os.environ["ABSD_SOURCE_SET_TOOL"]
            return

        root = PRODUCER.parent.parent
        target = "x86_64-unknown-linux-gnu"
        target_dir = root / ".host-target-source-set"
        build_env = os.environ.copy()
        build_env.pop("RUSTFLAGS", None)
        subprocess.run([
            "cargo", "+1.95.0", "build", "--offline", "--locked",
            "--target", target, "--target-dir", str(target_dir), "--example", "source-set",
        ], cwd=root, env=build_env, check=True)
        cls.tool = target_dir / target / "debug" / "examples" / "source-set"

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Source Set Fixture")
        self.git("config", "user.email", "source-set@invalid")
        self.git("config", "commit.gpgSign", "false")
        (self.repo / "src/bin").mkdir(parents=True)
        self.source = self.repo / MEMBER.removeprefix("platform/")
        self.source.write_bytes(SOURCE)
        self.git("add", ".")
        self.git("commit", "-qm", "Record source")
        self.revision = self.git("rev-parse", "HEAD")
        self.source.write_text("// dirty working tree\n")
        self.artifact = self.root / "sha256sum"
        self.artifact.write_bytes(b"installed example")
        self.plan = self.root / "STOCK-PLAN.json"
        self.plan_pin = write_json(self.plan, {
            "schema": "absd-public-blank-plan/1",
            "release": "same-label",
            "platform": self.revision,
            "files": {"/releases/same-label/bin/sha256sum": sha(self.artifact.read_bytes())},
        })
        self.release = self.root / "RELEASE-SET.json"
        self.release_pin = write_json(self.release, {
            "schema": "absd-preview-release-set/1",
            "release": "same-label",
            "sources": {"platform": self.revision},
            "disk_notice_coverage": {"native_c": {"stock_plan_sha256": self.plan_pin}},
            "assets": {
                "rust_source": {"name": "rust-src.tar.xz", "sha256": "0" * 64, "bytes": 1},
                "rust_notices": {"name": "notices.tar", "sha256": "1" * 64, "bytes": 1},
                "native_audit": {"name": "audit.txt", "sha256": "2" * 64, "bytes": 1},
            },
        })
        self.media = self.root / "media"
        self.binding = self.root / "BINDING.json"
        self.dest = self.root / "derived"

    def produce(self, *, status=0, pin=None, command="sha256sum"):
        result = subprocess.run([
            sys.executable, "-B", "-I", str(PRODUCER), "--repo", str(self.repo),
            "--revision", self.revision, "--release-set", str(self.release),
            "--release-set-sha256", pin or self.release_pin, "--stock-plan", str(self.plan),
            "--command", command, "--media", str(self.media), "--binding", str(self.binding),
        ], capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stderr)
        if status == 0:
            self.record = json.loads(self.binding.read_bytes())
            self.bundle = (self.media / "src/releases" / self.release_pin
                           / self.record["manifest_sha256"])
        return result

    def use(self, action, *args, status=0):
        options = [] if action == "info" else ["--media", str(self.media)]
        result = subprocess.run([
            self.tool, str(self.binding), str(self.artifact), *options, action, *map(str, args),
        ], capture_output=True)
        self.assertEqual(result.returncode, status, result.stderr)
        if status:
            self.assertEqual(result.stdout, b"")
        return result

    def replace_member(self, data):
        path = self.bundle / MEMBER
        path.unlink()
        path.write_bytes(data)

    def test_offline_info_verify_browse_and_edit(self):
        self.produce()
        report = json.loads(self.use("info").stdout)
        self.assertEqual(report["binding"]["revision"], self.revision)
        self.assertEqual(report["binding"]["artifact_path"], "/bin/sha256sum")
        self.assertEqual(report["binding"]["artifact_sha256"], sha(self.artifact.read_bytes()))
        self.assertEqual(report["scope"], "installed-file")
        self.assertIn(self.record["manifest_sha256"], report["source_path"])
        self.assertIn(b"VERIFIED", self.use("verify").stdout)
        manifest = json.loads((self.bundle / "MANIFEST").read_bytes())
        self.assertEqual(manifest["references"]["rust_source"]["name"], "rust-src.tar.xz")
        self.assertIn(MEMBER.encode(), self.use("list").stdout)
        self.assertEqual(self.use("show", MEMBER).stdout, SOURCE)
        nested = self.bundle / "platform" / "nested"
        self.assertIn(b"inside the source set", self.use("copy", nested, status=1).stderr)
        self.assertFalse(nested.exists())
        self.use("copy", self.dest)
        marker = json.loads((self.dest / "DERIVED.json").read_bytes())
        self.assertEqual(marker["state"], "derived")
        self.assertEqual(marker["parent"], self.record)
        (self.dest / MEMBER).write_text("// owner edit\n")
        self.assertEqual(self.use("show", MEMBER).stdout, SOURCE)
        self.assertIn(b"VERIFIED", self.use("verify").stdout)
        self.assertIn(b"exists", self.use("copy", self.dest, status=1).stderr)
        self.assertEqual((self.dest / MEMBER).read_text(), "// owner edit\n")

    def test_tampered_member_refuses_verify_show_and_copy(self):
        self.produce()
        self.replace_member(SOURCE.replace(b"installed", b"tampered!"))
        for action, args in [("verify", []), ("show", [MEMBER]), ("copy", [self.dest])]:
            with self.subTest(action=action):
                self.assertIn(b"member digest mismatch", self.use(action, *args, status=1).stderr)
        self.assertFalse(self.dest.exists())

    def test_missing_member_refuses(self):
        self.produce()
        (self.bundle / MEMBER).unlink()
        self.assertIn(b"member", self.use("verify", status=1).stderr)
        self.assertIn(b"member", self.use("copy", self.dest, status=1).stderr)
        self.assertFalse(self.dest.exists())

    def test_wrong_revision_at_the_expected_path_refuses_even_if_label_matches(self):
        self.produce()
        path = self.bundle / "MANIFEST"
        manifest = json.loads(path.read_bytes())
        manifest["revision"] = "a" * 40
        path.unlink()
        write_json(path, manifest)
        self.assertIn(b"manifest digest mismatch", self.use("verify", status=1).stderr)

    def test_wrong_installed_bytes_refuse_even_before_source_lookup(self):
        self.produce()
        self.artifact.write_bytes(b"a different occurrence")
        self.assertIn(b"artifact digest mismatch", self.use("info", status=1).stderr)

    def test_source_media_absence_refuses(self):
        self.produce()
        self.media.rename(self.root / "offline")
        self.assertIn(b"source media", self.use("list", status=1).stderr)

    def test_symlink_member_refuses_even_if_bytes_match(self):
        self.produce()
        path = self.bundle / MEMBER
        path.unlink()
        replacement = self.root / "replacement"
        replacement.write_bytes(SOURCE)
        path.symlink_to(replacement)
        self.assertIn(b"regular file", self.use("verify", status=1).stderr)

    def test_binding_cannot_pin_unsafe_member_paths_or_a_different_revision(self):
        self.produce()
        manifest_path = self.bundle / "MANIFEST"
        original = json.loads(manifest_path.read_bytes())
        for change, expected in [({"revision": "b" * 40}, b"manifest identity mismatch"),
                                 ({"members": [{"path": "platform/../outside", "bytes": 0,
                                                "sha256": "c" * 64}]}, b"unsafe member path")]:
            with self.subTest(change=change):
                manifest_path.unlink()
                self.record["manifest_sha256"] = write_json(manifest_path, original | change)
                write_json(self.binding, self.record)
                target = self.bundle.with_name(self.record["manifest_sha256"])
                self.bundle.rename(target)
                self.bundle = target
                manifest_path = target / "MANIFEST"
                self.assertIn(expected, self.use("verify", status=1).stderr)

    def test_producer_refuses_wrong_release_set_pin_or_unbound_plan(self):
        self.assertIn("release-set digest mismatch", self.produce(status=1, pin="0" * 64).stderr)
        self.plan.write_bytes(self.plan.read_bytes() + b" ")
        self.assertIn("stock plan digest mismatch", self.produce(status=1).stderr)
        self.assertFalse(self.binding.exists())

    def test_producer_refuses_a_different_revision_or_non_core_command(self):
        self.assertIn("not a platform core command", self.produce(status=1, command="cc").stderr)
        self.git("add", ".")
        self.git("commit", "-qm", "Record a different source")
        self.revision = self.git("rev-parse", "HEAD")
        self.assertIn("platform revision mismatch", self.produce(status=1).stderr)
        self.assertFalse(self.binding.exists())


    # Boundary controls from the #311 review (kimi-311-20261210T000248Z).
    def test_source_ancestor_symlink_refuses(self):
        self.produce()
        parent = self.bundle / "platform/src"
        parent.rename(self.root / "actual-src")
        parent.symlink_to(self.root / "actual-src", target_is_directory=True)
        self.assertIn(b"expected directory", self.use("verify", status=1).stderr)

    def test_media_root_symlink_refuses(self):
        self.produce()
        self.media.rename(self.root / "actual-media")
        self.media.symlink_to(self.root / "actual-media", target_is_directory=True)
        self.assertIn(b"expected directory", self.use("verify", status=1).stderr)

    def test_destination_parent_symlink_into_source_refuses(self):
        self.produce()
        alias = self.root / "source-alias"
        alias.symlink_to(self.bundle / "platform", target_is_directory=True)
        destination = alias / "nested"
        self.assertIn(b"inside the source set", self.use("copy", destination, status=1).stderr)
        self.assertFalse(destination.exists())

    def test_preexisting_destination_symlink_is_not_followed(self):
        self.produce()
        outside = self.root / "outside"
        outside.mkdir()
        self.dest.symlink_to(outside, target_is_directory=True)
        self.assertIn(b"exists", self.use("copy", self.dest, status=1).stderr)
        self.assertEqual(list(outside.iterdir()), [])

    def test_final_marker_write_failure_removes_the_fresh_destination(self):
        self.produce()
        # The member (36 bytes) fits under the limit; DERIVED.json does not.
        def limit_writes():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (40, 40))
        result = subprocess.run([
            self.tool, str(self.binding), str(self.artifact), "--media", str(self.media),
            "copy", str(self.dest),
        ], capture_output=True, preexec_fn=limit_writes)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertFalse(self.dest.exists())

    def test_removed_marker_never_reopens_the_destination(self):
        self.produce()
        self.use("copy", self.dest)
        (self.dest / "DERIVED.json").unlink()
        edited = self.dest / MEMBER
        edited.write_text("// owner edit without marker\n")
        self.assertIn(b"exists", self.use("copy", self.dest, status=1).stderr)
        self.assertEqual(edited.read_text(), "// owner edit without marker\n")


if __name__ == "__main__":
    unittest.main()
