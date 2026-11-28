#!/usr/bin/env python3
"""Run real staging scripts from foreign Git callers; preserve foreign inputs."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class StageIsolation(unittest.TestCase):
    def test_stage_never_replaces_sibling_workspace_material(self):
        with tempfile.TemporaryDirectory(prefix="absd-stage-isolation-") as temporary:
            parent = Path(temporary)
            subprocess.run(["git", "init", "--quiet", str(parent)], check=True)
            caller = parent / "caller"
            caller.mkdir()
            root = parent / "platform"
            for directory in ("scripts", "patches", "ssh"):
                (root / directory).mkdir(parents=True)
            for name in ("scripts/stage-ssh.sh", "scripts/stage-smoltcp.sh", "patches/sunset-server-channel.patch",
                         "patches/sunset-terminal-metadata.patch", "patches/sunset-pubkey-signature.patch",
                         "patches/smoltcp-0.14-absd-isn.patch", "ssh/Cargo.lock"):
                shutil.copy2(ROOT / name, root / name)
            foreign = parent / "absd-std-staged-ssh"
            foreign.mkdir()
            sentinel = foreign / "foreign-owner-evidence"
            sentinel.write_bytes(b"retained by another lane\n")
            result = subprocess.run(["sh", str(root / "scripts/stage-ssh.sh")], cwd=caller, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(sentinel.exists(), "another worktree's staged inputs were deleted")
            self.assertEqual(sentinel.read_bytes(), b"retained by another lane\n")
            self.assertTrue((root / "ssh/tree/sunset/src/runner.rs").is_file())
            self.assertTrue((root / ".staged-ssh/sunset/src/runner.rs").is_file())
            self.assertTrue((root / "ssh/tree/smoltcp/src/socket/tcp.rs").is_file())
            self.assertTrue((root / ".staged-smoltcp/smoltcp/src/socket/tcp.rs").is_file())

    def test_ag_stage_is_independent_of_caller_directory(self):
        if os.environ.get("ABSD_PROFILE") == "core" or (
                "ABSD_PROFILE" not in os.environ and (ROOT.parent / "SOURCE-MANIFEST.toml").is_file()):
            self.skipTest("AG staging requires full profile")
        with tempfile.TemporaryDirectory(prefix="absd-ag-stage-isolation-") as temporary:
            parent = Path(temporary)
            subprocess.run(["git", "init", "--quiet", str(parent)], check=True)
            caller = parent / "caller"
            caller.mkdir()
            root = parent / "platform"
            for directory in ("scripts", "patches", "ag", "pins"):
                (root / directory).mkdir(parents=True)
            for name in ("scripts/stage-ag-loopctl.sh", "scripts/inputs.sh",
                         "patches/ag-store-absd.patch", "patches/ag-loopctl-absd.patch",
                         "patches/ring-absd.patch", "ag/Cargo.toml", "pins/ag-absd.Cargo.lock"):
                shutil.copy2(ROOT / name, root / name)
            source = os.environ.get("ABSD_AG_SOURCE")
            config = ROOT.parent / "absd-inputs.local.sh"
            if source is None and config.is_file():
                source = next((line.split("=", 1)[1] for line in config.read_text().splitlines()
                               if line.startswith("ABSD_AG_SOURCE=")), None)
            self.assertIsNotNone(source, "set ABSD_AG_SOURCE to the pinned AG Git input")
            result = subprocess.run(["sh", str(root / "scripts/stage-ag-loopctl.sh")], cwd=caller,
                                    env=dict(os.environ, ABSD_AG_SOURCE=source), capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue((parent / "absd-std-staged-ag-loopctl/crates/ag-app/src/platform.rs").is_file())


class CoreProfile(unittest.TestCase):
    def test_ag_case_skips_while_ssh_case_runs(self):
        with tempfile.TemporaryDirectory(prefix="absd-stage-core-profile-") as temporary:
            parent = Path(temporary)
            root = parent / "platform"
            for directory in ("scripts", "patches", "ssh"):
                (root / directory).mkdir(parents=True)
            for name in ("scripts/test_ssh_stage_isolation.py", "scripts/stage-ssh.sh",
                         "scripts/stage-smoltcp.sh", "patches/sunset-server-channel.patch",
                         "patches/sunset-terminal-metadata.patch", "patches/sunset-pubkey-signature.patch",
                         "patches/smoltcp-0.14-absd-isn.patch", "ssh/Cargo.lock"):
                shutil.copy2(ROOT / name, root / name)
            env = dict(os.environ)
            env.pop("ABSD_AG_SOURCE", None)
            for profile in ("core", "source-release-default"):
                with self.subTest(profile=profile):
                    if profile == "core":
                        env["ABSD_PROFILE"] = "core"
                    else:
                        env.pop("ABSD_PROFILE", None)
                        (parent / "SOURCE-MANIFEST.toml").write_text("")
                    result = subprocess.run(
                        [sys.executable, "-B", "-I", str(root / "scripts/test_ssh_stage_isolation.py"), "-v",
                         "StageIsolation.test_ag_stage_is_independent_of_caller_directory",
                         "StageIsolation.test_stage_never_replaces_sibling_workspace_material"],
                        cwd=parent, env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("skipped 'AG staging requires full profile'", result.stderr)
                    self.assertRegex(result.stderr,
                                     r"(?m)^test_stage_never_replaces_sibling_workspace_material .* ok$")
                    self.assertIn("OK (skipped=1)", result.stderr)


if __name__ == "__main__":
    unittest.main()
