#!/usr/bin/env python3
import hashlib
import io
import contextlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import operator_image as oi
import operator_build_receipt as obr

UTILS_COMMIT = "4606e24a1bcf4296222e881a18d5637460711be2"
UTILS_TREE = "164fd909be8d23ee38669bf4960bc771f4786dba"


def declared_utils():
    """The utils input this run declares, resolved by scripts/inputs.sh as every
    script resolves it (ABSD_UTILS_SOURCE first; the gates always set it), and
    the reason when nothing is declared."""
    run = subprocess.run([
        "/bin/sh", "-ec", "root=$1; . \"$2\"; absd_source UTILS",
        "sh", str(ROOT), str(ROOT / "scripts/inputs.sh"),
    ], capture_output=True, text=True)
    source = run.stdout.strip()
    return (Path(source) if run.returncode == 0 and source else None), run.stderr.strip()


def pinned_utils(test):
    # The declared utils input must exist and be the pin; anything else is
    # an explicit failure naming what to set, never a fallback.
    source, why = declared_utils()
    hint = f"set ABSD_UTILS_SOURCE to a checkout of {UTILS_COMMIT}"
    if source is None:
        test.fail(f"utils input is not declared ({why}): {hint}")
    identity = []
    for rev in ("HEAD", "HEAD^{tree}"):
        run = subprocess.run(["git", "-C", str(source), "rev-parse", "--verify", rev],
                             capture_output=True, text=True)
        if run.returncode != 0:
            test.fail(f"utils input {source} is not a checkout ({run.stderr.strip()}): {hint}")
        identity.append(run.stdout.strip())
    if tuple(identity) != (UTILS_COMMIT, UTILS_TREE):
        test.fail(f"utils input {source} is {identity[0]} (tree {identity[1]}), "
                  f"not the pin {UTILS_COMMIT} (tree {UTILS_TREE}): {hint}")
    return source


def load_native():
    import importlib.util
    spec = importlib.util.spec_from_file_location("owe_native", ROOT / "scripts/owe-native.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OwePackagingTests(unittest.TestCase):
    def test_utils_pin_is_the_model_used_by_the_adapter(self):
        text = (ROOT / "scripts/inputs.sh").read_text()
        self.assertIn(f"ABSD_UTILS_COMMIT={UTILS_COMMIT}", text)
        self.assertIn(f"ABSD_UTILS_TREE={UTILS_TREE}", text)
        pinned_utils(self)
        authpath_test = (ROOT / "scripts/test-authpath-packaging.py").read_text()
        self.assertIn(f"COMMIT = '{UTILS_COMMIT}'", authpath_test)
        self.assertIn(f"TREE = '{UTILS_TREE}'", authpath_test)

    def artifacts(self, profile):
        source = (ROOT / "scripts/check-all.sh").read_text()
        start = source.index("# Reproducibility artifact declaration\n")
        end = source.index("# End reproducibility helpers\n", start)
        command = f"root=$1\nABSD_PROFILE={profile}\n" + source[start:end] + "\nartifact_paths"
        return subprocess.check_output(["/bin/sh", "-ec", command, "fixture", str(ROOT)], text=True).splitlines()

    def test_owe_is_an_ordinary_binary_in_every_artifact_and_receipt(self):
        self.assertIn("owe", oi.NATIVE)
        self.assertIn("owe", oi.command_names())
        self.assertNotIn("owe", oi.SHELL_BUILTINS)
        self.assertEqual(oi.SHELL_BUILTINS, ["authpath"])
        self.assertIn("owe", obr.COMMANDS)
        for profile in ("core", "full"):
            self.assertIn("commands/owe", self.artifacts(profile))
        prepare = (ROOT / "scripts/prepare-and-build.sh").read_text()
        # One list, stripped once for each image selection.
        strip = next(line for line in prepare.splitlines() if line.startswith('image_commands="'))
        self.assertIn("for command in $image_commands; do", prepare)
        self.assertIn(" owe ", strip)
        check_all = (ROOT / "scripts/check-all.sh").read_text()
        self.assertLess(check_all.index("stage-utils.sh"), check_all.index("test-owe.py"))
        self.assertIn('test-owe-packaging.py', check_all)

    def test_external_owe_manual_satisfies_command_coverage(self):
        import manual_coverage
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "man").mkdir()
            extra = root / "staged-man"
            extra.mkdir()
            (extra / "owe.1").write_text(".Dt OWE 1\n.Nd inspect evidenced obligations\n")
            files = [
                ("/share/man/whatis", b"owe(1) - inspect evidenced obligations\n"),
                ("/share/man/cat1/owe.0", b"OWE(1) - inspect evidenced obligations\n"),
            ]
            self.assertEqual(manual_coverage.check(root, ["owe"], files, extra_man_dirs=[extra]), 1)

    def test_kernel_fault_is_opt_in_and_invalid_values_do_not_create_inputs(self):
        commands = []
        environments = []

        class Process:
            def __init__(self, command, stdout=None, stderr=None):
                self.command = command
                self.stdout = io.BytesIO(b"")
                self.returncode = 0
            def wait(self):
                return self.returncode
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def kill(self):
                raise AssertionError("successful fixture must not be killed")

        def popen(command, *, env, **kwargs):
            commands.append(command)
            environments.append(env)
            return Process(command, **kwargs)

        build_env = {"PATH": "/test/bin", "ABSD_FSD_ACCOUNTED": "1", "MAKEFLAGS": "n", "MFLAGS": "-q", "GNUMAKEFLAGS": "-t"}
        # An inherited dry-run/question/touch flag never reaches the durable build.
        made_env = {"PATH": "/test/bin", "ABSD_FSD_ACCOUNTED": "1"}
        with tempfile.TemporaryDirectory() as work, \
             mock.patch.dict(os.environ, build_env, clear=True), \
             mock.patch.object(oi, "kernel_make", return_value=["make"]), \
             mock.patch.object(oi, "take_built_iso"), \
             mock.patch.object(oi.va, "build_tree_lock", return_value=contextlib.nullcontext()), \
             mock.patch.object(oi.subprocess, "Popen", popen):
            oi.kernel_iso(Path("/kernel"), 0, "worker", work=Path(work))
            self.assertIn("LOGD_FAULT=0", commands[-1])
            self.assertNotIn("LOGD_FAULT=1", commands[-1])
            self.assertEqual(environments[-1], made_env)
            oi.kernel_iso(Path("/kernel"), 0, "worker", work=Path(work), logd_fault="1",
                          fsd_accounted="0")
            self.assertIn("LOGD_FAULT=1", commands[-1])
            self.assertEqual(environments[-1], dict(made_env, ABSD_FSD_ACCOUNTED="0"))
            self.assertEqual(dict(os.environ), build_env)
            before = len(commands)
            before_inputs = set(Path(work).glob("input-*.bin"))
            with self.assertRaises(ValueError):
                oi.kernel_iso(Path("/kernel"), 0, "worker", work=Path(work), logd_fault="yes")
            self.assertEqual(len(commands), before)
            self.assertEqual(set(Path(work).glob("input-*.bin")), before_inputs)


class NativeContractTests(unittest.TestCase):
    def matrix(self, module, normal=None):
        normal = normal if normal is not None else (
            0,
            b"State: SETTLED\nscope=sampled collector_generation journal durability; not a census of all filesystem/device obligations\n"
            b"historical=true\nsettlement=component-reported FSD sync\nindependent_effect_witness=not-established\n",
            b"",
        )

        class Fake:
            def __init__(self):
                self.commands = []
                self.checks = 0
                self.temp = tempfile.TemporaryDirectory(prefix="owe-native-contract-")
                self.out = Path(self.temp.name)
            def ssh(self, command, timeout=None):
                self.commands.append(command)
                if command == "/bin/owe logd":
                    return normal
                if command == "nofs /bin/owe logd":
                    return 2, b"State: UNKNOWN\nreason=no file server channel\n", b""
                if command == "man owe":
                    return 0, b"Level 2 is this landing. Level 3 is the broader destination.\n", b""
                raise AssertionError(command)
            def record_command(self, name, command):
                return module.OweMatrix.record_command(self, name, command)
            def check(self, description, condition, detail):
                self.checks += 1
                if not condition:
                    raise AssertionError(detail)

        matrix = Fake()
        self.addCleanup(matrix.temp.cleanup)
        return matrix

    def test_normal_query_nofs_and_manual_are_real_commands(self):
        module = load_native()
        matrix = self.matrix(module)
        module.OweMatrix.query(matrix)
        self.assertEqual(matrix.commands, ["/bin/owe logd", "nofs /bin/owe logd", "man owe"])
        self.assertEqual(matrix.checks, 3)
        self.assertIn(b"State: SETTLED", (matrix.out / "owe-logd.stdout").read_bytes())
        self.assertIn(b"State: UNKNOWN", (matrix.out / "owe-nofs.stdout").read_bytes())
        self.assertIn(b"Level 2", (matrix.out / "owe-man.stdout").read_bytes())
        self.assertIn('"rc": 0', (matrix.out / "owe-logd.command.json").read_text())
        self.assertIn('"rc": 2', (matrix.out / "owe-nofs.command.json").read_text())

    def test_normal_unknown_and_missing_disclosures_are_rejected_with_full_output(self):
        module = load_native()
        long = b"BEGINNING-OF-OWE-OUTPUT" + b"x" * 1700 + b"END-OF-OWE-OUTPUT"
        for normal in [
            (2, long, b""),
            (0, b"State: SETTLED\n" + long, b""),
        ]:
            with self.subTest(rc=normal[0]):
                with self.assertRaises(AssertionError) as caught:
                    module.OweMatrix.query(self.matrix(module, normal))
                self.assertIn("BEGINNING-OF-OWE-OUTPUT", str(caught.exception))
                self.assertIn("END-OF-OWE-OUTPUT", str(caught.exception))

    def test_fault_restart_requires_a_distinct_ready_collector(self):
        module = load_native()

        class Boot:
            def __init__(self, second_pid):
                self.second_pid = second_pid
                self.patterns = []
                self.faulted = False
            def await_text(self, pattern):
                self.patterns.append(pattern)
                self.faulted = True
                return [module.FAULT_MARKER]
            def text(self):
                initial = "LOGD READY boot=01 journal collector_pid=Some(7)\n"
                if not self.faulted:
                    return initial
                return (initial + module.FAULT_MARKER + "\n"
                        + f"LOGD READY boot=01 journal collector_pid=Some({self.second_pid})\n")

        class Fake:
            def __init__(self, pid):
                self.boot = Boot(pid)
            def check(self, description, condition, detail):
                if not condition:
                    raise AssertionError(detail)

        self.assertEqual(module.OweMatrix.await_fault_restart(Fake(9), timeout=0), "9")
        with self.assertRaises(AssertionError):
            module.OweMatrix.await_fault_restart(Fake(7), timeout=0)
        already = Fake(9)
        already.boot.faulted = True
        self.assertEqual(module.OweMatrix.await_fault_restart(already, timeout=0), "9")

    def test_fault_mode_accepts_unknown_but_normal_mode_rejects_it(self):
        module = load_native()
        unknown = (
            2,
            b"State: UNKNOWN\nscope=sampled collector_generation journal durability; not a census of all filesystem/device obligations\n"
            b"historical=true\nsettlement=component-reported FSD sync\nindependent_effect_witness=not-established\n",
            b"",
        )
        module.OweMatrix.query(self.matrix(module, unknown), fault=True)
        with self.assertRaises(AssertionError):
            module.OweMatrix.query(self.matrix(module, unknown))

    def test_utils_identity_does_not_depend_on_parent_environment(self):
        # The identity is the tree's pin (scripts/inputs.sh), not whatever the
        # parent exports. Only the declared input's location crosses: clearing
        # it too would leave inputs.sh to pick an ambient ../absd-utils or
        # absd-inputs.local.sh, a hidden input the gate never declared.
        module = load_native()
        source = pinned_utils(self)
        contrary = "0" * 40
        with mock.patch.dict(os.environ, {"ABSD_UTILS_SOURCE": str(source),
                                          "ABSD_UTILS_COMMIT": contrary,
                                          "ABSD_UTILS_TREE": contrary}, clear=True):
            self.assertEqual(module.utils_identity(), (UTILS_COMMIT, UTILS_TREE))

    def test_utils_identity_refuses_an_absent_or_other_input(self):
        module = load_native()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            # A tree with nothing beside it: no ../absd-utils, no absd-inputs.local.sh.
            (work / "platform/scripts").mkdir(parents=True)
            (work / "platform/scripts/inputs.sh").write_bytes((ROOT / "scripts/inputs.sh").read_bytes())
            other = work / "other-utils"
            other.mkdir()
            git = ["git", "-C", str(other), "-c", "user.name=fixture", "-c", "user.email=fixture@invalid",
                   "-c", "commit.gpgsign=false"]
            quiet = dict(check=True, capture_output=True, env={"GIT_CONFIG_GLOBAL": os.devnull,
                                                                "GIT_CONFIG_NOSYSTEM": "1", "PATH": os.defpath})
            subprocess.run(git + ["init", "-q"], **quiet)
            subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "not the pin"], **quiet)
            with mock.patch.object(module.om.oi, "ROOT", work / "platform"):
                with mock.patch.dict(os.environ, {}, clear=True), \
                     self.assertRaisesRegex(ValueError, "no utils input is declared"):
                    module.utils_identity()
                with mock.patch.dict(os.environ, {"ABSD_UTILS_SOURCE": str(other)}, clear=True), \
                     self.assertRaisesRegex(ValueError, f"utils source is not {UTILS_COMMIT}"):
                    module.utils_identity()
                with mock.patch.dict(os.environ, {"ABSD_UTILS_SOURCE": str(work / "absent")}, clear=True), \
                     self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    module.utils_identity()

    def test_fault_manifest_matches_the_fault_iso(self):
        module = load_native()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            normal = work / "normal"
            normal.mkdir()
            (normal / "absd-operator.iso").write_bytes(b"normal iso")
            (normal / "MANIFEST").write_text("iso normal\n")
            fault = work / "fault.iso"
            fault.write_bytes(b"fault iso")
            matrix = object.__new__(module.OweMatrix)
            matrix.work = work
            matrix.out = normal
            matrix.kernel = Path("/kernel")
            with mock.patch.object(module.om.oi, "kernel_iso", return_value=fault), \
                 mock.patch.object(module.kernel_artifacts, "copy_sidecars"):
                out = matrix.build_fault_image()
            self.assertEqual((out / "absd-operator.iso").read_bytes(), b"fault iso")
            manifest = (out / "MANIFEST").read_text()
            self.assertIn("logd_fault=1", manifest)
            self.assertIn(hashlib.sha256(b"fault iso").hexdigest(), manifest)
            self.assertNotIn("iso normal", manifest)


if __name__ == "__main__":
    unittest.main()
