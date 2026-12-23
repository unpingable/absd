#!/usr/bin/env python3
"""Real make failures retain bounded diagnostics before any importer boot."""
import contextlib
import io
import pathlib
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import operator_image as operator
import operator_boot_binding as ob
from test_p2_boot_binding import iso as iso_image


def durable_iso(root, line):
    """A built ISO carrying `line` as its boot line, for make to copy into place."""
    (root / "made.iso").write_bytes(iso_image(b"\x7fELF fixture kernel", ob.durable_grub(line)))
    return "\t@mkdir -p build/durable\n\t@cp made.iso build/durable/absd-durable-2.iso\n"


class BuildDiagnostics(unittest.TestCase):
    def make_tree(self, root, recipe):
        # 709c7c232 checks named payloads before make, including the
        # relative name resolved under -C and the importer's absolute path.
        for name in ("fixture", "fixture-import.elf"):
            (root / name).write_bytes(b"\x7fELF fixture importer")
        (root / "Makefile").write_text("durable-iso:\n" + recipe)

    def test_pipe_read_failure_kills_and_reaps_the_child(self):
        original_popen = subprocess.Popen
        children = []
        failure = OSError("fixture pipe read failed")

        class BrokenRead:
            def __init__(self, pipe):
                self.pipe = pipe

            def read(self, size):
                raise failure

            def close(self):
                self.pipe.close()

        def start_child(command, **kwargs):
            child = original_popen(
                [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"],
                stdin=subprocess.PIPE, **kwargs)
            children.append(child)
            child.stdout = BrokenRead(child.stdout)
            return child

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            try:
                with patch.object(operator.subprocess, "Popen", side_effect=start_child), \
                     self.assertRaises(OSError) as caught:
                    operator.kernel_iso(root, 2, "fixture", work=root)
                self.assertIs(caught.exception, failure)
                self.assertEqual(len(children), 1)
                self.assertEqual(children[0].returncode, -signal.SIGKILL)
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill()
                    child.wait()

    def test_failed_make_keeps_stdout_and_stderr_in_log_and_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            self.make_tree(root, "\t@printf 'prepare-stdout\\n'\n"
                                 "\t@printf 'missing-prerequisite-stderr\\n' >&2\n\t@false\n")
            log = io.StringIO()
            with contextlib.redirect_stdout(log), self.assertRaises(subprocess.CalledProcessError) as caught:
                operator.kernel_iso(root, 2, "fixture", work=root)
            for marker in ("prepare-stdout", "missing-prerequisite-stderr"):
                self.assertIn(marker, log.getvalue())
                self.assertIn(marker, str(caught.exception))
            self.assertEqual(caught.exception.returncode, 2)

    def test_importer_context_does_not_replace_make_failure_text(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            self.make_tree(root, "\t@printf 'compiler-is-missing\\n' >&2\n\t@false\n")
            log = []
            with patch.object(operator.em, "inspect_import_plan", return_value=([], {})), \
                 self.assertRaises(operator.Failed) as caught:
                operator._prepare_boots(root, root / "unused.img", [(2, [])], root, root, log.append)
            self.assertIn("importer boot 1 (step 2)", str(caught.exception))
            self.assertIn("compiler-is-missing", str(caught.exception))
            self.assertTrue(any("compiler-is-missing" in line for line in log))
            self.assertFalse((root / "unused.img").exists())

    def test_large_failure_retains_only_the_bounded_tail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "noisy.py").write_text(
                "import os\nos.write(1, b'old-prefix\\n' + b'x' * (1024 * 1024))\n"
                "os.write(2, b'final-stderr-marker\\n')\nraise SystemExit(9)\n")
            self.make_tree(root, "\t@python3 noisy.py\n")
            log = io.StringIO()
            with contextlib.redirect_stdout(log), self.assertRaises(subprocess.CalledProcessError) as caught:
                operator.kernel_iso(root, 2, "fixture", work=root)
            self.assertIn("final-stderr-marker", str(caught.exception))
            self.assertNotIn("old-prefix", log.getvalue())
            self.assertNotIn("old-prefix", str(caught.exception))
            self.assertEqual(len(caught.exception.output), 64 * 1024)
            self.assertIn(b"final-stderr-marker", caught.exception.output)

    def test_success_is_quiet_and_keeps_the_iso_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            self.make_tree(root, "\t@printf 'quiet-stdout\\n'\n"
                                 "\t@printf 'quiet-stderr\\n' >&2\n"
                                 + durable_iso(root, ob.durable_boot_line(2, "")))
            log = io.StringIO()
            with contextlib.redirect_stdout(log):
                result = operator.kernel_iso(root, 2, "fixture", work=root)
            self.assertEqual(log.getvalue(), "")
            # The validated copy lives in a per-run staging directory.
            self.assertEqual(result.name, "absd-durable-2.iso")
            self.assertEqual(result.parent.parent, root)
            self.assertNotEqual(result.parent, root / "build/durable")
            self.assertEqual(result.read_bytes(), (root / "made.iso").read_bytes())
            self.assertEqual(operator.validated_sha256(result),
                             __import__("hashlib").sha256(result.read_bytes()).hexdigest())

    def test_a_stale_iso_at_the_fixed_path_is_never_taken(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            stale = root / "build/durable/absd-durable-2.iso"
            stale.parent.mkdir(parents=True)
            stale.write_bytes(iso_image(b"\x7fELF stale kernel", ob.durable_grub(ob.durable_boot_line(2, ""))))
            # make succeeds without writing an ISO (an up-to-date or no-op recipe).
            self.make_tree(root, "\t@true\n")
            with contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaisesRegex(operator.Failed, "this run wrote no ISO"):
                operator.kernel_iso(root, 2, "fixture", work=root)
            self.assertFalse(stale.exists())

    def test_an_inherited_dry_run_makeflag_does_not_reach_the_build(self):
        for flags in ({"MAKEFLAGS": "n"}, {"MAKEFLAGS": "-q"}, {"MFLAGS": "-t"}, {"GNUMAKEFLAGS": "--just-print"}):
            with self.subTest(flags), tempfile.TemporaryDirectory() as directory, \
                 patch.dict(operator.os.environ, flags):
                root = pathlib.Path(directory)
                self.make_tree(root, durable_iso(root, ob.durable_boot_line(2, "")))
                result = operator.kernel_iso(root, 2, "fixture", work=root)
                self.assertEqual(result.read_bytes(), (root / "made.iso").read_bytes())

    def test_a_validated_iso_swapped_before_its_copy_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            self.make_tree(root, durable_iso(root, ob.durable_boot_line(2, "")))
            result = operator.kernel_iso(root, 2, "fixture", work=root)
            operator.copy_validated(result, root / "out.iso")
            result.write_bytes(iso_image(b"\x7fELF swapped kernel", ob.durable_grub(ob.durable_boot_line(2, ""))))
            with self.assertRaisesRegex(operator.Failed, "not the validated"):
                operator.copy_validated(result, root / "out2.iso")

    def test_a_concurrent_make_cannot_supply_another_builds_iso(self):
        # R6 replay: build A cleared the fixed output and waited inside its
        # recipe; build B's make wrote the fixed path; A accepted B's bytes.
        # With the build-tree lock, B waits until A has read its own output:
        # A refuses (its make wrote nothing) and B gets its own ISO.
        import threading
        import time
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            durable_iso(root, ob.durable_boot_line(2, ""))
            self.make_tree(root, "\t@if [ -e a-started ]; then mkdir -p build/durable; "
                                 "touch b-ran; cp made.iso build/durable/absd-durable-2.iso; "
                                 "else touch a-started; sleep 2; [ ! -e b-ran ]; fi\n")
            results = {}
            def build(name):
                try:
                    results[name] = operator.kernel_iso(root, 2, "fixture", work=root, log=lambda _: None)
                except Exception as error:  # noqa: BLE001 - recorded for the assertions
                    results[name] = error
            a = threading.Thread(target=build, args=("a",))
            a.start()
            deadline = time.monotonic() + 10
            while not (root / "a-started").exists():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            b = threading.Thread(target=build, args=("b",))
            b.start()
            a.join(30)
            b.join(30)
            self.assertIsInstance(results["a"], operator.Failed)
            self.assertIn("this run wrote no ISO", str(results["a"]))
            self.assertEqual(results["b"].read_bytes(), (root / "made.iso").read_bytes())

    def test_the_lock_is_held_from_the_clear_through_the_read(self):
        import fcntl
        import os
        held = []
        def probe():
            fd = os.open(pathlib.Path(directory) / "build" / operator.va.LOCK_NAME, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held.append(False)
            except BlockingIOError:
                held.append(True)
            finally:
                os.close(fd)
        real_take = operator.take_built_iso
        def take(*args, **kwargs):
            probe()
            return real_take(*args, **kwargs)
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            self.make_tree(root, durable_iso(root, ob.durable_boot_line(2, "")))
            with patch.object(operator, "take_built_iso", side_effect=take):
                operator.kernel_iso(root, 2, "fixture", work=root)
        self.assertEqual(held, [True])

    def test_a_batch_directive_needs_the_selected_member_bytes(self):
        # R6 replay: the canonical module2 directive with no batches.bin
        # member passed. The member must be the batch input selected.
        from test_native_installer import fixture_iso
        line = ob.durable_boot_line(1, "batch-import")
        grub = ob.durable_grub(line).replace(
            b"  boot\n", b"  module2 /boot/batches.bin absd-import-batches\n  boot\n")
        cases = {
            "missing member": (None, "batch module member"),
            "other bytes": (b"other batches", "not the selected batch input"),
            "selected bytes": (b"selected batches", None),
        }
        for label, (member, refusal) in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                files = {"boot/grub/grub.cfg": grub, "boot/absd-kernel": b"\x7fELF fixture kernel"}
                if member is not None:
                    files["boot/batches.bin"] = member
                (root / "made.iso").write_bytes(bytes(fixture_iso(files)))
                (root / "batch.bin").write_bytes(b"selected batches")
                self.make_tree(root, "\t@mkdir -p build/durable\n"
                                     "\t@cp made.iso build/durable/absd-durable-1.iso\n")
                build = lambda: operator.kernel_iso(root, 1, "fixture", options="batch-import",
                                                    batch_input=root / "batch.bin", work=root, log=lambda _: None)
                if refusal is None:
                    self.assertEqual(build().read_bytes(), (root / "made.iso").read_bytes())
                else:
                    with self.assertRaisesRegex(operator.Failed, refusal):
                        build()

    def test_every_built_iso_is_checked_against_its_step_and_options(self):
        # The check is on the ISO this run's make wrote, not the Makefile.
        bad = {
            "extra word": ob.durable_boot_line(2, "") + " quiet",
            "other step": ob.durable_boot_line(3, ""),
            "pre-C7 line": ob.durable_boot_line(2, "").removesuffix(" dev-vm"),
            "other options": ob.durable_boot_line(2, "net"),
        }
        for label, line in bad.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                self.make_tree(root, durable_iso(root, line))
                with self.assertRaisesRegex(ob.BindingError, "durable ISO GRUB config differs"):
                    operator.kernel_iso(root, 2, "fixture", work=root)


if __name__ == "__main__":
    unittest.main()
