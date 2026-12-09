"""A probe cut short by the interruption window is window exhaustion, not an SSH timeout.

Covers TEST-SPEC-deadline-cut.md (w4-accounted-mode0-20261203) T1-T5; T6 is running this
file against the edf4db29 acquisition.py, where T1, T3, T4 and T5 fail.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import acquisition
import workflow_fakes as fakes

WORKSPACE = "/home/operator/c-loaded-control/program.cc-46"
T0 = 10**15


def raw_in(directory):
    return acquisition.RawEvidence(Path(directory), None, None, None)


def window_error(test, error):
    """What the workflow driver records: kind=type name, FAIL unless Inconclusive."""
    test.assertNotIsInstance(error, acquisition.CommandTimeout, str(error))
    test.assertNotIsInstance(error, acquisition.Inconclusive)
    test.assertIsInstance(error, ValueError)
    test.assertTrue(str(error).startswith("No bounded live prepublication witness"), str(error))
    test.assertIsInstance(error, getattr(acquisition, "WindowExhausted", ()))


class DeadlineCut(unittest.TestCase):
    def test_t1_capped_compound_probe_timeout_ends_the_window(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(acquisition.time, "monotonic_ns", return_value=T0), \
                mock.patch.object(acquisition.evidence, "ssh", side_effect=subprocess.TimeoutExpired("ssh", 0.1)):
            with self.assertRaises(Exception) as caught:
                acquisition.sample_bracket(raw_in(directory), fakes.Term(), b"ABSD_C_DONE_x", fakes.PROMPT,
                                           "/home/operator/x/program", 46, 110, WORKSPACE, 4, T0 + 100_000_000)
            window_error(self, caught.exception)
            event = json.loads((Path(directory) / "001-compound-scratch-bracket.json").read_text())
            for suffix in (".stdout", ".stderr"):
                self.assertTrue((Path(directory) / ("001-compound-scratch-bracket" + suffix)).is_file())
        self.assertEqual(event["status"], "timeout")
        self.assertIsNone(event["rc"])
        self.assertAlmostEqual(event["timeout_seconds"], 0.1)
        self.assertIs(event["deadline_capped"], True)

    def test_t1_pty_evidence_cannot_override_a_capped_timeout(self):
        marker = b"ABSD_C_DONE_x"

        class LateTerm(fakes.Term):
            """Quiet when polled before the probe; shows the variant at any later poll."""

            def __init__(self, late):
                super().__init__()
                self.late, self.polls = late, 0

            def rest(self):
                self.polls += 1
                return b"" if self.polls == 1 else self.late

        for name, late in (("bare prompt", fakes.PROMPT), ("tagged completion", marker + b"\r\n")):
            with self.subTest(pty=name):
                self.check_late_pty(LateTerm, late, marker)

    def check_late_pty(self, LateTerm, late, marker):
        term = LateTerm(late)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(acquisition.time, "monotonic_ns", return_value=T0), \
                mock.patch.object(acquisition.evidence, "ssh", side_effect=subprocess.TimeoutExpired("ssh", 0.1)):
            with self.assertRaises(Exception) as caught:
                acquisition.sample_bracket(raw_in(directory), term, marker, fakes.PROMPT,
                                           "/home/operator/x/program", 46, 110, WORKSPACE, 4, T0 + 100_000_000)
        window_error(self, caught.exception)
        # The variant really is decisive when polled: it would have changed the outcome.
        later = LateTerm(late)
        later.polls = 1
        with self.assertRaises((ValueError, acquisition.Inconclusive)) as polled:
            acquisition.check_completion(later, marker, fakes.PROMPT)
        self.assertNotIsInstance(polled.exception, getattr(acquisition, "WindowExhausted", ()))

    def test_t2_full_bound_timeout_stays_a_command_timeout(self):
        for deadline in (None, T0 + 1000 * 10**9):
            with self.subTest(deadline=deadline), tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(acquisition.time, "monotonic_ns", return_value=T0), \
                    mock.patch.object(acquisition.evidence, "ssh", side_effect=subprocess.TimeoutExpired("ssh", 24)):
                with self.assertRaises(acquisition.CommandTimeout) as caught:
                    raw_in(directory).command("compound-scratch-bracket", "true", deadline_ns=deadline,
                                              guarded_scratch=True)
                event = json.loads((Path(directory) / "001-compound-scratch-bracket.json").read_text())
            self.assertEqual(caught.exception.label, "compound-scratch-bracket")
            self.assertEqual(event["timeout_seconds"], 24)
            self.assertFalse(event.get("deadline_capped", False))

    def test_t3_window_already_over_makes_no_probe(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(acquisition.time, "monotonic_ns", return_value=T0), \
                mock.patch.object(acquisition.evidence, "ssh") as ssh:
            with self.assertRaises(Exception) as caught:
                raw_in(directory).command("compound-scratch-bracket", "true", deadline_ns=T0,
                                          guarded_scratch=True)
            window_error(self, caught.exception)
            ssh.assert_not_called()
            with self.assertRaises(Exception) as caught:
                raw_in(directory).readback("/home/operator/x/program", "bracket-0-elf", deadline_ns=T0 - 1)
            window_error(self, caught.exception)

    def test_t4_capped_readback_timeout_ends_the_window_and_keeps_capture(self):
        client = mock.Mock()
        client.transfer_argv.return_value = ["sftp"]
        timeout = subprocess.TimeoutExpired(["sftp"], 0.1, output=None, stderr=b"partial")
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(acquisition.time, "monotonic_ns", return_value=T0), \
                mock.patch.object(acquisition.evidence.subprocess, "run", side_effect=timeout):
            raw = acquisition.RawEvidence(Path(directory), client, None, None)
            with self.assertRaises(Exception) as caught:
                raw.readback("/home/operator/x/program", "bracket-0-elf", deadline_ns=T0 + 100_000_000)
            window_error(self, caught.exception)
            root = Path(directory)
            self.assertEqual((root / "bracket-0-elf.stdout").read_bytes(), b"")
            self.assertEqual((root / "bracket-0-elf.stderr").read_bytes(), b"partial")
            event = json.loads((root / "bracket-0-elf.json").read_text())
        self.assertIs(event["deadline_capped"], True)
        self.assertAlmostEqual(event["timeout_seconds"], 0.1)

    def test_t4_uncapped_readback_timeout_is_not_window_exhaustion(self):
        client = mock.Mock()
        client.transfer_argv.return_value = ["sftp"]
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(acquisition.time, "monotonic_ns", return_value=T0), \
                mock.patch.object(acquisition.evidence.subprocess, "run",
                                  side_effect=subprocess.TimeoutExpired(["sftp"], 120)):
            raw = acquisition.RawEvidence(Path(directory), client, None, None)
            with self.assertRaises(subprocess.TimeoutExpired):
                raw.readback("/home/operator/x/program", "bracket-0-elf", deadline_ns=T0 + 1000 * 10**9)

    def test_t5_batch02_probe_194_replay(self):
        # compile_sent from batch-02 first/acquisition.json; the window was 300 s.
        compile_sent = 142645722517269
        recorded = json.loads((fakes.FIXTURES / "batch-02-194-ps-before-scratch.json").read_text())
        failure = json.loads((fakes.FIXTURES / "batch-02-workflow-failure.json").read_text())
        self.assertEqual(failure["kind"], "CommandTimeout")
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(acquisition.time, "monotonic_ns", return_value=recorded["begin_ns"]), \
                mock.patch.object(acquisition.evidence, "ssh", side_effect=subprocess.TimeoutExpired("ssh", 0.095)):
            raw = raw_in(directory)
            raw.sequence = 193
            with self.assertRaises(Exception) as caught:
                raw.command("ps-before-scratch", recorded["command"], deadline_ns=compile_sent + 300 * 10**9)
            event = json.loads((Path(directory) / "194-ps-before-scratch.json").read_text())
        window_error(self, caught.exception)
        self.assertNotEqual(type(caught.exception).__name__, failure["kind"])
        self.assertEqual(event["timeout_seconds"], recorded["timeout_seconds"])
        self.assertIs(event["deadline_capped"], True)

    def test_exhaustion_is_never_a_witness(self):
        clock = fakes.Clock(T0)
        ssh = fakes.Ssh([fakes.batch04_settled()], compound=fakes.timed_out)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(acquisition.time, "monotonic_ns", side_effect=clock), \
                mock.patch.object(acquisition.evidence, "ssh", side_effect=ssh), \
                mock.patch.object(acquisition.evidence, "readback", side_effect=fakes.prior_readback):
            with self.assertRaises(Exception) as caught:
                acquisition.acquire(raw_in(directory), fakes.Term(), fakes.Backend, None, root=fakes.ROOT,
                                    inputs=fakes.INPUTS, shell=fakes.BATCH04_SHELL, nonce=fakes.NONCE,
                                    prior=fakes.PRIOR, window_seconds=0.1)
            events = json.loads((Path(directory) / "acquisition.json").read_text())
        window_error(self, caught.exception)
        self.assertEqual([event["kind"] for event in events], ["compile_sent"])


if __name__ == "__main__":
    unittest.main()
