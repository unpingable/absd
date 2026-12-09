"""Settlement after Ctrl-C: the primary shell may own no child in any non-terminal state.

A PASS credits only claim.CREDITED; the interrupted child and its state are never bound (claim.NOT_CREDITED).

Before this repair only LIVE filesystem-image children and the bracketed child were checked,
so a successor left starting or terminating passed. Run against edf4db29 those cases fail.
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import acquisition
import claim
import workflow_fakes as fakes

SHELL, SHELL_ID = fakes.BATCH04_SHELL, fakes.BATCH04_SHELL_ID
CHILD, CHILD_ID = fakes.BATCH04_CHILD, fakes.BATCH04_CHILD_ID


WORKSPACE = f"{fakes.ROOT}/program.cc-{SHELL}"
# The closing probe 050 saw incarnations up to its own ps, 542; settled ps 051 is 543.
CLOSING_LAST_CLAIM = 542


def bracket():
    sample = dict(parent=SHELL, child=CHILD, incarnation=CHILD_ID, state="runnable", scratch_prepublication=True,
                  declared_name="cc1-fe-o0", members=["1.bc", "1.o"], last_claim=CLOSING_LAST_CLAIM,
                  workspace=WORKSPACE)
    return (dict(sample, begin_ns=10, end_ns=20), dict(begin_ns=30, end_ns=40, elf_sha256=fakes.PRIOR),
            dict(sample, begin_ns=50, end_ns=60))


def run_acquire(settled, initial=None):
    # Codex r5: no probe may run after settlement; any scratch listing request fails the test.
    ssh = fakes.Ssh([initial if initial is not None else fakes.batch04_settled(), settled],
                    scratch=AssertionError("post-settlement scratch probe must not run"))
    with tempfile.TemporaryDirectory() as directory, \
            mock.patch.object(acquisition.evidence, "ssh", side_effect=ssh), \
            mock.patch.object(acquisition.evidence, "readback", side_effect=fakes.prior_readback), \
            mock.patch.object(acquisition, "sample_bracket", return_value=bracket()):
        raw = acquisition.RawEvidence(Path(directory), None, None, None)
        try:
            return acquisition.acquire(raw, fakes.Term(), fakes.Backend, None, root=fakes.ROOT,
                                       inputs=fakes.INPUTS, shell=SHELL, nonce=fakes.NONCE, prior=fakes.PRIOR)
        finally:
            record = Path(directory) / "acquisition.json"
            run_acquire.retained = json.loads(record.read_text()) if record.exists() else None


class Settlement(unittest.TestCase):
    def assert_unsettled(self, settled):
        with self.assertRaisesRegex(ValueError, "did not settle"):
            run_acquire(settled)
        self.assertNotIn("settled", [event["kind"] for event in run_acquire.retained])

    def test_real_batch04_settled_sample_passes(self):
        events = run_acquire(fakes.batch04_settled())
        settled = events[-1]
        self.assertEqual(settled["kind"], "settled")
        self.assertNotIn("interrupt_phase_bound", settled)  # one authoritative field, in the receipt
        self.assertIs(settled["diagnostics"]["incarnation_plus_one"], True)
        self.assertEqual(settled["diagnostics"]["closing_last_claim"], CLOSING_LAST_CLAIM)
        self.assertEqual(sorted(settled["diagnostics"]), sorted(claim.DIAGNOSTICS))
        self.assertIn("interrupt_sent", [event["kind"] for event in events])

    def assert_outcome_credited(self, settled=None):
        """Diagnostics are recorded, never gate: the run still settles, with the phase not bound."""
        events = run_acquire(settled if settled is not None else fakes.batch04_settled())
        self.assertEqual(events[-1]["kind"], "settled")
        return events[-1]["diagnostics"]

    def test_claim_gap_is_a_diagnostic_not_a_gate(self):
        # Something took incarnation 543 and is gone; settled ps is 544.
        diagnostics = self.assert_outcome_credited(
            fakes.batch04_settled().replace(b'"incarnation":543', b'"incarnation":544'))
        self.assertIs(diagnostics["incarnation_plus_one"], False)

    def test_codex_cc1_to_llc_under_a_concurrent_claim_records_phase_unbound(self):
        # Codex r2 (labels as recorded, a scenario, not an observed role): cc1 exits, llc claims 543 in an already-read slot, an unrelated exec claims 544 and is
        # read, so the closing maximum is 544; Ctrl-C then lands on llc and settled ps is 545. The +1
        # diagnostic is satisfied although llc took the interrupt: exactly why it can never gate.
        sample = dict(bracket()[2], last_claim=544)
        settled = fakes.batch04_settled().replace(b'"incarnation":543', b'"incarnation":545')
        with mock.patch.object(acquisition, "sample_bracket",
                               return_value=(bracket()[0], bracket()[1], dict(sample, members=["1.bc", "1.o", "2.bc"]))):
            ssh = fakes.Ssh([fakes.batch04_settled(), settled], scratch=AssertionError("no probe"))
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(acquisition.evidence, "ssh", side_effect=ssh), \
                    mock.patch.object(acquisition.evidence, "readback", side_effect=fakes.prior_readback):
                events = acquisition.acquire(acquisition.RawEvidence(Path(directory), None, None, None), fakes.Term(),
                                             fakes.Backend, None, root=fakes.ROOT, inputs=fakes.INPUTS, shell=SHELL,
                                             nonce=fakes.NONCE, prior=fakes.PRIOR)
        self.assertEqual(events[-1]["kind"], "settled")
        self.assertIs(events[-1]["diagnostics"]["incarnation_plus_one"], True)

    def test_settlement_makes_no_probe_after_the_settled_census(self):
        # Codex r5: the post-settlement scratch probe is gone from the timed workflow entirely.
        ssh = fakes.Ssh([fakes.batch04_settled(), fakes.batch04_settled()], scratch=AssertionError("probe"))
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(acquisition.evidence, "ssh", side_effect=ssh), \
                mock.patch.object(acquisition.evidence, "readback", side_effect=fakes.prior_readback), \
                mock.patch.object(acquisition, "sample_bracket", return_value=bracket()):
            events = acquisition.acquire(acquisition.RawEvidence(Path(directory), None, None, None), fakes.Term(),
                                         fakes.Backend, None, root=fakes.ROOT, inputs=fakes.INPUTS, shell=SHELL,
                                         nonce=fakes.NONCE, prior=fakes.PRIOR)
        self.assertEqual(events[-1]["kind"], "settled")
        commands = [command for command, _ in ssh.calls]
        self.assertEqual(commands[-1], acquisition.PS)  # the settled census is the last guest request
        self.assertFalse([command for command in commands if command.startswith("find ")])
        self.assertFalse(hasattr(acquisition, "diagnostic_budget_allows"))

    def test_diagnostic_error_is_recorded_not_fatal(self):
        # Codex r3: a diagnostic failure after settlement was accepted must never decide the run.
        with mock.patch.object(acquisition, "_interrupt_diagnostics", side_effect=OSError(24, "Too many open files")):
            diagnostics = self.assert_outcome_credited()
        self.assertIn("OSError", diagnostics["diagnostic_error"])

    def test_null_incarnation_on_an_unrelated_row_does_not_refuse(self):
        # Codex r3: an unrelated census row with incarnation null must not refuse the bracket or settlement.
        stranger = fakes.shell_child(900, 530, "waiting", ppid=3, name="absd-sh", bound_root=(900, 530))
        stranger["incarnation"] = None
        settled = fakes.with_rows(fakes.batch04_settled(), stranger)
        diagnostics = self.assert_outcome_credited(settled)
        self.assertFalse(diagnostics["incarnation_plus_one"])

    def test_good_diagnostics_cannot_rescue_an_unsettled_run(self):
        # The +1 diagnostic would look clean; a leftover starting child still FAILs.
        self.assert_unsettled(fakes.with_rows(fakes.batch04_settled(),
                                              fakes.shell_child(CHILD + 19, CHILD_ID + 19, "starting")))

    def test_successor_child_in_any_non_terminal_state_is_caught(self):
        for state in ("starting", "terminating", "running", "runnable", "waiting", "blocked-unknown", None):
            with self.subTest(state=state):
                self.assert_unsettled(fakes.with_rows(fakes.batch04_settled(),
                                                      fakes.shell_child(CHILD + 19, CHILD_ID + 19, state)))

    def test_bracketed_child_left_starting_or_terminating_is_caught(self):
        for state in ("starting", "terminating"):
            with self.subTest(state=state):
                self.assert_unsettled(fakes.with_rows(fakes.batch04_settled(),
                                                      fakes.shell_child(CHILD, CHILD_ID, state)))

    def test_child_of_another_image_is_caught(self):
        self.assert_unsettled(fakes.with_rows(fakes.batch04_settled(),
                                              fakes.shell_child(CHILD + 19, CHILD_ID + 19, "starting",
                                                                image="boot-worker")))

    def test_descendant_bound_to_the_shell_is_caught(self):
        # Reparented away from the shell, still bound to the shell's root.
        self.assert_unsettled(fakes.with_rows(fakes.batch04_settled(),
                                              fakes.shell_child(CHILD + 19, CHILD_ID + 19, "terminating", ppid=3)))

    def test_terminal_leftovers_settle(self):
        for state in acquisition.TERMINAL_STATES:
            with self.subTest(state=state):
                events = run_acquire(fakes.with_rows(fakes.batch04_settled(),
                                                     fakes.shell_child(CHILD, CHILD_ID, state)))
                self.assertEqual(events[-1]["kind"], "settled")

    def test_other_sessions_do_not_count(self):
        # The probe's own ssh shell and its ps, bound to another root, are not the primary shell's.
        # Older than the closing sample, so they are not claims in the interrupt gap either.
        other = fakes.shell_child(900, 530, "starting", ppid=3, name="absd-sh", bound_root=(900, 530))
        events = run_acquire(fakes.with_rows(fakes.batch04_settled(), other,
                                             fakes.shell_child(901, 531, "running", ppid=900, bound_root=(900, 530))))
        self.assertEqual(events[-1]["kind"], "settled")

    def test_initial_shell_with_a_starting_child_is_refused(self):
        initial = fakes.with_rows(fakes.batch04_settled(), fakes.shell_child(CHILD, CHILD_ID, "starting"))
        with self.assertRaisesRegex(ValueError, "already owns"):
            run_acquire(fakes.batch04_settled(), initial=initial)


if __name__ == "__main__":
    unittest.main()
