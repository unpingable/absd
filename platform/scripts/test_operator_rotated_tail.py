"""Host controls for the rotated-log arm of the operator matrix's tail check.

`tail -n 2 /var/log/sshd` reads the log as projected at that instant, so its
run can end before its own SESSION CHILD record is in the file. If the log
then passes its 64 KiB bound before the snapshot, the run is in sshd.0 and
the child record follows it. No SSH or guest.
"""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('operator_matrix_tail', HERE / 'operator-matrix.py')
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)

T = b"2026-11-27T19:58:00Z sshd: "
OLDER = [T + b"conn 12: end: connection closed (defunct)\n",
         T + b"SSH SESSION RECLAIMED children_started=12 reclaim_ms=0\n",
         T + b"SERVED CAPACITY boot=00 accepted_reclaimed=12 slots=0\n"]
FROM = T + b"conn 13: from 10.0.2.2:39160\n"
USER = T + b'conn 13: user "operator"\n'
AUTH = T + b"conn 13: authenticated class=Ordinary\n"
CHILD = T + b"SSH SESSION CHILD pid=17 spawn_right=false argv0=/bin/tail fs_slot=7 spares=[] spawn_source=kernel control=false\n"
EXEC = T + b'conn 13: exec "tail -n 2 /var/log/sshd"\n'
EXITED = T + b"conn 13: session child exited: Code(0)\n"
RELEASE = T + b"SSH FS RELEASE slot=7 spares=[] closed=0\n"
END = T + b"conn 13: end: connection closed (defunct)\n"
TEARDOWN = [EXITED, RELEASE, END]


class RotatedTail(unittest.TestCase):
    def ok(self, after, run):
        return matrix.rotated_tail_ok(OLDER + [FROM] + after, run)

    def test_run_that_ends_before_its_own_child_record(self):
        # be522e9f deck, 2026-11-27: the tail returned these two lines and
        # the log rotated before the snapshot.
        self.assertTrue(self.ok([USER, AUTH, CHILD, EXEC] + TEARDOWN, [USER, AUTH]))

    def test_run_that_ends_before_authentication_is_recorded(self):
        self.assertTrue(matrix.rotated_tail_ok(OLDER + [FROM, USER, AUTH, CHILD, EXEC] + TEARDOWN, [FROM, USER]))

    def test_run_holding_the_child_record_still_passes(self):
        self.assertTrue(self.ok([USER, AUTH, CHILD, EXEC] + TEARDOWN, [AUTH, CHILD]))
        self.assertTrue(self.ok([USER, AUTH, CHILD, EXEC] + TEARDOWN, [CHILD, EXEC]))

    def test_another_connection_before_the_child_declines(self):
        other = T + b"conn 14: from 10.0.2.2:39174\n"
        self.assertFalse(self.ok([USER, AUTH, other, CHILD, EXEC] + TEARDOWN, [USER, AUTH]))

    def test_a_child_that_is_not_tail_declines(self):
        cat = CHILD.replace(b"/bin/tail", b"/bin/cat")
        self.assertFalse(self.ok([USER, AUTH, cat, EXEC] + TEARDOWN, [USER, AUTH]))

    def test_a_child_not_followed_by_the_tail_exec_declines(self):
        other_exec = T + b'conn 13: exec "cat /var/log/sshd"\n'
        self.assertFalse(self.ok([USER, AUTH, CHILD, other_exec] + TEARDOWN, [USER, AUTH]))
        self.assertFalse(self.ok([USER, AUTH, CHILD] + TEARDOWN, [USER, AUTH]))

    def test_a_second_child_declines(self):
        self.assertFalse(self.ok([USER, AUTH, CHILD, CHILD, EXEC] + TEARDOWN, [USER, AUTH]))

    def test_no_child_at_all_declines(self):
        self.assertFalse(self.ok([USER, AUTH] + TEARDOWN, [USER, AUTH]))

    def test_unidentified_record_before_the_end_declines(self):
        reclaimed = T + b"SSH SESSION RECLAIMED children_started=13 reclaim_ms=0\n"
        self.assertFalse(self.ok([USER, AUTH, CHILD, EXEC, EXITED, reclaimed, RELEASE, END], [USER, AUTH]))

    def test_missing_end_line_declines(self):
        self.assertFalse(self.ok([USER, AUTH, CHILD, EXEC, EXITED, RELEASE], [USER, AUTH]))

    def test_run_without_a_connection_record_declines(self):
        self.assertFalse(matrix.rotated_tail_ok(OLDER + [FROM, USER, AUTH, CHILD, EXEC] + TEARDOWN, OLDER[1:]))



ACCOUNTED_CHILD = T + b"SSH SESSION CHILD pid=17 spawn_right=true argv0=/bin/tail fs_mode=accounted spares=[] spawn_source=kernel control=false\n"


class ProfileGatedChildShape(unittest.TestCase):
    """Review R1: each judge accepts only the child-line shape of the profile
    the run selected; R5: a missing exec record is a failed judgment."""

    def test_rotated_tail_accepts_only_the_selected_shape(self):
        legacy = OLDER + [FROM, USER, AUTH, CHILD, EXEC] + TEARDOWN
        accounted = OLDER + [FROM, USER, AUTH, ACCOUNTED_CHILD, EXEC, EXITED, END]
        self.assertTrue(matrix.rotated_tail_ok(legacy, [FROM, USER]))
        self.assertFalse(matrix.rotated_tail_ok(legacy, [FROM, USER], accounted=True))
        self.assertTrue(matrix.rotated_tail_ok(accounted, [FROM, USER], accounted=True))
        self.assertFalse(matrix.rotated_tail_ok(accounted, [FROM, USER]))

    def session(self, child_text, end_text):
        texts = ["sshd: conn 5: from 10.0.2.2:1", child_text, 'sshd: conn 5: exec "cat > /home/operator/cut"', end_text]
        return [(i + 1, "stdout", text) for i, text in enumerate(texts)]

    def test_upload_judge_follows_the_selected_profile(self):
        accounted = self.session("SSH SESSION CHILD pid=9 spawn_right=true argv0=/bin/absd-sh fs_mode=accounted spares=[] spawn_source=kernel control=true",
                                 "SSH SESSION END pid=9 sent=0 exited=true forced=false ms=12 read=-1")
        self.assertTrue(matrix.upload_judge(accounted, 0, accounted=True)[0])
        self.assertFalse(matrix.upload_judge(accounted, 0)[0], "an accounted child passed a legacy run")
        legacy = self.session("SSH SESSION CHILD pid=9 spawn_right=true argv0=/bin/absd-sh fs_slot=3 spares=[4, 5] spawn_source=kernel control=true",
                              "SSH SESSION END pid=9 sent=1 exited=true forced=false ms=12 read=0")
        self.assertFalse(matrix.upload_judge(legacy, 0, accounted=True)[0], "a slot child passed an accounted run")
        self.assertFalse(matrix.session_child(legacy, 0, "cat > /home/operator/cut", accounted=True))

    def test_an_accounted_start_settles_between_child_and_exec(self):
        texts = ["SSH SESSION START PENDING id=43",
                 "SSH SESSION CHILD pid=54 spawn_right=true argv0=/bin/absd-sh fs_mode=accounted spares=[] spawn_source=kernel control=true",
                 "APPNET LEASE v=1 lease=10 pid=54 request_sha256=" + "c" * 64,
                 "SSH SESSION START SETTLED id=43 outcome=ready",
                 'sshd: conn 47: exec "cat > /home/operator/cut"']
        lines = [(i + 1, "stdout", text) for i, text in enumerate(texts)]
        child = matrix.session_child(lines, 0, "cat > /home/operator/cut", accounted=True)
        self.assertIsNotNone(child)
        self.assertEqual(child.group(1), "54")
        self.assertIsNone(matrix.session_child(lines, 0, "cat > /home/operator/cut"), "legacy runs never step over SETTLED")


if __name__ == '__main__':
    unittest.main()
