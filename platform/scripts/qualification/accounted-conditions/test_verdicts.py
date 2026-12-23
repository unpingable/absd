"""Host tests for verdicts.py: each positive shape passes, and every
vacuous-pass shape named in the lane's CLAIMS refuses or is indeterminate.
Fixture rows are written in the stock formats (ssh/src/absd.rs, conn.rs,
start_owner.rs; the kernel's SPAWN OK line; patches/rust-1.95.0-absd-std.patch)."""
import pathlib
import re
import sys
import unittest

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
sys.path.insert(0, str(here.parents[1]))
import verdicts as v  # noqa: E402
import served_capacity  # noqa: E402

REPO = here.parents[2]


def child(pid, right, argv0, control=False, source="kernel"):
    return (f"SSH SESSION CHILD pid={pid} spawn_right={'true' if right else 'false'} argv0={argv0} "
            f"fs_mode=accounted spares=[] spawn_source={source} control={'true' if control else 'false'}")


def spawn(pid, parent):
    return f"SPAWN OK pid={pid} parent={parent} program=image\n"


class Sources(unittest.TestCase):
    """The constants are the shipped texts, not copies that could drift."""

    def test_messages_are_the_std_patch_texts(self):
        patch = (REPO / "patches" / "rust-1.95.0-absd-std.patch").read_bytes()
        self.assertIn(b'-2015 => (PermissionDenied, "' + v.AUTH_MESSAGE + b'")', patch)
        self.assertIn(b'-2016 => (QuotaExceeded, "' + v.LIMIT_MESSAGE + b'")', patch)
        for text in v.OTHER_CEILINGS:
            self.assertIn(text, patch)

    def test_shell_frames_a_refused_stage_as_expected(self):
        shell = (REPO / "sh" / "src" / "lib.rs").read_text()
        self.assertIn('"absd-sh: {name}: cannot run: {e}"', shell)
        self.assertIn(f"pub const STATUS_REFUSED: i32 = {v.STATUS_REFUSED};", shell)

    def test_child_row_matches_sshd_format(self):
        absd = (REPO / "served" / "src" / "absd.rs").read_text()
        # The tag is the image selection's; an SSH build prints `SSH`.
        presentation = (REPO / "served-core" / "src" / "presentation.rs").read_text()
        self.assertIn('#[cfg(not(feature = "no-ssh"))]\npub const TAG: &str = "SSH";', presentation)
        self.assertIn('"SSH SESSION CHILD pid={} spawn_right={spawn_right} argv0={} fs_mode=accounted spares=[] '
                      'spawn_source={spawn_source} control={}"', absd)

    def test_cancel_rows_match_sshd_formats(self):
        owner = (REPO / "served-core" / "src" / "start_owner.rs").read_text()
        for text in ('"SSH SESSION START QUEUED id={id} ahead={ahead}"', '"SSH SESSION START DEQUEUED id={}"',
                     '"SSH SESSION START SETTLED id={id} outcome={word}{detail}"'):
            self.assertIn(text, owner)
        conn = (REPO / "ssh" / "src" / "conn.rs").read_text()
        self.assertIn('"{prefix} exec {command:?} admitted; starting"', conn)
        self.assertIn('"{prefix} pending start cancelled ({why}): {outcome:?}"', conn)

    def test_probe_is_the_reviewed_source(self):
        import hashlib
        digest = hashlib.sha256((here / "spawn_guidance.rs").read_bytes()).hexdigest()
        self.assertEqual(digest, "3a79cbe3577a412c4eaa6c68ddbd1dccf581e006fcb68a294db5b3f3e5eae910")


class MissingAuthority(unittest.TestCase):
    OUT = v.AUTH_PREFIX + v.AUTH_MESSAGE + b"\n"
    ROWS = v.children(child(9, False, "/bin/absd-sftp"))
    BORN = v.spawns(spawn(9, 3))

    def test_pass(self):
        self.assertEqual(v.missing_authority(0, self.OUT, b"", self.ROWS, self.BORN), "pid=9")

    def test_vacuous_shapes_refuse(self):
        cases = [
            (0, v.AUTH_PREFIX + b"Permission denied\n", b"", self.ROWS, self.BORN),     # generic text
            (0, v.AUTH_PREFIX + b"no account\n", b"", self.ROWS, self.BORN),             # other error
            (0, self.OUT, b"", v.children(child(9, False, "/bin/absd-sftp", source="decided")), self.BORN),
            (0, self.OUT, b"", v.children(child(9, True, "/bin/absd-sftp")), self.BORN),  # had the right
            (0, self.OUT, b"", v.children(child(9, False, "/bin/ap")), self.BORN),       # wrong slot
            (0, self.OUT, b"", self.ROWS * 2, self.BORN),                                  # two children
            (0, self.OUT, b"", [], self.BORN),                                             # no child row
            (0, self.OUT, b"", v.children(child(9, False, "/bin/absd-sftp").replace("accounted", "x")), self.BORN),
            (0, self.OUT, b"", v.children(child(9, False, "/bin/absd-sftp", control=True)), self.BORN),
            (0, self.OUT, b"", self.ROWS, self.BORN + v.spawns(spawn(10, 9))),             # a child was born
            (0, self.OUT, b"", self.ROWS, []),                                             # probe never started
            (2, self.OUT, b"", self.ROWS, self.BORN),
            (0, self.OUT, b"unsolicited", self.ROWS, self.BORN),
        ]
        for case in cases:
            with self.assertRaises(v.Refused, msg=repr(case)):
                v.missing_authority(*case)

    def test_transport_loss_is_indeterminate(self):
        with self.assertRaises(v.Indeterminate):
            v.missing_authority(255, b"", b"", self.ROWS, self.BORN)

    def test_historical_288_bytes_carry_the_text(self):
        old = pathlib.Path("evidence/sftpprobe/sftp-slot-probe.txt")
        if not old.exists():
            self.skipTest("historical #288 evidence not on this host")
        self.assertIn(b'std=REFUSED kind=PermissionDenied message="' + v.AUTH_MESSAGE + b'"', old.read_bytes())


class AuthorityControl(unittest.TestCase):
    ROWS = v.children(child(12, True, "/bin/absd-sftp"))

    def test_pass(self):
        v.authority_control(2, b"", v.AUTH_CONTROL_STDERR, self.ROWS, v.spawns(spawn(12, 3) + spawn(13, 12)))

    def test_refusals(self):
        for case in [
            (2, b"", v.AUTH_CONTROL_STDERR, self.ROWS, v.spawns(spawn(12, 3))),        # nothing started
            (0, v.AUTH_PREFIX + v.AUTH_MESSAGE + b"\n", b"", self.ROWS, v.spawns(spawn(12, 3))),
            (2, b"", v.AUTH_CONTROL_STDERR, v.children(child(12, False, "/bin/absd-sftp")),
             v.spawns(spawn(13, 12))),
        ]:
            with self.assertRaises(v.Refused):
                v.authority_control(*case)


class Exhaustion(unittest.TestCase):
    ROWS = v.children(child(20, True, "/bin/absd-sh", control=False))

    def born(self, n):
        return v.spawns(spawn(20, 3) + "".join(spawn(21 + i, 20) for i in range(n)))

    def test_pipeline_text(self):
        self.assertEqual(v.pipeline(3), "cat | cat | cat")

    def test_control_pass_and_refusals(self):
        v.ceiling_control(0, b"x\n", b"", self.ROWS, self.born(7), b"x\n")
        for case in [(126, b"", v.LIMIT_STDERR, self.ROWS, self.born(7), b"x\n"),   # the limit is lower
                     (0, b"x\n", b"", self.ROWS, self.born(6), b"x\n")]:
            with self.assertRaises(v.Refused):
                v.ceiling_control(*case)

    def test_pass(self):
        self.assertEqual(v.exhaustion(126, b"", v.LIMIT_STDERR, self.ROWS, self.born(7)), "shell=20 started=7")

    def test_vacuous_shapes(self):
        refused = [
            (126, b"", b"absd-sh: cat: cannot run: Resource temporarily unavailable\n", self.ROWS, self.born(7)),
            (126, b"", v.LIMIT_STDERR, self.ROWS, self.born(6)),   # message without the ceiling being full
            (126, b"", v.LIMIT_STDERR, self.ROWS, self.born(8)),   # the limit is not where it says
            (0, b"", b"", self.ROWS, self.born(8)),                # no refusal at all
            (126, b"", v.LIMIT_STDERR * 2, self.ROWS, self.born(7)),
            (126, b"", v.LIMIT_STDERR, v.children(child(20, True, "/bin/absd-sh", source="decided")), self.born(7)),
        ]
        for case in refused:
            with self.assertRaises(v.Refused, msg=repr(case[2])):
                v.exhaustion(*case)
        with self.assertRaises(v.Indeterminate):
            v.exhaustion(126, b"", b"absd-sh: cat: cannot run: this session is at its limit of 24 pipes for "
                         b"program input and output: wait for a program to end (see process(7))\n",
                         self.ROWS, self.born(5))


CMD = "echo cond5-queued-1"
ADMIT = f'sshd: conn 5: exec "{CMD}" admitted; starting'


def cancel_window(after=None, before_extra=(), queue="SSH SESSION START QUEUED id=4 ahead=1"):
    before = ["sshd: conn 4: authenticated class=Ordinary", 'sshd: conn 4: exec "sshtest sleep 2000" admitted; starting',
              "sshd: conn 5: authenticated class=Ordinary", *before_extra, queue, ADMIT]
    after = after if after is not None else [
        "SSH SESSION START DEQUEUED id=4", "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true",
        "sshd: conn 5: pending start cancelled (connection end): Retired", "SSH SESSION START SETTLED id=3 outcome=ready"]
    return before + after, len(before)


def action(fence, rc=-15):
    return dict(fence=fence, queue_seen_ns=10, close_ns=20, client_exit_ns=30, client_rc=rc)


class QueuedCancel(unittest.TestCase):
    def test_pass(self):
        lines, fence = cancel_window()
        self.assertIn("request=4 conn=5", v.queued_cancel(lines, CMD, action(fence)))

    def test_lone_promotion_around_the_close_is_indeterminate(self):
        lines, fence = cancel_window(["SSH SESSION START PROMOTED id=4 waited_ms=900",
                                      "SSH SESSION START SETTLED id=4 outcome=ready"])
        with self.assertRaises(v.Indeterminate):
            v.queued_cancel(lines, CMD, action(fence))

    def test_promotion_with_cancellation_is_a_fail(self):
        lines, fence = cancel_window()
        lines.insert(fence, "SSH SESSION START SETTLED id=4 outcome=ready")
        with self.assertRaises(v.Refused):
            v.queued_cancel(lines, CMD, action(fence + 1))

    def test_not_queued_is_indeterminate(self):
        lines, fence = cancel_window(queue="SSH SESSION START SETTLED id=3 outcome=ready")
        with self.assertRaises(v.Indeterminate):
            v.queued_cancel(lines, CMD, action(fence))

    def test_refusals(self):
        lines, fence = cancel_window(["SSH SESSION START SETTLED id=4 outcome=ready"])
        with self.assertRaises(v.Indeterminate):                                                # promoted around the close
            v.queued_cancel(lines, CMD, action(fence))
        bad_after = [
            ["SSH SESSION START DEQUEUED id=4", "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true"],
            ["SSH SESSION START DEQUEUED id=4", "SSH SESSION START SETTLED id=4 outcome=cancelled queued=false",
             "sshd: conn 5: pending start cancelled (connection end): Retired"],
            ["SSH SESSION START SETTLED id=4 outcome=cancelled queued=true", "SSH SESSION START DEQUEUED id=4",
             "sshd: conn 5: pending start cancelled (connection end): Retired"],
            ["SSH SESSION START DEQUEUED id=4", "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true",
             "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true",
             "sshd: conn 5: pending start cancelled (connection end): Retired"],
            ["SSH SESSION START DEQUEUED id=4", "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true",
             "sshd: conn 5: pending start cancelled (connection end): Retired",
             'sshd: conn 5: exec "ls" admitted; starting'],                                    # more on conn 5
        ]
        for after in bad_after:
            lines, fence = cancel_window(after)
            with self.assertRaises(v.Refused, msg=repr(after)):
                v.queued_cancel(lines, CMD, action(fence))
        lines, fence = cancel_window()
        for wrong in (action(fence, rc=0), dict(action(fence), close_ns=5), action(fence - 1)):
            with self.assertRaises((v.Refused, v.Indeterminate)):
                v.queued_cancel(lines, CMD, wrong)

    def test_other_requests_on_the_connection_refuse(self):
        lines, fence = cancel_window(before_extra=['sshd: conn 5: exec "ls" admitted; starting'])
        with self.assertRaises((v.Refused, v.Indeterminate)):
            v.queued_cancel(lines, CMD, action(fence))


class CodexReproducedFalsePasses(unittest.TestCase):
    """The false-PASS shapes the Codex review reproduced (record/VERDICT.md)."""

    def test_duplicated_spawn_record_does_not_count_as_seven_stages(self):
        rows = v.children(child(20, True, "/bin/absd-sh"))
        one = v.spawns(spawn(20, 3) + spawn(21, 20) * 7)
        with self.assertRaises(v.Refused):
            v.exhaustion(126, b"", v.LIMIT_STDERR, rows, one)
        with self.assertRaises(v.Refused):
            v.ceiling_control(0, b"x\n", b"", rows, one, b"x\n")
        with self.assertRaises(v.Refused):
            v.authority_control(2, b"", v.AUTH_CONTROL_STDERR, v.children(child(12, True, "/bin/absd-sftp")),
                                v.spawns(spawn(12, 3) + spawn(13, 12) * 2))

    def test_cancelled_then_promoted_is_a_fail(self):
        lines, fence = cancel_window([
            "SSH SESSION START DEQUEUED id=4", "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true",
            "SSH SESSION START PROMOTED id=4 waited_ms=900",
            "sshd: conn 5: pending start cancelled (connection end): Retired"])
        with self.assertRaises(v.Refused):
            v.queued_cancel(lines, CMD, action(fence))

    def test_promotion_before_the_fence_with_cancellation_after_is_a_fail(self):
        lines, fence = cancel_window()
        lines.insert(fence, "SSH SESSION START PROMOTED id=4 waited_ms=900")
        with self.assertRaises(v.Refused):
            v.queued_cancel(lines, CMD, action(fence + 1))

    def test_retired_plus_pending_is_a_fail(self):
        lines, fence = cancel_window([
            "SSH SESSION START DEQUEUED id=4", "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true",
            "sshd: conn 5: pending start cancelled (connection end): Retired",
            "sshd: conn 5: pending start cancelled (connection end): Pending"])
        with self.assertRaises(v.Refused):
            v.queued_cancel(lines, CMD, action(fence))

    def test_pending_alone_is_a_fail(self):
        lines, fence = cancel_window([
            "SSH SESSION START DEQUEUED id=4", "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true",
            "sshd: conn 5: pending start cancelled (connection end): Pending"])
        with self.assertRaises(v.Refused):
            v.queued_cancel(lines, CMD, action(fence))

    def test_contradiction_refuses_without_close_evidence(self):
        lines, _ = cancel_window([
            "SSH SESSION START DEQUEUED id=4", "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true",
            "SSH SESSION START PROMOTED id=4 waited_ms=900"])
        with self.assertRaises(v.Refused):
            v.no_contradiction(lines)
        for queue_row in ("SSH SESSION START DEQUEUED id=4",
                          "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true"):
            for job_row in ("SSH SESSION START PROMOTED id=4 waited_ms=900", "SSH SESSION START CANCEL id=4 state=None",
                            "SSH SESSION START SETTLED id=4 outcome=ready", "SSH SESSION START PENDING id=4"):
                with self.subTest(queue_row=queue_row, job_row=job_row), self.assertRaises(v.Refused):
                    v.no_contradiction(["SSH SESSION START QUEUED id=4 ahead=1", queue_row, job_row])
        v.no_contradiction(cancel_window()[0])               # a clean cancellation is no contradiction
        v.no_contradiction(["SSH SESSION START QUEUED id=4 ahead=1", "SSH SESSION START PROMOTED id=4 waited_ms=1",
                            "SSH SESSION START SETTLED id=4 outcome=ready"])

    def test_dequeued_plus_promoted_is_a_fail(self):
        lines, fence = cancel_window(["SSH SESSION START DEQUEUED id=4",
                                      "SSH SESSION START PROMOTED id=4 waited_ms=900"])
        with self.assertRaises(v.Refused):
            v.no_contradiction(lines)
        with self.assertRaises(v.Refused):
            v.queued_cancel(lines, CMD, action(fence))

    def test_promoted_then_cancelled_job_alone_is_indeterminate(self):
        lines, fence = cancel_window(["SSH SESSION START PROMOTED id=4 waited_ms=900",
                                      "SSH SESSION START CANCEL id=4 state=None",
                                      "SSH SESSION START SETTLED id=4 outcome=cancelled"])
        v.no_contradiction(lines)
        with self.assertRaises(v.Indeterminate):
            v.queued_cancel(lines, CMD, action(fence))

    def test_retirement_must_follow_settlement(self):
        lines, fence = cancel_window([
            "SSH SESSION START DEQUEUED id=4", "sshd: conn 5: pending start cancelled (connection end): Retired",
            "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true"])
        with self.assertRaises(v.Refused):
            v.queued_cancel(lines, CMD, action(fence))


ROW = ("SERVED CAPACITY boot=" + "a" * 32 + " accepted_reclaimed={r} slots=0 pool=0 net_sockets=1 net_closing=0 "
       "processes={p} handles={h} pipes=4 cells=9 frames={f} heap_pages_peak=7 link=up heap_free_pages=3 "
       "fs_settlement=unobserved")


def cap(r, p=6, h=40, f=1000):
    return served_capacity.parse(ROW.format(r=r, p=p, h=h, f=f))


class Settlement(unittest.TestCase):
    def test_equal_and_frames_allowance(self):
        base = cap(1)
        self.assertEqual(v.settled(base, cap(3, f=1003), base), 3)

    def test_refusals(self):
        base = cap(1)
        for before, after in ((base, cap(3, p=7)), (base, cap(3, h=41)), (base, cap(1)), (base, cap(3, f=1006)),
                              (base, None)):
            with self.assertRaises(v.Refused):
                v.settled(before, after, base)

    def test_fresh_row_selection(self):
        text = "\n".join([ROW.format(r=1, p=6, h=40, f=1000), ROW.format(r=2, p=6, h=40, f=1000), "SERVED CAP"])
        rows = served_capacity.records(text)
        self.assertEqual(v.capacity(rows, 1)["accepted_reclaimed"], 2)
        self.assertIsNone(v.capacity(rows, 2))


if __name__ == "__main__":
    unittest.main()
