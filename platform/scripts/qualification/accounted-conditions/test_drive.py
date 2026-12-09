"""Host smoke of drive.py's cell plumbing against a fake target and fake
ssh clients (no QEMU, no network). It checks marks, windows, settlement
thresholds and verdict wiring, not the product: only a native run does."""
import io
import pathlib
import sys
import tempfile
import unittest

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
import drive  # noqa: E402
import verdicts as v  # noqa: E402

BOOT = "b" * 32


def cap_row(r, processes=6):
    return (f"SERVED CAPACITY boot={BOOT} accepted_reclaimed={r} slots=0 pool=0 net_sockets=1 net_closing=0 "
            f"processes={processes} handles=40 pipes=4 cells=9 frames=1000 heap_pages_peak=7 link=up "
            f"heap_free_pages=3 fs_settlement=unobserved")


class FakeTarget:
    pty_prompt = b"absd$ "

    def __init__(self, startup_row=True):
        self.out, self.ser, self.reclaimed, self.next_pid = [], [], 0, 10
        self.leak, self.quiet, self.orphans = 0, False, []
        if startup_row:
            self.out.append(cap_row(0))       # sshd's startup row, before any session

    def output(self):
        return "\n".join(self.out) + "\n"

    def serial(self):
        return "".join(self.ser)

    def session(self, rows, spawns=()):
        self.out.extend(rows)
        self.ser.extend(f"SPAWN OK pid={p} parent={q} program=image\n" for p, q in spawns)
        self.reclaimed += 1
        if not self.quiet:
            self.out.append(cap_row(self.reclaimed, 6 + self.leak))

    images = 2

    def all_images(self):
        return self.images

    def reaped_orphans(self):
        return list(self.orphans)

    def spawn_count(self):
        return len(self.ser)

    def await_spawns(self, before, count, timeout=60):
        return True

    def census_detail(self):
        return "fake"


class FakeClient:
    def __init__(self, target, script):
        self.t, self.script = target, script

    def base(self, op, extra=()):
        return ["ssh", "127.0.0.1"]

    def run(self, op, command, stdin=b"", extra=(), timeout=120):
        return self.script(command)


class FakePopen:
    script = None

    def __init__(self, argv, **kw):
        self.returncode, out, err = FakePopen.script(argv[-1])
        self.stdout, self.stderr, self.stdin = io.BytesIO(out), io.BytesIO(err), io.BytesIO()

    def wait(self, timeout=None):
        return self.returncode

    def poll(self):
        return self.returncode

    def kill(self):
        if FakePopen.on_kill:
            FakePopen.on_kill()

    on_kill = None


def child(pid, right, argv0):
    return (f"SSH SESSION CHILD pid={pid} spawn_right={'true' if right else 'false'} argv0={argv0} "
            f"fs_mode=accounted spares=[] spawn_source=kernel control=false")


class Cells(unittest.TestCase):
    def make(self, leak_on=None, quiet_warm_up=False):
        t = FakeTarget()
        t.quiet = quiet_warm_up

        def script(command):
            if command == "true":
                t.session([])
                return 0, b"", b""
            if command == "sshtest sleep 600000":
                t.images = 3                    # the command is live until the kill
                # The kill happens in FakePopen.kill: the session then ends and
                # init reaps an orphan of it (a teardown defect).
                return -9, b"", b""
            if command == "/bin/absd-sftp":
                t.session([child(30, True, "/bin/absd-sftp")], [(30, 3), (31, 30)])
                return 2, b"", v.AUTH_CONTROL_STDERR
            if command == "sftp":
                t.session([child(20, False, "/bin/absd-sftp")], [(20, 3)])
                return 0, v.AUTH_PREFIX + v.AUTH_MESSAGE + b"\n", b""
            stages = command.count("cat")
            if leak_on == stages:
                t.leak = 1
            if stages == 7:
                t.session([child(40, True, "/bin/absd-sh")], [(40, 3)] + [(41 + i, 40) for i in range(7)])
                return 0, b"cond4-ceiling\n", b""
            t.session([child(50, True, "/bin/absd-sh")], [(50, 3)] + [(51 + i, 50) for i in range(7)])
            return 126, b"", v.LIMIT_STDERR
        work = pathlib.Path(tempfile.mkdtemp())
        d = drive.Drive.__new__(drive.Drive)
        d.t, d.work, d.raw, d.results = t, work, work, {}
        d.op = work / "id"
        d.client = FakeClient(t, script)
        FakePopen.script = script
        FakePopen.on_kill = None
        drive.subprocess.Popen = FakePopen
        drive.subprocess.run = lambda argv, **kw: type("R", (), dict(zip(("returncode", "stdout", "stderr"),
                                                                       script(argv[-1]))))()
        drive.QUIESCENT_SECONDS = 1
        d.warm_up()
        return d, t

    def test_condition4_cells_pass(self):
        d, _ = self.make()
        d.authority()
        d.exec_cell("authority-control", v.authority_control, "/bin/absd-sftp")
        d.exec_cell("ceiling-control", lambda *a: v.ceiling_control(*a, b"cond4-ceiling\n"), v.pipeline(7))
        d.exec_cell("exhaustion", v.exhaustion, v.pipeline(8), hold=True)
        self.assertEqual({k: s for k, s in d.results.items()},
                         {k: ["PASS"] for k in ("authority", "authority:settle", "authority-control",
                                                "authority-control:settle", "ceiling-control",
                                                "ceiling-control:settle", "exhaustion", "exhaustion:settle")})

    def test_a_persistent_leak_fails_settlement(self):
        d, _ = self.make(leak_on=8)
        d.exec_cell("exhaustion", v.exhaustion, v.pipeline(8), hold=True)
        self.assertEqual(d.results["exhaustion"], ["PASS"])
        self.assertEqual(d.results["exhaustion:settle"], ["FAIL"])


class CodexReproducedDrive(unittest.TestCase):
    """drive.py plumbing for the false-PASS shapes the Codex review reproduced."""

    def test_warm_up_never_takes_the_startup_row(self):
        with self.assertRaises(v.Refused):
            Cells().make(quiet_warm_up=True)     # its own row never comes; reclaim 0 must not serve

    def test_orphan_reaped_after_the_kill_fails_teardown(self):
        d, t = Cells().make()

        def killed():
            t.orphans.append("77")              # init reaps a left-behind process after the kill
            t.images = 2
            t.session([])
        FakePopen.on_kill = killed
        d.teardown_exec()
        self.assertEqual(d.results["teardown-exec"], ["FAIL"])
        self.assertEqual(d.results["teardown-exec:settle"], ["PASS"])

    def test_contradictory_cancel_fails_without_close_evidence(self):
        # The selected client has exited before the host polls, so no close
        # action exists; the contradictory rows must still FAIL the attempt.
        d, t = Cells().make()

        def script(command):
            if command == "sshtest sleep 2000":
                t.session([])
                return 0, b"", b""
            t.session(["SSH SESSION START QUEUED id=4 ahead=2", "sshd: conn 5: authenticated class=Ordinary",
                       f'sshd: conn 5: exec "{command}" admitted; starting', "SSH SESSION START DEQUEUED id=4",
                       "SSH SESSION START SETTLED id=4 outcome=cancelled queued=true",
                       "SSH SESSION START PROMOTED id=4 waited_ms=900"])
            return 0, b"", b""
        FakePopen.script = script
        self.assertEqual(d.queued_cancel(1), "FAIL")
        self.assertEqual(d.results["queued-cancel"], ["FAIL"])

    def test_dequeued_plus_promoted_fails_without_close_evidence(self):
        d, t = Cells().make()

        def script(command):
            if command == "sshtest sleep 2000":
                t.session([])
                return 0, b"", b""
            t.session(["SSH SESSION START QUEUED id=4 ahead=2", "SSH SESSION START DEQUEUED id=4",
                       "SSH SESSION START PROMOTED id=4 waited_ms=900"])
            return 0, b"", b""
        FakePopen.script = script
        self.assertEqual(d.queued_cancel(1), "FAIL")

    def test_missing_close_evidence_alone_is_indeterminate(self):
        d, t = Cells().make()

        def script(command):
            t.session([])
            return 0, b"", b""
        FakePopen.script = script
        self.assertEqual(d.queued_cancel(1), "INDETERMINATE")

    def test_clean_teardown_passes(self):
        d, t = Cells().make()
        FakePopen.on_kill = lambda: (setattr(t, "images", 2), t.session([]))
        d.teardown_exec()
        self.assertEqual(d.results["teardown-exec"], ["PASS"])


if __name__ == "__main__":
    unittest.main()
