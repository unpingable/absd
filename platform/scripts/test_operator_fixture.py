"""Mode and exclusive-creation controls for private operator fixture copies,
the malformed-/etc judge of the operator matrix (sshd.conf(5)), and its
judges of sshd's journal records and of a managed reconfiguration."""

import importlib.util
import os
import pathlib
import socket
import stat
import threading
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("operator_matrix", HERE / "operator-matrix.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class PrivateFixtureCopy(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = pathlib.Path(self.directory.name)
        self.source = self.root / "source"
        self.source.mkdir(mode=0o700)
        for name in (fixture.oi.ISO, fixture.oi.IMAGE, "MANIFEST"):
            (self.source / name).write_bytes(bytes(range(256)))
        (self.source / fixture.oi.IMAGE).chmod(0o600)
        self.output = self.root / "copy"

    def test_private_modes_apply_before_any_image_byte_is_copied(self):
        copy = fixture.shutil.copyfileobj
        observed = []

        def inspect(source, output):
            observed.append((stat.S_IMODE(os.fstat(output.fileno()).st_mode),
                             stat.S_IMODE(self.output.stat().st_mode)))
            copy(source, output)

        previous = os.umask(0o022)
        try:
            with mock.patch.object(fixture.shutil, "copyfileobj", side_effect=inspect):
                fixture.copy_fixture(self.source, self.output)
        finally:
            os.umask(previous)
        self.assertEqual(observed, [(0o600, 0o700)])
        self.assertEqual(stat.S_IMODE((self.output / fixture.oi.IMAGE).stat().st_mode), 0o600)
        for name in (fixture.oi.ISO, fixture.oi.IMAGE, "MANIFEST"):
            self.assertEqual((self.source / name).read_bytes(), (self.output / name).read_bytes())

    def test_existing_destination_refuses_without_overwriting(self):
        self.output.mkdir(mode=0o700)
        sentinel = self.output / fixture.oi.IMAGE
        sentinel.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            fixture.copy_fixture(self.source, self.output)
        self.assertEqual(sentinel.read_bytes(), b"existing")

    def test_each_copy_has_its_own_private_directory_and_image(self):
        fixture.copy_fixture(self.source, self.output)
        other = self.root / "repair"
        fixture.copy_fixture(self.output, other)
        self.assertEqual(stat.S_IMODE(other.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((other / fixture.oi.IMAGE).stat().st_mode), 0o600)
        self.assertNotEqual((self.output / fixture.oi.IMAGE).stat().st_ino,
                            (other / fixture.oi.IMAGE).stat().st_ino)


REASON = '/etc/sshd.conf: line 2: unknown keyword "Port" (known: port)'
FIX = "; fix the file (network.conf(5), sshd.conf(5), time.conf(5), afterboot(8))"
REFUSAL = f"SSH UNAVAILABLE {REASON}{FIX}; local console remains available\n"


def serial(stream, console_tail):
    """A console log: the worker stream as init frames it, then the local console's view."""
    data = stream.encode()
    chunks = "".join(f"EXTERNAL OUTPUT CHUNK offset={i:016x} data={data[i:i + 48].hex()}\n"
                     for i in range(0, len(data), 48))
    return "ABSD KERNEL BOOT\nEXTERNAL OUTPUT BEGIN encoding=hex\n" + chunks + console_tail


class MalformedEtcJudge(unittest.TestCase):
    """Boot.await_local and Boot.ssh_banner on fixed inputs; no QEMU."""

    BOOT_ID = "af8e12a0da5fb3c87e700b642d297546"
    VIEW = "\r\n\r\nConsole 1. Press Ctrl-] then ? for console options.\r\noperator token: "

    def test_late_listener_requires_current_boot_and_live_banner(self):
        row = "SSH LISTENING port=22 authorized_keys=1 preauth_per_source=2"
        late = serial("", self.VIEW + "\r\n" + row + "\r\noperator token: ")
        early = serial(row + "\n", self.VIEW)
        with mock.patch.object(fixture, "wait_rx_setup"):
            for text, count, banner, expected in [
                    (early, 1, None, True),
                    (late, 1, b"SSH-2.0-test", True),
                    (late, 1, None, False),
                    (early + serial("", ""), 1, b"SSH-2.0-test", False),
                    (late + late, 2, b"SSH-2.0-test", False),
                    (late + row + "\r\n", 2, b"SSH-2.0-test", False),
                    (late.replace(row, "echo " + row), 1, b"SSH-2.0-test", False)]:
                boot = self.boot(text)
                boot.ssh_banner = mock.Mock(return_value=banner)
                with self.subTest(text=text, count=count, banner=banner):
                    self.assertEqual(boot.await_listening(count, timeout=0.05), expected)

            boot = self.boot(late)
            boot.ssh_banner = mock.Mock(return_value=b"SSH-2.0-test")
            self.assertTrue(boot.await_listening(timeout=1))
            boot.console.write_text(late + late)
            self.assertTrue(boot.await_listening(2, timeout=1))
            self.assertEqual(boot.ssh_banner.call_count, 2)

    def boot(self, text, alive=True):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        boot = fixture.Boot.__new__(fixture.Boot)
        boot.console = pathlib.Path(directory.name) / "console.log"
        boot.console.write_text(text)
        boot.proc = mock.Mock(poll=mock.Mock(return_value=None if alive else 7))
        return boot

    def local(self, stream, tail=None, alive=True):
        return self.boot(serial(stream, self.VIEW if tail is None else tail), alive).await_local(REFUSAL, timeout=1)

    def test_current_contract_is_accepted(self):
        stream = f"SSH RELEASE OK release=dev\n{REFUSAL}SSH RECOVERY streak=0\nLOCAL READY boot={self.BOOT_ID} enrolled=1\n"
        self.assertTrue(self.local(stream))

    def test_each_missing_element_is_refused(self):
        ready = f"LOCAL READY boot={self.BOOT_ID} enrolled=1\n"
        old = f"sshd: {REASON}; fix the file (network.conf(5), sshd.conf(5), afterboot(8)); sshd is not running\n"
        for name, stream, tail, alive in (
                ("stopped boot (the old contract)", old, "", True),
                ("old refusal text", old + ready, None, True),
                ("refusal without time.conf(5)", REFUSAL.replace(" time.conf(5),", "") + ready, None, True),
                ("another line", REFUSAL.replace("line 2", "line 1") + ready, None, True),
                ("no LOCAL READY", REFUSAL, None, True),
                ("not enrolled", REFUSAL + ready.replace("enrolled=1", "enrolled=0"),
                 "\r\nConsole 1. Press Ctrl-] then ? for console options.\r\n"
                 "Local sign-in has not been set up.\r\nPress Ctrl-] then k to view system information.\r\n", True),
                ("no console view", REFUSAL + ready, "", True),
                ("boot ended", REFUSAL + ready, None, False)):
            with self.subTest(name):
                self.assertFalse(self.local(stream, tail, alive))

    def test_ssh_banner_reads_only_a_listener(self):
        def serve(server, reply):
            conn, _ = server.accept()
            with conn:
                if reply:
                    conn.sendall(reply)
        for reply, expected in ((b"SSH-2.0-absd\r\n", b"SSH-2.0-absd\r\n"), (b"", None), (b"HTTP/1.0\r\n", None)):
            with self.subTest(reply), socket.create_server(("127.0.0.1", 0)) as server:
                thread = threading.Thread(target=serve, args=(server, reply))
                thread.start()
                boot = fixture.Boot.__new__(fixture.Boot)
                boot.port = server.getsockname()[1]
                self.assertEqual(boot.ssh_banner(timeout=5), expected)
                thread.join()
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
        boot = fixture.Boot.__new__(fixture.Boot)
        boot.port = port
        self.assertIsNone(boot.ssh_banner(timeout=5))


BOOT = "c4235cc197ee5fd75b671f9e08d22106"


def j1(events, size=23, first=50):
    """A `logs -u sshd --export` text: each (stream, text) cut into records
    of `size` bytes, escaped as logs(1) escapes them, the streams' records
    interleaved as init captures them."""
    records, seq = [], first
    for stream, text in events:
        data = text.encode()
        for i in range(0, len(data), size):
            body = "".join(chr(b) if 0x20 <= b < 0x7f and b != 0x5c else f"\\x{b:02x}" for b in data[i:i + size])
            prio = {"stdout": 6, "stderr": 4, "lifecycle": 5}[stream]
            records.append(f"J1 {BOOT} {seq} {seq * 10} {prio} service.sshd {seq + 24} 0 pid=3 stream={stream} {body}")
            seq += 1
    return ("\n".join(records) + "\n").encode()


CATS = [
    ("stdout", "sshd: conn 5: from 10.0.2.2:46654\nSSH SESSION CHILD pid=9 spawn_right=false argv0=/bin/cat "
               "fs_slot=7 spares=[] spawn_source=kernel control=false\nsshd: conn 5: exec \"/bin/cat\"\n"),
    ("stdout", "SSH SESSION CHILD pid=10 spawn_right=false argv0=/bin/cat fs_slot=8 spares=[] spawn_source=kernel control=false\n"
               "sshd: conn 6: exec \"/bin/cat\"\n"),
    ("stdout", "SSH SESSION CHILD pid=11 spawn_right=false argv0=/bin/cat fs_slot=9 spares=[] spawn_source=kernel control=false\n"
               "sshd: conn 7: exec \"/bin/cat\"\n"),
]
REFUSED = ("stderr", "SSH GLOBAL REFUSED source=Some((10.0.2.2, 46684)) limit=3 slots=3 pool=3\n")
# #234: the fourth authenticates, then is refused at the ordinary capacity and runs nothing.
REFUSED_POSTAUTH = [("stdout", "sshd: conn 8: from 10.0.2.2:46684\nsshd: conn 8: user \"operator\"\n"),
                    ("stderr", "sshd: conn 8: capacity refusal class=Ordinary\n"),
                    ("stdout", "sshd: conn 8: authenticated class=Ordinary\nsshd: conn 8: end: connection closed (defunct)\n")]
CAT_END = ("stdout", "sshd: conn 5: session child exited: Code(0)\nSSH FS RELEASE slot=7 spares=[] closed=0\n"
                     "sshd: conn 5: end: connection closed (defunct)\n")
UPLOAD = [
    ("stdout", "sshd: conn 20: authenticated\nSSH SESSION CHILD pid=30 spawn_right=true argv0=/bin/absd-sh fs_slot=7 "
               "spares=[8, 9] spawn_source=kernel control=true\nsshd: conn 20: exec \"cat > /home/operator/cut\"\n"),
    ("stdout", "SSH SESSION END pid=30 sent=1 exited=true forced=false ms=12 read=4\n"
               "SSH FS RELEASE slot=7 spares=[8, 9] closed=0\nsshd: conn 20: end: connection closed (defunct)\n"),
    ("stdout", "SSH SESSION CHILD pid=31 spawn_right=true argv0=/bin/absd-sh fs_slot=7 spares=[8, 9] spawn_source=kernel control=true\n"
               "sshd: conn 21: exec \"ls / | wc -l\"\nsshd: conn 21: session child exited: Code(0)\n"),
]


class JournalJudges(unittest.TestCase):
    """sshd's records as `logs -u sshd --export` gives them; no QEMU."""

    def lines(self, events, **kw):
        return fixture.sshd_lines(j1(events, **kw))[0]

    def test_records_rejoin_into_whole_lines_per_stream(self):
        lines, last = fixture.sshd_lines(j1([("lifecycle", "started"), CATS[0], REFUSED, CATS[1]], size=7))
        texts = [text for _, _, text in lines]
        self.assertIn('sshd: conn 5: exec "/bin/cat"', texts)
        self.assertIn(REFUSED[1].rstrip("\n"), texts)
        self.assertEqual(texts[0], "started")
        self.assertEqual(last, max(seq for seq, _, _ in lines))
        # A line still open at the end of the export is not a line yet.
        self.assertNotIn("half", [t for _, _, t in self.lines([("stdout", "whole\nhalf")])])

    def test_a_rate_limited_record_still_parses(self):
        export = j1([CATS[0]], size=200).replace(b" 0 pid=3 ", b" 4294967296 [suppressed=12] pid=3 ", 1)
        self.assertIn('sshd: conn 5: exec "/bin/cat"', [t for _, _, t in fixture.sshd_lines(export)[0]])

    def test_journal_notices(self):
        for notice, allowed in (
                ("logs: volatile independent kernel/service ring; bounded retention; persistent sink not consulted", True),
                ("logs: volatile gap lost=3 producer_dropped=0", True),
                ("logs: retained sequence gap 4..9 (rotation/suppression/restart)", True),
                ("logs: volatile reader refused: -5", False)):
            with self.subTest(notice):
                self.assertEqual(fixture.JOURNAL_NOTICE.fullmatch(notice) is not None, allowed)

    def test_anything_but_an_sshd_record_refuses(self):
        good = j1([CATS[0]])
        for name, export in (("another source", good.replace(b"service.sshd", b"service.fsd", 1)),
                             ("not J1", b"sshd: conn 5: exec \"/bin/cat\"\n"),
                             ("no stream", good.split(b" pid=3 ")[0] + b"\n")):
            with self.subTest(name), self.assertRaises(ValueError):
                fixture.sshd_lines(export)

    def cap_judge(self, lines, after, *, before_refusal=(True, True, True), after_refusal=(True, True, True)):
        return fixture.cap_judge(lines, after, before_refusal=before_refusal, after_refusal=after_refusal)

    def test_cap_judge_accepts_the_held_three_and_one_refusal(self):
        ok, detail = self.cap_judge(self.lines([*CATS, REFUSED, CAT_END]), 0)
        self.assertTrue(ok, detail)

    def test_cap_judge_accepts_gojira_interleaved_streams(self):
        # Canonical parsed record order from the operator fixture.
        lines = [
            (520, "stdout", 'sshd: conn 15: exec "/bin/cat"'),
            (523, "stdout", 'sshd: conn 16: exec "/bin/cat"'),
            (525, "stderr", "sshd: conn 18: capacity refusal class=Ordinary"),
            (529, "stdout", 'sshd: conn 17: exec "/bin/cat"'),
            (536, "stdout", "sshd: conn 15: session child exited: Code(0)"),
            (537, "stdout", "sshd: conn 15: end: connection closed (defunct)"),
        ]
        ok, detail = self.cap_judge(lines, 484)
        self.assertTrue(ok, detail)

    def test_cap_judge_rejects_same_stream_refusal_before_third_start(self):
        events = [*CATS[:2], ("stdout", REFUSED[1]), CATS[2], CAT_END]
        self.assertFalse(self.cap_judge(self.lines(events), 0)[0])

    def test_cap_judge_requires_three_distinct_connections(self):
        duplicate = [CATS[0], CATS[1], CATS[1], REFUSED, CAT_END]
        self.assertFalse(self.cap_judge(self.lines(duplicate), 0)[0])

    def test_cap_judge_requires_each_client_on_both_sides_of_refusal(self):
        lines = self.lines([*CATS, *REFUSED_POSTAUTH, CAT_END])
        for name in ("before_refusal", "after_refusal"):
            for reports in ((True, False, True), (True, True)):
                with self.subTest(name=name, reports=reports):
                    self.assertFalse(self.cap_judge(lines, 0, **{name: reports})[0])

    def test_cap_judge_accepts_234s_post_auth_capacity_refusal(self):
        ok, detail = self.cap_judge(self.lines([*CATS, *REFUSED_POSTAUTH, CAT_END]), 0)
        self.assertTrue(ok, detail)

    def test_child_record_must_state_the_kernels_spawn_right(self):
        # #288: on a served boot spawn_right is read from the kernel; a line
        # that only states sshd's decision, or names no source, is not accepted.
        line = "SSH SESSION CHILD pid=9 spawn_right=true argv0=/bin/absd-sh fs_mode=accounted spares=[] {}control=true"
        self.assertIsNotNone(fixture.CHILD.fullmatch(line.format("spawn_source=kernel ")))
        self.assertIsNone(fixture.CHILD.fullmatch(line.format("spawn_source=decided ")))
        self.assertIsNone(fixture.CHILD.fullmatch(line.format("")))

    def test_cap_judge_refuses_departures_of_the_post_auth_form(self):
        ran = ("stdout", "SSH SESSION CHILD pid=12 spawn_right=false argv0=/bin/cat fs_slot=10 spares=[] "
                         "spawn_source=kernel control=false\nsshd: conn 8: exec \"echo fourth\"\n")
        for name, events in (
                ("the over-limit connection runs a command", [*CATS, *REFUSED_POSTAUTH, ran, CAT_END]),
                ("both forms for one arrival", [*CATS, REFUSED, *REFUSED_POSTAUTH, CAT_END]),
                ("a held session's own refusal", [*CATS, ("stderr", "sshd: conn 6: capacity refusal class=Ordinary\n"),
                                                  CAT_END]),
                ("a valid fourth refusal plus a held session's refusal",
                 [*CATS, ("stderr", "sshd: conn 6: capacity refusal class=Ordinary\n"), *REFUSED_POSTAUTH, CAT_END]),
                ("another class", [*CATS, ("stderr", "sshd: conn 8: capacity refusal class=Management\n"), CAT_END]),
                ("sshd restarted", [*CATS, *REFUSED_POSTAUTH, ("lifecycle", "started"), CAT_END]),
                ("sshd listening again", [*CATS, *REFUSED_POSTAUTH,
                                          ("stdout", "SSH LISTENING port=22 authorized_keys=1 preauth_per_source=2\n"),
                                          CAT_END]),
                ("stderr refusal after a stderr end", [*CATS, ("stderr", CAT_END[1]), *REFUSED_POSTAUTH]),
                ("no refusal at all: the fourth succeeds", [*CATS, ran, CAT_END])):
            with self.subTest(name):
                self.assertFalse(self.cap_judge(self.lines(events), 0)[0])

    def test_cap_client_contract_follows_the_refusal_form(self):
        text = fixture.CAPACITY_TEXT
        self.assertEqual(text, b"sshd: ordinary session capacity is full (3); end a session, or use a management key "
                               b"for recovery\n")
        pre = self.cap_judge(self.lines([*CATS, REFUSED, CAT_END]), 0)
        post = self.cap_judge(self.lines([*CATS, *REFUSED_POSTAUTH, CAT_END]), 0)
        self.assertTrue(pre[1].startswith("form=pre ") and post[1].startswith("form=post "), (pre, post))
        form = lambda judged: judged[1].split(" ", 1)[0].split("=", 1)[1]
        self.assertTrue(fixture.cap_client_ok(255, b"", b"", form(pre)))
        self.assertTrue(fixture.cap_client_ok(126, b"", text, form(post)))
        for name, rc, out, err, judged in (
                ("rc 126 with a pre-auth record", 126, b"", text, pre),
                ("rc 255 with a post-auth record", 255, b"", b"", post),
                ("wrong stderr text", 126, b"", text.replace(b"(3)", b"(4)"), post),
                ("refusal text without its newline", 126, b"", text.rstrip(b"\n"), post),
                ("non-empty stdout, pre-auth", 255, b"fourth\n", b"", pre),
                ("non-empty stdout, post-auth", 126, b"fourth\n", text, post),
                ("the fourth succeeded", 0, b"fourth\n", b"", post),
                ("no refusal form", 255, b"", b"", (False, "form=none cats=[]"))):
            with self.subTest(name):
                self.assertFalse(fixture.cap_client_ok(rc, out, err, form(judged)))

    def test_cap_judge_refuses_each_departure(self):
        for name, events, after in (
                ("no refusal", [*CATS, CAT_END], 0),
                ("two refusals", [*CATS, REFUSED, REFUSED, CAT_END], 0),
                ("another limit", [*CATS, (REFUSED[0], REFUSED[1].replace("limit=3", "limit=4")), CAT_END], 0),
                ("only two held", [*CATS[:2], REFUSED, CAT_END], 0),
                ("stdout end before last stdout start", [*CATS[:2], CAT_END, CATS[2], REFUSED], 0),
                ("none ended yet", [*CATS, REFUSED], 0),
                ("records before the window", [*CATS, REFUSED, CAT_END], 10_000)):
            with self.subTest(name):
                self.assertFalse(self.cap_judge(self.lines(events), after)[0])

    def test_upload_and_pipeline_judges_accept_the_contract(self):
        lines = self.lines(UPLOAD)
        self.assertTrue(fixture.upload_judge(lines, 0)[0], fixture.upload_judge(lines, 0)[1])
        self.assertTrue(fixture.pipeline_judge(lines, 0)[0])

    def test_upload_judge_refuses_each_departure(self):
        end, rest = UPLOAD[1][1].split("\n", 1)
        for name, change in (
                ("forced end", lambda e: [e[0], ("stdout", e[1][1].replace("forced=false", "forced=true")), e[2]]),
                ("End not sent", lambda e: [e[0], ("stdout", e[1][1].replace("sent=1", "sent=0")), e[2]]),
                ("not exited", lambda e: [e[0], ("stdout", e[1][1].replace("exited=true", "exited=false")), e[2]]),
                ("another pid ended", lambda e: [e[0], ("stdout", e[1][1].replace("pid=30", "pid=29")), e[2]]),
                ("slots not released", lambda e: [e[0], ("stdout", end + "\n"), e[2]]),
                ("released before the end", lambda e: [e[0], ("stdout", rest + end + "\n"), e[2]]),
                ("no spares", lambda e: [(e[0][0], e[0][1].replace("spares=[8, 9]", "spares=[]")), e[1], e[2]]),
                ("no shell", lambda e: [(e[0][0], e[0][1].replace("/bin/absd-sh", "/bin/cat")), e[1], e[2]]),
                ("no upload", lambda e: e[1:])):
            with self.subTest(name):
                self.assertFalse(fixture.upload_judge(self.lines(change(UPLOAD)), 0)[0])

    def test_pipeline_judge_reads_the_shell_record_not_the_output(self):
        for name, events in (
                ("no spares", [UPLOAD[0], UPLOAD[1], ("stdout", UPLOAD[2][1].replace("spares=[8, 9] spawn_source=kernel control=true\n"
                                                                                   "sshd: conn 21", "spares=[] spawn_source=kernel control=true\nsshd: conn 21"))]),
                ("one spare", [("stdout", UPLOAD[2][1].replace("spares=[8, 9]", "spares=[8]"))]),
                ("no pipeline", UPLOAD[:2])):
            with self.subTest(name):
                self.assertFalse(fixture.pipeline_judge(self.lines(events), 0)[0])

    def test_echo_needs_the_whole_token_back(self):
        import subprocess
        for argv, expected in ((["/bin/cat"], True), (["/bin/sh", "-c", "head -c 3"], False),
                               (["/bin/sh", "-c", "cat >/dev/null"], False)):
            with self.subTest(argv):
                p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
                self.assertEqual(fixture.echo(p, b"held 0\n", timeout=2), expected)
                p.kill()
                p.wait()
                self.assertFalse(fixture.echo(p, b"gone\n", timeout=2))
                p.stdin.close()
                p.stdout.close()

    def test_lease_audit_bridge_matches_only_its_child(self):
        lease = "APPNET LEASE v=1 lease=9 pid=30 request_sha256=" + "a" * 64 + "\n"
        child, command = UPLOAD[0][1].rsplit("sshd: conn 20: exec", 1)
        command = "sshd: conn 20: exec" + command
        child = child.rstrip("\n")
        for label, bridge, expected in (
                ("matching lease", lease, True),
                ("wrong pid", lease.replace("pid=30", "pid=29"), False),
                ("duplicate lease", lease + lease, False),
                ("malformed hash", lease.replace("a" * 64, "bad"), False),
                ("concurrent child", lease + UPLOAD[2][1].split("\n", 1)[0] + "\n", False),
                ("unrelated record", "unrelated\n", False)):
            with self.subTest(label):
                lines = self.lines([("stdout", child + "\n" + bridge + command), *UPLOAD[1:]], size=7)
                self.assertEqual(fixture.upload_judge(lines, 0)[0], expected)
        lines = self.lines([("stdout", lease + command), *UPLOAD[1:]])
        self.assertIsNone(fixture.session_child(lines, 0, "cat > /home/operator/cut"))
        lines = self.lines([UPLOAD[0], UPLOAD[0], *UPLOAD[1:]])
        self.assertIsNone(fixture.session_child(lines, 0, "cat > /home/operator/cut"))

    def test_idle_timeout_cannot_satisfy_upload_cleanup(self):
        events = [UPLOAD[0], ("stderr", "sshd: conn 20: end: idle timeout\n"), *UPLOAD[1:]]
        self.assertFalse(fixture.upload_judge(self.lines(events), 0)[0])

    def test_directory_consumer_accepts_only_explicit_optional_rotations(self):
        # Execute the actual census statements, without the later SSH checks.
        import ast
        tree = ast.parse((HERE / "operator-matrix.py").read_text())
        cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "OperatorMatrix")
        logs = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "logs")
        body = ast.Module(body=logs.body[:2], type_ignores=[])
        baseline = b"fsd fsd-recovery journal-health journal/ network-recovery network-status sshd"
        cases = [(baseline, 0, True), (baseline + b" sshd.0", 0, True),
                 (baseline + b" fsd.0 sshd.0", 0, False),
                 (baseline + b" unknown", 0, False), (baseline + b" sshd.1", 0, False),
                 (baseline + b" sshd", 0, False), (baseline, 1, False)]
        cases += [(b" ".join(x for x in baseline.split() if x != missing), 0, False)
                  for missing in baseline.split()]
        for listing, rc, expected in cases:
            consumer = mock.Mock()
            consumer.ssh.return_value = (rc, listing, b"")
            exec(compile(body, "actual-directory-consumer", "exec"), vars(fixture), {"self": consumer})
            self.assertEqual(consumer.check.call_args.args[1], expected, (listing, rc))

    def test_upload_disconnect_requires_observed_live_start(self):
        self.assertTrue(hasattr(fixture.OperatorMatrix, "disconnect_upload"), "missing bounded live-start transition")
        consumer = fixture.OperatorMatrix.__new__(fixture.OperatorMatrix)
        upload = mock.Mock()
        for observed, polled in ((False, None), (True, 0)):
            upload.reset_mock()
            upload.poll.return_value = polled
            consumer.await_sshd = mock.Mock(return_value=(observed, "detail"))
            with self.assertRaises(fixture.sm.Failed), mock.patch.object(fixture.time, "sleep"):
                consumer.disconnect_upload(upload, 10)
            upload.kill.assert_not_called()
            self.assertLess(consumer.await_sshd.call_args.kwargs["timeout"], 45)
        upload.poll.return_value = None
        consumer.await_sshd = mock.Mock(return_value=(True, ""))
        with mock.patch.object(fixture.time, "sleep"):
            consumer.disconnect_upload(upload, 10)
        upload.kill.assert_called_once()
        upload.reset_mock()
        upload.poll.side_effect = [None, 0]
        with self.assertRaises(fixture.sm.Failed), mock.patch.object(fixture.time, "sleep"):
            consumer.disconnect_upload(upload, 10)
        upload.kill.assert_not_called()

    def test_start_poll_bounds_each_journal_acquisition(self):
        consumer = fixture.OperatorMatrix.__new__(fixture.OperatorMatrix)
        consumer.sshd_journal = mock.Mock(return_value=(([], 0), ""))
        with mock.patch.object(fixture.time, "monotonic", side_effect=[0, 1, 16]):
            self.assertFalse(consumer.await_sshd(lambda lines, after: (False, ""), 0, timeout=15)[0])
        self.assertEqual(consumer.sshd_journal.call_args.kwargs["timeout"], 14)

    def test_var_log_is_exact(self):
        self.assertEqual(fixture.VAR_LOG, [b"fsd", b"fsd-recovery", b"journal-health", b"journal/",
                                           b"network-recovery", b"network-status", b"sshd"])


class ManagedReconfiguration(unittest.TestCase):
    """reconfigure_expectation/reconfigured/manifest_delta against the
    product's own offline plan (config_generation.offline_plan) and
    MANIFEST rewrite (operator_image.manifest_replaced); no QEMU."""

    BASE = {"/etc/network.conf": b"address 10.0.2.20\n", "/etc/sshd.conf": b"port 2200\n",
            "/ssh/authorized_keys": b"ssh-ed25519 AAAA op\n", "/etc/hostname": b"absd\n"}

    def prior(self):
        cg, rr = fixture.cg, fixture.release_record
        tree = {rr.SELECTED: rr.selected_bytes("dev", True), "/home/operator/x": b"x", **self.BASE}
        # The four required components. An optional one (net-access.conf) is
        # in a generation only where a case below puts it there.
        tree.update({cg.generation_path(1, i): self.BASE[path] for i, path in enumerate(cg.PATHS) if path in self.BASE})
        tree[cg.SELECTOR] = cg.State(2, 1, 0, 0, 2).encode()
        return tree

    def manifest(self, tree, built=False):
        """MANIFEST naming `tree`; `built`: as build-operator-image.sh wrote it,
        before the first boot created the configuration generation."""
        names = {p: d for p, d in tree.items() if not (built and p.startswith(fixture.cg.ROOT + "/"))}
        return "platform p\nkernel k\n" + "".join(f"file {fixture.sha(d)} {p}\n" for p, d in sorted(names.items()))

    def product(self, prior, name, content, built=False):
        """The image and MANIFEST the real --reconfigure leaves."""
        files = fixture.cg.offline_plan(prior, [(f"/etc/{name}", content)])
        found = dict(prior)
        found.update(dict(files))
        with tempfile.TemporaryDirectory() as directory:
            out = pathlib.Path(directory)
            (out / "MANIFEST").write_text(self.manifest(prior, built))
            return found, fixture.oi.manifest_replaced(out, files)

    def test_the_product_contract_is_accepted(self):
        for name, built in (("sshd.conf", True), ("network.conf", True), ("sshd.conf", False)):
            with self.subTest(name=name, built=built):
                prior, content = self.prior(), b"# typo\nPort 2200\n"
                before = self.manifest(prior, built)
                selector, staged, added, removed = fixture.reconfigure_expectation(prior, before, name, content)
                found, listed = self.product(prior, name, content, built)
                self.assertEqual((len(added), len(removed)), (5, 0 if built else 1))
                self.assertEqual(fixture.reconfigure_lines(prior, name), 5)
                self.assertTrue(fixture.reconfigured(prior, found, name, content, selector, staged))
                self.assertTrue(fixture.manifest_delta(before, listed, added, removed))
                self.assertEqual(staged[fixture.cg.generation_path(2, fixture.cg.PATHS.index(f"/etc/{name}"))],
                                 content)

    POLICY = b"absd-net-access/1\nresolver 10.0.2.3\nallow any 80 443 for remote\n"

    def test_a_stored_net_access_policy_rides_into_the_new_generation(self):
        # A machine installed with the component: generation 1 holds the
        # policy, so a change to another file carries it into generation 2
        # and MANIFEST gains six lines, not five.
        cg = fixture.cg
        prior, name, content = self.prior(), "sshd.conf", b"port 2201\n"
        prior[cg.generation_path(1, 4)] = self.POLICY
        for built in (True, False):
            with self.subTest(built=built):
                before = self.manifest(prior, built)
                selector, staged, added, removed = fixture.reconfigure_expectation(prior, before, name, content)
                found, listed = self.product(prior, name, content, built)
                self.assertEqual(staged[cg.generation_path(2, 4)], self.POLICY)
                self.assertEqual((len(added), fixture.reconfigure_lines(prior, name)), (6, 6))
                self.assertTrue(fixture.reconfigured(prior, found, name, content, selector, staged))
                self.assertTrue(fixture.manifest_delta(before, listed, added, removed))
                # The policy dropped from the new generation, or its line from MANIFEST, is refused.
                dropped = {path: data for path, data in found.items() if path != cg.generation_path(2, 4)}
                self.assertFalse(fixture.reconfigured(prior, dropped, name, content, selector, staged))
                short = "\n".join(l for l in listed.splitlines() if "/g0000000000000002/net-access.conf" not in l) + "\n"
                self.assertFalse(fixture.manifest_delta(before, short, added, removed))

    def test_a_legacy_policy_file_is_not_taken_into_a_generation_by_another_change(self):
        # An installation older than the component, on its own /etc/net-access.conf:
        # the four-file generation stays four files, and the file stays where it is.
        cg = fixture.cg
        prior, name, content = self.prior(), "sshd.conf", b"port 2201\n"
        prior["/etc/net-access.conf"] = self.POLICY
        before = self.manifest(prior)
        selector, staged, added, removed = fixture.reconfigure_expectation(prior, before, name, content)
        found, listed = self.product(prior, name, content)
        self.assertNotIn(cg.generation_path(2, 4), staged)
        self.assertNotIn(cg.generation_path(2, 4), found)
        self.assertEqual((len(added), fixture.reconfigure_lines(prior, name)), (5, 5))
        self.assertEqual(found["/etc/net-access.conf"], self.POLICY)
        self.assertTrue(fixture.reconfigured(prior, found, name, content, selector, staged))
        self.assertTrue(fixture.manifest_delta(before, listed, added, removed))
        # Replacing the policy itself is what stores one: a fifth file, six lines.
        selector, staged, added, removed = fixture.reconfigure_expectation(prior, before, "net-access.conf", b"absd-net-access/1\n")
        found, listed = self.product(prior, "net-access.conf", b"absd-net-access/1\n")
        self.assertEqual(staged[cg.generation_path(2, 4)], b"absd-net-access/1\n")
        self.assertEqual((len(added), fixture.reconfigure_lines(prior, "net-access.conf")), (6, 6))
        self.assertTrue(fixture.reconfigured(prior, found, "net-access.conf", b"absd-net-access/1\n", selector, staged))
        self.assertTrue(fixture.manifest_delta(before, listed, added, removed))

    def test_departures_are_refused(self):
        name, content = "sshd.conf", b"port 2201\n"
        prior = self.prior()
        before = self.manifest(prior)
        selector, staged, added, removed = fixture.reconfigure_expectation(prior, before, name, content)
        found, listed = self.product(prior, name, content)
        raw = dict(prior, **{"/etc/sshd.conf": content})  # the old layout: raw /etc written
        old_line = f"file {fixture.sha(content)} /etc/sshd.conf"
        for label, image in (("raw /etc written", dict(found, **{"/etc/sshd.conf": content})),
                             ("old layout only", raw),
                             ("selector not advanced", dict(found, **{fixture.cg.SELECTOR: prior[fixture.cg.SELECTOR]})),
                             ("another generation file", dict(found, **{sorted(staged)[0]: b"other\n"}))):
            with self.subTest(label):
                self.assertFalse(fixture.reconfigured(prior, image, name, content, selector, staged))
        old_manifest = before.replace(f"file {fixture.sha(prior['/etc/sshd.conf'])} /etc/sshd.conf", old_line)
        for label, text in (("old single-line delta", old_manifest),
                            ("a line missing", "\n".join(listed.splitlines()[:-1]) + "\n"),
                            ("an extra line", listed + "file " + "0" * 64 + " /extra\n"),
                            ("selector line kept", listed + f"{sorted(removed)[0]}\n")):
            with self.subTest(label):
                self.assertFalse(fixture.manifest_delta(before, text, added, removed))
        built = self.manifest(prior, True)
        _, _, added, removed = fixture.reconfigure_expectation(prior, built, name, content)
        listed = self.product(prior, name, content, True)[1]
        for label, text in (("built: a generation line missing", "\n".join(
                                l for l in listed.splitlines() if "/g0000000000000002/hostname" not in l) + "\n"),
                            ("built: a base line dropped", "\n".join(
                                l for l in listed.splitlines() if not l.endswith(" /etc/hostname")) + "\n"),
                            ("built: raw /etc line changed", listed.replace(
                                f"{fixture.sha(prior['/etc/sshd.conf'])} /etc/sshd.conf", f"{fixture.sha(content)} /etc/sshd.conf"))):
            with self.subTest(label):
                self.assertFalse(fixture.manifest_delta(built, text, added, removed))


if __name__ == "__main__":
    unittest.main()
