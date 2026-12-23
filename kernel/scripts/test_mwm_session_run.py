import hashlib
import importlib.util
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mwm_session_run", ROOT / "scripts/mwm-session-run.py")
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


def replay_session(chunks):
    class Serial:
        def __init__(self):
            self.chunks = iter(chunks)

        def settimeout(self, _timeout):
            pass

        def recv(self, _count):
            return next(self.chunks, b"")

    return runner.Session(Serial(), None, runner.time.monotonic() + 1)


def abi_names():
    source = (ROOT / "abi/src/program.rs").read_text()
    declaration = re.search(r"pub const NAMES: \[&str; (\d+)\] = \[", source)
    count = int(declaration.group(1))
    body = source[declaration.start():]
    body = body[:body.index("];")]
    names = re.findall(r'"([a-z0-9-]+)"', body)
    assert len(names) == count
    return [name.encode() for name in names]


def synthetic_kernel(slots, name_first=True, vaddr=0x200000):
    """An x86-64 ET_EXEC whose one PT_LOAD holds a (name, image) catalog."""
    segment = bytearray()

    def put(data):
        segment.extend(b"\0" * (-len(segment) % 8))
        at = vaddr + len(segment)
        segment.extend(data)
        return at

    fat = []
    for name, image in slots:
        fat.append(((put(name), len(name)), (put(image), len(image)) if image else (1, 0)))
    segment.extend(b"\0" * (-len(segment) % 8))
    for name, image in fat:
        first, second = (name, image) if name_first else (image, name)
        segment.extend(struct.pack("<QQQQ", *first, *second))
    header = bytearray(b"\x7fELF\x02\x01\x01" + b"\0" * 9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, vaddr, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    header += struct.pack("<IIQQQQQQ", 1, 5, 0x1000, vaddr, vaddr, len(segment), len(segment), 0x1000)
    return bytes(header.ljust(0x1000, b"\0") + segment)


def synthetic_iso(*kernels):
    image = bytearray(b"\0" * 2048 * 4)
    for kernel in kernels:
        image.extend(kernel)
        image.extend(b"\0" * (-len(image) % 2048))
    return bytes(image)


def session_slots(**replace):
    image = b"\x7fELF\x02" + b"\0" * 11
    slots = [(name, image) for name in abi_names()]
    for slot, value in replace.items():
        slots[int(slot[1:])] = value
    return slots


class SessionObserverTests(unittest.TestCase):
    def test_distress_is_never_a_pass(self):
        for marker in (
            b"ABSD PANIC: injected\n",
            b"KERNEL FAULT vector=14\n",
            b"MWM SESSION CLIENT FAILED\n",
            b"MWM SESSION RETIRE FAILED session=29 error=-5\n",
            b"MWM INPUT REFUSED pid=2 code=-5\n",
            b"MWM SESSION LEDGER client=0 balanced=false\n",
        ):
            with self.subTest(marker=marker), self.assertRaises(runner.OracleError):
                runner.check_serial(marker)
        runner.check_serial(b"MWM SESSION JOB session=17 job=2 event=outcome outcome=Faulted { vector: 6, address: 0, error: 0 }\n")

    def test_worker_output_distress_is_never_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = pathlib.Path(tmp)
            (output / "qemu.log").write_bytes(b"QEMU worker\nABSD PANIC: injected\n")
            with self.assertRaisesRegex(runner.OracleError, "distress marker"):
                runner.check_run_output(output, b"MWM SESSION READY\n")

    def test_job_frame_wait_starts_after_the_outcome(self):
        before = (
            b"MWM SESSION FRAME session=17 sequence=1 hash=101 tick=1\n"
            b"MWM SESSION LEDGER client=0 last=Some(1)\n"
            b"MWM SESSION FRAME session=17 sequence=2 hash=102 tick=2\n"
            b"MWM SESSION LEDGER client=0 last=Some(2)\n"
            b"MWM SESSION JOB session=17 job=1 event=outcome outcome=Exited(0)\n"
        )
        after = (
            b"MWM SESSION FRAME session=17 sequence=3 hash=103 tick=3\n"
            b"MWM SESSION LEDGER client=0 last=Some(3)\n"
        )

        class Serial:
            def __init__(self):
                self.chunks = iter((before, after))

            def settimeout(self, _timeout):
                pass

            def recv(self, _count):
                return next(self.chunks, b"")

        session = runner.Session(Serial(), None, runner.time.monotonic() + 1)
        outcome = session.wait(b"event=outcome outcome=Exited(0)")
        marker = session.wait_advance(17, 2, outcome)
        self.assertEqual(marker.sequence, 3)
        self.assertEqual(marker.hash, 103)

    def test_hello_output_expectation_matches_real_program(self):
        source = (ROOT / "user/src/bin/hello_b.rs").read_text()
        literal = re.search(r'console\.write_str\("([^"]+)"\)', source).group(1)
        expected = bytes(literal, "utf-8").decode("unicode_escape")
        self.assertEqual(runner.HELLO_OUTPUT.decode(), expected.removesuffix("\n"))

    def test_job_frame_wait_skips_inflight_outcome_frame(self):
        before = (
            b"MWM SESSION FRAME session=17 sequence=2 hash=102 tick=2\n"
            b"MWM SESSION LEDGER client=0 last=Some(2)\n"
            b"MWM SESSION JOB session=17 job=1 event=outcome outcome=Exited(0)\n"
        )
        inflight = (
            b"MWM SESSION FRAME session=17 sequence=3 hash=103 tick=3\n"
            b"MWM SESSION LEDGER client=0 last=Some(3)\n"
        )
        rendered = (
            b"MWM SESSION FRAME session=17 sequence=4 hash=104 tick=4\n"
            b"MWM SESSION LEDGER client=0 last=Some(4)\n"
        )

        class Serial:
            def __init__(self):
                self.chunks = iter((before, inflight, rendered))

            def settimeout(self, _timeout):
                pass

            def recv(self, _count):
                return next(self.chunks, b"")

        session = runner.Session(Serial(), None, runner.time.monotonic() + 1)
        outcome = session.wait(b"event=outcome outcome=Exited(0)")
        marker = session.wait_outcome_frame(17, 2, outcome)
        self.assertEqual(marker.sequence, 4)
        self.assertEqual(marker.hash, 104)

    def test_native04_replay_refuses_the_inflight_outcome_frame(self):
        data = (ROOT / "tests/fixtures/mwm-session/native-04.serial.log").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "b13b9dadb6f6332bc0ed1cc565054e028023bfb11f616437023c48df7566c02a")
        session = replay_session((data,))
        outcome = session.wait(b"event=outcome outcome=Exited(0)")
        with self.assertRaisesRegex(runner.OracleError, "serial ended before outcome frame"):
            session.wait_outcome_frame(17, 2, outcome)

    def test_native05_replay_binds_job_and_operator_event_frames(self):
        data = (ROOT / "tests/fixtures/mwm-session/native-05.serial.log").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "0638dd1ee43c06fe09dc20745722c268d24cb05b050f4b157c21fa1f30ca0e9f")
        frame4 = data.index(b"MWM SESSION FRAME session=17 sequence=4 ")
        session = replay_session((data[:frame4], data[frame4:]))
        outcome = session.wait(b"event=outcome outcome=Exited(0)")
        hello = session.wait_outcome_frame(17, 2, outcome)
        self.assertEqual((hello.sequence, hello.hash), (4, 2450313845068698261))

        focus = data.index(b"MWM SESSION FRAME session=29 sequence=9 ")
        operator_record = b"MWM SESSION OPERATOR sequence=10 redraw=1 epoch=2\n"
        before_ledger = data.index(operator_record) + len(operator_record)
        session = replay_session((data[:focus], data[focus:before_ledger], data[before_ledger:]))
        required = session.wait_operator(1, focus)
        stale = session.wait_advance(29, 2, focus)
        self.assertEqual((required, stale.sequence), (10, 9))
        focused = session.wait_operator_frame(1, focus)
        self.assertGreaterEqual(focused.sequence, required)
        self.assertEqual((focused.sequence, focused.hash), (10, 7669334842644092917))

    def test_native06_replay_binds_the_frame_drawn_after_operator_input(self):
        data = (ROOT / "tests/fixtures/mwm-session/native-06.serial.log").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "6b466248bd91e81b76836cb3467b7797ddda1335462fa15ff96a03c851a965e4")
        mark = data.index(b"MWM SESSION FRAME session=29 sequence=6 ")
        # As recorded, frame 10 claimed redraw=1 although its pixels were drawn
        # before input records 19-22; the observer trusted it and chose frame 10.
        ledger10 = b"presented=10 failed=0 unknown=0 discarded=0 revoked=0 refused_revoked=0 queued=0 balanced=true end=None last=Some(10)\n"
        self.assertEqual(data.count(ledger10), 1)
        cut = data.index(ledger10) + len(ledger10)
        recorded = replay_session((data[:cut], data[cut:])).wait_operator_frame(1, mark)
        self.assertEqual((recorded.sequence, recorded.hash), (10, 4142834220254231157))

        # Draw-time records: frame 10 states what it was drawn from, so the
        # first redraw-1 record names frame 11.
        frame10 = b"MWM SESSION FRAME session=29 sequence=10 hash=4142834220254231157 tick=5192\n"
        operator10 = b"MWM SESSION OPERATOR sequence=10 redraw=1 epoch=2\n"
        self.assertEqual(data.count(frame10), 1)
        self.assertEqual(data.count(operator10), 1)
        fixed = data.replace(
            frame10, b"MWM SESSION FRAME session=29 sequence=10 hash=4142834220254231157 tick=4875\n"
        ).replace(operator10, b"MWM SESSION OPERATOR sequence=10 redraw=0 epoch=1\n")
        self.assertTrue(fixed.endswith(b"last=So"))
        cut = fixed.index(ledger10) + len(ledger10)
        with self.assertRaisesRegex(runner.OracleError, "serial ended before presented frame"):
            replay_session((fixed[:cut], fixed[cut:])).wait_operator_frame(1, mark)
        session = replay_session((fixed[:cut], fixed[cut:], b"me(11)\n"))
        focused = session.wait_operator_frame(1, mark)
        self.assertEqual((focused.sequence, focused.hash), (11, 17777714207474237061))

    def test_retire_capture_waits_for_a_frame_after_the_retire_record(self):
        before = (
            b"MWM SESSION FRAME session=29 sequence=7 hash=107 tick=1\n"
            b"MWM SESSION LEDGER client=1 last=Some(7)\n"
            b"MWM SESSION RETIRE session=17 closed=true killed=false outcome=Ok(Faulted)\n"
        )
        after = (
            b"MWM SESSION FRAME session=29 sequence=8 hash=108 tick=2\n"
            b"MWM SESSION LEDGER client=1 last=Some(8)\n"
        )
        session = replay_session((before, after))
        retire = session.wait(b"MWM SESSION RETIRE session=17 closed=true")
        marker = session.wait_next_frame(29, retire)
        self.assertEqual((marker.sequence, marker.hash), (8, 108))

    def test_surface_hash_requires_actual_presentation(self):
        frame = runner.FrameMarker(session=17, sequence=4, hash=0x1234)
        self.assertFalse(runner.is_presented(frame, b"MWM SESSION FRAME session=17 sequence=4 hash=4660\n"))
        self.assertFalse(runner.is_presented(frame, b"MWM SESSION LEDGER client=1 last=Some(4)\n"))
        self.assertTrue(runner.is_presented(frame, b"MWM SESSION FRAME session=17 sequence=4 hash=4660 tick=9\nMWM SESSION LEDGER client=0 last=Some(4)\n"))

    def test_rgb332_surface_hash_is_independent(self):
        colors = bytes([0x00, 0xE0, 0x1C, 0x03])
        pixels = b"".join(runner.rgb332(color) for color in colors)
        ppm = runner.ppm(4, 1, pixels)
        self.assertEqual(runner.surface_hash(ppm, 0, 0, 4, 1), runner.fnv(colors))

    def test_font_cells_are_checked_not_merely_present(self):
        glyphs = runner.font.glyphs()
        foreground = runner.rgb332(0xE0)
        background = runner.rgb332(0x10)
        pixels = bytearray(background * (8 * 13))
        for y, bits in enumerate(glyphs[ord("A")]):
            for x in range(8):
                if bits & (0x80 >> x):
                    pixels[(y * 8 + x) * 3:(y * 8 + x + 1) * 3] = foreground
        image = runner.ppm(8, 13, bytes(pixels))
        runner.assert_cell(image, 0, 0, ord("A"), 0xE0, 0x10)
        with self.assertRaises(runner.OracleError):
            runner.assert_cell(image, 0, 0, ord("B"), 0xE0, 0x10)

    def test_sendkey_covers_every_workflow_character_in_order(self):
        class Monitor:
            def __init__(self):
                self.commands = []

            def command(self, command):
                self.commands.append(command)

        monitor = Monitor()
        for text in ("hello-b\n", "fault\n", "crash-window\n", "x"):
            runner.send_text(monitor, text)
        expected = []
        for char in "hello-b\nfault\ncrash-window\nx":
            expected.append("sendkey " + {"-": "minus", "\n": "ret"}.get(char, char))
        self.assertEqual(monitor.commands, expected)
        with self.assertRaises(runner.OracleError):
            runner.send_text(monitor, "A")

    def test_retired_title_must_be_background(self):
        image = runner.ppm(1024, 768, runner.BACKGROUND * (1024 * 768))
        runner.assert_title_background(image, 0)
        pixels = bytearray(runner.BACKGROUND * (1024 * 768))
        at = (runner.TITLE_Y * 1024 + runner.CLIENT_X[0]) * 3
        pixels[at:at + 3] = b"\xff\x00\x00"
        stale = runner.ppm(1024, 768, bytes(pixels))
        with self.assertRaises(runner.OracleError):
            runner.assert_title_background(stale, 0)

    def test_session_drain_consumes_all_pending_bytes(self):
        import socket as socket_module

        class Serial:
            def __init__(self):
                self.calls = 0

            def settimeout(self, _timeout):
                pass

            def recv(self, _count):
                self.calls += 1
                if self.calls == 1:
                    return b"pending"
                raise socket_module.timeout()

        serial = Serial()
        session = runner.Session(serial, None, runner.time.monotonic() + 1)
        session.drain()
        self.assertEqual(session.log, b"pending")
        self.assertEqual(serial.calls, 2)

    def test_live_drain_reports_clean_eof_as_lost_channel(self):
        class Serial:
            def settimeout(self, _timeout):
                pass

            def recv(self, _count):
                return b""

        session = runner.Session(Serial(), None, runner.time.monotonic() + 1)
        with self.assertRaisesRegex(runner.OracleError, "serial ended"):
            session.drain()

    def test_post_qemu_drain_accepts_clean_eof_without_live_deadline(self):
        class Serial:
            def __init__(self):
                self.calls = 0

            def settimeout(self, _timeout):
                pass

            def recv(self, _count):
                self.calls += 1
                return b"pending" if self.calls == 1 else b""

        serial = Serial()
        session = runner.Session(serial, None, runner.time.monotonic() - 1)
        try:
            session.drain(final=True)
        except runner.OracleError as error:
            self.fail(f"clean post-QEMU EOF failed the drain: {error}")
        self.assertEqual(session.log, b"pending")
        self.assertEqual(serial.calls, 2)
        for wait in (
            lambda: session.wait(b"missing"),
            lambda: session.wait_advance(17, 1),
            lambda: session.wait_outcome_frame(17, 1, 0),
            lambda: session.wait_operator(1),
        ):
            with self.subTest(wait=wait), self.assertRaisesRegex(runner.OracleError, "serial ended"):
                wait()
        self.assertEqual(serial.calls, 2)

    def test_qemu_accel_is_selectable_and_kvm_by_default(self):
        for accel, expected in ((None, "kvm"), ("kvm", "kvm"), ("tcg", "tcg")):
            with self.subTest(accel=accel):
                arguments = {} if accel is None else {"accel": accel}
                command = runner.qemu_command(
                    pathlib.Path("session.iso"),
                    pathlib.Path("output"),
                    "qemu-system-x86_64",
                    **arguments,
                )
                self.assertEqual(command[command.index("-accel") + 1], expected)

    def test_qemu_exit_before_teardown_is_a_lost_run(self):
        class Process:
            def __init__(self):
                self.returncode = 3
                self.terminate_calls = 0

            def poll(self):
                return self.returncode

            def terminate(self):
                self.terminate_calls += 1
                self.returncode = -15

            def wait(self, timeout):
                return self.returncode

            def kill(self):
                self.returncode = -9

        process = Process()
        with self.assertRaisesRegex(runner.OracleError, "QEMU exited before teardown: 3"):
            runner.stop_qemu(process)
        self.assertEqual(process.terminate_calls, 0)

    def test_capture_stops_dumps_fresh_and_continues(self):
        class Monitor:
            def __init__(self, image):
                self.image = image
                self.commands = []

            def command(self, command):
                self.commands.append(command)
                if command.startswith("screendump "):
                    path = pathlib.Path(command.split(" ", 1)[1])
                    path.write_bytes(self.image)

        image = runner.ppm(1, 1, runner.rgb332(0x10))
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "capture.ppm"
            monitor = Monitor(image)
            runner.capture(monitor, path)
            self.assertEqual(monitor.commands, ["stop", f"screendump {path}", "cont"])
            with self.assertRaises(runner.OracleError):
                runner.capture(monitor, path)

            other = pathlib.Path(tmp) / "with-drain.ppm"
            events = monitor.commands
            runner.capture(monitor, other, lambda: events.append("drain"))
            self.assertEqual(events[-4:], ["stop", "drain", f"screendump {other}", "cont"])

    def test_terminal_spawns_match_the_terminal_parser_and_abi(self):
        source = (ROOT / "user/src/mwm_terminal.rs").read_text()
        body = source[source.index("pub fn parse_command"):]
        body = body[:body.index("\n}\n")]
        arms = re.split(r'\n\s*(?=b"[a-z0-9-]+" if|_ =>)', body)
        abi = (ROOT / "abi/src/program.rs").read_text()
        names = abi_names()
        spawns = {}
        for arm in arms:
            command = re.match(r'b"([a-z0-9-]+)" if', arm)
            programs = set(re.findall(r"spawn\(program::([A-Z0-9_]+)", arm))
            if command and programs:
                self.assertEqual(len(programs), 1, arm)
                constant = programs.pop()
                slot = int(re.search(rf"pub const {constant}: u64 = (\d+);", abi).group(1))
                spawns[command.group(1)] = (slot, names[slot])
        self.assertEqual(spawns, runner.TERMINAL_SPAWNS)
        self.assertEqual(names[30], runner.SESSION_PROGRAMS[30])
        self.assertEqual(runner.CATALOG_SLOTS, len(names))

    @staticmethod
    def typed_lines(source):
        """Every terminal command line run_session types, or an error."""
        import ast
        tree = ast.parse(source)
        run = next(node for node in ast.walk(tree)
                   if isinstance(node, ast.FunctionDef) and node.name == "run_session")
        lines = []
        for node in ast.walk(run):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "send_text"):
                continue
            text = node.args[1]
            if isinstance(text, ast.Call) and getattr(text.func, "id", None) == "typed_command":
                lines.append(text.args[0].value)
            elif isinstance(text, ast.Constant) and "\n" not in text.value and " " not in text.value:
                continue  # operator keys, never a terminal command line
            else:
                raise AssertionError(f"untracked typed text: {ast.unparse(text)}")
        return lines

    def test_precheck_covers_every_program_the_scenario_spawns(self):
        source = (ROOT / "scripts/mwm-session-run.py").read_text()
        lines = self.typed_lines(source)
        self.assertEqual(tuple(lines), runner.SCENARIO_COMMANDS)
        needed = runner.scenario_programs(lines)
        self.assertEqual(needed, runner.SCENARIO_PROGRAMS)
        self.assertEqual(set(needed.values()), {b"hello-b", b"fault", b"external-workload"})
        # A new spawn typed outside the manifest is refused...
        with self.assertRaisesRegex(AssertionError, "untracked typed text"):
            self.typed_lines(source.replace('typed_command("fault")', '"exit7\\n"'))
        # ...and one added through it is pre-checked automatically.
        self.assertEqual(runner.scenario_programs(lines + ["exit7"])[3], b"exit7")
        self.assertEqual(runner.scenario_programs(lines + ["sleeper 5"])[16], b"sleeper")
        with self.assertRaisesRegex(runner.OracleError, "not in SCENARIO_COMMANDS"):
            runner.typed_command("exit7")

    def test_catalog_check_accepts_embedded_scenario_programs(self):
        for name_first in (True, False):
            catalog = runner.check_catalog(synthetic_iso(synthetic_kernel(session_slots(), name_first)))
            self.assertEqual([name for name, _ in catalog], abi_names())

    def test_catalog_check_refuses_reserved_fault_before_boot(self):
        iso = synthetic_iso(synthetic_kernel(session_slots(s4=(b"reserved", b""))))
        with self.assertRaisesRegex(runner.OracleError, "slot 4 is 'reserved' with 0 image bytes"):
            runner.check_catalog(iso)

    def test_catalog_check_refuses_empty_or_shifted_slots(self):
        image = b"\x7fELF\x02" + b"\0" * 11
        for slots in (
            session_slots(s2=(b"hello-b", b"")),
            session_slots(s30=(b"reserved", b"")),
            session_slots(s4=(b"trap", image)),
        ):
            with self.assertRaises(runner.OracleError):
                runner.check_catalog(synthetic_iso(synthetic_kernel(slots)))

    def test_catalog_check_requires_exactly_one_kernel_catalog(self):
        with self.assertRaisesRegex(runner.OracleError, "found 0"):
            runner.check_catalog(synthetic_iso())
        kernel = synthetic_kernel(session_slots())
        with self.assertRaisesRegex(runner.OracleError, "found 2"):
            runner.check_catalog(synthetic_iso(kernel, kernel))
        short = synthetic_kernel(session_slots()[:45])
        with self.assertRaisesRegex(runner.OracleError, "found 0"):
            runner.check_catalog(synthetic_iso(short))

    def test_run_refuses_a_catalog_without_fault_before_qemu(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = pathlib.Path(tmp) / "session.iso"
            iso.write_bytes(synthetic_iso(synthetic_kernel(session_slots(s4=(b"reserved", b"")))))
            output = pathlib.Path(tmp) / "out"
            with self.assertRaisesRegex(runner.OracleError, "slot 4"):
                runner.run_session(iso, output, "/nonexistent/qemu", 1, "tcg")
            self.assertFalse((output / "qemu.log").exists())
            self.assertTrue((output / "RESULT.txt").read_text().startswith("FAIL: OracleError: catalog: slot 4"))

    def test_job_start_failure_is_an_immediate_product_failure(self):
        record = b"MWM SESSION JOB session=17 job=2 event=start_failed errno=-2\n"
        session = replay_session((b"MWM SESSION READY\n" + record[:20], record[20:], b"never read\n"))
        with self.assertRaisesRegex(runner.OracleError, "product: session 17 job 2 start failed errno=-2"):
            session.wait(b"MWM SESSION JOB session=17 job=2 event=outcome outcome=Faulted")
        with self.assertRaisesRegex(runner.OracleError, "distress marker"):
            runner.check_serial(record)


# At a synthetic 1 MHz, 2,000 cycles is exactly 2 ms.
LIMIT = 2000
REPORT = ROOT / "scripts/mwm-irq-probe/timing-report.py"


class ReporterTests(unittest.TestCase):
    def test_complete_after_trace(self):
        self.check("DISPLAY IRQ PASS", status=0)

    def test_open_head_at_limit(self):
        self.check("INDETERMINATE: 2 ms bound reached for open", entry=1700)

    def test_open_tail_at_limit(self):
        self.check("INDETERMINATE: 2 ms bound reached for open", exit_=1700)

    def test_measured_open_middle_at_limit(self):
        self.check("OVERRUN: measured IRQ-off window reached 2 ms for open",
                   middle=2100, measured=LIMIT)

    def test_conservative_middle_at_limit(self):
        self.check("INDETERMINATE: 2 ms bound reached for open", middle=LIMIT)

    def test_reordered_open_timestamps(self):
        self.check("INDETERMINATE: open timestamps out of order", entry=-1)

    def test_missing_open_pulses(self):
        self.check("INDETERMINATE: open interrupt interval coverage",
                   overrides={"open-head": (0, 0), "open-middle": (0, 0), "open-tail": (0, 0)})

    def test_broken_open_middle_coverage(self):
        self.check("INDETERMINATE: open interrupt interval coverage",
                   overrides={"open-middle": (45, 100)})

    def test_missing_measured_window(self):
        self.check("INDETERMINATE: open measured IRQ-off interval coverage",
                   overrides={"open-irq-off": (47, 250)})

    def check(self, expected, *, status=1, **trace):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)
            write_trace(path, **trace)
            result = subprocess.run(
                [sys.executable, "-B", "-I", str(REPORT), str(path), "--variant", "after"],
                capture_output=True, text=True, check=False,
            )
        output = (result.stdout + result.stderr).splitlines()
        verdicts = [line for line in output if line.startswith((
            "DISPLAY IRQ ", "INDETERMINATE:", "OVERRUN:",
        ))]
        self.assertEqual((result.returncode, verdicts), (status, [expected]), "\n".join(output))
        print(f"reporter exit {result.returncode} | {verdicts[0]}", flush=True)


def write_trace(path, *, entry=1200, exit_=1200, middle=100, measured=250, overrides=None):
    rows = {"info": (1, 1), "present": (22, 20), "restore": (0, 0),
            "clear": (3, 2500), "close": (0, 0)}
    for op, count in (("open", 1), ("mask", 2), ("close", 0)):
        rows[op] = rows.get(op, (count, 4000))
        rows[f"{op}-head"] = (count, 300 if count else 0)
        rows[f"{op}-middle"] = (46 * count, middle if op == "open" else 100 if count else 0)
        rows[f"{op}-tail"] = (count, 300 if count else 0)
        rows[f"{op}-min"] = (count, 4000 if count else 0)
        rows[f"{op}-irq-off"] = (48 * count, measured if op == "open" else 250 if count else 0)
    for label, stamp in (
        ("body-start", 10000), ("first-before", 10250), ("first-after", 10300),
        ("last-before", 13700), ("last-after", 13750), ("body-end", 14000),
    ):
        rows[f"open-{label}-tsc"] = (1, stamp)
    rows.update(overrides or {})
    closed = rows | {"clear": (4, 2500), "close": (1, 4000), "close-min": (1, 4000),
                     "close-head": (1, 300), "close-middle": (46, 100), "close-tail": (1, 300),
                     "close-irq-off": (48, 250)}
    for name, binding, samples in (
        ("timing-kernel.txt", "settled 7 25", rows),
        ("timing-close.txt", "closed 7 25", closed),
    ):
        (path / name).write_text(binding + "\n" + "".join(
            f"{op} {count} {cycles}\n" for op, (count, cycles) in samples.items()
        ))

    log = ["TIMER CALIBRATION source=fixture tsc_hz=1000000",
           "MWM DISPLAY CACHE mode=write-combining",
           f"MWM IRQ OPEN TSC {10000 - entry} {14000 + exit_}",
           f"MWM IRQ CALL open {4000 + entry + exit_}",
           "MWM IRQ CALL mask 4100", "MWM IRQ CALL mask 4100"]
    for sequence, byte in enumerate(b"hello-b", 1):
        log.extend((
            f"MWM TIMING TX sequence={sequence} records=1 cycles=40"
            " prepare_cycles=10 copy_cycles=10 space_waits=0",
            f"MWM TIMING KEY sequence={sequence} byte={byte}",
            f"MWM SESSION LEDGER client=0 mode=fixture last=Some({sequence})",
        ))
    log.extend(f"MWM TIMING PRESENT width={w} height={h} cycles=40"
               for w, h in [(640, 24), (640, 16), (320, 40)] + [(640, 24)] * 19)
    log.extend(("MWM DISPLAY END turn=7 calls=25", "MWM IRQ CALL close 4100"))
    (path / "serial.log").write_text("\n".join(log) + "\n")


if __name__ == "__main__":
    unittest.main()
