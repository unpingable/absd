"""Host-only controls for appnet image and /big diagnostics."""

import errno
import importlib.util
import json
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / "appnet-wire.py"
SPEC = importlib.util.spec_from_file_location("appnet_wire", SCRIPT)
wire = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wire)


class ImageDiagnostic(unittest.TestCase):
    def test_image_failure_keeps_builder_stderr(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "id_operator.pub").write_bytes(b"fixture")
            target = Mock(work=work, out=work / "out")
            target.check.side_effect = RuntimeError("stop before readback")
            result = Mock(returncode=1, stdout="", stderr="old" + "x" * 1500 + "base link refused")
            with patch.object(wire.subprocess, "run", return_value=result), self.assertRaises(RuntimeError):
                wire.Wire.build_image(target, Mock(policy=lambda: b"fixture"))
            _, passed, detail = target.check.call_args.args
            self.assertFalse(passed)
            self.assertIn("base link refused", detail)
            self.assertNotIn("old", detail)


class BigDiagnostic(unittest.TestCase):
    def setUp(self):
        staging = tempfile.TemporaryDirectory()
        self.addCleanup(staging.cleanup)
        self.output = Path(staging.name) / "big.jsonl"
        self.fixture = wire.Fixture.__new__(wire.Fixture)
        self.fixture.accepted = {"http": 0}
        self.fixture.big_starts = []
        self.fixture.big_closes = []
        self.fixture.big_diagnostics = wire.BigDiagnostics(self.output)
        self.addCleanup(self.fixture.big_diagnostics.finish)
        self.server = self.fixture.serve_http("http")
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, small_buffer=False):
        client = socket.socket()
        self.addCleanup(client.close)
        client.settimeout(5)
        if small_buffer:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        client.connect(self.server.server_address)
        client.sendall(b"GET /big HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n")
        return client

    def rows_at(self, kind, predicate=lambda row: True):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            rows = [json.loads(line) for line in self.output.read_bytes().splitlines(keepends=True)
                    if line.endswith(b"\n")]
            if any(row["event"] == kind and predicate(row) for row in rows):
                return rows
            time.sleep(0.01)
        self.fail(f"missing {kind} event")

    def read_body(self, client):
        response = bytearray()
        while chunk := client.recv(65536):
            response.extend(chunk)
        header, body = response.split(b"\r\n\r\n", 1)
        self.assertTrue(header.startswith(b"HTTP/1.1 200 "))
        self.assertEqual(body, wire.BIG)

    def test_fin_and_unrelated_local_close_are_distinct(self):
        first, second = self.request(), self.request(small_buffer=True)
        first_peer, second_peer = list(first.getsockname()), list(second.getsockname())
        second.shutdown(socket.SHUT_WR)
        self.rows_at("peer-write-eof", lambda row: row["peer"] == second_peer)
        self.read_body(second)
        self.read_body(first)
        rows = self.rows_at("local-close", lambda row: row["peer"] == first_peer)
        rows = self.rows_at("local-close", lambda row: row["peer"] == second_peer)
        for peer, expected in ((first_peer, False), (second_peer, True)):
            trace = [row for row in rows if row["peer"] == peer]
            events = [row["event"] for row in trace]
            self.assertEqual(len({row["request"] for row in trace}), 1)
            self.assertEqual(events[0], "request")
            self.assertEqual(events[-1], "local-close")
            self.assertIn("write-complete", events)
            self.assertEqual("peer-write-eof" in events, expected)
            self.assertNotIn("write-reset", events)
            self.assertEqual("no-peer-event-before-local-close" in events, not expected)
            start, end = trace[0]["monotonic_ns"], trace[-1]["monotonic_ns"]
            self.assertTrue(all(start <= row["monotonic_ns"] <= end for row in trace))
            self.assertEqual({tuple(row["local"]) for row in trace}, {self.server.server_address})
        self.assertEqual(len({row["request"] for row in rows}), 2)
        self.assertEqual(self.fixture.big_closes, [])

    def test_exhaust_interval_selects_only_one_new_request(self):
        outside = self.request()
        self.read_body(outside)
        self.rows_at("local-close")
        interval = self.fixture.big_diagnostics.begin_exhaust()
        selected = self.request()
        selected.shutdown(socket.SHUT_WR)
        self.read_body(selected)
        self.fixture.big_diagnostics.end_exhaust(interval)
        rows = self.rows_at("exhaust-selection")
        verdict = next(row for row in rows if row["event"] == "exhaust-selection")
        self.assertEqual(verdict["status"], "unique")
        request = next(row for row in rows if row.get("request") == verdict["selected_request"]
                       and row["event"] == "request")
        self.assertEqual(request["peer"], list(selected.getsockname()))
        self.assertLessEqual(verdict["started_ns"], request["monotonic_ns"])
        self.assertLessEqual(request["monotonic_ns"], verdict["ended_ns"])
        self.rows_at("local-close", lambda row: row["peer"] == list(selected.getsockname()))
        self.fixture.big_diagnostics.finish()
        terminal = self.rows_at("diagnostic-terminal")[-1]
        self.assertEqual(terminal["status"], "complete")
        self.assertEqual(terminal["selected_request"], verdict["selected_request"])

    def test_exhaust_interval_refuses_zero_or_two_new_requests(self):
        trace = self.fixture.big_diagnostics
        empty = trace.begin_exhaust()
        trace.end_exhaust(empty)
        ambiguous = trace.begin_exhaust()
        for _ in range(2):
            client = self.request()
            self.read_body(client)
        trace.end_exhaust(ambiguous)
        rows = self.rows_at("exhaust-selection", lambda row: len(row["eligible_requests"]) == 2)
        selections = [row for row in rows if row["event"] == "exhaust-selection"]
        self.assertEqual([row["status"] for row in selections], ["incomplete", "incomplete"])
        self.assertEqual([len(row["eligible_requests"]) for row in selections], [0, 2])
        self.fixture.big_diagnostics.finish()
        self.assertEqual(self.rows_at("diagnostic-terminal")[-1]["status"], "incomplete")

    def test_original_local_close_precedes_blocked_observer_and_persistence(self):
        watcher_release = threading.Event()
        writer_release = threading.Event()
        watcher_entered = threading.Event()
        writer_entered = threading.Event()
        original_observe = wire.BigPeerWatch.observe
        original_write = wire.BigDiagnostics.write_row

        def observe(watch):
            watcher_entered.set()
            watcher_release.wait(5)
            original_observe(watch)

        def write_row(trace, stream, row):
            writer_entered.set()
            writer_release.wait(5)
            original_write(trace, stream, row)

        with patch.object(wire.BigPeerWatch, "observe", observe), \
                patch.object(wire.BigDiagnostics, "write_row", write_row):
            try:
                client = self.request()
                client.settimeout(2)
                self.assertTrue(watcher_entered.wait(1))
                self.assertTrue(writer_entered.wait(1))
                self.read_body(client)
            finally:
                watcher_release.set()
                writer_release.set()
        self.rows_at("local-close")

    def test_failed_observer_admission_still_serves_exact_body(self):
        trace = self.fixture.big_diagnostics
        interval = trace.begin_exhaust()
        with patch.object(wire.BigPeerWatch, "__init__", side_effect=RuntimeError("cannot start observer")):
            client = self.request()
            self.read_body(client)
        trace.end_exhaust(interval)
        trace.finish()
        rows = self.rows_at("diagnostic-terminal")
        admission = next(row for row in rows if row["event"] == "observer-admission-error")
        selection = next(row for row in rows if row["event"] == "exhaust-selection")
        self.assertEqual(admission["error_type"], "RuntimeError")
        self.assertEqual(selection["eligible_requests"], [admission["request"]])
        self.assertEqual(selection["status"], "incomplete")
        self.assertEqual(rows[-1]["status"], "incomplete")
        self.assertEqual(self.fixture.big_closes, [])

    def test_failed_observer_admission_still_records_stock_reset(self):
        trace = self.fixture.big_diagnostics
        interval = trace.begin_exhaust()
        with patch.object(socket.socket, "getpeername", side_effect=OSError(errno.ENOTCONN, "peer gone")):
            client = self.request(small_buffer=True)
            self.rows_at("observer-admission-error")
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            client.close()
        deadline = time.monotonic() + 5
        while not self.fixture.big_closes and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(self.fixture.big_closes), 1)
        self.read_body(self.request())
        trace.end_exhaust(interval)
        trace.finish()
        rows = self.rows_at("diagnostic-terminal")
        selection = next(row for row in rows if row["event"] == "exhaust-selection")
        self.assertEqual(len(selection["eligible_requests"]), 2)
        self.assertIsNone(selection["selected_request"])
        self.assertEqual(rows[-1]["status"], "incomplete")
        self.assertIn(errno.ENOTCONN, [row.get("errno") for row in rows])

    def test_reset_preserves_stock_writer_error(self):
        client = self.request(small_buffer=True)
        self.rows_at("write-begin")
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()
        rows = self.rows_at("local-close")
        events = [row["event"] for row in rows]
        self.assertIn("write-reset", events)
        self.assertNotIn("write-complete", events)
        self.assertEqual(len(self.fixture.big_closes), 1)
        self.assertLess(events.index("write-reset"), events.index("local-close"))

class WriteDiagnostic(unittest.TestCase):
    def test_write_errno_classification_does_not_use_pending_socket_error(self):
        self.assertEqual(wire.BigDiagnostics.write_status(ConnectionResetError(errno.ECONNRESET, "reset")),
                         "write-reset")
        self.assertEqual(wire.BigDiagnostics.write_status(BrokenPipeError(errno.EPIPE, "broken pipe")),
                         "write-error")


if __name__ == "__main__":
    unittest.main()
