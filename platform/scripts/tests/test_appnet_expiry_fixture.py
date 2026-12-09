"""Private loopback controls for the opt-in /big expiry-retention diagnostic."""
import errno
import importlib.util
import json
import select
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, call, patch

SCRIPT = Path(__file__).resolve().parents[1] / "appnet-wire.py"
SPEC = importlib.util.spec_from_file_location("appnet_wire", SCRIPT)
wire = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wire)
WINDOW = (0.15, 0.65)


class WindowBoundaries(unittest.TestCase):
    def test_exact_and_straddling_brackets(self):
        for lo, hi, expected in (
            (27, 27, "within"), (33, 33, "within"), (27, 33, "within"),
            (26, 27, "straddling"), (32, 34, "straddling"),
            (26, 26, "early"), (34, 34, "late"),
        ):
            with self.subTest(lo=lo, hi=hi):
                self.assertEqual(wire.expiry_bracket(lo, hi, 27, 33), expected)


    def test_scripted_fin_then_backend_reset_stays_observable(self):
        diagnostics = Mock()
        accepted = Mock()
        accepted.fileno.return_value = 19
        accepted.getsockopt.side_effect = [bytes([8]), errno.ECONNRESET]
        poller = Mock()
        poller.poll.side_effect = [[(19, select.POLLRDHUP)], [(19, select.POLLERR | select.POLLHUP)]]
        times = [0, 26, 27, 27, 28, 28, 28]
        with patch.object(wire.threading, "Thread"), patch.object(wire.threading, "Timer"), \
                patch.object(wire.select, "poll", return_value=poller), \
                patch.object(wire.time, "monotonic_ns", side_effect=[n * 10**9 for n in times]):
            watch = wire.ExpiryPeerWatch(diagnostics, {"request": 1}, accepted, 0, (27, 33))
            watch.writer_result(None)
            watch.watch_until_released()
        self.assertEqual(accepted.getsockopt.call_args_list, [
            call(socket.IPPROTO_TCP, socket.TCP_INFO, 1), call(socket.SOL_SOCKET, socket.SO_ERROR)])
        events = [event.args[1] for event in diagnostics.record.call_args_list]
        self.assertEqual(events, ["write-complete", "peer-write-eof", "expiry-peer-reset"])
        self.assertEqual(diagnostics.record.call_args.kwargs["window"], "within")


class ExpiryFixture(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.output = Path(scratch.name) / "trace.jsonl"
        self.trace = wire.BigDiagnostics(self.output, expiry_window=WINDOW)
        self.addCleanup(self.trace.finish)
        self.fixture = wire.Fixture.__new__(wire.Fixture)
        self.fixture.accepted = {"http": 0}
        self.fixture.big_starts = []
        self.fixture.big_closes = []
        self.fixture.big_diagnostics = self.trace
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

    def rows_at(self, name, predicate=lambda row: True):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            rows = [json.loads(line) for line in self.output.read_bytes().splitlines(keepends=True)
                    if line.endswith(b"\n")]
            if any(row["event"] == name and predicate(row) for row in rows):
                return rows
            time.sleep(0.01)
        self.fail(f"missing {name}")

    def read_stock_body(self, client):
        data = bytearray()
        while b"\r\n\r\n" not in data:
            part = client.recv(16384)
            if not part:
                self.fail("fixture closed before response header")
            data.extend(part)
        header, body = data.split(b"\r\n\r\n", 1)
        self.assertIn(b"Content-Length: 2097152", header)
        while len(body) < len(wire.BIG):
            part = client.recv(65536)
            if not part:
                self.fail("fixture closed early")
            body.extend(part)
        self.assertEqual(body, wire.BIG)

    def reset(self, client):
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()

    def wait_for_window(self, rows):
        started = next(row["monotonic_ns"] for row in rows if row["event"] == "request")
        remaining = started / 1e9 + 0.35 - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)

    def finish_trace(self, interval):
        self.trace.end_exhaust(interval)
        rows = self.rows_at("local-close")
        self.trace.finish()
        return self.rows_at("diagnostic-terminal")

    def test_completed_writer_observes_peer_reset(self):
        interval = self.trace.begin_exhaust()
        client = self.request()
        self.read_stock_body(client)
        rows = self.rows_at("write-complete")
        self.wait_for_window(rows)
        self.reset(client)
        rows = self.finish_trace(interval)
        reset = next(row for row in rows if row["event"] == "expiry-peer-reset")
        self.assertEqual(reset["source"], "socket-error")
        self.assertEqual(reset["window"], "within")
        self.assertEqual(self.fixture.big_closes, [])

    def test_active_writer_reset_does_not_use_pending_error(self):
        interval = self.trace.begin_exhaust()
        client = self.request(small_buffer=True)
        rows = self.rows_at("write-begin")
        self.wait_for_window(rows)
        self.reset(client)
        rows = self.finish_trace(interval)
        reset = next(row for row in rows if row["event"] == "expiry-peer-reset")
        self.assertEqual(reset["source"], "stock-writer")
        self.assertEqual(reset["window"], "within")
        self.assertEqual(len(self.fixture.big_closes), 1)

    def test_full_body_then_idle_or_fin_is_local_only(self):
        interval = self.trace.begin_exhaust()
        client = self.request()
        self.read_stock_body(client)
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1), b"")
        rows = self.finish_trace(interval)
        self.assertIn("peer-write-eof", [row["event"] for row in rows])
        self.assertIn("expiry-local-cancel", [row["event"] for row in rows])
        self.assertNotIn("expiry-peer-reset", [row["event"] for row in rows])
        self.assertEqual(self.fixture.big_closes, [])

    def test_stuck_observer_cannot_extend_socket_ownership(self):
        interval = self.trace.begin_exhaust()
        entered = threading.Event()
        unblock = threading.Event()

        def stuck(_watch):
            entered.set()
            unblock.wait(5)

        with patch.object(wire.ExpiryPeerWatch, "watch_until_released", stuck):
            try:
                client = self.request()
                client.settimeout(2)
                self.read_stock_body(client)
                self.assertTrue(entered.wait(1))
                self.assertEqual(client.recv(1), b"")
                self.rows_at("expiry-local-cancel")
            finally:
                unblock.set()
        rows = self.finish_trace(interval)
        self.assertNotIn("expiry-peer-reset", [row["event"] for row in rows])

    def test_short_failed_producer_is_not_a_peer_reset(self):
        interval = self.trace.begin_exhaust()
        with patch.object(self.server.RequestHandlerClass, "send",
                          side_effect=OSError(errno.EIO, "injected short producer")):
            client = self.request()
            self.assertEqual(client.recv(1), b"")
        rows = self.finish_trace(interval)
        self.assertIn("write-error", [row["event"] for row in rows])
        self.assertNotIn("expiry-peer-reset", [row["event"] for row in rows])

    def test_blocked_writer_cancellation_is_not_a_stock_peer_close(self):
        interval = self.trace.begin_exhaust()
        self.request(small_buffer=True)
        rows = self.rows_at("expiry-local-cancel")
        self.assertNotIn("write-complete", [row["event"] for row in rows])
        rows = self.finish_trace(interval)
        names = [row["event"] for row in rows]
        self.assertIn("expiry-write-cancelled", names)
        self.assertLess(names.index("expiry-local-cancel"), names.index("expiry-write-cancelled"))
        self.assertEqual(self.fixture.big_closes, [])

    def test_unrelated_and_multiple_requests_do_not_supply_a_selection(self):
        outside = self.request()
        self.read_stock_body(outside)
        self.assertEqual(outside.recv(1), b"")
        self.rows_at("local-close")
        empty = self.trace.begin_exhaust()
        self.trace.end_exhaust(empty)
        interval = self.trace.begin_exhaust()
        selected, second = self.request(), self.request()
        self.read_stock_body(selected)
        self.read_stock_body(second)
        self.assertEqual(selected.recv(1), b"")
        self.assertEqual(second.recv(1), b"")
        self.trace.end_exhaust(interval)
        self.trace.finish()
        rows = self.rows_at("diagnostic-terminal")
        selections = [row for row in rows if row["event"] == "exhaust-selection"]
        self.assertEqual([len(row["eligible_requests"]) for row in selections], [0, 2])
        self.assertTrue(all(row["status"] == "incomplete" for row in selections))
        self.assertEqual(sum(row["event"] == "expiry-local-cancel" for row in rows), 1)


if __name__ == "__main__":
    unittest.main()
