"""Private loopback controls for observing the existing /big fixture's peer."""

import importlib.util
from pathlib import Path
import queue
import socket
import struct
import time
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "appnet-wire.py"
SPEC = importlib.util.spec_from_file_location("appnet_wire", SCRIPT)
wire = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wire)


def read_reply(client):
    reply = bytearray()
    while part := client.recv(65536):
        reply.extend(part)
    status_and_headers, body = reply.split(b"\r\n\r\n", 1)
    if not status_and_headers.startswith(b"HTTP/1.1 200 "):
        raise AssertionError(status_and_headers)
    return len(body)


class BigPeerClose(unittest.TestCase):
    def setUp(self):
        self.events = queue.Queue()
        self.fixture = wire.Fixture.__new__(wire.Fixture)
        self.fixture.accepted = {"http": 0}
        self.fixture.big_diagnostics = None
        self.fixture.big_starts = []
        self.fixture.big_closes = []
        original_server = wire.socketserver.ThreadingTCPServer
        events = self.events

        def wrap_server(address, handler):
            class ObservedHandler(handler):
                def do_GET(self):
                    request = self.headers["X-ABSD-Test-Request"]
                    started = time.monotonic()
                    super().do_GET()
                    # The stock handler has sent its response but has not
                    # yet returned to socketserver, which closes the socket.
                    closed = wire.drip_peer_gone(self.connection, 0.5)
                    events.put((request, started, time.monotonic() if closed else None))

            return original_server(address, ObservedHandler)

        with patch.object(wire.socketserver, "ThreadingTCPServer", wrap_server):
            self.server = self.fixture.serve_http("http")
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, tag):
        client = socket.create_connection(self.server.server_address, timeout=5)
        self.addCleanup(client.close)
        client.sendall(
            b"GET /big HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n"
            b"X-ABSD-Test-Request: " + tag.encode() + b"\r\n\r\n"
        )
        return client

    def test_orderly_peer_fin_can_leave_write_error_witness_empty(self):
        client = self.request("half-close")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(read_reply(client), len(wire.BIG))
        tag, started, closed = self.events.get(timeout=5)
        self.assertEqual(tag, "half-close")
        self.assertIsNotNone(closed)
        self.assertGreaterEqual(closed, started)
        self.assertEqual(len(self.fixture.big_starts), 1)
        self.assertEqual(self.fixture.big_closes, [])

    def test_local_completion_without_peer_fin_times_out(self):
        client = self.request("server-completion")
        self.assertEqual(read_reply(client), len(wire.BIG))
        tag, _, closed = self.events.get(timeout=5)
        self.assertEqual(tag, "server-completion")
        self.assertIsNone(closed)
        self.assertEqual(self.fixture.big_closes, [])

    def test_other_request_cannot_supply_selected_peer_close(self):
        selected = self.request("selected")
        other = self.request("other")
        other.shutdown(socket.SHUT_WR)
        self.assertEqual(read_reply(other), len(wire.BIG))
        self.assertEqual(read_reply(selected), len(wire.BIG))
        observed = {
            tag: ended
            for tag, _, ended in (self.events.get(timeout=5), self.events.get(timeout=5))
        }
        self.assertIsNone(observed["selected"])
        self.assertIsNotNone(observed["other"])

    def test_reset_is_a_peer_event_on_its_own_socket(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)
            with socket.create_connection(listener.getsockname(), timeout=5) as client:
                accepted, _ = listener.accept()
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            with accepted:
                self.assertTrue(wire.drip_peer_gone(accepted, 1))


if __name__ == "__main__":
    unittest.main()
