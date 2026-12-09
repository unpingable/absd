#!/usr/bin/env python3
"""Offline checks of the real local-console consumer over Unix stream sockets."""
import contextlib
import importlib.util
import io
from pathlib import Path
import socket
import threading
import unittest

spec = importlib.util.spec_from_file_location("local_console_acceptance", Path(__file__).with_name("local-console-acceptance.py"))
consumer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(consumer)
TOKEN = b"0123456789abcdef0123456789abcdef"  # Public fixture, never an enrolled token.


class Peer(threading.Thread):
    def __init__(self, stream, second_home=b"/home/operator", retained=None, tmp_reply=b"TMPDIR OK", refusal_reply=b"TMPDIR REFUSED OK", with_sshtest=False, home=b"/home/operator"):
        super().__init__(daemon=True)
        self.stream = stream
        self.stream.settimeout(5)
        self.pending = b""
        self.second_home = second_home
        self.retained = retained
        self.with_sshtest = with_sshtest
        self.tmp_reply = tmp_reply
        self.refusal_reply = refusal_reply
        self.cwd_one = b"/home/operator"
        self.home = home
        self.error = None
        self.finished = False

    def receive(self, expected):
        while len(self.pending) < len(expected):
            data = self.stream.recv(4096)
            if not data:
                raise EOFError("client closed")
            self.pending += data
        actual, self.pending = self.pending[:len(expected)], self.pending[len(expected):]
        if actual != expected:
            raise AssertionError((actual, expected))

    def line(self):
        while b"\r" not in self.pending:
            data = self.stream.recv(4096)
            if not data:
                raise EOFError("client closed")
            self.pending += data
        line, self.pending = self.pending.split(b"\r", 1)
        return line

    def send(self, data):
        # Deliberately split real stream writes; the reader cannot assume packets.
        self.stream.sendall(data[:1])
        self.stream.sendall(data[1:])

    def echo(self, word):
        self.receive(b"echo " + word + b"\r")
        self.send(b"\r\n" + word + b"\r\nabsd$ ")

    def run(self):
        try:
            self.receive(b"\x1dr"); self.send(b"operator token: ")
            self.receive(b"incorrect\r"); self.send(b"\r\nAuthentication failed; retry in 2s.\r\noperator token: ")
            self.receive(TOKEN + b"\r"); self.send(b"Authenticated operator.\r\nabsd$ ")
            self.echo(b"local-one")
            self.receive(b'echo "$HOME"\r'); self.send(b"\r\n" + self.home + b"\r\nabsd$ ")
            if self.with_sshtest:
                self.receive(b"sshtest tmpdir\r"); self.send(b"\r\n" + self.tmp_reply + b"\r\nabsd$ ")
                self.receive(b"TMPDIR=/ssh sshtest tmpdir-refused\r"); self.send(b"\r\n" + self.refusal_reply + b"\r\nabsd$ ")
            line = self.line()
            if not line.startswith(b"cd /"):
                raise AssertionError(line)
            self.cwd_one = line[3:]
            self.send(b"\r\nabsd$ ")
            self.receive(b"\x1d2"); self.send(b"operator token: ")
            self.receive(TOKEN + b"\r"); self.send(b"Authenticated operator.\r\nabsd$ ")
            self.receive(b"pwd\r"); self.send(b"\r\n" + self.second_home + b"\r\nabsd$ ")
            self.receive(b'echo "$HOME"\r'); self.send(b"\r\n" + self.home + b"\r\nabsd$ ")
            self.echo(b"local-two")
            if self.with_sshtest:
                self.receive(b"sshtest tmpdir\r"); self.send(b"\r\n" + self.tmp_reply + b"\r\nabsd$ ")
            self.receive(b"\x1d1"); self.send(b"ABSD local console 1\r\nabsd$ ")
            self.echo(b"retained-one-fresh")
            self.receive(b"pwd\r"); self.send(b"\r\n" + (self.retained or self.cwd_one) + b"\r\nabsd$ ")
            self.receive(b"cat\r")
            self.receive(b"\x03"); self.send(b"\r\nabsd$ ")
            self.echo(b"survived-interrupt")
            self.receive(b"\x1dk"); self.send(b"ABSD kernel maintenance\r\n")
            self.receive(b"maintenance-input-must-not-reach-shell\r")
            self.receive(b"\x1dr"); self.send(b"ABSD local console 1\r\nabsd$ ")
            self.echo(b"resumed-local-fresh")
            self.receive(b"\x1dl"); self.send(b"Enter confirms logout; any other key cancels.\r\n")
            self.receive(b"\r"); self.send(b"Session ended.\r\noperator token: ")
            self.receive(TOKEN + b"\r"); self.send(b"Authenticated operator.\r\nabsd$ ")
            self.receive(b"\x04"); self.send(b"Session ended.\r\noperator token: ")
            self.finished = True
        except BaseException as error:
            self.error = error


class AcceptanceTests(unittest.TestCase):
    def exercise(self, second_home=b"/home/operator", retained=None, **kwargs):
        client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        peer = Peer(server, second_home, retained, **kwargs)
        peer.start()
        try:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                options = {"with_sshtest": True} if kwargs.get("with_sshtest") else {}
                consumer.exercise(consumer.Console(client, timeout=0.3), TOKEN, **options)
            peer.join(timeout=1)
            self.assertTrue(peer.finished, repr(peer.error))
            self.assertIsNone(peer.error)
            self.assertIn("LOCAL CONSOLE:", output.getvalue())
            self.assertEqual(peer.cwd_one, b"/etc", "retain a cwd different from a fresh shell")
        finally:
            client.close()
            peer.join(timeout=2)
            server.close()
            self.assertFalse(peer.is_alive(), "fixture peer must terminate")

    def test_stock_default_has_no_sshtest_commands(self):
        # Only ordinary shell commands surround the console switches.
        # Any helper command fails the actual socket transcript.
        self.exercise()

    def test_explicit_fixture_checks_tmpdir_on_both_consoles(self):
        self.exercise(with_sshtest=True)

    def test_current_home_and_distinct_retained_cwd(self):
        self.exercise()

    def test_rejects_wrong_fresh_shell_directory(self):
        with self.assertRaisesRegex(RuntimeError, "timed out awaiting"):
            self.exercise(second_home=b"/")

    def test_rejects_wrong_login_home_environment(self):
        with self.assertRaisesRegex(RuntimeError, "timed out awaiting"):
            self.exercise(home=b"/")

    def test_rejects_lost_retained_directory(self):
        with self.assertRaisesRegex(RuntimeError, "timed out awaiting"):
            self.exercise(retained=b"/home/operator")

    def test_rejects_missing_inherited_tmpdir(self):
        with self.assertRaisesRegex(RuntimeError, "timed out awaiting"):
            self.exercise(with_sshtest=True, tmp_reply=b"missing TMPDIR")

    def test_rejects_tmpdir_that_broadens_authority(self):
        with self.assertRaisesRegex(RuntimeError, "timed out awaiting"):
            self.exercise(with_sshtest=True, refusal_reply=b"unexpected write succeeded")


if __name__ == "__main__":
    unittest.main()
