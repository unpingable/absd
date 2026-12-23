"""Test the public key offer using synthetic bytes and a loopback client."""
import base64
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import unittest

offer = runpy.run_path(str(Path(__file__).with_name('offer-ssh-key.py')))
key = b'ssh-ed25519 ' + base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0 ' + bytes(range(32)))


class OfferTests(unittest.TestCase):
    def test_public_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'key.pub'
            path.write_bytes(key + b' comment\n')
            self.assertEqual(offer['public_line'](path), key + b'\n')
            with self.assertRaises(ValueError):
                offer['public_line'](path.with_suffix(''))
            for data in (key+b'\n'+key, b'not a key', b'ssh-ed25519 AAAA',
                         b'ssh-ed25519 !!!', key+b'\n# second', b''):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    offer['public_line'](path)

    def test_request(self):
        with socketserver.TCPServer(('127.0.0.1', 0), offer['Offer']) as server:
            server.timeout = 2
            server.key = key + b'\n'
            for peer, path, deadline, expected in [
                ('127.0.0.1', '/key', 0, False),
                ('127.0.0.2', '/key', float('inf'), False),
                ('127.0.0.1', '/', float('inf'), False),
                ('127.0.0.1', '/key', float('inf'), True),
            ]:
                server.deadline = deadline
                server.peer, server.sent = peer, False
                with socket.create_connection(server.server_address, 2) as c:
                    c.sendall(f'GET {path} HTTP/1.1\r\nHost: local\r\n\r\n'.encode())
                    server.handle_request()
                    try:
                        reply = c.makefile('rb').read()
                    except ConnectionResetError:
                        reply = b''
                self.assertEqual(server.sent, expected)
                if expected:
                    self.assertEqual(reply.split(b'\r\n\r\n')[1], server.key)
                else:
                    self.assertFalse(reply)


if __name__ == '__main__':
    unittest.main()
