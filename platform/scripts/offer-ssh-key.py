#!/usr/bin/env python3
"""Offer one public key to a named ABSD installed operator over a trusted LAN."""
import argparse
import base64
import hashlib
import ipaddress
from pathlib import Path
import socket
import socketserver
import time


def public_line(path):
    if path.suffix != '.pub':
        raise ValueError('select a .pub file')
    with path.open('rb') as f:
        data = f.read(16385)
    if len(data) > 16384 or len(data.splitlines()) != 1:
        raise ValueError('expected exactly one public key line')
    fields = data.split()
    if len(fields) < 2 or fields[0] != b'ssh-ed25519':
        raise ValueError('expected a plain Ed25519 public key')
    blob = base64.b64decode(fields[1], validate=True)
    if len(blob) != 51 or not blob.startswith(b'\0\0\0\x0bssh-ed25519\0\0\0 '):
        raise ValueError('invalid Ed25519 public key')
    return b'ssh-ed25519 ' + base64.b64encode(blob) + b'\n'


class Offer(socketserver.StreamRequestHandler):
    timeout = 3

    def handle(self):
        server = self.server
        if self.client_address[0] != server.peer:
            return
        try:
            if self.rfile.readline(512) != b'GET /key HTTP/1.1\r\n':
                return
            for _ in range(32):
                line = self.rfile.readline(1024)
                if line == b'\r\n':
                    break
                if not line.endswith(b'\r\n'):
                    return
            else:
                return
            if time.monotonic() >= server.deadline:
                return
            body = server.key
            self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n'
                             b'Connection: close\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
            server.sent = True
        except OSError:
            return


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('peer', type=ipaddress.IPv4Address, help='ABSD IPv4 address')
    ap.add_argument('public_key', type=Path)
    args = ap.parse_args()
    if not any(args.peer in ipaddress.ip_network(cidr) for cidr in
               ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        ap.error('use an RFC 1918 LAN address')
    peer = str(args.peer)
    try:
        key = public_line(args.public_key)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect((peer, 8080))
            host = route.getsockname()[0]
            if not ipaddress.ip_address(host).is_private or host == '0.0.0.0':
                ap.error('expected a private source interface')
        with socketserver.TCPServer((host, 8080), Offer) as server:
            server.key, server.peer, server.sent = key, peer, False
            server.timeout = 1
            print(f'Only {peer} may fetch http://{host}:8080/key for ten minutes.')
            print("Operator key  SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key.split()[1])).digest()).decode().rstrip("="))
            print('AK only, compare this file digest:')
            print(hashlib.sha256(key).hexdigest(), flush=True)
            server.deadline = time.monotonic() + 600
            while not server.sent and time.monotonic() < server.deadline:
                server.handle_request()
            if not server.sent:
                raise SystemExit('Offer expired.')
            print('Response sent. Verify the digest on the console.')
    except (OSError, ValueError) as e:
        ap.error(str(e))


if __name__ == '__main__':
    main()
