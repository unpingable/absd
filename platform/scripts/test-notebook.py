"""Compile two notebook generations locally and test one client per process."""
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile


def run(d):
    source = Path(__file__).resolve().parents[1] / 'cports/build/notebook.c'
    for generation in 'AB':
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
                        f'-DNOTEBOOK_B={int(generation == "B")}',
                        f'-DNOTEBOOK_DIR="{d}"', str(source), '-lsqlite3',
                        '-o', str(d / generation)], check=True)

    def client(payload, status, generation='A', cut=0, drop=False):
        with subprocess.Popen([d / generation], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            try:
                if cut:
                    p.stdin.write(payload[:cut])
                    p.stdin.flush()
                if drop:
                    p.stdout.close()
                p.stdin.write(payload[cut:])
                p.stdin.flush()
                if drop:
                    p.wait(timeout=3)
                    return
                # Deliberately keep the input pipe open until the child exits.
                import select
                reply = b''
                while True:
                    assert select.select([p.stdout], [], [], 3)[0]
                    b = p.stdout.read1(65536)
                    if not b:
                        break
                    reply += b
                assert len(reply) <= 65536
                head, data = reply.split(b'\r\n\r\n', 1)
                assert head.startswith(f'HTTP/1.1 {status} '.encode()), head
                assert f'X-Notebook: {generation}'.encode() in head
                assert b'Connection: close' in head
                assert f'Content-Length: {len(data)}'.encode() in head
                assert p.wait(timeout=3) == 0 and not p.stderr.read()
                return data
            finally:
                if p.poll() is None:
                    p.kill()

    token = d / 'token'
    key = secrets.token_hex(32).encode()

    def request(name, data=None, extra=b''):
        method = b'GET' if data is None else b'PUT'
        body = data or b''
        return (method + b' /notes' + name + b' HTTP/1.1\r\nHost: test\r\n'
                b'authorization: Bearer ' + key + b'\r\n' + extra +
                b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)

    db = d / 'notes.db'
    note = "O'Brien's field report\nSnow ☃\n".encode()
    item = request(b'/site-2', note)
    client(item, 401)
    token.write_bytes(key + b'\n')
    client(b'SSH-2.0-other\r\n', 400)
    client(request(b'/a', b'a', b'Content-Length: 1\r\n'), 400)
    client(request(b'/a', b'a', b'Transfer-Encoding: chunked\r\n'), 400)
    client(request(b'/a', b'a', b'Authorization: Bearer bogus\r\n'), 400)
    client(request(b'/a', b'\x00'), 400)
    client(request(b'/a', b'\xed\xa0\x80'), 400)
    client(request(b'/a', b'a' * 8193), 413)
    client(request(b'/../token', b'test'), 400)
    assert not db.exists()
    client(item, 201, cut=len(item)-2)
    client(item, 200)
    client(request(b'/site-2', b'other'), 409, 'B')
    assert client(request(b'/site-2'), 200, 'B') == note
    client(request(b''), 404)
    client(request(b'/missing'), 404, 'B')
    client(request(b'/alpha', b'x' * 8192), 201, 'B')
    assert client(request(b'/alpha'), 200) == b'x' * 8192
    assert client(request(b''), 200, 'B') == b'alpha\nsite-2\n'
    old = request(b'/site-2')
    key = secrets.token_hex(32).encode()
    replacement = d / 'new'
    replacement.write_bytes(key)
    replacement.replace(token)
    client(old, 401)
    client(item, 401, 'B')
    assert client(request(b'/site-2'), 200) == note
    lost = request(b'/lost', b'no acknowledgement')
    client(lost, None, drop=True)
    client(lost, 200, 'B')
    with sqlite3.connect(db) as check:
        assert check.execute('PRAGMA integrity_check').fetchone() == ('ok',)
        assert check.execute('SELECT count(*) FROM notes').fetchone() == (3,)
        check.execute('BEGIN EXCLUSIVE')
        client(request(b'/blocked', b'new'), 503)
        check.executemany('INSERT INTO notes VALUES (?,?)',
                          ((str(i), 'value') for i in range(509)))
    check.close()
    client(request(b'/overflow', b'new'), 507)
    client(lost, 200)
    assert len(client(request(b''), 200, 'B').splitlines()) == 512
    token.unlink()
    client(request(b'/alpha'), 401)
    print('PASS independent processes, request framing, auth rotation, A/B/A, lost reply, lock and limits')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
