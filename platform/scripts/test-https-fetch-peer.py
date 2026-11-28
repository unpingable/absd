#!/usr/bin/env python3
"""Run the production fetch client core against a private Linux TLS 1.3 peer."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time

TEST = "fetch::tests::streaming_https_uses_the_real_broker_scope"
PAYLOAD = bytes(i % 251 for i in range(259_101))
LONG_PAYLOAD = bytes(i % 251 for i in range(1 << 20))


def openssl(*args, cwd):
    subprocess.run(("openssl", *args), cwd=cwd, check=True, capture_output=True)


def pki(work):
    for name in ("root", "other"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-noenc", "-days", "2", "-subj", f"/CN=ABSD fetch {name}",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", f"{name}.key", "-out", f"{name}.pem", cwd=work)
        openssl("x509", "-in", f"{name}.pem", "-outform", "der", "-out", f"{name}.der", cwd=work)
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-noenc", "-subj", "/CN=fetch.example", "-keyout", "leaf.key", "-out",
            "leaf.csr", cwd=work)
    (work / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:fetch.example\n"
    )
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-set_serial", "5", "-days", "2", "-extfile", "leaf.ext", "-out", "leaf.pem", cwd=work)


def sample(listener, work, mode, records):
    if mode == "rebind":
        return
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(work / "leaf.pem", work / "leaf.key")
    context.set_alpn_protocols(["http/1.1"])
    context.set_servername_callback(lambda _, name, _tls: records.append(("SNI", name)))
    try:
        with listener.accept()[0] as raw:
            raw.settimeout(5)
            with context.wrap_socket(raw, server_side=True) as tls:
                request = bytearray()
                while b"\r\n\r\n" not in request:
                    more = tls.recv(512)
                    if len(request) > 2_048 or not more:
                        raise RuntimeError("request incomplete or oversized")
                    request.extend(more)
                records.append(("REQUEST", bytes(request)))
                if mode == "redirect":
                    tls.sendall(b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/\r\nContent-Length: 0\r\n\r\n")
                elif mode == "oversize":
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4194305\r\n\r\n")
                else:
                    payload = LONG_PAYLOAD if mode == "long" else PAYLOAD
                    header = f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\n\r\n".encode()
                    tls.sendall(header + payload[:73])
                    if mode in {"cancel", "expired-grant", "link"}:
                        time.sleep(0.04)
                    if mode != "short":
                        tls.sendall(payload[73:])
                if mode in {"abrupt", "short"}:
                    with socket.socket(fileno=tls.detach()):
                        pass
                else:
                    with tls.unwrap():
                        records.append(("CLEAN", True))
    except (ssl.SSLError, OSError) as error:
        records.append(("PEER_ERROR", f"{type(error).__name__}: {error}"))
    except Exception as error:
        records.append(("HARNESS_ERROR", repr(error)))


def occurrence(binary, work, mode):
    name = "other.example" if mode == "wrong-name" else "fetch.example"
    root = "other.der" if mode == "wrong-root" else "root.der"
    records = []
    observed = work / f"{mode}.received"
    with socket.socket(socket.AF_INET) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(6)
        port = listener.getsockname()[1]
        server = threading.Thread(target=sample, args=(listener, work, mode, records))
        server.start()
        try:
            result = subprocess.run((binary, "--ignored", "--exact", TEST, "--nocapture"), env={
                **os.environ,
                "ABSD_FETCH_NAME": name, "ABSD_FETCH_PORT": str(port),
                "ABSD_FETCH_MODE": mode, "ABSD_FETCH_ROOT_DER": str(work / root),
                "ABSD_FETCH_OBSERVED": str(observed),
            }, text=True, capture_output=True, timeout=12)
        finally:
            server.join(timeout=7)
    if server.is_alive():
        raise RuntimeError(f"{mode} Linux server didn't end")
    if result.returncode != 0:
        raise RuntimeError(f"{mode} client exit {result.returncode}\n{result.stdout}\n{result.stderr}\n{records}")
    assert not any(key == "HARNESS_ERROR" for key, _ in records), records
    if mode == "rebind":
        assert not records, records
    else:
        assert ("SNI", name) in records, records
    requests = [value for key, value in records if key == "REQUEST"]
    if mode in {"wrong-name", "wrong-root", "future", "rebind"}:
        assert not requests, records
    else:
        assert len(requests) == 1, records
        assert requests[0].startswith(b"GET /archives/real.tar?rev=one HTTP/1.1\r\n"), records
        assert f"Host: {name}:{port}\r\n".encode() in requests[0], records
    if mode in {"good", "long"}:
        assert ("CLEAN", True) in records, records
        payload = LONG_PAYLOAD if mode == "long" else PAYLOAD
        assert observed.read_bytes() == payload
        [write_count] = [line for line in result.stdout.splitlines() if line.startswith("file sink writes=")]
        print(f"{mode} {write_count}")
        print(f"PASS {mode} bytes={len(payload)} sha256={sha256(payload).hexdigest()} clean_close=yes")
    else:
        assert not observed.exists()
        if mode == "flush-failure":
            assert ("CLEAN", True) in records, records
        print(f"PASS {mode} http_requests={len(requests)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("test_binary", type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="https-fetch-peer-", dir=args.scratch) as name:
        work = Path(name)
        pki(work)
        for mode in ("good", "wrong-name", "wrong-root", "future", "redirect", "oversize",
                     "abrupt", "short", "expired-grant", "link", "cancel", "rebind",
                     "long", "long-default", "long-grant-expiry", "flush-failure"):
            occurrence(args.test_binary.resolve(), work, mode)


if __name__ == "__main__":
    main()
