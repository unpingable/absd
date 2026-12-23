#!/usr/bin/env python3
"""Run the production fetch client core against a private Linux TLS 1.3 peer.

Twice: with the pinned direct issuer, and with a root store whose only anchor
is a private root that issues the peer's certificate through an intermediate.
"""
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


CA_CONFIG = """[ca]
default_ca = issuing
[issuing]
database = index.txt
new_certs_dir = issued
serial = serial
default_md = sha256
policy = any
unique_subject = no
[any]
commonName = supplied
[authority]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:fetch.example
"""


def chain_pki(work):
    """root -> intermediate -> leaf, for the root-store runs.

    The intermediate is issued twice for one key: `int-first` until HANDOVER
    (a day ahead) and `int-second` from HANDOVER on, so that no single chain
    is valid across it. `mid` is a server certificate, not a CA, that has
    nevertheless signed `leaf-mid`. `self` is a self-signed server
    certificate. Returns what the chain unit test needs to know."""
    work.mkdir()
    (work / "issued").mkdir()
    (work / "index.txt").write_bytes(b"")
    (work / "serial").write_text("1000\n")
    (work / "ca.cnf").write_text(CA_CONFIG)

    def key(name, subject):
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                "-subj", subject, "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=work)

    def stamp(seconds):
        return time.strftime("%Y%m%d%H%M%SZ", time.gmtime(seconds))

    def issue(out, request, issuer, section, start, end):
        openssl("ca", "-batch", "-notext", "-config", "ca.cnf", "-cert", f"{issuer}.pem",
                "-keyfile", f"{issuer}.key", "-in", f"{request}.csr", "-out", f"{out}.pem",
                "-extensions", section, "-startdate", stamp(start), "-enddate", stamp(end), cwd=work)
        openssl("x509", "-in", f"{out}.pem", "-outform", "der", "-out", f"{out}.der", cwd=work)

    for name in ("root", "other"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-noenc", "-days", "4", "-subj", f"/CN=ABSD chain {name}",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", f"{name}.key", "-out", f"{name}.pem", cwd=work)
        openssl("x509", "-in", f"{name}.pem", "-outform", "der", "-out", f"{name}.der", cwd=work)
    now = int(time.time())
    handover, leaf_end = now + 86400, now + 2 * 86400
    key("int", "/CN=ABSD chain intermediate")
    issue("int-first", "int", "root", "authority", now - 3600, handover)
    issue("int-second", "int", "root", "authority", handover, now + 3 * 86400)
    (work / "int-first.key").write_bytes((work / "int.key").read_bytes())
    key("leaf", "/CN=fetch.example")
    issue("leaf", "leaf", "int-first", "server", now - 3600, leaf_end)
    key("mid", "/CN=mid.example")
    issue("mid", "mid", "root", "server", now - 3600, leaf_end)
    key("leaf-mid", "/CN=fetch.example")
    issue("leaf-mid", "leaf-mid", "mid", "server", now - 3600, leaf_end)
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-noenc", "-days", "2", "-subj", "/CN=fetch.example",
            "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
            "-addext", "subjectAltName=DNS:fetch.example",
            "-keyout", "self.key", "-out", "self.pem", cwd=work)
    openssl("x509", "-in", "self.pem", "-outform", "der", "-out", "self.der", cwd=work)
    # What the peer presents in each run: its leaf, then the rest of its chain.
    for name, parts in (("served-good", ("leaf", "int-first")), ("served-no-intermediate", ("leaf",)),
                        ("served-not-a-ca", ("leaf-mid", "mid")), ("served-self-signed", ("self",))):
        (work / f"{name}.pem").write_bytes(b"".join((work / f"{part}.pem").read_bytes() for part in parts))
        (work / f"{name}.key").write_bytes((work / f"{parts[0]}.key").read_bytes())
    return {"ABSD_FETCH_CHAIN_PKI": str(work), "ABSD_FETCH_CHAIN_NOW": str(now),
            "ABSD_FETCH_CHAIN_HANDOVER": str(handover), "ABSD_FETCH_CHAIN_LEAF_END": str(leaf_end)}


def sample(listener, work, mode, records, served="leaf"):
    if mode == "rebind":
        return
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(work / f"{served}.pem", work / f"{served}.key")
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
                if mode in {"location", "location-abrupt"}:
                    tls.sendall(b"HTTP/1.1 302 Found\r\nContent-Security-Policy: " + b"a" * 4205 +
                                b"\r\nLocation: https://elsewhere.example/\r\nContent-Length: 0\r\n\r\n")
                elif mode == "redirect":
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
                if mode in {"abrupt", "short", "location-abrupt"}:
                    with socket.socket(fileno=tls.detach()):
                        pass
                else:
                    with tls.unwrap():
                        records.append(("CLEAN", True))
    except (ssl.SSLError, OSError) as error:
        records.append(("PEER_ERROR", f"{type(error).__name__}: {error}"))
    except Exception as error:
        records.append(("HARNESS_ERROR", repr(error)))


# Root-store runs: what the client must report for each refusal. The first
# three are the standard verifier's own findings during the handshake.
CHAIN_CODES = {"wrong-name": "WRONG_NAME", "wrong-root": "UNKNOWN_ISSUER", "future": "EXPIRED",
               "no-intermediate": "UNKNOWN_ISSUER", "self-signed": "UNKNOWN_ISSUER",
               "not-a-ca": "CERTIFICATE_INVALID"}
REFUSED_BEFORE_HTTP = {"wrong-name", "wrong-root", "future", "future-rtc", "rebind",
                       "no-intermediate", "not-a-ca", "self-signed"}


def occurrence(binary, work, mode, roots=False, stated=None):
    name = "other.example" if mode == "wrong-name" else "fetch.example"
    root = "other.der" if mode == "wrong-root" else "root.der"
    served = "leaf"
    extra = {}
    if roots:
        served = f"served-{mode}" if (work / f"served-{mode}.pem").exists() else "served-good"
        extra = {"ABSD_FETCH_TRUST": "roots"}
        if mode in CHAIN_CODES:
            extra["ABSD_FETCH_TLS_CODE"] = CHAIN_CODES[mode]
    if stated:
        # The fixture issuer states a trust the client did not find.
        extra["ABSD_FETCH_STATED"] = stated
    records = []
    observed = work / f"{mode}.received"
    with socket.socket(socket.AF_INET) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(6)
        port = listener.getsockname()[1]
        # No connection is expected when the client stops before its lookup.
        peer_mode = "rebind" if stated else mode
        server = threading.Thread(target=sample, args=(listener, work, peer_mode, records, served))
        server.start()
        try:
            result = subprocess.run((binary, "--ignored", "--exact", TEST, "--nocapture"), env={
                **os.environ,
                "ABSD_FETCH_NAME": name, "ABSD_FETCH_PORT": str(port),
                "ABSD_FETCH_MODE": mode, "ABSD_FETCH_ROOT_DER": str(work / root),
                "ABSD_FETCH_OBSERVED": str(observed), **extra,
            }, text=True, capture_output=True, timeout=12)
        finally:
            server.join(timeout=7)
    if server.is_alive():
        raise RuntimeError(f"{mode} Linux server didn't end")
    if result.returncode != 0:
        raise RuntimeError(f"{mode} client exit {result.returncode}\n{result.stdout}\n{result.stderr}\n{records}")
    assert not any(key == "HARNESS_ERROR" for key, _ in records), records
    label = "root-store " if roots else ""
    if mode == "rebind" or stated:
        assert not records, records
    else:
        assert ("SNI", name) in records, records
    requests = [value for key, value in records if key == "REQUEST"]
    if stated:
        # The client test itself asserts that nothing reached the output.
        print(f"PASS {label}issuer states {stated}: refused before any lookup")
        return
    if mode in REFUSED_BEFORE_HTTP:
        assert not requests, records
    else:
        assert len(requests) == 1, records
        assert requests[0].startswith(b"GET /archives/real.tar?rev=one HTTP/1.1\r\n"), records
        assert f"Host: {name}:{port}\r\n".encode() in requests[0], records
    if mode in {"good", "long", "manual", "sntp-ahead"}:
        assert ("CLEAN", True) in records, records
        payload = LONG_PAYLOAD if mode == "long" else PAYLOAD
        assert observed.read_bytes() == payload
        [write_count] = [line for line in result.stdout.splitlines() if line.startswith("file sink writes=")]
        print(f"{mode} {write_count}")
        print(f"PASS {label}{mode} bytes={len(payload)} sha256={sha256(payload).hexdigest()} clean_close=yes")
    else:
        assert not observed.exists()
        if mode in {"flush-failure", "location"}:
            assert ("CLEAN", True) in records, records
        print(f"PASS {label}{mode} http_requests={len(requests)}")


def chain_unit(binary, facts):
    """The chain-validation unit test, on the generated chain PKI."""
    test = "fetch::tests::a_root_store_accepts_one_whole_chain_valid_over_the_whole_interval"
    result = subprocess.run((binary, "--ignored", "--exact", test), env={**os.environ, **facts},
                            text=True, capture_output=True, timeout=60)
    if result.returncode != 0 or "1 passed" not in result.stdout:
        raise RuntimeError(f"chain unit test exit {result.returncode}\n{result.stdout}\n{result.stderr}")
    print("PASS root-store chain unit cases")
    units = ("fetch::tests::trust_comes_from_what_etc_holds_and_a_half_provisioned_profile_selects_nothing",
             "fetch::tests::the_issuer_states_the_trust_mode_and_a_different_local_view_refuses",
             "fetch::tests::no_statement_from_the_issuer_is_never_taken_as_the_root_store",
             "fetch::tests::a_fetch_asks_the_issuer_before_its_first_lookup",
             "fetch::tests::an_empty_root_store_refuses_before_any_request",
             "roots::tests::a_store_that_differs_from_its_pin_in_any_field_or_order_is_refused",
             "roots::tests::a_build_without_the_store_refuses")
    result = subprocess.run((binary, "--exact", *units), text=True, capture_output=True, timeout=60)
    if result.returncode != 0 or f"{len(units)} passed" not in result.stdout:
        raise RuntimeError(f"trust unit tests exit {result.returncode}\n{result.stdout}\n{result.stderr}")
    print(f"PASS trust selection and store pin unit cases tests={len(units)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("test_binary", type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="https-fetch-peer-", dir=args.scratch) as name:
        work = Path(name)
        pki(work)
        # Clock modes: "manual" and "future" are an operator-set civil clock at
        # the host's time and two weeks ahead; "future-rtc" is an RTC-sourced
        # one two weeks ahead; "sntp-ahead" is an unauthenticated estimate two
        # weeks ahead, which the client ignores in favour of the RTC.
        for mode in ("good", "manual", "sntp-ahead", "wrong-name", "wrong-root", "future",
                     "future-rtc", "redirect", "location", "location-abrupt", "oversize",
                     "abrupt", "short", "expired-grant", "link", "cancel", "rebind",
                     "long", "long-default", "long-grant-expiry", "flush-failure"):
            occurrence(args.test_binary.resolve(), work, mode)
        # The issuer, not the client's view of /etc, says which trust applies.
        for stated in ("other-mode", "other-profile", "old-issuer"):
            occurrence(args.test_binary.resolve(), work, "good", stated=stated)
        # The same client core trusting a root store instead: a chain through
        # an intermediate, and every way the chain, name or time can be wrong.
        facts = chain_pki(work / "chain")
        chain_unit(args.test_binary.resolve(), facts)
        for mode in ("good", "manual", "long", "wrong-name", "wrong-root", "future", "future-rtc",
                     "no-intermediate", "not-a-ca", "self-signed", "redirect", "location", "location-abrupt", "short", "abrupt"):
            occurrence(args.test_binary.resolve(), work / "chain", mode, roots=True)
        for stated in ("other-mode", "old-issuer"):
            occurrence(args.test_binary.resolve(), work / "chain", "good", roots=True, stated=stated)


if __name__ == "__main__":
    main()
