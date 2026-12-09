#!/usr/bin/env python3
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests/fixtures/linux-l2"
BUILD_ID = "0x000102030405060708090a0b0c0d0e0f10111213"


def run(*args, cwd=ROOT, env=None):
    subprocess.run(args, cwd=cwd, env=env, check=True)


def link(source, output):
    run(
        "ld", "-pie", "--no-dynamic-linker", "-z", "pack-relative-relocs",
        f"--build-id={BUILD_ID}", "-o", str(output), str(source),
    )


def write_external_frame(path, data):
    digest = 0x811C9DC5
    for byte in data:
        digest = ((digest ^ byte) * 0x01000193) & 0xFFFFFFFF
    lines = [b"EXTERNAL OUTPUT BEGIN encoding=hex"]
    for offset in range(0, len(data), 4096):
        chunk = data[offset:offset + 4096]
        lines.append(f"EXTERNAL OUTPUT CHUNK offset={offset:016x} data={chunk.hex()}".encode())
    lines.append(f"EXTERNAL OUTPUT END bytes={len(data)} digest={digest:08x}".encode())
    path.write_bytes(b"\n".join(lines) + b"\n")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test-linux-l2-host.py OUTPUT_DIR")
    out = pathlib.Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = FIXTURE / "declared_image.S"
    for name, oracle in (("declared_image", 0), ("linux_oracle", 1)):
        obj = out / f"{name}.o"
        run("as", "--64", "--defsym", f"LINUX_ORACLE={oracle}", "-o", str(obj), str(source))
        link(obj, out / name)
    dynamic = subprocess.check_output(
        ["readelf", "-d", str(out / "declared_image")], text=True
    )
    assert "(RELR)" in dynamic and "(RELRSZ)" in dynamic and "8 (bytes)" in dynamic
    assert "(TEXTREL)" not in dynamic and "(NEEDED)" not in dynamic
    oracle = out / "oracle"
    oracle.mkdir(exist_ok=True)
    (oracle / "declared_image").write_bytes((out / "linux_oracle").read_bytes())
    (oracle / "declared_image").chmod(0o755)
    env = {"PATH": "/usr/bin:/bin"}
    run("./declared_image", cwd=oracle, env=env)
    memory_object = out / "memory_ops.o"
    run(
        "as", "--64", "--defsym", "ABSD_RULES=0", "--defsym", "REPEAT_PAIRS=0",
        "-o", str(memory_object), str(FIXTURE / "memory_ops.S"),
    )
    link(memory_object, out / "memory_ops")
    (oracle / "memory_ops").write_bytes((out / "memory_ops").read_bytes())
    (oracle / "memory_ops").chmod(0o755)
    run("./memory_ops", cwd=oracle, env=env)
    transfer_object = out / "transfer.o"
    run("as", "--64", "--defsym", "LINUX_ORACLE=1", "-o", str(transfer_object), str(FIXTURE / "transfer.S"))
    link(transfer_object, out / "transfer")
    pattern = bytes((offset * 37 + 11) & 0xff for offset in range(896))
    (out / "transfer-input").write_bytes(pattern)
    with (out / "transfer-input").open("rb") as source:
        transferred = subprocess.run(
            [str(out / "transfer")], stdin=source, stdout=subprocess.PIPE, check=True,
        )
    assert transferred.stdout == pattern[384:640] + pattern[384:424] + pattern[640:896]
    musl_object = out / "musl_startup.o"
    run("as", "--64", "--defsym", "LINUX_ORACLE=1", "-o", str(musl_object), str(FIXTURE / "musl_startup.S"))
    link(musl_object, out / "musl_startup")
    musl = subprocess.run([str(out / "musl_startup")], stdout=subprocess.PIPE, check=True, env=env)
    assert musl.stdout == b"MUSL STARTUP OK\n"
    bulk_object = out / "linux_l2_bulk.o"
    run("as", "--64", "-o", str(bulk_object), str(FIXTURE / "linux_l2_bulk.S"))
    link(bulk_object, out / "linux_l2_bulk")
    (oracle / "granted.txt").write_bytes((FIXTURE / "granted.txt").read_bytes())
    (oracle / "writable.txt").write_bytes(b"")
    bulk = subprocess.run(
        [str(out / "linux_l2_bulk")], cwd=oracle, env=env,
        stdout=subprocess.PIPE, check=True,
    )
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    body = bytearray(alphabet[(index + index // 256) % len(alphabet)] for index in range(65536))
    for block in range(256):
        body[block * 256:block * 256 + 8] = block.to_bytes(8, "little")
    expected = bytes(body) + b"\nLINUX L2 BULK READV WRITABLE OK\n"
    assert bulk.stdout == expected
    diagnostic = subprocess.run(
        [str(out / "linux_l2_bulk"), "unexpected"], cwd=oracle, env=env,
        stdout=subprocess.PIPE,
    )
    assert diagnostic.returncode == 1
    assert diagnostic.stdout == b"LINUX L2 BULK CHILD FAILED stage=01\n"
    replayed = expected[:256] * (65536 // 256) + expected[65536:]
    assert bulk.stdout != replayed, "stale 256-byte source pointer passed bulk oracle"
    replayed_16k = expected[:16384] * 4 + expected[65536:]
    expected_path = out / "bulk.expected"
    expected_path.write_bytes(expected)
    for name, payload, accepted in (("exact", expected, True), ("replay-16k", replayed_16k, False)):
        serial = out / f"bulk-{name}.serial.log"
        write_external_frame(serial, payload)
        checked = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts/check-external-output.py"), str(serial), str(expected_path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert (checked.returncode == 0) == accepted, (name, checked.stderr)
    short_write = out / "short_write"
    run(
        "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-o", str(short_write), str(FIXTURE / "short_write.c"),
    )
    short = subprocess.run(
        [str(short_write), str(out / "linux_l2_bulk")], cwd=oracle, env=env,
        stdout=subprocess.PIPE, check=True,
    )
    assert short.stdout == expected
    assert (oracle / "writable.txt").read_bytes() == b"ABSD WRITABLE!"
    guest_expected_path = out / "bulk-guest.expected"
    run(
        sys.executable, "-I", str(ROOT / "scripts/write-linux-l2-bulk-expected.py"),
        str(guest_expected_path),
    )
    guest_expected = guest_expected_path.read_bytes()
    assert guest_expected == expected + expected + b"LINUX L2 BULK NATIVE OK\n"
    print("LINUX L2 HOST ORACLE OK clean-stack relr=1 self-relocation=pass memory-ops=pass transfer=pass musl=pass bulk=65537 short-writes=96 readv=pass writable=pass guest-runs=2")


if __name__ == "__main__":
    main()
