#!/usr/bin/env python3
"""Fail when expected userland logs are incomplete or report kernel distress."""
import argparse, pathlib

MARKERS = (b"ABSD PANIC", b"KERNEL FAULT vector=")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", required=True)
    args = parser.parse_args()
    work = pathlib.Path(args.work).resolve()
    logs = [work / "matrix.log", work / "run-userland-matrix.log"]
    serial = sorted((work / "matrix").glob("*.serial.log"))
    logs.extend(serial)
    manifest = work / "matrix" / "expected-serial-logs.txt"
    expected, invalid = [], []
    if manifest.is_file():
        for line in manifest.read_text().splitlines():
            path = pathlib.PurePosixPath(line)
            if str(path.parent) != "matrix" or not path.name.endswith(".serial.log"):
                invalid.append(line)
            else:
                expected.append(line)
        if len(expected) != len(set(expected)):
            invalid.append("duplicate manifest entry")
    missing = [str(path) for path in logs[:2] if not path.is_file()]
    if not manifest.is_file():
        missing.append(str(manifest))
    missing.extend(str(work / name) for name in expected if not (work / name).is_file())
    if not serial:
        missing.append(str(work / "matrix" / "*.serial.log"))
    unexpected = sorted(str(path.relative_to(work)) for path in serial
                        if str(path.relative_to(work)) not in set(expected))
    if missing or invalid or unexpected:
        print("USERLAND LOG SCAN FAILED missing=" + ",".join(missing)
              + " invalid=" + ",".join(invalid) + " unexpected=" + ",".join(unexpected), flush=True)
        return 1
    hits = 0
    for path in logs:
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                for marker in MARKERS:
                    if marker in line:
                        print(f"USERLAND LOG SCAN FAILED path={path} line={number} marker={marker.decode()}", flush=True)
                        hits += 1
    if hits:
        return 1
    print(f"USERLAND LOG SCAN OK logs={len(logs)} serial={len(serial)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
