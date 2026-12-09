#!/usr/bin/env python3
import hashlib
import pathlib
import subprocess
import sys

EXPECTED_SHA256 = "d49461299bd396c94798049581d5765285537fb21b2f68eb7d372767c28207f1"
EXPECTED_BUILD_ID = "31c146fe31ab4175cdaaab21a65e83ed7c66c970"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: check-linux-l2-input.py BUSYBOX")
    path = pathlib.Path(sys.argv[1])
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == EXPECTED_SHA256, path
    notes = subprocess.check_output(["readelf", "-n", str(path)], text=True)
    assert EXPECTED_BUILD_ID in notes, path
    print(f"LINUX L2 INPUT OK {path}")


if __name__ == "__main__":
    main()
