#!/usr/bin/env python3
"""Exercise the actual patched host ed, including a failed pre-rename sync.

Host consumer behavior only; absd-fs's device replay tests cover crash cuts.
The supplied work directory must be new and exclusively owned by this run.
"""
import argparse
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ed", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    ed = args.ed.resolve()
    work = args.work.resolve()
    work.mkdir()
    shim = work / "fail-sync.c"
    shim.write_text("#include <errno.h>\nint fsync(int fd) { (void)fd; errno = ENOSPC; return -1; }\n")
    library = work / "fail-sync.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", str(shim), "-o", str(library)], check=True)

    def run(name, script, old=b"old\n", fail=False):
        directory = work / name
        directory.mkdir()
        target = directory / "save"
        target.write_bytes(old)
        environment = {"LD_PRELOAD": str(library)} if fail else {}
        with target.open("rb") as reader:
            result = subprocess.run([str(ed), "-s", "save"], cwd=directory,
                                    input=script, env=environment, capture_output=True, timeout=10)
            retained = reader.read()
        (work / (name + ".stdout")).write_bytes(result.stdout)
        (work / (name + ".stderr")).write_bytes(result.stderr)
        assert sorted(p.name for p in directory.iterdir()) == ["save"], "temporary was not retired"
        return result, target.read_bytes(), retained

    result, saved, retained = run("sync-failure", b"H\n1c\nnew\n.\nw\nq\nh\nQ\n", fail=True)
    assert result.returncode == 1, ("sync failure must be reported", result)
    assert saved == retained == b"old\n", "failed save changed previous bytes"
    assert b"warning: file modified" in result.stdout, "failed save cleared the modified-buffer state"
    result, saved, retained = run("success", b"1c\nnew\n.\nw\nq\n")
    assert result.returncode == 0, result
    assert saved == b"new\n" and retained == b"old\n", "save did not publish a fresh object"
    result, saved, retained = run("empty", b"1d\nw\nq\n")
    assert result.returncode == 0 and saved == b"" and retained == b"old\n"
    print("ED REPLACEMENT PASS cases=3 (failed sync, reader identity, empty save)")


if __name__ == "__main__":
    main()
