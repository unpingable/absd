#!/usr/bin/env python3
"""An SSH build still says and reads what the base SSH image did.

  check-ssh-worker.py ELF...      each ELF is an SSH worker: every `worker`
                                  fragment of legacy-ssh-lines.txt is in it
  check-ssh-worker.py --root DIR  the stock programs under DIR: absd-served.elf
                                  and sshd.elf (the same worker), absd-fsd.elf,
                                  absd-logd.elf, commands/absd-sh
  check-ssh-worker.py --self-test

A worker that runs must be more than a file with the right name: `sshd.elf`
was once a program that only exited 2. So a worker also has to be the served
worker with its SSH frontend (scripts/image_flavor.py), and an ABSD ELF.
"""
import os
import pathlib
import re
import sys

if not __debug__ or (not sys.flags.ignore_environment and os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("check-ssh-worker: optimized Python is refused")


def _oracle_require(condition, message=None):
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())


HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import image_flavor  # noqa: E402

LIST = HERE / "legacy-ssh-lines.txt"
STOCK = {"worker": ("absd-served.elf", "sshd.elf"), "absd-fsd.elf": ("absd-fsd.elf",),
         "absd-logd.elf": ("absd-logd.elf",), "commands/absd-sh": ("commands/absd-sh",)}


def fragments(text=None):
    """{program: [bytes]} from the list."""
    found = {}
    for line in (LIST.read_text() if text is None else text).splitlines():
        if not line or line.startswith("#"):
            continue
        programs, fragment = line.split("\t", 1)
        for program in programs.split(","):
            found.setdefault(program, []).append(fragment.encode())
    return found


# The names a build selects (served-core/src/presentation.rs: TAG, NOUN,
# COMPONENT; fsd/src/journal.rs). A line written `"{TAG} FILTER profile="`
# prints the base's bytes, but the ELF holds the name and the rest apart.
SELECTED = re.compile(rb"(SSH|sshd)")


def present(data, fragment):
    """`fragment` is in `data` whole, or in the parts a selected name
    divides it into, each of them and the name itself present."""
    if fragment in data:
        return True
    parts = SELECTED.split(fragment)
    if len(parts) == 1:
        return False
    return all(part in data for part in parts if part.strip())


def missing(data, wanted):
    return [fragment for fragment in wanted if not present(data, fragment)]


def check_worker(name, data, wanted):
    if data[:4] != b"\x7fELF":
        return f"{name}: not an ELF"
    try:
        image_flavor.worker(data, True, name)
    except image_flavor.Refused as error:
        return str(error)
    lost = missing(data, wanted)
    if lost:
        return f"{name}: {len(lost)} legacy fragment(s) gone, first {lost[0]!r}"
    return None


def self_test():
    wanted = fragments("# c\nworker\tSSH LISTENING port=\nworker,absd-fsd.elf\t/ssh/host_ed25519_seed\nabsd-logd.elf\tservice.sshd\n")
    _oracle_require(wanted == {"worker": [b"SSH LISTENING port=", b"/ssh/host_ed25519_seed"],
                               "absd-fsd.elf": [b"/ssh/host_ed25519_seed"],
                               "absd-logd.elf": [b"service.sshd"]})
    good = b"\x7fELF\0SERVED READY boot=\0SSH LISTENING port=\0/ssh/host_ed25519_seed\0"
    _oracle_require(check_worker("w", good, wanted["worker"]) is None)
    # A selected name printed through a constant divides the fragment;
    # a reworded line is still caught.
    _oracle_require(present(b"\0SSH\0 FILTER profile=\0", b"SSH FILTER profile="))
    _oracle_require(present(b"\0sshd\0; \0 is not running\0", b"; sshd is not running"))
    _oracle_require(not present(b"\0SSH\0 FILTERS profile:\0", b"SSH FILTER profile="))
    _oracle_require(not present(b"\0 FILTER profile=\0", b"SSH FILTER profile="))
    refused = {"the stub that exits 2": b"\x7fELF\0sshd: the ABSD worker binary is absd-served\0",
               "a no-SSH worker under the SSH name": b"\x7fELF\0SERVED READY boot=\0",
               "a worker that lost a legacy line": b"\x7fELF\0SERVED READY boot=\0SSH LISTENING port=\0",
               "not a program": b"SERVED READY boot= SSH LISTENING port= /ssh/host_ed25519_seed"}
    for label, data in refused.items():
        _oracle_require(check_worker("w", data, wanted["worker"]), lambda: label)
    real = fragments()
    _oracle_require(len(real["worker"]) > 90 and {"absd-fsd.elf", "absd-logd.elf", "commands/absd-sh"} <= set(real))
    for needed in (b"SSH LISTENING port=", b"SSH RECOVERY streak=", b"SSH NET ", b"LOCAL READY boot="):
        _oracle_require(any(needed in fragment for fragment in real["worker"]), lambda: needed)
    print(f"SSH WORKER CHECK SELF-TEST PASS refused={len(refused)} fragments={sum(map(len, real.values()))}")


def main(argv):
    if argv[1:] == ["--self-test"]:
        self_test()
        return 0
    wanted = fragments()
    failures, checked = [], 0
    if len(argv) == 3 and argv[1] == "--root":
        root = pathlib.Path(argv[2])
        for program, files in STOCK.items():
            for file in files:
                data = (root / file).read_bytes()
                checked += 1
                if program == "worker":
                    error = check_worker(file, data, wanted[program])
                else:
                    lost = missing(data, wanted.get(program, []))
                    error = f"{file}: {len(lost)} legacy fragment(s) gone, first {lost[0]!r}" if lost else None
                if error:
                    failures.append(error)
    elif len(argv) > 1 and not argv[1].startswith("-"):
        for path in argv[1:]:
            checked += 1
            error = check_worker(path, pathlib.Path(path).read_bytes(), wanted["worker"])
            if error:
                failures.append(error)
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for failure in failures:
        print(f"SSH WORKER CHECK FAIL {failure}", file=sys.stderr)
    if not failures:
        print(f"SSH WORKER CHECK OK programs={checked} fragments={sum(map(len, wanted.values()))}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
