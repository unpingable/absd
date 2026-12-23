#!/usr/bin/env python3
"""Which image a program or an operator image belongs to, read from bytes.

An operator image is built in one of two selections: the stock SSH image, or
`--no-ssh`. The selection is not a label. This module reads it back from
the bytes themselves, so a file under the wrong name, a program built with
the other selection, or a manifest edited afterwards is refused:

  worker(data, ssh)        the worker ELF is of the stated selection
  program(name, data)      one no-SSH program, manual page or site file
  no_ssh_image(out, tree)  a finished OUT directory: MANIFEST, every file on
                           the disk, the raw disk and the raw ISO (kernel,
                           init, worker, file server and logd are in it)

`image_flavor.py check-no-ssh OUT` runs the last from a shell; the image
builder runs it before it writes MANIFEST (scripts/operator_image.py).

What a no-SSH image must not contain, anywhere:

  sshd (as text), sunset    the SSH server and its library, by name
  absd-sftp                 the SFTP subsystem worker
  /ssh/                     the SSH credential namespace
  SSH LISTENING, SSH RECOVERY, SSH NET, LOCAL READY
                            the legacy readiness and carrier lines

One exact exception is declared, with its reason, in ALLOWED.
"""
import hashlib
import pathlib
import re
import sys

NO_SSH_WORKER = "absd-served-no-ssh.elf"
SSH_WORKER = "absd-served.elf"

FORBIDDEN = (
    ("sshd", re.compile(rb"sshd|SSHD|Sshd")),
    ("sunset", re.compile(rb"sunset", re.I)),
    ("absd-sftp", re.compile(rb"absd-sftp")),
    ("/ssh/", re.compile(rb"/ssh/")),
    ("SSH LISTENING", re.compile(rb"SSH LISTENING")),
    ("SSH RECOVERY", re.compile(rb"SSH RECOVERY")),
    ("SSH NET", re.compile(rb"SSH NET")),
    ("LOCAL READY", re.compile(rb"LOCAL READY")),
)

# (pattern name, exact bytes at the match): the file server of a no-SSH
# image reads this one path, once, to carry an enrollment made under the SSH
# layout into /accounts (fsd/src/accounts.rs). It is a legacy data path, not
# a reference to an SSH program, and nothing else under /ssh/ is allowed.
ALLOWED = (("/ssh/", b"/ssh/local-login"),)

# What each selection's worker says of itself: the neutral readiness line is
# in both; only the SSH worker has the listener line.
NEUTRAL_READY = b"SERVED READY boot="
SSH_READY = b"SSH LISTENING port="


# A four-letter name is short enough to turn up by chance in megabytes of
# compressed or binary data: the first native build's ISO held the bytes
# `SShD` between two unprintable ones. A name is text, so `sshd` counts only
# as text: in one of the three spellings a person writes, and either inside
# a run of at least TEXT_RUN printable bytes (as `strings -n 8` would show
# it) or in a shorter printable run that NUL bytes or the ends of the data
# bound on both sides (a C string, or a name in a zero-padded table). The
# longer patterns are counted wherever they are.
TEXT_ONLY = ("sshd",)
TEXT_RUN = 8


def _printable(byte):
    return 32 <= byte < 127 or byte in (9, 10, 13)


def in_text(data, start, end):
    """Whether data[start:end] is text: see TEXT_ONLY."""
    left = start
    while left > 0 and start - left < TEXT_RUN and _printable(data[left - 1]):
        left -= 1
    right = end
    while right < len(data) and right - end < TEXT_RUN and _printable(data[right]):
        right += 1
    if right - left >= TEXT_RUN:
        return True
    return (left == 0 or data[left - 1] == 0) and (right == len(data) or data[right] == 0)


class Refused(Exception):
    pass


def findings(data):
    """[(pattern name, offset, printable context)] for every forbidden
    occurrence in `data` that ALLOWED does not name."""
    found = []
    for name, pattern in FORBIDDEN:
        for match in pattern.finditer(data):
            at = match.start()
            if any(name == allowed and data.startswith(exact, at) for allowed, exact in ALLOWED):
                continue
            if name in TEXT_ONLY and not in_text(data, at, match.end()):
                continue
            context = data[max(0, at - 24):match.end() + 24]
            found.append((name, at, "".join(chr(b) if 32 <= b < 127 else "." for b in context)))
    return found


def program(name, data):
    """Refuse a no-SSH program, page or file that has a forbidden name."""
    found = findings(data)
    if found:
        pattern, at, context = found[0]
        raise Refused(f"{name}: {pattern!r} at byte {at} ({context!r}); {len(found)} occurrence(s). "
                      "A no-SSH image holds no SSH program, path or legacy line")


def worker(data, ssh, name="worker"):
    """The worker is of the stated selection, whatever its file is called."""
    if NEUTRAL_READY not in data:
        raise Refused(f"{name}: not a served worker (no neutral readiness line)")
    if ssh:
        if SSH_READY not in data:
            raise Refused(f"{name}: an SSH image needs the SSH worker, and this one has no SSH listener line; "
                          "it was built with the no-SSH selection")
    else:
        program(name, data)


def manifest(text):
    """A no-SSH MANIFEST names the no-SSH worker and no SSH file."""
    lines = text.splitlines()
    workers = [line.split(" ", 1)[1] for line in lines if line.startswith("worker ")]
    if workers != [NO_SSH_WORKER]:
        raise Refused(f"MANIFEST: worker is {workers or 'absent'}, not {NO_SSH_WORKER}")
    program("MANIFEST", text.encode())


def is_no_ssh(out):
    """Whether OUT's MANIFEST says it is a no-SSH image (the launcher and
    reconfiguration read the selection from here; `no_ssh_image` proves it)."""
    path = pathlib.Path(out) / "MANIFEST"
    if not path.is_file():
        return False
    return any(line == f"worker {NO_SSH_WORKER}" for line in path.read_text().splitlines())


def no_ssh_iso(out, text, iso="absd-operator.iso"):
    """Verify the ISO digest recorded in MANIFEST and read its selection."""
    recorded = [line[4:] for line in text.splitlines() if line.startswith("iso ")]
    data = (pathlib.Path(out) / iso).read_bytes()
    if recorded != [hashlib.sha256(data).hexdigest()]:
        raise Refused(f"{iso}: ISO digest mismatch against MANIFEST")
    worker(data, False, name=f"raw:{iso}")


def no_ssh_image(out, tree, *, iso="absd-operator.iso", image="absd-operator.img", manifest_text=None):
    """Every byte of a finished no-SSH OUT. `tree(image)` gives the disk's
    files as {path: bytes}. Returns the number of things read."""
    out = pathlib.Path(out)
    text = manifest_text if manifest_text is not None else (out / "MANIFEST").read_text()
    manifest(text)
    files = tree(out / image)
    for path, data in sorted(files.items()):
        if path.startswith("/ssh/") or path == "/ssh":
            raise Refused(f"disk: {path} exists in a no-SSH image")
        program("disk path", path.encode())
        program(f"disk:{path}", data)
    # The raw media too: the ISO holds the kernel with init, the worker, the
    # file server and logd; the raw disk catches anything outside a file.
    program(f"raw:{image}", (out / image).read_bytes())
    no_ssh_iso(out, text, iso)
    return len(files) + 3


def main(argv):
    if len(argv) != 3 or argv[1] not in ("check-no-ssh", "check-no-ssh-iso"):
        print("usage: image_flavor.py {check-no-ssh,check-no-ssh-iso} OUT", file=sys.stderr)
        return 2
    if argv[1] == "check-no-ssh-iso":
        out = pathlib.Path(argv[2])
        try:
            content = (out / "MANIFEST").read_text()
            manifest(content)
            no_ssh_iso(out, content)
        except (Refused, OSError, UnicodeError) as error:
            print(f"NO-SSH ISO CHECK FAIL {error}", file=sys.stderr)
            return 1
        return 0
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import operator_image
    try:
        count = no_ssh_image(argv[2], operator_image.tree)
    except (Refused, OSError, operator_image.absd_fs.Refused) as error:
        print(f"NO-SSH IMAGE CHECK FAIL {error}", file=sys.stderr)
        return 1
    print(f"NO-SSH IMAGE CHECK PASS objects={count}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
