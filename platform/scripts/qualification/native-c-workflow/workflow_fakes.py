"""Host-only stand-ins for the guest PTY, SSH and SFTP used by acquisition.acquire."""
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
PROMPT = b"$ "
PRIOR = "a" * 64
# Mode-1 batch-04 settled sample: primary shell 301/365 with no child in any state.
BATCH04_SHELL, BATCH04_SHELL_ID = 301, 365
BATCH04_CHILD, BATCH04_CHILD_ID = 440, 504
ROOT = "/home/operator/c-proof-0123456789abcdef"
INPUTS = ["replacement.c", "unit1.c"]
NONCE = "0123456789abcdef"


def batch04_settled():
    return (FIXTURES / "batch-04-051-ps-settled.stdout").read_bytes()


def with_rows(data, *rows):
    return data + b"".join(json.dumps(row, separators=(",", ":")).encode() + b"\n" for row in rows)


def shell_child(pid, incarnation, state, *, ppid=BATCH04_SHELL, image="filesystem-image", name="llc",
                bound_root=(BATCH04_SHELL, BATCH04_SHELL_ID)):
    return {"v": 1, "snapshot": "per-slot", "slot": 9, "pid": pid, "ppid": ppid, "state": state, "wait": "-",
            "handles": 7, "cpu": None, "image": image, "image_index": 4294967295, "exit": None,
            "fault_vector": None, "declared_name": name, "incarnation": incarnation, "binding": "bound",
            "bound_root_pid": bound_root[0], "bound_root_incarnation": bound_root[1]}


class Clock:
    """Deterministic monotonic_ns that advances one millisecond per read."""

    def __init__(self, start):
        self.now = start

    def __call__(self):
        self.now += 1_000_000
        return self.now


class Term:
    def __init__(self):
        self.shown = PROMPT
        self.mark = len(PROMPT)
        self.between = b""
        self.typed = []

    def _read(self, timeout):
        return None

    def rest(self):
        return b""

    def type(self, data):
        self.typed.append(data)

    def expect(self, pattern, timeout):
        return True


class Backend:
    class AbsdTarget:
        pty_prompt = PROMPT

        @staticmethod
        def interrupt(target, judge, term, reason):
            term.type(b"\x03")


def batch04_closing_scratch():
    """The find section of batch-04's closing probe 050: 1.bc, 1.o and a 2-*.bc.tmp staging name."""
    data = (FIXTURES / "batch-04-050-compound-scratch-bracket.stdout").read_bytes()
    return data[:data.index(b'{"v":1')]


def batch04_scratch_under(workspace):
    return batch04_closing_scratch().replace(b"/home/operator/c-proof-de097ab005a98824/program.cc-301",
                                             workspace.encode())


class Ssh:
    """Answer each probe by its exact command; ps answers come from a queue."""

    def __init__(self, ps, compound=None, scratch=None):
        self.ps = list(ps)
        self.compound = compound
        self.scratch = scratch
        self.calls = []

    def __call__(self, client, key, command, timeout=120):
        self.calls.append((command, timeout))
        if command == "/bin/ps -A --json":
            return 0, self.ps.pop(0), b""
        if command.startswith("test ! -e "):
            return 0, b"", b""
        if command.startswith("find ") and self.scratch is not None:
            if isinstance(self.scratch, BaseException):
                raise self.scratch
            return self.scratch
        if self.compound is not None:
            return self.compound(command, timeout)
        raise AssertionError(f"unexpected probe {command!r}")


def timed_out(command, timeout):
    raise subprocess.TimeoutExpired(command, timeout, output=b"", stderr=b"")


def prior_readback(client, key, sftp, remote, local, capture_dir, *, timeout=120):
    return dict(begin_ns=1, end_ns=2, elf_sha256=PRIOR)
