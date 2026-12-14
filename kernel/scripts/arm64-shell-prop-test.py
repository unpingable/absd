#!/usr/bin/env python3
"""Seeded randomized property driver for the interactive ARM64 QEMU shell.

Exercises random interleavings of built-ins, foreground/captured/background
programs, fault isolation (`trap`), line editing (backspace/delete, CRLF/LF/CR,
chunked delivery, >96-byte line truncation), and asserts full resource
reclamation (`ARM SHELL RECLAIM OK`, `dropped=0`, zero panics) at shutdown.

Also supports `--check-terminal-hygiene` to test raw-terminal edge cases
(ANSI escape sequences and post-CR newlines).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import selectors
import subprocess
import sys
import time


LINE_CAPACITY = 96
MAX_JOBS = 8


class GuestSession:
    def __init__(self, command, log_path, timeout_s=90):
        self.command = command
        self.log_path = Path(log_path)
        self.timeout_s = timeout_s
        self.pending = bytearray()
        self.deadline = 0.0
        self._log = None
        self._guest = None
        self._selector = None

    def __enter__(self):
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log = self.log_path.open("wb", buffering=0)
        self._guest = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            bufsize=0,
        )
        self._selector = selectors.DefaultSelector()
        self._selector.register(self._guest.stdout, selectors.EVENT_READ)
        self.deadline = time.monotonic() + self.timeout_s
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if self._selector is not None:
                self._selector.close()
        finally:
            if self._guest is not None:
                if self._guest.poll() is None:
                    self._guest.kill()
                    self._guest.wait(timeout=5)
                self._guest.__exit__(exc_type, exc, tb)
            if self._log is not None:
                self._log.close()

    def expect(self, marker):
        while marker not in self.pending:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0 or not self._selector.select(remaining):
                tail = bytes(self.pending[-300:])
                raise TimeoutError(f"waiting for {marker!r}; pending tail={tail!r}")
            data = os.read(self._guest.stdout.fileno(), 4096)
            if not data:
                tail = bytes(self.pending[-300:])
                raise RuntimeError(f"guest stopped before {marker!r}; pending tail={tail!r}")
            self._log.write(data)
            self.pending.extend(data)
        idx = self.pending.index(marker)
        before = bytes(self.pending[:idx])
        del self.pending[: idx + len(marker)]
        return before

    def send_chunked(self, payload, rng=None):
        if rng is None:
            self._guest.stdin.write(payload)
            self._guest.stdin.flush()
            return
        pos = 0
        while pos < len(payload):
            step = rng.randint(1, min(12, len(payload) - pos))
            self._guest.stdin.write(payload[pos : pos + step])
            self._guest.stdin.flush()
            pos += step

    def run_command(self, payload, markers, rng=None):
        self.send_chunked(payload, rng=rng)
        for marker in markers:
            self.expect(marker)
        self.expect(b"> ")

    def finish_and_check(self):
        self.send_chunked(b"quit\r")
        self.expect(b"shell: bye\n")
        self.expect(b"INIT REAP OK\n")
        self.expect(b"USER EXIT pid=1 status=0\n")
        self.expect(b"ARM SHELL UART overruns=0 corrupt=0\n")
        self.expect(b"ARM SHELL RECLAIM OK\nARM PSCI POWEROFF\n")
        extra, _ = self._guest.communicate(timeout=5)
        self._log.write(extra)
        if self._guest.returncode or self.pending or extra:
            raise RuntimeError(
                f"unexpected shutdown: rc={self._guest.returncode} "
                f"pending={bytes(self.pending)!r} extra={extra!r}"
            )


def with_typos(text, rng):
    """Inject 0..=2 backspace/delete edits into an ASCII command line."""
    if rng.random() < 0.5 or not text:
        return text
    out = bytearray()
    for byte in text:
        if rng.random() < 0.15:
            typo = rng.choice(b"xyz98")
            bs = rng.choice((8, 127))
            out.append(typo)
            out.append(bs)
        out.append(byte)
    return bytes(out)


def run_property_session(command, log_path, seed, steps):
    rng = random.Random(seed)
    started = time.monotonic()
    # Reference model of the shell's job table: {job_id: (prog_name, killed)}
    jobs = {}
    next_job = 1
    history = []

    with GuestSession(command, log_path, timeout_s=120) as guest:
        guest.expect(b"SHELL AUTHORITY handles=1 kinds=console\n")
        guest.expect(b"absd shell: ")
        guest.expect(b"\n> ")

        for step in range(steps):
            eol = rng.choice((b"\r", b"\n", b"\r\n"))
            live_ids = [jid for jid, (_, killed) in jobs.items() if not killed]
            all_killed = bool(jobs) and not live_ids

            choices = [
                "exit7",
                "hello_b",
                "hello_b_pipe",
                "trap",
                "help",
                "jobs",
                "reserved",
                "unknown",
                "overlong",
                "kill_missing",
            ]
            if len(jobs) < MAX_JOBS:
                choices.extend(["spawn_sleeper", "spawn_sleeper"])
            if live_ids:
                choices.extend(["kill_live", "kill_live"])
            if all_killed:
                choices.extend(["wait_jobs", "wait_jobs"])

            action = rng.choice(choices)
            history.append(f"{step}:{action}")

            if action == "exit7":
                line = with_typos(b"exit7", rng) + eol
                guest.run_command(line, [b"shell: exit7 exited 7\n"], rng=rng)
            elif action == "hello_b":
                line = with_typos(b"hello-b", rng) + eol
                guest.run_command(
                    line,
                    [b"user-B: hello from ELF userspace\n", b"shell: hello-b exited 0\n"],
                    rng=rng,
                )
            elif action == "hello_b_pipe":
                line = with_typos(b"hello-b |", rng) + eol
                guest.run_command(
                    line,
                    [
                        b"shell: hello-b exited 0\n",
                        b"shell: captured 33 bytes from hello-b\n",
                        b"user-B: hello from ELF userspace\n",
                    ],
                    rng=rng,
                )
            elif action == "trap":
                guest.run_command(
                    b"trap" + eol,
                    [b"kind=undefined", b"shell: trap faulted vector 0\n"],
                    rng=rng,
                )
            elif action == "help":
                guest.run_command(
                    b"help" + eol,
                    [b"Programs: hello-b, exit7, sleeper [ticks], trap\n"],
                    rng=rng,
                )
            elif action == "reserved":
                prog = rng.choice((b"shell", b"shell |", b"init"))
                guest.run_command(prog + eol, [b"shell: reserved boot program\n"], rng=rng)
            elif action == "unknown":
                name = bytes(rng.choice(b"bcdfghklmnpqrstvwz") for _ in range(rng.randint(3, 10)))
                guest.run_command(
                    name + eol,
                    [b"shell: unknown program " + name + b"\n"],
                    rng=rng,
                )
            elif action == "overlong":
                extra = rng.randint(1, 20)
                prefix = bytes(rng.choice(b"ao") for _ in range(LINE_CAPACITY))
                tail = bytes(rng.choice(b"xyz!") for _ in range(extra))
                guest.run_command(
                    prefix + tail + eol,
                    [prefix + b"\nshell: unknown program " + prefix + b"\n"],
                    rng=rng,
                )
            elif action == "spawn_sleeper":
                jid = next_job
                next_job += 1
                jobs[jid] = ("sleeper", False)
                guest.run_command(
                    b"sleeper 60000 &" + eol,
                    [f"shell: started sleeper as job {jid} ".encode()],
                    rng=rng,
                )
            elif action == "jobs":
                if not jobs:
                    expected = [b"shell: no jobs\n"]
                else:
                    expected = [
                        f"job {jid}: {prog} pid ".encode() for jid, (prog, _) in jobs.items()
                    ]
                guest.run_command(b"jobs" + eol, expected, rng=rng)
            elif action == "kill_live":
                jid = rng.choice(live_ids)
                prog, _ = jobs[jid]
                jobs[jid] = (prog, True)
                guest.run_command(
                    f"kill {jid}".encode() + eol,
                    [f"shell: killed job {jid}\n".encode()],
                    rng=rng,
                )
            elif action == "kill_missing":
                missing = next_job + rng.randint(5, 50)
                guest.run_command(
                    f"kill {missing}".encode() + eol,
                    [f"shell: no job {missing}\n".encode()],
                    rng=rng,
                )
            elif action == "wait_jobs":
                expected = [
                    f"shell: job {jid} ({prog}) killed\n".encode()
                    for jid, (prog, _) in jobs.items()
                ]
                jobs.clear()
                guest.run_command(b"wait" + eol, expected, rng=rng)

        # Clean up any remaining background jobs before quitting.
        for jid, (prog, killed) in list(jobs.items()):
            if not killed:
                guest.run_command(
                    f"kill {jid}\r".encode(),
                    [f"shell: killed job {jid}\n".encode()],
                )
        if jobs:
            expected = [
                f"shell: job {jid} ({prog}) killed\n".encode()
                for jid, (prog, _) in jobs.items()
            ]
            jobs.clear()
            guest.run_command(b"wait\r", expected)

        guest.finish_and_check()

    serial = Path(log_path).read_bytes()
    if b"PANIC" in serial or b"ASSERTION FAILED" in serial or b"ARM A2 OK" in serial:
        raise RuntimeError("panic or incorrect boot profile in serial log")
    um = re.search(rb"^ARM SHELL UART overruns=(\d+) corrupt=(\d+)$", serial, re.M)
    if not um:
        raise RuntimeError("missing ARM SHELL UART accounting line")
    overruns, corrupt = (int(um.group(1)), int(um.group(2)))
    if overruns != 0 or corrupt != 0:
        raise RuntimeError(f"UART hardware errors: overruns={overruns} corrupt={corrupt}")
    m = re.search(rb"^ARM SHELL INPUT reads=(\d+) waits=(\d+) dropped=(\d+)$", serial, re.M)
    if not m:
        raise RuntimeError("missing ARM SHELL INPUT accounting line")
    reads, waits, dropped = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if reads == 0 or waits == 0 or dropped != 0:
        raise RuntimeError(f"bad input stats: reads={reads} waits={waits} dropped={dropped}")

    return {
        "mode": "property",
        "seed": seed,
        "steps": steps,
        "duration_s": round(time.monotonic() - started, 2),
        "overruns": overruns,
        "corrupt": corrupt,
        "reads": reads,
        "waits": waits,
        "dropped": dropped,
        "history": history,
        "ok": True,
    }


def run_terminal_hygiene(command, log_path):
    """Targeted regression probe for raw-terminal shell edge cases
    (see kernel/docs/ARM64-REVIEW-NOTES.md finding #5):
      1. ANSI CSI escape sequence (Up Arrow: ESC [ A) must not leak '[A' into
         the command buffer.
      2. CRLF counts once even across reads. A further LF submits an empty line.
    """
    started = time.monotonic()
    with GuestSession(command, log_path, timeout_s=10) as guest:
        guest.expect(b"SHELL AUTHORITY handles=1 kinds=console\n")
        guest.expect(b"absd shell: ")
        guest.expect(b"\n> ")

        # Case 1: ANSI escape sequence (Up Arrow) before a valid command.
        guest.send_chunked(b"\x1b[Aexit7\r")
        reply = guest.expect(b"\n> ")
        if not reply.startswith(b"exit7\n") or b"shell: exit7 exited 7" not in reply:
            raise AssertionError(
                f"ANSI escape sequence corrupted shell command; reply={reply!r}"
            )

        # CR and LF may arrive on different scheduler ticks. Use a command
        # as a fence so an extra prompt cannot be consumed unnoticed.
        guest.send_chunked(b"\nhelp\n")
        reply = guest.expect(b"\n> ")
        if not reply.startswith(b"help\nPrograms:"):
            raise AssertionError(f"split CRLF produced an extra prompt: {reply!r}")
        guest.send_chunked(b"\n")
        if guest.expect(b"\n> "):
            raise AssertionError("unexpected output for an empty line")
        guest.finish_and_check()

    serial = Path(log_path).read_bytes()
    if b"PANIC" in serial or b"ASSERTION FAILED" in serial or b"ARM A2 OK" in serial:
        raise RuntimeError("panic or incorrect boot profile in serial log")
    if not re.search(rb"^ARM SHELL UART overruns=0 corrupt=0$", serial, re.M):
        raise RuntimeError("UART errors or missing UART accounting")
    if not re.search(rb"^ARM SHELL INPUT reads=[1-9]\d* waits=[1-9]\d* dropped=0$", serial, re.M):
        raise RuntimeError("missing blocked console read or lost input")

    return {
        "mode": "terminal-hygiene",
        "duration_s": round(time.monotonic() - started, 2),
        "ok": True,
    }


def kernel_sha256(qemu_cmd):
    if "-kernel" in qemu_cmd:
        idx = qemu_cmd.index("-kernel")
        if idx + 1 < len(qemu_cmd):
            p = Path(qemu_cmd[idx + 1])
            if p.is_file():
                return hashlib.sha256(p.read_bytes()).hexdigest()
    return None


def display_path(path):
    """Return a repo-relative path when possible to avoid leaking host paths."""
    resolved = Path(path).resolve()
    repo_root = Path(__file__).resolve().parent.parent.parent
    try:
        return str(resolved.relative_to(repo_root))
    except ValueError:
        return resolved.name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", required=True, help="Path to write serial capture")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed")
    parser.add_argument("--steps", type=int, default=20, help="Randomized command steps")
    parser.add_argument("--json", help="Optional path to write structured JSON verdict")
    parser.add_argument(
        "--check-terminal-hygiene",
        action="store_true",
        help="Run ANSI escape & post-CR LF regression probes instead of random session",
    )
    parser.add_argument("qemu", nargs=argparse.REMAINDER, help="QEMU command after '--'")
    args = parser.parse_args()

    qemu_cmd = args.qemu
    if qemu_cmd and qemu_cmd[0] == "--":
        qemu_cmd = qemu_cmd[1:]
    if not qemu_cmd:
        parser.error("missing QEMU command after '--'")

    sha = kernel_sha256(qemu_cmd)
    log_label = display_path(args.log)
    try:
        if args.check_terminal_hygiene:
            result = run_terminal_hygiene(qemu_cmd, args.log)
        else:
            result = run_property_session(qemu_cmd, args.log, args.seed, args.steps)
        result["kernel_sha256"] = sha
        result["serial_log"] = log_label
        if args.json:
            Path(args.json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json).write_text(json.dumps(result, indent=2) + "\n")
        if args.check_terminal_hygiene:
            print(f"ARM SHELL TERMINAL HYGIENE OK ({log_label})")
        else:
            print(
                f"ARM SHELL PROP TEST OK seed={args.seed} steps={args.steps} "
                f"reads={result['reads']} waits={result['waits']} dropped={result['dropped']} "
                f"({result['duration_s']}s)"
            )
    except Exception as exc:
        failure = {
            "mode": "terminal-hygiene" if args.check_terminal_hygiene else "property",
            "seed": args.seed,
            "steps": args.steps,
            "kernel_sha256": sha,
            "serial_log": log_label,
            "ok": False,
            "error": str(exc),
        }
        if args.json:
            Path(args.json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json).write_text(json.dumps(failure, indent=2) + "\n")
        print(f"ARM SHELL PROP TEST FAILED: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
