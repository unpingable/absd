#!/usr/bin/env python3
"""SSH interoperability matrix for the ABSD SSH server (ssh/).

The client is always the host's /usr/bin/ssh with throwaway keys, strict
host key checking against a private known_hosts file built from the key the
server reports, and no configuration file. The same checks run against a
target:

  linux   the sshd binary built for Linux (development reference);
  absd    sshd on ABSD under QEMU (`-netdev user,hostfwd=...`), driven by
          scripts/ssh_absd.py.

Every check prints one line. Source-declared groups continue independently;
dependent groups name their failed root check as BLOCKED. Any failed group
keeps the matrix's final result failed, even when later groups pass.
"""

import argparse
import contextlib
import hashlib
import json
import os
import pathlib
import re
import select
import uuid
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

here = pathlib.Path(__file__).resolve().parent

SSH = "/usr/bin/ssh"
SFTP = "/usr/bin/sftp"
SCP = "/usr/bin/scp"
KEYGEN = "/usr/bin/ssh-keygen"


class Failed(Exception):
    pass


class Indeterminate(Failed):
    """The required experimental precondition was not witnessed."""


class InvalidCalibration(Indeterminate):
    """Host observation apparatus did not pass its pre-cell calibration."""


def require(condition, message):
    if not condition:
        raise Failed(message)


@contextlib.contextmanager
def endpoint_errors():
    """Scope socket deadlines/refusals to an actual target observation."""
    try:
        yield
    except (ConnectionRefusedError, TimeoutError) as error:
        raise Failed(f"target endpoint {type(error).__name__}: {error}") from error


def keygen(path):
    subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", path.name, "-f", str(path)], check=True)
    return path


class Client:
    def __init__(self, work, port):
        self.work = work
        self.port = port
        self.known_hosts = work / "known_hosts"

    def base(self, key, extra=()):
        return [
            SSH, "-F", "/dev/null", "-p", str(self.port), "-i", str(key),
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self.known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=20",
            "-o", "ServerAliveInterval=0", "-o", "LogLevel=ERROR", *extra, "127.0.0.1",
        ]

    def run(self, key, command=None, stdin=b"", extra=(), timeout=120):
        argv = self.base(key, extra) + ([command] if command is not None else [])
        p = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr

    def terminal(self, key, command=None, extra=()):
        """/usr/bin/ssh on a host pseudo-terminal (so the client really
        allocates one), `-tt` unless `extra` says otherwise."""
        return Terminal(self.base(key, ("-tt", *extra)) + ([command] if command is not None else []))

    def transfer_argv(self, program, key, *extra):
        """sftp or scp with the same key, pinning and endpoint as `base`."""
        return [
            program, "-F", "/dev/null", "-P", str(self.port), "-i", str(key),
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self.known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=20",
            "-o", "LogLevel=ERROR", *extra,
        ]

    def trust(self, public):
        self.known_hosts.write_text(f"[127.0.0.1]:{self.port} {public}\n")


class Terminal:
    """A client on a host pseudo-terminal, driven like a person typing:
    wait for the client to put its terminal in raw mode, type, expect."""

    def __init__(self, argv):
        import pty
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execv(argv[0], argv)
        self.shown = b""
        self.mark = 0
        self.status = None

    def _read(self, timeout):
        import select
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return True
        try:
            data = os.read(self.fd, 4096)
        except OSError:
            data = b""
        if not data:
            return False
        self.shown += data
        return True

    def wait_raw(self, timeout=60):
        """The client switches its terminal to raw mode once the session
        is set up; typing earlier would be edited by the host's terminal."""
        import termios
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not termios.tcgetattr(self.fd)[3] & termios.ICANON:
                return True
            if not self._read(0.1):
                return False
        return False

    def type(self, data):
        os.write(self.fd, data)

    def expect(self, want, timeout=60):
        """Waits until `want` appears after the previous match; returns
        whether it did (the text between is kept in `between`)."""
        deadline = time.monotonic() + timeout
        while True:
            i = self.shown.find(want, self.mark)
            if i >= 0:
                self.between = self.shown[self.mark:i]
                self.mark = i + len(want)
                return True
            if time.monotonic() >= deadline or not self._read(min(0.2, deadline - time.monotonic())):
                self.between = self.shown[self.mark:]
                return False

    def rest(self):
        return self.shown[self.mark:]

    def resize(self, rows, cols):
        import fcntl
        import termios
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def wait(self, timeout=60):
        """The client's exit status, or None if it is still running."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                while self._read(0.05) and len(self.shown) < 1 << 20:
                    pass
                self.status = os.waitstatus_to_exitcode(status)
                return self.status
            self._read(0.1)
        return None

    def close(self):
        if self.status is None:
            try:
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, 0)
            except ProcessLookupError:
                pass
        os.close(self.fd)


class Matrix:

    def __init__(self, target, work):
        self.t = target
        # The Linux reference keeps its host policy; all ABSD target variants,
        # including ServedMatrix's backend, use the operator session policy.
        self.operator_home = None if isinstance(target, LinuxTarget) else "/home/operator"
        self.work = work
        self.op = keygen(work / "id_operator")
        self.other = keygen(work / "id_other")
        self.passed = []
        self.checks = 0

    def check(self, name, ok, detail=""):
        self.checks += 1
        observed = getattr(self, "_group_check_names", None)
        if observed is not None:
            observed.append(name)
        print(f"  {'ok  ' if ok else 'FAIL'} {name}{(': ' + detail) if detail and not ok else ''}", flush=True)
        if not ok:
            self.capture_failure_journal(name, detail)
            error = Failed(f"{name}: {detail}")
            error.check = name
            raise error

    def run_check_groups(self, groups):
        """Run source-declared call lists in order; no inferred prerequisites."""
        groups = list(groups)
        seen = set()
        if not groups:
            raise ValueError("no check groups declared")
        for name, prerequisites, calls in groups:
            if not isinstance(name, str) or not name or name in seen:
                raise ValueError("invalid or duplicate check group")
            if any(parent not in seen for parent in prerequisites):
                raise ValueError(f"unknown or later prerequisite for {name}")
            if not calls or not all(callable(call) for call in calls):
                raise ValueError(f"no check calls for {name}")
            seen.add(name)
        self.group_outcomes = outcomes = {}
        for name, prerequisites, calls in groups:
            blocked = next((parent for parent in prerequisites
                            if outcomes[parent]["outcome"] != "PASS"), None)
            row = {"v": 1, "scope": getattr(self, "_group_scope", "fixture"),
                   "name": name, "checks": []}
            if blocked is not None:
                root = outcomes[blocked]
                row.update(outcome="BLOCKED", prerequisite=blocked,
                           failed_group=root["failed_group"], blocker=root["blocker"])
            else:
                self._group_check_names = row["checks"]
                try:
                    for call in calls:
                        call()
                except InvalidCalibration:
                    raise
                except Failed as error:
                    check = getattr(error, "check", None) or str(error) or name
                    if not getattr(error, "check", None):
                        print(f"  FAIL {check}", flush=True)
                    row.update(outcome="FAIL", failed_group=name, blocker=check, detail=str(error))
                except subprocess.TimeoutExpired as error:
                    # Only endpoint clients may turn a subprocess deadline into
                    # product evidence. Local builds/key tools remain apparatus.
                    command = error.cmd
                    executable = command[0] if isinstance(command, (list, tuple)) and command else command
                    if executable not in (SSH, SFTP, SCP, "/usr/bin/ssh-keyscan"):
                        print(f"INVALID check group {name}: {type(error).__name__}: {error}", flush=True)
                        raise
                    check = f"target endpoint {type(error).__name__} in {name}"
                    print(f"  FAIL {check}: {error}", flush=True)
                    row.update(outcome="FAIL", failed_group=name, blocker=check, detail=str(error))
                except Exception as error:
                    print(f"INVALID check group {name}: {type(error).__name__}: {error}", flush=True)
                    raise
                else:
                    row["outcome"] = "PASS"
                finally:
                    self._group_check_names = None
            outcomes[name] = row
            print("CHECK GROUP " + json.dumps(row, sort_keys=True), flush=True)
        return outcomes

    def require_check_groups_passed(self, outcomes):
        failed = [f"{name}={row['outcome']}" for name, row in outcomes.items()
                  if row["outcome"] != "PASS"]
        require(bool(outcomes) and not failed, "check groups incomplete: " + ", ".join(failed))

    def capture_failure_journal(self, name, detail):
        """One post-verdict diagnostic; never a replacement for the failure.

        OperatorMatrix has a boot instead of a target. Use its existing ssh
        override (and KitMatrix's connection accounting), without another
        assertion, availability probe, retry, launch or recovery action.
        """
        if getattr(self, "_failure_journal_attempted", False):
            return
        self._failure_journal_attempted = True
        try:
            captures = self.work / "failure-journal"
            captures.mkdir(mode=0o700, exist_ok=True)
            observation = pathlib.Path(tempfile.mkdtemp(prefix="observation-", dir=captures))
            record = {"schema_version": 1, "name": name, "detail": detail,
                      "observed_time_ns": time.time_ns(), "timeout_seconds": 5,
                      "command": "logs --volatile -u sshd --export",
                      "phase": "after_failed_verdict_before_raise",
                      "attempted": False, "rc": None, "status": "unavailable"}
            out, err = b"", b""
            target = getattr(self, "t", None)
            boot = getattr(self, "boot", None)
            owner = target if target is not None else boot
            proc = getattr(owner, "proc", None)
            if isinstance(target, LinuxTarget):
                record.update(status="not_applicable", reason="Linux reference has no ABSD volatile journal")
            elif not hasattr(self, "client") or not hasattr(self, "op"):
                record["reason"] = "SSH setup unavailable"
            elif proc is None or proc.poll() is not None:
                record["reason"] = "guest unavailable or already stopped"
            else:
                record["attempted"] = True
                try:
                    rc, out, err = self.ssh(record["command"], timeout=5)
                    record["rc"] = rc
                    if rc == 0:
                        record.update(status="captured", reason="response retained without parsing")
                    else:
                        record["reason"] = "journal command returned nonzero"
                except subprocess.TimeoutExpired as error:
                    out = error.output if error.output is not None else b""
                    err = error.stderr if error.stderr is not None else b""
                    record["reason"] = "journal command timed out; partial response retained"
                except Exception as error:
                    record["reason"] = f"journal request unavailable: {type(error).__name__}: {error}"
            with (observation / "stdout.bin").open("xb") as saved:
                saved.write(out)
            with (observation / "stderr.bin").open("xb") as saved:
                saved.write(err)
            record.update(stdout_bytes=len(out), stderr_bytes=len(err))
            with (observation / "result.json").open("x") as saved:
                json.dump(record, saved, sort_keys=True)
                saved.write("\n")
        except Exception as error:
            print(f"MATRIX FAILURE JOURNAL CAPTURE FAILED: {type(error).__name__}: {error}",
                  file=sys.stderr)

    def mark(self, marker):
        self.passed.append(marker)
        print(marker, flush=True)

    def ssh(self, command=None, **kw):
        return self.client.run(self.op, command, **kw)

    def pty_shell_step(self, term, line, want, timeout=60):
        term.type(line)
        good = term.expect(want, timeout=timeout) and term.between == b""
        if good and self.t.pty_prompt and line.endswith(b"\x03"):
            # Native prompt cancellation wakes the shell's read. Consume its
            # regenerated prompt before typing another command.
            good = term.expect(self.t.pty_prompt, timeout=timeout) and term.between == b""
        return good

    def pty(self):
        """PTY sessions: sshd's line discipline (ssh/terminal/src/tty.rs)."""
        t = self.t
        # A forced PTY without a terminal on the client side: accepted, and
        # the command's output comes back through the terminal (LF -> CR LF).
        rc, out, err = self.ssh("echo pty", extra=("-tt",))
        self.check("forced pty request accepted, output LF -> CR LF", rc == 0 and out == b"pty\r\n",
                   f"rc={rc} out={out!r} err={err!r}")
        rc, out, err = self.ssh(t.stderr_command, extra=("-tt",))
        self.check("on a PTY stderr is the same screen: one stream, in order",
                   rc == 0 and out == b"out\r\nerr\r\n" and err == b"", f"rc={rc} out={out!r} err={err!r}")
        rc, out, err = self.ssh("echo nopty", extra=("-T",))
        self.check("a session without a PTY is untouched", rc == 0 and out == b"nopty\n", f"rc={rc} out={out!r}")
        if self.operator_home is not None:
            rc, out, err = self.ssh('echo "$HOME"')
            self.check("SSH exec HOME remains /", rc == 0 and out == b"/\n",
                       f"rc={rc} out={out!r} err={err!r}")
        self.mark("PTY ALLOC OK")

        # Line editing, echo, CR -> LF, LF -> CR LF, ^D, on a real client
        # terminal. The expected screen is exact: echo of each keystroke,
        # then the command's own output of the finished line.
        term = self.client.terminal(self.op, t.cat_stdin)
        try:
            raw = term.wait_raw()
            steps = [
                (b"hellp\x7fo\r", b"hellp\x08 \x08o\r\nhello\r\n"),
                (b"ab\x15xy\x08z\r", b"ab\x08 \x08\x08 \x08xy\x08 \x08z\r\nxz\r\n"),
                ("\u00e9t\u00e9\x7f\x7fa\r".encode(), "\u00e9t\u00e9\x08 \x08\x08 \x08a\r\n\u00e9a\r\n".encode()),
                # Redraw erases the two displayed cells of ^A together.
                (b"tab\x01\x7f!\r", b"tab^A\x08\x08  \x08\x08!\r\ntab!\r\n"),
            ]
            shown = []
            for keys, screen in steps:
                term.type(keys)
                ok = term.expect(screen, timeout=30) and term.between == b""
                shown.append(ok)
                if not ok:
                    break
            term.type(b"\x04")
            rc = term.wait(timeout=30)
        finally:
            term.close()
        self.check("client terminal in raw mode", raw, f"{term.shown!r}")
        self.check("echo, backspace (DEL and BS), erase line, UTF-8 erase, CR -> LF, LF -> CR LF",
                   all(shown) and len(shown) == len(steps), f"{term.shown!r}")
        self.check("^D at line start ends the command's input", rc == 0 and term.rest() == b"",
                   f"rc={rc} rest={term.rest()!r}")
        self.mark("PTY IO OK")

        # ^C ends an exec command (sshd's own child): no exit status.
        baseline = t.session_census()
        spawned = t.spawn_count()
        term = self.client.terminal(self.op, t.sleep_command(120))
        try:
            raw = term.wait_raw()
            t.await_spawns(spawned, 1)
            running = t.session_census() == baseline + 1
            start = time.monotonic()
            term.type(b"\x03")
            rc = term.wait(timeout=30)
            took = time.monotonic() - start
        finally:
            term.close()
        self.check("^C ends a PTY exec command at once, no exit status",
                   raw and running and rc == 255 and term.shown.endswith(b"^C\r\n") and took < 15,
                   f"rc={rc} running={running} took={took:.1f}s shown={term.shown!r}")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and t.session_census() != baseline:
            time.sleep(0.5)
        self.check("and it was reclaimed", t.session_census() == baseline, t.census_detail())
        self.alive("^C on a PTY")
        self.mark("SSH PTY OK")

        # The interactive shell from a real client terminal (no command:
        # OpenSSH asks for a PTY by itself, no -tt).
        term = self.client.terminal(self.op, extra=("-t",))
        resized = None
        steps = list(t.pty_shell_steps)
        if self.operator_home is not None:
            home = self.operator_home.encode()
            steps[-1:-1] = [
                (b'echo "$HOME"\r', b'echo "$HOME"\r\n\x1b[?2004l' + home + b'\r\n' + t.pty_prompt),
                (b"cd\r", b"cd\r\n\x1b[?2004l" + t.pty_prompt),
                (b"pwd\r", b"pwd\r\n\x1b[?2004l" + home + b"\r\n" + t.pty_prompt),
            ]
        try:
            raw = term.wait_raw()
            prompt = t.pty_prompt
            # Exactly the login banner, then the first prompt.
            ok = [term.expect(prompt, timeout=60) and term.between == t.pty_banner() if prompt else True]
            for i, (line, want) in enumerate(steps):
                if i == 2:
                    # A window change mid-session: the client sends
                    # `window-change`; sunset declines it (no reply is
                    # wanted) and nothing in the session uses the size.
                    term.resize(50, 132)
                    resized = True
                good = self.pty_shell_step(term, line, want)
                ok.append(good)
                if not good:
                    break
            rc = term.wait(timeout=60) if all(ok) else None
        finally:
            term.close()
        self.check("client terminal in raw mode for the shell", raw, f"{term.shown!r}")
        self.check("prompt, HOME, cd, pwd, ls, cat, status, ^C at the prompt, backspace",
                   all(ok) and len(ok) == len(steps) + 1, f"steps={ok} shown={term.shown!r}")
        self.check(f"exit status {t.shell_status} of the PTY shell", rc == t.shell_status, f"rc={rc}")
        self.check("session kept serving after a window change", resized and all(ok), f"{term.shown!r}")
        # ABSD only: the Linux reference runs /bin/sh without a prompt,
        # completion or absd-sh's diagnostic, so it keeps its original checks.
        if not isinstance(t, LinuxTarget):
            # Input queued before the first prompt is login input, not a completion
            # query or history. Up has no prior command to recall; exit runs normally.
            # The terminal echoes it on arrival, so both lines show before the
            # first prompt; each command's output then follows its own prompt.
            term = self.client.terminal(self.op, extra=("-t",))
            try:
                raw = term.wait_raw()
                term.type(b"ifc\t\r\x1b[Aexit 0\r")
                expected = (
                    t.pty_banner() + b"ifc^I\r\nexit 0\r\n" + t.pty_prompt
                    + b"\x1b[?2004labsd-sh: ifc: not found (PATH=/bin)\r\n" + t.pty_prompt
                    + b"\x1b[?2004l"
                )
                ready = term.expect(expected, timeout=60) and term.between == b""
                rc = term.wait(timeout=30) if ready else None
            finally:
                term.close()
            self.check("pre-prompt input neither completes nor enters history", raw and ready and rc == 0,
                       f"rc={rc} shown={term.shown!r}")
            self.mark("SSH COMMAND COMPLETION OK")
        # ^D at the prompt ends the shell with its last status.
        term = self.client.terminal(self.op, extra=("-t",))
        try:
            raw = term.wait_raw()
            ready = term.expect(t.pty_prompt, timeout=60) if t.pty_prompt else True
            term.type(b"\x04")
            rc = term.wait(timeout=30)
        finally:
            term.close()
        self.check("^D at the shell prompt ends the session, status 0", raw and ready and rc == 0,
                   f"rc={rc} shown={term.shown!r}")
        self.mark("SSH INTERACTIVE SHELL OK")

    def transfer(self):
        """OpenSSH's sftp and scp against the sftp subsystem (absd-sftp(8),
        fff019a1): upload, download, remove; the bytes compared on the host."""
        payload = os.urandom(3 * (1 << 20) + 12345)
        digest = hashlib.sha256(payload).hexdigest()
        local = self.work / "transfer.bin"
        local.write_bytes(payload)
        remote = f"{self.operator_home}/matrix-transfer.bin"
        back = self.work / "transfer-sftp.bin"
        batch = self.work / "transfer.sftp"
        batch.write_text(f"put {local} {remote}\nget {remote} {back}\nrm {remote}\n")
        p = subprocess.run(self.client.transfer_argv(SFTP, self.op, "-b", str(batch)) + ["127.0.0.1"],
                           capture_output=True, timeout=300)
        got = back.read_bytes() if back.exists() else b""
        self.check("sftp put, get and rm of 3 MiB, digest equal", p.returncode == 0 and
                   hashlib.sha256(got).hexdigest() == digest,
                   f"rc={p.returncode} got={len(got)} err={p.stderr[-400:]!r}")
        rc, out, err = self.ssh(f"ls {self.operator_home}")
        self.check("sftp rm left no file", rc == 0 and b"matrix-transfer.bin" not in out, f"rc={rc} out={out!r}")
        self.mark("SSH SFTP OK")

        back = self.work / "transfer-scp.bin"
        up = subprocess.run(self.client.transfer_argv(SCP, self.op) + [str(local), f"127.0.0.1:{remote}"],
                            capture_output=True, timeout=300)
        down = subprocess.run(self.client.transfer_argv(SCP, self.op) + [f"127.0.0.1:{remote}", str(back)],
                              capture_output=True, timeout=300)
        got = back.read_bytes() if back.exists() else b""
        self.check("scp upload and download of 3 MiB, digest equal",
                   up.returncode == 0 and down.returncode == 0 and hashlib.sha256(got).hexdigest() == digest,
                   f"up={up.returncode} down={down.returncode} got={len(got)} "
                   f"err={(up.stderr + down.stderr)[-400:]!r}")
        legacy = subprocess.run(self.client.transfer_argv(SCP, self.op, "-O") + [str(local), f"127.0.0.1:{remote}.O"],
                                capture_output=True, timeout=120)
        self.check("legacy scp -O is not served", legacy.returncode != 0, f"rc={legacy.returncode}")
        rm = subprocess.run(self.client.transfer_argv(SFTP, self.op, "-b", "-") + ["127.0.0.1"],
                            input=f"rm {remote}\n".encode(), capture_output=True, timeout=120)
        rc, out, err = self.ssh(f"ls {self.operator_home}")
        self.check("transfer files removed", rm.returncode == 0 and rc == 0 and b"matrix-transfer" not in out,
                   f"rm={rm.returncode} ls={out!r} err={rm.stderr[-300:]!r}")
        self.alive("sftp and scp")
        self.mark("SSH SCP OK")

    def alive(self, why):
        rc, out, err = self.ssh("echo alive")
        self.check(f"listener serves after {why}", rc == 0 and out == b"alive\n", f"rc={rc} out={out!r} err={err!r}")

    def concurrent_sessions(self, timeout=120):
        """Hold an acknowledged child open until the independent quick reply.

        A fresh challenge on this child's pipe binds the acknowledgement to
        this invocation; the target object/boot and process must not change.
        No elapsed delay substitutes for either observation.
        """
        t = self.t
        producer = t.proc
        identity = (producer.pid, getattr(t, "boots", None))
        challenge = ("overlap-" + uuid.uuid4().hex + "\n").encode()
        stem = self.work / challenge.decode().strip()
        slow = subprocess.Popen(self.client.base(self.op) + [t.cat_stdin],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        observed = bytearray()
        collected = False
        deadline = time.monotonic() + timeout

        def acknowledge(challenge_bytes):
            expected_end = len(observed) + len(challenge_bytes)
            before = len(observed)
            try:
                slow.stdin.write(challenge_bytes)
                slow.stdin.flush()
            except (BrokenPipeError, OSError) as error:
                raise Indeterminate("INDETERMINATE: remote overlap child cannot acknowledge") from error
            while len(observed) < expected_end:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([slow.stdout], [], [], max(0, remaining))[0]:
                    raise Indeterminate("INDETERMINATE: overlap child did not acknowledge its challenge")
                data = os.read(slow.stdout.fileno(), expected_end - len(observed))
                if not data:
                    raise Indeterminate("INDETERMINATE: overlap child ended before acknowledgement")
                observed.extend(data)
            if bytes(observed[before:]) != challenge_bytes or slow.poll() is not None:
                raise Indeterminate("INDETERMINATE: no current held overlap child")

        try:
            acknowledge(challenge)
            rc, out, err = self.ssh("echo quick", timeout=max(0.001, deadline - time.monotonic()))
            if rc != 0 or out != b"quick\n":
                self.check("concurrent session served while another runs", False,
                           f"rc={rc} out={out!r} err={err!r}")
            # A live local ssh process alone is insufficient: the remote
            # child may have ended while its channel closure is buffered.
            # A fresh post-quick echo on this same session proves continuity.
            if slow.poll() is not None:
                raise Indeterminate("INDETERMINATE: overlap child ended before post-quick challenge")
            second = ("overlap-after-quick-" + uuid.uuid4().hex + "\n").encode()
            acknowledge(second)
            self.check("concurrent session served while another runs",
                       slow.poll() is None and t.proc is producer and producer.poll() is None
                       and identity == (t.proc.pid, getattr(t, "boots", None))
                       and time.monotonic() < deadline,
                       f"rc={rc} child={slow.poll()} identity={identity} err={err!r}")
            slow.stdin.close()
            slow.stdin = None
            tail, errors = slow.communicate(timeout=timeout)
            observed.extend(tail)
            collected = True
            stem.with_suffix(".stderr").write_bytes(errors)
            self.check("acknowledged overlap child ends cleanly after release",
                       slow.returncode == 0 and bytes(observed) == challenge + second,
                       f"rc={slow.returncode} output={bytes(observed)!r} err={errors!r}")
        finally:
            if slow.poll() is None:
                slow.kill()
            # Preserve exactly what this attempt observed, including partial
            # acknowledgement, without starting another child or verdict.
            if slow.stdin is not None and slow.stdin.closed:
                slow.stdin = None
            if not collected:
                tail, errors = slow.communicate(timeout=timeout)
                observed.extend(tail)
            stem.with_suffix(".stdout").write_bytes(observed)
            if not stem.with_suffix(".stderr").exists():
                stem.with_suffix(".stderr").write_bytes(errors)
            stem.with_suffix(".identity").write_text(f"target={identity} client_pid={slow.pid}\n")

    def slow_reader_isolation(self, timeout=120):
        """A non-reading client plus a witnessed pipe-blocked producer.

        Poll only the experimental precondition. Once witnessed, the
        independent probe and post-probe blocked observation are judged
        once; neither a failed probe nor missing isolation is retried.
        """
        if getattr(self.t, "producer_witness", False):
            import ssh_backpressure
            try:
                return ssh_backpressure.run(self, timeout)
            except ssh_backpressure.records.Unwitnessed as error:
                raise Indeterminate(f"INDETERMINATE: {error}") from error
            except (ssh_backpressure.records.Invalid, ssh_backpressure.records.ProbeFailed) as error:
                raise Failed(str(error)) from error
        t = self.t
        producer = t.proc
        identity = (producer.pid, getattr(t, "boots", None))
        before = set(t.backpressure_children())
        size = t.backpressure_bytes
        nonce = uuid.uuid4().hex
        slow = subprocess.Popen(self.client.base(self.op) + [t.large_output(size)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + timeout
        child = None
        sequence = 0
        collected = False
        try:
            while time.monotonic() < deadline:
                if slow.poll() is not None or t.proc is not producer or producer.poll() is not None:
                    raise Indeterminate("INDETERMINATE: no live slow-reader producer")
                if identity != (producer.pid, getattr(t, "boots", None)):
                    raise Indeterminate("INDETERMINATE: slow-reader boot changed")
                if child is None:
                    candidates = set(t.backpressure_children()) - before
                    if len(candidates) > 1:
                        raise Indeterminate("INDETERMINATE: slow-reader child identity is ambiguous")
                    if candidates:
                        child = candidates.pop()
                if child is not None:
                    tag = f"{nonce}-{sequence:04d}"
                    sequence += 1
                    if t.output_blocked(self, child, tag, max(0.001, deadline - time.monotonic())):
                        break
                time.sleep(min(0.01, max(0, deadline - time.monotonic())))
            else:
                raise Indeterminate("INDETERMINATE: slow-reader producer never observed blocked")
            rc, out, err = self.ssh("echo alive", timeout=max(0.001, deadline - time.monotonic()))
            self.check("listener serves while the slow-reader producer is blocked",
                       rc == 0 and out == b"alive\n", f"rc={rc} out={out!r} err={err!r}")
            still_blocked = t.output_blocked(self, child, f"{nonce}-after-probe",
                                             max(0.001, deadline - time.monotonic()))
            if (not still_blocked or slow.poll() is not None or t.proc is not producer
                    or producer.poll() is not None
                    or identity != (producer.pid, getattr(t, "boots", None))
                    or time.monotonic() >= deadline):
                raise Indeterminate("INDETERMINATE: blocked producer not witnessed through management probe")
            out, errors = slow.communicate(timeout=300)
            collected = True
            (self.work / f"slow-reader-{nonce}.stdout").write_bytes(out)
            (self.work / f"slow-reader-{nonce}.stderr").write_bytes(errors)
            self.check(f"stalled reader then receives all {size} bytes", slow.returncode == 0 and len(out) == size,
                       f"rc={slow.returncode} len={len(out)}")
            t.check_memory_bound(self)
        finally:
            if slow.poll() is None:
                slow.kill()
            if not collected:
                out, errors = slow.communicate(timeout=30)
                (self.work / f"slow-reader-{nonce}.stdout").write_bytes(out)
                (self.work / f"slow-reader-{nonce}.stderr").write_bytes(errors)
            (self.work / f"slow-reader-{nonce}.identity").write_text(
                f"target={identity} child={child} client_pid={slow.pid}\n")

    def run(self):
        t = self.t
        self._group_scope = "ssh-linux" if isinstance(t, LinuxTarget) else "ssh-absd"
        if isinstance(t, LinuxTarget):
            t.calibrate(self.work)
        host_key = current_public = None

        def bootstrap():
            nonlocal host_key, current_public
            t.setup(self.work, (self.op.with_suffix(".pub")).read_text())
            first = t.start(fresh=True)
            current_public = first["public"]
            self.client = Client(self.work, t.port)
            if t.entropy_checked:
                self.check("entropy source accepted by getrandom's self-test", first.get("entropy") == "ok",
                           str(first))
                self.mark("ENTROPY OK")
            self.check("host key generated on first start", first["generated"], str(first))
            host_key = first["public"]
            self.client.trust(host_key)

        def handshake():
            # Handshake and authentication.
            rc, out, err = self.ssh("echo hi", extra=("-v",))
            text = err.decode(errors="replace")
            self.check("handshake with strict host key checking", rc == 0 and out == b"hi\n", f"rc={rc} {text[-400:]}")
            kex = re.search(r"kex: algorithm: (\S+)", text)
            hk = re.search(r"kex: host key algorithm: (\S+)", text)
            cipher = re.search(r"kex: server->client cipher: (\S+)", text)
            self.check("negotiated algorithms", kex and hk and hk.group(1) == "ssh-ed25519",
                       text[-400:])
            print(f"       kex={kex.group(1)} hostkey={hk.group(1)} cipher={cipher.group(1) if cipher else '?'}")
            self.mark("SSH HANDSHAKE OK")

        def authentication():
            rc, out, err = self.client.run(self.other, "echo no")
            self.check("unauthorized key refused", rc == 255 and b"Permission denied (publickey)" in err and out == b"",
                       f"rc={rc} err={err!r}")
            rc, out, err = self.client.run(self.op, "echo no", extra=("-o", "PreferredAuthentications=password,keyboard-interactive"))
            self.check("password and keyboard-interactive not offered", rc == 255 and out == b"", f"rc={rc} err={err!r}")
            rc, out, err = self.client.run(self.other, "echo no", extra=("-o", "IdentitiesOnly=yes", "-i", str(self.op)))
            self.check("second key after a refused one accepted", rc == 0 and out == b"no\n", f"rc={rc} err={err!r}")
            self.mark("SSH AUTH OK")

        def commands():
            # Commands.
            for command, expect in t.commands():
                rc, out, err = self.ssh(command)
                ok, detail = expect(rc, out, err)
                self.check(f"command {command!r}", ok, detail or f"rc={rc} out={out[:300]!r} err={err[:300]!r}")
            for status in (0, 1, 7, 255):
                rc, out, err = self.ssh(t.exit_command(status))
                self.check(f"exit status {status} propagated", rc == status, f"rc={rc} err={err!r}")
            rc, out, err = self.ssh(t.missing_command)
            self.check("missing program: nonzero status and a message", rc not in (0, 255) and err, f"rc={rc} err={err!r}")
            self.mark("SSH COMMAND OK")

        def session_data():
            # Session data paths.
            payload = os.urandom(200_000)
            rc, out, err = self.ssh(t.cat_stdin, stdin=payload)
            self.check("200 kB stdin round trip, EOF delivered after the data", rc == 0 and out == payload,
                       f"rc={rc} len={len(out)} err={err[:200]!r}")
            rc, out, err = self.ssh(t.stdin_then_output, stdin=b"first\n")
            self.check("output after client EOF still delivered", rc == 0 and out == t.stdin_then_output_expect,
                       f"rc={rc} out={out!r} err={err!r}")
            rc, out, err = self.ssh(t.stderr_command)
            self.check("stderr carried separately", rc == 0 and out == b"out\n" and err == b"err\n",
                       f"rc={rc} out={out!r} err={err!r}")
            size = t.large_output_bytes
            rc, out, err = self.ssh(t.large_output(size))
            self.check(f"{size} byte output", rc == 0 and len(out) == size and out == t.large_output_expect(size),
                       f"rc={rc} len={len(out)} err={err[:200]!r}")
            self.concurrent_sessions()
            self.mark("SSH SESSION OK")

        def shell():
            # Non-PTY interactive shell.
            rc, out, err = self.ssh(None, stdin=t.shell_script)
            ok, detail = t.shell_expect(rc, out, err)
            self.check("non-PTY interactive shell", ok, detail or f"rc={rc} out={out!r} err={err!r}")
            self.mark("SSH SHELL OK")

        def reconnect():
            # Reconnect.
            for i in range(5):
                rc, out, err = self.ssh(f"echo round{i}")
                self.check(f"reconnect {i}", rc == 0 and out == f"round{i}\n".encode(), f"rc={rc} err={err!r}")
            self.mark("SSH RECONNECT OK")

        def reclaim():
            victims = []
            try:
                baseline = t.session_census()
                baseline_all = t.all_images()
                spawned = t.spawn_count()
                victim = subprocess.Popen(self.client.base(self.op) + [t.sleep_command(60)],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                victims.append(victim)
                t.await_spawns(spawned, 1)
                self.check("session child running", t.session_census() == baseline + 1, t.census_detail())
                victim.kill()
                victim.wait()
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline and t.session_census() != baseline:
                    time.sleep(0.5)
                self.check("client killed mid-command: session child reclaimed", t.session_census() == baseline,
                           t.census_detail())
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline and t.all_images() != baseline_all:
                    time.sleep(0.5)
                label = ("and every live process it started" if isinstance(t, LinuxTarget)
                         else "and every process it started")
                self.check(label, t.all_images() == baseline_all, t.census_detail())
                self.alive("a client disconnect mid-command")
                # The same from an interactive shell running a command: the command
                # is the shell's child, not sshd's; on ABSD sshd tells the shell to
                # end it (End) before the shell is reclaimed.
                spawned = t.spawn_count()
                victim = subprocess.Popen(self.client.base(self.op), stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                victims.append(victim)
                victim.stdin.write(t.shell_sleep_line(8) + b"\n")
                victim.stdin.flush()
                # The shell and its command both started (evidence, not a delay).
                t.await_spawns(spawned, 2)
                self.check("shell session running a command", t.all_images() >= baseline_all + 2, t.census_detail())
                victim.kill()
                victim.wait()
                start = time.monotonic()
                while time.monotonic() < start + 30 and t.session_census() != baseline:
                    time.sleep(0.5)
                self.check("client killed during a shell command: shell reclaimed", t.session_census() == baseline,
                           t.census_detail())
                while time.monotonic() < start + 60 and t.all_images() != baseline_all:
                    time.sleep(0.5)
                self.check("and the shell's command ended", t.all_images() == baseline_all, t.census_detail())
                print(f"       shell command gone after {time.monotonic() - start:.1f}s ({t.shell_orphan_note})")
                self.alive("a client disconnect during a shell command")
                if hasattr(t, "check_orphans_reaped"):
                    t.check_orphans_reaped(self)
                rc, out, err = self.ssh(t.fault_command)
                if t.fault_report is None:
                    self.check("session child fault: no exit status, connection closed",
                               rc == 255 and out == b"", f"rc={rc} out={out!r} err={err!r}")
                else:
                    # #231: sshd reports its child's fault as absd-sh would.
                    self.check("session child fault: reported on stderr, exit status 128",
                               rc == 128 and out == b"" and t.fault_report.fullmatch(err) is not None,
                               f"rc={rc} out={out!r} err={err!r}")
                self.alive("a session child fault")
                self.mark("SSH SESSION RECLAIM OK")
            finally:
                for victim in victims:
                    if victim.poll() is None:
                        victim.kill()
                    try:
                        victim.wait(timeout=30)
                    finally:
                        for stream in (victim.stdin, victim.stdout, victim.stderr):
                            if stream is not None:
                                stream.close()


        def malformed():
            # Malformed handshakes.
            for name, data in [
                ("not SSH", b"GET / HTTP/1.0\r\n\r\n"),
                ("garbage binary packet", b"SSH-2.0-matrix\r\n" + b"\xff" * 64),
                ("oversized packet length", b"SSH-2.0-matrix\r\n" + (0x7FFFFFF0).to_bytes(4, "big") + b"\x00" * 60),
                ("banner only, then close", b"SSH-2.0-matrix\r\n"),
            ]:
                with endpoint_errors(), socket.create_connection(("127.0.0.1", t.port), timeout=20) as s:
                    s.sendall(data)
                    s.shutdown(socket.SHUT_WR)
                    s.settimeout(20)
                    try:
                        while s.recv(4096):
                            pass
                    except (ConnectionResetError, socket.timeout):
                        pass
                self.alive(f"a malformed handshake ({name})")

        def auth_timeout():
            # Unauthenticated connection held open until the auth timeout.
            with endpoint_errors(), socket.create_connection(("127.0.0.1", t.port), timeout=60) as s:
                s.settimeout(t.auth_timeout + 30)
                start = time.monotonic()
                closed = False
                try:
                    while s.recv(4096):
                        pass
                    closed = True
                except (ConnectionResetError, socket.timeout) as e:
                    closed = isinstance(e, ConnectionResetError)
                held = time.monotonic() - start
            self.check("idle unauthenticated connection dropped at the auth timeout",
                       closed and t.auth_timeout - 2 <= held <= t.auth_timeout + 20, f"closed={closed} held={held:.1f}s")
            print(f"       dropped after {held:.1f}s (auth timeout {t.auth_timeout}s)")
            self.alive("an authentication timeout")

        def auth_failures():
            # Repeated authentication failures.
            many = [keygen(self.work / f"id_wrong{i}") for i in range(8)]
            extra = []
            for key in many:
                extra += ["-i", str(key)]
            rc, out, err = self.client.run(self.other, "true", extra=tuple(extra))
            self.check("repeated authentication failures refused", rc == 255 and out == b"", f"rc={rc} err={err!r}")
            self.alive("authentication failures")
            if all(self.group_outcomes[name]["outcome"] == "PASS"
                   for name in ("reclaim", "slow-reader", "malformed", "auth-timeout")):
                self.mark("SSH LISTENER SURVIVES SESSION OK")

        def persistence():
            nonlocal current_public
            # Host key persistence and deliberate regeneration.
            second = self.restart(host_key)
            current_public = second["public"]
            self.check("host key loaded, not regenerated, after restart",
                       not second["generated"] and second["public"] == host_key, str(second))
            rc, out, err = self.ssh("echo again")
            self.check("strict known_hosts still matches after restart", rc == 0 and out == b"again\n", f"rc={rc} err={err!r}")
            third = self.restart(host_key, regenerate=True)
            current_public = third["public"]
            self.check("deliberate regeneration gives a new key", third["generated"] and third["public"] != host_key,
                       str(third))
            rc, out, err = self.ssh("echo changed")
            self.check("strict client refuses the regenerated key", rc == 255 and b"HOST IDENTIFICATION HAS CHANGED" in err,
                       f"rc={rc} err={err[:300]!r}")
            fourth = self.restart(third["public"])
            current_public = fourth["public"]
            self.check("regenerated key persists", not fourth["generated"] and fourth["public"] == third["public"],
                       str(fourth))
            self.client.trust(third["public"])
            rc, out, err = self.ssh("echo trusted")
            self.check("client trusting the new key connects", rc == 0 and out == b"trusted\n", f"rc={rc} err={err!r}")
            if hasattr(t, "check_host_key_custody"):
                t.check_host_key_custody(self)
            self.mark("SSH HOST KEY PERSISTENCE OK")

        def clean_shutdown():
            # A successful halt is required before the separate negative boots.
            try:
                self.clean_halt(current_public)
            finally:
                t.stop()

        groups = [
            ("bootstrap", (), [bootstrap]),
            ("handshake", ("bootstrap",), [handshake]),
            ("authentication", ("handshake",), [authentication]),
            ("commands", ("bootstrap",), [commands]),
            ("session-data", ("bootstrap",), [session_data]),
            ("shell", ("bootstrap",), [shell]),
            ("pty", ("bootstrap",), [self.pty]),
        ]
        if t.sftp:
            groups.append(("transfer", ("bootstrap",), [self.transfer]))
        if hasattr(t, "check_session_control"):
            groups.append(("session-control", ("pty",), [lambda: t.check_session_control(self)]))
        # Delta censuses cannot treat leftovers from a failed session group as
        # a clean baseline. All prior session-producing observations must pass.
        session_prerequisites = ("bootstrap", "handshake", "authentication", "commands",
                                 "session-data", "shell", "pty", "reconnect")
        if t.sftp:
            session_prerequisites += ("transfer",)
        if hasattr(t, "check_session_control"):
            session_prerequisites += ("session-control",)
        groups.extend([
            ("reconnect", ("bootstrap",), [reconnect]),
            ("reclaim", session_prerequisites, [reclaim]),
            ("slow-reader", ("bootstrap", "reclaim"), [self.slow_reader_isolation]),
            ("malformed", ("bootstrap",), [malformed]),
            ("auth-timeout", ("bootstrap",), [auth_timeout]),
            ("auth-failures", ("bootstrap",), [auth_failures]),
            ("host-key-persistence", ("reclaim", "slow-reader", "malformed", "auth-timeout", "auth-failures"), [persistence]),
            ("clean-shutdown", ("bootstrap",), [clean_shutdown]),
        ])
        if hasattr(t, "negative_controls"):
            groups.append(("negative-controls", ("clean-shutdown",), [lambda: t.negative_controls(self)]))
        self.require_check_groups_passed(self.run_check_groups(groups))

    def restart(self, public, regenerate=False):
        self.clean_halt(public)
        return self.t.restart(regenerate=regenerate)

    def clean_halt(self, public):
        # Host-key persistence tests use a clean administrative halt. Keep
        # this client separate so trusting the current boot for shutdown
        # does not alter the strict known_hosts checks above after rotation.
        if hasattr(self.t, "wait_clean_halt"):
            work = self.work / f"clean-halt-{self.checks}"
            work.mkdir()
            client = Client(work, self.t.port)
            client.trust(public)
            rc, out, err = client.run(self.op, "shutdown")
            self.check("host-key test shutdown request succeeds", rc == 0,
                       f"rc={rc} out={out!r} err={err!r}")
            self.t.wait_clean_halt()


class LinuxTarget:
    """sshd for Linux on 127.0.0.1, sessions run by /bin/sh -c."""

    entropy_checked = False
    auth_timeout = 4
    large_output_bytes = 1_000_000
    backpressure_bytes = 8_000_000
    missing_command = "/nonexistent/program"
    cat_stdin = "cat"
    stdin_then_output = "cat; sleep 0.3; echo after"
    stdin_then_output_expect = b"first\nafter\n"
    stderr_command = "echo out; echo err >&2"
    fault_command = "kill -SEGV $$"
    # Linux sshd has no kernel fault record: a signal is a lost status.
    fault_report = None
    shell_script = b"cd /\npwd\necho in-shell\nexit 3\n"
    shell_status = 3
    shell_orphan_note = "killed with the session's process group"
    # /bin/sh with pipes, not a terminal: no prompt.
    pty_prompt = b""
    sftp = False
    pty_shell_steps = [
        (b"cd /\r", b"cd /\r\n"),
        (b"pwx\x7fd\r", b"pwx\x08 \x08d\r\n/\r\n"),
        (b"ech\x03", b"ech^C\r\n"),
        (b"echo in-shell\r", b"echo in-shell\r\nin-shell\r\n"),
        (b"exit 3\r", b"exit 3\r\n"),
    ]

    def shell_sleep_line(self, seconds):
        return f"sleep {seconds}".encode()

    def pty_banner(self):
        # No installed ABSD release: no banner (ssh/src/motd.rs).
        return b""

    def spawn_count(self):
        # Live members of the listener's session (the Linux counterpart of
        # the ABSD target's spawn lines).
        return self.live_images(quiet=True)

    def await_spawns(self, before, count, timeout=60):
        """Waits until `count` more processes live in the listener's session,
        instead of guessing with a delay (a slow or impaired transport may
        take longer than any fixed settle time)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.live_images(quiet=True) >= before + count:
                return True
            time.sleep(0.05)
        raise Failed(f"expected {count} more session processes within {timeout}s: {self.census_detail()}")

    def live_images(self, quiet=False):
        rows = self.session_snapshot(quiet=quiet)
        return sum(not row[3].startswith("Z") for row in rows.values())

    def calibrate(self, work):
        sys.path.insert(0, str(here))
        import ssh_linux_calibration
        try:
            result = ssh_linux_calibration.calibrate(type(self), work)
        except Exception as error:
            raise InvalidCalibration(f"Linux observation calibration: {error}") from error
        print(f"SSH ORACLE CALIBRATION PASS host={result['host']} kernel={result['kernel']} "
              f"wchan={result['wchan']} helpers={','.join(result['helpers'])}", flush=True)
        return result

    def __init__(self, binary):
        self.binary = binary
        self.proc = None
        self.port = None

    def setup(self, work, authorized):
        self.work = work
        (work / "authorized_keys").write_text(authorized)
        self.file = work / "motd"
        self.file.write_text("hello from the matrix\n")
        self.port = free_port()

    def start(self, fresh=False, regenerate=False):
        log = self.work / "sshd.log"
        argv = [str(self.binary), "--listen", f"127.0.0.1:{self.port}", "--host-key", str(self.work / "host_key"),
                "--authorized-keys", str(self.work / "authorized_keys"),
                "--auth-timeout-ms", str(self.auth_timeout * 1000)]
        if regenerate:
            argv.append("--regenerate-host-key")
        self.log = open(log, "ab")
        mark = log.stat().st_size if log.exists() else 0
        self.proc = subprocess.Popen(argv, stderr=self.log, stdout=self.log, start_new_session=True)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            text = log.read_bytes()[mark:].decode(errors="replace")
            m = re.search(r"SSH HOST KEY (GENERATED|LOADED) (ssh-ed25519 \S+) (SHA256:\S+)", text)
            if m and "SSH LISTENING" in text:
                return {"generated": m.group(1) == "GENERATED", "public": m.group(2), "fingerprint": m.group(3)}
            time.sleep(0.1)
        raise Failed(f"sshd did not start: {log.read_text()[-2000:]}")

    def stop(self):
        if self.proc:
            self.proc.send_signal(signal.SIGTERM)
            self.proc.wait(timeout=10)
            self.proc = None

    def restart(self, regenerate=False):
        self.stop()
        return self.start(regenerate=regenerate)

    def commands(self):
        listing = sorted(os.listdir("/"))
        return [
            ("pwd", lambda rc, out, err: (rc == 0 and out == b"/\n", None)),
            ("ls /", lambda rc, out, err: (rc == 0 and sorted(out.decode().split()) == listing, None)),
            (f"cat {self.file}", lambda rc, out, err: (rc == 0 and out == self.file.read_bytes(), None)),
            ("uname -s", lambda rc, out, err: (rc == 0 and out == b"Linux\n", None)),
        ]

    def exit_command(self, status):
        return f"exit {status}"

    def sleep_command(self, seconds):
        return f"sleep {seconds}"

    def large_output(self, size):
        # The direct sshd child must be the writer observed by output_blocked,
        # not a shell waiting for its head child in do_wait.
        return f"exec head -c {size} /dev/zero"

    def large_output_expect(self, size):
        return b"\0" * size

    def shell_expect(self, rc, out, err):
        return rc == 3 and out == b"/\nin-shell\n", None

    def session_snapshot(self, direct=False, quiet=False):
        """One checked Linux SID snapshot; zombies are dead, not live images."""
        try:
            sid = os.getsid(self.proc.pid)
            if sid != self.proc.pid:
                raise ValueError("listener is not its session leader")
            selection = (["--pid", str(self.proc.pid), "--ppid", str(self.proc.pid)]
                         if direct else ["--sid", str(sid)])
            result = subprocess.run(
                ["ps", *selection, "-o", "pid=,ppid=,pgid=,sid=,stat="],
                capture_output=True, text=True, timeout=3)
            if result.returncode != 0 or result.stderr.strip():
                raise ValueError(f"ps rc={result.returncode} stderr={result.stderr[:200]!r}")
            rows = {}
            for line in result.stdout.splitlines():
                fields = line.split()
                if (len(fields) != 5 or
                        any(re.fullmatch(r"[0-9]+", field) is None for field in fields[:4]) or
                        re.fullmatch(r"[RSDZTtXxKWPI][<NLsl+]*", fields[4]) is None):
                    raise ValueError(f"invalid ps row: {line[:200]!r}")
                pid, ppid, pgid, row_sid = map(int, fields[:4])
                if (pid <= 0 or pgid <= 0 or row_sid <= 0 or pid in rows or
                        (not direct and row_sid != sid) or
                        (direct and pid != self.proc.pid and ppid != self.proc.pid) or
                        (pid == self.proc.pid and row_sid != sid)):
                    raise ValueError(f"inconsistent ps row: {line[:200]!r}")
                rows[pid] = (ppid, pgid, row_sid, fields[4])
            if self.proc.pid not in rows or rows[self.proc.pid][3].startswith("Z"):
                raise ValueError("live listener absent from ps snapshot")
            zombies = sum(row[3].startswith("Z") for row in rows.values())
            detail = " ".join(f"{pid}:{','.join(map(str, row))}" for pid, row in sorted(rows.items()))
            if not quiet:
                print(f"LINUX PROCESS SNAPSHOT sid={sid} scope={'direct' if direct else 'session'} "
                      f"live={len(rows) - zombies} zombies={zombies} rows=[{detail}]", flush=True)
            return rows
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise Indeterminate(f"INDETERMINATE: Linux session observer: {error}") from error

    def session_census(self):
        # Includes direct zombie children: this condition still requires reaping.
        return sum(row[0] == self.proc.pid for row in self.session_snapshot(direct=True).values())

    def all_images(self):
        # Original baseline comparison counts live SID members, including orphans.
        return sum(not row[3].startswith("Z") for row in self.session_snapshot().values())

    def census_detail(self):
        rows = self.session_snapshot()
        children = self.session_census()
        zombies = sum(row[3].startswith("Z") for row in rows.values())
        detail = " ".join(f"{pid}:{','.join(map(str, row))}" for pid, row in sorted(rows.items()))
        return f"children={children} session_live={len(rows) - zombies} zombies={zombies} rows=[{detail}]"

    def backpressure_children(self):
        result = subprocess.run(["pgrep", "-P", str(self.proc.pid)], capture_output=True, text=True)
        return {pid: str(self.proc.pid) for pid in result.stdout.split()}

    def output_blocked(self, matrix, pid, nonce, timeout):
        # This target's head -c /dev/zero producer performs no input wait;
        # These two observed Linux write-wait spellings are supported exactly.
        try:
            stat = pathlib.Path(f"/proc/{pid}/stat").read_text()
            wchan = pathlib.Path(f"/proc/{pid}/wchan").read_text()
        except FileNotFoundError:
            return False
        except OSError as error:
            raise Indeterminate(f"INDETERMINATE: Linux blocked-writer observer: {error}") from error
        try:
            if ")" not in stat:
                raise ValueError("missing stat closing parenthesis")
            fields = stat.rsplit(")", 1)[1].split()
            if len(fields) < 2:
                raise ValueError("missing stat state or parent")
            parent = int(fields[1])
        except ValueError as error:
            raise Indeterminate(f"INDETERMINATE: Linux blocked-writer stat: {error}") from error
        (matrix.work / f"blocked-{nonce}.txt").write_text(stat + "\n" + wchan)
        return parent == self.proc.pid and fields[0] == "S" and wchan.strip() in {"pipe_write", "anon_pipe_write"}

    def check_memory_bound(self, matrix):
        rss = int(re.search(r"VmHWM:\s+(\d+)", pathlib.Path(f"/proc/{self.proc.pid}/status").read_text()).group(1))
        matrix.check("server peak memory bounded under backpressure", rss < 64 * 1024, f"VmHWM={rss} kB")


def boot_gate(*elfs):
    """scripts/check-native-netstack-elf.py --boot before anything boots: an
    sshd carrying the ABSD engine (a deck may copy sshd-netstack.elf over
    sshd.elf) must have the guarded build's record (#156 N4; an accident
    guard, not an integrity proof)."""
    gate = subprocess.run([sys.executable, "-B", "-I", str(here / "check-native-netstack-elf.py"), "--boot",
                           *map(str, elfs)], capture_output=True, text=True)
    if gate.returncode:
        raise SystemExit(gate.stderr.strip() or gate.stdout.strip() or "check-native-netstack-elf --boot failed")
    print(gate.stdout.strip(), flush=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=["linux", "absd"], required=True)
    ap.add_argument("--sshd", help="Linux sshd binary")
    ap.add_argument("--work")
    args, rest = ap.parse_known_args()
    work = pathlib.Path(args.work or tempfile.mkdtemp(prefix="ssh-matrix-"))
    work.mkdir(parents=True, exist_ok=True)
    if args.target == "linux":
        target = LinuxTarget(pathlib.Path(args.sshd))
    else:
        sys.path.insert(0, str(here))
        import ssh_absd  # noqa: E402
        target = ssh_absd.target(rest)
        target.sftp = True
        boot_gate(target.root / "sshd.elf")
    matrix = Matrix(target, work)
    try:
        matrix.run()
    except InvalidCalibration as e:
        print(f"SSH MATRIX INVALID: {e}", file=sys.stderr)
        target.stop()
        sys.exit(2)
    except Failed as e:
        print(f"SSH MATRIX FAILED: {e}", file=sys.stderr)
        target.stop()
        sys.exit(1)
    except BaseException:
        target.stop()
        raise
    print(f"SSH MATRIX OK target={args.target} checks={matrix.checks}")
    if not args.work:
        shutil.rmtree(work)


if __name__ == "__main__":
    main()
