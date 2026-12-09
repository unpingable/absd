#!/usr/bin/env python3
"""Native cells for the accounted-default owner conditions 4 and 5 (owner
GO 2026-11-29): one served boot (`net fsd served`) in the default profile
(ABSD_FSD_ACCOUNTED unset, so served_kernel.py selects accounted), the
host's OpenSSH as client, the reviewed test-only probe (spawn_guidance.rs)
in the SFTP slot. Test-only media: the probe replaces /bin/absd-sftp in this
disposable image only; nothing here is a stock SFTP claim.

Cells (each judged by verdicts.py, each followed by a settlement check
against the quiescent SERVED CAPACITY row before it):
  authority          ssh -s host sftp: the probe asks std for one child
  authority-control  ssh host /bin/absd-sftp: the same bytes with the right
  ceiling-control    shell + 7 cats: exactly at the stated limit, runs
  exhaustion         shell + 8 cats: the 8th refused, -2016 text
  teardown-exec      client SIGKILLed while an exec command runs
  teardown-pty       client SIGKILLed while a PTY pipeline runs
  interrupt-exit     PTY: ^C ends cat, status 130, exit 0
  queued-cancel      a queued start's client closed before promotion
                     (bounded attempts; a promotion race is INDETERMINATE)

Markers: `COND CELL <name> PASS|FAIL|INDETERMINATE <detail>`, `COND SETTLE
<name> PASS|FAIL <detail>`, last line `ACCOUNTED CONDITIONS <verdict> ...`.
Exit 0 all PASS, 1 any FAIL, 3 otherwise (some INDETERMINATE). Raw bytes
go to <work>/raw (serial.log, output.log, cells.jsonl)."""
import argparse
import importlib.util
import json
import os
import pathlib
import signal
import subprocess
import sys
import threading
import time

here = pathlib.Path(__file__).resolve().parent
scripts = here.parents[1]
sys.path.insert(0, str(here))
sys.path.insert(0, str(scripts))
import ssh_absd  # noqa: E402
import served_capacity  # noqa: E402
import verdicts as v  # noqa: E402

spec = importlib.util.spec_from_file_location("ssh_matrix", scripts / "ssh-matrix.py")
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)

CELLS = ("authority", "authority-control", "ceiling-control", "exhaustion", "teardown-exec", "teardown-pty",
         "interrupt-exit", "queued-cancel")
CANCEL_ATTEMPTS = 6
QUIESCENT_SECONDS = 120


class Target(ssh_absd.AbsdTarget):
    probe = None

    def setup(self, work, authorized):
        # Importer boots keep the default build profile (as drive288 and
        # userland-matrix); only the served ISO below is the profile under test.
        saved = os.environ.pop("ABSD_FSD_ACCOUNTED", None)
        try:
            return super().setup(work, authorized)
        finally:
            if saved is not None:
                os.environ["ABSD_FSD_ACCOUNTED"] = saved

    def files(self, authorized):
        return [f for f in super().files(authorized) if f[0] != "/bin/absd-sftp"] + [("/bin/absd-sftp", self.probe)]

    def sshd_iso(self, regenerate=False):
        server = self.root / ("absd-fsd-regenerate.elf" if regenerate else "absd-fsd.elf")
        return self.iso(0, self.root / "sshd.elf", options="net fsd served", server=server)


class Unsettled(Exception):
    """No fresh quiescent row after a cell: sshd never became quiescent, so
    nothing later in this boot can be judged. The run ends as FAIL."""


class Drive(sm.Matrix):
    def __init__(self, target, work, raw):
        super().__init__(target, work)
        self.raw = raw
        self.results = {}

    # -- observation -----------------------------------------------------------

    def lines(self):
        return self.t.output().splitlines()

    def mark(self):
        return len(self.lines()), len(self.t.serial())

    def window(self, mark):
        lines, serial = mark
        return self.lines()[lines:], self.t.serial()[serial:]

    def capacity_after(self, reclaimed, timeout=None):
        deadline = time.monotonic() + (QUIESCENT_SECONDS if timeout is None else timeout)
        while time.monotonic() < deadline:
            row = v.capacity(served_capacity.records(self.t.output()), reclaimed)
            if row is not None:
                return row
            time.sleep(0.5)
        return None

    def quiescent(self):
        rows = [r for r in served_capacity.records(self.t.output()) if r is not None]
        return rows[-1] if rows else None

    def record(self, name, **fields):
        with (self.raw / "cells.jsonl").open("a") as out:
            out.write(json.dumps(dict(cell=name, utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **fields),
                                 default=lambda b: b.decode("latin-1") if isinstance(b, bytes) else str(b)) + "\n")

    def verdict(self, name, judge):
        try:
            detail, status = judge(), "PASS"
        except v.Indeterminate as error:
            detail, status = str(error), "INDETERMINATE"
        except v.Refused as error:
            detail, status = str(error), "FAIL"
        print(f"COND CELL {name} {status} {detail}", flush=True)
        self.results.setdefault(name, []).append(status)
        return status

    def settle(self, name, before, connections=1):
        """The first fresh quiescent row after the cell against the row before
        it. A mismatch is sampled again after one trivial session, twice at
        most (census ruling (b): a transient that returns to rest is reported
        as TRANSIENT, a persistent difference fails)."""
        after = self.capacity_after(before["accepted_reclaimed"] + connections - 1)
        if after is None:
            print(f"COND SETTLE {name} FAIL no quiescent census row covering the cell's {connections} "
                  f"connection(s) within {QUIESCENT_SECONDS} s", flush=True)
            self.results.setdefault(name + ":settle", []).append("FAIL")
            raise Unsettled(name)
        status, detail = "PASS", ""
        try:
            detail = f"frames_delta={v.settled(before, after, self.base)}"
        except v.Refused as first:
            status, detail = "FAIL", str(first)
            for _ in range(2):
                self.client.run(self.op, "true", timeout=120)
                again_row = self.capacity_after(after["accepted_reclaimed"])
                if again_row is None:
                    break
                after = again_row
                try:
                    detail = f"TRANSIENT first={first} frames_delta={v.settled(before, after, self.base)}"
                    status = "PASS"
                    break
                except v.Refused as again:
                    detail = f"first={first} again={again}"
        print(f"COND SETTLE {name} {status} {detail}", flush=True)
        self.record(name + ":settle", before=before, after=after, status=status, detail=detail)
        self.results.setdefault(name + ":settle", []).append(status)
        self.last = after
        return after

    def warm_up(self):
        """The base row must be the warm-up's own reclaim, never the startup
        row (reclaim 0) or any row printed before the warm-up connected."""
        prior = [r for r in served_capacity.records(self.t.output()) if r is not None]
        floor = max([0] + [r["accepted_reclaimed"] for r in prior])
        rc, _, _ = self.client.run(self.op, "true", timeout=120)
        v.require(rc == 0, f"warm-up session rc={rc}")
        self.base = self.capacity_after(floor)
        v.require(self.base is not None and self.base["accepted_reclaimed"] >= 1,
                  "no quiescent SERVED CAPACITY row covering the warm-up session")
        self.last = self.base

    # -- cells -------------------------------------------------------------------

    def held(self, command, timeout=240):
        """One exec whose stdin stays open until the client has exited, so no
        stage can see end of input and end early."""
        p = subprocess.Popen(self.client.base(self.op) + [command], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        result = {}
        readers = [threading.Thread(target=lambda k=k, s=s: result.__setitem__(k, s.read()))
                   for k, s in (("out", p.stdout), ("err", p.stderr))]
        for r in readers:
            r.start()
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            rc = p.wait()
        for r in readers:
            r.join()
        p.stdin.close()
        return rc, result["out"], result["err"]

    def exec_cell(self, name, judge, command, extra=(), stdin=b"", hold=False):
        before = self.last
        mark = self.mark()
        if hold:
            rc, out, err = self.held(command)
        else:
            rc, out, err = self.client.run(self.op, command, stdin=stdin, extra=extra, timeout=240)
        after = self.capacity_after(before["accepted_reclaimed"])
        lines, serial = self.window(mark)
        rows, born = v.children("\n".join(lines)), v.spawns(serial)
        self.record(name, command=command, rc=rc, out=out, err=err, children=rows, spawns=born)
        self.verdict(name, lambda: judge(rc, out, err, rows, born))
        self.settle(name, before)
        return after

    def authority(self):
        before = self.last
        mark = self.mark()
        argv = self.client.base(self.op)
        argv = argv[:-1] + ["-s", argv[-1], "sftp"]
        p = subprocess.run(argv, input=b"", capture_output=True, timeout=120)
        self.capacity_after(before["accepted_reclaimed"])
        lines, serial = self.window(mark)
        rows, born = v.children("\n".join(lines)), v.spawns(serial)
        self.record("authority", argv=argv, rc=p.returncode, out=p.stdout, err=p.stderr, children=rows, spawns=born)
        self.verdict("authority", lambda: v.missing_authority(p.returncode, p.stdout, p.stderr, rows, born))
        self.settle("authority", before)

    def teardown_exec(self):
        before = self.last
        baseline = self.t.all_images()
        spawned = self.t.spawn_count()
        victim = subprocess.Popen(self.client.base(self.op) + ["sshtest sleep 600000"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            self.t.await_spawns(spawned, 1)
            live = self.t.all_images()
            orphans = len(self.t.reaped_orphans())    # before the kill: init's later reaping counts
            victim.kill()
            victim.wait(timeout=30)
        finally:
            if victim.poll() is None:
                victim.kill()
        self.settle("teardown-exec", before)          # the fresh row first; then the images and orphans

        def judge():
            v.require(live >= baseline + 1, f"the command was not live before the kill ({baseline} -> {live})")
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and self.t.all_images() != baseline:
                time.sleep(0.5)
            v.require(self.t.all_images() == baseline, self.t.census_detail())
            v.require(len(self.t.reaped_orphans()) == orphans, "something was left to init")
            return f"live={live} baseline={baseline}"
        self.verdict("teardown-exec", judge)

    def teardown_pty(self):
        before = self.last
        baseline = self.t.all_images()
        orphans = len(self.t.reaped_orphans())
        term, shell = self.t.open_shell(self)
        try:
            spawned = self.t.spawn_count()
            self.t.step(self, term, b"sshtest sleep 600000 | cat\r", b"sshtest sleep 600000 | cat\r\n\x1b[?2004l",
                        "a pipeline runs in the PTY shell")
            self.t.await_spawns(spawned, 2)
            live = self.t.all_images()
        finally:
            term.close()       # SIGKILL of the client: the transport ends mid-pipeline
        self.settle("teardown-pty", before)

        def judge():
            v.require(live >= baseline + 3, f"shell and two stages not live ({baseline} -> {live})")
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and self.t.all_images() != baseline:
                time.sleep(0.5)
            v.require(self.t.all_images() == baseline, self.t.census_detail())
            v.require(len(self.t.reaped_orphans()) == orphans, "something was left to init")
            return f"shell={shell} live={live} baseline={baseline}"
        self.verdict("teardown-pty", judge)

    def interrupt_exit(self):
        before = self.last
        baseline = self.t.all_images()
        term, shell = self.t.open_shell(self)
        try:
            spawned = self.t.spawn_count()
            self.t.step(self, term, b"cat\r", b"cat\r\n\x1b[?2004l", "cat reads the terminal")
            self.t.await_spawns(spawned, 1)
            self.t.interrupt(self, term, "^C ends cat; the shell prompts")
            self.t.await_live(self, baseline + 1, "cat was killed and reaped")
            self.t.step(self, term, b"status\r", b"status\r\n\x1b[?2004l130\r\n" + self.t.pty_prompt, "status 130")
            self.t.step(self, term, b"exit\r", b"exit\r\n\x1b[?2004l", "the shell exits")
            rc = term.wait(timeout=60)
        finally:
            term.close()
        self.verdict("interrupt-exit", lambda: (v.require(rc == 0, f"rc={rc}"), f"shell={shell}")[1])
        self.settle("interrupt-exit", before)

    def queued_cancel(self, attempt):
        before = self.last
        command = f"echo cond5-queued-{attempt}"
        mark = self.mark()
        base = self.client.base(self.op)
        holders = [subprocess.Popen(base + ["sshtest sleep 2000"], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(2)]
        selected = subprocess.Popen(base + [command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE)
        quoted = f'exec "{command}" admitted; starting'
        action = None
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and selected.poll() is None:
            lines = self.window(mark)[0]
            at = [i for i, row in enumerate(lines) if row.endswith(quoted)]
            if at:
                if at[0] and lines[at[0] - 1].startswith("SSH SESSION START QUEUED "):
                    seen = time.monotonic_ns()
                    fence = len(self.window(mark)[0])
                    selected.send_signal(signal.SIGTERM)
                    action = dict(fence=fence, queue_seen_ns=seen, close_ns=time.monotonic_ns())
                break
            time.sleep(0.02)
        try:
            selected.wait(timeout=60)
        except subprocess.TimeoutExpired:
            selected.kill()
            selected.wait()
        if action is not None:
            action.update(client_exit_ns=time.monotonic_ns(), client_rc=selected.returncode)
        for h in holders:
            h.wait(timeout=120)
        self.capacity_after(before["accepted_reclaimed"] + 2)
        lines = self.window(mark)[0]
        self.record("queued-cancel", attempt=attempt, action=action, window=lines)

        def judge():
            v.no_contradiction(lines)        # FAIL on its own, before any close evidence is asked for
            if action is None:
                raise v.Indeterminate("the selected request was not seen queued before it moved")
            return v.queued_cancel(lines, command, action)
        status = self.verdict("queued-cancel", judge)
        self.settle(f"queued-cancel-{attempt}", before, connections=3)
        return status

    # -- the run -------------------------------------------------------------------

    def run(self, cells):
        t = self.t
        t.setup(self.work, (self.op.with_suffix(".pub")).read_text())
        first = t.start(fresh=True)
        self.client = sm.Client(self.work, t.port)
        self.client.trust(first["public"])
        print(f"COND BOOT profile_env={os.environ.get('ABSD_FSD_ACCOUNTED', '<unset>')} cells={','.join(cells)}",
              flush=True)
        self.warm_up()
        print(f"COND BASE {json.dumps(self.base)}", flush=True)
        if "authority" in cells:
            self.authority()
        if "authority-control" in cells:
            self.exec_cell("authority-control", v.authority_control, "/bin/absd-sftp")
        if "ceiling-control" in cells:
            payload = b"cond4-ceiling\n"
            self.exec_cell("ceiling-control", lambda *a: v.ceiling_control(*a, payload),
                           v.pipeline(v.SESSION_PROCESS_LIMIT - 1), stdin=payload)
        if "exhaustion" in cells:
            self.exec_cell("exhaustion", v.exhaustion, v.pipeline(v.SESSION_PROCESS_LIMIT), hold=True)
        if "teardown-exec" in cells:
            self.teardown_exec()
        if "teardown-pty" in cells:
            self.teardown_pty()
        if "interrupt-exit" in cells:
            self.interrupt_exit()
        if "queued-cancel" in cells:
            # The first PASS or FAIL ends the cell; a FAIL is never followed by
            # another attempt, and the summary keeps FAIL over any PASS.
            for attempt in range(1, CANCEL_ATTEMPTS + 1):
                if self.queued_cancel(attempt) != "INDETERMINATE":
                    break
        end = self.last
        final = "PASS"
        try:
            print(f"COND FINAL frames_delta={v.settled(self.base, end, self.base) if end is not self.base else 0}",
                  flush=True)
        except v.Refused as error:
            final = "FAIL"
            print(f"COND FINAL FAIL {error}", flush=True)
        summary = {}
        for name, statuses in self.results.items():
            summary[name] = ("FAIL" if "FAIL" in statuses else "PASS" if "PASS" in statuses else "INDETERMINATE")
        verdicts = set(summary.values()) | {final}
        overall = "FAIL" if "FAIL" in verdicts else "PASS" if verdicts == {"PASS"} else "INDETERMINATE"
        print("ACCOUNTED CONDITIONS " + overall + " " + " ".join(f"{k}={s}" for k, s in summary.items())
              + f" final={final}", flush=True)
        return {"PASS": 0, "FAIL": 1}.get(overall, 3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--probe", required=True, help="the spawn_guidance ELF built at this platform head")
    ap.add_argument("--cells", default=",".join(CELLS))
    args, rest = ap.parse_known_args()
    cells = args.cells.split(",")
    if not set(cells) <= set(CELLS):
        ap.error(f"unknown cells {set(cells) - set(CELLS)}")
    if "ABSD_FSD_ACCOUNTED" in os.environ:
        ap.error("ABSD_FSD_ACCOUNTED must be unset: the cells test the default served profile")
    work = pathlib.Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    raw = work / "raw"
    raw.mkdir(exist_ok=True)
    base = ssh_absd.target(rest)
    target = Target.__new__(Target)
    target.__dict__.update(base.__dict__)
    target.sftp = True
    target.probe = pathlib.Path(args.probe).read_bytes()
    drive = Drive(target, work, raw)
    status = 1
    try:
        status = drive.run(cells)
    except Unsettled as error:
        print(f"ACCOUNTED CONDITIONS FAIL unsettled after {error}", flush=True)
        status = 1
    except (sm.Failed, ssh_absd.Failed, v.Refused) as error:
        print(f"ACCOUNTED CONDITIONS APPARATUS {error}", flush=True)
        status = 4
    finally:
        try:
            (raw / "serial.log").write_text(target.serial())
            (raw / "output.log").write_text(target.output())
        except Exception as error:  # the boot may never have started
            print(f"COND RAW NOT WRITTEN {error!r}", flush=True)
        target.stop()
    sys.exit(status)


if __name__ == "__main__":
    main()
