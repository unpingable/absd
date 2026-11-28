#!/usr/bin/env python3
"""Host-only checks of scripts/userland-matrix.py's judging (no QEMU).

A fake guest stands in for the boot, as cports-matrix-selftest.py's fake
target does: an in-memory image (path -> bytes, and directories) that
answers the matrix's sessions (`cp -r`, `rm -r`, `mkdir`, `printenv`, and
each case's utility, which it answers from that case's expected result,
writing the "--- files" section into the case directory and appending
absd-sh's status line for a non-zero status). The matrix's own code runs
unchanged: fresh directory, host-reader formatting, judging, pins, census.

1. FORMAT: every pin in userland/expected/ parses (parse_pin) and
   check-userland's format_result rebuilds it byte for byte from the parsed
   result over FIXTURES: the guest's formatting is the host pins'.
2. AGREE: the honest fake guest over all of cases.tsv: every case run twice,
   agree = cases - divergences, diverge = divergences.tsv rows, no defect,
   no pin written; the summary line is the OK grammar.
3. DIVERGENCE: a divergence row is judged by status, empty stdout and
   stderr: the host pin, a non-empty stdout, another stderr line, another
   status, or a changed file is each a DEFECT.
4. DEFECT: a files-section mismatch (ed-edit writing other bytes), a stdout
   mismatch and a repeat that differs from the first run are DEFECTs; the
   result is written to <pins>/<ID> (and .repeat), DEFECTS names it, the
   summary says DEFECTS and the status is 1. An ed case leaving its scratch
   file, and a find -exec case with another refusal text, are marked
   "candidate disposition D-04"; another defect is not.
5. BINARY: FIXTURES through the importer's stream encoding (exec-matrix.py
   stream) decode to the same bytes (bin.dat included); a fake cp that flips
   one byte of bin.dat fails the fresh-directory check; a files section
   carrying all 256 byte values round-trips.
6. STATUS LINE: a non-zero status without absd-sh's status line fails.
7. GRAMMAR: summary() and od_bytes().
8. DEMO: the demo rehearsal's sessions answered as the guest should;
   hello.c gone afterwards.
9. ENV: inherited-variable and child-output controls reject no-op env mutants;
   the startup probe rejects a fake cd that exports PWD. Only native execution
   establishes the real shell's unset/cd semantics.
10. LOG SCAN: the real scanner accepts clean matrix, wrapper and manifest-listed
    serial logs, and rejects panic/fault markers or deleted/missing boot evidence.
11. PROFILES: explicit one-vCPU accounted/default builds keep importer and
    served ISO profiles separate, /bin/sh aliases the selected shell, the
    default refusal rejects a running child, and the wrapper propagates both.
12. NATIVE BOOT: accounted sshd_iso derives an accepted served mode from init;
    default keeps its prior mode, failed SSH boots enter the serial manifest,
    and the real r2 transcript checks storage, capacities, child and spawn.
13. RECLAIM REPLAY: conn 19 arrives after 60 seconds and succeeds at 300;
    conn 35 is still required rather than accepted absent. Synthetic 90/120-second
    samples check the per-session latency, maximum and full distribution.
14. MAKE FIXTURES: a separate make root is imported without entering shared
    fixtures; a missing plan.mk fails validation, and make divergence rows keep
    their three baseline files.

Usage: userland-matrix-selftest.py --work <empty dir>
Prints USERLAND SELFTEST OK checks=<n>."""
import argparse, contextlib, hashlib, importlib.util, io, os, pathlib, re, struct, subprocess, sys, tarfile, types

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
spec = importlib.util.spec_from_file_location("userland_matrix", here / "userland-matrix.py")
um = importlib.util.module_from_spec(spec)
spec.loader.exec_module(um)
spec = importlib.util.spec_from_file_location("exec_matrix", here / "exec-matrix.py")
em = importlib.util.module_from_spec(spec)
spec.loader.exec_module(em)

CHECKS = 0
CENSUS = {"images": 0, "memory": "memory: 1 KiB free, 1 KiB allocated (30000 + 700 frames of 4096 bytes)",
          "kernel": "kernel: 4 process slots, 66 handles, 27 pipes, 1 cells", "objects": [], "fsd": 26}
OK_LINE = re.compile(r"ABSD USERLAND GUEST OK cases=\d+ agree=\d+ diverge=\d+ defects=0 demo=(ok|not_run) "
                     r"notrun=(none|[a-z0-9-]+(,[a-z0-9-]+)*)")


def ok(cond, what):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise SystemExit(f"USERLAND SELFTEST FAILED: {what}")


def unquote(text):
    return [w.replace('\\"', '"').replace("\\\\", "\\") for w in re.findall(r'"((?:[^"\\]|\\.)*)"', text)]


class FakeTarget:
    """The image: files (path -> bytes) and directories."""
    def __init__(self):
        self.files, self.dirs = {}, {um.HOME, um.BASE}
        for name, data in um.FIXTURES.items():
            self.put(f"{um.TEMPLATE}/{name}", data)
        for name, data in um.MAKE_FIXTURES.items():
            self.put(f"{um.MAKE_TEMPLATE}/{name}", data)

    def put(self, path, data):
        self.files[path] = data
        parts = path.split("/")
        for i in range(2, len(parts)):
            self.dirs.add("/".join(parts[:i]))

    def tree(self):
        return dict(self.files)

    def system_objects(self):
        objs = [(p, False, False, 0, hashlib.sha256(d).hexdigest()) for p, d in self.files.items()]
        objs += [(p, True, False, 0, "") for p in self.dirs]
        return sorted(objs)

    def all_images(self):
        return 0

    def census_detail(self):
        return "fake"

    def physical(self, path):
        return "/releases/dev" + path


class FakeGuest:
    """Answers the matrix's sessions; `answers` overrides a case's result
    (bytes, or a function of the run number), `corrupt` flips a byte of
    bin.dat in cp, `no_status_line` drops absd-sh's line, and `cd_exports`
    models a shell that wrongly exports PWD while changing directory."""
    def __init__(self, m, answers=None, corrupt=False, no_status_line=False, cd_exports=False):
        self.m, self.answers, self.corrupt, self.no_status_line = m, answers or {}, corrupt, no_status_line
        self.cd_exports = cd_exports
        self.runs = {}

    def __call__(self, text, stdin=b"", timeout=None, baseline=0):
        prefix = "unset HOME PATH PWD TMPDIR TERM COLUMNS LINES; "
        cleared = text.startswith(prefix)
        if cleared:
            text = text[len(prefix):]
        t = self.m.t
        if text == '"printenv"':
            out = b"" if cleared else b"HOME=/\nPATH=/bin\nPWD=/\nTMPDIR=/tmp/session-1\n"
            return 0, out, b"", "1", ["2"]
        cwd, rest = re.fullmatch(r"cd (\S+); (.*)", text, re.S).groups()
        words = unquote(rest)
        if cwd not in t.dirs:
            return 1, b"", f"absd-sh: cd: {cwd}: No such file or directory\n".encode(), "1", []
        if cleared and cwd == um.RUN and words == ["printenv"]:
            out = f"PWD={um.RUN}\n".encode() if self.cd_exports else b""
            return 0, out, b"", "1", ["2"]
        if words[0] == "mkdir":
            for d in words[1:]:
                if d == "-p":
                    continue
                t.dirs.add(f"{cwd}/{d}")
                if "-p" in words:
                    t.dirs |= {str(p) for p in pathlib.PurePosixPath(f"{cwd}/{d}").parents if str(p).startswith(cwd)}
            return 0, b"", b"", "1", ["2"]
        if cwd == um.MAKE_TEMPLATE and words == ["cp", *sorted(um.MAKE_FIXTURES), um.RUN]:
            for name in um.MAKE_FIXTURES:
                t.put(f"{um.RUN}/{name}", t.files[f"{cwd}/{name}"])
            return 0, b"", b"", "1", ["2"]
        if words[:2] == ["cp", "-r"]:
            src, dst = f"{cwd}/{words[2]}", f"{cwd}/{words[3]}"
            for p, d in list(t.files.items()):
                if p.startswith(src + "/"):
                    if self.corrupt and p.endswith("/bin.dat"):
                        d = bytes([d[0] ^ 1]) + d[1:]
                    t.put(dst + p[len(src):], d)
            t.dirs |= {dst + p[len(src):] for p in list(t.dirs) if p == src or p.startswith(src + "/")}
            return 0, b"", b"", "1", ["2"]
        if words[:2] == ["rm", "-r"]:
            gone = f"{cwd}/{words[2]}"
            t.files = {p: d for p, d in t.files.items() if not p.startswith(gone + "/")}
            t.dirs = {p for p in t.dirs if p != gone and not p.startswith(gone + "/")}
            return 0, b"", b"", "1", ["2"]
        if cwd == um.HOME:
            return self.demo(words, stdin) + ("1", ["2"])
        ok(cleared, f"case ran with the inherited session environment: {text}")
        match = [c for c in self.m.all_cases if c.util == words[0] and c.args == words[1:]
                 and (b"" if c.stdin == "-" else um.FIXTURES[c.stdin]) == stdin]
        assert len(match) == 1, (words, stdin, [c.name for c in match])
        case = match[0]
        self.runs[case.name] = self.runs.get(case.name, 0) + 1
        answer = self.answers.get(case.name, self.m.want(case)[0])
        if callable(answer):
            answer = answer(self.runs[case.name])
        rc, out, err, files = um.parse_pin(answer, directories=case.util == "rmdir")
        if case.util == "rmdir":
            dirs = answer.rsplit(b"--- directories\n", 1)[1].decode().splitlines()
            t.dirs = {p for p in t.dirs if not p.startswith(cwd + "/")} | {cwd + "/" + d for d in dirs}
        if case.result_id == "tar-create" and case.name not in self.answers:
            # The pin contains the contents projection; the guest produces ustar.
            # Use the independent standard writer for this fixed case's inputs.
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for name in ("words-short.txt", "tree", "tree/sub", "tree/sub/leaf.txt"):
                    info = tarfile.TarInfo(name)
                    data = t.files.get(f"{cwd}/{name}")
                    info.mode = 0o755 if data is None else 0o644
                    if data is None:
                        info.type = tarfile.DIRTYPE
                    else:
                        info.size = len(data)
                    archive.addfile(info, io.BytesIO(data) if data is not None else None)
            files["made.ustar"] = buf.getvalue()
        for name, data in files.items():
            if data is None:
                t.files.pop(f"{cwd}/{name}", None)
            else:
                t.put(f"{cwd}/{name}", data)
        if rc != 0 and not self.no_status_line:
            err += f"absd-sh: {case.util}: exit status {rc}\n".encode()
        return rc, out, err, "1", ["2"]


    def demo(self, words, stdin):
        """The demo's sessions in /home/operator, as the guest should answer them."""
        t, hello = self.m.t, f"{um.HOME}/hello.c"
        if words == ["ed", "-p", "* "] and stdin == um.DEMO_ED:
            t.put(hello, um.DEMO_LINE)
            return 0, f"* * {len(um.DEMO_LINE)}\n* ".encode(), b""
        if words == ["od", "-t", "x1", "hello.c"]:
            data = t.files[hello]
            return 0, b"0000000 " + " ".join(f"{b:02x}" for b in data).encode() + b"\n%07o\n" % len(data), b""
        if words == ["cmp", "hello.c", "hello.c"]:
            return 0, b"", b""
        if words == ["grep", "-n", "main", "hello.c"]:
            return 0, b"1:" + t.files[hello], b""
        if words == ["find", ".", "-name", "ed.*"]:
            return 0, b"", b""
        if words == ["rm", "hello.c"]:
            del t.files[hello]
            return 0, b"", b""
        if words == ["man", "sbase"]:
            return 0, (um.REPO / "userland" / "sbase.LICENSE").read_text().replace("\u00a9", "(C)").translate(
                str.maketrans({"\u0144": "n", "\u00e9": "e"})).encode(), b""
        if words == ["ls", "/bin"]:
            return 0, "\n".join(["cat", "ls", *um.utils()]).encode() + b"\n", b""
        raise AssertionError(f"the fake guest has no answer for {words}")


def matrix(work, label, only=None, profile="accounted", **guest):
    m = um.UserlandMatrix.__new__(um.UserlandMatrix)
    m.profile = profile
    m.pins = work / label / "pins"
    m.load_tables(only)
    m.all_cases = um.load_cases(um.REPO / "userland" / "cases.tsv")
    if profile == "default":
        m.all_cases.append(um.default_refusal_case())
    m.t = FakeTarget()
    m.work = work / label
    m.work.mkdir(parents=True, exist_ok=True)
    m.checks, m.passed = 0, []
    m.steps, m.limited, m.highwater, m.restart_round = 0, set(), [], 1
    m.stable = lambda key, when: CENSUS
    m.census = lambda: CENSUS
    m.shell_ssh = FakeGuest(m, **guest)
    return m


def wrapper_profile(work, label, profile_marker):
    root = work / f"wrapper-{label}"
    (root / "kernel").mkdir(parents=True)
    (root / "platform" / "ports").mkdir(parents=True)
    (root / "platform" / "commands").mkdir()
    (root / "platform" / "commands" / "absd-sh").write_bytes(b"shell")
    (root / "bin").mkdir()
    (root / "out").mkdir()
    (root / "out" / "run-userland-matrix.log").write_text("ordinary wrapper output\n")
    log = root / "python.log"
    python = root / "bin" / "python3"
    python.write_text("#!/bin/sh\n"
                      "printf '%s|%s\\n' \"$ABSD_FSD_ACCOUNTED\" \"$*\" >> \"$PYTHON_LOG\"\n"
                      "case $* in\n"
                      "  *userland-log-scan.py*) exec \"$PYTHON_REAL\" \"$@\" ;;\n"
                      "  *\"--profile default\"*\"--only \"*) echo 'default profile rejects --only' >&2; exit 2 ;;\n"
                      "esac\n"
                      "work=; previous=\n"
                      "for argument in \"$@\"; do\n"
                      "  case $argument in -smp|-smp=*) echo 'configure_profile rejects an existing -smp' >&2; exit 2 ;; esac\n"
                      "  if [ \"$previous\" = --work ]; then work=$argument; fi\n"
                      "  previous=$argument\n"
                      "done\n"
                      "case $* in *userland-matrix.py*)\n"
                      "  mkdir -p \"$work\"\n"
                      "  printf '%s\\n' matrix/import-001.serial.log matrix/sshd-002.serial.log > \"$work/expected-serial-logs.txt\"\n"
                      "  printf '%s\\n' 'ordinary import boot' > \"$work/import-001.serial.log\"\n"
                      "  printf '%s\\n' 'ordinary SSH boot' > \"$work/sshd-002.serial.log\"\n"
                      "  printf '%s\\n' "
                      "'ABSD USERLAND GUEST OK cases=0 agree=0 diverge=0 defects=0 demo=not_run notrun=none';; esac\n")
    python.chmod(0o755)
    env = dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}", PYTHON_LOG=str(log),
               PYTHON_REAL=sys.executable,
               ABSD_RUN_USERLAND_CHILD="1", ABSD_KERNEL_RUN=str(root / "kernel"),
               ABSD_USERLAND_PLATFORM=str(root / "platform"), ABSD_USERLAND_WORK=str(root / "out"))
    env.pop("ABSD_USERLAND_PROFILE", None)
    env.pop("ABSD_USERLAND_ONLY", None)
    if profile_marker != "default":
        env["ABSD_USERLAND_ONLY"] = "env-"
    if profile_marker is not None:
        env["ABSD_USERLAND_PROFILE"] = profile_marker
    result = subprocess.run(["/bin/sh", str(here / "run-userland-matrix.sh")], env=env,
                            capture_output=True, text=True, timeout=30)
    return result, log.read_text() if log.exists() else ""


def quiet(fn, *args):
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            return fn(*args), buf.getvalue()
    except BaseException:
        sys.stdout.write(buf.getvalue()[-4000:])
        raise


def run_cases(m):
    quiet(m.make_template)
    return quiet(m.run_cases)


def fails(fn, *args, **kwargs):
    """Whether fn fails as the matrix fails (its output, expected to end in
    a FAIL line, is kept out of the log)."""
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fn(*args, **kwargs)
    except um.FAILED:
        return True
    return False


def replay_reclaim(m, serial, marker, full_at, timeout, observed=None, earlier_numeric=False):
    full = um.ssh_absd.captured(serial)
    if earlier_numeric:
        full = re.sub(r"(?m)^(SSH SESSION RECLAIMED children_started=\d+)",
                      r"\1 reclaim_ms=1", full, count=1)
    if marker in full:
        value = full_at * 1000 if observed is None else observed
        full = full.replace(marker, f"{marker} reclaim_ms={value}")
    prefix = full.split(marker, 1)[0] if marker in full else full
    prefix = "\n".join(line for line in prefix.splitlines()
                       if not line.startswith(("SSH SESSION CHILD pid=34 ", "SPAWN OK pid=34 ", "SPAWN OK pid=35 ")))
    clock = types.SimpleNamespace(now=0)
    m.t.output = lambda: full if clock.now >= full_at else prefix
    m.t.serial = lambda: serial.decode()
    m.t.all_images = lambda: 0
    m.t.census_detail = lambda: "replay"
    m.ssh = lambda *args, **kwargs: (0, b"", b"")
    m.reclaim_timeout = timeout
    original_time = um.cm.ck.time, um.cm.time
    um.cm.ck.time = um.cm.time = types.SimpleNamespace(
        monotonic=lambda: clock.now, sleep=lambda seconds: setattr(clock, "now", clock.now + seconds))
    m.shell_ssh = um.cm.CportsMatrix.shell_ssh.__get__(m, um.UserlandMatrix)
    try:
        return m.shell_ssh("cd /home/operator/userland; true")
    finally:
        um.cm.ck.time, um.cm.time = original_time


def with_files(pin, files, case_id=None):
    rmdir = bool(case_id and case_id.startswith("rmdir-"))
    rc, out, err, _ = um.parse_pin(pin, directories=rmdir)
    after = dict(um.FIXTURES)
    for name, data in files.items():
        if data is None:
            after.pop(name, None)
        else:
            after[name] = data
    dirs = pin.rsplit(b"--- directories\n", 1)[1].decode().splitlines() if rmdir else None
    return um.cu.format_result(rc, out, err, after, case_id=case_id if rmdir else None, directories=dirs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    work = pathlib.Path(ap.parse_args().work).resolve()
    work.mkdir(parents=True, exist_ok=True)

    ok(hasattr(um, "configure_profile"), "the matrix has no explicit accounted/default profile configuration")
    previous_accounted = os.environ.get("ABSD_FSD_ACCOUNTED")
    try:
        for profile, accounted in (("accounted", "1"), ("default", "0")):
            target = types.SimpleNamespace(qemu="qemu-system-x86_64 -cpu max")
            um.configure_profile(target, profile)
            ok(os.environ["ABSD_FSD_ACCOUNTED"] == accounted, f"{profile} selected the wrong FSD build profile")
            ok(target.fsd_accounted == accounted, f"{profile} did not retain its served-ISO profile")
            ok(target.qemu.endswith(" -smp 1"), f"{profile} did not pin one vCPU")
        ok(fails(um.configure_profile, types.SimpleNamespace(qemu="qemu"), "unknown"),
           "an unknown profile was accepted")
        ok(fails(um.configure_profile, types.SimpleNamespace(qemu="qemu -smp 2"), "accounted"),
           "an accounted run accepted a conflicting CPU count")
    finally:
        if previous_accounted is None:
            os.environ.pop("ABSD_FSD_ACCOUNTED", None)
        else:
            os.environ["ABSD_FSD_ACCOUNTED"] = previous_accounted

    boot_target = um.UserlandTarget.__new__(um.UserlandTarget)
    boot_target.qemu = "qemu-system-x86_64"
    um.configure_profile(boot_target, "accounted")
    boot_events = []
    parent_setup, parent_start = um.ssh_absd.AbsdTarget.setup, um.ssh_absd.AbsdTarget.start
    um.ssh_absd.AbsdTarget.setup = lambda self, work, authorized: boot_events.append(
        ("setup", os.environ["ABSD_FSD_ACCOUNTED"]))
    um.ssh_absd.AbsdTarget.start = lambda self, *args, **kwargs: boot_events.append(
        ("start", os.environ["ABSD_FSD_ACCOUNTED"]))
    try:
        boot_target.setup("", "")
        boot_target.start()
    finally:
        um.ssh_absd.AbsdTarget.setup, um.ssh_absd.AbsdTarget.start = parent_setup, parent_start
        if previous_accounted is None:
            os.environ.pop("ABSD_FSD_ACCOUNTED", None)
        else:
            os.environ["ABSD_FSD_ACCOUNTED"] = previous_accounted
    ok(boot_events == [("setup", "0"), ("start", "1")],
       f"importer and served ISO profiles crossed: {boot_events}")

    ok(hasattr(um, "accounted_served_options"), "the matrix has no kernel-derived accounted boot mode")
    kernel = work / "accepted-init"
    (kernel / "user/src/bin").mkdir(parents=True)
    init = kernel / "user/src/bin/init.rs"
    accepted = """fn accounted_bootstrap(mode: u64) {
    if !matches!(mode, program::INIT_MODE_SERVED_FSD
        | program::INIT_MODE_SERVED_FSD_EXIT_TEST
        | program::INIT_MODE_SERVED_FSD_HANG_TEST) { return; }
}
"""
    init.write_text(accepted)
    ok(um.accounted_served_options(kernel) == "net fsd served", "accounted boot did not select served FSD")
    init.write_text(accepted.replace("INIT_MODE_SERVED_FSD", "INIT_MODE_DURABLE_FSD"))
    ok(fails(um.accounted_served_options, kernel), "an init without served FSD accepted the accounted boot")
    init.write_text(accepted)
    target = um.UserlandTarget.__new__(um.UserlandTarget)
    target.kernel, target.root, target.fsd_accounted = kernel, kernel, "1"
    target.iso = lambda *args, **kwargs: kwargs
    ok(target.sshd_iso()["options"] == "net fsd served", "accounted sshd_iso did not use the accepted mode")
    target.fsd_accounted = "0"
    ok(target.sshd_iso()["options"] == "net fsd", "default sshd_iso changed after its native pass")

    boot_serial = (here / "fixtures/userland-accounted-r2-boot.serial.log").read_bytes()
    boot_text = um.ssh_absd.captured(boot_serial)
    ok(um.ssh_absd.file_server_storage(boot_text, slots=0), "the accounted r2 boot storage record was rejected")
    ok(not um.ssh_absd.file_server_storage(boot_text), "the legacy 18-slot expectation accepted accounted storage")
    ok("FSD READY" in boot_serial.decode() and "SSH ENTROPY OK source=rdrand" in boot_text,
       "the r2 boot lacks its file-server or entropy evidence")
    served = um.cm.ck.SERVED.findall(boot_text)
    ok(served == [("0", "3", "38", "9", "4", "695")], f"unexpected r2 SERVED CAPACITY parse: {served}")
    capacity = um.cm.fsd_capacity.latest(boot_serial.decode())
    ok((capacity["heap_pages_peak"], capacity["opens"], capacity["draining"]) == (28, 0, 0),
       f"unexpected r2 FSD CAPACITY parse: {capacity}")
    session = (here / "fixtures/userland-accounted-session.txt").read_text()
    children = re.findall(r"SSH SESSION CHILD pid=(\d+) spawn_right=(\w+) argv0=(\S+) [^\n]*control=(\w+)", session)
    ok(children == [("61", "true", "/bin/absd-sh", "true")], f"accounted child shape rejected: {children}")
    spawned = re.findall(r"SPAWN OK pid=(\d+) parent=61 program=image", session)
    ok(spawned == ["62"], f"accounted spawn shape rejected: {spawned}")
    print("USERLAND SELFTEST ACCOUNTED TRANSCRIPT OK :: real r2 boot, storage, capacities, child and spawn",
          flush=True)

    ok(um.reclaim_timeout("accounted") == um.CASE_TIMEOUT and um.reclaim_timeout("default") == 60,
       "the profile reclaim timeout is not accounted=300/default=60")
    replay = matrix(work, "reclaim-r3", profile="accounted")
    r3 = (here / "fixtures/userland-accounted-r3-reclaim.serial.log").read_bytes()
    ok(fails(replay_reclaim, replay, r3, "SSH SESSION RECLAIMED children_started=19", 90, 60),
       "the 60-second bound accepted conn 19 before its late reclaim")
    result, text = quiet(replay_reclaim, replay, r3, "SSH SESSION RECLAIMED children_started=19", 90, 300)
    ok(result[4] == ["35"], f"the 300-second accounted bound missed conn 19's actual child: {result}")
    ok("USERLAND RECLAIM LATENCY session=34 ms=90000 max_ms=90000 samples=1" in text,
       f"the replay did not report its synthetic close-to-reclaim latency: {text}")
    _, text = quiet(replay_reclaim, replay, r3, "SSH SESSION RECLAIMED children_started=19", 120, 300)
    ok("ms=120000 max_ms=120000 samples=2 distribution_ms=90000,120000" in text,
       f"the replay did not report its latency distribution: {text}")
    ok(fails(replay_reclaim, replay, r3, "SSH SESSION RECLAIMED children_started=19", 120, 300,
             observed="unknown", earlier_numeric=True),
       "an earlier numeric latency satisfied the current session's reclaim_ms=unknown")
    make_replay = matrix(work, "make-reclaim-r3", profile="accounted")
    make_r3 = (here / "fixtures/userland-make-r3-reclaim.serial.log").read_bytes()
    ok(fails(replay_reclaim, make_replay, make_r3, "SSH SESSION RECLAIMED children_started=35", 120, 300),
       "make's missing session 35 was accepted without its reclaim record")
    print("USERLAND SELFTEST RECLAIM REPLAY OK :: late conn 19 succeeds at 300 seconds; conn 35 stays required",
          flush=True)

    def exercise_timeout(label, fail_ps=False, unexpected=False, capture_error=False):
        m = matrix(work, label)
        calls = []
        answers = {
            "/bin/ps -A -json": (0, b"ps-json", b""),
            "/bin/sysinfo": (0, b"sysinfo-census", b""),
            "/bin/logs --volatile --export": (0, b"volatile-journal", b""),
        }

        def injected(text, **kwargs):
            calls.append(text)
            if len(calls) == 1:
                raise subprocess.TimeoutExpired(text, 1, output=b"partial", stderr=b"problem")
            if fail_ps and text == "/bin/ps -A -json":
                raise subprocess.TimeoutExpired(text, 30, output=b"", stderr=b"")
            if unexpected and text == "/bin/sysinfo":
                raise RuntimeError("unexpected diagnostic failure")
            return answers[text]

        m.ssh = injected
        m.t.output = lambda: ""
        m.shell_ssh = um.cm.CportsMatrix.shell_ssh.__get__(m, um.UserlandMatrix)
        if capture_error:
            m.capture_timeout_state = lambda: (_ for _ in ()).throw(RuntimeError("whole capture failure"))
        try:
            m.shell_ssh("cd /home/operator/userland; true", timeout=1)
        except um.cm.SessionTimeout as error:
            timeout = error
        else:
            raise AssertionError("the injected session timeout did not propagate")
        m.keep_timeout(m.cases[0], timeout)
        return m, calls, timeout

    timed, calls, timeout = exercise_timeout("timeout-state")
    ok(calls == ["cd /home/operator/userland; true", "/bin/ps -A -json", "/bin/sysinfo",
                 "/bin/logs --volatile --export"],
       f"timeout did not capture process, census and journal state first: {calls}")
    ok(timeout.seconds == 1, "the diagnostic sessions changed the original timeout")
    for name, expected in (("ps", b"ps-json"), ("sysinfo", b"sysinfo-census"),
                           ("logs", b"volatile-journal")):
        ok((timed.work / f"{timed.cases[0].name}.timeout-{name}.out").read_bytes() == expected,
           f"timeout {name} evidence missing")
    failed, calls, timeout = exercise_timeout("timeout-state-diagnostic-failure", fail_ps=True)
    ok(len(calls) == 4 and timeout.seconds == 1, "a diagnostic timeout masked the original session timeout")
    ok((failed.work / f"{failed.cases[0].name}.timeout-ps.error").is_file(),
       "an unavailable process census was not disclosed")
    ok((failed.work / f"{failed.cases[0].name}.timeout-logs.out").read_bytes() == b"volatile-journal",
       "a failed process census prevented the volatile journal capture")
    unexpected, calls, timeout = exercise_timeout("timeout-state-unexpected", unexpected=True)
    ok(len(calls) == 4 and timeout.seconds == 1, "an unexpected diagnostic exception replaced SessionTimeout")
    ok((unexpected.work / f"{unexpected.cases[0].name}.timeout-sysinfo.error").is_file(),
       "an unexpected diagnostic exception was not retained")
    guarded, calls, timeout = exercise_timeout("timeout-state-capture-guard", capture_error=True)
    ok(timeout.seconds == 1, "a whole-capture exception replaced SessionTimeout")
    ok(all((guarded.work / f"{guarded.cases[0].name}.timeout-{name}.error").is_file()
           for name in ("ps", "sysinfo", "logs")), "a whole-capture failure was not disclosed")
    print("USERLAND SELFTEST TIMEOUT STATE OK :: process, census and volatile journal precede abort", flush=True)

    target = um.UserlandTarget.__new__(um.UserlandTarget)
    parent_files = um.cm.CportsTarget.files
    extra = um.EXTRA
    um.cm.CportsTarget.files = lambda self, authorized: [("/bin/absd-sh", b"selected-shell")]
    um.EXTRA = []
    try:
        installed = dict(target.files(""))
    finally:
        um.cm.CportsTarget.files = parent_files
        um.EXTRA = extra
    ok(installed.get("/bin/sh") == b"selected-shell", "/bin/sh is not the selected absd-sh bytes")

    ok(hasattr(um, "default_refusal_case"), "the default profile has no separate spawn-refusal case")
    default = matrix(work, "default-refusal", profile="default")
    counts, _ = run_cases(default)
    ok(counts == {"agree": 1, "diverge": 0, "defect": 0}, f"default refusal counted {counts}")
    ok(default.shell_ssh.runs == {"default-spawn-refusal": 2}, "the default refusal did not run twice")
    rc, out, err, _ = um.parse_pin(default.want(default.cases[0])[0])
    ok((rc, out, err) == (126, b"", b"/bin/env: sh: cannot run commands here: process accounting is not enabled "
       b"(accounted FSD profile required)\n"), "the default refusal pin is not the exact observed refusal")
    child = um.cu.format_result(7, b"child-ran\n", b"", dict(um.FIXTURES))
    broken = matrix(work, "default-refusal-child", profile="default",
                    answers={"default-spawn-refusal": child})
    ok(run_cases(broken)[0]["defect"] == 1, "a running child passed as the default-profile refusal")
    ok(hasattr(um, "default_refusal_marker"), "the default refusal has no defect-aware OK marker")
    ok(um.default_refusal_marker(1) is None, "a defective refusal printed an OK marker")
    ok(um.default_refusal_marker(0) ==
       "USERLAND DEFAULT REFUSAL OK case=default-spawn-refusal status=126 repeats=2 child=not-started",
       "a clean refusal did not print its OK marker")
    print("USERLAND SELFTEST PROFILES OK :: explicit one-vCPU build profile, sh alias, exact default refusal",
          flush=True)

    missing, log = wrapper_profile(work, "missing", None)
    ok(missing.returncode != 0 and not log, "the wrapper accepted an unstated profile")
    invalid, log = wrapper_profile(work, "invalid", "two-cpus")
    ok(invalid.returncode != 0 and not log, "the wrapper accepted an invalid profile")
    for profile, accounted in (("accounted", "1"), ("default", "0")):
        result, log = wrapper_profile(work, profile, profile)
        matrix_calls = [line for line in log.splitlines() if "/userland-matrix.py --work" in line]
        ok(result.returncode == 0 and len(matrix_calls) == 1,
           f"{profile} wrapper failed: {result.stdout} {result.stderr} {log}")
        ok(matrix_calls[0].startswith(accounted + "|") and f"--profile {profile}" in matrix_calls[0]
           and " -smp" not in matrix_calls[0], f"{profile} wrapper propagated a duplicate CPU argument: {matrix_calls}")
        if profile == "default":
            ok("--only" not in matrix_calls[0], f"default wrapper supplied a forbidden case filter: {matrix_calls}")
    fake = work / "wrapper-accounted" / "bin" / "python3"
    for word in ("-smp=2", "-smp"):
        ok(fails(um.configure_profile, types.SimpleNamespace(qemu=f"qemu {word}"), "accounted"),
           f"production accepted conflicting CPU word {word}")
        result = subprocess.run([str(fake), "-I", str(here / "userland-matrix.py"), "--work",
                                 str(work / "wrapper-accounted" / "out" / "matrix"),
                                 "--profile", "accounted", "--qemu", "qemu-system-x86_64", word],
                                env=dict(os.environ, PYTHON_LOG=str(work / "wrapper-accounted" / "python.log"),
                                         PYTHON_REAL=sys.executable, ABSD_FSD_ACCOUNTED="1"),
                                capture_output=True, text=True, timeout=30)
        ok(result.returncode != 0, f"the fake accepted conflicting CPU word {word}: {result.stdout} {result.stderr}")
    print("USERLAND SELFTEST WRAPPER PROFILES OK :: required profile, build environment, no duplicate CPU argument",
          flush=True)

    startup = matrix(work, "startup")
    quiet(startup.make_template)
    ok(hasattr(startup, "check_environment") and not fails(startup.check_environment),
       "the startup probe establishes an empty environment with merge69's session variables")
    ok(um.RUN not in startup.t.dirs, "the startup probe left its case directory behind")
    startup_cd = matrix(work, "startup-cd", cd_exports=True)
    quiet(startup_cd.make_template)
    ok(fails(startup_cd.check_environment), "the startup probe misses PWD exported by cd")

    env = {c.name: c for c in um.load_cases(um.REPO / "userland" / "cases.tsv") if c.name.startswith("env-")}
    expected_args = {
        "env-run": ["X=leak", "env", "B=2", "printenv", "X", "B"],
        "env-ignore": ["X=leak", "env", "-i", "B=2", "printenv", "X", "B"],
        "env-unset": ["X=leak", "env", "-u", "X", "B=2", "printenv", "X", "B"],
        "env-status": ["sh", "-c", "echo status-child; exit 7"],
    }
    for name, args in expected_args.items():
        ok(env[name].args == args, f"{name} does not establish its discriminating setup: {env[name].args}")
    expected_results = {
        "env-run": (0, b"leak\n2\n", b""),
        "env-ignore": (1, b"2\n", b""),
        "env-unset": (1, b"2\n", b""),
        "env-status": (7, b"status-child\n", b""),
    }
    for name, result in expected_results.items():
        pin = (um.REPO / "userland" / "expected" / name).read_bytes()
        ok(um.parse_pin(pin)[:3] == result, f"{name} has the wrong independently derived host result")
    leaked = um.cu.format_result(0, b"leak\n2\n", b"", dict(um.FIXTURES))
    for name in ("env-ignore", "env-unset"):
        broken = matrix(work, f"{name}-noop", only=[name], answers={name: leaked})
        ok(run_cases(broken)[0]["defect"] == 1, f"{name} passes when its removal option is a no-op")
    printed = um.cu.format_result(0, b"X=leak\nB=2\n", b"", dict(um.FIXTURES))
    broken = matrix(work, "env-run-no-child", only=["env-run"], answers={"env-run": printed})
    ok(run_cases(broken)[0]["defect"] == 1, "env-run cannot distinguish a child from env printing its environment")
    silent = um.cu.format_result(1, b"", b"", dict(um.FIXTURES))
    broken = matrix(work, "env-status-silent", only=["env-status"], answers={"env-status": silent})
    ok(run_cases(broken)[0]["defect"] == 1, "env-status accepts its old silent failure")
    print("USERLAND SELFTEST ENV DISCRIMINATION OK :: inherited-variable controls, spawned-child output and status 7",
          flush=True)

    def scan_fixture(label, fault=None, serial=True, delete=None):
        root = work / f"log-scan-{label}"
        (root / "matrix").mkdir(parents=True)
        for name in ("matrix.log", "run-userland-matrix.log"):
            (root / name).write_bytes(b"ordinary output\n")
        expected = ["matrix/import-001.serial.log", "matrix/sshd-002.serial.log"]
        (root / "matrix" / "expected-serial-logs.txt").write_text("\n".join(expected) + "\n")
        if serial:
            for name in ("import-001.serial.log", "sshd-002.serial.log"):
                (root / "matrix" / name).write_bytes(b"ordinary boot\n")
        if delete:
            (root / "matrix" / delete).unlink()
        if fault:
            name, data = fault
            (root / name).write_bytes(data)
        return subprocess.run([sys.executable, "-I", str(here / "userland-log-scan.py"), "--work", str(root)],
                              capture_output=True, text=True, timeout=30)

    clean = scan_fixture("clean")
    ok(clean.returncode == 0 and "USERLAND LOG SCAN OK logs=4 serial=2" in clean.stdout,
       f"clean logs did not pass: {clean.stdout} {clean.stderr}")
    faults = [
        ("matrix.log", b"ABSD PANIC fixture\n"),
        ("run-userland-matrix.log", b"KERNEL FAULT vector=14 error=2\n"),
        ("matrix/import-001.serial.log", b"ABSD PANIC import fixture\n"),
        ("matrix/sshd-002.serial.log", b"KERNEL FAULT vector=13 error=0\n"),
    ]
    for i, fault in enumerate(faults):
        result = scan_fixture(f"fault-{i}", fault)
        ok(result.returncode != 0 and "USERLAND LOG SCAN FAILED" in result.stdout,
           f"fault in {fault[0]} passed: {result.stdout} {result.stderr}")
    missing = scan_fixture("missing-serial", serial=False)
    ok(missing.returncode != 0, "a scan with no per-boot serial logs passed")
    deleted = scan_fixture("deleted-boot", delete="sshd-002.serial.log")
    ok(deleted.returncode != 0 and "sshd-002.serial.log" in deleted.stdout,
       f"a deleted expected boot log passed: {deleted.stdout} {deleted.stderr}")
    manifest = matrix(work, "serial-manifest")
    ok(hasattr(manifest, "record_serial_boot"), "the matrix has no expected serial-boot recorder")
    manifest.record_serial_boot("import", 1)
    manifest.record_serial_boot("sshd", 2)
    ok((manifest.work / "expected-serial-logs.txt").read_text()
       == "matrix/import-001.serial.log\nmatrix/sshd-002.serial.log\n", "the expected serial manifest is wrong")
    failed_start = matrix(work, "failed-start")
    failed_start.t.boots = 13
    failed_start.t.start = lambda fresh: (_ for _ in ()).throw(um.cm.sm.Failed("boot failed"))
    ok(hasattr(failed_start, "start_served"), "the matrix has no pre-start serial registration")
    ok(fails(failed_start.start_served), "the failed start did not propagate its failure")
    ok((failed_start.work / "expected-serial-logs.txt").read_text() == "matrix/sshd-014.serial.log\n",
       "a failed SSH boot was not named in the expected serial manifest")
    print("USERLAND SELFTEST LOG SCAN OK :: matrix, wrapper and every expected serial log; "
          "panic/fault/deleted/missing evidence fails", flush=True)
    make_fixtures = matrix(work, "make-fixtures", only=["make-dry"])
    ok(hasattr(um, "MAKE_TEMPLATE"), "the matrix has no separate make fixture root")
    quiet(make_fixtures.make_template)
    plan = f"{um.MAKE_TEMPLATE}/plan.mk"
    ok(make_fixtures.t.files.get(plan) == um.cu.MAKE_FIXTURES["plan.mk"], "plan.mk was not imported")
    ok(f"{um.TEMPLATE}/plan.mk" not in make_fixtures.t.files, "make fixtures leaked into shared fixtures")
    del make_fixtures.t.files[plan]
    ok(fails(make_fixtures.make_template), "a missing plan.mk passed template validation")
    print("USERLAND SELFTEST MAKE FIXTURES OK :: separate imported make root and missing-plan failure", flush=True)

    messages = um.load_divergences(um.REPO / "userland" / "divergences.tsv")
    ok("xargs-name-too-long" in messages and messages["xargs-name-too-long"][1].endswith(
        ": File or path name too long"), "the observed Picolibc xargs strerror text is not pinned")
    ok("make-usage" in messages, "the observed Picolibc make getopt text is not pinned")
    expected_xargs = (um.REPO / "userland" / "expected" / "xargs-name-too-long").read_bytes().replace(
        b": File name too long\n", b": File or path name too long\n")
    ok(um.predicted(*messages["xargs-name-too-long"][:2]) == expected_xargs,
       "the complete xargs prediction is not byte-exact")
    expected_make = (um.REPO / "userland" / "expected" / "make-usage").read_bytes().replace(
        b"invalid option -- 'Q'", b"invalid option -- `-Q'")
    if "plan.mk" not in um.FIXTURES:
        expected_make = expected_make.split(b"--- files\n", 1)[0]
    ok(um.predicted(*messages["make-usage"][:2]) == expected_make,
       "the complete multiline make prediction is not byte-exact")
    ok(hasattr(um, "decode_divergence_stderr"), "the divergence reader has no strict escape decoder")
    if hasattr(um, "decode_divergence_stderr"):
        ok(um.decode_divergence_stderr(r"literal\\n and \\t") == "literal\\n and \\t",
           "literal backslash-n/backslash-t were rewritten as control characters")
        for malformed in (r"\q", "trailing\\"):
            ok(fails(um.decode_divergence_stderr, malformed), f"malformed escape accepted: {malformed!r}")
    ok(b"File name too long" in (um.REPO / "userland" / "expected" / "xargs-name-too-long").read_bytes()
       and b"invalid option -- 'Q'" in (um.REPO / "userland" / "expected" / "make-usage").read_bytes(),
       "the glibc reference pins were overwritten by the native divergence oracle")
    print("USERLAND SELFTEST PICOLIBC MESSAGES OK :: native predictions and multiline stderr, glibc pins intact",
          flush=True)

    # 1. FORMAT
    pins = sorted((um.REPO / "userland" / "expected").iterdir())
    with_section = 0
    for pin in pins:
        data = pin.read_bytes()
        rc, out, err, files = um.parse_pin(data, directories=pin.name.startswith("rmdir-"))
        ok(with_files(data, files, pin.name) == data, f"format_result does not rebuild {pin.name}")
        with_section += bool(files)
    ok(with_section >= 2, f"only {with_section} pins carry a files section")
    print(f"USERLAND SELFTEST FORMAT OK pins={len(pins)} with_files={with_section}", flush=True)

    # 2. AGREE
    m = matrix(work, "agree")
    counts, text = run_cases(m)
    n, d = len(m.cases), len(m.divergences)
    ok(counts == {"agree": n - d, "diverge": d, "defect": 0}, f"honest run counted {counts}")
    ok(not m.pins.exists(), "the honest run wrote pins")
    ok(text.count("USERLAND CASE OK ") == n - d and text.count("USERLAND DIVERGES ") == d, "markers")
    ok(all(text.count(f"USERLAND RESOURCES {c.name} ::") == 1 for c in m.cases), "a resources line per case")
    ok(m.shell_ssh.runs == {c.name: 2 for c in m.cases}, "every case runs twice")
    raw = [m.work / "tar-create-raw" / f"{name}.ustar" for name in ("first", "repeat")]
    ok(raw[0].read_bytes() == raw[1].read_bytes(), "both raw tar-create fixtures retained")
    projected = um.parse_pin((um.REPO / "userland/expected/tar-create").read_bytes())[3]["made.ustar"]
    ok(um.cu.tar_create_contents(raw[0].read_bytes()) == projected,
       "independent ustar fixture matches the existing contents pin")
    try:
        um.cu.tar_create_contents(projected)
    except (tarfile.ReadError, ValueError):
        rejected_projection = True
    else:
        rejected_projection = False
    ok(rejected_projection, "projected contents cannot substitute for a raw archive")
    line, status = um.summary(n, counts, "ok", ["interrupt-printf", "exhaustion"])
    ok(OK_LINE.fullmatch(line) is not None and status == 0, line)
    ok(not any(p for p in m.t.files if p.startswith(um.RUN + "/")), "the case directory was left")
    print(f"USERLAND SELFTEST AGREE OK :: {line}", flush=True)

    # 3. DIVERGENCE
    name = "test-newer"
    status, stderr, _ = m.divergences[name]
    host = (um.REPO / "userland" / "expected" / name).read_bytes()
    pred = um.predicted(status, stderr)
    ok(pred != host, "the prediction equals the host pin")
    bad = {
        "the host pin": host,
        "a non-empty stdout": um.cu.format_result(status, b"x\n", stderr.encode() + b"\n", dict(um.FIXTURES)),
        "another stderr": um.cu.format_result(status, b"", b"test: something else\n", dict(um.FIXTURES)),
        "another status": um.cu.format_result(status + 1, b"", stderr.encode() + b"\n", dict(um.FIXTURES)),
        "a changed file": with_files(pred, {"words.txt": b"changed\n"}),
    }
    for label, answer in bad.items():
        md = matrix(work, f"div-{len(label)}-{label.replace(' ', '-')}", only=[name], answers={name: answer})
        counts, _ = run_cases(md)
        ok(counts["defect"] == 1 and (md.pins / name).read_bytes() == answer, f"divergence with {label} not a DEFECT")
    print(f"USERLAND SELFTEST DIVERGENCE OK :: {name} judged by status {status}, empty stdout and its stderr; "
          f"{len(bad)} wrong answers each a DEFECT", flush=True)

    # 4. DEFECT
    edit = (um.REPO / "userland" / "expected" / "ed-edit").read_bytes()
    _, _, _, files = um.parse_pin(edit)
    wrong = with_files(edit, {"lines.txt": files["lines.txt"].replace(b"added", b"addeD")})
    mx = matrix(work, "defect-files", only=["ed-edit"], answers={"ed-edit": wrong})
    counts, text = run_cases(mx)
    ok(counts["defect"] == 1 and (mx.pins / "ed-edit").read_bytes() == wrong, "files-section mismatch")
    defects = (mx.pins / "DEFECTS").read_text()
    ok("ed-edit\tdiffers from userland/expected/ed-edit\n" in defects and "D-04" not in defects, defects)
    line, status = um.summary(len(mx.cases), counts, "ok", [])
    ok(line.startswith("ABSD USERLAND GUEST DEFECTS ") and "defects=1" in line and status == 1, line)
    grep = (um.REPO / "userland" / "expected" / "grep-n").read_bytes()
    my = matrix(work, "defect-stdout", only=["grep-n"], answers={"grep-n": grep.replace(b"1:b", b"1:c")})
    ok(run_cases(my)[0]["defect"] == 1, "stdout mismatch")
    first = (um.REPO / "userland" / "expected" / "sort-plain").read_bytes()
    second = first.replace(b"status 0", b"status 1")
    mr = matrix(work, "defect-repeat", only=["sort-plain"], answers={"sort-plain": lambda k: first if k == 1 else second})
    counts, _ = run_cases(mr)
    ok(counts["defect"] == 1 and (mr.pins / "sort-plain.repeat").read_bytes() == second
       and "repeat differs" in (mr.pins / "DEFECTS").read_text(), "repeat mismatch")
    new = (um.REPO / "userland" / "expected" / "ed-new").read_bytes()
    md4 = matrix(work, "defect-d04-ed", only=["ed-new"], answers={"ed-new": with_files(new, {"ed.AbC123": b""})})
    ok(run_cases(md4)[0]["defect"] == 1 and "candidate disposition D-04: ed's scratch file"
       in (md4.pins / "DEFECTS").read_text(), "ed scratch D-04 marker")
    fexec = (um.REPO / "userland" / "expected" / "find-exec").read_bytes()
    other = fexec.replace(b"Function not implemented", b"Operation not permitted")
    ok(other != fexec, "find-exec pin has no ENOSYS text")
    mf = matrix(work, "defect-d04-find", only=["find-exec"], answers={"find-exec": other})
    ok(run_cases(mf)[0]["defect"] == 1 and "candidate disposition D-04: find's -exec/-ok"
       in (mf.pins / "DEFECTS").read_text(), "find -exec D-04 marker")
    print("USERLAND SELFTEST DEFECT OK :: files section, stdout and repeat mismatches pinned under <pins>/<ID> with "
          "DEFECTS; D-04 candidates marked (ed scratch, find -exec); summary DEFECTS, status 1", flush=True)

    # 5. BINARY
    stream = em.stream([(f"{um.TEMPLATE}/{n}", d) for n, d in um.FIXTURES.items()])
    ok(stream[:8] == b"ABSDFIX1", "stream magic")
    i, decoded = 8, {}
    while True:
        (length,) = struct.unpack_from("<H", stream, i); i += 2
        if not length:
            break
        path = stream[i:i + length].decode(); i += length
        (size,) = struct.unpack_from("<Q", stream, i); i += 8
        digest, data = stream[i:i + 32], stream[i + 32:i + 32 + size]; i += 32 + size
        ok(hashlib.sha256(data).digest() == digest, f"digest of {path}")
        decoded[path[len(um.TEMPLATE) + 1:]] = data
    ok(i == len(stream) and decoded == um.FIXTURES and decoded["bin.dat"] == bytes(range(40)), "importer stream")
    mc = matrix(work, "binary-corrupt", only=["od-x1"], corrupt=True)
    quiet(mc.make_template)
    ok(fails(mc.run_cases), "a flipped byte of bin.dat passed the fresh-directory check")
    allbytes = with_files((um.REPO / "userland" / "expected" / "od-x1").read_bytes(), {"bin.dat": bytes(range(256))})
    ok(um.parse_pin(allbytes)[3] == {"bin.dat": bytes(range(256))} and with_files(allbytes, {"bin.dat": bytes(range(256))})
       == allbytes, "256-byte files section round trip")
    mo = matrix(work, "binary-od", only=["od-x1", "od-default", "od-skip"])
    ok(run_cases(mo)[0] == {"agree": 3, "diverge": 0, "defect": 0}, "od over bin.dat")
    print("USERLAND SELFTEST BINARY OK :: FIXTURES through the importer stream byte-exact; a flipped bin.dat byte "
          "fails the fresh directory; 256 byte values round-trip in a files section", flush=True)

    # 6. STATUS LINE
    ms = matrix(work, "status-line", only=["grep-missing"], no_status_line=True)
    quiet(ms.make_template)
    ok(fails(ms.run_cases), "a non-zero status without absd-sh's line passed")
    print("USERLAND SELFTEST STATUS LINE OK :: absd-sh's status line is required for a non-zero status", flush=True)

    # 8. DEMO: the scripted rehearsal on the fake guest.
    mdemo = matrix(work, "demo")
    _, text = quiet(mdemo.demo)
    ok("USERLAND DEMO OK\n" in text and f"{um.HOME}/hello.c" not in mdemo.t.files, text[-600:])
    print("USERLAND SELFTEST DEMO OK :: ed writes hello.c, od/cmp/grep/find/rm, man sbase licence, /bin names",
          flush=True)

    # 7. GRAMMAR
    ok(um.od_bytes(b"0000000 69 6e 74\n0000003\n") == b"int", "od_bytes")
    line, status = um.summary(99, {"agree": 94, "diverge": 5, "defect": 0}, "not_run", [])
    ok(line == "ABSD USERLAND GUEST OK cases=99 agree=94 diverge=5 defects=0 demo=not_run notrun=none"
       and OK_LINE.fullmatch(line) and status == 0, line)
    print("USERLAND SELFTEST GRAMMAR OK", flush=True)
    print(f"USERLAND SELFTEST OK checks={CHECKS}", flush=True)


if __name__ == "__main__":
    main()
