#!/usr/bin/env python3
"""The operator image, built and booted the way afterboot(8) tells an
operator to (scripts/build-operator-image.sh, scripts/boot-operator.sh),
driven with the host's stock /usr/bin/ssh, ssh-keyscan, and ssh-keygen.

The image is built with /etc files that differ from every default
(address 10.0.2.20, port 2200, three connections, a 20 s login grace, a
45 s idle timeout), so each setting the boot shows can only have come
from /etc.

Markers (each printed only when every check behind it held):

  OPERATOR IMAGE OK            the built image holds exactly the command
                               set, the manual, /etc, and the keys (host
                               reader); it boots by the documented script,
                               serves, and powers off through ACPI S5 on
                               `shutdown` (script status 0)
  HOST KEY FINGERPRINT OK      the console shows the host key's
                               fingerprint in plain text, in the form
                               `ssh-keygen -l` prints; it equals what
                               ssh-keyscan | ssh-keygen -lf - computes from
                               the live server and what the host computes
                               from the seed on the image; /var/log/sshd
                               has the same line; the public key line
                               trusted as is lets strict checking connect
  ETC CONFIG OK                address, port, connection limit, login
                               grace, and idle timeout from /etc take
                               effect, and the boot says which files it read
  ETC CONFIG MALFORMED REFUSED OK
                               a malformed /etc/sshd.conf or
                               /etc/network.conf refuses remote service:
                               SSH UNAVAILABLE names the file, line, and
                               reason; nothing listens on SSH; the local
                               console remains available (LOCAL READY);
                               failed-image reconfiguration refuses;
                               correction serves a separate clean copy
  LOGS OK                      /var/log/sshd and /var/log/fsd hold stamped
                               lines of this boot, readable and not
                               writable from sessions, `tail` works, they
                               survive a reboot, and the size bound
                               rotates sshd's log to sshd.0
  FILE TRANSFER OK             `ssh host 'cat > FILE' < local` and
                               `ssh host cat FILE > local` move binary files
                               (every byte value, 0 B to 1 MiB) byte for
                               byte, `>>` appends, the device holds them
                               after shutdown, and writes outside the
                               session's writable mounts are refused
  DATE UPTIME OK               `date` is the RTC's UTC time inside the host's
                               window, `uptime` counts this boot and names
                               its identity, which changes on reboot; `ls -l`
                               shows only recorded fields
"""

import argparse
import base64
import calendar
import hashlib
import importlib.util
import os
import pathlib
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
import operator_image as oi  # noqa: E402
import release_record  # noqa: E402
import served_kernel  # noqa: E402


def accounted():
    """Whether the operator image this run builds carries the accounted FSD
    profile, as served_kernel's policy selects it for OPERATOR_OPTIONS (the
    default since the owner's 2026-11-29 GO; ABSD_FSD_ACCOUNTED=0 keeps legacy).
    Accounted sessions have no FSD slot or spares: sshd logs fs_mode=accounted,
    ends a session with the kernel end intent (sent=0, read=-1) and the file
    server logs no slot bindings."""
    return served_kernel.fsd_accounted(oi.OPERATOR_OPTIONS, os.environ.get(served_kernel.FSD_PROFILE_VARIABLE, "")) == "1"
import absd_inputs  # noqa: E402
import config_generation as cg  # noqa: E402
import ssh_absd  # noqa: E402
from e1000_rx import wait_rx_setup, RxSetupFailed

spec = importlib.util.spec_from_file_location("ssh_matrix", here / "ssh-matrix.py")
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)

KEYSCAN = "/usr/bin/ssh-keyscan"
KEYGEN = "/usr/bin/ssh-keygen"
SITE_SSHD = b"port 2200\nmax-connections 3\nlogin-grace-time 20\nidle-timeout 45\nmax-auth-tries 4\n"
SITE_NETWORK = b"address 10.0.2.20\nnetmask 255.255.255.0\ngateway 10.0.2.2\n"
# The test helpers operator_image.py names: built beside the commands, never installed.
TEST_HELPERS = ("sshtest", "fsd-probe", "sh-probe", "exec-probe")
# Reserve 27 seconds before SITE_SSHD's 45-second idle expiry after the
# start observation and three-second held-upload interval. This is an
# apparatus acquisition budget; a slow start is refused, never inferred.
UPLOAD_START_TIMEOUT = 15
LOG_LINE = re.compile(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ (sshd|fsd): [ -~\t]*\n")
# ls /var/log: the logs, the network sample, the recovery projection and the
# journal's read-only carve-outs (filesystem(7), logs(1)).
VAR_LOG = [b"fsd", b"fsd-recovery", b"journal-health", b"journal/", b"network-recovery", b"network-status", b"sshd"]

# -- sshd's records from its journal (logs(1)) ---------------------------
# With the local console on, init frames sshd's output on the serial only
# until startup ends (Boot.worker() then stops); everything after it is read
# from `logs --volatile -u sshd --export`: the kernel/service ring init
# captures into, which the persistent collector's per-source rate limit
# (`[suppressed=N]`, fsd/src/journal.rs) does not thin. A record is a chunk
# of one stream, not a line.
from sshd_journal import J1_RECORD, sshd_lines
JOURNAL_NOTICE = re.compile(r"logs: (volatile independent kernel/service ring; bounded retention; persistent sink "
                            r"not consulted|volatile gap lost=\d+ producer_dropped=\d+|retained sequence gap "
                            r"\d+\.\.\d+ \(.*\))")
# Group 4 is the legacy fs_slot; an accounted child (fs_mode=accounted) has none.
# spawn_right must be the kernel's own may_spawn (#288): every operator boot is
# served, so sshd reads it through its diagnostics grant (spawn_source=kernel).
CHILD = re.compile(r"SSH SESSION CHILD pid=(\d+) spawn_right=(true|false) argv0=(\S+) (?:fs_slot=(\d+)|fs_mode=accounted) "
                   r"spares=\[([0-9, ]*)\] spawn_source=kernel control=(true|false)")
GLOBAL_REFUSED = re.compile(r"SSH GLOBAL REFUSED source=Some\(\(10\.0\.2\.2, \d+\)\) limit=3 slots=\d+ pool=\d+")
# #234: an ordinary login over capacity is refused after authentication (sshd can tell an admin key only
# then; ssh/src/conn.rs "capacity refusal class=..."), so the global cap shows either form.
CAPACITY_REFUSED = re.compile(r"sshd: conn (\d+): capacity refusal class=Ordinary")
# What the client of a post-auth capacity refusal sees (ssh/src/conn.rs: refuse_start(.., 126)).
# The limit is the one SITE_SSHD configures (max-connections), substituted, not matched loosely.
SITE_LIMIT = int(re.search(rb"^max-connections (\d+)$", SITE_SSHD, re.M).group(1))
CAPACITY_TEXT = (f"sshd: ordinary session capacity is full ({SITE_LIMIT}); end a session, or use a management key "
                 f"for recovery\n").encode()


def cap_client_ok(rc, out, err, form):
    """The over-limit client's side, per refusal form: pre-auth `SSH GLOBAL REFUSED` drops the
    transport (rc 255); #234's post-auth refusal answers the session with its text on stderr and
    exit status 126. Either way no command output; a mismatched form fails."""
    if out != b"":
        return False
    if form == "pre":
        return rc == 255
    if form == "post":
        return rc == 126 and err == CAPACITY_TEXT
    return False



def window(lines, after, stream=None):
    return [text for seq, kind, text in lines if seq > after and (stream is None or kind == stream)]


def session_child(lines, after, command, accounted=False):
    """The SESSION CHILD record of the one session after `after` that ran
    `command`, allowing one PID-matched application-network audit, or None.
    An accounted (resumable, #234) start settles between its child record and
    its exec record (`SSH SESSION START SETTLED id=N outcome=ready`): that one
    record is stepped over, and only in an accounted run."""
    out = window(lines, after, "stdout")
    execs = [i for i, text in enumerate(out) if re.fullmatch(rf'sshd: conn \d+: exec "{re.escape(command)}"', text)]
    if len(execs) != 1 or execs[0] == 0:
        return None
    at = execs[0] - 1
    if accounted and re.fullmatch(r"SSH SESSION START SETTLED id=\d+ outcome=ready", out[at]):
        at -= 1
        if at < 0:
            return None
    lease = re.fullmatch(r"APPNET LEASE v=1 lease=\d+ pid=(\d+) request_sha256=[0-9a-f]{64}", out[at])
    if lease is not None:
        at -= 1
        if at < 0:
            return None
    child = CHILD.fullmatch(out[at])
    # The child line must have the shape of the profile this run selected.
    if child is not None and (child.group(4) is None) != accounted:
        return None
    if child is None or (lease is not None and lease.group(1) != child.group(1)):
        return None
    return child


def run_at(lines, run):
    """Index of the last occurrence of `run` as a contiguous run in `lines`, else None."""
    starts = [i for i in range(len(lines) - len(run) + 1) if lines[i:i + len(run)] == run]
    return starts[-1] if starts else None


def rotated_tail_ok(rotated_lines, run, successor=(), accounted=False):
    """tail read a file that then rotated to sshd.0: its run is in sshd.0 and, up to
    the tail connection's own `conn N: end:` line, is followed only by records that
    carry that connection's identity, so it was the end of the log when read.
    `successor` is the file that replaced it (the snapshot of the new sshd, read
    before sshd.0): the bound can fall inside the tail connection's own records, so
    the log after the run continues from the last line of sshd.0 into the first of
    the new file. Every record up to the end line is judged the same in either file.
    Tied records: the tail's own `conn N:` exec, child-exited and end lines (teardown only), `SSH SESSION END pid=P` (P is the pid of the
    SESSION CHILD in the run) and `SSH FS RELEASE slot=S` (S is that child's
    fs_slot, held exclusively until released). SESSION RECLAIMED and SERVED CAPACITY
    carry no connection id (ssh/src/absd.rs), so before the end line they decline;
    after it they follow the tail's own teardown and are not examined. The log is
    projected behind sshd, so the run can end before its own SESSION CHILD is in
    the file: the child is then the one `argv0=/bin/tail` record after the run,
    reached through that connection's from, user and authenticated records only
    and directly followed by its tail exec. A SESSION CHILD inside the run must
    likewise be `argv0=/bin/tail` and directly followed by that connection's tail
    exec (another session's child and exec are not the tail's). No SESSION CHILD,
    a missing end line, or any other record before it, declines (an older sshd.0 end)."""
    at = run_at(rotated_lines, run)
    if at is None:
        return False
    text = b"".join(run)
    conns = re.findall(rb" sshd: conn (\d+): ", text)
    if not conns:
        return False
    # The child line has the shape of the run's profile: no slot when accounted.
    shape = rb"fs_mode=accounted()" if accounted else rb"fs_slot=(\d+)"
    child = re.findall(rb" sshd: SSH SESSION CHILD pid=(\d+) .* " + shape + rb" ", text)
    rest = rotated_lines[at + len(run):] + list(successor)
    later = re.compile(rb"\S+ sshd: SSH SESSION CHILD pid=(\d+) .* argv0=/bin/tail " + shape + rb" ")
    tail_exec = re.compile(rb"\S+ sshd: conn " + conns[-1] + rb': exec "tail -n 2 /var/log/sshd"')
    if child:
        # The child in the run must be the tail's, directly followed (in the run
        # or after it) by that connection's tail exec, as in the childless branch.
        at_child = max(i for i, line in enumerate(run) if b" sshd: SSH SESSION CHILD " in line)
        follow = list(run[at_child + 1:]) + rest
        if not later.match(run[at_child]) or not follow or not tail_exec.match(follow[0]):
            return False
    else:
        before = re.compile(rb"\S+ sshd: conn " + conns[-1] + rb": (from |user |authenticated )")
        skip = 0
        while skip < len(rest) and before.match(rest[skip]):
            skip += 1
        found = later.match(rest[skip]) if skip < len(rest) else None
        if found is None or skip + 1 >= len(rest) or not tail_exec.match(rest[skip + 1]):
            return False
        child, rest = [found.groups()], rest[skip + 1:]
    pid, slot = child[-1]
    own = re.compile(rb"\S+ sshd: conn " + conns[-1] + rb': (exec "tail -n 2 /var/log/sshd"|session child exited: |end: )')
    end = re.compile(rb"\S+ sshd: conn " + conns[-1] + rb": end: ")
    tied = [own, re.compile(rb"\S+ sshd: SSH SESSION END pid=" + pid + rb" ")]
    if slot:  # legacy: the child's slot is released; an accounted child holds none
        tied.append(re.compile(rb"\S+ sshd: SSH FS RELEASE slot=" + slot + rb" "))
    for line in rest:
        if not any(t.match(line) for t in tied):
            return False
        if end.match(line):
            return True
    return False


def cap_judge(lines, after, *, before_refusal, after_refusal):
    """Require the same three clients alive on both sides of the refusal.

    Journal sequence orders capture from separate stdout/stderr pipes.
    Use the client echoes for chronology and the journal for identities,
    the refusal form, held-session teardown and absence of a restart.
    """
    window_lines = [(kind, text) for seq, kind, text in lines if seq > after]
    texts = [text for _, text in window_lines]
    cats = [(i, m.group(1)) for i, text in enumerate(texts)
            if (m := re.fullmatch(r'sshd: conn (\d+): exec "/bin/cat"', text))]
    held = {conn for _, conn in cats}
    pre = [i for i, text in enumerate(texts) if text.startswith("SSH GLOBAL REFUSED")]
    post = [(i, m.group(1)) for i, text in enumerate(texts)
            if (m := CAPACITY_REFUSED.fullmatch(text)) and m.group(1) not in held]
    # A held session refused at capacity is a failure in itself, whatever else was refused.
    held_refused = [text for text in texts if (m := CAPACITY_REFUSED.fullmatch(text)) and m.group(1) in held]
    refused = pre + [i for i, _ in post]
    ran = [text for _, conn in post for text in texts if re.fullmatch(rf'sshd: conn {conn}: exec ".*"', text)]
    restarted = [text for kind, text in window_lines if kind == "lifecycle" or text.startswith("SSH LISTENING")]
    ends = [i for i, text in enumerate(texts) for _, conn in cats
            if re.match(rf"sshd: conn {conn}: (session child exited|end): ", text)]
    shape = all(GLOBAL_REFUSED.fullmatch(texts[i]) is not None for i in pre)
    client_order = len(before_refusal) == len(after_refusal) == 3 and all(before_refusal) and all(after_refusal)
    # Within one pipe the capture preserves byte order, even where a
    # chunk supplies multiple complete lines with the same sequence.
    last_cat = {window_lines[i][0]: i for i, _ in cats}
    ordered = all(last_cat.get(window_lines[i][0], -1) < i for i in ends)
    ordered_refusal = (
        len(refused) == 1
        and last_cat.get(window_lines[refused[0]][0], -1) < refused[0]
        and all(window_lines[i][0] != window_lines[refused[0]][0] or refused[0] < i for i in ends)
    )
    ok = (client_order and len(cats) == len(held) == 3 and shape and not ran and not restarted
          and not held_refused and bool(ends) and ordered and ordered_refusal)
    form = "pre" if pre and not post else "post" if post and not pre else "none"
    return ok, (f"form={form} cats={cats} refused={[texts[i] for i in refused]} held_refused={held_refused} "
                f"ran={ran} restarted={restarted} ends={ends} "
                f"before={before_refusal} after={after_refusal}")


def upload_judge(lines, after, accounted=False):
    """The cut upload ran in a shell with two spares; sshd sent it End, it
    exited by itself, and the slots it held were released."""
    child = session_child(lines, after, "cat > /home/operator/cut", accounted)
    if child is None or child.group(2, 3, 6) != ("true", "/bin/absd-sh", "true") \
            or not re.fullmatch(r"" if accounted else r"\d+, \d+", child.group(5)):
        return False, f"child={child and child.group(0)}"
    pid, slot, spares = child.group(1), child.group(4), re.escape(child.group(5))
    texts = window(lines, after)
    if accounted:
        # Accounted: no slot or spares to release; sshd submits the kernel
        # end intent for the session tree instead of sending End.
        end = [i for i, text in enumerate(texts) if text.startswith(f"SSH SESSION END pid={pid} ")]
        conn = next((re.fullmatch(r'sshd: conn (\d+): exec "cat > /home/operator/cut"', text).group(1)
                     for text in texts if re.fullmatch(r'sshd: conn (\d+): exec "cat > /home/operator/cut"', text)), None)
        if conn is None:
            return False, f"child={child.group(0)} exec record missing"
        idle = f"sshd: conn {conn}: end: idle timeout" in texts
        ok = (not idle and len(end) == 1 and re.fullmatch(rf"SSH SESSION END pid={pid} sent=0 exited=true forced=false "
                                              r"ms=\d+ read=-1", texts[end[0]]) is not None)
        return ok, f"child={child.group(0)} end={[texts[i] for i in end]}"
    end = [i for i, text in enumerate(texts) if text.startswith(f"SSH SESSION END pid={pid} ")]
    released = [i for i, text in enumerate(texts)
                if re.fullmatch(rf"SSH FS RELEASE slot={slot} spares=\[{spares}\] closed=\d+", text)]
    conn = next(re.fullmatch(r'sshd: conn (\d+): exec "cat > /home/operator/cut"', text).group(1)
                for text in texts if re.fullmatch(r'sshd: conn (\d+): exec "cat > /home/operator/cut"', text))
    idle = f"sshd: conn {conn}: end: idle timeout" in texts
    ok = (not idle and len(end) == 1 and re.fullmatch(rf"SSH SESSION END pid={pid} sent=1 exited=true forced=false "
                                          r"ms=\d+ read=-?\d+", texts[end[0]]) is not None
          and any(i > end[0] for i in released))
    return ok, f"child={child.group(0)} end={[texts[i] for i in end]} released={released}"


def pipeline_judge(lines, after, accounted=False):
    """The pipeline after it started its shell with both spares."""
    child = session_child(lines, after, "ls / | wc -l", accounted)
    ok = (child is not None and child.group(2, 3, 6) == ("true", "/bin/absd-sh", "true")
          and re.fullmatch(r"" if accounted else r"\d+, \d+", child.group(5)) is not None)
    return ok, f"child={child and child.group(0)}"


def echo(p, token, timeout=30):
    """Whether `token` written to a held `/bin/cat` session comes back
    whole: the session is live (and its idle clock restarts)."""
    try:
        p.stdin.write(token)
        p.stdin.flush()
    except (OSError, ValueError):
        return False
    got, deadline, fd = b"", time.monotonic() + timeout, p.stdout.fileno()
    while len(got) < len(token):
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            break
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        got += chunk
    return got == token


def boot_view(tree):
    """config_generation.boot_view, or {} for a selection it refuses."""
    try:
        return cg.boot_view(tree)
    except cg.Refused:
        return {}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def reconfigure_expectation(prior, manifest, name, content):
    """What `--reconfigure` of /etc/NAME must leave (operator_image.py, the
    managed configuration of config_generation.py): the selector naming a
    new generation `next` as good with the old one as previous, the files
    of that generation (NAME's new content, the rest as the old good
    generation's), and MANIFEST's delta: those lines and the selector's
    added, and the old selector line removed if MANIFEST had one (a built
    image's MANIFEST has none: its first boot creates the first generation
    and selector).

    The generation has the four required files, and an optional component
    (net-access.conf) exactly when the old good generation has its own file
    for it or NAME is that component: a stored policy rides along with any
    change, and the image's own /etc/net-access.conf of an installation
    older than the component is never taken into a generation by an
    unrelated change (config(8); config_generation.offline_plan)."""
    state = cg.current(prior)
    if state is None or not state.good or state.pending:
        raise ValueError(f"no settled configuration generation: {state}")
    view = cg.boot_view(prior)
    files = {}
    for i, path in enumerate(cg.PATHS):
        if path == f"/etc/{name}":
            files[cg.generation_path(state.next, i)] = content
        elif i < cg.REQUIRED:
            files[cg.generation_path(state.next, i)] = view[path]
        elif cg.generation_path(state.good, i) in prior:
            files[cg.generation_path(state.next, i)] = prior[cg.generation_path(state.good, i)]
    selector = cg.State(state.revision + 2, state.next, state.good, 0, state.next + 1).encode()
    added = {f"file {sha(data)} {path}" for path, data in files.items()} | {f"file {sha(selector)} {cg.SELECTOR}"}
    removed = {line for line in manifest.splitlines() if line.startswith("file ") and line.endswith(" " + cg.SELECTOR)}
    return selector, files, added, removed


def reconfigure_lines(prior, name):
    """How many MANIFEST lines `--reconfigure` of /etc/NAME adds, counted
    from the image alone and not from reconfigure_expectation's own answer:
    the selector, the four required files, and each optional component the
    old good generation holds or NAME replaces."""
    state = cg.current(prior)
    optional = sum(1 for i in range(cg.REQUIRED, len(cg.PATHS))
                   if cg.generation_path(state.good, i) in prior or cg.PATHS[i] == f"/etc/{name}")
    return 1 + cg.REQUIRED + optional


def reconfigured(prior, found, name, content, selector, staged):
    """The image after it: boot reads the new content, the raw /etc file
    is the base's, the selector and the generation are as expected."""
    return (boot_view(found).get(f"/etc/{name}") == content and found.get(f"/etc/{name}") == prior.get(f"/etc/{name}")
            and found.get(cg.SELECTOR) == selector and all(found.get(path) == data for path, data in staged.items()))


def manifest_delta(before, listed, added, removed):
    """MANIFEST after it: exactly the expected lines added and removed."""
    old, new = set(before.splitlines()), set(listed.splitlines())
    return (len(removed) <= 1 and len(listed.splitlines()) == len(before.splitlines()) + len(added) - len(removed)
            and new - old == added and old - new == removed)


def command_set():
    """/bin as the catalog declares it: NATIVE, absd-sh, the installed
    aliases (oi.ALIASES, copies of their targets) and PORTS."""
    return sorted(set(oi.command_names(os.environ.get("ABSD_HTTPS_DOCUMENT", "0") == "1")) - set(oi.SHELL_BUILTINS))


def copy_fixture(source, destination):
    """Copy a halted fixture with private image modes from its first byte."""
    destination.mkdir(mode=0o700)
    for name in (oi.ISO, oi.IMAGE, "MANIFEST"):
        if name == oi.IMAGE:
            fd = os.open(destination / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as output, (source / name).open("rb") as image:
                shutil.copyfileobj(image, output)
        else:
            shutil.copyfile(source / name, destination / name)


class Boot:
    """One run of scripts/boot-operator.sh in the background."""

    def __init__(self, out, port):
        self.out = pathlib.Path(out)
        self.port = port
        self.console = self.out / "console.log"
        if self.console.exists():
            self.console.unlink()
        self.proc = subprocess.Popen([str(here / "boot-operator.sh"), str(self.out), str(port)],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)

    def text(self):
        try:
            return self.console.read_bytes().decode(errors="replace")
        except FileNotFoundError:
            return ""

    def worker(self):
        """sshd's stream of every boot in this run (a reboot starts the
        framed offsets again at zero)."""
        if not self.console.exists():
            return ""
        return "\n".join(ssh_absd.captured(part) for part in self.console.read_bytes().split(b"ABSD KERNEL BOOT\n"))

    def await_text(self, pattern, count=1, timeout=300):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            found = re.findall(pattern, self.text())
            if len(found) >= count:
                return found
            if self.proc.poll() is not None:
                return re.findall(pattern, self.text()) or None
            time.sleep(0.5)
        return None

    def await_listening(self, count=1, timeout=300):
        # A console redraw cannot attest an earlier boot. Require the
        # previous listener to have been observed before requesting reboot.
        if count < 1 or count > getattr(self, "_listening", 0) + 1:
            return False
        deadline = time.monotonic() + timeout
        row = r"(?m)^SSH LISTENING port=\d+ authorized_keys=\d+ preauth_per_source=\d+\r?\n"
        while time.monotonic() < deadline:
            text = self.text()
            boots = text.count("ABSD KERNEL BOOT\n")
            if boots > count:
                return False
            part = text.rpartition("ABSD KERNEL BOOT\n")[2]
            framed = re.search(row, ssh_absd.captured(part.encode()))
            # DHCP may publish only a console notice after startup handoff.
            if boots == count and (framed or re.search(row, part)):
                try:
                    wait_rx_setup(self.text, lambda: self.proc.poll() is None, deadline)
                except RxSetupFailed as error:
                    print(f"OPERATOR RECEIVE SETUP FAILED reason={error}", file=sys.stderr)
                    return False
                if not framed:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not self.ssh_banner(min(10, remaining)):
                        return False
                if (self.proc.poll() is not None or time.monotonic() >= deadline
                        or self.text().count("ABSD KERNEL BOOT\n") != count):
                    return False
                self._listening = count
                return True
            if self.proc.poll() is not None:
                return False
            time.sleep(0.5)
        return False

    def await_local(self, refusal, timeout=300):
        """sshd's refusal line, then its local-only service: LOCAL READY
        (enrolled, as every fresh build is) and the console's login view."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.proc.poll() is None:
            if (refusal in self.worker() and re.search(r"(?m)^LOCAL READY boot=[0-9a-f]{32} enrolled=1$", self.worker())
                    and "operator token: " in self.text().rpartition("\r\nConsole 1. Press Ctrl-] then ? for console options.")[2]):
                return True
            time.sleep(0.5)
        return False

    def ssh_banner(self, timeout=10):
        """The SSH identification a connection to the forwarded port reads,
        or None: the forward accepts, but no guest listener answers."""
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as conn:
                conn.settimeout(timeout)
                data = conn.recv(256)
        except OSError:
            return None
        return data if data.startswith(b"SSH-") else None

    def power_cut(self, timeout=60):
        """SIGKILL the exact QEMU of this boot (the launcher's descendant),
        then let the launcher classify the end; its status."""
        qemu = None
        for pid in ssh_absd.descendants(self.proc.pid):
            try:
                if "qemu" in pathlib.Path(f"/proc/{pid}/comm").read_text():
                    qemu = pid
                    break
            except OSError:
                continue
        if qemu is None:
            return self.proc.poll()
        os.kill(qemu, signal.SIGKILL)
        status, _ = self.status(timeout)
        return status

    def status(self, timeout):
        try:
            out, _ = self.proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None, b""
        return self.proc.returncode, out

    def kill(self):
        if self.proc.poll() is None:
            for pid in reversed([self.proc.pid, *ssh_absd.descendants(self.proc.pid)]):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            self.proc.wait()


class OperatorMatrix(sm.Matrix):
    def __init__(self, args, work):
        # The profile this run's operator image carries (host fixtures that
        # bypass __init__ model the legacy logs).
        self.fsd_accounted = accounted()
        self.work = work
        self.kernel = pathlib.Path(args.kernel).resolve()
        self.qemu = args.qemu
        self.op = sm.keygen(work / "id_operator")
        self.passed = []
        self.checks = 0
        self.port = ssh_absd.free_port()
        self.client = sm.Client(work, self.port)
        self.out = work / "operator"
        self.boot = None

    def ssh(self, command=None, **kw):
        return self.client.run(self.op, command, **kw)

    def sshd_journal(self, timeout=120):
        """(lines, last sequence) of sshd's records in this boot's journal,
        read in a session of its own; None and why if unreadable."""
        rc, out, err = self.ssh("logs --volatile -u sshd --export", timeout=timeout)
        # Apparatus receipt: retain this existing SSH observation before parsing.
        # Each directory is exclusive; retries and new Matrix objects cannot
        # overwrite an earlier response. Capture failure is not a new verdict.
        try:
            captures = self.work / "sshd-journal-observations"
            captures.mkdir(mode=0o700, exist_ok=True)
            observation = pathlib.Path(tempfile.mkdtemp(prefix="observation-", dir=captures))
            with (observation / "stdout.bin").open("xb") as saved:
                saved.write(out)
            with (observation / "stderr.bin").open("xb") as saved:
                saved.write(err)
            with (observation / "result.txt").open("x") as saved:
                saved.write(f"schema_version=1\nobserved_time_ns={time.time_ns()}\n"
                            f"command=logs --volatile -u sshd --export\ntimeout_seconds={timeout}\n"
                            f"rc={rc}\nstdout_bytes={len(out)}\nstderr_bytes={len(err)}\n")
        except OSError as error:
            print(f"OPERATOR JOURNAL CAPTURE FAILED: {error}", file=sys.stderr)
        # The route notice and gap notices (logs(1)) are allowed and shown:
        # a judge that needs a lost record fails on its own. Any other
        # diagnostic refuses.
        notices = err.decode(errors="replace").splitlines()
        if rc != 0 or any(not JOURNAL_NOTICE.fullmatch(n) for n in notices):
            return None, f"logs rc={rc} {err[-400:]!r}"
        notices = [n for n in notices if "gap" in n] + [f"suppressed records: {n}" for n in [out.count(b"[suppressed=")] if n]
        try:
            return sshd_lines(out), f" notices={notices}" if notices else ""
        except ValueError as error:
            return None, str(error)

    def sshd_after(self):
        """The last sequence of sshd's journal now: later records are
        what the next steps cause."""
        journal, why = self.sshd_journal()
        if journal is None:
            raise sm.Failed(f"sshd's journal is unreadable: {why}")
        return journal[1]

    def await_sshd(self, judge, after, timeout=90):
        """Polls sshd's journal (the collector persists with a delay) until
        `judge(lines, after)` holds or the time is up; (verdict, detail)."""
        deadline = time.monotonic() + timeout
        detail = "journal deadline expired before a complete observation"
        while (remaining := deadline - time.monotonic()) > 0:
            query_timeout = min(120, remaining)
            try:
                journal, why = self.sshd_journal(timeout=query_timeout)
            except subprocess.TimeoutExpired:
                detail = f"journal query timed out after {query_timeout:g} seconds"
            else:
                if time.monotonic() >= deadline:
                    return False, "journal reply arrived at or after the deadline"
                ok, detail = judge(journal[0], after) if journal is not None else (False, "")
                detail += why
                if ok:
                    return True, detail
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(1, remaining))
        return False, detail

    def env(self):
        return dict(os.environ, ABSD_KERNEL_RUN=str(self.kernel), ABSD_SKIP_BUILD="1",
                    ABSD_QEMU=self.qemu)

    def build_image(self):
        site = self.work / "site-etc"
        site.mkdir()
        (site / "sshd.conf").write_bytes(SITE_SSHD)
        (site / "network.conf").write_bytes(SITE_NETWORK)
        keys = self.work / "authorized_keys"
        keys.write_bytes((self.work / "id_operator.pub").read_bytes())
        started = time.monotonic()
        p = subprocess.run([str(here / "build-operator-image.sh"), "--authorized-keys", str(keys), "--etc", str(site),
                            str(self.out)], env=self.env(), capture_output=True, text=True)
        self.check("build-operator-image.sh builds the image", p.returncode == 0
                   and "OPERATOR IMAGE BUILT" in p.stdout, f"rc={p.returncode}\n{p.stdout[-1500:]}\n{p.stderr[-1500:]}")
        print(f"  (built in {time.monotonic() - started:.0f} s)")
        tree = oi.tree(self.out / oi.IMAGE)
        # The release layout: /bin and /share live in the release tree,
        # next to its record, and /absd/selected names it.
        release_id = release_record.release_id_from_env()
        root = release_record.tree_root(release_id)
        self.check("the image selects its release and carries the record",
                   tree.get(release_record.SELECTED) == release_record.selected_bytes(release_id)
                   and tree.get(f"{root}/release") == release_record.record_text(release_id).encode()
                   and not any(p.startswith(("/bin/", "/share/")) for p in tree),
                   repr(sorted(p for p in tree if not p.startswith(root + "/"))))
        bins = sorted(p[len(root + "/bin/"):] for p in tree if p.startswith(root + "/bin/"))
        want = command_set()
        helpers = [name for name in TEST_HELPERS if name in bins or name in want]
        self.check("/bin holds exactly the command set, no test helpers", bins == want and not helpers
                   and set(oi.ALIASES) <= set(bins), f"{bins} want {want} helpers {helpers}")
        self.check("each alias is a copy of its target", all(
            tree.get(f"{root}/bin/{alias}") == tree.get(f"{root}/bin/{target}") is not None
            for alias, target in oi.ALIASES.items()), repr(sorted(oi.ALIASES.items())))
        # (The reader lists directories too; a page is a path no other
        # path is below.)
        pages = {p[len(root):]: d for p, d in tree.items() if p.startswith(root + "/share/man/")
                 and not any(q.startswith(p + "/") for q in tree)}
        rendered = dict(ssh_absd.manual(oi.ROOT))
        self.check("/share/man holds exactly the rendered manual", pages == rendered,
                   repr(set(pages) ^ set(rendered)))
        self.check("/etc holds the site's files", tree.get("/etc/sshd.conf") == SITE_SSHD
                   and tree.get("/etc/network.conf") == SITE_NETWORK, repr(sorted(p for p in tree if p.startswith("/etc"))))
        self.check("/ssh holds the operator's keys and no host key yet",
                   tree.get("/ssh/authorized_keys") == keys.read_bytes() and ssh_absd.SEED_PATH not in tree)
        self.check("the image (which will hold the host key) is readable by its owner only",
                   (self.out / oi.IMAGE).stat().st_mode & 0o777 == 0o600, oct((self.out / oi.IMAGE).stat().st_mode))
        manifest = (self.out / "MANIFEST").read_text()
        self.check("MANIFEST names the commits and every file", manifest.startswith("platform ")
                   and f"kernel {oi.identity(self.kernel)}" in manifest
                   and len(re.findall(r"^file [0-9a-f]{64} /", manifest, re.M))
                   == len([p for p in tree if not any(q.startswith(p + "/") for q in tree)]), manifest[:300])

    def start(self, out=None):
        self.boot = Boot(out or self.out, self.port)
        return self.boot

    def serving(self, count=1):
        ok = self.boot.await_listening(count)
        self.check("the boot serves" + (f" (boot {count})" if count > 1 else ""), ok,
                   self.boot.text()[-2000:])

    def shutdown(self):
        rc, out, err = self.ssh("shutdown")
        status, text = self.boot.status(180)
        # The documented build boots `acpi-poweroff` (operator_image.OPERATOR_OPTIONS).
        self.check("`shutdown` powers it off (ACPI S5); boot-operator.sh exits 0", rc == 0 and status == 0
                   and b"the machine powered off (ACPI S5)" in text, f"rc={rc} status={status} {text!r} {err!r}")

    # -- host key --------------------------------------------------------

    def projection_barrier(self, predicates, timeout=120, *, refresh=False):
        from sshd_projection import running_boot, await_sshd_targets
        deadline = time.monotonic() + timeout
        boot = running_boot(self)
        outcome = await_sshd_targets(self, boot, predicates, deadline, refresh=refresh)
        self.check("current sshd targets covered by projection-attempt sync", outcome == "covered", outcome)
        return deadline

    def projection_read(self, command, deadline):
        """One legacy read inside its acquisition budget; late bytes are evidence."""
        import uuid
        remaining = deadline - time.monotonic()
        if remaining < 0.001:
            raise sm.Failed("projection final read timeout: remaining budget below 1 ms")
        receipt = self.work / ("projection-final-" + uuid.uuid4().hex)
        try:
            rc, out, err = self.ssh(command, timeout=remaining)
        except subprocess.TimeoutExpired as error:
            receipt.with_suffix(".stdout").write_bytes(error.output or b"")
            receipt.with_suffix(".stderr").write_bytes(error.stderr or b"")
            receipt.with_suffix(".identity").write_text(f"command={command} timeout=true\n")
            raise sm.Failed("projection final read timeout") from error
        receipt.with_suffix(".stdout").write_bytes(out)
        receipt.with_suffix(".stderr").write_bytes(err)
        receipt.with_suffix(".identity").write_text(f"command={command} rc={rc}\n")
        if time.monotonic() >= deadline:
            raise sm.Failed("projection final read timeout: late reply")
        return rc, out, err

    def host_key(self):
        lines = self.boot.await_text(r"(?m)^sshd: host key (256 SHA256:[A-Za-z0-9+/]{43} \(ED25519\))$")
        self.check("the console shows the fingerprint in plain text", bool(lines), self.boot.text()[-1500:])
        publics = re.findall(r"(?m)^sshd: host key (ssh-ed25519 [A-Za-z0-9+/=]+)$", self.boot.text())
        self.check("and the public key line", len(publics) == 1, repr(publics))
        fingerprint = lines[0].split()[1]
        scan = subprocess.run([KEYSCAN, "-p", str(self.port), "-t", "ed25519", "127.0.0.1"], capture_output=True,
                              timeout=60)
        listed = subprocess.run([KEYGEN, "-lf", "-"], input=scan.stdout, capture_output=True, timeout=60).stdout.decode()
        self.check("ssh-keyscan | ssh-keygen -lf - shows the same fingerprint",
                   re.fullmatch(rf"256 {re.escape(fingerprint)} \[127\.0\.0\.1\]:{self.port} \(ED25519\)\n", listed)
                   is not None, f"{listed!r} console {fingerprint}")
        seed = oi.tree(self.out / oi.IMAGE).get(ssh_absd.SEED_PATH)
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        blob = base64.b64decode(public.split()[1])
        mine = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        self.check("the host's own ed25519 over the image's seed gives it too", mine == fingerprint
                   and public == publics[0], f"{mine} {public}")
        self.client.trust(publics[0])
        deadline = self.projection_barrier([lambda line: line == f"sshd: host key 256 {fingerprint} (ED25519)"])
        rc, out, err = self.projection_read("cat /var/log/sshd", deadline)
        self.check("/var/log/sshd has the fingerprint line", rc == 0
                   and re.search(rf"Z sshd: host key 256 {re.escape(fingerprint)} \(ED25519\)\n".encode(), out)
                   is not None, f"rc={rc} {err!r} {out[-500:]!r}")
        self.mark("HOST KEY FINGERPRINT OK")
        return fingerprint

    # -- /etc ------------------------------------------------------------

    def etc_config(self):
        text = self.boot.text()
        self.check("the boot says the network came from /etc/network.conf",
                   "sshd: network 10.0.2.20/24 gateway 10.0.2.2 (/etc/network.conf)\n" in text, text[-1500:])
        self.check("and the limits from /etc/sshd.conf",
                   "sshd: port 2200, at most 3 connections, login grace 20 s, idle timeout 45 s, "
                   "4 authentication tries (/etc/sshd.conf)\n" in text, text[-1500:])
        # Address and port: QEMU forwards to 10.0.2.20:2200 only.
        rc, out, err = self.ssh("echo configured")
        self.check("a session reaches the address and port /etc names", rc == 0 and out == b"configured\n",
                   f"rc={rc} {err!r}")
        # Login grace: an unauthenticated connection is dropped after 20 s.
        with sm.endpoint_errors(), socket.create_connection(("127.0.0.1", self.port), timeout=90) as s:
            start = time.monotonic()
            banner = s.recv(256)
            s.settimeout(90)
            rest = b""
            while True:
                data = s.recv(4096)
                if not data:
                    break
                rest += data
            waited = time.monotonic() - start
        self.check("an unauthenticated connection is dropped at the login grace (20 s)",
                   banner.startswith(b"SSH-2.0-") and 18 <= waited <= 40, f"after {waited:.1f} s")
        # Authentication tries (4): three refused keys and then the
        # operator's still get in; a fourth refusal ends the connection.
        wrong = [sm.keygen(self.work / f"id_wrong{i}") for i in range(4)]

        def offering(refused):
            extra = [arg for key in wrong[1:refused] for arg in ("-i", str(key))] + ["-i", str(self.op)]
            return self.client.run(wrong[0], "echo in", extra=tuple(extra))
        rc, out, err = offering(3)
        self.check("three refused keys, then the operator's: in (max-auth-tries 4)", rc == 0 and out == b"in\n",
                   f"rc={rc} {err!r}")
        rc, out, err = offering(4)
        self.check("four refused keys end the connection before the operator's is tried", rc == 255 and out == b"",
                   f"rc={rc} {err!r}")
        # Connections: three held, each live (a byte echoed through its
        # `/bin/cat`; a live foreground command is not an idle prompt).
        # Started one at a time: the per-source pre-authentication cap is
        # two, so a third connection opened before the first authenticates
        # is refused rather than queued.
        after = self.sshd_after()
        held = []
        try:
            live = []
            for n in range(3):
                held.append(subprocess.Popen(self.client.base(self.op) + ["/bin/cat"], stdin=subprocess.PIPE,
                                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0))
                live.append(echo(held[-1], b"held %d\n" % n))
            live.append([echo(p, b"all three\n") for p in held])
            self.check("three sessions run at once", all(live[:3]) and all(live[3]), repr(live))
            # The fourth is refused at the global cap, not left waiting for a
            # banner: pre-auth (`SSH GLOBAL REFUSED`, transport dropped) or,
            # since #234, after authentication (its capacity text, status 126).
            # sshd's record is read once one of the three has ended (a
            # session cannot read the journal while the cap holds).
            rc, out, err = self.ssh("echo fourth")
            still = [echo(p, b"still held\n") for p in held]
            held[0].stdin.close()
            held[0].wait(timeout=120)
            refused, detail = self.await_sshd(
                lambda lines, cursor: cap_judge(lines, cursor, before_refusal=live[3], after_refusal=still),
                after,
            )
            form = re.match(r"form=(pre|post|none) ", detail)
            self.check("a fourth connection is refused while three are held (global cap)",
                       refused and form is not None and cap_client_ok(rc, out, err, form.group(1)) and all(still),
                       f"rc={rc} {err!r} held={still} {detail}")
            rc, out, err = self.ssh("echo after")
            self.check("a new connection is served once one of the three ends", rc == 0 and out == b"after\n",
                       f"rc={rc} {err!r}")
        finally:
            for p in held:
                if p.stdin and not p.stdin.closed:
                    p.stdin.close()
                p.wait(timeout=120)
        self.idle_sessions()
        deadline = self.projection_barrier([
            lambda line: re.fullmatch(r"sshd: conn \d+: end: authentication timeout", line) is not None,
            lambda line: re.fullmatch(r"sshd: conn \d+: end: idle timeout", line) is not None,
            lambda line: re.fullmatch(r"sshd: conn \d+: end: 4 authentication failures", line) is not None,
        ])
        rc, log, err = self.projection_read("cat /var/log/sshd", deadline)
        self.check("sshd's log names the ends", rc == 0 and b"authentication timeout" in log and b"idle timeout" in log
                   and b"4 authentication failures" in log,
                   f"rc={rc} err={err!r} {log[-800:]!r}")
        self.mark("ETC CONFIG OK")

    def idle_sessions(self):
        """A live silent command is busy; a ready interactive prompt is idle."""
        foreground = subprocess.Popen(self.client.base(self.op) + ["/bin/cat"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, bufsize=0)
        try:
            self.check("a foreground command is ready before its silent interval",
                       echo(foreground, b"foreground ready\n"))
            survived = False
            try:
                foreground.wait(timeout=60)  # Beyond the configured 45 s idle bound.
            except subprocess.TimeoutExpired:
                survived = True
            self.check("a live silent foreground command survives the idle timeout",
                       survived and echo(foreground, b"foreground still live\n"))
        finally:
            if not foreground.stdin.closed:
                foreground.stdin.close()
            try:
                foreground.wait(timeout=30)
            except subprocess.TimeoutExpired:
                foreground.kill()
                foreground.wait()
            foreground.stdout.close()
            foreground.stderr.close()
        self.check("the silent foreground command ends normally on input EOF",
                   foreground.returncode == 0, f"status={foreground.returncode}")

        # A PTY shell request, with no exec command, is the actual idle case.
        # Observe its prompt first, so connection/authentication time is not
        # counted as the configured shell-input idle interval.
        idle = self.client.terminal(self.op)
        try:
            self.check("the idle interactive session reaches terminal mode", idle.wait_raw())
            self.check("the idle interactive session reaches its primary prompt",
                       idle.expect(ssh_absd.AbsdTarget.pty_prompt))
            start = time.monotonic()
            status = idle.wait(timeout=100)
            waited = time.monotonic() - start
            self.check("an idle interactive prompt ends at the idle timeout (45 s)",
                       status is not None and 43 <= waited <= 100,
                       f"status={status} after {waited:.1f} s")
        finally:
            idle.close()

    def malformed(self):
        """Copies of the image with a malformed file each: sshd refuses
        remote service with the file, line and reason, nothing listens, and
        the local console stays available (sshd.conf(5), network.conf(5)).
        The boot is then cut off; the uncleanly stopped disk refuses host
        updates; correction is demonstrated on a separate clean copy."""
        fix = "; fix the file (network.conf(5), sshd.conf(5), time.conf(5), afterboot(8))"
        cases = [
            ("sshd.conf", b"# typo\nPort 2200\n",
             '/etc/sshd.conf: line 2: unknown keyword "Port" (known: port, max-connections, '
             'login-grace-time, idle-timeout, max-auth-tries)'),
            ("network.conf", b"address 10.0.2.20\nnetmask 255.255.255.0\ngateway 10.0.3.1\n",
             "/etc/network.conf: line 3: gateway 10.0.3.1 is not another host of 10.0.2.20/24"),
        ]
        bad = self.work / "operator-bad"
        for name, content, reason in cases:
            shutil.rmtree(bad, ignore_errors=True)
            copy_fixture(self.out, bad)
            etc = self.work / f"bad-{name}"
            etc.mkdir()
            (etc / name).write_bytes(content)
            # A managed configuration generation (config_generation.py): the
            # raw /etc stays, boot reads the selector's good generation.
            prior = oi.tree(bad / oi.IMAGE)
            before = (bad / "MANIFEST").read_text()
            selector, staged, added, removed = reconfigure_expectation(prior, before, name, content)
            p = subprocess.run([str(here / "build-operator-image.sh"), "--reconfigure", "--etc", str(etc), str(bad)],
                               env=self.env(), capture_output=True, text=True)
            found = oi.tree(bad / oi.IMAGE)
            self.check(f"--reconfigure replaces /etc/{name}", p.returncode == 0
                       and reconfigured(prior, found, name, content, selector, staged),
                       f"selector {found.get(cg.SELECTOR)!r} want {selector!r}\n" + p.stdout[-800:] + p.stderr[-800:])
            listed = (bad / "MANIFEST").read_text()
            self.check("and MANIFEST then names the new file's digest, the rest kept",
                       len(added) == reconfigure_lines(prior, name) and manifest_delta(before, listed, added, removed),
                       f"added {sorted(set(listed.splitlines()) - set(before.splitlines()))} "
                       f"removed {sorted(set(before.splitlines()) - set(listed.splitlines()))}")
            # Preserve the clean malformed fixture before its failed boot.
            # A successful repair of this copy is not recovery of the dirty disk.
            repair = self.work / f"operator-repair-{name}"
            copy_fixture(bad, repair)
            boot = self.start(bad)
            refusal = f"SSH UNAVAILABLE {reason}{fix}; local console remains available\n"
            local = boot.await_local(refusal)
            worker = boot.worker()
            self.check(f"a malformed /etc/{name} refuses remote service with the file, line and reason",
                       refusal in worker.splitlines(keepends=True), f"{worker[-1200:]}")
            self.check("nothing listens on SSH", "SSH LISTENING" not in worker and boot.ssh_banner() is None,
                       f"{worker[-600:]}")
            self.check("the local console remains available and the boot keeps running",
                       local and boot.proc.poll() is None, f"{boot.text()[-1200:]}")
            # An operator without SSH power-cycles the machine: the failed
            # boot ends uncleanly.
            status = boot.power_cut()
            self.check("the cut-off boot ends without a clean end", status not in (0, None), f"status={status}")
            boot.kill()
            good = self.work / f"good-{name}"
            good.mkdir()
            (good / name).write_bytes(SITE_SSHD if name == "sshd.conf" else SITE_NETWORK)
            before_refusal = {f: hashlib.sha256((bad / f).read_bytes()).hexdigest()
                              for f in (oi.IMAGE, "MANIFEST")}
            p = subprocess.run([str(here / "build-operator-image.sh"), "--reconfigure", "--etc", str(good), str(bad)],
                               env=self.env(), capture_output=True, text=True)
            after_refusal = {f: hashlib.sha256((bad / f).read_bytes()).hexdigest()
                             for f in (oi.IMAGE, "MANIFEST")}
            self.check("reconfiguration refuses the failed image without changing image or MANIFEST",
                       p.returncode != 0 and "writable guard: unclean image; offline reconstruction required" in p.stdout + p.stderr
                       and before_refusal == after_refusal, p.stdout[-800:] + p.stderr[-800:])
            p = subprocess.run([str(here / "build-operator-image.sh"), "--reconfigure", "--etc", str(good), str(repair)],
                               env=self.env(), capture_output=True, text=True)
            self.check("correcting the separate clean malformed fixture succeeds", p.returncode == 0,
                       p.stdout[-800:] + p.stderr[-800:])
            self.boot = self.start(repair)
            self.serving()
            rc, out, err = self.ssh("echo recovered")
            self.check("and the image serves again", rc == 0 and out == b"recovered\n", f"rc={rc} {err!r}")
            self.shutdown()
        shutil.rmtree(bad)
        self.mark("ETC CONFIG MALFORMED REFUSED OK")

    # -- logs, transfer, time ----------------------------------------------

    def logs(self, boot_ids):
        rc, out, err = self.ssh("ls /var/log")
        self.check("/var/log lists logs, network sample and recovery projection", rc == 0 and len(out.split()) == len(set(out.split()))
                   and set(VAR_LOG) <= set(out.split()) <= set(VAR_LOG) | {b"sshd.0"}, f"{out!r} {err!r}")
        rc, sample, err = self.ssh("cat /var/log/network-status")
        self.check("the owner network sample is exactly 512 bytes", rc == 0 and len(sample) == 512, f"rc={rc} bytes={len(sample)} {err!r}")
        deadline = self.projection_barrier([lambda line: re.fullmatch(r"sshd: conn \d+: .+", line) is not None], refresh=True)
        for name in ("sshd", "fsd"):
            rc, out, err = (self.projection_read("cat /var/log/sshd", deadline) if name == "sshd"
                            else self.ssh(f"cat /var/log/{name}"))
            lines = out.splitlines(keepends=True)
            self.check(f"every line of /var/log/{name} is stamped", rc == 0 and lines
                       and all(LOG_LINE.fullmatch(line) for line in lines), repr([l for l in lines if not LOG_LINE.fullmatch(l)][:3]))
        fsd_log = self.ssh("cat /var/log/fsd")[1].decode()
        starts = re.findall(r"fsd: started: boot ([0-9a-f]{32}), uptime \d+ ms", fsd_log)
        self.check("fsd's log has each boot's start and identity, in order", starts == boot_ids, f"{starts} {boot_ids}")
        # Accounted: sessions take leases, not slots, so the file server logs no binding.
        bound = "fsd: FSD BIND slot=" in fsd_log
        self.check("and its bindings", (not bound if getattr(self, "fsd_accounted", False) else bound)
                   and "fsd: FSD READY" in fsd_log)
        deadline = self.projection_barrier([lambda line: re.fullmatch(r"sshd: conn \d+: .+", line) is not None], refresh=True)
        rc, out, err = self.projection_read("tail -n 2 /var/log/sshd", deadline)
        # tail seeks back two lines, then reads to EOF. A concurrent append
        # (including its own child record) can legitimately add more lines.
        # Bind the returned run to a later snapshot instead of counting exactly.
        snapshot_rc, snapshot, snapshot_err = self.ssh("cat /var/log/sshd")
        tail_lines = out.splitlines(keepends=True)
        snapshot_lines = snapshot.splitlines(keepends=True)
        contiguous = run_at(snapshot_lines, tail_lines) is not None
        rotated_rc = None
        if not contiguous and snapshot_rc == 0 and tail_lines:
            # The log can pass its 64 KiB bound between tail and the snapshot:
            # the file tail read is then sshd.0 and the snapshot is the new one.
            rotated_rc, rotated, _ = self.ssh("cat /var/log/sshd.0")
            contiguous = rotated_rc == 0 and rotated_tail_ok(rotated.splitlines(keepends=True), tail_lines,
                                                             snapshot_lines, accounted=getattr(self, "fsd_accounted", False))
        fresh = False
        if contiguous and snapshot_rc == 0 and len(tail_lines) == 1 and snapshot_lines[:1] == tail_lines:
            # The log rotated just before tail read it: the new file held one line.
            # That is all of it only if the line is the file's first and nothing but
            # the tail connection's own records follows up to its end line.
            rotated_rc = self.ssh("cat /var/log/sshd.0")[0]
            fresh = rotated_rc == 0 and rotated_tail_ok(tail_lines, tail_lines, snapshot_lines[1:], accounted=getattr(self, "fsd_accounted", False))
        self.check("tail reads the end of sshd's log", rc == 0 and snapshot_rc == 0
                   and bool(out) and out.endswith(b"\n") and (len(tail_lines) >= 2 or fresh)
                   and LOG_LINE.fullmatch(tail_lines[-1]) is not None and contiguous,
                   f"tail={out!r} snapshot_rc={snapshot_rc} snapshot_err={snapshot_err!r} rotated_rc={rotated_rc}")
        for command, what in [("echo forged > /var/log/sshd", "redirect"), ("rm /var/log/fsd", "rm"),
                              ("cp /etc/sshd.conf /var/log/new", "cp")]:
            rc, out, err = self.ssh(command)
            self.check(f"a session cannot write /var/log ({what})", rc != 0 and b"read-only" in (out + err).lower(),
                       f"rc={rc} {out!r} {err!r}")

    def rotation(self):
        """Sessions until sshd's log passes the bound once."""
        rounds = 0
        while rounds < 600:
            rc, out, err = self.ssh("ls /var/log")
            if b"sshd.0" in out:
                break
            rounds += 1
        rc, out, err = self.ssh("ls -l /var/log")
        sizes = {}
        for line in out.decode().splitlines():
            row = re.fullmatch(r"[d-] (?:ro|--) \d+ +(\d+) (?:-|[0-9]{4,12}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}) (\S+)", line)
            self.check("log listing has size and explicit mtime", row is not None, line)
            sizes[row.group(2)] = int(row.group(1))
        self.check("sshd's log rotated to sshd.0 at the 64 KiB bound", rc == 0 and "sshd.0" in sizes
                   and 60_000 < sizes["sshd.0"] <= 65_536 and sizes["sshd"] < 65_536, f"{rounds} rounds {out!r}")
        return rounds

    def disconnect_upload(self, upload, after):
        """Observe the held upload before the configured 45-second idle limit.

        A missing start aborts this scenario; subsequent cleanup cannot turn
        an idle timeout into evidence for a client disconnect.
        """
        running, detail = self.await_sshd(
            lambda lines, after: (session_child(lines, after, "cat > /home/operator/cut", getattr(self, "fsd_accounted", False)) is not None, ""),
            after, timeout=UPLOAD_START_TIMEOUT)
        if not running or upload.poll() is not None:
            raise sm.Failed(f"held upload start unobserved or client exited: {detail}")
        time.sleep(3)
        if upload.poll() is not None:
            raise sm.Failed("held upload client exited before disconnect")
        upload.kill()
        upload.wait()

    def transfer(self):
        import random
        rng = random.Random(20260927)
        cases = {"empty": b"", "one": b"\x00", "page": bytes(range(256)) * 16 + b"\r\n\x03\x04\x1a",
                 "odd": bytes(rng.getrandbits(8) for _ in range(65_537)),
                 "mib": bytes(rng.getrandbits(8) for _ in range(1 << 20)) + b"\x00\xff\r\n\x03"}
        for name, data in cases.items():
            start = time.monotonic()
            rc, out, err = self.ssh(f"cat > /home/operator/{name}", stdin=data, timeout=600)
            up = time.monotonic() - start
            self.check(f"upload {name} ({len(data)} B)", rc == 0 and out == b"" and err == b"", f"rc={rc} {err!r}")
            start = time.monotonic()
            rc, out, err = self.ssh(f"cat /home/operator/{name}", timeout=600)
            down = time.monotonic() - start
            self.check(f"download {name} is byte-exact", rc == 0 and out == data, f"rc={rc} {len(out)} {err!r}")
            rc, out, err = self.ssh(f"sha256sum /home/operator/{name}")
            self.check(f"the guest's sha256sum of {name} agrees", out.split()[:1] == [hashlib.sha256(data).hexdigest().encode()])
            if name == "mib":
                print(f"  (1 MiB: up {up:.1f} s, down {down:.1f} s)")
        rc, out, err = self.ssh("cat >> /home/operator/page", stdin=b"tail\n")
        rc2, out2, err2 = self.ssh("cat /home/operator/page")
        self.check("`cat >> FILE` appends", rc == 0 and out2 == cases["page"] + b"tail\n", f"{rc} {err!r}")
        rc, out, err = self.ssh("cat > /bin/intruder", stdin=b"x")
        self.check("an upload into /bin is refused", rc == 1 and b"read-only" in err, f"rc={rc} {err!r}")
        rc, out, err = self.ssh("cat > /ssh/authorized_keys", stdin=b"x")
        self.check("an upload into /ssh is refused", rc == 1 and b"not found" in err, f"rc={rc} {err!r}")
        # A client that disconnects mid-upload: sshd tells the shell (End),
        # the shell ends cat and exits, the slots come back, and the next
        # pipeline gets its spares. What arrived stays, cut short.
        after = self.sshd_after()
        upload = subprocess.Popen(self.client.base(self.op) + ["cat > /home/operator/cut"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            upload.stdin.write(b"\x03\x04" * 20_000)
            upload.stdin.flush()
            self.disconnect_upload(upload, after)
        finally:
            if upload.poll() is None:
                upload.kill()
            try:
                upload.wait(timeout=30)
            finally:
                for stream in (upload.stdin, upload.stdout, upload.stderr):
                    if stream is not None:
                        stream.close()
        ended, upload_detail = self.await_sshd(lambda lines, after: upload_judge(lines, after, getattr(self, "fsd_accounted", False)), after, timeout=60)
        # `ls / | wc -l` prints the six entries of /; the spares are in
        # sshd's record of the shell it starts.
        rc, out, err = self.ssh("ls / | wc -l")
        spares, pipeline_detail = self.await_sshd(lambda lines, after: pipeline_judge(lines, after, getattr(self, "fsd_accounted", False)), after, timeout=60)
        self.check("a disconnect mid-upload ends the shell and frees its slots: the next pipeline has its spares",
                   ended and rc == 0 and out == b"6\n" and spares,
                   f"rc={rc} {out!r} {upload_detail} {pipeline_detail}")
        rc, out, err = self.ssh("cat /home/operator/missing")
        self.check("downloading a missing file fails", rc == 1 and out == b"" and b"not found" in err.lower(),
                   f"rc={rc} {err!r}")
        cases["page"] += b"tail\n"
        return cases

    def time_checks(self, boot_ids):
        before = time.time()
        rc, out, err = self.ssh("date")
        rc2, out2, err2 = self.ssh("date +%s")
        after = time.time()
        m = re.fullmatch(rb"(\w{3}) (\w{3}) ([ \d]\d) (\d\d):(\d\d):(\d\d) UTC (\d{4})\n", out)
        self.check("date prints the UTC time", rc == 0 and m is not None, f"{out!r} {err!r}")
        shown = calendar.timegm(time.strptime(out.decode().strip(), "%a %b %d %H:%M:%S UTC %Y"))
        self.check("inside the host's window (whole seconds)", int(before) - 2 <= shown <= after + 2,
                   f"{shown} not in [{before:.0f}, {after:.0f}]")
        self.check("date +%s is the same clock", rc2 == 0 and int(before) - 2 <= int(out2) <= after + 2, repr(out2))
        rc, out, err = self.ssh("date -s 2000")
        self.check("date sets nothing", rc == 2 and b"usage" in err, repr(err))
        first = self.ssh("uptime")[1]
        second = self.ssh("uptime")[1]
        pattern = rb"up (\d+) days (\d\d):(\d\d):(\d\d), (\d+) ticks since boot, boot ([0-9a-f]{32})\n"
        a, b = re.fullmatch(pattern, first), re.fullmatch(pattern, second)
        self.check("uptime counts this boot and names it", a is not None and b is not None
                   and int(b.group(5)) > int(a.group(5)) and a.group(6).decode() == boot_ids[-1],
                   f"{first!r} {second!r} {boot_ids}")
        rc, out, err = self.ssh("ls -l /home/operator")
        rows = out.decode().splitlines()
        self.check("ls -l shows kind, flag, links, size, mtime and name",
                   rc == 0 and rows and all(re.fullmatch(r"[d-] (ro|--) \d+ +\d+ (?:-|[0-9]{4,12}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}) \S+", r) for r in rows), repr(rows))


    def run(self):
        m = self
        m._group_scope = "operator"
        boot_ids = files = None

        def commands():
            rc, out, err = m.ssh("ls /")
            m.check("a session sees bin etc home share tmp var", rc == 0
                    and sorted(out.split()) == [b"bin/", b"etc/", b"home/", b"share/", b"tmp/", b"var/"], repr(out))
            rc, out, err = m.ssh("ls /bin")
            m.check("and the whole command set", rc == 0 and sorted(out.decode().split()) == command_set(), repr(out))
            rc, out, err = m.ssh("man afterboot")
            m.check("and the manual", rc == 0 and out == (oi.ROOT / "manpages" / "cat8" / "afterboot.0").read_bytes())

        def identity():
            nonlocal boot_ids
            text = m.ssh("cat /var/log/fsd")[1].decode()
            first = re.search(r"fsd: started: boot ([0-9a-f]{32})", text)
            m.check("the initial file-server log names a boot", first is not None, repr(text))
            boot_ids = [first.group(1)]

        def transfer():
            nonlocal files
            files = m.transfer()

        def time_before():
            m.time_checks(boot_ids)

        def reboot():
            nonlocal boot_ids
            # Reboot: the same image comes back; logs and files survive.
            rc, out, err = m.ssh("reboot")
            m.check("reboot is accepted", rc == 0, repr(err))
            m.serving(count=2)
            boot_ids = re.findall(r"fsd: started: boot ([0-9a-f]{32})", m.ssh("cat /var/log/fsd")[1].decode())
            m.check("the reboot is a new boot", len(boot_ids) == 2 and boot_ids[0] != boot_ids[1], repr(boot_ids))

        def time_after():
            m.time_checks(boot_ids)

        def rotation():
            rounds = m.rotation()
            m.mark(f"LOGS OK rotation_sessions={rounds}")
            if all(m.group_outcomes[name]["outcome"] == "PASS" for name in ("time-before", "time-after")):
                m.mark("DATE UPTIME OK")

        def persisted_files():
            tree = oi.tree(m.out / oi.IMAGE)
            m.check("after shutdown the device holds every transferred file",
                    all(tree.get(f"/home/operator/{name}") == data for name, data in files.items()))

        def persisted_logs():
            tree = oi.tree(m.out / oi.IMAGE)
            m.check("and both logs", all(p in tree for p in ("/var/log/sshd", "/var/log/sshd.0", "/var/log/fsd")))
            if m.group_outcomes["persisted-files"]["outcome"] == "PASS":
                m.mark("FILE TRANSFER OK")
            if all(row["outcome"] == "PASS" for row in m.group_outcomes.values()):
                m.mark("OPERATOR IMAGE OK")

        groups = [
            ("image", (), [m.build_image]),
            ("bootstrap", ("image",), [m.start, m.serving, m.host_key]),
            ("commands", ("bootstrap",), [commands]),
            ("boot-identity", ("bootstrap",), [identity]),
            ("configuration", ("bootstrap",), [m.etc_config]),
            ("transfer", ("bootstrap",), [transfer]),
            ("time-before", ("boot-identity",), [time_before]),
            ("reboot", ("bootstrap", "boot-identity"), [reboot]),
            ("logs", ("reboot",), [lambda: m.logs(boot_ids)]),
            ("time-after", ("reboot",), [time_after]),
            ("rotation", ("logs",), [rotation]),
            ("shutdown", ("bootstrap",), [m.shutdown]),
            ("persisted-files", ("transfer", "reboot", "shutdown"), [persisted_files]),
            ("persisted-logs", ("logs", "rotation", "shutdown"), [persisted_logs]),
            ("malformed", ("shutdown",), [m.malformed]),
        ]
        m.require_check_groups_passed(m.run_check_groups(groups))



def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--qemu", default=oi.QEMU)
    args = ap.parse_args()
    work = pathlib.Path(args.work).resolve()
    if absd_inputs.is_kernel_source(args.kernel):
        raise SystemExit("refusing the canonical kernel checkout")
    m = OperatorMatrix(args, work)
    try:
        m.run()
    except sm.Failed as error:
        print(f"OPERATOR MATRIX FAILED: {error}", file=sys.stderr)
        if m.boot:
            print(m.boot.text()[-3000:], file=sys.stderr)
        sys.exit(1)
    finally:
        if m.boot:
            m.boot.kill()
    print(f"OPERATOR MATRIX OK checks={m.checks}")


if __name__ == "__main__":
    main()
