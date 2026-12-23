"""The ABSD target of scripts/ssh-matrix.py.

One filesystem image carries the deployment: /ssh/authorized_keys (the
matrix's throwaway operator key), the platform's /bin commands, the shell
(/bin/absd-sh), the matrix's session helper (/bin/sshtest), /etc/motd, and
the manual: /bin/man and the pages scripts/render-man.sh rendered, as
/share/man/catS/NAME.0 and /share/man/whatis. Those are the paths a
session sees; on the disk `/bin` and `/share` are the release tree
`/releases/<id>/bin` and `/releases/<id>/share`, next to the release record
`/releases/<id>/release` and the selection `/absd/selected`
(docs/RELEASE.md; scripts/release_record.py), with `<id>` from
ABSD_RELEASE_ID, default `dev`: the id the services were compiled with.
The file server refuses to serve a disk without them. The importer writes
it in importer boots and the host reads every file back
(scripts/absd_fs.py), at its physical path, before sshd first runs.

sshd then runs as the durable worker of a `net fsd` durable boot: the
kernel hands it the e1000 NIC, init starts the file server (absd-fsd) with
the only read-write block handle and gives sshd channels to it, and QEMU
forwards 127.0.0.1:<port> to the guest's port 22 (`-netdev user,hostfwd=...`). QEMU runs in the background while the
matrix's client connects; `stop` ends it. Every boot's serial log is kept in
the work directory. The host key is checked against the seed the host reads
from the image with its own filesystem reader and its own ed25519.
"""

import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import signal
import socket
import struct
import subprocess
import time

here = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("exec_matrix", here / "exec-matrix.py")
em = importlib.util.module_from_spec(spec)
spec.loader.exec_module(em)
from served_ram import served_qemu
from e1000_rx import wait_rx_setup, RxSetupFailed
from served_kernel import kernel_make
from served_kernel import FILE_SERVER_SLOTS
import served_kernel
import storage_fence_state
import absd_fs  # noqa: E402
import absd_inputs  # noqa: E402
import release_record  # noqa: E402
import console_join  # noqa: E402

# The wrapper also installs the backpressure witness before its 3 MiB SFTP
# round trip. Keep space for that payload and log growth after import.
IMAGE_BYTES = 24 * 1024 * 1024
DEVICE_SECTORS = IMAGE_BYTES // 512
COMMANDS = ["echo", "pwd", "ls", "cat", "printenv", "uname"]
# Additional filesystem tools and read-only diagnostics, installed when built.
EXTRA_COMMANDS = ["mkdir", "rm", "mv", "net-status", "logs", "ifconfig", "dmesg", "access"]
# The manual's reader; its pages come from manual() below.
MAN_COMMAND = "man"
MAN_ROOT = "/share/man"

# What sessions may not change, as the host reader reports it: the release
# trees (/bin and /share), the selection, /etc, and /ssh.
SYSTEM_PREFIXES = (release_record.RELEASES + "/", "/absd/", "/etc/", "/ssh/")

MOTD = b"Welcome to ABSD over SSH.\n"
SEED_PATH = "/ssh/host_ed25519_seed"


class Failed(Exception):
    pass


def captured(serial):
    data = bytearray()
    for m in re.finditer(rb"EXTERNAL OUTPUT CHUNK offset=([0-9a-f]+) data=([0-9a-f]*)\n", serial):
        if int(m.group(1), 16) != len(data):
            break
        data.extend(bytes.fromhex(m.group(2).decode()))
    return data.decode(errors="replace")


# Records the no-RDRAND control reads, each as a whole serial line.
# The kernel's (kernel src/kernel_record.rs):
KERNEL_SPAWN = re.compile(r"SPAWN OK pid=([0-9]+) parent=([0-9]+) program=(\S+)")
KERNEL_END = re.compile(r"USER (?:EXIT pid=([0-9]+) status=(-?[0-9]+)|KILLED pid=([0-9]+) by=([0-9]+)"
                        r"|FAULT pid=([0-9]+) vector=.*)")
# The kernel's end-of-boot summary (kernel src/suite.rs): `processes` is the
# process table's count once init has ended.
KERNEL_SUMMARY = re.compile(r"DURABLE status=(?:-?[0-9]+|none) frames=[0-9]+ processes=([0-9]+)(?: .*)?")
# Init's frame of the worker's output (kernel user/src/bin/init.rs).
CHUNK = re.compile(r"EXTERNAL OUTPUT CHUNK offset=([0-9a-f]{16}) data=((?:[0-9a-f]{2})*)")
# In the worker's own output: its runtime's pre-main refusal for want of a
# file server (fsd/src/version.rs), and sshd's own entropy refusal
# (ssh/src/absd.rs `fatal`).
RUNTIME_REFUSALS = re.compile(r"(?:FSD PROTOCOL REFUSED reason=(?:no_server status=-[0-9]+|no_answer)\n)*")
SSHD_ENTROPY = re.compile(r"sshd: entropy: \S.*")


def entropy_refusal(serial, status, unchanged):
    """The no-RDRAND control's verdict on a boot's serial log: (ok, reason,
    sshd's output as far as it was read).

    Sources. Raw serial lines come from the kernel, from init, and from
    init's console arbiter forwarding the file server's and logd's own
    output; the worker's (sshd's) bytes reach the serial only inside init's
    hex frames. The one relay of sshd's text onto raw serial is the file
    server's NOTICE, printed only once it serves, after `FSD READY`. So a
    raw line is trusted only in a boot with no FSD READY record, whole or
    fragment, and only in its exact grammar. sshd's own lines are read only
    from its frames, which must be contiguous: a gap hides output. Every
    writer ends its lines, so a log that stops inside one is not judged: its
    tail may hold a frame or an FSD READY. (Source citations: the lane's
    PROVENANCE.md.)

    Accepted when the boot ended with status 7, the files are unchanged,
    and `SSH HOST KEY` and `SSH LISTENING` appear neither in sshd's output
    nor on raw serial, and either
    - the boot identity was refused: one file server, init's child, whose
      kernel end is `USER EXIT status=3`, whose only `FSD FAILED` record
      (console_join) is `FSD FAILED boot identity: -38`, and no FSD READY;
      and sshd never got further: no worker and no output, or one worker,
      init's child, whose one kernel end is `USER EXIT status=104` (its
      runtime's refusal) or `USER KILLED by=1` (init ended it after the file
      server), and whose output is nothing but runtime refusal lines; or
    - sshd refused for want of entropy itself: one worker, init's child,
      whose one kernel end is `USER EXIT status=1`, with a whole line
      `sshd: entropy: ...` in its own output and no `SSH ENTROPY OK`; and
      the kernel's one end-of-boot summary counts no process left. This
      boot served, so sshd could have put a line in the kernel's grammar on
      raw serial through the NOTICE relay; its genuine end makes a forged
      one a second end, and only an sshd still alive at the end has none.
    Which process refuses first, and whether sshd wrote anything before
    it ended, does not decide the verdict.
    """
    end = serial.rfind(b"\n") + 1
    if serial[end:]:
        return False, "the serial log ends inside a line", ""
    complete = serial[:end].decode(errors="replace")
    text = serial.decode(errors="replace")
    lines = complete.split("\n")[:-1]
    data = bytearray()
    for line in lines:
        if line.startswith("EXTERNAL OUTPUT CHUNK "):
            hit = CHUNK.fullmatch(line)
            if hit is None:
                return False, "a malformed output frame", data.decode(errors="replace")
            if int(hit.group(1), 16) != len(data):
                return False, "sshd's output frames are not contiguous", data.decode(errors="replace")
            data.extend(bytes.fromhex(hit.group(2)))
    captured = data.decode(errors="replace")
    ok, reason = _entropy_verdict(lines, complete, text, captured, status, unchanged)
    return ok, reason, captured


def _entropy_verdict(lines, complete, text, captured, status, unchanged):
    if status != "7":
        return False, "the boot did not end with status 7"
    if not unchanged:
        return False, "files changed"
    if "SSH HOST KEY" in captured or "SSH HOST KEY" in text:
        return False, "sshd used its host key"
    if "SSH LISTENING" in captured or "SSH LISTENING" in text:
        return False, "sshd listened"
    spawns = [hit.groups() for hit in map(KERNEL_SPAWN.fullmatch, lines) if hit]
    ends = {}
    for hit in map(KERNEL_END.fullmatch, lines):
        if hit:
            exited, status_, killed, by, faulted = hit.groups()
            pid, end = ((exited, ("EXIT", status_)) if exited else
                        (killed, ("KILLED", by)) if killed else (faulted, ("FAULT", "")))
            ends.setdefault(pid, []).append(end)
    workers = [(pid, parent) for pid, parent, program in spawns if program == "external-workload"]
    if len(workers) > 1:
        return False, "more than one worker"
    if any(parent != "1" for _, parent in workers):
        return False, "a worker init did not start"
    worker = workers[0][0] if workers else None
    worker_ends = ends.get(worker, [])

    def identity_refused():
        servers = [(pid, parent) for pid, parent, program in spawns if program == "file-server"]
        if len(servers) != 1:
            return "not exactly one file server"
        if any(parent != "1" for _, parent in servers):
            return "a file server init did not start"
        server = servers[0][0]
        if ends.get(server) != [("EXIT", "3")]:
            return "the file server did not exit 3"
        failures = console_join.records(complete, "FSD FAILED")
        if failures != ["FSD FAILED boot identity: -38"]:
            return "no boot identity refusal from the file server"
        if console_join.records(complete, "FSD READY"):
            return "the file server served"
        if worker is None:
            if captured:
                return "output without a worker"
            return None
        if worker_ends not in ([("EXIT", "104")], [("KILLED", "1")]):
            return "sshd did not end by its runtime's refusal or by init"
        if not RUNTIME_REFUSALS.fullmatch(captured):
            return "sshd wrote more than its runtime's refusal"
        return None

    def sshd_refused():
        summaries = [hit.group(1) for hit in map(KERNEL_SUMMARY.fullmatch, lines) if hit]
        if summaries != ["0"]:
            return "not one kernel summary with no process left"
        if worker_ends != [("EXIT", "1")]:
            return "sshd did not exit 1"
        if not any(SSHD_ENTROPY.fullmatch(line) for line in captured.split("\n")):
            return "no entropy refusal from sshd"
        if "SSH ENTROPY OK" in captured:
            return "sshd reported entropy"
        return None

    identity, own = identity_refused(), sshd_refused()
    if identity is None or own is None:
        return True, "identity refused" if identity is None else "sshd refused"
    return False, f"{identity}; {own}"


def file_server_storage(text, slots=FILE_SERVER_SLOTS):
    """Exact current control mounts, rights and profile session pool capacity."""
    expected = ("SSH STORAGE VIA FILE SERVER OK block=none control=/ssh:ro,/bin:ro,/etc:ro,/var/log:rw,"
                "/var/log/journal:ro,/var/log/journal-health:ro,/var/state:ro,/var/state/facts:rw,/home/operator/Services/bin/notebook-a:ro,/home/operator/Services/bin/notebook-b:ro,/home/operator/Services/bin/absd_publish:ro "
                f"slots={slots}")
    records = [line for line in text.splitlines() if line.startswith("SSH STORAGE VIA FILE SERVER ")]
    return records == [expected]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class AbsdTarget:
    entropy_checked = True
    settle = 3.0
    # sshd.elf's default (the image carries no timeout arguments).
    auth_timeout = 30
    large_output_bytes = 1_000_000
    backpressure_bytes = 4_000_000
    missing_command = "/bin/nonexistent"
    cat_stdin = "/bin/cat"
    stdin_then_output = "/bin/sshtest after 500"
    stdin_then_output_expect = b"first\nafter\n"
    stderr_command = "/bin/sshtest stderr"
    fault_command = "/bin/sshtest fault"
    # sshtest's ud2: absd-sh's words, from sshd, then exit-status 128 (#231).
    fault_report = re.compile(rb"sshd: /bin/sshtest: fault: invalid opcode at pc 0x[0-9a-f]+, vector 6\n")
    shell_script = b"cd /etc\npwd\necho in-shell\nexit 3\n"
    shell_status = 3
    shell_orphan_note = "killed and reaped by its shell on sshd's End"
    pty_prompt = b"\x1b[?2004habsd$ "
    # The SSH matrix itself turns on its transfer checks; matrices built on
    # this target keep their own scope.
    sftp = False
    # (typed, then the screen up to the next prompt: echo, output, prompt).
    # On a PTY the shell's stderr reaches the same screen.
    pty_shell_steps = [
        (b"cd /etc\r", b"cd /etc\r\n\x1b[?2004l\x1b[?2004habsd$ "),
        (b"pwx\x7fd\r", b"pwx\x08 \x08d\r\n\x1b[?2004l/etc\r\n\x1b[?2004habsd$ "),
        # Managed configuration (F1: 69addb46, 26940979) shows its /etc
        # components beside the image's motd: hostname, network.conf, sshd.conf,
        # and net-access.conf, which a machine whose image brings no policy
        # is given as the stored interactive default (config(8)).
        (b"ls\r", b"ls\r\n\x1b[?2004lhostname\r\nmotd\r\nnet-access.conf\r\nnetwork.conf\r\nsshd.conf\r\n\x1b[?2004habsd$ "),
        (b"cat motd\r", b"cat motd\r\n\x1b[?2004l" + MOTD.replace(b"\n", b"\r\n") + b"\x1b[?2004habsd$ "),
        (b"sshtest exit 5\r", b"sshtest exit 5\r\n\x1b[?2004labsd-sh: sshtest: exit status 5\r\n\x1b[?2004habsd$ "),
        (b"echo $?\r", b"echo $?\r\n\x1b[?2004l5\r\n\x1b[?2004habsd$ "),
        # ^C cancels the read and discards the line. The shell then pauses and
        # drains its input in mode 0 (5a2794a7), so sshd turns bracketed paste
        # off before the regenerated prompt turns it back on. The matrix
        # consumes this echo and that prompt before typing the next line.
        (b"ech\x03", b"ech^C\r\n\x1b[?2004l"),
        (b"cd /\r", b"cd /\r\n\x1b[?2004l\x1b[?2004habsd$ "),
        # #133/#262 command-name completion: the completed draft stays editable
        # until Enter. Real /bin supplies ifconfig and the ambiguous pair
        # printenv and pwd: commands/ entries this image always installs. The C
        # ports (diff, dirname) live in ports/, which this matrix does not load.
        (b"ifc\t --help\r", b"ifconfig --help\r\n\x1b[?2004lusage: ifconfig [-a] | --help\r\nRead-only observations; supported changes belong to config(8).\r\n\x1b[?2004habsd$ "),
        # 1c37743d0, absd-sh(1): PATH completion requires a word boundary.
        # Inside a word Tab rings. At a boundary keep Ctrl-U in the same
        # batch as Tab: it must erase the completed draft, suffix included.
        (b"ifcX\x1b[D\t\x15", b"ifcX\x08\x07X" + b"\x08 \x08" * 4),
        (b"ifc X\x1b[D\x1b[D\t\x15", b"ifc X\x08\x08onfig X\x08\x08 X" + b"\x08 \x08" * 10),
        # A first ambiguous reply rings. A second Tab lists the matches,
        # restores the cursor before the suffix and leaves it editable.
        (b"p X\x1b[D\x1b[D\t", b"p X\x08\x08\x07"),
        (b"\t", b"\r\nprintenv\r\npwd\r\nabsd$ p X\x08\x08"),
        (b"w\x15", b"w X\x08\x08 X" + b"\x08 \x08" * 4),
        # The shell cannot look up a name under its unmounted /ssh. Wait
        # for the asynchronous no-match result before submitting the line.
        (b"echo /ssh/p5-missing\t", b"echo /ssh/p5-missing\x07"),
        (b"\r", b"\r\n\x1b[?2004l/ssh/p5-missing\r\n\x1b[?2004habsd$ "),
        # A continuation prompt enables bracketed paste and inserts a literal Tab.
        (b"echo 'ifc\r", b"echo 'ifc\r\n\x1b[?2004h> "),
        (b"\t' \r", b"^I' \r\n\x1b[?2004lifc\r\n\t\r\n\x1b[?2004habsd$ "),
        (b"\x1b[200~ifc\t\x1b[201~\r", b"ifc^I\r\n\x1b[?2004labsd-sh: ifc: not found (PATH=/bin)\r\n\x1b[?2004habsd$ "),
        (b"cat\r", b"cat\r\n\x1b[?2004l"),
        (b"ifc\t\r", b"ifc^I\r\nifc\t\r\n"),
        # Cancelling a foreground command crosses modes 1 and 0 before the
        # primary prompt (interrupt() below), unlike ^C at the prompt above.
        (b"\x03", b"^C\r\n\x1b[?2004h\x1b[?2004l"),
        (b"\x1b[A\x15", b"cat" + b"\x08 \x08" * 3),
        # History search echoes only the recalled draft. Control-G restores
        # the prefix, and only a later Enter runs the selected command.
        (b"echo memory-one\r", b"echo memory-one\r\n\x1b[?2004lmemory-one\r\n\x1b[?2004habsd$ "),
        (b"echo memory-two\r", b"echo memory-two\r\n\x1b[?2004lmemory-two\r\n\x1b[?2004habsd$ "),
        (b"echo memory-\x12", b"echo memory-two"),
        (b"\x12", b"\x08" * 3 + b"one"),
        (b"\x07", b"\x08" * 3 + b"   " + b"\x08" * 3),
        (b"\x12", b"two"),
        (b" edited\r", b" edited\r\n\x1b[?2004lmemory-two edited\r\n\x1b[?2004habsd$ "),
        (b"exit 3\r", b"exit 3\r\n\x1b[?2004l"),
    ]

    def shell_sleep_line(self, seconds):
        return f"sshtest sleep {seconds * 1000}".encode()

    def __init__(self, args):
        self.kernel = pathlib.Path(args.kernel).resolve()
        if absd_inputs.is_kernel_source(self.kernel):
            raise Failed("refusing the canonical kernel checkout")
        self.root = pathlib.Path(args.platform).resolve()
        self.qemu = args.qemu
        self.shell = pathlib.Path(args.shell).resolve()
        self.boot_seconds = args.boot_seconds
        self.proc = None
        self.boots = 0
        self.port = None
        self.backpressure_fixture = getattr(args, "backpressure_fixture", None)

    # -- deployment ---------------------------------------------------------

    _release_id = None

    def pty_banner(self):
        """The login banner before an interactive shell's first prompt
        (ssh/src/motd.rs): the static art, then this release."""
        art = (self.root / "served-core" / "motd.txt").read_bytes()
        text = art + f"Release: {self.release_id}\nAuthority is not ambient.\n\n".encode()
        return text.replace(b"\n", b"\r\n")

    @property
    def release_id(self):
        """ABSD_RELEASE_ID, default `dev`: the id the services were compiled
        with, so the file server's record check passes. Read on first use
        (some matrices build targets without __init__)."""
        if self._release_id is None:
            self._release_id = release_record.release_id_from_env()
        return self._release_id

    def physical(self, path):
        """Where a session's path is on the disk (what tree() reports)."""
        return release_record.physical(path, self.release_id)

    def files(self, authorized):
        """The deployment at the paths a session sees; setup() writes it
        in the release layout (installed())."""
        files = [("/ssh/authorized_keys", authorized.encode()), ("/etc/motd", MOTD)]
        files += [(f"/bin/{name}", (self.root / "commands" / name).read_bytes()) for name in COMMANDS]
        files += [("/bin/absd-sh", self.shell.read_bytes()), ("/bin/sshtest", (self.root / "sshtest.elf").read_bytes())]
        if self.sftp:
            # The sftp subsystem's worker (fff019a1). Merge 422a9100 dropped this
            # line from the image; only the SSH matrix's transfer checks need it.
            files += [("/bin/absd-sftp", (self.root / "commands" / "absd-sftp").read_bytes())]
        files += [(f"/bin/{name}", (self.root / "commands" / name).read_bytes())
                  for name in EXTRA_COMMANDS if (self.root / "commands" / name).exists()]
        fixture = getattr(self, "backpressure_fixture", None)
        if fixture:
            files += [("/bin/backpressure-witness", pathlib.Path(fixture).read_bytes())]
        files += [("/bin/fsd-probe", (self.root / "fsd-probe.elf").read_bytes())]
        files += [(f"/bin/{MAN_COMMAND}", (self.root / "commands" / MAN_COMMAND).read_bytes())]
        files += manual(self.root)
        return files

    def installed(self, authorized):
        """files() in the release layout: what setup() writes, at the
        paths the host reader reports, plus the record and selection."""
        return release_record.release_layout(self.files(authorized), self.release_id)

    def iso(self, step, worker, input_bytes=b"", options="", server=""):
        input_path = self.work / f"input-{hashlib.sha256(input_bytes).hexdigest()}.bin"
        input_path.write_bytes(input_bytes)
        subprocess.run([*kernel_make(), "--no-print-directory", "-C", str(self.kernel), "durable-iso",
                        f"DURABLE_STEP={step}", f"EXTERNAL_USER_ELF={worker}", f"EXTERNAL_INPUT={input_path}",
                        "EXTERNAL_READER_ELF=", "EXTERNAL_READER_INPUT=", f"DURABLE_OPTIONS={options}",
                        f"FILE_SERVER_ELF={server}",
                        f"LOGD_ELF={self.root / 'absd-logd.elf' if server else ''}", "LOGD_FAULT=0"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        return self.kernel / "build" / "durable" / f"absd-durable-{step}.iso"

    def setup(self, work, authorized):
        global IMAGE_BYTES, DEVICE_SECTORS
        self.work = work
        self.image = work / "ssh.img"
        files = self.installed(authorized) + storage_fence_state.fresh_files()
        plan = em.import_plan(files)
        # IMAGE_BYTES is each matrix's floor; the image grows to the plan's
        # import peak plus headroom (exec-matrix.py fitted_image_bytes).
        fitted = em.fitted_image_bytes(plan, IMAGE_BYTES)
        if fitted != IMAGE_BYTES:
            print(f"SSH IMAGE FITTED bytes={fitted} floor={IMAGE_BYTES}", flush=True)
            IMAGE_BYTES, DEVICE_SECTORS = fitted, fitted // 512
        # A guard seed is valid only for fresh construction. Never reset
        # an existing image's boot history as part of setup or an upgrade.
        with open(self.image, "xb") as handle:
            handle.truncate(IMAGE_BYTES)
        self.image.chmod(0o600)
        em.check_import_capacity(self.image, plan)
        for step, entries in plan:
            iso = self.iso(step, self.root / "fixture-import.elf", em.stream(entries))
            self.boots += 1
            log = work / f"import-{self.boots:03d}.serial.log"
            status = subprocess.run([str(self.kernel / "scripts" / "durable-boot.sh"), str(iso), str(self.image),
                                     str(log), "600", *served_qemu(self.qemu)], check=True, capture_output=True,
                                    text=True).stdout.strip()
            text = captured(log.read_bytes())
            if status != "3" or f"FIXTURE IMPORT OK files={len(entries)}" not in text:
                raise Failed(f"import step {step}: status {status}\n{text[-1000:]}")
        tree = self.tree()
        for path, data in files:
            if tree.get(path) != data:
                raise Failed(f"host reader sees different bytes at {path}")
        self.motd_path = "/etc/motd"
        self.port = free_port()

    def tree(self):
        region = absd_fs.fs_region(self.image, DEVICE_SECTORS)
        selected = absd_fs.select(region)
        return {path: absd_fs.content(region, selected, record)
                for path, record in absd_fs.tree(region, selected).items()
                if not path.endswith("/") and record_is_file(region, selected, record)}

    # Exact mutable log files from the text projections and journal producer
    # (fsd/src/journal.rs, ssh/src/service_journal.rs; logs(1) retention).
    # The journal directory and every neighboring pathname remain compared.
    LOGS = ("/var/log/fsd", "/var/log/fsd.0", "/var/log/sshd", "/var/log/sshd.0",
            "/var/log/journal/current", "/var/log/journal/current.0",
            "/var/log/journal/previous", "/var/log/journal/previous.0", "/var/log/journal-health")
    # Declared owner records change at startup or on transitions.
    # Their exact writable-file shapes stay in comparisons; only changing
    # content and serial are excluded, never the log subtree.
    OWNER_SAMPLES = {"/var/log/fsd-recovery": 160, "/var/log/network-status": 512, "/var/log/network-recovery": 128,
                     storage_fence_state.PATH: storage_fence_state.SECTOR,
                     storage_fence_state.RESUME_PATH: storage_fence_state.SECTOR}
    # The recovery ledger and facts (absd_fsd::recovery): charged by the
    # file server on every boot and left by sshd, so they change on a boot
    # that only loaded the host key.
    STATE = ("/var/state", "/var/state/recovery", "/var/state/recovery.init", "/var/state/facts",
             "/var/state/facts/served-ready", "/var/state/facts/served-end", "/var/state/facts/served-stopped",
             "/var/state/facts/served-completed", "/var/state.new")

    def system_digest(self):
        return hashlib.sha256(repr(self.system_objects()).encode()).hexdigest()

    def system_objects(self):
        """Every object except declared mutable log files and recovery state:
        ordinary rows keep path, kind, read-only flag, serial and byte digest.
        The bounded owner sample keeps its presence and shape in the same
        five-field layout, with no serial and a size marker instead of a digest.
        A declared log replaced by a directory or read-only file counts.
        A changed flag, a new directory, a rewritten non-log file, or any
        other pathname under /var/log still counts. The guest may be
        committing a log line while this reads, so a read that finds the
        image mid-commit is retried."""
        def object_row(path, record):
            if (path in self.OWNER_SAMPLES and not record["dir"]
                    and not record["readonly"] and record["size"] == self.OWNER_SAMPLES[path]):
                if path in (storage_fence_state.PATH, storage_fence_state.RESUME_PATH):
                    # Its bytes transition, but its identity/allocation
                    # must never move while the service owns it.
                    return (path, False, False, record["serial"],
                            f"owner-guard-size:512 blocks:{record['blocks']}")
                return (path, record["dir"], record["readonly"], None,
                        f"owner-sample-size:{record['size']}")
            return (path, record["dir"], record["readonly"], record["serial"],
                    hashlib.sha256(absd_fs.content(region, selected, record)).hexdigest())

        for attempt in range(20):
            try:
                region = absd_fs.fs_region(self.image, DEVICE_SECTORS)
                selected = absd_fs.select(region)
                objects = sorted(
                    object_row(path, record)
                    for path, record in absd_fs.tree(region, selected).items()
                    if (path not in self.LOGS or record["dir"] or record["readonly"])
                    and path not in self.STATE)
                return objects
            except absd_fs.Refused:
                time.sleep(0.5)
        raise Failed("the host reader never found a committed image")

    def host_public_from_image(self):
        seed = self.tree().get(SEED_PATH)
        if seed is None or len(seed) != 32:
            raise Failed(f"image holds no 32-byte host key seed at {SEED_PATH}")
        private = bytes.fromhex("302e020100300506032b657004220420") + seed
        try:
            public = subprocess.run(
                ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                input=private, capture_output=True, check=True,
            ).stdout
        except (OSError, subprocess.CalledProcessError) as error:
            raise Failed(f"OpenSSL could not derive the host public key: {error}") from error
        if len(public) != 44 or public[:12].hex() != "302a300506032b6570032100":
            raise Failed("OpenSSL returned an unexpected Ed25519 public key")
        encoded = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + public[12:]).decode()
        return "ssh-ed25519 " + encoded

    # -- running sshd ----------------------------------------------------------

    def boot_accounted(self, iso):
        """Whether `iso` (a `make durable-iso` product of this kernel tree)
        carries the accounted FSD profile, as served_kernel's policy selected
        it from the boot's options (its grub.cfg) and the caller's choice."""
        cfg = self.kernel / "build" / "durable" / pathlib.Path(iso).stem.replace("absd-durable-", "iso-") / "boot" / "grub" / "grub.cfg"
        # A substituted ISO (host fixtures) has no staging tree: the legacy
        # expectation, as before the policy existed; a fixture that models
        # an accounted boot sets fsd_slots itself.
        if not cfg.is_file():
            return False
        line = next((l for l in cfg.read_text().splitlines() if "multiboot2 " in l), "")
        return served_kernel.fsd_accounted(line, os.environ.get(served_kernel.FSD_PROFILE_VARIABLE, "")) == "1"

    def sshd_iso(self, regenerate=False):
        server = self.root / ("absd-fsd-regenerate.elf" if regenerate else "absd-fsd.elf")
        return self.iso(0, self.root / "sshd.elf", options="net fsd", server=server)

    def start(self, fresh=False, regenerate=False, qemu_extra=None, expect_sweep=False, expect_nic_fault=False, netdump=None):
        """`expect_sweep`: the previous generation ended by a fault or a
        stop with a session bound, so the file server removes its scratch
        before serving (`FSD SWEEP`); that removal, and nothing else, may
        change the image on this boot. `expect_nic_fault` is only for an
        explicitly injected ring-fault observation: return startup identity
        without claiming receive preparation, since its expected reset may
        precede the receive gate. The caller must still judge fault/recovery."""
        iso = self.sshd_iso(regenerate)
        self.boots += 1
        self.log = self.work / f"sshd-{self.boots:03d}.serial.log"
        before = self.system_objects()
        qemu = qemu_extra if qemu_extra is not None else self.qemu
        netdev = f"-netdev user,id=n0,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{self.port}-:22 -device e1000,netdev=n0"
        if netdump is not None:
            netdev += f" -object filter-dump,id=pcap,netdev=n0,file={netdump}"
        end_boots_on_signal()
        self.proc = subprocess.Popen(
            [str(self.kernel / "scripts" / "durable-boot.sh"), str(iso), str(self.image), str(self.log),
             str(self.boot_seconds), *served_qemu(qemu), *netdev.split()],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        LIVE_BOOTS.add(self)
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            text = self.output()
            if "SSH LISTENING" in text:
                if expect_nic_fault:
                    if "NIC RING FAULT INJECTED " not in self.serial():
                        raise Failed("ring-fault observation requested without an injection marker")
                else:
                    try:
                        wait_rx_setup(self.serial, lambda: self.proc.poll() is None, deadline)
                    except RxSetupFailed as error:
                        raise Failed(str(error)) from error
                break
            if self.proc.poll() is not None:
                raise Failed(f"sshd boot ended: status {self.proc.stdout.read()!r}\n{text[-2000:]}")
            time.sleep(0.5)
        else:
            raise Failed(f"sshd did not listen:\n{self.output()[-2000:]}")
        text = self.output()
        m = re.search(r"SSH HOST KEY (GENERATED|LOADED) (ssh-ed25519 \S+) (SHA256:\S+)", text)
        if not m:
            raise Failed(f"no host key line:\n{text[-2000:]}")
        public = m.group(2)
        # sshd holds no block handle; the file server made or found the key.
        if not file_server_storage(text, getattr(self, "fsd_slots", 0 if self.boot_accounted(iso) else FILE_SERVER_SLOTS)):
            raise Failed(f"sshd storage is not the file server's:\n{text[-2000:]}")
        server = re.search(r"FSD HOST KEY (GENERATED|PRESENT) ", self.serial())
        if not server or "FSD READY" not in self.serial():
            raise Failed(f"no file server host key line:\n{self.serial()[-2000:]}")
        after = self.system_objects()
        generated = server.group(1) == "GENERATED"
        # The host's own reader and ed25519: the image holds this key.
        from_image = self.host_public_from_image()
        if from_image != public:
            raise Failed(f"image seed gives {from_image}, sshd reports {public}")
        if not generated and before != after:
            removed = [o for o in before if o not in after]
            added = [o for o in after if o not in before]
            swept = removed and not added and all(o[0].startswith("/tmp/") for o in removed)
            if not (expect_sweep and swept):
                raise Failed("the image's files (apart from declared mutable logs and recovery state) changed on a boot that "
                             f"only loaded the host key: removed={[o[0] for o in removed]} added={[o[0] for o in added]}")
        return {"generated": generated, "public": public, "fingerprint": m.group(3),
                "entropy": "ok" if "SSH ENTROPY OK source=rdrand" in text else "missing",
                "image_changed": before != after, "receive_prepared": not expect_nic_fault}

    def output(self):
        try:
            return captured(self.log.read_bytes())
        except FileNotFoundError:
            return ""

    def serial(self):
        return self.log.read_bytes().decode(errors="replace")

    def stop(self):
        """Ends this boot's QEMU. durable-boot.sh runs QEMU under
        `timeout`, which makes its own process group, so every descendant
        of the boot script is signalled by PID (only our own processes)."""
        if self.proc and self.proc.poll() is None:
            pids = descendants(self.proc.pid)
            for pid in reversed(pids):
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                for pid in [self.proc.pid, *descendants(self.proc.pid)]:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                self.proc.wait()
        self.proc = None
        LIVE_BOOTS.discard(self)

    def restart(self, regenerate=False):
        self.stop()
        return self.start(regenerate=regenerate)

    def wait_clean_halt(self):
        """Require the requested guest shutdown before a host-key test reboot.

        stop() remains an abrupt fixture stop. A writable disk left by that
        operation must still be refused on an unfenced successor boot.
        """
        if self.proc is None:
            raise Failed("clean halt has no running boot")
        output, _ = self.proc.communicate(timeout=300)
        finalized = re.findall(r"(?m)^FSD SHUTDOWN FINALIZ[^\n]*$", self.serial())
        if (self.proc.returncode != 0 or output.strip() != b"3"
                or finalized != ["FSD SHUTDOWN FINALIZED status=0"]):
            raise Failed(f"guest shutdown did not complete cleanly: {output!r}")
        state = self.tree().get(storage_fence_state.PATH, b"")
        if storage_fence_state.parse(state) != "clean":
            raise Failed("guest shutdown did not leave a clean writable guard")

    def negative_controls(self, matrix):
        """Without an accepted entropy source sshd must not start: QEMU's
        default CPU model (no RDRAND; an old-family AMD identity the
        backend rejects) ends the boot before any key is used, and the
        device is untouched. entropy_refusal() is the rule: which process
        refuses first does not decide it."""
        before = self.system_digest()
        iso = self.sshd_iso()
        self.boots += 1
        log = self.work / f"sshd-{self.boots:03d}-no-rdrand.serial.log"
        qemu = served_qemu(self.qemu)
        # This negative entropy case deliberately drops CPU feature options,
        # but retains the configured RAM rather than reverting to 128 MiB.
        status = subprocess.run([str(self.kernel / "scripts" / "durable-boot.sh"), str(iso), str(self.image), str(log),
                                 "300", *served_qemu([qemu[0]], memory=qemu[-1]),
                                 "-netdev", "user,id=n0", "-device", "e1000,netdev=n0"],
                                check=True, capture_output=True, text=True).stdout.strip()
        serial = log.read_bytes()
        after = self.system_digest()
        # Without RDRAND the kernel refuses the boot identity, so the file
        # server fails before it serves (`FSD FAILED boot identity: -38`).
        # sshd then never starts: its runtime refuses it for want of a
        # server (status 104), or init ends it first; with an identity but
        # no entropy, sshd refuses itself (`sshd: entropy: ...`).
        ok, reason, text = entropy_refusal(serial, status, before == after)
        matrix.check("no RDRAND: sshd refuses to start, files untouched (the file server logs its start)",
                     ok, f"status={status} changed={before != after} {reason}: {text[-400:]!r}")
        matrix.mark("ENTROPY NEGATIVE CONTROL OK")

    # -- expectations ----------------------------------------------------------

    def commands(self):
        # /bin/ls marks directories with a trailing slash. A session sees
        # its mounts and the directories leading to them, never /ssh.
        names = sorted(["bin/", "etc/", "home/", "share/", "tmp/", "var/"])
        motd = MOTD

        def ls(rc, out, err):
            return rc == 0 and sorted(out.decode().split()) == names, None

        return [
            ("pwd", lambda rc, out, err: (rc == 0 and out == b"/\n", None)),
            ("ls /", ls),
            ("cat /etc/motd", lambda rc, out, err: (rc == 0 and out == motd, None)),
            ("uname", lambda rc, out, err: (rc == 0 and out.startswith(b"ABSD"), None)),
        ]

    def exit_command(self, status):
        return f"/bin/sshtest exit {status}"

    def sleep_command(self, seconds):
        return f"/bin/sshtest sleep {seconds * 1000}"

    def large_output(self, size):
        return f"/bin/sshtest zeros {size}"

    def large_output_expect(self, size):
        return b"\0" * size

    def shell_expect(self, rc, out, err):
        # absd-sh prompts before every line it reads.
        return rc == 3 and out.replace(b"absd$ ", b"") == b"/etc\nin-shell\n" and out.count(b"absd$ ") == 4, None

    def spawn_count(self):
        """Processes started from filesystem images so far this boot."""
        return len(re.findall(r"SPAWN OK pid=\d+ parent=\d+ program=image", self.serial()))

    def await_spawns(self, before, count, timeout=60):
        """Waits until `count` more image processes have started (the
        kernel's own spawn lines), instead of guessing with a delay."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.spawn_count() >= before + count:
                return True
            time.sleep(0.2)
        raise Failed(f"expected {count} more image spawns within {timeout}s: {self.census_detail()}")

    def live_images(self):
        """Live processes started from filesystem images, from the kernel's
        own spawn and exit lines: {pid: parent}."""
        text = self.serial()
        # Only complete lines: a half-written "USER EXIT pid=1" must not end pid 12.
        text = text[:text.rfind("\n") + 1]
        spawned = dict(re.findall(r"SPAWN OK pid=(\d+) parent=(\d+) program=image", text))
        ended = set(re.findall(r"USER (?:EXIT|KILLED|FAULT) pid=(\d+)", text))
        return {pid: parent for pid, parent in spawned.items() if pid not in ended}

    def sshd_pid(self):
        pids = re.findall(r"DURABLE WORKER GENERATION generation=\d+ pid=(\d+)", self.serial())
        return pids[-1] if pids else None

    def session_census(self):
        """Session children: live image processes whose parent is sshd."""
        sshd = self.sshd_pid()
        return sum(1 for parent in self.live_images().values() if parent == sshd)

    def all_images(self):
        """Every live image process, session children and theirs."""
        return len(self.live_images())

    def census_detail(self):
        return f"sshd={self.sshd_pid()} live image processes (pid: parent)={self.live_images()}"

    producer_witness = True

    def backpressure_children(self):
        parent = self.sshd_pid()
        return {pid: ppid for pid, ppid in self.live_images().items() if ppid == parent}

    def reaped_orphans(self):
        # init writes this line to the serial console, not the worker stream.
        return re.findall(r"INIT ORPHAN REAPED pid=(\d+)", self.serial())

    def check_orphans_reaped(self, matrix, rounds=16):
        """A disconnect while an interactive shell runs a command: sshd
        tells the shell (End), the shell kills and reaps its command and
        exits, and nothing is left to init. More rounds than the process
        table has entries, each checked for no adoption."""
        matrix.check("nothing was left to init by the disconnect", not self.reaped_orphans(), self.census_detail())
        baseline = self.all_images()
        for i in range(rounds):
            before = len(self.reaped_orphans())
            spawned = self.spawn_count()
            victim = subprocess.Popen(matrix.client.base(matrix.op), stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            victim.stdin.write(self.shell_sleep_line(5) + b"\n")
            victim.stdin.flush()
            # Kill the client only once the shell's command has started:
            # a fixed delay raced the start under host load.
            self.await_spawns(spawned, 2)
            victim.kill()
            victim.wait()
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and self.all_images() != baseline:
                time.sleep(0.5)
            matrix.check(f"shell disconnect {i}: the shell ended its command, nothing went to init",
                         self.all_images() == baseline and len(self.reaped_orphans()) == before
                         and not re.search(r"SSH SESSION END [^\n]*forced=true", self.output()),
                         self.census_detail())
        matrix.alive(f"{rounds} shell disconnects during a command")

    # -- session control (ABSD only: the Linux reference has none) ----------

    def shell_pids(self):
        """Session shells sshd started, in order: [pid]."""
        return [int(pid) for pid in re.findall(r"SSH SESSION CHILD pid=(\d+) [^\n]*argv0=/bin/absd-sh [^\n]*control=true",
                                               self.output())]

    def open_shell(self, matrix):
        """A PTY shell from stock ssh (plain -t), at its first prompt, and
        its shell's PID."""
        before = len(self.shell_pids())
        term = matrix.client.terminal(matrix.op, extra=("-t",))
        ok = term.wait_raw() and term.expect(self.pty_prompt, timeout=60)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and len(self.shell_pids()) <= before:
            time.sleep(0.2)
        pids = self.shell_pids()
        matrix.check("a PTY shell with a session control channel starts", ok and len(pids) == before + 1,
                     f"{term.shown!r} {pids}")
        return term, pids[-1]

    def step(self, matrix, term, keys, screen, what, timeout=60):
        # Use the same exact prompt boundary as the interactive matrix driver.
        ok = matrix.pty_shell_step(term, keys, screen, timeout=timeout)
        matrix.check(what, ok, f"want {screen!r} shown {term.shown[-400:]!r}")

    def interrupt(self, matrix, term, what):
        """Types ^C and waits for the prompt; returns the milliseconds from
        the keystroke leaving the host to the prompt arriving.

        Controlled foreground cancellation crosses mode 1, 0, 1 before
        the primary prompt, for sleeping and input-owning commands alike.
        Prompt editing and recovery have separate contracts.
        """
        start = time.monotonic()
        term.type(b"\x03")
        handshake = b"\x1b[?2004h\x1b[?2004l"
        expected = b"^C\r\n" + handshake + self.pty_prompt
        ok = (term.expect(expected, timeout=30)
              and term.between == b"" and term.rest() == b"")
        took = (time.monotonic() - start) * 1000
        matrix.check(what, ok, f"expected {expected!r} before {term.between[-400:]!r} remaining {term.rest()[-400:]!r}")
        return took

    def listing(self, matrix, term, check=True):
        """Runs `ps` in a PTY shell: (session line, [pids], holders line)."""
        term.type(b"ps\r")
        ok = term.expect(b"ps\r\n\x1b[?2004l", timeout=30) and term.between == b"" and term.expect(self.pty_prompt, timeout=60)
        text = term.between.decode(errors="replace")
        m = re.fullmatch(r"(session \d+ \(this session\), terminal, connected \d+ s)\r\n"
                         r"  PID PROGRAM\r\n((?: *\d+ \S+\r\n)*)"
                         r"(other holders: input \d+, file server channels \d+)\r\n", text)
        if check or m is None:
            matrix.check("`ps` answers in its format", ok and m is not None, repr(text))
        pids = [int(line.split()[0]) for line in m.group(2).splitlines()]
        return m.group(1), pids, m.group(3), text

    def await_live(self, matrix, count, what, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.all_images() != count:
            time.sleep(0.3)
        matrix.check(what, self.all_images() == count, self.census_detail())

    def check_process_authority(self, matrix, term):
        # Script invocations are interpreted inside the session's shell. They
        # may compose native commands, which remain that shell's children.
        spawned = self.spawn_count()
        line = b'absd-sh -c "sshtest sleep 15000"'
        self.step(matrix, term, line + b"\r", line + b"\r\n\x1b[?2004lslept\r\n" + self.pty_prompt,
                  "an interpreted script completes inside the session shell")
        matrix.check("the interpreted script starts one native child, no child interpreter",
                     self.spawn_count() == spawned + 1, self.census_detail())
        self.step(matrix, term, b"echo $?\r", b"echo $?\r\n\x1b[?2004l0\r\n" + self.pty_prompt,
                  "the interpreted script exits with status zero")

        # A native program still cannot start a grandchild. This existing
        # image probe calls the native process API rather than interpreting text.
        spawned = self.spawn_count()
        line = b"fsd-probe spawn /bin/fsd-probe block"
        self.step(matrix, term, line + b"\r",
                  line + b"\r\n\x1b[?2004lspawn: /bin/fsd-probe: permission denied\r\n"
                  + b"absd-sh: fsd-probe: exit status 1\r\n" + self.pty_prompt,
                  "a native command's spawn request is refused by permission")
        matrix.check("only the native probe starts; no grandchild is created",
                     self.spawn_count() == spawned + 1, self.census_detail())
        self.step(matrix, term, b"echo $?\r", b"echo $?\r\n\x1b[?2004l1\r\n" + self.pty_prompt,
                  "the refused native spawn exits with status one")

    def check_session_control(self, matrix):
        """PTY paging (SSH PTY PAGER OK), ^C (SSH INTERRUPT OK) and the
        session's own listing (SESSION LIST OK), with stock ssh on a host terminal."""
        baseline = self.all_images()
        term, shell = self.open_shell(matrix)
        latencies = []
        try:
            for line, reply in ((b"sshtest tmpdir", b"TMPDIR OK"),
                                (b"TMPDIR=/ssh sshtest tmpdir-refused", b"TMPDIR REFUSED OK")):
                self.step(matrix, term, line + b"\r",
                          line + b"\r\n\x1b[?2004l" + reply + b"\r\n" + self.pty_prompt,
                          "session TMPDIR is inherited without broadening filesystem rights")
            term.type(b"man intro\r")
            ok = (term.expect(b"man intro\r\n\x1b[?2004l", timeout=30) and term.between == b""
                  and term.expect(b"--More--", timeout=30))
            matrix.check("man intro stops at a foreground pager prompt", ok, term.shown[-600:].decode(errors="replace"))
            term.type(b"q")
            ok = term.expect(self.pty_prompt, timeout=30) and b"absd-sh: q:" not in term.between
            matrix.check("q leaves the pager instead of running as a command", ok, term.shown[-600:].decode(errors="replace"))
            self.step(matrix, term, b"echo $?\r", b"echo $?\r\n\x1b[?2004l0\r\n" + self.pty_prompt,
                      "the pager quit leaves a successful command status")
            matrix.mark("SSH PTY PAGER OK")
            # A command sleeping: ^C ends it; the shell prompts again.
            spawned = self.spawn_count()
            self.step(matrix, term, b"sshtest sleep 600000\r", b"sshtest sleep 600000\r\n\x1b[?2004l", "a sleeping command runs")
            self.await_spawns(spawned, 1)
            latencies.append(self.interrupt(matrix, term, "^C ends a sleeping command; the shell prompts"))
            self.await_live(matrix, baseline + 1, "the interrupted command was killed and reaped")
            self.step(matrix, term, b"echo $?\r", b"echo $?\r\n\x1b[?2004l130\r\n" + self.pty_prompt,
                      "the interrupted line's status is 130")
            # A command blocked reading the session's input.
            spawned = self.spawn_count()
            self.step(matrix, term, b"cat\r", b"cat\r\n\x1b[?2004l", "cat reads the session's input")
            self.await_spawns(spawned, 1)
            self.step(matrix, term, b"typed\r", b"typed\r\ntyped\r\n", "cat copies a typed line")
            latencies.append(self.interrupt(matrix, term, "^C ends cat blocked on the input; ^C is not its input"))
            self.await_live(matrix, baseline + 1, "cat was killed and reaped")
            # A pipeline blocked on a pipe: both commands end.
            spawned = self.spawn_count()
            self.step(matrix, term, b"sshtest sleep 600000 | cat\r", b"sshtest sleep 600000 | cat\r\n\x1b[?2004l",
                      "a pipeline whose reader is blocked on the pipe runs")
            self.await_spawns(spawned, 2)
            latencies.append(self.interrupt(matrix, term, "^C ends both commands of the pipeline"))
            self.await_live(matrix, baseline + 1, "both pipeline commands were killed and reaped")
            # ^C at the prompt discards the line and does not interrupt the
            # next command (it is tagged before that line).
            self.step(matrix, term, b"ech\x03", b"ech^C\r\n\x1b[?2004l", "^C at the prompt discards the line")
            self.step(matrix, term, b"\x03", b"^C\r\n\x1b[?2004l", "^C at an empty prompt")
            self.step(matrix, term, b"sshtest sleep 1500\r", b"sshtest sleep 1500\r\n\x1b[?2004lslept\r\n" + self.pty_prompt,
                      "a ^C typed at the prompt does not interrupt the next command", timeout=120)
            self.step(matrix, term, b"echo $?\r", b"echo $?\r\n\x1b[?2004l0\r\n" + self.pty_prompt,
                      "the command after prompt cancellation exits with status zero")
            self.step(matrix, term, b"echo still here\r", b"echo still here\r\n\x1b[?2004lstill here\r\n" + self.pty_prompt,
                      "the session continues")
            serial = self.output()
            matrix.check("sshd passed each ^C to the shell on its control channel",
                         len(re.findall(r"interrupt: told the shell", serial)) >= 5, serial[-600:])
            self.step(matrix, term, b"exit 4\r", b"exit 4\r\n\x1b[?2004l", "the shell exits when asked")
            rc = term.wait(timeout=60)
        finally:
            term.close()
        matrix.check("and the session ends with the shell's own status", rc == 4, f"rc={rc}")
        self.await_live(matrix, baseline, "nothing of the session is left")
        worst = max(latencies)
        matrix.mark(f"SSH INTERRUPT OK latency_ms={','.join(f'{ms:.0f}' for ms in latencies)} max_ms={worst:.0f}")

        # SESSION LIST OK: two shells, each sees only itself.
        first, first_pid = self.open_shell(matrix)
        second, second_pid = self.open_shell(matrix)
        try:
            spawned = self.spawn_count()
            self.step(matrix, second, b"sshtest sleep 600000\r", b"sshtest sleep 600000\r\n\x1b[?2004l",
                      "the second session runs a command")
            self.await_spawns(spawned, 1)
            sleeper = [int(pid) for pid, parent in self.live_images().items() if int(parent) == second_pid]
            matrix.check("the second session's command is its shell's child", len(sleeper) == 1, self.census_detail())
            header, pids, holders, text = self.listing(matrix, first)
            matrix.check("the first session lists exactly its own shell", pids == [first_pid],
                         f"{pids} want [{first_pid}] ({text!r})")
            matrix.check("nothing of the other session is visible (its shell, its command, its holders)",
                         second_pid not in pids and sleeper[0] not in pids
                         and holders == "other holders: input 0, file server channels 0", repr(text))
            self.interrupt(matrix, second, "the second session's command interrupted")
            header2, pids2, holders2, text2 = self.listing(matrix, second)
            matrix.check("the second session lists exactly its own shell, as another session",
                         pids2 == [second_pid] and header2.split(" (")[0] != header.split(" (")[0],
                         f"{text2!r} vs {text!r}")
            self.check_process_authority(matrix, first)
            _, pids, holders, text = self.listing(matrix, first)
            matrix.check("nothing is left to count",
                         pids == [first_pid] and holders == "other holders: input 0, file server channels 0",
                         repr(text))
            rc, out, err = matrix.ssh(None, stdin=b"ps\n")
            m = re.search(rb"session \d+ \(this session\), no terminal, connected \d+ s\n  PID PROGRAM\n *(\d+) /bin/absd-sh\n"
                          rb"other holders: input 0, file server channels 0\n", out)
            matrix.check("a shell without a terminal lists itself too", rc == 0 and m is not None
                         and int(m.group(1)) not in (first_pid, second_pid), f"rc={rc} {out!r} {err!r}")
            for term in (first, second):
                term.type(b"exit\r")
            codes = [first.wait(timeout=60), second.wait(timeout=60)]
        finally:
            first.close()
            second.close()
        matrix.check("both sessions end normally", codes == [0, 0], f"{codes}")
        self.await_live(matrix, baseline, "nothing of either session is left")
        matrix.mark("SESSION LIST OK")

    def check_host_key_custody(self, matrix):
        """The host key seed lives on the file server's image under /ssh,
        which no session binding includes: a session cannot open it by any
        path, and sshd signs with the copy it read once at start
        (README "Host key custody")."""
        seed = self.tree().get(SEED_PATH)
        for path in [SEED_PATH, "/home/operator/../../ssh/host_ed25519_seed", "/tmp/../ssh/host_ed25519_seed"]:
            rc, out, err = matrix.ssh("/bin/cat " + path)
            matrix.check(f"a session cannot read the host key seed ({path})",
                         rc != 0 and seed not in out and seed not in err and b"not found" in err.lower(),
                         f"rc={rc} out={out[:80]!r} err={err[:200]!r}")
        rc, out, err = matrix.ssh("/bin/ls /ssh")
        matrix.check("a session cannot list /ssh", rc != 0 and b"host_ed25519_seed" not in out, f"rc={rc} out={out!r}")

    def check_memory_bound(self, matrix):
        text = self.output()
        matrix.check("sshd still running after backpressure", "sshd: out of memory" not in text
                     and self.proc.poll() is None, text[-500:])


def manual(root, *, native_c=False, private_https_fetch=False, ssh=True):
    """The rendered manual (scripts/render-man.sh's manpages/), as image
    files under /share/man, with optional command pages selected explicitly."""
    # A no-SSH image has its own rendering (scripts/render-man.sh): the
    # names its programs print, and no SSH configuration page.
    base = pathlib.Path(root) / ("manpages" if ssh else "manpages-no-ssh")
    if not (base / "whatis").is_file():
        raise Failed(f"no rendered manual in {base}: run scripts/render-man.sh")
    omitted = set()
    if not native_c:
        omitted.add("cc")
    if not private_https_fetch:
        omitted.add("https-fetch")
    if not ssh:
        omitted.add("sshd.conf")
    files = []
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(base).as_posix()
        if relative in {f"cat1/{name}.0" for name in omitted}:
            continue
        if not ssh and relative == "cat5/sshd.conf.5":
            continue
        data = path.read_bytes()
        if relative == "whatis":
            prefixes = tuple(f"{name}(1) - ".encode("ascii") for name in omitted)
            data = b"".join(line for line in data.splitlines(keepends=True) if not line.startswith(prefixes))
            if not ssh:
                data = b"".join(line for line in data.splitlines(keepends=True) if not line.startswith(b"sshd.conf(5) - "))
        files.append((f"{MAN_ROOT}/{relative}", data))
    return files


# Targets whose boot may still be running: what the handlers below end.
LIVE_BOOTS = set()
END_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
_previous_handlers = {}


def _end_boots(signum, frame):
    """SIGTERM, SIGINT or SIGHUP to the driver: QEMU runs in its own session
    (start_new_session), so the signal does not reach it; stop() every live
    boot, then let the signal do what it did before (the default ends the
    process with that signal; SIGINT still raises KeyboardInterrupt).
    SIGKILL cannot be caught: after a SIGKILL of the driver QEMU lives
    until durable-boot.sh's own `timeout` ends it (--boot-seconds, 3000 s
    by default). That bound is disclosed, not fixed."""
    for target in list(LIVE_BOOTS):
        try:
            target.stop()
        except Exception:
            pass
    previous = _previous_handlers.get(signum, signal.SIG_DFL)
    if callable(previous):
        previous(signum, frame)
        return
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


def end_boots_on_signal():
    """Installs _end_boots for END_SIGNALS, keeping whatever was there to
    chain to. A signal the process ignores (nohup's SIGHUP) stays ignored;
    off the main thread nothing can be installed and nothing changes."""
    for signum in END_SIGNALS:
        try:
            current = signal.getsignal(signum)
            if current is _end_boots or current == signal.SIG_IGN:
                continue
            signal.signal(signum, _end_boots)
        except ValueError:
            return
        _previous_handlers[signum] = current


def descendants(pid):
    """Every live descendant of `pid`, parents before children."""
    out, frontier = [], [pid]
    while frontier:
        parent = frontier.pop(0)
        try:
            children = pathlib.Path(f"/proc/{parent}/task/{parent}/children").read_text().split()
        except OSError:
            continue
        for child in map(int, children):
            out.append(child)
            frontier.append(child)
    return out


def record_is_file(region, selected, record):
    """A file record (not a directory), readable: an empty directory also
    has no blocks and would otherwise read back as an empty file, which
    the release tool's migration then imported as one."""
    if record.get("dir"):
        return False
    try:
        absd_fs.content(region, selected, record)
        return True
    except Exception:
        return False


def target(argv):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--platform", default=str(here.parent))
    ap.add_argument("--shell", required=True)
    ap.add_argument("--qemu", default="qemu-system-x86_64 -cpu max,vendor=GenuineIntel,+rdrand")
    ap.add_argument("--backpressure-fixture", help="separately built apparatus ELF")
    ap.add_argument("--boot-seconds", type=int, default=3000)
    return AbsdTarget(ap.parse_args(argv))
