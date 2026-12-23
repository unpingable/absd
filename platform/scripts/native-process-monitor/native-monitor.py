#!/usr/bin/env python3
"""Build the Bob media or exercise the monitor using the accepted #162 transport."""
import importlib.util
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

mode, stage_arg = sys.argv[1:]
stage = Path(stage_arg).resolve()
root = stage / "platform"
sys.path.insert(0, str(root / "scripts"))
spec = importlib.util.spec_from_file_location("accepted", stage / "accepted-accounting.py")
accepted = importlib.util.module_from_spec(spec)
spec.loader.exec_module(accepted)
served = accepted.served
require = accepted.require


class Target(accepted.Target):
    with_console = False

    def files(self, authorized):
        return [
            ("/ssh/authorized_keys", authorized.encode()),
            ("/ssh/local-login", (stage / "local-login").read_bytes()),
        ] + [(f"/bin/{name}", (root / "commands" / name).read_bytes()) for name in
             ("absd-sh", "ps", "absd-top", "monitor-fixture")] + [
            ("/bin/monitor-next", (root / "commands" / "monitor-fixture").read_bytes()),
        ]

    def iso(self, step, worker, input_bytes=b"", options="", server="", release=True):
        del release
        digest = accepted.fingerprint(input_bytes)
        local = bool(server and self.with_console)
        variant = "-console" if local else ""
        path = stage / "isos" / f"{step}{variant}-{digest}.iso"
        if mode == "prepare":
            source = self.work / f"{digest}.input"
            source.write_bytes(input_bytes)
            subprocess.run([
                *served.kernel_make(release=True), "-C", str(self.kernel), "durable-iso",
                "BLOCK_DEVICE=nvme", f"DURABLE_STEP={step}",
                f"EXTERNAL_USER_ELF={worker}", f"EXTERNAL_INPUT={source}",
                f"FILE_SERVER_ELF={server}", f"DURABLE_OPTIONS={options}",
                f"LOGD_ELF={root / 'absd-logd.elf' if server else ''}",
                f"ABSD_LOCAL_CONSOLE={int(local)}",
            ], check=True)
            shutil.copyfile(self.kernel / "build" / "durable" / f"absd-durable-{step}.iso", path)
        require(path.is_file(), f"missing prepared ISO {path}")
        return path


SGR = re.compile(rb"\x1b\[[0-9;]+m")
GRID_NAMES = set(
    b"processes idle-processes tree filters columns exited-selection why owe alibi who custody services "
    b"pressure pressure-holders holder-details resources authority authority-evidence".split()
)


SCOPES = ("system", "account-local")
CHOOSER_PID_ON = b"1 [x] PID"
CHOOSER_PID_OFF = b"1 [ ] PID"
DISTRESS = re.compile(
    rb"ABSD PANIC|KERNEL FAULT vector=|SERVED SERVICE FAULT|"
    rb"SERVED SHUTDOWN (?:ESCALATED|ESCALATION REFUSED|STREAM FAILED|UNREAPED|FINALIZE FAILED)|"
    rb"FSD ESCROW END unresolved|RELEASE REFUSED|absd-top: |panicked at"
)


def ship_cells(worker, scope):
    grids = stage / "grids"
    grids.mkdir(exist_ok=True)
    require(worker.count(f"MONITOR SCOPE {scope}\n".encode()) == 1, "scope did not match")
    records = {}
    expected_names = GRID_NAMES | ({b"service-alibi"} if scope == "system" else set())
    for marker in (b"GRID", b"SGR"):
        pattern = rb"(?ms)^MONITOR " + marker + rb" ([\w-]+) BEGIN\n(.*?)^MONITOR " + marker + rb" \1 END$"
        bodies = {}
        for name, body in re.findall(pattern, worker):
            require(name not in bodies and body.count(b"\n") == 24, "invalid or duplicate cell grid")
            bodies[name] = body
        require(set(bodies) == expected_names, f"incomplete {marker!r} grids for {scope}: {set(bodies)}")
        records[marker] = bodies
    for name, body in records[b"SGR"].items():
        plain = records[b"GRID"][name]
        unstyled = SGR.sub(b"", body)
        require(all(len(row) == 80 for row in unstyled.splitlines()), f"bad width for {name!r}")
        require(plain == b"\n".join(row.rstrip() for row in unstyled.splitlines()) + b"\n",
                f"attributes do not match the text grid for {name!r}")
        stem = f"{scope}-{name.decode()}"
        (grids / (stem + ".sgr.txt")).write_bytes(body)
        (grids / (stem + ".txt")).write_bytes(plain)
    reuse = re.findall(
        rb"(?m)^MONITOR REUSE boot=([a-f0-9]{32}) old=(\d+) successor=(\d+) slot=(\d+) issue=(\d+)$",
        worker,
    )
    require(len(reuse) == 1, "missing or ambiguous reuse witness")
    boot, old, successor, slot, issue = reuse[0]
    require(old != successor, "the successor retained the old incarnation")
    grids_text = records[b"GRID"]
    holder = re.findall(rb"(?m)^MONITOR HOLDER name=monitor-fixture pid=(\d+) successor=monitor-next$", worker)
    require(len(holder) == 1, "missing incarnation-bound holder witness")
    identity = b"monitor-fixture PID " + holder[0]
    for name, resource in (
        (b"custody", b"retire FSD escrow"),
        (b"resources", b"FSD lease #" + issue),
        (b"authority", b"FSD lease #" + issue),
    ):
        rows = [row for row in grids_text[name].splitlines()
                if row[:3] in (b">! ", b" ! ", b"   ") and resource in row
                and identity in row]
        require(len(rows) == 1 and b"monitor-next" not in rows[0], f"{scope} lost the old holder in {name!r}")
    claims = {
        b"custody": (b"Known: FSD escrow / unsettled / payer", b"Blocking step: retire FSD escrow",
                     b"SIZE", b"AGE", b"no source"),
        b"exited-selection": (b"inc " + old, b"Exited inc " + old),
        b"filters": (b"Personality native", b"Session disabled"),
        b"tree": (b"+-",),
        b"columns": (CHOOSER_PID_ON,),
        b"authority-evidence": (b"Known payer", b"Authority:"),
        b"pressure-holders": (b"PID/INC",),
        b"why": (b"Observed state: unsettled.", b"Blocking step: retire FSD escrow", b"Cause undetermined"),
        b"owe": (b"Obligation: unsettled.", b"Still due: retire FSD escrow"),
        b"who": (b"Known payer: FSD", b"Authority: FSD lease #" + issue, b"Source: parent lease"),
        b"alibi": (b"Exact item observed. Cannot exclude a cause.",),
    }
    idle = grids_text[b"idle-processes"]
    cpu = re.search(rb"CPU \[[|.]+\] (\d+\.\d)%", idle)
    require(cpu and float(cpu[1]) < 50, f"unexpected CPU use after busy workload stopped: {scope}")
    if scope == "account-local":
        claims[b"pressure"] = (b"Requires Diagnostics READ",)
        claims[b"services"] = (b"Requires Diagnostics READ",)
        require(b" live handles" not in grids_text[b"pressure"] and
                b" free / " not in grids_text[b"pressure"], "account scope leaked global totals")
    else:
        claims[b"service-alibi"] = (b"Cannot exclude a cause", b"sshd")
    for name, markers in claims.items():
        for claim in markers:
            require(claim in grids_text[name], f"missing {scope} {name!r} text {claim!r}")
    findings = {
        b"why": rb"Why \{[^\n]*class: 3, blocker: Some\(2\)[^\n]*",
        b"owe": rb"Owe \{ class: 3, blocker: Some\(2\)[^\n]*",
        b"alibi": rb"Alibi\(NotExcluded\)",
        b"who": rb"Who \{ payer: Provider\(FsdAccount [^\n]+source: Lease [^\n]+",
    }
    exact_findings = {}
    for q, finding in findings.items():
        exact = re.findall(
            rb"(?m)^MONITOR EXACT " + q + rb" boot=" + boot + rb" inc=" + old +
            rb" issue=" + issue + rb" finding=(" + finding + rb")$", worker
        )
        require(len(exact) == 1, f"missing exact old {q!r} read")
        exact_findings[q] = exact[0]
        grid = grids_text[q]
        ticks = re.search(rb"Evidence: item tick (\d+); table tick (\d+)\.", grid)
        require(b"Custody > FSD escrow (inc " + old + b") > " + q in grid and
                b">!" in grid and b"retire FSD escrow" in grid and
                ticks and int(ticks[1]) >= int(ticks[2]) and
                b"CPU%" not in grid and b"Nothing outstanding" not in grid,
                f"{scope} {q!r} lost the held custody context or exact read")
    who = re.search(
        rb"FsdAccount \{ root_pid: (\d+), slot: (\d+), issue: (\d+) \}\).*"
        rb"issuer_pid: (\d+), issuer_issue: (\d+), source_pid: (\d+), "
        rb"source: Lease \{ slot: (\d+), issue: (\d+) \}", exact_findings[b"who"],
    )
    require(who, "missing precise payer or issuer edge in Who finding")
    pid, slot_id, payer_issue, issuer, issuer_issue, source, source_slot, source_issue = who.groups()
    for line in (
        b"Known payer: FSD " + slot_id + b"/" + payer_issue + b" (account PID " + pid + b")",
        b"Authority: FSD lease #" + issue + b", issuer PID " + issuer + b" #" + issuer_issue,
        b"Source: parent lease " + source_slot + b"/" + source_issue + b", actor PID " + source,
    ):
        require(line in grids_text[b"who"], "Who grid differs from the recorded payer or edge")
    def pressure_counts(resource):
        # At the fixture's 80 columns the RESOURCE cell starts after the
        # three marker cells. Ignore the title and detail pane below the table.
        lines = [line for line in grids_text[b"pressure"].splitlines()
                 if line[3:23].rstrip() == resource]
        require(len(lines) == 1, f"missing or duplicate pressure row {resource!r}")
        return lines[0].split()[-3:]

    for resource in (b"Handles", b"Device backing / DMA"):
        require(pressure_counts(resource) == [b"?"] * 3,
                f"{resource!r} has unsupported counts")
    for resource in (b"Physical frames", b"Pipes / FSD escrow"):
        require(pressure_counts(resource)[-2] == b"?",
                f"{resource!r} has an unsupported reserve count")
    require(b"\x1b[0;1;33m" in records[b"SGR"][b"custody"], "custody warning color missing")
    require(b"\x1b[7m" in records[b"SGR"][b"processes"], "process selection reverse missing")
    return boot, old, successor, slot, issue


def judge_fixture(worker, guest_boot):
    require(not DISTRESS.search(worker), "distress in fixture output")
    system = b"MONITOR SCOPE system\n"
    local = b"MONITOR SCOPE account-local\n"
    release = b"MONITOR RELEASE "
    require(all(worker.count(marker) == 1 for marker in (system, local, release)),
            "missing or duplicate scope or release marker")
    before, _, rest = worker.partition(system)
    first, local_marker, rest = rest.partition(local)
    second, release_marker, tail = rest.partition(release)
    require(not before and local_marker and release_marker and
            first.endswith(b"MONITOR SCOPE OK system\n") and
            second.endswith(b"MONITOR SCOPE OK account-local\n"),
            "both scopes must finish before release")
    witness = ship_cells(system + first, "system")
    require(witness == ship_cells(local + second, "account-local"),
            "scopes observed different incarnations, issues or slots")
    boot, old, _, _, issue = witness
    require(boot.decode() == guest_boot, "fixture witness belongs to another boot")
    key = b"inc=" + old + b" issue=" + issue + b"\n"
    require(tail == key + b"MONITOR RETIRED system " + key +
            b"MONITOR RETIRED account-local " + key + b"MONITOR FIXTURE OK\n",
            "missing retirement of the selected lease after both scopes observed it")


def ssh_pty(client, scope):
    os.environ["TERM"] = "xterm"
    tty = client.terminal(stage / "ordinary", extra=("-l", "operator"))
    try:
        tty.resize(24, 80)
        require(tty.wait_raw(15), "SSH terminal never entered raw mode")
        require(tty.expect(b"absd$ ", 20), "SSH shell prompt missing")
        args = b" --account-local" if scope == "account-local" else b""
        tty.type(b"/bin/absd-top" + args + b"\r")
        require(tty.expect(b"Nothing outstanding at tick", 15), "monitor did not open over SSH")
        require(tty.expect(b"Account-local" if args else b"System", 8), "unexpected SSH scope")
        tty.type(b"\x1bOP")
        require(tty.expect(b"Selection follows boot", 8), "F1 help did not open")
        tty.type(b"\x7f2\x1b[B")
        require(tty.expect(b"\x1b[7m>", 8), "grouped keys did not highlight a process")
        tty.type(b"\x1bOPr")
        require(tty.expect(b"Selection follows boot", 8), "grouped F1 did not open help")
        tty.type(b"\x7f\x1bORmonitor\r")
        tty.resize(7, 30)
        require(tty.expect(b"Enlarge terminal", 8), "SSH resize did not arrive")
        tty.resize(24, 80)
        require(tty.expect(b"/ monitor", 8), "search did not survive SSH resize")
        tty.type(b"\x1b[17~c")
        require(tty.expect(CHOOSER_PID_ON, 8), "column chooser missing")
        tty.type(b"1")
        tty.type(b"\x1b[21~")
        require(tty.expect(b"\x1b[?1049l", 8), "monitor did not leave preferences panel")
        require(tty.expect(b"absd$ ", 8), "foreground did not return after saving preferences")
        tty.type(b"/bin/absd-top" + args + b"\r")
        require(tty.expect(b"Nothing outstanding at tick", 15), "monitor did not reopen")
        require(tty.expect(b"Account-local" if args else b"System", 8), "wrong reopened scope")
        tty.type(b"2")
        require(tty.expect(b"STATE^", 8), "sort preference did not survive reopening")
        tty.type(b"c")
        require(tty.expect(CHOOSER_PID_OFF, 8), "column preference did not survive reopening")
        tty.type(b"1\x7f<")
        tty.type(b"\x1b[21~")
        require(tty.expect(b"\x1b[?1049l", 8), "SSH monitor did not leave alternate screen")
        require(tty.expect(b"absd$ ", 8), "SSH foreground did not return")
        tty.type(b"exit\r")
        require(tty.wait(8) == 0, "SSH interactive command did not end")
    finally:
        tty.close()
        (stage / f"ssh-pty-{scope}.log").write_bytes(tty.shown)
    print(f"MONITOR SSH PTY {scope} keypad, search, grouped keys, resize, preference reopening and foreground release observed", flush=True)


def framebuffer_sample():
    path = stage / "framebuffer-sample.ppm"
    qmp = served.Qmp(str(stage / "display.sock"), time.monotonic() + 5)
    try:
        qmp.execute("screendump", filename=str(path))
    finally:
        qmp.close()
    spec = importlib.util.spec_from_file_location("fb_decode", stage / "kernel-run/scripts/laptop-boot.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rows = module.Screen().decode(path)
    grid = "\n".join(rows) + "\n"
    (stage / "framebuffer-grid.txt").write_text(grid)
    require(re.search(r"\[(?:\?1049h|2J|1;1H|0;1;7m)", grid),
            "framebuffer sample did not expose literal escape text")
    print("MONITOR FRAMEBUFFER displayed the escape sequence bytes as console glyphs", flush=True)


def local_console():
    spec = importlib.util.spec_from_file_location("local_console", root / "scripts/local-console-acceptance.py")
    console_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(console_module)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    with sock:
        sock.connect(str(stage / "console.sock"))
        console = console_module.Console(sock, timeout=25)
        console.send(b"\x1dr")
        console.expect(b"operator token: ")
        console.send((stage / "local-token").read_bytes().strip() + b"\r")
        console.expect(b"Signed in.")
        console.expect(b"absd$ ")
        for scope, args in (("system", b""), ("account-local", b" --account-local")):
            console.send(b"/bin/absd-top --dump" + args + b"\r")
            plain = console.expect(b"ABSD TOP") + console.expect(b"absd$ ")
            require(b"Nothing outstanding at tick" in plain, f"missing clean console snapshot for {scope}")
            require((b"Account-local" if args else b"System") in plain, "unexpected console dump scope")
            (stage / f"console-dump-{scope}.log").write_bytes(plain)
        console.send(b"/bin/absd-top\r")
        console.expect(b"Nothing outstanding at tick")
        console.expect(b"F10")
        try:
            framebuffer_sample()
        except Exception as error:
            print(f"MONITOR FRAMEBUFFER INDETERMINATE: {error}", flush=True)
        console.send(b"?")
        console.expect(b"Selection follows boot")
        console.send(b"q")
        console.expect(b"\x1b[?1049l")
        console.expect(b"absd$ ")
        start = time.monotonic()
        console.send(b"/bin/monitor-fixture console\r")
        console.expect(b"MONITOR CONSOLE BEGIN")
        raw = console.expect(b"delta_ticks=") + console.expect(b"\n")
        elapsed = time.monotonic() - start
        for marker in (b"\x1b[?1049h", b"\x1b[?25l", b"\x1b[2J", b"\x1b[1;1H",
                       b"\x1b[0;1;7m", b"\x1b[0m", b"\x1b[?25h", b"\x1b[?1049l"):
            require(marker in raw, f"COM1 did not carry {marker!r}")
        require(raw.count(b"\x1b[2J") == 1 and b"equal_grid_bytes=0" in raw,
                "COM1 stream cleared or rewrote the stable grid")
        (stage / "console-refresh.log").write_bytes(raw)
        print(f"MONITOR COM1 full probe wall_s={elapsed:.6f}", flush=True)
        console.expect(b"absd$ ")
        console.send(b"exit\r")
        console.expect(b"Session ended.")


def main():
    qemu = "qemu-system-x86_64 -accel kvm -cpu host -smp 1 -M q35,kernel-irqchip=split"
    target = Target(SimpleNamespace(kernel=stage / "kernel-run", platform=root,
        shell=root / "commands/absd-sh", qemu=qemu, boot_seconds=150))
    work = stage / ("inputs" if mode == "prepare" else "guest")
    work.mkdir(mode=0o700)
    target.work = work
    public = (stage / "ordinary.pub").read_text()
    if mode == "prepare":
        (stage / "isos").mkdir()
        files = target.installed(public) + served.ssh_absd.storage_fence_state.fresh_files()
        for step, entries in served.ssh_absd.em.import_plan(files):
            target.iso(step, root / "fixture-import.elf", served.ssh_absd.em.stream(entries))
        target.sshd_iso()
        target.with_console = True
        target.sshd_iso()
        return
    require(mode == "run", "use prepare or run")
    def ssh(command, client, log=None):
        code, out, err = client.run(stage / "ordinary", command, extra=("-l", "operator"), timeout=30)
        print(f"{command!r} exit={code} stderr={err!r}", flush=True)
        if log is not None:
            (stage / log).write_bytes(out + err)
        require(code == 0 and not err, f"{command} failed")
        return out

    def start(**kwargs):
        boot = target.start(**kwargs)
        client = served.sm.Client(work, target.port)
        client.trust(boot["public"])
        return client

    def finalize(client, boot, variant):
        ssh("shutdown -p now", client, f"shutdown-{variant}.log")
        accepted.clean_halt(target, target.status(45), boot)
        guard = served.ssh_absd.storage_fence_state
        fence = target.tree().get(guard.PATH, b"")
        require(guard.parse(fence) == "clean", "retained storage fence differs from clean halt")
        (stage / f"storage-fence-{variant}.txt").write_bytes(fence)

    def boot_id(client, variant):
        return accepted.same_init_custody(
            ssh("/bin/ps --init-status", client, f"init-{variant}.log"),
            ssh("svc status sshd", client, f"sshd-{variant}.log"),
        )

    def check_logs():
        for path in [*stage.glob("*.log"), *work.glob("*.worker.log"), *work.glob("*.serial.log")]:
            require(not DISTRESS.search(path.read_bytes()), f"distress in {path}")

    try:
        target.setup(work, public)
        client = start(fresh=True)
        boot = boot_id(client, "ssh")
        failures = []
        try:
            mono = ssh("NO_COLOR=1 /bin/absd-top --account-local --dump-sgr", client, "ssh-no-color.log")
            require(b"Account-local" in mono and b"\x1b[0;1;7m" in mono, "mono snapshot does not carry attributes")
            require(not re.search(rb"\x1b\[(?:[0-9;]*;)?(?:3[0-7]|4[0-7]|9[0-7])m", mono), "NO_COLOR emitted a palette color")
            try:
                worker = ssh("/bin/monitor-fixture", client, "monitor-worker.log")
                judge_fixture(worker, boot)
            except (RuntimeError, OSError, subprocess.SubprocessError) as error:
                failures.append(f"custody fixture: {error}")
                print(f"NATIVE MONITOR CHECK FAILED {failures[-1]}", flush=True)
            for scope in SCOPES:
                try:
                    ssh_pty(client, scope)
                except (RuntimeError, OSError, subprocess.SubprocessError) as error:
                    failures.append(f"{scope} SSH PTY: {error}")
                    print(f"NATIVE MONITOR CHECK FAILED {failures[-1]}", flush=True)
        finally:
            finalize(client, boot, "ssh")
        accepted.scan_logs(work)
        check_logs()
        if not failures:
            print("NATIVE MONITOR WORKLOAD PASS", flush=True)

        # Local-console init intentionally ends physical worker capture at the
        # prompt. This boot tests the separate serial display and does not
        # assert that the omitted sshd runtime output is complete.
        target.with_console = True
        serial_qemu = qemu.replace("qemu-system-x86_64", str(stage / "serial-qemu.py"), 1)
        client = start(qemu_extra=f"{serial_qemu} -qmp unix:{stage / 'display.sock'},server=on,wait=off")
        boot = boot_id(client, "console")
        try:
            local_console()
        finally:
            finalize(client, boot, "console")
        require("EXTERNAL OUTPUT SPLIT" in target.serial(), "missing local capture boundary")
        check_logs()
        print("NATIVE MONITOR COM1 OBSERVED, SSHD WORKER COVERAGE LIMITED AT LOCAL PROMPT", flush=True)
        require(not failures, f"unresolved native checks: {failures}")
    finally:
        target.stop()
        check_logs()


if __name__ == "__main__":
    main()
