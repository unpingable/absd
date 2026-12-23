#!/usr/bin/env python3
"""Rehearse native package driver cases against the host pkg binary."""
import argparse
import gzip
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile

PLATFORM = Path(__file__).resolve().parents[1]
SCRIPTS = PLATFORM / "scripts"
BOOT_ID = "/proc/sys/kernel/random/boot_id"
DRIVER = runpy.run_path(str(SCRIPTS / "pkg-native.py"))


def emit_census():
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "stat").read_text()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        end = raw.rfind(")")
        if end < 0:
            raise RuntimeError("malformed host process stat")
        fields = raw[end + 1:].split()
        if len(fields) <= 19:
            raise RuntimeError("short host process stat")
        state = {
            "R": "running",
            "S": "waiting", "D": "waiting", "I": "waiting", "W": "waiting",
            "T": "waiting", "t": "waiting",
            "Z": "exited", "X": "exited", "x": "exited",
        }.get(fields[0])
        if state is None:
            raise RuntimeError(f"unknown host process state {fields[0]!r}")
        row = {
            "pid": int(entry.name),
            "ppid": int(fields[1]),
            "state": state,
            "incarnation": int(fields[19]),
        }
        print(json.dumps(row, separators=(",", ":")))


class SkipNewBoot(RuntimeError):
    pass


class HostClient:
    def __init__(self, native, work, port):
        self.native = native
        self.work = work
        self.port = port

    def trust(self, public):
        pass

    def run(self, key, command, stdin=b"", extra=(), timeout=180):
        # The driver's completion sentinel (`CMD && /bin/echo NONCE`): run CMD, then append the nonce on success.
        inner, _, nonce = command.partition(" && /bin/echo ")
        if nonce:
            status, out, err = self.run(key, inner, stdin, extra, timeout)
            return status, out + (f"{nonce}\n".encode() if status == 0 else b""), err
        result = subprocess.run(
            ["/bin/sh", "-c", self.native.map_command(command)],
            input=stdin, capture_output=True, timeout=timeout, env=self.native.environment(),
        )
        out = result.stdout
        if self.native.fault == "format-status" and command == "/bin/pkg status":
            out = b"clean\n"
        elif self.native.fault == "launcher-census" and command == "/bin/ps -A --json":
            rows = [json.loads(line) for line in out.splitlines()]
            for row in rows:
                row["incarnation"] += 1
            out = b"".join(json.dumps(row, separators=(",", ":")).encode() + b"\n" for row in rows)
        return result.returncode, out, result.stderr


class HostTarget:
    def __init__(self, native):
        self.native = native
        self.port = 0

    def identity(self):
        return {"receive_prepared": True, "entropy": "ok", "public": "host"}

    def start(self, fresh=False):
        if self.native.boot_wrap is None:
            raise SkipNewBoot()
        self.native.rebooted = True
        return self.identity()

    def stop(self):
        self.native.cleanup()


class HostNative(DRIVER["Native"]):
    def __init__(self, root, work, pkg, ls, runner, boot_wrap, fault=None):
        super().__init__(root, work)
        self.pkg = pkg
        self.ls = ls
        self.runner = runner
        self.boot_wrap = boot_wrap
        self.fault = fault
        self.home = work / "home" / "operator"
        self.rebooted = False
        self.processes = []
        self.key = work / "host-client-key"
        self.tools = {name: shutil.which(name) for name in ("cat", "mkdir", "rm")}

    def setup(self, fixture_shell=False):
        require(not fixture_shell, "host rehearsal does not provide a fixture shell")
        self.home.mkdir(parents=True)
        self.target = HostTarget(self)
        self.sm = {"Client": lambda work, port: HostClient(self, work, port)}
        self.client = self.sm["Client"](self.work / "client", self.target.port)
        self.client.work.mkdir()
        self.client.trust(self.target.identity()["public"])
        self.payload = (b"package management makes versions visible\n" * 10000) + bytes(range(256)) * 100
        (self.home / "input.bin").write_bytes(self.payload)
        (self.home / "canary").write_bytes(b"package sibling canary\n")
        self.record("boot", self.target.identity())
        # Absence checks in V4 and V6 rely on a listing seeing dotfiles.
        hidden = self.home / ".patch-listing-control"
        hidden.touch()
        try:
            require(self.listing("hidden-entry-control", "/home/operator").get(hidden.name) == "-",
                    "listing hid a package temporary file")
        finally:
            hidden.unlink()

    def environment(self):
        return dict(
            os.environ,
            ABSD_PKG_TEST_HOME=str(self.home),
            ABSD_PKG_TEST_RUNNER=str(self.runner),
        )

    def pkg_command(self):
        prefix = self.boot_wrap if self.rebooted else []
        return [*prefix, str(self.pkg)]

    def map_command(self, command):
        if command.strip() == "shutdown":
            return ":"
        if command == "/bin/ps -A --json":
            return shlex.join([sys.executable, "-B", "-I", str(Path(__file__).resolve()), "--census"])
        if command.startswith("/bin/ls "):
            # Exercise the actual ABSD ls option parser and listing format in
            # its host build, including hiding dotfiles unless asked for them.
            _, *options, path = shlex.split(command)
            require(path == "/home" or path == "/home/operator" or path.startswith("/home/operator/"),
                    f"unmapped ls path {path!r}")
            host = self.home.parent.parent / path.removeprefix("/")
            return shlex.join([str(self.ls), *options, str(host)])
        mapped = command.replace("/home/operator", shlex.quote(str(self.home)))
        mapped = mapped.replace("/bin/pkg", shlex.join(self.pkg_command()))
        for name, tool in self.tools.items():
            require(tool is not None, f"host tool is unavailable: {name}")
            mapped = mapped.replace(f"/bin/{name}", shlex.quote(tool))
        return mapped

    def start(self, label, command, stdin=subprocess.PIPE):
        process = subprocess.Popen(
            ["/bin/sh", "-c", self.map_command(command)],
            stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.environment(),
        )
        self.processes.append(process)
        (self.records / f"session-{label}.json").write_text(json.dumps({"pid": process.pid, "command": command}) + "\n")
        return process

    def put(self, path, name=None):
        destination = self.home / (name or path.name)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)

    def guest_file(self, path):
        prefix = "/home/operator/"
        require(path.startswith(prefix), f"host rehearsal cannot read guest path {path!r}")
        candidate = self.home / path[len(prefix):]
        return candidate.read_bytes() if candidate.is_file() else None

    def wait_clean_halt(self):
        pass

    def finish(self, message):
        # The driver's own verdict line names native evidence; a host rehearsal never prints it.
        (self.work / "RESULT.json").write_text(json.dumps(self.outcomes, indent=2) + "\n")
        self.completed = message

    def stop(self):
        self.target.stop()

    def cleanup(self):
        for process in self.processes:
            if process.poll() is None and process.stdin is not None:
                try:
                    process.stdin.close()
                except BrokenPipeError:
                    pass
        for process in self.processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()


require = DRIVER["require"]


def build_archives(root):
    fixtures = runpy.run_path(str(SCRIPTS / "test-pkg.py"))
    for variant, revision in (("stock", 1), ("fastest", 2)):
        program = fixtures["elf"](revision)
        metadata, receipt = fixtures["manifest"](program, version=json.dumps(f"1.3.2-{variant}"))
        entries = [
            ("absd-package.toml", 0o644, metadata),
            ("root/bin/minigzip", 0o755, program),
            ("root/ARTIFACT.json", 0o644, receipt),
        ]
        (root / f"minigzip-{variant}.tgz").write_bytes(gzip.compress(fixtures["ustar"](entries), mtime=0))


def make_boot_wrap(root, pkg):
    executable = shutil.which("bwrap")
    if executable is None:
        return None
    current = Path(BOOT_ID).read_text().strip().replace("-", "")
    replacement = "0" * 31 + "1" if current != "0" * 31 + "1" else "0" * 31 + "2"
    fake = root / "new-boot-id"
    fake.write_text(replacement + "\n")
    wrap = [executable, "--dev-bind", "/", "/", "--ro-bind", str(fake), BOOT_ID]
    try:
        result = subprocess.run(
            [*wrap, "/bin/cat", BOOT_ID], capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0 or result.stdout.strip() != replacement:
        return None
    return wrap


def expect_red(name, operation, message):
    try:
        operation()
    except RuntimeError as error:
        require(message in str(error), f"{name}: wrong driver failure: {error}")
    else:
        raise RuntimeError(f"{name}: mutated rehearsal unexpectedly passed")
    print(f"RED {name}")


def main():
    if sys.argv[1:] == ["--census"]:
        emit_census()
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pkg", type=Path, required=True)
    parser.add_argument("--ls", type=Path, required=True, help="host build of the ABSD ls binary")
    args = parser.parse_args()
    pkg = args.pkg.resolve(strict=True)
    ls = args.ls.resolve(strict=True)
    require(pkg.is_file() and os.access(pkg, os.X_OK), f"host pkg is not executable: {pkg}")
    require(ls.is_file() and os.access(ls, os.X_OK), f"host ABSD ls is not executable: {ls}")
    require(HostNative.call is DRIVER["Native"].call, "host adapter replaced the driver's call method")
    require(HostNative.format_recovery is DRIVER["Native"].format_recovery,
            "host adapter replaced format_recovery")
    require(HostNative.run_identity is DRIVER["Native"].run_identity,
            "host adapter replaced run_identity")

    with tempfile.TemporaryDirectory(prefix="pkg-native-rehearsal-") as temporary:
        root = Path(temporary)
        build_archives(root)
        runner = root / "gzip-runner"
        gzip_program = shutil.which("gzip")
        require(gzip_program is not None, "host gzip is unavailable")
        runner.write_text(f"#!/bin/sh\nexec {shlex.quote(gzip_program)} -c\n")
        runner.chmod(0o755)
        boot_wrap = make_boot_wrap(root, pkg)

        for name, method in (("format-recovery", "format_recovery"), ("run-identity", "run_identity")):
            work = root / f"work-{name}"
            work.mkdir()
            native = HostNative(root, work, pkg, ls, runner, boot_wrap)
            try:
                getattr(native, method)()
            except SkipNewBoot:
                require(name == "run-identity", "unexpected new-boot skip")
                print(f"PARTIAL rehearsal {name}: new boot not rehearsed (host cannot change boot id)")
                continue
            require(getattr(native, "completed", "").startswith("PASS native"), f"{name}: driver did not reach its verdict")
            print(f"HOST REHEARSAL PASS {name} (host pkg, faked guest boundary; not native evidence)")

        controls = (
            ("format-status", "format_recovery", "missing format status differs"),
            ("launcher-census", "run_identity", "record's launcher incarnation is not the launcher's census row"),
        )
        for name, method, message in controls:
            work = root / f"work-red-{name}"
            work.mkdir()
            native = HostNative(root, work, pkg, ls, runner, boot_wrap, fault=name)
            expect_red(name, getattr(native, method), message)


if __name__ == "__main__":
    main()
