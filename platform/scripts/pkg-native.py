#!/usr/bin/env python3
"""Build package fixtures and exercise native package management on ABSD."""
import argparse
import difflib
import gzip
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import random
import re
import runpy
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import tomllib

PLATFORM_COMMIT = os.environ.get("ABSD_PKG_PLATFORM_COMMIT")
# The paired kernel from the Preview 4 composition.
KERNEL_COMMIT = os.environ.get("ABSD_PKG_KERNEL_COMMIT", "54a0a9efa0c1f8d7711d3307a255adc17bb4619a")
UTILS_COMMIT = "4606e24a1bcf4296222e881a18d5637460711be2"
TARGET = "x86_64-unknown-absd"
STRICT = ("-T", "-o", "IdentityAgent=none", "-o", "ForwardAgent=no", "-l", "operator")
PENDING_MARKER = b"pkg fixture: pending-selection created before write"
# ps -A --json state names (runtime/src/observation.rs); pkg treats every non-terminal state as live.
LIVE_STATES = {"starting", "runnable", "running", "waiting", "terminating"}
TERMINAL_STATES = {"exited", "faulted", "killed"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return sha256(data).hexdigest()


def run(argv, cwd=None, env=None, log=None):
    if log:
        with log.open("a") as stream:
            result = subprocess.run(argv, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT, text=True)
    else:
        result = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(map(str, argv))}")
    return result


def package_args(kind, output, version, source, toolchain):
    return ["--output", output, "--version", version, "--source", source, "--toolchain", toolchain,
            "--release", "dev", "--kernel-abi", "2", "--app-abi", "1", "--c-abi", "2",
            "--fsd-protocol", "3", "--fs-format", "2"]


def named_replacement_fixture():
    source = b"int main(void)\n{\n    return 1;\n}\n"
    expected = source.replace(b"    return 1;", b"    return 2;")
    require(expected != source, "named replacement fixture did not change the source")
    change = "".join(difflib.unified_diff(source.decode().splitlines(keepends=True),
                                          expected.decode().splitlines(keepends=True),
                                          fromfile="a/source.c", tofile="b/source.c")).encode()
    canary = b"package sibling canary\n"
    replacement = b"unnominated replacement\n"
    canary_change = "".join(difflib.unified_diff(canary.decode().splitlines(keepends=True),
                                                 replacement.decode().splitlines(keepends=True),
                                                 fromfile="a/canary", tofile="b/canary")).encode()
    return source, expected, change, canary_change


def make_near_archive(source, destination):
    raw = source.read_bytes()
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw)), mode="r:") as archive:
        members = {member.name: (member.mode, archive.extractfile(member).read()) for member in archive if member.isfile()}
    manifest = tomllib.loads(members["absd-package.toml"][1].decode())
    padding = random.Random(269).randbytes(3_400_000)
    manifest["version"] = "1.3.2-interruption"
    for index in range(120):
        start = index * len(padding) // 120
        end = (index + 1) * len(padding) // 120
        manifest["files"][f"root/nested-{index:03d}/a/b/padding.bin"] = digest(padding[start:end])
    lines = ["format = 1"] + [f"{key} = {json.dumps(value) if isinstance(value, str) else str(value).lower() if isinstance(value, bool) else value}"
                              for key, value in manifest.items() if key not in {"format", "files"}]
    lines += ["", "[files]"] + [f"{json.dumps(name)} = \"{value}\"" for name, value in manifest["files"].items()]
    members["absd-package.toml"] = (0o644, ("\n".join(lines) + "\n").encode())
    for index in range(120):
        start = index * len(padding) // 120
        end = (index + 1) * len(padding) // 120
        members[f"root/nested-{index:03d}/a/b/padding.bin"] = (0o644, padding[start:end])
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        for name, (mode, data) in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.mode, info.size, info.mtime, info.uid, info.gid, info.uname, info.gname = mode, len(data), 0, 0, 0, "", ""
            archive.addfile(info, io.BytesIO(data))
    packed = gzip.compress(output.getvalue(), compresslevel=9, mtime=0)
    require(len(packed) <= 4 << 20 and len(output.getvalue()) <= 4 << 20, "near-bound archive exceeds package limits")
    destination.write_bytes(packed)


def build_operator_rust_ports(candidate, work, env):
    text = (candidate / "scripts/build-ports.sh").read_text()
    marker = 'ABSD_PORTS_DIR=$partial sh "$root/scripts/install-userland-ports.sh"'
    require(text.count(marker) == 1, "operator Rust-port build boundary differs")
    root_line = 'root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)'
    require(text.count(root_line) == 1, "operator Rust-port root declaration differs")
    text = text.split(marker)[0].replace(root_line, "root=" + shlex.quote(str(candidate)))
    text += 'rm -rf "${root:?}/ports"\nmv "$partial" "$root/ports"\nprintf \'%s\\n\' "ABSD RUST PORTS BUILT FOR PACKAGE FIXTURE"\n'
    script = work / "build-rust-ports.sh"
    script.write_text(text)
    run(["sh", script], candidate, env, work / "operator-build.log")


def build_native_fixtures(platform, root):
    build = r'''
set -eu
root=$PWD
. "$root/scripts/inputs.sh"
absd_rust_remap
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
clang_include=$(clang -print-resource-dir)/include
env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
    ABSD_REAL_RUSTC="$toolchain/bin/rustc" ABSD_STAGED_SYSROOT="$root/.staged-sysroot" \
    RUSTC="$root/scripts/rustc-staged.sh" RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH="$root/targets" \
    CC_x86_64_unknown_absd=clang AR_x86_64_unknown_absd=llvm-ar-18 CRATE_CC_NO_DEFAULTS=1 \
    CFLAGS_x86_64_unknown_absd="--target=x86_64-unknown-none-elf -ffreestanding -nostdinc -isystem $clang_include -I$root/sqlite/include -mcmodel=large -fno-pic -O2 -ffunction-sections -fdata-sections" \
    LIBSQLITE3_FLAGS="-DSQLITE_OS_OTHER=1 -DSQLITE_OMIT_LOCALTIME -DSQLITE_OMIT_LOAD_EXTENSION -USQLITE_ENABLE_LOAD_EXTENSION" \
    cargo +1.95.0 --config "$ABSD_RUST_REMAP" build -Z build-std=core,alloc,std,panic_abort \
        --release --locked --offline --target-dir "$1/target" --features native-pkg-fixtures \
        --bin absd_sh --bin pkg --bin pkg_ro_fixture
llvm-strip-18 -o "$1/absd-sh" "$1/target/x86_64-unknown-absd/release/absd_sh"
llvm-strip-18 -o "$1/pkg-pending-fixture" "$1/target/x86_64-unknown-absd/release/pkg"
llvm-strip-18 -o "$1/pkg-ro-fixture" "$1/target/x86_64-unknown-absd/release/pkg_ro_fixture"
'''
    fixtures = root / "pkg-native-fixtures"
    fixtures.mkdir(exist_ok=True)
    run(["sh", "-c", build, "build-native-pkg-fixtures", fixtures], platform, log=root / "prepare.log")
    require(PENDING_MARKER not in (platform / "commands/pkg").read_bytes(),
            "pending stop leaked into the operator package binary")
    require(b"spawn-pkg-ro" not in (platform / "commands/absd-sh").read_bytes(),
            "fixture delegation leaked into the operator shell")


def select_operator_c_ports(candidate, accepted, rebuilt, work, fixture=None):
    if isinstance(accepted, (str, Path)):
        accepted = [Path(accepted)]
    c_source = runpy.run_path(str(candidate / "scripts/c_kit_source.py"))
    buffers, selections = {}, []
    stripped_dir = work / "selected-cports"
    stripped_dir.mkdir(exist_ok=True)
    for fields in c_source["rows"](candidate):
        name, output, raw_expected, expected, length = fields[0], fields[3], fields[4], fields[5], int(fields[6])
        matches = []
        sources = [(f"accepted[{index}]", root) for index, root in enumerate(accepted)] + [("candidate", rebuilt)]
        for label, root in sources:
            path = root / output
            if path.is_file() and digest(path.read_bytes()) == raw_expected:
                matches.append((label, path))
        raw_observed = bool(matches)
        if matches:
            label, path = matches[0]
            stripped = stripped_dir / name
            run(["llvm-strip-18", "-o", stripped, path])
        else:
            require(fixture is not None and (fixture / name).is_file(),
                    f"no observed C-port build matches the canonical raw pin for {name}")
            label, path, stripped = "stripped-fixture", fixture / name, fixture / name
        buffers[name] = c_source["read_verified_cport"](stripped, expected, length)
        selections.append({"name": name, "source": label, "path": str(path), "raw_observed": raw_observed,
                           "raw_sha256": raw_expected, "stripped_sha256": expected})
    (work / "OPERATOR-C-PORTS.json").write_text(json.dumps({
        "selection": "canonical candidate userland/PORTS.tsv sha256 and length",
        "publisher_authentication": False, "ports": selections,
    }, indent=2) + "\n")
    return buffers


def prepare(root):
    global PLATFORM_COMMIT
    platform = root / "platform"
    actual = subprocess.check_output(["git", "-C", platform, "rev-parse", "HEAD"], text=True).strip()
    require(PLATFORM_COMMIT is None or actual == PLATFORM_COMMIT, "platform revision differs")
    PLATFORM_COMMIT = actual
    require(not subprocess.check_output(["git", "-C", platform, "status", "--porcelain"], text=True).strip(),
            "platform checkout is dirty")
    for name, expected in (("kernel", KERNEL_COMMIT), ("absd-utils", UTILS_COMMIT)):
        require(subprocess.check_output(["git", "-C", root / name, "rev-parse", "HEAD"], text=True).strip() == expected,
                f"{name} revision differs")
    build_native_fixtures(platform, root)
    env = dict(os.environ, ABSD_CKIT_BUILD=str(root / "ckit-build"), ABSD_CPORTS_BUILD=str(root / "cports-build"))
    kit = root / "ckit-build/kit"
    kit_commit = (kit / "BUILT-FROM").read_text().splitlines()[0].split()[1] if (kit / "BUILT-FROM").exists() else None
    if kit_commit != PLATFORM_COMMIT:
        run(["sh", platform / "scripts/build-c-kit.sh"], platform, env, root / "prepare.log")
    distfiles = root / "distfiles"
    stages = {}
    for variant, extra in (("stock", []), ("fastest", ["--zlib-fastest"])):
        stage = root / f"stage-{variant}"
        archive = root / f"minigzip-{variant}.tgz"
        if (stage / "ARTIFACT.json").exists():
            record = json.loads((stage / "ARTIFACT.json").read_text())
            if record.get("platform_commit") != PLATFORM_COMMIT:
                shutil.rmtree(stage)
                archive.unlink(missing_ok=True)
        if not (stage / "ARTIFACT.json").exists():
            run([sys.executable, "-B", "-I", platform / "scripts/ports-collection.py", "build", "minigzip",
                 "--target", TARGET, "--kit", kit, "--distfiles", distfiles, "--output", stage, *extra],
                platform, log=root / "prepare.log")
        receipt_id = digest((stage / "ARTIFACT.json").read_bytes())
        run([sys.executable, "-B", "-I", platform / "scripts/ports-collection.py", "verify", stage, receipt_id],
            platform, log=root / "prepare.log")
        if not archive.exists():
            run([sys.executable, "-B", "-I", platform / "scripts/package-artifact.py", "ports",
                 "--stage", stage, "--receipt-sha256", receipt_id,
                 *package_args("ports", archive, f"1.3.2-{variant}", "declared zlib 1.3.2", "declared clang 18")],
                platform, log=root / "prepare.log")
        stages[variant] = archive
    receipt = root / "WITNESS-ARTIFACT.json"
    receipt.write_text(json.dumps({"declared": "independent pkg authority witness", "platform_commit": PLATFORM_COMMIT}) + "\n")
    notice = root / "WITNESS-NOTICE"
    notice.write_text("Apache-2.0\n")
    witness = root / "pkg-authority-witness.tgz"
    witness.unlink(missing_ok=True)
    if not witness.exists():
        run([sys.executable, "-B", "-I", platform / "scripts/package-artifact.py", "independent",
             "--name", "pkg-authority-witness", "--executable", platform / "pkg-authority-witness.elf", "--receipt", receipt,
             "--receipt-sha256", digest(receipt.read_bytes()), "--notice", notice,
             *package_args("independent", witness, "1", "declared independent witness source", "declared Rust 1.95")],
            platform, log=root / "prepare.log")
    near = root / "minigzip-interruption.tgz"
    make_near_archive(stages["stock"], near)
    plan = {"platform": PLATFORM_COMMIT, "kernel": KERNEL_COMMIT, "utils": UTILS_COMMIT,
            "archives": {path.name: {"sha256": digest(path.read_bytes()), "bytes": path.stat().st_size}
                         for path in [*stages.values(), witness, near]}}
    (root / "native-plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    print(json.dumps(plan, indent=2))


class Native:
    def __init__(self, root, work):
        self.root = root
        self.work = work
        self.platform = root / "platform"
        self.records = work / "records"
        self.records.mkdir(parents=True)
        self.counter = 0
        self.outcomes = {}

    def record(self, name, value):
        self.outcomes[name] = value
        (self.records / f"{name}.json").write_text(json.dumps(value, indent=2) + "\n")

    def wait_clean_halt(self):
        output, _ = self.target.proc.communicate(timeout=300)
        require(self.target.proc.returncode == 0 and output.strip() == b"3", f"guest shutdown status: {output!r}")
        require("SERVED SHUTDOWN FINALIZED status=0" in self.target.serial(), "served shutdown did not finalize")
        state = self.target.tree().get(self.fence.PATH, b"")
        require(self.fence.parse(state) == "clean", "guest shutdown did not leave a clean writable guard")

    def call(self, label, command, stdin=b"", expect=None, timeout=180):
        self.counter += 1
        status, out, err = self.client.run(self.key, command, stdin=stdin, extra=STRICT, timeout=timeout)
        (self.records / f"{self.counter:03d}-{label}.stdout").write_bytes(out)
        (self.records / f"{self.counter:03d}-{label}.stderr").write_bytes(err)
        (self.records / f"{self.counter:03d}-{label}.status").write_text(f"{status}\n")
        if expect is not None:
            require(status == expect, f"{label}: status {status}, stdout={out!r}, stderr={err!r}")
        return status, out, err

    def start(self, label, command, stdin=subprocess.PIPE):
        argv = self.client.base(self.key, STRICT) + [command]
        process = subprocess.Popen(argv, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (self.records / f"session-{label}.json").write_text(json.dumps({"pid": process.pid, "command": command}) + "\n")
        return process

    def complete_call(self, label, command):
        """`command`'s stdout, known to be complete: neither ps nor pkg status ends its output with a completion
        record, and an SSH read error ends a stream early with exit 0, so a fresh nonce is echoed after a
        successful command and must close the stream."""
        nonce = os.urandom(16).hex()
        _, out, _ = self.call(label, f"{command} && /bin/echo {nonce}", expect=0)
        tail = f"{nonce}\n".encode()
        require(out.endswith(tail) and (len(out) == len(tail) or out[-len(tail) - 1:-len(tail)] == b"\n"),
                f"{label}: output is not complete: {out!r}")
        return out[:-len(tail)]

    def status_references(self, label):
        """`pkg status` run references, keyed by run name. The whole output must be pkg_store.rs status's own
        grammar, each line once: `clean` alone, or `pending STAGING` lines then `STATE ARTIFACT RUN` lines."""
        out = self.complete_call(label, "/bin/pkg status")
        text = out.decode()
        lines = text.split("\n")
        require(lines[-1] == "" and len(lines) > 1, f"{label}: status is not a terminated inventory: {out!r}")
        lines = lines[:-1]
        require(len(set(lines)) == len(lines), f"{label}: status repeats a line: {out!r}")
        references = {}
        if lines == ["clean"]:
            return references
        staging = ["pending pending-install", "pending pending-selection", "pending pending-remove"]
        # Staging lines come first, in the store's order, then references (pkg_store.rs status).
        leading = [line for line in lines if line.startswith("pending ")]
        require(lines[:len(leading)] == leading and leading == [line for line in staging if line in leading],
                f"{label}: staging lines out of the store's order: {out!r}")
        for line in lines[len(leading):]:
            # A reference-unknown line, `pending format`, or anything else is no usable inventory.
            # The run name is the record's identity (pkg_store.rs run_id): canonical launcher numbers and the
            # artifact's own 16-hex prefix; status prints the name without checking it, so the driver does.
            match = re.fullmatch(r"(pending-start|running) ([0-9a-f]{64}) ([0-9a-f]{16}-([1-9][0-9]*)"
                                 r"(?:\.([1-9][0-9]*))?-([0-9a-f]{16}))", line)
            # Launcher numbers are u64 in the store (RunRecord.parent, parent_incarnation).
            require(match and match[3] not in references and match[6] == match[2][:16]
                    and all(number is None or int(number) < 1 << 64 for number in (match[4], match[5])),
                    f"{label}: status line outside the inventory grammar: {line!r}")
            references[match[3]] = (match[1], match[2])
        return references

    def teardown(self, label, process, observed_stdout=b""):
        signalled = process.poll() is None
        if signalled:
            process.kill()
        process_out, process_err = process.communicate(timeout=20)
        # Only a SIGKILL status shows that this driver's kill ended the session (Python may skip the signal).
        self.last_killed = signalled and process.returncode == -signal.SIGKILL
        process_out = observed_stdout + process_out
        (self.records / f"session-{label}.stdout").write_bytes(process_out)
        (self.records / f"session-{label}.stderr").write_bytes(process_err)
        status, out, err = self.call(f"{label}-observed", "/bin/pkg status")
        return process_out.decode() + out.decode()

    def image_paths(self):
        """The path of every named object in the stopped image, directories included (absd_fs.tree); the ordinary
        tree() keeps regular files only, so it cannot show that a directory is absent."""
        fs = self.ssh_absd.absd_fs
        region = fs.fs_region(self.target.image, self.ssh_absd.DEVICE_SECTORS)
        return set(fs.tree(region, fs.select(region)))

    def physical(self, path):
        return self.target.physical(path)

    def guest_file(self, path):
        return self.target.tree().get(self.physical(path))

    def put(self, path, name=None):
        name = name or path.name
        batch = f"put {path} /home/operator/{name}\n"
        argv = self.client.transfer_argv("sftp", self.key, "-b", "-", "-o", "User=operator", "-o", "LogLevel=DEBUG") + ["127.0.0.1"]
        for attempt in range(3):
            result = subprocess.run(argv, input=batch, capture_output=True, text=True, timeout=120)
            if result.returncode == 0:
                break
            time.sleep(0.5 * (attempt + 1))
        require(result.returncode == 0, f"SFTP upload failed for {path}: {result.stdout} {result.stderr}")
        status, out, _ = self.call(f"sha256-{name}", f"/bin/sha256sum /home/operator/{name}", expect=0)
        guest = out.decode().split()[0]
        require(guest == digest(path.read_bytes()), f"guest/host digest differs for {path.name}")

    def install(self, path):
        status, out, err = self.call(f"install-{path.name}", f"/bin/pkg install /home/operator/{path.name} {digest(path.read_bytes())}", expect=0)
        return out.decode().strip()

    def select(self, artifact, expect=0):
        return self.call("select", f"/bin/pkg select minigzip {artifact}", expect=expect)

    def select_witness(self, artifact):
        self.call("select-witness", f"/bin/pkg select pkg-authority-witness {artifact}", expect=0)

    def compress(self, variant, output):
        self.call(f"run-{variant}", f"/bin/pkg run minigzip -- < /home/operator/input.bin > /home/operator/{output}", expect=0)
        packed = self.guest_file(f"/home/operator/{output}")
        require(packed is not None, f"{variant}: missing compressed output")
        require(gzip.decompress(packed) == self.payload, f"{variant}: independent decompression differs")
        return packed

    def setup(self, fixture_shell=False):
        private = self.work / "private"
        private.mkdir()
        self.key = private / "operator"
        self.sm = runpy.run_path(str(self.platform / "scripts/ssh-matrix.py"))
        self.sm["keygen"](self.key)
        authorized = self.key.with_suffix(".pub").read_text()
        stock = runpy.run_path(str(self.platform / "scripts/cports-matrix.py"))
        self.target = stock["CportsTarget"](argparse.Namespace(
            kernel=self.root / "kernel", platform=self.platform, shell=self.platform / "commands/absd-sh",
            qemu="qemu-system-x86_64 -enable-kvm -cpu host,vendor=GenuineIntel,+rdrand -smp 1 -m 512M",
            boot_seconds=900))
        self.target.sftp = True
        self.fence = stock["ssh_absd"].storage_fence_state
        self.target.products = [self.platform / "commands/pkg", self.platform / "commands/sha256sum",
                                self.platform / "commands/ps"]
        self.payload = (b"package management makes versions visible\n" * 10000) + bytes(range(256)) * 100
        operator = runpy.run_path(str(self.platform / "scripts/operator_image.py"))
        stock["ssh_absd"].IMAGE_BYTES = operator["IMAGE_BYTES"]
        stock["ssh_absd"].DEVICE_SECTORS = operator["DEVICE_SECTORS"]
        guest = self.work / "guest"
        guest.mkdir()
        authorized_path = guest / "authorized_keys"
        authorized_path.write_text(authorized)
        reuse = os.environ.get("ABSD_NATIVE_REUSE")
        require(not (reuse and fixture_shell), "nested carve-out requires a fresh fixture-shell image")
        if reuse:
            previous = Path(reuse)
            shutil.copy2(previous / "private/operator", self.key)
            shutil.copy2(previous / "private/operator.pub", self.key.with_suffix(".pub"))
            authorized = self.key.with_suffix(".pub").read_text()
            authorized_path.write_text(authorized)
            for name in ("absd-operator.img", "absd-operator.iso", "MANIFEST"):
                shutil.copy2(previous / "guest" / name, guest / name)
            with (self.work / "operator-build.log").open("a") as stream:
                operator["reconfigure"](self.root / "kernel", guest, self.platform / "operator/etc",
                                        keys=authorized_path, qemu=self.target.qemu, root=self.platform,
                                        log=lambda line: print(line, file=stream, flush=True))
        else:
            env = dict(os.environ, ABSD_KERNEL_RUN=str(self.root / "kernel"), ABSD_SKIP_BUILD="1", ABSD_ALLOW_MODIFIED="1",
                       ABSD_USERLAND_UPSTREAM=str(self.root / "upstream"),
                       ABSD_USERLAND_BUILD=str(self.work / "userland-build"),
                       ABSD_CKIT_BUILD=str(self.work / "ckit-build"),
                       ABSD_CPORTS_BUILD=str(self.work / "cports-build"), ABSD_QEMU=self.target.qemu)
            run(["sh", self.platform / "scripts/build-c-kit.sh"], self.platform, env, self.work / "operator-build.log")
            run(["sh", self.platform / "scripts/build-userland.sh"], self.platform, env, self.work / "operator-build.log")
            build_operator_rust_ports(self.platform, self.work, env)
            accepted = [Path(value) for value in os.environ["ABSD_OPERATOR_USERLAND"].split(os.pathsep)]
            fixture = os.environ.get("ABSD_OPERATOR_STRIPPED")
            buffers = select_operator_c_ports(self.platform, accepted, self.work / "userland-build", self.work,
                                              Path(fixture) if fixture else None)
            operator["system_files"].__globals__["c_ports_installed"] = lambda root: buffers
            if fixture_shell:
                fixture = (self.root / "pkg-native-fixtures/absd-sh").read_bytes()
                build_globals = operator["build"].__globals__
                system_files = build_globals["system_files"]

                def fixture_files(*args, **kwargs):
                    return [(path, fixture if path in ("/bin/absd-sh", "/bin/sh") else data)
                            for path, data in system_files(*args, **kwargs)]

                build_globals["system_files"] = fixture_files
            with (self.work / "operator-build.log").open("a") as stream:
                operator["build"](self.root / "kernel", guest, authorized_path, qemu=self.target.qemu,
                                  root=self.platform, log=lambda line: print(line, file=stream, flush=True),
                                  acpi_poweroff=False)
        # Preview 4 defaults served boots to accounted unless ABSD_FSD_ACCOUNTED=0. Profile-sensitive cases read
        # the profile the kernel build recorded for this exact ISO, and refuse an unrecorded one.
        profile = operator["built_fsd_accounted"](self.root / "kernel", guest / "absd-operator.iso")
        require(profile in ("0", "1"), f"no recorded FSD profile for the operator ISO: {profile!r}")
        self.accounted = profile == "1"
        # The booted ISO is a copy, so ssh_absd cannot find its kernel staging tree and would assume legacy
        # file-server slots; state the slot count of the recorded profile (as userland-matrix.py does).
        self.target.fsd_slots = 0 if self.accounted else stock["ssh_absd"].FILE_SERVER_SLOTS
        self.ssh_absd = stock["ssh_absd"]
        self.target.work = guest
        self.target.image = guest / "absd-operator.img"
        self.target.port = stock["ssh_absd"].free_port()
        self.target.sshd_iso = lambda regenerate=False: guest / "absd-operator.iso"
        self.target.tree()
        require(self.guest_file("/bin/minigzip") is None, "base image contains minigzip")
        require(self.guest_file("/bin/pkg-authority-witness") is None, "base image contains authority witness")
        identity = self.target.start(fresh=True)
        require(identity.get("receive_prepared") and identity.get("entropy") == "ok", "SSH/RDRAND readiness failed")
        self.client = self.sm["Client"](self.work / "client", self.target.port)
        self.client.work.mkdir()
        self.client.trust(identity["public"])
        input_path = self.work / "input.bin"
        input_path.write_bytes(self.payload)
        canary_path = self.work / "canary"
        canary_path.write_bytes(b"package sibling canary\n")
        self.put(input_path)
        self.put(canary_path)
        fixtures = self.root / "pkg-native-fixtures"
        if fixture_shell:
            self.put(fixtures / "pkg-ro-fixture")
        else:
            self.put(fixtures / "pkg-ro-fixture", "fsd-probe")
            self.put(fixtures / "pkg-pending-fixture")
        self.record("boot", identity)

    def authority_refusal(self, archive, artifact, mode, prefix):
        before = self.guest_file("/home/operator/.pkg/profiles/operator/minigzip")
        canary = self.guest_file("/home/operator/canary")
        for operation in (f"/bin/pkg install /home/operator/{archive.name} {digest(archive.read_bytes())}",
                          f"/bin/pkg select minigzip {artifact}"):
            status, out, err = self.call(f"deny-{mode}", prefix + operation)
            diagnostic = out + err
            require(status != 0 and (b"-13" in diagnostic or b"read-only" in diagnostic.lower()),
                    f"{mode}: refusal is not FSD's: {diagnostic!r}")
            require(self.guest_file("/home/operator/.pkg/profiles/operator/minigzip") == before,
                    f"{mode}: selection bytes changed")
            require(self.guest_file("/home/operator/canary") == canary, f"{mode}: canary changed")

    def authority_refusals(self, archive, artifact):
        canary = self.guest_file("/home/operator/canary")
        self.authority_refusal(archive, artifact, "shell-ro", "ro ")
        if not self.accounted:
            # Legacy only: the accounted default gives every native command the session's bounded spawn
            # right (W4, absd-sh(1)), so this refusal is not the accounted profile's contract.
            status, out, err = self.call("old-fixture-path-refused",
                                         "/home/operator/fsd-probe spawn-pkg-ro /bin/pkg list")
            require(status != 0 and b"pkg fixture: kernel refused spawn" in out + err,
                    "the release shell granted spawn authority at the former fixture path")
        status, out, err = self.call("deny-shell-ro-run", "ro /bin/pkg run minigzip")
        require(status != 0 and b"run reference" in err and b"writable operator store" in err,
                "read-only run did not refuse the untracked fallback")
        self.record("authority-refusals", {"shell-ro": True, "profile": "accounted" if self.accounted else "legacy",
                                          "old-fixture-path-refused": "not-applicable-accounted" if self.accounted else True,
                                          "selection_unchanged": True, "run_refused": True})
        installed = self.install(archive)
        require(installed == artifact, "full-authority install changed the artifact identity")
        self.select(artifact)
        selected = self.guest_file("/home/operator/.pkg/profiles/operator/minigzip")
        require(selected is not None and selected.decode().splitlines()[0] == artifact,
                "full-authority selection did not publish the expected raw ID")
        require(self.guest_file("/home/operator/canary") == canary, "full-authority canary changed")
        self.record("authority-full-control", {"install": True, "select": True, "canary_unchanged": True})

    def lifecycle(self):
        stock_archive = self.root / "minigzip-stock.tgz"
        fastest_archive = self.root / "minigzip-fastest.tgz"
        witness_archive = self.root / "pkg-authority-witness.tgz"
        for path in (stock_archive, fastest_archive, witness_archive):
            self.put(path)
        stock = self.install(stock_archive)
        fastest = self.install(fastest_archive)
        witness = self.install(witness_archive)
        require(stock != fastest, "stock/FASTEST artifact IDs do not differ")
        self.call("list", "/bin/pkg list", expect=0)
        for artifact in (stock, fastest, witness):
            self.call(f"info-{artifact[:8]}", f"/bin/pkg info {artifact}", expect=0)
        self.call("readonly-list", "ro /bin/pkg list", expect=0)
        self.call("readonly-info", f"ro /bin/pkg info {stock}", expect=0)
        require(not self.guest_file("/home/operator/.pkg/profiles/operator/minigzip"), "install selected implicitly")
        self.select(stock)
        self.authority_refusals(stock_archive, stock)
        self.select_witness(witness)
        status, out, err = self.call("authority-witness", "/bin/pkg run pkg-authority-witness", expect=0)
        require(b"authority-witness=PASS" in out, f"authority witness failed: {out!r} {err!r}")
        require(b"role diagnostics=false" in out and b"role net-requests=false" in out and b"role fs-request=false" in out,
                "witness observed unexpected roles")
        require(b"spawn-right=refused" in out, "package child retained the spawn right")
        self.record("startup-roles", out.decode().splitlines())
        before = self.guest_file("/home/operator/input.bin")
        status, out, err = self.call("minigzip-named-file", "cd /home/operator && /bin/pkg run minigzip input.bin")
        require(status != 0 and self.guest_file("/home/operator/input.bin") == before
                and self.guest_file("/home/operator/input.bin.gz") is None, "named-file NoFs negative failed")
        self.select(stock)
        stock_gz = self.compress("stock", "stock.gz")
        result = self.call("selected-refusal", f"/bin/pkg remove {stock}")
        require(result[0] != 0 and b"selected" in result[2], "selected removal did not refuse")
        self.select(fastest)
        fastest_gz = self.compress("fastest", "fastest.gz")
        require(stock_gz != fastest_gz, "stock and FASTEST produced indistinguishable output")
        self.record("variant-output", {"stock_sha256": digest(stock_gz), "fastest_sha256": digest(fastest_gz),
                                       "different": True, "roundtrip": True})
        self.select(stock)
        held = self.start("held-stock", "/bin/pkg run minigzip -- > /home/operator/held-stock.gz")
        held.stdin.write(self.payload)
        held.stdin.flush()
        time.sleep(0.5)
        self.call("held-status", "/bin/pkg status", expect=0)
        self.call("held-processes", "/bin/ps", expect=0)
        self.select(fastest)
        result = self.call("rollback-refusal", f"/bin/pkg remove {stock}")
        require(result[0] != 0 and b"rollback" in result[2] and b"forget-previous" in result[2],
                "rollback removal did not name forget-previous")
        self.compress("fastest", "fastest-after-held.gz")
        held.stdin.close()
        status = held.wait(timeout=120)
        require(status == 0, f"held stock failed with {status}")
        held_gz = self.guest_file("/home/operator/held-stock.gz")
        require(held_gz == stock_gz, "held stock incarnation changed output after selecting FASTEST")
        self.call("rollback", "/bin/pkg rollback minigzip", expect=0)
        rolled = self.compress("stock", "rollback-stock.gz")
        require(rolled == stock_gz, "rollback output differs from stock")
        self.call("forget-previous", "/bin/pkg forget-previous minigzip", expect=0)
        self.call("deselect", "/bin/pkg deselect minigzip", expect=0)
        self.call("remove-fastest", f"/bin/pkg remove {fastest}", expect=0)
        self.call("remove-stock", f"/bin/pkg remove {stock}", expect=0)
        require(self.guest_file("/home/operator/canary") == b"package sibling canary\n", "canary changed during cleanup")
        self.record("lifecycle", {"stock": stock, "fastest": fastest, "witness": witness, "held_stock_equal": True})
        return stock_archive, stock, fastest_archive, fastest

    def stop_in_pending_selection(self, label, artifact):
        """Start the fixture pkg and wait until it holds the store lock inside the create/write window."""
        process = self.start(label, "ABSD_PKG_STOP_AFTER_CREATE=1 "
                             f"/home/operator/pkg-pending-fixture select minigzip {artifact}")
        announcement = bytearray()
        try:
            deadline = time.monotonic() + 15
            while PENDING_MARKER not in announcement and time.monotonic() < deadline:
                ready, _, _ = select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))
                if not ready:
                    break
                chunk = os.read(process.stdout.fileno(), 4096)
                if not chunk:
                    break
                announcement.extend(chunk)
            require(PENDING_MARKER in announcement, f"{label}: did not reach the pending-selection create/write window")
        except BaseException:
            self.teardown(label, process, bytes(announcement))
            raise
        return process, announcement

    def interruption(self, stock_archive, stock):
        stock = self.install(stock_archive)
        near = self.root / "minigzip-interruption.tgz"
        self.put(near)
        process = self.start("interrupt-install", f"/bin/pkg install /home/operator/{near.name} {digest(near.read_bytes())}")
        time.sleep(0.01)
        observed = self.teardown("interrupt-install", process)
        # Never credited: a local SIGKILL and leftover staging cannot show that the kill, rather than an error in
        # the guest, stopped the operation (Codex review r10). Recovery from what is left is still checked.
        install_killed = self.last_killed
        self.call("recover-install", "/bin/pkg recover", expect=0)
        self.record("interrupt-install", {"observed": observed, "second_session": True, "killed": install_killed,
                                          "credited": False})
        near_id = self.install(near)
        self.near_id = near_id
        self.select(stock)
        profile = "/home/operator/.pkg/profiles/operator/minigzip"
        pending = "/home/operator/.pkg/pending-selection"
        before = self.guest_file(profile)
        require(before == f"{stock}\n\n".encode(), "selection kill control lacks the initial profile")
        process, announcement = self.stop_in_pending_selection("interrupt-select", near_id)
        try:
            _, out, _ = self.call("observe-pending-selection", "/bin/pkg status", expect=0, timeout=5)
            require(b"pending pending-selection" in out, "second session did not see the pending selection")
        finally:
            observed = self.teardown("interrupt-select", process, bytes(announcement))
        require(process.returncode == -signal.SIGKILL, "the selecting session exited before the test killed it")
        require(PENDING_MARKER.decode() in observed, "fixture did not acknowledge the create/write boundary")
        require("pending pending-selection" in observed, "pending selection did not survive session teardown")
        require(self.guest_file(pending) == b"", "interrupted pending selection is not empty")
        require(self.guest_file(profile) == before, "selection changed before publication")
        _, _, error = self.call("recover-select", "/bin/pkg recover", expect=0)
        require(b"discarded uncommitted pending selection" in error, "recovery did not report the discard")
        require(self.guest_file(pending) is None and self.guest_file(profile) == before,
                "recovery left pending state or changed the last committed profile")
        self.select(near_id)
        require(self.guest_file(profile) == f"{near_id}\n{stock}\n".encode(), "selection retry did not commit")
        self.record("interrupt-select", {"observed": observed, "at_create_before_write": True,
                                         "pending_bytes": 0, "profile_unchanged": True, "retry_committed": True})
        self.select(stock)
        observed = ""
        launch_outcome = None
        attempts = []
        for attempt in range(8):
            # References before the attempt; only a new one, seen after a kill this driver made, counts.
            before = self.status_references(f"interrupt-launch-{attempt}-before")
            label = f"interrupt-launch-{attempt}"
            # Every process before the attempt; the reference's launcher must not be one of them.
            earlier = self.identities(f"{label}-census-before")
            process = self.start(label, "/bin/pkg run minigzip -- > /home/operator/interrupted.gz")
            time.sleep(0.05 * attempt)
            # The launcher must be live while this session is: minigzip holds it open on the session's stdin.
            during = self.identities(f"{label}-census-during", live_only=True) if process.poll() is None else set()
            signalled = process.poll() is None
            if signalled:
                process.kill()
            process_out, process_err = process.communicate(timeout=20)
            # Python may skip the signal if the client exited first; only a SIGKILL status shows the kill happened.
            killed = signalled and process.returncode == -signal.SIGKILL
            (self.records / f"session-{label}.stdout").write_bytes(process_out)
            (self.records / f"session-{label}.stderr").write_bytes(process_err)
            after = self.status_references(f"{label}-after")
            fresh = {run: ref for run, ref in after.items() if run not in before}
            require(all(ref == ("pending-start", stock) or ref == ("running", stock) for ref in fresh.values()),
                    f"{label}: unexpected new reference {fresh!r}")
            require(len(fresh) <= 1, f"{label}: more than one new reference {fresh!r}")
            for run in fresh:
                # Tie the name to its committed record and the record to a launcher that began in this attempt.
                record_state = {"pending-start": "starting", "running": "running"}[fresh[run][0]]
                fields = self.run_record(f"{label}-record", run, stock, record_state)
                launcher = (int(fields["parent"]), int(fields["parent-incarnation"]))
                require(launcher not in earlier and launcher in during,
                        f"{label}: reference's launcher did not begin and run within this session: {launcher}")
            observed = json.dumps({"killed": killed, "new_references": fresh})
            attempts.append({"killed": killed, "new_references": fresh})
            if not killed:
                # The session ended on its own: whatever it left is not an interruption.
                launch_outcome = "exited-before-kill"
                self.call(f"{label}-recover", "/bin/pkg recover", expect=0)
                continue
            if fresh:
                state = next(iter(fresh.values()))[0]
                if state == "pending-start":
                    self.call("deselect-pending-start", "/bin/pkg deselect minigzip", expect=0)
                    result = self.call("pending-start-refusal", f"/bin/pkg remove {stock}")
                    require(result[0] != 0 and b"pending-start" in result[2], "pending-start removal did not refuse")
                # A running reference is recorded; the live-reference removal guard is tested with a held child
                # (running-refusal), since this child may already have ended with its session.
                launch_outcome = state
                break
            # No reference seen: the kill may have come before pkg started, so this is no launch evidence.
            launch_outcome = "no-reference-observed"
        self.call("recover-launch-final", "/bin/pkg recover", expect=0)
        # Observed outcomes are recorded and checked for refusals, but never credited: the driver cannot tie a
        # guest launcher to the killed SSH client's own guest session (Codex review r7), so the PASS line always
        # says so. Launch-time references are covered by the run-identity case's seeded pending-start refusal.
        self.launch_interruption_observed = False
        self.record("interrupt-launch", {"observed": observed, "second_session": True, "outcome": launch_outcome,
                                         "attempts": attempts, "launch_interruption_observed": self.launch_interruption_observed,
                                         "pending_start_refusal": launch_outcome == "pending-start"})
        self.select(stock)
        self.call("deselect-interrupted", "/bin/pkg deselect minigzip", expect=0)
        process = self.start("interrupt-remove", f"/bin/pkg remove {near_id}")
        observed = self.teardown("interrupt-remove", process)
        remove_killed = self.last_killed
        self.call("recover-remove", "/bin/pkg recover", expect=0)
        # Artifacts are directories, which guest_file cannot see; read the exact listing.
        if self.listing("interrupt-remove-artifacts", "/home/operator/.pkg/artifacts").get(near_id) == "d":
            self.call("finish-remove", f"/bin/pkg remove {near_id}", expect=0)
        require(near_id not in self.listing("interrupt-remove-final", "/home/operator/.pkg/artifacts"),
                "interrupted removal left the artifact after recovery and retry")
        require(self.guest_file("/home/operator/canary") == b"package sibling canary\n", "canary changed after interruptions")
        self.record("interrupt-remove", {"observed": observed, "second_session": True, "killed": remove_killed,
                                         "credited": False})

    def teardown_tree(self, stock):
        self.select(stock)
        process = self.start("tree-teardown", "/bin/pkg run minigzip -- > /home/operator/tree.gz")
        process.stdin.write(self.payload)
        process.stdin.flush()
        time.sleep(0.3)
        references = self.status_references("tree-run-status")
        running = [run for run, (state, artifact) in references.items() if state == "running" and artifact == stock]
        require(len(running) == 1 and len(references) == 1,
                f"long-running child has no single running record: {references!r}")
        run_id, fields = running[0], self.run_record("tree-run-record", running[0], stock, "running")
        child_pid = int(fields["pid"])
        incarnation = int(fields["incarnation"])
        require((child_pid, incarnation) in self.identities("tree-child-live", live_only=True),
                "the recorded package child is not live before teardown")
        self.call("tree-deselect-running", "/bin/pkg deselect minigzip", expect=0)
        result = self.call("running-refusal", f"/bin/pkg remove {stock}")
        require(result[0] != 0 and b"running" in result[2], "running removal did not refuse")
        near = self.root / "minigzip-interruption.tgz"
        numbers = " ".join(str(index) for index in range(100))
        observer = self.start("tree-lock-observer", f"/bin/absd-sh -c 'for i in {numbers}; do /bin/pkg status; done'")
        time.sleep(0.1)
        operations = " ".join(str(index) for index in range(4))
        install = f"/bin/pkg install /home/operator/{near.name} {digest(near.read_bytes())}"
        lock_holder = self.start("tree-lock-holder",
            f"/bin/absd-sh -c 'for i in {operations}; do {install}; /bin/pkg remove {self.near_id}; done'")
        try:
            lock_out, lock_err = lock_holder.communicate(timeout=600)
        except subprocess.TimeoutExpired as error:
            observed = self.teardown("tree-lock-observer", observer)
            raise RuntimeError(f"lock-holder timed out; observer={observed!r}") from error
        observed = self.teardown("tree-lock-observer", observer)
        require(lock_holder.returncode == 0, f"lock-holder install failed: {lock_out!r} {lock_err!r}")
        require("pending-install" in observed, f"near-bound install never exposed pending state: {observed!r}")
        # pkg reaps its child and removes the run record when its session ends.
        # Hold the store lock across the teardown so that cleanup is refused and
        # a real run record is left for new-boot reconciliation.
        holder, announcement = self.stop_in_pending_selection("tree-lock-pinned", stock)
        try:
            # The exact child and its launcher must still be live at the teardown boundary; minigzip cannot end
            # by itself, as the driver holds its stdin open.
            rows = self.census("tree-child-live-at-kill")
            self.identities_of("tree-child-live-at-kill", rows)
            launcher = (int(fields["parent"]), int(fields["parent-incarnation"]))
            child_rows = [row for row in rows if row["pid"] == child_pid]
            launcher_rows = [row for row in rows if row["pid"] == launcher[0]]
            require(len(child_rows) == 1 and child_rows[0]["incarnation"] == incarnation and self.live(child_rows[0])
                    and child_rows[0].get("ppid") == launcher[0]
                    and len(launcher_rows) == 1 and launcher_rows[0]["incarnation"] == launcher[1]
                    and self.live(launcher_rows[0]),
                    "the recorded child is not the recorded launcher's live child at the kill")
            self.teardown("tree-teardown", process)
            require(self.last_killed, "the package session ended before the test killed it")
            time.sleep(0.3)
            # A complete census (identities() refuses empty, partial or repeated rows); reaped absence counts.
            require((child_pid, incarnation) not in self.identities("tree-census", live_only=True),
                    "session teardown left the exact package child live")
            status, stale, _ = self.call("tree-stale-run", "/bin/pkg status", expect=0)
            require(run_id.encode() in stale, "teardown left no real run record for reboot reconciliation")
        finally:
            pinned = self.teardown("tree-lock-pinned", holder, bytes(announcement))
        require(holder.returncode == -signal.SIGKILL, "the lock-pinning session exited before the test killed it")
        require("pending pending-selection" in pinned, "lock-pinning selection was not pending at teardown")
        require(self.guest_file("/home/operator/.pkg/pending-selection") == b"",
                "interrupted lock-pinning selection is not empty")
        require(self.guest_file("/home/operator/.pkg/profiles/operator/minigzip") is None,
                "lock-pinning selection published a profile")
        self.stale_run_id = run_id
        self.record("session-tree-teardown", {"second_session_observed": True, "recovery": "deferred-to-reboot",
                                               "store_lock_held_at_teardown": True,
                                               "child_pid": child_pid, "incarnation": incarnation,
                                               "live_child_of_launcher_before_kill": True, "not_live_after_kill": True,
                                               "session_attribution_credited": False})

    def shutdown_reboot(self):
        self.call("shutdown", "shutdown", expect=0)
        self.wait_clean_halt()
        final = self.target.tree()
        require(final.get(self.physical("/home/operator/canary")) == b"package sibling canary\n", "stopped-image canary differs")
        stale_path = f"/home/operator/.pkg/runs/{self.stale_run_id}"
        require(final.get(self.physical(stale_path)) is not None, "stopped image lost the interrupted run before recovery")
        require(final.get(self.physical("/home/operator/.pkg/profiles/operator/minigzip")) is None,
                "stopped image retained a deselected profile")
        named = self.image_paths()
        for pending in ("pending-install", "pending-remove"):
            physical = self.physical(f"/home/operator/.pkg/{pending}")
            require(physical not in named, f"stopped image retained {pending}")
        require(self.physical("/home/operator/.pkg") in named, "stopped image has no package store")
        require(final.get(self.physical("/home/operator/.pkg/pending-selection")) == b"",
                "stopped image lost the empty pending selection left by the lock-pinning kill")
        self.record("stopped-image", {"clean_halt": True, "files": len(final), "stale_run": self.stale_run_id,
                                      "deselected": True, "pending_install_remove_absent": True,
                                      "pending_selection_empty": True})
        identity = self.target.start()
        require(identity.get("receive_prepared") and identity.get("entropy") == "ok", "reboot readiness failed")
        self.client = self.sm["Client"](self.work / "client-reboot", self.target.port)
        self.client.work.mkdir()
        self.client.trust(identity["public"])
        _, _, recovered = self.call("reboot-recover", "/bin/pkg recover", expect=0)
        require(b"discarded uncommitted pending selection" in recovered,
                "new-boot recovery did not report the pending selection discard")
        require(self.guest_file("/home/operator/.pkg/pending-selection") is None,
                "new-boot recovery left the pending selection")
        require(self.guest_file(stale_path) is None, "new-boot recovery did not collect the stale run")
        require(self.stale_run_id not in self.status_references("reboot-status"), "stale run remains visible after recovery")
        self.call("reboot-shutdown", "shutdown", expect=0)
        self.wait_clean_halt()
        self.record("reboot", {"stale_reconciled": True, "pending_selection_discarded": True, "clean_halt": True})

    def authority_mutant(self):
        try:
            self.setup()
            stock_archive = self.root / "minigzip-stock.tgz"
            witness_archive = self.root / "pkg-authority-witness.tgz"
            for path in (stock_archive, witness_archive):
                self.put(path)
            stock = self.install(stock_archive)
            witness = self.install(witness_archive)
            self.select(stock)
            self.select_witness(witness)
            status, out, err = self.call("mutant-witness", "/bin/pkg run pkg-authority-witness")
            require(status != 0 and b"authority-witness=FAIL" in out, "M1 did not flip the NoFs witness to failure")
            require(b"role diagnostics=false" in out and b"role fs-request=true" in out and b"role net-requests=false" in out,
                    "M1 witness did not observe inherited filesystem while diagnostics and network stayed absent")
            before = self.guest_file("/home/operator/input.bin")
            status, out, err = self.call("mutant-named-file", "cd /home/operator && /bin/pkg run minigzip input.bin", expect=0)
            require(self.guest_file("/home/operator/input.bin") is None, "M1 named-file input was not removed")
            packed = self.guest_file("/home/operator/input.bin.gz")
            require(packed is not None and gzip.decompress(packed) == before, "M1 named-file output did not round-trip")
            self.record("M1", {"witness_flipped": True, "named_file_flipped": True, "profile": "operator"})
            self.call("mutant-shutdown", "shutdown", expect=0)
            self.wait_clean_halt()
        finally:
            if hasattr(self, "target"):
                self.stop()
        (self.work / "RESULT.json").write_text(json.dumps(self.outcomes, indent=2) + "\n")
        print("M1 FAIL-BEFORE: inherited filesystem flipped both native controls; network stayed absent")

    def setup_only(self):
        try:
            self.setup()
            self.call("setup-shutdown", "shutdown", expect=0)
            self.wait_clean_halt()
        finally:
            if hasattr(self, "target"):
                self.stop()
        (self.work / "RESULT.json").write_text(json.dumps(self.outcomes, indent=2) + "\n")
        print("PASS native image setup and clean shutdown")

    def run(self):
        try:
            self.setup()
            stock_archive, stock, _, _ = self.lifecycle()
            self.interruption(stock_archive, stock)
            self.teardown_tree(stock)
            self.shutdown_reboot()
        finally:
            if hasattr(self, "target"):
                self.stop()
        (self.work / "RESULT.json").write_text(json.dumps(self.outcomes, indent=2) + "\n")
        launch = " (not credited: launch, install and remove interruption; session attribution of teardown)"
        print(f"PASS native package lifecycle, authority, variants, interruption and stopped-image checks{launch}")

    def nested_read_only(self):
        try:
            self.setup(fixture_shell=True)
            stock_archive = self.root / "minigzip-stock.tgz"
            self.put(stock_archive)
            stock = self.install(stock_archive)
            self.select(stock)
            prefix = "cd /home/operator && /home/operator/pkg-ro-fixture spawn-pkg-ro "
            self.call("nested-writable-home", prefix + "/bin/mkdir /home/operator/nested-writable", expect=0)
            self.authority_refusal(stock_archive, stock, "nested-ro", prefix)
            self.call("nested-shutdown", "shutdown", expect=0)
            self.wait_clean_halt()
        finally:
            if hasattr(self, "target"):
                self.stop()
        self.record("nested-ro", {"fixture_shell": True, "home_writable": True, "store_writes_refused": True})
        (self.work / "RESULT.json").write_text(json.dumps(self.outcomes, indent=2) + "\n")
        print("PASS native package nested read-only carve-out in fixture image")

    def finish(self, message):
        (self.work / "RESULT.json").write_text(json.dumps(self.outcomes, indent=2) + "\n")
        print(message)

    def format_recovery(self):
        """L1: a missing or an empty store format is pending and `pkg recover` publishes it; an unknown one is refused."""
        try:
            self.setup()
            pending = b"pending format; use pkg recover\n"
            for case, seed_bytes in (("missing", None), ("empty", b"")):
                self.call(f"format-{case}-mkdir", "/bin/mkdir /home/operator/.pkg", expect=0)
                if seed_bytes is not None:
                    seed = self.work / f"format-seed-{case}"
                    seed.write_bytes(seed_bytes)
                    self.put(seed, ".pkg/format")
                    require(self.guest_file("/home/operator/.pkg/format") == seed_bytes, f"{case} format seed differs")
                _, status, _ = self.call(f"format-{case}-status", "/bin/pkg status", expect=0)
                require(status == pending, f"{case} format status differs: {status!r}")
                self.call(f"format-{case}-recover", "/bin/pkg recover", expect=0)
                require(self.guest_file("/home/operator/.pkg/format") == b"1\n", f"{case} format publication readback differs")
                _, status, _ = self.call(f"format-{case}-clean-status", "/bin/pkg status", expect=0)
                require(status == b"clean\n", f"store recovered from a {case} format is not clean: {status!r}")
                listing = self.complete_call(f"format-{case}-list", "/bin/pkg list")
                require(listing == b"", f"store recovered from a {case} format has artifacts")
                if case == "missing":
                    # A fresh store for the empty-format case.
                    self.call("format-reset", "/bin/rm -r /home/operator/.pkg", expect=0)
                    home = self.listing("format-reset-list", "/home/operator")
                    require(".pkg" not in home and ".pkg/" not in home, f"store not removed for the empty-format case: {home!r}")
            seed = self.work / "format-seed-unknown"
            seed.write_bytes(b"2\n")
            self.put(seed, ".pkg/format")
            _, _, error = self.call("format-corrupt-recover", "/bin/pkg recover", expect=1)
            require(error == b"pkg: unsupported package store format\n", f"corrupt format refusal differs: {error!r}")
            require(self.guest_file("/home/operator/.pkg/format") == b"2\n", "corrupt format was rewritten")
            self.record("format-recovery", {"missing": "pending, recovered to 1", "empty": "pending, recovered to 1",
                                            "unknown_refused_unchanged": True})
            self.call("format-shutdown", "shutdown", expect=0)
            self.wait_clean_halt()
        finally:
            if hasattr(self, "target"):
                self.stop()
        self.finish("PASS native package store format recovery")

    def census(self, label):
        ps = self.complete_call(label, "/bin/ps -A --json")
        return [json.loads(line) for line in ps.splitlines()]

    def identities(self, label, live_only=False):
        """(pid, incarnation) of every census row (or only live ones)."""
        rows = self.census(label)
        keys = self.identities_of(label, rows)
        return {key for key, row in zip(keys, rows) if self.live(row) or not live_only}

    def identities_of(self, label, rows):
        """An empty census, a row without a known pid, incarnation or state, or two rows for one PID are no
        evidence and fail (ABSD ps lists each process slot once)."""
        require(rows and all(isinstance(row.get("pid"), int) and isinstance(row.get("incarnation"), int)
                             and row["incarnation"] > 0 for row in rows), f"{label}: incomplete census {rows!r}")
        for row in rows:
            self.live(row)
        keys = [(row["pid"], row["incarnation"]) for row in rows]
        require(len({pid for pid, _ in keys}) == len(keys), f"{label}: census repeats a PID {rows!r}")
        return keys

    @staticmethod
    def live(row):
        """pkg's own rule (src/pkg_store.rs): a state outside exited/faulted/killed is live. Unknown is refused."""
        state = row.get("state")
        require(state in LIVE_STATES or state in TERMINAL_STATES, f"census row has no known state: {row!r}")
        return state in LIVE_STATES

    def listing(self, label, directory):
        """Exact entries of a directory: {name: "d" | "-"}. ABSD ls -A includes hidden names, including .pkg
        and .patch-* temporaries. It prints one name per line, a directory's with '/', and `ls -lA` the same
        names after a field prefix. A name may hold any byte but '/' and
        NUL, so a newline in one would split it; each -l line must be a nonempty prefix plus its plain line,
        which a continuation line (identical in both outputs) can never be, so any such name fails here. The parent's
        listing must show `directory` as a directory, because ls lists a file operand as itself. The three listings
        are separate reads, so a writer that changes the directory and restores it between them is outside this
        check; the driver is the guest's only client while a case runs."""
        def entries(path, step):
            plain = self.complete_call(f"{step}-plain", f"/bin/ls -A {path}")
            detail = self.complete_call(f"{step}-long", f"/bin/ls -lA {path}")
            again = self.complete_call(f"{step}-plain-again", f"/bin/ls -A {path}")
            # The cross-check holds only for one directory state: the plain listing must not change around -l.
            require(again == plain, f"{step}: directory changed while being listed: {plain!r} {again!r}")
            names, rows = plain.decode().split("\n"), detail.decode().split("\n")
            require(names[-1] == "" and rows[-1] == "" and len(names) == len(rows),
                    f"{step}: listings disagree: {plain!r} {detail!r}")
            found = {}
            for name, row in zip(names[:-1], rows[:-1]):
                bare = name[:-1] if name.endswith("/") else name
                prefix = row[:-len(name)] if bare and row.endswith(" " + name) else ""
                # ls.rs long(): kind, ro flag, links, right-aligned size, then cmd_mtime/civil mtime_column.
                require(bare and re.fullmatch(r"[d-] (ro|--) \d+ +\d+ (-|\d{4}-\d\d-\d\d \d\d:\d\d) ", prefix) and
                        (prefix[0] == "d") == name.endswith("/") and bare not in found,
                        f"{step}: ambiguous entry {name!r} / {row!r}")
                found[bare] = prefix[0]
            return found
        parent, base = directory.rstrip("/").rsplit("/", 1)
        require(entries(parent or "/", f"{label}-parent").get(base) == "d", f"{label}: {directory} is not a directory")
        return entries(directory, label)

    def run_names(self, label):
        """The store's run records, positively listed: present only as regular files; any other kind fails."""
        entries = self.listing(label, "/home/operator/.pkg/runs")
        require(all(kind == "-" for kind in entries.values()),
                f"{label}: non-file entry among run records: {entries!r}")
        return set(entries)

    def run_record(self, label, run_id, artifact, state):
        """The committed v2 record named `run_id`: its name must be its own identity, for `artifact`, in `state`."""
        raw = self.complete_call(label, f"/bin/cat /home/operator/.pkg/runs/{run_id}")
        # pkg_store.rs run_bytes, exactly: field order, single spaces, lowercase hex, final newline.
        match = re.fullmatch(rb"v2\nboot ([0-9a-f]{32})\nartifact ([0-9a-f]{64})\nstate (starting|running)\n"
                             rb"pid (0|[1-9][0-9]*)\nparent ([1-9][0-9]*)\nincarnation (0|[1-9][0-9]*)\n"
                             rb"parent-incarnation ([1-9][0-9]*)\n", raw)
        require(match, f"{label}: not an exact v2 run record: {raw!r}")
        keys = ("boot", "artifact", "state", "pid", "parent", "incarnation", "parent-incarnation")
        fields = {key: value.decode() for key, value in zip(keys, match.groups())}
        require(fields["artifact"] == artifact and fields["state"] == state,
                f"{label}: record names another artifact or state: {fields!r}")
        # The store's invariant: a starting record has no child yet; a running one names it.
        child = (int(fields["pid"]), int(fields["incarnation"]))
        require(child == (0, 0) if state == "starting" else (child[0] > 0 and child[1] > 0),
                f"{label}: child identity contradicts state {state}: {fields!r}")
        require(run_id == f"{fields['boot'][:16]}-{fields['parent']}.{fields['parent-incarnation']}-{artifact[:16]}",
                f"{label}: run name differs from v2 identity: {run_id}")
        return fields

    def held_launch(self, label, artifact, output):
        """Start a held `pkg run minigzip`; return the session, its run id, its record fields, launcher and child rows."""
        held = self.start(label, f"/bin/pkg run minigzip -- > /home/operator/{output}")
        held.stdin.write(self.payload[:4096])
        held.stdin.flush()
        time.sleep(0.5)
        references = self.status_references(f"{label}-status")
        running = [run for run, (state, art) in references.items() if state == "running" and art == artifact]
        # Every caller starts from an otherwise empty inventory, so the held run must be its only reference; no
        # sibling row goes unverified.
        require(len(running) == 1 and len(references) == 1,
                f"{label}: held launch is not the store's single running reference: {references!r}")
        run_id = running[0]
        fields = self.run_record(f"{label}-record", run_id, artifact, "running")
        launcher, launcher_inc = int(fields["parent"]), int(fields["parent-incarnation"])
        rows = self.census(f"{label}-census")
        self.identities_of(f"{label}-census", rows)
        own = [row for row in rows if row["pid"] == launcher]
        require(len(own) == 1 and self.live(own[0]) and own[0]["incarnation"] == launcher_inc,
                f"record's launcher incarnation is not the launcher's census row: {own!r}")
        child = [row for row in rows if row["pid"] == int(fields["pid"])]
        require(len(child) == 1 and child[0]["incarnation"] == int(fields["incarnation"]) and self.live(child[0])
                and child[0].get("ppid") == launcher,
                f"{label}: record's child is not the launcher's live child: {child!r}")
        return held, run_id, fields, own[0], child[0]

    def finish_held(self, label, held, run_id, output):
        held.stdin.write(self.payload[4096:])
        held.stdin.close()
        require(held.wait(timeout=120) == 0, f"{label}: held launch failed")
        packed = self.guest_file(f"/home/operator/{output}")
        require(packed is not None and gzip.decompress(packed) == self.payload, f"{label}: held output differs")
        require(run_id not in self.run_names(f"{label}-runs-after"), f"{label}: clean exit kept the run record")

    def seed_run(self, label, boot, artifact, state, pid, parent, incarnation, parent_incarnation):
        """A run record in the store's own format, named as pkg names it (src/pkg_store.rs run_id)."""
        lines = [parent_incarnation is None and "v1" or "v2", f"boot {boot}", f"artifact {artifact}", f"state {state}",
                 f"pid {pid}", f"parent {parent}", f"incarnation {incarnation}"]
        if parent_incarnation is None:
            run_id = f"{boot[:16]}-{parent}-{artifact[:16]}"
        else:
            lines.append(f"parent-incarnation {parent_incarnation}")
            run_id = f"{boot[:16]}-{parent}.{parent_incarnation}-{artifact[:16]}"
        seed = self.work / f"seed-{label}"
        seed.write_text("\n".join(lines) + "\n")
        self.put(seed, f".pkg/runs/{run_id}")
        return run_id

    def run_identity(self):
        """L4: pkg resolves its own census row, names the run by its incarnation, and live references block removal."""
        try:
            self.setup()
            stock_archive = self.root / "minigzip-stock.tgz"
            self.put(stock_archive)
            stock = self.install(stock_archive)
            self.select(stock)
            # 1. A launch reads its own census row and writes a v2 record named by that incarnation.
            held, run_id, fields, own, _ = self.held_launch("identity-held", stock, "identity-held.gz")
            boot, launcher, launcher_inc = fields["boot"], int(fields["parent"]), int(fields["parent-incarnation"])
            self.finish_held("identity-held", held, run_id, "identity-held.gz")
            self.record("own-census-row", {"run_id": run_id, "launcher_pid": launcher, "launcher_incarnation": launcher_inc,
                                           "child_parent_is_launcher": True, "record_removed_on_exit": True})
            # 2. References left by an earlier launcher (this one, now gone): v1 starting under the old name and v2
            #    starting under another incarnation of its PID. A later launch is not blocked; removal is. ABSD
            #    does not hand a PID that ran to a later process, so a later launcher with the SAME PID is not
            #    produced here; that collision is covered by the host tests (scripts/test-pkg.py).
            stale_v1 = self.seed_run("stale-v1", boot, stock, "starting", 0, launcher, 0, None)
            stale_v2 = self.seed_run("stale-v2", boot, stock, "starting", 0, launcher, 0, launcher_inc + 1000000)
            self.compress("stock", "identity-after-seed.gz")
            _, out, _ = self.call("identity-seeded-status", "/bin/pkg status", expect=0)
            for run in (stale_v1, stale_v2):
                require(f"pending-start {stock} {run}".encode() in out, f"seeded reference {run} not pending-start: {out!r}")
            self.call("identity-deselect", "/bin/pkg deselect minigzip", expect=0)
            _, _, error = self.call("identity-pending-remove", f"/bin/pkg remove {stock}", expect=1)
            require(b"pending-start: artifact has an indeterminate launch reference" in error,
                    f"pending-start references did not block removal: {error!r}")
            # 3. Adopted live child: a running reference whose PID and incarnation name a live process under
            #    another parent (simulated: an existing long-lived process, not kernel reparenting).
            rows = self.census("identity-adopted-census")
            self.identities_of("identity-adopted-census", rows)
            # The stand-in's parent must be known and not the record's nominal launcher.
            live = sorted((row for row in rows if row["pid"] > 0 and isinstance(row.get("ppid"), int)
                           and row["ppid"] != 999999 and self.live(row)), key=lambda row: row["pid"])
            require(live, "no live census row to stand in for an adopted child")
            adopted = live[0]
            # A second artifact keeps this reference apart from the pending-start ones above.
            fastest_archive = self.root / "minigzip-fastest.tgz"
            self.put(fastest_archive)
            fastest = self.install(fastest_archive)
            adopted_run = self.seed_run("adopted", boot, fastest, "running", adopted["pid"], 999999, adopted["incarnation"], 7)
            self.call("identity-adopted-recover", "/bin/pkg recover", expect=0)
            require(adopted_run in self.run_names("identity-adopted-runs"),
                    "recovery collected a running reference to a live process with another parent")
            _, out, _ = self.call("identity-adopted-status", "/bin/pkg status", expect=0)
            require(f"running {fastest} {adopted_run}".encode() in out, f"adopted reference not running: {out!r}")
            _, _, error = self.call("identity-adopted-remove", f"/bin/pkg remove {fastest}", expect=1)
            require(b"running: artifact has a live run reference" in error, f"adopted reference did not block removal: {error!r}")
            require(self.guest_file(f"/home/operator/.pkg/artifacts/{fastest}/absd-package.toml") is not None,
                    "refused removal lost the artifact")
            after = self.census("identity-adopted-census-after")
            self.identities_of("identity-adopted-census-after", after)
            still = [row for row in after if row["pid"] == adopted["pid"]]
            require(len(still) == 1 and still[0]["incarnation"] == adopted["incarnation"] and self.live(still[0])
                    and still[0].get("ppid") == adopted["ppid"],
                    "stand-in process did not stay live")
            self.record("earlier-launcher-references", {"stale_v1": stale_v1, "stale_v2": stale_v2, "launch_not_blocked": True,
                                                        "removal_blocked": True, "same_pid_relaunch": "not produced natively"})
            self.record("adopted-reference", {"adopted_run": adopted_run, "adopted_pid": adopted["pid"],
                                              "adopted_incarnation": adopted["incarnation"], "retained": True,
                                              "removal_blocked": True, "simulated_adoption": True})
            # 4. The references persist into the stopped image, and a new boot collects them.
            self.call("identity-shutdown", "shutdown", expect=0)
            self.wait_clean_halt()
            for run in (stale_v1, stale_v2, adopted_run):
                require(self.guest_file(f"/home/operator/.pkg/runs/{run}") is not None, f"stopped image lost {run}")
            identity = self.target.start()
            require(identity.get("receive_prepared") and identity.get("entropy") == "ok", "reboot readiness failed")
            self.client = self.sm["Client"](self.work / "client-reboot", self.target.port)
            self.client.work.mkdir()
            self.client.trust(identity["public"])
            self.call("identity-reboot-recover", "/bin/pkg recover", expect=0)
            remaining = self.run_names("identity-reboot-runs")
            for run in (stale_v1, stale_v2, adopted_run):
                require(run not in remaining, f"new boot kept {run}")
            _, out, _ = self.call("identity-reboot-status", "/bin/pkg status", expect=0)
            require(out == b"clean\n", f"store not clean after new-boot recovery: {out!r}")
            # The boot really changed: a launch now records another boot ID.
            self.select(stock)
            held, run_id, fields, _, _ = self.held_launch("identity-reboot-held", stock, "identity-reboot-held.gz")
            require(fields["boot"] != boot, "the reboot did not change the boot ID the store records")
            self.finish_held("identity-reboot-held", held, run_id, "identity-reboot-held.gz")
            self.call("identity-reboot-deselect", "/bin/pkg deselect minigzip", expect=0)
            self.call("identity-reboot-remove-stock", f"/bin/pkg remove {stock}", expect=0)
            self.call("identity-reboot-remove-fastest", f"/bin/pkg remove {fastest}", expect=0)
            self.record("new-boot", {"persisted_in_stopped_image": True, "collected": [stale_v1, stale_v2, adopted_run],
                                     "boot_changed": True, "removed": [stock, fastest]})
            self.call("identity-reboot-shutdown", "shutdown", expect=0)
            self.wait_clean_halt()
        finally:
            if hasattr(self, "target"):
                self.stop()
        self.finish("PASS native package run identity: own census row, earlier-launcher references, "
                    "simulated adopted retention, new boot")

    def named_accounted(self):
        """N1: accounted binding, named replacement, unnominated refusal, and refused-launch cleanup."""
        try:
            require("ABSD_NATIVE_REUSE" not in os.environ, "named-accounted requires ABSD_NATIVE_REUSE to be unset")
            self.setup()
            require(self.accounted, "named-accounted needs an accounted operator image (ABSD_FSD_ACCOUNTED unset or 1)")
            # 1. An accounted package child is the launcher's child and inherits the session account's binding
            #    (the kernel gives an account member no other binding), with only the delegated startup roles.
            stock_archive = self.root / "minigzip-stock.tgz"
            self.put(stock_archive)
            stock = self.install(stock_archive)
            self.select(stock)
            held, run_id, fields, launcher_row, child = self.held_launch("named-held", stock, "n1-held.gz")
            require(launcher_row.get("binding") == "bound" and child.get("binding") == "bound"
                    and isinstance(launcher_row.get("bound_root_pid"), int)
                    and isinstance(launcher_row.get("bound_root_incarnation"), int)
                    and launcher_row["bound_root_incarnation"] > 0
                    and child.get("bound_root_pid") == launcher_row.get("bound_root_pid")
                    and child.get("bound_root_incarnation") == launcher_row.get("bound_root_incarnation"),
                    f"held accounted child does not inherit the launcher's account binding: {launcher_row!r} {child!r}")
            self.finish_held("named-held", held, run_id, "n1-held.gz")
            self.record("accounted-inherited-binding", {"run_id": run_id, "launcher": launcher_row, "child": child,
                                                        "roundtrip": True, "record_removed_on_exit": True})
            witness_archive = self.root / "pkg-authority-witness.tgz"
            self.put(witness_archive)
            witness = self.install(witness_archive)
            self.select_witness(witness)
            _, out, err = self.call("named-authority-witness", "/bin/pkg run pkg-authority-witness", expect=0)
            require(b"authority-witness=PASS" in out, f"accounted authority witness failed: {out!r} {err!r}")
            require(b"spawn-right=refused" in out, "accounted package child retained the spawn right")
            require(b"role fs-request=false" in out, "accounted package child retained filesystem authority")
            self.record("accounted-startup-authority", {"witness": witness, "lines": out.decode().splitlines()})
            # 2. Package the verified, stripped C-port patch executable from this fresh setup.
            patch_elf = self.work / "selected-cports/patch"
            require(patch_elf.is_file(), "fresh setup did not produce the selected patch C-port")
            executable_sha256 = digest(patch_elf.read_bytes())
            platform_commit = subprocess.check_output(["git", "-C", "platform", "rev-parse", "HEAD"],
                                                      cwd=self.root, text=True).strip()
            receipt_data = {"declared_purpose": "native N1 replacement of one operator-nominated file",
                            "platform_commit": platform_commit, "executable_sha256": executable_sha256}
            patch_receipt = self.work / "patch-receipt.json"
            patch_receipt.write_text(json.dumps(receipt_data, indent=2) + "\n")
            patch_archive = self.work / "patch.tgz"
            run([sys.executable, "-B", "-I", self.platform / "scripts/package-artifact.py", "independent",
                 "--name", "patch", "--authority", "replace-file", "--executable", patch_elf,
                 "--receipt", patch_receipt, "--receipt-sha256", digest(patch_receipt.read_bytes()),
                 "--notice", self.platform / "userland/patch/LICENSE",
                 *package_args("independent", patch_archive, "1", "declared platform userland/patch source",
                               "declared operator C-port toolchain")], self.platform)
            self.put(patch_archive)
            patch = self.install(patch_archive)
            self.call("select-patch", f"/bin/pkg select patch {patch}", expect=0)
            self.record("patch-package", {"artifact": patch, "archive_sha256": digest(patch_archive.read_bytes()),
                                          "receipt": receipt_data, "authority": "replace-file"})
            # 3. The nominated file changes to the computed result; its sibling and the directory stay clean.
            source, expected, change, canary_change = named_replacement_fixture()
            for name, data in (("source.c", source), ("change.diff", change)):
                fixture = self.work / name
                fixture.write_bytes(data)
                self.put(fixture)
            canary_before = self.guest_file("/home/operator/canary")
            require(canary_before == b"package sibling canary\n", "named replacement canary differs before launch")
            _, out, replace_err = self.call("named-replacement",
                                  "cd /home/operator && /bin/pkg run patch --replace-file /home/operator/source.c -- "
                                  "-d /home/operator source.c < /home/operator/change.diff", expect=0)
            require(b"patching source.c\n" in out, f"patch did not report patching the nominated file: {out!r}")
            # Any diagnostic beyond pkg's exit line (such as a retained-stage warning) fails. Its absence is not
            # credited as stage cleanup: the session's private scratch is not observable from another session.
            require(replace_err == b"pkg: child exit 0\n",
                    f"named replacement stderr is not exactly pkg's exit line: {replace_err!r}")
            replaced = self.guest_file("/home/operator/source.c")
            require(replaced == expected, f"nominated source differs from expected bytes: {replaced!r}")
            require(self.guest_file("/home/operator/canary") == canary_before, "named replacement changed its sibling")
            names = self.listing("named-replacement-list", "/home/operator")
            require(not any(name.startswith(".patch-") for name in names),
                    f"named replacement left a patch temporary: {names!r}")
            self.record("named-replacement", {"source_sha256": digest(replaced), "expected_sha256": digest(expected),
                                              "canary_unchanged": True, "patch_temporary_absent_home": True,
                                              "private_stage_cleanup_observed": False})
            # 4. FILE names canary, but the launch nominated only source.c; retain the exact refusal diagnostic.
            canary_diff = self.work / "canary.diff"
            canary_diff.write_bytes(canary_change)
            self.put(canary_diff)
            status, out, err = self.call("unnominated-refusal",
                "cd /home/operator && /bin/pkg run patch --replace-file /home/operator/source.c -- "
                "-d /home/operator canary < /home/operator/canary.diff")
            # The refusal must come from the patch child (pkg reports its exit), not from transport or redirection.
            exits = re.findall(rb"pkg: child exit (-?\d+)", err)
            require(len(exits) == 1 and int(exits[0]) != 0 and status == int(exits[0]),
                    f"unnominated replacement did not end in a refused patch child: status={status} {out!r} {err!r}")
            # ...and patch got past -d, parsing and stage validation to the canary target itself (userland/patch/
            # patch.c apply_target prints "patching NAME" first), then failed on that target, not earlier.
            require(b"patching canary\n" in out, f"patch never reached the unnominated target: {out!r} {err!r}")
            # The one patch diagnostic must be the target's lookup or open being refused (apply_target). patch now
            # says "cannot find" only for ENOENT and reports any other lookup error as itself; the canary exists
            # (checked below), so ENOENT means the child's namespace hides it. A hunk, temporary, write, rename or
            # other lookup failure on canary is not that refusal and fails the case.
            patch_lines = [line for line in err.splitlines() if not line.startswith(b"pkg: ")]
            require(len(patch_lines) == 1 and re.fullmatch(
                        rb'[^\n]*: (cannot find "canary"|canary: (Permission denied|Operation not permitted))',
                        patch_lines[0]),
                    f"patch's failure on canary is not a lookup or access refusal: {err!r}")
            require(self.guest_file("/home/operator/canary") == canary_before, "unnominated canary changed")
            require(self.guest_file("/home/operator/source.c") == expected, "unnominated refusal changed source.c")
            self.record("unnominated-refusal", {"status": status, "stderr": err.decode(),
                                                "canary_unchanged": True, "source_unchanged": True})
            # 5. A non-ELF image refuses spawn. Credited: the reference is released (no retention diagnostic,
            #    status clean). pkg's internal census basis for that release is not separately observed.
            refused_executable = self.work / "pkg-refused.bin"
            refused_executable.write_bytes(b"not an ABSD image\n")
            refused_receipt_data = {"declared_purpose": "native N1 refused-launch census and reference release",
                                    "platform_commit": platform_commit,
                                    "executable_sha256": digest(refused_executable.read_bytes())}
            refused_receipt = self.work / "pkg-refused-receipt.json"
            refused_receipt.write_text(json.dumps(refused_receipt_data, indent=2) + "\n")
            refused_notice = self.work / "pkg-refused-NOTICE"
            refused_notice.write_text("Apache-2.0\n")
            refused_archive = self.work / "pkg-refused.tgz"
            run([sys.executable, "-B", "-I", self.platform / "scripts/package-artifact.py", "independent",
                 "--name", "pkg-refused", "--authority", "stdio-only", "--executable", refused_executable,
                 "--receipt", refused_receipt, "--receipt-sha256", digest(refused_receipt.read_bytes()),
                 "--notice", refused_notice,
                 *package_args("independent", refused_archive, "1", "declared native N1 non-ELF fixture",
                               "declared no toolchain; non-ELF fixture")], self.platform)
            self.put(refused_archive)
            refused = self.install(refused_archive)
            self.call("select-refused", f"/bin/pkg select pkg-refused {refused}", expect=0)
            status, out, err = self.call("refused-launch", "/bin/pkg run pkg-refused")
            if b"pkg: child exit" in err:
                raise RuntimeError("refused-launch path not exercised: child started")
            require(status != 0 and b"spawn selected package child" in err,
                    f"non-ELF launch did not refuse at spawn: status={status}, stdout={out!r}, stderr={err!r}")
            if b"possible published child" in err or b"refused launch reference retained" in err:
                raise RuntimeError("refused-launch census did not establish absence")
            _, store_status, _ = self.call("refused-launch-status", "/bin/pkg status", expect=0)
            require(store_status == b"clean\n", f"refused launch did not release its starting reference: {store_status!r}")
            self.record("refused-launch", {"artifact": refused, "status": status, "stderr": err.decode(),
                                           "reference_released": True, "store_clean": True,
                                           "census_basis_observed": False})
            # 6. Preserve the stopped image and the ordinary distress-marker checks.
            self.call("named-shutdown", "shutdown", expect=0)
            self.wait_clean_halt()
            self.record("named-accounted-shutdown", {"clean_halt": True})
        finally:
            if hasattr(self, "target"):
                self.stop()
        self.finish("PASS native N1: accounted inherited binding, named replacement, unnominated refusal, refused-launch release")

    def stop(self):
        self.target.stop()
        markers = (b"ABSD PANIC", b"KERNEL FAULT vector=", b"pkg fixture timed out waiting for session teardown")
        for log in self.work.rglob("*"):
            if log.is_file() and log.suffix in (".log", ".serial", ".stdout", ".stderr"):
                data = log.read_bytes()
                require(not any(marker in data for marker in markers), f"distress marker in {log}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--authority-mutant", action="store_true")
    parser.add_argument("--nested-read-only", action="store_true")
    parser.add_argument("--setup-only", action="store_true")
    parser.add_argument("--format-recovery", action="store_true")
    parser.add_argument("--run-identity", action="store_true")
    parser.add_argument("--named-accounted", action="store_true")
    parser.add_argument("--work", type=Path)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    if sum((args.prepare, args.run, args.authority_mutant, args.nested_read_only, args.setup_only,
            args.format_recovery, args.run_identity, args.named_accounted)) != 1:
        parser.error("choose exactly one native operation")
    if args.prepare:
        prepare(root)
    else:
        require(args.work is not None, "--work is required with every native operation but --prepare")
        require(not args.work.exists(), "native work directory must be fresh")
        args.work.mkdir(parents=True)
        if args.authority_mutant:
            Native(root, args.work).authority_mutant()
        elif args.nested_read_only:
            Native(root, args.work).nested_read_only()
        elif args.setup_only:
            Native(root, args.work).setup_only()
        elif args.format_recovery:
            Native(root, args.work).format_recovery()
        elif args.run_identity:
            Native(root, args.work).run_identity()
        elif args.named_accounted:
            Native(root, args.work).named_accounted()
        else:
            Native(root, args.work).run()


if __name__ == "__main__":
    main()
