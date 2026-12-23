#!/usr/bin/env python3
"""The operator image: the one served-boot deployment an operator runs
(afterboot(8)), built by scripts/build-operator-image.sh and booted by
scripts/boot-operator.sh. The test matrices build their own images; this
one is not a test fixture.

An output directory holds:

  absd-operator.iso   GRUB, the kernel, init, absd-served (the worker, with
                      an optional SSH frontend), and the file server, as a
                      `net fsd served acpi-poweroff usb-keyboard`
                      durable boot (OPERATOR_OPTIONS: an orderly shutdown
                      powers the machine off through ACPI S5; failures
                      still halt; --no-acpi-poweroff builds the halt-only
                      `net fsd served no-poweroff usb-keyboard` line)
  absd-operator.img   the disk: an ABSD filesystem holding
                        /bin         every command the platform installs,
                                     the shell, and the ports (uutils, rg)
                        /share/man   the rendered manual
                      (both on the disk under /releases/<id>/, with the
                      release record /releases/<id>/release and the
                      selection /absd/selected: docs/RELEASE.md,
                      scripts/release_record.py; `<id>` is ABSD_RELEASE_ID,
                      default `dev`, and must be the id the platform was
                      built with, or the file server refuses to serve)
                        /etc         network.conf, sshd.conf (operator/etc/
                                     in this repository, or --etc files)
                        /ssh/authorized_keys  the operator's keys
                      The file server adds /home/operator, /tmp, /var/log,
                      and the host key (/ssh/host_ed25519_seed) at the
                      first boot.
  MANIFEST            what was built from what: platform and kernel
                      commits, the release id, and the SHA-256 of every
                      installed file at its path on the disk (so /bin/ls
                      is listed as /releases/<id>/bin/ls)

The image is written the only way ABSD writes a filesystem: importer boots
(fixture-import.elf, steps 1 and 2) under the pinned kernel, each file
checked by its digest inside the guest, and then the whole tree read back
by the host's independent reader (scripts/absd_fs.py). `--reconfigure`
replaces /etc files (and optionally authorized_keys) on an existing image,
whole, as one commit each (importer step 4), with the machine halted; it
refuses an image without /absd/selected (one built before the release
layout, which the file server would refuse to serve anyway). It updates
MANIFEST, and refuses, before writing, a directory without one: an
operator directory of scripts/release.py install (TARGET or RELEASES) is
reconfigured by `release.py reconfigure`, with the selected release's own
importer, and anything else has no record to keep.
"""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("operator_image: optimized Python is refused")


def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy AssertionError diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())


import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
from served_ram import served_qemu
from served_kernel import kernel_make, built_fsd_accounted  # noqa: F401  (release.py records the built profile)
import operator_cpus
import operator_geometry
import operator_boot_binding as ob
import absd_fs  # noqa: E402
import release_record  # noqa: E402
import ssh_absd  # noqa: E402
import c_kit_source  # noqa: E402
import config_generation
import storage_fence_host
import storage_fence_resume
import manual_coverage
import native_c
import native_c_release
import optional_packages
import games_package
import restricted_input
import validated_artifact as va
import image_flavor

spec = importlib.util.spec_from_file_location("exec_matrix", here / "exec-matrix.py")
em = importlib.util.module_from_spec(spec)
spec.loader.exec_module(em)

enroll_spec = importlib.util.spec_from_file_location("local_console_enroll", here / "local-console-enroll.py")
local_console_enroll = importlib.util.module_from_spec(enroll_spec)
enroll_spec.loader.exec_module(local_console_enroll)

ROOT = here.parent
# The writable disk. Its filesystem is the second half (Layout::format), and
# it must stage a successor release of the shipped composition beside the
# installed one: check_successor_headroom() refuses a build whose successor
# peak plus a quarter of it (em.fitted_image_bytes's rule) does not fit.
# The default reserves room for release growth (OQ-20261213T214105Z).
# Existing disks and explicit profiles use their own capacity.
IMAGE_BYTES = operator_geometry.DEFAULT_IMAGE_BYTES
DEVICE_SECTORS = IMAGE_BYTES // 512
# storage_fence_resume checks the same disk and cannot import this module.
_oracle_require((storage_fence_resume.IMAGE_BYTES == IMAGE_BYTES), lambda: ("operator image size differs from storage_fence_resume's"))
# The release id check_successor_headroom() lays a probe successor out under.
SUCCESSOR_PROBE_ID = "successor-capacity-probe"
ISO = "absd-operator.iso"
IMAGE = "absd-operator.img"
# The served boot words of the operator ISO. `acpi-poweroff` (kernel
# src/acpi_boot.rs) makes an orderly end (exit code 0) enter ACPI S5, so the
# machine powers off without QEMU's debug-exit device; a non-zero end, an
# absent or refused S5 (`ACPI POWEROFF REFUSED fallback=halt`) or a returned
# attempt (`ACPI S5 POWEROFF FAILED fallback=halt`) still ends through
# debug-exit, else halts. With `served` it also arms the fixed power button
# (kernel docs/POWER-BUTTON.md). Owner decision absd-coord #202, 2026-11-11.
OPERATOR_OPTIONS = ob.operator_options(poweroff=True)
HALT_ONLY_OPTIONS = ob.operator_options(poweroff=False)
# The platform's own commands (commands/NAME) and the ports (ports/NAME:
# uutils and ripgrep): every command /bin carries. No test helper (sshtest,
# fsd-probe, sh-probe, exec-probe) is installed.
NATIVE = ["echo", "pwd", "ls", "cat", "printenv", "uname", "mkdir", "rm", "mv", "cp", "head", "tail",
          "wc", "sha256sum", "stat", "df", "access", "du", "realpath", "sync", "man", "more", "date", "uptime", "release", "sysinfo", "health", "net-status", "fetch", "host", "file", "fuser", "versions", "ping", "terminal-size", "ps", "top", "absd-top", "interfaces", "ifconfig", "netstat", "dmesg", "effects", "logs", "owe", "who", "hinv", "alibi", "pkg", "mwm", "absd-sftp"]
RUST_PORTS = ["basename", "seq", "cut", "fold", "nl", "uniq", "base64", "rg"]
PORTS = ["basename", "seq", "cut", "fold", "nl", "uniq", "base64", "rg",
         # sbase ports (userland/PORTS.tsv, base-userland lane 2026-10-12; owner D-01)
         "printf", "test", "grep", "sort", "sed", "od", "cmp", "ed", "find", "diff", "hexdump", "tar", "tr", "dirname", "tee", "sleep", "rmdir", "paste",
         # pdpmake (cports/pdpmake, owner-approved dedication 2026-11-16)
         "make",
         # native developer tranche (userland/README.md, 2026-11-16)
         "comm", "cksum", "expr", "split", "strings", "patch", "expand", "unexpand", "join",
         # commands run through the shared spawn unit (cports/spawn, 2026-11-17)
         "xargs", "env",
         # stdin staging in a writable working directory
         "sponge", "awk"]
AWK_NOTICE = "cports/awk/awk.LICENSE"
QEMU = "qemu-system-x86_64 -cpu max,vendor=GenuineIntel,+rdrand"


class Failed(Exception):
    pass


KERNEL_MAKE_TAIL_BYTES = 64 * 1024


class KernelBuildFailed(subprocess.CalledProcessError):
    """Keep bounded make diagnostics in tracebacks as well as the run logger."""
    def __str__(self):
        tail = self.output.decode("utf-8", errors="replace")
        return (f"{super().__str__()}\n"
                f"make stdout/stderr tail ({len(self.output)} bytes, limit {KERNEL_MAKE_TAIL_BYTES}):\n{tail}")


def c_ports_installed(root=ROOT):
    """Return canonical-pin/receipt checked buffers from this checkout's
    reader, including for a prebuilt or alternate platform tree."""
    try:
        return c_kit_source.read_installed(root, root / "ports")[1]
    except (c_kit_source.Refused, OSError) as error:
        raise Failed("C KIT SOURCE REFUSED: " + str(error)) from error


SHELL_BUILTINS = ["authpath"]

# Copied executable aliases; their target must be in this composition.
ALIASES = {"sh": "absd-sh", "why": "alibi"}


def command_names(https_document=False, *, private_https_fetch=False, ssh=True):
    """No-I/O declaration, shared with composition and manual coverage."""
    programs = NATIVE + ["absd-sh"]
    if not ssh:
        programs = [name for name in programs if name != "absd-sftp"]
    aliases = [name for name, target in ALIASES.items() if target in programs]
    optional = (["https-document"] if https_document else []) + (["https-fetch"] if private_https_fetch else [])
    return programs + aliases + SHELL_BUILTINS + optional + PORTS


def platform_programs(root, ssh):
    """Where this image's platform programs (commands/, absd-logd.elf,
    maintenance-inspector.elf) were built: the stock build, or for a no-SSH
    image the same package built with the `no-ssh` selection."""
    return pathlib.Path(root) if ssh else pathlib.Path(root) / "no-ssh"


def private_https_fetch_bytes(root, receipt_path):
    """Select the client from this checkout and its exact native build receipt."""
    binary = root.resolve() / "https-fetch.elf"
    receipt_path = pathlib.Path(receipt_path)
    try:
        if receipt_path.is_symlink() or not receipt_path.is_file() or not 0 < receipt_path.stat().st_size <= 1 << 20:
            raise ValueError("expected a bounded regular build receipt")
        receipt = json.loads(receipt_path.read_bytes())
        try:
            revision, tree = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD", "HEAD^{tree}"], text=True, stderr=subprocess.DEVNULL
            ).splitlines()
            # As the client's build checked it: this tree only (a source
            # release keeps the Platform in one directory of its repository).
            dirty = subprocess.check_output(
                ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all", "--", "."], text=True
            )
        except (OSError, subprocess.CalledProcessError):
            raise ValueError("the receipt names a Git commit and this tree has none; build the client and the "
                             "image from one Git checkout (docs/NATIVE-HTTPS-FETCH.md)") from None
        if (dirty or receipt["schema_version"] != 1 or receipt["source_revision"] != revision
                or receipt["source_tree"] != tree or receipt["tracked_dirty"] is not False
                or receipt["untracked_source"] is not False):
            raise ValueError("receipt does not match the clean checkout")
        expected_inputs = {
            "cargo_lock_sha256": root / "tls/Cargo.lock",
            "target_sha256": root / "targets/x86_64-unknown-absd.json",
        }
        if any(receipt[field] != hashlib.sha256(path.read_bytes()).hexdigest()
               for field, path in expected_inputs.items()):
            raise ValueError("receipt lock or target differs")
        application = receipt["application"]
        if (application["schema"] != "absd-https-fetch-build/1"
                or application["fixture_selectors"] is not False or receipt["root_der"] is not None
                or receipt["service_selectors"] is not None or receipt["reused_client_sha256"] is not None):
            raise ValueError("receipt is not an unprovisioned application build")
        outputs = receipt["outputs"]
        output = outputs["https_fetch"]
        if (set(outputs) != {"https_fetch"} or output["path"] != str(binary) or binary.is_symlink()
                or not binary.is_file()):
            raise ValueError("expected this checkout's standalone https-fetch.elf")
        with binary.open("rb") as stream:
            data = stream.read((16 << 20) + 1)
        if (not 0 < len(data) <= 16 << 20 or output["bytes"] != len(data)
                or output["sha256"] != hashlib.sha256(data).hexdigest()):
            raise ValueError("executable bytes differ from the build receipt")
        return data
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        raise Failed(f"HTTPS fetch receipt: {error}") from error


def require_base_files(files, *, native_digests=None):
    # The assembler's policy applies even when inputs come from another root.
    try:
        optional_packages.base_files(ROOT, files, native_digests=native_digests)
    except optional_packages.InvalidPackage as error:
        raise Failed(str(error)) from error


def require_base_links(binaries, *, source_root=ROOT, c_ports=(), private_fetch=None):
    checked_compilations = set()
    try:
        for binary, data in binaries:
            if data.startswith(b"\x7fELF"):
                optional_packages.base_link(
                    ROOT, binary, data, source_root=source_root, c_port=binary.name in c_ports,
                    private_fetch=binary == private_fetch, checked_compilations=checked_compilations)
    except optional_packages.InvalidPackage as error:
        raise Failed(str(error)) from error


def require_base_elfs(paths):
    binaries = [pathlib.Path(path) for path in paths if path]
    files = [(binary, binary.read_bytes()) for binary in binaries if binary.is_file()]
    require_base_files((binary.name, data) for binary, data in files)
    require_base_links(files)
    return files


# Owner, 2026-12-18: the reviewed native C files may be used for private
# development. Pin the sorted logical paths and file digests, independently of
# release metadata. Never derive this pin from the image.
PRIVATE_KIT = "01b16bb849356217faf88416148e0063d603698bdd1e295919b794e985a69bf6"


def private_kit_digests(selection):
    files = dict(selection)
    if (len(files) != len(selection) or native_c_release.ELIGIBLE in files
            or files.pop(native_c_release.PRIVATE, None) != native_c_release.PRIVATE_TEXT):
        return {}
    if not files.get(native_c.CURRENT_KIT_RECEIPT):
        return {}
    digests = {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}
    # The current-kit receipt changes identity with each build; its bytes are checked separately.
    static = {path: digest for path, digest in digests.items() if path != native_c.CURRENT_KIT_RECEIPT}
    record = json.dumps(sorted(static.items()), separators=(",", ":")).encode()
    return digests if hashlib.sha256(record).hexdigest() == PRIVATE_KIT else {}


def system_files(root=ROOT, *, private_https_fetch_receipt=None, release_id=None, ssh=True,
                 native_readback=None):
    """The release's own files at the paths a session sees (/bin, /share);
    release_record.release_layout places them on the disk. If supplied,
    native_readback receives only this selection's physical path digests."""
    if native_readback is not None:
        native_readback.clear()
    cports = c_ports_installed(root)
    if set(cports) != set(PORTS) - set(RUST_PORTS):
        raise Failed("verified C ports do not match the operator image's C-port list")
    document = os.environ.get("ABSD_HTTPS_DOCUMENT", "0")
    if document not in {"0", "1"}:
        raise Failed("ABSD_HTTPS_DOCUMENT must be 0 or 1")
    private_fetch = private_https_fetch_receipt is not None
    names = command_names(document == "1", private_https_fetch=private_fetch, ssh=ssh)
    programs = platform_programs(root, ssh)
    files = []
    links = []
    for name in names:
        if name in SHELL_BUILTINS:
            continue
        if name == "https-fetch":
            binary = root / "https-fetch.elf"
            data = private_https_fetch_bytes(root, private_https_fetch_receipt)
        elif name in cports:
            binary = root / "ports" / name
            data = cports[name]
        else:
            # A no-SSH image takes every platform program from the build
            # made with the image-wide selection (prepare-and-build.sh).
            directory = root / "ports" if name in RUST_PORTS else programs / "commands"
            binary = directory / name
            data = binary.read_bytes()
        links.append((binary, data))
        if name in ALIASES and data != (programs / "commands" / ALIASES[name]).read_bytes():
            raise Failed(f"/bin/{name} must be byte-identical to /bin/{ALIASES[name]}")
        files.append((f"/bin/{name}", data))
        if name == "awk":
            files.append(("/share/ports/awk.LICENSE", (root / AWK_NOTICE).read_bytes()))
    native_requested = bool(os.environ.get("ABSD_NATIVE_C_TOOLCHAIN"))
    if native_requested and not os.environ.get("ABSD_CKIT_BUILD"):
        raise Failed("NATIVE C TOOLCHAIN REFUSED: ABSD_CKIT_BUILD is required for current kit provenance")
    try:
        # release_id: the id the files are laid out under (None: private);
        # only the release the eligibility list names may be eligible.
        selection = native_c.files(root, os.environ.get("ABSD_NATIVE_C_TOOLCHAIN"), release=release_id)
        native_digests = (native_c_release.selected_digests(ROOT, selection, release_id)
                          or private_kit_digests(selection))
        files += selection
    except (native_c.Refused, native_c_release.Refused, OSError) as error:
        raise Failed(f"NATIVE C TOOLCHAIN REFUSED: {error}") from error
    files += ssh_absd.manual(root, native_c=bool(os.environ.get("ABSD_NATIVE_C_TOOLCHAIN")),
                             private_https_fetch=private_fetch, ssh=ssh)
    try:
        manual_coverage.check(root, names, files, extra_man_dirs=[root / "target/absd-utils-source/man"])
    except manual_coverage.Refused as error:
        raise Failed(f"MANUAL COVERAGE REFUSED: {error}") from error
    require_base_files(files, native_digests=native_digests)
    if native_requested and not native_digests:
        raise Failed("NATIVE C TOOLCHAIN REFUSED: current kit provenance or private content pin is missing")
    # Only command producers supply base link maps. Native C tools and
    # startup objects come from the separately checked loader above.
    require_base_links(links, source_root=root, c_ports=cports,
                       private_fetch=root / "https-fetch.elf" if private_fetch else None)
    if native_readback is not None:
        native_readback.update({release_record.physical(path, release_id): digest
                                for path, digest in native_digests.items()})
    return files


def etc_files(etc_dir=None, root=ROOT, ssh=True):
    """/etc as operator/etc/ has it, with every regular file of `etc_dir`
    added or put in its place. A no-SSH image has no sshd.conf, and takes
    the defaults whose comments name the SSH server from operator/etc-no-ssh/."""
    chosen = {p.name: p for p in sorted((root / "operator" / "etc").iterdir()) if p.is_file()}
    if not ssh:
        chosen.pop("sshd.conf", None)
        neutral = root / "operator" / "etc-no-ssh"
        # A tree without them keeps the stock text, which the image check refuses.
        if neutral.is_dir():
            chosen.update({p.name: p for p in sorted(neutral.iterdir()) if p.is_file()})
    if etc_dir is not None:
        custom = {p.name: p for p in sorted(pathlib.Path(etc_dir).iterdir()) if p.is_file()}
        if not ssh and "sshd.conf" in custom:
            raise Failed("a no-SSH image must not install /etc/sshd.conf")
        chosen.update(custom)
    files = [(f"/etc/{name}", path.read_bytes()) for name, path in sorted(chosen.items())]
    require_base_files(files)
    return files


def authorized(path):
    data = pathlib.Path(path).read_bytes()
    lines = [line for line in data.decode().splitlines() if line.strip() and not line.startswith("#")]
    if not lines or any(not line.startswith("ssh-ed25519 ") for line in lines):
        raise Failed(f"{path}: sshd accepts only ssh-ed25519 lines (no options); give at least one")
    return data


def local_login_path(ssh=True):
    """Where the image keeps the operator's verifier: an SSH image at the
    established /ssh/local-login (so a release installed over an existing
    image reads the enrollment it had), a no-SSH image under /accounts
    (served-core/src/local_auth.rs VERIFIER_PATH; fsd/src/accounts.rs)."""
    return "/ssh/local-login" if ssh else "/accounts/local-login"


def local_login_files(out, token_file=None, verifier=None, *, ssh=True, first_boot=False):
    """One per-image enrollment; only the verifier enters artifact/site bytes.

    Secrets live outside the output directory so recursive artifact copying or
    release-manifest enumeration cannot pick them up. Existing enrollment can
    be reused explicitly; fresh identity creation never overwrites a token.
    """
    out = pathlib.Path(out).resolve()
    if first_boot:
        if not ssh:
            raise Failed("no-SSH images do not support first-boot enrollment; enroll a verifier explicitly")
        if verifier is not None or token_file is not None:
            raise Failed("first-boot enrollment is exclusive")
        return [(local_login_path(ssh), b"ABSD-LOCAL-2 pending".ljust(86,b".")+b"\n")]
    if verifier is not None:
        if token_file is not None:
            raise Failed("choose --local-login-verifier or --local-token-file")
        data = pathlib.Path(verifier).read_bytes()
        if not re.fullmatch(rb"(?:ABSD-LOCAL-1 operator [0-9a-f]{64}|ABSD-LOCAL-2 operator [A-Za-z0-9+/]{64})\n", data):
            raise Failed("local login verifier must be a valid ABSD-LOCAL-1 or ABSD-LOCAL-2 operator descriptor")
    else:
        token = pathlib.Path(token_file).resolve() if token_file is not None else out.with_name(out.name + ".local-console-token")
        descriptor = pathlib.Path(str(token) + ".verifier")
        if token.is_relative_to(out) or descriptor.is_relative_to(out):
            raise Failed("local login token and enrollment files must be outside the artifact output directory")
        if token.exists() or descriptor.exists():
            raise Failed("local login enrollment already exists; reuse --local-login-verifier or choose a new external --local-token-file")
        try:
            local_console_enroll.enroll(descriptor, token)
        except OSError as error:
            raise Failed(f"local login enrollment could not be created: {error}") from error
        data = descriptor.read_bytes()
    return [(local_login_path(ssh), data)]


def check_built_iso(built, step, options, batch_input, data=None):
    """The boot contract of one built ISO: its grub.cfg is exactly the
    durable recipe's commands for this step, these options and the batch
    module. `batch_input` is False/None, or the batch bytes this build
    selected: then the ISO's boot/batches.bin must be exactly those bytes,
    not only named by the directive. The Makefile lint
    (check-operator-boot-line.py --kernel) proves nothing about an
    artifact."""
    data = pathlib.Path(built).read_bytes() if data is None else data
    result = ob.validate_durable_grub(ob.iso_payload(data)[1], step, options, bool(batch_input))
    if isinstance(batch_input, (bytes, bytearray)):
        try:
            (member,) = ob.iso_files(data, "boot/batches.bin")
        except ob.BindingError as error:
            raise Failed(f"{built}: batch module member: {error}") from None
        if member != batch_input:
            raise Failed(f"{built}: boot/batches.bin is not the selected batch input "
                         f"({hashlib.sha256(member).hexdigest()} != {hashlib.sha256(batch_input).hexdigest()})")
    return result


VALIDATED_SUFFIX = va.SUFFIX


def validated_sha256(staged):
    """The digest take_built_iso validated for `staged`."""
    try:
        return va.recorded(staged)
    except va.Refused as error:
        raise Failed(str(error)) from None


def copy_validated(staged, destination, *, carry_record=True):
    """Continuity (validated_artifact.place): copy a validated ISO, admitted
    only when the bytes copied match its record. Returns the validated
    digest, which every later record takes."""
    try:
        return va.place(staged, destination, carry_record=carry_record)
    except va.Refused as error:
        raise Failed(str(error)) from None


# Make flags that would make `make durable-iso` report success without
# writing the ISO (dry run, question, touch). Inherited MAKEFLAGS never
# reach the durable build.
MAKE_FLAG_VARIABLES = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS")


def durable_outputs(kernel, step):
    """What `make durable-iso` writes for `step` at its fixed locations: the
    ISO, its kernel sidecars and the ISO tree."""
    durable = pathlib.Path(kernel) / "build" / "durable"
    iso = durable / f"absd-durable-{step}.iso"
    return iso, [iso, *(pathlib.Path(str(iso) + suffix) for suffix in (".kernel.debug", ".kernel.json"))], durable / f"iso-{step}"


def take_built_iso(built, work, step, options, batch_input, tail=b"", log=print):
    """This run's ISO (make's fixed output was removed before the build),
    staged per run and validated there; the staged path is returned."""
    if built.is_symlink() or not built.is_file():
        error = Failed(f"durable-iso: make reported success but this run wrote no ISO at {built}\n"
                       + tail.decode("utf-8", errors="replace"))
        log(str(error))
        raise error
    # Read once: the bytes validated are the bytes hashed, staged and
    # recorded (validated_artifact.admit); nothing reopens a path for them.
    data = built.read_bytes()
    check_built_iso(built, step, options, batch_input, data)
    return stage_built_iso(built, work, step, data)


def stage_built_iso(built, work, step, data):
    """Copy this run's ISO (and its kernel sidecars, when the recipe wrote
    them) into a new per-run staging directory under `work`; the staged
    copy is what is validated and returned. A filename is a locator, not an
    identity."""
    stage = pathlib.Path(tempfile.mkdtemp(prefix=f"durable-{step}-", dir=work))
    staged = stage / built.name
    va.admit(data, staged)
    for source in (pathlib.Path(str(built) + ".kernel.debug"), pathlib.Path(str(built) + ".kernel.json")):
        if source.is_file() and not source.is_symlink():
            shutil.copyfile(source, stage / source.name)
    return staged


def kernel_iso(kernel, step, worker, options="", server="", input_bytes=b"", work=None, operator_smp=False, logger="", log=print, inspector="", logd_fault="0", *, batch_input=None, fsd_accounted=None, no_ssh=False, transport=None, local_console=True):
    if transport is None:
        transport = (pathlib.Path(worker).with_name("ssh-transport.elf")
                     if step == 0 and not no_ssh and pathlib.Path(worker).name in ("sshd.elf", "absd-served.elf")
                     and {"fsd", "net"} <= set(options.split()) else "")
    if transport and (no_ssh or step != 0 or not {"fsd", "net"} <= set(options.split()) or not server):
        raise ValueError("SSH transport requires a networked FSD boot")
    if step == 0 and "served" in options.split():
        # Make consumes private copies of the very buffers just admitted.
        frozen = {}
        for path, data in require_base_elfs([worker, server, logger, inspector, transport]):
            if not data.startswith(b"\x7fELF"):
                continue
            destination = pathlib.Path(tempfile.mkdtemp(prefix="served-elf-", dir=work)) / path.name
            destination.write_bytes(data)
            frozen[path] = destination
        worker, server, logger, inspector, transport = (
            frozen.get(pathlib.Path(path), path) if path else path for path in (worker, server, logger, inspector, transport))
    if logd_fault not in ("0", "1"):
        raise ValueError("logd_fault must be 0 or 1")
    input_path = pathlib.Path(work) / f"input-{hashlib.sha256(input_bytes).hexdigest()}.bin"
    input_path.write_bytes(input_bytes)
    command = [*kernel_make(release=True), *(["--no-ssh"] if no_ssh else []), *(["--operator-smp"] if operator_smp else []), "--no-print-directory", "-C", str(kernel), "durable-iso", f"DURABLE_STEP={step}",
                    f"BLOCK_DEVICE={ob.DURABLE_BLOCK_DEVICE}",
                    "ABSD_FORMAT_IMPORT=" + ("1" if step == 1 and pathlib.Path(worker).name == "fixture-import.elf" else ""),
                    f"EXTERNAL_USER_ELF={worker}", f"EXTERNAL_INPUT={input_path}", f"EXTERNAL_READER_ELF=",
                    "EXTERNAL_READER_INPUT=", f"DURABLE_OPTIONS={options}", f"FILE_SERVER_ELF={server}", f"LOGD_ELF={logger}", f"LOGD_FAULT={logd_fault}",
                    f"MAINTENANCE_INSPECTOR_ELF={inspector}", f"SSH_TRANSPORT_ELF={transport}",
                    f"ABSD_LOCAL_CONSOLE={int(local_console and step == 0 and 'served' in options.split())}",
                    f"ABSD_FOREGROUND_GRAPHICS={int(local_console and step == 0 and 'served' in options.split())}"]
    batch_bytes = None
    if batch_input is not None:
        if step not in (1, 2, 3, 6) or options not in ("batch-import", "batch-import console-diag"):
            raise ValueError("module source requires a dedicated importer boot")
        # The member the ISO must carry: these bytes, selected before make.
        batch_bytes = pathlib.Path(batch_input).read_bytes()
        command.append(f"DURABLE_BATCH_INPUT={batch_input}")
    env = {key: value for key, value in os.environ.items() if key not in MAKE_FLAG_VARIABLES}
    if fsd_accounted is not None:
        env["ABSD_FSD_ACCOUNTED"] = fsd_accounted
    # Freshness: nothing at make's fixed output locations survives from an
    # earlier build, and the build-tree lock keeps other cooperating builders
    # (every tool here takes it) out from the clear through the read of
    # make's output. The lock is advisory: it is not protection against a
    # writer that does not take it.
    with va.build_tree_lock(kernel):
        return _locked_kernel_iso(kernel, step, options, work, log, command, env, batch_bytes)


def _locked_kernel_iso(kernel, step, options, work, log, command, env, batch_bytes):
    built, outputs, tree = durable_outputs(kernel, step)
    for path in outputs:
        path.unlink(missing_ok=True)
    shutil.rmtree(tree, ignore_errors=True)
    tail = bytearray()
    # Drain while make runs: neither memory nor a temporary log grows with
    # the full build output. Merging stderr preserves the pipe's byte order.
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env) as process:
        try:
            while chunk := process.stdout.read(8192):
                tail.extend(chunk)
                del tail[:-KERNEL_MAKE_TAIL_BYTES]
            returncode = process.wait()
        except BaseException:
            # Match subprocess.run's child cleanup on exceptional exits. The
            # context manager reaps it after killing, then preserves the error.
            process.kill()
            raise
    if returncode:
        error = KernelBuildFailed(returncode, command, output=bytes(tail))
        log(str(error))
        raise error
    staged = take_built_iso(built, work, step, options, batch_bytes, bytes(tail), log)
    if "ABSD_LINUX_L2_BUSYBOX" in os.environ:
        restricted_input.require_l2_path(staged)
    return staged


def import_boots(kernel, image, plan, work, qemu=QEMU, root=ROOT, log=print, *, fresh=False):
    """The importer boots of `plan`. Everything that can refuse without a
    boot runs first, outside the guard: the plan against this image (its
    replacement paths, its capacity) and every boot's ISO, built and kept
    in `work`. Only then does storage_fence_host.mutation mark the image
    dirty; a boot that fails leaves it dirty."""
    try:
        isos = _prepare_boots(kernel, image, plan, work, root, log)
        with storage_fence_host.mutation(image, fresh=fresh):
            return _import_boots(kernel, image, plan, isos, work, qemu, log)
    except (ValueError, absd_fs.Refused) as error:
        raise Failed(str(error)) from error


def _prepare_boots(kernel, image, plan, work, root, log):
    records, capacity = em.inspect_import_plan(image, plan)
    log("OPERATOR IMPORT CAPACITY " + json.dumps(capacity, sort_keys=True))
    log("OPERATOR IMPORT PLAN " + json.dumps(records, sort_keys=True))
    isos = []
    for index, (step, entries) in enumerate(plan, 1):
        try:
            options = "console-diag" if os.environ.get("ABSD_BLOCK_ATTACH") == "laptop" else ""
            built = kernel_iso(kernel, step, root / "fixture-import.elf", options=options,
                               input_bytes=em.stream(entries), work=work, log=log)
        except subprocess.CalledProcessError as error:
            raise Failed(f"importer boot {index} (step {step}): the kernel ISO build failed "
                         f"(exit {error.returncode}); nothing was written\n{error}") from error
        # Every step-N ISO is built at one path in the kernel copy: keep each.
        isos.append(pathlib.Path(shutil.copyfile(built, pathlib.Path(work) / f"import-{index:03d}.iso")))
    return isos


def _import_boots(kernel, image, plan, isos, work, qemu, log):
    for index, ((step, entries), iso) in enumerate(zip(plan, isos), 1):
        serial = pathlib.Path(work) / f"import-{index:03d}.serial.log"
        status = subprocess.run([str(pathlib.Path(kernel) / "scripts" / "durable-boot.sh"), str(iso), str(image),
                                 str(serial), "900", *served_qemu(qemu)], check=True, capture_output=True,
                                text=True).stdout.strip()
        text = ssh_absd.captured(serial.read_bytes())
        if status != "3" or f"FIXTURE IMPORT OK files={len(entries)}" not in text:
            raise Failed(f"importer boot {index} (step {step}): QEMU status {status}\n{text[-1500:]}")
        log(f"operator image: importer boot {index}/{len(plan)} step {step}: {len(entries)} files")


def namespace(image):
    try:
        sectors = storage_fence_resume.image_sectors(image)
    except storage_fence_resume.Refused as error:
        raise absd_fs.Refused(str(error)) from None
    region = absd_fs.fs_region(image, sectors)
    selected = absd_fs.select(region)
    return {path: dict(record, fs_id=selected["fs_id"], kind=2 if record["dir"] else 1)
            for path, record in absd_fs.tree(region, selected).items()}


def verify_import_paths(image, files, log=print):
    """Check all named objects, including empty dirs, under imported trees."""
    expected = {path.rstrip("/") for path, _ in files}
    allowed = set(expected)
    for path in expected:
        allowed.update(str(p) for p in pathlib.PurePosixPath(path).parents)
    roots = set()
    temp_parents = {str(pathlib.PurePosixPath(path).parent) for path in expected} | {"/absd", "/etc"}
    for path in expected:
        parts = path.split("/")
        if len(parts) >= 3 and parts[1] == "releases":
            roots.add("/".join(parts[:3]))
        elif len(parts) >= 2 and parts[1] in ("bin", "share"):
            roots.add("/" + parts[1])
    for path in namespace(image):
        if em.reserved_import_path(path):
            parts = pathlib.PurePosixPath(path).parts
            candidate = next(pathlib.PurePosixPath(*parts[:i + 1]) for i, part in enumerate(parts)
                             if re.fullmatch(r"\.absd-import-[0-9a-fA-F]{4}", part))
            if str(candidate.parent) in temp_parents:
                raise Failed(f"unresolved_import_temp {path}")
            log(f"IMPORT LOOKALIKE path={path}: outside import parents; ownership unestablished; inspect before removal")
        if path not in allowed and any(path == root or path.startswith(root + "/") for root in roots):
            raise Failed(f"unlisted import path {path}")


def tree(image):
    # The disk's own geometry: reading never assumes the creation size.
    try:
        sectors = storage_fence_resume.image_sectors(image)
    except storage_fence_resume.Refused as error:
        raise absd_fs.Refused(str(error)) from None
    region = absd_fs.fs_region(image, sectors)
    if region is None:
        raise absd_fs.Refused("no filesystem region")
    selected = absd_fs.select(region)
    return {path: absd_fs.content(region, selected, record)
            for path, record in absd_fs.tree(region, selected).items()
            if not path.endswith("/") and ssh_absd.record_is_file(region, selected, record)}


def check_successor_headroom(image, logical, release_id="dev"):
    """Refuse an image that cannot stage a successor of its own composition:
    the release's logical files (`/bin/...`, `/share/...`) under another
    release id, plus the resume slot when the disk lacks it, as `release.py
    stage` would import them. Import peaks depend on order, so the files go
    in stage's order: release.py Release._tree_bytes reads tree/ sorted by
    path. The successor's peak extra allocation must fit with a quarter of
    it to spare. Returns check_import_capacity's figures."""
    other = SUCCESSOR_PROBE_ID if release_id != SUCCESSOR_PROBE_ID else SUCCESSOR_PROBE_ID + "-2"
    ordered = sorted(logical, key=lambda item: pathlib.PurePosixPath(item[0]))
    files = release_record.release_layout(ordered, other, select=False)
    state = ssh_absd.storage_fence_state
    if state.RESUME_PATH not in tree(image):
        files.append((state.RESUME_PATH, state.RESUME_NONE))
    try:
        capacity = em.check_import_capacity(image, em.import_plan(files))
    except ValueError as error:
        raise Failed(f"successor_headroom: {error}") from None
    peak = capacity["peak_extra_blocks"]
    need = peak + -(-peak // 4)
    if capacity["free_blocks"] < need:
        raise Failed(f"successor_headroom peak_extra_blocks={peak} free_blocks={capacity['free_blocks']} "
                     f"needs {need} (peak plus a quarter): this operator image "
                     f"cannot stage a successor of this composition")
    return capacity


def verify(image, files, *, base=False, native_digests=None):
    found = tree(image)
    if base:
        require_base_files(found.items(), native_digests=native_digests)
    for path, data in files:
        if found.get(path) != data:
            raise Failed(f"the host reader sees different bytes at {path}")
    verify_import_paths(image, files)
    return found


def verify_historical_base(image):
    """Read the exact retained pre-map release under its digest-pinned list."""
    pin = optional_packages.base_policy(ROOT)["historical_base_links"]
    raw = (ROOT / optional_packages.path_name(pin["path"])).read_bytes()
    if optional_packages.digest(raw) != pin["sha256"]:
        raise Failed("historical base ELF exemption list digest differs")
    record = json.loads(raw)
    with pathlib.Path(image).open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != record["blank_disk_sha256"]:
            raise Failed("historical base disk differs from its recorded SHA-256")
    files = tree(image)
    require_base_files(files.items())
    on_disk = {path: optional_packages.digest(data) for path, data in files.items()
               if data.startswith(b"\x7fELF")}
    recorded_disk = {path: sha256 for path, sha256 in record["elfs"].items() if path.startswith("/")}
    if record["schema"] != 1 or on_disk != recorded_disk:
        raise Failed("historical base ELF set differs from its exemption list")
    return record["release"], len(on_disk)


def git_head(path):
    try:
        return subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], check=True, capture_output=True,
                              text=True).stdout.strip()
    except subprocess.CalledProcessError:
        return "unknown"


def public_source_identity(path):
    """Checked curated component mapping, distinct from its actual repository.

    The qualified committed SOURCE-MANIFEST supplies upstream provenance;
    this reader verifies its custody and the actual clean component tree.
    It does not re-derive the curation from unavailable upstream history.
    """
    path = pathlib.Path(path).resolve()
    if (path / ".git").exists():
        return None  # Existing standalone checkout behavior is unchanged.
    top = path.parent
    manifest = top / "SOURCE-MANIFEST.toml"
    if not manifest.exists():
        return None
    try:
        def read(*args):
            return subprocess.check_output(["git", "-C", str(top), *args], stderr=subprocess.PIPE)
        if (manifest.is_symlink() or not manifest.is_file()
                or pathlib.Path(read("rev-parse", "--show-toplevel").decode().strip()).resolve() != top):
            raise Failed("public source mapping is outside the actual repository")
        raw = manifest.read_bytes()
        if read("show", "HEAD:SOURCE-MANIFEST.toml") != raw:
            raise Failed("public SOURCE-MANIFEST differs from its committed bytes")
        entries = [entry for entry in tomllib.loads(raw.decode()).get("component", [])
                   if entry.get("path") == path.name]
        if len(entries) != 1 or entries[0].get("name") != path.name:
            raise Failed("public source mapping has no unique matching component")
        entry = entries[0]
        tree = read("rev-parse", "HEAD:" + path.name).decode().strip()
        if tree != entry["tree"] or read("status", "--porcelain", "--untracked-files=all", "--", path.name, "SOURCE-MANIFEST.toml").strip():
            raise Failed("public source component tree or cleanliness differs")
        for key in ("commit", "source_tree", "tree"):
            if not re.fullmatch(r"[0-9a-f]{40}", entry.get(key, "")):
                raise Failed("public source mapping has an invalid " + key)
        return {"schema": "absd-public-component-source/1",
                "repository_commit": read("rev-parse", "HEAD").decode().strip(),
                "repository_tree": read("rev-parse", "HEAD^{tree}").decode().strip(),
                "component_path": path.name, "component_tree": tree,
                "upstream_commit": entry["commit"], "upstream_tree": entry["source_tree"],
                "source_manifest_sha256": hashlib.sha256(raw).hexdigest()}
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        raise Failed("public source mapping refused: " + str(error)) from None


def identity(path):
    """The commit a kernel or platform tree is. A checkout answers for itself.
    In a source release both are directories of one repository, whose HEAD is
    the release and not either component: a disposable kernel copy carries
    what scripts/inputs.sh established when it made it, and a component in
    place is the commit the release's SOURCE-MANIFEST.toml names if it is
    still the tree named there, and `modified` if not."""
    path = pathlib.Path(path).resolve()
    if (path / ".git").exists():
        return git_head(path)
    if (path / ".absd-identity").is_file():
        return (path / ".absd-identity").read_text().strip()
    try:
        source = public_source_identity(path)
    except Failed:
        return "modified"
    return source["upstream_commit"] if source is not None else "unknown"


def check_selection(root, ssh):
    """(worker, file server, logger) of the image selection under `root`,
    each read back from its bytes, never taken by its name: a worker of the
    other selection, however it is named, is refused here, before anything
    is written (scripts/image_flavor.py).

    An SSH image's worker is absd-served.elf where the tree has it (a
    platform tree) and sshd.elf where it does not (a release made before
    the worker had its own name; in a platform tree the two are one file)."""
    root = pathlib.Path(root)
    programs = platform_programs(root, ssh)
    if ssh:
        worker = next((root / name for name in (image_flavor.SSH_WORKER, "sshd.elf") if (root / name).is_file()),
                      root / image_flavor.SSH_WORKER)
    else:
        worker = root / image_flavor.NO_SSH_WORKER
    file_server = root / ("absd-fsd.elf" if ssh else "absd-fsd-no-ssh.elf")
    logger = programs / "absd-logd.elf"
    try:
        image_flavor.worker(worker.read_bytes(), ssh, worker.name)
        if not ssh:
            for program in (file_server, logger):
                image_flavor.program(program.name, program.read_bytes())
    except OSError as error:
        raise Failed(f"IMAGE SELECTION REFUSED: {error}") from None
    except image_flavor.Refused as error:
        raise Failed(f"IMAGE SELECTION REFUSED: {error}") from None
    return worker, file_server, logger


def manifest_text(out, kernel, files, release_id, root=ROOT, *, iso_sha256, worker="absd-served.elf"):
    """`files` at their paths on the disk (the release layout). The ISO line
    is the validated digest the caller carries, never a fresh hash of OUT."""
    lines = [f"platform {identity(root)}", f"kernel {identity(kernel)}", f"utils {os.environ.get('ABSD_UTILS_COMMIT', 'unknown')}", f"release {release_id}",
             f"worker {worker}",
             f"iso {iso_sha256}"]
    lines += [f"file {hashlib.sha256(data).hexdigest()} {path}" for path, data in sorted(files)]
    return "\n".join(lines) + "\n"


def manifest(out, kernel, files, release_id, root=ROOT, worker="absd-served.elf", *, iso_sha256, text=None):
    if text is None:
        text = manifest_text(out, kernel, files, release_id, root, iso_sha256=iso_sha256, worker=worker)
    (out / "MANIFEST").write_text(text)


def check_no_ssh_image(out, text, log):
    try:
        checked = image_flavor.no_ssh_image(out, tree, manifest_text=text)
    except (image_flavor.Refused, absd_fs.Refused, OSError) as error:
        raise Failed(f"NO-SSH IMAGE CHECK FAIL {error}") from None
    log(f"NO-SSH IMAGE CHECK PASS objects={checked}")


def manifest_replaced(out, files):
    """MANIFEST's text after a reconfiguration: each replaced file's line
    holds its new digest (a file new to the image gets a line), so the
    manifest keeps naming what the image holds. Read before the importer
    boot, so a MANIFEST that cannot be updated refuses first."""
    lines = (out / "MANIFEST").read_text().splitlines()
    head = [line for line in lines if not line.startswith("file ")]
    entries = {}
    for line in lines:
        if line.startswith("file "):
            words = line.split(" ", 2)
            if len(words) != 3 or not re.fullmatch(r"[0-9a-f]{64}", words[1]):
                raise Failed(f"{out / 'MANIFEST'}: malformed line {line!r}; not reconfiguring")
            entries[words[2]] = words[1]
    entries.update({name: hashlib.sha256(data).hexdigest() for name, data in files})
    return "\n".join(head + [f"file {digest} {name}" for name, digest in sorted(entries.items())]) + "\n"


def manifest_replace(out, files, text=None):
    tmp = out / "MANIFEST.new"
    tmp.write_text(manifest_replaced(out, files) if text is None else text)
    tmp.replace(out / "MANIFEST")


# An operator directory of scripts/release.py (its TARGET and RELEASES):
# reconfigured by `release.py reconfigure`, not here.
RELEASE_TARGET_MARKS = ("TARGET", "RELEASES")


def check_platform_release(root, release_id):
    """The platform's commands/release must carry `release_id` (the id its
    programs were compiled with), as scripts/release.py build checks."""
    command = pathlib.Path(root) / "commands" / "release"
    if command.is_file() and release_id.encode() not in command.read_bytes():
        raise Failed(f"{root} was not built with ABSD_RELEASE_ID={release_id} (commands/release lacks the id); "
                     "set ABSD_RELEASE_ID to the id it was built with")


def build(kernel, out, keys, etc_dir=None, qemu=QEMU, root=ROOT, log=print, release_id=None, disk_profile=None, *, local_token_file=None, local_login_verifier=None, local_first_boot=False, maintenance_inspector=False, acpi_poweroff=True, private_https_fetch_receipt=None, ssh=True, absd_games=None):
    """Builds the image and the ISO into `out`: the system files in the
    release layout (with the record and the selection) first, then the
    site files (/etc, optional authorized_keys) in a boot of their own."""
    if ssh and keys is None:
        raise Failed("an SSH image requires --authorized-keys")
    if not ssh and keys is not None:
        raise Failed("--no-ssh and --authorized-keys are mutually exclusive")
    cpus = operator_cpus.profile()
    operator_cpus.qemu(qemu)  # Refuse conflicting launch arguments before writing.
    size = IMAGE_BYTES if disk_profile is None else operator_geometry.image_bytes(disk_profile)
    if os.environ.get("ABSD_NATIVE_C_TOOLCHAIN"):
        try:
            operator_geometry.require_native_c_profile([operator_geometry.NATIVE_C_PREFIX], disk_profile)
        except ValueError as error:
            raise Failed(str(error)) from None
    release_id = release_record.release_id_from_env() if release_id is None else release_record.check_id(release_id)
    check_platform_release(root, release_id)
    programs = platform_programs(root, ssh)
    if programs != root:
        check_platform_release(programs, release_id)
    worker, file_server, logger = check_selection(root, ssh)
    out = pathlib.Path(out)
    for name in (IMAGE, ISO, "MANIFEST"):
        if (out / name).exists():
            raise Failed(f"{out / name}: fresh construction requires unused output paths")
    game_files = []
    if absd_games is not None:
        try:
            game_files = games_package.image_files(*absd_games)
        except (OSError, ValueError) as error:
            raise Failed(f"optional absd-games package: {error}") from error
    out.mkdir(parents=True, exist_ok=True)
    image = out / IMAGE
    native_readback = {}
    inputs = system_files(root, private_https_fetch_receipt=private_https_fetch_receipt,
                          release_id=release_id, ssh=ssh, native_readback=native_readback) + game_files
    system = release_record.release_layout(inputs, release_id)
    site = (etc_files(etc_dir, root, ssh=ssh)
            + ([("/ssh/authorized_keys", authorized(keys))] if ssh else [])
            + local_login_files(out, local_token_file, local_login_verifier, ssh=ssh, first_boot=local_first_boot)
            + ssh_absd.storage_fence_state.fresh_files())
    if not ssh:
        # Every file the disk will hold, before the first boot: the finished
        # image is read again below, but a site file that names the SSH
        # server should cost no importer boots to find.
        try:
            for path, data in system + site:
                image_flavor.program(f"disk:{path}", data)
        except image_flavor.Refused as error:
            raise Failed(f"NO-SSH IMAGE CHECK FAIL {error}") from None
    with tempfile.TemporaryDirectory(prefix="operator-image-", dir=out) as work:
        # The disk will hold the host's private key (the file server makes
        # it at the first boot): readable by its owner only.
        # Fresh construction only: an existing image's missing/dirty guard
        # is not upgraded or repaired by reseeding. Use a fresh output.
        with open(image, "xb") as handle:
            handle.truncate(size)
        image.chmod(0o600)
        plan = em.import_plan(system)
        import_boots(kernel, image, plan, work, qemu, root, log, fresh=True)
        # The site files: one more creating boot (step 2).
        import_boots(kernel, image, [(2, site)], work, qemu, root, log, fresh=True)
        verify(image, system + site, base=True, native_digests=native_readback)
        capacity = check_successor_headroom(image, inputs, release_id)
        log(f"OPERATOR IMAGE SUCCESSOR HEADROOM peak_extra_blocks={capacity['peak_extra_blocks']} "
            f"free_blocks={capacity['free_blocks']}")
        # The maintenance inspector rides in its own slot (kernel
        # docs/hardware/IGNER-CONTAINMENT.md, "Read-only maintenance target"):
        # init starts it only in a boot the kernel granted a target.
        inspector = programs / "maintenance-inspector.elf" if maintenance_inspector else ""
        iso = kernel_iso(kernel, 0, worker,
                         options=ob.operator_options(cpus, poweroff=acpi_poweroff),
                         server=file_server, work=work, operator_smp=cpus > 1, logger=logger, log=log,
                         inspector=inspector, no_ssh=not ssh)
        # Continuity: OUT is admitted only holding the validated bytes, and
        # MANIFEST takes that digest from the record, not from OUT.
        validated = copy_validated(iso, out / ISO, carry_record=False)
        import kernel_artifacts
        kernel_artifacts.copy_sidecars(iso, out / ISO)
    text = None
    if not ssh:
        # The finished image, whole: MANIFEST, every file on the disk, the
        # raw disk and the raw ISO. A failure leaves OUT without a MANIFEST.
        text = manifest_text(out, kernel, system + site, release_id, root, iso_sha256=validated, worker=worker.name)
        check_no_ssh_image(out, text, log)
    manifest(out, kernel, system + site, release_id, root, worker=worker.name, iso_sha256=validated, text=text)
    # Readback before success: extra evidence, not the admission.
    try:
        va.verify(out / ISO, validated)
    except va.Refused as error:
        raise Failed(str(error)) from None
    log(f"OPERATOR IMAGE BUILT {out / ISO} {out / IMAGE} release={release_id} files={len(system) + len(site)}")
    return system + site


def reconfigure(kernel, out, etc_dir, keys=None, qemu=QEMU, root=ROOT, log=print):
    """Replaces the /etc files of `etc_dir` (and authorized_keys) on the
    existing image, whole (importer step 4). The machine must be halted."""
    out = pathlib.Path(out)
    image = out / IMAGE
    if not image.is_file():
        raise Failed(f"{image}: no image to reconfigure")
    found = tree(image)
    if release_record.SELECTED not in found:
        raise Failed(f"{image} has no {release_record.SELECTED}: it was built before the release layout "
                     "(docs/RELEASE.md) and the file server will not serve it; rebuild it with "
                     "build-operator-image.sh (or install a release with scripts/release.py), then reconfigure")
    try:
        selected = release_record.parse_selected(found[release_record.SELECTED])
    except release_record.Malformed as error:
        raise Failed(f"{image}: {release_record.SELECTED} is malformed ({error.reason}); not reconfiguring")
    files = [(f"/etc/{p.name}", p.read_bytes()) for p in sorted(pathlib.Path(etc_dir).iterdir()) if p.is_file()]
    require_base_files(files)
    # As fresh construction refuses them: a no-SSH image takes no SSH
    # configuration and no keys, and its MANIFEST never names either.
    no_ssh = image_flavor.is_no_ssh(out)
    if no_ssh:
        if keys is not None:
            raise Failed(f"{out} is a no-SSH image: --authorized-keys does not apply; nothing was written")
        if any(path == "/etc/sshd.conf" for path, _ in files):
            raise Failed(f"{out} is a no-SSH image: it must not install /etc/sshd.conf; nothing was written")
        try:
            for path, data in files:
                image_flavor.program(path, data)
        except image_flavor.Refused as error:
            raise Failed(f"{out} is a no-SSH image: {error}; nothing was written") from None
    if keys is not None:
        files.append(("/ssh/authorized_keys", authorized(keys)))
    if not files:
        raise Failed(f"nothing to replace in {etc_dir}")
    # Where the change is recorded, settled before the disk is touched.
    marks = [name for name in RELEASE_TARGET_MARKS if (out / name).exists()]
    if marks:
        raise Failed(f"{out} is an operator directory of scripts/release.py ({' and '.join(marks)}): reconfigure it "
                     f"with `scripts/release.py reconfigure --release <the directory of release {selected}> "
                     f"--kernel <a kernel checkout at its commit> --target {out} --etc {etc_dir}`, which writes "
                     "with that release's verified importer and records a receipt and a ledger line; "
                     "nothing was written")
    if not (out / "MANIFEST").is_file():
        raise Failed(f"{out} has no MANIFEST (build-operator-image.sh) and is no release.py operator directory: "
                     "nothing would record the change; nothing was written")
    def manifest_destination():
        if os.path.lexists(out / "MANIFEST.new"):
            raise Failed(f"{out / 'MANIFEST.new'} exists (a reconfigure that did not finish?); inspect and remove it; "
                         "nothing was written")
        text = manifest_replaced(out, files)
        if no_ssh:
            try:
                image_flavor.manifest(text)
            except image_flavor.Refused as error:
                raise Failed(f"NO-SSH IMAGE CHECK FAIL {error}; nothing was written") from None
        return text

    # Refused before the recovery lock, so a refusal writes nothing (not
    # even OUT/recovery/lock); settled again under it.
    manifest_destination()
    # The hand-off boundary with operator-authorized recovery: the recovery
    # lock, the OFD probe, and no pending authorization (release.py
    # Target.mutation; docs/WRITABLE-ENTRY.md "Operator-authorized resume").
    # The lock is held from reading MANIFEST through the importer boot, the
    # read-back and the manifest.
    try:
        with storage_fence_resume.mutation(out, image):
            physical_config=tree(image)
            try: files=config_generation.offline_plan(physical_config,files)
            except config_generation.Refused as error: raise Failed(str(error)) from None
            manifest_text = manifest_destination()
            if no_ssh:
                try:
                    image_flavor.no_ssh_iso(out, manifest_text, ISO)
                except (image_flavor.Refused, OSError) as error:
                    raise Failed(f"NO-SSH ISO CHECK FAIL {error}; nothing was imported") from None
            config_generation.unchanged_selector(tree(image),physical_config.get(config_generation.SELECTOR))
            with tempfile.TemporaryDirectory(prefix="operator-image-", dir=out) as work:
                import_boots(kernel, image, [(4, files)], work, qemu, root, log)
            verify(image, config_generation.terminal_files(files))
            if no_ssh:
                try:
                    check_no_ssh_image(out, manifest_text, log)
                except Failed as error:
                    raise Failed(f"{error}; files were imported into {image}, MANIFEST was not updated") from None
            try:
                manifest_replace(out, files, manifest_text)
            except OSError as error:
                raise Failed(f"{image} HOLDS the new files (imported and read back: "
                             f"{','.join(path for path, _ in files)}), but MANIFEST was not updated: {error}; "
                             "the same reconfigure, run again once the fault is fixed, replaces the same files "
                             "whole and updates it") from error
    except storage_fence_resume.Refused as error:
        raise Failed(str(error)) from None
    log(f"OPERATOR IMAGE RECONFIGURED {image} files={','.join(path for path, _ in files)}")
    return files


def endpoint(image):
    """(guest address, guest port) as the image's /etc files set them, by
    the host's reader: what QEMU's port forward must name."""
    try: found = config_generation.boot_view(tree(image))
    except config_generation.Refused as error: raise Failed(f"configuration selection: {error}") from None

    def setting(path, keyword, default):
        for line in found.get(path, b"").decode(errors="replace").splitlines():
            words = line.split()
            if len(words) == 2 and words[0] == keyword:
                return words[1]
        return default

    # This launcher supplies the QEMU user network. Both worker dialects
    # request its lease by default, including on disks without a site file.
    path = "/etc/network.conf"
    address = setting(path, "address", None)
    if path not in found or setting(path, "mode", None) == "dhcp":
        address = "dhcp"
    if address is None:
        raise Failed("No operator network address configured for SSH forwarding")
    if address == "dhcp":
        address = "10.0.2.15"  # forwarded QEMU user-network lease
    return (address, setting("/etc/sshd.conf", "port", "22"))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--kernel", required=True)
    b.add_argument("--authorized-keys")
    b.add_argument("--no-ssh", action="store_true", help="build the transport-neutral worker and omit every SSH payload")
    b.add_argument("--etc")
    # The release image selects this. The second spelling is the earlier name.
    b.add_argument("--https-fetch-receipt", "--private-https-fetch-receipt", dest="private_https_fetch_receipt",
                   type=pathlib.Path, metavar="FILE",
                   help="install the exact https-fetch build this receipt records as /bin/https-fetch, "
                        "with its manual page")
    b.add_argument("--absd-games", nargs=2, metavar=("FILE", "SHA256"),
                   help="include the separately verified absd-games package in this image")
    enrollment = b.add_mutually_exclusive_group()
    enrollment.add_argument("--local-first-boot", action="store_true",
                            help="set a password at the attended local console on first boot")
    enrollment.add_argument("--local-token-file", help="new owner-only token outside OUT (default: OUT.local-console-token)")
    enrollment.add_argument("--local-login-verifier", help="reuse an existing enrollment descriptor; never supply the token")
    b.add_argument("--qemu", default=QEMU)
    b.add_argument("--no-acpi-poweroff", action="store_true",
                   help="halt-only ISO: an orderly shutdown halts (QEMU debug-exit status 3) instead of ACPI S5")
    b.add_argument("--release-id", help="the release id the platform was built with "
                   "(default: ABSD_RELEASE_ID, else dev)")
    b.add_argument("--maintenance-inspector", action="store_true",
                   help="embed maintenance-inspector.elf in the boot image (its own kernel slot; "
                        "init runs it once when the boot line names a maintenance target)")
    b.add_argument("--disk-profile", choices=operator_geometry.PROFILES,
                   help=f"fresh disk size: {operator_geometry.DEFAULT_PROFILE} (default, 128 MiB filesystem), "
                        "128m (64 MiB filesystem), "
                        "512m (256 MiB filesystem) or 2g (1 GiB filesystem)")
    b.add_argument("out")
    r = sub.add_parser("reconfigure")
    r.add_argument("--kernel", required=True)
    r.add_argument("--etc", required=True)
    r.add_argument("--authorized-keys")
    r.add_argument("--qemu", default=QEMU)
    r.add_argument("out")
    h = sub.add_parser("verify-historical-base")
    h.add_argument("image")
    e = sub.add_parser("endpoint")
    e.add_argument("image")
    args = ap.parse_args()
    try:
        if args.command == "build":
            optional = {}
            if args.absd_games is not None:
                optional["absd_games"] = args.absd_games
            build(args.kernel, args.out, args.authorized_keys, args.etc, args.qemu,
                  release_id=args.release_id, disk_profile=args.disk_profile,
                  local_token_file=args.local_token_file, local_login_verifier=args.local_login_verifier,
                  **({"local_first_boot": True} if args.local_first_boot else {}),
                  maintenance_inspector=args.maintenance_inspector,
                  acpi_poweroff=not args.no_acpi_poweroff,
                  private_https_fetch_receipt=args.private_https_fetch_receipt, ssh=not args.no_ssh, **optional)
        elif args.command == "reconfigure":
            reconfigure(args.kernel, args.out, args.etc, args.authorized_keys, args.qemu)
        elif args.command == "verify-historical-base":
            release, count = verify_historical_base(args.image)
            print(f"HISTORICAL BASE LINK EXEMPTION release={release} exact_elfs={count}")
        else:
            print(*endpoint(args.image))
    except (Failed, absd_fs.Refused, release_record.Malformed, ValueError) as error:
        # After the buffered progress lines, not in the middle of one.
        sys.stdout.flush()
        print(f"operator image: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
