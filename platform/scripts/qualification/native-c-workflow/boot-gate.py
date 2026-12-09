#!/usr/bin/python3 -I
"""At-effect native C boot binding for the stock boot operator."""
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import time

JOB = Path("/build-root/absd-accounted-native-c-p5f-m0-01")
CONTROL = Path("/build-root/absd-accounted-noboot-control-p5f-01/native-c-mode0-01/native-workflow-m0-r4-reuse-02")
WORK = JOB / "native-workflow-m0-r4-reuse-02-runtime"
MEDIA = JOB / "edit-image"
KERNEL = JOB / "kernel-run/c-importer-02"
PLATFORM = JOB / "platform"
BACKING = MEDIA / "absd-operator.img"
KEY = JOB / "identity/operator-key"
BIOS = Path("/usr/share/seabios/bios-256k.bin")
QEMU = Path("/usr/bin/qemu-system-x86_64")
QEMU_PIN = "8a35ccba41582fc6c38b9df85fc9e35fa1d42f414d2d7d8090ee9b2f5e7c0854"
BIOS_PIN = "1a9ea4f17bcfb27bda5728e2c21d9fa074cf7947b9b4910bb28213a735c96735"
DISK_PIN = "2eb30838af8c8fbb13a5bf492734b70661138b1c3ac6eaa843a31a11e2c95178"
INPUTS = {
    "C-IMPORT-BINDING.json": "8d0c359f7dd9b652fed9d88a1279df74d62490d8fdd87bf6ee7a7721b552b87f",
    "absd-operator.iso": "fd42eee87ddd194c3662638696051ca625f2c319626bda6985af1c38291d7a0a",
    "absd-operator.iso.kernel.debug": "97ea7105a98e52e9ce021a940886019a959a0a5f57de165502a93a32a72138d5",
    "absd-operator.iso.kernel.json": "d018d7285921779153c6ff9f2af745385d93d4a5442b6fd05b36c95430a91110",
    "MANIFEST": "17ca54965c311dce5e19a08359df613aee94889168803a9f4d789cf2415d0fd1",
}
PUBLIC_PIN = "28978e2b4015424f8260359c4fe00993c299715262a7d72d43e0d1256475f313"
STOCK_PIN = "39f1ca0522d2f93d0309dc56dfc4dc370a752e17f22de20277c5e013a2198444"
READINESS_EVIDENCE = "a83a1eb6c94d66bf48d4fb5b55761278298511648f3e05c8f8799891c46e550a"
PRIOR_BOOT = "c5a49d8aeaa1e94197c999c9207dba39"


def require(ok, message):
    if not ok:
        raise SystemExit(f"NATIVE C BOOT REFUSED {message}")


def regular(path):
    require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode), f"noncanonical {path}")
    return path


def sha(path):
    with regular(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_backing(path, digest, device=43, inode=16656560, size=2147483648):
    info = regular(path).stat()
    require((info.st_dev, info.st_ino, info.st_size, stat.S_IMODE(info.st_mode), info.st_uid, info.st_nlink)
            == (device, inode, size, 0o600, os.getuid(), 1), "wrong stopped backing identity")
    require(sha(path) == digest, "wrong stopped backing digest")


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load_json(data):
    """Every JSON read here refuses duplicate keys, as adjudicate.load_receipt does: order cannot decide."""
    return json.loads(data, object_pairs_hook=unique_pairs)


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def input_digest(phase, work, admission_digest):
    if phase == "first":
        require(not os.path.lexists(work / "first.closed.json"), "first boot already closed")
        return DISK_PIN
    record = work / "first.closed.json"
    first = load_json(regular(record).read_bytes())
    require(first["phase"] == "first" and first["rc"] == 0 and first["backing"] == str(BACKING)
            and first["admission_sha256"] == admission_digest
            and first["iso_sha256"] == INPUTS["absd-operator.iso"] and first["profile"] == "0",
            "first boot has no exact successful closure")
    return first["stopped_sha256"]


def verify_reusable(storage, media, backing, prior_boot):
    """Read-only and more specific than the generic host launch row."""
    require(isinstance(prior_boot, str) and re.fullmatch(r"[0-9a-f]{32}", prior_boot),
            "missing independently observed original boot")
    probe = storage.probe_of(media, backing)
    observed = storage.classify(probe)
    disk = probe["disk"]
    require(observed.row == 14 and observed.launch and len(observed.chain) == 1
            and not observed.actions and not storage.derived_missing(media, probe["records"])
            and disk is not None and not disk["guard_missing"] and disk["guard"] == "clean",
            "stopped backing lacks clean ordinary no-recovery authority")
    previous = storage.recovery_state(disk["files"], disk["guard"])
    require(previous["previous"] == "ended" and previous["ledger"] is not None
            and previous["ledger"]["boot"] == prior_boot,
            "stopped ledger does not prove original clean end")
    return dict(guard=disk["guard"], previous=previous["previous"], boot=prior_boot, stock_row=observed.row)


def main():
    require(len(sys.argv) == 3 and sys.argv[1] in ("first", "reboot"), "expected phase and admission digest")
    phase, admission_digest = sys.argv[1:]
    require(os.getuid() != 0 and os.environ.get("ABSD_JOB_ROOT") == str(JOB)
            and os.environ.get("ABSD_FSD_ACCOUNTED") == "0" and not os.path.lexists("/dev/kvm") and WORK.resolve() == WORK
            and stat.S_IMODE(WORK.stat().st_mode) == 0o700 and WORK.stat().st_uid == os.getuid(), "wrong route or work custody")
    admission_path = CONTROL / "WORKFLOW-ADMITTED.json"
    require(sha(admission_path) == admission_digest, "wrong approval digest")
    admission = load_json(admission_path.read_bytes())
    require(admission.get("scope") == "native-C-workflow-mode0-r4-reuse-only"
            and admission.get("boot_order") == ["first", "reboot"]
            and admission.get("readiness_evidence_sha256") == READINESS_EVIDENCE,
            "wrong approval scope")
    port = admission["loopback_port"]
    require(type(port) is int and port == 22288, "invalid approved loopback port")
    key_info = regular(KEY).stat()
    require(key_info.st_uid == os.getuid() and stat.S_IMODE(key_info.st_mode) == 0o600
            and stat.S_IMODE(KEY.parent.stat().st_mode) == 0o700 and key_info.st_nlink == 1,
            "wrong scoped identity custody")
    require(sha(KEY.with_suffix(".pub")) == PUBLIC_PIN, "wrong scoped public identity")
    require(all(sha(MEDIA / path) == digest for path, digest in INPUTS.items()), "wrong exact stopped ISO/media record")
    require(sha(QEMU) == QEMU_PIN and sha(BIOS) == BIOS_PIN and sha(PLATFORM / "scripts/boot-operator.sh") == STOCK_PIN,
            "wrong exact boot executable or BIOS")
    sys.path.insert(0, str(PLATFORM / "scripts"))
    from served_kernel import built_fsd_accounted
    from operator_build_receipt import source
    require(source(KERNEL)["revision"] == "6d5861e8aa080f3eb5b08741686ba482cf700374"
            and source(PLATFORM)["revision"] == "5f7d2289cd21feb395f6987e88dc7aa8357f8a28", "wrong candidate source")
    require(built_fsd_accounted(KERNEL, MEDIA / "absd-operator.iso") == "0", "wrong canonical served profile")
    from config_generation import State, boot_view, current
    from storage_fence_resume import read_disk, recovery_state
    expected_disk = input_digest(phase, WORK, admission_digest)
    verify_backing(BACKING, expected_disk)
    disk = read_disk(BACKING)
    require(hashlib.sha256(boot_view(disk["files"])["/ssh/authorized_keys"]).hexdigest() == PUBLIC_PIN,
            "wrong active workflow public identity")
    if phase == "first":
        require(admission.get("prior_boot_id") == PRIOR_BOOT
                and current(disk["files"]) == State(2,1,0,0,2)
                and recovery_state(disk["files"], disk["guard"])["ledger"]["seq"] == 1,
                "wrong mode0 first-run transition or clean-ended sequence")
    require(source(JOB / "absd-utils")["revision"] == "4606e24a1bcf4296222e881a18d5637460711be2",
            "wrong Utils source")
    if phase == "first":
        import storage_fence_resume
        reused = verify_reusable(storage_fence_resume, MEDIA, BACKING, admission.get("prior_boot_id"))
        write(WORK / "r4-reuse-at-effect.json", reused)
        verify_backing(BACKING, expected_disk)
    with socket.socket() as probe_socket:
        probe_socket.bind(("127.0.0.1", port))
    command = [str(PLATFORM / "scripts/boot-operator.sh"), str(MEDIA), str(port)]
    environment = dict(os.environ, ABSD_QEMU=f"{QEMU} -accel tcg -bios {BIOS}", ABSD_GUEST_RAM="2G",
                       ABSD_OPERATOR_CPUS="1", ABSD_BLOCK_ATTACH="ata")
    for key in ("ABSD_OVMF", "ABSD_QEMU_REBOOT", "ABSD_RESUME_TEST_HIDE_ACTIVE"):
        environment.pop(key, None)
    write(WORK / f"{phase}.started.json", dict(phase=phase, admission_sha256=admission_digest,
          monotonic_ns=time.monotonic_ns(), pid=os.getpid(), stopped_sha256=expected_disk, argv=command,
          qemu_base=environment["ABSD_QEMU"], iso_sha256=INPUTS["absd-operator.iso"], profile="0"))
    plain = "boot-operator: the machine powered off (ACPI S5)"
    with (WORK / f"{phase}.boot.log").open("xb") as log:
        result = subprocess.run(command, env=environment, stdout=log, stderr=subprocess.STDOUT)
    if result.returncode:
        raise SystemExit(result.returncode)
    require((WORK / f"{phase}.boot.log").read_text().splitlines().count(plain) == 1, "missing stock S5 terminal")
    with regular(MEDIA / "console.log").open("rb") as incoming, (WORK / f"{phase}.serial.log").open("xb") as output:
        shutil.copyfileobj(incoming, output)
    after = read_disk(BACKING)
    after_state = recovery_state(after["files"], after["guard"])
    require(after["guard"] == "clean" and after_state["previous"] == "ended",
            "missing clean-ended stock closure")
    stopped = sha(BACKING)
    verify_backing(BACKING, stopped)
    write(WORK / f"{phase}.closed.json", dict(phase=phase, rc=0, backing=str(BACKING), stopped_sha256=stopped,
          admission_sha256=admission_digest,
          iso_sha256=INPUTS["absd-operator.iso"], profile="0", ended_boot=after_state["ledger"]["boot"], serial_sha256=sha(WORK / f"{phase}.serial.log")))


if __name__ == "__main__":
    main()
