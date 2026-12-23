"""Missing-capability console cells. The installer shares the Bob carrier."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import socket
import subprocess
import time
import tempfile

CELLS = ("shared", "msi", "no-acpi", "default", "second")
EXPECTED_GAPS = {
    "default": "ordinary trust and USB discovery",
    "second": "ordinary USB discovery past an empty controller",
}
MACHINE = "q35,kernel-irqchip=split,i8042=off"
CPU = "host,-rdrand,-rdseed"
DISK_AHCI = "00:1f.2"
DISK_WORDS = f"dma-experimental dma-uncontained=ahci@{DISK_AHCI}"


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def console(case):
    require(case in CELLS, "unknown console case")
    args = ["-M", MACHINE + (",acpi=off" if case == "no-acpi" else ""),
            "-cpu", CPU, "-smp", "1", "-vga", "none",
            "-device", "VGA,id=gpu,addr=08.0,multifunction=on"]
    if case == "second":
        args += ["-device", "qemu-xhci,id=empty,addr=06.0"]
    return args + ["-device", ("nec-usb-xhci,id=xhci,addr=08.1,msi=on,msix=off"
                               if case == "msi" else "qemu-xhci,id=xhci,addr=08.1"),
                   "-device", "usb-kbd,id=kbd,bus=xhci.0,port=1"]


def clean(raw):
    for bad in (b"ABSD PANIC", b"KERNEL FAULT vector=", b"USB KEYBOARD FAILED",
                b"QUARANTINED", b"XHCI ABANDONED", b"WORKLOAD FAILED", b"stop-unconfirmed",
                b"stop=unconfirmed", b"bme-readback=on", b"r4=attempted-unconfirmed",
                b"INSTALL INCOMPLETE", b"INSTALL UNCERTAIN", b"FRAMEBUFFER CONSOLE FAILED",
                b"DMA UNCONTAINED SELECTION REFUSED", b"SHELL SESSION FAILED"):
        require(bad not in raw, f"distress: {bad!r}")


def check_disk(raw, expected):
    clean(raw)
    require(b"DMA ISOLATION DEGRADED exceptions: ahci@00:1f.2 state=uncontained selected=yes" in raw,
            "no AHCI trust disclosure")
    verdicts = re.findall(rb"^INSTALL (?:REFUSED|INSTALLED) [^\r\n]*", raw, re.M)
    if expected.startswith("INSTALL PERSIST"):
        require(not verdicts and b"DURABLE WORKLOAD OK\nABSD BOOT OK\n" in raw and
                re.search(rb"^DURABLE status=0 .* block_errors=0 ", raw, re.M), "bad cold boot")
    else:
        want = ("INSTALL INSTALLED flush-readback-complete remove-install-media cold-boot"
                if expected == "INSTALL INSTALLED " else expected)
        require(verdicts == [want.encode()], "installer verdict")
        if expected == "INSTALL INSTALLED ":
            require(b"AHCI PORT WITHDRAWN reason=installer-verdict outcome=stopped-device-reported"
                    b" buffers=retained bme-readback=clear" in raw, "missing installer retirement")


def observe_firmware(data, case):
    roots = re.findall(rb"^ACPI ROOT .* tables=(\d+)$", data, re.M)
    if case == "no-acpi":
        require(not roots and b"ACPI REFUSED stage=rsdp reason=NoTag\n" in data,
                "table absence unobserved")
        return
    tables = re.findall(rb"^ACPI TABLE (?:REFUSED )?sig=(\S+)", data, re.M)
    require(roots == [str(len(tables)).encode()] and b"FACP" in tables
            and b"ACPI OK\n" in data, "incomplete guest ACPI census")
    require(b"DMAR" not in tables and b"IVRS" not in tables, "guest reports a remapping table")


def observe(data, case):
    clean(data)
    observe_firmware(data, case)
    explicit = case not in ("default", "second")
    facts = b"exp=on sel=1" if explicit else b"exp=off sel=0"
    require(re.search(rb"^BIND FACTS .* dev-vm=off " + facts + rb"$", data, re.M),
            "wrong profile")
    require(b"FRAMEBUFFER CONSOLE OK width=" in data, "no framebuffer readback")
    disclosure = (b"DMA ISOLATION DEGRADED exceptions: xhci@00:08.1 state=uncontained selected=yes"
                  if explicit else b"USB devices are trusted with memory access on this computer.")
    require(disclosure in data, "missing disclosure")
    pos = 0
    for marker in (b"USB KEYBOARD READY\n", b"shell: hello-b exited 0\n",
                   b"USB KEYBOARD STATE Clean\n", b"USB KEYBOARD QUIET ",
                   b"SHELL SESSION OK\n", b"ABSD BOOT OK\n"):
        at = data.find(marker, pos)
        require(at >= 0, f"missing or misordered {marker!r}")
        pos = at + len(marker)


def frames(before, after):
    # Progress only. The reviewer must still read the two screens.
    def ppm(raw):
        header = re.match(rb"P6\n([1-9][0-9]*) ([1-9][0-9]*)\n255\n", raw)
        require(header and len(raw)-header.end() == 3*int(header[1])*int(header[2]),
                "missing or incomplete screendump")
        return header.groups()
    require(ppm(before) == ppm(after) and before != after, "no same-mode display progress")


def lease(case, rev, work, qmp, command, disk=None):
    require(re.fullmatch("[0-9a-f]{40}", rev), "expected full kernel revision")
    args = ["/usr/local/bin/vm-admit", "run", "--purpose", "ABSD missing facilities "+case,
            "--run", f"negcap-{case}-{time.time_ns()}", "--rev", "k="+rev,
            "--controller", "vm-assumptions-audit-20261212", "--mem-mib", "2048",
            "--vcpus", "1", "--expect-secs", "90", "--max-secs", "300",
            "--wait", "30", "--workdir", str(work), "--qmp", str(qmp)]
    if disk is not None:
        args += ["--disk", str(disk), "--disk-gib", "8"]
    return args + ["--"] + command


def boot_words(case):
    require(case in CELLS, "unknown console case")
    words = "shell usb-keyboard usb-keyboard-observe dma-report acpi"
    if case not in ("default", "second"):
        words += " dma-experimental dma-uncontained=xhci@00:08.1"
    return words


def build(kernel, case, work):
    work.mkdir(mode=0o700)
    iso = kernel/f"build/absd-usb-keyboard-negcap-{case}.iso"
    iso.parent.mkdir(exist_ok=True)
    require(not iso.exists(), "use a fresh staged tree")
    cfg = ("insmod all_video\nset gfxpayload=1024x768x32\nset timeout=0\n"
           "menuentry 'ABSD console' {\n  multiboot2 /boot/absd-kernel "
           + boot_words(case) + "\n  boot\n}\n")
    (work/"grub.cfg").write_text(cfg)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tree = Path(tmp)
        (tree/"boot/grub").mkdir(parents=True)
        (tree/"boot/grub/grub.cfg").write_text(cfg)
        (tree/"boot/absd-kernel").write_bytes((kernel/"target/debug/absd-kernel").read_bytes())
        subprocess.run(["python3", "-B", "-I", kernel/"scripts/boot_iso.py", "-o", iso, tree], check=True)
    subprocess.run(["xorriso", "-abort_on", "FAILURE", "-osirrox", "on", "-indev", iso,
                    "-extract", "/boot/grub/grub.cfg", work/"from-media.cfg"], check=True)
    require((work/"from-media.cfg").read_text() == cfg, "wrong media words")
    print(hashlib.sha256(iso.read_bytes()).hexdigest(), iso)


def console_result(case):
    if case in EXPECTED_GAPS:
        raise RuntimeError(f"XPASS {case}: remove the stale expected gap after reviewing the evidence")
    print(case, "shell and stop observed, screen review required")


def run(kernel, case, work):
    raise RuntimeError("private guest execution unavailable in the source snapshot")
    work.mkdir(mode=0o700)
    if case in EXPECTED_GAPS:
        print(f"EXPECTED GAP {case}: {EXPECTED_GAPS[case]}", flush=True)
    rev = subprocess.check_output(["git", "-C", kernel, "rev-parse", "HEAD"], text=True).strip()
    helper = runpy.run_path(str(kernel/"scripts/usb-keyboard-test.py"))
    variant = "negcap-"+case
    iso = kernel/f"build/absd-usb-keyboard-{variant}.iso"

    def admit(args, qmp):
        argv = lease(case, rev, kernel, qmp, args)
        (work/"launch.json").write_text(json.dumps(dict(
            argv=argv, kernel=rev, iso_sha256=hashlib.sha256(iso.read_bytes()).hexdigest()), indent=2))
        return argv

    guest = helper["Guest"](case, ["qemu-system-x86_64"], work, variant=variant,
                            devices=console(case), accel="kvm", admit=admit)
    try:
        guest.endpoint(work)
        guest.wait(rb"^> ", prompt=True)
        before, after = [work/(name+".ppm") for name in ("prompt", "result")]
        guest.qmp.execute("screendump", filename=str(before))
        start = len(guest.data())
        guest.type("hello-b\n")
        guest.wait(rb"shell: hello-b exited 0", start, shell=True)
        guest.wait(rb"^> ", start, prompt=True)
        guest.qmp.execute("screendump", filename=str(after))
        guest.type("quit\n", final=True)
        raw = guest.finish()
    finally:
        guest.close()
    clean(raw)
    helper["check"](raw, accel="kvm")
    helper["check_route"](raw, "msi" if case == "msi" else "msix")
    observe(helper["shell_bytes"](raw), case)
    frames(before.read_bytes(), after.read_bytes())
    console_result(case)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", action="store_true", help="only build the console ISO")
    parser.add_argument("kernel", type=Path)
    parser.add_argument("case", choices=CELLS)
    parser.add_argument("work", type=Path)
    options = parser.parse_args()
    action = build if options.build else run
    action(options.kernel.resolve(), options.case, options.work.resolve())
