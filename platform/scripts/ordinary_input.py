"""Build single-CPU input cells. Guest execution is separate and requires vm-admit."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile

CASES = ("default", "shared", "msi", "no-acpi", "second", "hub", "late", "silent",
         "mapped", "strict", "stale", "no-uart")
PS2 = ("silent", "strict", "stale")
EXPLICIT = ("shared", "msi", "no-acpi", "stale")


def words(case):
    if case not in CASES:
        raise ValueError(case)
    line = "shell local-input dma-report acpi"
    if case in EXPLICIT:
        line += " dma-experimental dma-uncontained=xhci@00:" + ("09.1" if case == "stale" else "08.1")
    if case == "strict":
        line += " strict-isolation"
    return line


def devices(case):
    machine = "q35,kernel-irqchip=split"
    if case not in PS2:
        machine += ",i8042=off"
    if case == "no-acpi":
        machine += ",acpi=off"
    args = ["-M", machine, "-cpu", "host,-rdrand,-rdseed", "-smp", "1",
            "-vga", "none", "-device", "VGA,id=gpu,addr=08.0,multifunction=on"]
    if case == "mapped":
        args += ["-device", "amd-iommu,dma-remap=on,intremap=on"]
    if case == "second":
        args += ["-device", "qemu-xhci,id=empty,addr=06.0"]
    controller = ("nec-usb-xhci,id=xhci,addr=08.1,msi=on,msix=off" if case == "msi"
                  else "qemu-xhci,id=xhci,addr=08.1")
    args += ["-device", controller]
    if case == "hub":
        args += ["-device", "usb-hub,id=hub,bus=xhci.0,port=1"]
    if case != "late":
        port = "1.1" if case == "hub" else "1"
        args += ["-device", "usb-kbd,id=kbd,bus=xhci.0,port=" + port]
    return args


def expected(case):
    result = [b"shell: hello-b exited 0"]
    end = [b"SHELL SESSION OK", b"ABSD BOOT OK"]
    if case in ("strict", "stale"):
        reason = (b"The requested memory isolation is not in place" if case == "strict"
                  else b"No other controller will be selected")
        return [reason, b"Input received from PS/2 keyboard."] + result + end
    start = [b"FRAMEBUFFER CONSOLE OK width="]
    if case == "second":
        start.append(b"Controller stopped, buffers retained. Trying the next one.")
    if case == "no-acpi":
        start.append(b"ACPI REFUSED stage=rsdp reason=NoTag")
    if case == "mapped":
        start.append(b"ACPI TABLE sig=IVRS")
    start += [b"Checking USB controller 00:08.1",
              b"USB devices are trusted with memory access on this computer.",
              b"XHCI INTERRUPT mode=msi vectors=1" if case == "msi" else b"XHCI INTERRUPT mode=msix"]
    if case == "hub":
        start.append(b"USB keyboard on hub root=")
    if case == "silent":
        start += [b"USB KEYBOARD READY", b"PS2 KEYBOARD READY"]
    elif case == "late":
        start += [b"USB KEYBOARD UNAVAILABLE. Trying again.", b"USB KEYBOARD REBOUND"]
    else:
        start.append(b"USB KEYBOARD READY")
    return start + [b"Input received from USB keyboard."] + result + [
        b"USB KEYBOARD HALTED stop=device-reported bme-readback=clear",
        b"USB KEYBOARD STATE Draining", b"USB KEYBOARD STATE Clean", b"USB KEYBOARD QUIET "] + end


def judge(case, raw):
    for bad in (b"ABSD PANIC", b"KERNEL FAULT vector=", b"USB KEYBOARD FAILED", b"QUARANTINED",
                b"XHCI ABANDONED", b"stop-unconfirmed", b"stop=unconfirmed", b"blocked-unresolved",
                b"containment-unconfirmed", b"bme-readback=on", b"r4=attempted-unconfirmed",
                b"USB KEYBOARD REFUSED", b"USB KEYBOARD INITIALIZATION FAILED", b"WORKLOAD FAILED",
                b"FRAMEBUFFER CONSOLE FAILED", b"SHELL SESSION FAILED", b"USB controller stop unconfirmed"):
        if bad in raw:
            raise ValueError(bad)
    if case in ("strict", "stale") and any(x in raw for x in (
            b"USB KEYBOARD READY", b"USB devices are trusted", b"Input received from USB",
            b"XHCI CLAIMED", b"owner=xhci state=")):
        raise ValueError("USB request redirected or downgraded")
    if case not in ("strict", "stale") and b"Input received from PS/2" in raw:
        raise ValueError("wrong source")
    pos = 0
    for marker in expected(case):
        pos = raw.index(marker, pos) + len(marker)
    if b"USB KEYBOARD ENQUEUED" in raw.partition(b"USB KEYBOARD QUIET ")[2]:
        raise ValueError("late publication")


def build(kernel, case, work):
    work.mkdir(mode=0o700)
    iso = work / "input.iso"
    cfg = ("insmod all_video\nset gfxpayload=1024x768x32\nset timeout=0\n"
           "menuentry 'ABSD console' {\n  multiboot2 /boot/absd-kernel "
           + words(case) + "\n  boot\n}\n")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tree = Path(tmp)
        (tree / "boot/grub").mkdir(parents=True)
        (tree / "boot/grub/grub.cfg").write_text(cfg)
        (tree / "boot/absd-kernel").write_bytes((kernel / "target/debug/absd-kernel").read_bytes())
        subprocess.run(["python3", "-B", "-I", kernel / "scripts/boot_iso.py", "-o", iso, tree], check=True)
    subprocess.run(["xorriso", "-abort_on", "FAILURE", "-osirrox", "on", "-indev", iso,
                    "-extract", "/boot/grub/grub.cfg", work / "from-media.cfg"], check=True)
    if (work / "from-media.cfg").read_text() != cfg:
        raise ValueError("incorrect boot words")
    print(hashlib.sha256(iso.read_bytes()).hexdigest(), iso)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("work", type=Path)
    args = parser.parse_args()
    build(args.kernel, args.case, args.work)
