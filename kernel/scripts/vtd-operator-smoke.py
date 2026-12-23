#!/usr/bin/env python3
"""Producer smoke for operator-mode VT-d containment (`dma-contain=` on a DMAR
machine; Q10 fixtures only), the VT-d counterpart of amdvi-operator-smoke.py.

`--build DIR` makes one ISO per case (the contain-qemu-fixture kernel of
`make amdvi-operator-build`, whose boot word selects the backend from the ACPI
root). `--run DIR` boots each on q35 with `intel-iommu` under TCG and judges the
serial output. ABSD's lines are claims; this smoke checks that the operator
path behaves as designed on QEMU's emulated unit. It is not an oracle, and no
result here says anything about real hardware.

`inherited` drives the machine from outside through a qtest socket: it sets an
edu's Bus Master Enable while the machine is still stopped (before firmware),
so the kernel finds a master it cannot stop. `terminal` uses the fixture-only
`dma-contain-inject=overflow`: once the kernel says it is waiting (watching
the fault status register, reading no record), the smoke starts DMA from three
unnamed edus at once, so the unit's single fault record overflows; the
contained AHCI then makes a forbidden transfer and the operator must go
terminal.

QEMU's DMAR (8.2.2 and 10.0.13, checked 2026-12-04) lists its one unit with
explicit device scopes, one per device on bus 0 and a sub-hierarchy scope per
bridge, and without INCLUDE_PCI_ALL. The plan accepts such a table when the
scopes cover every present function (docs/VTD.md, `uncovered-function`); before
that rule every case here stopped at `no-include-all-unit`. A plan-stage
refusal is now a failure of the case, printed with its line.

`--self-test` checks the judge on canned serial text (host only).
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import time

# The unit as the in-tree VT-d cases configure it (docs/VTD-Q35.md): no
# interrupt remapping (the operator does not remap; `interrupts=not-remapped`),
# caching mode on, no device IOTLB, 39-bit address width. It must precede the
# PCI devices it translates.
IOMMU = ["-device", "intel-iommu,intremap=off,caching-mode=on,device-iotlb=off,aw-bits=39"]
BASE = ["-M", "q35", "-accel", "tcg", "-m", "512M", "-smp", "1", "-display", "none",
        "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]
UNREGISTERED_ARM = re.compile(r"^DMA ARM (?!.*state=contained).*decision=arm", re.M)
ARM = re.compile(r"^DMA ARM .*decision=arm", re.M)
UNIT_ON = "DMAR CONTAIN OPERATOR units-enabled=1 "
UNIT_OFF = "DMAR CONTAIN OPERATOR unit=refused"
STOP_REFUSED = "DMA STOP REFUSED"


def root_port(acs=True):
    # Bus 1 behind a root port at 00:06.0. QEMU's root ports expose ACS by
    # default; `disable-acs=on` (QEMU 10.0 and later) removes it.
    return ["-device", "pcie-root-port,id=rp,bus=pcie.0,addr=0x6,chassis=1"
            + ("" if acs else ",disable-acs=on")]


def nvme(where="bus=rp,addr=0x0"):
    return ["-device", f"nvme,serial=nv1,drive=nv,{where}",
            "-drive", "if=none,id=nv,file=FIXTURE,format=raw,snapshot=on"]


def ahci(addr="0x7", serial="absd"):
    return ["-device", f"ich9-ahci,id=a7,addr={addr}",
            "-drive", "if=none,id=s7,file=FIXTURE,format=raw,snapshot=on",
            "-device", f"ide-hd,bus=a7.0,drive=s7,serial={serial}"]


def ahci_two(addr="0x7"):
    # C19: two disks, the selected one on the second port.
    return ["-device", f"ich9-ahci,id=a7,addr={addr}",
            "-drive", "if=none,id=s70,file=FIXTURE,format=raw,snapshot=on",
            "-device", "ide-hd,bus=a7.0,drive=s70,serial=other",
            "-drive", "if=none,id=s71,file=FIXTURE,format=raw,snapshot=on",
            "-device", "ide-hd,bus=a7.1,drive=s71,serial=absd"]


def xhci(addr="0x8"):
    return ["-device", f"qemu-xhci,id=xh,addr={addr}", "-device", "usb-kbd,bus=xh.0"]


def edu(addr):
    return ["-device", f"edu,addr={addr}"]


NVME_ON = "dma-contain=nvme@01:00.0"
NVME_CONTAINED = [
    UNIT_ON,
    "DMA CONTAIN TAKEN pci=01:00.0 driver=nvme inherited=",
    re.compile(r"^DMA CONTAIN pci=01:00\.0 driver=nvme domain=\d+ unit=0 scope=ok pages=\d+ interrupts=not-remapped$", re.M),
    "NVME READ OK lba=0",
    "BLOCK BACKEND nvme access=read-only",
]
# Edus for the qtest cases, by slot: 00:05.0 is the inherited master;
# 00:09.0 to 00:0b.0 fire together in `terminal`.
EDU_INHERITED = 0x5
EDU_STORM = (0x9, 0xa, 0xb)

# (name, boot line, devices, must contain, must not contain, qtest driver or None)
CASES = [
    # 1. Contained: the NVMe behind an ACS root port, its own domain, read-only reads.
    ("nvme-contained", f"block-probe dma-report {NVME_ON}",
     IOMMU + root_port() + nvme(),
     NVME_CONTAINED + ["DMA CONTAINED cont=vt-d contained=1 automatic=no"],
     [UNREGISTERED_ARM, "DMA CONTAIN TERMINAL", "DMA CONTAIN REVOKED", STOP_REFUSED,
      "DMAR CONTAIN REFUSED"], None),
    # 2. A forbidden transfer denied: the AHCI check's read into a page the grant
    # does not hold is faulted by the unit and attributed to the target.
    ("ahci-check", "block-probe dma-report dma-contain=ahci@00:07.0 ahci-disk=absd dma-contain-check",
     IOMMU + ahci(),
     [UNIT_ON, "DMA CONTAIN TAKEN pci=00:07.0 driver=ahci inherited=",
      "DMA CONTAIN DISK port=0 serial=absd model=QEMU HARDDISK selected=yes",
      re.compile(r"^DMA CONTAIN CHECK permitted=ok forbidden=denied-(?:completed|port-retired) attribution=address .*record=complete observer=kernel-only backend=vtd qualification=none$", re.M),
      "DMA CONTAIN EVIDENCE digest="],
     [UNREGISTERED_ARM, "DMA CONTAIN TERMINAL", STOP_REFUSED], None),
    # 2b. C19: the selected disk on port 2 of 2. Each candidate port has its
    # own set in the grant (two sets, eight pages); port 0 is stopped on its
    # own set under the candidate release and port 1 is kept on another.
    ("ahci-second-port", "block-probe dma-report dma-contain=ahci@00:07.0 ahci-disk=absd dma-contain-check",
     IOMMU + ahci_two(),
     [UNIT_ON, "DMA CONTAIN TAKEN pci=00:07.0 driver=ahci inherited=",
      re.compile(r"^DMA CONTAIN pci=00:07\.0 driver=ahci domain=\d+ unit=0 scope=ok pages=8 interrupts=not-remapped$", re.M),
      'AHCI DISK pci=00:07.0 port=0 serial="other" model="QEMU HARDDISK" selected=no',
      "AHCI PORT 0 RELEASED reason=not-selected set=own-0 stop=confirmed basis=live-custody pages=retained",
      "DMA PORT STOP pci=00:07.0 basis=live-custody device-stop=confirmed next-port=allowed bme=untouched",
      'AHCI DISK pci=00:07.0 port=1 serial="absd" model="QEMU HARDDISK" selected=yes',
      "DMA CONTAIN DISK port=1 serial=absd model=QEMU HARDDISK selected=yes",
      re.compile(r"^DMA CONTAIN CHECK permitted=ok forbidden=denied-(?:completed|port-retired) attribution=address .*record=complete observer=kernel-only backend=vtd qualification=none$", re.M),
      "DMA CONTAIN EVIDENCE digest="],
     [UNREGISTERED_ARM, "DMA CONTAIN TERMINAL", STOP_REFUSED, "next-port=not-tried"], None),
    # 3a. Refusal: a master firmware left running that no driver can stop (an
    # edu, its Bus Master Enable set before firmware ran). Nothing is enabled.
    ("inherited-master", f"block-probe dma-report {NVME_ON}",
     IOMMU + root_port() + nvme() + edu(f"0x{EDU_INHERITED:x}"),
     # The VT-d word skips the AMD-Vi entry check (src/main.rs): the operator
     # judges what still masters after the plan (`select::inherited`, H29).
     ["DMAR CONTAIN REFUSED stage=inherited reason=inherited-bus-master pci=00:05.0 bme=on-left-as-found registers=unwritten",
      UNIT_OFF],
     [ARM, UNIT_ON, "NVME READ OK"], "inherited"),
    # 3b. Refusal: the root port has no ACS redirect, so a peer could reach the
    # NVMe's DMA without the unit: the target is refused by name.
    ("peer-routing", f"block-probe dma-report {NVME_ON}",
     IOMMU + root_port(acs=False) + nvme(),
     ["DMA CONTAIN REFUSED pci=01:00.0 driver=nvme reason=peer-routing"],
     [NVME_CONTAINED[2], "NVME READ OK"], None),
    # 3c. Refusal: a driver the VT-d operator has no path for is refused by name
    # before any unit, claim or Bus Master Enable change.
    ("xhci-not-on-backend", "usb-keyboard dma-report dma-contain=xhci@00:08.0",
     IOMMU + xhci(),
     ["DMA CONTAIN WORD REFUSED reason=driver-not-on-backend driver=xhci backend=vt-d "
      "firmware-masters=as-found qualification=none"],
     [ARM, "DMA CONTAIN START", "USB KEYBOARD READY"], None),
    # 4. Terminal: the unit's fault record overflows. The fixture-only
    # `dma-contain-inject=overflow` waits, reading no fault record, while
    # three unnamed edus fault at once (one requester's repeated faults left
    # one record and no overflow on QEMU 8.2.2, 2026-12-05; edus fired with no
    # wait raced the end of the boot, 2026-12-04). The unit sets Primary
    # Fault Overflow; the contained AHCI makes a forbidden transfer; the
    # ordinary service boundary reads the unit and ends terminal. Every
    # target ends through the stop authority with outcome (iii); nothing is
    # reclaimed, translation stays on.
    ("terminal", "block-probe dma-report dma-contain=ahci@00:07.0 ahci-disk=absd dma-contain-inject=overflow",
     IOMMU + ahci() + sum((edu(f"0x{s:x}") for s in EDU_STORM), []),
     ["DMA CONTAIN INJECT WAITED overflow=seen",
      "DMAR CONTAIN FAULT-OVERFLOW records-dropped=yes record=incomplete requesters=still-blocked next=terminal",
      # Codex review r1: at least the target's context withdrawn, its own
      # record confirmed (`r3=`), and its bus mastering left on (no R4).
      re.compile(r"^DMA CONTAIN TERMINAL reason=\S+ contexts-withdrawn=[1-9]\d* contexts-unconfirmed=0 contexts=withdrawn other-events=\d+ record=incomplete isolation=not-restored qualification=none$", re.M),
      re.compile(r"^DMA STOP REFUSED pci=00:07\.0 path=ahci-terminal outcome=containment-unconfirmed r4=none isolation=not-restored r3=confirmed$", re.M),
      "DMA CONTAIN INJECT kind=overflow later-read=refused rearm=refused bme=on"],
     # Codex review r2: no later STOP for the target at all (only its
     # refusal), and no line saying its bit was cleared.
     [re.compile(r"^DMA STOP pci=00:07\.0 ", re.M),
      re.compile(r"^(?=.*pci=00:07\.0)(?=.*\bbme=(?:clear|off)\b).*$", re.M),
      re.compile(r"^DMA CONTAIN INJECT .*\bbme=(?:clear|off)\b", re.M),
      re.compile(r"reclaim(?:ed)?=yes|RECLAIMED|released=yes", re.M)], "terminal"),
]


PLAN_REFUSED = re.compile(r"^DMAR CONTAIN REFUSED stage=plan .*$", re.M)
TARGET_ARMED = re.compile(r"^DMA ARM pci=00:07\.0 .*\bdecision=arm\b", re.M)
PORT_ALLOWED = re.compile(r"^DMA PORT STOP pci=00:07\.0 .*\bnext-port=allowed\b", re.M)


def judge(name, text, want, avoid):
    failures = []
    if "PANIC" in text or "KERNEL FAULT" in text:
        failures.append(f"{name}: kernel fault")
    for pattern in want:
        if not (pattern.search(text) if hasattr(pattern, "search") else pattern in text):
            failures.append(f"{name}: missing {getattr(pattern, 'pattern', pattern)!r}")
    for pattern in avoid:
        if pattern.search(text) if hasattr(pattern, "search") else pattern in text:
            failures.append(f"{name}: forbidden {getattr(pattern, 'pattern', pattern)!r}")
    if name == "ahci-second-port":
        # Codex review r2: port 0 is released before port 1 is identified.
        released = text.find("AHCI PORT 0 RELEASED ")
        second = text.find('AHCI DISK pci=00:07.0 port=1 ')
        if released < 0 or second < 0 or second < released:
            failures.append(f"{name}: port 1 identified before port 0 was released")
        # Codex review r3: no port stop lets another port run after the
        # last port (port 1) was identified.
        if second >= 0 and PORT_ALLOWED.search(text, second):
            failures.append(f"{name}: a port stop allowed a next port after port 1's IDENTIFY")
    if name == "terminal":
        # The terminal comes after the target was exposed, and the target's end
        # after the terminal line's withdrawal (the stop authority refuses R4).
        exposed = text.find("DMA CONTAIN pci=00:07.0 driver=ahci")
        overflow = text.find("DMAR CONTAIN FAULT-OVERFLOW")
        if exposed < 0 or overflow < exposed:
            failures.append(f"{name}: terminal before the target was exposed")
        # Codex review r3: nothing arms the target again once the terminal
        # began (a later successful arm passes every substring check).
        if overflow >= 0 and TARGET_ARMED.search(text, overflow):
            failures.append(f"{name}: the target armed again after the terminal")
    return failures


class Qtest:
    def __init__(self, path):
        for _ in range(100):
            if os.path.exists(path):
                break
            time.sleep(0.1)
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(path)
        self.file = self.sock.makefile("rw")

    def __call__(self, line):
        self.file.write(line + "\n")
        self.file.flush()
        while True:
            reply = self.file.readline().strip()
            if not reply.startswith("IRQ"):
                if not reply.startswith("OK"):
                    raise SystemExit(f"qtest {line!r}: {reply!r}")
                return reply

    def cfg(self, slot, offset, value=None):
        self(f"outl 0xcf8 {0x8000_0000 | (slot << 11) | (offset & 0xfc):#x}")
        if value is None:
            return int(self("inl 0xcfc")[3:], 16)
        self(f"outl 0xcfc {value:#x}")
        return value


def qmp(path, command):
    for _ in range(100):
        if os.path.exists(path):
            break
        time.sleep(0.1)
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)
        f = s.makefile("rw")
        f.readline()
        for request in ({"execute": "qmp_capabilities"}, {"execute": command}):
            f.write(json.dumps(request) + "\n")
            f.flush()
            while True:
                reply = json.loads(f.readline())
                if "return" in reply or "error" in reply:
                    break


def wait_text(log, proc, pattern, seconds):
    deadline = time.time() + seconds
    while time.time() < deadline:
        text = log.read_text(errors="replace") if log.exists() else ""
        if (pattern.search(text) if hasattr(pattern, "search") else pattern in text):
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.2)
    return False


def drive_inherited(qt):
    # Machine stopped (-S): firmware has not run. Memory decode and Bus Master
    # Enable on; firmware's PCI setup keeps the master bit, and no ABSD driver
    # owns an edu, so nothing can stop it.
    command = qt.cfg(EDU_INHERITED, 0x04) & 0xffff
    qt.cfg(EDU_INHERITED, 0x04, command | 0x6)


def drive_terminal(qt, log, proc):
    if not wait_text(log, proc, "DMA CONTAIN INJECT WAIT kind=overflow", 180):
        return ["terminal: the injection never waited"]
    bars = []
    for slot in EDU_STORM:
        bar = qt.cfg(slot, 0x10) & ~0xf
        qt.cfg(slot, 0x04, (qt.cfg(slot, 0x04) & 0xffff) | 0x6)
        bars.append(bar)
    # Each edu reads 64 bytes from guest-physical 0x1000, untranslated by any
    # context entry: one fault per requester, three requesters, one record.
    for bar in bars:
        for offset, value in ((0x80, 0x1000), (0x88, 0x40000), (0x90, 0x40)):
            qt(f"writeq {bar + offset:#x} {value:#x}")
    for bar in bars:
        qt(f"writeq {bar + 0x98:#x} 0x1")
    if not wait_text(log, proc, "DMA CONTAIN EVIDENCE", 120):
        return ["terminal: the boot did not finish after the edus fired"]
    time.sleep(2)
    return []


def run_case(case, directory, qemu, fixture):
    name, _line, extra, want, avoid, driver = case
    iso = directory / f"{name}.iso"
    log = directory / f"{name}.serial"
    log.unlink(missing_ok=True)
    args = [qemu, *BASE, "-cdrom", str(iso), "-serial", f"file:{log}"]
    args += [a.replace("FIXTURE", str(fixture)) for a in extra]
    failures = []
    if driver is None:
        try:
            subprocess.run(args, timeout=240, capture_output=True, check=False)
        except subprocess.TimeoutExpired:
            failures.append(f"{name}: timed out")
    else:
        qt_path = directory / f"{name}.qtest"
        qmp_path = directory / f"{name}.qmp"
        for p in (qt_path, qmp_path):
            p.unlink(missing_ok=True)
        args += ["-qtest", f"unix:{qt_path},server=on,wait=off", "-qmp", f"unix:{qmp_path},server=on,wait=off"]
        if driver == "inherited":
            args.append("-S")
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            qt = Qtest(str(qt_path))
            if driver == "inherited":
                drive_inherited(qt)
                qmp(str(qmp_path), "cont")
                wait_text(log, proc, re.compile(r"REFUSED|BLOCK BACKEND|ABSD HALT"), 200)
                time.sleep(2)
            else:
                failures += drive_terminal(qt, log, proc)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
    text = log.read_text(errors="replace") if log.exists() else ""
    failures += [f"{name}: {line}" for line in PLAN_REFUSED.findall(text)]
    return failures + judge(name, text, want, avoid)


def write_fixture(path):
    with path.open("wb") as image:
        for lba in range(2048):
            image.write((hashlib.sha256(b"absd116-lba-%d" % lba).digest() * 16)[:512])


def self_test():
    cases = {c[0]: c for c in CASES}
    good = {
        "nvme-contained": "\n".join([
            "DMAR CONTAIN OPERATOR units-enabled=1 untouched-graphics=0 isolation=full kept-regions=0 interrupts=not-remapped env=hypervisor qualification=none",
            "DMA CONTAIN TAKEN pci=01:00.0 driver=nvme inherited=no scope=ok backend=vtd siblings=0",
            "DMA CONTAIN pci=01:00.0 driver=nvme domain=1 unit=0 scope=ok pages=6 interrupts=not-remapped",
            "NVME READ OK lba=0", "BLOCK BACKEND nvme access=read-only",
            "DMA CONTAINED cont=vt-d contained=1 automatic=no"]),
        "terminal": "\n".join([
            "DMA CONTAIN pci=00:07.0 driver=ahci domain=1 unit=0 scope=ok pages=6 interrupts=not-remapped",
            "DMA CONTAIN INJECT WAIT kind=overflow for=fault-overflow",
            "DMA CONTAIN INJECT WAITED overflow=seen",
            "DMAR CONTAIN FAULT-OVERFLOW records-dropped=yes record=incomplete requesters=still-blocked next=terminal",
            "DMA STOP REFUSED pci=00:07.0 path=ahci-terminal outcome=containment-unconfirmed r4=none isolation=not-restored r3=confirmed",
            "DMA CONTAIN TERMINAL reason=fault-overflow contexts-withdrawn=1 contexts-unconfirmed=0 contexts=withdrawn other-events=3 record=incomplete isolation=not-restored qualification=none",
            "DMA CONTAIN INJECT kind=overflow later-read=refused rearm=refused bme=on"]),
    }
    for name, text in good.items():
        _, _, _, want, avoid, _ = cases[name]
        assert judge(name, text, want, avoid) == [], (name, judge(name, text, want, avoid))
    # Each judged defect is seen.
    _, _, _, want, avoid, _ = cases["nvme-contained"]
    assert judge("nvme-contained", good["nvme-contained"] + "\nDMA STOP REFUSED pci=01:00.0", want, avoid)
    assert judge("nvme-contained", good["nvme-contained"].replace("NVME READ OK lba=0", ""), want, avoid)
    _, _, _, want, avoid, _ = cases["terminal"]
    settled = good["terminal"].replace("DMA STOP REFUSED pci=00:07.0 path=ahci-terminal outcome=containment-unconfirmed",
                                       "DMA STOP pci=00:07.0 path=ahci-terminal outcome=stopped-settled")
    assert judge("terminal", settled, want, avoid)
    # Codex review r1: nothing withdrawn, an unconfirmed R3, or the bit
    # cleared without a token each fail the case.
    for bad in (good["terminal"].replace("contexts-withdrawn=1", "contexts-withdrawn=0"),
                good["terminal"].replace("r3=confirmed", "r3=blocked-unconfirmed"),
                good["terminal"].replace("rearm=refused bme=on", "rearm=refused bme=clear")):
        assert judge("terminal", bad, want, avoid)
    # Codex review r2: a later contradictory stop or bit clear fails.
    for later in ("DMA STOP pci=00:07.0 path=ahci-exit outcome=blocked-unresolved bme=clear isolation=not-restored r3=confirmed r4=attempted-unconfirmed step=device-stop",
                  "DMA CONTAIN INJECT kind=overflow later-read=refused rearm=refused bme=clear"):
        assert judge("terminal", good["terminal"] + "\n" + later, want, avoid)
    early = good["terminal"].split("\n")
    assert judge("terminal", "\n".join(early[1:] + early[:1]), want, avoid)
    # C19: the second-port case passes on its trace and fails on the
    # 9e9a81f3 one (the probe ended at port 0, nothing tried on port 1).
    _, _, _, want, avoid, _ = cases["ahci-second-port"]
    second = "\n".join([
        UNIT_ON + "untouched-graphics=0",
        "DMA CONTAIN TAKEN pci=00:07.0 driver=ahci inherited=no scope=ok backend=vtd siblings=0",
        "DMA CONTAIN pci=00:07.0 driver=ahci domain=1 unit=0 scope=ok pages=8 interrupts=not-remapped",
        'AHCI DISK pci=00:07.0 port=0 serial="other" model="QEMU HARDDISK" selected=no',
        "DMA PORT STOP pci=00:07.0 basis=live-custody device-stop=confirmed next-port=allowed bme=untouched",
        "AHCI PORT 0 RELEASED reason=not-selected set=own-0 stop=confirmed basis=live-custody pages=retained",
        'AHCI DISK pci=00:07.0 port=1 serial="absd" model="QEMU HARDDISK" selected=yes',
        "DMA CONTAIN DISK port=1 serial=absd model=QEMU HARDDISK selected=yes",
        "DMA CONTAIN CHECK permitted=ok forbidden=denied-completed attribution=address faults=1 forbidden-cycles=1 "
        "record=complete observer=kernel-only backend=vtd qualification=none",
        "DMA CONTAIN EVIDENCE digest=0"])
    assert judge("ahci-second-port", second, want, avoid) == [], judge("ahci-second-port", second, want, avoid)
    lines = second.split("\n")
    swapped = [l for l in lines if not l.startswith("AHCI PORT 0 RELEASED")]
    at = next(i for i, l in enumerate(swapped) if l.startswith("AHCI DISK pci=00:07.0 port=1"))
    swapped.insert(at + 1, next(l for l in lines if l.startswith("AHCI PORT 0 RELEASED")))
    assert judge("ahci-second-port", "\n".join(swapped), want, avoid)
    old = "\n".join([
        "DMA CONTAIN pci=00:07.0 driver=ahci domain=1 unit=0 scope=ok pages=4 interrupts=not-remapped",
        'AHCI DISK pci=00:07.0 port=0 serial="other" model="QEMU HARDDISK" selected=no',
        "AHCI PROBE ENDS port=0 reason=not-selected next-port=not-tried pages=not-reused",
        "DMA CONTAIN DISK port=0 serial=other model=QEMU HARDDISK selected=no",
        "DMA CONTAIN CHECK permitted=FAILED forbidden=FAILED"])
    assert judge("ahci-second-port", old, want, avoid)
    # Codex review r3: a port stop allowing a next port after port 1's
    # IDENTIFY fails; a refused one there does not.
    late = "DMA PORT STOP pci=00:07.0 basis=live-custody device-stop=confirmed next-port=allowed bme=untouched"
    assert judge("ahci-second-port", second + "\n" + late, want, avoid) == [
        "ahci-second-port: a port stop allowed a next port after port 1's IDENTIFY"]
    assert judge("ahci-second-port", second + "\n" + late.replace("allowed", "refused"), want, avoid) == []
    # Codex review r3: a successful arm of the target after the terminal
    # fails; one before it, or a refused one after it, does not.
    _, _, _, want, avoid, _ = cases["terminal"]
    arm = ("DMA ARM pci=00:07.0 owner=ahci state=contained profile=enforced decision=arm "
           "containment=contained arms=1 pci-bme-refusals=0")
    assert judge("terminal", arm + "\n" + good["terminal"], want, avoid) == []
    assert judge("terminal", good["terminal"] + "\n" + arm, want, avoid) == [
        "terminal: the target armed again after the terminal"]
    assert judge("terminal", good["terminal"] + "\n" + arm.replace("decision=arm", "decision=refuse-latched"),
                 want, avoid) == []
    _, _, _, want, avoid, _ = cases["xhci-not-on-backend"]
    assert judge("xhci-not-on-backend", "DMA CONTAIN START\n", want, avoid)
    assert PLAN_REFUSED.findall("DMA CONTAIN START\nDMAR CONTAIN REFUSED stage=plan reason=uncovered-function "
                                "pci=00:1f.3 cause=no-unit registers=unwritten\n")
    assert not PLAN_REFUSED.findall(good["nvme-contained"])
    _, _, _, want, avoid, _ = cases["inherited-master"]
    h29 = ("DMAR CONTAIN REFUSED stage=inherited reason=inherited-bus-master pci=00:05.0 bme=on-left-as-found registers=unwritten\n"
           "DMAR CONTAIN OPERATOR unit=refused env=hypervisor qualification=none\n")
    assert judge("inherited-master", h29, want, avoid) == []
    assert judge("inherited-master", h29 + UNIT_ON + "\n", want, avoid)
    print("vtd-operator-smoke: self-test ok")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=pathlib.Path)
    parser.add_argument("--run", type=pathlib.Path)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--only")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    cases = [c for c in CASES if not args.only or c[0] == args.only]
    if args.build:
        args.build.mkdir(parents=True, exist_ok=True)
        subprocess.run(["make", "--no-print-directory", "amdvi-operator-build"], check=True,
                       stdout=subprocess.DEVNULL)
        for case in cases:
            subprocess.run(["make", "--no-print-directory", "amdvi-operator-iso",
                            f"OPERATOR_LINE={case[1]}", f"OPERATOR_ISO={args.build}/{case[0]}.iso"],
                           check=True)
    if args.run:
        version = subprocess.run([args.qemu, "--version"], capture_output=True, text=True).stdout
        print(f"qemu: {version.splitlines()[:1]}", flush=True)
        fixture = args.run / "fixture.img"
        write_fixture(fixture)
        failed = 0
        for case in cases:
            failures = run_case(case, args.run, args.qemu, fixture)
            print(f"{'FAIL' if failures else 'PASS'} {case[0]}", flush=True)
            for failure in failures:
                print(f"  {failure}", flush=True)
            failed += bool(failures)
        print(f"{len(cases) - failed}/{len(cases)} passed")
        sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
