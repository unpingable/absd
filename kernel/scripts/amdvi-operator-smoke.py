#!/usr/bin/env python3
"""Producer smoke for operator-mode AMD-Vi containment (Q10 fixtures only).

`--build DIR` makes one ISO per case on the build host. `--run DIR` boots them
under QEMU 10.2.1 and judges serial output. ABSD's lines are claims, and this
smoke only checks the path behaves as designed: it is not an oracle, and no
result here says anything about real hardware.
"""
import argparse
import hashlib
import os
import pathlib
import re
import subprocess
import sys

BASE = ["-M", "q35", "-accel", "tcg", "-m", "512M", "-smp", "1", "-display", "none",
        "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]
IOMMU = ["-device", "amd-iommu,dma-remap=on"]
SHORT = "dma-contain-census-seconds=2"
ARM = re.compile(r"^DMA ARM .*decision=arm", re.M)
UNREGISTERED_ARM = re.compile(r"^DMA ARM (?!.*state=contained).*decision=arm", re.M)
UNIT_ON = "AMDVI OPERATOR unit=enabled"
UNIT_OFF = "AMDVI OPERATOR unit=refused"


def ahci(addr="0x7", serial="absd", bus=None, image="FIXTURE", model=None):
    where = f"bus={bus}," if bus else ""
    snapshot = ",snapshot=on" if image == "FIXTURE" else ""
    return ["-device", f"ich9-ahci,id=a7,{where}addr={addr}",
            "-drive", f"if=none,id=s7,file={image},format=raw{snapshot}",
            "-device", f"ide-hd,bus=a7.0,drive=s7,serial={serial}" + (f",model={model}" if model else "")]


def nvme(addr="0x8", extra=""):
    return ["-device", f"nvme,serial=nv1,drive=nv,addr={addr}{extra}",
            "-drive", "if=none,id=nv,file=FIXTURE,format=raw,snapshot=on"]


NVME_ARM = re.compile(r"^DMA ARM .*owner=nvme.*decision=arm", re.M)
NVME_CONTAINED = [UNIT_ON, "DMA CONTAIN TAKEN pci=00:08.0 driver=nvme inherited=",
                  "DMA CONTAIN pci=00:08.0 driver=nvme domain=5 scope=ok pages=6 interrupts=deny-all",
                  "owner=nvme state=contained profile=enforced decision=arm containment=contained",
                  "NVME CONTROLLER pci=00:08.0", "containment=amd-vi domain=5", "NVME READ OK lba=0",
                  "BLOCK BACKEND nvme access=read-only"]
# Codex review r2: a terminal case fails on any later STOP for the target
# (only its refusal is printed), on any line saying the target's bit was
# cleared, and on any reclaim.
TERMINAL_AVOID = [
    re.compile(r"^DMA STOP pci=00:07\.0 ", re.M),
    re.compile(r"^(?=.*pci=00:07\.0)(?=.*\bbme=(?:clear|off)\b).*$", re.M),
    re.compile(r"^DMA CONTAIN INJECT .*\bbme=(?:clear|off)\b", re.M),
    re.compile(r"reclaim(?:ed)?=yes|RECLAIMED|released=yes|pages=reusable", re.M),
]

# Lane nvme-contain-20261203 (written, not run): the NVMe as the operator's third target. The fixture
# form admits QEMU's `nvme` on bus 0 only in a contain-qemu-fixture build, as for the ICH9 AHCI.
NVME_CASES = [
    # A line with no storage word and no dma-contain=: the planner's contained binding, automatically.
    ("nvme-automatic", "block-probe dma-report", IOMMU + nvme(),
     ["DMA CONTAIN AUTO cont=amd-vi nvme=00:08.0"] + NVME_CONTAINED
     + ["DMA CONTAINED cont=amd-vi contained=1 automatic=yes"],
     [UNREGISTERED_ARM, "DMA CONTAIN TERMINAL", "DMA CONTAIN REVOKED", "NVME NOT BOUND"]),
    ("nvme-explicit", "block-probe dma-report dma-contain=nvme@00:08.0", IOMMU + nvme(),
     NVME_CONTAINED + ["DMA CONTAINED cont=amd-vi contained=1 automatic=no"],
     [UNREGISTERED_ARM, "DMA CONTAIN TERMINAL", "DMA CONTAIN REVOKED", "DMA CONTAIN AUTO"]),
    # No unit: the explicit word is wider than the plan and halts; the automatic line binds nothing.
    ("nvme-explicit-no-iommu", "block-probe dma-report dma-contain=nvme@00:08.0", nvme(),
     ["DMA CONTAIN WORD REFUSED reason=beyond-plan driver=nvme pci=00:08.0"], [ARM, "DMA CONTAIN START"]),
    ("nvme-automatic-no-iommu", "block-probe dma-report", nvme(),
     ["DMA BIND REFUSED driver=nvme pci=00:08.0 reason=not-selected", "NVME NOT BOUND"],
     [NVME_ARM, "DMA CONTAIN START", "NVME READ OK"]),
    ("nvme-not-the-disk", "block-probe dma-contain=nvme@00:08.0 ahci-disk=absd", IOMMU + nvme() + ahci(),
     ["DMA CONTAIN WORD REFUSED reason=nvme-not-the-disk"], [ARM, "AMDVI ENABLED"]),
    # The AHCI disk selected: the NVMe is not the disk, so the automatic word leaves it out.
    ("nvme-beside-ahci-disk", "block-probe dma-report ahci-disk=absd", IOMMU + nvme() + ahci(),
     ["DMA CONTAIN AUTO cont=amd-vi ahci=00:07.0\n", "BLOCK BACKEND ahci"],
     [NVME_ARM, "NVME CONTROLLER"]),
    # The operator's read-only checks refuse the shape: not containable, never bound bare.
    ("nvme-behind-bridge", "block-probe dma-report",
     IOMMU + ["-device", "pcie-root-port,id=rp,addr=0x6"] + nvme(addr="0x0,bus=rp"),
     ["DMA BIND REFUSED driver=nvme pci=01:00.0 reason=not-containable", "NVME NOT BOUND"],
     [NVME_ARM, "DMA CONTAIN START"]),
    ("nvme-sibling", "block-probe dma-report", IOMMU + nvme(addr="0x8.0", extra=",multifunction=on")
     + ["-device", "edu,addr=0x8.1"],
     ["DMA BIND REFUSED driver=nvme pci=00:08.0 reason=not-containable", "NVME NOT BOUND"],
     [NVME_ARM, "DMA CONTAIN START"]),
    # QEMU's account: the NVMe's last command-register write before its grant has Bus Master Enable clear.
    ("nvme-custody-trace", "block-probe dma-contain=nvme@00:08.0", IOMMU + nvme()
     + ["-trace", "amdvi_devtab_inval", "-trace", "pci_cfg_write", "-D", "TRACE"],
     [UNIT_ON, "DMA CONTAIN pci=00:08.0 driver=nvme domain=5"], ["DMA CONTAIN TERMINAL"]),
]



# Words that name a function the binding planner would not contain are refused
# before the unit is touched (src/main.rs, `bind_admit::check_contain_word`); the
# line carries the plan's reason, the operator's read-only refusal included.
R = "DMA CONTAIN WORD REFUSED reason=beyond-plan driver=ahci "
def xhci(addr="0x8", extra=""):
    return ["-device", f"qemu-xhci,id=xhci,addr={addr}{extra}", "-device", "usb-kbd,bus=xhci.0,port=1"]


XHCI_ON = "dma-contain=xhci@00:08.0"
# Lane xhci-contain-20261203: QEMU 10.2.1's amd-iommu here has interrupt remapping off (no
# intremap=on), so the xHCI's MSI-X reaches the LAPIC without the IRTE ABSD writes: these cases
# exercise the DMA domain and the custody sequence, not the interrupt grant.
XHCI_CASES = [
    ("xhci-keyboard", f"usb-keyboard dma-report {XHCI_ON}", IOMMU + xhci(),
     [UNIT_ON, "DMA CONTAIN TAKEN pci=00:08.0 driver=xhci inherited=",
      "DMA CONTAIN pci=00:08.0 driver=xhci domain=4 scope=ok pages=25 interrupts=vector-d0-only",
      "XHCI CONTAINED pages=25 scratchpads=0 vector=d0",
      "owner=xhci state=contained profile=enforced decision=arm containment=contained", "USB KEYBOARD READY"],
     # The exit's own revoke quarantines the keyboard (`by=operator`); any
     # other quarantine is judged by `xhci_quarantine_order` (D6).
     [UNREGISTERED_ARM, "DMA CONTAIN TERMINAL", "DMA CONTAIN REVOKED"]),
    ("xhci-needs-keyboard", XHCI_ON, IOMMU + xhci(),
     ["DMA CONTAIN WORD REFUSED reason=needs-usb-keyboard"], [ARM, "AMDVI ENABLED", "XHCI CONTAINED"]),
    ("xhci-keyboard-unnamed", "usb-keyboard dma-contain=none", IOMMU + xhci(),
     ["DMA CONTAIN WORD REFUSED reason=conflict"], [ARM, "AMDVI ENABLED", "XHCI CONTAINED"]),
    ("xhci-no-iommu", f"usb-keyboard dma-report {XHCI_ON}", xhci(),
     [UNIT_OFF, "DMA CONTAIN REFUSED pci=00:08.0 driver=xhci reason=unit-unavailable", "USB KEYBOARD STATE Refused"],
     [ARM, "XHCI CONTAINED", "USB KEYBOARD READY"]),
    ("xhci-not-named", "usb-keyboard dma-report dma-contain=xhci@00:09.0", IOMMU + xhci(),
     [UNIT_ON, "DMA CONTAIN REFUSED pci=00:08.0 driver=xhci reason=not-named", "USB KEYBOARD STATE Refused"],
     [ARM, "XHCI CONTAINED", "USB KEYBOARD READY"]),
    ("xhci-sibling", f"usb-keyboard dma-report {XHCI_ON}",
     IOMMU + xhci(extra=".0,multifunction=on") + ["-device", "edu,addr=0x8.1"],
     [UNIT_ON, "DMA CONTAIN REFUSED pci=00:08.0 driver=xhci reason=sibling", "USB KEYBOARD STATE Refused"],
     [ARM, "XHCI CONTAINED", "USB KEYBOARD READY"]),
    # An Intel IOMMU routes the boot to the VT-d backend, which has no xHCI path: the word is
    # refused by name before any unit, claim or BME change (owner ruling 2026-12-04,
    # `dma_contain::admit_names`), and no DMA is armed.
    ("xhci-intel-iommu", f"usb-keyboard dma-report {XHCI_ON}", ["-device", "intel-iommu"] + xhci(),
     ["DMA CONTAIN WORD REFUSED reason=driver-not-on-backend driver=xhci backend=vt-d "
      "firmware-masters=as-found qualification=none"],
     [ARM, "XHCI CONTAINED", "USB KEYBOARD READY", "DMAR CONTAIN OPERATOR unit=enabled"]),
]


# name, boot line, QEMU arguments, must-match, must-not-match
CASES = [
    ("census", f"dma-contain=none {SHORT}", IOMMU,
     [UNIT_ON, "AMDVI DENY-BY-DEFAULT devtab-invalidated=65536 of=65536",
      "DMA CENSUS SUMMARY inherited-masters=", "qualification=none", "DMA CENSUS unit=enabled",
      "DMA CENSUS table=ok deviations=1 quirked=1 display=blocked",
      "DMA CONTAIN EVIDENCE digest="],
     [ARM]),
    ("census-sees-ahci", f"dma-contain=none {SHORT}", IOMMU + ahci(),
     ["DMA CENSUS pci=00:07.0 driver=ahci ids=8086:2922", "DMA CENSUS pci=00:07.0 scope=ok"], [ARM]),
    ("no-iommu", f"dma-contain=none {SHORT}", [],
     # A unit that does not come up clears nothing wholesale (owner: "Conditional, not
     # blanket"); the census halts with the masters as found.
     [UNIT_OFF, "DMA CENSUS unit=refused"], [ARM, UNIT_ON, "INHERITED-BME"]),
    ("bad-word", "dma-contain=edu@01:00.0", IOMMU,
     ["DMA CONTAIN WORD REFUSED reason=unknown-driver firmware-masters=as-found"],
     [ARM, "AMDVI ENABLED", "DMA CONTAIN START"]),
    ("word-with-smp", "dma-contain=none smp-cpus=2", IOMMU,
     ["DMA CONTAIN WORD REFUSED reason=conflict"], [ARM, "AMDVI ENABLED"]),
    ("needs-disk", "dma-contain=ahci@00:07.0", IOMMU,
     ["DMA CONTAIN WORD REFUSED reason=needs-ahci-disk"], [ARM]),
    ("ahci-positive", "block-probe dma-report dma-contain=ahci@00:07.0 ahci-write=absd", IOMMU + ahci(image="BLANK"),
     [UNIT_ON, "DMA CONTAIN TAKEN pci=00:07.0 driver=ahci inherited=", "DMA CONTAIN pci=00:07.0 driver=ahci domain=2 scope=ok pages=4 interrupts=deny-all",
      "owner=ahci state=contained profile=enforced decision=arm containment=contained", "BLOCK BACKEND ahci access=read-write",
      "DURABLE WORKLOAD OK", "ABSD BOOT OK"],
     [UNREGISTERED_ARM, "DURABLE WORKLOAD FAILED", "DMA CONTAIN TERMINAL"]),
    ("write-real-model", "block-probe dma-contain=ahci@00:07.0 ahci-write=absd", IOMMU + ahci(image="BLANK", model="REAL SSD"),
     [UNIT_ON, "model=REAL SSD", "BLOCK BACKEND ahci access=read-write", "DURABLE WORKLOAD OK", "ABSD BOOT OK"],
     [UNREGISTERED_ARM, "WriteNotEmulated", "DURABLE WORKLOAD FAILED", "DMA CONTAIN TERMINAL"]),
    # Under the development profile the planner binds the emulated controller; the
    # driver still refuses to write a disk that is not QEMU's model outside a domain.
    ("write-real-model-uncontained", "block-probe ahci-write=absd dev-vm", ahci(image="BLANK", model="REAL SSD"),
     ["AHCI UNAVAILABLE Refused(WriteNotEmulated)", "block: no device"], ["BLOCK BACKEND ahci access=read-write", "DURABLE WORKLOAD OK"]),
    # Without it the planner refuses first (the hypervisor bit alone binds nothing).
    ("write-real-model-no-dev-vm", "block-probe ahci-write=absd", ahci(image="BLANK", model="REAL SSD"),
     ["AHCI UNAVAILABLE Refused(Binding)", "block: no device"], ["BLOCK BACKEND ahci access=read-write", "DURABLE WORKLOAD OK"]),
    ("read-serial", "block-probe dma-contain=ahci@00:07.0 ahci-disk=none-selected dma-contain-check", IOMMU + ahci(),
     [UNIT_ON, "DMA CONTAIN DISK port=0 serial=absd model=QEMU HARDDISK selected=no",
      "DMA CONTAIN CHECK permitted=FAILED forbidden=FAILED"], []),
    ("ahci-check", "block-probe dma-report dma-contain=ahci@00:07.0 ahci-disk=absd dma-contain-check", IOMMU + ahci(),
     ["DMA CONTAIN DISK port=0 serial=absd model=QEMU HARDDISK selected=yes", UNIT_ON, "DMA CONTAIN CHECK permitted=ok forbidden=denied-completed attribution=devid-only",
      "observer=kernel-only qualification=none", "DMA CONTAIN EVIDENCE digest="],
     [UNREGISTERED_ARM, "DMA CONTAIN TERMINAL"]),
    ("inject-unit-error", "block-probe dma-contain=ahci@00:07.0 ahci-disk=absd dma-contain-inject=unit-error", IOMMU + ahci(),
     # Lane generic-contain-consolidate-20261204: a lost unit settles
     # nothing, so the stop authority refuses R4 (outcome (iii), printed
     # `containment-unconfirmed`) and BME stays as it is.
     # Codex review r1 #1: R3 is still attempted on the lost unit, written
     # in memory only, and recorded unconfirmed.
     # Codex review r3: the retirement with its pages retained is required.
     ["DMA CONTAIN TERMINAL reason=unit-failed", "DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=unit-failed retained=yes",
      "DMA STOP REFUSED pci=00:07.0 path=ahci-terminal outcome=containment-unconfirmed r4=none isolation=not-restored r3=blocked-unconfirmed",
      "DMA CONTAIN INJECT kind=unit-error later-read=refused rearm=refused bme=on"], TERMINAL_AVOID),
    ("inject-overflow", "block-probe dma-contain=ahci@00:07.0 ahci-disk=absd dma-contain-inject=overflow", IOMMU + ahci(),
     # Codex review r1 #1: the terminal still blocks the armed target's DTE
     # and invalidates, recorded confirmed. Codex review r2 (a): an overflow
     # loses records, not the unit, so the invalidation can be confirmed.
     ["DMA CONTAIN TERMINAL reason=event-log-overflow", "DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=completed retained=yes",
      "DMA STOP REFUSED pci=00:07.0 path=ahci-terminal outcome=containment-unconfirmed r4=none isolation=not-restored r3=confirmed",
      "DMA CONTAIN INJECT kind=overflow later-read=refused rearm=refused bme=on"], TERMINAL_AVOID),
    ("inject-target-fault", "block-probe dma-contain=ahci@00:07.0 ahci-disk=absd dma-contain-inject=target-fault", IOMMU + ahci(),
     ["DMA CONTAIN REVOKED pci=00:07.0 driver=ahci reason=io-page-fault",
      "DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=completed retained=yes",
      "DMA CONTAIN INJECT kind=target-fault later-read=refused rearm=refused bme=clear"], ["DMA CONTAIN TERMINAL"]),
    ("ahci-custody-trace", "block-probe dma-contain=ahci@00:07.0 ahci-disk=absd", IOMMU + ahci()
     + ["-trace", "amdvi_devtab_inval", "-trace", "pci_cfg_write", "-D", "TRACE"],
     [UNIT_ON, "DMA CONTAIN pci=00:07.0 driver=ahci domain=2"], ["DMA CONTAIN TERMINAL"]),
    ("inject-port-retire", "block-probe dma-contain=ahci@00:07.0 ahci-disk=absd dma-contain-inject=port-retire", IOMMU + ahci(),
     ["DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=completed retained=yes",
      "DMA CONTAIN INJECT kind=port-retire later-read=refused rearm=refused bme=clear"], ["DMA CONTAIN TERMINAL"]),
    ("check-denied-retired", "block-probe dma-contain=ahci@00:07.0 ahci-disk=absd dma-contain-inject=check-retire", IOMMU + ahci(),
     ["DMA CONTAIN CHECK permitted=ok forbidden=denied-port-retired attribution=devid-only",
      "DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=completed retained=yes"], []),
    ("selector-first-word", "ahci-disk=absd dma-contain=ahci@00:07.0", IOMMU + ahci(),
     ["DMA CONTAIN WORD REFUSED reason=needs-ahci-disk"], [ARM, "AMDVI ENABLED", "ATA"]),
    ("ahci-identify-retires", "block-probe dma-contain=ahci@00:07.0 ahci-disk=other", IOMMU + ahci(),
     [UNIT_ON, "block: no device", "DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=completed retained=yes"], []),
    ("check-needs-ahci", f"dma-contain=none dma-contain-check {SHORT}", IOMMU,
     ["DMA CONTAIN WORD REFUSED reason=check-needs-ahci"], [ARM, "AMDVI ENABLED"]),
    ("ahci-wrong-serial", "block-probe dma-report dma-contain=ahci@00:07.0 ahci-disk=other", IOMMU + ahci(),
     [UNIT_ON, "block: no device"], [UNREGISTERED_ARM]),
    ("ahci-absent", "block-probe dma-report dma-contain=ahci@00:09.0 ahci-disk=absd", IOMMU + ahci(),
     [R + "pci=00:09.0 why=absent firmware-masters=as-found"], [ARM, UNIT_ON]),
    ("ahci-no-iommu", "block-probe dma-report dma-contain=ahci@00:07.0 ahci-disk=absd", ahci(),
     [R + "pci=00:07.0 why=needs-containment firmware-masters=as-found"], [ARM, UNIT_ON, UNIT_OFF]),
    ("ahci-behind-bridge", "block-probe dma-report dma-contain=ahci@01:00.0 ahci-disk=absd",
     IOMMU + ["-device", "pcie-root-port,id=rp,addr=0x6"] + ahci(addr="0x0", bus="rp"),
     [R + "pci=01:00.0 why=not-containable:path firmware-masters=as-found"], [ARM, UNIT_ON]),
    ("ahci-sibling", "block-probe dma-report dma-contain=ahci@00:07.0 ahci-disk=absd",
     IOMMU + ["-device", "ich9-ahci,id=a7,addr=0x7.0,multifunction=on", "-device", "edu,addr=0x7.1",
              "-drive", "if=none,id=s7,file=FIXTURE,format=raw,snapshot=on",
              "-device", "ide-hd,bus=a7.0,drive=s7,serial=absd"],
     [UNIT_ON,
      "DMA CONTAIN SIBLING HELD pci=00:07.0 sibling=00:07.1 bme=clear decode=off dte=deny-all",
      ARM], ["DMA CONTAIN REFUSED pci=00:07.0"]),
    ("unnamed-devices", "net-probe dma-report dma-contain=ahci@00:07.0 ahci-disk=absd",
     IOMMU + ahci() + ["-device", "e1000", "-device", "nvme,serial=x,drive=n", "-drive", "if=none,id=n,file=FIXTURE,format=raw,snapshot=on"],
     [UNIT_ON, "owner=e1000", "decision=refuse-not-registered", "BLOCK BACKEND ahci"],
     [re.compile(r"^DMA ARM .*owner=(e1000|nvme).*decision=arm", re.M)]),
] + XHCI_CASES + NVME_CASES


def run_case(case, directory, qemu, fixture):
    name, _line, extra, want, avoid = case
    iso = directory / f"{name}.iso"
    log = directory / f"{name}.serial"
    log.unlink(missing_ok=True)
    args = [qemu, *BASE, "-cdrom", str(iso), "-serial", f"file:{log}"]
    blank = directory / "blank.img"
    blank.write_bytes(bytes(2 << 20))
    trace = directory / f"{name}.trace"
    args += [a.replace("FIXTURE", str(fixture)).replace("BLANK", str(blank)).replace("TRACE", str(trace))
             for a in extra]
    try:
        subprocess.run(args, timeout=240, capture_output=True, check=False)
    except subprocess.TimeoutExpired:
        return [f"{name}: timed out"]
    text = log.read_text(errors="replace")
    failures = judge_lines(name, text, want, avoid)
    if name in TERMINAL_CASES:
        failures += terminal_order(name, text)
    if name == "inject-target-fault":
        if text.find("DMA CONTAIN RETIRED") > text.find("AHCI PORT CLEANUP"):
            failures.append(f"{name}: device stopped before its domain was blocked")
    if name == "xhci-keyboard":
        failures += xhci_quarantine_order(text)
    if name == "ahci-custody-trace":
        failures += custody_order(trace.read_text(errors="replace"))
    if name == "nvme-custody-trace":
        failures += custody_order(trace.read_text(errors="replace"), "nvme", "00:08.0", name)
    return failures


def judge_lines(name, text, want, avoid):
    """The case's required and forbidden lines (and any kernel fault)."""
    failures = []
    if "PANIC" in text or "KERNEL FAULT" in text:
        failures.append(f"{name}: kernel fault")
    for pattern in want:
        if pattern not in text:
            failures.append(f"{name}: missing {pattern!r}")
    for pattern in avoid:
        if (pattern.search(text) if hasattr(pattern, "search") else pattern in text):
            failures.append(f"{name}: forbidden {getattr(pattern, 'pattern', pattern)!r}")
    return failures


TERMINAL_CASES = ("inject-unit-error", "inject-overflow")
TARGET_GRANTED = re.compile(r"^DMA CONTAIN pci=00:07\.0 driver=ahci domain=\d+ ")
TARGET_ARMED = re.compile(r"^DMA ARM pci=00:07\.0 .*\bdecision=arm\b")


def terminal_order(name, text):
    """Codex review r3: a terminal case's target was granted (or armed)
    before its retirement, so the retirement retires something; and once
    the terminal began nothing arms the target again (a later successful
    `DMA ARM` would pass every substring check)."""
    lines = text.splitlines()

    def first(test):
        return next((i for i, line in enumerate(lines) if test(line)), None)

    granted = first(lambda line: TARGET_GRANTED.match(line) or TARGET_ARMED.match(line))
    retired = first(lambda line: line.startswith("DMA CONTAIN RETIRED pci=00:07.0 "))
    terminal = first(lambda line: line.startswith("DMA CONTAIN TERMINAL "))
    failures = []
    if granted is None or retired is None or granted > retired:
        failures.append(f"{name}: no grant or arm of the target before its retirement")
    ends = [at for at in (retired, terminal) if at is not None]
    if ends and any(TARGET_ARMED.match(line) for line in lines[min(ends):]):
        failures.append(f"{name}: the target armed again after the terminal")
    return failures


def xhci_quarantine_order(text, name="xhci-keyboard"):
    """The keyboard is quarantined once, by the operator's exit revoke (R1),
    after the boot's contained summary (`DMA CONTAINED`, after which the boot
    ends) and before the domain is retired (R3). A quarantine by anyone else,
    or before the exit begins, is unsolicited (D6, lane
    generic-smokes-d5ea1ac5-20261205)."""
    lines = text.splitlines()

    def first(prefix):
        return next((i for i, line in enumerate(lines) if line.startswith(prefix)), None)

    exit_at = first("DMA CONTAINED cont=")
    retired = first("DMA CONTAIN RETIRED pci=00:08.0 driver=xhci ")
    failures = []
    by_operator = []
    for i, line in enumerate(lines):
        if not line.startswith("USB KEYBOARD QUARANTINED"):
            continue
        if not line.endswith(" by=operator"):
            failures.append(f"{name}: unsolicited quarantine {line!r}")
        elif exit_at is None or i < exit_at:
            failures.append(f"{name}: operator quarantine before the exit began")
        else:
            by_operator.append(i)
    if not any(retired is not None and i < retired for i in by_operator):
        failures.append(f"{name}: no operator quarantine between the exit and RETIRED")
    return failures


def custody_order(text, device="ich9-ahci", bdf="00:07.0", name="ahci-custody-trace"):
    """QEMU's account of the target's custody; the kernel's serial order is a
    claim. Judged by the stop authority's order (src/stop_authority.rs,
    src/contain.rs `end`), not by the last invalidation (lane
    generic-smoke-fixes-20261204, D4):

    - The grant is the target's invalidation after which the device is first
      armed (a command write with Bus Master Enable set, after the unit's
      first invalidation of it; firmware's set comes before). A target never
      armed is judged at its last invalidation. Its last command write before
      the grant must have Bus Master Enable clear.
    - An armed target is ended block first: its DTE is blocked and
      invalidated (R3) before Bus Master Enable is cleared (R4, only with a
      token, which needs R3). So at the exit's block the bit is still set,
      and a clear that comes before any later invalidation is R4 before R3.
      No clear at all is outcome (ii) or (iii): not an order fault.
    """
    lines = text.splitlines()
    inval = [i for i, l in enumerate(lines) if "amdvi_devtab_inval" in l and f"{bdf} " in l + " "]
    if not inval:
        return [f"{name}: no invalidation in the trace"]
    writes = [(i, int(l.rsplit("<- ", 1)[1], 16)) for i, l in enumerate(lines)
              if f"{device} {bdf} @0x4 <- " in l]
    armed = [i for i, value in writes if value & 4 and i > inval[0]]
    grant = max(j for j in inval if j < armed[0]) if armed else inval[-1]
    before = [(i, value) for i, value in writes if i < grant]
    if not before:
        return [f"{name}: no command write before the grant"]
    if before[-1][1] & 4:
        return [f"{name}: bus mastering on at the grant: {lines[before[-1][0]]}"]
    if armed:
        clear = [i for i, value in writes if i > armed[0] and not value & 4]
        if clear and not any(armed[0] < j < clear[0] for j in inval):
            return [f"{name}: bus mastering cleared before the block: {lines[clear[0]]}"]
    return []


def self_test():
    """The judges on QEMU trace shapes (the development 10.2.1 run at df262549 and
    the faults each must see). Host-only; part of `make check`."""
    def trace(*events, device="ich9-ahci", bdf="00:07.0"):
        out = []
        for event in events:
            if event == "inval":
                out.append(f"amdvi_devtab_inval device table entry for devid: {bdf} invalidated")
            elif event == "sweep":
                out += [f"amdvi_devtab_inval device table entry for devid: {bdf} invalidated",
                        "amdvi_devtab_inval device table entry for devid: 00:1f.2 invalidated"]
            else:
                out.append(f"pci_cfg_write {device} {bdf} @0x4 <- {event}")
        return "\n".join(out)
    # The df262549 trace: firmware's set, the quiesce's clear, the
    # inherited-priority and sweep invalidations, the take's clear, the
    # grant, the arm, the exit's block (R3), then its clear (R4).
    observed = trace("0x103", "0x107", "0x103", "sweep", "sweep", "0x103", "0x101", "0x103", "0x503",
                     "inval", "0x507", "inval", "0x503")
    assert custody_order(observed) == [], custody_order(observed)
    nvme = trace("0x103", "0x107", "0x103", "sweep", "sweep", "0x503", "0x503", "inval", "0x507",
                 "inval", "0x503", device="nvme", bdf="00:08.0")
    assert custody_order(nvme, "nvme", "00:08.0", "nvme-custody-trace") == []
    # The grant over a running master: the take did not clear the bit.
    running = trace("0x107", "sweep", "0x107", "inval", "0x507", "inval", "0x503")
    assert custody_order(running)[0].startswith("ahci-custody-trace: bus mastering on at the grant")
    # R4 before R3: the bit cleared, then the block.
    early = trace("0x107", "0x103", "sweep", "0x503", "inval", "0x507", "0x503", "inval")
    assert custody_order(early)[0].startswith("ahci-custody-trace: bus mastering cleared before the block")
    # Outcome (iii): blocked, never cleared. Not an order fault.
    lost = trace("0x107", "0x103", "sweep", "0x503", "inval", "0x507", "inval")
    assert custody_order(lost) == []
    # Never armed: judged at the last invalidation.
    idle = trace("0x107", "0x103", "sweep", "0x503", "inval")
    assert custody_order(idle) == []
    assert custody_order(trace("0x103")) == ["ahci-custody-trace: no invalidation in the trace"]
    # D6: the exit's operator quarantine, between the contained summary and
    # RETIRED, is the clean end; the development 10.2.1 run at d5ea1ac5.
    keyboard = ["USB KEYBOARD READY", "DMA CONTAINED cont=amd-vi contained=1 automatic=no",
                "INIT PROFILE REFUSED startup mode", "USB KEYBOARD STATE Quarantined",
                "USB KEYBOARD QUARANTINED statics=reserved stop=unconfirmed bme-readback=unobserved by=operator",
                "DMA CONTAIN RETIRED pci=00:08.0 driver=xhci r3=completed retained=yes",
                "DMA STOP pci=00:08.0 path=xhci-exit outcome=stopped-settled bme=clear isolation=restored"]
    assert xhci_quarantine_order("\n".join(keyboard)) == []
    # The driver's own quarantine (no `by=`), as a missing grant page causes.
    own = keyboard[:1] + ["USB KEYBOARD QUARANTINED statics=reserved stop=unconfirmed bme-readback=unobserved"] + keyboard[1:]
    assert xhci_quarantine_order("\n".join(own))[0].startswith("xhci-keyboard: unsolicited quarantine")
    # The operator's quarantine before the exit began, then none at the exit.
    early_q = keyboard[:1] + [keyboard[4]] + keyboard[1:4] + keyboard[5:]
    assert xhci_quarantine_order("\n".join(early_q)) == [
        "xhci-keyboard: operator quarantine before the exit began",
        "xhci-keyboard: no operator quarantine between the exit and RETIRED"]
    # After RETIRED: R1 after R3.
    late = keyboard[:4] + keyboard[5:6] + [keyboard[4]] + keyboard[6:]
    assert xhci_quarantine_order("\n".join(late)) == [
        "xhci-keyboard: no operator quarantine between the exit and RETIRED"]
    # Codex review r1 #1: the terminal's records. The test host 8f187308 traces
    # (R3 skipped at the terminal, no `r3=`) and a left-translated record
    # fail; the fixed traces pass.
    by_case = {c[0]: c for c in CASES}
    refused = ("DMA STOP REFUSED pci=00:07.0 path=ahci-terminal outcome=containment-unconfirmed "
               "r4=none isolation=not-restored")
    terminal = {
        "inject-overflow": ("DMA CONTAIN TERMINAL reason=event-log-overflow other-events=0 record=incomplete "
                            "isolation=not-restored qualification=none",
                            "DMA CONTAIN INJECT kind=overflow later-read=refused rearm=refused bme=on",
                            ["DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=completed retained=yes",
                             refused + " r3=confirmed"]),
        "inject-unit-error": ("DMA CONTAIN TERMINAL reason=unit-failed other-events=1 record=incomplete "
                              "isolation=not-restored qualification=none",
                              "DMA CONTAIN INJECT kind=unit-error later-read=refused rearm=refused bme=on",
                              ["DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=unit-failed retained=yes",
                               refused + " r3=blocked-unconfirmed"]),
    }
    for name, (end, inject, fixed) in terminal.items():
        _, _, _, want, avoid = by_case[name]
        assert judge_lines(name, "\n".join(fixed + [end, inject]), want, avoid) == [], name
        assert judge_lines(name, "\n".join([refused, end, inject]), want, avoid), name
        left = [line.replace(fixed[1].split(" r3=")[1], "left-translated") if line.startswith(refused) else line
                for line in fixed]
        assert judge_lines(name, "\n".join(left + [end, inject]), want, avoid), name
        # Codex review r2 (a): the development 88062b62 overflow trace (serial
        # 357-360, generic-smokes-88062b62-20261205: the overflow took the
        # lost-unit path, R3 written in memory only) fails; only the
        # unit-error case may record a memory-only block.
        r1_lost = ["DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=unit-failed retained=yes",
                   refused + " r3=blocked-unconfirmed"]
        if name == "inject-overflow":
            assert judge_lines(name, "\n".join(r1_lost + [end, inject]), want, avoid), name
        else:
            assert judge_lines(name, "\n".join(r1_lost + [end, inject]), want, avoid) == [], name
        # Codex review r2: a later contradictory stop or bit clear fails.
        for later in ("DMA STOP pci=00:07.0 path=ahci-exit outcome=blocked-unresolved bme=clear "
                      "isolation=not-restored r3=confirmed r4=attempted-unconfirmed step=device-stop",
                      inject.replace("bme=on", "bme=clear")):
            assert judge_lines(name, "\n".join(fixed + [end, inject, later]), want, avoid), (name, later)
    # Codex review r3: the target is granted before its retirement, nothing
    # arms it after the terminal, and the unit-error case requires its
    # retirement with the pages retained.
    grant = "DMA CONTAIN pci=00:07.0 driver=ahci domain=2 scope=ok pages=4 interrupts=deny-all"
    arm = ("DMA ARM pci=00:07.0 owner=ahci state=contained profile=enforced decision=arm "
           "containment=contained arms=1 pci-bme-refusals=0")
    for name, (end, inject, fixed) in terminal.items():
        _, _, _, want, avoid = by_case[name]
        good = [grant] + fixed + [end, inject]
        assert terminal_order(name, "\n".join(good)) == [], name
        assert terminal_order(name, "\n".join([arm] + fixed + [end, inject])) == [], name
        assert terminal_order(name, "\n".join(fixed + [end, inject])) == [
            f"{name}: no grant or arm of the target before its retirement"], name
        assert terminal_order(name, "\n".join(fixed + [grant, end, inject])) == [
            f"{name}: no grant or arm of the target before its retirement"], name
        assert terminal_order(name, "\n".join(good + [arm])) == [
            f"{name}: the target armed again after the terminal"], name
        assert terminal_order(name, "\n".join(good + [arm.replace("decision=arm", "decision=refuse-latched")])) == [], name
    unit_error = terminal["inject-unit-error"]
    _, _, _, want, avoid = by_case["inject-unit-error"]
    assert judge_lines("inject-unit-error", "\n".join(unit_error[2][1:] + [unit_error[0], unit_error[1]]),
                       want, avoid) == [
        "inject-unit-error: missing 'DMA CONTAIN RETIRED pci=00:07.0 driver=ahci r3=unit-failed retained=yes'"]
    # Every control names a case, and a base build its kill is judged against.
    by_name = {c[0] for c in CASES}
    for mutant, name, base in CONTROLS:
        assert name in by_name, name
        assert not set(mutant.split()) & set(base.split()), mutant
    print("amdvi-operator-smoke self-test ok")


# Kernel builds that must make a named case fail. Each proves the smoke can see
# that defect. The third field is the base build the kill is judged against:
# its case must pass there first, or the kill is vacuous (lane
# generic-smoke-fixes-20261204; at df262549 three kills were vacuous).
CONTROLS = [
    # The take's own Bus Master Enable clear. The quiesce clears every
    # target before entry (Codex r5 high 3), so on QEMU the take only ever
    # meets a clear bit; the base build leaves the AHCI target mastering
    # into entry, which is what the take's clear exists for.
    ("absd_mutant_contain_skip_bme_clear", "ahci-custody-trace",
     "absd_mutant_bind_target_left_running absd_mutant_bind_auto_over_live_master"),
    ("absd_mutant_contain_gate_open", "unnamed-devices", ""),
    ("absd_mutant_sibling_hold_dte", "ahci-sibling", ""),
    ("absd_mutant_ahci_write_uncontained", "write-real-model-uncontained", ""),
    # Overflow is noted at the observation and judged again at the poll: disable both.
    ("absd_mutant_contain_overflow_unnoted absd_mutant_operator_overflow_ignored", "inject-overflow", ""),
    ("absd_mutant_contain_extra_page", "ahci-check", ""),
    # The EP0 data page left out of the xHCI grant: enumeration faults and the target is revoked.
    ("absd_mutant_xhci_grant_missing_structure", "xhci-keyboard", ""),
    # The I/O completion queue left out of the NVMe grant: the first read's completion faults and the
    # target is revoked, so no read is reported (lane nvme-contain-20261203; written, not run).
    ("absd_mutant_nvme_grant_missing_structure", "nvme-automatic", ""),
]


def control_dir(root, cfgs):
    return root / (cfgs.replace(" ", "+") or "plain")


def build_control(out, case, cfgs):
    out.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "RUSTFLAGS": " ".join(f"--cfg {m}" for m in cfgs.split())}
    subprocess.run(["make", "--no-print-directory", "amdvi-operator-build"], check=True,
                   stdout=subprocess.DEVNULL, env=env)
    subprocess.run(["make", "--no-print-directory", "amdvi-operator-iso",
                    f"OPERATOR_LINE={case[1]}", f"OPERATOR_ISO={out}/{case[0]}.iso"],
                   check=True, env=env)


def write_fixture(path):
    with path.open("wb") as image:
        for lba in range(2048):
            image.write((hashlib.sha256(b"absd116-lba-%d" % lba).digest() * 16)[:512])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=pathlib.Path)
    parser.add_argument("--run", type=pathlib.Path)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--only")
    parser.add_argument("--build-controls", type=pathlib.Path)
    parser.add_argument("--run-controls", type=pathlib.Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    cases = [c for c in CASES if not args.only or c[0] == args.only]
    by_name = {c[0]: c for c in CASES}
    if args.build_controls:
        for mutant, name, base in CONTROLS:
            build_control(control_dir(args.build_controls / "base", base), by_name[name], base)
            build_control(args.build_controls / mutant.split()[0], by_name[name], f"{base} {mutant}".strip())
    if args.run_controls:
        bad = 0
        for mutant, name, base in CONTROLS:
            # The base first: a kill counts only where the case passes without the mutant.
            out = control_dir(args.run_controls / "base", base)
            fixture = out / "fixture.img"
            write_fixture(fixture)
            failures = run_case(by_name[name], out, args.qemu, fixture)
            if failures:
                print(f"VACUOUS {mutant} by {name}: base {base or 'plain'} fails: {failures[:1]}")
                bad += 1
                continue
            out = args.run_controls / mutant.split()[0]
            fixture = out / "fixture.img"
            write_fixture(fixture)
            failures = run_case(by_name[name], out, args.qemu, fixture)
            print(f"{'KILLED' if failures else 'SURVIVED'} {mutant} by {name}: {failures[:1]}")
            bad += not failures
        sys.exit(1 if bad else 0)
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
        if "version 10.2" not in version:
            sys.exit(f"needs QEMU 10.2: {version.splitlines()[:1]}")
        fixture = args.run / "fixture.img"
        write_fixture(fixture)
        failed = 0
        for case in cases:
            failures = run_case(case, args.run, args.qemu, fixture)
            print(f"{'FAIL' if failures else 'PASS'} {case[0]}")
            for failure in failures:
                print(f"  {failure}")
            failed += bool(failures)
        print(f"{len(cases) - failed}/{len(cases)} passed")
        sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
