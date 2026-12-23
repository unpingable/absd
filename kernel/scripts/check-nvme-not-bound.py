#!/usr/bin/env python3
"""Judge a boot where the C7 bind planner refuses NVMe: no dev-vm and no
selection (docs/GENERIC-X86.md, owner ruling 2026-12-04; src/block.rs).

The evidence must name one controller and come in the producer's order:
  DMA BIND REFUSED driver=nvme pci=B reason=not-selected      (planning)
  DMA QUIESCE stopping pci=B seq=nvme-disable (...)
  [RECORD DMA QUIESCE pci=B class=010802 cleared ... read-back] (--record)
  DMA BIND REFUSED driver=nvme pci=B reason=not-selected      (block probe)
  DMA BIND HINT append dma-experimental dma-uncontained=nvme@B
  NVME NOT BOUND: ...                                          (explanation)
with the last three adjacent, and nothing showing the NVMe in use.

The chain's function must equal an identity the chain did not produce:
  --record    the kernel's inherited bus-master list, printed from the PCI
              scan before any bind decision, must be complete and name
              exactly one NVMe-class function (class 0x010802);
  --machine M QEMU's own machine description (`info qtree`, written by
              laptop-boot.py --describe) must hold exactly one nvme device,
              and its PCI address is the identity.
One of the two is required.

  check-nvme-not-bound.py [--record] [--machine FILE] LOG
  check-nvme-not-bound.py --self-test
"""
import re
import sys

BDF = r"[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]"
REFUSED = re.compile(rf"DMA BIND REFUSED driver=nvme pci=({BDF}) reason=(\S+)")
EXPLAIN = ("NVME NOT BOUND: bind plan refused it; DMA BIND REFUSED says why, "
           "DMA BIND HINT gives the boot words that grant it")
INHERITED = re.compile(rf"DMA INHERITED bdf=({BDF}) vendor:device=[0-9a-f]{{4}}:[0-9a-f]{{4}} bme=1 "
                       r"class=(0x[0-9a-f]{6}) command=0x[0-9a-f]{4} containment=uncontained")
QTREE_PCI = re.compile(rf" *class Class ([0-9a-f]{{4}}), addr ({BDF}), pci id [0-9a-f]{{4}}:[0-9a-f]{{4}} .*")
FORBIDDEN = re.compile(r"^(NVME (?!NOT BOUND: )|BLOCK BACKEND |EFI NVME )")


def inherited_nvme(lines):
    """The one NVMe-class function in the complete inherited list, or a reason."""
    rows = [m for line in lines if (m := INHERITED.fullmatch(line))]
    if any(line.startswith("DMA INHERITED bdf=") for line in lines) and len(rows) != sum(
            1 for line in lines if line.startswith("DMA INHERITED bdf=")):
        return None, "malformed inherited bus-master row"
    totals = [line for line in lines if line.startswith("DMA INHERITED total=")]
    if totals != [f"DMA INHERITED total={len(rows)}"]:
        return None, "the inherited bus-master list is missing, truncated or miscounted"
    nvme = [m.group(1) for m in rows if m.group(2) == "0x010802"]
    if len(nvme) != 1:
        return None, f"{len(nvme)} inherited NVMe-class functions, not 1"
    return nvme[0], None


def machine_nvme(text):
    """The PCI address of the one nvme device in QEMU's info qtree, or a reason."""
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == 'dev: nvme, id ""' or line.strip().startswith("dev: nvme,")]
    if len(starts) != 1:
        return None, f"{len(starts)} nvme devices in the machine description, not 1"
    indent = len(lines[starts[0]]) - len(lines[starts[0]].lstrip())
    found = []
    for line in lines[starts[0] + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        if (m := QTREE_PCI.fullmatch(line)):
            found.append(m)
    if len(found) != 1 or found[0].group(1) != "0108":
        return None, "the machine's nvme device has no single storage-class PCI address"
    return found[0].group(2), None


def judge(lines, record, identity=None):
    """Return None when the boot shows the refusal, else the reason it does not.
    identity: the NVMe function named by a record the chain did not produce."""
    refusals = [(i, m) for i, line in enumerate(lines) if (m := REFUSED.fullmatch(line))]
    if any(line.startswith("DMA BIND REFUSED driver=nvme") for i, line in enumerate(lines)
           if i not in {j for j, _ in refusals}):
            return "malformed NVMe refusal line"
    if len(refusals) != 2:
        return f"{len(refusals)} NVMe refusals, not 2"
    (first, a), (second, b) = refusals
    if a.group(2) != "not-selected" or b.group(2) != "not-selected":
        return "an NVMe refusal is not reason=not-selected"
    bdf = a.group(1)
    if b.group(1) != bdf:
        return "the two NVMe refusals name different functions"
    if record:
        inherited, reason = inherited_nvme(lines)
        if reason:
            return reason
        if identity is not None and identity != inherited:
            return "the machine description and the inherited list name different NVMe functions"
        identity = inherited
    if identity is None:
        return "no independent NVMe identity (--record or --machine)"
    if bdf != identity:
        return f"the refusal chain names {bdf}, the NVMe is {identity}"
    stop = f"DMA QUIESCE stopping pci={bdf} seq=nvme-disable"
    stops = [line for line in lines if line.startswith(f"DMA QUIESCE stopping pci={bdf} ")]
    if stops != [stop] or not first < lines.index(stop) < second:
        return "the NVMe quiesce is not once between the two refusals"
    if record:
        rec = f"RECORD DMA QUIESCE pci={bdf} class=010802 cleared seq=nvme-disable idle=confirmed bus_master=0 read-back"
        at = [i for i, line in enumerate(lines) if line == rec]
        if len(at) != 1 or not lines.index(stop) < at[0] < second:
            return "the NVMe quiesce record is not once between the stop and the second refusal"
    hint = f"DMA BIND HINT append dma-experimental dma-uncontained=nvme@{bdf}"
    if second + 2 >= len(lines) or lines[second + 1] != hint or lines[second + 2] != EXPLAIN:
        return "the second refusal is not followed by its hint and the explanation"
    if sum(1 for line in lines if "nvme@" in line and line.startswith("DMA BIND HINT")) != 1:
        return "another NVMe hint"
    if lines.count(EXPLAIN) != 1:
        return "the explanation is not printed once"
    for line in lines:
        if FORBIDDEN.search(line):
            return f"NVMe in use: {line!r}"
    return None


GOOD = [
    "ABSD KERNEL BOOT",
    "DMA INHERITED bdf=00:02.0 vendor:device=1234:1111 bme=1 class=0x030000 command=0x0007 containment=uncontained",
    "DMA INHERITED bdf=00:04.0 vendor:device=1b36:0010 bme=1 class=0x010802 command=0x0107 containment=uncontained",
    "DMA INHERITED total=2",
    "DMA BIND REFUSED driver=nvme pci=00:04.0 reason=not-selected",
    "DMA QUIESCE stopping pci=00:04.0 seq=nvme-disable",
    "RECORD DMA QUIESCE pci=00:04.0 class=010802 cleared seq=nvme-disable idle=confirmed bus_master=0 read-back",
    "DMA BIND REFUSED driver=ahci pci=00:1f.2 reason=not-selected",
    "BLOCK WRITES DISABLED: read-only build",
    "DMA BIND REFUSED driver=nvme pci=00:04.0 reason=not-selected",
    "DMA BIND HINT append dma-experimental dma-uncontained=nvme@00:04.0",
    EXPLAIN,
    "block: no device",
    "ABSD BOOT OK",
]


MACHINE = """bus: main-system-bus
  dev: q35-pcihost, id ""
    bus: pcie.0
      dev: nvme, id ""
        drive = "nvm0"
        addr = 04.0
        class Class 0108, addr 00:04.0, pci id 1b36:0010 (sub 1af4:1100)
        bus: nvme-bus.0
      dev: qemu-xhci, id "xhci"
        addr = 05.0
        class USB controller, addr 00:05.0, pci id 1b36:000d (sub 1af4:1100)
"""


def self_test():
    def at(prefix):
        return next(i for i, line in enumerate(GOOD) if line.startswith(prefix))
    first, stop, rec = at("DMA BIND REFUSED driver=nvme"), at("DMA QUIESCE"), at("RECORD")
    second = max(i for i, line in enumerate(GOOD) if line.startswith("DMA BIND REFUSED driver=nvme"))
    hint, explain, nvme_row = at("DMA BIND HINT"), GOOD.index(EXPLAIN), at("DMA INHERITED bdf=00:04.0")
    after = explain + 1

    def edit(fn, lines=GOOD):
        lines = list(lines)
        fn(lines)
        return lines
    unrecorded = [l for l in GOOD if not l.startswith(("RECORD", "DMA INHERITED"))]
    elsewhere = [l if "INHERITED" in l else l.replace("00:04.0", "00:05.0") for l in GOOD]
    assert judge(GOOD, True) is None
    assert judge(GOOD, True, machine_nvme(MACHINE)[0]) is None
    assert judge(unrecorded, False, machine_nvme(MACHINE)[0]) is None
    bad = {
        "old stop": edit(lambda l: l.__setitem__(stop, GOOD[stop] + " (dma-quiesce=off skips)")),
        "no hint": edit(lambda l: l.pop(hint)),
        "hint other function": edit(lambda l: l.__setitem__(hint, GOOD[hint].replace("00:04.0", "00:05.0"))),
        "hint after explanation": edit(lambda l: (l.__setitem__(hint, EXPLAIN), l.__setitem__(explain, GOOD[hint]))),
        "explanation before refusals": edit(lambda l: (l.remove(EXPLAIN), l.insert(1, EXPLAIN))),
        "second refusal other function": edit(lambda l: l.__setitem__(second, GOOD[second].replace("00:04.0", "00:05.0"))),
        "first refusal missing": edit(lambda l: l.pop(first)),
        "contradictory refusal": edit(lambda l: l.insert(second - 1, "DMA BIND REFUSED driver=nvme pci=00:04.0 reason=not-containable")),
        "malformed refusal": edit(lambda l: l.insert(second - 1, "DMA BIND REFUSED driver=nvme pci=00:04.0")),
        "other reason": edit(lambda l: l.__setitem__(second, GOOD[second].replace("not-selected", "not-containable"))),
        "no quiesce": edit(lambda l: l.pop(stop)),
        "quiesce after second refusal": edit(lambda l: l.insert(second, l.pop(stop))),
        "no record": edit(lambda l: l.pop(rec)),
        "extra hint": edit(lambda l: l.insert(second - 1, "DMA BIND HINT append dma-experimental dma-uncontained=nvme@00:05.0")),
        "explanation twice": edit(lambda l: l.append(EXPLAIN)),
        "controller": edit(lambda l: l.insert(after, "NVME CONTROLLER pci=00:04.0 vendor=1b36 device=0010")),
        "namespace": edit(lambda l: l.insert(after, "NVME NAMESPACE nsid=1 lba_bytes=512 sectors=4096 access=read-only")),
        "read": edit(lambda l: l.insert(after, "NVME READ OK lba=0")),
        "backend": edit(lambda l: l.insert(after, "BLOCK BACKEND nvme access=read-write")),
        "efi nvme": edit(lambda l: l.insert(after, "EFI NVME BOOT OK")),
        # The chain must name the function an independent record names (Codex r2 finding 1).
        "coherent chain for another function": elsewhere,
        "inherited list missing": [l for l in GOOD if not l.startswith("DMA INHERITED")],
        "inherited list miscounted": edit(lambda l: l.pop(nvme_row - 1)),
        "inherited list truncated": edit(lambda l: l.__setitem__(nvme_row + 1, "DMA INHERITED total=2 list=truncated")),
        "no inherited NVMe": edit(lambda l: l.__setitem__(nvme_row, GOOD[nvme_row].replace("0x010802", "0x010601"))),
        "two inherited NVMe": edit(lambda l: (l.insert(nvme_row + 1, GOOD[nvme_row].replace("00:04.0", "00:05.0")),
                                              l.__setitem__(nvme_row + 2, "DMA INHERITED total=3"))),
        "malformed inherited row": edit(lambda l: l.__setitem__(nvme_row, GOOD[nvme_row].replace(" bme=1", ""))),
    }
    for name, lines in bad.items():
        assert judge(lines, True) is not None, name
    machine_bad = {
        "no identity": (unrecorded, None),
        "machine names another function": (unrecorded, machine_nvme(MACHINE.replace("00:04.0", "00:06.0"))[0]),
        "machine and inherited disagree": (GOOD, "00:06.0"),
        "chain elsewhere, machine here": ([l.replace("00:04.0", "00:05.0") for l in unrecorded], machine_nvme(MACHINE)[0]),
    }
    for name, (lines, identity) in machine_bad.items():
        assert judge(lines, name == "machine and inherited disagree", identity) is not None, name
    for name, text in {"two nvme devices": MACHINE + MACHINE.split("\n", 3)[3],
                       "no nvme device": MACHINE.replace("dev: nvme", "dev: ahci"),
                       "nvme without storage class": MACHINE.replace("Class 0108", "Class 0106")}.items():
        assert machine_nvme(text)[0] is None, name
    print(f"NVME NOT BOUND JUDGE SELF-TEST OK controls={len(bad) + len(machine_bad) + 3 + 3}")


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    usage = "usage: check-nvme-not-bound.py [--record] [--machine FILE] LOG | --self-test"
    record = argv[:1] == ["--record"]
    paths = argv[1:] if record else list(argv)
    identity = None
    if paths[:1] == ["--machine"]:
        if len(paths) < 2:
            raise SystemExit(usage)
        identity, reason = machine_nvme(open(paths[1], encoding="utf-8", errors="replace").read())
        if reason:
            raise SystemExit(f"nvme not bound: {paths[1]}: {reason}")
        paths = paths[2:]
    if len(paths) != 1:
        raise SystemExit(usage)
    lines = open(paths[0], encoding="utf-8", errors="replace").read().splitlines()
    reason = judge(lines, record, identity)
    if reason:
        raise SystemExit(f"nvme not bound: {paths[0]}: {reason}")


if __name__ == "__main__":
    main(sys.argv[1:])
