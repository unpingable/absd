#!/usr/bin/env python3
"""Judge the default boot's xHCI controller: quiesced unbound, never probed
(src/xhci.rs quiesce_unbound; lane xhci-contain).

One function B, named by its single DMA INHERITED line (class 0x0c0330), and
these lines contiguous in the producer's order:
  DMA QUIESCE stopping pci=B seq=xhci-handoff-halt
  XHCI FOUND usbcmd=H8 usbsts=H8 pci_command=H4          (opening diagnostics)
  XHCI SCRATCHPADS required=N spr=N hcsparams2=H8 device_hcsparams2=H8 source=device
  XHCI EXTCAP offset=H4 id=N header=H8 source=device     (zero or more)
  XHCI UNBOUND bdf=B outcome=quiesced bus_master=cleared pci_command=H4 isolation=kept
  RECORD DMA QUIESCE pci=B class=0c0330 cleared seq=xhci-handoff-halt idle=confirmed bus_master=0 read-back
The UNBOUND command word must have bus mastering (bit 2) clear. No other XHCI
line and no USB line.

  check-xhci-unbound.py LOG | --self-test
"""
import re
import sys

BDF = r"[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]"
INHERITED = re.compile(rf"DMA INHERITED bdf=({BDF}) .* class=0x0c0330 .*")
FOUND = re.compile(r"XHCI FOUND usbcmd=[0-9a-f]{8} usbsts=[0-9a-f]{8} pci_command=[0-9a-f]{4}")
SCRATCH = re.compile(r"XHCI SCRATCHPADS required=[0-9]+ spr=[0-9]+ hcsparams2=[0-9a-f]{8} device_hcsparams2=[0-9a-f]{8} source=device")
EXTCAP = re.compile(r"XHCI EXTCAP offset=[0-9a-f]{4} id=[0-9]+ header=[0-9a-f]{8} source=device")
UNBOUND = re.compile(rf"XHCI UNBOUND bdf=({BDF}) outcome=quiesced bus_master=cleared pci_command=([0-9a-f]{{4}}) isolation=kept")


def judge(lines):
    inherited = [m.group(1) for line in lines if (m := INHERITED.fullmatch(line))]
    if len(inherited) != 1:
        return f"{len(inherited)} inherited xHCI functions, not 1"
    bdf = inherited[0]
    stop = f"DMA QUIESCE stopping pci={bdf} seq=xhci-handoff-halt"
    stops = [line for line in lines if line.startswith(f"DMA QUIESCE stopping pci={bdf} ")]
    if stops != [stop]:
        return "the xHCI quiesce stop is not printed once for the inherited function"
    i = lines.index(stop) + 1
    if i >= len(lines) or not FOUND.fullmatch(lines[i]):
        return "XHCI FOUND does not follow the stop"
    i += 1
    if i >= len(lines) or not SCRATCH.fullmatch(lines[i]):
        return "XHCI SCRATCHPADS does not follow FOUND"
    i += 1
    while i < len(lines) and EXTCAP.fullmatch(lines[i]):
        i += 1
    m = UNBOUND.fullmatch(lines[i]) if i < len(lines) else None
    if not m:
        return "XHCI UNBOUND does not follow the opening diagnostics"
    if m.group(1) != bdf:
        return "XHCI UNBOUND names another function"
    if int(m.group(2), 16) & 0x4:
        return "bus_master=cleared but the command word has bus mastering set"
    record = f"RECORD DMA QUIESCE pci={bdf} class=0c0330 cleared seq=xhci-handoff-halt idle=confirmed bus_master=0 read-back"
    if i + 1 >= len(lines) or lines[i + 1] != record or lines.count(record) != 1:
        return "the cleared quiesce record does not follow UNBOUND once"
    xhci = [line for line in lines if line.startswith("XHCI")]
    if len(xhci) != i - lines.index(stop):
        return "another XHCI line"
    if any(line.startswith("USB ") for line in lines):
        return "a USB line: the controller was probed"
    return None


GOOD = [
    "ABSD KERNEL BOOT",
    "DMA INHERITED bdf=00:04.0 vendor:device=1b36:000d bme=1 class=0x0c0330 command=0x0107 containment=uncontained",
    "RECORD DMA QUIESCE pci=00:04.0 class=0c0330 left reason=driver-binds",
    "DMA QUIESCE stopping pci=00:04.0 seq=xhci-handoff-halt",
    "XHCI FOUND usbcmd=00000001 usbsts=00000008 pci_command=0107",
    "XHCI SCRATCHPADS required=0 spr=0 hcsparams2=0000000f device_hcsparams2=0000000f source=device",
    "XHCI EXTCAP offset=0020 id=2 header=02000402 source=device",
    "XHCI EXTCAP offset=0030 id=2 header=03000002 source=device",
    "XHCI UNBOUND bdf=00:04.0 outcome=quiesced bus_master=cleared pci_command=0103 isolation=kept",
    "RECORD DMA QUIESCE pci=00:04.0 class=0c0330 cleared seq=xhci-handoff-halt idle=confirmed bus_master=0 read-back",
    "ABSD BOOT OK",
]


def self_test():
    def edit(fn):
        lines = list(GOOD)
        fn(lines)
        return lines
    assert judge(GOOD) is None
    assert judge(edit(lambda l: (l.pop(7), l.pop(6)))) is None
    bad = {
        "old stop": edit(lambda l: l.__setitem__(3, GOOD[3] + " (dma-quiesce=off skips)")),
        "fused line (pre-fix)": edit(lambda l: (l.pop(8), l.__setitem__(4, "XHCI UNBOUND bdf=00:04.0 XHCI FOUND usbcmd=00000001 usbsts=00000008 pci_command=0107"))),
        "false clear 0107": edit(lambda l: l.__setitem__(8, GOOD[8].replace("0103", "0107"))),
        "found garbage": edit(lambda l: l.__setitem__(4, "XHCI FOUND garbage")),
        "scratchpads garbage": edit(lambda l: l.__setitem__(5, "XHCI SCRATCHPADS ?")),
        "extcap garbage": edit(lambda l: l.__setitem__(6, "XHCI EXTCAP x")),
        "quiesce before open": edit(lambda l: l.insert(4, l.pop(8))),
        "unbound other function": edit(lambda l: l.__setitem__(8, GOOD[8].replace("00:04.0", "00:05.0"))),
        "record other function": edit(lambda l: l.__setitem__(9, GOOD[9].replace("00:04.0", "00:05.0"))),
        "record missing": edit(lambda l: l.pop(9)),
        "record not adjacent": edit(lambda l: l.insert(9, "TIMER OK ticks=5")),
        "stop other function": edit(lambda l: l.__setitem__(3, GOOD[3].replace("00:04.0", "00:05.0"))),
        "no inherited": edit(lambda l: l.pop(1)),
        "two inherited": edit(lambda l: l.insert(2, GOOD[1].replace("00:04.0", "00:05.0"))),
        "second unbound": edit(lambda l: l.insert(10, GOOD[8])),
        "port line": edit(lambda l: l.insert(10, "XHCI PORT 1 connected")),
        "usb line": edit(lambda l: l.insert(10, "USB KEYBOARD READY")),
        "outcome not quiesced": edit(lambda l: l.__setitem__(8, GOOD[8].replace("outcome=quiesced", "outcome=unresolved"))),
    }
    for name, lines in bad.items():
        assert judge(lines) is not None, name
    print(f"XHCI UNBOUND JUDGE SELF-TEST OK controls={len(bad) + 2}")


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) != 1:
        raise SystemExit("usage: check-xhci-unbound.py LOG | --self-test")
    reason = judge(open(argv[0], encoding="utf-8", errors="replace").read().splitlines())
    if reason:
        raise SystemExit(f"xhci unbound: {argv[0]}: {reason}")


if __name__ == "__main__":
    main(sys.argv[1:])
