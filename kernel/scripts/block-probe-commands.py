#!/usr/bin/env python3
"""Checks what the emulated disk was asked to do during block-probe's long-read section.

The probe brackets that section with two five-sector reads no other step makes.
Between them the device must have been issued exactly this, per span of 9, 23
and 128 sectors of the probe's patterned region: where the backend takes long
reads (`taken`), ONE 128-sector read of another patterned region and then
ONE read command of the whole span, and after the spans ONE 128-sector read
ending at the device's last sector; where it refuses them (`refused`), nothing
at all. The read past the longest read and the straddling read add no command
in either case. The probe separates these calls with ticks, each a
single-sector read of an address the section uses once, and the expected
sequence includes every tick: the records between two ticks are one call's.

Two kinds of QEMU trace event are required, from the same boot as the probe's
transcript (`make block-probe-test BLOCK_TRACE=1` produces and checks them):

  issue     commands the guest issued to the device, with their opcode:
            `ide_bus_exec_cmd` (ATA and AHCI disks through the IDE command
            dispatcher) or `pci_nvme_io_cmd` (the NVMe I/O dispatcher). QEMU
            logs these where it starts executing a command, so a command
            that never reaches a data callback is still seen.
  transfer  the data a read moved: `ide_dma_cb` or `pci_nvme_read`.
  other     paths that bypass those dispatchers or move data another way,
            which must not occur in the section at all: AHCI NCQ
            (`process_ncq_command`, `execute_ncq_command_*`), NVMe admin
            commands (`pci_nvme_admin_cmd`), PIO sectors
            (`ide_sector_read`/`ide_sector_write`) and `pci_nvme_write`.

In the section, and for each bracket read itself, every issue must be a DMA
read opcode on the bracket's own device followed by exactly its expected
transfer; any other opcode (write, PIO read, flush, identify), any issue on
another device, any transfer without an issue, any `other` record, and any
extra, missing, split or reordered command fails.

What this establishes is the order and shape of the records named above, in
QEMU's own account of the commands its device model executed. It is not a
bus trace, and a path that emits none of these records is not seen. The
attribution of a record to a call assumes each bracket and tick read was
issued by its own call.

Usage: block-probe-commands.py TRACE taken|refused DEVICE_SECTORS
"""
import re
import sys

BRACKET_BEFORE, BRACKET_AFTER, BRACKET_SECTORS = 11, 13, 5
MULTI, LONG, TICK_BASE, LONG_REGION, LONG_OTHER, LONG_THIRD, PARTIAL_BASE = 8, 128, 20, 1024, 1152, 1312, 96
IDE_ISSUE = re.compile(r"ide_bus_exec_cmd IDE exec cmd: bus \S+ state (\S+?);? cmd (0x[0-9a-fA-F]+)\s*$")
IDE_DMA = re.compile(r"ide_dma_cb IDEState (\S+?); sector_num=(-?\d+) n=(-?\d+) cmd=(.+?)\s*$")
IDE_PIO = re.compile(r"ide_sector_(read|write) ")
NVME_ISSUE = re.compile(r"pci_nvme_io_cmd cid \d+ nsid (0x[0-9a-f]+) sqid \d+ opc (0x[0-9a-f]+) ")
NVME_READ = re.compile(r"pci_nvme_read cid \d+ nsid (\d+) nlb (\d+) count \d+ lba (0x[0-9a-f]+)\s*$")
NVME_WRITE = re.compile(r"pci_nvme_write ")
OTHER = re.compile(r"(process_ncq_command|execute_ncq_command_\w+|pci_nvme_admin_cmd) ")
# READ DMA, READ DMA EXT; NVMe READ.
READ_OPCODES = {"ide": {0xC8, 0x25}, "nvme": {0x02}}


def events(text):
    """('issue', family, device, opcode) | ('read', family, device, lba, n) | ('other', what)."""
    found = []
    for line in text.splitlines():
        if match := IDE_ISSUE.search(line):
            found.append(("issue", "ide", match[1], int(match[2], 16)))
        elif match := IDE_DMA.search(line):
            if int(match[3]) == 0:
                continue  # a completion callback: no data, and its command was an issue event
            if match[4] == "DMA READ":
                found.append(("read", "ide", match[1], int(match[2]), int(match[3])))
            else:
                found.append(("other", line.strip()))
        elif IDE_PIO.search(line) or NVME_WRITE.search(line) or OTHER.search(line):
            found.append(("other", line.strip()))
        elif match := NVME_ISSUE.search(line):
            found.append(("issue", "nvme", int(match[1], 16), int(match[2], 16)))
        elif match := NVME_READ.search(line):
            found.append(("read", "nvme", int(match[1]), int(match[3], 16), int(match[2])))
    return found


def expected(outcome, sectors):
    """The section call by call. Each tick is a single-sector read of an
    address used once, so what lies between two ticks belongs to one call."""
    ticks = iter(range(TICK_BASE, TICK_BASE + 64))
    tick = lambda: (next(ticks), 1)
    taken = outcome == "taken"
    commands = [tick()]          # then: the read past the longest read, no command
    commands.append(tick())
    for count, offset, other in ((MULTI + 1, 3, LONG_OTHER), (3 * MULTI - 1, 40, LONG_THIRD), (LONG, 0, LONG_OTHER)):
        if taken:
            commands.append((other, LONG))                  # another region, whole: one command
        commands.append(tick())
        if taken:
            commands.append((LONG_REGION + offset, count))  # the long read: one command
        commands.append(tick())                  # refused: nothing between these ticks
    commands.append((PARTIAL_BASE, 1))           # a separating read of a patterned sector
    if taken:
        commands.append((sectors - LONG, LONG))  # the exact fit at the device's end: one command
    commands.append(tick())
    commands.append(tick())      # before it, when taken: the straddling read, no command
    return commands


def check(text, outcome, sectors):
    found = events(text)
    if not any(event[0] == "issue" for event in found):
        return "no command-issue events in the trace (ide_bus_exec_cmd or pci_nvme_io_cmd)"

    def bracket(lba):
        return [i for i, event in enumerate(found)
                if event[0] == "read" and event[3:] == (lba, BRACKET_SECTORS)]
    before, after = bracket(BRACKET_BEFORE), bracket(BRACKET_AFTER)
    if len(before) != 1 or len(after) != 1 or before[0] >= after[0]:
        return f"bracket reads: before at {before}, after at {after} of {len(found)} events"
    family, device = found[before[0]][1:3]
    if found[after[0]][1:3] != (family, device):
        return "the two bracket reads are on different devices"
    # Each bracket's own issue event comes just before its transfer and is
    # held to the same rule as the section's: a DMA read on this device.
    end = after[0] - 1
    for name, at in (("opening", before[0] - 1), ("closing", end)):
        if at < 0 or at <= before[0] and name == "closing":
            return f"the {name} bracket read has no issue event of its own"
        issue = found[at]
        if issue[0] != "issue" or issue[1:3] != (family, device) or issue[3] not in READ_OPCODES[family]:
            return f"the {name} bracket read was not issued as a DMA read on its device: {issue}"
    section = found[before[0] + 1:end]
    want = expected(outcome, sectors)
    position = 0
    for index, need in enumerate(want):
        pair = section[position:position + 2]
        if len(pair) < 2:
            return f"command {index}: trace section ends; expected read {need}"
        issue, transfer = pair
        if issue[0] != "issue" or issue[1:3] != (family, device):
            return f"command {index}: expected an issue on the probed device, saw {issue}"
        if issue[3] not in READ_OPCODES[family]:
            return f"command {index}: opcode {issue[3]:#x} is not a DMA read"
        if transfer[0] != "read" or transfer[1:3] != (family, device) or transfer[3:] != need:
            return f"command {index}: expected read {need}, device did {transfer}"
        position += 2
    if position != len(section):
        return f"after the {len(want)} expected commands the device saw {section[position]}"
    return None


def self_test():
    def ide(commands, state="0x55", opcode=0xC8):
        out = []
        for lba, n in commands:
            out.append(f"7@1.2:ide_bus_exec_cmd IDE exec cmd: bus 0x1; state {state}; cmd {opcode:#04x}")
            out.append(f"7@1.2:ide_dma_cb IDEState {state}; sector_num={lba} n={n} cmd=DMA READ")
            out.append(f"7@1.2:ide_dma_cb IDEState {state}; sector_num={lba + n} n=0 cmd=DMA READ")
        return out
    def nvme(commands, nsid=1):
        out = []
        for lba, n in commands:
            out.append(f"pci_nvme_io_cmd cid 3 nsid {nsid:#x} sqid 1 opc 0x2 opname 'NVME_NVM_CMD_READ'")
            out.append(f"pci_nvme_read cid 3 nsid {nsid} nlb {n} count {n * 512} lba {lba:#x}")
        return out
    head, open_, close, tail = [(0, 8)], [(11, 5)], [(13, 5)], [(0, 1)]
    join = lambda *parts: "\n".join(line for part in parts for line in part) + "\n"
    for make in (ide, nvme):
        for outcome in ("taken", "refused"):
            good = expected(outcome, 4096)
            whole = lambda body: join(make(head), make(open_), body, make(close), make(tail))
            assert check(whole(make(good)), outcome, 4096) is None, (make.__name__, outcome)
            other = "refused" if outcome == "taken" else "taken"
            assert check(whole(make(good)), other, 4096), "the other outcome"
            assert check(whole(make(good + [(61, 9)])), outcome, 4096), "an extra read"
            assert check(whole(make(good[:-1])), outcome, 4096), "a missing read"
            assert check(join(make(head), make(good), make(tail)), outcome, 4096), "no bracket"
            assert check(whole(make(good)) + join(make(open_)), outcome, 4096), "repeated bracket"
            assert check(whole(make(good)[:-1] if make is nvme else make(good)[:-2]), outcome, 4096), \
                "an issue that never reached a transfer"
            assert check(whole(make(good)[1:]), outcome, 4096), "a transfer without an issue"
            stripped = "\n".join(line for line in whole(make(good)).splitlines()
                                 if "exec_cmd" not in line and "io_cmd" not in line)
            assert check(stripped, outcome, 4096), "a trace without issue events"
    refused = expected("refused", 4096)
    wrap = lambda body: join(ide(head), ide(open_), body, ide(close), ide(tail))
    extra = {
        "a write issued by a refused read": ["ide_bus_exec_cmd IDE exec cmd: bus 0x1; state 0x55; cmd 0xca",
                                             "ide_dma_cb IDEState 0x55; sector_num=200 n=8 cmd=DMA WRITE"],
        "a write opcode alone": ["ide_bus_exec_cmd IDE exec cmd: bus 0x1; state 0x55; cmd 0xca"],
        "a PIO read": ["ide_bus_exec_cmd IDE exec cmd: bus 0x1; state 0x55; cmd 0x20",
                       "ide_sector_read IDEState 0x55; sector_num=61 nsectors=9"],
        "a flush": ["ide_bus_exec_cmd IDE exec cmd: bus 0x1; state 0x55; cmd 0xe7"],
        "a read on another device": ide([(61, 9)], state="0x66"),
    }
    for name, lines in extra.items():
        assert check(wrap(ide(refused) + lines), "refused", 4096), name
        assert check(wrap(lines + ide(refused)), "refused", 4096), name
    nwrap = lambda body: join(nvme(head), nvme(open_), body, nvme(close), nvme(tail))
    nvme_write = ["pci_nvme_io_cmd cid 4 nsid 0x1 sqid 1 opc 0x1 opname 'NVME_NVM_CMD_WRITE'",
                  "pci_nvme_write cid 4 opname 'NVME_NVM_CMD_WRITE' nsid 1 nlb 8 count 4096 lba 0xc8"]
    assert check(nwrap(nvme(refused) + nvme_write), "refused", 4096), "an NVMe write issued by a refused read"
    assert check(nwrap(nvme(refused) + nvme_write[:1]), "refused", 4096), "an NVMe write opcode alone"
    assert check(nwrap(nvme(refused) + nvme([(61, 9)], nsid=2)), "refused", 4096), "another namespace"
    admin = ["pci_nvme_admin_cmd cid 9 sqid 0 opc 0x6 opname 'NVME_ADM_CMD_IDENTIFY'"]
    assert check(nwrap(nvme(refused[:1]) + admin + nvme(refused[1:])), "refused", 4096), "an NVMe admin command"
    ncq = ["process_ncq_command ahci(0x1234)[0][tag:0]: NCQ op 0x60 on sectors [61,69]",
           "execute_ncq_command_read ahci(0x1234)[0][tag:0]: NCQ reading 9 sectors from LBA 61",
           "ncq_finish ahci(0x1234)[0][tag:0]: NCQ transfer finished"]
    for lines in (ncq, ncq[:1], ncq[1:2]):
        assert check(wrap(ide(refused[:1]) + lines + ide(refused[1:])), "refused", 4096), "an AHCI NCQ read"
    # A bracket whose own issue is a write, or on another device, is not a bracket.
    for bad in ("ide_bus_exec_cmd IDE exec cmd: bus 0x1; state 0x66; cmd 0xca",
                "ide_bus_exec_cmd IDE exec cmd: bus 0x1; state 0x55; cmd 0xca"):
        closing = ide(close)
        closing[0] = bad
        assert check(join(ide(head), ide(open_), ide(refused), closing, ide(tail)), "refused", 4096), bad
        opening = ide(open_)
        opening[0] = bad
        assert check(join(ide(head), opening, ide(refused), ide(close), ide(tail)), "refused", 4096), bad
    # A priming read that issued nothing while the refused long read after
    # it issued the same eight-sector read: the tick between them tells.
    taken = expected("taken", 4096)
    # A command issued one call late: the tick between the calls tells.
    moved = list(taken)
    at = moved.index((LONG_OTHER, LONG), 3)
    moved[at], moved[at + 1] = moved[at + 1], moved[at]
    assert moved != taken and sorted(moved) == sorted(taken)
    assert check(wrap(ide(moved)), "taken", 4096), "a command credited to the neighbouring call"
    assert check(nwrap(nvme(moved)), "taken", 4096), "a command credited to the neighbouring call"
    split = [c for command in taken for c in ([(1024, 64), (1088, 64)] if command == (1024, 128) else [command])]
    assert check(wrap(ide(split)), "taken", 4096), "a long read split in two commands"
    one_issue_two_transfers = ide(taken)
    at = next(i for i, line in enumerate(one_issue_two_transfers) if "sector_num=1024 n=128" in line)
    one_issue_two_transfers[at:at + 1] = ["ide_dma_cb IDEState 0x55; sector_num=1024 n=64 cmd=DMA READ",
                                          "ide_dma_cb IDEState 0x55; sector_num=1088 n=64 cmd=DMA READ"]
    assert check(wrap(one_issue_two_transfers), "taken", 4096), "one issue moved in two transfers"
    assert check(wrap(ide(taken, opcode=0x25)), "taken", 4096) is None, "READ DMA EXT is a DMA read"
    print("block-probe-commands: self-test passed")


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) != 4 or sys.argv[2] not in ("taken", "refused"):
        sys.exit(__doc__)
    path, outcome, sectors = sys.argv[1], sys.argv[2], int(sys.argv[3])
    with open(path, errors="replace") as handle:
        problem = check(handle.read(), outcome, sectors)
    if problem:
        sys.exit(f"block-probe-commands: {path}: {problem}")
    count = len(expected(outcome, sectors))
    print(f"block-probe-commands: long reads {outcome}: the device was issued exactly {count} commands "
          f"in the section, all DMA reads of the expected spans ({path})")


main()
