# PCI memory resource assignment

Firmware normally gives every memory BAR an address. When it does not (a
device firmware skipped, a card behind a port firmware configured only as
far as the bridge), the BAR reads zero and every ABSD driver used to refuse
the device. The kernel can now give such a BAR an address itself, inside a
known forwarding aperture, and refuses by name everywhere else.

Status: host-tested only. No boot has exercised it; see "Evidence".

Code: `src/pci_resources.rs` (planner and write sequencer, pure, host
tested), the last section of `src/pci.rs` (inventory, port access, console
lines), `pci::memory_bar_or_assign` (what a driver calls).

## What is proven, and how

The hard part is knowing which addresses are free and reach the device.
ABSD has no AML interpreter, so it cannot read the host bridge's `_CRS`
(the ranges the host bridge forwards to PCI) or the motherboard resources
(ranges the chipset decodes itself and shows in no BAR). It therefore uses
only a window firmware has already programmed:

**Rule `bridge-mem` / `bridge-pref`.** The function sits on the secondary
bus of exactly one PCI-PCI bridge whose memory decode is on. The address is
taken from that bridge's programmed non-prefetchable window (for a
non-prefetchable BAR) or prefetchable window (for a prefetchable BAR). Every
bridge above it, up to the root bus, must also decode memory and contain
the whole window in one of its own windows (a non-prefetchable window never
inside a prefetchable one). Firmware chose those windows, so the path
forwards them and nothing above the bridge decodes inside them.

Within the window the address is the lowest naturally aligned one that
overlaps none of:

- every other memory BAR and expansion ROM address of every function on
  every bus, each counted from its base to base plus the lowest set bit of
  the base. A BAR is a power of two aligned to its size, so it cannot be
  larger than that. This over-estimates and needs no write to a function
  the caller does not own;
- both windows of every bridge that is not an ancestor, and the memory
  windows of CardBus bridges;
- every row of the boot memory map, whatever its type;
- 0xFEC00000 to 4 GiB (IOAPIC, HPET, TPM, local APIC, firmware flash);
- the ECAM regions, in a boot that kept MCFG (`dma-contain`).

It is also at or above 1 GiB (what `mmio::map` accepts), below
2^(CPUID physical address bits), and below 4 GiB unless the BAR is 64-bit
and the window is a 64-bit prefetchable window. So an address above 4 GiB
is used only for a 64-bit prefetchable BAR inside a 64-bit window that
firmware itself programmed.

**What counts as unassigned.** A BAR whose address bits are zero. Also a
nonzero BAR behind a positively decoding PCI-PCI bridge with memory decode
on when neither of that bridge's windows contains the address: nothing can
reach it there. A nonzero BAR on a root bus, behind a subtractive-decode or
CardBus bridge, behind a bridge with decode off, or inside either window of
its bridge is assigned and is never moved.

## Opening a closed leaf

The `open-leaf` rule covers an unassigned non-prefetchable BAR on the
only endpoint behind a positive-decode leaf bridge. The bridge must
already forward memory, with the base of its non-prefetchable window
above the limit. The endpoint must have memory decode and bus mastering
off. The kernel checks the bus ranges to the root and reserves an aligned
range of at least 1 MiB inside the next bridge's existing non-prefetchable
window. The whole range must be free. Prefetchable windows remain occupied.

After BAR readback the BSP checks the inventory again, including the
staged endpoint and the unclaimed leaf. It writes and reads back only
the leaf's memory base and limit dword at 0x20. It never opens a window
at the expense of a sibling. A closed root port without a proven enclosing
aperture remains unsupported. An inherited master must first be stopped
by its driver. Neither case authorizes guessing a free interval.

The assignment guard also owns the opened window. Release restores the
endpoint with decode off, then closes the window if the bridge, endpoint
and route still match. A failed readback or changed route can leave a
window in place. Treat `RESTORE FAILED` as requiring inspection and reboot.
Configuration access is serialized on the BSP. Repeated observations
cannot distinguish identical replacements or prevent a physical change
during the writes. There is no live transfer of this guard.

## The write sequence

All reads first. Nothing is written unless: the BAR is unassigned, the
function still matches the inventory taken a moment before, bus mastering
is off, the calling driver holds the function's claim, and the window has
room for at least the smallest BAR. Then, on the one function:

1. command register: memory decode and bus mastering off, read back; if
   they will not clear, the command is written back and the BAR is never
   written;
2. BAR: all ones, read back (both dwords of a 64-bit BAR); the function's
   identity is read again;
3. the size is checked (see below) and the address planned;
4. BAR: the address, read back;
5. command register: the original value, read back.

Any failure from step 2 on writes the original BAR dwords and reads them
back; only if they match is the original command register written back and
read back. A BAR that does not restore is left with decode and bus
mastering off (`RESTORE FAILED`), never decoding the probe or the planned
address. On success the BAR and any newly opened leaf window stay assigned. Memory decode is as firmware left it; the driver turns it on as
it always did.

A driver receives a guard with the address. Dropping the guard undoes the
assignment (decode and bus mastering off, read back, original BAR, original
command); `keep()` makes it permanent. If the read shows decode or bus
mastering still on (a function that ignores the command write), the BAR is
not written at all: it keeps the assigned address, which still lies in the
proven window, rather than being moved under a live decoder, and the line
says `reason=decode-stuck left=assigned`. The same check precedes the BAR
write after a failure once the command register had been written back. e1000, NVMe and xHCI keep it at the end of a
successful probe, so any refusal before that restores the function. The
RTL8125 driver holds it in its device record, which lives as long as the
driver owns the device.

Sizes: a power of two with a contiguous mask, at least 16 bytes, at most
1 GiB (`MAX_SIZE`). No resizable-BAR capability is consulted.

### Sizing a firmware BAR

A driver that needs the size of a BAR firmware assigned
(`pci::memory_bar_size`, used by xHCI, AHCI, virtio and udev) goes through
`pci_resources::size_in_place`: memory decode off, read back, and if it will
not clear the command is written back and the BAR is never written; then the
all-ones probe of each dword and each dword put back and read back; only a
BAR that reads back as found gets the command back (then read back), and
one that does not is left with decode off (`bar-readback` with `RESTORE
FAILED`). Bus
mastering is left as found: it does not change what the BAR decodes, and an
xHCI controller firmware still drives before the BIOS handoff may be using
it. A BAR this boot assigned is never sized twice: `pci::memory_bar_sized`
returns the size the assignment measured, with no configuration access
(the xHCI probe uses it). A refusal prints

    PCI BAR SIZE REFUSED 00:14.0 bar=0 reason=decode-stuck (BAR and command as found)

and the driver sees `BarError::Sizing`.

## Console lines

    PCI RESOURCE ASSIGNED 02:00.0 bar=0 owner=nvme size=0x4000 at=0xfe400000 rule=bridge-mem bridge=00:1c.0 window=0xfe400000..0xfe600000 was=0x0
    PCI RESOURCE REFUSED 00:1f.6 bar=0 owner=e1000 reason=root-bus (BAR and command as found)
    PCI RESOURCE RELEASED 02:00.0 bar=0 restored=0x0 command=0x0000
    PCI RESOURCE RESTORE FAILED 02:00.0 bar=0 restored=0x0 command=0x0000 reason=bar-readback
    PCI RESOURCE RESTORE FAILED 02:00.0 bar=0 restored=0x0 command=0x0000 reason=decode-stuck left=assigned

`REFUSED ... (RESTORE FAILED)` and `RESTORE FAILED` mean a read-back after
the restore differed; nothing further is attempted and the driver refuses
the device.

The `survey` boot writes nothing, so it cannot size a BAR. For each function
a driver would claim whose needed BAR is unassigned it prints what an
ordinary boot would do, with the largest size that would fit instead of the
real size, and always a count line:

    PCI RESOURCE WOULD ASSIGN 02:00.0 bar=0 driver=nvme rule=bridge-mem bridge=00:1c.0 window=0xfe400000..0xfe600000 fits_up_to=0x100000 at=0xfe500000 (unsized)
    PCI RESOURCE WOULD REFUSE 00:14.0 bar=0 driver=xhci reason=root-bus
    PCI RESOURCES driver_bars=3 unassigned=2 (reads only; nothing sized or assigned)

## Policy: automatic, never silent

The allocator must establish a valid resource window and check that
the device is otherwise eligible for binding. It refuses assignment
if either condition fails. A BAR assignment conveys no DMA authority.

So there is no boot word. The facility runs only when a driver that has
claimed a function asks for a BAR and finds it unassigned; it always prints
the `ASSIGNED` line; and whenever a window cannot be proven the result is a
named `REFUSED` line and the function is as found. Eligibility that a
driver can only judge through the device's registers is judged after the
assignment, and a refusal there undoes it (the guard above). Existing open
bridge windows retain their firmware assignments.

Assignment grants nothing. A BAR address lets the CPU reach the device's
registers. It does not enable bus mastering, which is still set only by
`dma::arm` under the DMA policy, and the sequencer's writes go through the
guarded writer that cannot set Bus Master Enable.

## Not handled, and how each fails

| Case | Result |
|---|---|
| Function on a root bus (no parent bridge) | `root-bus`. Needs the host bridge `_CRS` and the motherboard resources, i.e. AML. A gap between firmware BARs is not proof: chipsets decode ranges that appear in no BAR and need not be in the memory map |
| I/O BAR | `BarError::NotMemory` from the helper, as before; `io-bar` from the planner |
| Expansion ROM BAR | never assigned (no index names it); counted as occupied when it holds an address |
| Window too small or full | `window-full`. Bridge windows are never grown or moved |
| Prefetchable BAR, bridge has no prefetchable window | `no-prefetchable-window`. The specification allows placing it in the non-prefetchable window; not done |
| Non-prefetchable BAR that fits only the prefetchable window | `window-full` or `no-memory-window` |
| 64-bit BAR whose window is above the CPU's address width | `window-full` |
| Size zero | `bar-unimplemented` |
| Size not a power of two | `size-not-power-of-two` |
| Size above 1 GiB, resizable BARs | `size-over-limit`; the resizable-BAR capability is not read |
| Type bits 01 (below 1 MiB) or 11 | `bar-type` |
| Parent is a CardBus bridge | `not-pci-pci-bridge` |
| Two bridges claim the bus | `bridge-ambiguous` |
| Parent or an ancestor has memory decode off, or an ancestor does not contain the window | `bridge-decode-off`, `ancestor-does-not-forward` |
| The bridge's two windows overlap | `bridge-windows-overlap` |
| A bridge's own BARs | `not-a-device-header` |
| Bus mastering on | `bus-master-on`: the device may be in use |
| Hotplug | nothing rescans. A function that appears or changes between the inventory and the write is `no-such-function` or `changed-since-inventory`; one that stops answering mid-sequence is `function-vanished`, `bar-readback` or `command-readback` after the restore writes |
| More than 256 functions, or an unknown header type anywhere | `inventory-incomplete` |
| No usable boot memory map | `no-memory-map` |
| SR-IOV | virtual function BARs are never assigned. They are also not visible through configuration mechanism #1, so they are **not** counted as occupied (a declared gap; they decode only when VF memory space is enabled, which ABSD never does) |
| AHCI, I219, virtio, udev | not converted; see below |

Drivers not converted: AHCI (`ahci_block` must make no configuration write
before the controller is shown eligible, and refuses when memory decode is
off); I219 (always on the root bus, so the result would be `root-bus`; its
admission also requires decode on); virtio-blk, virtio-sound and the udev
experiment (they walk several BARs through a capability list). The SMP
qualification pre-mapping (`prepare_qualification_mapping`) also only reads.

## Evidence

Host tests in `src/pci_resources/tests.rs` (planner and exact
configuration-write logs, hostile devices) and seven mutants in
`scripts/iommu-mutants.py` (`absd_mutant_pcires_*`). No boot has run this
code. QEMU firmware assigns every BAR, so a boot needs the
`pci-unassign-fixture` feature (test ISOs only): with the `pci-unassign-test`
boot word the first memory BAR a driver asks for behind a bridge is cleared
once, before the facility sees it. Without the feature that word stops the
boot with `PCI UNASSIGN FIXTURE UNAVAILABLE`.
