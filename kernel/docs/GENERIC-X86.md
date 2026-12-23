# Generic x86-64 PCs: direction and the read-only binding plan

Nothing in this document is established on physical hardware. The binding
plan has been run in host tests only; its QEMU gate and its first physical
boot are still to be run.

## Choosing a wired port at installed boot

With multiple eligible Ethernet ports the automatic policy prefers a linked
port and breaks ties in PCI address order. On the guided installed boot
entry, add one optional word such as `net-prefer=02:12:34:56:78:9a` to
prefer a particular linked adapter even when an earlier port has a cable.
Use the six colon-separated bytes of its station address. The option applies
only to boots containing it. Editing the boot menu for one boot does not
save the choice to disk.
A malformed or repeated option invalidates that boot entry. Remove it
or select the original entry to boot with automatic selection.

A unique match among ready linked ports takes priority. Missing, unreadable,
disconnected or duplicate matches fall back to automatic selection. A MAC
address ranks candidates only. Device eligibility and permissions still
come from the binding plan. A changed station address can change the match.
Selection takes place at boot. Restart to choose again.

## Direction

ABSD targets generic Intel and AMD x86-64 PCs. The unit of qualification is
a mechanism (an interrupt path, a timer source, an IOMMU backend) or a
controller family (NVMe, AHCI, xHCI, a NIC family). A machine is a sample
that exercises some of them; it is not what gets qualified. Which hardware a
running system admits is decided by the kernel at run time, from what it
enumerates, under one policy.

Today nothing is discovered. Each device is switched on by a boot word, some
with a bus address in the GRUB line, and the per-machine ISOs differ only in
that line. The intended sequence is enumerate, plan, bind. This document
describes the first two. The plan is printed and nothing acts on it.

The planner is a stepping stone, and it is meant to stop being a second
opinion. The owner's direction (2026-12-03) is that the planner becomes the
source of binding decisions instead of a parallel description of how the
kernel ought to behave. `bind_plan::resolve` already returns the decision
for one function as data (`Binding`: bind this driver under this, refuse it
for this reason, or leave the function alone), and the printed plan is
built on that function and adds nothing to it. The step after this one is
"Migration" below: one mechanism at a time, the kernel takes its decision
from `resolve` in place of a boot word. Each such step is a behaviour change
with its own gate. None is in this change.

## Binding policy

Owner direction, 2026-12-03.

- A driver that performs no DMA may bind automatically (framebuffer
  console, a PS/2 keyboard).
- A driver that performs DMA may bind automatically when its device is
  contained by an IOMMU backend the kernel can operate on this machine.
- An uncontained DMA-capable device binds only by the experimental route,
  in the owner's words: "Explicit experimental boot profile, individually
  selected devices, no automatic fallback, clearly degraded system-wide
  isolation claims." That is:
  - one explicit profile word, and each uncontained DMA device named
    individually by driver and bus address. Nothing binds uncontained
    without both, and a selection names one device, never a class;
  - no path falls back to uncontained when containment is unavailable or
    fails. A driver that has a contained path and cannot use it here is
    never bound uncontained by default. The NVMe and AHCI keep an explicit
    route for an exact function selected in the experimental profile,
    only where no backend is operable. The earlier predicate
    `Bare::EmulatedIdentity` was insufficient because QEMU's
    emulated AHCI identity opened the route on a machine with the
    hypervisor bit clear; that is a recognition, not an admission. The
    restored route rests on the driver's physical admission (the planner's
    class match, the driver's RAID and non-AHCI refusals at probe) and on
    the exact selection, the same for a physical and an emulated
    controller; the identity never stands in for the selection, and
    `Bare::EmulatedIdentity` is gone. The RTL8125 has no bare route and is
    refused, selected or not;
  - any device bound this way degrades the isolation claim for the whole
    system, and the system says so (`PLAN ISOLATION DEGRADED`).
- The virtual development profile binds the emulated devices, only when the
  boot line carries the `dev-vm` word and the CPUID hypervisor bit is set.
  The owner: "Host-mediated isolation and ABSD-owned guest DMA containment
  are different guarantees, but installing onto an explicitly provisioned
  virtual disk remains a perfectly legitimate development workflow", and
  (2026-12-03) "The hypervisor bit must not silently authorize otherwise
  prohibited DMA." The bit alone authorizes nothing; it is printed as a fact
  (`BIND FACTS ... hv-bit=yes`). Under the profile isolation is an
  assumption about the host, never containment (`cont=assumed`,
  `PLAN ISOLATION host-assumed=K`), and a device recognised by QEMU's
  subsystem ID is labelled so (`identity=assumed(qemu-subsystem)`).
  Installation is a candidate there, behind the same operator authorization
  as anywhere else.
- Every other case is named: no driver, or refused with a reason.
  Unsupported peripherals stay inactive and do not stop unrelated work.
- Declining to bind a driver does not make a device safe. The owner:
  "Firmware-left bus mastering also means that merely declining to bind a
  driver doesn't establish a safe DMA environment." A function found with
  Bus Master Enable set, in no domain, degrades the isolation claim whether
  or not anything binds it.

**The request words.** Read by `bind_admit::parse` (`src/bind_admit.rs`),
before any driver starts, from any position after the first word. The
first word of a boot line is the boot mode (`survey`, `net-probe`,
`ahci-census`, `suite`, ...) and options are read from the second word on;
a request word in first position would silently replace the mode, so it
refuses the boot (`request-word-in-mode-position`). Append the words:

| Word | Meaning |
| --- | --- |
| `dma-experimental` | The explicit experimental profile for this boot. Alone it binds nothing. |
| `dma-uncontained=<driver>@BB:DD.F` | Selects one uncontained DMA device inside the profile. Same shape as `dma-contain=<driver>@BB:DD.F`: lower-case hexadecimal, exactly that long. Repeat the word, or separate entries with commas, for more devices (at most eight). The driver is a name from the driver table (`nvme`, `xhci`, `e1000`, `i219`, `ahci-census`, ...). |

Nothing about these words is ignored. The boot is refused, before any
device is touched, with `DMA EXPERIMENTAL WORD REFUSED reason=...` for: a
selection without the profile (`needs-dma-experimental`), a driver the
table does not hold or that does no DMA (`unknown-driver`), a driver that
has a contained path and no bare route (`driver-has-contained-path`:
`rtl8125`), a
malformed address (`address`), the same device twice
(`duplicate-selection`), two drivers for one function (`same-function`),
more than eight (`too-many-selections`), an empty value (`empty`), and a
word that begins like either word without being it (`profile-malformed`,
`selection-malformed`). Once the machine has been enumerated, a selection
that does not describe it also refuses the boot, with `DMA UNCONTAINED
SELECTION REFUSED entry=<driver>@BB:DD.F reason=...`: no function at that
address (`absent`), a function the named driver does not bind
(`driver-mismatch`), a device that binds without the selection
(`binds-without-selection`: contained, or in the development profile), or
one the planner refuses anyway (`refused:<reason>`). Both words are refused
beside `dma-contain=`.

`src/bind_plan.rs` models them as `Request { dev_vm, experimental, selected }`. The
`survey bind-plan` boot reads the same words, so the plan a line prints is
the plan the same line boots with.

The other words this policy reads, the same way and with the same rule
that nothing is ignored:

| Word | Meaning |
| --- | --- |
| `dev-vm` | The virtual development profile (above). Binds nothing without the hypervisor bit. Twice, or a word that begins like it, refuses the boot (`duplicate-profile-word`, `dev-vm-malformed`); refused beside `dma-contain=`. Every QEMU boot this repository builds carries it. |
| `ata-legacy` | Probe the legacy ATA ports (PIO, no DMA) on a machine where the planner binds no bus-master IDE function: the planner's `ata-pio` row. Without it they are probed only under the development profile. |
| `dma-quiesce=off\|resolved` | Whether an ordinary boot stops and clears the firmware-left bus masters it can resolve; `resolved` is the default ("Firmware-left bus mastering"). Any other value (including the removed `all` and `refused`), the removed `dma-quiesce-display`, or the word twice refuses the boot. |

A device the planner does not bind is refused where its driver would have
claimed it, with the words that would change the answer:

```
DMA BIND REFUSED driver=nvme pci=04:00.0 reason=not-selected
DMA BIND HINT append dma-experimental dma-uncontained=nvme@04:00.0
```

Append means after the mode word; the hint is never a line to start with.

There is no fallback: a refused NVMe does not become an ATA probe, and a
driver with a contained path is never offered the uncontained one.

Open questions, recorded and not decided here: whether the QEMU development
profile should also need a word instead of following the CPUID hypervisor
bit (one place: `bind_plan::development_profile`); whether clearing
firmware-left bus mastering should stay on by default before a machine has
been observed with it.

Three things are reported separately and never merged into one status:
discovered (the function was enumerated), supported (a driver-table row
matches it) and qualified (the evidence tier). Containment is a fact the
plan reports about a device. It is never permission: offering installation
needs a storage driver whose device is contained, or the development
profile, and in both cases the operator's authorization of the exact target
disk.

## Evidence tiers

| Tier | Printed | Meaning |
| --- | --- | --- |
| Physical | `phys` | Qualified on representative physical hardware, evidence retained (`docs/hardware/QUALIFICATION.md`, EXACT-HARDWARE-QUALIFIED or stronger). |
| Observed | `obs` | A bounded physical observation the tree records: something was seen to work once, on one machine, within the bounds the record states. A record, not a label. It is not qualification and is never printed as one. |
| Emulated | `emu` | Exercised only under QEMU or in host tests. |
| Family | `fam` | Admitted because the device belongs to a family the driver matches (a class code, a sibling ID). No evidence for this device. |

No driver has the physical tier today. The observed tier preserves
bounded observations collected during development. The underlying
records are outside this source snapshot.

| Driver | Device | Record | What was observed, and its bounds |
| --- | --- | --- | --- |
| `rtl8125` | 10ec:8125 | Archived observation | 2026-11-07, a read-only probe image: raw Ethernet frames echoed to a peer that verified them, the NIC in its own AMD-Vi domain by the kernel's own line. Layer 2 only. DMA containment is not claimed. The record does not name the image's commit. |
| `ahci`, `ahci-census` | 1022:7901 only | Archived observation | kernel 636828f, read-only: the census, IDENTIFY and the containment check's one permitted transfer through an AMD-Vi domain. Kernel-only, read from photographs, no independent witness. Later fixes have not run there. |
| `fbcon` | the framebuffer console | Archived observation | the static console stayed readable with the display's DMA blocked. Kernel-only, read from photographs. |

Not assigned, because the repository holds no such record: the serial
console, NVMe, xHCI, e1000, I219 and the virtio drivers. A photographed
first boot of another machine is mentioned in
`docs/hardware/SATA-AHCI-CENSUS.md`, but its record is kept outside the
repository, so nothing is assigned from it. A class-matched driver (NVMe,
AHCI, xHCI) is `emu` for the QEMU model its gates boot and `fam` for every
other member of the class.

## The driver table

`src/bind_plan.rs` holds one table with a row per in-kernel driver: how it
matches (a PCI class, or the driver's own identity rule), whether it does
DMA, its `dma_policy` declaration, whether it has a path that arms only
inside a domain, the boot word that starts it today, its tier and its
interrupt requirement. Each row also names its provider: `native` for a
driver in the kernel, `hosted` for one supplied by the upstream-driver host.
Every row is `native` today. The provider does not enter the decision, so a
hosted driver's device is planned the same way. The boot screen stays
compact and does not show it (owner, 2026-12-03); it is in the serial
`RECORD PLAN` lines as `prov=`, and the detailed inventory command (`hinv`,
not yet built) is where a person reads it. Host tests fail when a `dma_policy` declaration has
no row, when a row names a boot word `src/main.rs` does not read, and when
a driver in the kernel binary stops matching what its row restates.

## Running it

Add the option word `bind-plan` to a `survey` boot:

```
multiboot2 /boot/absd-kernel survey bind-plan halt-on-exit
```

The plan replaces the survey summary. It runs under the survey's guard
(`survey::forbid`: a PCI claim, a configuration write or a block probe is a
panic) and performs reads only: PCI configuration reads, firmware tables in
memory, CPUID, one COM1 line-status read. It clears no Bus Master Enable bit.
`scripts/survey-gate.sh` boots this line under the same QEMU device traces
as the survey.

The kernel ignores option words it does not know. A kernel without the plan
given this line prints the old survey summary, so check for the first line:

```
ABSD BIND PLAN v1: read-only; nothing bound, claimed, reset or written
```

If that line is not on the screen, the boot was not a plan boot.

## Reading the plan

A supported device takes two lines, an unsupported one takes one:

```
PLAN 04:00.0 144d:a808 nvme  drv=nvme tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=default DIFFERS
PLAN 03:00.0 8086:24fd wlan  drv=none bm=fw policy=no-driver
```

| Field | Meaning |
| --- | --- |
| `04:00.0` | Bus, device, function. |
| `144d:a808` | Vendor and device ID. |
| `nvme` | A short name for the PCI class code. `wlan` is class 02.80 (other network controller), `vend` is class ff. |
| `drv=` | The driver whose table row matches, or `none`. |
| `tier=` | The evidence tier of that driver for this device: `phys`, `obs`, `emu` or `fam`. |
| `dma=` | Whether the driver performs DMA. |
| `cont=` | Containment the plan cannot itself establish: `would:NAME` (an operable backend, `amd-vi`, could contain it once a domain is live; a plan has none, so this is never counted as contained); `assumed` (the `dev-vm` profile: isolation is assumed of the host, ABSD contains nothing); `none`; or `n/a` for a driver without DMA. |
| `bm=` | `fw` when Bus Master Enable was already set as found; `-` otherwise. |
| `policy=` | What the policy decides: `auto`; `dev-vm(isolation-assumed)`; `experimental-uncontained` (not bound: it would need the profile and its own selection); `experimental-selected` (bound uncontained by selection); `no-driver`; or `refused:` with `needs-msi`, `caps-unread`, `needs-containment`, `backend-absent`, `not-containable`, `raid-mode` or `vm-only`. |
| `today=` | What the current kernel does: `default` (a boot with no word binds it), `word:NAME`, `word:NAME(contained)` (an ordinary boot with that word contains it automatically), `word:dma-contain+NAME`, or `refuses`. |
| `DIFFERS` | The policy and the current kernel disagree about this device. |

Platform and summary lines:

```
PLAN PLATFORM firmware=efi hypervisor=no acpi=read cpus=4
PLAN IOMMU table=dmar backend=absent contained=0
PLAN TIMER kernel-uses=pit+8259 advertised-unused: hpet=yes ioapic=1
PLAN INPUT serial=no(no-uart) usb=experimental ps2=yes 8042=yes
PLAN CONSOLE framebuffer=yes serial=no(no-uart)
PLAN BRIDGES host=1 isa=1 pci=2 other=0 (not devices; not planned)
PLAN FW-BUS-MASTER as-found=4 bridges=1 boot: stop=1 unresolved=2 left=1
PLAN POLICY-VS-TODAY differs=1 (lines marked DIFFERS)
PLAN ISOLATION DEGRADED uncontained-dma=3 sel=0 boot=1 fw-bm=3 host=0
PLAN RAM-SESSION yes console=framebuffer input=ps2
PLAN INSTALL not-offered reason=no-contained-storage
```

- `IOMMU`: the remapping table ACPI lists and whether this kernel has a
  backend for it. `contained=` is always 0 in a plan: only a live domain
  contains, and the plan establishes none. The planner checks HDA against
  DMAR on VT-d machines. Other VT-d drivers retain their existing explicit
  operator path. Backend reporting describes the preflight and the operator
  can still refuse a unit at boot.
- `INPUT`: `yes` means the policy would bind the path automatically;
  `experimental` means its controller is uncontained; `dev-vm` means the
  development profile.
- `FW-BUS-MASTER`: functions found with Bus Master Enable set, bridges
  included, and what an ordinary boot with the same words would do to them
  (`bind_admit::plan_quiesce`, the same decision): `stop` (stopped by the
  driver's sequence, then cleared), `unresolved` (left untouched and
  reported), `left` (a bridge, `dma-quiesce=off`, or a driver's). The plan
  itself writes nothing. One `RECORD PLAN QUIESCE pci=... boot-would=...`
  line per function on serial. A selection the ordinary boot would refuse
  is printed as `PLAN SELECTION REFUSED driver@BB:DD.F reason=... (a boot
  halts)`.
- `ISOLATION`: the system-wide verdict. It has three forms.
  - `DEGRADED uncontained-dma=N sel=A boot=B fw-bm=C host=K`: N
    DMA-capable functions are outside every domain. A function is counted
    once in N whatever the cause. `sel` is devices bound uncontained by
    selection inside the experimental profile. `boot` is devices today's
    kernel binds uncontained in a boot with no word. `fw-bm` is functions
    found bus-mastering that are not bridges and are not development-profile
    devices; a containable device counts too (no domain is live in a plan).
    They count whether a driver binds them, is refused, or does not exist. `host` is development-profile devices,
    listed for completeness and not part of N.
  - `host-assumed=K (dev-vm: an assumption, not ABSD's)`: nothing above
    was found, and K devices are bound under the development profile.
  - `nothing-uncontained-found (not a containment claim)`: none of the
    causes was found. The plan does not say the machine is isolated; it
    saw nothing that says otherwise.
- `RAM-SESSION`: whether a console and an automatically bound input path
  exist.
- `INSTALL`: `candidate storage=BB:DD.F profile=dev-vm isolation=assumed`
  names a storage controller under the development profile, always followed
  by `PLAN INSTALL still requires operator authorization of the exact
  target disk`. A storage controller a backend could contain is not a
  candidate in a plan: `not-offered reason=no-live-domain
  containable=BB:DD.F` (review S2: only a live domain counts as contained).

The verdict lines come last so that they are on the final screen. There is
no input in this boot, so nothing is paged. When the device lines do not
fit the screen, unsupported devices are packed several to a line (`PLAN
NO-DRV ...`, firmware bus masters first and marked `*`), then cut with a
count, and supported devices are cut last with a count. The complete list,
bridges included, is always on the serial port as `RECORD PLAN` lines,
which also carry `prov=`, `evidence=` (the record behind an `obs` tier) and
`binding=` (`bind`, `refuse` or `leave`); on a machine with no serial port
a cut list cannot be recovered. A machine with more than 128 PCI functions
gets a `PLAN TRUNCATED` line. A screen narrower than 80 columns wraps the
lines.

The plan prints no MAC address, serial number or other unit identifier.

## Migration: the planner as the source of binding decisions

This was the work list for the lane that changes behaviour; "Migration
status" below says how far it has got. Line numbers in the list are for
kernel `latest` 05eb19e2 plus the plan change, before the migration; they
were read from the source, and the gates named were found by searching the
Makefile and `scripts/`, which is not an exhaustive audit.

### Migration status

Host-tested only: no boot, under QEMU or on a machine, has run this code.
"Done" means the kernel asks the planner and the host tests hold it to the
answer.

| # | Discrepancy | Status | What changed, what is left |
| --- | --- | --- | --- |
| step 0 | One seam | done | `dma::admit` asks `bind::gate` for rows with `planner_decides`; one collector (`src/bind.rs`) feeds the printed plan and the seam. The planner only removes arms. Enforced and `dma-contain` boots are not asked. |
| 1 | Default NVMe read | done | `nvme::probe_set` takes the function from `bind::choose` before any claim. A physical boot with no words prints `DMA BIND REFUSED driver=nvme ...` with the words to add, then `NVME NOT BOUND` and `block: no device`. |
| 2 | Legacy ATA fallback | done | A refused NVMe ends the probe. The legacy ports are probed only when the planner binds the emulated bus-master IDE function (development profile) or `ata-legacy` names the no-DMA path (the `ata-pio` row). |
| 3 | `net` and e1000 | partial | The `e1000` and `virtio-sound` rows are migrated. Not done: a witness for the `E1000`, `VIRTIO_SOUND` and `ATA_BMIDE` declarations themselves (the planner now refuses them without a hypervisor, the declarations still say `Witness::None`). |
| 4 | `net-i219`, `usb-keyboard` | done | Both are bind requests, asked before the claim (and before the xHCI legacy handoff). `nec-usb-xhci` is in the development profile by QEMU's subsystem ID. `i219-init` installs no DMA rings; it has its own no-DMA planner row and takes the planner's function (`bind::choose_row`). |
| 5 | Automatic contained binding | implemented for AHCI, RTL8125 and NVMe (AMD-Vi); host tests and mutants only, the QEMU smoke cases for the NVMe are written and not run, nothing booted | See "Automatic contained binding". An ordinary boot hands the operator what the planner binds contained; `dma-contain=` is a profile over the same decision. NVMe (lane nvme-contain-20261203) is the operator's third target, domain 5, a six-page grant (`src/nvme_grant.rs`): a boot with no storage word binds the NVMe the operator's read-only checks accept inside that domain and reads it. One they refuse is refused, never bound bare; the explicit `dma-experimental dma-uncontained=nvme@BB:DD.F` route remains only where no contained path is operable (no IVRS backend), and (owner ruling 2026-12-04) the same route is restored for the AHCI (`ahci@BB:DD.F`). |
| 6 | xHCI contained path | not started | Driver work. |
| 7 | Development profile as one decision | done | One function decides it (`bind_plan::development_profile`, `bind_plan::profile_in_force`), and it needs the `dev-vm` word with the hypervisor bit. Every DMA row is migrated (`ahci`, `rtl8125`, `virtio-blk` in revision 3). The AHCI takeover gate (`ahci_block::probe_gates`) and the VM-envelope witness (`rtl8125_pci::containment`, used by virtio-blk, RTL8125 and udev) also require the word: the bit alone authorizes nothing. |
| 8 | Firmware-left bus mastering | done, conditional | See "Firmware-left bus mastering": cleared only after the driver's stop sequence confirms idle; everything else unresolved and reported. USB controllers wait for lane/xhci-contain-20261203's stop. |
| 9 | `ahci-census` | done | Each controller is asked for before the claim. |
| 10 | "Operable" judged as a contain boot would | done (read-only half) | `contain::containable` runs the operator's read-only checks (the parsed IVRS unit, device-table admission, identity, header, express shape, path, peers, siblings) with nothing mapped or enabled; the collector records the verdict per function (`bind_plan::ContainCheck`). Only `Containable` is containable; a refusal or an unchecked function is `refused:not-containable`. The extended capabilities (ECAM), ordering, unit bring-up and the grant are judged when the operator takes the function; a refusal there leaves it unbound. |
| 11 | RAID-class AHCI | partial | The `ahci-raid` row refuses by name (`refused:raid-mode`). The drivers' own class tests (`src/ahci.rs`, `src/ahci_block.rs`) remain. |

### Automatic contained binding

Owner, 2026-12-03: "replace them with useful automatic contained bindings,
rather than leaving the operator to reconstruct the old boot parameters
with additional security ceremony."

- **Default boot.** With no `dma-contain=` word, an ordinary boot asks the planner which functions it binds
  contained (`bind_admit::contain_targets`) and keeps those whose driver
  the line starts: AHCI with a disk selection (`ahci-disk=`,
  `ahci-write=`, `maintenance-target=`), the RTL8125 with `net` or `net-probe` when
  discovered as the sole supported Ethernet function or selected with
  `net-rtl8125`, and the NVMe whenever no other device is the disk (no
  `block-module`, `ahci-disk=`, `ahci-write=`, `virtio-blk=` or
  `virtio-blk-write=`): 8cac565c read the first NVMe on such a line, and
  this reads it again, contained. The same option rules as an explicit word apply
  (`dma_contain::check_options`); a line they refuse is not contained and
  says why and which word caused it (`DMA CONTAIN AUTO skipped
  reason=conflict word=usb-keyboard contained-drivers=unbound`). Whether
  such words should turn containment off is an open owner question
  (review R3-S3).
- **Mixed profiles.** Explicitly selected experimental devices can
  coexist with automatically contained devices. The system reports
  degraded isolation and names each exception. A device that can be
  contained safely stays contained.
  `dma-experimental` and its `dma-uncontained=` selections no longer turn
  automatic containment off for the boot (`bind_admit::automatic`): each
  selection makes only its own function an exception
  (`bind_admit::exceptions`: the selections the planner binds
  `experimental-selected`), and a selected function the backend can
  contain stays contained. The exceptions are named after the isolation
  line, `DMA ISOLATION DEGRADED exceptions: xhci@04:00.3 ...`. In an
  ordinary boot they run (`state=uncontained selected=yes`). In an
  automatic contain boot the AMD-Vi operator blocks every requester it was
  not given and has no pass-through mapping, so the line says
  `state=blocked reason=no-pass-through-mapping` and those drivers are
  refused at the arming seam; running them beside a live domain needs an
  operator pass-through (identity) mapping for exactly the exception's
  requester, which is not built (open item). A driver with more than one
  containable function gets no automatic target: nothing before the probe
  says which controller holds the selected disk, so the boot prints
  `DMA CONTAIN AUTO skipped driver=ahci reason=ambiguous candidates=N`
  and one `DMA BIND HINT append dma-contain=ahci@BB:DD.F` per candidate.
  The decision is `bind_admit::automatic`. It is taken after the
  conditional quiesce (below), which stops the contain targets too
  through their own sequences (their ownership checks refuse before a
  write). The operator is not entered while any firmware-left master
  other than a bridge or the display still has Bus Master Enable (`DMA
  CONTAIN AUTO skipped reason=inherited-master pci=BB:DD.F
  class=CCCCCC`), a refused target included, nor when the machine has
  more functions than the facts hold (`reason=functions-beyond-facts`;
  `bind_admit::entry_blocker`): the unit's deny-by-default would cut DMA
  off with neither its ownership nor its idle established. On the
  composed tree an unbound xHCI firmware left mastering is stopped first by
  xhci-contain's non-binding (below); one firmware keeps, or whose handoff
  or halt is not established, still means no containment, as does an
  older USB controller (no stop sequence).
  Otherwise the boot
  prints `DMA CONTAIN AUTO cont=amd-vi ahci=05:00.1 rtl8125=01:00.0` (or
  `... nvme=BB:DD.F`) and enters the operator exactly as an explicit word
  would. The NVMe controller line then ends `containment=amd-vi domain=5`
  only while that domain is live. Beside another named disk the plan says
  `today=unbound(other-disk)` for the NVMe, as the boot leaves it out.
- **Explicit profile.** `dma-contain=` still names functions, and the boot
  refuses it (`DMA CONTAIN WORD REFUSED reason=beyond-plan driver=D
  pci=BB:DD.F why=W firmware-masters=as-found`) when a named function is
  not one the planner binds contained by that driver. W is what the plan
  says instead: `absent`, the plan's refusal (`needs-containment`,
  `backend-absent`, ...), `not-containable:` with the operator's
  read-only refusal (`path`, `sibling`, `identity`, ...), the policy it
  would bind under, or `driver:` another driver. It selects or narrows;
  it never widens. HDA is optional: a target outside the plan is reported
  as `HDA TARGET UNBOUND` and boot continues with any remaining targets.
  It is entered at the same point as the automatic
  decision and under the same rule, refused as `DMA CONTAIN REFUSED
  reason=...`; only a census word keeps the early entry.
- **Audio.** `hda-enable` requests automatic HDA on AMD-Vi or VT-d.
  Explicit `hda@BB:DD.F` selects an eligible function. The PCI class 04.03
  row lists the controller even when admission fails. A usable ABSD domain
  is required in every profile, including the QEMU development profile.
  The VT-d automatic plan can name HDA. An automatic VT-d audio request
  can enter containment with just HDA, so other DMA devices may become
  unavailable even if the boot selected them. Use a mixed explicit word
  when those devices have supported containment paths. The HDA take still
  checks scope before granting DMA. An admitted HDA device takes priority
  over a planner-selected VirtIO Sound device. A failed selected device
  leaves PCM unavailable for the boot.
- **Only the targets start.** In any `dma-contain` boot a DMA driver the
  operator holds no target for (the e1000 on `ahci-disk=... net`, NVMe,
  xHCI, virtio) is refused before its claim by the seam's own contain
  gate, asked for each of its functions
  (`bind_admit::contain_boot_starts`): with `dma-report` the seam says
  `DMA ARM pci=BB:DD.F owner=e1000 stage=before-claim ...
  decision=refuse-not-registered ...`, then
  `DMA BIND REFUSED driver=e1000 reason=not-a-contain-target (dma-contain
  boot)`. Nothing is claimed or written. A started driver may claim
  only the exact function named for it, asked before the claim, the
  AHCI probe included (`bind_admit::contain_claim_admits`).
- **One upstream path.** A target's upstream root port must be the only
  bridge whose bus range holds the target's bus, and sit on bus 0
  (`scope` path rule; refused as `path`).
- **Peer routing verified.** A physical target's root port must
  implement ACS Source Validation, P2P Request Redirect, P2P Completion
  Redirect and Upstream Forwarding (refused as `peer-routing`). Taking
  the target sets those controls and requires the read-back
  (`DMA CONTAIN PEER-ROUTING port=BB:DD.F acs-control=0x....`). The
  register layout and bits are the PCIe Base Specification's ACS
  Extended Capability (capability 04h, control 06h; bits 0, 2, 3, 4),
  as in FreeBSD's sys/dev/pci/pcireg.h. It is the kernel's only ECAM
  write.
- **The unit must show it is enabled.** The control register read back
  after IommuEn must carry every bit written, or the unit is refused
  (`AMDVI ENFORCE REFUSED stage=enable-not-latched`) and nothing is
  registered (`amdvi::enable_latched`).
- **No fallback.** If the unit does not come up, in an automatic boot or
  with an explicit word, the named drivers stay unbound (contain mode
  refuses every arm), no blanket Bus Master clear runs, and the ordinary
  conditional quiesce decides the firmware masters
  (`bind_admit::contain_holds`). A census boot (`dma-contain=none`) halts
  after its observation with the masters as found. A function the operator refuses is
  `refused:not-containable` with `DMA BIND HINT binds contained only;
  never uncontained`.
- **What counts.** After the drivers, a contain boot prints
  `DMA CONTAINED cont=amd-vi|failed contained=N automatic=yes|no`, where
  N is the number of functions holding a live domain now and `failed`
  says the unit did not come up. The plan boot never has
  a live domain and keeps `contained=0`.
- **VT-d.** The seam is `crate::contain::containable(Driver,
  pci::Function) -> Result<(), &'static str>` beside the operator's
  `enter`/`named`/`take`/`expose`/`admit`/`retire`.
  lane/vtd-contain-20261203 makes `crate::contain` a dispatcher over both
  backends; composing it adds `containable` to that dispatcher and makes
  `bind_plan::backend` report the DMAR backend operable.

**xHCI (docs only; lane/xhci-contain-20261203, 047c596c).** That lane adds
`Word.xhci` (`dma-contain=xhci@BB:DD.F usb-keyboard`) and the driver's
`xhci::contain` (halt, `contain::take/expose/admit` with its own grant).
Composed with this branch, the planner supplies the word as it does for
AHCI and RTL8125:

1. The `xhci` row gains `contain: Some(..)` (the domain path exists), so
   `decide` returns `Containable` where the operator's read-only check
   accepts the function and `refused:not-containable` otherwise; the row's
   `Bare` stays never-bare (Codex 3), so no experimental fallback.
2. `bind_admit::contain_targets` fills `word.xhci` from the `xhci` row
   exactly as it fills `ahci` and `rtl8125`; `check_contain_word` checks an
   explicit `xhci@` against it.
3. `automatic_contain` keeps `word.xhci` only when the line carries
   `usb-keyboard` (that lane's `started_by` rule), and
   `dma_contain::check_options` applies its `needs-usb-keyboard` rule.
4. `contain::containable` gains a `Driver::Xhci` arm (scope class 0C0330h,
   no sibling function) beside the AHCI and RTL8125 ones.
5. Unbound controllers: the `xhci` row's `stop` becomes
   `Stop::Sequence(XhciHandoffHalt)` and the `XhciHandoffHalt` arm of
   `Masters::stop` calls `xhci::quiesce_unbound`'s register adapter, `Ok`
   only on `Quiesced`, so the clear happens only after a device-reported
   halt; `FirmwareRetained` maps to `firmware-owned`, anything else to
   `usb-handoff-pending`.

Nothing of this is merged or implemented here.

### Firmware-left bus mastering

Firmware leaves Bus Master Enable set on functions it used. Refusing to
bind a driver does not take that away. The owner (2026-12-03):
"Conditional, not blanket. Establish safe device ownership and quiescence
before modifying firmware-left state." Clearing the bit does not establish
that DMA already issued has settled, and recognising a device does not
establish that firmware no longer owns it.

So an ordinary boot (not `survey`, not `dma-contain`, not the AMD-Vi
experiment boots), once the machine is enumerated and before any driver,
takes each function that was a master as found and that nothing binds in
this boot, and:

- if its driver's row names a stop sequence (`bind_plan::Row::stop`,
  `src/device_stop.rs`), first prints which function it is about to stop
  and the word that skips it, then runs the sequence; only when the
  sequence confirms the device idle does it clear Bus Master Enable and
  read it back;
- otherwise leaves it untouched and reports it unresolved, with a reason.

| Function | Disposition | Why |
| --- | --- | --- |
| Bridge (class 06, header type 1 or 2) | left | its bit forwards for every device behind it |
| A function the planner binds in this boot, or an unmigrated driver may still start | left (`driver-binds`, `driver-may-bind`), decided again after the drivers if no driver took it | the driver's probe owns the bit |
| NVMe | `nvme-disable`: CC.EN cleared, CSTS.RDY waited to 0 within CAP.TO | |
| AHCI | `ahci-port-stop`: refused if BOHC says the BIOS owns the HBA; each implemented port's ST cleared and CR waited clear, FRE cleared and FR waited clear | |
| I219 | `i219-drain`: refused if FWSM says manageability firmware is valid; GIO master disable and the master-enable status waited clear, RX and TX off and read back | |
| 82540 (e1000) | `e1000-rxtx-off`: interrupts masked, RX and TX off, a drain delay, both read back | |
| RTL8125 | `rtl8125-stop`: the driver's own release (`rtl8125::quiesce`) | |
| RAID-mode SATA (class 01.04) | unresolved `firmware-owned:raid-mode` | firmware owns it |
| xHCI (class 0c0330) | `xhci-handoff-halt`: xhci-contain's `xhci::quiesce_unbound` (legacy handoff, Run/Stop cleared, HCHalted read, then Bus Master Enable cleared); confirmed only on `Quiesced`, else `firmware-owned:xhci-firmware-retained` or `stop-unconfirmed:xhci-unresolved` / `xhci-not-responding` / `xhci-unopened` | composed in generic-contain-compose-20261204 |
| Other USB host controllers (class 0c03) | unresolved `usb-handoff-pending` | no handoff sequence |
| Display (class 03) | unresolved `display` | no stop sequence |
| A recognised device whose row has no stop sequence (emulated IDE, virtio) | unresolved `no-stop-sequence` | |
| A function no driver matches | unresolved `no-driver` | |

A sequence that does not confirm idle (`stop-unconfirmed:<why>`), firmware
ownership found by the sequence (`firmware-owned:<why>`), and a bit that reads back set
after the clear (`stuck`) are unresolved too. Nothing is cleared on
recognition alone; the blanket scopes `dma-quiesce=all` and
`dma-quiesce-display` are removed. `dma-quiesce=off` writes nothing.

Before each sequence, on screen and serial:

```
DMA QUIESCE stopping pci=04:00.0 seq=nvme-disable
```

Serial carries one record per function that was a master as found:

```
RECORD DMA QUIESCE pci=04:00.0 class=010802 cleared seq=nvme-disable idle=confirmed bus_master=0 read-back
RECORD DMA QUIESCE pci=00:1d.0 class=0c0320 unresolved reason=usb-handoff-pending bus_master=untouched
```

The screen and serial carry the counts and one isolation line:

```
DMA QUIESCE resolved cleared=1 unresolved=2 bound=0 may-bind=0 br=1
DMA UNRESOLVED nostop=0 usb=1 disp=1 nodrv=0 fw=0 fail=0 stuck=0 unex=0
DMA ISOLATION DEGRADED masters-left=2 unresolved=2 selected=0 unex=0
```

A display master is never stopped or cleared, and in a `dma-contain` boot
(AMD-Vi, and VT-d behind an enabled unit, docs/VTD.md) the unit blocks its
DMA with no grant (`display=blocked`): the firmware console on that display can stop once the IOMMU unit is
enabled (scanout fetched from a firmware framebuffer in memory is DMA the
unit blocks). Some displays keep working. The boot continues either way. The operator line, printed
on the screen at once and on serial before the unit is enabled:

    DMA CONTAIN DISPLAY display=blocked pci=BB:DD.F bme=on-left-as-found grant=none
    NOTICE: the firmware console on display BB:DD.F may stop once the IOMMU unit is enabled; this boot continues.

A stop is announced after the binding refusal behind it, and the
announcement is on the screen before the stop's first write, also in a
`dma-contain=` boot, which otherwise holds the screen back until its unit
is up. An entry refusal reaches the screen the same way:

```
DMA BIND REFUSED driver=nvme pci=04:00.0 reason=not-selected
DMA QUIESCE stopping pci=04:00.0 seq=nvme-disable
```

An AHCI controller with a command issued or active on any implemented
port (PxCI, PxSACT) is left as found
(`stop-unconfirmed:commands-pending`). A selected NVMe controller that
firmware left enabled is shut down normally by its driver before the
reset, by the same sequence, with Bus Master Enable as found until the
shutdown completes (`device_stop::nvme_handoff`); a fatal status in any
sample it waits on, the final ready wait included, refuses it. The RTL8125 driver reads TXCFG and MCUCMD.IS_OOB
before clearing Bus Master Enable and refuses an unknown chip or one in
management mode with the command register as found
(`rtl8125::take_over`). A contained AHCI
target refused by its ownership checks keeps its Bus Master Enable as
found.

Only a device-reported idle clears Bus Master Enable: NVMe CSTS.RDY=0
after a confirmed normal shutdown (CC.SHN, CSTS.SHST), AHCI PxCMD.CR/FR=0
with FRE cleared only after CR, I219 GIO master status, RTL8125's FIFO
and idle indications (after TXCFG names the 8125B and MCUCMD shows no
out-of-band mode; a chip in that mode is left, recorded
`stop-unconfirmed:oob-mode`). The 82540 stop reads back only its own writes; it is
recorded `idle=stopped-unconfirmed` and its Bus Master Enable is left.
Intel RST RAID controllers presenting as 01.06.01 are firmware's and are
not stopped. The I219 driver and its stop share one ownership test,
`i219::firmware_manages` (FWSM.FW_VALID with the iAMT mode, FreeBSD
`e1000_check_mng_mode_pchlan`): a valid ME alone does not own the MAC.
Each stop maps its register window through a one-off view that takes no
region slot and is unmapped afterwards (`mmio::stop_map`). Every refusal
that only reads (memory decoding, the BAR, NVMe CSTS.CFS, AHCI BOHC.BOS
and GHC.AE, the RTL8125 chip and OOB mode, the I219 ME test) runs before
the `stopping` line (`device_stop::check`, `rtl8125::check_unbound`).

The isolation line is `DEGRADED` while any function other than a bridge can
still master the bus, any device is selected uncontained, or any function
was beyond the 128 the plan stores; `ASSUMED-HOST` under `dev-vm` with none
of those; and `NO-FIRMWARE-MASTERS-LEFT (not containment)` otherwise. It
never says contained: an ordinary boot contains nothing.

**The xHCI composition point.** lane/xhci-contain-20261203 supplies the
unbound-controller stop (legacy ownership handoff, Run/Stop cleared,
HCHalted waited). It plugs in by providing
`xhci::quiesce_unbound(pci::Function) -> Result<(), device_stop::Failure>`,
changing the `xhci` row's `stop` from `Stop::Pending(XhciHandoffHalt)` to
`Stop::Sequence(XhciHandoffHalt)`, and replacing the
`Sequence::XhciHandoffHalt` arm of `Masters::stop` in `src/bind.rs` with a
call to it. Composed (generic-contain-compose-20261204): the row names
`Stop::Sequence(XhciHandoffHalt)`, and `Masters::stop` calls
`xhci::quiesce_unbound`, whose `Unbound::stop_result` is `Ok` only for
`Quiesced`. Other USB host controllers stay unresolved.

### Step 0: one seam, switched on per mechanism

Every driver arms bus mastering through `dma::arm`, `dma::arm_in_vm`,
`dma::arm_ide` or `dma::arm_contained` (`src/dma.rs:419`, `:429`, `:441`,
`:451`), which all end in `admit` (`src/dma.rs:347`). Outside the enforce
and `dma-contain` boots the profile is `Recording` (`src/dma.rs:191`), and
`dma_policy::decide` arms every declaration under `Recording` whatever its
state (`src/dma_policy.rs:115`). That one rule is why the kernel binds
uncontained DMA devices that the policy would not.

The change, made once:

1. After `dma::snapshot_inherited()` at kernel entry (`src/main.rs:312`),
   build the snapshot the plan boot builds (`src/bind_plan_boot.rs`, `run`:
   the collection is already separate from the printing), parse the request
   words into `bind_plan::Request`, and call `bind_plan::resolve` for each
   function. Keep the resulting `Binding` per function in bounded static
   storage.
2. In `admit` (`src/dma.rs:347`), look up the function's `Binding`. Arm only
   when it is `Bind` for the driver that is asking (`Row::declaration`
   owner). Otherwise refuse with the `Reason`, through the existing
   `Refused` path, so the driver prints its own refusal line.
3. Add a per-row switch to the driver table (for example
   `planner_decides: bool`). While it is false, `admit` keeps today's rule
   for that driver. Each item below flips one row, with its gate.

Until step 0 exists the items below cannot be done independently.

### The eleven discrepancies

| # | Today | Where | Change that makes the planner decide | What it breaks |
| --- | --- | --- | --- | --- |
| 1 | A boot with no storage word claims the first NVMe function, arms it uncontained and reads LBA 0. Violates "individually selected" and "explicit profile". | `src/block.rs:483` (`nvme::probe`), `:517` (LBA 0 read); `src/nvme.rs:579` (claim), `:671` (`dma::arm(&NVME)`) | Flip the `nvme` row. On bare metal `resolve` gives `Refuse(NotSelected)` unless `dma-experimental dma-uncontained=nvme@BB:DD.F` is given; `block::probe` then reports no device instead of falling through. Under an observed hypervisor QEMU's 1b36:0010 stays bound (development profile). | Any physical boot that relied on the default NVMe read: the physical ISO's "boot suite, disks read-only" entry (`Makefile:840`, `:858`) and the historical hardware smoke test need the two words or lose their NVMe lines. QEMU gates keep working only while the CPUID hypervisor bit is set; a gate that hides it and expects NVMe would fail (none found for NVMe). A passed-through NVMe that is not 1b36:0010 is refused until selected. |
| 2 | When NVMe is absent or fails, the same boot falls back to probing the legacy ATA ports, and arms PIIX3 bus-master IDE when it sees QEMU's disk. Violates "no automatic fallback". | `src/block.rs:558` (`ata::probe`); `src/ata.rs:303`, `:74` (hypervisor test), `:111` (`dma::arm_ide`) | Make the fallback a decision: `block::probe` asks for the storage binding and probes ATA only when the plan binds `ata-bmide` (development profile) or a no-DMA legacy path is explicitly named. An NVMe refusal must end the probe, not continue to ATA. | `make check` and every suite boot use the ATA disk under QEMU; they keep working under the development profile. On physical hardware the legacy port probe disappears: any machine that only booted through it stops finding a disk. |
| 3 | `net` arms the e1000 on bare metal if 8086:100e is present. Its declaration is a VM assumption that needs no witness. | `src/main.rs:1601`, `:1664` (`probe_nic`); `src/e1000.rs:313` (claim), `:366` (`dma::arm(&E1000)`); `src/dma_policy.rs:374` (`Witness::None`) | Flip the `e1000` row: bound under the development profile, otherwise only by selection. Independently, give `E1000`, `VIRTIO_SOUND` and `ATA_BMIDE` (`src/dma_policy.rs:374`-`:390`) a witness, so a VM assumption cannot arm without a VM. | `scripts/ahci-block-test.py:164` runs two cases with `-cpu qemu64,-hypervisor`; any such case that also uses `net` or the ATA disk would be refused. `make net-test` and the platform's `net` boots keep working with the bit set. |
| 4 | `net-i219` and `usb-keyboard` are ordinary words that bind uncontained DMA devices; neither names a device. | `src/main.rs:1656` (`net-i219`), `src/i219_device.rs:347` (`dma::arm(&I219)`); `src/main.rs:909` (`usb-keyboard`), `src/xhci.rs:794` (`dma::arm(&XHCI)`) | Flip the `i219` and `xhci` rows. The words keep choosing the backend and the input path; binding additionally needs `dma-experimental dma-uncontained=i219@BB:DD.F` (or `xhci@...`) on bare metal. QEMU's `qemu-xhci` stays bound under the development profile. | `scripts/i219-iso.sh` and `scripts/i219-test.sh` build and judge `net-i219` lines; the physical I219 ISO's boot line needs the two words and its expected output changes. `make usb-keyboard-test`, `xhci-test` and the mwm session build keep working under QEMU when the controller is `qemu-xhci` (1b36:000d); a gate that attaches `nec-usb-xhci` would be refused and must select it or change model. |
| 5 | Where AMD-Vi can contain them, `rtl8125` and `ahci` still need `dma-contain=<driver>@BB:DD.F` and a second word. The policy says they bind automatically. | `src/main.rs:3183` (`contain_value`); `src/dma_contain.rs:297` (accepted drivers); `src/rtl8125_device.rs:488`, `src/ahci_block.rs:953` | After item 10: when `resolve` gives `Bind` under `Contained`, the boot builds the same scope a `dma-contain=` word would name and runs the existing contain path without the word. `dma-contain=` stays as an override and for the census. | Changes what an ordinary boot does on an AMD-Vi machine: the unit is enabled and every requester blocked without being asked. The the test machine menu entries (`Makefile:1585` and its neighbours) and the archived hardware observations describe word-driven steps; their expected lines move. Highest hardware risk on the list; needs its own physical gate. |
| 6 | xHCI has no contained path, so on an AMD-Vi machine the policy has no automatic input path. | `src/dma_contain.rs:297` (only `ahci` and `rtl8125`); `src/xhci.rs:794` | Driver work, not a planner change: give xHCI a path that arms only inside a domain, add `contain: Some("xhci")` to its row. The planner then decides `auto` with no further change. | Nothing until the path exists. Then the keyboard recovery tests (`scripts/usb-keyboard-recovery-test.py`) must run inside a domain too. |
| 7 | The QEMU development profile is implicit and split: some drivers carry a VM assumption (`e1000`, `virtio-sound`, `ata-bmide` with no witness; `rtl8125`, `virtio-blk` with one), NVMe, AHCI and xHCI carry none and arm anyway. | `src/dma_policy.rs:374`-`:473` (declarations); `src/ahci_block.rs:776` (emulated identity); `src/ata.rs:74` | Make the profile one decision: `resolve` already gives `Development` for the VM-assumed drivers and for the emulated identities of the class drivers when a hypervisor is observed. Flip those rows together and delete the per-driver emulated-identity and hypervisor tests the planner replaces. | The witness for `rtl8125` and `virtio-blk` checks an observed KVM/q35 envelope, which is stricter than the CPUID bit the planner uses. Decide which one the profile means before flipping, or TCG gates and KVM gates will disagree. |
| 8 | Functions found with Bus Master Enable set are recorded and reported and never cleared by an ordinary boot. Not binding a driver leaves them able to do DMA. | `src/main.rs:312` (snapshot), `:322` (report); `src/dma.rs:116`; the contain path clears its own target at `src/ahci_block.rs:897` | A mechanism question first, then a change: at boot, clear Bus Master Enable on every function that is not a bridge, has no `Bind` and is in no domain. Known hazards to settle before doing it: the display (firmware or the GOP may still own it; a framebuffer console needs no bus mastering but some adapters stop scanning out), USB controllers under legacy handoff (the firmware's SMM keyboard emulation stops, and without the BIOS handoff sequence the controller can be left mid-transfer), bridges (clearing a bridge's bit stops forwarding for everything behind it, so bridges are excluded), and the boot device itself in a RAM-loaded boot. | Every boot's `DMA INHERITED` report changes meaning. A machine whose only console depends on a bus-mastering display adapter would go dark; needs a per-class decision and a physical gate. Until then the plan reports the count and `PLAN ISOLATION DEGRADED`. |
| 9 | `ahci-census` arms physical AHCI controllers uncontained to run IDENTIFY. | `src/main.rs:1282`; `src/ahci.rs:221` (`census`), `:424` (`dma::arm(&AHCI)`) | Flip the `ahci-census` row: the census runs for a controller only when it is contained (`dma-contain=none` census exists already) or selected with the two words. | `make ahci-census-test` (QEMU, four boots) keeps working under the development profile for the emulated controller. The physical census ISO's default entry needs the selection or is refused. |
| 10 | The plan calls AMD-Vi operable when the IVRS parses. A contain boot checks more (unit discovery, scope, sibling and path rules) and can refuse. | `src/bind_plan.rs` (`backend`); `src/amdvi_hw/contain.rs:281`, `:537` | Before item 5, split the contain path's read-only checks from its enabling steps and let `backend` call them, so `Operable` means what a contain boot would accept. | Nothing by itself: the plan's `IOMMU` line and some `auto` decisions become `refused:` on machines whose unit a contain boot would refuse. |
| 11 | AHCI controllers in RAID class are left without a driver by the plan and refused by the driver at probe. Same outcome, decided in two places. | `src/ahci.rs:40`, `:230`-`:258`; `src/ahci_block.rs:98` | Add a refusing row (`Match::Class` 01.04, a `Reason` for RAID mode) so the plan names the refusal, then remove the driver's own class test once the row is flipped. | The plan's line for such a controller changes from `drv=none` to `refused:`. |

### Suggested order

1. Step 0, with every row's switch off: no behaviour change, and a gate
   that shows `admit` and `resolve` agree on QEMU for the rows that are
   still off.
2. Item 1, the default-boot NVMe read. The owner singled it out: "ordinary
   boot initializing uncontained NVMe while other drivers carefully refuse
   uncontained DMA needs resolving." It also introduces the two request
   words, which items 3, 4 and 9 reuse.
3. Item 2, in the same change or the next: it is the same function and the
   NVMe refusal must not fall through to ATA.
4. Item 3, with the witness for the VM-assumed declarations.
5. Item 4, then item 9: the remaining words that bind uncontained.
6. Item 7: the development profile as one decision. Settle the hypervisor
   bit against the KVM/q35 envelope first.
7. Item 11: bookkeeping, any time after step 0.
8. Item 10, then item 5: automatic contained binding. Last among the
   binding changes because it makes an ordinary boot enable the IOMMU.
9. Item 8: clearing inherited bus mastering, after its mechanism question
   is answered. It can be prototyped earlier behind a word.
10. Item 6 is driver work on its own schedule.

After items 1 to 4 and 9, no boot word binds an uncontained DMA device
without the profile and a per-device selection, which is the owner's rule.

## Single-mechanism assumptions that still block arbitrary PCs

| Assumption | Where |
| --- | --- |
| Devices are selected by boot word, some with a bus address in the line; nothing binds from enumeration. | `src/main.rs` (option words), `src/dma_contain.rs` |
| Unknown option words are ignored silently. | `src/main.rs` (`has_option`), `src/boot_line.rs` |
| PCI is reached only through configuration mechanism #1 (ports 0xcf8/0xcfc), scanning all 256 buses. | `src/pci.rs` |
| Containment exists only for AMD-Vi, and only for the AHCI and RTL8125 drivers. A DMAR table is not parsed. | `src/amdvi_hw/contain.rs`, `src/dma_contain.rs`, `src/dma_policy.rs` |
| Bus Master Enable bits found set are recorded at kernel entry and reported; no ordinary boot clears them. | `src/main.rs:312` and `:322`, `src/dma.rs:116` (`snapshot_inherited`) |
| Outside the enforce and `dma-contain` boots the DMA seam's profile is `Recording`, which arms every declaration whatever its state. | `src/dma_policy.rs:115` (`decide`), `src/dma.rs:191` (`profile`) |
| The PIT through the 8259 pair is the only clock; a machine where it does not tick halts at `TIMER FAILED`. HPET and the local APIC timer are unused. | `src/main.rs` (`timer_test`) |
| No I/O APIC is programmed. On the uniprocessor boot the interrupts are the PIT, COM1 and legacy ATA lines through the 8259 pair, and one MSI-X vector when a USB word starts xHCI. | `src/main.rs` (`timer_test`), `src/ata.rs`, `src/xhci_interrupt.rs` |
| xHCI needs MSI-X in this tree's driver; the planner already follows lane/xhci-msi's order (MSI-X, else MSI whose Multiple Message Capable encoding is not reserved, `xhci_irq::transport`, `xhci_irq::msi_capable`). Where plan and driver still differ: until xhci-msi composes, the driver refuses an MSI-only controller the plan admits; after it, the driver's MSI-X table and PBA BAR checks and the HCSPARAMS1 interrupter count need BAR reads the plan does not make, so a controller failing only those is admitted by the plan and refused by the driver. | `src/xhci_interrupt.rs` (`Route::prepare`), `src/xhci_irq.rs` |
| NVMe, AHCI and every NIC are polled with INTx masked; no driver uses MSI. | `src/pci.rs`, `src/nvme.rs`, `src/ahci_block.rs`, `src/e1000.rs` |
| Console input is COM1 or a USB keyboard. There is no 8042 driver. | `src/serial.rs`, `src/xhci.rs` |
| NICs match by exact ID: 8086:100e, 8086:15b7, 10ec:8125. | `src/e1000.rs`, `src/i219_pci.rs`, `src/rtl8125_pci.rs` |
| NVMe takes the first class 01.08.02 function and no other. | `src/nvme.rs` (`probe_set`) |
| A boot with no storage word probes NVMe, then the legacy ATA ports. | `src/block.rs` |
| AHCI takes over only QEMU's emulated controller unless a `dma-contain` boot names the function; RAID-mode controllers are refused. | `src/ahci_block.rs`, `src/ahci_command.rs` |
| Operator SMP takes the BSP and the lowest startable xAPIC IDs up to the mask limit. Installed boots recalculate this count at startup. | `src/smp_plan.rs`, `src/operator_policy.rs` and [USERSPACE](USERSPACE.md#operator-boot-and-installed-cpu-selection) |
| ACPI is read as tables only; no AML is interpreted beyond the `_S5` package. | `src/acpi.rs` |

## Ordinary local input

Use `local-input` on an installed or maintenance console. For automatic
CPU selection see [operator boot](USERSPACE.md#operator-boot-and-installed-cpu-selection).
The option requests interrupt-driven USB discovery and a PS/2 keyboard where firmware
reports the controller. Standalone `usb-keyboard` on an ordinary boot
also requests USB discovery. Development, qualification and explicit
protected driver combinations retain their own admission checks.
The installer has a separate policy. The ordinary console exception
supersedes the experimental-only policy above for this keyboard alone.
It grants no storage, audio, or network access.

Before a direct probe the screen says “USB devices are trusted with memory
access on this computer.” Other devices may share access. Interrupt delivery
does not prove filtering or private reset. Add `strict-isolation` to withhold
USB without a protected grant. An explicit target never selects a replacement.
A running or failed remapper never authorizes direct USB. An absent table
or a validated disabled AMD unit can permit direct addressing. Each direct
arm consumes its permission. Recovery checks the platform again after
verified retirement and before enabling bus mastering.

Adding input preserves the storage and network isolation plan. On an AMD
system with a live firmware framebuffer the screen warns that display DMA
will be blocked. The CPU can still write the framebuffer, but scanout may
stop on hardware that needs device memory access. An unnamed controller
may use a restricted domain with trusted neighbors. The console reports
that choice and the lack of independent isolation and reset. Use
`strict-isolation` to refuse this exception. A controller that cannot join
the plan stays off. Optional audio may also stay off.

A keyboard application in a supported HID report descriptor selects an
interface. Boot keyboards use boot protocol after classification. Report
keyboards can use numbered reports and bitmaps. Up to sixteen interfaces
share four device slots on one controller, including any hub slots. Lock
keys and LEDs are per keyboard. A failed LED update leaves typing enabled.
USB keyboards share one text stream in arrival order. A second USB
keyboard can continue an unfinished line, including after unplug. UART
and PS/2 stay separate at line boundaries. Only the primary boot keyboard
supplies the raw event seat. Wait for a command reply to verify service.

Startup can search past an empty controller. On the selected controller
the driver keeps scanning root ports and one level of supported USB hubs
while accepting input. A USB port line identifies each attached device
or says why it was skipped. An idle receiver can stay attached. Replacing
a keyboard clears its modifiers and lock state. A removed hub takes its
children offline. Unrelated keyboards stay usable during these changes.
A failed control transfer retires only that device. An unanswered request
gets one second. The controller must confirm slot retirement before the
driver can reuse buffers. A lost command or controller failure can still
stop service for the controller. A hub that stops answering status requests may require unplugging
the hub or using a direct port. If another keyboard still works, use it.
If the interrupt cannot be retired or fresh DMA storage runs out, restart
the computer. A quiesced input controller can have abandoned reports.
Its stop says nothing about storage completion or filesystem consistency.

## Installed Ethernet without a remapper

On ordinary installed `durable=0 net fsd served` boots the kernel can
supply a boot-local experimental selection for the NIC. This requires a
complete PCI census, readable ACPI with neither IVRS nor DMAR, and no
PCI IOMMU. Serial-selected boots require a unique controller of the
requested storage class, an installed partition and a write selection.
Guided `dma-contain=storage` boots validate the installed profile and
resolve the root separately. NIC selection grants no disk access.

ABSD grants exactly one Ethernet function. Its driver must already
support direct operation without a domain or VM witness (82540EM or I219).
When several functions qualify, the kernel takes the lowest PCI address with link,
otherwise the lowest eligible PCI address, and the console names the port in use.
An RTL8125 never qualifies here. It neither receives a grant nor prevents one. The kernel
prints `NETWORK DEGRADED` with the driver and PCI address before allowing
that function to access all memory. This offers no DMA isolation.
`strict-isolation` withholds both direct selections.

An explicit experimental profile, named domain or fence request, or a NIC family
override retains its own admission rules. A missing or failed device
does not select another adapter. Each boot discovers the hardware again.
A contained network boot collects PCI facts on demand if ordinary
quiescence did not collect them. Discovery does not grant a domain.
