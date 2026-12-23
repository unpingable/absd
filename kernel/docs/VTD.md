# Intel VT-d: what `dma-contain=` means on a DMAR machine (#117)

The guided installer reaches VT-d bring-up under emulation. This is
development evidence only. The closed q35/EDU experiment in
[VTD-Q35.md](VTD-Q35.md) keeps its own parser and claim. No physical
Intel qualification follows from either path.

The reference is the Intel VT-d Architecture Specification revision 4.1
(D51397-016). No Linux or QEMU source is incorporated. **Citations are
unverified:** the section numbers, register offsets and bit positions in
this document and in src/vtd/ were written from memory of that document
and have not been checked against it. The first boot against an emulated
unit is the first check any of them gets.

An independent review (2026-12-03) compared the constants and sequences
with FreeBSD's BSD-licensed driver (sys/x86/iommu, read at 58f13a88). That
is a second implementation, not the Intel document, and agreement with it
proves neither. Where this backend follows it or knowingly departs from it
the text below says "the BSD reference". Three things it left open:

- **Write-buffer flush (open).** After setting GCMD.WBF this backend's
  first version waited for GSTS.WBFS to read clear; the BSD reference waits
  for it to read set (intel_utils.c:348-350). Which is right has not been
  checked against the Intel document, and a flush that returns early leaves
  stale translations cached. Until it is, a unit with CAP.RWBF is refused
  (`write-buffer-flush-unverified`) and no flush is issued at all. The
  closed q35 path (src/vtd_hw.rs) refuses such a unit too (`vtd::Caps`
  decoding fails, `capabilities`) and no longer contains a flush.
- **CAP.ND width.** Read here as three bits (2:0). The BSD reference's
  DMAR_CAP_ND macro masks two (intel_reg.h:153), but its DMAR_CAP_AFL is
  bit 3 (intel_reg.h:152) and its dmar_nd2mask() handles nd 0 to 7
  (intel_utils.c:70-85), which support three. Kept.
- **CAP.FRO width.** Read here as ten bits (33:24). The BSD reference's
  DMAR_CAP_FRO macro masks nine (intel_reg.h:135), but its DMAR_CAP_SPS
  field starts at bit 34 (intel_reg.h:130), which supports ten. Kept.

Neither width is confirmed in the Intel document. Were the narrower ND
right, the domain width would be overstated, which cannot affect the
first 15 nonzero IDs. Were the narrower FRO right, the fault
registers would be looked for 2000h too high: a one-page register window
refuses that (`register-range`), a larger one would not.

## Named target capacity

The planner and the per-boot grants use the same bound as the VT-d driver
registry. The portable storage profile admits up to four AHCI functions,
four NVMe controllers and four polled USB controllers. Each other role
has one slot. Every controller needs an eligible requester, compatible firmware reservations
and sufficient domain capacity. Retired slots stay reserved until reboot.

The SATA and NVMe inventories each keep up to four eligible functions
in scan order and report any excess. NVMe is planned before SATA. This bounds inventory coverage. Adding hardware
above capacity can displace a controller, so check the offered disks.
The controller list never authorizes a write or selects an installed
root. Disk identity, revalidation and confirmation still apply. A failed
probe after admission can still prevent installation. Explicit controller
words remain single-function requests.

Count each unit's distinct reserved requesters as well as target slots.
Above 15 nonzero IDs, optional device selection reads the unit capability
before the inherited-device handoff. The final admission checks all enabled
units again. Memory allocation and hardware startup can still fail. Never
retry a smaller plan after starting hardware.

## Three policies the owner ruled on (2026-12-04)

Each is one named constant with a host-tested alternative. The owner's
ruling of 2026-12-04 (OWNER-QUEUE.md, "one hardware policy, with
backend-specific mechanisms") closes all three.

| | Constant | Ruling | Alternative (kept, tested) |
|---|---|---|---|
| OQ-1 reserved regions | `vtd::select::POLICY.regions` | `KeepForNonTargets`: preserve exactly the required, validated reserved mappings of affected devices; refuse containment of a device with an unresolved requirement; evaluate across the whole requester scope (bridge descendants, requester aliases, segments) and refuse the plan where it cannot be established. Implemented: kept rows for the function and its requester alias, `rmrr-target`, `rmrr-sub-hierarchy`, `rmrr-path`, `rmrr-requester-alias`, `rmrr-not-reserved`, `rmrr-over-device-memory`, and the parser's refusal of any DRHD or RMRR outside segment 0 | `RefuseAny`: any region refuses the whole containment (`rmrr-present`) |
| OQ-2 graphics-only unit | `vtd::select::POLICY.graphics` | `Untouched` only if the unit is independent of the units being activated: no shared requester (each display reaches the units as itself and no other present function, or one of unknown identity, arrives under it, phantom identities included; no function's phantom identities are governed by another unit than its own), no shared reserved region, no device in the scope of both; otherwise the plan is refused (`graphics-unit-not-independent`). When untouched, the unit line and the operator line say `isolation=degraded`, and a `DMAR CONTAIN EXCEPTION pci=...` line names each display left uncontained | `DenyByDefault`: the unit is enabled with every requester blocked but for its region |

OQ-3 (driver names) is closed by the owner's ruling of 2026-12-04:
"Extended names nvme@/xhci@/i219@: BACKEND-INDEPENDENT syntax. An
unsupported selection gives a named refusal, never a different meaning on
AMD and Intel." The provisional `EXTENDED_NAMES`/`OnVtd` constant is gone;
see "Naming a function" below.

OQ-3 also carries the scope rule for a named function on VT-d
(src/vtd/scope.rs), which is wider than AMD-Vi's and is described under
"Naming a function" below.

## The table (src/dmar.rs)

`dmar::parse` reads a whole DMAR: every DRHD with its device scopes, every
RMRR, and the later structure types bounded and counted: ATSR, RHSA,
ANDD, SATC and SIDP must each hold at least their fixed part (8, 20, 9, 8
and 8 bytes per the table definition the BSD reference carries, an ANDD
with one name byte), and the device scopes after an ATSR's, SATC's or
SIDP's fixed part must be whole scopes inside the structure. A structure
type it does not know is skipped by its length, and no plan is made over
it (`unknown-structure`). It
refuses, by name, anything it cannot bound or will not choose a meaning for:
lengths that leave the table or a structure, zero-length structures, a
second unit at one base, overlapping register windows, an INCLUDE_PCI_ALL
unit that is not single and last or that lists a PCI endpoint or bridge
scope (IOAPIC, HPET and ACPI namespace scopes belong there and are kept;
the BSD reference ignores a PCI scope under such a unit, this parser
refuses to choose a meaning for one), one PCI path or
interrupt source named by two units, a segment other than 0, a host address
width outside 32 to 52 bits, and a misaligned or empty reserved region.
Nonzero reserved fields and structures out of numerical order are recorded
as deviations with their offsets. Byte 2 of a device scope is not one of
them: the table definition the BSD reference carries names it a flags
byte, that driver never reads it, and this parser carries it
(`Scope::flags`) without acting on it.

A device scope path is firmware's: start bus, then (device, function) hops.
`Scope::resolve` walks it through a bridge reader the caller supplies, and
refuses a hop that is not a bridge or whose secondary bus does not lie below
its own, a nested bridge whose buses reach past its parent's subordinate
bus (`Nesting`: the two readings disagree, and neither range is known to
be what the bridge forwards), and an endpoint scope whose last function is
a bridge (`EndpointBridge`: an endpoint scope means one requester, a bridge
forwards a hierarchy's). A scope that starts on a bus other than 0 is
bounded by the bridges above that bus, each checked inside its parent's
range up to bus 0 (`dmar::bus_bound`, `StartBus` otherwise), so a range
is never taken as covered on the strength of a bridge the scope does not
name.

## One meaning across both backends

On AMD-Vi, `dma-contain=<driver>@BB:DD.F` enables the unit, blocks every
requester, and gives each named function a domain holding only its driver's
grant; a unit found enabled is refused, a table with IVMD or deviations is
not used, and the boot is one CPU with no interrupt-remapping claim. The
VT-d decisions below (src/vtd/select.rs) keep that meaning. The two places
where they cannot are marked **departure** and are returned as data for the
boot to print.

### Which unit governs a function

The unit whose device scope names the function governs it: an endpoint
scope naming it, or a sub-hierarchy scope naming a bridge above it. If no
scope names it, the INCLUDE_PCI_ALL unit governs it. An explicit scope wins
over INCLUDE_PCI_ALL because that is what the flag means (8.3: the unit
covers the functions no other unit's scope does).

With an INCLUDE_PCI_ALL unit every requester identity has a unit, and the
only unit a plan leaves alone is the graphics-only one, which is named.

A table with no INCLUDE_PCI_ALL unit is planned only when its explicit
scopes cover the machine (steward ruling 2026-12-04; before it such a table
was refused as `no-include-all-unit`). Every function present on segment 0,
from the same configuration-space enumeration the inherited-master check
uses and read inside the plan the registers are then written from, must be
governed by an enabled unit (an endpoint scope naming it, or a
sub-hierarchy scope whose bridge's range holds its bus, resolved with the
same walk and nested bounds as every other scope), or be a display function
of an untouched graphics unit under the independence rule below. Its
requester identity after the bridges above it and each of its phantom
identities must be governed by the same enabled unit. Otherwise the plan
is refused before any register is written:

    DMAR CONTAIN REFUSED stage=plan reason=uncovered-function pci=BB:DD.F cause=CAUSE registers=unwritten

`cause` is `no-unit`, `requester-alias`, `phantom-requester`,
`not-enumerable` or `hotplug-range`. The rule fails closed on what it
cannot enumerate: a function whose bus is not reached from bus 0 through
one claiming bridge per bus with nested ranges, or whose header is neither
an endpoint's nor a PCI-to-PCI bridge's (a CardBus bridge's buses are not
walked), is `not-enumerable`; a platform PCI segment other than 0 (in MCFG)
refuses as `uncovered-function segment=SSSS`; and a hot-plug capable bridge
(PCI Express Slot Capabilities Hot-Plug Capable, or a Standard Hot-Plug
Controller capability) whose secondary..subordinate range is not wholly
inside one enabled unit's sub-hierarchy scope is `hotplug-range`, so a
device added later cannot land outside translation.

Residual, disclosed: a function firmware hides from configuration space
(a disabled or hidden chipset function that can still master) is invisible
to this enumeration. The INCLUDE_PCI_ALL unit translated it whether seen or
not; an explicit-scope plan does not, and nothing here can show it is
absent. Hot-add onto the root bus by a platform mechanism (ACPI, not a
bridge's slot) is not seen by the hot-plug check either.

Refused for every plan, the census included, before any function is asked
about: any requester scope of any unit that cannot be walked
(`scope-path`), since what it covers is then unknown; and resolved scopes
of two units that overlap, one naming a function the other's covers or two
bridges' bus ranges intersecting (`ambiguous-unit`). Two different literal
paths to one function are caught here; the parser compares literal paths
only. A nested bridge wider than its parent and an endpoint scope ending
at a bridge do not resolve, so they refuse here too.

Every unit's register window must lie below the processor's physical
address width (CPUID 80000008h), checked before any plan and before the
closed observer maps its unit (`unit-beyond-cpu-address-width`). The
DMAR's own host address width does not bound the processor's, and a
mapping above it would set reserved page-table bits and fault on the
access, before the unit could be refused.

### Which units are brought up

Every unit is enabled with every requester blocked, whether or not it
governs a target, so that "every requester is blocked" holds across units.
The plan is all-or-nothing: a refusal for any unit or region means no unit is
enabled.

**Departure: the graphics-only unit.** A unit that is not INCLUDE_PCI_ALL
and whose every PCI scope is an endpoint that is a present display-class
function is left untouched: not programmed, not enabled. Intel clients give
the integrated GPU a unit of its own, and the firmware framebuffer the
console draws on is scanned out by that GPU from memory its reserved region
describes. Whether scan-out survives a blocked or remapped graphics unit is
unestablished for Intel hardware; on AMD the answer was observed (the
console survived with the display blocked) before the display was blocked
there. Until an Intel machine shows the same, the unit is left as firmware
set it and the boot says so: the display function remains an uncontained
bus master. A target governed by that unit is refused (`graphics-unit`).

A display function governed by a unit that is enabled (a machine without a
dedicated graphics unit, or a discrete card) is blocked like any other
requester, as on AMD, apart from any reserved region it has.

### Reserved memory regions

A region (RMRR) is memory firmware says a function must keep reaching.

- An explicitly named **target** with a region is refused (`rmrr-target`).
  A region over a bridge names everything below it. The automatically
  discovered USB console below can keep a validated endpoint reservation.
- **Departure:** a function that is not a target, is named by a region, and
  is governed by a unit this boot enables keeps read-write identity access
  to exactly that region, in a domain of its own, and nothing else. Without
  it, enabling the INCLUDE_PCI_ALL unit would cut firmware's USB handling
  off from its memory on every client that has one, with consequences
  (legacy keyboard emulation, SMM handlers) the kernel cannot observe. The
  region must be wholly firmware-reserved in the boot memory map
  (`rmrr-not-reserved` otherwise), so the map exposes no RAM the kernel
  allocates. "Reserved" also describes device memory, so the region is
  refused (`rmrr-over-device-memory`) if any byte of it lies in a
  remapping unit's register window (every unit in the table, enabled or
  not), in FEC0_0000h to FEEF_FFFFh (IOAPIC, HPET, chipset registers, the
  local APIC and the interrupt message range), in the configuration space
  MCFG describes, in the boot framebuffer, or in what a PCI memory BAR of
  any present function could decode. BARs are not sized (that writes
  them): a BAR based at B is taken to reach up to B's lowest set bit, the
  most a naturally aligned BAR can. Not excluded, because nothing gives
  them to the kernel yet: local APIC or IOAPIC pages a MADT places outside
  that window, and bridge windows no BAR falls in. ECAM is excluded only
  when an MCFG was read. AMD-Vi's equivalent (IVMD) is refused outright;
  an Intel client always has regions, so the same rule would refuse every
  one.
- A region's function may reach the units under another requester ID: a
  conventional PCI device below a PCI Express to PCI bridge is seen as the
  bridge's secondary bus, device 0, function 0, and one below a
  conventional PCI-to-PCI bridge as that bridge. The walk is FreeBSD's
  `iommu_get_requester` (sys/dev/iommu/busdma_iommu.c, lines 108-243),
  `vtd::select::requester_of`. The kept row names both identities
  (`Identity { function, requester }`), and both get a context entry in
  the requester's domain, so devices behind one bridge share one domain
  (the hardware cannot tell them apart). The region is refused
  (`rmrr-requester-alias`) when the identity is not known (a bus that no
  single bridge claims) or is governed by another unit than the function,
  and (`rmrr-target`) when a target shares it. Every function that
  arrives under one identity shares its domain, so each must need exactly
  the regions that domain holds: a present function with none, or with
  others, refuses the plan (`rmrr-shared-requester`; owner ruling
  2026-12-04, exactly the required mappings). The console's `KEPT` lines
  are one per context entry.
- A PCI Express function with phantom functions enabled (Device Control
  bit 9, with Device Capabilities bits 4:3 giving how many function-number
  bits) may issue requests under further requester IDs on its own device
  (`vtd::select::phantoms`; every function number sharing its low bits,
  without relying on the specification's limits on which numbers are
  used). The planner does not build a context for each: a region's
  function with phantom functions enabled under an enabled unit refuses
  (`rmrr-phantom-functions`); a phantom identity equal to a region's
  requester counts as a function arriving under it (`rmrr-shared-requester`
  unless its regions match); one equal to a target refuses
  (`phantom-requester`); and one governed by another unit than its
  function makes a graphics unit dependent. A named target with phantom
  functions supported refuses in `scope::admit` as before. FreeBSD's DMAR
  code has no phantom handling to follow.
- A region whose function is behind no enabled unit (the graphics unit's)
  needs nothing.
- A region for a whole sub-hierarchy under an enabled unit is refused
  (`rmrr-sub-hierarchy`): its requesters are not a bounded list. This
  does not depend on which unit governs the bridge itself: whatever below
  it no other unit names is governed by an enabled unit (the
  INCLUDE_PCI_ALL one, or, without it, the one coverage requires). (A bridge can no longer be governed by the untouched
  graphics unit at all: only an endpoint scope could name it there, and an
  endpoint scope ending at a bridge does not resolve.)
- A contained function with no region gets no identity map.

**No region is discarded** (owner rule, 2026-12-03: a successful firmware
handoff does not, by itself, establish that an Intel DMAR reserved-memory
region can safely be discarded; that needs its own justification). Every
scope of every region ends in exactly one of three ways: a plan row
`Identity` for the non-target function it lists, through the enabled unit
that governs it; a plan row `Outside` when that function is behind no unit
this boot enables; or a refusal of the whole plan. None is omitted, and
none is dropped because firmware has finished with the machine. Under
`RefuseAny` every region refuses. `no_reserved_region_is_ever_dropped_from_a_plan`
in src/vtd/select/tests.rs checks this over several tables, target sets
and both graphics policies, including devices behind PCI bridges whose
requester identity it writes out independently of the planner's walk; the
mutant `vtd_rmrr_dropped`, which drops a kept row, and
`vtd_rmrr_alias_ignored`, which keeps the row for the device's own
identity only, fail it. The session test
`a_region_behind_a_pci_bridge_reaches_its_device_under_the_bridge_alias`
sends the device's requests under the alias through the model unit. Discarding a region would need its own
justification and an owner decision.

### Unit state and capabilities

Read before anything is written (`select::admit_unit`):

| Found | Decision | Why |
|---|---|---|
| Translation enabled (GSTS.TES) | refused | Unknown tables and possibly live translations; replacing a root table under running devices is not something this backend can bound. Same as AMD-Vi. |
| Queued invalidation enabled | refused | The queue is firmware's. |
| Interrupt remapping enabled | refused | Interrupts are outside this backend. |
| Advanced fault logging enabled (GSTS.AFLS) | refused | `advanced-fault-log-enabled`: faults would go to a log this backend does not read (it polls the primary fault records), and every Global Command write would carry the enable. |
| Protected memory regions requested (PMEN.EPM) or in effect (PRS) | refused | DMA is already being filtered by a mechanism the kernel does not own. The BSD reference turns them off; whoever enabled them chose what DMA may not reach, and undoing that is not a default. |
| Root pointer set, translation off | accepted | It is replaced and invalidated before translation is enabled. |
| Neither 39-bit nor 48-bit tables | refused | Only 3- and 4-level second-level tables are built. Four levels are used when offered, three otherwise. |
| RWBF set | refused | `write-buffer-flush-unverified`: the completion polarity of the flush is an open question (top of this document). |
| ECAP.C clear (table walks do not snoop) | handled | Every root, context, page-table and queue-descriptor write is written back from the processor cache (CLFLUSH) at once, before the register write that lets the unit look; new frames are written back as allocated. FreeBSD's dmar_flush_*_to_ram (intel_utils.c:224-255). That queue reads do not snoop either is assumed, not checked. |
| Caching mode | handled | Every change is followed by context and IOTLB invalidation; DomainID 0 is never used. The register interface is used even where a queue is offered. |
| Too few DomainIDs, ND = 7 | refused | One domain per target and per function keeping a region. |
| Fault or IOTLB registers outside the declared window, over fixed registers or each other | refused | |

## The unit (src/vtd/unit.rs)

The register sequence is written against a register-access seam and tested
against a scripted model of one unit; the model is a reading of the
specification, not an emulator.

Bring-up follows the BSD reference's order (intel_drv.c dmar_attach):
write the legacy root table address and read it back; set the root pointer
and wait; invalidate the whole context cache, then the whole IOTLB, through
the registers, checking that the unit reports global granularity; clear
every fault record and fault status bit firmware left (they are refused,
`preexisting-fault-status`, only if they will not clear); open the invalidation queue
where it is used; only then enable translation and wait. Three things
differ from that reference, each for a stated reason: the fault event
interrupt is masked and read back first, because nothing handles it and no
later step may raise it; a queue just opened runs one batch before
translation is requested, so a queue that does not process refuses the
boot while requests still pass; and protected memory found requested or in
effect refuses the unit. Every wait is a bounded number of status reads,
and each step that does not complete has its own refusal. Global Command
writes carry the enables already in Global Status and none of its one-shot
bits.

A non-snooping unit is refused (`cpu-cannot-write-back`) where the
processor lacks CLFLUSH (CPUID.01H:EDX bit 19); the kernel steps a new
frame's write-back by the line size CPUID.01H:EBX[15:8] reports, and
issues no CLFLUSH where the instruction is absent.

Every table write goes through `unit::Visible`, which writes the entry's
cache line back to RAM when the unit's ECAP.C is clear. The session model
gives such a unit a view of RAM apart from the processor's and records a
violation for any register write made while a table write is still only
in the cache.

The table helpers (`unit::map`, `attach`, `detach`) are crate-private: the
only callers are the session's grant and revoke, which validate, attach
with the present half last, and invalidate before reporting success, and
withdraw then invalidate. The kernel's `expose` checks the pages
(`vtd::service::check_grant`) before it asks the session for a grant.

The root table starts with no entry present, which blocks every requester
behind the unit. A grant builds a second-level table of 4 KiB leaves with
read and write permission per page (three or four levels as the unit
offers), then writes the function's context entry with the half holding the
present bit last, then invalidates globally. Withdrawal clears the present
half first and invalidates. Faults are read from the primary fault records
and cleared; overflow is reported, and is terminal (below).

Once translation is on, invalidation uses the queue where the unit offers
it (ECAP.QI) and is not in caching mode, and the registers otherwise; the
caching-mode rule is the BSD reference's (intel_qi.c dmar_init_qi). The
queue is one zeroed page of 256 descriptors,
programmed with both head and tail offsets verified zero (bits 18:4).
After a bounded wait for QIES, the active address, size and descriptor
width must match before the first tail advance. An implementation can
expose the active base only after enable, as in the
[QEMU 10.2.1 register model](https://github.com/qemu/qemu/blob/v10.2.1/hw/i386/intel_iommu.c#L3396-L3409).
Allocation, frame bounds, IQT, IQH and IQA failures report
`queue-allocation`, `queue-frame-address`, `queue-iqt-nonzero`,
`queue-iqh-nonzero` and `queue-iqa-readback` respectively.
A failed active readback leaves translation unrequested. The operator
attempts queue disable and reports any unconfirmed stop. Each batch is its descriptors followed by a wait descriptor carrying
a fresh status value; the batch has completed only when that value appears
in the status word, the head has reached the tail, and no queue error is
set, all inside the bound. Each poll of that wait reads a register. A
queue error or a timeout is a refusal, and after bring-up it loses the
unit (below). A unit that firmware left in queued-invalidation mode is
refused.

Before any table is prepared, every function still bus-mastering from
before the kernel (`dma.rs` inherited masters) is judged
(`vtd::select::inherited`, the owner's rule: clear bus mastering only
after legitimate ownership and confirmed quiescence). Nothing is cleared
here, since no driver has claimed anything yet and a name is not custody.
A function behind the untouched graphics unit is left on; any other, a
named target and a function keeping a reserved region included, refuses
the boot before anything is written (`inherited-bus-master`, with its
address). A reserved region bounds its master only once the unit
translates, and nothing bounds it while the tables are built (Codex
vtd-contain r4 #2), so a kept-region master no longer continues.

A display function (`bind_admit::is_display`, the classification the bind
quiesce and the AMD-Vi operator use) mastering behind an enabled unit is the
exception, the same hardware policy as AMD-Vi (coordinator ruling
2026-12-04): it is left as found, Bus Master Enable untouched, and gets no
context, so the deny-by-default unit blocks its DMA (`display=blocked`). Not
when it is a target, keeps a reserved region, or shares a requester identity
(its own, a bridge alias, or a phantom one) with a target: those refuse as
above. The untouched graphics unit is unchanged. Disclosed effect:
the firmware console on that display can stop once the IOMMU unit is
enabled (scanout fetched from a firmware framebuffer in memory is DMA the
unit blocks). Some displays keep working. The boot continues either way. The operator line, printed
on the screen at once and on serial before the unit is enabled:

    DMA CONTAIN DISPLAY display=blocked pci=BB:DD.F bme=on-left-as-found grant=none
    NOTICE: the firmware console on display BB:DD.F may stop once the IOMMU unit is enabled; this boot continues.

## The session (src/vtd/operator.rs)

`Session::bring_up` applies a plan to every unit in three phases, and the
order is the property: (1) every unit to be enabled is mapped, read and
admitted, and nothing is written; (2) every root table is built, with a
domain and context entry only for each function keeping a region; (3) each
unit in turn gets its root pointer, invalidations, queue and translation
enable. A failure in phase 1 or 2 leaves every register as found. A
failure in phase 3 turns translation and the queue off again on every unit
this boot wrote, including the one that failed, restores the fault event
control found, and reports how many units would not read back off
(`units-stuck-on`); it never reports success for a unit it could not
confirm. It does not put a written unit back as found, and says so: the
root table address and latched root pointer, the queue address and the
cleared fault log stay this boot's (`translation=off
left-changed=root-pointer,queue-address,fault-log`). The values found are
not known to be ones the unit would take back, and with translation and
the queue off none is consulted. `translation=as-found` is printed only
when no register was written; it does not say off, since the refusal may
be that firmware left translation on.

A grant adds one function's context entry and a table holding exactly its
pages, keyed by bus, device and function: another function of the same
device has no entry. Revocation clears the entry and invalidates before
anything is reused; nothing is ever freed (the table memory seam can only
allocate, and granted pages are driver statics kept after retirement). A unit whose invalidation stops completing after
bring-up is lost: nothing further is granted, and the operator's terminal
transition clears bus mastering on every target while translation stays
on.

The terminal transition (`Session::withdraw_all`) also withdraws every
live grant's context entry, whatever its unit's state, and has each unit
that still takes commands invalidate once; a target whose bus mastering
reads back on then reaches nothing. Translation is not turned off: that
would pass every requester untranslated. Contexts whose unit did not
confirm the invalidation, at the terminal or at an earlier revocation
whose invalidation failed, are counted and printed
(`contexts=withdrawn-in-memory-cache-unconfirmed`): the entry is gone from
memory, but the unit may still use its cached translation, so it is never
reported withdrawn. A revocation withdraws the context in memory whatever
the unit's state. Each target's own stop record carries what R3 left for it
(`r3=confirmed`, `r3=blocked-unconfirmed`, `r3=left-translated`,
`r3=never-exposed` or `r3=not-held`), the same words on both backends
(Codex review r1 #1); on AMD-Vi the terminal transition now also writes each
retired target's DTE blocked and invalidates on a unit that still takes
commands, rather than leaving the grant's DTE.

Fault records are read by polling, attributed to a target by requester
identity, and cleared. A dropped record is terminal, as on AMD-Vi
(`vtd::service::after_read_out`): primary fault overflow, or more records
than one read-out keeps, ends every target of the boot
(`DMA CONTAIN TERMINAL reason=fault-overflow`), because the fault that was
not recorded may be a target's and a target that faults must be revoked.
Requesters stay blocked throughout. The cost is known and not solved: a
unit with one fault record (an Intel client's) behind a blocked master
that faults without pause overflows at once, and that boot's targets end.
Nothing here quiets such a master; clearing bus mastering on a function no
driver claimed is a policy this backend does not take on its own. A
census boot has no target, so it reports `records-dropped=yes` and goes
on.

What the operator decides without hardware lives in src/vtd/service.rs,
where host tests reach it: the read-out and its verdict, the forbidden
transfer's fault match, and the grant check (no page of a table, a queue
or the canary, none another target holds).

## Naming a function (src/dma_contain.rs, src/vtd/scope.rs)

`dma_contain::parse` and `check_options` are unchanged. `parse_named`
accepts the same grammar plus `nvme@`, `xhci@` and `i219@` on every
machine (`nvme@` and `xhci@` are in the AMD-Vi word itself since the
nvme-contain and xhci-contain lanes). `admit_names` then refuses, by name, a
driver the routed backend has no operator path for: `i219@` on AMD-Vi (or
with neither table), `xhci@` on VT-d. The line is `DMA CONTAIN WORD REFUSED
reason=driver-not-on-backend driver=<name> backend=<amd-vi|vt-d>`, never
`unknown-driver`.

A named function is admitted by `vtd::scope::admit` over the facts the
AMD-Vi scope reads. Its identity is its class code (plus Intel's vendor for
`i219`, and the pinned identity for `rtl8125`): the driver's own match
decides which devices it drives. Phantom functions, ATS, PASID, page
requests and SR-IOV refuse. Below bus 0 the AMD-Vi shape is required: a
PCIe endpoint alone on its bus under a root port. On bus 0 a function is
accepted with devices beside it and functions in its own device, because
an Intel client's SATA, xHCI and Ethernet are root-complex functions with
siblings; each sibling has no context entry and is blocked, but that the
device never issues a request under a sibling's identity is not verified,
and the console says `sibling-routing=unverified`.

Drivers: AHCI and RTL8125 use the calls they already make. NVMe and Intel
Ethernet ask for a domain holding their whole static DMA surface just
before they arm (NVMe: its six pages; Intel Ethernet: two rings and 24
buffer pages, transmit buffers read-only; a const assertion in
src/i219_device.rs keeps each buffer area a whole number of pages, so the
page count the grant uses cannot silently drop a part page).

The installer and installed console may add **polled xHCI controllers**
under device trust. Each accepted PCI function has its own DMA grant,
fault attribution and stop record. Only one controller can use a USB
reserved-memory exception. A controller needing none leaves it available. Further controllers must fit the
existing reservation plan without that exception. Both print the memory access warning and the
`strict-isolation` boot hint together. Strict isolation skips this addition
and refuses VT-d keyboard input before probing. An explicit
`dma-contain=xhci@BB:DD.F usb-keyboard` still gets the backend refusal
above. That request never selects the trusted console.

The console maps its own rings, buffers and scratchpad pages. With a
validated USB RMRR, its requester must be private and direct. The unit
starts with just the reserved pages. A second root has the same reserved
pages plus the keyboard grant. Publication switches roots with bus
mastering off and invalidates before arm. Revoke, terminal withdrawal and
failed publication restore the reserved-only root. A failed invalidation
leaves withdrawal unconfirmed. No storage grant changes.

Polled input has no interrupt route to drain. The installed console stops
both polled slots synchronously before process completion, including an
orderly restart. The installer exits directly through the kernel shutdown
path. Each path withdraws mapped grants before the controller stop and
uses the ordinary stop authority for an unremapped keyboard.

The DMA seam needs no policy-row change for these: `NVME`, `XHCI` and
`I219` in src/dma_policy.rs are `Unavailable(NoBackend)` with no witness,
the shape of `AHCI_BLOCK`, which the seam treats as contained exactly
while a registration for that function and owner is live.

## Choosing the backend

`select::backend` picks AMD-Vi when the ACPI root lists an IVRS and no DMAR,
VT-d when it lists a DMAR and no IVRS; `select::route` turns that into the
operator to enter (both tables: the VT-d operator, which refuses). Both are
host-tested. src/contain.rs asks once, in `enter`, and from then on hands
every operator call to one backend.

With an IVRS, with neither table, or with an unreadable root, every call
goes to the AMD-Vi operator's function of the same name with the same
arguments. Such a boot differs from before in three observable ways: the
RSDP and root table are read once more before `DMA CONTAIN START` (memory
reads, nothing printed); each operator call tests one flag; and a word
naming `nvme`, `xhci` or `i219` is refused at `enter` rather than at the
parse. A root listing both tables is refused
(`DMAR CONTAIN REFUSED stage=backend reason=ivrs-and-dmar`) and takes the
refusal path; before, the IVRS was used.

## The VT-d operator's console

Lines the AMD-Vi operator prints for a target (`DMA CONTAIN TAKEN`,
`DMA CONTAIN pci=`, `REFUSED`, `STOPPED`, `RETIRED`, `TERMINAL`, `CHECK`,
`EVIDENCE`) keep their names. Unit lines are new and prefixed
`DMAR CONTAIN`:

```
DMAR CONTAIN UNIT index=1 state=enabled levels=4 invalidation=queued domain-bits=8 caching-mode=0 fault-records=1 requesters=blocked
DMAR CONTAIN UNIT index=0 state=untouched-graphics display=uncontained-bus-master isolation=degraded policy=owner-20261204
DMAR CONTAIN KEPT pci=00:14.0 unit=1 domain=1 access=reserved-region-identity-only policy=owner-20261204
DMAR CONTAIN OPERATOR units-enabled=1 untouched-graphics=1 isolation=degraded kept-regions=1 interrupts=not-remapped env=bare-metal qualification=none
DMAR CONTAIN REFUSED stage=bring-up reason=... units-written=N units-stuck-on=M translation=off left-changed=root-pointer,queue-address,fault-log
DMAR CONTAIN REFUSED stage=inherited reason=inherited-bus-master pci=00:14.0 bme=on-left-as-found registers=unwritten
DMAR CONTAIN REFUSED stage=inherited reason=inherited-bus-master pci=00:1f.6 bme=on-left-as-found registers=unwritten
DMAR CONTAIN FAULT-OVERFLOW records-dropped=yes record=incomplete requesters=still-blocked next=terminal
DMA CONTAIN TERMINAL reason=fault-overflow contexts-withdrawn=1 contexts-unconfirmed=0 contexts=withdrawn other-events=N record=incomplete qualification=none
DMAR CONTAIN UNIT-LOST index=1 reason=... cached-entries=not-known-withdrawn
DMAR CONTAIN FAULT unit=1 requester=00:1f.2 address=0x... access=write reason=0x05
```

`UNIT-LOST` says `cached-entries=not-known-withdrawn` because a unit that
stopped completing invalidations may still hold a context entry the
kernel cleared in memory: a function whose grant was refused or revoked at
that moment may reach its own granted pages, and nothing else, until bus
mastering is cleared by the terminal transition that follows. Such a
grant or revocation is kept as a record the unit did not confirm, and the
terminal transition counts it in `contexts-unconfirmed`: a grant whose
first invalidation failed is never reported withdrawn (Codex round 4,
item 4), and the function is not granted again this boot.

On any refusal no driver arms and the boot continues. Bus mastering is
left as found on every function (`DMA CONTAIN INHERITED-BME closed=0
left=N path=refusal custody=none`): no ownership is established, so the
AMD-Vi refusal sweep is not reused here.

## Discovery report

A boot that reports ACPI (`acpi`, or any `dma-contain=` boot) and whose root
lists a DMAR prints the table as parsed and what a zero-target plan would
do, and nothing else changes:

```
DMAR TABLE address=... length=... haw=39 flags=0x1 units=2 regions=2 deviations=0 skipped=atsr:0,...
DMAR UNIT index=0 base=0xfed90000 window=0x1000 include-all=0 scopes=1 census-action=untouched-graphics
DMAR UNIT index=1 base=0xfed91000 window=0x1000 include-all=1 scopes=2 census-action=enable
DMAR REGION index=0 base=... limit=... scopes=1
DMAR REGION-PLAN region=0 pci=00:14.0 census-action=identity unit=1 requester=00:14.0
DMAR RESULT structure=valid census-plan=ok registers=unread dma-admission=none qualification=none
```

A table the parser refuses prints `DMAR REFUSED class=... reason=...`; a
plan refusal prints `census-plan=refused reason=...`. No unit register is
mapped or read. A boot without a DMAR prints none of these lines.

## Not claimed

Interrupt remapping is out of scope. A contained function's MSI writes are
not checked against anything; with translation enabled and interrupt
remapping off, requests to the interrupt address range are delivered as
compatibility-format interrupts (chapter 3, "Handling Requests to
Interrupt Address Range"), so MSI keeps working and a contained
device can raise any vector. The operator prints `interrupts=not-remapped`
on its report and on every grant. SMP is out of scope, as in the AMD-Vi operator: every `smp-*` word
conflicts with `dma-contain=`. DMA before kernel entry, settlement of
in-flight transactions, reclamation, ATS, PASID and scalable mode are not
addressed.
