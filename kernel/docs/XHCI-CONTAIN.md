# xHCI quiescence and containment

Driver admission and deliberate nonbinding share the firmware handoff
and quiescence checks. A recognized device can still belong to firmware.
Clearing bus mastering alone cannot establish that previous DMA has
settled. Unresolved devices preclude a claim of system-wide isolation.

Nothing in this document has run on hardware or under QEMU. Host tests and
builds ran on a build host. Read every "does" below as "is written to do".

## 1. Quiescence (`src/xhci_quiesce.rs`)

One sequence, used by the bound driver (its steps) and by deliberate
non-binding (the whole sequence):

1. As found: USBCMD and USBSTS read. All-ones: `Unresolved(NotResponding)`,
   nothing written.
2. USB Legacy Support handoff when the capability exists (the existing
   `xhci_legacy::handoff`, bounded): OS semaphore requested, BIOS semaphore
   observed clear, SMI enables cleared and read back. Firmware that does not
   release: `FirmwareRetained`, request withdrawn, nothing else written.
   Contradictory or stuck semaphores: `Unresolved(Handoff)`.
3. Ownership is re-read before every later write: lost means
   `Unresolved(OwnershipLost)` and no further write.
4. CNR clear (bounded) or `Unresolved(NotReady)`.
5. Run/Stop cleared, HCHalted read back (bounded) or `Unresolved(Halt)`.
6. Optional HCRST (bounded) or `Unresolved(Reset)`.
7. Idle confirmed: RS=0, HCH=1, CNR=0, HSE=0, HCE=0, ownership held; else
   `Unresolved(NotIdle)`.

After any non-`Quiesced` result the module writes no USBLEGSUP,
USBLEGCTLSTS or USBCMD register and leaves Bus Master Enable alone (the
handoff has already withdrawn ABSD's own semaphore request, where it made
one). The non-binding caller may then restore PCI COMMAND memory decode, if
ABSD turned it on to read the registers; that is the only later write. The bound
driver's `ready`, `halt`, `reset` and handoff now call these functions; the
register accesses, bounds and console lines are the same as before (commit
2025e8af; evidence in the lane's READY-NOTE).

Deliberate non-binding (`xhci::quiesce_unbound`, boot word `xhci-quiesce` for
qualification): Bus Master Enable is cleared only on `Quiesced`, therefore only
after HCHalted was read; otherwise it is left as found and the controller is
reported `isolation=degraded`:

    XHCI UNBOUND bdf=BB:DD.F outcome=quiesced|firmware-retained|unresolved [reason=...] bus_master=cleared|stuck|was-clear|left pci_command=XXXX isolation=kept|degraded

HCHalted says the controller stopped executing; it is the strongest signal
the xHCI register set gives, but it is not a proof that every write the
controller posted before halting has reached memory (HOLES H-SETTLE).

## 2. Contained xHCI under AMD-Vi (`dma-contain=xhci@BB:DD.F usb-keyboard`)

The keyboard boot path (`usb-keyboard`) probes the controller as before. In a
`dma-contain` boot, after the handoff and the driver's read-only checks and
before bus mastering is ever turned on:

1. The controller is halted and the halt read back (`xhci_quiesce::halt`).
2. `contain::take(Xhci)`: scope (class 0C0330h; physical shape or, in
   `contain-qemu-fixture` builds only, QEMU's qemu-xhci on bus 0; no sibling
   function accepted), Bus Master Enable cleared and read back with the DTE
   still blocked, ordering bits corrected.
3. The grant is built by `xhci_grant::grant` from the driver's own page list
   (`pages(set)`) and the scratchpads the controller asked for, and published
   through `contain::expose` (domain 4), then `contain::admit`.
4. The driver programs `CONFIG.MaxSlotsEn` to the lesser of four and the
   controller's `HCSPARAMS1.MaxSlots` and checks readback. Bus mastering
   goes through `dma::arm(XHCI)` and requires the live controller registration.

### Grant contents and bound

| page | access | scope |
| --- | --- | --- |
| DCBAA | R | controller |
| command ring | R | controller |
| event ring | RW | controller |
| ERST | R | controller |
| input context | R | controller, shared by serialized commands |
| Scratchpad Buffer Array | R | controller, if present |
| scratchpad buffers 0..n-1 | RW | controller, n = HCSPARAMS2 count, n <= 64 |
| output (device) context | RW | each of four slots |
| EP0 transfer ring | R | each of four slots |
| EP0 data page | RW | each of four slots |
| interrupt-IN ring | R | each of four slots |
| interrupt-IN report page | RW | each of four slots |

One xHCI PCI requester ID covers every USB slot. The IOMMU grant includes
all four ABSD-owned slot page sets even if the hardware enables fewer
slots. Idle slots are DMA-reachable within that controller's grant. Slot
identity, endpoint admission and generation checks are driver rules.
The DMA containment boundary is the controller.

The grant contains 37 pages with no scratchpads and 38 plus n otherwise,
up to 102 pages. xHCI uses this limit through `Driver::grant_limit`.
Ordinary AMD-Vi and VT-d targets use their existing 32-page admission
limit. VT-d refuses xHCI under the current binding policy. Its grant storage
uses the 32-page limit enforced by the VT-d service.
Page validation still checks alignment, reach, the reserved ranges and MSI
window, and disjointness from IOMMU tables and other targets' grants.
The pages are kernel-image statics reserved from the frame allocator.
The page-table cost is at most 2 + pages frames below 1 GiB, 104 in the
worst case and typically 3 or 4 for the packed statics. The host test
`a_full_grant_costs_at_most_its_stated_table_frames` exercises that bound.

### Slot lifecycle

With `usb-keyboard usb-pointer=mouse`, a controller can bind a USB boot
keyboard and one relative boot mouse in separate slots. The contained
QEMU fixture also enables mouse selection. The driver selects HID boot
protocol and forwards signed motion and held buttons to the active
foreground display Session. The display grant and foreground generation
govern delivery. Controller commands share one command ring and input
context. Each slot has its own endpoint ring and buffer.

A Transfer Event's Slot ID and endpoint select a live generation and an
enabled endpoint. An event for a Free slot or an unconfigured endpoint
quarantines the controller. A consumer validates its generation before
touching slot storage and checks that the event names the outstanding TD.

Slot retirement leaves EP0 idle after consuming its last control TD's
status event. A running mouse endpoint with an outstanding TD requires a
matching successful Stop Endpoint receipt. xHCI 1.2 section 4.6.9 requires
a forced Stopped Transfer Event on 1.0 and later controllers; Appendix G.2
makes it optional only for 0.96. Retiring the TD after the matched Stop even
when its transfer event is absent goes beyond that requirement solely under
the owner's 2026-12-12 device-trust ruling. Until Disable Slot completes, a
normal, short or stopped completion for the retired TRB is consumed as stale.
The Disable receipt orders after events already posted for the slot, clears
the tombstone, clears the DCBAA entry, initializes the pages and advances the
slot generation. A successor's event can therefore never match the retired
generation, even at the same TRB address. An event before the Stop receipt
instead retires the TD directly. A matched halting completion consumes the TD
and requires Reset Endpoint. The driver serializes those commands and
consumes their completions before Disable Slot. The evidence is
DEVICE-REPORTED under DEVICE-TRUST. The pages stay in the controller's
reserved set. An ambiguity on a positively routed live mouse Transfer Event
quarantines and reserves that slot alone. A command completion gets that
scope only for Context State Error (code 19) on the exact live mouse slot
and Stop Endpoint DCI that the driver independently observed Stopped or Halted.
A halt observed while that Stop is pending leaves the issued command intact.
If it completes with code 19, the driver quarantines the mouse slot and keeps
its pages reserved. Context State Error can also describe an invalid slot
state, so its code alone is insufficient. TRB Error (code 5), Command Ring
Stopped, Command Aborted, every other command failure, an unrouted event,
a stale-generation event, unknown command identity and lost controller
ownership quarantine the controller because shared attribution or command-ring
integrity is no longer established.

When the bound mouse's root port disconnects, the runtime fences pointer
delivery and submits
its retirement commands through the same bounded event pump as keyboard
transfers. The keyboard remains bound and can complete reports while those
commands are pending. `XHCI SLOT RETIRED` records the mouse Slot ID and port
after the disable completion and software cleanup.

### Full-speed isochronous OUT

The transport accepts a UAC1 class selector supplied by the USB audio lane.
It visits a full-speed root-port device's complete configuration, then accepts
a checked endpoint, configuration and alternate requests, and optional
three-byte sampling-frequency data. A successful bind owns one slot with
one isochronous OUT endpoint. Bandwidth and resource refusal retire that
candidate while keyboard and mouse remain available.

Each slot has four statically granted payload pages. The first page can
receive HID data. The other three are device read-only. Isochronous OUT
copies 64 packets of 192 bytes into these pages, with 16 packets per page
and one TRB per packet. The format is little-endian signed 16-bit stereo
at 48 kHz. The controller gets its complete grant before it starts.
USB binding, PCM submission, restart and retirement use that same grant.

The initial or restarted TD uses SIA. On controllers with Contiguous
Frame ID capability, following TDs use explicit Frame IDs calculated
from MFINDEX and checked against the scheduling threshold before
publication. Controllers without that capability use SIA throughout.
An IOC at least every eight TDs returns transmit credit. Missed service
and underrun are counted in transport status, and a restart waits for
outstanding completions before publishing the next batch. The watchdog quarantines the controller if an outstanding TD makes no
completion progress for 250 timer ticks. Ambiguous transfer completions
also quarantine. Controller stop fences all consumers.

Foreground revocation fences submissions before Stop Endpoint. The driver
consumes the matching Stop completion and submits Set TR Dequeue Pointer.
It waits for the matching dequeue completion before discarding the old
queue and initializing the ring and payload pages with doorbells fenced.
That DEVICE-REPORTED completion allows the next foreground lease to use
the endpoint or permits Disable Slot for a disconnected audio device.

The audio class uses `iso_out_status`, `submit_iso_out` and
`close_iso_out` under the BSP kernel lock. It owns PCM authorization
and passes the exact live slot handle for submissions and close.
Submission returns the count of whole packets accepted, including zero
for backpressure. Close immediately fences submissions, then the pump
confirms Stop Endpoint and Disable Slot before reclaiming this boot's
slot. Automatic re-enumeration and rate feedback are outside this transport.

### Interrupts

The xHCI's DTE remaps interrupts through its own 512-entry table, as every
operator target does. For the xHCI one entry is written: index D0h (the MSI
data the driver programs is vector D0h, and a remapped fixed message's data
bits 10:0 index the table) delivering vector D0h to the BSP; every other entry
stays zero (target abort). The indexing rule is from knowledge and the same
rule the enforced boot's own grant relies on; it is unverified against the
specification text here (no copy of the AMD I/O Virtualization Technology
specification is in this tree; HOLES H-IRTE). QEMU 10.2.1's amd-iommu without
`intremap=on` does not remap, so the QEMU cases do not exercise this entry.

### Re-arm and revocation

There is one grant and one registration for the controller at
containment enable. Contained runtime recovery fails every slot closed
and notifies the slot consumers. The controller-wide halt and quiet
interval cover all configured endpoints. During orderly shutdown the
driver drains pending events with the interrupt route disabled and DMA
fenced before accepting the quiet interval. The legacy uncontained
keyboard can reconstruct a successor after its existing clean
halt, DMA-off, quiet and reset checks.

Who holds the controller (`src/xhci_contain.rs`): from the moment
`contain::take` succeeds inside the probe until the keyboard runtime takes
it, the probe holds it and leaves a register handle for R4; afterwards the
runtime holds it. A revocation reaches either holder:

- R1 `xhci::contain_close`: with the runtime, quarantined (no register
  access; interrupt state retired, input fenced); while probing, recorded
  and fenced: every later controller register access by the probe
  (`Controller` reads and writes, the event ring, MSI/MSI-X) is dropped,
  reads returning all-ones, so enumeration fails out; the runtime is then
  created quarantined and never posted. R1 does not retire: R2 is the
  operator's.
- R2 Bus Master Enable cleared and the registration dropped
  (`contain::retire`, latched); R3 the DTE blocked and invalidated at the
  poll.
- R4 `xhci::contain_stop`: halted (bounded, only while ABSD owns it)
  through the runtime's controller or the probe's handle; through the
  handle at most once (the handle is consumed).

The operator is serviced only at its polls, none of which runs during the
keyboard's enumeration (BSP, interrupts off). The probe-held path does not
depend on that: the handover to the runtime switches the holder before the
handle is dropped, so a poll at any point finds either the probe with its
handle or the runtime (`xhci_contain::Probe`, tested with a fake register
file). A keyboard
quarantine the driver starts itself also retires the target, with a
different R2. Quarantine respects firmware ownership and reserved
regions. Where it is safe to block at the IOMMU, the registration is
dropped and the DTE blocked at
the next poll as before, but Bus Master Enable is cleared only when
`xhci_quiesce` confirmed `Quiesced` under ownership the driver holds
(`xhci_contain::quarantine_clears_bus_master`, `contain::retire_blocked`).
The keyboard's quarantine touches no register, so it never confirms that and
the bit stays behind the blocked DTE. The operator's own R1-R4 are
unchanged. A probe that
fails after the take hands custody back (`contain::abandon`): a target never
exposed is dropped with its DTE still blocked, an exposed one is retired. A
controller asking for more scratchpads than the pool is refused before
containment and again by `xhci_grant::surface`, never given a shortened
grant. The terminal transition closes and stops the xHCI with the other
drivers.

### Policy

`dma_policy::XHCI` stays `Unavailable(NoBackend)`: under the enforced profile
of a contain boot it arms only as `Contained`, through the registration. The
word grammar admits `xhci@BB:DD.F` beside `ahci@` and `rtl8125@`; `xhci@`
requires `usb-keyboard`, which stays a refused word in every other contain
boot (`needs-usb-keyboard`, `conflict`).

## 3. Composition points

### lane vtd-contain-20261203 (`src/contain.rs`, `dma_contain::{Name, Named}`)

- Grammar: that lane keeps `Word { ahci, rtl8125 }` and adds `Named` with
  `xhci` as an extended (VT-d only) name. This lane adds `Word.xhci`. At the
  merge `Named.get(Name::Xhci)` reads `word.xhci`, `Named.xhci` goes away,
  and `Name::Xhci.extended()` becomes false (xHCI is a name on AMD-Vi too).
  Both lanes use `NeedsUsbKeyboard` / `needs-usb-keyboard` and the same
  `started_by` rule (usb-keyboard admitted only with xhci named).
- Backend: `xhci::contain` calls `contain::take/expose/admit` on AMD-Vi.
  C7 refuses the `xhci@` word on VT-d before enabling a unit. Enabling
  xHCI on VT-d needs its requester-scope and reserved-region policy and
  firmware handoff evidence.
- RMRR: see section 4; that lane today refuses an RMRR-named target, which
  on Intel clients usually includes the xHCI.

### lane bind-migrate (`bind_admit::unclaimed`, `src/bind.rs`)

- Non-binding: `unclaimed` leaves every 0C03h function as
  `Unresolved(UsbHandoff)`. For 0C0330h (xHCI) the composition is a stop
  sequence whose `MasterControl::stop` runs `xhci_quiesce::quiesce` through
  the driver's register adapter (`xhci::quiesce_unbound`'s first half) and
  returns `Ok` only on `Quiesced`; the mechanism's own `clear` then clears
  Bus Master Enable. `FirmwareRetained` and `Unresolved` map to that lane's
  `Unresolved::FirmwareOwned` / `UsbHandoff`, Bus Master Enable untouched,
  and the isolation claim degraded. EHCI/OHCI/UHCI keep `UsbHandoff`.
- Binding: when the planner binds the xHCI (`Claimant::Binds`) and the
  AMD-Vi operator is up, the planner supplies the function as `Word.xhci`
  so the controller is contained automatically; where no domain can be
  established it is not armed (the enforced profile refuses an unregistered
  `XHCI`). Not implemented in this lane.

## 4. Intel RMRR: contained xHCI with the RMRR kept

Owner flag, 2026-12-03: "successful firmware handoff does not, by itself,
establish that an Intel DMAR reserved-memory region can safely be discarded.
That needs its own justification." No code in this lane drops, unmaps or
ignores an RMRR, and nothing here proposes dropping one because a handoff
succeeded.

The alternative analysed: the xHCI gets its own VT-d domain holding exactly
the grant above plus each RMRR range whose device scope names that xHCI,
identity-mapped read-write (an RMRR carries no permission).

What the containment claim would then be, honestly: "the xHCI can reach the
driver's pages and the firmware-reserved ranges the DMAR table lists for it,
and nothing else". Not "the driver's pages only". Consequences that claim must
carry:

- The controller (and so a misbehaving device on its ports, through it) can
  read and write the RMRR range. That range is firmware's (typically the
  SMM USB legacy buffers). ABSD's memory is not reachable through it, but
  firmware state is.
- If firmware has not in fact stopped using the controller after the
  handoff, its DMA keeps landing in the RMRR range, which is mapped, so
  nothing breaks and nothing else is reachable. The claim does not depend on
  firmware having stopped; that is why keeping the RMRR needs no proof about
  SMM, whereas dropping it would.
- An RMRR shared with another device's scope is a channel between those
  devices; the claim must name it, or the target is refused.

What it would take to allow it (VT-d lane, not this lane):

1. The RMRR range validated: page-aligned, inside memory the firmware map
   reports reserved (never usable RAM), outside the kernel image, every
   ABSD-owned frame, the IOMMU's own tables and every other target's grant.
2. The device scope resolved to exactly this function (path walked, no
   bridge ambiguity).
3. The frame allocator proven never to hand out a page in the range.
4. A bound on the range size for the page-table cost, and refusal past it.
5. Shared RMRR ranges either refused or reported as a named channel.
6. The arming line and the evidence summary say `rmrr=identity` for the
   target, and the system-wide claim lists the RMRR ranges as residuals.
7. Mutants: an RMRR dropped from the domain, mapped into another domain,
   accepted over usable RAM, or accepted when overlapping a grant.

Until then the xHCI on an Intel client with an RMRR naming it stays refused
by the VT-d lane, and the keyboard runs uncontained or not at all as that
lane decides.
