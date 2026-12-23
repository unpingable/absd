# Memory objects (experiment)

Status: Stage 1 behind `memory-object-experiment`, plus opt-in x86-64 Stage 2
behind `runtime-memory-smp`. Stage 1 host tests and its accepted QEMU/KVM
runs at `a57e7217` pass. Stage 2 host tests pass and its guest fixtures are
built but unrun; see "What is and is not established". Default and production
builds contain neither experiment.

A memory object is a set of zeroed physical pages that more than one
process can map. The kernel knows nothing about files, names, POSIX shared
memory or Windows sections; those are built in user space from this object
or not at all.

## Six things that are kept apart

| Notion | What it is | Where it lives |
|---|---|---|
| Object | The frames and their lifetime | Kernel object table: slot, generation, state |
| Handle | Authority to map, manage and grant. Not the mapping; holds no frame | The holder's handle table |
| Mapping record | One process's use of a range of the object at one address | Kernel mapping table, one record per `mem_map` |
| Protection | What that record allows now: none, read, or read and write | The record and its page-table entries |
| Maximum protection | The most that record may ever allow | Fixed in the record from the handle's rights when it was mapped |
| Custody | Which account is charged for the frames | The object's custodian field and each frame's tag |

Consequences that are tested:

- Closing a handle does not unmap anything. Unmapping does not close
  anything. An object with no handle and no record ends.
- Changing protection never allocates, frees or moves a frame. Protection
  none keeps the frame and its contents; restoring access shows the same
  bytes.
- A record's protection never exceeds its maximum. `mem_protect` does not
  consult any handle, so a holder cannot upgrade itself, and a read-only
  handle never yields a writable mapping.
- Each frame is charged exactly once, to the custodian, and counted by the
  existing per-process frame accounting (`SharedPage(pid)` beside
  `UserPage`, `PageTable` and `KernelStack`). A mapper is charged only for
  the page-table frames its own mapping needs.
- The creator and the custodian are separate fields. Stage 1 objects are
  created with the declared scope `MEM_SCOPE_CREATOR`: the object ends when
  its creator ends. That is an attribute of the object, not the meaning of
  custody: the kernel-internal custody change moves the charge to another
  account without touching the creator or the scope, and an object in
  another account's custody is ended by that account's exit, not by its
  creator's. No call reaches the custody change in Stage 1.
- Ending one holder's access ends nothing else: not the object, not another
  holder's mapping.

## Calls

Private numbers `0x7f90`-`0x7f97`, records in `abi/src/memory.rs`. Stage 1
calls refuse before changing anything and complete within one kernel entry.
Acknowledged-SMP calls instead preserve a pending transition and return
`ERROR_AGAIN` on timeout; only the identical request resumes it.

| Call | Does | Refuses |
|---|---|---|
| `mem_create(pages, scope, 0)` | New object of zeroed pages; returns a handle with read, write, manage and grant | scope other than creator: `-38`. Zero or too many pages: `-22`. No frames, or the object table full: `-12`. Handle table full: `-24` |
| `mem_map(handle, request, 0)` | Maps `pages` from `first_page` with `protection`; returns the address. Maximum protection is fixed here | Protection beyond the handle's rights: `-1`. Stale handle: `-116`. Undefined bits, executable, bad range: `-22`. Fixed address occupied: `-17`. No window, record or table space: `-12` |
| `mem_unmap(address, pages, 0)` | Removes exactly one whole record of the caller, mapped or revoked | Anything else: `-22` |
| `mem_protect(address, pages, protection)` | Sets one whole mapped record's protection | Beyond the maximum: `-1`. Revoked record, partial range, undefined bits: `-22` |
| `mem_info(handle, out, 0)` | Object record; with handle 0 the global counts. With executable memory, `MEM_INFO_SEAL_WRITE` in the scope word reports the one-way write seal | Stale handle: `-116` |
| `mem_mappings(handle, nth, out)` | The object's nth record; needs manage | No manage: `-1`. Past the end: `-2` |
| `mem_revoke(handle, request, 0)` | Ends one holder's, or every other holder's, future access; needs manage | No manage: `-1`. Self, malformed: `-22`. Not a holder: `-2` |
| `0x7f97` | Reserved | Always `-38` |

A handle reaches another process only as an explicit `SpawnHandleCopy`
record at spawn, from a handle that carries the distinct grant right (bit
8), with rights that are a subset of the source's. WAIT is not grant and a
WAIT-only memory handle is invalid; other objects keep their existing WAIT
semantics. There is no transfer to a running process, and the all-rights
spawn route refuses memory handles.

### Fixed placement

`MEM_MAP_FIXED` places a mapping at a caller-chosen address. The request is
accepted only if the whole range is page-aligned, lies inside the caller's
heap window as `map` bounds it for that same process (a process with a
frame reservation is bounded by the heap its budget covers), is allowed by
the process's region plan, and every page-table entry in it is exactly
zero. Occupied means refused: a fixed request never replaces or aliases an
existing mapping, whether private, another object's, a no-access record or
a revoked record's tombstone. The frame behind a shared entry comes only
from the object's own frame list, so no request can name kernel, identity
mapped, guard or another object's memory.

### Runtime executable mappings

Without `executable-memory-experiment`, no call maps a memory object
executable. The additional experiment implements shared W^X with the
execute-memory process grant. Syscall 83 covers private anonymous RW/RX
transitions. See [EXECUTABLE-MEMORY.md](EXECUTABLE-MEMORY.md).

## Revocation

`mem_revoke` and the end of an object promise one thing: future access
through the affected mappings has ended when the call returns. Bytes
already read stay read; writes already made stay made.

| Step | Record state | Page-table entries | Handle of the revoked holder |
|---|---|---|---|
| Before | Mapped | Present or no-access, as protection says | Usable |
| After `mem_revoke` returns | Revoked | Non-present tombstone; this CPU's translation dropped | Same slot and value; every use returns `-116` |
| After the holder's `mem_unmap` or exit | Gone | Zero | Unchanged until closed |

A revoked record keeps its address range occupied until its own process
unmaps it or exits, so nothing can be placed under a stale pointer. The
next touch of a revoked page is an ordinary page fault for that process.
`mem_mappings` shows a revoked record as revoked; no record claims access
that has ended.

## Exclusion in Stage 1

Stage 1 is single-CPU-boot only. That is a temporary implementation bound,
enforced by the kernel, not a property of the design. Owner ruling,
2026-12-03: Stage 1 requires genuinely single-CPU execution or a
demonstrably equivalent exclusion mechanism; the facility is refused on
unsupported SMP configurations rather than SMP being disabled; a kernel
stop must never be an ordinary lifecycle outcome; the multicore solution
belongs to Stage 2.

The boot bound. Every memory-object call, create included, is refused
(`-38`) for the whole boot once any application processor has been
admitted. The fact is latched on the bootstrap CPU, before the processor is
started, in the one function that starts application processors; nothing
clears it. A processor that will only ever run kernel code counts: it can
run kernel paths, teardown among them, so "no user task runs there" is not
the condition. Nothing else about an SMP boot changes: these calls are a
named refusal there and everything else works. The opposite order cannot happen either: admitting a processor
while any object or mapping record exists stops the kernel. So an object
exists only in a boot where one CPU runs every kernel entry and every user
task. Teardown asserts the same fact before it frees a shared frame; under
the bound that assertion cannot fail, because a boot that could reach it
with a second processor has no object to tear down.

Inside that bound, three further rules hold. The first does real work; the
other two are defence in depth and are what a later stage would build on.

E1. The kernel never reads or writes user memory through a shared mapping.
The kernel's user-memory primitives (`check_user_range`, `copy_from_user`,
`copy_to_user`) and `translate` refuse shared pages and tombstones. A
syscall given a buffer inside a shared mapping returns `-14`. This includes
transfers completed later for a blocked caller, because the copy translates
again when it runs. E1 does not depend on CPU placement or on whether a
kernel entry can be interleaved.

E2. Without `runtime-memory-smp`, every memory-object call is refused (`-38`)
off the bootstrap CPU. With the acknowledged feature, calls are admitted on
either CPU. Mapping, protection, sealing, revocation, unmapping and teardown
use the same per-root break/ACK/make and return-fence records regardless of
the caller's CPU; object and handle tables remain serialized by the kernel
lock, and lock-window retries revalidate the identical call after reacquiring.

The translation fence. A mapping's entries are changed and invalidated on
this CPU at the point of change (`invlpg` per page). That is complete on
one CPU without enumerating return paths: the kernel does not use PCID and
user leaf entries are never global, so the TLB holds translations of the
loaded address space only. When an entry changes, either its address space
is the loaded one and the invalidation removes the translation, or it is
not and no translation of it exists; loading it later starts from the
changed tables.

Why not less. The design first relied on E2 alone. That is not enough when
application processors run user tasks: a custodian's teardown can run on
another CPU (a parent placed there ending its child) while a mapper of the
object is running on the bootstrap CPU, and its translations cannot be
fenced from there. Lifting the boot bound is Stage 2 scope and is not
built: invalidate translations on the other processors before a frame
changes hands (remote TLB invalidation), and release an object's frames
only after every processor that could hold a translation has flushed
(deferred frame release). Both are needed by native threads as well, so
they have value beyond this facility. Placing every ancestor of a creator
on the bootstrap CPU was considered and is weaker: it must be proved for
every teardown route. Stage 2 implements those remote invalidation and
deferred-release obligations behind its separate feature.

Note, 2026-12-03, correcting the design text: the statement that a kernel
entry "does not yield mid-entry" is false across CPUs. Block and network
device waits release the kernel lock and enable interrupts inside one
bootstrap-CPU entry (`kernel_lock::wait_window`); the task does not change
on that CPU, but another CPU can run whole kernel entries in the window.
Nothing here relies on the statement: E1 translates at the time of each
copy, and the boot bound removes the other CPU.

## Acknowledged SMP in Stage 2

`runtime-memory-smp` is default-off and requires `memory-object-experiment`.
Without it, every Stage 1 rule and refusal above is unchanged. With it and the
existing SMP user scheduler, the boot latch no longer refuses after an AP
starts; calls may initiate on either CPU. A kernel-only SMP boot does not admit
the acknowledged path. Only in this feature, memory handles no longer imply BSP
pinning and external-workload peers can use the existing fixed operator AP
placement. Console/device authority still keeps a process on the BSP; every
Stage 1 build retains its original memory-handle pin. A lock-window wait uses
the calling CPU's own claim and one bounded interrupt-enabled pause, not a
CPU0 assertion or an unawakened halt.

Permission changes and revocation use no-access break-before-make. Active CPUs
ACK exact root/sequence invalidations through the existing task IPI, while the
existing scheduler departure can discharge the same obligation. Inactive roots
are flushed before completion and reloaded again before user return. Old and
duplicate ACKs complete nothing. A timeout leaves no-access pages and returns
`ERROR_AGAIN`; a later identical request resumes without replacing its waiting
set. Unmap and manager revocation are distinct requests, so one cannot complete
the other's fence or remove a record whose revoke tombstone still occupies its
address. A known class 2 development limit remains when the sole authorized
requester exits or closes its handle before that retry: teardown cannot adopt
the protect/seal/revoke-specific continuation. The operation stays no-access
and its frames stay quarantined, with no success or free; scenario 5 instead
keeps the requester alive for the identical retry.

Object teardown uses `Live -> Revoking -> EndPending -> Dead`. Data and index
frames, the custodian charge and the process incarnation remain until every
ACK, departure and required return registration has discharged. Only then does
`complete_end` free them once and allow terminal accounting to reach zero.
Read-only `mem_info` resolves quarantined objects, but explicit pending-state
ABI values are unassigned: the reported state stays `MEM_STATE_LIVE`, never
`MEM_STATE_DEAD` before the free. This limitation is recorded for the steward.

## What is and is not established

Established by host tests (the real call, table, allocator and x86
page-table sources over owned memory; no hardware, TLB, CR3, second CPU or
fault delivery):

- the accounting, lifetime, protection, placement and refusal rules above;
- that the kernel copy primitives refuse shared pages;
- that the handle rules confine authority as stated.

Established in development on a test host with QEMU 10.2.1/KVM at `a57e7217`:
the three-process and creator-exit fixtures pass, including per-holder
revocation, stale-handle behavior, the expected user fault, init reaping and
zero terminal accounting. These are x86-64 virtual-machine results, not native
hardware results, and say nothing about Stage 2.

Not established:

- Stage 2 behavior in a booted kernel, in QEMU or on hardware. Its five
  scenario ISOs and the two-reader `-smp 4` variant build, but have not run;
- native-hardware execution, as distinct from the accepted Stage 1
  QEMU/KVM development runs and any later coordinator-judged Stage 2 guests;
- any performance or multicore-support claim beyond those explicitly judged
  development scenarios;
- shared buffers as syscall arguments (refused);
- objects that outlive their creator (other scopes refused);
- aarch64 (the feature refuses to build);
- adequacy of the calls for any consumer beyond the test programs;
- any performance claim.

Open questions awaiting later stages: whether calls should accept buffers in
shared memory, whether custody may move between processes, and when the
architecture-neutral contracts gain an aarch64 implementation. Runtime
executable authority is implemented only as the separate x86-64 experiment
above; it has no guest or multicore claim either.
