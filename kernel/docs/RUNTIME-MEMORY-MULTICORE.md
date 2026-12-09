# Runtime memory: multicore obligations and x86-64 implementation

Status: Stage 2 is implemented for x86-64 behind the default-off
`runtime-memory-smp` feature, which requires `memory-object-experiment`.
Stage 1 builds retain the original refusal after any application processor
starts. The host interleaving model and real host call paths are tested; the
five new guest fixtures are built but have not run. These are not native
hardware or aarch64 claims.

The mechanism is conventional: per-address-space transition records,
break-before-make permission changes, acknowledged invalidation IPIs,
flush-before-return generation checks, and deferred physical-frame release.
It is composed with ABSD's existing CPU claims and remote-stop departure ACK.
It is not a claim of a new memory model.

## 1. Two independent problems

**Problem T: translations.** One CPU changes or removes a mapping while
another CPU holds a TLB entry or executes through it. The big kernel lock does
not stop ring-3 execution on that other CPU. A local `invlpg`, a CR3 load on
the requesting CPU, or affinity by itself is not a complete fence.

**Problem M: mutable syscall buffers.** One process or thread changes bytes
while the kernel validates and then rereads them. This exists independently of
TLBs and also arises with native threads in one address space. Problem T can
be solved while shared syscall buffers remain refused; Problem M can be
converted one syscall family at a time without enabling cross-CPU mappings.

The two tracks must not be bundled into a claim that one solves the other.

## 2. State that Stage 2 must add

Each address space needs:

- an immutable root identity and a transition sequence that advances for each
  permission/revocation request;
- the set of CPUs on which the root is currently loaded or on which a process
  using it has a pending user return;
- for each CPU, the last completed translation and instruction-cache epoch;
- a per-process `flush-before-return` epoch, checked by every user-return path;
- a small transition record `{sequence, kind, range, target, waiting_cpus,
  state}`. One writer per address space serializes transitions; readers need
  no unbounded allocation.

Each memory object has mapping records and CPU claims for its mappers.
The acknowledged protocol governs shared roots. The caller's private
anonymous range uses the landed syscall 83 transition under its exclusive
root claim.

An inactive process is not automatically safe. Its next user return compares
its saved epoch with the address space's current epoch and performs the local
flush/synchronization first. This covers every return path, including wake,
fault return, fork-like construction, and remote-stop recovery. With PCID,
non-global entries, or a future address-space retention optimization, the
active-CPU and pending-return sets must be enlarged accordingly.

The implementation uses fixed per-root records in `runtime_memory.rs`, keyed by
the immutable CR3 root. One global experiment writer is admitted at a time;
writers cannot replace a pending request or waiting set. Active obligations
come from `CpuClaim`, and inactive processes carry exact return registrations.
Because the calls are synchronous, the requester conservatively loads and
flushes every inactive root before finishing. A later user return reloads that
root again, flushing all non-global user translations before ring 3. Object
release is stricter than permission completion: frames remain quarantined until
those return registrations have actually been consumed or their process has
departed.

## 3. Acknowledged shootdown protocol

The requester holds the address-space transition lock, not merely the big
kernel lock.

1. **Break.** Publish the transition sequence and change the PTEs to a
   fail-closed state. For revocation this is a non-present tombstone. For a
   permission change it is no-access: no W and no X. Do not publish the target
   permission yet.
2. **Enumerate.** Snapshot every CPU that can hold a translation or execute an
   instruction through the old alias. Include active user and kernel entries,
   and mark every inactive process that can return to the root.
3. **Local fence.** Invalidate the range on the requesting CPU and perform the
   architecture's instruction-stream synchronization.
4. **Remote request.** Send a bounded invalidation IPI to each active remote
   CPU. The handler runs without the big kernel lock, allocates nothing, reads
   the transition sequence, invalidates the requested range, synchronizes the
   instruction stream, and publishes completion with release ordering. A
   handler that observes a newer sequence completes that newer obligation
   instead; it never acknowledges an older epoch only.
5. **Return fence.** Every inactive process receives the epoch. Its next user
   return performs the same local invalidation/synchronization before ring 3.
   A record of CPU departure is stronger evidence only when it proves the old
   root, task stack, and instruction stream are gone, as the existing
   remote-stop departure ACK does.
6. **Wait.** The requester waits with a finite bound for every active CPU ACK
   and checks all required epochs. The wait releases the big kernel lock where
   the existing wait-window rules require it; the transition lock and frame
   custody remain held.
7. **Make or retire.** Only after every acknowledgement and return/departure
   obligation is complete may the requester publish the target permission,
   report revocation complete, or release backing frames. A release-store
   publishes the completed epoch before any subsequent allocation can reuse a
   frame.

The x86-64 implementation reuses the existing task IPI, with no new interrupt
vector. A stable publication snapshot contains the request and its waiting
set. The reader's opening acquire version load pairs with the writer's closing
release increment. The writer also places a release fence after its odd
increment and before every payload store. If a reader observes any of the next
writer's payload, that payload read and the reader's acquire fence pair with
this release fence: the odd increment happens-before the closing version load,
which therefore cannot accept the prior even version. The acquire fence also
separates the relaxed payload reads from that closing relaxed comparison, so
those reads cannot move after validation. Active and waiting-set decisions
happen only after the comparison succeeds; a version mismatch retries the
whole snapshot. A CPU outside the
validated set returns without touching translations, including when the IPI
was an ordinary wake or stop notification. A named CPU invalidates the range
in its own current CR3, serializes, and publishes an exact root/sequence ACK
with release ordering; it never loads a foreign root. The
waiting set comes from claims for CPUs actually running the address space, so
current-root invalidation covers every stale translation those claims can
retain. Root reclamation therefore needs no IPI-handler lifetime reference,
and an unrelated or delayed handler cannot keep a mapper root alive. A delayed
ACK cannot complete a later request. Normal handlers wait until the requester
has published the final permission, so they cannot execute user code in the
break window. The bounded requester wait ends the call's table, allocator,
object, runtime and machine borrows before releasing the big kernel lock. It
then reacquires, reconstructs those borrows and revalidates the identical call
without publishing a second request; scheduler departure discharges the same
transition record. Scheduler teardown instead remains pending for a later
retry on either CPU and never carries those borrows into a wait window. A
timeout returns `ERROR_AGAIN` and preserves the record. The wait uses the
current CPU's own lock ownership and execution claim, not a CPU0 assertion. It
releases and reacquires as that CPU and executes one bounded interrupt-enabled
`pause` rather than `hlt`: an AP's paused local timer therefore cannot strand
the wait, and no ACK interrupt is required for forward progress. The host
retry adapter enters this same production wait-window helper and checks the
AP claim, release/reacquire and bounded pause.
Retrying the identical call resumes it without a second break or a new
sequence. Unmap and manager revocation are distinct internal transition kinds,
so a mapper's unmap cannot complete a pending revoke's fence and remove its
record while the revoke tombstone still occupies the address; its own pending
unmap can still resume. Resume validates the same root and sequence; its
waiting set may be smaller than the original publication because ACKs and
scheduler departures have discharged obligations, but it may not add a CPU.

For `RW -> RX`, break means remove W and X; make means add X after the fence.
For `RX -> RW`, break means remove X and W; make means add W after the fence.
For `NONE` transitions, break is the final state and completion is enough to
return. For shared execution sealing, every writable alias in every address
space enters break before the object seal is published.

The SMP W^X argument is therefore an intersection, not a PTE-only check. An
unacknowledged CPU can retain only the old permission, which is writable or
executable but never both. Every other CPU sees the no-access break. No target
permission is published until every active ACK and inactive-root flush has
completed, and normal remote handlers cannot return to ring 3 before that
publication. The object seal additionally removes every current and potential
writer before an executable record is admitted. A stale TLB entry can thus be
writable-only, executable-only, or unusable, never writable and executable in
the same interleaving. The host model checks both RW-to-RX and RX-to-RW orders
with remote and inactive aliases.

## 4. Failure and lifecycle semantics

An IPI timeout or missing departure is not a completed revoke and not an
ordinary panic.

- The transition remains in `Breaking`/`Revoking`; the affected pages remain
  no-access or tombstoned and the frames remain charged and quarantined.
- A syscall returns `ERROR_AGAIN` only with that recorded state. It never
  returns success and never silently restores the old permissions. A later
  call first completes the pending fence, then may commit or deliberately
  choose a safe read-only state.
- Object frames cannot be freed, retagged to another custodian, or reused.
  `mem_info` exposes the pending state; global terminal accounting cannot
  report zero while it exists.
- Process teardown remains in `Terminating`, with its frames and object
  custody intact and a diagnostic naming the unacknowledged CPU. Recovery
  must stop/fence that CPU and resume the same transition; it must not leak,
  force a success, or turn the missing ACK into a routine kernel stop.
- Closing a handle does not cancel a transition. Creator/custodian exit waits
  for the same completion before its ownership check. Slot reuse cannot occur
  while the transition record references an incarnation.

Known class 2 development limit: if the sole authorized requester exits or
closes its handle after `ERROR_AGAIN` without an identical retry, teardown
cannot currently adopt that syscall's operation-specific continuation.
Protect, seal and revoke require different post-ACK finalization, so there is
no safe generic commit. The request remains fail-closed and its frames remain
quarantined; no success, terminal completion or free is claimed. Scenario 5
keeps the requester alive and retries the identical request.

Restoring old permissions would require another full break/fence/make cycle
and a consumer-visible decision; it is not an implicit error rollback.

The scheduler keeps a pending custodian with its process slot, frames and
custody. A bound end remains `Terminating` with its existing `pending_end`;
an unbound deferred exit uses the internal `RuntimeExitPending` state instead,
so it cannot be mistaken for a bound end or reaped as a terminal outcome. Its
retry uses the same request and the existing bound or unbound drain
continuation. Deferred construction aborts retain their reason, so
`SPAWN ABORTED` is still written only after resource release and before
unclaim. If a bound ancestor seals its subtree while that refusal is pending,
the bound continuation takes sole ownership: it remembers the saved `Created`
state, consumes the construction-abort marker, and keeps the child
`Terminating` when resource release completes. The bound driver then emits
exactly one bound-end `SPAWN ABORTED`, releases the child once, and drains the
ancestor. If that cleanup defers, the bound continuation returns its claimed
`Draining` phase to `Pending` without transferring ownership; a later bound
progress pass retries the same drain, while the generic unbound retry remains
excluded by `pending_end`. A defer does not end the current bound pass: the
driver attempts every other `Pending` drain once before returning, so a peer
can clear a return registration, departure, or exit-owner dependency. Deferred
records become eligible again on the next pass, with one bound owner and one
resource release throughout. The first defer also retains the exact terminal
process state and
restores it only after resource release succeeds, so an unbound parent still
receives `Exited`, `Faulted`, or `Killed`. Observation continues to report the
internal pending state as `terminating`. A missing ACK cannot therefore become
a routine stop, a duplicate free, a lost terminal outcome, or a reused process
incarnation.

An exiting mapper discharges its own return registration before checking the
global exit owner. Teardown prevents that mapper's next user return, so a killed
inactive mapper cannot leave its registration blocking the custodian while the
custodian's owner blocks the mapper. Their retries can then complete in either
order without dropping the transition's active-CPU obligations.

## 5. Deferred release and accounting

Object state becomes `Live -> Revoking -> EndPending -> Dead`.

`EndPending` retains every data and index frame, the custodian charge, and
references to all affected address spaces. Only the final acknowledgement
moves it to `Dead`, credits the custodian, and permits slot reuse. Mapping
records remain until their tombstones and fences complete. The accounting
invariants therefore become:

- no `SharedPage` tag leaves its custodian before every affected translation
  is fenced;
- no mapper owns a data frame, but every mapper's page-table charge remains
  until its own hierarchy is destroyed;
- an object has no writable alias when its execution seal becomes visible;
- `writable_capable_handles == 0` is required before any executable record is
  admitted, with the write seal making every old and future write handle
  unable to create one;
- a completed global census of zero objects, records, and shared frames is
  impossible while any transition or return fence remains outstanding.

Once revocation has installed a non-present tombstone and every active ACK or
inactive return fence has discharged it, no mapping can reach the old data
frames. The mapper's page-table hierarchy and mapping record remain until its
own teardown, but the tombstone contains no data-frame reference. `Dead` and
frame release may therefore precede the mapper's next read, its vector-14
fault, and its process departure: frame reuse cannot change that non-present
PTE, and the later read can only fault. The required order is transition
completion, `EndPending`, then `Dead`; the fault may occur on either side of
`Dead`. Before that complete fence, zero shared-frame accounting remains
impossible.

The object table implements `Revoking` and `EndPending`, and exact-once
`complete_end`. Read-only `mem_info` resolves those records and global counts
retain their frames. No pending-state ABI value has been assigned: the current
info state remains `MEM_STATE_LIVE`, rather than misreporting `DEAD`. Explicit
pending values are recorded as a steward number-space item and are not claimed
in this slice.

A host model must inject timeout, stale ACK, duplicate ACK, ACK for an older
sequence, CPU departure during the wait, and a second writer racing the first.
A second writer waits for the current transition or is refused before touching
PTEs; it never overwrites the first transition's waiting set.

## 6. Architecture obligations

### x86-64

Data and instruction caches are coherent for this purpose; no explicit cache
clean is needed. Every affected CPU performs the required TLB invalidation
and an instruction-stream serializing operation before acknowledging or
returning to userspace. The requester also serializes after the last ACK
before publishing a new execute permission. This is the cross-modifying-code
obligation, not just a data TLB obligation. PCID and global user leaves stay
disabled until the epoch model explicitly covers them. The implementation
follows these rules; host tests establish ordering only, not processor TLB or
instruction-stream behavior.

### aarch64

Use break-before-make. Order PTE stores with `dsb`, issue the correctly
scoped TLBI for each affected address space/CPU, and complete with `dsb` and
`isb` before using the new permissions. Clean generated code with `dc cvau`
to the point of unification and perform the required inner-shareable
instruction-cache invalidation (the existing loader uses `ic ialluis` with
completion barriers). Every CPU that can execute an alias needs the matching
translation and instruction-cache maintenance; a requester-side global
instruction-cache operation alone does not prove the remote instruction
stream is safe.

Stage 2 must choose ASID scope deliberately. Invalidating all ASIDs is an
acceptable first conservative implementation only with a measured bound and
no correctness dependence on unrelated ASIDs staying cached. It is not a
substitute for enumerating acknowledgement obligations.

None of the aarch64 mechanisms in this subsection is implemented. The feature
continues to refuse the architecture at build time, including its break-before-
make, scoped TLBI, barriers, cache cleaning, remote instruction-stream fencing,
and ASID obligations.

## 7. Problem M: snapshot conversion

Each syscall family is converted separately. Unconverted families keep the
Stage 1 `ERROR_FAULT` refusal for shared pages.

For an input:

1. validate the range class and length without reading contents;
2. copy once into bounded kernel-owned storage;
3. validate and use only that snapshot, never rereading the user bytes.

For an output, build the complete result in kernel storage and copy out once.
Define partial-copy and revocation-at-copy behavior explicitly; validation
must never depend on bytes staying unchanged afterward.

For a blocked transfer, the wake must revalidate the destination before
consuming a pipe byte or publishing a result. If the mapping disappeared,
return `ERROR_FAULT` without consuming from the pipe. Existing 1,024-byte
transfer buffers are suitable precedents, not proof that every family is
converted.

Host double-fetch tests mutate the source between the syscall's copy and its
next validation step and prove the decision uses only the snapshot. The test
must run against a real syscall family before that family lifts its refusal.

## 8. Required Stage 2 evidence

Host interleaving model, demonstrated by `runtime_memory_tests.rs`:

- two writers cannot replace each other's transition or waiting set;
- an old/duplicate ACK completes nothing;
- a missing ACK prevents success, custody change, and frame reuse;
- a stopped CPU's departure discharges only the obligations it actually
  satisfies;
- a stale process return performs the epoch fence before any user access;
- no interleaving makes one frame writable and executable on any modeled CPU.

Host tests cover shared break/fence/make and the private syscall 83 VM transition,
same-sequence recovery, departure recovery, custodian exit, and deferred end.
Five scenario drivers mirror the fixture command sequences with real operator
placement and AP map/protect/seal/revoke/unmap/teardown calls. Their execution
and vector-14 outcomes are modeled from PTEs and bytes, not executed on a
processor. The 121-test mutant baseline passes and all five required mutants
are killed:
dropping the ACK wait, accepting a stale ACK, accepting a duplicate ACK,
freeing before discharge, and skipping the return fence.

x86-64 guest scenarios, built but not run in this lane:

1. Two AP readers spin over an RW shared page while CPU0 seals and converts
   its alias to RX, then executes result 42. Run at `-smp 2` and `-smp 4`.
   The four-CPU run proves placement and execution on two distinct APs, not a
   multi-CPU waiting mask: each mapping has a separate root and one active
   claim per root, so each transition has at most one remote waiter. The
   manager's runtime-only fourth startup descriptor, a duplicate of its existing
   read-only input handle, fixes its CPU0 pin at construction; the ordinary
   exec-memory launch retains its three descriptors and is not pinned. Reparenting
   never recomputes that pin or an AP peer's eligibility. The manager
   holds no real console capability. Its startup console, and every reader's
   startup console, is the ordinary write-only capture pipe. The manager queries
   both child handles and prints both reader PIDs. The two-CPU judge binds both
   reader PIDs to CPU1 PLACE and TRAP lines; the
   four-CPU judge binds them to CPU1 and CPU2 respectively, so the manager
   cannot satisfy a reader oracle.
2. An AP executes an RX page while CPU0 revokes it. Its next execution must
   fault with vector 14; no stale instruction stream is accepted.
3. A custodian exits while its AP mapper spins. The tombstoned alias faults the
   mapper's next read; the start-only command sends no completion reply. `Dead`
   and zero shared-frame accounting are admitted only after the complete
   ACK/return fence. They may precede the later fault and mapper departure,
   because the retained non-present PTE cannot reach a reused data frame. The
   guest judge ties the object ID and custodian from `MEM CREATE` to both end
   records, derives the mapper from that custodian's `SPAWN OK` child, and
   requires the completion to name the same object and mapper with
   `kind=revoke`. The vector-14 fault must name that mapper PID. Completion
   must precede `MEM END PENDING` and final `MEM END`; the judge records
   whether `MEM END` precedes or follows the required fault.
4. An inactive mapper returns after revocation. Its root-reload return fence
   precedes its first user instruction and expected vector-14 fault.
5. A one-shot test-only missing ACK leaves frames quarantined and the seal
   returns `ERROR_AGAIN`. The resume attempt completes the same request,
   executes result 42, and performs no duplicate free. Only a
   `runtime-memory-smp-test` build arms the hook, and it reads the exact
   `runtime-memory-missing-ack` word after the `external` mode. The host parser
   test uses the complete ISO command line and rejects a mode-only occurrence.

The guest oracle lines are `RUNTIME S1` through `RUNTIME S5`, with
`MEM TRANSITION PENDING` and `MEM TRANSITION RESUME` also required for scenario
5. These are QEMU/KVM development scenarios, not native hardware results.
AArch64 runs remain unimplemented, as do performance claims. Mutable shared
syscall buffers remain refused; no Problem M conversion is included.
