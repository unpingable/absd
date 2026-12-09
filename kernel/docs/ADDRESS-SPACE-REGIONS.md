# Address-space regions and frame admission

Implementation contract for #255. Starting identities: kernel
0bbed75c696acdfa73d7c69019d2f91b1a7cdb6c and platform
19697f22a3863118cadf529d79d842e012e12d13. This is an internal development
contract, not a new supported syscall, foreign-ABI or replacement claim.

## Baseline obstruction and consumers

At the pinned base, normal frame_geometry limits an address space to 32 leaf tables, independently
of the existing 1-GiB user envelope. A service's charge includes its linked image,
full grow-down stack and declared service heap. DOS-2 candidate 05 has a writable
segment of 48,613,376 bytes; the original full-TLB geometry plus the other windows
fails that service construction check. The 224-leaf builder experiment changes
geometry without establishing the ordinary-profile result requested here.

The first consumers are unchanged DOS-2 #151, ordinary catalog/image/staged
spawn, native compiler closure #115, and the Linux-first personality and
optional comparator under kernel#2/#155. No DOSBox-specific address, symbol,
image hash, TLB shrink or special unaccounted builder flag is part of the model.
A foreign eager-copy recipe is a later consumer, not native fork in this change.

## Region declarations

An address space owns a bounded collection of nonoverlapping page-aligned
half-open regions. Each descriptor records start/end, readable/writable/
executable permissions, purpose, backing/commit state and its lifetime owner.
Purposes distinguish image segments, fixed or grow-down stacks, heaps,
anonymous memory and guards; policy is expressed by descriptors rather than a
consumer-name switch.

The deterministic limit is 16 descriptors per process, including image, stack,
anonymous and explicit guard declarations. Slots are stored inline in that
process's fixed Process record, with one PID/incarnation owner for the entire
collection and a live count. There is no separate heap allocation for descriptor
storage. Kernel-global BSS backs the fixed process table and remains kernel-
owned; measure its incremental static bytes separately from process-owned
physical frames. Every operation that would raise the live count above 16 preflights and
refuses before visible mutation, including post-publication splits, holes or
fragmentation if an operation actually requires descriptors for them. Restore
any acquired resources with operation-local rollback: descriptors, PTEs and
charges remain unchanged. This is not post-publication construction rollback.
Coalesce only when permissions, purpose, backing/commit state and owner/
incarnation are compatible. A seventeenth construction declaration likewise
refuses before executable publication. Descriptor storage
and owner/count metadata are cleared on teardown and slot reuse.

The owner is the current process PID and incarnation. Region identity does not
survive destruction and reuse of its process-table slot. Physical frame tags
continue to name the non-reused bounded PID; the process record binds those tags
to the incarnation. Parentage and copying a descriptor do not grant ownership.

Declarations refuse zero/overflowing/unaligned ranges, overlap after page
rounding, addresses outside the existing user envelope and incompatible
permissions. Ordinary regions may not overlap the mandatory stack guard.
Explicit guard descriptors are permitted, remain unbacked and consume slots. x86 user mappings are readable when present; do not
claim execute-only or write-only protection the hardware does not supply.
Writable+executable user regions are refused. ELF input must not acquire wider
permissions through page rounding or merging adjacent segments. Existing
kernel-global supervisor mappings never become process-owned user regions.

Mapped pages must lie in a live declaration and have permissions no wider than
that declaration. Image execution comes only from the validated executable
segment and its entry; anonymous map remains read/write and non-executable.
No executable-memory syscall, permission-widening handle, native fork, exec
replacement, signal ABI, swap or overcommit is introduced.

Sparse gaps are uncommitted: no backing or leaf-table charge is invented for a
hole. A declaration is not a PTE and does not make a pointer accessible. Existing
user-memory validation still checks actual present/user/write PTEs and rejects
unmapped holes and supervisor addresses.

## Geometry and policy

The existing user envelope is the ceiling; it is not a promise that every byte
is mapped or resident. Allocate page directories and leaves on demand. Remove
the unrelated 32-leaf bottleneck, without creating per-process arrays proportional
to the number of potentially mapped pages. The current x86 hierarchy already
finds leaves through owned directories and records their count.

The model accepts arbitrary valid region extents within that envelope. Native
ELF placements remain the actual validated loader contract; a foreign low-address
ELF does not silently redefine native addresses. Ordinary anonymous growth must
be able to exceed the former combined 64-MiB coverage when capacity exists.
Legacy service heap commitments remain explicit bounded declarations; expanding
the ordinary geometry must not let a service spend frames promised to its stack
by growing beyond its declared heap. Builder profiles are comparison inputs,
not prerequisites or exemptions from the same accounting rules.

Exact ordinary heap ceiling and default service declarations are implementation
policy constants documented alongside the code. They must support the large
witnesses, preserve current small-service commitments and have a deterministic
refusal at their real bound. This contract makes no full 1-GiB-space claim.

## Charges and admission

Count actual committed data/stack/image pages, each distinct 4-KiB leaf-table
frame, every allocated upper-level table and the contiguous kernel stack.
Shared kernel tables are excluded from process ownership. Arithmetic is checked;
count the union of table coverage once, including when two disjoint regions use
the same table. Never charge one leaf per region without checking shared leaves,
and never omit tables just because data pages dominate a workload.

Keep these quantities distinct: declared permitted extent; backed/mapped pages;
allocated data/table/kernel-stack frames; held unused reservation; total admitted
commitment. Every actual frame has exactly one existing allocator owner tag.
A reserved owner's allocation consumes its own held capacity; other processes
cannot take that capacity. A new declaration alone mints no free reservation.

Construction computes its complete initial page/table/stack requirement before
publication and refuses impossible geometry before taking authority. Where a
reservation is requested, acquire the complete requested frame promise before
allocation and validate it covers actual construction. Ordinary construction
still installs and physically charges every frame before executable publication;
any shortage returns a refusal with rollback, never a partly runnable child.
Contiguous stack shortage remains a valid refusal even with a numeric frame
promise; reservation does not falsely guarantee contiguous physical placement.

Growth admits the actual requested backing and additional table cost against
its process policy and the allocator before success. Failure leaves no partial
successful mapping or uncharged table. Empty tables retained by policy remain
owned and charged until explicitly reclaimed; a failed construction retains
none. Reservation slack and live ownership cannot be double-counted as free.

Linked-image service budgets, runtime construction and growth must derive their
geometry from the same region planner. Raising MAX_LEAF_TABLES alone does not
meet this contract. Recompute conservative init bounds from legal declarations,
not from every possible PTE in the enlarged address envelope. Old measured E24
headroom/census data remains evidence for its original source; do not silently
relabel it as a measurement of the changed kernel.

## Construction, publication and rollback

State sequence: validate declarations and authority -> claim a fresh Created
incarnation -> acquire requested commitment -> build page tables/backing,
load/zero bytes and stacks -> install context and explicit handle/account
transfers -> validate complete construction -> existing publication point.
A Created process is never executable or schedulable. Staged BEGIN/LOAD/ATTACH/
COMMIT uses the same region/accounting path and preserves its existing token,
FSD escrow and descendant ownership rules. Loaded bytes alone are not publish.

For every refusal point, restore newly taken frame reservations, allocated
frames and tables, kernel stack, process slot, object references and FSD/account
reservations through their existing owners. No parent authority is widened.
Every stage token is bound to its constructor identity and its Created child
PID/incarnation. Every subsequent LOAD, ATTACH, COMMIT, ABORT, region mutation,
growth and teardown validates that binding and the expected current lifecycle
state. Old tokens and process handles have no effect on another incarnation;
checking only discard is insufficient. This adds no native region-handle ABI.

COMMIT/publication and cancellation or constructor death make one atomic
terminal decision under the existing scheduler serialization. All fallible
validation, resource acquisition, escrow/handle installation and authorization
checks precede executable publication. After that point the commit path has no
fallible operation and cannot perform construction rollback. If cancellation
wins first, the child never becomes runnable and resources return once. If
publication wins first, later cancellation is the existing published-child
termination path, never a second construction outcome.
Keep the existing single abort/terminal observations; do not create an alternate
spawn protocol to manage memory. Test shortage at each allocation boundary,
partial image load, attach/commit refusal, cancellation and constructor death.

## Teardown and replacement constraints

Exit/kill/cancel closes new region mutation first. While any required CPU,
reference or translation fence remains incomplete, retain ownership and keep
the affected frames quarantined/unavailable for allocation. A stop request or
observed stop does not authorize reclamation.

First establish actual departure from CR3, task stack, TSS and references under
the existing owner handshake. Also invalidate or equivalently fence every stale
translation, including required completion/acknowledgement on every CPU that
may retain one. A bare CR3 value change is insufficient. A full flushing context
change is an equivalent only with its exact no-retained-PCID/global-user-entry
preconditions established from source and execution; otherwise complete the
required cross-CPU invalidation.

Only after all those fences complete may destroy return mapped user pages and
process-owned tables, then the kernel stack; retire the reservation, verify zero
remaining owned frames and clear metadata. Only completed fences permit ownership
to reach zero and capacity to become reusable. Never free a shared kernel table.
Partial Created spaces with no CPU owner still validate their incarnation and
absence of references/retained translations before using the same release path.
A stale region descriptor cannot retire a successor's resources.

This introduces no live address-space/kernel replacement mechanism. The stable
logical process identity and its implementation/CPU claims remain distinct.
Any future exported region reconstruction state needs a versioned record of
extents, permissions, commitment/backing and explicit owner-incarnation bindings;
native Rust layout is not that protocol. Downgrade, post-effect rollback and
safe hardware transfer remain unproved. Existing fencing/validation/commit and
retirement rules continue to apply.

## Descriptor high-water and independent large consumer

The limit 16 is a bounded implementation policy, not a claim to fit arbitrary
future foreign VMAs. The initial native policy needs one descriptor per accepted
PT_LOAD plus one stack, one guard and one anonymous window. The current ELF
parser permits at most 8 PT_LOADs, so every currently accepted native ELF needs
at most 11 descriptors. Exact current-input census is in the lane's
CONSUMER-DESCRIPTORS.json; verify it against the implementation before acceptance.

| Consumer | Image descriptors | Stack/guard/anonymous | Initial high-water |
| --- | ---: | ---: | ---: |
| Original DOS-2 candidate 05, ELF 6e9cc766 | 2 | 3 | 5 |
| Native rustc d56161c8, source 050669fb | 2 | 3 | 5 |
| Any current accepted native catalog/service ELF | at most 8 | 3 | at most 11 |
| #155/kernel#2 future personality mappings | measure actual declared extents | include all personality-owned regions | not yet established |

Ordinary native MAP/UNMAP maps and removes PTE backing inside its existing
anonymous declaration. A hole does not change permissions or require a new
allowed-extent descriptor; current native ABI has no mprotect/split request.
Thus those native operations do not increase the descriptor high-water. Any
new supported split/fragmentation operation must preflight its final count and
apply operation-local rollback as specified above. Test 16/17 at construction
and on a live bound plan, including failed splitting/fragmentation. If an actual
required consumer exceeds 16, raise/change the layout and account for its cost;
do not silently exclude that consumer to preserve the number.

The selected materially different real large input is native rustc
`d56161c86cfc7a6ccaf81ba71c42ce6d0934e47d809b9c486f9ca5291cee48ac`,
24,137,912 bytes, source 050669fb63e6e488603fb8a902b47e4f9e5d11ac.
It is a static high-address native ET_EXEC with two PT_LOADs, no interpreter,
dynamic segment or remaining relocations, and the retained seed/PAL contract
recorded in the archived COMPARISON.json. Its bytes
are present and hash-verified. LARGE-CONSUMER.json records geometry and exact
scope. Select a representative retained compiler input requiring genuine
image/heap use beyond old coverage; pin that input and invocation before native
acceptance. Compilation/code generation/file output is materially different
from DOS CPU emulation. Current-pair native execution remains unobserved; neither
compiler self-bootstrap nor general foreign compatibility is claimed.

## Executable acceptance and cost

Use the ordinary profile to map and read/write real bytes with combined coverage
above 32 leaves, multiple permissions and sparse holes. Verify exact owned data,
table and stack counts, inaccessible gaps and deterministic overlap/range/W+X/
shortage refusal. Exercise non-default valid image placement as a distinct
consumer of the planner. Check small-image, user-pointer, stack growth, map/
unmap, spawn/staged construction, publication and CPU departure regressions.

Re-run the original DOS-2 geometry witness without changing its workload or
historical failure, then identify the next actual DOS blocker. Its private game
bytes stay private and are not review inputs. Also use a materially different
real large native/foreign program at its genuine supported contract; a synthetic
write/exit ELF alone is not that result. Record remaining personality/syscall or
heap obstacles honestly rather than labeling memory support as full compatibility.

Measure static region/process metadata, actual table overhead, owned/held/unused
frames and launch/teardown cost. Compare old 32-leaf and builder 224-leaf geometry
at equal claims; do not compare unlike unaccounted profiles as a performance win.
Independent review precedes integration; no main promotion/push/publication is
part of this lane. Formalization scope is the bounded region/admission state
machine and the existing Created-to-published boundary. Exhaustive small region
sets and failure-index tests are the initial executable model; real CPU/TLB
behavior still needs the ordinary emulator consumers. In particular:

- Two disjoint regions sharing a leaf must charge that leaf once across map,
  unmap and failed growth; sparse holes must remain unbacked.
- A second process cannot consume held capacity. Allocation moves a frame from
  held to live once; rollback restores the original held/live/free totals.
- After slot/incarnation replacement, try every staged operation with the old
  token and old process handles against growth and teardown; the successor's
  bytes, metadata, authority and charges must remain unchanged.
- Hold CR3, task stack, TSS, references and stale translations independently;
  each incomplete fence must block reclamation. Only all completed fences allow
  zero owned frames and subsequent capacity reuse.
- Interleave COMMIT with cancellation and constructor death at the terminal
  decision; require exactly one construction outcome, no runnable rolled-back
  child and no post-publication construction rollback.

Steward owns acceptance.


## Implementation checkpoint, 2026-11-22

The branch now constructs a shared native RegionPlan before allocating a root,
binds it inline to PID/incarnation, and checks it during image/stack population,
heap mapping/unmapping and stack growth. Runnable publication requires that
binding. AddressSpace stays small on x86 and ARM; leaves are discovered through
the actual hierarchy and individually charged. Ordinary demand heap coverage
is 768 MiB inside the existing 1 GiB envelope; reserved service coverage stays
32 MiB. The fixed service-init bound is derived from legal committed windows,
not every possible page in the demand envelope. No new syscall or foreign VMA
interface is supplied.

Host tests check a dense 65 MiB mapping, 43 sparse leaves, original DOS2 ELF
geometry, real ARM mapper metadata size, exact page/table charge, stale stage
custody, and independently held x86 departure obstacles. Active unmap removes
the PTE and completes its invalidation callback before releasing the backing
frame. The x86 departure acknowledgement now reads CR4 and refuses PCID mode;
its non-PCID CR3 flush argument depends on non-global user leaves and the
existing single-owner/acknowledged-departure scheduler protocol. ARM departure
retains its explicit TTBR change and completed TLBI/barriers. Host snapshots
do not prove either hardware transition.

Implementation review, ordinary native regression runs, original DOS2 loading,
the pinned real compiler workload, fresh source-bound census where applicable,
and integration evidence remain required. This checkpoint is not acceptance.
