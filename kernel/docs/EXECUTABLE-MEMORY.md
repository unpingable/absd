# Runtime executable memory (experiment)

The x86-64 shared-memory experiment is enabled by
`executable-memory-experiment`, with acknowledged multicore transitions
behind `runtime-memory-smp`.

## Authority and private mappings

The execute-memory process grant is bit 9, `RIGHT_EXECUTE_MEMORY`. Boot
grants it to trusted init. A parent holding it can request the grant for a
child with an explicit process-rights record in the spawn request. The
record produces no startup handle. Ordinary ELF and declared-image code
loads without this grant.

For private anonymous pages, syscall 83, `SYS_PROTECT(address, pages,
protection)`, retains selectors 0 (RW) and 1 (RX) from
[PROCESS-STARTUP.md](PROCESS-STARTUP.md). The executable-memory experiment
also accepts selector 2 (read-only) and selector 3 (no access). Read-only
allows reads with write and execute disabled. No access clears the present
bit while retaining the allocation and reserving the address. Ordinary
unmap and process exit can release that allocation.

All selectors require the same execute-memory grant. A granted caller can
restore RW or RX from either narrower state, or restore read-only from
no access. The original RW/RX selectors still refuse a range containing
a page already in the requested RW/RX state. Every request preflights the
whole range and refuses image, stack, foreign, shared and unbacked pages.
The native trap gate applies to syscall 83 and the shared-memory calls.

The shared calls accept NONE, R, RW, and RX. A no-access shared mapping
retains its backing and occupies its address. Write-only, execute-only,
and RWX are invalid.

## Object-level W^X

Per-PTE W^X is insufficient when two virtual addresses name one backing
frame. The object rule is:

- a write-capable record is admitted only when the object has no
  execute-capable record and no write seal;
- an execute-capable record is admitted only when the object is write-sealed,
  has no write-capable record, and the caller holds the execute-memory grant;
- current and maximum protections both count. An R-only alias of an object
  that can become RW is a potential writer; an R-only alias that can become
  RX is a potential execution alias;
- a write-sealed object rejects writable mappings through every handle,
  including old handles whose rights bits still contain map-write. Sealing
  therefore removes the write capability of all outstanding and future
  handles rather than trying to rewrite each handle's immutable rights;
- custody, handle duplication, spawn grant, and revocation do not reset the
  seal or either class of mapping count.

`SYS_MEM_SEAL` requires memory-object manage authority. Plain write sealing
refuses with `ERROR_AGAIN` while write-capable records exist. The
execution-conversion form additionally requires the execute-memory grant: it removes write
from every current and maximum record protection, rewrites and invalidates
every writable alias, and makes those records RX-capable before publishing
the one-way seal. It performs no operation while any requested prerequisite
is unmet.

After conversion, a former RW record can become RX through the ordinary
whole-record protect path with the process grant. Shared RX can return to R, but
cannot return to RW because the seal is permanent. A second RX alias is
allowed. New RW aliases are not. Private RX can return to RW because private
memory has no object-level write seal.

The kernel currently refuses shared pages as syscall buffers. A future
`pwrite`, file-server fill, or other kernel writer is itself a write alias:
it must be impossible while execution is possible, or the object cannot be
sealed for execution. Snapshot conversion of syscall buffers does not relax
this rule.

## Transition table

| Transition | Private anonymous | Shared memory object |
| --- | --- | --- |
| `RW -> RX` | Syscall 83 with the process grant | Managed execution-conversion seal, then shared protect with the process grant |
| `RX -> RW` | Syscall 83 with the process grant | Refused because the write seal is one-way |
| `RW -> R -> RW` | Syscall 83 selectors 2 then 0 with the process grant | Available within the mapping maximum and seal state |
| `R/RW/RX -> NONE -> previous` | Syscall 83 selector 3, then granted selector 0, 1 or 2 | Available within the mapping maximum and seal state |
| Add a second alias | Not produced by ordinary private map | RX after seal; RW only before any execute-capable record |
| Revoke or exit | Existing private teardown | Tombstone/fence before frame release, unchanged by executability |

## Single-CPU default and acknowledged SMP

Without `runtime-memory-smp`, the enforced Stage 1 exclusion is unchanged:
once any application processor has started, each experimental shared-memory operation returns `ERROR_NOT_IMPLEMENTED` for the rest of
the boot. A kernel-only AP counts. Starting an AP after an object exists
stops the boot rather than invalidating the lifetime invariant.

In builds with `executable-memory-experiment` enabled, private anonymous
transitions to RO or NONE retain this Stage 1 bound even with
`runtime-memory-smp` enabled. After AP admission they return
`ERROR_NOT_IMPLEMENTED` before changing a PTE or invalidating a translation.
The legacy private RW/RX selectors are unchanged.

With `runtime-memory-smp` and the existing SMP user scheduler, the latch no
longer refuses after an AP starts. Calls may initiate on either CPU; every
caller uses the same acknowledged transition and lock-revalidation path.
Shared transitions enter a no-access break, exact root/sequence
IPIs and return registrations discharge old translations, and only then is
the target permission published. Normal remote handlers wait for that
publication before ring 3. A timeout returns `ERROR_AGAIN` and preserves the
request for identical recovery.

Across aliases, a stale entry can retain only the old single-edged RW or RX
permission; every acknowledged CPU sees no-access until final publication.
The object seal removes every current and potential writer before an RX
record exists. Thus no CPU interleaving, including a stale TLB entry, makes a
frame both writable and executable. Deferred release retains backing frames
until all required ACK, departure and return obligations are gone.

## Instruction-cache and translation synchronization

x86-64 has coherent data and instruction caches for this purpose. Permission
rewrites use local `invlpg`; a serializing instruction-stream synchronization
follows the batch before returning to userspace. No explicit data-cache clean
is required. A native run must still demonstrate execution of newly generated
code and refusal of stale permissions; host PTE tests do not prove processor
synchronization.

The contract is architecture-neutral. The first feature refuses to build for
aarch64 rather than pretending x86 mechanics apply there. An aarch64
implementation must:

1. remove write or execute permission before adding the conflicting
   permission (break-before-make);
2. order PTE writes with `dsb`, perform the correctly scoped TLBI, and
   complete with `dsb` and `isb` before the new permissions can be used;
3. clean generated code with `dc cvau` to the point of unification and use
   the required instruction-cache invalidation, such as `ic ialluis` with
   completion barriers, before execution;
4. perform equivalent translation and instruction-cache maintenance on every
   CPU that can hold or execute an alias in Stage 2.

The existing aarch64 ELF loader's `dc cvau`, `dsb ish`, `ic ialluis`, and
`isb` sequence is the local starting point, not evidence that runtime alias
transitions are already implemented.

## Experimental calls

The feature-gated calls leave `KERNEL_ABI` unchanged.

- `SYS_MEM_SEAL = 0x7f98` takes `(memory_handle, seals, 0)`.
- `SYS_EXEC_PROTECT = 0x7f9a` takes `(0, request, 0)`. The 32-byte
  little-endian request holds `{subject, address, pages, protection}`.
  Its subject must name the memory object and its range must match one
  whole mapping record of the caller.

Without the feature the experimental numbers return `ERROR_NOT_IMPLEMENTED`.
The `mem_map` request layout is unchanged. The third argument stays zero
and an RX mapping requires the process grant.

## Multicore boundary

`RUNTIME-MEMORY-MULTICORE.md` specifies the Stage 2 protocol, host evidence
and guest scenarios. Affinity, the big kernel lock, a local `invlpg`, or a
return to userspace alone is not treated as a shootdown. Mutable shared
syscall buffers are a separate problem and remain refused; their conversion
is not part of this implementation.
