# D2 spawn and host gate changes

## Abort record at 313ecbba

The scheduler's sole serial writer is `write_spawn_aborted` in
`src/sched.rs`. It checks that handles and owned frames are gone, writes
`SPAWN ABORTED`, then logs the child's own `SPAWN BINDING`.

| Path | Who owns completion |
| --- | --- |
| Frame admission refuses after claim | Before the image load, `ProcessTable::refuse_construction` calls the writer once and unclaims. |
| Image load, startup install, or vector copy refuses after claim | `spawn_transition::refuse` attempts resource release. On immediate success, `KernelAbort::refuse_construction` calls the same table helper. |
| Abandon a fully built Created child | `spawn_transition::abort` fences the child and releases retained handles. On immediate resource release it records and unclaims. |
| Resource release defers either shared transition | The slot and reason stay pending. The scheduler revisits it and the retry checks resource release again. On success it restores Created, takes the reason, records once and unclaims. |
| Bound retirement owns a Created child, including a pending refusal | `begin_bound_end` takes ownership and clears the ordinary abort reason. The progress loop owns the drain, record and reap. It emits the abort record in place of a bound terminal record. |

The invariant failed at the assigned base. `runtime_memory::begin_exit` may
refuse the teardown while another exit or transition owns the arbiter, even
for a never-run child. A failed startup install or vector copy can leave the
default console or root grants present. The deferred route bypassed the
table helper's handle discard and the retry reached the writer with live
handles, triggering its assertion before emitting the record. Discarding
provisional handles when deferral is established also prevents bound
retirement from treating those entries as retained references. Both routes
are exercised with a provisional console in the production fix's host tests.

## Spawn-aborted audit

- Keep the formatter and single production writer checks, and require the
  writer's serial call to be followed by binding evidence for the same
  process. A second formatter caller or a writer that never emits to serial
  could otherwise keep the transition mock green.
- Check the four post-claim error exits by their guards and destinations.
  Frame admission keeps the direct route and must precede the load. The
  other three exits must reach shared refusal. Require the cleanup to be a
  statement at the same level as the return. A comment with the cleanup
  text or a nested conditional cleanup otherwise satisfies a substring
  check. Remove the obsolete count of
  direct calls and the obsolete per-branch release operation. Check the
  shared release-before-completion order and the kernel effect adapters
  that take the immediate and retry routes to the writer.
- Check the scheduler scan, bound continuation priority, and retry dispatch
  with the saved child and reason. The host library tests invoke the shared
  transition directly, so a severed scheduler edge would otherwise escape.
- Update the three dropped-cleanup mutants to remove the route at each
  individual refusal. Move the old record-before-resource-release mutant to
  the shared refusal sequence, where the order now lives. Keep the
  frame-admission ordering, bound-end, immediate Created-abort, parent,
  binding, and direct-refusal controls.
- Run the shared transition tests with and without
  `memory-object-experiment`. Remove or duplicate the deferred record,
  keep the retry pending after successful release, retain a provisional
  handle, and sever the scheduler retry edge. These controls distinguish
  missing evidence, duplicate evidence, a stranded slot, and lost scheduling.
- Require one match per mutation edit, rejecting stale or ambiguous
  anchors. Require a structural rejection, test assertion failure, or
  fixture panic before reporting RED. Compile failures cannot stand in for
  assertion results. Use a distinct Cargo target for each copied tree.

## Record-contract audit

The omitted-unclaim control now anchors to the entire line at the immediate
abort's indentation. It still drops that unclaim and leaves the separate
retry's unclaim in place. The next control moves the immediate record before
the release attempt using the new conditional release block as its anchor.
The old anchor described a release statement removed by D2. Keep the
existing target uniqueness check and require Rust test failure evidence
before counting a library mutant as rejected.

## D2 host controls

Wire the four suites as direct isolated Python invocations in `make check`.
The ordering control reads tracked excerpts of the original S2R7 and S2R8
scenario 3 serial logs from `kimi-wine-shm-20261205/runs`. The excerpts retain
every record consumed by the checker in its original order. Both original
logs and both excerpts must fail for missing revocation identity. The copied
records allow the same negative controls to run from a clean checkout.

The recipe control uses a tracked excerpt of the accepted Stage 2 validation
request in `tests/fixtures/runtime-memory-smp-recipes.md`. It verifies the
positive input first, then demands the specific missing-ACK rejection for
the altered recipe. This makes the existing negative control runnable in a
fresh checkout and prevents an already-invalid fixture from satisfying it.
The fixture passes through the live Makefile's external GRUB template.
The steward's matching inventory rows belong in the composition that
integrates these commits, where the coverage check can enforce both entry
points without breaking in-flight receipts on older trees.
