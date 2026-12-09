# Filesystem crash-interrupted overwrite scout (#198)

Date: 2026-11-08. Scope: host-only source audit and disposable in-memory block
devices. This is a disposition and replay witness, not a filesystem fix,
physical power-loss claim, or new release gate.

## Accepted source and prior C6 outcome

The accepted local pair at inspection was kernel
`98042026807b1fe88cc44175ed2ca027c11ab061` and platform
`dc0be7745e618f3c17febe31c984103e98b10d08`. The scout worktree is pinned to
that platform revision. The active `format28` lane concerns first-format import
and native toolchain work, not overwrite atomicity.

Current format 2 writes file data through in place. Namespace and block-map
changes commit by writing the alternate whole metadata image, flushing, writing
one superblock sector, and flushing again (`fs/src/lib.rs:5-11`,
`docs/FILESYSTEM.md:220-264`). This is copy-on-write metadata, not versioned
file content. A completed sync makes completed writes and lengths durable;
until then, an interrupted overwrite may expose any subset of written units.

The October native-persistence branch ends at `35b697cf407ee35f5052a8e1f1842ad5f19c951f`
and is not an ancestor of accepted `latest`. Its
`docs/native-persistence-engine/HANDOFF.md` records terminal
`C6_NATIVE_FS_REFUSE` on 2026-10-06: feasible reclamation before ordinary
NoSpace was unresolved, canonical integration and a production format change
were explicitly not made, and the incomplete composition was not a pass. The
later semantics handoff did not reverse that disposition. No integrated C6
copy-on-write data mechanism was found.

## Replay witness and actual bytes

Run from this worktree with an external `CARGO_TARGET_DIR`:

```sh
cargo test --manifest-path fs/Cargo.toml a_run_that_fails_part_way_is_not_atomic_and_poisons
cargo test --manifest-path fs/Cargo.toml synced_overwrite_replaces_the_previous_synced_content
cargo test --manifest-path fs/Cargo.toml synced_data_survives_every_later_crash
cargo test --manifest-path fs/Cargo.toml noclobber_never_replaces
cargo test --manifest-path fs/Cargo.toml crash_during_rename_noclobber_install
```

All five focused tests passed on the pinned source. The full package then
passed 44 unit tests and 7 multiwriter tests, with 0 failures.

The smallest counterexample already exists at `fs/src/tests.rs:2096`. It first
synchronizes a 4096-byte file containing `pattern(7, 4096)` (A), then overwrites
it with `pattern(9, 4096)` (B). The injected run failure lands exactly three
512-byte sectors and refuses the fourth. A later mount at the same committed
sequence succeeds and returns B in bytes `0..1536` and A in bytes `1536..4096`.
Namespace and metadata are valid; content is silently mixed. The added direct
control synchronizes the same B overwrite and reads exactly B after remount.

The replacement controls exercise the existing application protocol:
create/write/sync a distinct temporary file, then rename it. Replacing rename
returns either whole `original` with the temporary name still present, or whole
`replacement` with the temporary name gone, at every tested crash point. The
no-clobber install control likewise exposes the final name only with the whole
new file. These tests use the actual `Fs` implementation and in-memory device,
not a metadata-only oracle.

The counterexample's `RunDisk` models an in-order acknowledged-sector failure:
three 512-byte sectors of a 4 KiB block change. The documented power-loss law
also permits loss or reordering of unflushed writes per aligned 512-byte or
4 KiB unit (`docs/POWER-LOSS.md:43-59`). It assumes atomic units and excludes
torn units. Neither this scout nor QEMU establishes a physical drive's flush,
cache, or tearing behavior.

## Disposition

This is a **documented limitation of arbitrary in-place overwrite**, not a new
regression or a violation of the current sync contract. It is not ambiguous
under the tested device model. The last synchronized version is not generally
recoverable after sectors of a later unsynchronized overwrite land.

The appropriate next useful promise is **(2), atomic replacement for callers
using the replacement protocol**, not (3), universal old-or-new semantics for
ordinary writes. Promise (1) accurately describes current ordinary overwrite
semantics. Promise (4), real physical power-loss behavior, remains separate
and unestablished.

A safe replacement mechanism already exists, so the gap is not a missing rename
primitive. The remaining product work is to select and expose one consumer's
safe-update path clearly, and to require that consumer to sync the temporary
file before the replacing rename. A green namespace test alone is not evidence
of whole-file content recovery; the replay above checks the bytes.

## Smallest credible routes

1. **Adopt a narrow safe-replacement helper/protocol using existing primitives.**
   Create a different temporary object, write and sync it, then replace the
   destination by rename, with failure cleanup and an explicit consumer test of
   old/new content. Add only the helper/documentation needed by one real
   consumer. This requires no format or syscall change. Costs are temporary
   space for both generations, whole-image metadata commits, temporary-file
   cleanup, and conformance by each participating application. It does nothing
   for arbitrary in-place writers or open handles to the old object.
2. **Version file data or add copy-on-write data blocks.** This could preserve
   a previous synced generation across partial ordinary overwrites, but changes
   allocation, free-block reuse, recovery, capacity, and old-data migration.
   It would need a new assessment of region size and FSD memory use, plus
   consumer and SQLite WAL compatibility review. It is not justified by this
   scout and should be escalated rather than silently attempted.

Route 1 is recommended. Astra should first replay the five focused tests on
this commit, then implement only the steward-admitted consumer-facing route 1
slice with old/new content falsifiers. No broad journal, fsck, format rewrite,
physical experiment, or universal overwrite-atomicity claim follows.
