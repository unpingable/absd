# Lab-only region consumer measurements

`regions-measurement` is an offline-developed diagnostic feature, not a
supported ABI or an ordinary release/profile option. It depends on existing
frame-admission accounting but creates no reservation, quota, authority,
builder class, heap override, or mapping permission. The product source and
diagnostic patch have separate identities. Source review and a fresh steward
occurrence admission are required before any instrumented guest.

The allocator-instance ledger joins each physical PID owner tag to one live
full process incarnation, registered before backing construction and closed
after existing departure, reclamation and reservation retirement. It records
successful physical transitions, including transient construction/rollback.
User, table, kernel-stack, simultaneous-total and held maxima have independent
event witnesses. Adding component maxima is not simultaneous ownership.
Reservation absence differs from a fully consumed positive reservation.

Coherent heap and distinct-leaf coverage are separate checkpoint witnesses.
Heap coverage counts committed present virtual pages, not virtual span.
Distinct table addresses are checked independently; physical user-frame
ownership remains a separate count. This diagnostic does not independently
prove user-PTE physical uniqueness or hardware departure. See the exact source
correspondence in
[the observer record](superpowers/specs/2026-11-22-region-observer-correspondence.md).

## Raw record consumer

Every owner is tracked, but raw summaries are emitted only for filesystem
children (`program::IMAGE`). Internal boot construction probes do not emit
summaries. Any diagnostic refusal invalidates the occurrence, including a
refusal attributed to an unselected owner.

The wire is fixed JSON with prefix `REGIONS OBSERVER `, version 1, and LF.
The existing boot identity, PID and incarnation accompany each success record.
Missing boot identity refuses measurement. CLAIM names the actual ABI heap
bounds/directory geometry, parent and program. BEGIN records the terminal
parent (which can change through adoption), program, event/checkpoint counts,
publication and measured kernel-stack use. Five PEAK and three COVERAGE rows
preserve their own witnesses; FINAL records closed zero ownership and absent
reservation. END binds all ten BEGIN-through-FINAL lines with a count and
FNV-1a32 digest. This digest detects incomplete/reordered bytes, not provenance
or authority. Source/ELF, producer and raw-serial hashes remain mandatory.

The shared frozen vector is
`tests/fixtures/region_observer_v1.serial`; actual allocator events and the
Rust formatter must reproduce its bytes, and the Python standard JSON reader
consumes those same bytes. It is an unpublished host protocol vector, not a
native consumer result.

Run the reader on development-host against the exact closed producer's raw COM1 capture:

```sh
python3 -I scripts/check-region-observer.py SERIAL \
  --boot BOOT_HEX --pid PID --inc INCARNATION \
  --minimum-heap-pages HEAP_PAGES --minimum-leaves LEAF_TABLES
```

All capitalized arguments come from the reviewed occurrence contract and its
actual identity/evidence. Add `--simultaneous` only when that contract requires
one shared checkpoint meeting both thresholds. Separate absolute maxima need
not occur together. Thresholds differ by actual workload; do not choose them
after observing a result. The CLI requires a published ordinary unreserved
filesystem child. The wire retains the independent maxima and final coverage
checkpoint, not every historical checkpoint. Consequently `--simultaneous`
can reject a capture whose middle checkpoint met both thresholds but was not
one of those retained witnesses. Occurrences that need arbitrary simultaneous
thresholds must pin their checks to emitted witnesses or extend the versioned
wire format with full history. Structural validation does not establish successful DOS
emulation, genuine compiler output, source correspondence, fresh census,
hardware safety or integration acceptance.

The reader refuses unknown versions/fields/types, duplicate JSON keys,
missing/duplicate/reordered records, mixed identities/boots, invalid counters,
inconsistent event/checkpoint witnesses, impossible hierarchy geometry,
nonzero terminal ownership/backing, missing stack measurement and explicit
refusal/loss evidence. All captured CLAIM groups must close; an incomplete
capture cannot be a complete-run result.

## Transport and resource limits

The sink is the existing `serial::com1_write` path, including managed console
mode. Ordinary `serial::write` is suppressed from COM1 in that mode and is
unsuitable. Raw COM1 is the consumer: retained kernel-log copies can be
clipped and must not replace it.

One CLAIM plus eleven summary records has a 512-byte bound per line. Two such
bursts fit an otherwise empty 16 KiB serial FIFO; the real Tx host consumer is
tested stalled and then drained byte-for-byte. This is not a promise about an
existing backlog, other output, physical UART timing or arbitrary concurrency.
The future request must account for those inputs. The patch changes no FIFO
capacity, UART wait policy or producer supervision.

The real transmit-loss message (`serial transmit loss bytes=...`) is retained
in the kernel log, not emitted to COM1. The reader rejects positive loss
evidence if supplied, but its absence from raw COM1 does not prove loss-free
delivery. Retain canonical VM status and required journal/terminal evidence;
complete records/digest do not waive the original occurrence predicates.

Measured x86 type sizes with the same core accounting. The allocator uses
263008 bytes without the diagnostic and 302448 with it (+39440 bytes). The
declared-image/thread-pointer, wire-v2, and exact supervised backing-history
development state increases Process to 15680 bytes and ProcessTable to 1011936
bytes. Snapshot uses 616 bytes and explicit coherent-scan scratch uses 4120
bytes. These are compiled type sizes, not total runtime stack bounds. The
initial linked diagnostic's direct-chain advisory lower bound was 24768 bytes
versus 30720 advisory/32768 stack. Its three unresolved
findings match the base (console recursion, AMDVI drain and keyboard indirect
calls); this remains an advisory failure/limitation, not a stack-safety pass.
The final source and build identities and any updated assessment belong in the
review receipt. Native canary observations remain a future obligation.

## Offline checks

The existing Makefile exposes the complete host gate as
`make check-region-observer-host REGION_OBSERVER_WORK=NEW_OWNED_ROOT`.
Choose the fresh root on the campaign's configured bulk storage and retain
the established build scope, toolchain and Cargo target settings. Reusing an
output root refuses before running controls. Individual commands are:

```sh
cargo test --lib --features regions-measurement observer
cargo run --example region_observer_vm --features regions-measurement
python3 -I scripts/test-region-observer-summary.py
python3 -I scripts/test-region-observer.py --work NEW_OWNED_ROOT
python3 -I scripts/test-region-observer-summary-mutants.py --work NEW_OWNED_ROOT
python3 -I scripts/test-region-observer-transport.py --work NEW_OWNED_ROOT
```

Use separate fresh roots for each tool. Compiled mutation controls must build
and fail assertions; setup/import/compile failures are preserved separately.
Native hook omission checks establish source correspondence, not executed
hardware behavior. The transport body test uses the actual routing source
with a host byte sink; it does not operate a UART or a guest.
