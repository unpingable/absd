# absd-klog-frames: the promised kernel-log export

`dmesg --frames` is the promised, machine-readable export of the kernel
diagnostic ring. Its object types, fields and meanings are an interface.
`dmesg`'s text lines are presentation and are not. dmesg(1) is the reference.
This note records the contract, what it rests on and its limits.

## What it rests on

The export reads the existing kernel read frame v1 (syscall 0x7fc0,
`runtime/src/kernel_log_wire.rs`); no kernel change was needed. Each read
returns one record verbatim:
- the record's `sequence`, `ticks`, `flags`, `severity` and `source`, and up
  to 480 text bytes;
- `next`, `oldest`, `end`;
- `lost`, the sequences overwritten since a nonzero cursor;
- `producer_dropped`, the cumulative contention counter.

The kernel's K1 promise (kernel `docs/KERNEL-LOG.md`) makes this enough:
- committed records take consecutive sequences from 1;
- an uncommitted byte or emit takes no sequence, and is counted in
  `producer_dropped`;
- a reader that sees `lost` 0 and `producer_dropped` unchanged across its
  reads has every record committed in that range.

The export turns those facts into explicit objects, so a consumer never has
to infer them from silence.

## The contract (version 1)

- **Lines.** One JSON object per line, ASCII only. The object types are
  `header` (first), `entry`, `gap`, `drop`, `caught_up` (follow only) and
  `end` (snapshot only, last). The fields are exactly those in dmesg(1).
- **Accounting.** From the start sequence, every committed sequence appears
  exactly once: as an `entry`, or inside one `gap`'s inclusive
  `first`..`last` range, where `count` = `last - first + 1`. Every advance of
  the kernel's drop counter appears as one `drop`, with the new count, the
  total and the ring ends that bound when it was seen.
- **Text.** `text` and `source` carry one code point per byte, U+0000 to
  U+00FF. ISO-8859-1 encoding of the decoded string returns the exact bytes.
  Nothing is skipped, replaced or truncated beyond the kernel's own 480-byte
  record limit, which the `truncated` flag discloses.
- **Completion.** A snapshot ends at the ring end its first read observed,
  and its last line is `end`. Output without `end` is incomplete. A follow
  export writes `caught_up` each time it has delivered everything committed
  so far.
- **`dropped` on `entry`, `caught_up` and `end`** is the kernel's cumulative
  producer drop count from the read that produced the object. On a
  snapshot's `end` that is the final read, which may be later than the read
  that fixed the snapshot boundary.
- **Resume.** A collector keeps three things: `boot`; the resume sequence S
  (an entry's `seq` + 1, a gap's `last` + 1, or `caught_up`/`end` `next`);
  and the drop total D (the `dropped` or `total` of the last object that
  carries one). In the same boot it restarts with
  `--frames -w --since S --boot B --dropped-total D`, where B is the
  saved `boot`. `--boot` and `--dropped-total` are given together or not at
  all, and a B that is not this boot (or an unknown boot) ends the command
  with status 1: a stale total from another boot could otherwise hide
  drops. The next `entry` or `gap`
  begins at S, and a `drop` reports only advances past D. A collector
  restarted this way repeats and omits nothing, drops included. The header
  echoes D as `dropped_total` (null when not resumed). In another boot
  sequences and totals restart, so the collector begins again without
  either option.
- **Contradiction.** The export checks the kernel's `lost` against the
  sequences it receives. Any of these ends the command with status 1 and a
  `contradiction` diagnostic on stderr:
  - a disagreement between `lost` and the sequences, including from cursor
    zero;
  - a repeated or backward sequence;
  - a falling drop counter;
  - a counter below the resume total `D`.

  The contradicting read produces no lines. Lines from earlier reads stand,
  and the output then has no `end`.
- **No filters.** `--level` and `--source` are refused with `--frames`.
- **Versioning.** `header.version` is 1. Version 1 is first published when
  this export is integrated. It has had no earlier consumers, and its field
  set, including the header's `dropped_total`, is the set specified here.
  After publication, any change to the object types, their fields or their
  meanings takes a new version. Consumers must refuse a version they do not
  know.

## Limits

- **Retention.** The ring retains 128 records. A collector that starts late,
  or falls behind a burst, sees an exact `gap`. The export does not recover
  overwritten records. To minimise gaps, start the collector early:
  `dmesg --frames -w` from boot or from `SPAWN EXHAUSTION OK`. Records
  overwritten before it starts appear as one `gap` from sequence 1 (or from
  `--since`).
- **Rate.** A follow reader reads one record per call and sleeps 100 ticks
  only when caught up. A producer that outruns it creates gaps, never silence.
- **Drop timing.** `drop` gives the ring ends a drop was observed between,
  not the record it would have joined. A streamed line that lost bytes
  carries the `damaged` flag.
- **Ordering.** Sequences state commit order only, per K1: not event order,
  and not cross-CPU causality.
- **Authority and identity.** The export uses the same Diagnostics read
  authority as `dmesg`, and confers nothing more. `source` is the kernel's
  record source. Whether a `service.*` source is attested to its writer is
  outside this export (svc-oracle G8).

## Tests

`python3 scripts/test-dmesg.py` compiles the shipped `dmesg` against a
deterministic transport mock and the real wire decoder. It runs:
- the `dmesg_frames` unit suite, which includes a model of the kernel's ring
  read;
- the end-to-end frame cases: header and trailer; a round trip of all 256 byte
  values; a forced 300-record overflow giving exact gaps with and without
  `--since`; resume from a sequence, and resume with the drop total; explicit drops; refusal of a misreporting
  kernel and of filters; and follow's `caught_up`.

`python3 scripts/test-dmesg.py --mutants` applies sixteen mutants:
- lossy escaping and a raw quote;
- a silent gap and an off-by-one gap;
- an unchecked `lost` and a silent drop;
- resume that skips one or repeats one;
- a dropped snapshot-boundary gap;
- a silent `caught_up`;
- filters allowed;
- a resumed drop total ignored, by the exporter or by the command line, and
  an unchecked resume boot;
- an unchecked sequence regression, and an unchecked cursor-zero
  consistency check.

Each must fail the suite.
