# patch: bounded Toybox adaptation, host-checked

Toybox 0.8.15 `toys/posix/patch.c`, Copyright 2007 Rob Landley, 0BSD (see
LICENSE). SOURCE.json pins the archive, the member, the licence, the explicit
upstream-to-adapted patch (`patch.patch`) and the adapted source (`patch.c`).
`scripts/stage-patch.py` verifies those identities offline and stages only the
two admitted members into a fresh destination; `scripts/build-userland.sh`
builds the staged source with the other userland ports. The adaptation keeps
Toybox's input format and option names and replaces its library calls,
file handling and hunk placement (below). It is a standalone program; no
Toybox multicall code is linked.

## Interface

`patch [-Rsu] [--dry-run] [-p N] [-F N] [-d DIR] [-i PATCHFILE] [FILE]`

Unified diffs only, read from PATCHFILE or standard input. Names come from the
`--- `/`+++ ` lines, quoted with C escapes (as `diff` writes them) or up to a
tab; a date after the tab on the same line whose year is exactly 1969 or 1970
means `/dev/null` (Toybox accepted any year up to 1970 and read it with
`strtol`, which could cross into the next line). Without `-p`
every directory is stripped (Toybox); `-p N` strips exactly N. FILE replaces
every target name without stripping. `-R` reverses, `-s` silences
progress, `-u` is accepted and ignored, `-d` changes directory after the
patch is read, `--dry-run` reports without writing.

## Safety contract

- The whole patch is parsed, and every target name, type and identity
  checked, before any file is written: a malformed patch or a refused name
  changes nothing. Content (hunk matching, removal checks) is checked per
  file while applying, so a later file's failure can leave earlier files
  already changed (status 1); see the per-file rule below.
- Names are normalised before the checks (`.` components and repeated
  slashes dropped), and two targets that are the same name or, when they
  exist, the same file (device and serial) are refused, so `f`, `./f` and a
  hard link to `f` cannot be patched twice in one run. The FILE operand
  passes the same checks.
- Refused (status 2): absolute names, names with a `..` component, names
  that are empty after `-p`, `-p` deeper than the name, a target patched
  twice in one patch, a symlink or non-regular target, NUL bytes in the
  patch or a target, inputs over 4 MiB, malformed `@@` headers (non-digits,
  over 10,000,000, missing fields), hunk bodies shorter or longer than their
  counts, body lines with another prefix, hunks outside a file.
- A file changes only when all of its hunks apply. The result is written to
  a `.patch-XXXXXX` (mkstemp) in the target's directory by default, flushed,
  fsynced, closed and renamed over the target, keeping its mode. The temporary
  is removed on write or rename failure. Each file has its own replacement
  operation. Other files still apply when one fails (status 1).
- Creation (`/dev/null` old name) refuses an existing file; an empty old range
  on a real name creates the file only when it is absent. Removal (`/dev/null`
  new name) unlinks only when the hunks remove the file's exact content.
  Toybox removed on the header alone, without reading the file.

## Package staging

An operator package launcher can set `ABSD_PATCH_STAGE` to an existing
private directory on the same filesystem as the target. The value must be
absolute, must fit in 4096 bytes including the temporary filename and
terminating NUL, and must have no trailing slash. The final path component
must be a directory. On Linux it must belong to the effective user and
permit no group or other access. On ABSD the launcher's FSD grants supply
directory access. The launch must keep the stage pathname stable through
publication.

When the variable is present, temporary output is created in that directory.
`patch` returns status 2 for an invalid stage or a failed replacement and
has no fallback to the target directory. The destination still comes from
the patch or FILE operand. On ABSD, the rename depends on separate FSD
authority to replace the exact target entry. Directory access alone does
not grant replacement authority.

## Placement

Hunks apply in order in one forward pass. Each matches its old side
(context and removed lines, including `\ No newline at end of file`) at the
position nearest its header line plus the drift of earlier hunks, at or after
the end of the previous hunk; ties go to the earlier position. A hunk that
starts at line 1 with less leading than trailing context must match at the
start. A hunk with no context line anywhere (leading, interior or trailing)
must match at its header line exactly; any context line allows an offset.
`-F N` (default 0; Toybox defaulted to context minus one, GNU to 2) lets up to N
leading and trailing context lines differ, never all context of a side.
Offsets and fuzz are reported as `Hunk #N succeeded at L with fuzz F
(offset D lines).`

## Status

0 every hunk applied; 1 a hunk or file failed (missing target, existing file
to create, content left after a removal); 2 usage, malformed patch, refusal or
I/O error. Failed hunks are reported on standard error.

## Host checks

```
python3 scripts/stage-patch.py /path/to/toybox-0.8.15.tar.gz /new/empty/staged
make -f userland/patch/Makefile ROOT="$PWD" SRC=/new/empty/staged OUT=/new/host SIDE=linux
python3 -I userland/patch/test.py --out /new/empty/test-output [--seed N --rounds N]
```

`test.py` builds this source and `userland/diff/diff.c` with ASan/UBSan and
runs seeded diff→patch round trips (forward and `-R`, with and without final
newlines), a symlink target, multi-file partial failure, a malformed later
file, the size bound, `--dry-run` over create/modify/remove, out-of-order
hunks, an interior no-newline marker, private staging with `-d`, invalid
stage paths and cross-device rename failure when a second writable
filesystem is available. The fixture cases (`userland/cases.tsv`,
`patch-*`) are the pinned host reference for the guest matrix. Neither runs
the ABSD binary; guest behaviour is unverified until the steward's run.

## Limits

No context or ed-style diffs, no `-b`/`-o`/`-r`/`-N`/`-E`/`-l`/`-v`, no
reject files, no git rename/mode extensions (their header lines are ignored),
no directory creation (a new file's directory must exist). Parent directory
components are not checked for symlinks; the target itself is (lstat before
validation, `O_NOFOLLOW` where the C library defines it, `rename` replaces
the name rather than following it). The namespace must be stable while patch
runs: the lstat-then-rename sequence is not atomic against concurrent
replacement.
