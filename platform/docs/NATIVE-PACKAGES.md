# Native operator packages (development format 1)

`pkg` installs and runs a verified local application archive in an existing
operator session. It does not replace the OS image, install into `/bin`, fetch
from a network, solve dependencies, run install scripts, or enroll a publisher
trust root. Format 1 is provisional. The store is owned by the operator.
Multi-user package management remains outside this slice.

## Trust and provenance

An archive is unsigned. Installation requires the SHA-256 observed separately
for the exact transferred file:

```sh
sha256sum minigzip-stock.tgz
pkg install /home/operator/minigzip-stock.tgz EXPECTED_SHA256
```

Compare the host and guest observations. The digest provides transfer and
integrity evidence only: there is **no publisher authentication and no trust
root**. `pkg info` marks the publisher `unauthenticated` and labels source,
receipt, and toolchain fields `declared`. The receipt identity must equal the
SHA-256 of the packaged `ARTIFACT.json`; this binds bytes, not origin or licence
clearance. A restricted input retains its in-band marker and remains subject to
the existing publication refusal.

The artifact ID printed at install is SHA-256 of the exact package manifest.
Payload files have individual manifest digests. Content addressing and readback
detect changes; they do not make the store immutable against a same-principal
writer.

## Producing the two development variants

The ports collection builds stock zlib 1.3.2 by default. Its recorded FASTEST
variant uses the upstream-supported `-DFASTEST` switch:

```sh
python3 -B -I scripts/ports-collection.py build minigzip \
    --target x86_64-unknown-absd --kit "$KIT" --distfiles "$DISTFILES" \
    --output "$OUT/minigzip-fastest" --zlib-fastest
```

Use `1.3.2-stock` and `1.3.2-fastest` as package version labels. These are build
variants of one upstream release, not two upstream releases. Their compressed
bytes at the default compression level differ for the acceptance input, and
both outputs must decompress to that input. `-O2` versus `-Os` is not an
observable version distinction and is not used for acceptance.

`package-artifact.py ports` verifies a complete stage and packages its
executable, notices, and `ARTIFACT.json`. `package-artifact.py independent`
requires equivalent explicit executable, receipt, notice, source, and toolchain
inputs. Neither route has a publisher or curated-membership bypass. The
`pkg-authority-witness` executable is an independent package input; it and
`minigzip` are not installed in the base image.

## Commands

```text
pkg verify ARCHIVE SHA256
pkg install ARCHIVE SHA256
pkg list
pkg info ARTIFACT_ID
pkg status
pkg recover
pkg select NAME ARTIFACT_ID
pkg rollback NAME
pkg forget-previous NAME
pkg deselect NAME
pkg run NAME [--] [ARGUMENTS...]
pkg run NAME --replace-file ABSOLUTE_PATH -- [ARGUMENTS...]
pkg remove ARTIFACT_ID
```

Install only publishes an artifact; it does not select or launch it. `select`
chooses bytes for future runs and retains the prior ID for rollback. `rollback`
swaps current and previous for future runs only. After confirming an upgrade,
`forget-previous` drops only the rollback reference so the old artifact can be
removed without a deselect/reselect detour. `deselect` removes the resolution
record, not an artifact or run record.

`list`, `info`, and `status` are read-only: they create neither the store nor a
lock, format, or recovery record and work through a read-only binding. Every
mutation takes FSD `LOCK` on the opened store lock handle. This is whole-file,
per-handle locking, not a create-new lockfile; process death or session release
drops it. Recognized pending state reconciles under that lock on the next
mutation. Unrecognized objects remain for inspection and the refusal names
`pkg status` or `pkg recover`.

## Running with exactly delegated startup authority

Open input and output through the shell, then run:

```sh
pkg select minigzip ARTIFACT_STOCK
pkg run minigzip -- < input.bin > stock.gz
pkg run pkg-authority-witness
```

`pkg run` first publishes a complete boot-scoped `starting` record, then uses ordinary
`std::process`. The default `stdio-only` binding uses `ChildFs::None`.
After spawn it records PID, parent PID, and
incarnation, releases the store lock, and waits. The lock is never held while
the child runs. Clean exit removes the owned run record. An indeterminate start
remains `pending-start` and is never guessed unused. A run reference is named
by the launcher's PID and process incarnation, so a later `pkg` that reuses a
killed launcher's PID records its own reference beside the earlier one, which
still blocks removal. If the launcher's own incarnation cannot be observed, the
launch is refused. After a refused spawn,
the manager releases the starting reference only if the process census
establishes that no child survives. Another boot's records are stale because
no process is assumed to survive a boot-ID change. Live kernel
replacement that preserves processes would require revisiting that assumption.

The package's `stdio-only` declaration means exactly stdin, stdout, stderr, the
console duplicate of stdout, and read-only terminal-size observation when
inherited stdio supplies it. There is no filesystem/view, network, session,
foreground, playback, diagnostics, block, machine, maintenance, service-control,
or clock-owner role. The package child inherits the account with its spawn right
removed in both profiles. The authority witness prints its actual startup roles
and checks filesystem access, the network channel, and the kernel spawn refusal.
Named-file minigzip use must likewise fail without changing the input or
creating a `.gz`; stream redirection is the supported useful workflow.

A read-only caller cannot `pkg run`: no run reference can be recorded. Retry
with a writable operator store. There is deliberately no untracked-run
fallback. A missing incarnation or malformed/unavailable census also fails
closed.

The child's exit status is propagated unchanged. `pkg` diagnostics identify its
own failures and separately report child termination on stderr, so a numeric
collision is not ambiguous in the transcript. Arguments after `--` pass
unchanged. The child has no foreground channel: Ctrl-C is mediated by the shell
and `pkg` intermediary, not delivered directly as package-child foreground
authority. Ending the SSH session tears down the session tree, including `pkg`
and its child. In a legacy session the shell gives exactly `/bin/pkg run` a one-shot
spawn right; other commands retain the legacy descendant-spawn restriction. In a
legacy SSH session, `pkg` receives a sub-session control channel and reaps its
NoFs child on interrupt or session end before the shell force-kills it. An
accounted launch instead starts the package as a NoFs child that inherits the
session account's binding, so it ends with the session tree even if `pkg` dies first.

### Replace an existing file from an accounted SSH session

An archive produced with `package-artifact.py --authority replace-file` declares
the `static-absd-fsd` provider and the exact FSD protocol. The operator supplies
the file name for each invocation. An accounted session with a writable package
store and session-private scratch is required.

```sh
pkg run patch --replace-file /home/operator/source.c -- -d /home/operator source.c < change.diff
```

The package can read the nominated file, write within its invocation scratch
directory, and rename a staged regular file over the nominated name. FSD checks
both rename endpoints while handling the request. Direct writes, deletes,
renames to another name, routed remote targets and package-store entries are
outside this binding. The recorded grant names the normalized file path in the
current FSD lease. It grants no rights to later leases and does not freeze the
contents of the old file against other authorized writers. Keep the named file
stable while applying a patch. The patch receipt covers one file replacement
at a time. It does not establish multi-file atomicity or physical power-loss
durability.

### Direct-launch and verification limitations

Only `pkg run` is the supported, tracked launch route. Direct artifact-path
launches are unsupported and untracked; removal does not account for them. The
kernel stages the complete image before the child starts, so deleting an
artifact cannot harm an already running process, regardless of launch route.
The running-removal refusal is the package contract's reference rule, not a
memory-safety claim.

`pkg run` verifies the stored executable and the ordinary loader then reopens
the path. Loaded bytes equal verified bytes only when no same-principal writer
swaps them between those operations. This development slice does not add a
verified-image loader API.

## Removal and recovery

Current selection, previous/rollback selection, a starting or running record,
and malformed or unavailable references all retain an artifact. Removal does
not terminate a process. A rollback refusal names `pkg forget-previous NAME`.
An eligible artifact moves by no-clobber rename to `pending-remove` before its
recognized tree is deleted. Interruption leaves either the available artifact
or explicit pending removal. Recovery rechecks references, verifies the pending
manifest identity, and checks the remaining files against it before continuing.
The manifest is removed last. An empty pending directory can be removed on its
own, and unrelated objects are preserved.

Pending install is written and verified before no-clobber publication. Recovery
discards a regular pending-selection file, even if the write was interrupted.
The profile still names its last committed selection. Recovery also discards
unpublished run temporaries. If a child may have started, the already
published starting record still protects it. Malformed published run records
remain visible for inspection and block removal while allowing other store
operations. Store `format`
contains `1\n`; an unknown version refuses. Process interruption is not power
loss. Filesystem deferred commit and the writable guard own any stronger
durability statement; this slice makes no physical power-cut or writable
crash-resume claim.

## Runtime compatibility

The runtime compatibility check requires target `x86_64-unknown-absd`, the
image's kernel ABI and application startup ABI, and C interface ABI 2. The
non-graphical program pairs are `static-absd-stdio` with `stdio-only`
and `static-absd-fsd` with `replace-file`. For `replace-file`, the manifest's
FSD protocol must match the constant compiled into `pkg`, and launch requires
an accounted session. For `stdio-only`, the FSD protocol records provenance.
Release identity, filesystem format, and static build inputs record provenance
for both pairs.

## Data and foreground packages

Format 1 defaults to a program with an ELF entry point. A data manifest
declares `kind = "data"`, provider `data` and authority `none`. It has
no entry point and carries regular, non-executable members under
`root/data/`, notices under `root/licenses/` and its declared receipt.
Data members with an ELF signature are refused. Data may be selected
as input to a program. `pkg run` refuses to execute a data selection.

The archive reader checks compressed transfer identity, gzip framing,
USTAR layout, member identity and executable structure in bounded
buffers. Installation checks size declarations against capacity before
consuming an oversized member. The store then reserves block-rounded
space under its exclusive lock. Store payload quota defaults to half
the filesystem data-block capacity. New reservations also leave half
the currently free blocks for copy-on-write and concurrent filesystem
activity. FSD allocates the staged member lengths before the second
stream writes payloads. An ordinary copy failure discards the stage.
After process death, `pkg recover` discards the unpublished staging
tree. Only the final no-clobber rename publishes the artifact.

The `static-absd-foreground` provider declares `graphical` authority.
It uses the managed local session's ordinary foreground supervisor.
Both `pkg run NAME` and `graphical NAME` resolve a selected graphical
program there. Its optional `[data]` declaration specifies a selected
`package`, a `path` under its `root/data/`, the expected `sha256`
and the launch `argument` that receives the absolute bound path. The
shell checks the selected data identity and derives a filesystem view
for that single file, read-only. Starting and live references protect
both artifact identities from package removal through the child
lifetime. A selected graphical program with no data declaration starts
without a filesystem view. The package child receives the ordinary
foreground lease without descendant-spawn or diagnostics authority.
Selection and installation never create process or foreground grants.

## Non-goals

No network repository, signing key, trust daemon, package daemon, dependency
solver, multi-user registry, global automatic GC, service succession, live
state/effect rollback, public signing/publication, or new POSIX/Linux ABI claim.
The package store is `/home/operator/.pkg`; artifact paths are store internals,
not a supported direct-launch interface.
