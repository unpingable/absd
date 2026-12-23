# Experimental ABSD filesystem (format 2)

Status: **experimental**. The current format is 2 ("Format 2" below): the
library mounts nothing else. Format 1 is still read by the host reader
(`scripts/absd_fs.py`) and by nothing on the target; a format change is a
host-side migration into a new image, never an in-place upgrade.

The filesystem exists because AG's real SQLite store needs it (see the route
decision in the kernel's `docs/DURABLE-JOURNAL.md`). It implements exactly the
naming, identity, installation, sync, and locking semantics that workload
demonstrated, and nothing else.

> **Present design invariant: exclusive writer.** Any check-then-act
> sequence in the filesystem, the SQLite VFS, or their callers that is not
> itself one atomic operation is sound only because exactly one process
> writes the filesystem region: init hands the read-write block handle to
> one worker at a time, or, in an `fsd` boot, to the file server
> (`absd-fsd`), which alone links the library over it; everyone else gets
> a read-only duplicate or a file server channel. The server trigger has
> fired (below); the revalidation is recorded under "File server".

## Placement

A userspace library (`fs/`, crate `absd-fs`) linked into the one process that
holds the block handle. The kernel is unchanged: it still exports a bounded
block object with read, write, flush, and handle rights. Init hands the
read-write handle to one process at a time: in a qualification durable boot
to one worker, with a replacement only after the previous worker's exit; in
an `fsd` boot to the file server for the whole boot, so a served generation
is replaced only by a machine reset (kernel `docs/PROCESS-STARTUP.md`,
"Served boot and orderly shutdown"). One process's memory is the whole lock
and open-handle state. The `std::fs` PAL forwards to runtime hooks
(`runtime/src/storage.rs`); SQLite uses a native VFS (`sqlite/`) over the same
mounted instance. `absd-fs` is `no_std` behind a four-method sector-device
trait, so its host tests enumerate every crash point of every operation
(the rump-kernel pattern from `DESIGN-INFLUENCES.md`, now triggered).

Server tripwire (fired 2026-09-26; measured by `fs/tests/multiwriter.rs`
and `scripts/fsx-experiment.py`): SSH sessions must write, at
the same time, with authority narrower than the device. Two processes
that each mount one region writable lose updates, alias blocks, and can
leave a superblock pair no mount accepts, silently; a reader beside a
writer reads reused blocks. So in an `fsd` boot the library is linked
into one server process and nowhere else.

## File server

See [native filesystem hierarchy v0](NATIVE-HIERARCHY.md) for the path
conventions and replacement boundaries of presented views.

`absd-fsd` (`fsd/`: protocol, mount lists, dispatcher, host-tested;
`ssh/src/fsd_main.rs`: the process) serves every other process over pipe
channels init minted at boot. Each channel carries a mount list and an
open-file table in the server; clients send paths and their own handle
numbers, never block addresses. The `std::fs` hooks of a process whose
startup record names channels and no block handle go there
(`runtime/src/fsd.rs`).

The session-side `fsd-probe block` diagnostic reports whether the runtime
exposes a block handle from its startup state, including block and
filesystem-view startup mappings. Whole-process handle coverage is
UNVERIFIED: handles include issue tags, and the current userspace interface
provides no complete enumeration of issued handle values. This diagnostic
performs no block-device reads or writes.

Mounts bind normalized pathnames, not object identities. A channel cannot
rename either endpoint or remove a directory that is a strict ancestor of
one of its mounts: these operations return `-16` (busy), even below a wider
writable mount. This keeps a nested read-only carve-out at its configured
path when that channel mutates the namespace. The existing read-only and
mount-point refusals still apply, and writable siblings remain mutable.
Another channel with broader authority retains its own namespace rights;
this is not an immutable-object guarantee against an authorized parent.
DERIVE LIST compares the longest matching parent and child mount at every
boundary in both lists: a child can never gain read or write access the
parent lacks. It may omit a read-only entry only when its remaining list
is equally restrictive or narrower there. MKDIR may create a missing
ancestor, which then stays pinned against that channel's rename/RMDIR.

Revalidation of the exclusive-writer invariant for this shape:

- One request is one library call (or, for `close` of a written file, a
  call and a commit), run to completion before the next request of any
  channel. Every client therefore sees one namespace and one set of file
  contents; a stale view does not exist.
- Concurrent mutation is defined by that order: `write_at` requests are
  applied whole, the later one winning for the bytes both cover; create
  with `create_new` has exactly one winner (the other gets `-17`); rename
  replaces atomically and no-clobber rename refuses; locks are the
  library's per-handle `flock` locks across all channels. A client's own
  sequence of requests (stat, then create) is not atomic against another
  client's, exactly as on Unix; the atomic primitives above are what a
  client relies on. Nothing was added to make tests pass.
- Durability: namespace changes commit before the reply, as before; file
  data commits when its writer closes it, on `sync`, when a session is
  released, and at most 200 ms (`COMMIT_TICKS`) after an unsynced write.
- A session killed mid-write leaves every whole `write_at` it sent and
  nothing of a request cut off mid-frame; the release commits what it
  wrote. Every frame carries its holder's sequence word and a check over
  the whole frame (`fsd/src/proto.rs`), so the bytes a dead holder left
  can never be completed by the next holder's, on a lent channel included:
  the hybrid fails its check and is dropped, and the next holder's whole
  request is found behind it. Bytes that are no frame (`fsd-probe
  garbage`) are dropped the same way; nothing is dropped while the frame
  at the head may still complete, so a slow writer is never cut off. A
  release discards no whole request the session sent while bound: one
  still waiting is read and refused (`-13`); once the released channel is
  quiet, what can never complete is dropped and the channel settles. Only
  the slot's next binding discards what predates it (`fsd/src/inbox.rs`,
  `Server::release` and `Server::bind`). Before it first serves, the file
  server sweeps `/tmp` whole (`FSD SWEEP`), so scratch of sessions a reset
  left bound does not outlive their boot, and it keeps a reserve of the
  object budget (`SCRATCH_RESERVE`) that only a session's scratch
  directory may use, so a filesystem the sessions filled still binds a
  session for the operator to delete from.
- The SQLite VFS still needs a mount in its own process (`with_fs`); SQLite
  over a file server channel is not built.

### Routed mounts (absd-coord#124)

The file server can serve part of one view from a file helper on another
channel instead of from the local filesystem (`fsd/src/route.rs`). It is
the mechanism and its first test consumer only: no shipped program starts
a helper yet, and there is no `mount` command. The lease profile refuses
all three requests below (`-95`).

- A helper channel is a spare its session gave up. A process on a bound
  spare sends HELPER (`u32` helper protocol, now 1): its opens, mounts and
  routes go, it is served nothing from then on, and the reply's status is
  its one-based spare number in the session's DERIVE list. The server
  writes forwarded requests on that channel's reply pipe and reads their
  answers from its request pipe.
  The helper ends when its session derives or underives that spare again,
  or is released or rebound, when the channel's pipe ends, or when its
  process is gone (only the spare's two keepers, sshd and the session's
  process, still hold its ends and nothing it sent is unread).
- A view attaches a routed mount to itself with ATTACH (helper spare number,
  export number, mount point) on its own channel. Attaching is a right,
  not ambient: the session's own channel (its root view) may attach any
  live helper of its session; a derived view may attach only what its
  DERIVE granted. DERIVE's optional trailer `u8 1, u8 helper, u64 export,
  u16 length, export path` uses the same spare numbering and grants one
  helper incarnation's export from that path down (`/` for all of it).
  The child's route starts there. An ATTACH for a different helper or
  export from a derived view is `-13`. The grant ends with the
  derivation and with the helper. A grant for a helper and export the
  child already holds a narrowed copy of must lie inside that copy, so a
  child narrowed to a subtree never reaches the export outside it.
  The mount point must be a directory the view already sees under one of
  its own mounts, so attaching shows it no name it could not see; routed
  mounts in one view do not nest, and a local mount below the point is
  refused. The local directory underneath is hidden while the mount
  stands and is seen again after. CONTROL attaches nothing. ATTACH returns
  the session-local mount number, also carried in the routed filesystem
  identity. Derived copies keep the same number.
- A mount belongs to the view that attached it. A child gets it only
  through DERIVE: whole when the child's mounts cover the mount point,
  narrowed to a subtree when the child was given a directory inside it,
  and not at all otherwise. A mount attached later is not added to
  children already made. A derivation that would split routes past four
  (`MAX_ROUTES`) is refused. DETACH (mount point) in the view that attached
  the mount ends it there and in every view derived from it; in a derived
  view it drops only that view's copy.
- Each HELPER mints a new incarnation, and a mount remembers the one it
  was attached to: a later helper on the same channel number answers
  nothing for it. Requests under a mount whose helper has ended get `-5`
  until it is detached.
- The file server decides access; the helper supplies names, attributes
  and bytes. The helper is sent an export number and a path below that
  export. It is never sent the session, the view's own path or a handle
  number, and it keeps no state for the server: an open file is the
  opaque identifier the helper returned for it. Attributes come back
  read-only and with a filesystem identity of the mount's own, whatever
  the helper said; its refusals are narrowed to those a read-only tree can
  give. A reply that is not what the request allows is answered `-5`.
- Read-only: OPEN for reading, CLOSE, READ_AT, FSTAT, STAT, READ_DIR (the
  whole directory in one reply) and CANONICAL. Every mutation under a
  routed mount is refused without being forwarded. Nothing is cached.
- A forwarded request parks only the channel that sent it. Other channels
  are served as if it did not exist. Forwarded request numbers advance
  within the session binding, including across helper replacements. If
  the helper has not answered after about three seconds
  (`DEADLINE_TICKS`, below the runtime client's own
  five-second exchange budget) the asker gets `-110`, and a later answer
  is dropped. A helper may be owed at most 16 answers (`MAX_PENDING`); one
  more request is refused `-16` at once. Only frames of requests still
  pending wait to be written to it, so a helper that stops reading costs
  bounded memory.

Proven natively by `scripts/fsd-matrix.py` (`FSD ROUTED MOUNT OK`, `FSD
ROUTE BLACKHOLE ISOLATION OK`) with a test helper uploaded to the session,
never installed (`src/bin/fsd_route_probe.rs`).

Not built: a real helper (the NFS helper of #124 and its network grant),
a shell command that makes a helper and attaches it to the shell's view
(the native test borrows the session channel from inside a pipeline),
a way for the runtime to send an attach grant with the DERIVE it makes for
a child, MOUNTS listing a routed mount, or the runtime's knowledge of `-110`.

## On-disk layout

Layout version 3 gives the second half of the device to one filesystem
region. The default 256 MiB operator image has a 128 MiB filesystem region.
Existing images retain the geometry written for their own device size.
For a 128 MiB image, use an ordinary backup and `release.py restore --clone
--disk-profile 256m` to grow a copy. See the
[operator runbook](OPERATOR-RUNBOOK.md#restore-as-a-second-machine-clone)
for the command and identity check.

The filesystem region contains:

| Sectors | Content |
| --- | --- |
| 0, 1 | superblock slots (sequence parity selects the slot) |
| 2..8 | zero |
| 8.. | metadata half 0, then half 1 |
| data_first.. | 4 KiB data blocks |

A superblock names a sequence, the image length and SHA-256, the fs instance
id, and the geometry, and carries its own SHA-256. The **metadata image** is
the whole namespace: header (fs id, sequence, next object serial) and one
record per named object `{serial, parent serial, size, kind, read-only,
mtime, name, block list}`. There is no allocation bitmap: the allocated set is the
union of referenced blocks, and a duplicate or out-of-range reference refuses
the mount.

## Format 2

Format 2 is format 1 with an explicit version and one new field per
object (`docs/RELEASE.md` section 6 in the coordination tree has the
release side):

- The superblock magic is `ABSDFSS2` and the image magic `ABSDFSI2`; the
  version word after each (offset 8, `u32`) is 2. Format 1 was
  `ABSDFSS1`/`ABSDFSI1` and 1.
- An object record grows from 32 to 40 fixed bytes: `serial`, `parent`,
  `size` (u64 each), `kind` (u8), `read-only` (u8), name length (u16),
  block count (u32), then `mtime` (u64) at offset 32, then the name and the
  block list. Everything else (header, superblock, geometry, commit) is
  unchanged.
- The object budget stays 64 KiB and counts 40 bytes plus the name per
  object (`record_bytes`), so the same region holds fewer objects than
  under format 1 (about 1,300 objects with 10-byte names instead of 1,560). The
  host reader counts the same way for each format.

**Refusal.** A superblock of the family (`ABSDFSS` and a version digit)
with any other digit, or `ABSDFSS2` whose checksum holds but whose version
word is not 2, is `Error::UnsupportedFormat`: named, distinct from
`Corrupt`, errno `-95` from the file server and the runtime. Mount never
reads such a region, never repairs it, and never falls back; `format`
refuses it as not blank, and a served boot stops with `FSD FAILED mount:
UnsupportedFormat: ...` instead of formatting. A format-2 superblock that
fails its checksum is still `Corrupt`. Every structural check of format 1
holds unchanged.

**`mtime`.** Unix seconds of the last change to a file's content or size,
or to a directory's entries. The value comes from a clock the caller sets
(`Fs::set_clock`); the library never reads one. 0 means unknown, never the
epoch: it is what an operation records when the clock is unavailable or
refused, and what every object gets from a process that sets no clock.

- Set: at creation (create, mkdir); on `write_at` that changes the size or
  any byte in its range; on `set_len` (and open with truncate) that
  changes the size; on the parent directory for create, mkdir, unlink,
  rmdir, and tree removal (the surviving directory whose entries changed);
  on both parents for rename. A rewrite of identical bytes is no change:
  the library compares the bytes it is about to write with the device's,
  sector by sector, and only while the new `mtime` would differ from the
  stored one, so a burst of writes in one second costs at most one
  comparison read per sector until the first difference. `set_len` to the
  current size, and an empty write, change nothing.
- Not set: on the renamed object itself, on `set_readonly`, on open, read,
  stat, sync, or close.
- Durability: like size, an `mtime` changed by a write is made durable by
  the next commit; an in-place write that changes `mtime` makes the next
  sync a commit instead of only a flush (at most once per object per clock
  value). The crash and power-loss sweeps run with no clock, so they judge
  the same images as before; mtime itself is covered by unit tests.
- Clock: only the file server sets it from fallible boot-local software
  civil time, truncated to whole Unix seconds, before requests and its own
  work (startup directories, sweeps, releases and logs). Ordinary passage
  reuses a reading for 250 delivered ticks (`CLOCK_TICKS`); a changed civil
  generation invalidates that cache before the next operation. An unknown
  or refused observation clears an old known sample and records mtime 0,
  meaning unknown. The Rust SystemTime bootstrap coordinate is never used
  here. Forward/backward civil corrections can move later mtimes in either
  direction. Direct library users without a clock (image importer and
  non-`fsd` durable workers) record 0.
- Exposed in the file server's `attr` payload (`fsd/src/proto.rs`,
  `ATTR_BYTES` 48, the last word), and by the host reader as each record's
  `mtime` (`None` for format-1 records, which have none). The internal V2
  runtime metadata hooks preserve that word for `std::fs::Metadata::modified`;
  0 returns `Unsupported`, while positive values become exact whole seconds
  since the Unix epoch. Path, open-handle and listing snapshot metadata share
  the decoder. V1 hooks retain their 40-byte C-kit layout and omit time.
  The agreement claim covers Rust std routes only: the unchanged V1 C kit
  reports POSIX `st_mtime = 0` (1970), including for objects whose actual
  mtime is known. Promoting times into the C kit is outside this change.
  Native `stat` shows ISO UTC or `unknown`; `ls -l` shows UTC to the minute
  or `-`. No access, change or creation time or timestamp setter exists.

**Migration** is host-side and never in place: read the old image with
the host reader (which reads format 1), create a new image with the new
release's importer (format 2), copy every file across, validate the new
image with the reader, and switch to it, keeping the old image as the only
way back. The importer sets no clock, so migrated objects get `mtime` 0.
The library has no format-1 code path at all; the fixture
`fs/testdata/format1.sectors`, written by the format-1 library, is the
evidence that it refuses one.

## Commit and recovery

Commit N+1 writes the whole image into half (N+1) mod 2, flushes, writes
superblock slot (N+1) mod 2, and flushes. That one sector write is the
linearization and durability point. Mount requires both superblocks valid
with consecutive sequences, takes the newer, and requires its image to match
its digest and pass every structural check (root, parents, cycles, unique
names, name syntax, block ownership, `blocks == ceil(size / 4096)`, serial
counter above every serial). Anything else is **refused**; mount never
repairs and never falls back to the older superblock, whose half and blocks
may already be reused. The one state treated as unformatted besides two
blank slots is an interrupted format (slot 0 at sequence 0, slot 1 blank):
it committed nothing, and format may overwrite the superblock slots and
metadata halves it left, still refusing any nonzero data sector.

Free-after-commit: a block dropped in memory (truncate, unlink, replaced
rename target) becomes allocatable only after the commit that drops it is
durable. An object unlinked while open keeps its blocks in memory until its
last handle closes and is absent from every image.

The object-record budget (64 KiB) plus 4 bytes per data block of capacity
fits in one half by construction, so a sync can never fail for metadata
space; namespace operations past the budget fail with `StorageFull`.

## Operation contract

| Operation | Returns after | Crash before return | Crash after return |
| --- | --- | --- | --- |
| create (incl. `create_new`), mkdir, unlink, rmdir, rename, rename-no-clobber, set read-only | commit | old namespace | new namespace |
| write | data acknowledged by the device | any prefix of the written sectors may be visible (in-order model); any subset of written units (power-loss law) | same, until a sync |
| set_len / growth | memory only | old length | old length until a sync |
| sync (file or directory, any object) | commit of everything pending + flush | as before the sync | every completed write and length durable |

A directory sync therefore has nothing left to do; it is still a commit or a
flush. Growth zero-fills newly exposed bytes; a write never changes bytes
outside its range (sector read-modify-write on an atomic-sector device), which
is SQLite's `POWERSAFE_OVERWRITE`. File data has no checksum: metadata
corruption is refused, content corruption is not detected by the filesystem
(SQLite WAL frames and AG's blob digests detect their own).

Rename is one commit: after a crash the namespace is the old one or the new
one, never one missing both names and never a partial file under the final
name. No-clobber rename checks absence and moves in that same commit and
fails with `AlreadyExists` otherwise. A replacing rename (file over file)
detaches the target in the same commit.

## Identity

Within a filesystem history an object is `(filesystem id, serial)`.
The formatter takes an ID from its caller. A portable installer copies
a formatted system image, so independent installs from one image can
share the ID and allocate the same serials to different files. Keep
the installation or mount context when comparing objects across disks.
Serials come from a persisted counter and are never reused, whatever storage a new
object lands on. Link count is 1 while named and 0 once unlinked but open.
AG's platform seam reports these as `dev`, `ino`, and `nlink`. ABSD has no
owners: `uid` and `gid` are 0 for every object, and the only permission is
read-only, reported by AG's seam as mode `0o400` (read-only) or `0o600`.
Nightshift's seam reports `0o444` or `0o666` instead: any process holding
the storage handle reads every file, so its checks that a credential is
private to its owner refuse rather than pass. `O_NOFOLLOW` and
`O_CLOEXEC` carry no bits: there are no symlinks and no exec.
Canonicalization is path normalization of an existing object; `.` and `..`
are invalid path components, and paths are absolute.

## Rights are checked at each operation

Every write, resize, and namespace change checks the handle's rights and
the object's current state (read-only flag, kind, poisoned mount) when it
runs; nothing relies on an earlier check. Making an object read-only
therefore withdraws writing from handles opened before it. Handles are
process memory and die with the process, so no restart can revive one; a
handle names an object (serial), not a path, so it can never act on a later
object at the same name. Check-then-act sequences that are not one
operation (rename-no-clobber is: existence check and move are one commit)
rely on the exclusive-writer rule init enforces: no other process holds a
write-capable handle to the region, so nothing can intervene between them.

## Locks

`std::fs::File::{lock, try_lock, lock_shared, unlock}` are flock-shaped
advisory locks per open handle, held in process memory, released by unlock,
close, or process death, never persisted. There is no waiting: contention is
`WouldBlock` (a single-threaded process would wait forever). AG's writer
fence (`Flock::lock(.., LockExclusiveNonblock)`) maps onto `try_lock`.

## SQLite VFS

SQLite is the bundled 3.49.2 amalgamation built with `SQLITE_OS_OTHER`,
`SQLITE_OMIT_LOCALTIME`, and `SQLITE_OMIT_LOAD_EXTENSION`; everything else is
rusqlite's configuration. The `absd` VFS maps: files to filesystem files by
absolute path; `xSync` to a filesystem sync; `xDelete` to unlink (durable on
return); `xAccess(EXISTS)` false for empty files as in the Unix VFS; SQLite's
five-level file locks to a per-serial table in memory; WAL shared memory to
zeroed heap regions per database serial, shared by the process's
connections and discarded when the last detaches (a fresh wal-index is
rebuilt from the WAL, as after any crash; there is no `-shm` file);
`xRandomness` to RDRAND; `xSleep` returns at once (nothing else in the
process can release a lock, so `SQLITE_BUSY` after AG's busy timeout is an
application error, reached quickly); `xCurrentTime` fails (no wall clock).
Region memory is allocated per 32 KiB region and never moves while mapped. Unnamed temporary files live in memory. SQLite's mutexes are
real ownership counters (rusqlite refuses no-op mutexes); the process has one
thread, so contention aborts.

## Explicit non-features

Not in the format or the library, and not provided above it: symlinks,
hard links, owners, groups, modes beyond read-only, timestamps other than
`mtime` (no change, access, or creation time is recorded),
sparse files, extended attributes, ACLs, quotas, device nodes, sockets or
pipes in the namespace, mmap, directory renames over existing
directories, read-only directories, and any repair tool (on the target or
the host: `scripts/absd_fs.py` reads only an image the mount accepts, or
a format-1 image that passes the same checks).

Not in the library, but provided above it (so not non-features of the
system): mounts, as the file server's per-channel mount lists
(`fsd/`, README "Storage for SSH sessions"); a current directory and
relative paths, resolved by each process's runtime (`runtime/src/cwd.rs`)
before a request leaves it; and executable loading from the filesystem,
where the runtime reads the image through `std::fs` and the kernel's
`spawn_image` starts it (kernel `docs/PROCESS-STARTUP.md`). The library
itself still sees only absolute paths and never executes anything.

For an explicit `Command::current_dir`, the runtime checks that the directory
exists through the child's selected FSD channel before spawning. This includes
a session binding already delegated to that child: sshd's control channel does
not gain access to `/home/operator`. The STAT exchange has a 1000-tick budget;
a missing, hidden, non-directory, invalid or unresponsive result refuses the
spawn. Failure retains the existing cleanup ownership: derived-spare rollback
requests UNDERIVE, while the session caller releases its own bound slot.
The runtime does not verify that UNDERIVE succeeded. This query budget does
not bound the existing DERIVE or UNDERIVE exchanges.

An inherited working directory remains the existing logical label. Plans
without an FSD channel retain the previous parent/local-filesystem check for
an explicit directory; that fallback adds no filesystem grant to a child.
The one-shot child filesystem selection is consumed even when an earlier
argument or image error refuses the spawn, so it cannot select the filesystem
of a later unrelated child. `scripts/test-spawn-cwd.py` checks these boundaries
against the runtime code and actual host FSD dispatcher; it does not prove a
live guest login or hardware generation transfer.

The accounted spawn path has a separate server lease mode, selected with
the accounted profile. Its 48 reservation slots require an exact reservation generation and a
kernel observation of committed publication before serving data. Preparation
records filesystem effects before attempting them. Fencing closes the lease's
open files and synchronizes accepted writes; failed settlement stays unknown.
Root scratch cleanup waits for overlapping child views to be fenced, while
unrelated views do not delay it. Retirement checks physical endpoint closure
independently of process-record settlement. The service's internal
`--fsd-leases=v1` mode requires its kernel-issued issuer, rejects pre-minted
legacy client pipes, and places fixed logger/maintenance channels after the
48 logical reservation slots. The registry owns fresh server ends and advances
one management row before every data-channel visit, including visits with full
reply output. Every channel in this mode preserves exact partial frames and
refuses malformed framing instead of scanning payload bytes for headers.
Normal boot profiles retain legacy channel allocation. Legacy exchanges now
use one absolute 5000-tick transport deadline, or the caller's explicit budget,
covering both writes and reads. They preserve partial frames across quiet
intervals and never scan file payload for a replacement header. A transport
failure fences that exact channel for the remainder of this startup
installation: timeout returns `-110`, and subsequent requests return `-116`
before writing. Restart the affected client through its normal supervisor;
there is no automatic retry or resync. The refused operation may already have
taken effect, so verify its result before retrying through a new client.
This replaces the legacy indefinite wait following a borrower interrupted
mid-reply; it does not claim effect rollback or filesystem settlement.
Account-associated clients select an exact private conversation before VERSION;
the unassociated constructor can select the same transport with
`--fsd-client=v1`, consumed by the runtime before application argument parsing.
A legacy spare vector refuses this selection, and switching after any legacy
sequence was issued returns `-116`. Private
exchanges default to 5000 ticks. Timeout preserves the exact written offset,
sequence and partial reply, and subsequent operations return `-116` until
`reconcile_private_channel` completes that saved exchange under a separate
transport budget. Reconciliation does not submit a new operation or renew the
original reservation deadline. Malformed framing or the wrong sequence keeps
the channel refused. EOF mid-reply returns `-5`; loss of the transport returns
its error (for example `-9`), and later reconciliation stays refused with
`-116`. Silence past each reconciliation budget returns `-110`, preserving the
original conversation and refusing new requests with `-116`. None of these
results asserts whether the filesystem operation took effect. Loss of issuer
status locally fences data and closes owned server ends without claiming
retirement; the service exits on an authority failure. These bounds do not
establish filesystem availability.
The private logger channel is the one channel that outlives its holders: init
hands the same pipe pair to every logd generation. In the lease profile the
file server writes each reply on it delimited (`fsd/src/delimit.rs`): a zero
byte, the frame with its zero bytes stuffed out, a zero byte. A zero on that
pipe is therefore always a frame boundary, whatever a reply carries. logd's
runtime reads this form. A new generation discards what precedes the first
zero it reads, which can only be the rest of a reply an earlier generation had
begun to read, and reports it once on stderr as `FSD CLIENT discarded
predecessor partial reply bytes=N`. A whole late reply to an earlier generation
is dropped and reported as `FSD CLIENT discarded predecessor replies count=N
total=N last_seq=0x...`. After its first boundary a generation refuses anything
between two zeros that is not one whole verified frame, as above. Requests on
the logger channel are delimited the same way; both directions of every other
channel keep plain frames.

On the logger channel, a run between two zeros that is not one whole verified
request is dropped, never parsed, and reported as `FSD CHANNEL DROPPED
channel=N reason=damaged-request runs=N bytes=N last_claimed_pid=N
(unauthenticated)`; the next whole verified request is served, whoever sends
it. So what a dead generation left of a request it had begun to write costs its
successor nothing; before, it ended the file server (`malformed fixed private
channel frame`). The PID is the one the last whole request claimed. It is
reported for diagnosis and never used to refuse a sender: logd is a trusted
system service, and damage on its channel is what a crash leaves. The lease
profile's CONTROL channel uses plain frames and the in-place release
transport. A malformed frame fences that transport without ending fsd; other
clients continue. The owning sshd can recover through its standby with REBIND.
A replacement waits for any held durability reply to commit and records that
reply before reporting it. The old physical pair becomes retiring input and
is never dispatched; the client also discards buffered reply bytes from that
pair before using its replacement. Immediate, held, and allocation-retry logger replies all
retain the delimited wire form, with held replies sent only after their
commit completes.

Known recovery gap: the one-shot maintenance inspector has no standby pair.
A malformed maintenance frame still ends fsd, and init's recovery runs. This
is not channel-local recovery; adding it needs an explicit replacement
contract and init provisioning. A legacy CONTROL channel without the release
transport also retains the fatal malformed-frame behavior. A lease row is
withdrawn on a malformed frame, as before. `scripts/test-fsd-reply-framing.py` and the fixed channel
cases of `scripts/test-fsd-serving-turn.py` exercise this on the host; neither
is a native run.
`scripts/test-fsd-lease-bindings.py` exercises the actual dispatcher and sector
device with host-supplied kernel observations and rejected transition changes;
it makes no native scheduling or live replacement claim.

Accounted runtime construction now reserves the actual Created process before
ordinary pipes, attaches ordinary copies, and loads the complete image through
the parent's own filesystem. Only then does it request the selected child view
and publish through COMMIT_R. The two private FSD positions precede the final
console in the startup vector and are absent from the ordinary copy list.
Explicit cwd validation happens in that prepared child view. Root selection
uses the enrolled constructor's one-spawn origin flags; request bytes carry no
origin grant. Optional session, foreground and fresh network channels can be
armed as process-local intent, then materialized with charged pipes after the
actual Created target exists. Terminal size uses the same ordering for its
existing cell and read-only copy. The controller takes its parent ends or
publisher from the exact ticket after spawn; cancellation cannot affect a
successor arm. Eager optional arms refuse on the accounted path. The SSH
controller selects these deferred resources when its own channel is private.
The paired kernel init offers the `ABSD_FSD_ACCOUNTED=1` bootstrap.
`scripts/served_kernel.py` selects it for every served image unless
`ABSD_FSD_ACCOUNTED=0` asks for the legacy profile, and keeps the legacy
profile for every non-served image (an accounted init refuses those modes).
Owner GO 2026-11-29 made accounted the default for interactive operator SSH
sessions; the release manifest records the selection
(`build.kernel_image.ABSD_FSD_ACCOUNTED`) from the build record for the shipped
ISO's SHA-256. Reconstruction rebuilds with the recorded selection. Older
manifests with no profile field replay the legacy profile.
Accounted roots, including direct
exec such as `ssh host make`, and descendants retain their inherited spawn
ceiling for nested make/compiler execution. The kernel still refuses callers
without spawn authority. The shell-only spawn restriction remains in the legacy
profile. This is an authority-relevant policy change, bounded by the inherited
kernel ceiling and the existing account, process and lease limits.

The accounted SSH controller retains each original child or published failed
start until its outcome is observed. It submits end intent for every pending
accounted child before reaping any of that cohort. A refused intent or outcome
query retains custody and retries on later loop visits, without synchronous
kill/wait fallback. Parent-owned whole-tree end intent owns cancellation, with
no cooperative make-interruption claim. `scripts/test-sshd-endings.py` exercises
the actual controller driver with host child/status boundaries and deliberately
broken ordering and ownership transitions; it does not establish native
cross-CPU cancellation or complete filesystem settlement.

Cancelled accounted Document children move their original child and binding
into that same ender after networking is fenced. The Document issuer retains
only completion metadata until the ender observes an outcome. Cancellation
producers run before the cohort driver, including shutdown and connection
reclamation. Accounted status polling uses exit-only `ChildExt::try_reap`,
without the ordinary wait stream pump or EOF drain. The host Document custody
and mixed-cohort tests cover these transitions; native scheduling remains
unqualified. The private session-tree capacity probe likewise negotiates NoFs
Construct before raw admission checks and never falls back to legacy BEGIN.

In lease mode, CONTROL EOF stops new reservations and marks every owned row
for management cleanup. The server continues its bounded management turns and
records an orderly stopped fact only after all rows have retired. Logger grace
does not override unresolved lease custody: after 2000 ticks, pending rows cause
an explicit incomplete-cleanup failure, without a stopped fact. A failed close,
unknown filesystem effect or missing authority cannot become a clean stop.
This condition is independent of process-record reaping.
`scripts/test-fsd-serving-turn.py` replays the production channel-visit loop
with the actual Server, Registry, Inbox and sector device. A full A reply must
allow B's CONTROL reservation, management rotation to row 47 and A retirement
while B remains active. Pipes, time and kernel observations are explicit host
boundaries; the replay excludes boot, shutdown and native scheduling.

## Failure model

Two models are qualified. First, abrupt loss of all guest volatile state (or
of just the worker process) with every device-acknowledged sector retained
and applied in order. Second, the power-loss device law in
[POWER-LOSS.md](POWER-LOSS.md): any write not covered by a completed flush
may be lost or reordered, per aligned 512-byte or 4 KiB unit, which the
device must write atomically. The second is enforced by a model below the
filesystem, on the host and in the guest; no real power was cut, no
particular drive's honouring of `FLUSH CACHE` is claimed, and a torn unit
(outside the law) makes a torn superblock refuse the mount.

A device failure poisons the mount. The AG workload then exits for
replacement instead of continuing, also when the failure happens while it
closes the store: it cannot know whether its last commit reached the device.
A writable mount flushes before it selects a superblock, so init's
replacement acts only on state the device has made durable.

**Read cache.** The serving file server keeps up to 1,008 recently read
file data blocks (just under 4 MiB) in memory, as an ordinary buffer cache. Data the
server has already read from the device and acknowledged may be served
from that cache until it is evicted, so a fault the medium develops later
in such a block is not seen by a cached read: it is reported on the next
actual device read of it. A read that misses reads no sector the caller
did not ask for, cached or not, and a block is kept only when one request
covered all of it (read-ahead, below, is the one exception to the first). Writes through the mount update cached blocks, and any
device error empties the cache as it poisons the mount. The library's own
default is no cache (`Fs::set_read_cache`).

**Read extents.** A read that misses the cache and asks for more than one
block of a file whose blocks follow one another on the device is handed to
the device as one request of up to 128 sectors (64 KiB,
`Device::read_extent`), where the device takes requests that long. An
extent starts on a sector boundary and covers only whole sectors the read
asked for, of blocks that are not cached; an unaligned head, a last partial
sector and a file whose blocks are scattered are read block by block as
before. On ABSD an extent is one `block_read_many` request and so one
device command where the backend takes reads that long. The kernel
answers `-22` to a read longer than its backend moves in one command (an
older kernel to any read longer than a run); the runtime then halves the
length until a read is taken and uses that length for the rest of the
process, so a backend that takes 16, 32 or 64 sectors serves an extent at
that length (a bound that is not a power of two is used at the power of
two below it), and one that takes eight costs the single-threaded file
server four refused requests once and is read in runs as before. The
length is never raised again in that process. Nothing in the file system
or the runtime names a backend or its transfer size. A failed extent fails the read and poisons the mount, as a
failed run in the same read did. This is conventional extent I/O; it
changes how many commands a cold sequential read costs, nothing else.

**Read-ahead.** When a read smaller than 64 KiB continues the previous
read of the same file and the block after it is not cached, the serving
file server reads the blocks that follow (of that file, consecutive on the
device, not cached, at most 16) in one extent request and caches them, so
a program that reads a file in small pieces costs about one device command
per 64 KiB instead of one per piece. A first read, a read that does not
continue the last one, and a read of 64 KiB or more read nothing ahead.
The window's buffer is 64 KiB of the server's heap; the cache holds 1,008
blocks beside it, so the two together take what the cache alone took.
Read-ahead reads sectors nobody has asked for yet. If such a request fails,
the failure is not reported to anyone, nothing of it is kept, the mount is
not poisoned, and read-ahead stays off until the next mount; the read that
actually asks for those bytes meets the device itself. A device command
that fails can still have side effects below the file system (an ATA
controller that fails a DMA command falls back to PIO for the rest of the
boot), now possibly on behalf of bytes no reader asked for. Where the
device takes no read longer than a run there is no read-ahead; where it
takes some longer length, read-ahead uses it. Up to four files are
followed at once. This is conventional sequential read-ahead with a fixed
window.

**Device runs.** The library hands the device runs of up to eight
consecutive sectors (`Device::read_run`/`write_run`): a metadata half in
page-sized pieces, a file's bytes one run per 4 KiB block (never crossing
a block; reads may instead use an extent, above), and format's blank scan in eight-sector steps from wherever it
starts. On ABSD a run is one `block_read_many`/`block_write_many` request
(syscalls 43 and 44), one device command instead of eight; a kernel
without them answers `-38` and the runtime falls back to single sectors
for the rest of the process. A run is not atomic. After a failed write
some subset of its sectors is on the device (a leading run on ATA PIO and
on QEMU's NVMe model, which is what a failed sequence of single writes
could already leave; the NVMe specification promises no prefix), and the
library treats every case alike: the mount is poisoned, the
superblocks and the committed metadata half are untouched, and file bytes
being rewritten in place, committed or not, are indeterminate per sector
until the next commit, as before. Blocks are region-relative: the layout
puts the filesystem region at half the device, which need not be a
multiple of eight sectors, so a run is eight sectors of the medium, not
necessarily one aligned page of it; nothing here relies on page-aligned
tearing. The crash and power-loss sweeps keep their sector-granular
points: a stop or cut armed inside a run makes the runtime issue that run
sector by sector, and a cut's history records every sector of a run, so
the cut resolves each unit of it independently, as for single writes.

## Recorded tripwires

- A crash between AG's temp-blob create (a committed namespace change) and
  its no-clobber rename leaves `/ag/blobs/xx/.tmp*`; AG never removes them.
  Each holds object-record budget and blocks, so repeated crashes could end
  in `StorageFull`. The crash sweeps report how many they left.
- AG's offline backup publication seals directories read-only (`0o555`);
  ABSD has no read-only directories, so that path fails closed. The
  workload does not use it.
- The host oracle reads the database and its WAL only; a rollback-journal
  database with a live `-journal` would need it too. AG enables WAL before
  creating its schema, so this does not arise.
- A sync whose superblock write lands before a reported flush error makes
  a transaction SQLite reported as failed durable: an ambiguous outcome, at
  most one admission ahead of what the worker acknowledged.

## Whole-file replacement (#198)

`Fs::replace_file(path, bytes)` creates a fresh same-directory sibling with
`create_new`, writes the complete bytes, explicitly syncs, closes, and uses
replacing rename. Configuration component files, selector updates and the
reader-fence selection use this helper. The selector and fence already used
temp/sync/rename; the shared helper removes their fixed staging-file reuse.
`cp` uses the same protocol through std and `ed` through the existing C kit.
There is no new disk format, ABI, or general data copy-on-write mechanism.

For a previously synced destination, the proposition is complete old or
complete new bytes after a crash under the existing flush/atomic-unit device
law. Open readers keep the old object. Extra space and parent mutation authority
are required; read-only and non-regular destinations are refused. An error at
rename is uncertain. Cleanup only attempts the temporary created by that call,
never the destination, and never repairs a poisoned mount. A crash or forced
exit can retain that temporary. The Rust helpers try at most 64 exclusive
`.absd-replace-0000` through `.absd-replace-0063` siblings; occupied names are
preserved and exhaustion refuses the save. FSD is the sole writer of its private configuration directories. Before a
config write, and during collection, it unlinks these orphan files within
`/absd/config` and retained generation directories, so interrupted saves cannot
permanently exhaust their staging slots. No replacement is in flight during
that synchronous cleanup. It does not sweep the shared `/absd` parent or other
writers' directories; occupied names there remain preserved.
The editor uses exclusive `.ed-save-XXXXXX` siblings. These names are private
staging, not coordination interfaces; the protocol does not serialize other
writers or promise safety if another writer mutates the staging object.

Ordinary in-place writes remain capable of changing previously synced data
before the next commit. The byte witness and model scope are recorded in
[FILESYSTEM-CRASH-OVERWRITE-198.md](FILESYSTEM-CRASH-OVERWRITE-198.md).
The replacement test replays every write cut and unflushed unit-state outcomes
for 512-byte and 4 KiB units. These are bounded models, not physical drive tests;
torn atomic units remain outside the positive guarantee. The steward owns
acceptance of this scope. Runtime status samplers were audited and left under
their existing reconstructible-sample contracts; append streams and shell
redirection are not whole-file replacement APIs.
