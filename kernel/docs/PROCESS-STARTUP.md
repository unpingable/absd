# Process startup ABI

This is the shared contract for starting a program on ABSD: the kernel's
`spawn_image` call, the startup vector and startup record a program is
entered with, and what the Rust platform's runtime and `std` make of them
(argv, environment, working directory, standard streams, the filesystem
view). Network, SSH, and shell work consume it; change it here first.

Layers (docs/DESIGN-INFLUENCES.md, "Linux compatibility as a personality"):
the kernel ABI below is native. argv, environment, working directory, and
`std::process` are the Unix-style personality, implemented entirely in
userspace (the platform repository's `runtime/` and its `std` patch). The
kernel knows none of them: to the kernel a program is an image, an ordered
vector of handles, and a console.

## Three ways to start a program

| Route | Program | Who may use it |
|---|---|---|
| `spawn` (5), `spawn_many_copy` (22) | an index into the embedded catalog | a process holding the spawn right; init uses it for boot, rescue, and qualification workloads |
| `spawn_image` (31) | a static ELF64 image in the caller's own memory | a process holding the spawn right |
| init's broker (docs/BROKER.md) | a catalog program named by an exact path in init's policy | a durable worker without the spawn right |

The catalog stays: init and every qualification boot still start from it.
There is no `fork` and no `exec` that replaces a running image: a new
program is always a new process.

## Staged spawn (syscalls 48–51)

The runtime always uses this ABI 2 family for filesystem executables.
Call 31 remains supported. On an older kernel the runtime prints
`ABI REFUSED kernel=1 required=2` and exits 103 at startup, before any spawn.

`spawn_begin(request, flags, label)` takes five little-endian u64 words:
`[header_address, header_bytes, file_bytes, copies_address, copies_count]`.
The prefix must contain the ELF header and all program headers, fit within
64 KiB, and be no longer than the file. File bytes must be 1..=60 MiB. The
60 MiB policy bound equals `USER_IMAGE_MAX - USER_IMAGE_MIN`; an image may
still be refused for invalid mappings, too many leaf tables, or insufficient
frames. The heap and all frame/geometry limits are unchanged. Header metadata
at begin is authoritative; later file bytes cannot change the admitted layout.

Begin applies call 31's spawn-right, flags (`SPAWN_NO_SPAWN` and the opt-in `SPAWN_PARENT_BOUND_V1`), free parent
handle slot, console inheritance and copy-only transfer checks. It parses
headers against the declared file length and validates construction geometry
before claiming a slot, then uses the ordinary loader to allocate the image
and stacks. Root grants are withheld. The child stays Created and cannot run.
Its transferred objects are retained until commit or rollback. The returned
positive token is a caller-local construction identity, not a process handle.

During staging, observation and `ps` can show the child as `created`.
`wait(0)` also counts this Created child and can block until it terminates;
the caller must commit or abort its staging before waiting. No child process
handle is available until commit. These are visibility rules, not publication:
the staged child cannot run, and caller termination discards it before orphan
handling.

`spawn_load(token, request, 0)` takes three little-endian u64 words:
`[file_offset, source_address, bytes]`. Supply every file byte in order starting
at zero, in nonempty chunks of at most 65536 bytes. Padding counts toward
completion; intersections with file-backed PT_LOAD ranges are copied directly
to child frames through the same page-at-a-time copier as call 31. BSS remains
zero. Offset arithmetic is checked. Duplicate, overlapping, skipped, oversized,
zero-length and past-end chunks refuse with `-22`.

`spawn_commit(token, 0, 0)` requires the complete file and current spawn
right, synchronizes executable caches, and installs the parent's wait/kill
handle before publishing through the ordinary scheduler path. Incomplete
commit returns `-22`. `spawn_abort(token, 0, 0)` destroys the staging and
returns zero. It remains usable after authority withdrawal.

For calls 48–51, the dispatcher first requires a zero third argument except
for BEGIN, where that argument can point to a display label. It then checks
the spawn right except for ABORT, before validating the remaining arguments
or reading the BEGIN label. In COMMIT the right check precedes the reserved
second argument check and token lookup.

With an empty staging slot, `spawn_commit(0, 1, 0)` queries the spawn right.
It returns `ERROR_RIGHTS` (`-1`) without the right and `ERROR_INVALID`
(`-22`) with it. Both refusals leave an empty slot empty and return before
looking up a token or publishing a child. The runtime uses the query after
a legacy BEGIN refusal has already cleared its stage.

One staging is allowed per caller. A second begin returns `-11` and destroys
the old staging. Independent callers can stage concurrently within ordinary
process/frame limits. Every refusal in this family destroys the caller's own
staging, including bad pointers (`-14`), invalid tokens/arguments (`-22`),
authority (`-1`), invalid ELF/placement (`-8`), and slot/frame/handle exhaustion
(`-11`/`-12`/`-24`). It never affects another caller's staging. Exit, fault and
kill run the same rollback before orphan handling. Rollback releases every
child frame, reservation, object reference and table claim. No partially loaded
process receives a process handle or becomes runnable.

## `spawn_image` (syscall 31)

    spawn_image(RDI = request, RSI = flags, RDX = 0) -> process handle or error

`request` points to a 32-byte record of four little-endian words
(`absd_abi::syscall::SpawnImageRequest`):

| Offset | Field | Meaning |
|---:|---|---|
| 0 | `image` | address of the ELF image in the caller's memory |
| 8 | `image_bytes` | its length, 1 to `MAX_SPAWN_IMAGE_BYTES` (60 MiB, the user image window size) |
| 16 | `handles` | address of `handle_count` 24-byte `{source, rights, flags}` records, exactly as `spawn_many_copy` takes them |
| 24 | `handle_count` | 0 to 64 |

`flags` accepts `SPAWN_NO_SPAWN` (bit 33), which removes the child's spawn
right, and `SPAWN_PARENT_BOUND_V1` (bit 34), described below. With the opt-in
`linux-l1` build, call 31 alone also accepts `SPAWN_LINUX` (bit 40), selecting
the userspace Linux personality and issuing the parent the child's FOREIGN
supervision right; every other spawn route rejects that bit. The third argument
is reserved and must be zero. See `docs/LINUX-L1.md`.

The kernel checks, in this order, and refuses with nothing changed:

| Check | Result |
|---|---|
| unknown flag bits, nonzero reserved argument | `-22` |
| the caller lacks the spawn right | `-1` |
| the caller's handle table is full (no room for the process handle) | `-24` |
| the request record is not readable user memory | `-14` |
| `image_bytes` is 0 or above 60 MiB, `handle_count` above 64 | `-22` |
| the image range is not mapped, readable user memory | `-14` |
| the handle records: unreadable (`-14`), unknown flag (`-22`), unknown rights bit or rights not held (`-1`), stale or process handle (`-9`), a bad console record (`-9`/`-1`) | as for `spawn_many_copy` |
| no free process slot, PID space exhausted | `-11`, `-75` |
| the image is not one the loader accepts | `-8` (`ERROR_NOT_EXECUTABLE`) |
| frames run out while loading | `-12` |
| the child's handle table cannot take the batch | `-24` |

The loader is the catalog's (`src/elf.rs`, `src/sched.rs`): ELF64, little
endian, `ET_EXEC`, x86-64, at most eight `PT_LOAD` headers (`PT_NULL` is
skipped, every other type, `PT_INTERP` and `PT_DYNAMIC` included, is refused),
every segment inside the user image window
`0x0000_0080_0040_0000..0x0000_0080_0400_0000`, file ranges inside the image,
and an entry point inside an executable segment. It reads the image straight
from the caller's page tables, the ELF header and one program header at a
time and then one destination page at a time, so the image is never
resident in kernel memory. Every refusal after the process slot is claimed
releases every frame, handle, reference, the slot, and the PID (a refused
spawn consumes no PID).

On success the caller gets a process handle with the wait and kill rights,
and the child is a **multi-start** program: `RDI` is its console (the
record flagged as console, else a console derived from the caller's own
console rights, else 0), `RSI` points to the ordered vector of its new
handle values, `RDX` is their count. `info` reports its program index as
`absd_abi::program::IMAGE` (`0xffff_ffff`), and the kernel logs
`SPAWN OK pid=N parent=P program=image`. Waiting, killing, reaping, and
orphan adoption are exactly as for any other child.

What `spawn_image` deliberately does not do:

- **No dynamic linking, interpreter, relocation, or TLS.** A `PT_INTERP`
  image is refused (`-8`), not handed to a loader.
- **No `#!` scripts.** A text file is not an ELF image (`-8`).
- **No execute permission.** ABSD files have no mode bits and the kernel
  never reads a file: it is handed bytes. What stands in for `x` is the
  spawn right the caller holds (which only narrows) plus whatever policy
  the userspace personality applies before it reads a file (today: the
  file must be a regular file on the filesystem the caller can read).
- **No filesystem in the kernel.** Reading the file is the caller's
  business (the platform's `absd-fs` library over its block handle).

`make spawn-image-test` (`user/src/bin/image_probe.rs`) builds images byte
by byte in its own memory, starts one whose output comes back through a
pipe, requires the exact code of every refusal above that userspace can
provoke (malformed, truncated, entry outside executable memory, segments
below and above the window, `PT_INTERP`, zero and oversized lengths, bad
flags, nonzero reserved word, too many records, bad request, image, and
record pointers, a stale handle, and a child without the spawn right),
checks that the refusals consumed no PID, and requires the kernel's
`EXTERNAL status=0 frames=0 processes=0 cells=0 pipes=0` afterwards.

## Startup vector and startup record

A multi-start program built on the Rust platform recognises three vector
shapes (the runtime's CRT, `runtime/src/lib.rs`):

- 2 handles: `[stdin, console]` (the external boot);
- 4 handles: `[stdin, block, step cell, console]` (a durable reader; a
  durable worker until the machine handle, which comes by record);
- 5 or more: `[startup, ..., console]`, where `startup` is a pipe carrying
  the **startup record** and every position between the first and the last
  carries exactly one role the record names.

The console is always the last handle and is the program's stdout.

The startup record is everything on the startup pipe until end-of-file
(at most 8192 bytes; the CRT closes the pipe after reading it). Integers are
little-endian:

    "ABSDSU01"
    u16 role_count, role_count x { u8 role, u8 index }
    u16 argc, argc x { u16 length, bytes }           arguments after argv[0]
    [u16 envc, envc x { u16 length, "KEY=VALUE" }]   optional environment
    [u16 length, working directory]                  optional, only after an environment
    [u16 length, program name]                       optional, only after a working directory

Roles:

| Role | Name | Handle |
|---:|---|---|
| 1 | stdin | read end of the standard input |
| 2 | stdout | the stdout write end (the same pipe or console as the last handle); to signal EOF while staying alive, close every writable alias to that output pipe, including the console and any stderr alias |
| 3 | stderr | the standard error write end |
| 4 | block | the block device, as init hands it to a durable worker |
| 5 | step | the step cell (read-only) |
| 6, 7 | request, reply | init's broker channel (docs/BROKER.md) |
| 8, 9, 10 | slot stdin, stdout, stderr | broker slots |
| 11 | fs | a read-only block handle the runtime mounts, read-only, as this process's view of the filesystem before `main` |
| 12 | nic | the NIC of a `net` boot, as init hands it to a durable worker (docs/NETWORK.md) |
| 13 | fs request | one file server channel's request pipe: the write end for a client, the read end for the server ("File server" below) |
| 14 | fs reply | the same channel's reply pipe: the read end for a client, the write end for the server |
| 15 | machine | a machine handle with the stop right only, as init hands it to a qualification durable worker ("Machine authority" below) |
| 16 | session events | a session control channel's events pipe, read end: what the session's server (sshd) tells the session's shell ("Session control" below) |
| 17 | session requests | the same channel's requests pipe, write end: what the shell asks the server |
| 22 | clock owner | exact served NIC/time owner's authority; ordinary commands never inherit it |
| 23 | foreground events | fresh restricted foreground-key events pipe, read end for one child |
| 24 | foreground requests | same child's restricted intent/acquire/release pipe, write end |

A record may not name both `block` and `fs`, nor `fs` and a file server
channel. Roles 13 and 14 may repeat; the n-th request pairs with the n-th
reply (at most 16 channels), and a record whose counts differ is refused.
Roles 16 and 17 come together or not at all. Roles 23 and 24 are a separate
complete pair with distinct vector positions, each occurring at most once. The sections are validated
strictly (the broker crate's `parse_startup`, host-tested): at most 32
arguments and 32 environment entries (each at most 1024 bytes, a non-empty
unique key before the first `=`), no NUL anywhere, a working directory that
is absolute, at most 1024 bytes, and free of empty, `.`, and `..`
components (only `/` itself ends in `/`), a non-empty name of at most 1024
bytes. A malformed record, or a vector that does not match it, ends the
program with status 102 before `main`.

Compatibility: records init's broker writes (no working directory or name)
parse exactly as before. The new sections are optional and trailing; a
runtime built before them refuses a record that carries them, so a new
parent must not start an image built by an older platform.

## What the runtime makes of it

- **argv.** `argv[0]` is the record's program name when present (the path
  the parent's `Command` named), else the name fixed at build time
  (`ABSD_PROGRAM_NAME`). When the record names the program its arguments
  are exactly the record's, even none; otherwise an empty argument list
  falls back to `ABSD_PROGRAM_ARGS` fixed at build time (the older
  catalog-image convention).
- **Environment.** Read-only for the life of the process (`std::env::var`,
  `vars`); `set_var` and `remove_var` stay `Unsupported`. A child started
  from a file inherits the parent's environment with the `Command`'s
  changes (`env`, `env_remove`, `env_clear`). A key must be non-empty and
  free of `=` (`InvalidInput` otherwise).
- **Working directory.** Process memory in the runtime, from the record
  (else `/`). `std::env::current_dir` returns it; `set_current_dir`
  resolves its argument lexically, requires an existing directory on the
  mounted filesystem (only `/` without one), and replaces it. Relative
  paths given to `std::fs` are resolved against it in the runtime before
  the filesystem sees them (`.` and empty components dropped, `..` taken
  lexically, never above `/`; exact because ABSD has no symbolic links);
  absolute paths reach the filesystem unchanged. The kernel has no working
  directory.
- **PID.** `std::process::id` is the kernel's PID.

## `std::process::Command` on ABSD

A process with broker handles (a brokered worker) uses init's broker,
unchanged (docs/BROKER.md). Any other process starts files itself; this
needs the spawn right, else the kernel's `-1` surfaces as
`PermissionDenied`.

1. **Program path.** Absolute, or relative with a `/` (resolved against the
   parent's working directory). A bare name is refused with `InvalidInput`:
   there is no PATH search yet. It is deferred until a consumer needs one;
   a shell can search its own PATH and pass the result.
2. **Image.** The runtime opens one regular file through fsd or the mounted
   filesystem (`NotFound`, `IsADirectory` for a directory, `FileTooLarge`
   above 60 MiB), reads its prefix, and streams the same opened file through
   staged spawn with one buffer of at most 64 KiB. It keeps no image cache.
   Short reads are accumulated, premature EOF and I/O errors abort staging,
   and the file is closed on every path. A refused ELF is `InvalidData`.
3. **Child vector.** `[startup, stdin, stdout, stderr, (fs), console]` with
   roles 1, 2, 3, (11); the console is the stdout end again. The record
   carries the arguments, the environment, the working directory (the
   `Command`'s, resolved against the parent's and required to be an
   existing directory, `NotFound`/`NotADirectory` otherwise; else the
   parent's), and the program path as the name. The parent writes the
   record after the kernel has started the child and closes the pipe.
   Delivery uses at most 256 bytes per timed transfer and one 5,000 guest-tick
   deadline; short writes do not restart that budget. An expired deadline,
   invalid transfer count or kernel error closes the writer and enters the
   published-child failure path. Complete bytes may already have reached the
   child before a late completion is observed: failure does not restore an
   escrow reservation or establish that the child never acted. This deadline
   uses guest-clock/relative-transfer semantics, not a physical scheduling bound.
4. **Streams.** `piped` gives the parent the other end; `null` stdin is a
   pipe whose writer the parent closes at once (EOF); `null` stdout or
   stderr is a pipe the parent drains and discards while it waits (closing
   it would turn the child's writes into broken-pipe errors); `inherit`
   copies the parent's own stdin, stdout, or stderr handle into the child,
   so the child writes where the parent writes. `io::stdout()` and
   `io::stderr()` as a child's stream likewise name the parent's own
   handle. A pipe end the parent holds (`Stdio::from` a `ChildStdout`,
   `ChildStdin`, or `ChildStderr`) is copied into the child with only its
   stream's right (read for stdin, write for stdout and stderr; the kernel
   refuses a right the end lacks), and a successful spawn consumes it: the
   parent's copy is closed at once, so end-of-file and broken pipe depend
   on the children alone. This is how a shell composes `a | b`; a writer
   whose readers are all gone gets `-32`, `io::ErrorKind::BrokenPipe` in
   `std`, and no signal. Files as stdio are `Unsupported` (a file is not a
   kernel handle; a shell redirects by copying between a pipe and a file
   it opened itself).
5. **Outcome.** `wait`, `try_wait` (a one-tick bounded wait), `output`, and
   `wait_with_output` use the kernel's `wait` on the process handle. The
   exit status is the broker's encoding: the child's status, `-1000 -
   vector` for a fault, `-1` when killed; `code()` is `Some` only for a
   non-negative status. `kill` is the kernel's `kill`.

The spawn right is the personality's only execution authority. A parent
can withhold it from the children it starts:
`absd_runtime::process::deny_spawn_to_children(true)` makes later
`Command` children start with `SPAWN_NO_SPAWN`, so neither they nor their
descendants can start anything (a server can use this for untrusted
sessions).

## The child's filesystem view

A parent with a block handle gives every child it starts from a file a
read-only duplicate in the `fs` role; the child's runtime mounts it
read-only before `main`. A write through the view fails in the filesystem
library (`ReadOnlyFilesystem`) and, beneath it, in the kernel (`-1`), so
the exclusive-writer rule (the platform's `docs/FILESYSTEM.md`) is
untouched: the writer stays the one process init gave the read-write handle
to. A mount that fails leaves the child without a filesystem.

The view is the filesystem's last commit when the child mounted it. It is
coherent only while the writer does not free and reuse blocks the view
still refers to: a parent that deletes, truncates, or replaces a file a
running child is reading can make the child read reused blocks. Short-lived
commands mount at start and are done before the parent writes again;
anything longer-lived needs the file server (below), not this.

Lending the writable view to a child is refused: `Command` has no way to
ask for it. A child that must write gets a file server channel instead
(an `fsd` boot, below); there the server, not the view, is what a
session reads through, so no reader can see blocks reused under it.

## File server

A read-only view is not enough once a session must write, and two
processes that each link the filesystem library over one writable device
destroy it (the platform's lane-D measurements: lost updates, block
aliasing, unmountable superblock pairs). So in an `fsd` durable boot
the file server is the active filesystem writer, and clients reach storage
through it over pipes. Init retains its read-write block handle and NIC
handle. In a served boot it regrants the block handle to the file server's
finalize run after the original server ends and the orderly drain succeeds.
Exclusive writing depends on this trusted init sequence; it is not a
kernel-enforced single-holder rule (audit B4; REPAIR.md section 7). The kernel
knows nothing of files here either: it provides pipes, the handle rights
on them, and `pipe_info`.

**Boot.** `durable=N net fsd` (`DURABLE_OPTIONS="net fsd"`, the image in
`FILE_SERVER_ELF`, catalog program `file-server`, 38). Init
(`run_durable_fsd`) refuses the boot without a file server image, with a
broker policy, or with a reader. It mints the control channel and
`FILE_SERVER_SLOTS` (18) client slots before anything starts, because a
handle can reach a process only when it is spawned: each channel is a
request pipe and a reply pipe, split into ends. Then:

- the file server is started without the spawn right with
  `[startup, block (read-write), (request reader, reply writer) per
  channel, stdout, stderr, console]`, including roles 4, 13, 14 and separate
  stdout/stderr roles; init captures and drains those streams into service
  records and forwards startup lines to serial. The server also receives
  a copy of init's console;
- init closes its copies of the server ends and starts the worker (sshd)
  with `[startup, input, step, nic, (request writer, reply reader) per
  channel, console]` and the spawn right: no block handle, no `fs` view;
- init closes its copies of the worker-facing client ends. It retains the
  private logger channel when logd is present, copying it into logd on each
  start, and the optional maintenance channel's client ends.

Init supervises the worker as a network worker (an hour in a qualification
boot, none in a served boot; orphan reaping).
If the file server ends while the worker runs, init ends the worker and
the boot fails (`file server ended while the worker ran`). When the
worker ends, the control channel's last writer is gone, the server reads
end of file there, commits, and exits; init reports `FILE SERVER OUTCOME
pid=N status=S` and requires status 0 and no live descendant.

**Channels are capabilities.** The server keeps, per channel, a record: a
mount list (subtrees, each read-only or read-write) and an open-file
table. A client names paths and its own table's handle numbers; the server
resolves paths under the mount list (lexically: `..` cannot leave it, and
there are no symbolic links) and refuses anything else. The control
channel's holder (sshd) binds a slot to a session's mounts (`BIND slot
{mounts} spares`) before starting the session's first process with that
slot's ends, and releases it (`RELEASE slot`) once that process has ended;
the server refuses any binding that includes `/ssh`. A session process
may bind one of its spares for a child, with its own mounts or fewer
(`DERIVE`). An explicit list must grant no more effective read/write access
at any path than the parent's longest matching mount: dropping a nested
read-only carve-out under a wider writable mount is refused. A broader
read-only overlay or a narrower subtree is allowed.

For namespace changes, a channel cannot rename either endpoint or remove a
directory that is a strict ancestor of one of its mounts (`-16`, busy).
This prevents the channel moving a nested read-only carve-out into a wider
writable mount. These are pathname permissions: another channel with wider
authority retains its own rights, and no object-identity binding is implied.

**Recycling a slot, and why `pipe_info` exists.** A slot must never carry
one session's authority to a process an earlier session started (an
orphaned grandchild still holding the slot's ends would get the next
session's files and could read its replies). End of file cannot say that
the earlier holders are gone: the keeper (sshd) must keep its own copy of
every slot's client ends to hand them to the next session, so the request
pipe always has a writer. The kernel therefore reports counts:

    pipe_info(RDI = pipe handle, RSI = 32-byte record, RDX = 0) -> 0

(syscall 36, `absd_abi::syscall::PipeInfo`: bytes available, space, and
the number of handles in every process with the read right and with the
write right). It needs only a handle to the pipe, whatever its rights,
never blocks, and moves no byte; `-9` for a stale or non-pipe handle,
`-14` for a record that is not writable user memory. The server binds a
slot only when its request pipe has one writer and its reply pipe one
reader (the keeper's) and no reply bytes are waiting, and a spare only
when the keeper and the session process are its only holders. `RELEASE`
withdraws the session's authority at once: whatever an ended session left
running is then refused (`-13`) until it ends, and the slot is bound again
only after that. `make smoke` checks the call (`PIPE INFO OK`: counts
across processes and duplicates, a rights-less handle, end of file,
refusals).

The counts are a snapshot, and the binding checks rely on only this:
while no process but the keeper holds an end with a right, none can come
to hold one. Handles reach a process only at spawn, copied from its
parent's table with no more rights than the parent's handle (`duplicate`
cannot widen either), so a new holder needs a live holder with the right,
which the count already includes; a child still being built counts too; a
child that ended has already released its handles (they are released at
termination, not at the parent's `wait`). Both pipes are counted, each for the right that uses it (write
on the request pipe, read on the reply pipe), so a process that kept only
one of the two ends is still seen. Two limits follow from counting
handles, not naming holders. A rights-less duplicate is not counted and
can do nothing but ask `pipe_info`, so a process an earlier session left
with one can watch the fill levels of the slot's next session (not its
bytes). And a spare's check counts two holders, not which two: it is
sound while the session process holds its copy, which the runtime never
closes; between the session process's end and sshd's `RELEASE`, a child
lent the session's own channel could rebind a spare a sibling still
holds, to the session's authority or less, never beyond it.

### Served boot and orderly shutdown

`durable=N net fsd served` (`DURABLE_OPTIONS="net fsd served"`) is the
same composition with its own lifecycle contract: **serve until told to
stop**. The kernel refuses `served` without `fsd` (`SERVED BOOT NEEDS
fsd`) and otherwise only forwards it to init as its own mode
(`INIT_MODE_SERVED_FSD`); the policy is init's. Qualification boots keep
theirs: the NIC worker's deadline (an hour, or `NET_WAIT_TICKS=<ticks>`
at `make durable-iso`, which a harness shortens to watch it act) still
ends a qualification boot with `external workload deadline`.

In a served boot the worker (sshd) has no deadline. The boot ends only
through the worker's own exit, which is a request to init:

| worker outcome | init |
|---|---|
| exit 0 | halt requested: the orderly end below |
| exit `SERVED_WORKER_RESTART_STATUS` (98) | restart requested: the orderly end below |
| any other exit, a fault, a kill after the generation is ready | fault during service: init attempts bounded service stop and child reap, reports pre-reset residue, then requests a whole-machine recovery reset while the generation's recovery streak is under the budget (below), and stops the machine with code 20 at the budget |
| the worker's or the file server's liveness cell unchanged for `SERVED_LIVENESS_TICKS` (60 000) after the generation is ready | the same fault path, named `served worker unresponsive` or `file server unresponsive` after one `SERVED LIVENESS STALE component=<sshd|fsd> idle_ticks= bound= sshd_idle_ticks= fsd_idle_ticks=` line; the file server is named when both are stale (docs/service-lifecycle-20261008/LIVENESS.md) |

If an external worker abort cannot deliver an exact reap, init holds its
input writer and output captures through escalation. The retry budget is
1,000 ticks, with an x86 TSC backstop of 2³⁴ cycles. The
`EXTERNAL ABORT UNREAPED` record identifies the child and deadline clock.
A ready served generation with an advancing tick clock enters served
recovery. A non-served boot, an unready generation, a TSC expiry, or a
refused recovery uses machine stop code 22.

In a served boot init also creates one kernel cell per essential service
before starting either, and hands each service a copy with read and write
rights through startup-record role 18 (`ROLE_LIVENESS`, docs/BROKER.md).
The services transition their cell once per loop pass. Once the generation
is ready, init reads both cells in its orphan-reap pass (every
`ORPHAN_REAP_TICKS`) and judges them with `program::ServedLiveness`: a
cell unchanged for the bound is the service's fault above; an interval
longer than `SERVED_LIVENESS_GAP_TICKS` between two of init's own passes
(init itself did not run: a stopped guest, a device wait inside the kernel)
prints `SERVED LIVENESS GAP ticks=` and is not judged. Before readiness
nothing is judged. Init releases both cells at the orderly end, so the
end-of-boot accounting is unchanged. The judgment is init's and uses
nothing new in the kernel; the contract and its qualification are in
docs/service-lifecycle-20261008/LIVENESS.md.

An orderly end begins once init has reaped the worker's exit 0 or 98:
init records the request at that moment, so a failure after it (in init's
handling of the worker's stream, of the file server, or of the drain)
finishes the orderly end and never takes the fault path (`SERVED RECOVERY
BEGIN`). Every orderly end prints exactly one `SERVED SHUTDOWN action=`
line (the shutdown line). It has exactly one of these terminal outcomes,
decided inside init's `end_served`; a requested halt never ends in a
reset, and nothing resets before the generation was ready:

| requested | observed | markers, in order | machine | QEMU status |
|---|---|---|---|---|
| halt | file server status 0, drained | `SERVED SHUTDOWN action=halt worker_status=0 file_server_status=F orphans_reaped=N drained=D` with F=0, D=true | init returns 0; end-of-boot accounting halts | 3 |
| restart | file server status 0, drained | `SERVED SHUTDOWN action=restart worker_status=98 file_server_status=F orphans_reaped=N drained=D` with F=0, D=true; `MACHINE RESTART ARMED pid=1`; `MACHINE RESTART` | init returns 0; accounting passes; reset | 0 under `ABSD_QEMU_REBOOT=exit` |
| halt | orphan alive after `SERVED_DRAIN_TICKS` | shutdown line (F=0, D=false), `SERVED SHUTDOWN UNREAPED adopted_child_residue=true`, `SERVED SHUTDOWN ESCALATED requested=halt reason=unreaped outcome=stop code=17`, `MACHINE STOP code=17` | `machine_stop` 17 | 71 |
| restart, ready | orphan alive after `SERVED_DRAIN_TICKS` | shutdown line (F=0, D=false), `SERVED SHUTDOWN UNREAPED adopted_child_residue=true`, `SERVED SHUTDOWN ESCALATED requested=restart reason=unreaped outcome=recovery_reset code=17`, `SERVED RECOVERY CENSUS ...`, `MACHINE RECOVER RESET pid=1` | `machine_recover` | 0 under `ABSD_QEMU_REBOOT=exit` |
| halt | orphan wait failed other than by timeout | shutdown line (F=0, D=false), `SERVED SHUTDOWN ESCALATED requested=halt reason=drain_wait outcome=stop code=17`, `MACHINE STOP code=17` | `machine_stop` 17 | 71 |
| restart, ready | orphan wait failed other than by timeout | shutdown line (F=0, D=false), `SERVED SHUTDOWN ESCALATED requested=restart reason=drain_wait outcome=recovery_reset code=17`, `SERVED RECOVERY CENSUS ...`, `MACHINE RECOVER RESET pid=1` | `machine_recover` | 0 under `ABSD_QEMU_REBOOT=exit` |
| halt | file server exit status not 0 | `FILE SERVER OUTCOME pid=P status=S`, shutdown line (F=S, N=0, D=false), `SERVED SHUTDOWN ESCALATED requested=halt reason=file_server_status outcome=stop code=18`, `MACHINE STOP code=18` | `machine_stop` 18 | 75 |
| restart, ready | file server exit status not 0 | `FILE SERVER OUTCOME pid=P status=S`, shutdown line (F=S, N=0, D=false), `SERVED SHUTDOWN ESCALATED requested=restart reason=file_server_status outcome=recovery_reset code=18`, `SERVED RECOVERY CENSUS ...`, `MACHINE RECOVER RESET pid=1` | `machine_recover` | 0 under `ABSD_QEMU_REBOOT=exit` |
| halt | file server not ended after `FSD_STOP_TICKS` | shutdown line (F=-1, N=0, D=false), `SERVED SHUTDOWN ESCALATED requested=halt reason=file_server_timeout outcome=stop code=18`, `MACHINE STOP code=18` | `machine_stop` 18 | 75 |
| restart, ready | file server not ended after `FSD_STOP_TICKS` | shutdown line (F=-1, N=0, D=false), `SERVED SHUTDOWN ESCALATED requested=restart reason=file_server_timeout outcome=recovery_reset code=18`, `SERVED RECOVERY CENSUS ...`, `MACHINE RECOVER RESET pid=1` | `machine_recover` | 0 under `ABSD_QEMU_REBOOT=exit` |
| halt | file server wait failed other than by timeout | shutdown line (F=-1, N=0, D=false), `SERVED SHUTDOWN ESCALATED requested=halt reason=file_server_wait outcome=stop code=18`, `MACHINE STOP code=18` | `machine_stop` 18 | 75 |
| restart, ready | file server wait failed other than by timeout | shutdown line (F=-1, N=0, D=false), `SERVED SHUTDOWN ESCALATED requested=restart reason=file_server_wait outcome=recovery_reset code=18`, `SERVED RECOVERY CENSUS ...`, `MACHINE RECOVER RESET pid=1` | `machine_recover` | 0 under `ABSD_QEMU_REBOOT=exit` |
| halt | worker reaped, then its stream failed (output held past `SERVED_POST_WORKER_OUTPUT_TICKS`, a console write or close error); file server 0, drained | `SERVED SHUTDOWN STREAM FAILED step=...`, `FILE SERVER OUTCOME pid=P status=0`, shutdown line (F=0, D=true), `SERVED SHUTDOWN ESCALATED requested=halt reason=worker_stream outcome=stop code=19`, `MACHINE STOP code=19` | `machine_stop` 19 | 79 |
| restart, ready | worker reaped, then its stream failed (output held past `SERVED_POST_WORKER_OUTPUT_TICKS`, a console write or close error); file server 0, drained | `SERVED SHUTDOWN STREAM FAILED step=...`, `FILE SERVER OUTCOME pid=P status=0`, shutdown line (F=0, D=true), `SERVED SHUTDOWN ESCALATED requested=restart reason=worker_stream outcome=recovery_reset code=19`, `SERVED RECOVERY CENSUS ...`, `MACHINE RECOVER RESET pid=1` | `machine_recover` | 0 under `ABSD_QEMU_REBOOT=exit` |
| restart, not ready | any of the above | shutdown line, `SERVED SHUTDOWN ESCALATED requested=restart reason=<reason>_before_ready outcome=stop code=<code>`, `MACHINE STOP code=<code>` | `machine_stop` with the reason's code | 71, 75, or 79 |

The shutdown line is `SERVED SHUTDOWN action=halt|restart worker_status=0|98
file_server_status=F orphans_reaped=N drained=D`; `F=-1` means the file
server did not end. Stop codes: 17 `SERVED_UNREAPED_STOP_CODE`,
18 `SERVED_FILE_SERVER_STOP_CODE`, 19 `SERVED_WORKER_STREAM_STOP_CODE`,
20 `SERVED_RECOVERY_BUDGET_STOP_CODE`, 21 `SERVED_RECOVERY_UNKNOWN_STOP_CODE`
(QEMU status `4 * code + 3`). `code` in the ESCALATED marker is the
reason's code (`program::ServedEndFailure::code`): the stop code when the
outcome is `stop`, and the same number, for the record, when it is
`recovery_reset`. `abi/src/program.rs`
(`served_end_escalation_never_restarts_a_requested_halt`,
`served_failure_after_a_request_finishes_the_orderly_end`) checks the
reason, code, outcome, and routing. A console write failure inside
`end_served` does not change the outcome. If the kernel refused init's
own stop, restart, or recover, init would print `SERVED SHUTDOWN
ESCALATION REFUSED error=E` and exit 99 without a reset; init holds all
three rights for the whole served boot, so that is unreachable by
construction, and it is not a qualified outcome.

An FSD fault or exit after the served generation is ready takes the same
recovery path. Init recognizes readiness only after the current generation's
complete SSH listener record (`SSH LISTENING port=P authorized_keys=K
preauth_per_source=S`, all decimal, with `K` not zero: a generation nobody
can log into is not ready); a startup failure before that record refuses
automatic reset with `SERVED RECOVERY REFUSED generation_not_ready` and
fails the boot. Readiness is a bounded limitation, not a witness: the
record is sshd's self-report on its captured output, not an observed
listening socket, and init does not parse `FSD READY`; file-server
readiness is only implied by sshd having mounted its filesystem through
the file server before it prints the record. This prevents an unchanged bad image or configuration from
automatically repeating a pre-ready reset. The fault path uses init's
machine recover right (`machine_recover`, below); the kernel consults no
PID and no boot mode. It is separate from the orderly `machine_restart`
arm above: it resets the whole
machine even if an adopted live child cannot be reaped. Its
`children_drained` report describes child wait results, not total process,
handle, frame, pipe, or filesystem reclamation. Completed filesystem syncs
retain their durability contract; unsynced file data may reflect a subset of
prior writes, and damaged committed metadata may cause the second mount to
refuse. The local qualification runs two post-ready sshd faults and two FSD
exits, each followed by a distinct ready boot and authenticated command;
they do not qualify a silent service stall or a kernel/device hang.

**Recovery budget.** The fault path permits up to
`SERVED_RECOVERY_BUDGET` (3) resets before a clear. The count is kept on disk by
the file server, which charges it at startup, before `FSD READY`, in the
same place it checks the release record (`FSD RECOVERY seq=N streak=K
previous=none|ended|failed|not_ready`): the ledger entry already counts
the new generation as not ended, so no failing service has to record
its own failure. sshd repeats the streak before its listener record
(`SSH RECOVERY streak=K`, taken by the same probe as readiness) and
leaves a readiness fact before `SSH LISTENING`. An orderly-end clear
requires the previous generation to leave sshd's requested-end fact (the
last act of an orderly `shutdown` or `reboot`), the file server's own
stopped fact, and init's completed fact, which the file server writes
in its finalize mode (`--finalize`, started by init with the block
handle after the drain succeeded: `FSD FINALIZED boot=`, `SERVED
SHUTDOWN FINALIZED status=0`, before `MACHINE RESTART ARMED` or the
halt). An unexpected sshd exit 0 therefore does not clear it, nor does
a requested end that escalates (codes 17–19), nor an sshd fault after
its requested-end fact. The ledger and its facts are fixed-size files
under `/var/state` overwritten in place, so a charge allocates nothing
and a full disk still serves; sshd reaches the ledger read-only and
writes only `/var/state/facts`, and the file server refuses either path
in any session mount list.

After a ready boot reaches 600,000 delivered PIT ticks of uptime (about
600 seconds), FSD can clear the carried streak in service. It checks this
boot's readiness fact, syncs the ledger update and reports
`FSD RECOVERY BUDGET AGED` to init. A fault after that update can trigger an
automatic reset on every boot indefinitely, about once per 600 seconds, if
each subsequent boot passes writable admission and commits its own age
update before failing. Short ready boots still accumulate failures.

On a post-ready fault init prints `SERVED RECOVERY BEGIN reason=R
file_server_status=S` (`R` names the component: `served worker fault`,
or `file server ended while the worker ran` with the file server's
status), then with `streak < 3` the reset line `SERVED RECOVERY RESET
reaped=N children_drained=D streak=K budget=3
durability=completed_sync_only`. After cleanup and that line, init sleeps
for 1,000, 2,000 or 4,000 delivered ticks at streak 0, 1 or 2 to pace
automatic resets. Before stopping logd, init records `recovery reason=R`
through the service logger so its final pass can persist the cause. On this
reset path only, init releases the managed presentation and writes
`Restarting after a service failure: R` as ordinary console output, once
before the backoff and again afterward; a healthy console shows both lines.
The stop paths do not print this reset message. Init suspends supervision
until the sleep returns, then calls `machine_recover`. The requested delay is at most 4,000 ticks (about
4 seconds at the normal timer rate). With `streak >= 3` init prints
`SERVED RECOVERY ESCALATED reason=recovery_budget_exhausted streak=K
budget=3 reaped=N children_drained=D outcome=stop code=20` and
`machine_stop` 20 (QEMU status 83); with no streak advertised before
readiness `SERVED RECOVERY ESCALATED reason=recovery_budget_unknown
streak=unknown budget=3 reaped=N children_drained=D outcome=stop code=21`
(QEMU status 87). When the streak carries through a burst, the fourth
qualifying failure stops the machine. The last
permitted generation serves normally until it fails; after the stop an
operator needs the console. Missing or corrupt ledger state on a disk
where it was once established is a pre-ready refusal (`RECOVERY STATE
REFUSED reason=lost|corrupt|uninitialized_ledger`, exit 3), never a
fresh count. The contract, its persistence assumptions and its
acceptance are in `docs/service-lifecycle-20261008/RECOVERY-BUDGET.md`;
the platform's `absd_fsd::recovery` and `scripts/survival-recovery.py`
implement and exercise it.

The chain of authority for an orderly end is session → sshd → init.
The operator asks from an authenticated SSH session (an `exec` of
`shutdown` or `reboot`, or the same words typed to the session's shell,
which forwards them on its session control channel, below); sshd's policy is that the operator identity may
ask, and sshd acts by ending its sessions and exiting with the status
above. No session process, and not sshd, holds a machine handle; sshd's
only machine-ending act is its own exit, which already ended the boot
before served boots existed. Init holds the machine handle and decides.

Order of the orderly end (the platform README, "SSH", has sshd's side):

1. sshd stops listening, tells each session, closes each session child's
   stdin once what the client sent before is delivered, gives the
   children a bounded grace to finish (their sessions close as usual:
   EOF, exit status, close), ends what is left, and releases every slot:
   the file server commits each released session's files.
2. sshd exits. Its control channel's last writer is gone: the file server
   commits everything and exits 0 (`FSD STOPPED`).
3. Init reports `FILE SERVER OUTCOME`, reaps the orphans the sessions
   left for at most `SERVED_DRAIN_TICKS` (20 s), and reports `SERVED
   SHUTDOWN action=halt|restart worker_status=S file_server_status=0
   orphans_reaped=N drained=true`; then, the end having completed, runs
   the file server once more in finalize mode to record that verdict for
   the recovery ledger (`FSD FINALIZED boot=`, `SERVED SHUTDOWN
   FINALIZED status=0`). A finalization failure with settled process
   custody can leave the recovery entry uncleared. If init cannot reap
   the exact finalizer after its bounded stop attempt, it reports
   `SERVED SHUTDOWN FINALIZER UNREAPED` with the retained block writer's
   child handle and escalates with `reason=finalizer_unreaped` and the
   file-server stop code. An orphan still running then cannot be
   ended by init (adoption grants no handle), so the end escalates (the
   table above), after the file server has committed: a requested halt
   stops the machine with `machine_stop` code 17 (QEMU status 71); a
   requested restart takes the recovery reset, which skips the
   end-of-boot accounting and so does not count the orphan as a failed
   boot.
4. Init exits 0; the kernel checks that every process, frame, cell, and
   pipe is back (`DURABLE WORKLOAD OK`, `ABSD BOOT OK`) and halts, or, if
   the restart was armed, prints `MACHINE RESTART` and resets.

In-flight writes: every write the file server acknowledged before it
stopped is committed (a released session's files at release, all others
at the final commit). For a writer that sshd ends after the grace, the
one request it was waiting on is indeterminate to it: the server performs
each request whole or not at all, and if it performed it, it is
committed; the writer never saw the answer. A process left running past
its session's release is refused by the file server from then on.

**Halt and restart under QEMU and on hardware.** `ABSD BOOT OK` records
process accounting. An armed `MACHINE RESTART` records intent. Both ordinary
halt and restart wait for the final USB event drain, AP departure, containment
poll and device retirement. Bare SATA stops the serving port without a
controller reset. The command and FIS engines must stop and the bus master
bit must read clear. A bare device report leaves the DMA buffers reserved.
Only a matching enforced receipt can permit reuse. A shared bridge cannot
supply a private restart for a failed peripheral.

A submitted SATA write or flush with unknown completion can leave a partial
write. ABSD retires the port without replay. A later stop cannot settle
that write or replace a missing flush. `SHUTDOWN INCOMPLETE` withholds both
automatic power-off and ordinary reset. Preserve the disk for inspection.
Forced recovery reports abandonment separately and provides no such drain.

An orderly served shutdown attempts S5 by default with checked PM1 I/O
and strict sleep types. See [power policy](POWER-BUTTON.md) for the
`acpi-poweroff` extension and `no-poweroff` override. If power remains
on, wait for `It is now safe to switch off the computer.` on serial or the
display. On fallback, QEMU debug exit normally returns 3. With
`halt-on-exit` or without that device the CPU halts. A returned or unavailable restart reports
`Restart unconfirmed` and halts with a failure code. Only a new boot
demonstrates a restart. See [reset eligibility](USERSPACE.md#opt-in-qemu-q35-fadt-reset).
The QEMU harness needs `ABSD_QEMU_REBOOT=allow` for the second boot.


### Machine authority

The machine is a kernel object (`Object::Machine`) reached only through a
handle. The kernel issues exactly one, to init, in every boot (init's
fifth entry argument, `R8`), with three object-local rights:
`MACHINE_RIGHT_STOP` (the kill bit), `MACHINE_RIGHT_RESTART` (the write
bit), and `MACHINE_RIGHT_RECOVER` (the wait bit). No other process holds
one unless init copies it:

    machine_stop(RDI = machine handle, RSI = code 16..=63)      syscall 37
    machine_restart(RDI = machine handle)                       syscall 38
    machine_recover(RDI = machine handle)                       syscall 40

`machine_stop` is the abrupt stop at a named point (QEMU status
`4 * code + 3`); `machine_restart` arms a reset for the end of the boot
and returns 0 (the end-of-boot accounting must still pass, or the machine
halts with the failure code); `machine_recover` resets the machine at
once, with no end-of-boot accounting and no process drain: the kernel
prints `SERVED RECOVERY CENSUS` and one `SERVED RECOVERY PROCESS` line per
occupied slot (the names predate the right; they describe what the reset
abandons in any boot), then `MACHINE RECOVER RESET pid=P`, and resets.
Each right is checked alone: restart does not imply recover, and recover
implies neither stop nor restart. The handle is the whole authority: no
call consults the caller's PID or the boot mode, and `make
machine-recover-test` selects explicit test-init and checks that its child
(not PID 1), in a non-served boot with a recover-only copy, resets the machine.
`-9`
without a machine handle (none, a stale one, another kind, or another
process's value), `-1` without the right, `-22` for a code outside the
range. Every refusal is logged: `MACHINE REQUEST REFUSED pid=P error=E`. The boot-mode-gated `stop`
(syscall 28), which any process of a durable boot could call, is retired
and answers `-38`.

Init's policy: a qualification durable worker (without `fsd`) gets a copy
with the stop right only, by startup record role 15, because the crash
matrices stop the machine at named write points; `fsd` boots, served or
not, give the worker none, and a served boot's init keeps the recover
right for its own use; init never copies the recover right except to the
`machine-recover-test` probe; the suite checks the refusals
(`MACHINE RIGHT OK`) and closes it; the other modes close it at start.
The platform runtime's `stop(code)` passes the handle its record named,
or none. Why a handle and not a per-process attribute like the spawn
right: it names the object it acts on, narrows per operation (stop versus
restart), reaches a process only as an explicit copy, and is released
with its holder; a flag would be one more ambient bit that children
inherit unless someone remembers to clear it.

What was deliberately not built: handle passing over pipes, a wait on
many objects (the server blocks on one channel at a time for at most a
tick), per-file capabilities, revocation, and process-tree kill. Under
QEMU's TCG this `pipe_info` costs about ten times a trivial syscall
(about 2.6 ms against 0.2 ms, measured from a guest program), so the server
calls it only to check a binding, never to poll.

### Session control

An interactive session needs two things its standard streams cannot
carry: ^C must reach the shell even while the shell is not reading its
input (it is waiting for a command), and the shell must be able to ask
sshd for things only sshd decides (`shutdown`, `reboot`, a listing of the
session). Neither goes through stdin, which belongs to the commands the
shell starts. So sshd gives each interactive shell a **session control
channel**: two pipes it creates before it starts the shell (a handle
reaches a process only when it is spawned), whose shell-side ends are
roles 16 (events: read end, sshd writes ^C and answers) and 17 (requests:
write end, the shell writes requests). sshd keeps the opposite ends. The
runtime passes them only to the one child they were armed for and closes
the parent's copies of the child's ends right after that spawn; a process
that received them never passes them on (`std::process` gives a child only
what the parent names). An `exec` session gets none: its program is sshd's
own child, which sshd ends itself on ^C. The kernel knows nothing of
sessions here: it provides pipes, process handles, and timed waits. The
frames are the platform's (`ssh/src/control.rs`).

**Interruption without signals.** ^C typed on the terminal (sshd's line
discipline) becomes an interrupt event. The shell discards whatever waits
in the channel each time it reads a line (a ^C typed at the prompt is not
meant for the next command) and, while a pipeline runs,
alternates a one-tick timed `wait` on each child it has not reaped with a
timed read (at most 4 ticks) of the events pipe; on an interrupt it kills
every child still running with the process handle it holds, reaps them,
and prompts again (status 130). There are no signals, process groups, or
job control, and ending a child does not end the child's own children
(no process-tree kill): those are adopted by init and keep what they hold.

**Why a timed wait, not a wait on many objects.** The shell is the only
consumer that must wait on a child and a pipe at once; alternating bounded
waits costs at most a few ticks of latency in either direction and needs
no kernel change. Tripwire: a second real consumer that needs such
heterogeneous waits is the point to reconsider a native wait-on-any.

**Observation.** A session's listing (`ps` in the shell) is answered by
sshd for the session whose channel carried the request: the channel names
the session, so there is no way to ask about another. sshd names the one
process of the session it holds a handle to (its shell) and counts, with
`pipe_info` on the ends it keeps, any further holders of the session's
input pipe and file server channels (what an interrupted command's
children still hold). Kernel `info` is unchanged: it still answers only
for oneself and for handles one holds.

## File descriptors

Deferred. Every current consumer is a Rust `std` program, and `std`'s own
types (`File`, `ChildStdin`, `Stdio`, the standard streams) carry handles
directly; nothing needs integer descriptors. When a C/libc program or a
crate that insists on `RawFd` arrives, the descriptor table is a userspace
table over handles in the runtime, never a kernel object, and descriptor
numbers are a compatibility representation that must not weaken handle
staleness (docs/DESIGN-INFLUENCES.md, "Identity mapping").

## Checks

- Kernel: `make spawn-image-test` (above).
- Platform: `scripts/run-exec-matrix.sh` installs `echo`, `pwd`, `ls`,
  `cat`, `printenv`, `uname`, and the probe under `/bin` through the fixture
  importer, then runs the probe as the durable worker and prints `FS EXEC
  OK`, `ARGV ENV OK`, `CWD OK`, and `FS SPAWN OK` only when the whole
  captured stream matches, every image appears in the kernel's spawn log,
  the kernel reports `DURABLE status=0 frames=0 processes=0 cells=0
  pipes=0`, and the device holds the parent's write and none of the
  children's. `scripts/run-broker.sh` and `scripts/run-pipeline-matrix.sh`
  show the broker path unchanged.

## Session terminal metadata

Platform session children may receive role 21 (`TERMINAL`), a read-only Cell
containing terminal dimensions. It grants no input, display, spawn or writer
authority. Only the session owner updates the Cell. Cell schema v1 packs
columns in bits 0–23, rows 24–47, source in 48–55 (1 local, 2 SSH), and
version 1 in 56–63. Zero dimensions mean unknown. Consumers refuse unknown
versions/sources. SSH dimensions are client reports. Reconnect constructs a
new Cell; this adds no state-transfer or downgrade contract.

`tests/fixtures/terminal-startup.bin` is the shared platform broker vector;
`python3 scripts/test-terminal-startup.py` exercises this repository's real
encoder/parser with its supported argument grammar and the same role bytes.

## Logger admission and recovery

In a served boot, init makes the first logd creation attempt with its initial
frame reservation before reading the worker's stdout or stderr. The worker's
stdout READY record still retires bootstrap admission at the existing kernel
pipe-read boundary. Moving READY to stderr is not a supported recovery path.
If reserved initial creation fails, only logd is refused: init records
`logd: reserved start refused; not running` with service, generation, error
and `next_backoff_ticks=none` on the console and typed lifecycle ring. FSD,
sshd and boot continue without a logger. There is no unreserved first-generation
fallback and no reserved retry after READY. A new boot may try again. A
post-creation metadata/reap failure instead reports child state unknown and
retains its exact handle under the existing quarantine/reaper rules; it never
falsely reports that an unconfirmed child is not running.

After a created logger generation is confirmed reaped, init uses its existing
copied spawn (syscall 22), catalog LOGD 44 with NO_SPAWN and the same narrowed
handles for replacements. No bootstrap authority, Clock grant or admission
window is renewed. The initial reservation ends when that generation's frames
are returned; later generations are best-effort. Their construction and growth
can fail under ordinary memory pressure, while the allocator continues to
protect outstanding FSD, sshd and init commitments. Initial reserved backing
is not a promise of continuous reserved capacity for every replacement.

Every refused replacement and ended generation produces a bounded console and
lifecycle status record naming service=logd, the observation generation, error
and next backoff (or none after terminal exhaustion). Generation here is a
boot-local count of created logger processes; exact child handles/PIDs remain
the reaping authority. A refused attempt names the next proposed generation.
These records do not establish current persistence; the kernel ring remains
available through volatile diagnostics even when logd is absent.

R4 recovery remains bounded: consecutive unproductive attempts wait 1, 2, 4, 8,
16, 30, 60 seconds, then 60 seconds, in delivered boot ticks. Only a later fresh,
synced acquisition at least 60 seconds after the same generation's first such
milestone resets this backoff. Heartbeats and elapsed lifetime alone do not.
Resource refusals and attachment exit 75 do not consume or refund real crash
history; four successfully created crash replacements exhaust that budget.
Replacement never overlaps a live or unreaped prior identity; unconfirmed and
quarantined outcomes retain their existing refusal/cleanup handling. This is
boot-local recovery, with no live kernel generation transfer/downgrade claim.

`python3 scripts/test-logd-admission.py --work <fresh-directory>` runs actual
init startup/spawn/policy and bootstrap decoder code with kernel I/O/resource
substitutions. It checks initial creation, unchanged READY retirement, copied
replacement, visible pressure refusal and nonfatal initial logger refusal.
It proves neither a guest boot nor hardware timing or persistence acceptance.

## Operator service control

absd-coord #134. Init keeps termination authority over the services it
starts; an operator asks it, through sshd, to stop or start one. There is no
second supervisor, no kernel change and no ambient kill: init acts with the
kernel's existing rule (`kill` needs `RIGHT_KILL` on the handle of a direct
child), and nothing consults a pid, a name or the boot mode to decide who may
ask.

**Channel.** In a served boot, before it starts sshd, init creates two pipes
and gives sshd the request pipe's write end (startup role 28) and the reply
pipe's read end (role 29). Init keeps the opposite ends. Holding the write end
is the whole authority to ask; sshd never passes it on, and session children
receive neither role. sshd relays a request only from a session's control
channel (an authenticated interactive shell, roles 16/17, or the enrolled
local console), stamping its own request id and session number. Init polls
the request pipe without blocking once per supervision pass and answers each
32-byte request with a 16-byte header and up to 4096 bytes of text; the 200-tick
reply bound is checked before every write, successful ones included, and a
reply it cannot deliver whole in time ends the channel rather than desync it.
Frames: `user/src/service_control.rs`, golden
`tests/fixtures/service-control-v1.hex` (shared with the platform).

**What may be asked.** `status` and `history` are answered without records,
so polling cannot evict ring evidence. `stop`, `kill` and `start` act on
logd and the optional SSH transport. FSD remains essential. The stable
constructor never receives an SSH lifecycle action. Only the enrolled
local console has stamped session zero. A remote session can inspect SSH
status and history. SSH mutations require zero and a current generation.
Refusal codes 13 and 14 mean `local_only` and `restart_window_full`.
Stop disables and cancels retries. Kill forces transport loss with retry
enabled. Start requires Offline, a free charge and revalidated policy.
The relay verifies the active policy before requesting a local start.
A successful stop carries `transition=stopped reaped=yes settlement=complete`.
Start requires a later generation with `transition=started replaces=G listener=yes`.
Eight recent transport transitions and matching SSH entries among the last
six control records fit the bounded history reply. The boot id scopes the
history. Counts exclude unauthenticated and already ended connections.
The existing served recovery decision treats `ssh_reap_unconfirmed` as a
fatal machine-recovery condition. A missing settlement instead enters
`state=held` with `reason=settlement_held`; the worker and local services
continue until the original cut settles or reports successor non-admission.

Each logger request names logd's
boot-local generation (`LOGD_GENERATION`, one per created logger process),
optionally its pid. A request naming another generation is refused
(`stale_incarnation`), so a late request cannot stop a replacement. A
retained child whose identity is unconfirmed, or a quarantined reap, is
refused (`custody_unknown`); a logger stopped for the boot (refused bootstrap,
orderly end) is refused (`retired`).

**Graceful and forced.** `stop` closes logd's input (logd drains and exits,
as at the orderly end); if the generation has not been reaped 2000 ticks
later init kills it (`dispatched mode=forced cause=deadline`). `kill` kills
the exact child at once and may cut short a pending graceful stop. Each is a
separate record; the end recorded is what the reap says, not what was asked.

**Policy.** An operator stop moves the logger policy to `Stopping`; its end,
whatever its status, goes to `Held`: it uses none of the four automatic crash
replacements and schedules no replacement, and later retries do not revive
it. `start` is accepted only from `Held` or `Exhausted`, naming the last
generation; it makes a replacement due at once through the existing
unreserved copied spawn, without charging or refunding the crash budget.

**Records.** Each transition of a stop, kill or start is one service record
(stream 3) in the kernel ring and an entry in init's 24-entry history:
`service-control id=N session=S action=A service=logd generation=G pid=P
transition=T`, with `T` one of `requested`, `authorized
via=sshd-session-channel`, `refused reason=R`, `dispatched mode=graceful|forced|start`,
`exited status=N|fault=V`, `killed`, `outcome-unknown reason=R` (a refused
kill, no reap within 1000 ticks of a kill, lost custody, no replacement within
10000 ticks of a start, a replacement that ended before any pass saw it live)
and `started replaces=G` (only for a generation observed live). A stop cut
short by a kill reports the end to both requests. `authorized` is recorded only
when every check passed and init is about to act; a refusal follows
`requested` directly. A frame that does not decode is refused once, under the id
and session it carries (`id=unknown` when its header is unusable), with no
`requested` record.

**Termination, reaping and settlement are separate.** A control message is
never reported as an end: `dispatched` says only that init issued the effect,
and `exited`/`killed` are written only when init reaps the exact child, so they
carry `reaped=yes`. They also carry `settlement=unknown`: init does not observe
the logger's accepted file-server work, so it claims nothing about whether the
journal writes were durable, and nothing is replayed. logd's own exit status 0
means only that logd says it drained. The next generation's `LOGGER_BEGIN`
fences the old generation's private FSD handles; journal recovery owns the
records. `svc status` reports a stopped logger as `state=stopped ... by=operator
reaped=yes settlement=unknown`.

**Supervisor amnesia.** Init is pid 1 and cannot be restarted within a boot:
when it ends, the kernel records `init_status`, hands its children to the
kernel parent and ends the boot (end-of-boot accounting, or the recovery reset
with its `SERVED RECOVERY CENSUS`). The successor init of the next boot inherits
no process, handle or in-memory registry; every old incarnation is gone, so it
neither rebinds nor trusts its predecessor's records. That is containment by
whole-machine reset, not rebind. A within-boot amnesia witness needs a
restartable manager below init whose managed services are spawned parent-bound
to it (#230, `SPAWN_PARENT_BOUND_V1`): the manager's death then seals and
retires its subtree in the kernel (`BOUND END TERMINAL`), and init can start a
successor only after that retirement is published. No such manager exists; this
slice does not add one. The adopted-live-descendant path exists today one level
down: a shell that sshd had to kill leaves its commands to init with reap-only
custody, reported as below.

**Custody of adopted processes.** Init adopts a process whose parent ended
first; it can reap it once it ends but holds no handle that could end it, and
the kernel gives no way to obtain one. Every 5000 ticks of supervision init
reads the whole process table through its diagnostics grant (bounded by
capacity query 257; any error, or a table larger than 64, makes the scan
unknown) and reports each live child it holds no handle to, once:
`service-custody pid=N parent=init program=I state=S custody=reap-only
supervisory=none reason=no_kill_handle` (attributed to sshd, the only spawning
service in a served boot). A failed observation is reported as
`custody=unknown`, never as no adopted processes. `status` lists the same
rows. Closing the gap needs a kernel mechanism (a containment that ends a
session's descendants with it, as parent-bound lifetime does for opted-in
spawns, #230); this slice only makes it observable.

`make service-control-test` runs the controller and logger-policy host tests;
`python3 scripts/test-service-control.py --mutants` also requires each guarded
property to be killed by a mutant. Neither is a guest run.

## Managed local operator terminal

The operator composition may build with `ABSD_LOCAL_CONSOLE=1`. In a served
boot init then retains exclusive physical Console input ownership and keeps
worker stdin open for bounded input forwarding. Startup role 19 names a separate
write-only terminal display pipe to init; it is never passed to shell children.
The platform's `docs/LOCAL-CONSOLE.md` and installed `local-console(7)` own the
operator enrollment, keys, rights and terminal behavior. There is no default
secret and no physical-presence shell grant.

The managed framebuffer console stages glyph scanlines in RAM before
writing them to video memory. It redraws scrolled cells from its text cache
and gives pending interrupts a chance to run during each long draw, even
when a single output byte triggers a scroll.

Ctrl-] k selects init's read-only retained kernel diagnostics, independent of
FSD, SSH, network and logging. Ctrl-] r returns to a live worker view. Captured
service streams remain separate from the display stream. A local-enabled
terminal suppresses logger console rendering after startup capture closes;
init still submits those bytes to the service ring and handles its fault markers.
Headless boots retain the same escaped logger console output. A local-enabled
served failure first uses the existing bounded essential-service stop and reap.
A generation that reached readiness may then request a machine recovery reset
within its advertised recovery budget. A pre-ready generation, an exhausted or
unknown budget, or a refused reset holds read-only maintenance; an explicit
external operator reboot is then required for service restart. The unflagged
headless boot retains its previous recovery-budget behavior.

This is boot composition, not live replacement. There is no state/authority
transfer protocol or downgrade claim: older startup consumers reject role 19.
Producer and platform consumer pin identical [golden startup bytes](../user/tests/vectors/local-terminal-startup.hex).
Init's authority remains bound to its existing physical Console capability;
local shells receive private terminal/process-control and filesystem channels.
Host tests establish bounded byte routing and cleanup dispatch, not physical
the test machine input/display, safe hardware transfer or post-effect rollback.

The physical Console FIFO and init's private input relay each retain at most
8192 bytes, enough for two 4095-byte canonical lines and their terminators
between consumer reads. Init still reads at most 128 bytes per terminal step;
COM1 IRQ4 still banks at most 16 bytes per interrupt. These are bounded burst
buffers, not physical flow control or an arbitrary-rate delivery guarantee.
The worker's own queue/line discipline retains its existing bounds.

FIFO exhaustion keeps the older queued prefix and drops new bytes, with
saturating per-source counters. At a later Console read boundary, new losses
produce a count-only `console-input` warning in retained kernel diagnostics,
coalesced to at most one attempt per 1000 ticks. No entered bytes are logged,
and managed normal display is not interrupted. A busy log defers that sample
until a later read after the interval; normal bounded log retention/loss still
applies. A loss warning means the input stream is incomplete, not that a whole
line was canceled or recovered. The relay's separate overrun cancellation and
maintenance/session-end cleanup remain unchanged. Deterministic host tests
cover the preserved 393-byte failure input, a full line, two coalesced lines,
source ordering, wrap and explicit overflow. Composed IRQ/consumer scheduling
and physical delivery still require their own runtime observation.

The init maintenance snapshot uses the platform's checked v1 log-frame decoder
through `absd_user::kernel_log::read_decoded(0, cursor)`, which resolves init's
retained read-only Diagnostics grant. Each pass reads at most eight records.
The display includes source, numeric severity, sequence, tick availability,
record flags, retention gaps and changes in the producer-drop total. Source
and message controls are escaped. A read or decode failure prints its error
code once per requested snapshot; a later pass can recover without a reset,
and Ctrl-] k explicitly starts a fresh snapshot and rearms failure reporting.
Display writes bypass retained logging, preventing feedback from the reader.

## Served mixed-session capacity

Eighteen session channels plus the worker control channel and private logger
channel give twenty FSD channels. The startup parser accepts at most 24 channels
while startup vectors retain the existing 64-entry bound and u64 assignment
mask. FSD receives 47 handles, SSHD 48 (49 with the optional PCM input). Init's
construction peak is 94 handles with all twenty channels. SSHD retains at
most 47 startup handles after startup delivery; six terminal shells add at
most six handles each (child, input, merged output, two control ends and
terminal cell), leaving room for the temporary handles of the next spawn
below its 128-entry table. Local-enabled workers reserve
six session channels for two local shells and twelve for four remote shells.
Each admitted shell receives a primary and two spares; release acknowledges
revocation before reuse.

The 64-slot process table holds four services, six shells and three foreground
children per shell (28 records), leaving 36 records. This bound assumes
ordinary native children do not themselves spawn and that exited children are
reaped. Unbounded explicit spawning, unreaped children or additional background
commands can still exhaust global tables.

The broker pipe-pressure fixture starts acknowledged policy-authorized holders
with 96 pipes each until its worker can reach the global table before its own
handle limit. Only pressure case9 uses the eight-slot policy; other slot oracles
retain four slots. The worker requires `NoMemory`, rather than treating process
handle exhaustion as global exhaustion.
It releases exactly three pipes for nested startup/request/reply construction;
slot construction must refuse and return every temporary pipe. Refill must reach
exactly the original count. Every holder releases its pipes and exits before the
fixture reports success. Host controls execute the actual worker and holder code
against real PipeTable/HandleTable consumers, including a leaked temporary pipe
and incorrect holder acknowledgement. Native case 9 remains separately required.
Spawn-copy tests cover 64 successful transfers, 65 refused transfers and batch
insertion rollback; the 128-handle per-process bound is unchanged.

These capacities change static table layouts, not object identities or handle
generations. Live generation replacement would have to quiesce scheduling and
channel traffic, export explicit versioned process/handle/session state,
validate all bounds and reconstruct authority before commit. Native Rust table
layout is not a transfer schema; shrinking the table while upper slots are live
must refuse. No replacement or post-effect rollback is qualified here.

The reservation experiment derives its filler array, producer occupancy and
runner's exact occupancy check from the same-source ABI process bound. Offline
controls exercise the actual runner verdict and reject stale, under-capacity and
over-capacity records. These repairs do not alter historical failed verdicts.

On x86-64, the current host layout has a 13,456-byte Process. Raising process slots
from 32 to 64 grows ProcessTable from 438,992 to 869,584 bytes; raising global pipes
from 128 to 256 grows PipeTable from 135,176 to 270,344 bytes. Their combined static
growth is 565,760 bytes. Other scheduler and optional fixture arrays derive their
length from the process bound. Kernel memory budgets and headroom remain separate
build and native gates. Ordinary kernel stacks remain eight pages (32 KiB),
allocated per live process; this change does not preallocate 64 stacks.

The lowest page of each kernel stack is a red zone (`src/kernel_stack_guard.rs`):
28 KiB are usable and the last 4 KiB must keep the fill byte. Nothing is
unmapped below a kernel stack, so a frame chain that ran off it would rewrite
the frame underneath without a fault. The kernel checks the zone before a
syscall result reaches user mode, when a task leaves its CPU, and before the
stack is released. A changed byte prints
`KERNEL STACK OVERFLOW pid=P site=syscall-return|switch|exit red_zone_offset=N stack_bytes=B`
and ends the boot through the panic path. The stack keeps its eight frames, so
per-process frame counts and the headroom records are unchanged.

What the red zone does and does not do:

- It detects an overflow that writes at least one byte of the zone, after the
  write. An overflow past the base has already changed the frame below when it
  is reported. It is not a guard page.
- A chain of frames smaller than a page cannot cross the zone untouched: each
  frame holds a return address. A single frame of a page or more can, unless it
  is probed. The kernel is built for the host target x86_64-unknown-linux-gnu,
  where rustc emits an inline probe for every page of a large frame; no stack
  protector is enabled. `make kernel-stack-estimate` reports any frame step of a
  page or more without a probe in the linked kernel (none at this change, in
  either build mode). Hand-written assembly is not probed.
- It covers process kernel stacks at three points only. The CPU-owned entry and
  transition stacks, the double-fault IST stack and the boot stack have no red
  zone, so the idle loop and AP kernel-only work are not covered.
- An interrupt or fault from user mode whose handler returns straight to user
  mode (user stack growth is one) passes none of the three checks. A breach it
  caused stays in the zone and is reported at that process's next syscall
  return, switch or exit.

`make kernel-stack-overflow-test` boots a test-init kernel with
`kernel-stack-overflow-test`. PID 1's first syscall recurses in a fixed 264-byte
assembly level until the next level would reach below the middle of the zone, so
it writes between 2048 and 2311 bytes above the stack's base and never below
it; the cell also requires the fixture's own report that the frame under the
stack did not change. The fixture exists only in test-init kernels. The word
itself is known to every build (it is in the `dma-contain` word table, among
the words that cannot run with `dma-contain`): a production kernel has no code
that acts on it, refuses a command line that is only this word like any other
line without a startup mode (`INIT PROFILE REFUSED startup mode`), and ignores
it beside a startup mode. `make kernel-stack-estimate` is an advisory reading of
the linked kernel's frames, not a gate.

Observation syscall 0x7fc1 query 257 returns a 256-byte v1 kind-4 record with
eight little-endian u64 words: version, kind, ticks, process slots, handles
per process, maximum spawn transfers, pipes and cells. The remaining bytes
are zero. Query 256 remains NIC status; kind 3 remains PCI candidates. The
platform decoder bounds traversal to 1..256 process slots and refuses unknown
versions/kinds, impossible capacities and nonzero reserved bytes.

### Capacity-sensitive smoke and host oracles

The default smoke refusal oracle follows the current workloads. The maximum
64-entry COPY child proves two denied operations per imported handle; successful
COPY is separate from the legacy-entry vector refusal. Client-service filler
counts derive from process slots, with AP reservations subtracted. The three
object-pressure cycles reach process handle capacity before global pipe capacity:
init retains Console and Machine, leaving 126 of 128 handles versus 512 pipe objects.
Their six boundary refusals therefore count as handle refusals, with zero global
pipe refusals. The exact ledger lives beside `smoke_handle_refusals` in
`src/suite.rs`; it expands the former opaque baseline into named workload terms.
The served escrow profile additionally enforces physical class and account bounds;
its 414 assigned entries include four FSD control pipes. The 98 unassigned
entries remain inaccessible to this profile.
Unclassified bootstrap objects prevent profile activation. Full slice1 capacity
still requires the separate native census and consumer integration.

`python3 scripts/test-smoke-accounting.py` evaluates the actual lifecycle and ABI
expressions against the retained failed smoke summary under its hash-bound
historical capacity profile; the same summary must refuse under the current
profile. Neither replay changes that historical verdict. It uses actual table/syscall
host consumers for the two counters not emitted in that summary. Neighboring
counter mutations must still refuse. `python3 scripts/test-capacity-oracles.py`
checks actual SMP slot/peak guards and the full handle-pressure trace. These are
host checks of selected consumers, not whole SMP receipts or a passing guest.
Current SMP oracles read the same-source ABI/catalog limits; the kernel app matrix
explicitly excludes logger input and requires exactly 19 FSD channels and 18 slots.
An included logger would require 20 channels and is outside that matrix's binding.
The repaired reservation and broker fixtures retain their refusal and recovery
contracts. Independent source review precedes canonical smoke and any
affected admitted SMP/served matrix execution; host replay never changes a prior
failed guest verdict or substitutes for that execution.

## Restricted foreground-key endpoint

Platform `absd_runtime::foreground` installs roles 23/24 as this child's
private endpoint. A supervisor explicitly arms a fresh pair for one spawn;
re-arm, cancellation and failed spawn close unspent child ends. Received
endpoints are never inherited. The events end is copied with read rights
and requests with write rights. This is independent of file/pipe data stdin,
shell-only roles 16/17, terminal metadata, and clock-owner role 22. It grants
no machine, configuration, spawn or physical Console authority.

On local maintenance entry, init clears its pending input and overflow
quarantine, then sends private `Ctrl-] k` on the existing worker input pipe
only after startup is active. The managed worker consumes this routing
notification to cancel pending acquisition and suspend foreground keys;
it never delivers it as an application key. `Ctrl-] r` follows on resume,
which applies only to the active view. Init retains physical Console
authority and swallows physical input while maintenance is active.

Init publishes only complete routed units: an ordinary byte, or `Ctrl-]`
and its following selector together (including a literal doubled prefix).
A fresh `pipe_info` must show exactly one writer; publication fits both
the reported free space and the 256-byte transfer limit. A reader may
split its reads, but the selector is already in the FIFO before any later
maintenance notification. No reader or insufficient room means waiting;
the transfer timeout has no effect and leaves the queue for retry. An
unexpected short success, unknown I/O failure or non-unique writer stops
that worker input path permanently and reports it on the physical console.
Maintenance, resume and overflow cleanup cannot reset this condition or
append a resynchronization prefix. Kernel maintenance remains available;
automatic recovery onto a new worker input generation is not established.

The supervisor sends a versioned Hello containing fresh nonzero child
identity and actual per-stream terminal provenance. The consumer declares
UNUSED or DATA before terminal input use, acquires keys, and explicitly
releases them. UNUSED is irreversible cooperation, not removal of ordinary
stdin read rights. The actual terminal producer fences ordinary delivery
before READY; only a nondestructive empty-FIFO observation admits keys.
Pending input is preserved and gives a typed refusal. Parent supervision,
including selected-child exit, endpoint EOF, cancellation and disconnect,
owns bounded restoration; a destructor alone does not establish restoration.

Wire v1 has a 28-byte little-endian header (version u8, kind u8, payload
length u16, child identity u64, lease generation u64, request correlation
u64), then at most 32 payload bytes. Child identity, acquired lease generation
and request correlation have separate non-reusing counters. Retired leases
cannot be reactivated by late replies. All outstanding framed key bytes,
including writers and pipe bytes, count toward 512 bytes, with 64 bytes of
pipe control headroom. Transition answers are bounded by 60000 ticks;
ordinary human think time is unbounded. This is transient userspace state,
not a live kernel replacement state schema or downgrade guarantee. A
replacement retires/reset its endpoint; it cannot revive fenced handles.

The C kit enters through the same Rust runtime startup parser. Images built
with an older runtime reject unknown roles: native composition must rebuild
and validate all consumed command runtimes against this pair before it
starts delegating endpoints, rather than discovering incompatibility during
an operator command. Host codec checks establish neither native producer
restoration nor a usable SSH/local prompt. Shared golden bytes are
`tests/fixtures/keyboard-startup.bin`; `python3 scripts/test-keyboard-startup.py`
executes this repository's actual encoder and parser, including partial,
duplicate, aliased-index and unknown-role refusals.

The Fuzz diagnostic (mode 2) now requires the explicit `test-init` artifact;
`make fuzz-test` selects it and retains the existing assertions. Both init
profiles call the same `user/src/init_bootstrap.rs` selected-child bootstrap
and orphan drain; production shell and USB step 1 retain that implementation.
See [the Fuzz extraction contract](INIT-TEST-SEPARATION.md#sixth-family-extraction-fuzz).

## Opt-in parent-bound lifetime v1 (slice 1, under validation)

`SPAWN_PARENT_BOUND_V1` (bit 34) starts an eight-record process account whose
root is bound to the spawning parent. Legacy, vector, image, reserved and
staged construction share this admission path. Normal shell and sshd policy
has not changed. Older kernels refuse the new flag with `-22`.

The account includes its root, Created children, ending members and terminal
records awaiting reap. All descendants inherit it without repeating the flag;
a bound caller requesting a new root is refused with `-22`. Admission reserves
the full eight-record envelope against unrelated global process allocation.
The ninth record refuses with `-11` before allocation; reaping restores capacity.
This reserves process records, not frames, handles, pipes or file-server channels.
`SPAWN_NO_SPAWN` may accompany the flag and still narrows spawn authority.

Exit, fault or authorized kill seals the selected bound subtree. Construction
and final publication recheck the retained ancestry. The kernel owns the
retirement continuation and its absolute deadline even if a waiting caller dies.
A member remains nonterminal and non-runnable while ending. Its resources are
drained only after its actual CPU departure, and its final outcome is published
only after all bound descendants have drained and their records retired. The
first end intent fixes the outcome and deadline. An intermediate member ending
does not close unrelated sibling subtrees. Bound descendants are not adopted
by init. Observation v1 state 8 means `terminating`; terminal INFO and wait
completion remain separate from this observation.

These are implementation semantics under validation, not native qualification
results. A retirement deadline expiry is a catastrophic failure, never successful
cleanup. Process fencing does not establish that file-server operations already
accepted have settled. This slice adds no live replacement interface: transfer
with active construction or retirement, and downgrade that loses active binding
or account state, have no supported contract.

The legacy `scripts/test-staged-spawn.py` fixture executes the unchanged
BEGIN/LOAD/COMMIT staging functions through ordinary attachment, with explicit
VM and table substitutions. Its generated scheduler subset excludes the
issuer-only target and lease-publication tail, which has no consumer in that
fixture. `scripts/test-fsd-end-fence.py` covers those paths against the actual
ProcessTable, EscrowTable, HandleTable and physical pipes; cache and CPU effects
remain host substitutions. The legacy scenarios and refusal controls remain
required. Generated subset and source hashes record this coverage boundary.

The host-only `scripts/test-session-bound-model.sh` explores the fixed topology
in `examples/session_bound_model.rs` through 24 transitions, with two CPUs,
a staged child and one descendant slot reused at a second generation. Its
independent reservation projection enumerates the real eight-record account
limit against 32 global records. Mutation controls must exhibit a concrete
counterexample for each protected boundary. This finite model does not cover
all process trees, schedules, hardware departure or file-server effects.
Production-helper tests separately exercise ordering and repeated reclamation.

The runtime's experimental `process::parent_bind_next_child()` applies the
root bit to the next direct filesystem `Command` spawn only, alongside any persistent
`SPAWN_NO_SPAWN` policy. Entry consumes the option before argument or file
validation, including a failed image lookup. Broker-mediated spawning does not
consume or apply this image-path option. Descendants ordinarily pass no
root bit and inherit their existing account in the kernel.

Runtime FSD holder tracking retains the original tagged process handle. An
INFO error leaves the holder occupied; only a positive terminal result or a
successful owned wait for that exact child retires it. Successful wait has
already closed all child process handles in the kernel, so the runtime does
not close a stale wait-copy handle afterward. A timeout or failed outcome
copyout supplies no successful-wait proof and leaves the channel quarantined.
A failed reply drain also refuses the next bind request. These rules do not
settle already accepted server effects. The descendant fence is specific to
a bound tree; unbound children retain their older lifetime behavior.

Same-binding recovery of a lent own channel remains unqualified. Retained
reply bytes can stall the ordinary reader, while quiet-time scanning can
mistake live file payload for framing. The unsafe blanket resync repair was
withdrawn. A narrower refusal or explicit handoff design is required before
claiming automatic lending recovery. No guest evidence is claimed here.

## Accounted FSD bootstrap

The accounted served profile is selected when building init with
`ABSD_FSD_ACCOUNTED=1`; this kernel's own build default is `0`. The platform's
durable-ISO policy (`scripts/served_kernel.py`) selects `1` for every served
image unless `ABSD_FSD_ACCOUNTED=0` is given, and `0` for every other image
(owner GO 2026-11-29: accounted is the default for interactive operator SSH
sessions; the legacy restricted profile stays selectable). It admits only the existing served
FSD startup modes. Before creating pipes, init requires the exact result
`FSD_BOOTSTRAP_V1` (`0x465342310001`) from
`fsd_issuer_mint(0, 0, FSD_BOOTSTRAP_V1)`. An unsupported or different result
refuses the boot before bootstrap allocation.

In this profile `pipe_create(console, class, FSD_BOOTSTRAP_V1)` creates a
classified physical pipe. Only the actual root init with its writable Console
can use it: class 0 is Baseline, class 1 is FsdControl, and no caller can select
an account or retag an existing object. Init constructs the primary CONTROL
and its standby channel, plus the existing optional maintenance and logger
channels, then supplies
`--fsd-leases=v1` to FSD and `--fsd-client=v1` to each fixed client. There is no
preminted application-channel bank. Init's ordinary service/startup/stdio and
local-console pipes use Baseline; its 32-object class quota applies at creation.

`fsd_issuer_mint(console, child, FSD_BOOTSTRAP_V1)` requires the real owned FSD
child, exactly four FsdControl physical pipes (two per channel), complete
classification, at most 16 live baseline/service process records, and no
existing account associations.
It installs the issuer and enables the physical profile in one serialized
kernel turn. Anonymous pipe creation then refuses; the checked init Baseline
constructor remains available for service lifecycle work. CONTROL cannot be
re-created after activation. Root-constructor enrollment is conditional on this
profile. Legacy startup vectors and pipe creation remain the default.

The profile is boot-local. These APIs do not transfer an active service or
construction across replacement; pending work must be drained or replacement
refused. `make fsd-bootstrap-host-test ABSD_PLATFORM_SOURCE=<paired tree>` runs
the actual init allocation/argv producers against the paired platform decoders.
Host classification, parser and admission tests and linked init ELFs are not
native qualification or a default-profile promotion.

## Negotiated owned-child end intent

`kill(0, 2, 0)` returns exactly `0x4b494c4c0001` when end-intent v1 is implemented. Older kernels reject handle zero; callers must require the exact positive result before using the mode. `kill(child, 1, 0)` checks the existing KILL right and direct parent relationship, refuses an unbound child, then latches the existing kernel-owned bound termination continuation and returns. A terminal bound child succeeds; an unbound terminal child refuses. Unknown modes or nonzero reserved words refuse. Mode zero retains synchronous kill behavior.

Intent success acknowledges the request only. It does not promise CPU departure, terminal outcome, released resources or filesystem settlement. Request every child before reaping any child. Repeated intents retain the first deadline/outcome; caller death does not remove the continuation. Callers must not fall back to synchronous kill after refusal.

## Reserved construction before ordinary transfers

The experimental construction path is queried with `spawn_construct(0, 0, 0)` (syscall 52), requiring exactly `0x535047330001`. `spawn_construct(request, flags, label)` and `spawn_begin` take an optional display label in their third argument; see "Display labels" below. This advertises construction/attachment only, not complete FSD escrow availability. A caller must separately negotiate the complete mechanism before using it. Constructed FSD targets publish through COMMIT_R after pair redemption; constructed NoFs targets use ordinary COMMIT.

A process associated with an account cannot use legacy spawn, spawn-copy,
image-spawn or BEGIN. The enrolled root constructor has the same restriction
when the physical accounted profile is active; enrollment in the historical
inactive profile preserves its legacy contract. A legacy stage loaded before
association or profile activation cannot publish afterward: COMMIT rechecks
the current caller policy and drops the refused unpublished child. Constructed
NoFs completion remains available. These guards precede legacy allocation and
copying; they add no new authority. Actual constructor/root/descendant checks
and the profile bootstrap remain distinct from host verification.

A non-query construct ordinarily keeps its four-word little-endian record `[prefix_address, prefix_bytes, image_bytes, ordinary_count]`, spawn flags, and an optional display label. With `SPAWN_CONSTRUCT_EXECUTE_MEMORY` (bit 44) it takes a fifth word, `rights`, making the record 40 bytes; `rights` is zero or exactly `RIGHT_EXECUTE_MEMORY` (bit 9). The caller must hold that process grant to request it, and the choice is validated before the Created target or its account is charged. It reserves/maps the actual Created target and its account record, reserves two unusable receiver-table positions, and allocates the final `ordinary_count + 2` startup vector. Ordinary count includes one final console and must be 1 through 62. No ordinary transfer handles are needed yet. A busy new construct refuses without clearing the existing stage.

After the caller constructs its pipes, `spawn_attach(token, request, 0)` (syscall 53) takes two little-endian words `[copies_address, count]`. Count must equal the declared ordinary count; one console must be last. It attaches exactly once, leaving two unusable zero positions immediately before the final console. Only after successful table insertion and startup-vector write are the ordinary object references retained. Refusal removes only this batch, restores the original console and preserves the receiver reservation, without rewinding issue tags. Invalid/stale/foreign attach requests never discard the live Slot; the caller retains the obligation to abort its exact target after a construction failure. Process-rights records are refused here: accounted construction's grant is fixed by CONSTRUCT's rights word and cannot be introduced after resources exist.

For `spawn_many_copy`, `spawn_image`, and legacy `SPAWN_BEGIN`, a record `[0, RIGHT_EXECUTE_MEMORY, SPAWN_HANDLE_COPY_PROCESS_RIGHTS]` requests the same grant without producing a handle. It may appear once, anywhere in the copy vector, and is removed before the child startup vector is built. Ordinary handle records retain their existing order and checks. Boot init holds the grant; each child needs an explicit request from a holder, and no child acquires it later. Ordinary spawner-declared RX image pages need no grant.

The runtime can distinguish a missing spawn right from another `-1` refusal
in accounted construction or attachment using `spawn_attach(0, request, 0)`
with a readable `[0, 0]` request. ATTACH checks the right before reading the
request and rejects a zero count before reading copies or looking up a token.
The query returns `ERROR_RIGHTS` (`-1`) without the right and `ERROR_INVALID`
(`-22`) with it, preserving any live stage in either case.

For an enrolled root constructor, construct requires `SPAWN_PARENT_BOUND_V1` and exactly one origin flag, `SPAWN_FSD_ROOT_LOCAL` (bit 35) or `SPAWN_FSD_ROOT_REMOTE` (bit 36). Descendants inherit the actual full account generation and cannot select a new origin. Readonly admission precedes mapping; the real Created record is associated before ordinary resources. An accounted stage refuses ordinary copies of FSD/CONTROL pipes, unclassified pipes and another account generation's pipes. This does not activate the served physical profile by itself.

The installed issuer may call `fsd_target(issuer, request, 0)` (syscall 57), where request is three LE words `[constructor_pid, staging_token, output_address]`. Success returns exactly `FSD_TARGET_V1` (`0x465344540001`) and writes six LE words `[constructor_pid, hidden_child_pid, staging_token, account_slot, account_issue, account_root_pid]`. Partial LOAD returns `ERROR_AGAIN`. Invalid authority, stale or foreign tokens, inactive targets and output faults refuse without taking or replacing the stage. The metadata grants no authority, reserves no lease and does not permit publication. Kernel and runtime share `tests/fixtures/fsd-target-v1.hex` as a conformance vector.

LOAD refuses an unattached constructed target. Ordinary COMMIT refuses a constructed target whose FSD pair has not been redeemed; a child cannot run with the zero positions. Complete escrow redemption, per-class pipe charging, issuer/source gates, runtime lazy construction and native acceptance remain separate implementation obligations. No native success is claimed by these primitives.

`fsd_account_mode(0, 0, 0)` (syscall 58) reports only the current process's kernel-owned association: zero for no association, exactly `FSD_ACCOUNT_V1` (`0x465344410001`) for a live full account generation, and an error for stale/closing or inconsistent state. It allocates nothing and advertises neither a lease nor complete escrow availability. The runtime uses this distinction to select strict pipeline cleanup; a closing association must not select the legacy path.

`fsd_account_mode(address, FSD_ACCOUNT_USAGE_V1, 0)` (`FSD_ACCOUNT_USAGE_V1` = `0x465341550001`) applies the same association checks and, for a live member, writes `FSD_ACCOUNT_USAGE_BYTES` (80) at `address` and returns `FSD_ACCOUNT_V1`. The record is ten LE words: live process records bound to the caller's account (root included) and the root's record limit (`PARENT_BOUND_V1_LIMIT`, 8); unretired lease rows of the account and `LEASES_PER_ACCOUNT` (8); then live charged pipes and the per-account quota of the Ordinary (24), Fsd (16) and Startup (1) classes. Without an association it returns zero and writes nothing; a closing or stale association returns the plain call's error; an unwritable address returns `ERROR_FAULT`. It accepts no PID, account or class, so a caller sees only its own account; the counts are instantaneous and reserve, grant or extend nothing. The runtime reads it once after an accounted construction refuses `ERROR_AGAIN` (the record and lease ceilings share that code) or a construction pipe refuses `ERROR_NO_MEMORY`, to name the ceiling the refusal hit.

For an associated shell, pipeline construction stops at the first failed start. A post-publication startup failure stays in the runtime's one failed-start obligation with its original process handle. Cleanup closes builder ends, submits every remaining owned bound-child intent, and only then observes/reaps children. The ABSD `std::os::absd::process::ChildExt` methods `request_end` and `try_reap` avoid the stream pump/EOF drain of ordinary `Child::wait` and `try_wait`; captured stream objects retain their existing ownership. Strict foreground errors defer termination to this same batch owner. Unsupported/refused intents have no synchronous fallback. A single 5,000 guest-tick observation budget ends with visible unresolved state rather than declaring a pending child reaped; this is not a physical scheduling bound. Failed reaps retain custody, and these runtime construction states must be drained or explicitly transferred before replacement.


Shared service loops can negotiate atomic pipe polling with `transfer(0, 0, TRANSFER_POLL_QUERY=4)`, requiring exactly `TRANSFER_POLL_V1` (`0x504f4c4c0001`). Pipe-only directions `TRANSFER_READ_POLL=2` and `TRANSFER_WRITE_POLL=3` use the existing three-word record `[address, length, 0]`; a nonzero timeout refuses. Empty/full returns `ERROR_AGAIN` without recording a wait, while EOF/EPIPE and handle rights retain their meanings. Directions 0 and 1 keep their existing timed behavior. FSD's ready-only wrapper caps each attempt at 256 bytes, and a reply turn shares the existing 64-transfer/time work bound with request work. These are local transfer/turn bounds, not a bound on filesystem backend work or CPU scheduling.

The new state is kernel-private, boot-local and bound to the exact constructor staging token, target PID and receiver reservation issue. It is not a serialized replacement state schema. Replacement must refuse or drain active construction until explicit versioned transfer/reconstruction rules exist; retained old handles or tokens never imply revived authority.

Construction-scoped pipe allocation uses syscall 59 `(staging_token, class, 0)`.
Classes 0–4 mean Ordinary, Startup, Foreground, Session and Network. The kernel
derives the full account from the caller-owned, unattached Created stage and
revalidates its process stamp and live account before allocating. It accepts no
caller-supplied account or service authority. Allocation may precede LOAD, but
refuses after attachment. A handle-capacity refusal creates no pipe; an insert
failure releases the exact new physical reference. Physical quota remains charged
until the last reference, including zero-right references, disappears. This entry
does not activate the served profile or supply FSD/control allocation authority.

Explicit NoFs construction sets Construct-only `SPAWN_NO_FSD` (bit 37). It
retains the same Created-process admission and full account association, reserves
zero FSD receiver entries, and accepts 1–64 ordinary copies. Ordinary attachment
places the final Console at the last vector position, without two empty FSD
positions. Publication still requires completed LOAD and successful attachment;
it requires no escrow redemption. Issuer target query 57 refuses these stages.
The legacy spawn flag decoder continues to refuse this flag. NoFs has no R,
FSD channel or lease, and cannot fall back to allocating ordinary pipes before
Created admission in the accounted runtime path (runtime conversion in progress).

Attachment accepts the absence of a default Console (argument 0 equals zero):
the final ordinary pipe-console transfer supplies only its existing write
rights. It never mints Console authority. A real default Console is restored on
write or capacity refusal; newly issued tags are still burned on rollback.

Created rollback fences the exact process's escrow authority before releasing
handles or frames, then attempts conservative account retirement after unclaim.
An inherited child's rollback does not close its parent's account. Outstanding
physical references and unsettled lease effects still prevent account retirement.

The escrow state core separates charged PREPARING from READY. Preparation
records the original target, request identity and deadline before persistent
binding work or transport allocation. Authenticated finish moves the exact pair
once and establishes READY; commit refuses PREPARING. Cancel, expiry and source,
account or issuer fencing defeat a late finish. Endpoint metadata is optional
before finish and never proves closure. Retirement requires a physical observation
for the full account and reservation issue plus applicable effect settlement.
FSD physical pipes carry that reservation tag from allocation until their last
reference, including zero-right copies. Two physical pipes belong to each lease;
class/account quota counts aggregate across lease tags. These state and table
primitives do not activate the served profile; syscall/producer integration is
still required before the live slice can claim them.

Installing the typed FSD issuer object limits that process's existing handle
table to 112 entries. The limit is sticky until the process table is retired,
including after issuer closure; ordinary insertion, duplicate and batch paths
share it. Grant refusal cannot hide existing entries or receiver reservations,
and leaves the old table policy unchanged. Other processes retain 128 entries.
This uses no separate handle pool or per-reservation handle.

Issuer transport allocation is syscall 61 `(issuer_handle, R_row, R_issue)`.
It requires the exact live PREPARING row, original full account and reservation
issue, and retained fully loaded/attached Created stage. The kernel supplies
class Fsd and the account; no class, account or child PID is accepted in bytes.
The result is one combined local read/write pipe handle. The issuer splits it
and closes the combined copy before pair finish; two physical objects per R
remain the limit. Invalid/stale rows, expired reservations, full handle tables
and late allocation after abort refuse without a new object.
The reference vector is 16 little-endian bytes `[row:u64, issue:u64]`; parsing
checks syntax only and never supplies issuer or constructor authority.


Charged preparation is syscall 60 `(issuer_handle, request_address, 0)`. The
request is eight little-endian u64 words `[constructor, token, source_kind,
source_row, source_issue, serial, digest_address, output_address]`; the digest
is exactly 32 bytes. Root source kind 0 requires both reference words zero:
the kernel derives LOCAL/REMOTE from the actual Created account. Lease kind 1
requires a nonzero full parent reservation and the core validates its committed
source/account relationship. Caller-provided PID and identifiers grant nothing.

The kernel validates the output's writable range before accepting preparation.
A first acceptance requires the actual fully loaded/attached retained stage.
It charges the existing row and latches the deadline before any FSD effect or
transport. Exact retries recover recorded state before looking up the Slot,
including after abort, account retirement or publication. Changed source,
serial or digest refuses. Recovery never allocates or extends the deadline;
a missing row still requires a real loaded Slot, whose retained first reference
prevents a new request after row reuse.

Success returns `FSD_PREPARED_V1` (0x465344500001) and writes four LE u64 words
`[R_row, R_issue, original_deadline, phase | fresh << 63]`. Phase values 0..4
mean PREPARING, READY, COMMITTED, CANCELLED and RETIRED. Fresh distinguishes this
acceptance from recovery; it does not establish that work or effects completed.
Keep the FSD-local in-progress record before this call; a lost response must be
recovered without repeating unknown effects. Cancellation details belong to the
later scoped status API. `tests/fixtures/fsd-prepared-v1.hex` is the shared
kernel/runtime response vector. These adapters do not activate the profile:
status/cancel/retirement and the actual producers remain incomplete.

Pair finish is syscall 62 `(issuer_handle, request_address, 0)`. Its eight
LE u64 words are `[R_row, R_issue, constructor, token, request_server_read,
request_child_write, reply_child_read, reply_server_write]`. The kernel uses
the exact four handle words as the finish identity; it accepts no caller digest.
Success returns `FSD_FINISHED_V1` (0x465344460001). The shared request vector
is `tests/fixtures/fsd-finish-v1.hex`; syntactically valid bytes are not authority.

A first finish requires the actual retained full-LOAD target and two distinct,
empty, Fsd-class physical transports tagged with this full account and R issue.
Each must have exactly one reader, one writer and two references in total;
zero-right keepers outside the issuer also refuse. Exact server/child rights
and the issuer's local copies are validated before either child handle moves.
The kernel moves only the two child ends into escrow, without retaining or
releasing references. Refusal preserves the handles. Accepted exact retries
resolve the recorded outcome before consulting handles already moved; changed
handles or target fields refuse. Cancellation defeats a late finish. This does
not publish a child; the constructor uses COMMIT_R below. Actual producers
and profile activation are still unfinished.


Constructor publication with escrow is syscall 63 `(own_staging_token, R_row,
R_issue)`. The kernel scopes the row to the calling constructor and exact token,
and copies only metadata from its retained fully loaded stage. Such a snapshot
owns no resources and grants no authority. A first commit still requires the
original issuer/source/account and READY pair, the exact live server-end handle
tags in the issuer, and the unchanged two-reference fresh physical transports.
A closed server end or stray reference refuses before publication.

The constructor must still have spawn authority and open ancestry. The kernel
prevalidates the two FSD startup positions, which always lie at stack top minus
24 and 16 bytes in one mapped page. It installs the parent's process handle,
then atomically installs the child's two reserved entries and writes their
vector values. Write refusal restores those receiver reservations, burns issued
tags, removes only the new parent handle and returns both endpoint guards to
READY. The Slot remains owned by the constructor. All fallible steps precede
the endpoint ownership handoff and scheduler activation. This finite BKL turn
admits no scheduling gap and holds no ProcessTable borrow across an endpoint
destructor. No-spawn authority is applied before activation.

Success returns the constructor's process handle. The row remembers that commit
occurred even after retirement, separately from a cancelled READY row. An exact
retry returns the already-owned handle, or zero if the original local handle
was closed; it never inserts a replacement. Runtime `commit_constructor` exposes
that as `Some(handle)` or `None`, with `None` meaning a recorded committed
outcome. It must not cause a legacy spawn or new attempt. Once a retired row is
reused, its old issue is stale and grants nothing. Host stack/CPU substitutes
and tests of this transaction are not native CPU departure or mapping evidence.
Scoped status/cancel/retirement, producer conversion, profile bootstrap and
native qualification remain incomplete.

### Scoped issuer observation and retirement (implementation increment)

`fsd_status(issuer, row, output)` (64) authenticates the current issuer and
observes one of the 48 rows. It returns zero for an empty row, or
`0x465344530001` and writes 256 bytes. Invalid output refuses before expiry;
only the selected pending row is expired. The 32 little-endian words are:
reservation[2], target[6], issuer[2], source[4], serial, original deadline,
phase, cancellation reason, ever-committed, fenced, physical object count,
process-settled, process state, flags, preparation digest[4], finish digest[4].
The shared vector is `tests/fixtures/fsd-status-v1.hex`. Flags bit 0 reports
original server handles present and bit 1 reports finish metadata present.
Phases are Preparing 0, Ready 1, Committed 2, Cancelled 3, Retired 4;
process states are absent/other incarnation 0, Created 1, live 2,
Terminating 3, terminal 4. Cancellation reasons are none 0, requested 1,
expired 2, target abort 3, constructor gone 4, source fence 5, account closed
6, issuer closed 7. Root source words identify its constructor generation
and origin; lease source words identify its parent reservation generation.
All returned bytes are metadata, never authority.

`fsd_cancel(issuer, row, issue)` (65) returns `0x465344580001` for a
never-committed cancellation or `0x465344580101` when publication already won,
including its retired receipt. `fsd_fence(issuer, row, issue)` (66) accepts a
committed or retired source lease and returns `0x465344450001`. It fences
that source and cancels directly derived pending reservations; it does not
claim recursive revocation of committed descendants.

`fsd_retire(issuer, request, 0)` (67) reads three little-endian words:
row, issue, effects-settled (exactly 0 or 1). Success is `0x465344520101`.
It requires exact issuer/reservation generations and actual physical closure.
A committed source must first be fenced. Root effects remain charged until
the existing FSD owner establishes completion, quiescence or recovery;
process exit and zero endpoints alone do not establish that fact. A cancelled,
never-redeemed child reserve can retire without an effect assertion. Process
record settlement remains independent and never gates transport retirement.
The process observation matches the kernel-owned construction token as well
as account identity, so a reused unpublished PID cannot substitute for the
original target. These adapters do not yet claim converted producers or a
usable C construction surface.

NoFs final publication revalidates the retained kernel target token and account,
current issuer/account liveness, and the enrolled root constructor for a root
account. The ordinary completion path has no lease commit to perform those
checks for it. Issuer, account or root-constructor closure after full LOAD
therefore refuses publication. This is a finite local admission check, not an
FSD acknowledgement or a process/transport retirement dependency.

## Display labels

`spawn_construct` and `spawn_begin` take, in their third argument, zero or a
pointer to a 40-byte label record: a little-endian length, then 32 bytes. The
length is 1..=32, the bytes are from `[A-Za-z0-9._+-]`, and the bytes after the
length are zero; anything else is refused with `-22` before any staging, and an
unreadable pointer with `-14`. Attach, load, commit and abort keep a nonzero
third argument refused. The kernel stores the label zero-padded with the
Created child and clears it with the slot. The runtime sends the executable's
basename when it is already a valid label, and no label otherwise.

A label is what the parent declares for the operator to read, like argv[0]:
the kernel bounds its bytes but does not verify it, so it is not the
executable's identity. Nothing keys policy on it, and an observer shows it
beside, never instead of, the kernel-observed image index. Kernel-verified
executable identity (for example an image digest computed during staged load)
is a separate, unbuilt item.

Owner bounds (2026-11-16), binding on every consumer:

- Observation only: it appears in the process record (OPERATOR-OBSERVATIONS.md)
  for Diagnostics readers, across sessions, within that capability's existing
  scope. No new observation right, query or authority comes with it.
- Declared, not verified: untrusted parent-supplied metadata. It is never the
  executable's identity, never a policy or authorization input, and never
  evidence of which binary ran.
- Bounded: a basename of at most 32 bytes from `[A-Za-z0-9._+-]`, never a path,
  arguments, control characters or more than one line. Invalid records are
  refused; the runtime sends no label rather than rewriting a name.
- No serial disclosure: no spawn or other console record carries it.
- A verified executable identity (an image digest, say) is separate, later work;
  this label is not designed or documented as its substitute.

`observation_tests.rs` checks mechanically that only the ABI, the process slot,
staging, the spawn handlers and the observation record name the label, and that
none of their serial output does.

`spawn_construct(0, 0, 0x4c41424c)` returns `0x4c41424c0001` on a kernel that
accepts labels. An older kernel refuses any nonzero third argument with `-22`,
so a runtime probes once and sends no label there. The existing
`spawn_construct(0, 0, 0)` probe and its value are unchanged.

## Crash records

`SPAWN_CRASH_RECORD` (bit 38) asks the kernel to keep a child's
general-purpose registers if it faults (#231). It is opt-in per spawn and
off by default, accepted by `spawn` (5), `spawn_begin` (48) and
`spawn_construct` (52); `spawn_image` (31), `spawn_many_copy` (22), the
reserved-frame spawns and every older kernel refuse it with `-22`. `spawn_construct(0, 0, 0x43525348)` returns
`0x435253480001` on a kernel that accepts it, so a runtime probes once and
never sends the bit to a kernel that would refuse it.

`SPAWN_CRASH_RECORD_INHERIT` (bit 39) is how a launcher such as make passes
capture on. The child gets the crash-record flag only if the caller's own flag
is still set when the child is published. The kernel reads that live flag in
the same locked turn that publishes the child, and adoption by init clears a
process's flag under the same lock. So capture never passes beyond a lost
original parent, and never starts at a caller that lacks it. For the staged
calls the request is resolved again at commit, not at begin. The calls that
accept or refuse it are the same as for `SPAWN_CRASH_RECORD`, and setting both
bits is refused with `-22`. `spawn_construct(0, 0, 0x43525349)` returns
`0x435253490001` on a kernel that takes it. A runtime's INHERIT on an older
kernel spawns without either bit: nothing was requested at that level, so it
is not a refusal. No environment variable or option can turn capture on for
unrelated descendants.

- Capture: the exception stub spills the user's registers before it touches
  them (x86 `boot.S` and `ap_user.S`, including a refused stack-growth fault;
  AArch64 copies the trap frame before leaving its stack). The fault path
  keeps them only for an opted-in child and zeroes the per-CPU copy.
- Delivery: only `wait_crash_record` (0x7fab) returns them, only for a
  `Faulted` outcome, and only to the original parent. Adoption by init, a stop
  that overtakes the fault, a bound end that is not the fault, and slot
  reuse all clear them.
- Coverage: the kernel counts faults with capture off and on (counts only,
  never register data); the suite prints them beside its fault counter as
  `CRASH CAPTURE off=N on=N`. This is how B is measured against falling back
  to always-on capture.
- Bounds: the registers live in the existing terminal process slot and are
  released with it; there is no corpse retention, memory snapshot, debugger
  interface, floating-point or vector state, serial output or observation.

Limitation: this protects nothing from the parent that sets the flag. A
deliberately intrusive spawner controls its children's spawn flags, and child
confidentiality against its spawner would need a different authority
boundary. This is narrow crash diagnostics, not the general debug right.

