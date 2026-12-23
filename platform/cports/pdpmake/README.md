# pdpmake accounted consumer adapter

Since 2026-11-16 this port is installed as `/bin/make`: `userland/Makefile`
builds it from these files with the C kit (two reproducible rounds, ELF gate and
demand check in `scripts/check-userland.py`), `userland/PORTS.tsv` pins the
digests, and `scripts/operator_image.py` PORTS lists it. Its Linux REFERENCE is
the restricted host build below; host cases `make-*` in `userland/cases.tsv` pin
its planning and refusals. It has no native execution acceptance yet. Owner
approval 2026-11-16 covers exactly `LicenseRef-pdpmake-public-domain-dedication`
for the frozen standalone source and selected bill (`userland/PIN` row
`pdpmake snapshot.02f03e29`, upstream commit 02f03e29), with the exact notice in
pdpmake(7) and the entire upstream testsuite excluded. It does not authorize
publication.

`UPSTREAM.json` pins the standalone archive and selected original files. Only
nine C sources, make.h and the root LICENSE were selected. The entire upstream
GPL-bearing testsuite is excluded. Our fixtures are first-party. The files in
upstream are adapted; original hashes identify the unmodified snapshot, not the
adapted file bytes. The original dedication is retained unchanged.

Run these commands on a build host from the platform checkout root, using a
fresh output directory for every check occurrence:

```
make -f cports/pdpmake/Makefile OUT=/absolute/bulk/pdpmake-occurrence host check
make -f cports/pdpmake/Makefile OUT=/absolute/bulk/pdpmake-occurrence \
  ABSD_CC=/absolute/source-bound-kit/bin/absd-cc \
  POSIX_ARCHIVE=/absolute/matching/libabsd-posix.a target
```

The host tool supports serial dependency planning, explicit prerequisites,
macros and ordinary dry-run output. Successful stat with seconds zero means an
existing file with unknown time. Missing or unknown targets, unknown inputs,
and equal observed seconds conservatively rebuild. Only strictly older known
inputs justify a timestamp no-op. Metadata errors are fatal. A planned child
forces its parent even though a dry run cannot update the child's timestamp.
Declared phony prerequisites invalidate their parent regardless of an existing
file with the same name. Ordinary prerequisites without recipes remain governed
by their actual metadata. The no-op fixture uses prepared files; it does not claim a real compilation
followed by a second make invocation.

`-j`, `-t`, archive members and unescaped wildcard patterns are refused.
Ordinary escaped names are preserved. Plain `-n` prints ordinary planned commands.
The host planning binary deliberately retains not-started ENOSYS behavior;
`-i`, `-k`, forced `+` and recursive commands cannot turn that refusal into
success. `make check` also builds a separate canonical-ABI mock executable and
real make policy fixtures; these exercise consumer calls and outcomes without
claiming native scheduling or actual guest shell execution.

The target adapter shapes the shell's argv and runs it through the shared
spawn unit, cports/spawn/absd_spawn.c, which holds custody of the one child.
The unit requires the existing accounted mode (including the kernel's
bound-account association; without it make says `cannot run recipes on this
kernel: process accounting is not enabled (accounted FSD profile required);
run the command directly from the session shell`),
then uses the canonical construction, image-spawn, failed-start and outcome
APIs. It inherits current logical cwd, copies complete current exported
`environ` (within the runtime's bounds: 32 entries of at most 1 KiB, each with
a key, and an 8 KiB startup record; past them a recipe or evaluation is "not
started: Arg list too long" before any runtime call, never a poisoned run),
and inherits stdin/stderr. Each child asks for crash-record INHERIT (#231):
it gets crash capture iff make itself has it, as the kernel decides when the
child is published. On a kernel without INHERIT that is refused, never
ignored: the recipe or evaluation is "not started: crash-record inheritance
not supported by this kernel". The shell's `argv[0]` is the SHELL path itself:
the runtime names the child, and the startup record carries only `-e`, `-c`,
the command and `pdpmake`. Errors are reported as the unit's translated errno
with the runtime's raw code beside it (`error 133/-116`) and the reason text;
the read timeout is compared with the kernel's own -110
(`ABSD_RUNTIME_TIMEOUT`), never a libc `ETIMEDOUT`. A recipe inherits stdout;
evaluation captures stdout. SHELL is expanded as one absolute executable path,
default `/bin/absd-sh`; it is never split into a host command line. Recipes use
separate `-e`, `-c`, command and command-name arguments; ordinary ignored errors
omit `-e`. The current shell supports both modes. Ordinary nonzero exit obeys
`-i`, `.IGNORE`, line `-` and `-k`; direct recipe-shell killed, faulted and
infrastructure outcomes remain fatal even with these options. This typed result
scopes only the immediate shell. The shell converts a compiler descendant
fault/other outcome into numeric status128; make sees ordinary shell exit128,
which `-i` may ignore. An ignored shell can also continue to a later successful
command. The adapter does not recover or claim typed descendant outcomes. No C signal handlers or foreground
endpoints are invented.

Evaluation drains stdout while polling the actual outcome. It accepts at most
64 KiB raw bytes, refuses embedded NUL and excess output, and requires both EOF
and actual child reap. It preserves frozen upstream evaluation semantics:
ordinary nonzero exit still supplies output; POSIX mode strips leading
whitespace, exactly one final newline is removed and other newlines become
spaces. Empty output is a valid owned empty string. Direct evaluation-shell fault/killed/startup/read failures cannot become a
successful empty expansion. Descendant failures retain the shell numeric-status
behavior described above. Reads use a one-tick bound;
a timeout is pending. After child reap, missing EOF has a fixed 1000-tick bound.
There is no arbitrary recipe runtime limit.

On a construction/start/capture/wait failure, the adapter records the original
error, submits the exact owned end intent before cleanup reap and observes for
at most 1000 ticks without extending that bound. Successful exact reap alone
clears child custody. A refused intent, reap or stream close remains visible as
cleanup uncertainty; every later request is refused and make exits nonzero.
The mode-1 kernel SYS_EXIT continuation terminates its bound subtree before
parent terminal publication. This is a fail-stop transfer to existing kernel
custody, not an adapter claim that resources returned or FSD effects settled.
Published failed-start tokens follow the same intent-before-reap rule, retaining
the original startup error even if cleanup observes exit zero.

Native acceptance still requires the real make → recipe shell → compiler chain,
actual guest-native compiler identity, useful output, loaded resource peak and
real parent-owned interruption. The host `absd-cc` driver cross-compiles and is
not a guest compiler. A missed or uncertain cleanup stays unresolved; the native
plan binds its own case deadlines, observations and source/image identities.

A real shared glob/globfree belongs to the POSIX adapter when separately
admitted for an actual consumer. This port does not add a successful stub.
The native multi-file build is the immediate consumer; parallel scheduling,
job services and generic process frameworks are outside this preparation.
