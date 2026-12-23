# Base userland: sbase and bounded Toybox ports on the C kit

The [C ports collection](../docs/PORTS-COLLECTION.md) provides private build,
stage and verify commands for sponge, zlib minigzip, Lua, Neatvi, One True
Awk and twelve further standalone sbase utilities.

The native developer tranche (2026-11-16, lane dev-userland-20261116) builds
pinned sbase 0.1 `comm`, `cksum`, `expr`, `split` and `strings` for the
tools a developer reaches for around native make and cc. Only `expr` and
`split` are patched (below, "Patches"). They are built, gated and host-cased
here; installation under /bin (`PORTS.tsv`, the operator image's PORTS) is
a separate change, and guest behaviour is unverified until it runs.
`expand` and `unexpand` (2026-11-17) follow the same route for tab
normalisation of sources and Makefiles; `unexpand` carries one patch.
`join` (2026-11-17) pairs sorted listings on a key, such as two build
manifests of path and digest; it carries one patch.
`xargs` and `env` (2026-11-17) run commands: each carries one patch that
replaces fork and exec with the shared spawn unit (`cports/spawn`, the unit
`make` uses), its PATH search and its per-spawn bound check. One child at a
time, with the caller's environ, cwd and stdio; after any spawn or runtime
error nothing more is spawned (the unit's stop rule). The child's `argv[0]`
is the path the search found (the runtime names the child; only the
arguments after it travel in the startup record). An `xargs` batch holds at
most 32 arguments after `argv[0]`, within an 8 KiB startup record (the
runtime's bounds, `absd_spawn_fits`), so `find ... | xargs grep` runs one
`grep` per 32 names; an environment past the bounds (33 entries, or one over
1 KiB) is refused before anything runs. The Linux REFERENCE links the unit's `posix_spawn`
variant, so the host cases run real host children.

The third #53 slice packages pinned unmodified sbase rmdir and paste.
They use existing filesystem and stream adapters;
no kernel ABI or authority change is required. Host cases and manual pages
cover ordinary use and errors. Guest behavior remains unverified until the
candidate has its own SSH evidence. true and false already exist as shell
builtins and are not duplicated.

The second #53 slice adds the unmodified pinned sbase `tee.c` and `sleep.c`
to the same pipeline. `tee` captures a stream to files while retaining
stdout, including append and partial-output errors. Its `-i` option is
explicitly refused by the existing signal adapter before opening files;
that native outcome is declared in `divergences.tsv`. `sleep` accepts one
unsigned whole-second duration and uses the existing C-kit kernel delay.
Fractional durations and suffixes are not supported. Their source manuals,
host golden cases and actual SSH checks define this bounded profile.

The maintained operator-task inventory is [TOOLBOX.md](TOOLBOX.md) (#53).
The November 5 toolbox addition builds the unmodified pinned sbase 0.1
`tr.c` and `dirname.c` through this same pipeline, with installed names
`tr` and `dirname`. They need no adapter, runtime, kernel or shell change.
Their manuals describe input/output, error status and supported forms;
`cases.tsv` covers translation, deletion, squeezing, complement, UTF-8,
character classes, empty input, invalid arguments, and path-string cases.
The original port tables below describe earlier work; canonical current
membership and exact installed bytes are in `PORTS.tsv`. New ports remain
guest-unverified until the #53 SSH evidence is recorded; adding a name to
the catalog or passing the host checks does not establish guest behavior.

The pinned, unmodified sbase 0.1 `sort` captures global ordering flags when
each `-k` is parsed. Put `-n` before the key (`sort -n -t , -k 2,2 FILE`),
or specify numeric ordering in the key (`sort -t , -k 2,2n FILE`). A later
`-n` does not update an earlier key and can yield lexical ordering with
status 0. This upstream behavior was reproduced in a fresh unmodified
Linux build and the ABSD operator trial; `man/sort.1` documents it and
`cases.tsv` retains both numeric forms and the named upstream limitation.
No ABSD adapter change or port rebuild is implied by this documentation.

Familiar text and file tools for ABSD, built from
[sbase](https://core.suckless.org/sbase/) (MIT) through the C application kit
(`c/`, `docs/C-INTERFACE.md`) and the POSIX adapter (`c/posix/`). This is a
set of bounded ports, not a promise of a Unix environment: a tool that needs
something ABSD does not provide is patched to refuse that feature explicitly,
or is not ported. No kernel, kit or adapter semantics were added for these
tools (owner direction, `DIRECTIVE-base-userland-20261012`).

Status: **host-built and host-checked only.** The ABSD ELFs pass the kit's
gate and resolve every name, and `scripts/build-ports.sh` installs them
for `/bin` (below, "Installed"), but none has run on ABSD yet. What they
do on ABSD is unverified until the guest qualification (T5).

The following original T2/T3 tables describe sbase. The Toybox pipeline
addition and its separate qualification limits are recorded at the end.


The stock Awk entry uses the [collection recipe](../cports/awk/README.md)
with the ordinary C kit and Berkeley Yacc 2.0 20221106 on PATH.
The image carries `awk(1)` and the upstream notice at
`/share/ports/awk.LICENSE`.

Each successful `build-userland.sh` run writes `BUILT-FROM.json` in its output
and a `.built-from.json` receipt beside each ABSD ELF. Schema version 1 records
the platform commit and dirty state, kit commit and dirty state, kit `libabs.a`
SHA256, and the individual ELF SHA256. The builder captures the kit before
linking and compares it again after both clean rounds and the host gates.
`install-userland-ports.sh` verifies each receipt against the current platform,
kit and ELF before writing installed files. `build-ports.sh` checks existing C
outputs before its Rust builds. Rebuild older outputs without these receipts.
The diagnostic `--print` option proposes digest rows without installing them.

A checkout with unreadable or broken `.git` metadata refuses; only an exported
source directory without its own `.git` uses `commit none`. That snapshot
convention has no Git revision identity. Git source overrides must be unset.
Known checkouts require clean kit and source records. `ABSD_ALLOW_MODIFIED=1`
permits development builds and prints `DIRTY development_opt_in=1`; it never
waives commit, archive or ELF identity mismatches. These local receipts compare
state at acquisition points. Shared build directories still require serialized
writers; the receipts do not lock a kit or establish arbitrary source histories.
The current schema is version 2: it also records the POSIX adapter archive and
the installed C-port digests. Archive hashes describe observed build context;
they do not prove which archive bytes a linker consumed. No stronger archive
consumption claim or linker snapshot is introduced here.

## Ported (T2, T3)

| tool | sbase source | patches | ABSD ELF bytes |
|---|---|---|---:|
| `printf` | `printf.c` | none | 202,448 |
| `test` | `test.c` | `test-access-mtime.patch`, `test-stdout-gate.patch` | 225,536 |
| `grep` | `grep.c` | none | 255,984 |
| `sort` | `sort.c` | none | 243,832 |
| `sed` | `sed.c` | none | 283,400 |
| `od` | `od.c` | none | 220,816 |
| `cmp` | `cmp.c` | none | 216,312 |
| `ed` | `ed.c` | `ed-absd.patch` | 288,192 |
| `find` | `find.c` | `find-absd.patch` | 252,256 |

Each tool links `libutil.a` and `libutf.a` built from the same sbase tree.
The table's sizes are the gated ELFs; the installed files are stripped
(`PORTS.tsv`).

## Installed (T4)

`PORTS.tsv` is the manifest: one row per utility with its `/bin` name, the
`PIN` row it comes from, its upstream source, the build output, the digest of
the gated ELF, and the digest and size of the installed file (the gated
ELF stripped with `llvm-strip-18`, as the Rust ports are; the program
headers are checked unchanged and the gate is run again).
`scripts/install-userland-ports.sh`, run by `scripts/build-ports.sh` after
the Rust ports, builds the ports with `build-userland.sh` if they are not
built, refuses any build output or installed file whose digest is not the
recorded one, and copies each into `ports/NAME`. A digest changes only
with the kit, the adapter, a patch or the pin; record the new rows
(`install-userland-ports.sh --print`) with that change, once reviewed.
The image's command list is `scripts/operator_image.py` PORTS, which the
operator image, a release (`scripts/release.py`) and the operator matrix
read; it must name every C port in `PORTS.tsv` for the image to carry them.

`make` (2026-11-16) is the one row not from sbase or Toybox: pdpmake, built
from the adapted copy in `cports/pdpmake` rather than a staged archive (its
README). Its `PIN` row records the origin snapshot: the URL is a moving branch
archive, so `stage-userland.sh` verifies the archive only when it is cached and
never downloads it. pdpmake(7) carries its dedication verbatim, and the host
check compares the rendered page with `cports/pdpmake/upstream/LICENSE`.
Its eight host cases pin planning (`-n`) and refusals only: the restricted
reference runs no recipe, so no recipe behaviour is covered on the host.

At seal, `c_kit_source.py` reads each C port once, verifies that buffer against
the canonical stripped digest and length, and publishes that same buffer
before the receipt. Publication uses exclusive temporary files in a private
directory. The seal describes this observation; it does not prevent later
changes to the shared directory. The operator image, command matrix and
Userland matrix use the shared verified-read helper to check both the receipt
and canonical pins on the exact buffers they install. All three retain bytes
in memory; none streams a subsequently reopened C-port path. The Userland
matrix also checks those buffers against its own checkout's table when the
built platform is another tree. A self-consistent receipt cannot substitute
for canonical pins. Missing or partial receipts refuse consumption.

Names. None of the C ports is a native command (`cat ls cp mv rm mkdir head
tail wc echo pwd printenv uname sha256sum stat df sync man date uptime
release sysinfo absd-sh`), a Rust port (`basename seq cut fold nl uniq
base64 rg`), an `absd-sh` builtin (`cd exit shutdown reboot pwd echo
status ps help`), or a name `scripts/cmds-matrix.py` asserts absent (`kill
chmod chown touch ln top mount`, and `ps`); `grep` is a name of its own
beside `rg`. `scripts/cmds-matrix.py --host-check` checks all of this
without a boot: `PORTS.tsv` names exactly the `SBASE` list in
`cmds-matrix.py`, in order, and `operator_image.PORTS` equals the Rust ports
plus that `SBASE` list; every `ports/NAME` is at its recorded digest, each
has a page `man/NAME.1`
referring to its upstream manual (sbase(7), toybox(7), or pdpmake(7)), and
the rendered upstream manuals carry every line of the corresponding licence
text (in ASCII). It prints `COMMAND SBASE EXPECTED OK names=...`; the
install runs it with `--without-image-list`.
The guest command matrix installs the C ports and checks that `/bin` holds
them; their behaviour is T5's.

The manual: `man/printf.1`, `test.1`, `grep.1`, `sort.1`, `sed.1`,
`od.1`, `cmp.1`, `ed.1` and `find.1`, each with an "UNSUPPORTED ON ABSD"
section in the words of the table below, and `man/sbase.7`, which lists
them and reproduces sbase's licence, so that an image carrying the
binaries carries the notice (`/share/man/cat7/sbase.0`). Provenance: one
inventory row per utility (`sbase-NAME 0.1`, MIT, the tarball's sha256)
in `provenance/inventory/operator-image.tsv`, from the `userland-ports`
unit of `provenance/config.toml`; `provenance.py notices` copies
`sbase.LICENSE` for each.

## Build and check

```sh
ABSD_PROFILE=core sh scripts/build-c-kit.sh   # once; the kit
sh scripts/stage-userland.sh                  # once; sbase per userland/PIN
python3 -I scripts/userland-demand.py         # the demand probe (DEMAND.tsv)
sh scripts/build-userland.sh                  # ports, gate, demand, host cases
```

`scripts/stage-userland.sh` downloads the tarball named in `PIN` into an
empty directory (`<campaign>/upstream/sbase/dl/`), refuses it unless its
sha256 is the pinned one, extracts it into `<campaign>/upstream/sbase/src/`,
makes the tree read-only and refuses it if its `LICENSE` differs from
`sbase.LICENSE` here. It prints `USERLAND STAGE OK sbase 0.1 ...`.

`scripts/build-userland.sh` copies the staged tree to
`<campaign>/userland-build/src`, applies every `patches/*.patch` there (each
must apply and reverse cleanly), builds the ports twice for ABSD with
`absd-cc` (the adapter archive rebuilt each round; both rounds must hash
equal), builds the same patched sources with host gcc against glibc as the
REFERENCE, and runs `scripts/check-userland.py`:

- **gate**: `check-c-elf.py --map` on every ABSD ELF;
- **demand**: the names each port's ABSD objects (and the libutil/libutf
  members they pull) need, classified as the probe classifies; every one
  must be defined by Picolibc, the kit or the adapter; the set is compared
  with the probe's rows and with the reference objects' demand
  (`<build>/demand/<tool>.txt`);
- **host cases**: every row of `cases.tsv` run on the REFERENCE binary
  (argv[0] `/bin/<tool>`, empty environment, a fresh directory of the fixtures in
  `check-userland.py`), compared with its pin in `expected/`.

**The gate needs the C kit before `build-ports.sh`.** `scripts/build-ports.sh`
now installs these ports (`scripts/install-userland-ports.sh`), building
them with `build-userland.sh` if they are not built, which needs the kit
and the adapter. `scripts/check-all.sh` runs `build-ports.sh` at line 261
in both profiles, but builds the kit only at line 264, inside the
`extended` `run-c-kit.sh` (full profile only). On a host without a kit
`check-all.sh` therefore stops at line 261. Whoever merges this lane must
add, before line 261 and outside `extended`:
`sh "$root/scripts/build-picolibc.sh"`, `sh "$root/scripts/build-c-kit.sh"`
and `sh "$root/scripts/build-userland.sh"`, in that order (or make the kit a
core input). The command matrix also stays red until
`scripts/operator_image.py` PORTS names the nine
(`docs/base-userland-20261012/RECORD.md`, "Held for the owner").

The last line is `USERLAND BUILD OK ports=9 reproducible=2 gate=9
unresolved=0 host_cases=99 guest=unverified`. The kit has no host-run route,
so the ABSD ELFs are not run by this check. A pass of the host cases shows
that the reference build produces the pinned outputs; it says nothing about
the ABSD binaries.

The reference is not upstream sbase everywhere. Some hunks apply to both
builds on purpose, so that the host pins exercise ABSD's code path on
glibc rather than show upstream parity: in `ed`, the scratch file in the
working directory when `TMPDIR` is unset (every `ed-*` case runs that way;
upstream would use `/tmp`) and the shell escape adaptation (`ed-shell`,
`ed-wshell`); in `find`, the accounted spawn adapter and bounded batches
(`find-exec`, `find-ok`); in `test`, `access()`
for `faccessat` and the `fflush(stdout)`. The ABSD-only hunks
(`ABSD_NO_MTIME`, `ABSD_NO_SIGNALS`, `ABSD_NO_UMASK`) are left out of the
reference, and the cases where they change the result are the rows of
`divergences.tsv`. The pins in `expected/` are the
guest's expected outputs, except for the cases `divergences.tsv` names.
A pin ends with a `--- files` section when its case created, changed or
removed a file in its directory (each named with its new content), so a
file `ed` writes, or a scratch file it leaves behind, is part of the pin.
The archiver for the ABSD side is `$ABSD_AR` (default `llvm-ar-18`), in
the Makefile and the probe.

## Guest run (T5)

The specification is `docs/base-userland-20261012/RECORD.md`, "Owed: guest
run (T5, via the steward)". The runner is `scripts/userland-matrix.py`,
started by `scripts/run-userland-matrix.sh` (niceness 10 or more, 1-minute
load at most 10, a clean tree for a full run) with `ABSD_KERNEL_RUN` (a
disposable kernel clone) and `ABSD_USERLAND_PLATFORM` (the built platform
tree whose `ports/` holds the nine at their `PORTS.tsv` digests, with
`commands/absd-sh`, the boot ELFs and the rendered manual). It is the
cports harness on a new table: `CportsMatrix` and `KitMatrix` over
`ssh_absd.py` supply the sessions, the census and its rules; nothing of
them is copied. `ABSD_USERLAND_PROFILE` is required. `accounted` runs the
ordinary host-pin table on the experimental accounted, single-vCPU served
profile; `default` runs only the separate `default-spawn-refusal` case on the
ordinary single-vCPU profile. Both build importer ISOs in the default profile
and only the SSH-serving ISO in the selected profile. The accounted SSH ISO
reads init's accepted startup set and selects `net fsd served`; the default
keeps `net fsd`. Accounted storage accepts zero pre-minted session slots,
while every legacy/default caller still requires 18. Accounted session reclaim
waits use `CASE_TIMEOUT` (300 seconds) because the native single-vCPU run showed
reclaim records arriving after 60 seconds; default waits remain 60. The actual
`SSH SESSION RECLAIMED` record is still mandatory. Its `reclaim_ms` is the
elapsed milliseconds from the first close/end to that reclaim, or `unknown` when
no close timestamp exists. The matrix reads the record that satisfied its
reclaim counter; a missing or unknown current measurement fails rather than
borrowing an earlier session's value. Accounted sessions print each latency, the
maximum and the full distribution, so a session still absent at 300 seconds is a
product failure rather than an invisible slow case. Every SSH boot is named in the serial manifest before startup,
so a failed boot is scanned rather than reported as an unexpected log. The
default case invokes `env sh -c 'echo child-ran; exit 7'` twice and requires status 126, empty
stdout, the exact process-accounting refusal, unchanged fixtures and equal
censuses. Any `child-ran` output is a defect, not a refusal. Its summary is
`cases=1 agree=1 diverge=0 defects=0 demo=not_run`, with the ordinary host-pin
cases, interrupts, demo and exhaustion explicitly not run. The matrix installs
`/bin/sh` as a byte-identical alias of its selected `/bin/absd-sh` through
`operator_image.ALIASES`; no second shell is built.

Inputs: `cases.tsv`, `expected/` and `divergences.tsv`, and the fixtures,
imported from `check-userland.py` (`FIXTURES`, `MTIMES`). The 99 pins in
`expected/` were produced by the Linux REFERENCE build (gcc, glibc) of the
sbase 0.1 pin in `PIN`, run with argv[0] = `/bin/<name>`; the runner prints
that as its `USERLAND PINS PROVENANCE` line. That argv[0] is the
equalization of controller ruling D-21: absd-sh starts a bare name as
`/bin/<name>` (sshd's argv route uses the same form), so a message
prefixed with argv[0] reads `/bin/sed: ...` on ABSD. The reference is run
the same way, as the Stage 2 and 3 harnesses (`cports-matrix.py`,
`compat-matrix.py`) run their Linux twins, and ABSD's output is never
normalized. 23 of the 99 pins carry the prefix. The `ABSD_STDERR` texts of
`divergences.tsv` still start with the bare `NAME:` and are the lane's to
restate. The shared `FIXTURES` and separate `MAKE_FIXTURES` go onto the image
once, by the fixture importer, and are read back byte for byte by the host's
reader (`bin.dat` included). Each case then gets a fresh directory (`cp -r` of
the shared fixtures, checked byte for byte again); only make cases copy the
three make fixture files into it, so other utilities' directory pins do not
change. Each runs by bare name in one SSH exec session with its STDIN fixture
on the session's input. The shell's `unset` builtin first clears the documented
session variables, establishing the same empty environment as the host pins
without adding a process; a startup `printenv` probe checks it through the same
`cd` sequence as the cases. The `env-run`, `env-ignore`, and `env-unset` cases
seed `X=leak` in a nested `env`'s inherited environment and query named
variables through `printenv`: the positive control must see `X`, the removal
cases must not, and `env` printing its own environment cannot match the child's
output. `env-status` requires child output and status 7 rather than accepting
any silent failure. Only a native run establishes the shell's actual `unset`
and `cd` semantics; the fake guest cannot. The result is formatted by
`check-userland.py`'s `format_result`, the function that wrote the pins:
status, stdout, stderr and the `--- files` section. No time is set: ABSD
has none, and the three cases that use times are `divergences.tsv` rows
refused before any time is read.

Judging is byte-exact. A case agrees when its result equals its pin. A
`divergences.tsv` row must give its `ABSD_STATUS`, empty stdout, its complete
`ABSD_STDERR` text and no other file change (make's three baseline files are
included for make cases). The TSV uses `\\` for a literal backslash, `\n` for a
newline and `\t` for a tab, rejecting unknown or trailing escapes; the glibc
pins in `expected/` stay unchanged when the native difference comes from
Picolibc. Anything else, and any repeat that
differs from the first run, is a DEFECT: the result goes to `<pins>/<ID>`,
`<pins>/DEFECTS` says what differed, and the matrix exits 1. `<pins>` is the
run's work directory, `$ABSD_USERLAND_WORK/matrix/pins` (default
`<campaign>/userland-guest/matrix/pins`), cleared with it by the next run;
`ABSD_USERLAND_PINS` puts them elsewhere. Nothing is written into the tree. A defect is
never made a divergence by the runner. An `ed` defect that shows the
scratch file is marked "candidate disposition D-04" so the steward can
re-class it with the lane's record.

Stage 2 discipline: a census before each case's directory is made and
after it is removed (`compare_census`: settle, the frames-only step
allowance, a high-water reading allowed only for that directory: every
first run may take one, and nothing bounds their total across cases); every
case runs twice, and the second census must equal the first with no allowed
path, under the boot's frames-only STEP allowance (STEP_BOUND, 5 frames in
all per boot);
^C in a PTY shell for `sed`, `grep`, `sort`, `od`, `cmp` and `ed` reading
the terminal (prompt back, status 130, the session ends 0; `ed`'s
left-behind scratch file is counted). Not run, with reasons printed:
^C for `printf`, `test` and `find` (they read no input) and exhaustion (the
cports harness has no such scenario). The demo rehearsal follows the
record's T5 list: `ed` writes `hello.c` with no scratch file left, `od -t
x1`, `cmp`, `grep`, an empty `find . -name 'ed.*'`, `rm`, `man sbase` with the licence, and `/bin` naming the nine, with the
census equal around it.

Not established by this runner: the record's T5 bullets 1-2 (`/bin` holds
exactly NATIVE + 17 ports + `absd-sh`; `COMMAND SBASE PRESENT`) and the
extra cases of the T2/T3 reports. They are owed to `scripts/cmds-matrix.py`
in the same chain, and the summary lists them in `notrun=`
(`bin-exact`, `command-sbase-present`, `t2-t3-report-cases`).

Before re-raising a session timeout, the matrix opens bounded 30-second
diagnostic sessions for `/bin/ps -A -json`, `/bin/sysinfo`, and
`/bin/logs --volatile --export`. Their process, census and journal outputs are
kept as `<case>.timeout-{ps,sysinfo,logs}.{status,out,err}`; an unavailable
observation is recorded as `.error` without masking the original timeout.

A failed check (a census that does not settle, a session that hangs past
its timeout or is not as expected, a ^C screen that differs) aborts the run
with `USERLAND MATRIX FAILED` and no summary line; only judging differences
are counted as DEFECTs.

The matrix's last line is `ABSD USERLAND GUEST OK cases=<n> agree=<a> diverge=<d>
defects=0 demo=ok|not_run notrun=<list|none>`; with defects it reads
`ABSD USERLAND GUEST DEFECTS ...` and the status is 1. The wrapper then runs
`scripts/userland-log-scan.py` over `matrix.log`, `run-userland-matrix.log`,
and every per-boot `*.serial.log`. The matrix records every expected import and
SSH boot in `expected-serial-logs.txt`; a missing or unlisted log, `ABSD PANIC`,
`KERNEL FAULT vector=`, or missing serial evidence fails the run even after an
orderly matrix summary.
`scripts/userland-matrix-selftest.py --work <dir>` checks the judging on
a fake guest without a boot and prints `USERLAND SELFTEST OK checks=<n>`;
`check-all.sh` runs it in a fresh host directory, and the native wrapper runs it first.

## Demand (T1)

`scripts/userland-demand.py` compiles every sbase utility (97) with
`absd-cc`, trial-links it with sbase's libraries and the adapter as the
ports link, runs the ELF gate, and classifies every name the utility needs
as PICOLIBC, KIT, ADAPTER, REFUSED or MISSING, following
`docs/c-ecosystem-20261010/posix/DEMAND.md` and
`cports/demand/classify.tsv` (its KIT-FIVE is KIT here; a name refused by
`docs/C-INTERFACE.md` section 10 that no archive defines is REFUSED and
blocks the link). `DEMAND.tsv` has one row per (utility, name);
`DEMAND-SUMMARY.tsv` one row per utility with its outcome and blocker. On
sbase 0.1: 97 utilities, 50 portable (compile, link and pass the gate with
no adapter change), 11 do not compile against the kit headers, 27 do not
link (unresolved names), 9 link but fail the gate (below). Of the T2 set, six were
portable unmodified; `test` needed `faccessat` (MISSING).

Findings for later tasks, from the probe:

- **Weak `stdout`.** Picolibc's buffered-I/O member references `stdout`
  weakly; the gate admits only a weak `stdin`. A program that writes only to
  stderr never links `stdout` and is refused (`cat dd pathchk rmdir sleep
  sponge tee unlink xinstall` in the probe, `test` before its patch). This is the
  kit's to decide (admit a weak `stdout` as it admits `stdin`), not the
  ports'.
- **The `*at` family** (`fstatat openat fdopendir unlinkat fchownat
  fchmodat linkat symlinkat faccessat utimensat`) is undefined: sbase's
  `libutil/recurse.c` uses `fstatat`/`openat`/`fdopendir`, so every
  recursive tool (`du chgrp chmod chown rm cp mv`) is blocked, and `find`
  is blocked by `fork execve waitpid` (`-exec`) plus `clock_gettime`
  and `umask`.
- `ed` needs only `sigaction` (REFUSED, link-time): a per-port patch or
  refusal glue (owner D4) is T3's.
- `tar` does not compile (`makedev` undeclared; `sys/sysmacros.h` absent).

## Build adaptations

Not changes to sbase sources; applied to every compile on both sides.

- `include/regex.h`, first on the include path: Picolibc 1.8.12's `regex.h`
  declares `regex_t` with a `size_t` member but includes `<stddef.h>` under
  `__need_ptrdiff_t` only (`regex.h:41-49`), so `grep.c` and `sed.c`, which
  include `<regex.h>` before anything that defines `size_t`, do not compile.
  The wrapper includes `<stddef.h>`, then the kit's header unchanged.
  (`absd-cc` refuses `-include`, so a wrapper is the only route.)
- sbase's own CPPFLAGS (`-D_DEFAULT_SOURCE -D_NETBSD_SOURCE -D_BSD_SOURCE
  -D_XOPEN_SOURCE=700 -D_FILE_OFFSET_BITS=64`), `-O2`, and a file-prefix map
  (the sources to `/sbase`, the tree to `/absd`).
- ABSD side only: `-DABSD_NO_MTIME`, read by `test-access-mtime.patch`,
  because time-comparison behavior has not been admitted for these ports.
  C V2 exposes whole-second modification times with zero meaning unknown;
  that metadata alone does not define safe comparison behavior.
- ABSD side only: `-DABSD_NO_SIGNALS`, read by `ed-absd.patch`: no signal
  is delivered on ABSD (CPA-004) and `sigaction` is refused at link time.
- ABSD side only: `-DABSD_NO_UMASK`, read by `find-absd.patch`: a
  link-only `umask` stub (no creation mask exists; no archive defines
  `umask`). `ABSD_NO_MTIME` also drives `find`'s time refusals.

## Patches

Each is a file in `patches/` whose header states the failure, the change
and the ABSD behaviour it preserves. Applied in name order.

| patch | failure | change | preserved |
|---|---|---|---|
| `test-access-mtime.patch` | `faccessat` undefined (link); `-nt`/`-ot` comparison behavior remains unadmitted | `access()` for `-e -r -w -x`; ENOSYS/EINVAL from `access` and, under `ABSD_NO_MTIME`, `-nt`/`-ot` end with status 2 and a message | fixed identity, so `access` == `faccessat(AT_EACCESS)`; on Linux the program behaves as upstream |
| `test-stdout-gate.patch` | gate: `undefined symbol stdout (weak)` | `fflush(stdout)` once in `main` (both builds) | `test` writes nothing to stdout; status and stderr unchanged |
| `find-absd.patch` | `fork`/`execvp`/`waitpid` (`-exec`, `-ok`) refused at link time; `clock_gettime`, `umask` undefined; atime/ctime unavailable and mtime comparisons unadmitted | accounted spawn for `-exec` and `-ok`, with bounded `{} +` batches; under `ABSD_NO_MTIME` `-atime -ctime -mtime -newer` refused at parse time and no `clock_gettime`; under `ABSD_NO_UMASK` a link-only `umask` | traversal (stat/lstat, opendir, readdir, path concatenation; no `*at`), loop detection, every other primary and operator |
| `ed-absd.patch` | `sigaction` refused (link); scratch file in `$TMPDIR` or `/tmp` (the latter is a read-only ancestor); `!cmd`/`w !cmd` reach the adapter's refused `system`/`popen`; initial `ENOENT` makes a successful new-file session exit 1 | no handlers under `ABSD_NO_SIGNALS`; scratch file in `$TMPDIR` if set, else the working directory, fatal and named at start-up when it cannot be created; `!cmd` runs an accounted shell with empty stdin; `w !cmd` names the file-redirection remedy; a nonexistent initial operand is an empty new buffer with `?` but no sticky error (both builds) | every editing command, undo, other reads and writes, the `?` convention and exit status after errors; scratch file removed on `q`, `Q` and end of input |
| `expr-overflow.patch` | `+ - *` and `/` on `long long` unchecked: overflow wraps and exits 0 with a wrong value; `LLONG_MIN / -1` and `% -1` trap | checked-arithmetic builtins; an out-of-range result is refused with `integer overflow`, status 2; `% -1` is 0 (both builds) | every in-range result, comparisons, `:` matching and every other diagnostic |
| `unexpand-last-stop.patch` | with a tab list, a tab past the last stop reads `tablist[tablistlen]`, allocated but never written (undefined behaviour); observed: the column went backwards and in conversion mode the pending blanks and the tab were dropped (`a<TAB>b<TAB>c<TAB>d` with `-a -t 4,8` gave `...cd`) | past the last stop that element is not read: the pending blanks are flushed, the tab is kept and advances one column (both builds) | single-width mode, conversion within the list, `-a`, leading-blank conversion, diagnostics |
| `join-merge.patch` | `memcmp` over the longer key: reads past the shorter field (heap overflow at the end of a line) and orders `ab` after `ab0` with `-t:`, so sorted input loses pairs; the remaining lines of the other file are dropped when one file ends inside a matched group (`-a`, `-v`); `-o` ignored on unpaired lines, so `-e` never fills them; a separator after the last output field; every line leaked | common prefix then length; the open file's remaining lines are printed when `-a`/`-v` asks; `-o` and `-e` apply to unpaired lines; a separator only between fields; lines freed when replaced (both builds) | options, the `-o` grammar, `-e` for missing fields only (not present-but-empty ones, as GNU also does), field splitting, cross product of equal keys, diagnostics and status |
| `xargs-spawn.patch` | `fork`, `execvp` and `wait` refused at link time; batches bounded by `sysconf(_SC_ARG_MAX)`, not the runtime's per-spawn bounds; an argument that fits no command line without `-x` spawns the same batch forever; an inherited child stdin could consume items xargs had not parsed | the spawn unit runs each batch (search once, child stdin from the null device so it cannot consume unparsed items, `absd_spawn_run` with `argv[0]` the path found, crash record INHERIT: capture iff xargs has it, refused on a kernel without INHERIT); a batch ends before an argument `absd_spawn_program_check` refuses; an argument no command line can take is `insufficient argument space`, status 1, nothing run for it; a command that does not fit alone (the environment) stops with the unit's reason; after any spawn error nothing more runs, on the unit's translated errno and with its reason: not found 127, not an image or not a regular file 126, other spawn or runtime errors and no accounted spawn (`cannot run commands here: process accounting is not enabled ...`) 125; a child's own 126 or 127 counts toward 123 (both builds) | input parsing (blanks, quotes, backslash, `-E`), `-I`, `-n`, `-r`, `-s`, `-t`, `-x`, the default `/bin/echo`, nothing run when input has no arguments, 123 and 124 |
| `env-spawn.patch` | `execvp` refused at link time | one spawn through the unit with the environ `-i`, `-u` and `NAME=value` built, `argv[0]` the path found and crash record INHERIT (capture iff env has it; refused on a kernel without INHERIT); env waits and exits with the child's status; not found 127, any spawn or runtime error 126 (the unit's reason; no accounted spawn: `cannot run commands here: process accounting is not enabled ...`), a faulted or killed child 125; no retry (both builds) | options, assignment through `putenv`, printing the environment with no command |
| `split-suffix.patch` | suffix space exhausted: reports `fopen: NAME:` with a stale errno (`Success` on glibc) | that diagnostic names the exhausted suffix length, without errno text (both builds) | status 1; pieces already written remain; fopen failures keep their errno diagnostic |

The argv consumers `find`, `xargs` and `env` resolve shell shebangs before
construction and count the added shell operand against the startup bound.
`ed !cmd` starts an explicit shell command through the same accounted unit.

## The line editor: `ed` on ABSD

`ed` is the editor of the base userland because the SSH terminal is a line
discipline in sshd with no raw mode, `TERM` or window size
(`ssh/terminal/src/tty.rs`), so no screen editor can work (owner D3, deferred).
What a person must know, all predicted from the contract and the patch
until the guest run:

- **Start it in a writable directory.** Its scratch file (the buffer's
  backing store) is `./ed.XXXXXX` in the working directory; sessions start
  in read-only `/`, so `cd /home/operator` or `cd /tmp/session-N` first.
  Otherwise `ed` exits at once with status 1:
  `ed: cannot create scratch file ./ed.XXXXXX (start ed in a writable
  directory): <reason>`. The file is removed on `q`, `Q` or end of input.
- **Leave with `w` then `q`.** ^D on an empty line closes the session's
  input for the whole session (`ssh/terminal/src/tty.rs`), and `ed` treats end of
  input as `q` without the modified-buffer warning: unsaved text is lost
  (case `ed-eof`).
- **^C loses the buffer.** No signal is delivered on ABSD; ^C ends the
  pipeline and `ed` with it, unsaved text is lost, and the scratch file
  `./ed.XXXXXX` stays behind in the directory (remove it with `rm`; in
  `/tmp/session-N` it goes with the session).
- **Shell escapes.** `!cmd` runs `/bin/sh -c` in an accounted session with
  spawn authority. Editor input stays with the editor. A supervision failure
  disables further escapes, and editing and saving remain available. For `w !cmd`, write
  the selected lines to a file and run `!cmd < file`. `r !cmd` reads a file
  named `!cmd`. `!!` repeats the previous shell command.
- Errors are `?`, with the reason after `h` (or every time after `H`); the
  exit status is 1 after any error. A nonexistent initial file operand starts
  an empty new buffer: it reports `?` on standard error, retains the help
  text, and is not an error, so a successful write and quit exit 0.

## `find` on ABSD

sbase 0.1 `find` walks with `lstat`/`stat`, `opendir`, `readdir` and path
concatenation; it uses no `*at` call and not `libutil/recurse.c`, so its
traversal needed no patch. The adapter's `opendir` takes a snapshot of
the listing and holds no handle (`c/posix/dirent.c`), so each level of
depth costs memory, not one of the 64 open files. Output order is the
file server's listing order (CPA-032), not the host's: the cases use a
tree with one entry per directory so their pins hold on both.

`-exec` and `-ok` require the accounted FSD profile and a spawn right.
The semicolon form tests the child's exit status, while `{} +` batches
paths within the startup record bound and reports a nonzero child exit.
A start or supervision error stops traversal. The port's remaining limits:

- `-atime`, `-ctime`, `-mtime`, `-newer`: status 1, `find:
  -atime/-ctime/-mtime/-newer: file times are not available on this
  system`, under `ABSD_NO_MTIME` (the ABSD build only; comparison behavior remains unadmitted).
  `clock_gettime`, which only these primaries need, is not called. The
  reference build keeps them (cases `find-mtime`, `find-newer` are
  `divergences.tsv` rows; a host build of the patched source with the ABSD
  defines printed exactly the predicted line and status).
- `umask`: never called by `find` (`-perm` calls `parsemode(str, 0, 0)`),
  but `libutil/mode.o` names it; under `ABSD_NO_UMASK` the patch defines a
  link-only `umask` that returns 0 and changes nothing.

## Unsupported features and their behaviour on ABSD

Predicted from the contract and the patches; to be confirmed in the guest.

| tool | feature | behaviour |
|---|---|---|
| `test` | `-w DIR` | status 2, `test: -w DIR: check not supported on this system: Function not implemented` (SPEC A11) |
| `test` | `-x FILE` | status 2, `... check not supported on this system: Invalid argument` (no execute permission exists); `-x DIR` is true |
| `test` | `-nt`, `-ot` | status 2, `test: -nt/-ot: file modification times are not available on this system` |
| `test` | `-h`, `-L`, `-p`, `-S`, `-b`, `-c` | false: only files and directories exist (A13) |
| `test` | `-u`, `-g`, `-k` | false: modes are 0644/0444 only |
| `test` | `-t FD` | false: no descriptor is a terminal (`isatty` 0) |
| `test` | `[` form | the binary honours `argv[0]` `[`, but no `[` is installed |
| `ed` | `w !cmd` | Write the selected lines to a file and use `!cmd < file` or run the command from the shell |
| `ed` | scratch file | `./ed.XXXXXX` (or `$TMPDIR`, never set on ABSD); not creatable at start-up: status 1, `ed: cannot create scratch file ./ed.XXXXXX (start ed in a writable directory): <strerror>` |
| `ed` | ^C, hang-up | no handler (no signals): the process ends, the buffer is lost, `./ed.XXXXXX` remains; `ed.hup` is never written |
| `ed` | ^D on an empty line | closes the session's input; `ed` quits as on `q` without the modified warning: unsaved text is lost |
| `ed` | interactive prompt | only with `-p STRING`; no line editing beyond sshd's erase |
| `find` | `-atime`, `-ctime`, `-mtime`, `-newer` | status 1, `find: -atime/-ctime/-mtime/-newer: file times are not available on this system`, before any output |
| `find` | `-type l`, `-type p/s/b/c` | never true: only files and directories exist (A13) |
| `find` | `-perm` | predicted: compares the reported modes, 0644 or 0444 (directories too, no search bits): `-perm -200` selects writable objects |
| `find` | `-nouser`, `-nogroup`, `-user NAME`, `-group NAME` | predicted: no user database on ABSD (CPA-050): `-nouser`/`-nogroup` are true for every object, a name is `unknown user`, status 1; `-user 1000` matches everything (SPEC A8) |
| `find` | `-xdev` | compares `st_dev`, the filesystem id; mount boundaries in a session are unverified |
| `find` | `-H`, `-L` | accepted; no symbolic links exist, so they change nothing |
| `find` | an unreadable path | `find: failed to stat PATH: <strerror>` and status 0, as upstream (`weprintf` does not set the status) |
| `sed` | `-i` | not in sbase 0.1: usage error, status 1 |
| `sed` | `w FILE` | writes only where the session may write (`/home/operator`, `/tmp/session-N`); elsewhere the open fails with sbase's message |
| `od` | `-c` | not in sbase 0.1: usage error, status 1; `-t c` works |
| `grep`, `sed` | regular expressions | Picolibc's `regcomp`/`regexec`; C locale only (R14), so `-i` and classes are ASCII |
| `sort` | input size | in memory, bounded by the 32 MiB heap (`C-INTERFACE.md`); exhaustion is T5's to qualify (after R16) |
| all | messages | prefixed with `argv[0]`, which is `/bin/NAME` when absd-sh starts a bare name; `strerror` texts are Picolibc's (equal to glibc's for the errors in `cases.tsv`) |

## Not ported, deliberately

`scripts/cmds-matrix.py` asserts that `kill chmod chown touch ln top mount`
are absent from `/bin` (README "Not provided"). sbase offers `kill chmod
chown touch ln`; they are not ported, and must not be. sbase has no `top`
or `mount`. A `do-not-port` disposition in `DEMAND-SUMMARY.tsv` overrides
`portable`: `kill` links and passes the gate, and is still not ported.
Tools whose purpose
is to change how a child runs (`nohup time setsid chroot flock nice renice`)
are not candidates: there is no signal, session, root, lock or priority
control to give them. `xargs` and `env` only start a command, which the
spawn unit provides (above). Tools the
platform already has natively or as uutils ports (`cat ls cp mv rm mkdir
head tail wc echo pwd printenv date sync sha256sum uname`, `basename cut
fold nl seq uniq`) are not duplicated.

## Licence and provenance

sbase is MIT (`sbase.LICENSE`, its `LICENSE` verbatim, which
`stage-userland.sh` checks against the staged tree). Its notice must
accompany every copy, so any image carrying these binaries carries it:
sbase(7) (`man/sbase.7`) reproduces it, and the host check compares the
rendered page with this file. The sources are downloaded and verified at build time
and never vendored; the pin is trust-on-first-use (suckless publishes no
digest beside the tarball; recorded 2026-10-12 before extraction). The
patches are adapted material under sbase's terms (`provenance.toml`). The
glue, cases, pins and records here are first-party, Apache-2.0.

## Diff host adaptation (not installed)

`diff/README.md` records the isolated Toybox 0.8.15 bounded two-file adaptation,
source-specific staging/build path and host controls. Target kit/link/demand,
two-build pins and steward guest qualification remain open. This does not add
a qualified port to PORTS.tsv or change installed userland.

## Sponge

`sponge` copies a complete stdin stream to a path and can be used at the end
of a pipeline that reads the same path. It uses the sbase version and
archive SHA-256 in [PIN](PIN), verified by the regular userland stager.
The source member is `sbase-0.1/sponge.c` and its notice is in
[sbase.LICENSE](sbase.LICENSE) and sbase(7). The
[scratch adaptation](patches/sponge-absd.patch) uses the current directory
because the top-level `/tmp` cannot hold ordinary session files. Its
compiled and stripped digests are in [PORTS.tsv](PORTS.tsv).

The existing base-userland build, install and image steps above include
`/bin/sponge` in the operator image without the optional compiler. The
host checks cover new binary output, same-file input and rejection of a
missing output directory. On ABSD an authenticated operator can use
`cd /home/operator` before `sort notes.txt | sponge notes.txt`. An input
error leaves an existing destination alone. Once output starts, a write
or close error can leave a partial file. See sponge(1) for status and
workspace requirements.

## Toybox patch (2026-11-16)

`patch` is a bounded standalone adaptation of Toybox 0.8.15
`toys/posix/patch.c`, staged by `scripts/stage-patch.py` and built beside
`diff` and `hexdump` (TOYBOX_UTILS). `patch/README.md` is its contract:
whole-patch parsing and name, type and identity checks before any write (content
checks run per file, so a later file can fail after earlier ones changed),
refused absolute and `..` names, aliases and non-regular targets, per-file all-or-nothing replacement through a fsynced
same-directory temporary, content-checked removal, default fuzz 0.
`patch/test.py` holds the host controls the fixture cases cannot express.
Guest behaviour is unverified until it runs.

## Toybox diff and hexdump pipeline additions (2026-10-13)

The installed set now also names bounded Toybox 0.8.15 adaptations `diff`
and `hexdump`; their individual README files and manpages define the actual
contracts, refusals and source/license identities. No Toybox multicall program
is linked. `userland/PIN` pins the archive; source-specific stagers verify the
selected member, license, declared patch and resulting bytes. The build stages
those adapted sources afresh into its own output tree, compiles standalone
objects, and links no sbase helper archives into these two tools.

The existing build route still rebuilds the adapter and all utility products
in two rounds, checks every ELF/map and computed object demand, and compares
host cases with checked-in expected outputs. `DEMAND.tsv` remains the earlier
unpatched sbase discovery survey; it is not fabricated or relabeled as a
Toybox probe. Actual standalone demands are computed by `check-userland.py`.
The new cases flow through the same guest matrix and are **unqualified on the
guest until that matrix executes**. Host cases never establish guest results.

Toybox PORTS rows use independently reviewed target outputs made against a
copied SDK whose BUILT-FROM names Candidate 5 `d0a73257`; its source attribution
is corroborated historical evidence, not a fresh SDK rebuild witness. Source
commits: diff `eaaf4cb2`, hexdump `abf51e90`. Exact full/stripped digests came
from retained target receipts, not guessed replacements. The combined twelve-port pipeline has passed its complete two-round
adapter/utility rebuild and host gate against that copied SDK. Guest qualification
and integration acceptance remain with the steward. In particular runtime A3 or
adapter changes require steward recomposition and deliberate digest re-pin;
the installer must refuse differing bytes. No main or integration acceptance
follows from this source integration.

Toybox's 0BSD license appears in toybox(7). The command matrix's historic
`SBASE` variable/result label continues to identify the entire C userland group
for compatibility with its existing gate; each port's actual origin is read
from PORTS.tsv for its manual reference. It does not label Toybox as sbase.

Formalization consideration: pipeline source-to-output claims use exact
source/SDK hashes, existing ELF predicates, measured demand and deterministic
negative controls for staging/digest refusal. These tests and scoped prose
suffice for this integration; no broader provenance or runtime proof is claimed.
## Tar — substantial native ustar adaptation (host qualification)

`tar-absd.patch` substantially adapts the pinned MIT sbase0.1 source. It
replaces checked record I/O, numeric/header validation, extraction effect
ordering and directory-fd traversal. It preserves the command/member flow
and standard uncompressed ustar format; it does not claim that the original
parser/extractor is preserved unchanged. Source and MIT notice remain
under the existing PIN/staging route. `userland/Makefile` builds the utility;
the pipeline successor adds operator-image inclusion and measured PORTS.tsv pins
after the complete copied-SDK target build. This does not establish guest behavior.

Supported: `-c/-t/-x`, `-f archive` (exact `-` means standard input/output),
`-C directory`, `-v` (stderr, never mixed with archive bytes), optional named
members and their descendants, recursive regular files/directories, and
`-m` as an explicit reminder that native extraction ignores Unix times.
Unsupported options, compression, links, devices, FIFOs and GNU/PAX/sparse
extensions fail with nonzero status. This is not full POSIX pax behavior.

Creation records native stat metadata, including the existing synthetic
owner/time/permission values. Extraction restores contents/hierarchy; Unix
owners/timestamps/execute/set-ID bits are not restored. Regular file
readonly state maps to0444 when owner-write is absent and0644 otherwise,
after content completes. Directories use native creation; no directory
chmod is attempted. Preservation flags are refused. Host tests use the
same native mapping, even though the host could preserve more metadata.

Benign `./`, repeated separators and directory trailing separators normalize;
absolute names and parent components refuse. Existing same-kind directories
are reusable, writable regular files are replaced, and later duplicate
members replace earlier writable files. Readonly files, symlinks and
file/directory conflicts refuse. Ancestors are checked before current-member
mutation. Source/destination pathname bindings must remain stable: checks
do not prevent concurrent pathname replacement. Earlier members and a
partial current file may remain after failure; there is no rollback claim.
Creating an archive excludes its own output identity and detects source
size changes, but does not provide a concurrent-content snapshot.

Format bounds derive from ustar:512byte records, name100/prefix155 with
slash split (up to256bytes), terminated octal fields, and two zero endrecords.
Paths that cannot be represented refuse, rather than switching format.
Traversal depth is bounded by representable relative paths; open directory
snapshots consume the runtime's bounded heap and fail on exhaustion.
File data is streamed through512bytes, no input-size allocation. Selected
member tracking is proportional to admitted process arguments. Host error
controls establish nonzero output on read/write/format failures; broken
pipe may terminate by SIGPIPE on hosts, while ABSD delivers no POSIX signals.
Actual ABSD error/resource/cleanup behavior remains a guest qualification
obligation, not implied by host tests.

Run `python3 userland/test_tar.py /absolute/path/to/tar-host`. The retained
independent Python-ustar vector is in `userland/tar-vectors`; tests cross-read
port output using GNUtar and Python, and cross-write input using Python.
Malformed records, path conflicts, native metadata and stdio controls are
part of the focused host suite. No archive files outside isolated fixtures
are modified by it. Independent implementation review and SDK symbol/ELF closure are recorded
separately; target linking does not establish guest execution.

## Tar pipeline successor (copied-SDK build complete; guest pending)

The successor adds the accepted native ustar adaptation to the existing sbase
source/patch/Makefile route and eight shared host/guest matrix cases. List and
extract use the independently generated `tar-vectors/basic.ustar`: the literal
listing is `file\n`, and extraction creates `file` with exactly `abc`. Creation
includes a regular file and nested directory tree, not merely an archive listing.

For the **named `tar-create` case only**, comparison projects the created archive
into ordered member names, regular/directory types and exact file content. The
fixture requires ordinary ustar headers, contiguous records and zero end blocks;
it refuses hidden extension headers. Unix uid/gid/time/mode equality is explicitly
excluded from this comparison because the native contract does not preserve those
host metadata values. Other cases retain the ordinary exact-byte result format.
This small fixture projection is not a general archive verifier.

The guest harness obtains raw `made.ustar` bytes through its existing filesystem
reader, before any text rendering. It retains first and repeat occurrences as
`<work>/tar-create-raw/{first,repeat}.ustar`, prints their hashes, then projects
for comparison and removes the guest case directory. Case identity is preserved
across the repeat. These files belong to that qualification occurrence, with
review/replay custody until its existing terminal disposition; they are not
indefinite retention. The host keeps its raw archive in the case directory and
this source lane's `created-raw.ustar` evidence. Python controls exercise actual
first/repeat lifecycle code and missing/extra/duplicate/type/content, malformed,
checksum, truncated and extension cases. This does not execute a guest.

The admitted full pipeline at source `91b526f8` rebuilt the adapter and all
12 utilities in two rounds, checked 12 ELF/maps with zero unresolved symbols,
and passed 125 host cases. The tar pin is measured from that actual top-level
link, not copied from the earlier minimal-helper experiment. Run identity:
`62239cc8-de0d-4408-b4c8-6a49328b230b` under the shared r11-pipeline registry.
The copied SDK's BUILT-FROM names Candidate 5 `d0a73257`; this is corroborated
historical source attribution, not proof of a fresh SDK build. The final source
successor adds only measured manifests, image/command lists and documentation.
Candidate runtime or kit changes still require steward recomposition, a full
pipeline gate and deliberate `install-userland-ports.sh --print` re-pinning.
Guest cases (including the existing D-21 command convention), integration
acceptance and main promotion are not established by this host build.

The #198 editor save adaptation uses a fresh same-directory `.ed-save-XXXXXX`,
checks every write, flushes and fsyncs, closes, then renames over the output.
Errors keep the modified buffer and only retire its own save temporary. A crash
or forced exit may leave that sibling. The old destination must have been synced
for complete old/new recovery under the existing filesystem device law. The
host reference uses the same protocol; `scripts/test-ed-replacement.py` checks
an actual failed fsync, open-reader identity and an empty save. Read-only and
non-regular targets are refused, existing permission bits are retained, and
new files are 0644. This needs parent-directory mutation authority and space
for both versions. See `man/ed.1` and `docs/FILESYSTEM.md` for the bounded claim.
