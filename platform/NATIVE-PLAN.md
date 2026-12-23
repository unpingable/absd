# Pre-registered bounded native ports qualification

## Status, identity and authority

This is a plan, not a run, a launch authorization, or a native result. No QEMU,
remote host, release lane, gate, latest ref, publication action, or physical
interaction was used to prepare it. Physical interaction is not required by any
step below. Execute only after Preview 4 publication, after the maintained-ports
apparatus brake is lifted by the integration steward, and under one new
steward-issued occurrence admission. The board's RUNNING row covers host work;
it does not admit a guest.

The candidate is platform c8df1ee5c plus the reviewed remediation commits,
kernel `54a0a9efa0c1f8d7711d3307a255adc17bb4619a`, and Utils
`4606e24a1bcf4296222e881a18d5637460711be2`. At freeze, replace `CANDIDATE`
below with the full final platform commit and record every artifact digest. Do
not substitute Preview 4's different pair. Any source, fixture, expected output,
or artifact change makes a new candidate and requires the affected host controls
and independent review again.

Roles and authority are fixed as follows:

- The **integration steward** issues the one occurrence admission, selects the
  execution host/backend and one-QEMU slot, owns the run root, and stops at the
  limits below. This document supplies no launch authority by itself.
- The **runner**, named in the admission, executes the frozen commands and owns
  process supervision and evidence collection. The **storage owner**, also named
  in the admission, approves the 24 GiB new-allocation budget and both 60 GiB
  filesystem reserves, and owns scratch retirement.
- The runner creates and retires one occurrence-scoped SSH key pair under the
  campaign SSH identity lifecycle. Only its public key enters the fixture. No
  operational credential, agent forwarding, or physical console is used.
- An **independent reviewer** compares all raw evidence with this plan and marks
  individual rows accepted or open. The steward cannot promote a row before that
  acceptance. Publication, installation, package activation, and durable-media
  claims are outside this admission.

## Outcome and stopping rule

Observe native positive and declared-refusal behavior for the 31 installed C
ports, the maintained private C stages, the selected C-port fixtures, and the
separate Rust compatibility and Markdown executables. Expected build-failure
crates need no guest attempt. Group A's catalog check is exposure evidence only.
Group D does **not** clear the eight installed Rust utilities: their installed
ELFs differ from the compatibility build, including the installed `rg` stdin
patch, so those eight installed-behavior rows remain `not-run` in the final
coverage list. A private stage or matrix binary may share evidence only when
SHA-256 equality is recorded; otherwise its own bytes run or its row stays open.

Stop after Groups A-D below. A product mismatch is a product nonpass. An
apparatus defect is an apparatus nonpass and requires offline fail-before /
pass-after repair against the real consumer and independent apparatus review.
Never repair a live occurrence into a pass. Two consecutive live apparatus
failures stop this gate again. Any missing expected log, kernel distress marker,
unexpected refusal, timeout, unclean termination, or absent selected case is a
nonpass, not an omitted row. No aggregate verdict is allowed while a required
case is absent or indeterminate.

## Pre-registered cost and stop limits

There is one producer launch for A, one ordered matrix launch for B, one stock
collection-carrier launch for C, and two direct matrix launches for D (Rust
compatibility and Markdown): **5 producer launches total, no retries**. Import
boots are additional guest boots. The offline import plan must record each
expected import count. Guest-boot ceilings are A: imports + 1 served; B:
imports + 1 initial + 12 repeat/scenario restarts; C: imports + 1 served;
D: imports + 1 worker for each matrix. Exceeding a ceiling stops the occurrence.
The actual counts and expected serial-log names are frozen before launch.

| Group | Outer timeout | Guest/resource envelope | New-storage ceiling |
| --- | ---: | --- | ---: |
| A | 18000 s | one 1-vCPU served guest; the runner supplies no `-m` RAM argument; 14400 s matrix boot budget | 4 GiB |
| B | 10800 s | one 1-vCPU guest at a time, 512 MiB RAM; 3600 s base boot budget; 900 s speedtest case | 8 GiB |
| C | 7200 s | one stock core/dev 1-vCPU guest, 512 MiB RAM, 128 MiB disk; 120 s per SSH command | 4 GiB |
| D | 3600 s per matrix | one 1-vCPU durable guest at a time, 512 MiB RAM; 600 s per durable boot | 8 GiB |
| Total | 43200 s serial ceiling | one QEMU total; 4 GiB host forecast per in-flight case | **24 GiB** |

The runner uses `timeout 3600 nice -n 15 prlimit --as=8589934592 --` for each
host build/test command and `CARGO_BUILD_JOBS=3`; the longer outer guest timeouts
above apply only to the admitted native producers. Before every allocation and
again immediately before each launch, record `df -B1 / /data`, `df -i / /data`,
current QEMU processes, load, and the run-root allocation. Require at least
64,424,509,440 free bytes on **each** filesystem after the group's forecast,
no foreign QEMU, load at most 10, and no more than 24 GiB new allocation in
total. Refuse rather than serializing silently, reducing RAM, deleting another
tenant, or exceeding these limits. One product nonpass ends the affected group;
any kernel distress ends the whole occurrence. There is one diagnostic evidence
fetch, no live retry, and no expansion into crash/power-cut or performance work.

## Frozen roots and genuinely host-only preparation

Use a clean candidate checkout `$PLATFORM`, disposable kernel clone
`$KERNEL_RUN`, Utils checkout `$UTILS`, and fresh occurrence root `$RUN`. Define
`OUT=$RUN/out`, `EV=$RUN/evidence`, `BUILD=$RUN/build`, `STAGES=$RUN/stages`,
`CPORTS_BUILD=$BUILD/cports`, and `ABSD_QEMU='qemu-system-x86_64 -cpu
max,vendor=GenuineIntel,+rdrand -smp 1 -m 512M'`. `$OUT` and `$EV` must not
exist initially. Set `CARGO_TARGET_DIR=$BUILD/cargo` and `CARGO_BUILD_JOBS=3`.
The following commands are host-only; **do not call `scripts/check-all.sh`**,
whose core launches guests:

```sh
cd "$PLATFORM"
scripts/provenance.py check
python3 -B -I scripts/test-ports-collection.py
python3 -B -I scripts/userland-matrix-selftest.py --work "$OUT/selftest-userland"
scripts/build-picolibc.sh
ABSD_CKIT_BUILD="$BUILD/ckit" scripts/build-c-kit.sh
ABSD_CKIT_BUILD="$BUILD/ckit" ABSD_CPORTS_BUILD="$CPORTS_BUILD" \
  ABSD_USERLAND_BUILD="$BUILD/userland" scripts/build-ports.sh
scripts/check-posix-host.sh
ABSD_CKIT_BUILD="$BUILD/ckit" ABSD_CPORTS_BUILD="$CPORTS_BUILD" scripts/build-posix.sh
ABSD_CKIT_BUILD="$BUILD/ckit" ABSD_CPORTS_BUILD="$CPORTS_BUILD" \
  ABSD_CPORTS_UPSTREAM="$BUILD/upstream" scripts/stage-cports.sh
ABSD_CKIT_BUILD="$BUILD/ckit" ABSD_CPORTS_BUILD="$CPORTS_BUILD" \
  ABSD_CPORTS_UPSTREAM="$BUILD/upstream" scripts/build-cports.sh
python3 -B -I scripts/cports-matrix-selftest.py \
  --linux "$CPORTS_BUILD/linux" --work "$OUT/selftest-cports"
scripts/prepare-and-build.sh
ABSD_COMPAT_FAILURES=1 scripts/build-compat.sh
```

`scripts/build-ports.sh` must print `ABSD PORTS BUILT`; record all 31 installed C
and eight installed Rust hashes from `$PLATFORM/ports`. Record separate hashes
for `$PLATFORM/compat-commands/*`; same names and crate versions are not byte
identity. In particular, do not use compatibility `rg` evidence for the installed
stdin-patched `rg`.

Build the ordinary C-kit stages and the foreground-enabled Neatvi stage
separately. `$DISTFILES` is the verified read-only pin layout from
`docs/PORTS-COLLECTION.md`:

```sh
for entry in sponge minigzip lua awk cal tsort fold cols rev mktemp pathchk basename sha512sum yes dd sha1sum; do
  python3 -B -I scripts/ports-collection.py build "$entry" \
    --target x86_64-unknown-absd --kit "$BUILD/ckit/kit" \
    --distfiles "$DISTFILES" --output "$STAGES/$entry" || exit 1
done
ABSD_C_FOREGROUND=1 ABSD_CKIT_BUILD="$BUILD/neatvi-ckit" scripts/build-c-kit.sh
python3 -B -I scripts/ports-collection.py build neatvi \
  --target x86_64-unknown-absd --kit "$BUILD/neatvi-ckit/kit" \
  --distfiles "$DISTFILES" --output "$STAGES/neatvi"
```

Record each printed manifest digest in `$RUN/stage-sha256.tsv` and run
`scripts/ports-collection.py verify "$STAGES/$entry" "$digest"` for all 17.
Verify the ordinary and Neatvi `kit/BUILT-FROM` records differ by exactly the
`c-foreground 1` feature, not by an unstated source change. Compare stage ELFs
with Group A/B consumers; unequal bytes require separate execution.

For Markdown, use fresh `$BUILD/markdown-stage`, `$BUILD/markdown-absd`, and
`$BUILD/markdown-linux` exactly as `compat/native-markdown/README.md` specifies:

```sh
ABSD_PROFILE=core scripts/stage-library.sh
python3 compat/native-markdown/prepare.py --stage "$BUILD/markdown-stage"
scripts/build-native-app.sh \
  "$BUILD/markdown-stage/absd/pulldown-cmark-0.13.4/Cargo.toml" \
  pulldown-cmark "$BUILD/markdown-absd"
python3 compat/native-markdown/prepare.py --stage "$BUILD/markdown-stage" --check
mkdir "$BUILD/markdown-commands" "$BUILD/markdown-linux-commands"
cp "$BUILD/markdown-absd/pulldown-cmark" "$BUILD/markdown-commands/"
cp "$BUILD/markdown-linux/release/pulldown-cmark" "$BUILD/markdown-linux-commands/"
```

The Linux Cargo command in that README is also required and uses
`CARGO_TARGET_DIR=$BUILD/markdown-linux`. Freeze `$RUN/frozen-inputs.sha256` over
all runner sources, fixtures, expected files, images/ISOs, kits, staged ELFs, and
manifests. Keep Linux executables out of ABSD images.

## Mandatory evidence and log judgment

Before launch, write one `$EV/<group>/expected-logs.txt` per producer from its
offline import plan. It names `matrix.log`, wrapper/driver stdout and stderr,
every expected `*.serial.log`, captured worker output, status files, and shutdown
logs. The list itself is hashed in `frozen-inputs.sha256`. Missing, empty,
duplicate, unlisted, or unreadable logs prevent PASS. Copy the complete producer
output into `$EV` **before any wrapper cleanup**. Do not use
`scripts/run-compat-probe.sh` for D because it deletes its matrix directory on
success; use the direct commands below. B likewise uses one direct matrix run,
not repeated `run-cports.sh` prefixes that delete prior matrices.

Scan every retained serial and worker log, including importers and shutdown, for
`ABSD PANIC` and `KERNEL FAULT vector=`; both literal markers are bound to kernel
`54a0a9efa:src/main.rs` and to `scripts/userland-log-scan.py:5`. Any hit is a
nonpass. `DURABLE WORKLOAD FAILED`, `init: FAILED`, `MACHINE STOP`, `ACPI S5
POWEROFF FAILED`, an absent expected terminal marker, a nonzero producer status,
or an unlisted refusal is also a nonpass. Route-specific success requirements
are:

- A: `ABSD USERLAND GUEST OK`, zero defects, `USERLAND LOG SCAN OK`, and clean
  stock shutdown. The scanner and manifest contract are implemented by
  `scripts/run-userland-matrix.sh:77-86` and `scripts/userland-log-scan.py`.
- B: `CPORTS MATRIX OK`, `CPORTS SHELL OK` with `defects=0 limits=0`, every
  selected case observed, and `FSD SHUTDOWN FINALIZED status=0`. The matrix
  accounting/terminal rules are at `scripts/cports-matrix.py:2433-2460`; clean
  halt is defined at `scripts/ssh_absd.py:624-639`.
- C: the carrier's `RESULT.json` has every case and clean stock shutdown, with
  `FSD SHUTDOWN FINALIZED status=0` and stopped-disk verification.
- D: `DURABLE WORKLOAD OK`, `DURABLE status=0 frames=0 processes=0 cells=0
  pipes=0`, and `COMPAT MATRIX OK`; these are judged by
  `scripts/exec-matrix.py:230-246,281-298` and `scripts/compat-matrix.py:127-156`.

Expected command refusals are case results, not global patterns: each must match
its frozen status/stdout/stderr and any file effect. The new `dd` overflow cases
and `sha1sum` malformed/read-error cases below expect status 1 with no success
output. They never excuse a kernel, worker, SSH, import, or shutdown refusal.

After each producer, retain and hash all raw logs before examining summaries.
Fetch remote evidence, if the steward selected a remote execution host, with one
read-only `rsync --archive --checksum` into `$EV/fetched`; no remote cleanup is
part of fetching. Verify `sha256sum -c fetched.sha256` locally and compare the
run identity, source revisions, artifact hashes, case list, and terminal records.
Retain the complete raw set independently of any parsed receipt.

## Group A: installed C userland and exposure

Use the full accounted profile once, without `ABSD_USERLAND_ONLY`:

```sh
ABSD_KERNEL_RUN="$KERNEL_RUN" ABSD_USERLAND_PLATFORM="$PLATFORM" \
ABSD_USERLAND_WORK="$OUT/group-a" ABSD_USERLAND_PROFILE=accounted \
ABSD_UTILS_SOURCE="$UTILS" \
  timeout 18000 scripts/run-userland-matrix.sh
mkdir -p "$EV/group-a"
cp -a "$OUT/group-a/." "$EV/group-a/"
```

This covers all 31 `PORTS.tsv` C utilities, their pins/divergences, repeat and
resource checks, and the demo. Then run the existing native command matrix for
catalog presence/manuals into `$OUT/group-a-catalog` and retain it under
`$EV/group-a`. Catalog presence is not semantic coverage. Any unreached utility
is `not-run`. Installed Rust behavior remains open as stated above. If the
installed sponge digest differs from the private sponge stage, Group C must run
the stage separately.

## Group B: C ports and shared POSIX runtime

Run one matrix with repeated selectors. `scripts/cports-matrix.py:2480` uses
append semantics, and `cports/cases.tsv` determines execution order, so the
SQLite setup and effects stay in one boot. Do not use a broad `sqlite.` prefix.

```sh
mkdir -p "$OUT/group-b"
python3 -I scripts/cports-matrix.py \
  --work "$OUT/group-b/matrix" --absd "$CPORTS_BUILD/absd" \
  --linux "$CPORTS_BUILD/linux" --cases cports/cases.tsv \
  --upstream "$BUILD/upstream" \
  --only probe.env --only posix. \
  --only lua.all --only lua.recursion \
  --only zlib.example --only zlib.gzip-1m --only zlib.gunzip-1m --only zlib.pipe-gzip \
  --only sqlite.home --only sqlite.create-insert --only sqlite.index \
  --only sqlite.rollback --only sqlite.vacuum --only sqlite.system \
  --only sqlite.temp-nomem --only sqlite.excl-setup --only sqlite.readonly \
  --only sqlite.excl-busy --only sqlite.excl-release --only sqlite.speedtest1-5 \
  -- --kernel "$KERNEL_RUN" --platform "$PLATFORM" --qemu "$ABSD_QEMU" \
  --shell "$PLATFORM/commands/absd-sh" --boot-seconds 3600 \
  >"$OUT/group-b/matrix.log" 2>&1
mkdir -p "$EV/group-b"
cp -a "$OUT/group-b/." "$EV/group-b/"
```

Exactly 25 cases are selected: `probe.env`; six `posix.` cases; two Lua; four
zlib; and the 12 named SQLite cases. Existing pins require Lua's declared heap
limit, zlib independent formats/round trip/stream behavior, SQLite database
integrity, lock refusal/release, and speedtest1's verification hash. Add the
private-stage Lua syntax-error refusal and writable round trip and minigzip CRC
and unwritable-output refusals through Group C when their bytes differ from the
matrix products. The 8 MiB zlib cases, speedtest1-20,
`sqlite.excl-concurrency-loss`, and all crash/power-cut cases are excluded and
remain uncleared.

## Group C: maintained private stages and interactive tools

The carrier lineage is exactly `dc648618015b664e65bf62d2d748892d997d3f12`
(`lane/collection-cohort-stock-runtime-268-20261123`), packet `CARRIER.tar`
SHA-256 `2c876c5ff058eb9b8334300352f7b058e40dbd91084f0423da69729c16220c87`.
That carrier has only four hard-coded cases and old source hashes; it is not
sufficient unchanged. Before admission the steward must freeze a descendant
carrier commit rebound to `CANDIDATE` and all 17 stage manifests, with the cases
below and no installer/package activation. Record that exact commit and carrier
archive SHA-256 in the admission; absence of either leaves every Group C row
`not-run` and blocks Group C admission. Offline replay must pass its real stock
installer/import planner and negative controls before any guest launch.

Use its existing interfaces, not a second lifecycle runner:

```sh
mkdir -p "$OUT/group-c"
python3 -I -B "$CARRIER/replay_plan.py" "$PLATFORM_BASE" "$KERNEL_SOURCE" \
  "$UTILS" "$BOOT_ARCHIVE" "$STAGES" --platform-bundle "$CANDIDATE_BUNDLE" \
  --stage-root "$OUT/group-c/stage"
ABSD_PROFILE=core ABSD_RELEASE_ID=dev ABSD_GUEST_RAM=512M \
ABSD_UTILS_SOURCE="$UTILS" ABSD_KERNEL_SOURCE="$KERNEL_SOURCE" \
  python3 -I -B "$CARRIER/driver.py" "$OUT/group-c/stage" "$STAGES" \
  --operator-key "$RUN/identity/operator" --work "$OUT/group-c/work"
mkdir -p "$EV/group-c"
cp -a "$OUT/group-c/." "$EV/group-c/"
```

The rebound driver imports explicit stage paths into a private writable operator
directory and retains raw status/stdout/stderr for every command. It must bind
fixture bytes and these expected outcomes in source, not infer success from a
zero aggregate alone:

- sponge: same-file and new binary round trips; missing parent status 1 and no
  scratch residue.
- cal: fixed February 2000 and September 1752 bytes from its host pin; invalid
  month status 1.
- tsort: pinned ordered graph bytes; cycle and malformed input status 1 with a
  diagnostic.
- C fold: pinned byte/`-s` wrapping, over-width character behavior, and missing
  input status 1; never substitute Rust fold.
- cols: pinned width/UTF-8/ragged output and zero-width status 1.
- rev: pinned UTF-8/named-file bytes and read-error status 1.
- mktemp: distinct empty file/directory effects and supported modes; missing
  parent and cleanup failures status 1; `-u` leaves no path.
- pathchk: valid status 0; nonportable, overlong, leading-option, empty, and
  file-as-directory cases status 1.
- C basename: pinned suffix/empty-path/empty-suffix bytes; never substitute
  Rust basename.
- sha512sum: independently computed binary digest, two-space `-c` success, and
  changed-file status 1.
- yes: finite pipeline bytes and a closed-output status 1; terminate the bounded
  consumer before cleanup.
- dd: all `cports/sbase/test-dd.py` cases on the exact stage. In particular,
  `ibs=1 obs=4 seek=1 count=1 conv=notrunc` changes `abcdefgh` to `abcdXfgh`;
  without `notrunc` it produces `abcdX`. Invalid sizes and skip/seek/size
  overflow return 1 before changing the destination.
- sha1sum: all `cports/sbase/test-sha1sum.py` cases. The independent listing is
  exactly 40 lowercase hex digits, two spaces, then `file name`; success prints
  `file name: OK\n`. Changed payload, empty/unreadable listing, odd/nonhex
  digest, and ` *` binary-marker syntax return 1 with no OK line.
- One True Awk: independently pinned field/regex/floating-point/program-file
  and redirection bytes; syntax error and division by zero status 1; `system`
  and `popen` take their explicit runtime refusal.
- Neatvi: managed-terminal new/existing-file edit-save-reopen, exact saved bytes,
  quit-without-save preservation, unwritable-target status 1, terminal/shell
  restoration, and clean halt. No reboot, persistence, or ACPI S5 claim.

Lua and minigzip use Group B only on byte-identical ELFs; otherwise run their
syntax/file and CRC/output refusals here. Every other stage needs at least one
positive and one refusal result. Record per-entry results, all fixture hashes,
and stopped-disk effects. No physical terminal action is needed; the existing
managed PTY carrier owns interaction.

## Group D: compatibility fixtures and Markdown

Build and hash the compatibility executables in the host phase, then call the
matrix directly so no successful wrapper deletes evidence:

```sh
mkdir -p "$OUT/group-d"
python3 -I scripts/compat-matrix.py --kernel "$KERNEL_RUN" \
  --importer "$PLATFORM/fixture-import.elf" --launcher "$PLATFORM/compat-launch.elf" \
  --commands "$PLATFORM/compat-commands" --linux "$PLATFORM/compat-linux" \
  --compat compat --expected compat-expected.txt \
  --work "$OUT/group-d/compat" --qemu "$ABSD_QEMU" \
  >"$OUT/group-d/compat-matrix.log" 2>&1
python3 -I scripts/compat-matrix.py --kernel "$KERNEL_RUN" \
  --importer "$PLATFORM/fixture-import.elf" --launcher "$PLATFORM/compat-launch.elf" \
  --commands "$BUILD/markdown-commands" --linux "$BUILD/markdown-linux-commands" \
  --compat compat/native-markdown --expected compat/native-markdown/expected.txt \
  --work "$OUT/group-d/markdown" --qemu "$ABSD_QEMU" \
  >"$OUT/group-d/markdown-matrix.log" 2>&1
mkdir -p "$EV/group-d"
cp -a "$OUT/group-d/." "$EV/group-d/"
```

The first run covers the ten `run` rows in `compat/programs.tsv`, with eight
agreeing programs plus `b3sum` and `jsonxf` as pinned by the fixture. `b3sum`'s
thread refusal and `rg -j2` remain declared divergences, not successful hashing
or parallel execution. These results name compatibility ELF hashes only; the
eight installed Rust rows remain open. The second run requires all 12 Markdown
cases, including invalid-option and broken-reference refusals, with no
divergence. Neither direct filesystem fixture establishes served FSD/SSH
integration. The nine expected build-failure rows are host-only expected
refusals and have no native binary to qualify.

## Receipt, acceptance and retirement

Write one immutable completion record for the occurrence with schema version,
run/execution identity, full source/image/artifact hashes, exact carrier commit,
selected cases and per-utility outcomes, launch counts, timeouts, resource high
water, evidence hashes, custody/retirement, caveats, and `recommended_next`.
Include every `PORTS-STATE.md` utility as `qualified`,
`declared-divergence-observed`, `expected-build-refusal`, `not-run`, or
`nonpass`. Preserve P4's two integration-only NOT_RUN platform-gate rows as
unrelated unless separately admitted.

The independent reviewer checks raw evidence against this plan before the
steward promotes individual current artifacts. After evidence fetch and hash
verification, the runner removes the occurrence private key, host trust, and
live fixture processes; the storage owner retires only occurrence scratch whose
retention condition has ended. Record each action and then read back `pgrep -af
qemu-system-x86_64`, the identity/trust paths, and scratch paths. Require zero
live occurrence guests and no occurrence credential residue; foreign guests are
reported, never killed. Retain the frozen plan, exact replay inputs, manifests,
raw evidence, and receipt under steward custody.

There is no whole-POSIX, GNU, package-management, installation, durability,
performance, hardware, installed-Rust, or release claim from this bounded run.

## Separate compatibility experiments

The [negative capability suite](docs/NATIVE-NEGCAP.md) has its own
machine, observations and review boundary. Its results cannot supply
missing observations for this ports plan.
