# Remaining gaps and non-claims

## Verification boundary

The unmodified `scripts/check-all.sh` is not host-only: its core path launches
QEMU matrices. It was not run under this lane's no-QEMU restriction. The
exact-tip changed-surface prehandoff at `3e9b970c3b1d` and focused host builds
are reported separately; they are not relabeled as the full gate. Its 16 PASS
rows and three integration-only NOT_RUN rows do not discharge the two nested
native commands left to faithful replay by P4-HOST.

## Native qualification

- No exact c8df1ee5c or new `dd`/`sha1sum` artifact has native qualification.
  Historical passes cover only their named old binaries and cases. “None
  located” in PORTS-STATE.md means no qualifying receipt was found in the
  reviewed records; it is not a claim that the program never executed.
- NATIVE-PLAN.md is unexecuted. Preview 4 publication, steward admission,
  offline apparatus validation, independent review, and exact artifact binding
  are prerequisites. The two prior native apparatus nonpasses and native brake
  remain unchanged. The maintained-ports board row is RUNNING for host work only;
  it does not admit native execution.
- The private collection carrier must be rebound and validated offline before
  Group C. Neatvi persistence/reboot is outside the minimal plan. Destructive
  SQLite crash/power-cut cases, zlib 8 MiB repetition, and speedtest1-20 are not
  cleared by the minimal plan.
- Expected build-failure crates remain unavailable. `b3sum`'s native thread
  refusal is not successful hashing; `rg -j2` is not parallel execution.
  Compatibility results bind only their separately built ELFs. All eight
  installed Rust behavior rows, especially the stdin-patched installed `rg`,
  remain open until the exact installed bytes are exercised.

## Build and host evidence

- P4-HOST rebuilds the installed C/Rust ports at c8df1ee5c, but does not build
  every older private collection stage, every C-port fixture, or the separate
  Markdown application. This lane built the two new stages, not all older
  private stages. Their current build status is therefore not rounded up from
  recipe presence or old two-round builds.
- Host `dd` controls cover output-block seek/truncation, `notrunc`, binary
  slices, and pre-effect arithmetic refusals in the pinned operand subset. They
  do not establish GNU dd options or native behavior. `sha1sum` controls cover
  only independent two-space text listings, exact 40-digit syntax, and readable
  nonempty listings; binary-marker and GNU parity are not claimed. SHA-1 is not
  collision resistant, and host controls are not native behavior.
- Known limit: when the only well-formed `sha1sum -c` record names an unreadable
  file, the patched shared reader skips it before incrementing its valid-record
  count. Status 1 is correct, but the additional "no properly formatted checksum
  lines found" diagnostic is misleading in that case.
- Known limit: nonoverflowing sizes that cannot be allocated, such as `obs=2^62`
  or `bs=1T`, still open and truncate the destination before allocation fails.
  GNU `dd` behaves the same way. The pre-effect guarantee covers arithmetic
  overflow refusal, not every later allocation failure.
- Follow-up: `sha512sum` shares sbase `libutil/crypt.c`, but `build.sh` applies
  the listing patch only for `sha1sum`. Staged `sha512sum` therefore retains the
  pristine empty/unreadable-listing success and digest-length behavior; this is
  outside the #296 correction and remains unpatched.
- The round-1 clean stage manifests bind platform commit
  `64d772304bfc920d6265196220accf36e9f514eb`, not `eed182ad6`. Their ELFs are
  superseded by the round-2 behavior patches and are not current candidates.
  Manifests bind source, kit, archive, ELF, notices, modes, and toolchain; they
  do not authenticate transfer, install the stage, or qualify execution.
  Round-2 clean staging was skipped under the `/data` reserve. Round 3 built
  both patched stages at `035cb57982943d4e0204ee1e50e929367d8a9b20`, with two
  matching target rounds and verified manifests. Current `dd` and `sha1sum`
  manifest hashes are `afe69f59e2bea06e3792362306d82f3121124812e43468fc14020d45aced655c`
  and `7788c540d9b3dca8fce71efd8343efc555b214e34d7b05af87e126c07a477f7c`.
  These are host-built artifact identities, not native execution evidence.
- The provenance run used the recorded source archive and registry inputs.
  Its own O2/O3/O4/O5/composition limits remain, and #121/publication decisions
  are unchanged.

## Evidence discharge and blocked promotion

The integration steward owns promotion decisions; the independent reviewer owns
comparison of the cited evidence with each claim. The boundaries are:

- Installed C/Rust builds at c8df1ee5c are discharged only by P4-HOST's exact
  fixed-point `p2-build-ports.log` (`PORT INSTALLED` through `ABSD PORTS BUILT`).
  This is host build evidence. Native promotion is blocked on the exact artifact
  cases in NATIVE-PLAN.md; unobserved private collection ELFs remain open.
- Current-pair C runtime evidence is limited to the P4 deck's `ABSD C KIT OK
  embedded=7 shell=29 shell_defects=0`. It does not discharge every adapter
  facility, older Stage 2 defects, private stages, or native qualification of a
  new ELF. Those rows remain blocked on their named occurrences.
- Historical native passes retain their original producer and case scope.
  Stage 2's two printed defects prevent a defect-free claim despite `CPORTS
  MATRIX OK`; Neatvi R4 has S5 unobserved; the Lua two-version upgrade has only
  offline carrier evidence and a live nonpass, not a passing live occurrence.
  None promotes c8df1ee5c or this lane's bytes.
- Round-2 `dd` and `sha1sum` host controls discharge only their named Linux
  behavior regressions. Native promotion remains blocked on exact staged-ELF
  execution and complete serial/worker evidence under NATIVE-PLAN.md.

## Delivery and maintenance

- `dd` and `sha1sum` are explicit private-stage invocations only. No operator
  `/bin` selection, PATH profile, package artifact, installer, or reversible
  session selection was added. #267 retains `patch`; #269 retains package
  management. No #296 GNU environment is claimed.
- No source upgrade or later-toolchain maintenance experiment was performed.
  The previous known-good recipe/artifact remains the rollback input for the
  additions because no installed state changed.
- The *sbase* `du` implementation, `which`, and other utilities with real `*at`,
  metadata, process, link, terminal, or identity prerequisites remain unported.
  The native `du` command already ships and is a different implementation. The
  sbase demand table is not a shipment promise.
