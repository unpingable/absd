# Served init headroom record: binding and freshness

`budgets/served-init-headroom.toml` holds one entry per FSD mode: `[legacy]`
(`ABSD_FSD_ACCOUNTED=0`, what non-served durable images such as importer and
`net fsd` steps build with) and `[accounted]` (`ABSD_FSD_ACCOUNTED=1`, the
platform's served default since 83ff3761). Each entry comes from its own E24
census of a served image built in that mode (the legacy census selects
`ABSD_FSD_ACCOUNTED=0` explicitly, since only a served boot completes a
census) and is bound to the exact build that census measured, the way deck
evidence is bound. `scripts/generate-init-headroom.py` writes the entry for
the census identity's mode and keeps the other entry unchanged. Besides the
figures each entry names
`measured_kernel`, `measured_platform`, `measured_features` (the census build's
kernel features, including the census-only `e24-init-census`),
`fsd_accounted` (the `ABSD_FSD_ACCOUNTED` mode), `identity_sha256` (the census
runner's `context/identity.json`), and the hashes of the census ISO, kernel ELF
and init ELF. `scripts/generate-init-headroom.py` writes these from the
runner's identity and refuses captures it cannot bind to it: each serial needs
the runner's `NAME.validation.json` naming that serial's hash and the
identity's hash; the identity must name the checkout the generator runs in
(HEAD, tracked files clean but for the record), the platform commit, a census
feature set, the mode and all three image hashes. Old captures under a new
kernel are refused.

## Freshness is judged at landing

The landing gate runs, in a controlled environment and not under make:

```sh
make init-headroom-check INIT_HEADROOM_CHECK_DIR=<scratch>
env -i PATH=/usr/bin:/bin python3 -B -I scripts/check-init-headroom-identity.py --platform /path/to/platform
```

The first runs the real `build.rs` in its `--check-served-init-headroom` mode
(the record parses and the headroom derivation holds; no images, no guest).
The second compares each record entry with the source-default profile: what
the platform's `scripts/served_kernel.py` `main()` hands make with no flags for
a served image (`DURABLE_OPTIONS=served`) and for a non-served durable image
(`DURABLE_OPTIONS=net fsd`), captured without running make. That gives the
features and, where the platform declares them (platform 83ff3761 on:
accounted for served images, legacy for the rest), the modes the source
default builds; a platform that declares none falls back to `build.rs`'s own
`ABSD_FSD_ACCOUNTED` default. Every such mode needs an entry. It reports
CURRENT only when every source-default mode has an entry and, for every entry:

- the kernel tree equals `measured_kernel` except for the record itself (a
  census lands as a record-only commit on top of what it measured);
- the Platform tree is clean and either supplies the original measurement's
  exact source or a matching [build-only replay](#compare-the-built-census-images);
- `measured_features` less `e24-init-census` equals the source-default
  features;
- `fsd_accounted` equals the entry's own mode (`[legacy]` 0, `[accounted]` 1);
- the kernel and init ELF hashes are recorded and equal any `--image
  ENTRY.kernel=ELF` / `--image ENTRY.init=ELF` given for that entry (images of
  a census rebuild);
- the census receipt the entry cites (`evidence`, relative to
  `--evidence-root`, default `evidence`) has the recorded
  `evidence_sha256` and names the entry's measured build;
- under the receipt's directory are the two captures the receipt names by
  `serial_sha256`, each with its runner `.validation.json` (a validated
  collection of that capture against the receipt's identity), and the runner
  `identity.json` whose sha256 is the receipt's `identity_sha256`;
- the generator's own extraction of those captures, under its census rule
  (two distinct captures, one `admitted_used`), gives back the receipt byte
  for byte, and the generator's figures from them (`ram_mib`,
  `admitted_used`, the three peaks, `margin`, `headroom`) are the entry's.
  The receipt's boot summaries are never trusted on their own: an edit of the
  figures, of the summaries, of `ram_mib`, or a boot listed twice, is STALE.
- everything it reads lies inside `--evidence-root`: `evidence` is a relative
  path with no `..` component, and the receipt, both captures, their
  validation files and the identity resolve (symlinks followed) inside the
  resolved root. On the landing route that root is the pinned, re-hashed
  `init-headroom-evidence` input set, so an entry cannot cite evidence the
  pin does not hold.

The record is parsed at least as strictly as `build.rs` (exact headings,
`key = value` lines, no repeated or unknown key, every key present, figures
bare integers, every other value a quoted string); any format fault is
record-wide: STALE, and no entry is reported CURRENT.

It prints one `ENTRY [name] ... CURRENT|STALE` line per entry.

STALE (exit 1) means one of these comparisons failed. A changed kernel tree,
source-default profile, or replayed image requires a fresh census at the
candidate pair. Supply the pinned build-only replay when it is missing.
NOT JUDGED (exit 2) means a listed override variable,
even empty, is present in the checker's environment (below), or the checker
cannot resolve the source-default profile: `served_kernel.py` refuses it or
does not hand make exactly one feature set and at most one `0`/`1` mode, or,
where the platform declares no mode, `build.rs`'s fallback cannot be read.

As a best-effort diagnostic, not part of the guarantee, the checker exits 2
(NOT JUDGED) naming the variable when its own environment carries a known
override channel, set at all (even empty): `ABSD_FSD_ACCOUNTED`,
`EXTERNAL_KERNEL_FEATURES`, `MAKEFLAGS`, `MFLAGS`, `MAKEOVERRIDES`,
`GNUMAKEFLAGS`, `MAKEFILES`, `SERVED_FLAGS`, `ABSD_SERVED_FAULT_QUALIFICATION`.
That list cannot be complete, which is why the gate uses `env -i`.

### Compare the built census images

The census producer records the actual init ELF and containing kernel ELF.
The kernel ELF embeds the Platform service programs. The workload also
executes programs and reads data installed on the durable disk. The producer
derives `payload/files.tsv` from the same import plan that builds that disk,
including files delivered in multiple parts. Each row records the SHA-256 of
the complete file and its physical guest path. The runner checks these rows
against the disk before the measured boots.

The runner identity seals the raw manifest as `disk_files_sha256`. The gate
compares the guest paths and content hashes in both sealed manifests,
including installed commands, manuals, login files, site files and Utils
outputs. Per-job enrollment at `/ssh/authorized_keys` and `/ssh/local-login`
uses fresh bytes. The gate checks both paths and compares the
`enrollment_file_sizes` recorded by the runner. The identity also seals the
Utils revision as `utils`, the console consumer and validator digests, and
the prebuilt Platform ELF digests, including the disk importer.

`census_boot_inputs_sha256` covers the complete file tree supplied to the
served census ISO build, including GRUB configuration, kernel arguments and
any staged modules. The original ISO digest still identifies each emitted
artifact. Replays compare the staging inputs because ISO packaging adds
occurrence-specific metadata. The pinned build environment supplies GRUB and
its boot media support files. A tests or documentation change can reuse
both measurements when it leaves all of these inputs equal in both modes.

`measured_platform` identifies the original capture. A clean Platform checkout
at that revision can use the original evidence directly. To carry a record
forward to another revision, run the measurement's approved producer on the
pinned dev environment in build-only mode, with a clean candidate Platform
checkout and freshly built Platform outputs. With the existing test host
producer, invoke `bash census-run.sh JOBROOT` with no `--launch`. Start from the
entry's `measured_kernel`, use its exact census features, FSD mode and lab
interim record, and use fresh target directories. Check the original
`lab_interim_sha256` against the replay. Preserve the measured workload and
external-input settings. Use the measured run's source and input pins for
the other components.

The integration steward produces one replay per recorded mode when a clean
candidate Platform revision needs to carry a measurement forward. The steward
verifies the producer and pins the evidence set before using it as a gate
input. Retain the measured `bundle/payload/files.tsv` beside the measured
runner's `bundle/context/identity.json` in that same evidence set. An older
receipt without the new identity fields remains usable at the exact measured
Platform revision. A fresh measurement is needed to carry it across revisions.

Add these four files from each successful build-only occurrence to a fresh,
hashed version of the existing `init-headroom-evidence` input set. Use the two
ELF paths named in its `BUILD-COMPLETE.json` and the manifest from its
`bundle/payload/files.tsv`.

```text
platform-rebuilds/<candidate Platform HEAD>/<entry identity_sha256>/BUILD-COMPLETE.json
platform-rebuilds/<candidate Platform HEAD>/<entry identity_sha256>/absd-kernel
platform-rebuilds/<candidate Platform HEAD>/<entry identity_sha256>/init.elf
platform-rebuilds/<candidate Platform HEAD>/<entry identity_sha256>/files.tsv
```

The gate requires `PREPARED_NO_QEMU`, checks the replay's candidate revision,
measured kernel revision, exact features, mode and lab interim digest. It
hashes the ELF bytes against the build and census records, checks each
manifest against its own runner identity, and compares the workload inputs.
The candidate revision identifies which checkout produced the witness.
The measured revision remains the provenance of the original boots. The
steward keeps the replay and measured inputs available for as long as the
landing evidence pin uses them.

### Scope of CURRENT

CURRENT means exactly: source-default profile; build environment not judged.
The census used the same tracked kernel tree except for its budget record
and the source-default served profile, with the Platform identity established
by the original checkout or a matching workload replay. A build run with environment or make
overrides (an accounted-mode, SMP or fault-qualification profile, extra
makefiles) may differ from that profile and is not judged. It assumes, without
checking, that builds use the pinned dev-env toolchain image. It does not
claim:

- byte equality of the served images: the census image carries the
  census-only feature and a lab interim record, so the served build always
  differs from it;
- the caller-supplied input bytes the platform writes for an image build and
  the kernel embeds in init (`EXTERNAL_INPUT`, `ABSD_EXTERNAL_INPUT_EMBED`).
  These are chosen per image build, after landing, and the gate cannot see
  them, so they are named outside the claim rather than refused here;
- the bytes of arbitrary prebuilt ELFs or operator files supplied to a later
  deployment. The identity includes the installed files for the measured
  census workload;
- the toolchain, which is assumed to be the pinned dev-env image, not checked.

## What the build checks

`build.rs` checks only what its own inputs show: every entry's schema and
derivation, and that init's construction charge does not exceed the measured
ownership at admission in the entry for the build's own `ABSD_FSD_ACCOUNTED`
(external-build, images with a file server). An e24-headroom build whose mode
has no entry is refused; it never falls back to the other mode's entry. The
headroom init admits also comes from its own mode's entry. It runs no git and
compares no identity, so plain source snapshots build. Do not treat a
successful build as evidence the record is current.
An entry labelled `LAB BOOTSTRAP` or with an all-zero `evidence_sha256` (the
census runner's lab-only interim record) is refused by every build except the
census build itself (kernel feature `e24-init-census`).
`build-script --check-served-init-bound INIT_ELF` (host only) runs that
construction-charge check on one init ELF in the mode `ABSD_FSD_ACCOUNTED`
selects.

`make init-headroom-check-host-test` runs the record check in a plain source
tree (no git) with the per-mode construction bound on synthetic init ELFs (a
legacy image passes against its own entry though it exceeds the accounted
one; an over-bound image refuses in either mode; a mode without an entry
refuses), the generator's binding refusals (old captures under a new
  kernel, uncommitted kernel change, an unvalidated capture, another identity,
  missing mode or image hashes) and the gate's refusals on synthetic trees.
  The replay fixtures compile genuine host ELFs. A tests/docs change leaves
  both equal. A transitive service input changes the containing ELF while
  init stays byte-identical.
`make hostile-kill-refusals-host-test` separately checks the test-init probe's
actual kill-argument predicate against the actual ABI decoder, preserving its
valid-mode bad-handle control and rejecting the stale expectation.

A record with changed measured build inputs requires a real `e24-init-census` measurement in the declared
minimum environment. Preserve raw admission, peak and retirement records,
source and image identities, feature set, workload and evidence hash. The
development headroom path changes the init image; a fixed-total census is not
automatically evidence for that path. A lab-only bootstrap must be separately
identified and admitted, and never presented as a new measured budget. Update
the canonical record only from accepted measurement evidence.
