# ABSD C ports collection

The platform owns the collection recipes. The same commands build and verify
all seventeen entries.

| Entry | Recipe and sources | Delivery | Architectural coupling |
| --- | --- | --- | --- |
| `sponge` | [sbase pin](../userland/PIN), [sponge patch](../userland/patches/sponge-absd.patch), [userland Makefile](../userland/Makefile), [stripped ELF pin](../userland/PORTS.tsv) | Fixed-image input through the existing `build-ports.sh` selection. The #267 native candidate has separate evidence. | Conventional Unix C with the ABSD POSIX adapter. Scratch creation and unlink require a writable current directory. See [sponge(1)](../man/sponge.1). |
| `minigzip` | [zlib pin](../cports/programs.tsv), [zlib Makefile fragment](../cports/build/zlib.mk). Compiles pristine upstream zlib and `test/minigzip.c`. | Standalone staged ELF from the existing C ports runtime fixture. The operator image has no collection-driven selection for this entry. | Conventional Unix C with the ABSD POSIX adapter. Stream operations use file descriptors. Named-file operations require create, write and unlink in the case directory. |
| `lua` | [Lua pin](../cports/programs.tsv), [Lua Makefile fragment](../cports/build/lua.mk) | Standalone Lua 5.4 interpreter | Ordinary script and file I/O use the C kit and POSIX adapter. The stage includes the upstream MIT notice extracted from the pinned `src/lua.h`. |
| `neatvi` | [Neatvi tag 17 pin](../cports/neatvi/PIN), [managed recipe](../cports/neatvi/README.md) | Optional private visual editor | Uses the existing supervised foreground-key lease and POSIX file operations. Exact staged builds carry their own runtime identity. |
| `awk` | [One True Awk pin](../cports/awk/PIN), [recipe notes](../cports/awk/README.md), [collection recipe](../cports/awk/build.sh) | Stock image and standalone stage | Conventional Unix C with the ABSD POSIX adapter. The parser is generated on the host by Berkeley Yacc. `system` and pipes to commands are refused by the shared POSIX runtime. |
| `cal` | [sbase pin](../userland/PIN), [positive columns patch](../cports/sbase/cal-positive-columns.patch) | Standalone stage | Explicit month and year select a fixed calendar. Omitting a year uses guest civil time. |
| `tsort` | [sbase pin](../userland/PIN), [shared recipe](../cports/sbase/build.sh) | Standalone stage | Reads dependency pairs from stdin or one file. Check exit status before using the output. |
| `fold` | [sbase pin](../userland/PIN), [wrap patch](../cports/sbase/fold-forward-progress.patch) | Standalone sbase stage | Wraps stdin or named files. `-s` prefers blanks and `-b` counts bytes. An indivisible character or tab can exceed the requested width. |
| `cols` | [sbase pin](../userland/PIN), [width patch](../cports/sbase/cols-bounded-width.patch) | Standalone stage | Vertical columns use explicit `-c` or `COLUMNS` in preference to the ABSD 65-column default. UTF-8 code points count as single cells. Ragged rows end at their last input cell. |
| `rev` | [sbase pin](../userland/PIN), [shared recipe](../cports/sbase/build.sh) | Standalone stage | Reverses characters within each input line from stdin or named files. |
| `mktemp` | [sbase pin](../userland/PIN), [directory cleanup patch](../cports/sbase/mktemp-dry-directory.patch) | Standalone stage | Uses the C kit and POSIX adapter for temporary names and atomic directory creation. The selected directory must be writable. `-u` removes the temporary file or directory before reporting its name. If cleanup fails, `-u` exits 1 without printing a path. Adding `-q` suppresses the diagnostic for either file or directory cleanup. |
| `pathchk` | [sbase pin](../userland/PIN), [shared recipe](../cports/sbase/build.sh) | Standalone stage | Checks ordinary or future pathnames. `-p` and `-P` check portable names and leading option characters. |
| `basename` | [sbase pin](../userland/PIN), [empty suffix patch](../cports/sbase/basename-empty-suffix.patch) | Standalone sbase stage | Prints the final pathname component and removes an optional nonempty matching suffix. An empty pathname prints a dot, including when the suffix is empty. The stock operator image uses Rust basename. |
| `sha512sum` | [sbase pin](../userland/PIN), [shared recipe](../cports/sbase/build.sh) | Standalone stage | Hashes binary stdin or named files. `-c` checks the named files against a recorded listing. |
| `yes` | [sbase pin](../userland/PIN), [write-error fix](../cports/sbase/yes-stop-on-write-error.patch) | Standalone stage | Writes repeated lines. A reported output error ends the process with a failure status. |
| `dd` | [sbase pin](../userland/PIN), [output-offset and overflow patch](../cports/sbase/dd-output-offset-overflow.patch), [shared recipe](../cports/sbase/build.sh) | Standalone stage | Copies binary streams and files with explicit block, skip, count and conversion operands. Output seeks use output blocks. Overflowing size and offset expressions are refused before destination effects. Record counts go to stderr. Only the pinned sbase operand surface is supported. |
| `sha1sum` | [sbase pin](../userland/PIN), [check-listing patch](../cports/sbase/sha1sum-check-listing.patch), [shared recipe](../cports/sbase/build.sh) | Standalone stage | Hashes binary stdin or named files for interoperability with existing SHA-1 manifests. `-c` accepts the legacy text form of exactly 40 hexadecimal digits, two spaces, then the pathname (`<digest>  <file>`); the common `<digest> *<file>` binary-marker form is refused. Every listing must be readable and contain at least one valid record. SHA-1 is not a collision-resistant security mechanism; use the existing SHA-256 or staged SHA-512 utilities for new security decisions. |

All entries target `x86_64-unknown-absd` using the platform's [C interface
and ABI 2](C-INTERFACE.md). The target compilation uses `absd-cc`, clang
18, LLD 17, the matching C kit and Picolibc sysroot, and the target POSIX
adapter. The zlib fragment supplies explicit feature defines from its
existing configure decisions and leaves large-file64 support disabled.
Build flags for sponge and its source adaptation live in the userland
Makefile and patch. Neither recipe needs a separate source generator for
its selected entry. Host tools include Python 3.11+, GNU make, tar, patch,
GNU binutils, LLVM 18 utilities and gcc for the Linux reference programs.
Host reference executables stay in scratch.

The [absd-games collection](../cports/absd-games/README.md) uses the same
C kit and POSIX adapter. Its producer creates a separate archive for
explicit installation when building an operator image.

## Build and verify

Check out the desired platform commit cleanly. Prepare its revision-matched
C kit with [the C kit commands](../README.md#c-application-kit). Point
`KIT` at the resulting `kit` directory, the one containing `BUILT-FROM`.
The manual SDK and licensing distribution hold (#121) still applies.
Prepare a read-only distfile collection using the listed upstream URLs.
The expected layout is `$DISTFILES/<pin-name>/dl/<URL-basename>`.

- For sponge, stage the sbase, Toybox and Awk archives named in
  `userland/PIN` and put Berkeley Yacc 2.0 20221106 on PATH. The
  existing builder checks the entire stock userland while staging
  sponge. It compiles the pdpmake adaptation from its checked-in recipe.
- For minigzip and Lua, stage the archives for the `run` and `input` rows in
  `cports/programs.tsv`. Update the Lua source and test-suite rows together
  for a patch release. The standalone build derives its source directory
  from those pins. Use a fresh stage and retain the prior manifest hash for
  comparison. The broader native Lua suite has its own inputs and normalization.
  The existing builder also checks Lua, SQLite and
  the other C fixture executables in the same run.
- For Neatvi, stage only the archive in `cports/neatvi/PIN`. The
  recipe checks its retained ISC notice and runs the upstream and managed
  editor host checks.
- For Awk, stage only the archive in `cports/awk/PIN`, as
  `awk/dl/20260426`. The host needs Berkeley Yacc 2.0 20221106 as `byacc`
  on `PATH`. The recipe runs the Awk host controls in each round and keeps
  the Lucent notice from the verified archive.
- For the standalone sbase recipes, stage the sbase archive named in
  `userland/PIN`. The shared recipe applies only the chosen entry's patch or
  patches, checks the upstream licence and runs that entry's Linux reference
  tests. The checksum interoperability claim is limited to the two-space text
  listing documented above; it is not GNU coreutils option or output parity.

Create `$OUT` as a private, operator-owned directory outside the checkout
and C kit, with the selected target paths still absent. Run from the platform
checkout with the trusted host build tools on `PATH`.

```sh
for entry in sponge minigzip lua awk cal tsort fold cols rev mktemp pathchk basename sha512sum yes dd sha1sum; do
    python3 -B -I scripts/ports-collection.py build "$entry" \
        --target x86_64-unknown-absd --kit "$KIT" --distfiles "$DISTFILES" \
        --output "$OUT/$entry" || exit
done
```

Build a separate C kit for the optional Neatvi editor.

```sh
NEATVI_KIT_BUILD="$OUT/neatvi-kit"
ABSD_C_FOREGROUND=1 ABSD_CKIT_BUILD="$NEATVI_KIT_BUILD" sh scripts/build-c-kit.sh
python3 -B -I scripts/ports-collection.py build neatvi \
    --target x86_64-unknown-absd --kit "$NEATVI_KIT_BUILD/kit" --distfiles "$DISTFILES" \
    --output "$OUT/neatvi"
```

For the observably different minigzip package variant, add `--zlib-fastest` to
the minigzip build command. This appends upstream's `-DFASTEST` to the recorded
zlib recipe flags and writes `build_variant = "fastest"` in `ARTIFACT.json`;
stock remains the default and records `"stock"`. The option is refused for
other entries. Package stock and FASTEST as `1.3.2-stock` and
`1.3.2-fastest`, then require different compressed bytes and a valid round trip
on the same input. Do not substitute optimization-only `-O2`/`-Os` variants.
The [native package guide](NATIVE-PACKAGES.md) documents the generic ports and
independent-producer archive routes.

Take the SHA-256 printed by each successful build and retain it independently
of its stage. Check it before relying on the staged bytes.

```sh
python3 -B -I scripts/ports-collection.py verify "$OUT/$ENTRY" "$ARTIFACT_SHA256"
python3 -B -I scripts/test-ports-collection.py
```

The build checks every required archive before invoking the builders and
checks the private archive copies again. It copies the matched kit into
scratch, runs with a fresh HOME and a single Make job, and captures the
target toolchain, kit file digests and host reference tool versions. The
known inputs satisfy the builders' archive reads offline. The process uses
the caller's filesystem and network permissions. Use a host build account
without ambient credentials and keep the checkout, kit, distfiles and
output under known custody for the duration of the build. Current legacy
Make and shell recipes require shell-safe checkout, kit and output paths.

A successful build leaves `bin/<entry>`, `notices/` and `ARTIFACT.json`
in the requested stage. Sponge is the same stripped executable whose
digest and size are pinned in `PORTS.tsv`. Minigzip is the map-checked ELF
from the C ports build. The manifest contains the full platform commit,
distfile pins, link context, gated ELF digest, private-stage file sizes,
modes and hashes. The source revision identifies the exact Makefiles,
flags and patch set. The `notices/` directory carries the applicable
upstream licence and the existing C-kit notices. For minigzip the
licence is the exact `LICENSE` member of the verified zlib archive. Verification checks a
caller-supplied identity and checks the staged file set, bytes and modes.
The receipt is a local integrity record. Transfer authentication and
publication remain governed by the existing release workflow.

## Runtime and recipe maintenance

Keep the previous commit, expected artifact SHA-256 and its verified stage
or exact replay inputs. For a change, rebuild the matching kit, build into
a fresh destination, compare `ARTIFACT.json` and the ELF hashes, and verify
the old stage against its old identity. A rebuilt identity represents a
new candidate even when the ELF is unchanged.

Target builds produce two matching clean rounds and run the builders'
existing host and target-ELF checks. Runtime qualification of the staged
identity remains unobserved until the exact bytes are exercised on a named
ABSD pair. The #267 candidate's native handoff owns sponge image selection
and its writable-directory, same-path and refusal cases. For minigzip,
the existing [C ports runtime harness §5.2](c-ecosystem-20261010/posix/CPORTS-HARNESS.md#52-zlib-132)
defines independent compressed-format, round-trip, and input-removal checks.
Also verify that attempts to write through an unwritable destination fail
without a reported successful compression. For Lua, use the exact staged
interpreter for the standard-library and file I/O cases in the
[C ports runtime harness §5.1](c-ecosystem-20261010/posix/CPORTS-HARNESS.md#51-lua-549-alllua-with-_porttrue).
Record the artifact digest and actual kernel/platform/Utils identities when
running these cases.

The standalone sbase entries are private stages. Stock release selection
still supplies its existing Rust fold and basename. Installing, selecting
and activating an artifact follow their respective image and package
procedures under #267 and #192.
