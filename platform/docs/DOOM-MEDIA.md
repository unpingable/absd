# Doom and Freedoom on Preview media

Build the application apart from the base image. Place
`doom-20261210.tgz`, `freedoom-0.13.0.tgz` and
`doom-source.tar.gz` together on the Preview media. The build's
`SHA256SUMS` binds each to its contents. Doom is a native x86-64 ABSD
static executable. Freedoom Phase 1 is an independent data payload
from the upstream v0.13.0 release. Its ZIP and extracted IWAD have
separate pinned SHA-256 values in the recipe. The archive contains its
exact upstream `COPYING.txt`.

The engine package uses the #269 independent format-1 producer. It
declares graphical authority and requires the selected Freedoom package's
`root/data/freedoom1.wad` as read-only data. Installing the packages and
selecting their versions gives them no display or input access. The managed
local shell requests the foreground grant at launch.

## Linkage and corresponding source

The Doom ELF links ABSD's Apache-2.0 runtime, C kit objects, startup and
POSIX adapter statically, along with Picolibc and Rust library code. The
package carries the upstream GPL-2.0 text and original terms. The engine's
compiled `doomgeneric/sha1.c` is GPL-3.0-or-later, and the GPLv2-or-later
engine sources permit choosing GPLv3. GPLv3 permits inclusion of the
Apache-2.0 runtime in the combined executable. GPLv2-only and Apache-2.0
are incompatible. Preserve each input's terms and distribute the
combined executable under GPLv3. [Apache Software Foundation](https://www.apache.org/licenses/GPL-compatibility.html)

Supply accompanying machine-readable corresponding source under GPLv3
section 6. For this link, the runtime's sources and interface files
belong with the engine and adapter, along with the ABSD kit, libc and
Rust inputs and the scripts used to control compilation and linking.
The source archive contains the engine tarball, the adapter delta, the
foreground patch, the original adapter Git history for the build
script's source check, the ABSD and Utils source snapshots, Rust
library sources and Cargo inputs, and the Picolibc tarball. Preserve
the source archive and licence files with every distributed instance
of this ELF, including the image fallback.

As with the separately disclosed GRUB boot component, distribution of
the optional Doom application has its own copyleft receipt and source
obligation. The base image's ABSD code remains subject to the permissive
tier. The application and Freedoom data artifacts are outside the base
build. Before publishing a composition, the release engineer records
the exact ELF and source archive identities in its licence manifest.
For the bundled fallback use an explicitly inventoried application
overlay and retain the same source and binary notices on the media.

## Reproduce the artifact

Use a standalone C kit from ABSD platform
`f7de9bddbf30d184e87f078a957c9712e0d730ff`, with the default C kit
features, Rust 1.95.0, Clang 18 and LLD 17. In a clean checkout of that
revision, stage the pinned Rust library and Utils
`4606e24a1bcf4296222e881a18d5637460711be2`, build Picolibc using
`scripts/build-picolibc.sh`, then run `scripts/build-c-kit.sh` and
`scripts/build-posix.sh` with independent `ABSD_CKIT_BUILD` and
`ABSD_CPORTS_BUILD`. These need no OS image. Use the toolchain and
input pins in that platform source tree. A source snapshot contains
the same build scripts and can be used to rebuild the libraries.
The original bridge launcher expects Rust 1.95.0 at its recorded path.
When reproducing outside that environment, set its `--rustc` default
to the local rustc 1.95.0 path before invoking the adapter build.

From the recipe checkout, use a fresh output name and supply absolute
or relative paths to the inputs.

```sh
python3 -B -I scripts/doom-media.py \
  --doom-repo "$doom_adapter_checkout" --foreground-patch "$doom_console_patch" \
  --runtime-repo "$runtime_platform_checkout" --utils-repo "$utils_checkout" \
  --kit-build "$ckit_build" --cports-build "$cports_build" \
  --picolibc "$picolibc_tarball" --freedoom-zip "$freedoom_release_zip" \
  --rust-toolchain "$rust_1_95_toolchain" --cargo-cache "$crate_cache" \
  --gpl3 "$gpl3_text" --release "$media_release_id" --output "$output"
(cd "$output" && sha256sum -c SHA256SUMS)
```

The recipe uses the #91 r6 patch and a copy of the exact adapter
checkout. To rebuild the ELF from the source archive, clone
`doom-adapter.bundle` and check out `024bd83cc11dac6e4fd9b02f10718468850a3b2b`.
Apply `doom-console.patch`. With the kit and POSIX helper built from
the included sources, run its `absd/build.py --platform PLATFORM
--kit-build CKIT --cports-build CPORTS --output FRESH --console --no-audio`.
The same engine tree can also be inspected by extracting the included
engine tarball and applying `absd-adapter.patch` and `doom-console.patch`.
Build logs, configuration and the link map are included. The foreground
adapter's current build uses the no-audio configuration.

## Install and play from the managed console

Transfer the two archives to the operator home and obtain their transfer
checksums from `SHA256SUMS`. The Freedoom package carries the exact
28,795,076-byte v0.13.0 Phase 1 IWAD and the upstream notice. The
optional data tarball is for media staging.

```sh
doom=$(pkg install doom-20261210.tgz DOOM_ARCHIVE_SHA256)
freedoom=$(pkg install freedoom-0.13.0.tgz FREEDOOM_ARCHIVE_SHA256)
pkg select doom "$doom"
pkg select freedoom "$freedoom"
pkg run doom
```

`graphical doom` resolves the same selection. The shell binds the IWAD
read-only and passes its bound path as Doom's `-iwad` argument. Use a
graphics-enabled local session to enter a level and play. The silent
build uses the ordinary foreground lease. The #348 audio build needs
the shared PCM implementation on that same lease and an adapter
rebuilt for that interface.

If launch fails because the data is missing, run `pkg list` and check both
package selections. Install the verified data archive if needed, select its
artifact ID with `pkg select freedoom ID` and retry `graphical doom`.

## Exact bundled application fallback

This fallback assumes no selected graphical package named `doom`.
The shell looks up a selected package before running the same name in
`/bin`. Keep the Linux personality launcher under its own name. Using
`/bin/doom` for the personality can silently exercise the native path when
the native package is selected. See the [Linux personality
instructions](../examples/linux-personality/README.md).

The media composer stages the already built bytes as a discrete
application overlay. Install these files in the installed operator
filesystem while building the Preview image.

| Source | Installed path | Mode |
| --- | --- | --- |
| `doom.elf` | `/bin/doom` | 0755 |
| `freedoom1.wad` | `/share/freedoom/freedoom1.wad` | 0644 |
| all files in `doom-notices/` | `/share/licenses/doom/` | 0644 |
| `freedoom-COPYING.txt` | `/share/licenses/freedoom/COPYING.txt` | 0644 |

Keep `doom-source.tar.gz` and the source/ELF checksums on the same
distribution media. The recipe supplies the same mapping in `BUNDLE.tsv`, with source paths
relative to the artifact directory. Compare every staged file with its
recipe hash.
Use the ordinary local managed terminal on the #91 composition.

```sh
export DOOMWADDIR=/share/freedoom
graphical doom
```

The same documented IWAD directory may be passed explicitly as
`graphical doom -iwad /share/freedoom/freedoom1.wad`. Without the optional
asset the operator can pass an independently obtained compatible IWAD.
