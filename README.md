# ABSD Developer Preview 4 source

This source export holds the kernel, Platform and Utils sources of
ABSD Developer Preview 4, an x86-64 QEMU operator/core preview. See
[the quickstart](QUICKSTART.md) for the operator journey with the binary
kit and [the release procedure](RELEASING.md) for how the source and
media are checked.

The component directories are filtered from the commits in
[SOURCE-MANIFEST.toml](SOURCE-MANIFEST.toml), which also lists what was
not run on this release. The ABSD Utils input is the exact runtime
subset the build uses. The binary kit and the notice and
corresponding-source archives for its bytes are separate downloads,
listed with their digests in the release's checksum files. The
source archive carries Platform at the release commit in `platform/`
and at `0258024f` in `platform-kit/`. The kit runs `cc` in the guest.

## Develop the ARM64 kernel on Apple Silicon

The [ARM64 development guide](kernel/docs/ARM64.md#apple-silicon-development)
covers the Rust targets and QEMU setup. From this directory, run
`make -C kernel arm64-shell` for the interactive console. Type `help` to
list commands and `quit` to shut down. Use `make -C kernel arm64-shell-test`
for a scripted session or `make -C kernel arm64-test` for the separate
portability workload. The Platform and operator image still target x86-64.

## Check and build the kernel from a source download

On the stated Ubuntu x86-64 host, install the Rust toolchain pinned in
`kernel/rust-toolchain.toml`, Git, GNU make, Python 3.11 or newer and the host
linker. Run these commands in the extracted source directory before adding
build outputs to its component directories.

```sh
python3 tools/check_inputs.py .
CARGO_NET_OFFLINE=true make -C kernel -j1 build
```

The check verifies the archive's component trees against its source manifest
and checks retained literal inputs. The build produces `target/debug/absd-kernel` under the kernel directory. The kernel build is separate from platform
and operator image reconstruction.

## Build the core Platform and SSH server

Install the pinned Rust 1.95.0 toolchain with `rust-src`, Clang/LLVM 18,
groff 1.23.0, curl, Git, Python and the usual build utilities. Run the
source check above first. Then, from the extracted source directory:

```sh
ABSD_PROFILE=core ./platform/scripts/fetch-crates.sh
ABSD_PROFILE=core ABSD_RELEASE_ID=absd-preview-4 \
  CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 ./platform/scripts/prepare-and-build.sh
```

The first command fills the Cargo cache from the pinned public crates
and stages local source inputs. The second builds the core commands,
SSH server, filesystem server and enrollment worker and renders the
manual pages. It writes build outputs into the extracted Platform tree.
Check the release's build receipts when comparing these outputs with a
binary kit.

The kit's disk also carries `https-fetch`, which is built separately
from the `platform/tls` workspace with rustls and ring. The first
command above fetches its crates too. Its build compiles ring's C and
assembly sources with Clang 18 and records the Git commit it was built
from, so commit this directory before building anything in it
(`git init && git add -A && git commit`) or work in a clone of the
release tag; `platform/docs/NATIVE-HTTPS-FETCH.md` has the commands.
Use a fresh extraction to repeat the source check or start a clean
build. The [media rebuild procedure](RELEASING.md#rebuild-the-boot-isos)
uses five outputs from the core build as inputs to the boot ISOs. Full
operator disk construction also needs the C userland and QEMU inputs.

## Build the guest C toolchain from extracted sources

Read “Reproducing the pinned tools” in [the LLVM build guide](platform/cxx/README.md).
From the archive root, initialise a Git repository in each Platform tree
before running the native toolchain build in that tree. The build records
the local commit that identifies its inputs.

```sh
for tree in platform platform-kit; do
    (cd "$tree" && git init -q && git add -A &&
        git -c user.name=local -c user.email=local@localhost commit -qm source) || exit 1
done
```

Build the C kit and POSIX adapter from `platform-kit/`, and the current
C kit from `platform/`. Set a different `ABSD_CKIT_BUILD` for each tree
so the second build preserves the first tree's `kit/`. Give the LLVM
build the current kit as `ABSD_CKIT`, and point `ABSD_NATIVE_LINK_KIT`
and `ABSD_NATIVE_LINK_POSIX` to the archived tree's kit and adapter.
The LLVM build guide gives the link command.

## Known limitations

The operator disk image is not bit-for-bit reproducible: the guest picks a random filesystem id (RDRAND) when it
formats the disk, so two builds from the same pins differ in that id and in the superblock and metadata digests
that cover it (159 bytes). Every file, the directory tree, the allocation and all other on-disk state are
identical; verify the published disk against its published digests.

The release distributes corresponding LLVM and Picolibc sources and
documents the build route. The shipped compiler tools used `libabs.a`
and the POSIX adapter `libabsd-posix.a` copied as built at Platform
`0258024f`. These archives were not rebuilt for the shipped tools. The
Picolibc member table maps archive members to sources by member name.
Byte-level provenance for those members and independent reconstruction
of every shipped compiler binary remain unverified.
