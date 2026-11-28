# ABSD Developer Preview 3 source

This source export holds the kernel, Platform and Utils revisions of
ABSD Developer Preview 3, an x86-64 QEMU operator/core preview. See
[the quickstart](QUICKSTART.md) for the operator journey with the binary
kit and [the release procedure](RELEASING.md) for how the source and
media are checked.

The component directories are filtered from the commits in
[SOURCE-MANIFEST.toml](SOURCE-MANIFEST.toml), which also lists what was
not run on this release. The ABSD Utils input is the exact runtime
subset the build uses. The binary kit and the notice and
corresponding-source archives for its bytes are separate downloads,
listed with their digests in the release's checksum files. The
guest-native C compiler and the host cross-development SDK are not part
of this release.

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
ABSD_PROFILE=core ABSD_RELEASE_ID=absd-preview-3 \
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
uses five outputs from the core build to reproduce the boot ISOs. Full
operator disk construction also needs the C userland and QEMU inputs.
