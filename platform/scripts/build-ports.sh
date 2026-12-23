#!/bin/sh
# Builds the crates.io utilities installed under /bin beside the platform's
# own commands (README "Commands"), unmodified but for one carried patch to
# ripgrep's grep-cli (below): the uutils programs and ripgrep, the ones the source-portability probe
# (docs/COMPATIBILITY-LEDGER.md) found to build and to agree with Linux.
# Same staged trees and pinned locks as scripts/build-compat.sh; the
# profile is sized for a filesystem image
# (LTO, opt-level z, one codegen unit: about 30% smaller, and every byte of
# a program crosses the file server when it starts). Output: ports/<bin>,
# stripped. Requires scripts/stage-library.sh to have staged the sysroot.
# Then the base userland's sbase ports (C, through the C kit):
# scripts/install-userland-ports.sh puts each row of userland/PORTS.tsv into
# ports/<name> at its recorded digest, building them first with
# scripts/build-userland.sh if they are not built (that needs the C kit:
# scripts/build-picolibc.sh, scripts/build-c-kit.sh).
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
physical_root=$(CDPATH= cd -- "$root" && pwd -P)
# Refuse stale prebuilt C ports before allocating the Rust-port build trees.
# Missing C outputs may still be built by the installer, with fresh receipts.
camp=$(dirname "$root")
python3 -I "$root/scripts/c_kit_source.py" verify "$root" \
    "${ABSD_CKIT_BUILD:-$camp/ckit-build}/kit" \
    "${ABSD_USERLAND_BUILD:-$camp/userland-build}" --existing \
    --posix "${ABSD_CPORTS_BUILD:-$camp/cports-build}/lib/libabsd-posix.a"
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
sysroot=$root/.staged-sysroot
stage=${root}.staged-compat
# The host's Cargo registry (index and downloaded archives) is read through
# a private Cargo home per port (see the loop); nothing else of it is used.
host_cargo=${CARGO_HOME:-$HOME/.cargo}
index=index.crates.io-1949cf8c6b5b557f  # as scripts/stage-compat.sh reads it
# This checkout owns a uniquely named sibling stage, Cargo homes and target
# directories. Keep it outside the checkout's .cargo configuration ancestry.
# Serialize invocations for this checkout so they cannot replace its inputs.
mkdir -p "$stage"
exec 9>"$stage/.build-ports.lock"
flock 9
# Cargo reads .cargo/config* from the build directory's ancestors as well as
# from CARGO_HOME; refuse rather than build with configuration the pins do
# not name.
dir=$stage/absd
while :; do
    for config in "$dir/.cargo/config" "$dir/.cargo/config.toml"; do
        [ ! -e "$config" ] || { echo "build-ports: $config would configure the port builds; remove it" >&2; exit 1; }
    done
    [ "$dir" = / ] && break
    dir=$(dirname "$dir")
done
# The ports are assembled here and published as ports/ only when every one
# has built and installed.
partial=$root/.ports.partial
# ripgrep's grep-cli 0.1.12 is the one dependency built from a carried
# patch (patches/grep-cli-0.1.12-absd-stdin.patch, PATCH_AUDIT.md): its
# stdin test exists only for Unix and Windows, so without it `cmd | rg pat`
# searches ./ instead of the pipe. The patch reads the shell's explicit
# input hint or asks the runtime (__absd_stdin_is_stream). The archive
# is checked against the pinned lock's
# checksum, the patch against its pin; only the operator's ports use it (the
# compatibility probe, scripts/stage-compat.sh, stays unmodified).
grep_cli_archive=$host_cargo/registry/cache/$index/grep-cli-0.1.12.crate
grep_cli_sum=cf32d263c5d5cc2a23ce587097f5ddafdb188492ba2e6fb638eaccdc22453631
grep_cli_patch=$root/patches/grep-cli-0.1.12-absd-stdin.patch
grep_cli_patch_sum=9efa1ae3adeec5b5423660251479c649f99116b90f44c1c68c0e04ab26f7ba31
# crate-version:bin, each a "run" row of compat/programs.tsv.
ports="uu_basename-0.12.0:basename uu_seq-0.12.0:seq uu_cut-0.12.0:cut uu_fold-0.12.0:fold
uu_nl-0.12.0:nl uu_uniq-0.12.0:uniq uu_base64-0.12.0:base64 ripgrep-15.2.0:rg"
link_driver=$root/scripts/base_link.py
clang=$(command -v clang)
clang_include=$("$clang" -print-resource-dir)/include
test -d "$sysroot/lib/rustlib/src/rust/library"
"$root/scripts/stage-compat.sh"
rm -rf "${stage:?}/target-ports" "${stage:?}/cargo-home-ports" "${partial:?}"
mkdir -p "$partial" "$stage/logs"
tab=$(printf '\t')
for port in $ports; do
    tree=${port%:*} bin=${port#*:}
    crate=${tree%-*} version=${tree##*-}
    awk -F"$tab" -v c="$crate" -v v="$version" -v b="$bin" \
        '$1 == c && $2 == v && $4 == b && $5 == "run" {found=1} END {exit !found}' "$root/compat/programs.tsv" ||
        { echo "build-ports: $tree $bin is not a run row of compat/programs.tsv" >&2; exit 1; }
    # As in ssh/tree, keep local dependency paths inside the utility's
    # workspace so Cargo hashes them relatively into -C metadata. Source
    # prefix remapping alone does not change that Cargo identity.
    local_tree=$stage/absd/$tree/absd-tree
    mkdir "$local_tree"
    for local_crate in runtime broker fs fsd release; do
        ln -s "$root/$local_crate" "$local_tree/$local_crate"
    done
    # Change only the dependency stanza stage-compat.sh appended. Keep the
    # compatibility probe and upstream source bodies unchanged; refuse if
    # that generated boundary has changed.
    python3 -I - "$stage/absd/$tree/Cargo.toml" "$root/runtime" <<'PY'
from pathlib import Path
import sys
manifest = Path(sys.argv[1])
text = manifest.read_text()
stanza = "\n[target.'cfg(target_os = \"absd\")'.dependencies.absd-runtime]\n"
old = stanza + 'path = "' + sys.argv[2] + '"\n'
if not text.endswith(old):
    sys.exit('build-ports: unexpected staged runtime dependency')
manifest.write_text(text[:-len(old)] + stanza + 'path = "absd-tree/runtime"\n')
PY
    if [ "$tree" = ripgrep-15.2.0 ]; then
        test "$(sha256sum "$grep_cli_archive" | cut -d' ' -f1)" = "$grep_cli_sum" ||
            { echo "build-ports: grep-cli 0.1.12 archive differs from its crates.io checksum" >&2; exit 1; }
        test "$(sha256sum "$grep_cli_patch" | cut -d' ' -f1)" = "$grep_cli_patch_sum" ||
            { echo "build-ports: $grep_cli_patch is missing or differs from its pin" >&2; exit 1; }
        tar -xzf "$grep_cli_archive" -C "$local_tree"
        mv "$local_tree/grep-cli-0.1.12" "$local_tree/grep-cli"
        (cd "$local_tree/grep-cli" &&
            GIT_CEILING_DIRECTORIES=$stage git apply --check "$grep_cli_patch" &&
            GIT_CEILING_DIRECTORIES=$stage git apply "$grep_cli_patch" &&
            GIT_CEILING_DIRECTORIES=$stage git apply --reverse --check "$grep_cli_patch")
        grep -q '__absd_stdin_is_stream' "$local_tree/grep-cli/src/lib.rs"
        # The patched crate by path: its lock entry is the pinned one less
        # its registry source and checksum, and nothing else changes.
        python3 -I - "$stage/absd/$tree" "$grep_cli_sum" <<'PY'
from pathlib import Path
import sys, tomllib
tree, checksum = Path(sys.argv[1]), sys.argv[2]
registry = '"registry+https://github.com/rust-lang/crates.io-index"'
entry = f'name = "grep-cli"\nversion = "0.1.12"\nsource = {registry}\nchecksum = "{checksum}"\n'
lock = (tree / "Cargo.lock").read_text()
if lock.count(entry) != 1 or lock.count('name = "grep-cli"') != 1:
    sys.exit("build-ports: the pinned ripgrep lock does not name grep-cli 0.1.12 from crates.io exactly once")
patched = lock.replace(entry, 'name = "grep-cli"\nversion = "0.1.12"\n')
pins = [p for p in tomllib.loads(patched)["package"] if p["name"] == "grep-cli"]
if len(pins) != 1 or "source" in pins[0] or "checksum" in pins[0]:
    sys.exit("build-ports: grep-cli lock entry not rewritten")
(tree / "Cargo.lock").write_text(patched)
manifest = tree / "Cargo.toml"
manifest.write_text(manifest.read_text() + '\n[patch.crates-io]\ngrep-cli = { path = "absd-tree/grep-cli" }\n')
PY
    fi
    # uucore's build script embeds the locales of every uu_* crate unpacked
    # next to it in the Cargo registry, so a port built against the host's
    # ~/.cargo depended on what other builds had unpacked there. Each port
    # gets a fresh Cargo home whose registry/src starts empty: it shares
    # only the host's index and archives (read through links), so cargo
    # unpacks exactly the crates this port's pinned lock and build-std need,
    # and the host's Cargo configuration is not read. Its own target
    # directory keeps one port's build-script output from another's. The
    # private paths are remapped. Map both platform spellings too, as the
    # base userland does: staged std sources may use the physical path.
    # The build's environment is exactly the
    # one written below (env -i): nothing else of the caller's reaches it,
    # in particular no CARGO_* setting, no locale (uucore reads LANG to
    # embed a second one), no GIT_DIR/GIT_WORK_TREE, and no
    # UUCORE_TARGET_UTIL (which selects uucore's single-utility mode, which
    # finds no messages in a crates.io layout).
    home=$stage/cargo-home-ports/$tree
    mkdir -p "$home/registry"
    ln -s "$host_cargo/registry/index" "$home/registry/index"
    ln -s "$host_cargo/registry/cache" "$home/registry/cache"
    # The port itself builds from the stage, not the registry, so uucore
    # would not see it and would leave out the utility's own messages:
    # unpack the port's archive (the one stage-compat checked against its
    # crates.io checksum) beside the crates cargo will unpack.
    mkdir -p "$home/registry/src/$index"
    tar -xzf "$host_cargo/registry/cache/$index/$tree.crate" -C "$home/registry/src/$index"
    # ripgrep's build script embeds `git rev-parse HEAD` of whatever
    # repository encloses the build directory (the staging area is inside
    # this host's git tree): stop git's discovery at the staging root so
    # the binary carries no host revision and rebuilds identically.
    (cd "$stage/absd/$tree" && env -i PATH="$PATH" HOME="$HOME" \
        ${RUSTUP_HOME:+RUSTUP_HOME="$RUSTUP_HOME"} ${TMPDIR:+TMPDIR="$TMPDIR"} \
        CARGO_HOME=$home \
        GIT_CEILING_DIRECTORIES=$stage \
        ABSD_REAL_RUSTC=$toolchain/bin/rustc \
        ABSD_STAGED_SYSROOT=$sysroot \
        RUSTC=$root/scripts/rustc-staged.sh \
        RUSTC_BOOTSTRAP=1 \
        RUST_TARGET_PATH=$root/targets \
        ABSD_RESTRICTED_STD_ALL=1 \
        CARGO_TARGET_DIR=$stage/target-ports/$tree \
        ABSD_LINK_DRIVER=$link_driver ABSD_LINK_CC=$clang ABSD_LINK_RESOURCE=$clang_include \
        ABSD_LINK_NATIVE=$stage/target-ports/$tree/base-native \
        CC_x86_64_unknown_absd=$link_driver CARGO_TARGET_X86_64_UNKNOWN_ABSD_LINKER=$link_driver \
        CARGO_TARGET_X86_64_UNKNOWN_ABSD_RUSTFLAGS="-C link-arg=-T$root/user-linker.ld -C link-arg=--gc-sections --remap-path-prefix=$home=/absd/cargo-home --remap-path-prefix=$root=/absd --remap-path-prefix=$physical_root=/absd" \
        CARGO_PROFILE_RELEASE_PANIC=abort \
        CARGO_PROFILE_RELEASE_LTO=true \
        CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
        cargo +1.95.0 build -Z build-std=core,alloc,std,panic_abort \
            -Z build-std-features=optimize_for_size \
            --target x86_64-unknown-absd --release --offline --locked --bin "$bin") \
        >"$stage/logs/$tree.ports.log" 2>&1 ||
        { tail -40 "$stage/logs/$tree.ports.log" >&2; echo "build-ports: $tree does not build" >&2; exit 1; }
    llvm-strip-18 -o "$partial/$bin" "$stage/target-ports/$tree/x86_64-unknown-absd/release/$bin"
    "$link_driver" copy "$stage/target-ports/$tree/x86_64-unknown-absd/release/$bin" "$partial/$bin"
    printf '%s\n' "PORT BUILT $tree $bin $(stat -c %s "$partial/$bin")"
done
ABSD_PORTS_DIR=$partial sh "$root/scripts/install-userland-ports.sh"
rm -rf "${root:?}/ports"
mv "$partial" "$root/ports"
printf '%s\n' "ABSD PORTS BUILT"
