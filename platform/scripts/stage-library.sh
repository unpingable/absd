#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
source_root=$toolchain/lib/rustlib/src/rust
stage=$root/.staged-sysroot

"$root/scripts/verify-inputs.sh"
rm -rf "$stage"
mkdir -p "$stage/lib/rustlib/src/rust"
cp -a "$source_root/library" "$stage/lib/rustlib/src/rust/library"
cp -a "$root/vendor/rustc-literal-escaper" \
    "$stage/lib/rustlib/src/rust/library/rustc-literal-escaper"
(cd "$stage/lib/rustlib/src/rust" &&
    GIT_CEILING_DIRECTORIES=$root \
        git apply --check --verbose "$root/patches/rust-1.95.0-absd-std.patch" &&
    GIT_CEILING_DIRECTORIES=$root \
        git apply --verbose "$root/patches/rust-1.95.0-absd-std.patch" &&
    GIT_CEILING_DIRECTORIES=$root \
        git apply --reverse --check "$root/patches/rust-1.95.0-absd-std.patch")
cp "$root/pins/library.Cargo.lock" \
    "$stage/lib/rustlib/src/rust/library/Cargo.lock"

producer_work=$(mktemp -d "${TMPDIR:-/tmp}/absd-producers.XXXXXX")

staged_hash=$(
    cd "$stage/lib/rustlib/src/rust" || exit 1
    find library -type f -print0 > "$producer_work/files" || exit 1
    LC_ALL=C sort -z "$producer_work/files" > "$producer_work/sorted" || exit 1
    xargs -0 sha256sum < "$producer_work/sorted" > "$producer_work/digests" || exit 1
    tree_sum=$(sha256sum < "$producer_work/digests") || exit 1
    printf '%s\n' "${tree_sum%% *}"
) || exit 1
find "$stage/lib/rustlib/src/rust/library" -type f > "$producer_work/files" || exit 1
staged_files=$(wc -l < "$producer_work/files")
find "$stage/lib/rustlib/src/rust/library" -type f -printf '%s\n' > "$producer_work/bytes" || exit 1
staged_bytes=$(awk '{total += $1} END {print total}' < "$producer_work/bytes")
find "$stage/lib/rustlib/src/rust/library" -type l > "$producer_work/symlinks" || exit 1
staged_symlinks=$(wc -l < "$producer_work/symlinks")
test "$staged_hash" = \
    97a1d995639ac6c51b8163d3251f161768f6c239962285eef0930106c28e085d
test "$staged_files" -eq 2252
test "$staged_bytes" -eq 45935602
test "$staged_symlinks" -eq 0
rejected=$(find "$stage" \( -name '*.rej' -o -name '*.orig' \) -print -quit) || exit 1
test -z "$rejected"

rm -rf "$producer_work"
printf '%s\n' 'ABSD RUST PATCH REAPPLY OK'
