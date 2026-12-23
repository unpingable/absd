#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
. "$root/scripts/inputs.sh"
utils_source=$(absd_source UTILS)
absd_require_clean_utils "$utils_source"
rm -rf "$root/target/absd-utils-source"
mkdir -p "$root/target/absd-utils-source"
absd_stage_input Utils "$utils_source" "$ABSD_UTILS_COMMIT" "$ABSD_UTILS_TREE" "$root/target/absd-utils-source"
# The Linux personality's provenance graph reads its workspace template in
# place. Give it the same runtime and selected kernel as the build recipe.
linux_manifest="$root/examples/linux-personality/Cargo.toml"
if [ -f "$linux_manifest" ]; then
    linux_inputs="$(dirname "$linux_manifest")/target"
    mkdir -p "$linux_inputs"
    rm -f "$linux_inputs/runtime" "$linux_inputs/kernel"
    ln -s "$root/runtime" "$linux_inputs/runtime"
    if [ -n "$ABSD_KERNEL_SOURCE" ] && [ -f "$ABSD_KERNEL_SOURCE/abi/Cargo.toml" ] &&
        [ -f "$ABSD_KERNEL_SOURCE/user/Cargo.toml" ]; then
        ln -s "$ABSD_KERNEL_SOURCE" "$linux_inputs/kernel"
    fi
fi
