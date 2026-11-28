#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
. "$root/scripts/inputs.sh"
utils_source=$(absd_source UTILS)
absd_require_clean_utils "$utils_source"
rm -rf "$root/target/absd-utils-source"
mkdir -p "$root/target/absd-utils-source"
absd_stage_input Utils "$utils_source" "$ABSD_UTILS_COMMIT" "$ABSD_UTILS_TREE" "$root/target/absd-utils-source"
# The root workspace patches smoltcp from a stage (Cargo.toml [patch.crates-io]).
"$root/scripts/stage-smoltcp.sh"
