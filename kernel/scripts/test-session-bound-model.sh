#!/bin/sh
# Host-only finite model. Its stdout is the exploration receipt.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/absd-session-bound-model.XXXXXXXX")
cleanup() {
    rm -f "$work/model"
    rmdir "$work"
}
trap cleanup EXIT
rustc --edition=2024 -D warnings "$root/examples/session_bound_model.rs" -o "$work/model"
"$work/model"
