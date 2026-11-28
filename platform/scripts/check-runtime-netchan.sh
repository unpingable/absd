#!/bin/sh
# Host test of the runtime's #225 network request channel arming
# (runtime/src/netchan.rs), built standalone like check-runtime-allocator.sh.
# One thread: the module's state is process-global, as in a native process.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
output="$root/.host-target/runtime-netchan"
mkdir -p "$output"
env -u RUSTFLAGS rustc +1.95.0 --edition 2024 --target x86_64-unknown-linux-gnu \
    --test "$root/tests/runtime_netchan.rs" -o "$output/tests"
"$output/tests" --test-threads=1
printf '%s\n' 'ABSD RUNTIME NETCHAN HOST TEST OK'
