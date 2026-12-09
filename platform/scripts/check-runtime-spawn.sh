#!/bin/sh
# Existing runtime construction host suites, in their original order.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=${1:-$root/target/runtime-spawn-host}
mkdir -p "$work"
for spawn_test in runtime_fsd_escrow runtime_pipe_ready runtime_startup_delivery runtime_construction runtime_outcome_pc runtime_crash_record runtime_spawn_stages runtime_layout_extent; do
    rustc +1.95.0 --edition=2024 --test "$root/tests/$spawn_test.rs" -o "$work/$spawn_test"
    "$work/$spawn_test" --test-threads=1
done
