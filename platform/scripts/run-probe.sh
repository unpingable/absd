#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
: "${ABSD_QEMU:=qemu-system-x86_64 -cpu max,vendor=GenuineIntel,+rdrand}"
export ABSD_QEMU
if [ "${ABSD_SKIP_BUILD:-0}" != 1 ]; then
    "$root/scripts/prepare-and-build.sh"
fi
"$root/scripts/run-external.sh" \
    "$root/probe.elf" "$root/input.txt" "$root/expected.txt" \
    'ABSD RUST STD PROBE OK'
