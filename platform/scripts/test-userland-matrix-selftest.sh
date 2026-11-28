#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d /tmp/absd-userland-matrix-selftest.XXXXXX)
if python3 -B -I "$root/scripts/userland-matrix-selftest.py" --work "$work"; then
    rm -rf -- "$work"
else
    printf '%s\n' "userland matrix selftest evidence retained: $work" >&2
    exit 1
fi
