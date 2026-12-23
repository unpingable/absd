#!/bin/sh
# Private collection recipe over the pinned One True Awk archive: two clean
# rounds of scripts/build-awk-port.sh, which must agree.
set -eu
port=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(CDPATH= cd -- "$port/../.." && pwd)
archive=$1
out=$2
kit=${ABSD_CKIT_BUILD:?}/kit
export ABSD_CPORTS_BUILD="$out"
test ! -e "$out"
mkdir -p "$out/absd" "$out/repro" "$out/notices"

sh "$root/scripts/build-posix.sh"
for round in 1 2; do
    tree="$out/target-$round"
    # Each round generates the parser, builds the Linux reference, runs
    # cports/awk/test-host.py against it and passes the C ELF and map check.
    sh "$root/scripts/build-awk-port.sh" "$archive" "$kit" "$out/lib/libabsd-posix.a" "$tree"
    hash=$(sha256sum "$tree/target/awk")
    printf '%s  absd/awk\n' "${hash%% *}" > "$out/repro/round$round.sha256"
done
cmp "$out/repro/round1.sha256" "$out/repro/round2.sha256"
cmp "$out/target-1/notices/awk.LICENSE" "$out/target-2/notices/awk.LICENSE"
cp "$out/target-2/target/awk" "$out/absd/awk"
cp "$out/target-2/target/awk.map" "$out/absd/awk.map"
cp "$out/target-2/target/awk.toolchain" "$out/absd/awk.toolchain"
cp "$out/target-2/notices/awk.LICENSE" "$out/notices/awk.LICENSE"
