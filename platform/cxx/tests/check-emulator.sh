#!/bin/sh
# Host checks of the emulator runtime probe. The actual guest run proves
# unwinding; this gate never parses unwind sections with ad-hoc text rules.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
camp=$(dirname "$root")
driver=${ABSD_CXX_DRIVER:-${ABSD_CXX_BUILD:-$camp/cxx-emulator-build}/bin/absd-c++}
out=${ABSD_EMULATOR_OUT:-${ABSD_CXX_BUILD:-$camp/cxx-emulator-build}/tests/emulator}
src=$root/cxx/tests/emulator.cpp
expected=$root/cxx/tests/emulator.expected
die() { echo "check-emulator: $*" >&2; exit 1; }
[ -x "$driver" ] || die "$driver absent: build the emulator runtime"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/check-emulator.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/a" "$tmp/b/deeper" "$(dirname "$out")"
nice -n 19 "$driver" -Oz -o "$tmp/a/emulator" "$src"
nice -n 19 "$driver" -Oz -o "$tmp/b/deeper/emulator" "$src"
cmp -s "$tmp/a/emulator" "$tmp/b/deeper/emulator" ||
    die "two links of the probe differ"
for d in a b/deeper; do
    gate=$(python3 -I "$root/scripts/check-c-elf.py" "$tmp/$d/emulator" --map "$tmp/$d/emulator.map") ||
        die "$gate"
done
cp "$tmp/a/emulator" "$out"
cp "$tmp/a/emulator.map" "$out.map"
cp "$tmp/a/emulator.toolchain" "$out.toolchain"
gate=$(python3 -I "$root/scripts/check-c-elf.py" "$out" --map "$out.map") || die "$gate"
echo "$gate"
for cxx in g++ clang++-18; do
    nice -n 19 "$cxx" -std=gnu++17 -O2 -o "$tmp/host-$cxx" "$src"
    (cd "$tmp" && env -i "$tmp/host-$cxx" > "$tmp/host-$cxx.out" 2>&1) ||
        die "the $cxx reference exited non-zero"
    cmp -s "$tmp/host-$cxx.out" "$expected" ||
        die "the $cxx reference output differs from emulator.expected"
done
printf 'EMULATOR RUNTIME HOST OK bytes=%s sha256=%s out=%s\n' \
    "$(stat -c %s "$out")" "$(sha256sum "$out" | cut -d' ' -f1)" "$out"
