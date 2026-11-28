#!/bin/sh
# Extract /boot/NAME from ISO to OUT and check it is the stripped boot copy of
# BUILT: boot_kernel.py verifies OUT against the ISO's bound sidecars
# (ISO.kernel.* or ISO.suite-kernel.*), and the bound full ELF must be
# byte-identical to BUILT. Every refusal is printed; status is non-zero.
#
#   check-iso-boot-kernel.sh ISO NAME BUILT OUT
set -eu
iso=${1:?iso} name=${2:?boot ELF name} built=${3:?built kernel} out=${4:?output}
tool=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/boot_kernel.py
die() { printf 'ISO BOOT KERNEL CHECK FAILED: %s\n' "$*" >&2; exit 1; }
case $name in
absd-kernel) label=kernel ;;
absd-suite-kernel) label=suite-kernel ;;
*) die "unknown boot ELF $name" ;;
esac
debug=$iso.$label.debug manifest=$iso.$label.json
rm -f "$out"
xorriso -osirrox on -indev "$iso" -extract "/boot/$name" "$out" >"$out.xorriso.log" 2>&1 && test -f "$out" \
    || { cat "$out.xorriso.log" >&2; die "/boot/$name missing from $iso"; }
test -f "$debug" -a -f "$manifest" || die "$iso lacks bound sidecars $debug and $manifest"
python3 -I "$tool" verify --boot "$out" --debug "$debug" --manifest "$manifest" >"$out.verify.log" 2>&1 \
    || { cat "$out.verify.log" >&2; die "/boot/$name in $iso does not match its bound debug artifact"; }
cmp -s "$debug" "$built" || die "ISO /boot/$name full debug artifact differs from $built"
