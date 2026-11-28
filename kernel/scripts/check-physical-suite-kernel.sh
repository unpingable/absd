#!/bin/sh
# #185: the physical and survey ISOs carry a second ELF, /boot/absd-suite-kernel,
# for their `suite` entries only: the mode-0 suite is test-init only, and the
# production ELF on the same menu refuses `suite`. Refuse the ISO unless that
# ELF is present, is the boot copy bound to the built suite kernel, is the
# `block-read-only` build (read-only banner present, no write-path code), and
# is the test-init profile. Every `suite` entry must name it and nothing else
# may. Called by physical-iso-gate.sh after its unchanged production checks.
#
#   check-physical-suite-kernel.sh ISO BUILT_SUITE_KERNEL
set -eu
iso=${1:?iso}
built=${2:?built suite kernel}
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/absd-suite-gate.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
die() { printf 'PHYSICAL ISO GATE FAILED: %s\n' "$*" >&2; exit 1; }

xorriso -osirrox on -indev "$iso" -extract /boot/grub/grub.cfg "$work/grub.cfg" >/dev/null 2>&1 \
    || die "cannot extract grub.cfg from $iso"
# The ISO carries the stripped boot copy bound to $built (docs/BOOT-ARTIFACTS.md).
sh scripts/check-iso-boot-kernel.sh "$iso" absd-suite-kernel "$built" "$work/suite" \
    || die "ISO suite kernel is not the bound boot copy of $built"
grep -aq 'BLOCK WRITES DISABLED: read-only build' "$work/suite" || die "suite kernel lacks the read-only banner"
# A string only the write-capable ATA DMA path contains (absent from every
# `block-read-only` build, checked against real builds): a banner alone
# cannot vouch for a kernel that also carries write-path code.
! grep -aq 'ATA DMA first-complete write' "$work/suite" || die "suite kernel is write-capable"

python3 -I scripts/check-init-profile.py --kernel test "$work/suite" >/dev/null 2>&1 \
    || die "suite kernel is not the test-init profile"
# Classify every kernel-loading line, split on any GRUB whitespace (spaces or
# tabs): a multiboot2 entry must name one of the two ELFs, `suite` exactly on
# the suite ELF and never elsewhere, and every one ends in halt-on-exit; any
# other loader, or a multiboot2 line that cannot be classified, refuses the ISO.
classified=$(awk '
    { sub(/\r$/, "") }
    $1 ~ /^(multiboot|linux|linux16|linuxefi|chainloader|kfreebsd|knetbsd|kopenbsd|xnu_kernel|xnu_kernel64)$/ {
        print "other " NR; next
    }
    $1 == "multiboot2" {
        if (NF < 3) { print "short " NR; next }
        if ($NF != "halt-on-exit") { print "nohalt " NR; next }
        if ($2 == "/boot/absd-suite-kernel" && $3 == "suite") { print "suite"; next }
        if ($2 == "/boot/absd-kernel" && $3 != "suite") { print "production"; next }
        if ($2 == "/boot/absd-kernel" && $3 == "suite") { print "suite-on-production " NR; next }
        if ($2 == "/boot/absd-suite-kernel") { print "nonsuite-on-suite " NR; next }
        print "unknown " NR; next
    }
    /multiboot2/ { print "embedded " NR }
' "$work/grub.cfg")
for bad in other short nohalt suite-on-production nonsuite-on-suite unknown embedded; do
    line=$(printf '%s\n' "$classified" | awk -v k="$bad" '$1 == k { print $2; exit }')
    if [ -n "$line" ]; then
        case $bad in
        suite-on-production) die "a suite entry does not use /boot/absd-suite-kernel (grub.cfg line $line)" ;;
        nonsuite-on-suite) die "a non-suite entry uses /boot/absd-suite-kernel (grub.cfg line $line)" ;;
        nohalt) die "an entry lacks halt-on-exit (grub.cfg line $line)" ;;
        *) die "unclassifiable kernel entry ($bad, grub.cfg line $line)" ;;
        esac
    fi
done
suites=$(printf '%s\n' "$classified" | grep -cx suite || true)
test "$suites" -ge 1 || die "no suite entry"
printf 'physical-iso-gate: suite kernel is the read-only test-init build; %s suite entries use it\n' "$suites"
