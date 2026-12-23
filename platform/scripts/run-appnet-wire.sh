#!/bin/sh
# #225 first-slice wire test (scripts/appnet-wire.py): the operator image
# with /etc/net-access.conf, booted by scripts/boot-operator.sh, driven with
# the host's /usr/bin/ssh against fixtures on this Linux host. Needs a
# kernel with the served boot mode in ABSD_KERNEL_RUN and a built tree
# (prepare-and-build.sh and build-ports.sh, or ABSD_SKIP_BUILD=1 after a
# development-host build); net-fetch.elf is the client it uploads.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
kernel=${ABSD_KERNEL_RUN:?set ABSD_KERNEL_RUN to a disposable kernel checkout}
qemu=${ABSD_QEMU:-qemu-system-x86_64}
work=$root/.appnet-wire-work

. "$root/scripts/inputs.sh"
absd_not_kernel_source "$kernel"
test -f "$kernel/Makefile"
if [ "${ABSD_SKIP_BUILD:-0}" != 1 ]; then
    "$root/scripts/prepare-and-build.sh"
    "$root/scripts/build-ports.sh"
fi
test -f "$root/net-fetch.elf"
test -f "$root/appnet-probe.elf"
python3 -B -I "$root/scripts/appnet-wire.py" --selftest
rm -rf "${work:?}"
mkdir -m 700 "$work"
python3 -I "$root/scripts/appnet-wire.py" --work "$work" --kernel "$kernel" --fetch "$root/net-fetch.elf" --probe "$root/appnet-probe.elf" \
    --qemu "$qemu -cpu max,vendor=GenuineIntel,+rdrand" > "$work.log" || \
    { cat "$work.log" >&2; printf '%s\n' "run-appnet-wire: work kept for forensics in $work and $work.log" >&2; exit 1; }
cat "$work.log"
for marker in 'APPNET FETCH OK' 'APPNET REFUSALS OK' 'APPNET REVOCATION OK' 'APPNET MANAGEMENT OK' 'APPNET ADMINISTRATION OK' 'APPNET WIRE OK'; do
    grep -q "^$marker" "$work.log" || { echo "run-appnet-wire: no $marker" >&2; exit 1; }
done
rm -rf "${work:?}" "${work:?}.log"
printf '%s\n' 'ABSD APPNET WIRE OK'
