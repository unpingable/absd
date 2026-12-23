#!/bin/sh
# SSH-image-only served-boot matrix (scripts/served-matrix.py): every
# interactive check is driven through host /usr/bin/ssh. The no-SSH ordinary
# operator oracle is separate. This boot outlives the qualification deadline,
# the operator's orderly shutdown
# and reboot over SSH with the host's /usr/bin/ssh, the machine-ending
# right, and a served boot whose NIC link is down from power-on (QMP
# set_link) serving once the link returns. Needs a kernel with the served
# boot mode and machine handles
# (syscalls 37 and 38) in ABSD_KERNEL_RUN.
# Work directory: ABSD_SERVED_WORK or .served-work; it is removed before and
# after the run, so concurrent runs need distinct directories.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
kernel=${ABSD_KERNEL_RUN:?set ABSD_KERNEL_RUN to a disposable kernel checkout}
qemu=${ABSD_QEMU:-qemu-system-x86_64}
work=${ABSD_SERVED_WORK:-$root/.served-work}

. "$root/scripts/inputs.sh"
absd_work_dir "$work" "$root/.served-work"
absd_not_kernel_source "$kernel"
test -f "$kernel/Makefile"
if [ "${ABSD_SKIP_BUILD:-0}" != 1 ]; then
    "$root/scripts/prepare-and-build.sh"
fi
for file in sshd.elf absd-fsd.elf absd-fsd-regenerate.elf sshtest.elf fsd-probe.elf fixture-import.elf \
    commands/absd-sh commands/cat; do
    test -f "$root/$file"
done
# Refuse a fixture selection that disagrees with the compiled services.
python3 -I - "$root" <<'PY'
import os, sys
sys.path.insert(0, sys.argv[1] + "/scripts")
import operator_image
operator_image.check_platform_release(sys.argv[1], os.environ.get("ABSD_RELEASE_ID") or "dev")
PY
rm -rf "${work:?}"
mkdir -p "$work"
absd_mark_work "$work"
python3 -I "$root/scripts/served-matrix.py" --work "$work" --kernel "$kernel" --shell "$root/commands/absd-sh" \
    --qemu "$qemu -cpu max,vendor=GenuineIntel,+rdrand" "$@"
rm -rf "${work:?}"
printf '%s\n' 'ABSD RUST SERVED OK'
