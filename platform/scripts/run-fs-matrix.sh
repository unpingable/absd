#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
kernel=${ABSD_KERNEL_RUN:-$(dirname "$root")/absd-kernel-std-run}
work=${ABSD_FS_WORK:-$root/.fs-work}

# SQLite randomness, filesystem identities, and AG lifecycle nonces use
# RDRAND; pin the same virtual CPU identity as the other durable workloads.
: "${ABSD_QEMU:=qemu-system-x86_64 -cpu max,vendor=GenuineIntel,+rdrand}"

. "$root/scripts/inputs.sh"
absd_not_kernel_source "$kernel"
test -f "$kernel/Makefile"
if [ "${ABSD_SKIP_BUILD:-0}" != 1 ]; then
    "$root/scripts/prepare-and-build.sh"
fi
elf_header=$(readelf -h "$root/ag-sqlite.elf") || { printf '%s\n' "$elf_header" >&2; exit 1; }
test "$(printf '%s\n' "$elf_header" | awk '$1 == "Type:" { print $2 }')" = EXEC
elf_undefined=$(nm -u "$root/ag-sqlite.elf") || { printf '%s\n' "$elf_undefined" >&2; exit 1; }
test -z "$elf_undefined"
rm -rf "$work"
python3 -I "$root/scripts/fs-matrix.py" \
    --kernel "$kernel" --elf "$root/ag-sqlite.elf" \
    --work "$work" --qemu "$ABSD_QEMU" ${ABSD_FS_ARGS:-}
rm -rf "$work"
printf '%s\n' 'ABSD RUST FS AG SQLITE OK'
