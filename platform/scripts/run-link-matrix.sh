#!/bin/sh
# Vertical A link cases (scripts/link-matrix.py); optional `--only CASE`. Host rules while U1 runs: nice 10, one QEMU of this lane,
# 1-minute load <= 10. ABSD_KERNEL_RUN is a disposable kernel copy.
# Work directory: ABSD_LINK_WORK or .link-work; it is removed before and after
# the run.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
lane=$(dirname "$root")
kernel=${ABSD_KERNEL_RUN:?set ABSD_KERNEL_RUN to a disposable kernel copy}
qemu=${ABSD_QEMU:-qemu-system-x86_64}
work=${ABSD_LINK_WORK:-$root/.link-work}
# Kernel and platform inputs only, as run-core-fsd-recovery.sh: never stage integration workloads.
ABSD_PROFILE=core
export ABSD_PROFILE
. "$root/scripts/inputs.sh"
absd_work_dir "$work" "$root/.link-work"
absd_not_kernel_source "$kernel"
test -f "$kernel/Makefile"
load=$(cut -d' ' -f1 /proc/loadavg)
if awk -v l="$load" 'BEGIN { exit !(l > 10) }'; then
    echo "run-link-matrix: 1-minute load $load exceeds 10; not starting QEMU" >&2; exit 1
fi
processes=$(ps -eo args=) || { printf '%s\n' "$processes" >&2; exit 1; }
if printf '%s\n' "$processes" | awk -v lane="$lane" '$1 ~ /qemu-system/ && index($0, lane) { f = 1 } END { exit !f }'; then
    echo "run-link-matrix: a QEMU of this lane is already running" >&2; exit 1
fi
if [ "${ABSD_SKIP_BUILD:-0}" != 1 ]; then "$root/scripts/prepare-and-build.sh"; fi
for file in sshd.elf absd-fsd.elf sshtest.elf fsd-probe.elf fixture-import.elf commands/absd-sh commands/cat; do
    test -f "$root/$file"
done
rm -rf "${work:?}"; mkdir -p "$work"; absd_mark_work "$work"
# Host controls for the fault-reset successor oracle and the case count.
python3 -B -I "$root/scripts/test_link_matrix.py"
# The disabled-nic-budget case also prints WRITABLE RECOVERY UNSUPPORTED
# (owner 2026-10-19; #63): a disclosed capability, not a pass.
# Kernel #188 slice 3: nic-ring-fault and nic-tx-hold[-stuck] exist only in the
# kernel's fault-qualification build (production refuses them at entry). Those
# cases build their ISOs through served_kernel.py's own fault-qualification
# selection (ABSD_SERVED_FAULT_QUALIFICATION=1); every other case uses the
# ordinary served kernel. Cases run in link-matrix.py's own order, one
# `--only` run each, each in a fresh work directory.
fault_cases="disabled-nic disabled-nic-budget tx-hold tx-hold-stuck"
production_cases="link-down-at-boot loss-after-ready flaps persistent-outage absent-nic"
run_case() {
    case " $fault_cases " in *" $1 "*) fault=1 ;; *) fault=0 ;; esac
    rm -rf "${work:?}"; mkdir -p "$work"; absd_mark_work "$work"
    ABSD_SERVED_FAULT_QUALIFICATION=$fault nice -n 10 python3 -I "$root/scripts/link-matrix.py" --work "$work" \
        --kernel "$kernel" --shell "$root/commands/absd-sh" \
        --qemu "$qemu -cpu max,vendor=GenuineIntel,+rdrand" --only "$1"
}
if [ $# -eq 0 ]; then
    for case in $production_cases $fault_cases; do run_case "$case"; done
elif [ $# -eq 2 ] && [ "$1" = --only ]; then
    run_case "$2"
else
    echo "usage: run-link-matrix.sh [--only CASE]" >&2; exit 2
fi
rm -rf "${work:?}"
printf '%s\n' 'ABSD RUST LINK OK'
