#!/bin/sh
boot_iso_tool=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/boot_iso.py
# Fresh local KVM fixed-work comparison cell; no automatic scaling verdict.
set -eu
kernel=${1:?kernel ELF}
out=${2:?new output directory}
vcpus=${3:?1 or 2}
topology=${4:-separate}
case "$vcpus" in
  1) options='smp-user-bench smp-bench-up' ;;
  2) options='smp-user-bench smp-user-preempt' ;;
  *) exit 1 ;;
esac
if [ "${SMP_SCHEDULER_TEST:-0}" = 1 ]; then
    test "$vcpus" -eq 2
    options="$options smp-scheduler-test"
fi
mkdir "$out"
result=1
trap 'printf "%s\n" "$result" > "$out/status"' EXIT
mkdir -p "$out/iso/boot/grub"
cp "$kernel" "$out/iso/boot/absd-kernel"
sha256sum "$kernel" > "$out/kernel.sha256"
printf '%s\n' 'set timeout=0' 'menuentry "ABSD fixed-work measurement" {' \
  " multiboot2 /boot/absd-kernel $options dev-vm" ' boot' '}' > "$out/iso/boot/grub/grub.cfg"
python3 -I "$boot_iso_tool" -o "$out/boot.iso" "$out/iso" > "$out/iso.log" 2>&1
qstatus=0
SMP_BENCH_VCPUS=$vcpus SMP_TOPOLOGY=$topology python3 -I scripts/smp-user-qemu.py "$out" || qstatus=$?
test "$qstatus" -eq 3
python3 -I - "$out" "$vcpus" <<'PY'
import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (
    not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")
):
    raise SystemExit("optimized Python refused")


def _require(condition, message):
    """Keep verdict predicates active and preserve negative-control exceptions."""
    if not condition:
        raise AssertionError(message)

import json,re,sys
from pathlib import Path
out=Path(sys.argv[1]);vcpus=int(sys.argv[2]);lines=(out/'serial.log').read_text().splitlines()
_require((lines.count('ABSD BOOT OK')==1), ("scripts/smp-bench-run.sh: lines.count('ABSD BOOT OK') == 1"))
_require((lines.count('SMP BENCH OK phases=3 tasks=6 work=exact reclaimed=1')==1), ("scripts/smp-bench-run.sh: lines.count('SMP BENCH OK phases=3 tasks=6 work=exact reclaimed=1') == 1"))
_require((not any(re.search('PANIC|KERNEL FAULT|FAILED',line) for line in lines)), ("scripts/smp-bench-run.sh: not any((re.search('PANIC|KERNEL FAULT|FAILED', line) for line in lines))"))
starts=[line for line in lines if line.startswith('SMP BENCH START ')]
ends=[line for line in lines if line.startswith('SMP BENCH DONE ')]
_require((len(starts)==len(ends)==3), ('scripts/smp-bench-run.sh: len(starts) == len(ends) == 3'))
rows=[]
for phase,(start,end) in enumerate(zip(starts,ends),1):
    _require((start==f'SMP BENCH START phase={phase} vcpus={vcpus}'), ("scripts/smp-bench-run.sh: start == f'SMP BENCH START phase={phase} vcpus={vcpus}'"))
    f={key:int(value) for key,value in re.findall(r'([a-z0-9-]+)=(\d+)',end)}
    _require((f['phase']==phase and f['vcpus']==vcpus and f['tsc']>0), ("scripts/smp-bench-run.sh: f['phase'] == phase and f['vcpus'] == vcpus and (f['tsc'] > 0)"))
    _require((f['units']==[2*(1<<26),20000,4000][phase-1]), ("scripts/smp-bench-run.sh: f['units'] == [2 * (1 << 26), 20000, 4000][phase - 1]"))
    if vcpus==1: _require((f['calls1']==f['dispatch1']==f['preempt1']==0), ("scripts/smp-bench-run.sh: f['calls1'] == f['dispatch1'] == f['preempt1'] == 0"))
    else:
        _require((f['calls1']>0 and f['dispatch1']>0), ("scripts/smp-bench-run.sh: f['calls1'] > 0 and f['dispatch1'] > 0"))
        if phase==1: _require((f['preempt1']>0), ("scripts/smp-bench-run.sh: f['preempt1'] > 0"))
    rows.append(f)
placement=json.loads((out/'vcpu-placement.json').read_text())
_require((len(placement['vcpus'])==vcpus and placement['kvm']['enabled']), ("scripts/smp-bench-run.sh: len(placement['vcpus']) == vcpus and placement['kvm']['enabled']"))
(out/'results.json').write_text(json.dumps(rows,indent=2)+'\n')
print('SMP BENCH EXACT OK vcpus='+str(vcpus))
PY
result=0
