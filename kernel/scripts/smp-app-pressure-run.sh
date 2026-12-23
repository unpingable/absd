#!/bin/sh
boot_iso_tool=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/boot_iso.py
# Reuse one qualified native-input image for fresh topology/placement boots.
set -eu
kernel=${1:?qualified native ELF}; out=${2:?new directory}
cpus=${3:?2/4/6}; target=${4:?AP CPU}; expected=${5:?exact output fixture}; mutant=${6:-}
case "$cpus" in 2|4|6) ;; *) exit 1;; esac
case "$target" in 1|2|3|4|5) ;; *) exit 1;; esac
test "$target" -lt "$cpus"
option=''
case "$mutant" in '' ) ;; skip-timer) option=smp-app-skip-timer;; *) exit 1;; esac
cd "$(dirname "$0")/.."
mkdir "$out"
result=1
trap 'printf "%s\n" "$result" > "$out/status"' EXIT
mkdir -p "$out/iso/boot/grub"
cp "$kernel" "$out/iso/boot/absd-kernel"
cp "$expected" "$out/expected.txt"
sha256sum "$kernel" "$out/expected.txt" > "$out/inputs.sha256"
options="external smp-user-pressure smp-user-preempt smp-scheduler-test smp-multicore-pressure smp-ap-app smp-app-cpu=$target $option"
if [ "$cpus" != 2 ]; then options="$options smp-cpus=$cpus"; fi
printf '%s\n' 'set timeout=0' 'menuentry "ABSD real AP application pressure" {' " multiboot2 /boot/absd-kernel $options dev-vm" ' boot' '}' > "$out/iso/boot/grub/grub.cfg"
python3 -I "$boot_iso_tool" -o "$out/boot.iso" "$out/iso" > "$out/iso.log" 2>&1
qstatus=0
SMP_BENCH_VCPUS=$cpus SMP_TOPOLOGY=separate python3 -I scripts/smp-user-qemu.py "$out" > "$out/runner.log" 2>&1 || qstatus=$?
python3 -I - "$out/vcpu-placement.json" "$cpus" <<'PY'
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

import json, sys
from pathlib import Path
p=json.loads(Path(sys.argv[1]).read_text()); n=int(sys.argv[2])
_require((p['kvm']=={'enabled':True,'present':True}), ("scripts/smp-app-pressure-run.sh: p['kvm'] == {'enabled': True, 'present': True}"))
_require((p['host_topology']=='separate'), ("scripts/smp-app-pressure-run.sh: p['host_topology'] == 'separate'"))
_require((p['guest_topology']=={'sockets':1,'cores':n,'threads':1}), ("scripts/smp-app-pressure-run.sh: p['guest_topology'] == {'sockets': 1, 'cores': n, 'threads': 1}"))
v=p['vcpus']
_require((len(v)==n and sorted(x['cpu-index'] for x in v)==list(range(n))), ("scripts/smp-app-pressure-run.sh: len(v) == n and sorted((x['cpu-index'] for x in v)) == list(range(n))"))
_require((len({(x['host-package'],x['host-core']) for x in v})==n), ("scripts/smp-app-pressure-run.sh: len({(x['host-package'], x['host-core']) for x in v}) == n"))
_require((all(x['affinity']==[x['host-cpu']] for x in v)), ("scripts/smp-app-pressure-run.sh: all((x['affinity'] == [x['host-cpu']] for x in v))"))
PY
if [ -z "$mutant" ]; then
    test "$qstatus" -eq 3
    python3 -I scripts/check-external-output.py "$out/serial.log" "$out/expected.txt" > "$out/output-oracle.log" 2>&1
    python3 -I scripts/check-smp-app-pressure.py "$out/serial.log" --cpus "$cpus" --app-cpu "$target" > "$out/oracle.log" 2>&1
else
    test "$qstatus" -eq 7
    grep -Fq 'native application lacked task-specific preemption' "$out/serial.log"
    if grep -qx 'ABSD BOOT OK' "$out/serial.log"; then exit 1; fi
    python3 -I - "$out/serial.log" "$target" <<'PY'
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

import re, sys
from pathlib import Path
rows=Path(sys.argv[1]).read_text().splitlines()
traps=[r for r in rows if r.startswith('SMP APP TRAP ')]
inject=[r for r in rows if r.startswith('SMP APP PRESSURE INJECT ')]
_require((len(traps)==len(inject)==1), ('scripts/smp-app-pressure-run.sh: len(traps) == len(inject) == 1'))
def f(r): return dict(re.findall(r'([a-z0-9-]+)=(\S+)',r))
t,i=f(traps[0]),f(inject[0])
_require((t['cpu']==i['cpu']==sys.argv[2] and t['pid']==i['pid']), ("scripts/smp-app-pressure-run.sh: t['cpu'] == i['cpu'] == sys.argv[2] and t['pid'] == i['pid']"))
_require((i['timer-witness-omitted']=='1'), ("scripts/smp-app-pressure-run.sh: i['timer-witness-omitted'] == '1'"))
failure=next(j for j,r in enumerate(rows) if 'native application lacked task-specific preemption' in r)
_require((rows.index(traps[0])<failure and rows.index(inject[0])<failure), ('scripts/smp-app-pressure-run.sh: rows.index(traps[0]) < failure and rows.index(inject[0]) < failure'))
_require((t['cpl']=='3' and t['cr3']=='owned'), ("scripts/smp-app-pressure-run.sh: t['cpl'] == '3' and t['cr3'] == 'owned'"))
_require((not any(r.startswith('SMP APP SUMMARY ') for r in rows)), ("scripts/smp-app-pressure-run.sh: not any((r.startswith('SMP APP SUMMARY ') for r in rows))"))
print('SMP APP native timer witness negative control rejected at intended assertion')
PY
fi
result=0
