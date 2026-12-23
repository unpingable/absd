#!/bin/bash
set -euo pipefail
umask 077
# Both boots and the workload must stay inside the same leased route.
[[ $# == 1 && $1 =~ ^[a-f0-9]{64}$ ]] || exit 64
readonly admission=989ffd7229d6cd5941b0da0af31c34c79b9f97a734d7555bc7b4ccdf907076aa
[[ $1 == "$admission" ]] || exit 65
root=/build-root
previous=$root/absd-accounted-noboot-control-p5f-01/native-c-mode0-01/native-workflow-m0-r4-fresh-01
control=$root/absd-accounted-noboot-control-p5f-01/native-c-mode0-01/native-workflow-m0-r4-reuse-02
job=$root/absd-accounted-native-c-p5f-m0-01
work=$job/native-workflow-m0-r4-reuse-02-runtime
route=$root/container-route/absd-run
echo "private guest execution unavailable in the source snapshot" >&2
exit 65
[[ $(id -u) != 0 && $(realpath -- "$control") == "$control" &&
   $(stat -c '%u %a' "$control") == "$(id -u) 700" ]] || exit 65
for path in WORKFLOW-ADMITTED.json PACKET.sha256 boot-gate.py workflow-driver; do
    [[ -f $control/$path && ! -L $control/$path && $(stat -c '%u %h' "$control/$path") == "$(id -u) 1" ]] || exit 65
done
cd "$control"
printf '%s  WORKFLOW-ADMITTED.json\n' "$1" | sha256sum --strict -c -
sha256sum --strict -c PACKET.sha256
# The packet must run with the limits its own acquisition.py derives (test_launch_settings.py).
python3 -B -I launch_settings.py . || exit 65
python3 -B -I - <<'PY'
import hashlib
import json
import re
from pathlib import Path

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def unique(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise SystemExit(f"duplicate JSON key {key!r} in WORKFLOW-ADMITTED.json")
        seen[key] = value
    return seen

d = json.loads(Path("WORKFLOW-ADMITTED.json").read_bytes(), object_pairs_hook=unique)
if (d["scope"] != "native-C-workflow-mode0-r4-reuse-only"
        or d["packet_sha256"] != sha("PACKET.sha256")
        or d["driver_sha256"] != sha("workflow-driver")
        or d["readiness_evidence_sha256"] != "a83a1eb6c94d66bf48d4fb5b55761278298511648f3e05c8f8799891c46e550a"
        or d["prior_boot_id"] != "c5a49d8aeaa1e94197c999c9207dba39"
        or d["boot_order"] != ["first", "reboot"] or type(d["loopback_port"]) is not int or d["loopback_port"] != 22288):
    raise SystemExit("wrong approved packet or executable driver")
PY
[[ -x workflow-driver && -x boot-gate.py ]] || exit 65
printf '%s  %s\n' f6e958f040424350dd4e4bd13c13b28964f05dbc635322cc5a14cdb205e513db "$route" \
    9be40b5f62b8799cec1fa66a3a1082f3b995552ec1603df632854a14893520e2 "$root/container-route/inner.sh" | sha256sum --strict -c -
[[ $(cat "$root/container-route/IMAGE.pin") == f588ec32c45882bae99719b7c2c65b48cd10c8d2829f871f3623467ebb8f8d06 ]] || exit 65
lock=$root/gate-inputs/.gates.lock
[[ -f $lock && $(realpath -- "$lock") == "$lock" ]] || exit 65
exec 9<"$lock"
flock -n 9 || exit 75
lease_identity=$(stat -Lc '%d:%i' /proc/$$/fd/9)
[[ $lease_identity == "$(stat -c '%d:%i' "$lock")" ]] || exit 65
python3 -B -I - "$lease_identity" <<'LEASE'
import json
import sys
from pathlib import Path

def unique(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise SystemExit(f"duplicate JSON key {key!r} in WORKFLOW-ADMITTED.json")
        seen[key] = value
    return seen

d = json.loads(Path("WORKFLOW-ADMITTED.json").read_bytes(), object_pairs_hook=unique)
if d.get("lease_device_inode") != sys.argv[1]:
    raise SystemExit("wrong admitted common lease")
LEASE
unset SSH_AUTH_SOCK
no_guest() {
    local rows
    rows=$(ps -eo stat=,comm=,args=) || return
    awk '$1 !~ /^Z/ && $2 ~ /^qemu-system/ && index($0, "absd-accounted-native-c-p5f-m0-01") {busy=1} END {exit busy+0}' <<< "$rows"
}
no_guest || exit 75
listeners=$(ss -Htan 'sport = :22288')
[[ -z $listeners ]] || exit 75
for fs in / "$root"; do
    free=$(df -B1 --output=avail "$fs" | tail -1)
    inodes=$(df --output=iavail "$fs" | tail -1)
    ((free >= 96636764160 && inodes >= 1024)) || exit 65
done
awk -v threads="$(nproc)" '{exit !($1<10 && $1+12<=threads)}' /proc/loadavg
awk '/^MemAvailable:/ {ok=($2>=20*1024*1024)} END {exit !ok}' /proc/meminfo
old_receipt=$job/receipts/20261202T030026Z-253526.txt
for file in "$previous/native.status" "$previous/route.log" "$job/native-workflow-m0-r4-fresh-01/first.closed.json" "$old_receipt"; do
    [[ -f $file && $(realpath -- "$file") == "$file" ]] || exit 65
done
printf '%s  %s\n' \
  062fe8adbc7628367c04470765867ab0ee4c72cb747ab24c5d1ae6315fe8464a "$previous/native.status" \
  54c1e2e72e17cad7405f858387bca4d2b99b991d3e0a21e5ff828b051cc7baef "$previous/route.log" \
  c439ebf2b201890b8d3ddbfbbe267277decefa63fc728f65493a5a63242ba96c "$job/native-workflow-m0-r4-fresh-01/first.closed.json" \
  cc7e7e395fc290639b2ea99f33d5f88d9d0c7333b719433a785a5f45c021b05a "$old_receipt" | sha256sum --strict -c -
grep -Fxq "job $job" "$old_receipt"
grep -Fxq 'rc 1' "$old_receipt"
grep -Fxq 'container-left none' "$old_receipt"
for path in "$work" native.identity native.status native.status.pending route.log w4-adjudication.txt; do
    [[ ! -e $path && ! -L $path ]] || exit 65
done
set -o noclobber
printf 'pid=%s sid=%s start_ticks=%s admission_sha256=%s\n' "$$" "$(ps -o sid= -p "$$" | tr -d ' ')" \
    "$(awk '{print $22}' /proc/$$/stat)" "$1" > native.identity
close() {
    local rc=$?
    trap - EXIT
    until no_guest; do sleep 2; done
    printf 'rc=%s live_qemu=0 utc=%s\n' "$rc" "$(date -u +%FT%TZ)" > native.status.pending
    mv -T native.status.pending native.status
    exit "$rc"
}
trap close EXIT
mkdir -m 700 "$work"
ABSD_MEM=16G ABSD_TIMEOUT=11700 ABSD_MIN_FREE_GB=90 "$route" "$job" -- \
    env ABSD_FSD_ACCOUNTED=0 "$control/workflow-driver" "$control/boot-gate.py" "$work" "$1" </dev/null > route.log 2>&1
[[ -f $work/first.closed.json && -f $work/reboot.closed.json && -f $work/workflow-adjudication.json ]] || exit 65
receipt=$(sed -n 's/^absd-run: rc=0 receipt //p' route.log)
[[ $receipt == "$job"/receipts/*.txt && -f $receipt && $(realpath -- "$receipt") == "$receipt" ]] || exit 65
grep -Fxq "job $job" "$receipt"
grep -Fxq 'rc 0' "$receipt"
grep -Fxq 'container-left none' "$receipt"
if grep -q '^tampered ' "$receipt"; then exit 65; fi
# The route's own receipt binds what ran: the timeout it enforced and the exact command, no overrides.
grep -Eq '^mode run kvm=[^ ]+ net=[^ ]+ mem=[^ ]+ timeout=11700$' "$receipt" || exit 65
expected=$(printf 'command'; printf ' %q' env ABSD_FSD_ACCOUNTED=0 "$control/workflow-driver" "$control/boot-gate.py" "$work" "$1")
grep -Fxq -- "$expected" "$receipt" || exit 65
python3 -B -I "$control/adjudicate.py" "$work/r2-receipt.json" --route-receipt "$receipt" > w4-adjudication.txt || exit 65
sha256sum "$receipt"
