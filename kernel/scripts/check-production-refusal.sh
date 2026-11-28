#!/bin/sh
# Deck-only oracle. No guest execution; see docs/PRODUCTION-REFUSAL-CHECK.md.
set -u
if [ "$#" -ne 5 ]; then
    echo 'usage: check-production-refusal.sh OPTION QEMU-STATUS SERIAL DISK BEFORE-SHA256' >&2
    exit 2
fi
option=$1; status=$2; log=$3; disk=$4; before=$5
result=0

# Independent of every log/status check: even a failed refusal must check the
# disk. Never let a short-circuited oracle turn an unobserved hash into a pass.
if hashed=$(sha256sum -- "$disk"); then
    actual=${hashed%% *}
    if ! printf '%s\n' "$before" | grep -Eq '^[0-9a-f]{64}$'; then
        echo 'disk sha256: INVALID baseline' >&2
        result=1
    elif [ "$actual" != "$before" ]; then
        echo "disk sha256: CHANGED before=$before after=$actual" >&2
        result=1
    else
        echo "disk sha256: unchanged $actual"
    fi
else
    echo 'disk sha256: UNAVAILABLE' >&2
    result=1
fi

if [ "$status" != 7 ]; then
    echo "production refusal: unexpected QEMU status $status" >&2
    result=1
fi
case "$option" in
    bsp-refusal-test)
        # C1 permits ordinary read-only probing before startup-mode refusal.
        # The qualification trigger and all init/success/distress records are
        # forbidden; this is not an early-device-refusal guarantee.
        count=$(grep -cx 'INIT PROFILE REFUSED startup mode' "$log")
        if [ "$count" != 1 ]; then
            echo 'production refusal: missing or repeated exact C1 refusal' >&2
            result=1
        fi
        if grep -q 'FIXTURE\|^ABSD BOOT OK$\|USER INIT STARTED\|SHELL AUTHORITY\|ABSD PANIC\|KERNEL FAULT vector=' "$log"; then
            echo 'production refusal: fixture, init, success or distress output' >&2
            result=1
        fi
        ;;
    'durable=0 net nvme-write=absd nic-ring-fault'|'net-probe nic-tx-hold')
        want='FAULT FIXTURE UNAVAILABLE nic' ;;
    'shell usb-keyboard usb-keyboard-recovery-test=late-entry')
        want='FAULT FIXTURE UNAVAILABLE usb-keyboard' ;;
    'usb-keyboard xhci-fault=short-read') want='XHCI FAULT UNKNOWN' ;;
    'usb-keyboard xhci-pagesize=0') want='XHCI OPTION VALUE INVALID' ;;
    'xhci-probe xhci-firmware=release') want='XHCI FIRMWARE MODEL UNKNOWN' ;;
    *)
        echo "production refusal: unknown option $option" >&2
        exit 1 ;;
esac
if [ "$option" != bsp-refusal-test ]; then
    if ! grep -q "$want" "$log"; then
        echo 'production refusal: expected early refusal absent' >&2
        result=1
    fi
    # Preserve the existing deck's early-device ban exactly for these six.
    if grep -q 'NVME\|BLOCK BACKEND\|^NIC \|XHCI FOUND\|USER INIT STARTED\|ABSD PANIC\|KERNEL FAULT vector=' "$log"; then
        echo 'production refusal: early-device, init or distress output' >&2
        result=1
    fi
fi
exit "$result"
