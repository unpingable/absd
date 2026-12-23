#!/bin/sh
boot_iso_tool=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/boot_iso.py
set -eu

kernel=$1
output=$2
# #185/#188: the BSP refusal and handoff triggers (qualification-only since
# #188 C1) and the parked-AP suite boot use the explicit test-init kernel;
# production must refuse the old trigger words.
suite_kernel=${3:?usage: check-smp-up-prep.sh PRODUCTION-KERNEL OUTPUT TEST-INIT-KERNEL}
python3 -I scripts/check-init-profile.py --kernel production "$kernel"
python3 -I scripts/check-init-profile.py --kernel test "$suite_kernel"
mkdir -p "$output/iso/boot/grub"
cp "$kernel" "$output/iso/boot/absd-kernel"

# build_iso ISO TREE: boot_iso.py output goes to ISO.log; a refusal is printed.
build_iso() {
    if ! python3 -I "$boot_iso_tool" -o "$1" "$2" >"$1.log" 2>&1; then
        cat "$1.log" >&2
        echo "check-smp-up-prep: boot ISO step failed for $1" >&2
        return 1
    fi
}

boot_case() {
    name=$1
    options=$2
    cpu_count=$3
    printf '%s\n' 'set timeout=0' "menuentry ABSD-$name {" \
        "  multiboot2 /boot/absd-kernel $options dev-vm" '  boot' '}' \
        > "$output/iso/boot/grub/grub.cfg"
    build_iso "$output/$name.iso" "$output/iso"
    status=0
    timeout 60s qemu-system-x86_64 -smp "$cpu_count" \
        -cdrom "$output/$name.iso" -display none \
        -serial "file:$output/$name.serial.log" -no-reboot -no-shutdown \
        -nic none -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        >/dev/null 2>&1 || status=$?
}

# #188 C1: the triggers exist only in qualification builds. Production
# refuses the old words before init and prints no fixture record.
for word in bsp-refusal-test handoff-negative-test; do
    boot_case "production-$word" "$word" 1
    if [ "$status" -ne 7 ]; then
        echo "production-$word: unexpected QEMU exit $status" >&2
        exit 1
    fi
    if ! grep -q '^INIT PROFILE REFUSED startup mode$' "$output/production-$word.serial.log"; then
        echo "production-$word: no refusal" >&2
        exit 1
    fi
    if grep -q 'FIXTURE' "$output/production-$word.serial.log"; then
        echo "production-$word: fixture ran in production" >&2
        exit 1
    fi
done

cp "$suite_kernel" "$output/iso/boot/absd-kernel"
boot_case bsp-refusal bsp-refusal-test 1
if [ "$status" -ne 11 ]; then
    echo "bsp-refusal: unexpected QEMU exit $status" >&2
    exit 1
fi
if ! grep -q '^BSP REFUSAL FIXTURE$' "$output/bsp-refusal.serial.log"; then
    echo 'bsp-refusal: fixture record absent' >&2
    exit 1
fi
if grep -q '^ABSD KERNEL BOOT$' "$output/bsp-refusal.serial.log"; then
    echo 'bsp-refusal: kernel continued after refusal' >&2
    exit 1
fi

boot_case handoff-negative handoff-negative-test 1
if [ "$status" -ne 7 ]; then
    echo "handoff-negative: unexpected QEMU exit $status" >&2
    exit 1
fi
if ! grep -q '^HANDOFF NEGATIVE FIXTURE$' "$output/handoff-negative.serial.log"; then
    echo 'handoff-negative: fixture record absent' >&2
    exit 1
fi
if ! grep -q 'handoff is not on a CPU-owned stack' "$output/handoff-negative.serial.log"; then
    echo 'handoff-negative: departure assertion did not reject task stack' >&2
    exit 1
fi
if grep -q '^ABSD BOOT OK$' "$output/handoff-negative.serial.log"; then
    echo 'handoff-negative: suite unexpectedly completed' >&2
    exit 1
fi

boot_case parked-ap 'suite' 2
if [ "$status" -ne 3 ]; then
    echo "parked-ap: unexpected QEMU exit $status" >&2
    exit 1
fi
if ! grep -q '^ABSD BOOT OK$' "$output/parked-ap.serial.log"; then
    echo 'parked-ap: BSP suite did not complete' >&2
    exit 1
fi
if grep -q '^ABSD PANIC:' "$output/parked-ap.serial.log"; then
    echo 'parked-ap: unexpected kernel panic' >&2
    exit 1
fi
echo 'SMP UP PREP TEST OK'
