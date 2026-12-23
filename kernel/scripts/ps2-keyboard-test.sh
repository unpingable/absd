#!/bin/sh
# The opt-in i8042 keyboard on the laptop-shaped QEMU machine
# (docs/PS2-KEYBOARD.md): q35, OVMF, no serial port, no USB keyboard. The
# host types on the machine's PS/2 keyboard (HMP sendkey) and reads the
# shell's answers back from the screen. Each result line is printed only
# after its checks pass; any failed check stops the script nonzero.
#
#   ps2-keyboard-test.sh SHELL_ISO REFUSE_ISO [QEMU]
set -eu
shell_iso=${1:?shell iso}
refuse_iso=${2:?refusal iso}
qemu=${3:-qemu-system-x86_64}
cd "$(dirname "$0")/.."
work=build/ps2-keyboard
rm -rf "${work:?}"
mkdir -p "$work"

die() { printf 'PS2 KEYBOARD TEST FAILED: %s\n' "$*" >&2; exit 1; }
has() { grep -qx "$1" "$2" || die "$2 lacks '$1'"; }
has_re() { grep -q "$1" "$2" || die "$2 lacks /$1/"; }
lacks() { if grep -q "$1" "$2"; then die "$2 has /$1/"; fi; }
# Kernel distress anywhere in what a boot left behind fails the run, whatever
# the boot's own status was.
distress() {
    if grep -rq 'ABSD PANIC\|KERNEL FAULT vector=' "$work"; then
        die "kernel panic or fault text under $work"
    fi
}

# 1. Type two commands at the shell prompt; judge by their output.
log=$work/shell.log
status=0
# The first line is typed once the shell's first console read is registered:
# the kernel then draws SHELL CONSOLE BLOCKED under the prompt
# (src/syscalls.rs, b4139b7d), and init's lines may follow it, so neither the
# prompt nor the receipt need be the newest row. Later prompts carry no receipt.
python3 -I scripts/laptop-boot.py --qemu "$qemu" --iso "$shell_iso" --log "$log" \
    --describe "$work/shell.machine" --type-after 'SHELL CONSOLE BLOCKED=hello-b\n' --type-after '>=quit\n' \
    --timeout 300 > "$work/shell.result" 2> "$work/shell.stderr" || status=$?
cat "$work/shell.result"
distress
test "$status" -eq 0 || { cat "$work/shell.stderr" >&2; die "shell boot status=$status"; }
has_re '^LAPTOP BOOT boot status=3 halt=0 lines=[0-9]* gaps=0 profile=thinkpad$' "$work/shell.result"
has 'LAPTOP TYPED steps=2/2' "$work/shell.result"
test "$(head -n 1 "$log")" = 'ABSD KERNEL BOOT' || die "transcript does not start at the kernel's first line"
has_re '^PS2 KEYBOARD READY translation=on firmware=0x[0-9a-f]* readback=0x[0-9a-f]*,0x[0-9a-f]* selftest=0x0*55 discarded=[0-9]*$' "$log"
lacks 'PS2 KEYBOARD UNAVAILABLE' "$log"
lacks 'PS2 KEYBOARD REFUSED' "$log"
# The shell does not echo, so a command's first output line shares the
# prompt's row.
has_re 'user-B: hello from ELF userspace$' "$log"
has_re 'shell: hello-b exited 0$' "$log"
has_re 'shell: bye$' "$log"
has 'SHELL SESSION OK' "$log"
has 'ABSD BOOT OK' "$log"
# The typing can only have come through the i8042: the machine has no
# serial port and no USB keyboard.
machine=$work/shell.machine
if grep -Eq 'dev: (isa-serial|pci-serial|pci-serial-2x|pci-serial-4x|usb-serial|usb-kbd|virtio-keyboard)' "$machine"; then
    die "a serial port or another keyboard is present"
fi
echo "PS2 KEYBOARD SHELL OK typed=hello-b,quit source=i8042 firmware=OVMF machine=q35 serial_devices=0"

# 2. The word beside usb-keyboard is refused on the screen before any
# keyboard is started.
log=$work/refuse.log
status=0
python3 -I scripts/laptop-boot.py --qemu "$qemu" --iso "$refuse_iso" --log "$log" \
    --timeout 300 > "$work/refuse.result" 2> "$work/refuse.stderr" || status=$?
cat "$work/refuse.result"
distress
test "$status" -eq 0 || { cat "$work/refuse.stderr" >&2; die "refusal boot status=$status"; }
has_re '^LAPTOP BOOT boot status=7 halt=1 lines=[0-9]* gaps=0 profile=thinkpad$' "$work/refuse.result"
has 'PS2 KEYBOARD REFUSED combination=usb-keyboard' "$log"
lacks 'PS2 KEYBOARD READY' "$log"
lacks 'USB KEYBOARD' "$log"
lacks 'USER INIT STARTED' "$log"
echo "PS2 KEYBOARD REFUSAL OK combination=usb-keyboard halt=1"
