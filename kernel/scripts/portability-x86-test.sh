#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"
output=build/arm64/x86-portability
mkdir -p "$output"
RUSTFLAGS="-C relocation-model=static -C code-model=large -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie -C link-arg=-Wl,-T,$root/user/linker.ld" cargo build --release --manifest-path user/Cargo.toml --target x86_64-unknown-linux-gnu --target-dir "$output/user" --bin portability
ABSD_PORTABILITY_ELF="$root/$output/user/x86_64-unknown-linux-gnu/release/portability" make external-iso EXTERNAL_TARGET="$output/kernel"
status=0
case "${ABSD_PORTABILITY_X86_ACCEL:-tcg}" in
 kvm) set -- qemu-system-x86_64 -accel kvm -cpu host ;;
 tcg) set -- qemu-system-x86_64 -accel tcg ;;
 *) echo 'ABSD_PORTABILITY_X86_ACCEL must be kvm or tcg' >&2; exit 1 ;;
esac
timeout 60 "$@" -cdrom build/absd-external.iso -display none -serial "file:$output/serial.log" -no-reboot -no-shutdown -nic none -device isa-debug-exit,iobase=0xf4,iosize=0x04 || status=$?
test "$status" -eq 3
# Required markers (incl. #231 crash record and fault PC) and the panic check: scripts/portability-markers.py.
python3 -I scripts/portability-markers.py "$output/serial.log"
printf '%s\n' 'PORTABILITY X86 PASS'
