#!/bin/sh
boot_iso_tool=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/boot_iso.py
# Builds operator A1 media; never writes a block device or modifies firmware.
# Default initialization-only entry installs no frame DMA rings.
# The frame entry is a bind request (docs/GENERIC-X86.md): `net-i219` alone is
# refused on a physical machine, so the entry carries the experimental
# profile and selects the LAN function from the operator census.
# The mode word (`net-probe`) stays first: the first word of a boot line is
# the mode, and a request word there refuses the boot.
set -eu
case ${I219_BDF-} in
  [0-9a-fA-F][0-9a-fA-F]:[01][0-9a-fA-F].[0-7]) ;;
  *) echo 'Set I219_BDF to the observed LAN address (bb:dd.f)' >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
make physical-build
work=build/i219-native
mkdir -p "$work/iso/boot/grub"
cp build/physical/target/debug/absd-kernel "$work/iso/boot/absd-kernel"
printf '%s\n' 'insmod all_video' 'set timeout=10' 'set default=0' \
 'menuentry "ABSD I219 initialization only - no frame DMA" {' \
 ' multiboot2 /boot/absd-kernel i219-init halt-on-exit' ' boot' '}' \
 'menuentry "ABSD I219 frame qualification - experimental uncontained DMA, '$I219_BDF'" {' \
 ' multiboot2 /boot/absd-kernel net-probe net-i219 dma-experimental dma-uncontained=i219@'$I219_BDF' halt-on-exit' ' boot' '}' \
 > "$work/iso/boot/grub/grub.cfg"
python3 -I "$boot_iso_tool" -o "$work/absd-i219.iso" "$work/iso"
sha256sum "$work/absd-i219.iso" "$work/iso/boot/absd-kernel"
echo 'i219-iso: staged only; physical use requires operator qualification admission (docs/hardware/I219-NATIVE.md)'
