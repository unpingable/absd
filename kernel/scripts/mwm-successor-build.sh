#!/bin/sh
boot_iso_tool=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/boot_iso.py
# One stock-build slice; never launches QEMU.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
output="$root/build/successor"
export ABSD_USER_SUCCESSOR=1 ABSD_USER_MWM=1 CARGO_BUILD_JOBS=2
sh "$root/scripts/build-user.sh" "$output/user"
export ABSD_EXTERNAL_USER_ELF="$output/user/mwm_successor_producer.elf"
export CARGO_TARGET_DIR="$output/target"
# Use the root package's build-script event from this Cargo invocation.
# Retained outputs in the target directory are not candidate selectors.
sh "$root/scripts/kernel-cargo.sh" metadata --offline --format-version=1 --no-deps \
    --manifest-path "$root/Cargo.toml" > "$output/kernel-metadata.json"
if sh "$root/scripts/kernel-cargo.sh" rustc --manifest-path "$root/Cargo.toml" \
    --message-format=json --bin absd-kernel --features mwm-experiment -- -C relocation-model=static \
    -C code-model=kernel -C no-redzone=yes -C link-arg=-T"$root/linker.ld" \
    -C link-arg=-nostdlib -C link-arg=-no-pie -C link-arg=-Wl,--build-id=sha1 \
    > "$output/kernel-build.jsonl"; then
    embedded=$(python3 -I "$root/scripts/cargo-build-output.py" \
        --metadata "$output/kernel-metadata.json" --messages "$output/kernel-build.jsonl" \
        --manifest-path "$root/Cargo.toml" --target-dir "$output/target")
else
    status=$?
    python3 -I "$root/scripts/cargo-build-output.py" --messages "$output/kernel-build.jsonl" \
        --diagnostics-only || :
    exit "$status"
fi
cmp "$ABSD_EXTERNAL_USER_ELF" "$embedded/mwm_successor_producer.elf"
mkdir -p "$output/iso/boot/grub"
cp "$output/target/debug/absd-kernel" "$output/iso/boot/absd-kernel"
printf '%s\n' 'set timeout=0' 'menuentry "ABSD successor slice 3" {' \
    '  multiboot2 /boot/absd-kernel mwm-demo halt-on-exit' '  boot' '}' \
    > "$output/iso/boot/grub/grub.cfg"
python3 -I "$boot_iso_tool" -o "$output/slice3.iso" "$output/iso"
sha256sum "$ABSD_EXTERNAL_USER_ELF" "$output/target/debug/absd-kernel" \
    "$output/slice3.iso" > "$output/artifacts.sha256"
