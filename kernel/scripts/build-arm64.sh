#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
output=${ABSD_ARM_BUILD:-"$root/build/arm64"}
mkdir -p "$output"
# Resolve caller-relative paths before selecting the kernel Rust toolchain.
output=$(CDPATH= cd -- "$output" && pwd)
case ${LLVM_OBJCOPY:-} in
    /*) ;;
    */*) LLVM_OBJCOPY="$PWD/$LLVM_OBJCOPY" ;;
esac
cd "$root"
user_target=aarch64-unknown-none
objcopy=${LLVM_OBJCOPY:-llvm-objcopy-18}
if [ -z "${LLVM_OBJCOPY:-}" ] && ! command -v "$objcopy" >/dev/null 2>&1; then
    # rustup's llvm-tools-preview includes a cross-target objcopy on macOS.
    objcopy="$(rustc --print target-libdir)/../bin/llvm-objcopy"
    if [ ! -x "$objcopy" ]; then
        echo "Install rustup component llvm-tools-preview or set LLVM_OBJCOPY" >&2
        exit 1
    fi
fi
bins="$output/user/$user_target/release"
features=${ABSD_ARM_FEATURES:-arm64}
case ",$features," in
*,arm64-shell,*)
    set -- --bin init --bin shell --bin hello_b --bin sleeper --bin trap
    export ABSD_ARM_INIT_ELF="$bins/init" ABSD_ARM_SHELL_ELF="$bins/shell"
    export ABSD_ARM_HELLO_B_ELF="$bins/hello_b" ABSD_ARM_SLEEPER_ELF="$bins/sleeper"
    export ABSD_ARM_TRAP_ELF="$bins/trap"
    ;;
*)
    set -- --bin portability --bin fault
    export ABSD_ARM_INIT_ELF="${ABSD_ARM_INIT_ELF:-$bins/portability}" ABSD_ARM_FAULT_ELF="$bins/fault"
    ;;
esac
RUSTFLAGS="-C relocation-model=static -C code-model=large -C link-arg=-T$root/user/arch-aarch64.ld" \
    cargo build --manifest-path "$root/user/Cargo.toml" --target "$user_target" \
    --target-dir "$output/user" --release --bin exit7 "$@"
ABSD_ARM_EXIT7_ELF="$bins/exit7" RUSTFLAGS="${ABSD_ARM_KERNEL_CFG:-} -C relocation-model=static -C link-arg=-T$root/src/arch/aarch64/linker.ld" \
    cargo build --manifest-path "$root/Cargo.toml" --target aarch64-unknown-none-softfloat \
    --target-dir "$output/kernel" --features "$features" --bin absd-arm64
"$objcopy" -O binary "$output/kernel/aarch64-unknown-none-softfloat/debug/absd-arm64" "$output/kernel.img"
sha256sum "$output/kernel.img"
