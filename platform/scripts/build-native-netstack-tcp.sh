#!/bin/sh
# Isolated development build of the TCP service probe on the ABSD-written
# engine (absd-netstack, absd-coord #156 N2) for
# scripts/native-netstack-tcp-matrix.py. Uses the pinned Rust patch, target
# and lock; does not rebuild an SDK/kit; runs no guest.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"
ABSD_PROFILE=${ABSD_PROFILE:-core}
export ABSD_PROFILE
. "$root/scripts/inputs.sh"
absd_rust_remap
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
"$root/scripts/stage-library.sh"
env -u CARGO_ENCODED_RUSTFLAGS -u RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
    CARGO_BUILD_JOBS=1 ABSD_REAL_RUSTC="$toolchain/bin/rustc" \
    ABSD_STAGED_SYSROOT="$root/.staged-sysroot" RUSTC="$root/scripts/rustc-staged.sh" \
    RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH="$root/targets" \
    cargo +1.95.0 --config "$ABSD_RUST_REMAP" build \
    -Z build-std=core,alloc,std,panic_abort --release --locked --offline \
    --features native-netstack-tcp-probe --bin netstack_tcp_service_probe
llvm-strip-18 -o "$root/netstack-tcp-service-probe.elf" \
    "$root/target/x86_64-unknown-absd/release/netstack_tcp_service_probe"
sha256sum "$root/netstack-tcp-service-probe.elf"
