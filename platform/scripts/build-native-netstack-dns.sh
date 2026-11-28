#!/bin/sh
# Isolated development build of the native DNS client and its pipe service
# on the ABSD-written engine (absd-netstack, absd-coord #156 N0+N1). The
# client is the unchanged dns_client (native-dns-probe); only the service
# differs: it opens NativeStack instead of absd_net::Stack. Uses the pinned
# Rust patch, target and lock; does not rebuild an SDK/kit; runs no guest.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"
ABSD_PROFILE=${ABSD_PROFILE:-core}
export ABSD_PROFILE
. "$root/scripts/inputs.sh"
absd_rust_remap
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
"$root/scripts/stage-library.sh"
build() {
    env -u CARGO_ENCODED_RUSTFLAGS -u RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
        CARGO_BUILD_JOBS=1 ABSD_REAL_RUSTC="$toolchain/bin/rustc" \
        ABSD_STAGED_SYSROOT="$root/.staged-sysroot" RUSTC="$root/scripts/rustc-staged.sh" \
        RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH="$root/targets" \
        ABSD_DNS_CLIENT_ELF="$root/dns-client.elf" \
        cargo +1.95.0 --config "$ABSD_RUST_REMAP" build \
        -Z build-std=core,alloc,std,panic_abort --release --locked --offline \
        --features "$1" --bin "$2"
}
build native-dns-probe dns_client
llvm-strip-18 -o "$root/dns-client.elf" "$root/target/x86_64-unknown-absd/release/dns_client"
build native-netstack-dns-probe netstack_dns_service_probe
llvm-strip-18 -o "$root/netstack-dns-service-probe.elf" \
    "$root/target/x86_64-unknown-absd/release/netstack_dns_service_probe"
sha256sum "$root/dns-client.elf" "$root/netstack-dns-service-probe.elf"
