#!/bin/sh
# sshd for ABSD with the explicit `native-netstack` feature (absd-coord #156
# N2): its NIC holder opens the ABSD-written engine (absd-netstack) instead
# of absd_net::Stack. An isolated development build beside the default one
# (scripts/build-ssh.sh also selects native); writes sshd-netstack.elf.
# Uses the pinned Rust patch, target and lock; runs no guest.
#
# Trust model of the tree guard and the provenance record below: an accident
# guard against booting a native ELF that did not come from this build path
# (a two-engine build, a stale or mis-copied file), non-adversarial and not
# an integrity proof. Anyone who can write the record can replace the ELF;
# nothing is signed (scripts/check-native-netstack-elf.py's header).
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
. "$root/scripts/inputs.sh"
absd_rust_remap
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
sysroot=$root/.staged-sysroot
test -d "$sysroot/lib/rustlib/src/rust/library"
"$root/scripts/stage-utils.sh"
# The ABSD worker is built in served/ with its SSH frontend (ssh/'s own
# `sshd` binary is the Linux reference and refuses to build for ABSD).
"$root/scripts/stage-served.sh"
mkdir -p "$root/ssh/tree/target"
rm -f "$root/ssh/tree/target/absd-utils-source"
ln -s ../../../target/absd-utils-source "$root/ssh/tree/target/absd-utils-source"
features="--no-default-features --features native-netstack,ssh,dhcpv4"
# The native build links no smoltcp (#156 N4 row 10): the resolved ABSD-target
# tree of exactly this build has absd-netstack and no smoltcp, or nothing is
# built. A build with both engines selects NativeStack and links smoltcp too.
tree() {
    (cd "$root/served" && env -u CARGO_ENCODED_RUSTFLAGS -u RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
        ABSD_REAL_RUSTC="$toolchain/bin/rustc" ABSD_STAGED_SYSROOT="$sysroot" \
        RUSTC="$root/scripts/rustc-staged.sh" RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH="$root/targets" \
        cargo +1.95.0 tree --offline --locked --target x86_64-unknown-absd -e normal $features -p absd-served \
        --prefix none -i "$1" 2>/dev/null)
}
smoltcp=$(tree smoltcp | grep -c '^smoltcp ' || true)
netstack=$(tree absd-netstack | grep -c '^absd-netstack ' || true)
if [ "$smoltcp" != 0 ] || [ "$netstack" != 1 ]; then
    echo "build-native-netstack-sshd: dependency tree smoltcp=$smoltcp absd-netstack=$netstack (want 0 and 1)" >&2
    exit 1
fi
printf '%s\n' "ABSD SSH sshd-netstack TREE OK smoltcp=0 absd-netstack=1"
(cd "$root/served" && env -u CARGO_ENCODED_RUSTFLAGS -u RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
    ABSD_REAL_RUSTC="$toolchain/bin/rustc" ABSD_STAGED_SYSROOT="$sysroot" \
    RUSTC="$root/scripts/rustc-staged.sh" RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH="$root/targets" \
    ABSD_PROGRAM_ARGS="" \
    cargo +1.95.0 --config "$ABSD_RUST_REMAP" build -Z build-std=core,alloc,std,panic_abort \
    --target x86_64-unknown-absd --release --offline --locked \
    $features --bin absd-served)
# The record every consumer requires beside the ELF. The writer takes this
# tree, not a file: it finds the ELF Cargo just uplifted, the unit that built
# those bytes and that unit's feature set, re-runs the tree query for exactly
# that set (smoltcp=0 absd-netstack=1, or it refuses), checks the content (no
# smoltcp bytes, the ABSD engine's symbols and boot line), and only then
# writes sshd-netstack.elf and sshd-netstack.elf.provenance. A two-engine
# build has no smoltcp bytes either, so the content check alone cannot refuse
# it; the re-check does. The operator build uses the same writer.
python3 -B -I "$root/scripts/check-native-netstack-elf.py" --write-provenance "$root"
python3 -B -I "$root/scripts/check-native-netstack-elf.py" "$root/sshd-netstack.elf"
printf '%s\n' "ABSD SSH sshd-netstack.elf BUILT $(sha256sum "$root/sshd-netstack.elf" | cut -d' ' -f1)"
