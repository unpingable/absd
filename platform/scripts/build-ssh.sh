#!/bin/sh
# Builds the transport-neutral served worker and its optional SSH frontend
# for ABSD with this repository's staged standard library and compiler
# wrapper, after staging inputs (scripts/stage-served.sh). The staged rustc
# wrapper selects the checked runtime entropy provider for getrandom.
# The workspace sits inside this repository, so the repository's
# .cargo/config.toml supplies the target's flags; its relative linker
# script resolves through the ssh/user-linker.ld link.
# Arguments are fixed at build time (`ABSD_PROGRAM_ARGS`) unless a brokered
# start supplies them:
#   sshd.elf                  the stable served worker
#   ssh-transport.elf         optional SSH protocol engine
#   absd-fsd.elf              the file server of its `fsd` boot
#   absd-fsd-regenerate.elf   a dedicated regenerate-host-key feature build;
#                             its mode survives a parent's explicit argv
#   sshtest.elf               the matrix's session helper
#   absd-enroll.elf           the enrollment image's key writer
#   absd-sftp.elf             the restricted stdio SFTP worker, its own
#                             package in the root workspace (sftp/), built
#                             here with the same flags
# Requires scripts/stage-library.sh to have staged the sysroot.
# Source paths are remapped (scripts/inputs.sh, absd_rust_remap), so the
# programs do not depend on the checkout path (N3).
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
. "$root/scripts/inputs.sh"
absd_rust_remap
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
sysroot=$root/.staged-sysroot
test -d "$sysroot/lib/rustlib/src/rust/library"
"$root/scripts/stage-served.sh"
mkdir -p "$root/ssh/tree/target"
rm -f "$root/ssh/tree/target/absd-utils-source"
ln -s ../../../target/absd-utils-source "$root/ssh/tree/target/absd-utils-source"
# As in prepare-and-build.sh: build-std fingerprints do not notice a
# replaced sysroot at the same path, so never reuse this workspace's
# ABSD output.
rm -rf "$root/ssh/target/x86_64-unknown-absd" "$root/served/target/x86_64-unknown-absd" "$root/target/sftp/x86_64-unknown-absd"

link_driver=$root/scripts/base_link.py
clang=$(command -v clang)
clang_include=$("$clang" -print-resource-dir)/include

# cargo_absd DIR ARGS CARGO-ARGS...: an ABSD release build in DIR.
cargo_absd() {
dir=$1 args=$2
shift 2
(cd "$dir" && env -u CARGO_ENCODED_RUSTFLAGS -u RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
ABSD_REAL_RUSTC=$toolchain/bin/rustc \
ABSD_STAGED_SYSROOT=$sysroot \
RUSTC=$root/scripts/rustc-staged.sh \
RUSTC_BOOTSTRAP=1 \
RUST_TARGET_PATH=$root/targets \
ABSD_PROGRAM_ARGS="$args" \
ABSD_LINK_DRIVER=$link_driver ABSD_LINK_CC=$clang ABSD_LINK_RESOURCE=$clang_include \
ABSD_LINK_NATIVE=$root/ssh/target/x86_64-unknown-absd/base-native \
CC_x86_64_unknown_absd=$link_driver CARGO_TARGET_X86_64_UNKNOWN_ABSD_LINKER=$link_driver \
cargo +1.95.0 --config "$ABSD_RUST_REMAP" build -Z build-std=core,alloc,std,panic_abort \
    --target x86_64-unknown-absd --release --offline ${ABSD_CARGO_LOCKED---locked} "$@")
}

# copy_out DIR BIN:ELF...: copy only the named outputs.
copy_out() {
dir=$1
shift
for pair in "$@"; do
    bin=${pair%%:*} elf=${pair#*:}
    cp "$dir/$bin" "$root/$elf"
    case $elf in
        ssh-transport.elf|absd-served.elf|absd-served-no-ssh.elf|sshd.elf|absd-fsd.elf|absd-fsd-no-ssh.elf|absd-fsd-regenerate.elf|absd-sftp.elf)
            "$link_driver" copy "$dir/$bin" "$root/$elf" ;;
    esac
    printf '%s\n' "ABSD SSH $elf BUILT $(sha256sum "$root/$elf" | cut -d' ' -f1)"
done
}

# Check the exact normal dependencies for each operator build, including
# the transport and FSD helpers. Host test dependencies are out of scope.
check_engine() (
    cd "$1"
    packages=$(env -u CARGO_ENCODED_RUSTFLAGS -u RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
        ABSD_REAL_RUSTC=$toolchain/bin/rustc ABSD_STAGED_SYSROOT=$sysroot RUSTC=$root/scripts/rustc-staged.sh \
        RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH=$root/targets \
        cargo +1.95.0 tree --offline --locked --target x86_64-unknown-absd -e normal \
        --no-default-features --features "$2" --prefix none)
    if printf '%s\n' "$packages" | grep -q '^smoltcp ' ||
       ! printf '%s\n' "$packages" | grep -q '^absd-netstack '; then
        echo "build-ssh: expected native networking alone for $1 ($2)" >&2
        exit 1
    fi
    case "$1:$2" in
        "$root/served":*no-ssh*)
            printf '%s\n' "$packages" | grep -q '^absd-served-core ' || exit 1
            if printf '%s\n' "$packages" | grep -E '^(sunset|absd-sshd|absd-ssh-keys) '; then
                echo "build-ssh: the no-SSH worker depends on SSH crates" >&2
                exit 1
            fi ;;
    esac
)

# build FEATURES ARGS BIN:ELF...: the server's workspace.
build() {
features=$1 args=$2
shift 2
check_engine "$root/ssh" "$features"
cargo_absd "$root/ssh" "$args" \
    --no-default-features --features "$features" --bin sshtest --bin absd-fsd --bin absd-enroll
copy_out "$root/ssh/target/x86_64-unknown-absd/release" "$@"
}

# The transport-neutral worker: SSH is a frontend feature, not the owner of
# the system machinery. sshd.elf remains as a byte-identical compatibility
# name for the existing SSH-only native matrices.
build_served() {
    features=$1 args=$2
    shift 2
    cargo_absd "$root/served" "$args" \
        --no-default-features --features "$features" --bin absd-served
    copy_out "$root/served/target/x86_64-unknown-absd/release" "$@"
}
ssh_features="native-netstack ssh"
check_engine "$root/ssh" "$ssh_features"
cargo_absd "$root/ssh" "" --no-default-features --features "$ssh_features" --bin ssh-transport
copy_out "$root/ssh/target/x86_64-unknown-absd/release" ssh-transport:ssh-transport.elf
build_served "native-netstack ssh dhcpv4" "" absd-served:absd-served.elf absd-served:sshd.elf
# Check the Cargo unit while the SSH worker is still the uplifted binary.
# Its guarded copy and the two boot names must identify the same bytes.
guard="$root/scripts/check-native-netstack-elf.py"
python3 -B -I "$guard" --write-provenance "$root"
for name in absd-served.elf sshd.elf; do
    cmp "$root/sshd-netstack.elf" "$root/$name"
    cp "$root/sshd-netstack.elf.provenance" "$root/$name.provenance"
    python3 -B -I "$guard" "$root/$name"
done
local_features="native-netstack no-ssh dhcpv4"
check_engine "$root/served" "$local_features"
check_engine "$root/served" "$local_features fault-qualification"
build_served "$local_features" "" absd-served:absd-served-no-ssh.elf
grep -aFq 'SERVED NET ENGINE absd-netstack' "$root/absd-served-no-ssh.elf" || { echo "build-ssh: missing no-SSH engine marker" >&2; exit 1; }
printf '%s\n' 'ABSD NO-SSH WORKER TREE OK sunset=0 absd-sshd=0'
# sshd.elf is that worker, not a stand-in: an ABSD ELF with the SSH frontend
# and every line the SSH matrices and release tools read.
cmp "$root/absd-served.elf" "$root/sshd.elf"
python3 -B -I "$root/scripts/check-ssh-worker.py" "$root/absd-served.elf" "$root/sshd.elf"
# The FSD and enrollment worker stay in the frontend workspace at this base;
# their SSH provisioning feature is explicit in both directions.
build "$ssh_features" "" absd-fsd:absd-fsd.elf absd-enroll:absd-enroll.elf sshtest:sshtest.unstripped
build "native-netstack no-ssh" "" absd-fsd:absd-fsd-no-ssh.elf
# The sftp worker: its own package in the root workspace, which reaches
# absd-runtime without ssh/tree/ links; its own target directory.
cargo_absd "$root" "" -p absd-sftp --bin absd-sftp --target-dir "$root/target/sftp"
copy_out "$root/target/sftp/x86_64-unknown-absd/release" absd-sftp:absd-sftp.elf
# Refuse a worker without its runtime entry before packaging it.
python3 -I "$root/scripts/check-abi-elf.py" "$root/absd-sftp.elf"
# The matrix's session helper, installed as /bin/sshtest (symbols stripped:
# it travels through the importer).
llvm-strip-18 -o "$root/sshtest.elf" "$root/sshtest.unstripped"
rm -f "$root/sshtest.unstripped"
# The stock subsystem runs as a normal restricted session program.
mkdir -p "$root/commands"
llvm-strip-18 -o "$root/commands/absd-sftp" "$root/absd-sftp.elf"
"$link_driver" copy "$root/absd-sftp.elf" "$root/commands/absd-sftp"
# The same workspace builds sshd too, so the engine feature is named here as
# well (without it sshd has no engine and refuses to compile, #156 N4).
build "native-netstack regenerate-host-key ssh" "" absd-fsd:absd-fsd-regenerate.elf
