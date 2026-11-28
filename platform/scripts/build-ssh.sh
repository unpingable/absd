#!/bin/sh
# Builds the SSH server (ssh/) for ABSD from its own workspace and lock with
# this repository's staged standard library and compiler wrapper, after
# staging sunset (scripts/stage-ssh.sh). Entropy is getrandom's RDRAND
# backend (`getrandom_backend="rdrand"`), as for every other ABSD program.
# The workspace sits inside this repository, so the repository's
# .cargo/config.toml supplies the target's flags; its relative linker
# script resolves through the ssh/user-linker.ld link.
# Arguments are fixed at build time (`ABSD_PROGRAM_ARGS`) unless a brokered
# start supplies them:
#   sshd.elf                  the server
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
"$root/scripts/stage-ssh.sh"
mkdir -p "$root/ssh/tree/target"
rm -f "$root/ssh/tree/target/absd-utils-source"
ln -s ../../../target/absd-utils-source "$root/ssh/tree/target/absd-utils-source"
# As in prepare-and-build.sh: build-std fingerprints do not notice a
# replaced sysroot at the same path, so never reuse this workspace's
# ABSD output.
rm -rf "$root/ssh/target/x86_64-unknown-absd" "$root/target/sftp/x86_64-unknown-absd"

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
    printf '%s\n' "ABSD SSH $elf BUILT $(sha256sum "$root/$elf" | cut -d' ' -f1)"
done
}

# build FEATURES ARGS BIN:ELF...: the server's workspace.
build() {
features=$1 args=$2
shift 2
cargo_absd "$root/ssh" "$args" \
    --no-default-features --features "$features" --bin sshd --bin sshtest --bin absd-fsd --bin absd-enroll
copy_out "$root/ssh/target/x86_64-unknown-absd/release" "$@"
}

# sshd opens absd-net's smoltcp engine (its `smoltcp` feature, #156 N4).
build "smoltcp" "" sshd:sshd.elf absd-fsd:absd-fsd.elf absd-enroll:absd-enroll.elf sshtest:sshtest.unstripped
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
# The same workspace builds sshd too, so the engine feature is named here as
# well (without it sshd has no engine and refuses to compile, #156 N4).
build "smoltcp regenerate-host-key" "" absd-fsd:absd-fsd-regenerate.elf
