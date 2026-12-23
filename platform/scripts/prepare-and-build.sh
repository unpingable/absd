#!/bin/sh
set -eu

if [ "${ABSD_FIXTURE_IMPORT_STOP+x}" = x ]; then
    echo "prepare-and-build: qualification-only ABSD_FIXTURE_IMPORT_STOP must be unset" >&2
    exit 1
fi

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
. "$root/scripts/inputs.sh"
# cargo finds the workspace from the working directory, not from $root.
cd "$root"
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
stage=$root/.staged-sysroot
# Optional source/output binding. A failed build leaves only .pending;
# success is published only after every production step below returns zero.
if [ -n "${ABSD_BUILD_RECEIPT:-}" ]; then
    python3 -I "$root/scripts/operator_build_receipt.py" begin "$root" "$ABSD_BUILD_RECEIPT" "$toolchain"
fi

# Cargo's build-std fingerprints do not reliably notice replacement of a
# disposable sysroot at the same path. Never reuse std archives across a fresh
# source/patch verification occurrence. ABSD_INCREMENTAL=1 keeps the target
# directory and an already staged sysroot: for rebuilding the same verified
# inputs with another ABSD_RELEASE_ID (scripts/release.py build), never for
# a first build or after an input changed.
if [ "${ABSD_INCREMENTAL:-0}" = 1 ] && [ -d "$stage/lib/rustlib/src/rust/library" ] && [ -d "$root/target" ]; then
    printf '%s\n' "prepare-and-build: incremental (ABSD_INCREMENTAL=1): target and staged sysroot kept"
else
    # The integration workspace's objects are built against this sysroot
    # too: a fresh one invalidates them (scripts/build-integration.sh).
    rm -rf "$root/target" "$root/integration/target"
    "$root/scripts/stage-library.sh"
fi

# SQLite (bundled by rusqlite) is C: compile it freestanding for the ABSD
# target against the declarations in sqlite/include, whose symbols the
# absd-sqlite crate and absd-runtime define. SQLITE_OS_OTHER makes SQLite use
# only the VFS that absd-sqlite registers.
clang_include=$(clang -print-resource-dir)/include
ABSD_LINK_DRIVER=$root/scripts/base_link.py
ABSD_LINK_CC=$(command -v clang)
ABSD_LINK_NATIVE=$root/target/base-native
ABSD_LINK_RESOURCE=$clang_include

"$root/scripts/stage-utils.sh"

# Source paths remapped so the programs do not depend on the checkout path
# (scripts/inputs.sh, absd_rust_remap); exported for build-ssh.sh too.
absd_rust_remap

# platform_build CARGO-ARGS...: every program of the platform package.
platform_build() {
env -u CARGO_ENCODED_RUSTFLAGS -u RUSTFLAGS \
    -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
ABSD_REAL_RUSTC=$toolchain/bin/rustc \
ABSD_STAGED_SYSROOT=$stage \
RUSTC=$root/scripts/rustc-staged.sh \
RUSTC_BOOTSTRAP=1 \
RUST_TARGET_PATH=$root/targets \
ABSD_LINK_DRIVER=$ABSD_LINK_DRIVER \
ABSD_LINK_CC=$ABSD_LINK_CC \
ABSD_LINK_NATIVE=$ABSD_LINK_NATIVE \
ABSD_LINK_RESOURCE=$ABSD_LINK_RESOURCE \
CARGO_TARGET_X86_64_UNKNOWN_ABSD_LINKER=$ABSD_LINK_DRIVER \
CC_x86_64_unknown_absd=$ABSD_LINK_DRIVER \
AR_x86_64_unknown_absd=llvm-ar-18 \
CRATE_CC_NO_DEFAULTS=1 \
CFLAGS_x86_64_unknown_absd="--target=x86_64-unknown-none-elf -ffreestanding -nostdinc -isystem $clang_include -I$root/sqlite/include -mcmodel=large -fno-pic -O2 -ffunction-sections -fdata-sections" \
LIBSQLITE3_FLAGS="-DSQLITE_OS_OTHER=1 -DSQLITE_OMIT_LOCALTIME -USQLITE_ENABLE_LOAD_EXTENSION -DSQLITE_OMIT_LOAD_EXTENSION" \
cargo +1.95.0 --config "$ABSD_RUST_REMAP" build -Z build-std=core,alloc,std,panic_abort \
    --release --locked --offline "$@"
}

# The programs an operator image installs or boots: its commands, the
# shell and its aliases, logd and the maintenance inspector.
image_commands="echo pwd ls cat printenv uname mkdir rm mv cp head tail wc sha256sum stat df access du realpath sync man more date uptime release sysinfo health net-status fetch host file fuser versions ping terminal-size ps top absd-top interfaces ifconfig netstat dmesg effects logs owe who hinv alibi pkg mwm"
# image_programs DIR: copy them from the build just finished into DIR.
image_programs() {
    rm -rf "$1/commands"
    mkdir -p "$1/commands"
    for command in $image_commands; do
        llvm-strip-18 -o "$1/commands/$command" "$root/target/x86_64-unknown-absd/release/$command"
        "$ABSD_LINK_DRIVER" copy "$root/target/x86_64-unknown-absd/release/$command" "$1/commands/$command"
    done
    llvm-strip-18 -o "$1/commands/absd-sh" "$root/target/x86_64-unknown-absd/release/absd_sh"
    cp "$1/commands/absd-sh" "$1/commands/sh"
    cp "$1/commands/alibi" "$1/commands/why"
    "$ABSD_LINK_DRIVER" copy "$root/target/x86_64-unknown-absd/release/absd_sh" "$1/commands/absd-sh"
    "$ABSD_LINK_DRIVER" copy "$1/commands/absd-sh" "$1/commands/sh"
    "$ABSD_LINK_DRIVER" copy "$1/commands/alibi" "$1/commands/why"
    cp "$root/target/x86_64-unknown-absd/release/absd_logd" "$1/absd-logd.elf"
    "$ABSD_LINK_DRIVER" copy "$root/target/x86_64-unknown-absd/release/absd_logd" "$1/absd-logd.elf"
    cp "$root/target/x86_64-unknown-absd/release/maintenance-inspector" "$1/maintenance-inspector.elf"
    "$ABSD_LINK_DRIVER" copy "$root/target/x86_64-unknown-absd/release/maintenance-inspector" "$1/maintenance-inspector.elf"
}

# The no-SSH image's programs first: the same package, every program built
# with the image-wide `no-ssh` selection, kept apart under no-ssh/. Only the
# crates the selection reaches are compiled again; the stock build below
# then leaves target/ as every other script expects it.
platform_build --features no-ssh
rm -rf "$root/no-ssh"
mkdir -p "$root/no-ssh"
image_programs "$root/no-ssh"
platform_build

cp "$root/target/x86_64-unknown-absd/release/absd-std-probe" "$root/probe.elf"
cp "$root/target/x86_64-unknown-absd/release/exit_std" "$root/exit-std.elf"
cp "$root/target/x86_64-unknown-absd/release/text_stats" "$root/text-stats.elf"
cp "$root/target/x86_64-unknown-absd/release/panic_std" "$root/panic-std.elf"
cp "$root/target/x86_64-unknown-absd/release/fixture_import" "$root/fixture-import.elf"
"$ABSD_LINK_DRIVER" copy "$root/target/x86_64-unknown-absd/release/fixture_import" "$root/fixture-import.elf"
cp "$root/target/x86_64-unknown-absd/release/broker_requester" "$root/broker-requester.elf"
cp "$root/target/x86_64-unknown-absd/release/broker_echo" "$root/broker-echo.elf"
# Commands installed under /bin by the exec matrix, and its probe (also
# installed as /bin/exec-probe). Symbols are stripped: the files travel
# into the guest filesystem through init's pipe.
image_programs "$root"
mkdir -p "$root/runtime"
llvm-strip-18 -o "$root/runtime/exec-memory" "$root/target/x86_64-unknown-absd/release/exec_memory"
llvm-strip-18 -o "$root/pkg-authority-witness.elf" "$root/target/x86_64-unknown-absd/release/pkg_authority_witness"
llvm-strip-18 -o "$root/exec-probe.elf" "$root/target/x86_64-unknown-absd/release/exec_probe"
# The file server matrix's session probe, installed as /bin/fsd-probe.
llvm-strip-18 -o "$root/fsd-probe.elf" "$root/target/x86_64-unknown-absd/release/fsd_probe"
# The shell, installed as /bin/absd-sh, the worker that starts it, and the
# shell matrix's helper command /bin/sh-probe.
llvm-strip-18 -o "$root/commands/sh-probe" "$root/target/x86_64-unknown-absd/release/sh_probe"
cp "$root/target/x86_64-unknown-absd/release/sh_launch" "$root/sh-launch.elf"
# Build the native network matrix worker without unifying its
# Cargo features with the operator commands in either image selection.
platform_build --features native-netd-probe --bin netd_probe
cp "$root/target/x86_64-unknown-absd/release/netd_probe" "$root/netd-probe.elf"
# #225 first-slice client (`net fetch URL [FILE]`): /bin/fetch in the
# operator image (commands/fetch above; owner 2026-11-27), and this copy for
# the wire runbook, which uploads it.
llvm-strip-18 -o "$root/net-fetch.elf" "$root/target/x86_64-unknown-absd/release/fetch"
# The #225 wire test's framing probe (not a command; never installed).
llvm-strip-18 -o "$root/appnet-probe.elf" "$root/target/x86_64-unknown-absd/release/appnet_probe"
# The routed-mount matrix's probe (#124; not a command; never installed).
llvm-strip-18 -o "$root/fsd-route-probe.elf" "$root/target/x86_64-unknown-absd/release/fsd_route_probe"
# The compatibility probe's worker (scripts/run-compat-probe.sh).
cp "$root/target/x86_64-unknown-absd/release/compat_launch" "$root/compat-launch.elf"
# The extended integration programs (other projects' code on ABSD) are
# built only in the full profile: nothing above or below needs them.
if [ "$ABSD_PROFILE" = full ]; then
    "$root/scripts/build-integration.sh"
else
    printf '%s\n' 'ABSD EXTENDED INTEGRATION NOT_BUILT profile=core'
fi
# The served worker is also the production DHCP client. Build and validate
# that single NIC owner here. The standalone DHCP probes stay out of /bin.
"$root/scripts/build-ssh.sh"
python3 -I "$root/scripts/check-abi-elf.py" "$root/sshd.elf"
# Explicit application opt-in; no fixture trust or time is compiled into it.
case "${ABSD_HTTPS_DOCUMENT:-0}" in
    0) ;;
    1) python3 -I "$root/scripts/build-native-tls-fixture.py" --document-app \
        --stage "${ABSD_TLS_STAGE:?set an owned external ring stage}" \
        --cargo-home "${CARGO_HOME:?set an isolated public Cargo home}" \
        --receipt "${ABSD_HTTPS_DOCUMENT_RECEIPT:?set a fresh build receipt}" ;;
    *) echo 'ABSD_HTTPS_DOCUMENT must be 0 or 1' >&2; exit 1 ;;
esac
# The manual: mdoc sources rendered to plain text for /share/man.
"$root/scripts/render-man.sh"

# Both selections, read back from the bytes just built. The SSH programs
# still say and read what the base SSH image did (legacy-ssh-lines.txt);
# no program of the no-SSH selection names an SSH program, path or line.
python3 -B -I "$root/scripts/check-ssh-worker.py" --root "$root"
python3 -B -I - "$root" $image_commands <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts"))
import image_flavor
programs = [root / "absd-served-no-ssh.elf", root / "absd-fsd-no-ssh.elf"]
# The link records are host provenance, including source paths. Pair
# them with the exact programs copied by image_programs above. Do not
# classify files by a suffix or silently drop an extra program.
import base_link
directory = root / "no-ssh"
built = [directory / "absd-logd.elf", directory / "maintenance-inspector.elf"]
built += [directory / "commands" / name for name in (*sys.argv[2:], "absd-sh", "sh", "why")]
expected = set(built)
for path in built:
    expected.update(base_link.sidecar(path, suffix) for suffix in (".map", ".link.json"))
actual = {path for path in directory.rglob("*") if path.is_file() or path.is_symlink()}
if actual != expected or any(path.is_symlink() for path in actual):
    sys.exit(f"NO-SSH PROGRAM CHECK FAIL program or link record inventory: {sorted(actual ^ expected)}")
programs += built
try:
    image_flavor.worker(programs[0].read_bytes(), False, programs[0].name)
    for path in programs:
        image_flavor.program(str(path.relative_to(root)), path.read_bytes())
except image_flavor.Refused as error:
    sys.exit(f"NO-SSH PROGRAM CHECK FAIL {error}")
print(f"NO-SSH PROGRAM CHECK OK programs={len(programs)}")
PY

if [ -n "${ABSD_BUILD_RECEIPT:-}" ]; then
    python3 -I "$root/scripts/operator_build_receipt.py" finish "$root" "$ABSD_BUILD_RECEIPT"
fi
