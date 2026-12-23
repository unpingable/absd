#!/bin/sh
# Reconstructs a release from its manifest (docs/RELEASE.md section 11):
#
#   reconstruct-release.sh [--rust-src-tarball T] [--workdir DIR]
#       [--kernel-dir DIR] [--platform-dir DIR] [--platform-products DIR]
#       [--toolchain-only] MANIFEST
#
# (a) Verifies this host's toolchain against the manifest (rustc 1.95.0 and
#     Cargo by binary and verbose identity, the installed rust-src by its
#     fingerprint and, with --rust-src-tarball, the published tarball by its
#     SHA-256 and library fingerprint; the kernel's rustc by commit; clang,
#     LLVM, GRUB and its module trees, xorriso, mtools, QEMU, Python by
#     version and package) and refuses, naming each mismatch.
# (b) Clones both repositories (`git clone --shared --no-checkout` from the
#     manifest's local repositories) at the manifest's commits.
# (c) Builds the platform (prepare-and-build.sh, build-ports.sh, with the
#     release id) and the boot image (`make durable-iso` with the manifest's
#     variables and the rebuilt sshd.elf and absd-fsd.elf).
# (d) Compares: every platform-origin file byte for byte; the ISO by the
#     kernel ELF and grub.cfg extracted from it, the kernel "compared
#     stripped" when its bytes differ only by what its checkout path reaches.
# (e) Writes WORKDIR/reconstruction-receipt.toml with every comparison.
#
# Where the builds happen matters. Platform ELFs embed the platform root,
# the sibling staging directories beside it, and CARGO_HOME, so they are
# byte-identical only when rebuilt at the manifest's build.platform_root:
# that path is used when it does not exist (its siblings, ../absd-std-staged-*,
# are then the shared ones, re-staged as any build does); otherwise
# WORKDIR/<its name>, where the platform files are expected to differ and
# the receipt says so. The kernel is cloned at build.kernel_root when that is
# free (a check-all mktemp clone usually is), else WORKDIR/absd-kernel.
#
# --platform-products DIR skips (b) and (c) for the platform and compares
# DIR's files instead (a kernel-only reconstruction, or a dry run of the
# comparison against existing build products). --toolchain-only stops
# after (a).
#
# SOURCE_DATE_EPOCH is deliberately not set: on this host (GRUB 2.12,
# xorriso 1.5.6, mtools 4.0.43) it does not make grub-mkrescue's image
# reproducible. grub-mkrescue passes xorriso --modification-date from the
# wall clock, which sets the volume UUID and the GPT GUIDs; the embedded
# GRUB EFI core differs run to run too, and mformat picks a random FAT
# serial.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
tool="python3 -I $root/scripts/release_manifest.py"
tarball=
workdir=
kernel_dir=
platform_dir=
products=
tls_stage=
toolchain_only=0
while [ "$#" -gt 1 ]; do
    case $1 in
    --rust-src-tarball) tarball=${2:?}; shift 2 ;;
    --workdir) workdir=${2:?}; shift 2 ;;
    --kernel-dir) kernel_dir=${2:?}; shift 2 ;;
    --platform-dir) platform_dir=${2:?}; shift 2 ;;
    --tls-stage) tls_stage=${2:?}; shift 2 ;;
    --platform-products) products=${2:?}; shift 2 ;;
    --toolchain-only) toolchain_only=1; shift ;;
    *) echo "reconstruct-release.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
manifest=${1:?usage: reconstruct-release.sh [options] MANIFEST}
manifest=$(realpath "$manifest")
test -f "$manifest"

fail() {
    printf '%s\n' "reconstruct-release: refused: $*" >&2
    exit 1
}

# 0 when the dotted field is present, 1 when only it (or a table on its path)
# is absent, 2 when the manifest cannot be read at all.
has_field() {
    python3 -I -c '
import sys, tomllib
try:
    doc = tomllib.load(open(sys.argv[1], "rb"))
except Exception:
    sys.exit(2)
for part in sys.argv[2].split("."):
    if not isinstance(doc, dict) or part not in doc:
        sys.exit(1)
    doc = doc[part]' "$manifest" "$1"
}
field() {
    python3 -I -c '
import sys, tomllib
doc = tomllib.load(open(sys.argv[1], "rb"))
for part in sys.argv[2].split("."):
    doc = doc[part]
print(doc)' "$manifest" "$1"
}

# Only this script's own schema: /3 binds the boot and full debug artifacts.
# Older manifests are reconstructed with their recorded platform commit.
schema=$(field schema 2>/dev/null) || fail "manifest has no schema"
case $schema in
absd-release-manifest/3) ;;
absd-release-manifest/1)
    fail "an absd-release-manifest/1 manifest is not reconstructed by this script; reconstruct a /1 manifest with reconstruct-release.sh at its own platform commit ($(field source.platform_commit 2>/dev/null || echo unrecorded))" ;;
*) fail "unsupported manifest schema $schema" ;;
esac

# This script reconstructs separate component repositories. Public snapshots
# record curated component correspondence separately from repository HEAD.
python3 -I - "$manifest" <<'PYPUBLIC' || fail "public snapshot reconstruction uses tools/rebuild-release.sh from the public repository; see its README.md and docs/RELEASE.md"
import sys, tomllib
source = tomllib.load(open(sys.argv[1], "rb")).get("source", {})
raise SystemExit(1 if any(key in source for key in ("kernel_snapshot", "platform_snapshot")) else 0)
PYPUBLIC

# Older /2 records without App A have the historical disabled selection.
# An App A artifact without its selection cannot be reconstructed safely.
document=$(python3 -I - "$manifest" "$tls_stage" <<'PYCONFIG'
import hashlib, json, pathlib, sys, tomllib
doc = tomllib.loads(pathlib.Path(sys.argv[1]).read_text())
config = doc.get("build", {}).get("https_document", {})
enabled = config.get("enabled", False)
if type(enabled) is not bool:
    raise SystemExit("invalid build.https_document.enabled")
installed = "tree/bin/https-document" in doc.get("artifacts", {}).get("files", {})
if installed != enabled:
    raise SystemExit("App A artifact and recorded selection disagree")
if enabled:
    if not sys.argv[2]:
        raise SystemExit("App A reconstruction requires --tls-stage DIR")
    stage = json.loads((pathlib.Path(sys.argv[2]) / "STAGE.json").read_bytes())
    digest = hashlib.sha256(json.dumps(stage, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if digest != config.get("ring_stage_sha256"):
        raise SystemExit("App A ring stage differs from manifest")
print("1" if enabled else "0")
PYCONFIG
) || fail "App A configuration preflight failed"

# (a) The toolchain.
if ! $tool toolchain-check --manifest "$manifest" ${tarball:+--rust-src-tarball "$tarball"}; then
    fail "this host's toolchain is not the manifest's (each mismatch named above)"
fi
if [ "$toolchain_only" = 1 ]; then
    exit 0
fi

release=$(field release.id)
kernel_commit=$(field source.kernel_commit)
kernel_repo=$(field source.kernel_repository)
platform_commit=$(field source.platform_commit)
platform_repo=$(field source.platform_repository)
recorded_platform=$(field build.platform_root)
recorded_kernel=$(field build.kernel_root)
kernel_rustc=$(field toolchain.kernel_rustc.commit_hash)
step=$(field build.kernel_image.DURABLE_STEP)
options=$(field build.kernel_image.DURABLE_OPTIONS)
block_device=
if has_field build.kernel_image.BLOCK_DEVICE; then
    block_device=$(field build.kernel_image.BLOCK_DEVICE) || fail "cannot read the recorded BLOCK_DEVICE"
    test "$block_device" = nvme || fail "unsupported operator ISO BLOCK_DEVICE"
else
    has_rc=$?
    [ "$has_rc" -eq 1 ] || fail "cannot read the manifest for build.kernel_image.BLOCK_DEVICE"
fi
worker=$(field build.kernel_image.EXTERNAL_USER_ELF)
server=$(field build.kernel_image.FILE_SERVER_ELF)
# Pre-split /3 manifests built a single worker. Keep the selection
# explicitly empty so the current builder cannot infer a sibling ELF.
if has_field build.kernel_image.SSH_TRANSPORT_ELF; then
    transport=$(field build.kernel_image.SSH_TRANSPORT_ELF) || fail "cannot read SSH transport selection"
else
    has_rc=$?
    [ "$has_rc" -eq 1 ] || fail "cannot read the manifest for SSH transport selection"
    transport=
fi
case "$transport" in
    "") ;;
    ssh-transport.elf) ;;
    *) fail "unsupported SSH transport" ;;
esac
logger=$(field build.kernel_image.LOGD_ELF) || fail "manifest lacks logger artifact; reconstruct this pre-logging /2 manifest with reconstruct-release.sh at its own platform commit ($(field source.platform_commit 2>/dev/null || echo unrecorded))"
logd_fault=$(field build.kernel_image.LOGD_FAULT) || fail "manifest lacks logger fault policy; reconstruct this pre-logging /2 manifest with reconstruct-release.sh at its own platform commit ($(field source.platform_commit 2>/dev/null || echo unrecorded))"
test "$logger" = absd-logd.elf || fail "unsupported logger artifact"
test "$logd_fault" = 0 || fail "release reconstruction refuses diagnostic logger fault injection"
wait_ticks=$(field build.kernel_image.NET_WAIT_TICKS)
features=$(python3 -I "$root/scripts/release_manifest.py" kernel-features --manifest "$manifest") || \
    fail "invalid recorded kernel feature selection"
local_console=$(field build.kernel_image.ABSD_LOCAL_CONSOLE 2>/dev/null) || \
    fail "manifest lacks build.kernel_image.ABSD_LOCAL_CONSOLE; reconstruct with the recorded platform revision or record the console policy"
case $local_console in
    0|1) ;;
    *) fail "build.kernel_image.ABSD_LOCAL_CONSOLE must be recorded as 0 or 1" ;;
esac
# The FSD profile (scripts/served_kernel.py): manifests written before the
# accounted default recorded none and were built with the legacy profile.
# Only a genuinely absent field means that; any other read failure stops.
if has_field build.kernel_image.ABSD_FSD_ACCOUNTED; then
    fsd_accounted=$(field build.kernel_image.ABSD_FSD_ACCOUNTED) || fail "cannot read build.kernel_image.ABSD_FSD_ACCOUNTED"
else
    has_rc=$?
    [ "$has_rc" -eq 1 ] || fail "cannot read the manifest for build.kernel_image.ABSD_FSD_ACCOUNTED"
    fsd_accounted=0
fi
case $fsd_accounted in
    0|1) ;;
    *) fail "build.kernel_image.ABSD_FSD_ACCOUNTED must be recorded as 0 or 1" ;;
esac
test -z "$(field build.kernel_image.EXTERNAL_READER_ELF)" || fail "a reader ELF in the boot image is not reconstructed"
# The maintenance inspector slot: empty in every release image so far; a
# manifest that records one names a platform artifact to pass through.
inspector=$(field build.kernel_image.MAINTENANCE_INSPECTOR_ELF 2>/dev/null || echo "")
test -z "$inspector" || inspector="$platform/$inspector"
test "$(field build.kernel_image.EXTERNAL_INPUT_sha256)" = \
    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 || \
    fail "a boot image with embedded input is not reconstructed"

if [ -z "$workdir" ]; then
    workdir=$(mktemp -d "$(dirname "$root")/absd-reconstruct.XXXXXX")
else
    mkdir -p "$workdir"
fi
workdir=$(realpath "$workdir")
receipt=$workdir/reconstruction-receipt.toml

clone() {
    repo=$1 commit=$2 dest=$3
    test ! -e "$dest" || fail "$dest exists"
    git clone --quiet --shared --no-checkout "$repo" "$dest"
    git -C "$dest" checkout --quiet --detach "$commit"
    input_git=$(git -C "$dest" rev-parse HEAD) || exit 1
    test "$input_git" = "$commit" || fail "$dest is not at $commit"
    input_git=$(git -C "$dest" status --porcelain --untracked-files=all) || exit 1
    test -z "$input_git" || fail "$dest is not clean"
}

# (b) The kernel.
if [ -z "$kernel_dir" ]; then
    if [ ! -e "$recorded_kernel" ]; then kernel_dir=$recorded_kernel; else kernel_dir=$workdir/absd-kernel; fi
fi
clone "$kernel_repo" "$kernel_commit" "$kernel_dir"
kernel_dir=$(realpath "$kernel_dir")
# The rustc `make` will resolve in this checkout must be the recorded one.
here_rustc=$(cd "$kernel_dir" && rustc --version --verbose) || { printf '%s\n' "$here_rustc" >&2; exit 1; }
here_rustc=$(printf '%s\n' "$here_rustc" | sed -n 's/^commit-hash: //p')
test "$here_rustc" = "$kernel_rustc" || \
    fail "the kernel checkout resolves rustc $here_rustc, the manifest's kernel rustc is $kernel_rustc"

# (b), (c) The platform.
platform_rebuilt=true
if [ -n "$products" ]; then
    platform=$(realpath "$products")
    platform_rebuilt=false
else
    if [ -z "$platform_dir" ]; then
        if [ ! -e "$recorded_platform" ]; then
            platform_dir=$recorded_platform
        else
            platform_dir=$workdir/$(basename "$recorded_platform")
        fi
    fi
    clone "$platform_repo" "$platform_commit" "$platform_dir"
    platform=$(realpath "$platform_dir")
    if [ "$platform" != "$recorded_platform" ]; then
        printf '%s\n' "reconstruct-release: building the platform at $platform, not $recorded_platform: its ELFs embed the root and are expected to differ" >&2
    fi
    # From the clone itself: a build script that runs cargo without
    # changing directory would otherwise build whatever workspace this
    # script was started in.
    (cd "$platform" && ABSD_RELEASE_ID=$release \
    ABSD_HTTPS_DOCUMENT=$document \
    ABSD_TLS_STAGE=$tls_stage \
    ABSD_HTTPS_DOCUMENT_RECEIPT="$workdir/https-document-build.json" \
    ABSD_PULSE_SOURCE=$(field source.coordination_pins.ABSD_PULSE_SOURCE) \
    ABSD_AG_SOURCE=$(field source.coordination_pins.ABSD_AG_SOURCE) \
    ABSD_NIGHTSHIFT_SOURCE=$(field source.coordination_pins.ABSD_NIGHTSHIFT_SOURCE) \
    ABSD_NQ_SOURCE=$(field source.coordination_pins.ABSD_NQ_SOURCE) \
        "$platform/scripts/prepare-and-build.sh")
    (cd "$platform" && ABSD_RELEASE_ID=$release "$platform/scripts/build-ports.sh")
fi

# (c) The boot image, as scripts/operator_image.py kernel_iso makes it.
input=$workdir/empty-input.bin
: > "$input"
# Make's variable overrides can replace pinned defaults, including the legacy
# disk choice when BLOCK_DEVICE is absent. Drop inherited overrides and the
# optional boot and payload inputs that the operator manifest does not select.
unset MAKEFLAGS GNUMAKEFLAGS MFLAGS MAKEOVERRIDES MAKEFILES
unset BLOCK_DEVICE BLOCK_SELECT DURABLE_BOOT_LINE DURABLE_MODULE DURABLE_BATCH_INPUT
unset EXTERNAL_EXPECTED ENROLL_STREAM BROKER_POLICY OWNER_1_ELF OWNER_2_ELF OWNER_3_ELF OWNER_4_ELF
unset ABSD_FORMAT_IMPORT ABSD_LINUX_L2_BUSYBOX
make --no-print-directory -C "$kernel_dir" durable-iso DURABLE_STEP="$step" EXTERNAL_KERNEL_FEATURES="$features" \
    ${block_device:+"BLOCK_DEVICE=$block_device"} \
    SSH_TRANSPORT_ELF="${transport:+$platform/$transport}" EXTERNAL_USER_ELF="$platform/$worker" EXTERNAL_INPUT="$input" EXTERNAL_READER_ELF= \
    EXTERNAL_READER_INPUT= DURABLE_OPTIONS="$options" FILE_SERVER_ELF="$platform/$server" MAINTENANCE_INSPECTOR_ELF="$inspector" \
    NET_WAIT_TICKS="$wait_ticks" ABSD_LOCAL_CONSOLE="$local_console" LOGD_ELF="$platform/$logger" LOGD_FAULT="$logd_fault" \
    ABSD_FSD_ACCOUNTED="$fsd_accounted" >"$workdir/kernel-build.log" 2>&1 || \
    { tail -20 "$workdir/kernel-build.log" >&2; fail "the kernel build failed ($workdir/kernel-build.log)"; }
iso=$kernel_dir/build/durable/absd-durable-$step.iso

# (d), (e) Compare and write the receipt.
platform_as_recorded=false
test "$platform" = "$recorded_platform" && platform_as_recorded=true
$tool compare --manifest "$manifest" --platform-root "$platform" --iso "$iso" --kernel-root "$kernel_dir" \
    --receipt "$receipt" --note "platform_root=$platform" --note "platform_root_as_recorded=$platform_as_recorded" \
    --note "platform_rebuilt=$platform_rebuilt" --note "workdir=$workdir" \
    --note "source_date_epoch=not set (does not make grub-mkrescue reproducible on this host)"
