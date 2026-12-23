#!/bin/sh
# Builds the operator image (scripts/operator_image.py; afterboot(8)):
#
#   build-operator-image.sh [--no-ssh] [--authorized-keys KEYS] [--etc DIR]
#       [--disk-profile 128m|512m|2g] [--no-acpi-poweroff]
#       [--https-fetch-receipt FILE] [--absd-games FILE SHA256]
#       [--local-token-file FILE | --local-login-verifier FILE] OUT
#   build-operator-image.sh --reconfigure --etc DIR [--authorized-keys KEYS] OUT
#
# KEYS is an OpenSSH authorized_keys file of ssh-ed25519 lines (no
# options). DIR holds /etc files to install in place of operator/etc/'s
# (network.conf, sshd.conf). OUT receives absd-operator.iso,
# absd-operator.img, and MANIFEST. Fresh builds enroll local login by default:
# only /accounts/local-login enters the image; OUT.local-console-token (0600)
# and its .verifier remain outside OUT. Rebuilds may reuse the verifier. --reconfigure replaces those files on
# OUT's existing image (the machine halted) and updates MANIFEST; it
# refuses an image without /absd/selected (built before the release
# layout), and an operator directory of scripts/release.py install
# (release.py reconfigure is its command). The image is written in
# the release layout (docs/RELEASE.md): /bin and /share under
# /releases/ID/, the record /releases/ID/release, the selection
# /absd/selected, where ID is ABSD_RELEASE_ID (default dev), the id the
# platform build compiles in. ABSD_KERNEL_RUN names a
# disposable kernel checkout at the commit scripts/check-all.sh pins (the
# build writes into its build/). Builds the platform and the ports first
# unless ABSD_SKIP_BUILD=1. The ISO boots `net fsd served acpi-poweroff usb-keyboard`:
# an orderly shutdown powers the machine off through ACPI S5 (QEMU exits 0;
# no debug-exit device needed) and a failed boot still halts.
# --no-acpi-poweroff builds the halt-only `net fsd served no-poweroff usb-keyboard` ISO instead.
set -eu

usage() {
    cat <<'USAGE'
usage: build-operator-image.sh [--no-ssh] [--authorized-keys KEYS] [--etc DIR]
       [--disk-profile 128m|512m|2g] [--no-acpi-poweroff]
       [--https-fetch-receipt FILE] [--absd-games FILE SHA256]
       [--local-token-file FILE | --local-login-verifier FILE] OUT
       build-operator-image.sh --reconfigure --etc DIR [--authorized-keys KEYS] OUT
       build-operator-image.sh --help

Fresh construction writes absd-operator.iso, absd-operator.img and MANIFEST
inside OUT. Local-console enrollment writes private token/verifier sidecars
outside OUT. --reconfigure updates an existing halted operator image.
The fresh disk profile defaults to 256m.
--https-fetch-receipt installs /bin/https-fetch from the build that FILE
records (docs/NATIVE-HTTPS-FETCH.md); --private-https-fetch-receipt is the
same option under its earlier name.
--absd-games installs an independently built and verified optional package.

Environment:
  ABSD_KERNEL_RUN          disposable kernel checkout (required except for --help)
  ABSD_PROFILE=core        export in every build shell; a clone defaults to full
  ABSD_SKIP_BUILD=1        use an already built platform
  ABSD_QEMU               QEMU command for importer boots (default: TCG)
  ABSD_NATIVE_C_TOOLCHAIN  optional pinned private native C materials
See docs/OPERATOR-RUNBOOK.md section 2 for inputs and supported disk profiles.
USAGE
}
case ${1:-} in --help) usage; exit 0 ;; esac

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
kernel=${ABSD_KERNEL_RUN:?set ABSD_KERNEL_RUN to a disposable kernel checkout}
qemu=${ABSD_QEMU:-qemu-system-x86_64}
. "$root/scripts/inputs.sh"
absd_not_kernel_source "$kernel"
test -f "$kernel/Makefile"
mode=build
keys=
etc=
local_token=
local_verifier=
disk_profile=
no_poweroff=
no_ssh=
https_fetch_receipt=
games_package=
games_sha256=
while [ "$#" -gt 1 ]; do
    case $1 in
    --reconfigure) mode=reconfigure; shift ;;
    --authorized-keys) keys=${2:?}; shift 2 ;;
    --etc) etc=${2:?}; shift 2 ;;
    --local-token-file) local_token=${2:?}; shift 2 ;;
    --local-login-verifier) local_verifier=${2:?}; shift 2 ;;
    --disk-profile) disk_profile=${2:?}; shift 2 ;;
    --no-acpi-poweroff) no_poweroff=1; shift ;;
    --no-ssh) no_ssh=1; shift ;;
    --absd-games) games_package=${2:?}; games_sha256=${3:?}; shift 3 ;;
    --https-fetch-receipt|--private-https-fetch-receipt) https_fetch_receipt=${2:?}; shift 2 ;;
    *) echo "build-operator-image.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
out=${1:?usage: build-operator-image.sh [--reconfigure] [--authorized-keys KEYS] [--etc DIR] OUT}
if [ "$mode" = reconfigure ] && [ -n "$https_fetch_receipt" ]; then
    echo 'build-operator-image.sh: --https-fetch-receipt is for fresh construction' >&2
    exit 2
fi
if [ "$mode" = reconfigure ] && [ -n "$games_package" ]; then
    echo 'build-operator-image.sh: --absd-games is for fresh construction' >&2
    exit 2
fi
if [ "$mode" = reconfigure ] && [ -n "$disk_profile" ]; then
    echo 'build-operator-image.sh: --disk-profile is for fresh construction, not reconfigure' >&2
    exit 2
fi
case $disk_profile in
''|128m|256m|512m|2g) ;;
*) echo 'build-operator-image.sh: --disk-profile must be 128m, 256m, 512m or 2g' >&2; exit 2 ;;
esac
if [ -n "$no_ssh$keys" ] && [ -n "$no_ssh" ] && [ -n "$keys" ]; then
    echo 'build-operator-image.sh: --no-ssh and --authorized-keys are mutually exclusive' >&2
    exit 2
fi
if [ "$mode" = reconfigure ] && [ -n "$no_ssh" ]; then
    echo 'build-operator-image.sh: --no-ssh applies only to fresh construction' >&2
    exit 2
fi
if [ "${ABSD_SKIP_BUILD:-0}" != 1 ] && [ "$mode" = build ]; then
    "$root/scripts/prepare-and-build.sh"
    "$root/scripts/build-ports.sh"
fi
if [ "$mode" = build ]; then
    set -- python3 -I "$root/scripts/operator_image.py" build --kernel "$kernel" \
        --qemu "$qemu -cpu max,vendor=GenuineIntel,+rdrand"
    if [ -n "$keys" ]; then set -- "$@" --authorized-keys "$keys"; fi
    if [ -n "$no_ssh" ]; then set -- "$@" --no-ssh; fi
    if [ -n "$etc" ]; then set -- "$@" --etc "$etc"; fi
    if [ -n "$https_fetch_receipt" ]; then
        set -- "$@" --https-fetch-receipt "$https_fetch_receipt"
    fi
    if [ -n "$games_package" ]; then set -- "$@" --absd-games "$games_package" "$games_sha256"; fi
    if [ -n "$disk_profile" ]; then set -- "$@" --disk-profile "$disk_profile"; fi
    if [ -n "$no_poweroff" ]; then set -- "$@" --no-acpi-poweroff; fi
    if [ -n "$local_token" ]; then set -- "$@" --local-token-file "$local_token"; fi
    if [ -n "$local_verifier" ]; then set -- "$@" --local-login-verifier "$local_verifier"; fi
    exec "$@" "$out"
fi
if [ -n "$local_token$local_verifier$no_poweroff" ]; then
    echo "build-operator-image.sh: enrollment and --no-acpi-poweroff apply only to fresh construction" >&2
    exit 2
fi
exec python3 -I "$root/scripts/operator_image.py" reconfigure --kernel "$kernel" \
    --etc "${etc:?--reconfigure needs --etc}" ${keys:+--authorized-keys "$keys"} \
    --qemu "$qemu -cpu max,vendor=GenuineIntel,+rdrand" "$out"
