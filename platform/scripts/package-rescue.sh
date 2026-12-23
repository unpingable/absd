#!/bin/sh
# Export the private Linux recovery tools for a specific platform revision.
# The disk, plan, manifest and operator pins are separate installation data.
set -eu
umask 077
test "$#" = 2 || { echo "usage: $0 PLATFORM_COMMIT NEW_ARCHIVE.tar" >&2; exit 2; }
out=$2
case "$out" in /*) ;; *) out=$PWD/$out ;; esac
cd "$(dirname "$0")/.."
pin=$(git rev-parse --verify --end-of-options "$1^{commit}")
tmp=$(mktemp -d)
trap 'rm -f "$tmp/kit.tar"; rmdir "$tmp"' EXIT
git archive --format=tar --prefix=absd-rescue/ -o "$tmp/kit.tar" "$pin" -- \
 media/disk-install.toml scripts/profile_rescue.py scripts/test_profile_rescue.py \
 scripts/rehearse_update.py scripts/test_rehearse_update.py \
 scripts/installed_upgrade.py scripts/absd_fs.py scripts/absd_image.py \
 scripts/install_disk.py scripts/media.py scripts/operator_boot_binding.py \
 scripts/e1000_rx.py scripts/served_ram.py scripts/media_operator.py \
 scripts/release_record.py scripts/native_installer.py scripts/validated_artifact.py \
 scripts/served_kernel.py scripts/check-sshd-fault.py
# Refuse an existing destination, including a symlink or a device.
python3 -I -B - "$tmp/kit.tar" "$out" <<'PY'
import shutil, sys
with open(sys.argv[1],"rb") as src, open(sys.argv[2],"xb") as dst:
    shutil.copyfileobj(src,dst)
PY
echo "Private recovery tools for $pin"
sha256sum "$out"
