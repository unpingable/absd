#!/bin/sh
# userland/patch host controls: stage patch.c from the pinned Toybox archive
# (build-userland reaches stage-patch.py only through its per-utility loop)
# and run the sanitizer round trips of userland/patch/test.py.
# usage: test-userland-patch.sh WORK   (WORK is replaced)
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=${1:?usage: test-userland-patch.sh WORK}
archive=${ABSD_USERLAND_UPSTREAM:-$(dirname "$root")/upstream}/toybox/dl/toybox-0.8.15.tar.gz
rm -rf "$work"
python3 -B -I "$root/scripts/stage-patch.py" "$archive" "$work/stage"
python3 -B -I "$root/userland/patch/test.py" --out "$work/test"
