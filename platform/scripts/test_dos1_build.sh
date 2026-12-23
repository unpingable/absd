#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
require_archive() {
    if [ -z "$1" ]; then
        if [ "${ABSD_PROFILE:-}" = full ]; then
            printf 'ABSD DOS1 BUILD FAIL: missing required inputs: %s\n' "$2" >&2
            exit 1
        fi
        printf 'ABSD DOS1 BUILD SKIPPED reason=missing-input inputs=%s outcome=NOT_RUN\n' "$2"
        exit 0
    fi
}
require_archive "${ABSD_DOSBOX_SOURCE_ARCHIVE:-}" ABSD_DOSBOX_SOURCE_ARCHIVE
require_archive "${ABSD_SDL_SOURCE_ARCHIVE:-}" ABSD_SDL_SOURCE_ARCHIVE
require_archive "${ABSD_FDOS_SOURCE_ARCHIVE:-}" ABSD_FDOS_SOURCE_ARCHIVE
build_root=${ABSD_DOSBOX_BUILD_ROOT:?set ABSD_DOSBOX_BUILD_ROOT to a new directory}
cxx=${ABSD_CXX_BUILD:?set ABSD_CXX_BUILD to the accepted emulator runtime}
[ ! -e "$build_root" ] || { echo "test_dos1_build: build root already exists: $build_root" >&2; exit 1; }
env ABSD_DOSBOX_PROFILE=dos1 ABSD_DOSBOX_BUILD_ROOT="$build_root" ABSD_CXX_BUILD="$cxx" \
    "$root/compat/dosbox/build-dosbox.sh"
python3 -I "$root/scripts/check-c-elf.py" "$build_root/out/dosbox" --map "$build_root/out/dosbox.map"
{
    printf 'source_revision %s\n' "$(git -C "$root" rev-parse HEAD)"
    git -C "$root" ls-files --cached --others --exclude-standard |
        while IFS= read -r file; do sha256sum "$root/$file"; done
    sha256sum "$build_root/src/fdos-media/fdos_live.img" \
        "$build_root/src/fdos-media/MEDIA.json" "$build_root/src/fdos_image.h" \
        "$build_root/src/expected.txt" \
        "$build_root/ckit/kit/lib/libc.a" "$build_root/ckit/kit/lib/libm.a" \
        "$build_root/ckit/kit/lib/libabs.a" "$build_root/ckit/kit/lib/crt0.o" \
        "$build_root/cports/lib/libabsd-posix.a" \
        "$cxx/lib/libc++.a" "$cxx/lib/libc++abi.a" "$cxx/lib/libunwind.a" \
        "$build_root/out/dosbox" "$build_root/out/dosbox.map"
} > "$build_root/out/BUILD-INPUTS.txt"
printf 'DOS1 NATIVE BUILD OK sha256=%s receipt=%s\n' \
    "$(sha256sum "$build_root/out/dosbox" | cut -d' ' -f1)" "$build_root/out/BUILD-INPUTS.txt"
