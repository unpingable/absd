#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
[ "$#" = 1 ] || { echo "usage: stage-dosbox.sh NEW_SOURCE_DIRECTORY" >&2; exit 2; }
out=$1
[ -n "$out" ] && [ "$out" != / ] || { echo "stage-dosbox: invalid output" >&2; exit 1; }
[ ! -e "$out" ] || { echo "stage-dosbox: output already exists: $out" >&2; exit 1; }
set -- $(grep -v '^#' "$root/compat/dosbox/PIN")
name=$1 version=$2 url=$3 expected=$4
[ "$name" = DOSBox ] || { echo "stage-dosbox: unexpected package $name" >&2; exit 1; }
archive=${ABSD_DOSBOX_SOURCE_ARCHIVE:-$(dirname "$out")/dosbox-$version.tar.gz}
if [ ! -f "$archive" ]; then
    [ -z "${ABSD_DOSBOX_SOURCE_ARCHIVE:-}" ] || {
        echo "stage-dosbox: ABSD_DOSBOX_SOURCE_ARCHIVE is not a file: $archive" >&2; exit 1;
    }
    mkdir -p "$(dirname "$archive")"
    curl --fail --location "$url" -o "$archive"
fi
actual=$(sha256sum "$archive" | cut -d' ' -f1)
[ "$actual" = "$expected" ] || { echo "stage-dosbox: archive hash $actual, expected $expected" >&2; exit 1; }
mkdir -p "$out"
tar -xzf "$archive" -C "$out" --strip-components=1
for patch_file in "$root"/compat/dosbox/patches/*.patch; do
    patch -s -p1 -d "$out" --no-backup-if-mismatch < "$patch_file"
done
cmp -s "$out/COPYING" "$root/compat/dosbox/COPYING" || {
    echo "stage-dosbox: upstream COPYING differs from the reviewed license" >&2
    exit 1
}
cp "$root/compat/dosbox/host/config.h" "$out/config.h"
set -- $(grep -v '^#' "$root/compat/dosbox/SDL-PIN")
sdl_name=$1 sdl_version=$2 sdl_url=$3 sdl_expected=$4
[ "$sdl_name" = SDL ] || { echo "stage-dosbox: unexpected SDL package $sdl_name" >&2; exit 1; }
sdl_archive=${ABSD_SDL_SOURCE_ARCHIVE:-$(dirname "$out")/SDL-$sdl_version.tar.gz}
if [ ! -f "$sdl_archive" ]; then
    [ -z "${ABSD_SDL_SOURCE_ARCHIVE:-}" ] || {
        echo "stage-dosbox: ABSD_SDL_SOURCE_ARCHIVE is not a file: $sdl_archive" >&2; exit 1;
    }
    curl --fail --location "$sdl_url" -o "$sdl_archive"
fi
sdl_actual=$(sha256sum "$sdl_archive" | cut -d' ' -f1)
[ "$sdl_actual" = "$sdl_expected" ] || { echo "stage-dosbox: SDL archive hash $sdl_actual, expected $sdl_expected" >&2; exit 1; }
mkdir -p "$out/sdl-include"
tar -xzf "$sdl_archive" -C "$out/sdl-include" --strip-components=2 --wildcards 'SDL-1.2.15/include/*.h'
tar -xOf "$sdl_archive" SDL-1.2.15/COPYING > "$out/SDL-COPYING"
cmp -s "$out/SDL-COPYING" "$root/compat/dosbox/SDL-COPYING" || {
    echo "stage-dosbox: SDL COPYING differs from the reviewed license" >&2
    exit 1
}
cp "$root/compat/dosbox/host/SDL_config.h" "$out/sdl-include/SDL_config.h"
python3 -I "$root/compat/dosbox/fixtures/make_dos0_com.py" "$out/fixture"
cp "$out/fixture/dos0_com.h" "$out/dos0_com.h"
cp "$out/fixture/expected.txt" "$out/expected.txt"
case ${ABSD_DOSBOX_PROFILE:-dos0} in
    dos0|game) ;;
    dos1)
        [ -n "${ABSD_FDOS_SOURCE_ARCHIVE:-}" ] || { echo "stage-dosbox: ABSD_FDOS_SOURCE_ARCHIVE is required for dos1" >&2; exit 1; }
        python3 -I "$root/compat/dosbox/fixtures/make_fdos_live.py" "$out/fdos-media"
        cp "$out/fdos-media/fdos_image.h" "$out/fdos_image.h"
        cp "$out/fdos-media/expected.txt" "$out/expected.txt"
        cp "$out/fdos-media/FREEDOS-NOTICE.txt" "$out/FREEDOS-NOTICE.txt"
        ;;
    *) echo "stage-dosbox: unsupported profile ${ABSD_DOSBOX_PROFILE}" >&2; exit 2 ;;
esac
printf 'DOSBOX STAGE OK version=%s sha256=%s out=%s\n' "$version" "$actual" "$out"
