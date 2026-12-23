#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
build_root=${ABSD_DOSBOX_BUILD_ROOT:-$(dirname "$root")/build/dosbox}
src=${ABSD_DOSBOX_SOURCE:-$build_root/src}
out=${ABSD_DOSBOX_OUT:-$build_root/out}
driver=${ABSD_CXX_DRIVER:-${ABSD_CXX_BUILD:?set ABSD_CXX_BUILD}/bin/absd-c++}
kit_build=${ABSD_CKIT_BUILD:-$build_root/ckit}
picolibc=${ABSD_PICOLIBC_PREFIX:?set ABSD_PICOLIBC_PREFIX to the Picolibc installation}
profile=${ABSD_DOSBOX_PROFILE:-dos0}
graphics=0
case $profile in
    dos0)
        program=dosbox
        arguments='-c dos0.com -c exit'
        defines=-DABSD_DOS0_FIXTURE
        fdos_image=
        ;;
    dos1)
        program=dos1
        arguments=''
        defines=-DABSD_DOS1_FIXTURE
        fdos_image=$build_root/fdos_image.o
        ;;
    game)
        program=dosbox
        arguments=''
        defines=-DABSD_DOSBOX_GAME
        fdos_image=
        graphics=1
        ;;
    *) echo "build-dosbox: unsupported profile $profile" >&2; exit 2 ;;
esac

[ -x "$driver" ] || { echo "build-dosbox: driver absent: $driver" >&2; exit 1; }
if [ -e "$src" ] || [ -e "$out" ]; then
    echo "build-dosbox: source and output must not exist; choose a fresh build root" >&2
    exit 1
fi
env ABSD_DOSBOX_PROFILE="$profile" "$root/compat/dosbox/stage-dosbox.sh" "$src"
mkdir -p "$out"
env ABSD_PROFILE=core ABSD_ALLOW_MODIFIED=1 ABSD_PROGRAM_NAME="$program" \
    ABSD_PROGRAM_ARGS="$arguments" ABSD_DOSBOX_GRAPHICS="$graphics" \
    ABSD_CKIT_BUILD="$kit_build" ABSD_PICOLIBC_PREFIX="$picolibc" \
    nice -n 10 taskset -c 0,1,6,7 "$root/scripts/build-c-kit.sh" > "$out/ckit.log" 2>&1
env ABSD_ALLOW_MODIFIED=1 ABSD_CKIT_BUILD="$kit_build" ABSD_CPORTS_BUILD="$build_root/cports" \
    nice -n 10 taskset -c 0,1,6,7 "$root/scripts/build-posix.sh" > "$out/posix.log" 2>&1
env ABSD_CKIT="$kit_build/kit" nice -n 10 taskset -c 0,1,6,7 \
    make -f "$root/compat/dosbox/sources.mk" -j4 \
    DOSBOX_PROFILE="$profile" DOSBOX_DEFINES="$defines" \
    DOSBOX_SOURCE="$src" DOSBOX_OUT="$out" DOSBOX_HOST="$root/compat/dosbox/host" \
    DOSBOX_HOST_FDOS_IMAGE="$fdos_image" \
    DOSBOX_POSIX="$build_root/cports/lib/libabsd-posix.a" \
    CXX="$driver" > "$out/build.log" 2>&1 || {
        tail -80 "$out/build.log" >&2
        exit 1
    }
python3 -I "$root/scripts/check-c-elf.py" "$out/dosbox" --map "$out/dosbox.map"
printf 'DOSBOX BUILD OK profile=%s bytes=%s sha256=%s out=%s\n' \
    "$profile" "$(stat -c %s "$out/dosbox")" "$(sha256sum "$out/dosbox" | cut -d' ' -f1)" "$out"
