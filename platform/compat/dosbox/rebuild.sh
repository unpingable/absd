#!/bin/sh
# Rebuild the game-profile ELF using only this package and the host toolchain.
set -eu
bundle=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
runtime=0
if [ "${1:-}" = --runtime ]; then
    runtime=1
    shift
fi
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: rebuild.sh [--runtime] NEW_WORK_DIRECTORY [SDL_HEADER_PATCH]" >&2
    exit 2
fi
work=$(realpath -m "$1")
if [ "$#" = 2 ]; then
    sdl_patch=$(realpath "$2")
fi
case "$bundle $work" in
    *[!a-zA-Z0-9_./\ -]*) echo "rebuild: use simple build paths" >&2; exit 2 ;;
esac
case "$bundle$work" in
    *" "*) echo "rebuild: spaces in paths are unsupported by the C++ driver" >&2; exit 2 ;;
esac
(cd "$bundle" && sha256sum --strict -c SHA256SUMS >/dev/null)
mkdir "$work"
mkdir "$work/recipe" "$work/out"
tar -xzf "$bundle/recipe.tar.gz" -C "$work/recipe"
cd "$work/recipe"
export ABSD_DOSBOX_SOURCE_ARCHIVE="$bundle/sources/dosbox-0.74-3.tar.gz"
export ABSD_SDL_SOURCE_ARCHIVE="$bundle/sources/SDL-1.2.15.tar.gz"
export ABSD_DOSBOX_PROFILE=game ABSD_CKIT="$bundle/kit" ABSD_CXX_BUILD="$bundle/cxx"
export ABSD_CXX_BUILTINS="$bundle/lib/libclang_rt.builtins-x86_64.a"
posix="$bundle/lib/libabsd-posix.a"
if [ "$runtime" = 1 ]; then
    mkdir "$work/runtime" "$work/utils"
    tar -xzf "$bundle/sources/absd-runtime.tar.gz" -C "$work/runtime"
    tar -xzf "$bundle/sources/absd-utils.tar.gz" -C "$work/utils"
    (
        cd "$work/runtime"
        export ABSD_PROFILE=core ABSD_DOSBOX_GRAPHICS=1 ABSD_UTILS_SOURCE="$work/utils"
        export ABSD_PROGRAM_NAME=dosbox ABSD_PROGRAM_ARGS=
        export ABSD_CKIT_BUILD="$work/ckit" ABSD_CPORTS_BUILD="$work/cports"
        if [ -z "${ABSD_PICOLIBC_PREFIX:-}" ]; then
            export ABSD_PICOLIBC_PREFIX="$work/picolibc"
            mkdir -p "$ABSD_PICOLIBC_PREFIX/dl"
            cp "$bundle/sources/picolibc-1.8.12.tar.xz" "$ABSD_PICOLIBC_PREFIX/dl/"
            scripts/build-picolibc.sh
        fi
        scripts/build-c-kit.sh
        scripts/build-posix.sh
    )
    export ABSD_CKIT="$work/ckit/kit"
    posix="$work/cports/lib/libabsd-posix.a"
fi
compat/dosbox/stage-dosbox.sh "$work/src"
if [ "$#" = 2 ]; then
    patch -s -p1 -d "$work/src/sdl-include" --no-backup-if-mismatch < "$sdl_patch"
fi
make -f compat/dosbox/sources.mk -j"${CARGO_BUILD_JOBS:-3}" \
    DOSBOX_PROFILE=game DOSBOX_DEFINES=-DABSD_DOSBOX_GAME DOSBOX_SOURCE="$work/src" DOSBOX_OUT="$work/out" \
    DOSBOX_HOST="$work/recipe/compat/dosbox/host" DOSBOX_POSIX="$posix" \
    CXX="$work/recipe/cxx/bin/absd-c++"
python3 -I scripts/check-c-elf.py "$work/out/dosbox" --map "$work/out/dosbox.map"
sha256sum "$work/out/dosbox"
