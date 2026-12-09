#!/bin/sh
# Private collection recipe over the pinned Neatvi archive.
set -eu
port=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(CDPATH= cd -- "$port/../.." && pwd)
archive=$1
out=$2
kit=${ABSD_CKIT_BUILD:?}/kit
export ABSD_CPORTS_BUILD="$out"
test ! -e "$out"
digest=$(awk '$1 == "neatvi" { print $4 }' "$port/PIN")
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c
mkdir -p "$out/absd" "$out/repro"

prepare() {
    mkdir "$1"
    tar --no-same-owner -xzf "$archive" --strip-components=1 -C "$1"
    python3 -I -B - "$1/vi.c" "$port/neatvi.LICENSE" <<'PY'
from pathlib import Path
import sys

source, notice = map(Path, sys.argv[1:])
upstream = source.read_bytes().split(b"*/", 1)[0] + b"*/\n"
if upstream != notice.read_bytes():
    raise SystemExit("Neatvi notice differs from pinned source")
PY
    (cd "$1" && GIT_CEILING_DIRECTORIES="$out" git apply --whitespace=error "$port/managed.patch")
    cp "$port/managed.c" "$1/managed.c"
}

# The upstream tests use fixed /tmp names. Give each case a private path.
prepare "$out/upstream"
make --no-print-directory -j1 -C "$out/upstream" CC=gcc vi
(
    cd "$out/upstream"
    export EXINIT=
    for case in test/[ev]??.sh; do
        work="$out/upstream-result/${case##*/}"
        mkdir -p "$work"
        set -- -v
        case "$case" in test/e*) set -- -s -e ;; esac
        sh "$case" "$work/actual" > "$work/input" 2> "$work/expected"
        ./vi "$@" < "$work/input" > "$work/display"
        cmp "$work/actual" "$work/expected"
    done
    printf 'NEATVI UPSTREAM CASES PASS count=%s\n' "$(find test -name '[ev]??.sh' -type f | wc -l)"
)

prepare "$out/managed-host"
gcc -std=gnu11 -O2 -Wall -Wextra -Werror -I"$root/c/include" \
    -c -o "$out/host-terminal.o" "$port/host-terminal.c"
make --no-print-directory -j1 -C "$out/managed-host" CC=gcc \
    "CPPFLAGS=-I$root/c/include" "LDFLAGS=$out/host-terminal.o -Wl,--wrap=fsync -Wl,--wrap=read -Wl,--wrap=stat -Wl,--wrap=lstat -Wl,--wrap=fstat" ABSD_MANAGED=1 vi
mkdir "$out/managed-result"
python3 -I -B "$port/test-managed.py" "$out/managed-host/vi" "$out/managed-result"

sh "$root/scripts/build-posix.sh"
for round in 1 2; do
    tree="$out/target-$round"
    prepare "$tree"
    make --no-print-directory -j1 -C "$tree" "CC=$kit/bin/absd-cc" \
        "CFLAGS=-Wall -O2 -ffile-prefix-map=$tree=/neatvi" \
        "LDFLAGS=$out/lib/libabsd-posix.a" ABSD_MANAGED=1 vi
    python3 -I -B "$root/scripts/check-c-elf.py" "$tree/vi" --map "$tree/vi.map"
    symbols=$(llvm-nm-18 --format=posix "$tree/vi")
    if ! printf '%s\n' "$symbols" | awk '$1 == "main" { found = 1 } END { exit !found }'; then
        printf 'neatvi: main missing from target symbol table\n' >&2
        exit 1
    fi
    forbidden=$(printf '%s\n' "$symbols" | awk '$1 ~ /^(tcsetattr|tcgetattr|ioctl|poll|cmd_pipe|cmd_exec)([.]|$)/')
    if [ -n "$forbidden" ]; then
        printf 'neatvi: managed ELF contains unsupported terminal or shell symbols\n%s\n' "$forbidden" >&2
        exit 1
    fi
    hash=$(sha256sum "$tree/vi")
    printf '%s  absd/neatvi\n' "${hash%% *}" > "$out/repro/round$round.sha256"
done
cmp "$out/repro/round1.sha256" "$out/repro/round2.sha256"
cp "$out/target-2/vi" "$out/absd/neatvi"
cp "$out/target-2/vi.toolchain" "$out/absd/neatvi.toolchain"
