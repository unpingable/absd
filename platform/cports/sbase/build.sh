#!/bin/sh
# Stage a selected sbase command using the ordinary userland rules.
set -eu
recipe=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(CDPATH= cd -- "$recipe/../.." && pwd)
name=$1
archive=$2
out=$3
case "$name" in
    cal|tsort|fold|cols|rev|mktemp|pathchk|basename|sha512sum|yes|dd|sha1sum) ;;
    *) exit 2 ;;
esac
kit=${ABSD_CKIT_BUILD:?}/kit
export ABSD_CPORTS_BUILD="$out"
test ! -e "$out"
digest=$(awk -F '\t' '$1 == "sbase" {print $4}' "$root/userland/PIN")
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c
mkdir -p "$out/src" "$out/absd" "$out/repro"
tar --no-same-owner -xzf "$archive" --strip-components=1 -C "$out/src"
cmp "$out/src/LICENSE" "$root/userland/sbase.LICENSE"
case "$name" in
    cal) patch -d "$out/src" -p1 --fuzz=0 < "$recipe/cal-positive-columns.patch" ;;
    fold) patch -d "$out/src" -p1 --fuzz=0 < "$recipe/fold-forward-progress.patch" ;;
    cols) patch -d "$out/src" -p1 --fuzz=0 < "$recipe/cols-bounded-width.patch" ;;
    mktemp) patch -d "$out/src" -p1 --fuzz=0 < "$recipe/mktemp-dry-directory.patch" ;;
    basename) patch -d "$out/src" -p1 --fuzz=0 < "$recipe/basename-empty-suffix.patch" ;;
    yes) patch -d "$out/src" -p1 --fuzz=0 < "$recipe/yes-stop-on-write-error.patch" ;;
    dd) patch -d "$out/src" -p1 --fuzz=0 < "$recipe/dd-output-offset-overflow.patch" ;;
    sha1sum) patch -d "$out/src" -p1 --fuzz=0 < "$recipe/sha1sum-check-listing.patch" ;;
esac

build() {
    make --no-print-directory -j1 -f "$root/userland/Makefile" ROOT="$root" SRC="$out/src" \
        UP="$(dirname "$archive")" OUT="$out/$2" SIDE="$1" CC_ABSD="$kit/bin/absd-cc" \
        POSIX_A="$out/lib/libabsd-posix.a" "$out/$2/$1/$name"
}
build linux reference
python3 -I -B "$recipe/test-$name.py" "$out/reference/linux/$name"

sh "$root/scripts/build-posix.sh"
for round in 1 2; do
    build absd "target-$round"
    elf="$out/target-$round/absd/$name"
    python3 -I -B "$root/scripts/check-c-elf.py" "$elf" --map "$elf.map"
    hash=$(sha256sum "$elf")
    printf '%s  absd/%s\n' "${hash%% *}" "$name" > "$out/repro/round$round.sha256"
done
cmp "$out/repro/round1.sha256" "$out/repro/round2.sha256"
cp "$elf" "$out/absd/$name"
cp "$elf.toolchain" "$out/absd/$name.toolchain"
