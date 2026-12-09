#!/bin/sh
# Link source files from separate directories that share an object basename.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
compiler=$1
work=$2
mkdir -- "$work"
mkdir -- "$work/left" "$work/right"
printf '%s\n' 'int right(void); int extra(void);' \
    'int main(void) { return right() + extra() != 42; }' > "$work/left/part.c"
printf '%s\n' 'int right(void) { return 17; }' > "$work/right/part.c"
printf '%s\n' 'int extra(void) { return 25; }' > "$work/part.1.c"
"$compiler" -o "$work/combined" "$work/left/part.c" "$work/part.1.c" "$work/right/part.c"
python3 -I "$root/scripts/check-c-elf.py" "$work/combined" --map "$work/combined.map"
