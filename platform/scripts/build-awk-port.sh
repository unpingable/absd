#!/bin/sh
# Private staged port using the shared C kit and POSIX archive.
set -eu
export LC_ALL=C
test "$#" -eq 4 || {
    echo "usage: build-awk-port.sh ARCHIVE C_KIT POSIX_ARCHIVE FRESH_OUTPUT" >&2
    exit 2
}
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
archive=$(realpath "$1")
kit=$(realpath "$2")
posix=$(realpath "$3")
output=$(realpath -m "$4")
version=$(sed -n 's/^version=//p' "$root/cports/awk/PIN")
digest=$(sed -n 's/^sha256=//p' "$root/cports/awk/PIN")
test "$(sha256sum "$archive" | cut -d ' ' -f1)" = "$digest" || {
    echo "awk: source archive hash mismatch" >&2
    exit 1
}
# Berkeley Yacc: its parser skeleton is public domain, so the generated
# parser compiled into awk carries no GNU skeleton.
byacc=${BYACC:-byacc}
host_cc=${HOST_CC:-cc}
first_line=$("$byacc" -V | sed -n '1s/^.* - //p')
test "$first_line" = '2.0 20221106' || {
    echo "awk: expected Berkeley Yacc 2.0 20221106, got $first_line" >&2
    exit 1
}
test -x "$kit/bin/absd-cc"
test -f "$posix"
python3 -I "$root/scripts/c_kit_source.py" kit "$root" "$kit"
mkdir "$output"
tar -xzf "$archive" -C "$output"
src=$output/awk-$version
mkdir "$output/host" "$output/target" "$output/bin" "$output/notices"
(
    cd "$src"
    python3 -I "$root/cports/awk/adapt.py" main.c
    "$byacc" -d -b awkgram awkgram.y
    if ! grep -qx '#define YYBYACC 1' awkgram.tab.c ||
            grep -Eqi 'free software foundation|general public license' awkgram.tab.c awkgram.tab.h; then
        echo "awk: generated parser is not a Berkeley Yacc skeleton" >&2
        exit 1
    fi
    "$host_cc" -O2 maketab.c -o "$output/host/maketab"
    "$output/host/maketab" awkgram.tab.h > proctab.c
    sources='awkgram.tab b main parse proctab tran lib run lex'
    for name in $sources; do
        "$host_cc" -DABSD_AWK -O2 -c "$name.c" -o "$output/host/$name.o"
        "$kit/bin/absd-cc" -DABSD_AWK -O2 "-ffile-prefix-map=$src=/awk" \
            -c "$name.c" -o "$output/target/$name.o"
    done
)
"$host_cc" "$output/host/"*.o -lm -o "$output/host/awk"
python3 -I "$root/cports/awk/test-host.py" "$output/host/awk"
"$kit/bin/absd-cc" -o "$output/target/awk" "$output/target/"*.o "$posix"
python3 -I "$root/scripts/check-c-elf.py" "$output/target/awk" --map "$output/target/awk.map"
llvm-strip-18 -o "$output/bin/awk" "$output/target/awk"
cp "$src/LICENSE" "$output/notices/awk.LICENSE"
{
    printf 'awk %s\n' "$version"
    sha256sum "$archive" "$root/cports/awk/PIN" "$root/cports/awk/adapt.py" "$root/cports/awk/test-host.py"
    sha256sum "$0" "$kit/BUILT-FROM" "$kit/bin/absd-cc" "$posix" "$output/bin/awk" "$output/notices/awk.LICENSE"
    printf 'byacc %s\n' "$first_line"
} > "$output/BUILD-INPUTS"
