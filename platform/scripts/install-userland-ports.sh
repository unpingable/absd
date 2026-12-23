#!/bin/sh
# Installs the base userland's sbase and Toybox ports (userland/README.md) into ports/,
# beside the Rust ports, for /bin: every row of userland/PORTS.tsv names a
# utility, the ELF scripts/build-userland.sh built and gated, and the
# digests both it and the installed file must have. Run by
# scripts/build-ports.sh after the Rust ports; scripts/operator_image.py's
# PORTS names the same utilities, so the operator image, a release
# (scripts/release.py) and the command matrix carry exactly these bytes.
#
# For each row: the build output must hash as GATED_SHA256 (the ELF the
# kit's gate passed, equal in both ABSD rounds); it is stripped with
# llvm-strip-18 into ports/NAME, as the Rust ports are, which must hash as
# SHA256 and be BYTES long, keep the gated ELF's program headers, and pass
# scripts/check-c-elf.py again. A digest that differs is refused, not
# re-pinned: a kit, adapter, patch or source change shows up here, and the
# new digests are recorded in userland/PORTS.tsv on purpose (--print
# prints the rows the current build would need) once that change has been
# reviewed. No name may be a platform command, a shell builtin, another
# port, or a command deliberately not provided, and each needs its manual
# page (scripts/cmds-matrix.py --host-check --without-image-list, run last;
# the command matrix runs the full --host-check, which also requires
# scripts/operator_image.py PORTS to list them).
#
# The userland build is $ABSD_USERLAND_BUILD (default
# <campaign>/userland-build); if it holds no gated ELFs yet,
# scripts/build-userland.sh is run first (it needs the C kit:
# scripts/build-picolibc.sh, scripts/build-c-kit.sh).
# The last line is `USERLAND PORTS INSTALLED n=<n>`.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
# Where the ports go: ports/, or ABSD_PORTS_DIR (scripts/build-ports.sh
# assembles them elsewhere and publishes ports/ when all are in).
ports=${ABSD_PORTS_DIR:-$root/ports}
camp=$(dirname "$root")
out=${ABSD_USERLAND_BUILD:-$camp/userland-build}
table=$root/userland/PORTS.tsv
tab=$(printf '\t')
fail() { printf '%s\n' "install-userland-ports: $*" >&2; exit 1; }
rows() { grep -v '^#' "$table" | grep -v '^[[:space:]]*$'; }

bad=$(rows | awk -F'\t' 'NF != 7 { print $1 }')
[ -z "$bad" ] || fail "userland/PORTS.tsv rows without seven fields: $bad"
built=yes
for build in $(rows | cut -f4); do
    [ -f "$out/$build" ] || built=no
done
if [ "$built" = no ]; then
    # The post-kit preflight inspects completed output and must not start
    # another build if an input disappeared after its own presence check.
    [ "${ABSD_PORTS_REQUIRE_BUILT:-0}" != 1 ] || fail 'post-kit products are missing; no build requested'
    sh "$root/scripts/build-userland.sh" >/dev/null ||
        fail "scripts/build-userland.sh failed (it needs the C kit: scripts/build-picolibc.sh, scripts/build-c-kit.sh)"
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/install-userland-ports.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

if [ "${1:-}" = --print ]; then
    rows | while IFS="$tab" read -r name upstream source build gated sha bytes; do
        llvm-strip-18 -o "$tmp/$name" "$out/$build"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$upstream" "$source" "$build" \
            "$(sha256sum "$out/$build" | cut -d' ' -f1)" "$(sha256sum "$tmp/$name" | cut -d' ' -f1)" \
            "$(stat -c %s "$tmp/$name")"
    done
    exit 0
fi

# Every install caller, including prebuilt/transferred output, passes here.
# --print only proposes rows and does not authorize an installation.
kit=${ABSD_CKIT_BUILD:-$camp/ckit-build}/kit
posix=${ABSD_CPORTS_BUILD:-$camp/cports-build}/lib/libabsd-posix.a
python3 -I "$root/scripts/c_kit_source.py" verify "$root" "$kit" "$out" --posix "$posix"
mkdir -p "$ports"
# ports/ is unsealed until every C port is in; the seal is what the image
# and matrix readers of ports/ check (c_kit_source.py installed).
rm -f "$ports/.c-ports.built-from.json"
n=0
rows > "$tmp/rows"
while IFS="$tab" read -r name upstream source build gated sha bytes; do
    grep -q "^$(printf '%s' "$upstream" | cut -d- -f1)$tab$(printf '%s' "$upstream" | cut -d- -f2-)$tab" "$root/userland/PIN" ||
        fail "$name: upstream $upstream is not a userland/PIN row"
    got=$(sha256sum "$out/$build") || { printf '%s\n' "$got" >&2; exit 1; }
    got=${got%% *}
    [ "$got" = "$gated" ] ||
        fail "$name: $out/$build is $got, not the gated $gated (rebuild with scripts/build-userland.sh; if the change is intended, review it and record --print's rows)"
    llvm-strip-18 -o "$ports/$name" "$out/$build"
    got=$(sha256sum "$ports/$name") || { printf '%s\n' "$got" >&2; exit 1; }
    got=${got%% *}
    size=$(stat -c %s "$ports/$name")
    [ "$got" = "$sha" ] && [ "$size" = "$bytes" ] ||
        { rm -f "$ports/$name"; fail "$name: ports/$name is $got ($size bytes), not $sha ($bytes bytes)"; }
    readelf -lW "$out/$build" > "$tmp/gated.ph.raw" || { cat "$tmp/gated.ph.raw" >&2; exit 1; }
    grep -E '^ +(LOAD|GNU_STACK)' "$tmp/gated.ph.raw" > "$tmp/gated.ph"
    readelf -lW "$ports/$name" > "$tmp/installed.ph.raw" || { cat "$tmp/installed.ph.raw" >&2; exit 1; }
    grep -E '^ +(LOAD|GNU_STACK)' "$tmp/installed.ph.raw" > "$tmp/installed.ph"
    cmp -s "$tmp/gated.ph" "$tmp/installed.ph" ||
        { rm -f "$ports/$name"; fail "$name: stripping changed the program headers"; }
    python3 -I "$root/scripts/check-c-elf.py" "$ports/$name" >/dev/null ||
        { rm -f "$ports/$name"; fail "$name: ports/$name fails the ELF gate"; }
    # Awk links the collection's private copy. Normalize the path that
    # actually occurs in the map only after verifying the archive bytes.
    linked_posix=$posix
    if [ "$name" = awk ]; then
        linked_posix=$out/awk/lib/libabsd-posix.a
        cmp "$posix" "$linked_posix" || fail "awk: linked POSIX adapter differs"
    fi
    python3 -I "$root/scripts/base_link.py" copy-c "$out/$build" "$ports/$name" "$out" "$kit" "$linked_posix"
    printf '%s\n' "PORT INSTALLED $upstream $name $size $got"
    n=$((n + 1))
done < "$tmp/rows"
python3 -I "$root/scripts/cmds-matrix.py" --host-check --without-image-list
python3 -I "$root/scripts/c_kit_source.py" seal "$root" "$kit" "$out" --posix "$posix" --ports "$ports"
printf '%s\n' "USERLAND PORTS INSTALLED n=$n"
