#!/bin/sh
# Renders the manual for the image. The pages' source is mdoc(7) in
# man/NAME.S; ABSD has no roff, so each page is rendered here, on the build
# host, to plain ASCII with the GNU groff that scripts/verify-inputs.sh
# pins, and installed as /share/man/catS/NAME.0 (scripts/ssh_absd.py).
# man(1) on ABSD only copies the file. Also writes the index `man -k`
# searches, /share/man/whatis: one `NAME(S) - DESCRIPTION` line per page.
#
# Every page must lint clean (`groff -ww -z`), name itself in the title, and
# render to printable ASCII lines only. Output: manpages/.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
out=$root/manpages
groff=/usr/bin/groff

fail() {
    printf '%s\n' "render-man: $*" >&2
    exit 1
}

# A clean environment: no GROFF_* variables, no locale, the pinned binary.
run_groff() {
    env -i PATH=/usr/bin:/bin LC_ALL=C "$groff" "$@"
}

version=$(run_groff --version) || { printf '%s\n' "$version" >&2; exit 1; }
version=$(printf '%s\n' "$version" | sed -n 1p)
test "$version" = "GNU groff version 1.23.0" || fail "unexpected groff: $version"

python3 -B -I "$root/scripts/check-manual.py" --source-only --https-document --private-https-fetch

# render OUT VARIANT: the whole manual into OUT. VARIANT `no-ssh` is the
# manual of an operator image built with --no-ssh: the SSH configuration
# page is left out, a page with a source under man/no-ssh/ is rendered from
# that, and every other source passes through the declared renames of
# scripts/man-no-ssh.sed.
render() {
out=$1 variant=$2
rm -rf "${out:?}"
mkdir -p "$out"
staged=$out/.sources
mkdir -p "$staged"
index=$out/whatis.unsorted
: >"$index"
count=0
names=
for original in "$root"/man/*.[1-9] "$root"/target/absd-utils-source/man/*.[1-9]; do
    test -f "$original" || fail "no pages under $root/man"
    file=$(basename "$original")
    source=$original
    if [ "$variant" = no-ssh ]; then
        case $file in sshd.conf.5|absd-sftp.*) continue ;; esac
        source=$staged/$file
        if [ -f "$root/man/no-ssh/$file" ]; then
            cp "$root/man/no-ssh/$file" "$source"
        else
            sed -f "$root/scripts/man-no-ssh.sed" "$original" >"$source"
        fi
    fi
    name=${file%.*}
    section=${file##*.}
    upper=$(printf '%s' "$name" | tr '[:lower:]' '[:upper:]')
    case $file in
        awk.1)
            # Preserve the pinned upstream man(7) source for this page.
            macros=-man
            title=$(sed -n 's/^\.TH  *//p' "$source")
            description=$(sed -n 's/^awk \\- //p' "$source")
            ;;
        *)
            macros=-mdoc
            title=$(sed -n 's/^\.Dt  *//p' "$source")
            description=$(sed -n 's/^\.Nd  *//p' "$source")
            ;;
    esac
    test "$title" = "$upper $section" || fail "$file: title is '$title', not '$upper $section'"
    test -n "$description" || fail "$file: no .Nd"
    warnings=$(run_groff "$macros" -ww -z "$source" 2>&1)
    test -z "$warnings" || fail "$file: groff warnings:
$warnings"
    mkdir -p "$out/cat$section"
    page=$out/cat$section/$name.0
    # -P-cbou: no SGR escapes and no overstriking, so the page is plain
    # text on any terminal; HY=0 and AD=l: no hyphenation, ragged right.
    run_groff "$macros" -Tascii -P-cbou -rHY=0 -dAD=l "$source" >"$page"
    if LC_ALL=C grep -q '[^ -~]' "$page"; then
        fail "$file: rendered page has bytes other than printable ASCII"
    fi
    head -n 1 "$page" | grep -q "^$upper($section) " || fail "$file: rendered page has no $upper($section) header"
    printf '%s(%s) - %s\n' "$name" "$section" "$description" >>"$index"
    count=$((count + 1))
    names="${names:+$names,}$name($section)"
done
LC_ALL=C sort "$index" >"$out/whatis"
rm -f "$index"
rm -rf "$staged"
printf '%s\n' "ABSD MAN RENDERED variant=$variant pages=$count names=$names"
}

render "$root/manpages-no-ssh" no-ssh
# Not one page of that manual may name an SSH program or path.
python3 -B -I - "$root" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts"))
import image_flavor
pages = [path for path in sorted((root / "manpages-no-ssh").rglob("*")) if path.is_file()]
for path in pages:
    try:
        image_flavor.program(str(path.relative_to(root)), path.read_bytes())
    except image_flavor.Refused as error:
        sys.exit(f"render-man: {error}")
print(f"ABSD MAN NO-SSH CHECK OK pages={len(pages)}")
PY
render "$root/manpages" stock
out=$root/manpages

python3 -B -I "$root/scripts/check-manual.py" --rendered "$out" --https-document --private-https-fetch
python3 -B -I "$root/scripts/test_manual_catalog.py"
