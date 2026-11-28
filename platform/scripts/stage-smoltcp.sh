#!/bin/sh
# Stages smoltcp 0.14.0 for every workspace that builds it (root, ssh/,
# tls/, quic/): the registry archive, checked against its crates.io
# checksum, extracted into this repository as `.staged-smoltcp/smoltcp`, with
# patches/smoltcp-0.14-absd-isn.patch (pinned below) applied exactly and
# reversible. The patch makes TCP initial sequence numbers RFC 6528's keyed
# hash of the connection tuple plus a clock, with a key the stack installs
# (`tcp::Socket::set_isn_secret`), and a socket without a key refuses to
# listen or connect (PATCH_AUDIT.md). The root workspace reaches the stage
# by `[patch.crates-io]` path; ssh/, tls/ and quic/ through untracked
# `tree/smoltcp` links (scripts/stage-ssh.sh makes ssh's), so that Cargo
# hashes the path relative to each workspace. scripts/stage-utils.sh runs
# this, so every existing root build prerequisite stages it.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
stage=$root/.staged-smoltcp
crate=${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f/smoltcp-0.14.0.crate
expected=b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f
patch=$root/patches/smoltcp-0.14-absd-isn.patch
patch_expected=fdb0ea45c283a649d7c368d1b56da7d42f1b67a5263a8ae546a67a8e8fdd23ba

test "$(sha256sum "$crate" | cut -d' ' -f1)" = "$expected" ||
    { echo "smoltcp 0.14.0 archive differs from its crates.io checksum" >&2; exit 1; }
test "$(sha256sum "$patch" | cut -d' ' -f1)" = "$patch_expected" ||
    { echo "patches/smoltcp-0.14-absd-isn.patch is missing or differs from its pin" >&2; exit 1; }
# A patched path dependency has no checksum in the lock: every lock that
# names smoltcp must name 0.14.0 exactly once and from no registry.
python3 -I - "$root" <<'PY'
import sys, tomllib
from pathlib import Path
for lock in ("Cargo.lock", "ssh/Cargo.lock", "tls/Cargo.lock", "quic/Cargo.lock"):
    path = Path(sys.argv[1]) / lock
    if not path.is_file():
        continue
    pins = [p for p in tomllib.load(open(path, "rb"))["package"] if p["name"] == "smoltcp"]
    if len(pins) != 1 or pins[0]["version"] != "0.14.0" or "source" in pins[0]:
        sys.exit(f"{lock} does not resolve smoltcp to the staged 0.14.0: {pins}")
PY
# A caller's Git subdirectory must not filter the paths inspected here.
patch_stats=$(GIT_CEILING_DIRECTORIES=$(dirname "$root") git -C "$root" apply --numstat "$patch") || exit 1
if printf '%s\n' "$patch_stats" | awk '{print $3}' | grep -v '^src/'; then
    echo "smoltcp-0.14-absd-isn.patch touches something outside smoltcp's sources" >&2
    exit 1
fi
rm -rf "${stage:?}"
mkdir -p "$stage"
tar -xzf "$crate" -C "$stage"
mv "$stage/smoltcp-0.14.0" "$stage/smoltcp"
(cd "$stage/smoltcp" &&
    GIT_CEILING_DIRECTORIES=$stage git apply --check "$patch" &&
    GIT_CEILING_DIRECTORIES=$stage git apply "$patch" &&
    GIT_CEILING_DIRECTORIES=$stage git apply --reverse --check "$patch")
# The archive itself carries Cargo.toml.orig (cargo's original manifest).
rejected=$(find "$stage" \( -name '*.rej' -o -name '*.orig' \) \
    ! -path "$stage/smoltcp/Cargo.toml.orig" -print -quit) || exit 1
test -z "$rejected"
grep -q 'pub fn set_isn_secret' "$stage/smoltcp/src/socket/tcp.rs"
for workspace in tls quic; do
    mkdir -p "$root/$workspace/tree"
    rm -rf "$root/$workspace/tree/smoltcp"
    ln -s ../../.staged-smoltcp/smoltcp "$root/$workspace/tree/smoltcp"
done
if [ -d "$root/ssh/tree" ]; then
    rm -rf "$root/ssh/tree/smoltcp"
    ln -s ../../.staged-smoltcp/smoltcp "$root/ssh/tree/smoltcp"
fi
printf '%s\n' 'ABSD SMOLTCP ISN PATCH APPLY OK'
