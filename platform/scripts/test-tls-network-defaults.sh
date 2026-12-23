#!/bin/sh
# Run after TLS fixture staging with the same CARGO_HOME.
set -eu
cd "$(dirname "$0")/.."
export RUST_TARGET_PATH="$PWD/targets" RUSTC_BOOTSTRAP=1 RUSTFLAGS=-Zunstable-options
unset CARGO_ENCODED_RUSTFLAGS
# A normal graph alone misses optional, unused patch and test dependencies.
python3 -I - <<'CHECK'
import tomllib
with open("tls/Cargo.lock", "rb") as stream:
    lock = tomllib.load(stream)
if any(p["name"] == "smoltcp" for p in lock["package"] + lock.get("patch", {}).get("unused", [])):
    raise SystemExit("TLS lock still requires the retired reference engine")
CHECK
graph() {
    cargo +1.95.0 tree --offline --locked --target x86_64-unknown-absd \
        --manifest-path tls/Cargo.toml -e normal --prefix none "$@"
}
check_client() {
    graph_output=$(graph "$@")
    if ! echo "$graph_output" | grep -q '^absd-net ' ||
        echo "$graph_output" | grep -Eq '^(smoltcp|absd-netstack) '; then
        echo "unexpected HTTPS client network dependencies: $*" >&2
        exit 1
    fi
}
check_client
check_client --features root-store
service=$(graph --features native-service)
if ! echo "$service" | grep -q '^absd-netstack ' || echo "$service" | grep -q '^smoltcp '; then
    echo "unexpected native TLS service dependencies" >&2
    exit 1
fi
echo "HTTPS clients engine-neutral, native TLS service OK"
