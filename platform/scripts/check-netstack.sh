#!/bin/sh
# Native tests run against the production contracts. The full historical
# differential suite runs separately via check-netstack-reference.py.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
(cd "$root/netstack" && env -u RUSTFLAGS cargo +1.95.0 test --locked --offline --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-netstack)
printf '%s\n' 'ABSD NETSTACK HOST TESTS OK'
