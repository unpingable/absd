#!/bin/sh
# Host tests of the ABSD-written IPv4/UDP/TCP engine (absd-coord #156): its
# parsers, state machine, the native datagram and stream contracts on both
# engines, the DNS client over it, TCP scripted cases, the differential and
# seeded fuzz against the smoltcp oracle, and the impaired host loop.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
(cd "$root/netstack" && env -u RUSTFLAGS cargo +1.95.0 test --offline --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-netstack)
printf '%s\n' 'ABSD NETSTACK HOST TESTS OK'
