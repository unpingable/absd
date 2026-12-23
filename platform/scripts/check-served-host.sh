#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)

# Match both build-ssh.sh workers. Without native-netstack and dhcpv4,
# the served transport tests silently omit acquisition, renewal and expiry.
(cd "$root/served-core" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --no-default-features --features ssh,native-netstack,dhcpv4 \
    --target x86_64-unknown-linux-gnu --target-dir "$root/target/host-served-core")
(cd "$root/served-core" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --no-default-features --features no-ssh,native-netstack,dhcpv4 \
    --target x86_64-unknown-linux-gnu --target-dir "$root/target/host-served-core")
(cd "$root/served" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --no-default-features --features no-ssh,native-netstack,dhcpv4 --target x86_64-unknown-linux-gnu --target-dir "$root/target/host-served-no-ssh")
rustc +1.95.0 --edition 2024 --test "$root/served/src/offer_tests.rs" \
    -o "$root/target/host-served-no-ssh/offer_tests"
"$root/target/host-served-no-ssh/offer_tests"
printf '%s\n' 'ABSD SERVED CORE AND NO-SSH HOST TESTS OK'
