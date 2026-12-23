#!/bin/sh
# Check the actual ABSD dependency graph. Host builds omit target-only crates.
set -eu
cd "$(dirname "$0")/.."
export RUST_TARGET_PATH="$PWD/targets" RUSTC_BOOTSTRAP=1 RUSTFLAGS=-Zunstable-options
unset CARGO_ENCODED_RUSTFLAGS
tree() {
    cargo +1.95.0 tree --offline --locked --target x86_64-unknown-absd \
        --package "$package" --manifest-path "$worker/Cargo.toml" -e normal --prefix none --format '{p} {f}' "$@"
}
for worker in ssh served; do
    package=absd-sshd
    flags=native-netstack,ssh
    if [ "$worker" = served ]; then package=absd-served; flags=$flags,dhcpv4; fi
    default=$(tree)
    operator=$(tree --no-default-features --features "$flags")
    # Exclude only the top-level crate (its feature list includes "default").
    if ! echo "$default" | grep -q '^absd-netstack ' ||
       echo "$default" | grep -q '^smoltcp ' ||
       [ "$(echo "$default" | tail -n +2)" != "$(echo "$operator" | tail -n +2)" ]; then
        echo "$worker default differs from the native operator dependencies" >&2
        exit 1
    fi
    echo "$worker native default OK"
done

# Default host tests exercise the same engine, including their dev dependencies.
for worker in ssh served served-core; do
    if grep -q '^name = "smoltcp"$' "$worker/Cargo.lock" ||
       grep -q '^smoltcp =' "$worker/Cargo.toml"; then
        echo "$worker still declares the retired comparator" >&2
        exit 1
    fi
    tests=$(cargo +1.95.0 tree --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$worker/Cargo.toml" -e normal,dev --prefix none)
    if ! echo "$tests" | grep -q '^absd-netstack ' || echo "$tests" | grep -q '^smoltcp '; then
        echo "$worker host tests require the native stack alone" >&2
        exit 1
    fi
    echo "$worker native host tests graph OK"
done

worker=.
package=absd-std-probe
for flags in native-netd-probe native-netd-probe,no-ssh native-udp-probe native-dns-probe native-netstack-dns-probe native-tcp-probe native-icmp-probe native-echo-probe native-echo-boundary-probe native-echo-wire-probe native-sntp-probe native-dhcpv4-probe native-ipv6-probe native-ipv6-echo-probe native-ipv6-echo-responder-probe native-ipv6-tcp-probe native-ipv6-feedback-probe native-ipv6-route-probe native-ipv6-routed-tcp-probe native-ipv6-tcp-server-probe native-tcp-server-probe; do
    probe=$(tree --features "$flags")
    if ! echo "$probe" | grep -q '^absd-netstack ' || echo "$probe" | grep -q '^smoltcp '; then
        echo "matrix worker requires the native stack alone ($flags)" >&2
        exit 1
    fi
    echo "matrix worker $flags OK"
done

package=absd-net
contract=$(tree)
if echo "$contract" | grep -q '^smoltcp ' || grep -q '^name = "smoltcp"$' Cargo.lock ||
   grep -q '^smoltcp =' Cargo.toml net/Cargo.toml netstack/Cargo.toml; then
    echo "root workspace still requires the retired engine" >&2
    exit 1
fi
echo "native network contracts and root lock OK"

# A dependency tree can pass while a fresh image build refuses the
# manifests. Check the actual staging pins before spending a build.
python3 -I - <<'PY'
import hashlib
from pathlib import Path
import re

script = Path("scripts/verify-inputs.sh").read_text().replace("\\\n", " ")
pins = re.findall(r'expect_file_hash\s+([0-9a-f]{64})\s+"\$root/([^"$]+)"', script)
bad = []
for directory in (".", "net", "netstack", "ssh", "served", "served-core", "tls"):
    path = Path(directory) / "Cargo.toml"
    if [digest for digest, name in pins if name == str(path)] != [hashlib.sha256(path.read_bytes()).hexdigest()]:
        bad.append(str(path))
if bad:
    raise SystemExit("missing, duplicate or stale staging pins: " + ", ".join(bad))
print("network manifest staging pins OK")
PY
