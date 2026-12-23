#!/bin/sh
# Cross-build the managed Linux supervisor against an explicitly selected
# kernel/user ABI checkout and the same restricted std as other ABSD apps.
set -eu
stage_only=0
if [ "${1:-}" = --stage-only ]; then
    stage_only=1
    shift
fi
if [ "$#" -ne 2 ]; then
    echo "usage: build-linux-personality.sh [--stage-only] KERNEL_CHECKOUT FRESH_STAGE" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
kernel=$(realpath "$1")
stage=$(realpath -m "$2")
test -f "$kernel/user/src/linux_launch.rs"
test -f "$kernel/abi/Cargo.toml"
mkdir "$stage"
mkdir "$stage/app"
source="$root/examples/linux-personality"
cp "$source/main.rs" "$source/census.rs" "$source/devices.rs" "$source/device_tests.rs" \
    "$source/dsp.rs" "$source/dsp_tests.rs" "$source/service.rs" "$source/Cargo.lock" "$stage/app/"
python3 -I - "$kernel" "$root" "$source/Cargo.toml" "$stage/app/Cargo.toml" <<'PY'
import json
from pathlib import Path
import sys

kernel, platform, template, output = map(Path, sys.argv[1:])
runtime = (platform / "runtime/src/graphics.rs").read_text()
features = []
if "pub fn try_pointer(" in runtime:
    features.append("session-pointer")
if (platform / "runtime/src/audio.rs").is_file():
    features.append("session-pcm")
manifest = template.read_text()
for old, new in {
    'default = []': f'default = {json.dumps(features)}',
    '"target/kernel/abi"': json.dumps(str(kernel / "abi")),
    '"target/kernel/user"': json.dumps(str(kernel / "user")),
    '"target/runtime"': json.dumps(str(platform / "runtime")),
}.items():
    if manifest.count(old) != 1:
        sys.exit(f"linux-personality: expected one {old} in {template}")
    manifest = manifest.replace(old, new)
output.write_text(manifest)
PY
if [ "$stage_only" -eq 1 ]; then
    exit 0
fi
"$root/scripts/build-native-app.sh" "$stage/app/Cargo.toml" linux-personality "$stage/native"
cc -nostdlib -static -no-pie -Wl,--build-id=none,-z,noexecstack \
    "$source/fixture.S" -o "$stage/native/linux-accounted-fixture"
(cd "$stage/native" && sha256sum linux-personality linux-accounted-fixture > ARTIFACTS.sha256)
