#!/bin/sh
# Test apparatus only: separate lock, fresh outputs, existing staged sysroot.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
out=${1:?give a fresh absolute output directory}
case "$out" in /*) ;; *) echo 'output must be absolute' >&2; exit 2;; esac
stage=${ABSD_STAGED_SYSROOT:-$root/.staged-sysroot}
toolchain=${ABSD_RUST_TOOLCHAIN:-$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu}
test -d "$stage/lib/rustlib/src/rust/library"
mkdir "$out"
env -u CARGO_ENCODED_RUSTFLAGS -u RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
    ABSD_REAL_RUSTC="$toolchain/bin/rustc" ABSD_STAGED_SYSROOT="$stage" \
    RUSTC="$root/scripts/rustc-staged.sh" RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH="$root/targets" \
    cargo +1.95.0 --config "$root/.cargo/config.toml" build -Z build-std=core,alloc,std,panic_abort \
    --release --offline --locked --target x86_64-unknown-absd \
    --manifest-path "$root/scripts/fixtures/backpressure-witness/Cargo.toml" --target-dir "$out/target"
cp "$out/target/x86_64-unknown-absd/release/absd-backpressure-witness" "$out/backpressure-witness.elf"
python3 -I "$root/scripts/check-abi-elf.py" "$out/backpressure-witness.elf"
python3 - "$root" "$out" "$stage" "$toolchain" <<'PY'
import hashlib,json,pathlib,subprocess,sys
root,out,stage,toolchain=map(pathlib.Path,sys.argv[1:])
files=set()
for directory in ('runtime','broker','fs','fsd','release','targets','.cargo','scripts/fixtures/backpressure-witness'):
    for path in (root/directory).rglob('*'):
        if path.is_file() and not any(part in ('target','__pycache__') for part in path.relative_to(root/directory).parts):
            files.add(path)
for path in (stage/'lib/rustlib/src/rust/library').rglob('*'):
    if path.is_file() and path.suffix in ('.rs','.toml','.lock'):
        files.add(path)
files.update([root/'user-linker.ld',root/'scripts/rustc-staged.sh',root/'scripts/build-backpressure-witness.sh',out/'backpressure-witness.elf'])
record=dict(schema_version=1,purpose='SSH backpressure test apparatus',source_revision=subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip(),
    rustc=subprocess.check_output([str(toolchain/'bin/rustc'),'-Vv'],text=True),staged_sysroot=str(stage),
    inputs={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)})
with (out/'BUILD.json').open('x') as f:json.dump(record,f,indent=2,sort_keys=True);f.write('\n')
PY
