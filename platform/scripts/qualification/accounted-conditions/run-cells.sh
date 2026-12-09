#!/bin/bash
# Gojira container route job for the accounted-default condition 4/5 cells.
#
#   absd-run [--kvm] $J -- bash $J/platform/scripts/qualification/accounted-conditions/run-cells.sh build|skip CELLS|all EV
#
# $J holds kernel/ and platform/ at the pair under test and absd-utils/ at
# the platform's ABSD_UTILS_COMMIT (scripts/inputs.sh). Steps: the platform's
# prepare-and-build (unless `skip`); the reviewed test-only probe built in a
# separate clone with only `--bin spawn_guidance` added (the accepted recipe
# of crow-native-authority-diagnostic-build-01), never in the tree the image
# is built from; then drive.py on one served boot in the default profile.
# ABSD_COND_QEMU overrides the QEMU line (default TCG, which widens the queue
# window the queued-cancel cell needs). Evidence: $J/EV (summary, logs, raw);
# EV must not exist, so a retry never overwrites an earlier attempt's evidence.
set -u
J=$ABSD_JOB_ROOT; MODE=${1:?build or skip}; CELLS=${2:?cell list or all}; EV=${3:?evidence name}
[ "$CELLS" != all ] || CELLS=
case $EV in ev-[0-9][0-9]) ;; *) echo "evidence name must be ev-NN" >&2; exit 64 ;; esac
P=$J/platform; S=$J/$EV; Q=scripts/qualification/accounted-conditions
[ ! -e "$S" ] || { echo "$S exists: a retry takes its own evidence root" >&2; exit 65; }
mkdir "$S"; SUM=$S/summary
export ABSD_RUST_TOOLCHAIN=$(dirname "$(dirname "$(rustup which --toolchain 1.95.0 rustc)")")
export ABSD_KERNEL_COMMIT=$(git -C "$J/kernel" rev-parse HEAD) ABSD_UTILS_SOURCE=$J/absd-utils
export ABSD_PROFILE=core ABSD_INCREMENTAL=0 ABSD_HTTPS_DOCUMENT=0 ABSD_NATIVE_PCM_EXPERIMENT=0 ABSD_RELEASE_ID=dev
export ABSD_OPERATOR_CPUS=1 ABSD_GUEST_RAM=2G PYTHONDONTWRITEBYTECODE=1
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=8 MAKEFLAGS=-j8 CARGO_NET_OFFLINE=true
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_TARGET_DIR ABSD_FSD_ACCOUNTED \
      ABSD_FIXTURE_IMPORT_STOP
cd "$P" || exit 1
utils_pin=$(sed -n 's/^ABSD_UTILS_COMMIT=//p' scripts/inputs.sh)
[ "$(git -C "$J/absd-utils" rev-parse HEAD)" = "$utils_pin" ] || { echo "utils is not $utils_pin" | tee -a "$SUM"; exit 5; }
echo "IDENTITY platform=$(git rev-parse HEAD) dirty=$(git status --porcelain | wc -l) kernel=$ABSD_KERNEL_COMMIT utils=$utils_pin mode=$MODE" >> "$SUM"
if [ "$MODE" = build ]; then
  sh scripts/prepare-and-build.sh > "$S/build.log" 2>&1; rc=$?; echo "prepare-and-build rc=$rc" >> "$SUM"
  [ $rc = 0 ] || { tail -40 "$S/build.log"; cat "$SUM"; exit 1; }
fi

# The probe, in its own clone of the same commit.
B=$J/probe-src-$EV; [ ! -e "$B" ] || { echo "$B exists" | tee -a "$SUM"; exit 65; }
git clone -q --no-hardlinks "$P" "$B" && git -C "$B" checkout -q --detach "$(git -C "$P" rev-parse HEAD)" || exit 1
install -m 600 "$P/$Q/spawn_guidance.rs" "$B/src/bin/spawn_guidance.rs"
(
  set -e
  cd "$B"
  root=$B                     # inputs.sh is sourced "after root is set" (set -u): the probe clone is the tree
  . "$B/scripts/inputs.sh"
  "$B/scripts/stage-library.sh"
  "$B/scripts/stage-utils.sh"
  absd_rust_remap
  clang_include=$(clang -print-resource-dir)/include
  ABSD_REAL_RUSTC=$ABSD_RUST_TOOLCHAIN/bin/rustc ABSD_STAGED_SYSROOT=$B/.staged-sysroot \
  RUSTC=$B/scripts/rustc-staged.sh RUSTC_BOOTSTRAP=1 RUST_TARGET_PATH=$B/targets \
  CC_x86_64_unknown_absd=clang AR_x86_64_unknown_absd=llvm-ar-18 CRATE_CC_NO_DEFAULTS=1 \
  CFLAGS_x86_64_unknown_absd="--target=x86_64-unknown-none-elf -ffreestanding -nostdinc -isystem $clang_include -I$B/sqlite/include -mcmodel=large -fno-pic -O2 -ffunction-sections -fdata-sections" \
  LIBSQLITE3_FLAGS="-DSQLITE_OS_OTHER=1 -DSQLITE_OMIT_LOCALTIME -DSQLITE_OMIT_LOAD_EXTENSION" \
  timeout --foreground 1800s "$ABSD_RUST_TOOLCHAIN/bin/cargo" --config "$ABSD_RUST_REMAP" build \
      -Z build-std=core,alloc,std,panic_abort --release --locked --offline --bin spawn_guidance
  [ "$(git status --porcelain --untracked-files=all)" = '?? src/bin/spawn_guidance.rs' ]
) > "$S/probe-build.log" 2>&1; rc=$?
echo "probe-build rc=$rc" >> "$SUM"
[ $rc = 0 ] || { tail -40 "$S/probe-build.log"; cat "$SUM"; exit 1; }
mkdir -p "$J/probe-$EV"; cp "$B/target/x86_64-unknown-absd/release/spawn_guidance" "$J/probe-$EV/spawn_guidance"
readelf -h "$J/probe-$EV/spawn_guidance" > "$S/probe.ELF.header" 2>&1 || echo "readelf unavailable" >> "$SUM"
( cd "$J/probe-$EV" && sha256sum spawn_guidance ) | tee "$S/probe.sha256" >> "$SUM"
sha256sum "$P/$Q/spawn_guidance.rs" patches/rust-1.95.0-absd-std.patch sshd.elf absd-fsd.elf commands/absd-sh \
  commands/absd-sftp sshtest.elf >> "$SUM" 2>&1

# Host predicates first: a red here is apparatus, never a native verdict.
for t in test_verdicts test_drive; do
  python3 -B -I "$P/$Q/$t.py" > "$S/$t.log" 2>&1; rc=$?
  echo "$t rc=$rc $(tail -1 "$S/$t.log")" >> "$SUM"
  [ $rc = 0 ] || { cat "$SUM"; exit 1; }
done

unset ABSD_KERNEL_SOURCE
K=$J/kernel-run-$EV; W=$J/work-$EV; [ ! -e "$K" ] && [ ! -e "$W" ] || { echo "$K or $W exists" | tee -a "$SUM"; exit 65; }
git clone -q --no-hardlinks "$J/kernel" "$K" && git -C "$K" checkout -q --detach "$ABSD_KERNEL_COMMIT" && rm -rf "$K/.git/hooks"
echo "== $(date -u +%FT%TZ) drive" >> "$SUM"
timeout --foreground --kill-after=30s 5400s python3 -B -I "$P/$Q/drive.py" --work "$W" --probe "$J/probe-$EV/spawn_guidance" \
  ${CELLS:+--cells "$CELLS"} --kernel "$K" --platform "$P" --shell "$P/commands/absd-sh" \
  --qemu "${ABSD_COND_QEMU:-qemu-system-x86_64 -cpu max,vendor=GenuineIntel,+rdrand}" --boot-seconds 6000 \
  > "$S/drive.log" 2>&1
rc=$?
echo "drive rc=$rc $(grep -E '^ACCOUNTED CONDITIONS' "$S/drive.log" | tail -1)" >> "$SUM"
mkdir -p "$S/raw"; cp -a "$W/raw/." "$S/raw/" 2>/dev/null
echo "== $(date -u +%FT%TZ) done" >> "$SUM"
cat "$SUM"
exit $rc
