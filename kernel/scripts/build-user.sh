#!/bin/sh
# Builds the freestanding userspace programs and copies each ELF into the
# output directory as <name>.elf. Used by build.rs and `make user`.
set -eu

output=${1:?output directory required}
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$output"
target_dir="$output/cargo"

# This may run inside the kernel's build script: drop the outer build's
# rustc flags, wrappers, and jobserver so the nested build is independent.
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS CARGO_TARGET_DIR CARGO_BUILD_TARGET \
    RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CLIPPY_ARGS CARGO_MAKEFLAGS \
    MAKEFLAGS MFLAGS TARGET

# #188 slice 4: the ordinary catalog keeps the four demonstrations (hello_b,
# exit7, sleeper, trap) and the production consumers. Every other suite
# program is built only for the test-init catalog below.
programs="init durable_probe broker_probe broker_child image_probe image_rollback regions_probe elf_matrix disclosure_probe hello_b exit7 trap sleeper shell external_workload block_probe nic_probe machine_probe smp_user"
user_flags=$(python3 -I "$root/scripts/rust-build-flags.py" user "$root")
# The kernel's native-pcm-experiment build selects init's private PCM modes
# (build.rs); every other build leaves them out of init entirely.
case ${ABSD_USER_NATIVE_PCM:-0} in
    0) set -- ;;
    1) set -- --features native-pcm-experiment ;;
    *) echo "ABSD_USER_NATIVE_PCM must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_FOREGROUND_GRAPHICS:-0} in
    0) ;;
    1) set -- "$@" --features foreground-graphics ;;
    *) echo "ABSD_FOREGROUND_GRAPHICS must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_NO_SSH:-0} in
    0) ;;
    1) set -- "$@" --features no-ssh ;;
    *) echo "ABSD_USER_NO_SSH must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_MWM:-0} in
    0) ;;
    # The mwm-experiment kernel embeds the fault program in its catalog
    # (src/user_program.rs); production builds leave that slot reserved.
    1) programs="$programs mwm fault"; set -- "$@" --features mwm-experiment ;;
    *) echo "ABSD_USER_MWM must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_MEMORY_OBJECT:-0} in
    0) ;;
    1) programs="$programs mem_object_test"; set -- "$@" --features memory-object-experiment ;;
    *) echo "ABSD_USER_MEMORY_OBJECT must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_EXECUTABLE_MEMORY:-0} in
    0) ;;
    1) set -- "$@" --features executable-memory-experiment ;;
    *) echo "ABSD_USER_EXECUTABLE_MEMORY must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_RUNTIME_MEMORY_SMP:-0} in
    0) ;;
    1) programs="$programs mem_object_test"; set -- "$@" --features runtime-memory-smp ;;
    *) echo "ABSD_USER_RUNTIME_MEMORY_SMP must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_SUCCESSOR:-0} in
    0) ;;
    1) programs="$programs mwm_successor_producer"; set -- "$@" --features mwm-successor ;;
    *) echo "ABSD_USER_SUCCESSOR must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_SESSION:-0} in
    0) ;;
    1)
        if [ "${ABSD_USER_SUCCESSOR:-0}" != 1 ]; then
            echo "ABSD_USER_SESSION requires ABSD_USER_SUCCESSOR=1" >&2
            exit 2
        fi
        programs="$programs mwm_session_client fault"
        set -- "$@" --features mwm-session
        ;;
    *) echo "ABSD_USER_SESSION must be 0 or 1" >&2; exit 2 ;;
esac
# Profile is selected by the kernel feature, never inferred from cached files.
case ${ABSD_USER_LINUX_L1:-0} in
    0) ;;
    1) programs="$programs linux_l1"; set -- "$@" --features linux-l1 ;;
    *) echo "ABSD_USER_LINUX_L1 must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_LINUX_L2:-0} in
    0) ;;
    1) programs="$programs linux_l2_declared linux_l2_transfer linux_l2_musl linux_l2_bulk"; set -- "$@" --features linux-l2
       if [ -n "${ABSD_LINUX_L2_BUSYBOX:-}" ]; then
           python3 -I scripts/check-linux-l2-input.py "$ABSD_LINUX_L2_BUSYBOX"
           programs="$programs linux_l2"
           set -- "$@" --features linux-l2-busybox
       fi ;;
    *) echo "ABSD_USER_LINUX_L2 must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_LOW_REGION:-0} in
    0) ;;
    1) programs="$programs low_region foreign_v3 foreign_bound freebsd_sha256"; set -- "$@" --features low-region ;;
    *) echo "ABSD_USER_LOW_REGION must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_EXEC_MEMORY:-0} in
    0) ;;
    1) programs="$programs exec_memory" ;;
    *) echo "ABSD_USER_EXEC_MEMORY must be 0 or 1" >&2; exit 2 ;;
esac
case ${ABSD_USER_TEST_INIT:-0} in
    0) ;;
    1) programs="$programs test_init fpu_mxcsr rt_probe hostile_probe fuzz hello_a fault fpu privileged heap unmapped overflow cell shared readonly watcher piper multi_handle stack_grow stack_jump orphaner supervised_worker recovery_worker service_client client_service_worker alloc_probe isolation input_stream"; set -- "$@" --features test-init ;;
    *) echo "ABSD_USER_TEST_INIT must be 0 or 1" >&2; exit 2 ;;
esac
# The portability profile (build.rs, ABSD_PORTABILITY_ELF) spawns the fault
# program from the catalog; its hello-a slot holds the supplied image.
case ${ABSD_USER_PORTABILITY:-0} in
    0) ;;
    1) programs="$programs fault" ;;
    *) echo "ABSD_USER_PORTABILITY must be 0 or 1" >&2; exit 2 ;;
esac
# The shell's USB console qualification mode exists only in the kernel's
# fault-qualification build (#188 slice 4).
case ${ABSD_USER_FAULT_QUAL:-0} in
    0) ;;
    1) set -- "$@" --features fault-qualification ;;
    *) echo "ABSD_USER_FAULT_QUAL must be 0 or 1" >&2; exit 2 ;;
esac
# Embedded programs must share the kernel's address-space layout and resource
# profile: inside the kernel's build script Cargo exports the kernel's features.
if [ -n "${CARGO_FEATURE_BUILDER_PROFILE:-}" ]; then
    set -- "$@" --features absd-abi/builder-profile
fi
if [ -n "${CARGO_FEATURE_BUILDER_LARGE_ENVELOPE:-}" ]; then
    set -- "$@" --features absd-abi/builder-large-envelope
fi

# Cargo does not track the linker script, so force the final links to rerun.
for name in $programs; do
    rm -f "$target_dir/x86_64-unknown-linux-gnu/release/$name" \
        "$target_dir/x86_64-unknown-linux-gnu/release/deps/$name-"*
done

# Static, non-PIE, no libc or start files; the kernel loader accepts only
# ET_EXEC images placed by user/linker.ld inside the fixed user window.
CARGO_ENCODED_RUSTFLAGS="$user_flags" \
    "${CARGO:-cargo}" build --quiet --release \
    --manifest-path "$root/user/Cargo.toml" \
    --target-dir "$target_dir" \
    --target x86_64-unknown-linux-gnu "$@"

for name in $programs; do
    cp "$target_dir/x86_64-unknown-linux-gnu/release/$name" "$output/$name.elf"
    if [ "$name" = linux_l2 ]; then
        python3 -I "$root/scripts/carry-restricted-input.py" carry "$target_dir/x86_64-unknown-linux-gnu/release/linux_l2"
        python3 -I "$root/scripts/carry-restricted-input.py" carry "$output/linux_l2.elf"
    fi
done

if [ "${ABSD_USER_TEST_INIT:-0}" = 1 ]; then
    python3 -I "$root/scripts/check-init-profile.py" test "$output/test_init.elf" "$output/fpu_mxcsr.elf" "$output/rt_probe.elf" "$output/hostile_probe.elf" "$output/fuzz.elf"
else
    python3 -I "$root/scripts/check-init-profile.py" production "$output/init.elf"
fi
