#!/bin/sh
set -eu

# Entry refusal precedes even root resolution, inputs and cleanup traps.
case $0 in */*) entry_scripts=${0%/*} ;; *) entry_scripts=. ;; esac
"$entry_scripts/check-gate-entry.sh"
unset entry_scripts
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
campaign_root=$(dirname "$root")
. "$root/scripts/inputs.sh"
"$root/scripts/stage-utils.sh"

python3 -B -I "$root/scripts/test-cp-replacement.py"
python3 -B -I "$root/scripts/test-utility-flags.py"
python3 -B -I "$root/scripts/test-staged-spawn.py" --work "$root/target/staged-spawn-host"
python3 -B -I "$root/scripts/test-process-wait.py"
python3 -B -I "$root/scripts/test_native_xhci_witness.py"
python3 -B -I "$root/scripts/test-session-tree-probe.py"
python3 -B -I "$root/scripts/test-native-tls-check-inventory.py"
python3 -B -I "$root/scripts/test-native-tls-check-inventory.py" --mutants
python3 -B -I "$root/scripts/test-staged-std-pin.py"
python3 -B -I "$root/scripts/test-staged-std-pin.py" --mutants
python3 -B -I "$root/scripts/test-mutant-verdict.py"
python3 -B -I "$root/scripts/test-mutant-verdict.py" --mutants
python3 -B -I "$root/scripts/test-guest-wait-lines.py"
python3 -B -I "$root/scripts/test-guest-wait-lines.py" --mutants
python3 -I "$root/scripts/test_oracle_optimization.py"
python3 -I "$root/scripts/test_isolated_entrypoints.py"
python3 -I "$root/scripts/test_runner_status.py"
python3 -B -I "$root/scripts/tests/test_script_reachability.py"
python3 -B -I "$root/scripts/tests/test_composition_source_closure.py"

# DOS emulation host checks use the pinned source archives.
# Full requires them. Core reports missing archives as skipped coverage (NOT_RUN).
python3 -B -I "$root/scripts/tests/test_dos_gate_inputs.py"
python3 -B -I "$root/scripts/test_dos0_fixture.py"
python3 -B -I "$root/scripts/test_dosbox_sdl.py"
python3 -B -I "$root/scripts/test_dosbox_host.py"
python3 -B -I "$root/scripts/test_fdos_media.py"
python3 -B -I "$root/scripts/test_dos1_memory.py"
python3 -B -I "$root/scripts/test_dos1_host.py"

# Shell slice host composition and terminal controls (no guest).
python3 -I "$root/scripts/test_shell_packaging.py"
python3 -B -I "$root/scripts/test-foreground-runtime.py" --work "$root/target/foreground-runtime-host"
python3 -B -I "$root/scripts/test-foreground-supervisor.py" --work "$root/target/foreground-supervisor-host"
python3 -I "$root/scripts/test-dmesg.py"
python3 -I "$root/scripts/test-dmesg.py" --mutants
python3 -B -I "$root/scripts/test_hinv.py"
python3 -I "$root/scripts/test-civil-clock.py"
python3 -B -I "$root/scripts/test_sqlite_clock.py"
# #63 slice 1: the maintenance target's QEMU runner (words, shapes, judging).
python3 -B -I "$root/scripts/test_maintenance_native.py"
python3 -B -I "$root/scripts/test_ordinary_input.py"
python3 -B -I "$root/scripts/test_exec_memory_consumer.py"
python3 -B -I "$root/scripts/test_exec_memory_matrix.py"
python3 -B -I "$root/scripts/test-authpath.py" --host
python3 -B -I "$root/scripts/test-authpath.py" --mutants
python3 -B -I "$root/scripts/test-authpath-packaging.py"
python3 -B -I "$root/scripts/test-owe.py"
python3 -B -I "$root/scripts/test-owe-packaging.py"
if [ "$ABSD_PROFILE" = full ]; then
    ABSD_AG_SOURCE=$(absd_source AG) python3 -B -I "$root/scripts/test_ag_clock.py"
    python3 -B -I "$root/scripts/test_nq_clock.py" --source "$(absd_source NQ)" \
        --work "$root/target/nq-clock-host" --target-dir "$root/target/nq-clock-host-target"
fi
# AG native matrix guest-instant oracle: host half, no QEMU and no AG source.
python3 -B -I "$root/scripts/test_ag_native_oracle.py"
python3 -I "$root/scripts/test-system-time.py" --work "$root/target/system-time-host"
python3 -I "$root/scripts/test-plain-input-read.py" --work "$root/target/plain-input-read-host"
python3 -I "$root/scripts/test-time-owner.py" --work "$root/target/time-owner-host" \
    --target-dir "$root/target/time-owner-host-target"
python3 -I "$root/scripts/tests/test_terminal_size.py"
python3 -I "$root/scripts/tests/test_prompt_mode_ack.py"
python3 -I "$root/scripts/tests/test_shell_control_poll.py"
python3 -B -I "$root/scripts/test-shell-foreground.py" --work "$root/target/shell-foreground-host"
python3 -B -I "$root/scripts/tests/test_shell_stdin_feed.py"
python3 -I "$root/scripts/tests/test_ssh_prompt_steps.py"
python3 -B -I "$root/scripts/tests/test_ssh_entropy_join.py"
python3 -B -I "$root/scripts/tests/test_ssh_entropy_oracle.py" --mutants
python3 -B -I "$root/scripts/tests/test_survival_active_session.py"
python3 -B -I "$root/scripts/tests/test_ssh_image_headroom.py"
python3 -B -I "$root/scripts/tests/test_ssh_interrupt_handshake.py"
python3 -B -I "$root/scripts/tests/test_ssh_linux_blocked.py"
python3 -B -I "$root/scripts/tests/test_ssh_linux_calibration.py"
python3 -B -I "$root/scripts/tests/test_matrix_check_groups.py"
python3 -B -I "$root/scripts/tests/test_ssh_linux_census_v1.py" "$root/scripts/ssh-matrix.py"
python3 -B -I "$root/scripts/tests/test_operator_journal_capture.py"
python3 -B -I "$root/scripts/tests/test_matrix_failure_journal.py"
python3 -I "$root/scripts/tests/test_ssh_process_authority.py"
python3 -I "$root/scripts/tests/test_ssh_storage_oracle.py"
python3 -I "$root/scripts/tests/test_fsd_capacity_oracles.py"
python3 -B -I "$root/scripts/test_fsd_capacity.py"
python3 -B -I "$root/scripts/tests/test_fsd_boot_identity.py"
python3 -B -I "$root/scripts/tests/test_ssh_current_boot.py"
python3 -B -I "$root/scripts/test_capacity_line.py"
python3 -B -I "$root/scripts/test_served_capacity.py"
python3 -I "$root/scripts/agent-job.py" --self-test
python3 -B -I "$root/scripts/test_console_join.py"
python3 -B -I "$root/scripts/tests/test_ssh_producer_witness.py"
python3 -B -I "$root/scripts/test_fsd_capacity_producer.py"
python3 -I "$root/scripts/tests/test_fsd_probe_startup_role.py"
python3 -I "$root/scripts/tests/test_ssh_journal_objects.py"
python3 -I "$root/scripts/tests/test_served_prompt_contexts.py"
python3 -I "$root/scripts/tests/test_served_release_preflight.py"
python3 -I "$root/scripts/test_operator_provenance_units.py"
python3 -B -I "$root/scripts/tests/test_cargo_test_inventory.py"
canonical_kernel=$(absd_source KERNEL)

python3 -B -I "$root/scripts/test-linux-personality.py"

# Use the exported source path so standalone gate execution sees the same kernel.
python3 -B -I "$root/scripts/test-entropy-routes.py" --work "$root/target/q15-host" --kernel "$ABSD_KERNEL_SOURCE"
# Stage 1: the mixed-family control uses the full profile's archives.
if [ "$ABSD_PROFILE" = full ]; then
    python3 -B -I "$root/scripts/test-getrandom-routes.py" --primary-only --work "$root/target/getrandom-host"
    python3 -B -I "$root/scripts/test-getrandom-routes.py" --mutant --work "$root/target/getrandom-mutant"
fi

# Repaired inherited host controls (#245).
# Recovery replacement uses small real images and requires a local filesystem.
TMPDIR=/tmp python3 -B -I "$root/scripts/test_recovery_point_mutants.py"
python3 -B -I "$root/scripts/test-agent-warm.py"
python3 -B -I "$root/scripts/test-userland-tar-fixture.py"
python3 -B -I "$root/scripts/test-warm-baseline.py"
python3 -B -I "$root/scripts/test_native_c.py"
python3 -B -I "$root/scripts/test_build_llvm_kit_link.py"
python3 -B -I "$root/scripts/test_native_c_rulings.py"
python3 -B -I "$root/scripts/test_native_c_members.py"
python3 -B -I "$root/scripts/test_native_c_labels.py"
python3 -B -I "$root/scripts/test_native_c_clearance.py"
python3 -B -I "$root/scripts/test_native_c_release.py"
python3 -B -I "$root/scripts/test_native_c_source_notices_control.py"
python3 -B -I "$root/scripts/test_native_c_rand48_fixture.py"
python3 -B -I "$root/scripts/test_native_awk_workflow.py"
python3 -B -I "$root/scripts/test_ssh_stage_isolation.py"
python3 -B -I "$root/scripts/tests/test_operator_projection.py"
python3 -B -I "$root/scripts/tests/test_operator_tail_log.py"
python3 -B -I "$root/scripts/tests/test_plain_composition_deps.py"
python3 -B -I "$root/scripts/tests/test_recovery_projection.py"
python3 -B -I "$root/scripts/tests/test_sshd_projection.py"
python3 -B -I "$root/scripts/tests/test_sshd_projection_completion.py"
python3 -B -I "$root/scripts/qualification/accounted-conditions/test_verdicts.py"
python3 -B -I "$root/scripts/qualification/accounted-conditions/test_drive.py"


# Inherited host-test debt closure (#245, steward1730/1930).
python3 -B -I "$root/scripts/qualification/composition/test-wrappers.py"
python3 -B -I "$root/scripts/qualification/native-c-workflow/test_acquisition_compound.py"
python3 -B -I "$root/scripts/qualification/native-c-workflow/test_acquisition_deadline.py"
python3 -B -I "$root/scripts/qualification/native-c-workflow/test_acquisition_settlement.py"
python3 -B -I "$root/scripts/qualification/native-c-workflow/test_timeout_headroom.py"
python3 -B -I "$root/scripts/qualification/native-c-workflow/test_launch_settings.py"
python3 -B -I "$root/scripts/qualification/native-c-workflow/test_freeze_check.py"
python3 -B -I "$root/scripts/test-census-rest-floor.py"
python3 -B -I "$root/scripts/test-operator-build-receipt.py"
sh "$root/scripts/test-perf-accel.sh"
python3 -B -I "$root/scripts/test_full_profile_flags.py"
python3 -B -I "$root/scripts/test_link_matrix.py"
python3 -B -I "$root/scripts/test_link_matrix_kernel_features.py"
python3 -B -I "$root/scripts/test_media_producer.py"
python3 -B -I "$root/scripts/test_picolibc_jobs.py"
python3 -B -I "$root/scripts/test_picolibc_ninja.py"
python3 -B -I "$root/scripts/test_picolibc_tmpdir.py"
python3 -B -I "$root/scripts/test_recovery_binary_change.py"
python3 -B -I "$root/scripts/test_release_record.py"
python3 -B -I "$root/scripts/test_ssh_absd_signals.py"
python3 -B -I "$root/scripts/test_wait_readable_compat.py" --kernel "$ABSD_KERNEL_SOURCE" --serial "$root/scripts/fixtures/wait-readable-old-fsd.log" --qemu-status 7
python3 -B -I "$root/scripts/test_wait_readable_compat_checker.py"
python3 -B -I "$root/scripts/tests/test_backpressure_producer.py"
python3 -B -I "$root/scripts/tests/test_backpressure_records.py"
python3 -B -I "$root/scripts/tests/test_net_retirement.py"
python3 -B -I "$root/scripts/tests/test_net_socket_paths.py"
python3 -B -I "$root/scripts/tests/test_projection_final_read.py"
python3 -B -I "$root/scripts/tests/test_shutdown_reboot_path.py"
python3 -B -I "$root/scripts/tests/test_shutdown_receipt.py"
python3 -B -I "$root/scripts/tests/test_ssh_backpressure.py"
python3 -B -I "$root/scripts/tests/test_ssh_overlap.py"

ABSD_PS_KERNEL="$canonical_kernel" python3 -I "$root/scripts/test-observations.py"
python3 -B -I "$root/scripts/test-logs-jsonl.py"
python3 -B -I "$root/scripts/test-local-ready-stream.py" --kernel "$canonical_kernel" \
    --work "$root/target/local-ready-stream-host"
# An explicit full revision selects a successor pair. The default retains
# the previous accepted pair; changing the source repository does not select
# its moving HEAD. The exact-revision check below precedes building.
kernel_commit=${ABSD_KERNEL_COMMIT:-f4fb468fdcec1af81104b698988dfb60ea9ac951}
run=
old_run=
# Shared kit source checks also run at the direct install boundary.
check_c_kit_source() {
    python3 -I "$root/scripts/c_kit_source.py" kit "$root" \
        "${ABSD_CKIT_BUILD:-$campaign_root/ckit-build}/kit"
}
# The stopped copy of the operator image the matrix builds (absd-coord #67);
# cleanup() removes it on every exit, including failure and interruption.
operator_reference=
# A kernel before frame_stats (syscall 35): the observation matrix's
# "kernel refuses, answer unknown" case.
old_kernel_commit=bc97503a9aaad7dfe4f9187abe3157c6c88b6bfd
worst_new_bytes=2147483648
reserve_bytes=10737418240

cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    "$root/scripts/clean-owned.sh" || status=1
    for clone in "$run" "$old_run"; do
        if [ -n "$clone" ] && [ -e "$clone" ]; then
            case "$clone" in
                "$campaign_root"/absd-kernel-std-run.*) rm -rf "$clone" ;;
                *) printf '%s\n' "refusing unexpected cleanup path: $clone" >&2; status=1 ;;
            esac
        fi
    done
    if [ -n "$operator_reference" ] && [ -e "$operator_reference" ]; then
        case "$operator_reference" in
            "${TMPDIR:-/tmp}"/absd-operator-reference.*) rm -rf "$operator_reference" ;;
            *) printf '%s\n' "refusing unexpected cleanup path: $operator_reference" >&2; status=1 ;;
        esac
    fi
    allocated=$(du -s -B1 "$root" | awk '{print $1}')
    printf 'ABSD RUST CLEANUP allocated=%s qemu=' "$allocated"
    # Only this run's guests: other VMs on the host are not ours to judge.
    processes=$(ps -eo args=) || { printf '%s\n' "$processes" >&2; exit 1; }
    if printf '%s\n' "$processes" | awk -v run="$campaign_root" '$1 ~ /qemu-system/ && index($0, run) {found=1} END {exit !found}'; then
        printf '%s\n' present
        status=1
    else
        printf '%s\n' none
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

current_bytes=$(du -s -B1 "$root" | awk '{print $1}')
available_bytes=$(df -B1 --output=avail "$root" | awk 'NR == 2 {print $1}')
required_bytes=$((worst_new_bytes + reserve_bytes))
printf '%s\n' \
    "ABSD RUST STORAGE current=$current_bytes failed_retained=0 worst_new=$worst_new_bytes available=$available_bytes reserve=$reserve_bytes"
test "$available_bytes" -ge "$required_bytes"

python3 -I "$root/scripts/test-session-environment.py" --work "$root/target/session-environment-host"
python3 -I "$root/scripts/test-std-paths.py" --work "$root/target/std-paths-host"
python3 -B -I "$root/scripts/test-std-child-cleanup.py" --mutants --work "$root/target/std-child-cleanup-host"
python3 -B -I "$root/scripts/test-pipeline-cleanup.py" --mutants --work "$root/target/pipeline-cleanup-host"
"$root/scripts/check-runtime-spawn.sh"
python3 -I "$root/scripts/test-c-construction.py"
python3 -I "$root/scripts/test-process-construction.py" --work "$root/target/process-construction-host" --mutants
python3 -B -I "$root/scripts/test-pending-spawn-preflight.py" --mutants
python3 -B -I "$root/scripts/test-startup-layout.py" --work "$root/target/startup-layout-host" --mutants
python3 -B -I "$root/scripts/test-process-trace.py" --work "$root/target/process-trace-host" --mutants
python3 -B -I "$root/scripts/test-spawn-unit.py" --work "$root/target/spawn-unit-host"
python3 -B -I "$root/scripts/test-child-endpoints.py" --work "$root/target/child-endpoints-host" --mutants
python3 -B -I "$root/scripts/test-sshd-endings.py" --work "$root/target/sshd-endings-host" --mutants
python3 -B -I "$root/scripts/test-document-endings.py" --work "$root/target/document-endings-host" --mutants
python3 -B -I "$root/scripts/test-fsd-serving-turn.py" --work "$root/target/fsd-serving-turn-host" --target-dir "$root/target/fsd-serving-turn-target" --mutants
python3 -I "$root/scripts/test-std-random.py" --work "$root/target/std-random-host" --archive "${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f/getrandom-0.4.3.crate"
if [ "$ABSD_PROFILE" = full ]; then
    python3 -B -I "$root/scripts/test-sqlite-entropy.py" --registry "${CARGO_HOME:-$HOME/.cargo}/registry/src/index.crates.io-1949cf8c6b5b557f" --work "$root/target/sqlite-entropy-host"
fi

# Actual diagnostic startup and network command paths, with host kernel shims.
python3 -I "$root/scripts/test-logs-startup.py" \
    --work "$root/target/logs-startup-host" --target-dir "$root/target/logs-startup-host-target" --mutants
python3 -I "$root/scripts/test-network-inspection.py" --work "$root/target/network-inspection-host"
python3 -I "$root/scripts/test-network-address.py" --work "$root/target/network-address-host"
python3 -I "$root/scripts/test-network-cli.py" \
    --work "$root/target/network-cli-host" --target-dir "$root/target/network-cli-host-target"
python3 -I "$root/scripts/native-dhcp-lifecycle-tests.py"

# Third-party material, licences and the dependency inventory against the
# recorded baseline (docs/PROVENANCE.md). Fast; builds nothing.
python3 -I "$root/scripts/provenance.py" check
python3 -I "$root/scripts/check-public-docs.py" --check-all
python3 -B -I "$root/scripts/test_cargo_locks.py"
# Extended source contexts (including opt-in fixtures) need the full inputs.
# A core run cannot establish this all-context claim.
if [ "$ABSD_PROFILE" = full ]; then
    python3 -B -I "$root/scripts/check-cargo-locks.py"
else
    printf '%s\n' 'ABSD CARGO LOCKS NOT_RUN profile=core requires=full-inputs'
fi
python3 -I "$root/scripts/test_provenance.py"
python3 -I "$root/scripts/test_optional_packages.py"
python3 -I "$root/scripts/test_base_link.py"
python3 -I "$root/scripts/test_picolibc_provenance.py"
python3 -B -I "$root/scripts/check-picolibc-receipt-maps.py" --self-test
python3 -I "$root/scripts/test_document_notices.py"
python3 -I "$root/scripts/test_fetch_notices.py"
python3 -B -I "$root/scripts/test_gate_entry.py"
python3 -B -I "$root/scripts/test_gate_arity.py"
python3 -B -I "$root/scripts/test_toolbox_t3.py"
python3 -B -I "$root/scripts/test_toolbox_dev.py"
python3 -B -I "$root/scripts/test_rmdir_poststate.py"
python3 -B -I "$root/scripts/test_rm_host.py"
python3 -B -I "$root/scripts/test_media_profile_gate.py"
python3 -B -I "$root/scripts/test_post_kit.py"
python3 -B -I "$root/scripts/test_harness_cohort.py"
python3 -I "$root/scripts/test_served_kernel.py"
python3 -I "$root/scripts/test_check_sshd_fault.py"
python3 -I "$root/scripts/test_release_kernel_features.py"
python3 -I "$root/scripts/test_served_ram.py"
# Command inventories (host only): the served recipe carries the declared smoke set,
# and reproduction hashes cover every installed command, aliases included.
python3 -B -I "$root/scripts/test_served_command_set.py"
python3 -B -I "$root/scripts/test_command_inventory.py"
python3 -B -I "$root/scripts/test_work_dir_guard.py"
# Frozen source identity controls use a temporary Git repo, no history/guest/build.
python3 -B -I "$root/scripts/test_storage_fence_frozen.py"
# Storage fence, survival and recovery host contracts: temp fixtures and mocks
# only, no QEMU, device, network or guest; not native or boot evidence.
python3 -B -I "$root/scripts/test_storage_fence_host.py"
python3 -B -I "$root/scripts/test_storage_fence_state.py"
python3 -B -I "$root/scripts/test_storage_fence_upgrade.py"
python3 -B -I "$root/scripts/test_storage_fence_construction.py"
python3 -B -I "$root/scripts/test_survival_fence.py"
python3 -B -I "$root/scripts/test_no_server_race.py"
python3 -B -I "$root/scripts/test_survival_recovery.py"
python3 -B -I "$root/scripts/test_absd_fs.py"
python3 -B -I "$root/scripts/test_core_fsd_recovery.py"
python3 -B -I "$root/scripts/test_recovery_matrix_flow.py"
python3 -B -I "$root/scripts/test_recovery_matrix_oracle.py"
python3 -B -I "$root/scripts/test_recovery_point.py"
python3 -B -I "$root/scripts/test-ports-collection.py"
python3 -I "$root/scripts/test_c_kit_source.py"
python3 -I "$root/scripts/test_c_kit_release_identity.py"
# Census and selftest lifecycle controls use fresh host fixtures, no C-port build.
python3 -B -I "$root/scripts/c-kit-matrix-selftest.py"
"$root/scripts/test-userland-matrix-selftest.sh"
python3 -B -I "$root/scripts/test_c_kit_selftest.py"
python3 -B -I "$root/scripts/test-cports-quiescence.py"
python3 -B -I "$root/scripts/test-userland-quiescence.py"
python3 -B -I "$root/scripts/test-c-kit-confirmation.py"
python3 -B -I "$root/scripts/test-cports-warm.py"
python3 -B -I "$root/scripts/test_c_kit_selftest_retirement.py"
# Installed SDK packaging/integrity contracts (host only; no guest or build).
python3 -B -I "$root/scripts/test_sdk.py"
# ABSD-target C compilations read no host system header (Picolibc, absd-cc,
# the kit, the cc-crate flags); build-picolibc.sh checks its real build too.
python3 -B -I "$root/scripts/test_target_host_headers.py"
# The release recipe: recorded kernel features, their replay, and the
# manifest schema (host only; fixture Makefiles, no kernel compile).
python3 -I "$root/scripts/test_kernel_artifacts.py"
python3 -I "$root/scripts/test_selection_kernel_artifacts.py"
python3 -I "$root/scripts/test_release_manifest.py"
python3 -I "$root/scripts/test_restricted_input.py"
python3 -I "$root/scripts/test_public_source_identity.py"
python3 -I "$root/scripts/test_app_replacement_qualification.py"
python3 -I "$root/scripts/test_app_a_vm_runner.py"
# Staging receipt dispositions and exact-byte refusal controls (no guest/build).
python3 -B -I "$root/scripts/test_release_tool.py"
python3 -B -I "$root/scripts/tests/test_config_generation.py"
python3 -B -I "$root/scripts/tests/test_config_replacement.py"
python3 -B -I "$root/scripts/test_p2_boot_binding.py"
python3 -B -I "$root/scripts/test_boot_artifacts.py"
python3 -B -I "$root/scripts/test_operator_boot_binding.py"
python3 -B -I "$root/scripts/check-operator-boot-line.py" --self-test
# Validated-artifact rule: no boot ISO digest from a fresh path hash in the
# shipped-media producers; every remaining file hash is allowlisted by site.
python3 -B -I "$root/scripts/check-validated-digests.py" --self-test
python3 -B -I "$root/scripts/check-validated-digests.py"
python3 -B -I "$root/scripts/test_logger_boot_binding.py"
python3 -B -I "$root/scripts/test_ssh_priority_cleanup.py"
python3 -B -I "$root/scripts/test_operator_cpus.py"
python3 -B -I "$root/scripts/test_operator_build_diagnostics.py"
python3 -B -I "$root/scripts/test_operator_idle_policy.py"
python3 -B -I "$root/scripts/test_operator_rotated_tail.py"
python3 -B -I "$root/scripts/test_operator_geometry.py"
python3 -B -I "$root/scripts/test_operator_geometry_release.py"
python3 -B -I "$root/scripts/test_operator_geometry_resume.py"
python3 -B -I "$root/scripts/test_manual.py"
python3 -B -I "$root/scripts/tests/test_process_capacity.py"
python3 -B -I "$root/scripts/tests/test_c_kit_sysinfo.py"
python3 -B -I "$root/scripts/test_sysinfo_text.py"
python3 -B -I "$root/scripts/tests/test_cports_warmup_sysinfo.py"
python3 -B -I "$root/scripts/tests/test_cmds_sysinfo.py"
python3 -B -I "$root/scripts/tests/test_capacity_producer.py"
python3 -B -I "$root/scripts/tests/test_appnet_capacity.py"
python3 -B -I "$root/scripts/tests/test_appnet_peer_close.py"
python3 -B -I "$root/scripts/tests/test_appnet_big_diagnostic.py"
python3 -B -I "$root/scripts/tests/test_appnet_expiry_fixture.py"
python3 -B -I "$root/scripts/tests/test_appnet_expiry_oracle.py"
python3 -B -I "$root/scripts/test_sysinfo_producer.py"
python3 -B -I "$root/scripts/tests/test_sshtest_tmpdir.py" --work "$root/target/sshtest-tmpdir-host"
python3 -B -I "$root/scripts/test_local_console_enroll.py"
python3 -B -I "$root/scripts/test_local_console_acceptance.py"
# #179 served-image paste-discard cell against its host ssh stub, with mutants.
python3 -B -I "$root/scripts/test-paste-discard-native.py"
python3 -B -I "$root/scripts/tests/test_boot_operator_console.py"
python3 -B -I "$root/scripts/tests/test_image_flavor.py"
python3 -B -I "$root/scripts/check-ssh-worker.py" --self-test
python3 -B -I "$root/scripts/tests/test_boot_operator_supervisor.py"
python3 -B -I "$root/scripts/test_operator_packaging.py"
python3 -B -I "$root/scripts/test-private-https-fetch-operator.py"
python3 -B -I "$root/scripts/test-qualify-operator-binding.py"
python3 -B -I "$root/scripts/qualification/composition/test-handoffs.py"
python3 -B -I "$root/scripts/test_fsd_regeneration.py"
python3 -B -I "$root/scripts/test_fixture_import_plan.py"
python3 -B -I "$root/scripts/test_import_batches.py"
# Symbol-demand reports are written in the C locale (byte order).
python3 -I "$root/scripts/test_demand_locale.py"
python3 -I "$root/scripts/test_e1000_rx.py"
python3 -I "$root/scripts/test_ssh_owner_samples.py"
python3 -I "$root/scripts/test-health-observation.py" --host
python3 -B -I "$root/scripts/test-alibi.py" --host
python3 -B -I "$root/scripts/test-pager.py"
python3 -B -I "$root/scripts/test-file-commands.py"
python3 -B -I "$root/scripts/test-sha256sum.py"
python3 -B -I "$root/scripts/test-du.py"
python3 -B -I "$root/scripts/test-realpath.py"
python3 -B -I "$root/scripts/test-spawn-cwd.py" --work "$root/.host-target/spawn-cwd"
python3 -B -I "$root/scripts/test_media_copy.py"
# The disk installer on sparse temporary images: layout, both GPT copies,
# refusals with the target unchanged, exact-disk confirmation (docs/INSTALL-DISK.md).
python3 -B -I "$root/scripts/test_install_disk.py"
python3 -B -I "$root/scripts/test_native_installer.py"
python3 -B -I "$root/scripts/test_negcap.py"
# A kernel checkout must hold the exact revision. A kernel snapshot (a plain
# directory, as in a source release) has no revision to test: it must be the
# tree the release's manifest names, unless ABSD_ALLOW_MODIFIED=1 says a
# modified tree is being tested, and the last line says which it was.
kernel_identity=commit
observe_old_kernel=run
ag_native=run

# The two profiles (scripts/inputs.sh). `full` is this gate as it has always
# been. `core` is the part that needs nothing but ABSD: every step that
# builds or runs another project's code is named NOT_RUN, the builds
# compared are the core programs only, and the last line is a different
# one, so a core run can never be read as the full gate.
case ${absd_profile_reason:-} in
'') absd_profile_reason=unknown ;;
esac
printf '%s\n' "ABSD PROFILE $ABSD_PROFILE reason=$absd_profile_reason"
not_run=
extended() {
    if [ "$ABSD_PROFILE" = full ]; then
        "$@"
    else
        for absd_step in "$@"; do :; done
        absd_step=$(basename "$absd_step" .sh)
        printf '%s\n' "ABSD EXTENDED NOT_RUN step=$absd_step profile=core"
        not_run="$not_run $absd_step"
    fi
}
extended sh "$root/scripts/test_dos1_build.sh"
# Reproducibility artifact declaration
# Both build rounds and their named receipt use these paths. No positional labels.
artifact_paths() {
    case "$ABSD_PROFILE" in
    core) printf '%s\n' \
        probe.elf exit-std.elf text-stats.elf panic-std.elf \
        fixture-import.elf broker-requester.elf broker-echo.elf netd-probe.elf \
        exec-probe.elf sh-launch.elf absd-logd.elf absd-served.elf absd-served-no-ssh.elf absd-fsd-no-ssh.elf sshd.elf absd-sftp.elf absd-fsd.elf \
        absd-fsd-regenerate.elf absd-enroll.elf fsd-probe.elf sshtest.elf maintenance-inspector.elf \
        commands/absd-sftp commands/absd-sh commands/cat commands/echo commands/ls \
        commands/printenv commands/pwd commands/uname commands/sh-probe \
        commands/mkdir commands/rm commands/mv commands/cp \
        commands/head commands/tail commands/wc commands/sha256sum \
        commands/stat commands/df commands/access commands/du commands/realpath commands/sync commands/man commands/more \
        commands/date commands/uptime commands/release commands/sysinfo \
        commands/health commands/net-status commands/fetch commands/host commands/file commands/fuser commands/versions commands/ping commands/terminal-size commands/sh commands/ps commands/top commands/absd-top commands/interfaces commands/ifconfig commands/netstat commands/dmesg commands/effects commands/logs commands/owe commands/who commands/hinv commands/alibi commands/pkg commands/mwm commands/why ;;
    full) printf '%s\n' \
        probe.elf exit-std.elf text-stats.elf pulse-std.elf \
        panic-std.elf ag-authority.elf pulse-journal-std.elf ag-sqlite.elf \
        fixture-import.elf nightshift-resolver.elf nightshift-writer.elf broker-requester.elf \
        broker-echo.elf pulse-support-resolver.elf pulse-support-resolver-test.elf nq.elf \
        nq-unknown.elf nightshift-pipeline-writer.elf nightshift-ag-resolver.elf ag-loopctl-init.elf \
        ag-loopctl-record-proposal.elf nightshift-ag-resolver-short-ttl.elf netd-probe.elf exec-probe.elf \
        sh-launch.elf absd-logd.elf absd-served.elf absd-served-no-ssh.elf absd-fsd-no-ssh.elf sshd.elf absd-sftp.elf absd-fsd.elf absd-fsd-regenerate.elf \
        absd-enroll.elf fsd-probe.elf sshtest.elf maintenance-inspector.elf commands/absd-sftp commands/absd-sh \
        commands/cat commands/echo commands/ls commands/printenv \
        commands/pwd commands/uname commands/sh-probe commands/mkdir \
        commands/rm commands/mv commands/cp commands/head \
        commands/tail commands/wc commands/sha256sum commands/stat \
        commands/df commands/access commands/du commands/realpath commands/sync commands/man commands/more commands/date \
        commands/uptime commands/release commands/sysinfo commands/health \
        commands/net-status commands/fetch commands/host commands/file commands/fuser commands/versions commands/ping commands/terminal-size commands/sh commands/ps commands/top commands/absd-top commands/interfaces commands/ifconfig commands/netstat commands/dmesg commands/effects commands/logs commands/owe commands/who commands/hinv commands/alibi commands/pkg commands/mwm commands/why pulse-frame-pressure-cycle.elf pulse-frame-pressure-resolver.elf pulse-frame-pressure-resolver-test.elf ;;
    *) echo 'unsupported reproducibility profile' >&2; return 1 ;;
    esac
}
manual_hashes() (
    manual_work=$(mktemp -d "${TMPDIR:-/tmp}/absd-manual-hash.XXXXXX") || exit 1
    cd "$root/manpages" || exit 1
    find . -type f -print0 > "$manual_work/files" || exit 1
    LC_ALL=C sort -z "$manual_work/files" > "$manual_work/sorted" || exit 1
    xargs -0 sha256sum < "$manual_work/sorted" > "$manual_work/digests" || exit 1
    manual_sum=$(sha256sum < "$manual_work/digests") || exit 1
    rm -rf "$manual_work" || exit 1
    printf '%s\n' "$manual_sum"
)
artifact_hashes() {
    (
        cd "$root" || exit 1
        paths=$(artifact_paths) || return
        set -- $paths
        [ "$#" -gt 0 ] || { echo "empty artifact declaration" >&2; return 1; }
        sha256sum "$@"
    )
}
artifact_summary() {
    artifact_program_count=$(artifact_paths | wc -l | tr -d ' ')
    artifact_command_count=$(artifact_paths | awk '/^commands\// {n++} END {print n+0}')
    if [ "$ABSD_PROFILE" = full ]; then
        artifact_prefix='ABSD RUST REPRODUCIBLE OK'
    else
        artifact_prefix='ABSD RUST CORE REPRODUCIBLE OK'
    fi
    printf '%s builds=2 programs=%s commands=%s' "$artifact_prefix" "$artifact_program_count" "$artifact_command_count"
    printf '%s\n' "$second_hashes" | while read -r hash path; do
        printf ' %s=%s' "$path" "$hash"
    done
    printf ' manual=%s\n' "${second_manual%% *}"
}
# End reproducibility helpers

if absd_is_checkout "$canonical_kernel"; then
    input_git=$(git -C "$canonical_kernel" rev-parse "$kernel_commit^{commit}") || exit 1
    test "$input_git" = "$kernel_commit"
else
    test -f "$canonical_kernel/Makefile"
    kernel_identity=$(absd_kernel_identity "$canonical_kernel")
    printf '%s\n' "ABSD KERNEL IDENTITY source=$canonical_kernel identity=$kernel_identity (from the source manifest)"
fi
"$root/scripts/clean-owned.sh"
"$root/scripts/verify-inputs.sh"
extended "$root/scripts/check-pulse-oracle.sh"

"$root/scripts/prepare-and-build.sh"
python3 -B -I "$root/scripts/test_manual_references.py"
# The host pkg needs the workspace path dependencies staged by the build above.
python3 -B -I "$root/scripts/pkg-native.py" --help
python3 -B -I "$root/scripts/test-package-artifact.py"
python3 -B -I "$root/scripts/test-doom-media.py"
python3 -B -I "$root/scripts/test-pkg.py"
python3 -B -I "$root/scripts/test-pkg-mutants.py"
# Composition checks run after the first native build and prepare their own manual fixtures.
python3 -B -I "$root/scripts/test_alibi_packaging.py"
# Separate from host entry: validate the existing hash-vector constants as
# soon as the first build ends, before repeating builds or starting guests.
python3 -B -I "$root/scripts/check-gate-arity.py" "$root/scripts/check-all.sh"
# The filesystem library against a host sector device: every crash point
# of every operation, corruption refusal, identity, locks, ENOSPC.
(cd "$root/fs" && env -u RUSTFLAGS cargo +1.95.0 test --offline --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-fs)
printf '%s\n' 'ABSD FS HOST TESTS OK'
python3 -B -I "$root/scripts/test-fsd-lease-bindings.py" --work "$root/target/fsd-lease-bindings-host" --mutants
# The release record and the compiled identity (docs/RELEASE.md).
(cd "$root/release" && env -u RUSTFLAGS cargo +1.95.0 test --offline --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-release)
printf '%s\n' 'ABSD RELEASE HOST TESTS OK'
# The broker wire codecs: startup record, requests, replies, demultiplexing.
(cd "$root/broker" && env -u RUSTFLAGS cargo +1.95.0 test --offline --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-broker)
printf '%s\n' 'ABSD BROKER HOST TESTS OK'
# Operator service control (#134): svc words, sshd's relay frames, mutants.
python3 -B -I "$root/scripts/test-service-request.py" --work "$root/target/service-request-host" --mutants
# SSH-only host gates below this point exercise the frontend and its
# compatibility matrices; they do not claim no-SSH image coverage.
# The SSH sftp worker's protocol and filesystem mapping (its own package;
# no SSH server code, no sunset).
(cd "$root/sftp" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-sftp)
printf '%s\n' 'ABSD SFTP HOST TESTS OK'
# The runtime allocator with a bounded local page arena, without installing
# the ABSD runtime as the host's global allocator.
"$root/scripts/check-runtime-allocator.sh"
"$root/scripts/check-runtime-netchan.sh"
# SPEC A21 (R12): the runtime decoder and std's FileAttr conversion refuse
# a file server kind outside 1..=2 (host tests; the sites are held statically
# by check-fs-kinds.py itself).
python3 -I "$root/scripts/check-fs-kinds.py" "$root" --exercise
python3 -I "$root/scripts/check-mtime.py" "$root" --self-test
python3 -I "$root/scripts/test_mtime_listing.py"
# The file server's protocol, mount lists, and dispatcher.
(cd "$root/fsd" && env -u RUSTFLAGS cargo +1.95.0 test --offline --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-fsd)
versions_sha2=$(cd "$root/fsd" && env -u RUSTFLAGS cargo +1.95.0 test --offline --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-fsd --no-run --message-format=json | \
    python3 -c 'import json,sys; names=[name for line in sys.stdin for msg in [json.loads(line)] if msg.get("reason")=="compiler-artifact" and msg["target"]["name"]=="sha2" for name in msg["filenames"] if name.endswith(".rlib")]; assert len(names)==1, names; print(names[0])')
rustc +1.95.0 --edition 2024 --test "$root/src/versions_show.rs" \
    --extern "sha2=$versions_sha2" -L dependency="$root/.host-target/x86_64-unknown-linux-gnu/release/deps" \
    -o "$root/.host-target/versions_show_tests"
"$root/.host-target/versions_show_tests"
printf '%s\n' 'ABSD FSD HOST TESTS OK'
python3 -B -I "$root/scripts/test-notebook.py"
python3 -B -I "$root/scripts/test-offer-ssh-key.py"
python3 -B -I "$root/scripts/installed_copy.py" --help
python3 -B -I "$root/scripts/installed_upgrade.py" --help
python3 -B -I "$root/scripts/profile_rescue.py" --help
python3 -B -I "$root/scripts/rehearse_update.py" --help
python3 -B -I "$root/scripts/mwm-console-run.py" --help
python3 -B -I "$root/scripts/test_installed_copy.py"
python3 -B -I "$root/scripts/test_installed_upgrade.py"
python3 -B -I "$root/scripts/test_profile_rescue.py"
python3 -B -I "$root/scripts/test_rehearse_update.py"
python3 -B -I "$root/scripts/test_mwm_console_run.py"
sh "$root/scripts/test-tls-network-defaults.sh"
# The file server's NOTICE relay never prints a trusted serial line or a
# piece of one: each relaxation of fsd/src/console_text.rs fails its tests.
python3 -B -I "$root/scripts/tests/test_ssh_entropy_oracle.py" --relay-mutants "$root"
# logd settles a reply a busy boot-time FSD sends late (exit 75 on every
# served boot before), still reattaches on a stall; mutants of the settle.
python3 -B -I "$root/scripts/test-logd-settle.py" --work "$root/target/logd-settle-host" --mutants
# A logd generation that dies having read part of a reply leaves the rest in
# the pipe every generation shares: the logger's replies are delimited, so
# its successor starts cleanly; mutants of the framing and the read-ahead.
python3 -B -I "$root/scripts/test-fsd-reply-framing.py" --work "$root/target/fsd-reply-framing-host" --mutants
python3 -B -I "$root/scripts/test-fsd-slow-request.py" --work "$root/target/fsd-slow-request-host" --mutants
# The split commit: bounded steps, allocator custody, truthful held replies
# (docs/fsd-split-commit-20261120/CONTRACT.md).
python3 -B -I "$root/scripts/test-split-commit.py" --work "$root/target/split-commit-host" --mutants --package fs
python3 -B -I "$root/scripts/test-split-commit.py" --work "$root/target/split-commit-host" --mutants --package fsd
# absd-sh's parser and builtins (its own workspace; the binary includes it).
(cd "$root/sh" && env -u RUSTFLAGS cargo +1.95.0 test --offline --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target")
printf '%s\n' 'ABSD SH HOST TESTS OK'
# Actual local shell/console composition uses the matching rlibs just built.
python3 -B -I "$root/scripts/test-plain-input-session-composition.py" --deps "$root/.host-target/x86_64-unknown-linux-gnu/release/deps"
# Exercise the production networking contracts.
"$root/scripts/test-worker-defaults.sh"
(cd "$root/net" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-net)
"$root/scripts/check-served-host.sh"
printf '%s\n' 'ABSD NET HOST TESTS OK'
# Production engine host tests. For the historical comparison run
# scripts/check-netstack-reference.py separately from this build.
"$root/scripts/check-netstack.sh"
# The #156 wire loops' host twins: frame builders, Linux fixtures and
# clients on loopback, verdict checkers and lab frames (no root, no guest);
# then the TCP mutation list's own check (each edit applies once; its
# guarding test exists).
python3 -I "$root/scripts/native-netstack-dns-matrix.py" --self-test
python3 -B -I "$root/scripts/native-netstack-tcp-matrix.py" --self-test
python3 -B -I "$root/scripts/netstack-engine-matrix.py" --self-test
python3 -B -I "$root/scripts/check-native-netstack-elf.py" --self-test
python3 -B -I "$root/scripts/netstack-tcp-mutants.py" --self-test
# sshd's terminal components: the line discipline, paste, plain-input and
# keyboard producer (their own workspace and lock; nothing staged).
(cd "$root/ssh/terminal" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target")
printf '%s\n' 'ABSD SSH TERMINAL HOST TESTS OK'
# sshd's /etc readers, exec forms, control codec, session handling, and the
# enrollment worker and key rules (their own workspace and lock, built for
# Linux).
(cd "$root/ssh" && env -u RUSTFLAGS cargo +1.95.0 test --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target-ssh")
python3 -B -I "$root/scripts/test-fsd-readonly.py"
printf '%s\n' 'ABSD SSHD HOST TESTS OK'
# The plain Linux sshd itself. The tests above compile it with cfg(test),
# which also links the dev-dependencies, so code that builds there can
# still fail to build as the program the Linux matrix runs.
(cd "$root/ssh" && env -u RUSTFLAGS cargo +1.95.0 build --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target-ssh" --bin sshd)
printf '%s\n' 'ABSD SSHD LINUX BUILD OK'
# Optional platform source sets (#311): the producer and the consumer
# example with symlink, destination and final-marker boundary controls.
python3 -B -I "$root/scripts/test_source_set.py"
printf '%s\n' 'ABSD SOURCE SET HOST TESTS OK'
# served-core exercises the application-grant issuer under the SSH selection.
# The interactive default grant and the net-access component: which policy
# a session gets, who the default serves, revocation through the fence, the
# five-component wire against four-component peers. Its --mutants sweep (46
# altered copies, each rejected by a named test, about half an hour; it needs
# the TLS fixture staged first by scripts/stage-native-tls-fixture.py) is run
# apart from this gate.
python3 -B -I "$root/scripts/test-net-default-grant.py" --work "$root/target/net-default-grant-host"
# ^C resume for a shell without a session-control channel (#236), and the
# mutants of that un-pause path, on a private copy of the ssh workspace.
python3 -B -I "$root/scripts/test-ssh-uncontrolled-cancel.py" --work "$root/target/ssh-uncontrolled-cancel-host" --mutants
# Typeahead dropped while terminal input is cancelled is counted and shown.
python3 -B -I "$root/scripts/test-cancellation-notice.py" --mutants --target-dir "$root/target/cancellation-notice"
# Exact native child/control consumers, with a real loopback-only SSH client.
# Keep Cargo outside the native configuration ancestry; reuse the host cache.
native_direct_work=$(mktemp -d /tmp/absd-native-direct.XXXXXX)
if env -u RUSTC -u RUSTDOC -u RUSTFLAGS -u RUSTDOCFLAGS \
    -u CARGO_ENCODED_RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
    -u CARGO_BUILD_TARGET -u RUSTC_BOOTSTRAP RUSTUP_TOOLCHAIN=1.95.0 \
    python3 -B -I "$root/scripts/test-native-direct-control.py" \
    --work "$native_direct_work/run" --target-dir "$root/.host-target-ssh"; then
    rm -rf -- "$native_direct_work"
else
    printf '%s\n' "native direct-control host evidence retained: $native_direct_work" >&2
    exit 1
fi
# The ignored composition control must execute against this source-mapped
# kernel, after staging and the normal SSH host build. Reuse that host cache.
env RUSTUP_TOOLCHAIN=1.95.0 python3 -B -I "$root/scripts/test-kernel-local-maintenance.py" \
    --kernel "$canonical_kernel" --target-dir "$root/.host-target-ssh" --release \
    --work "$root/target/kernel-local-maintenance-host"
first_hashes=$(artifact_hashes)
first_manual=$(manual_hashes)
"$root/scripts/clean-owned.sh"
"$root/scripts/prepare-and-build.sh"
second_hashes=$(artifact_hashes)
test "$first_hashes" = "$second_hashes" || { echo "ABSD RUST REPRODUCIBLE FAILED: program hashes differ between builds" >&2; exit 1; }
second_manual=$(manual_hashes)
test "$first_manual" = "$second_manual" || { echo "ABSD RUST REPRODUCIBLE FAILED: manual pages differ between builds" >&2; exit 1; }
artifact_summary

run=$(mktemp -d "$campaign_root/absd-kernel-std-run.XXXXXX")
absd_kernel_run "$canonical_kernel" "$kernel_commit" "$run"
if absd_is_checkout "$canonical_kernel"; then
    input_git=$(git -C "$run" status --porcelain --untracked-files=all) || exit 1
    test -z "$input_git"
fi
# Real kernel producer through the actual collector, private RPC and filesystem.
# The clean kernel clone above pins the source; host substitutions make no
# authorization or guest claim. Ordinary target cleanup owns these caches.
python3 -I "$root/scripts/test-journal-source-admission.py" --kernel "$run" \
    --work "$root/target/log-source-admission" --target-dir "$root/target/log-source-admission-target"
python3 -I "$root/scripts/test-journal-source-admission.py" --kernel "$run" \
    --work "$root/target/log-recovery" --target-dir "$root/target/log-source-admission-target" --scenario recovery
# Actual local init relay/publication through this pair's unchanged host readers.
python3 -B -I "$run/scripts/test-local-console-startup.py" --platform "$root"
# The runtime's hand-copied syscall table is generation
# absd_release::KERNEL_ABI; every program refuses (status 103) a kernel that
# answers abi_version (42) with anything else.
release_abi=$(sed -n 's/^pub const KERNEL_ABI: u32 = \([0-9][0-9]*\);$/\1/p' "$root/release/src/lib.rs")
python3 -B -I "$root/scripts/check-wait-readable-contract.py" --kernel "$run"
python3 -B -I "$root/scripts/check-wait-outcome-pc-contract.py" --kernel "$run"
python3 -B -I "$root/scripts/check-hinv-contract.py" --kernel "$run"
python3 -B -I "$root/scripts/check-keyboard-contract.py" --kernel "$run"
grep -qx "pub const KERNEL_ABI: u64 = $release_abi;" "$run/abi/src/lib.rs" || \
    { echo "check-all: kernel $kernel_commit is not syscall ABI generation $release_abi" >&2; exit 1; }
# The kernel facts this tree copies by hand (loader segment cap, image
# window, spawn image cap, heap window, map cap) against this kernel's
# source: OK, MISMATCH (exit 1) or UNKNOWN (exit 2, never OK); a stricter
# copy is named NARROWER. Then the ELF gate's own host tests, kernel mode
# included.
python3 -I "$run/scripts/check-frame-admission.py" --platform "$root" \
    --platform-contract "$root/scripts/frame-admission-v0.toml"
python3 -I "$run/scripts/check-frame-admission.py" --self-test
python3 -I "$root/scripts/check-abi-elf.py" --kernel "$run" --root "$root"
# Drift lint: the operator boot line matches this kernel's ordinary Makefile.
# Built ISOs are checked on their own bytes where they are produced.
python3 -B -I "$root/scripts/check-operator-boot-line.py" --kernel "$run"
ABSD_KERNEL_RUN=$run python3 -I "$root/scripts/tests/test_check_abi_elf.py"
ABSD_KERNEL_RUN=$run python3 -I "$root/scripts/tests/test_check_abi_compiler_facts.py"

ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-probe.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-exit.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-text-stats.sh"
extended env ABSD_KERNEL_RUN="$run" ABSD_SKIP_BUILD=1 "$root/scripts/run-pulse.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-panic.sh"
extended env ABSD_KERNEL_RUN="$run" ABSD_SKIP_BUILD=1 "$root/scripts/run-ag-authority.sh"
extended env ABSD_KERNEL_RUN="$run" ABSD_SKIP_BUILD=1 "$root/scripts/run-pulse-journal.sh"
extended env ABSD_KERNEL_RUN="$run" ABSD_SKIP_BUILD=1 "$root/scripts/run-fs-matrix.sh"
extended env ABSD_KERNEL_RUN="$run" "$root/scripts/run-nightshift-matrix.sh"
extended env ABSD_KERNEL_RUN="$run" "$root/scripts/run-nq-matrix.sh"
extended env ABSD_KERNEL_RUN="$run" "$root/scripts/run-pulse-matrix.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-broker.sh"
extended env ABSD_KERNEL_RUN="$run" ABSD_SKIP_BUILD=1 "$root/scripts/run-pipeline-matrix.sh"
# The AG twin compares the native run with Linux programs pinned by digest
# (fixtures/ag-native/manifest.json). A source release cannot carry them, so
# there, and only there, their absence skips this one matrix, by name.
if [ "$ABSD_PROFILE" != full ]; then
    extended "$root/scripts/run-ag-native.sh"
    ag_native=not-run
elif [ -f "$absd_release_manifest" ] && [ ! -x "$ABSD_REFERENCE_LINUX/bin/ag-loopctl" ]; then
    printf '%s\n' "ABSD AG NATIVE SKIPPED reason=no-linux-reference (set ABSD_REFERENCE_LINUX to run it)"
    ag_native=skipped
else
    ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-ag-native.sh"
fi
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-exec-matrix.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-sh-matrix.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-net-matrix.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-ssh-matrix.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-fsd-matrix.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-core-fsd-recovery.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-served-matrix.sh"
# The base userland's sbase ports (userland/README.md) are C programs built
# through the C kit, so the kit (pinned Picolibc, host clang) is a core
# input from here on: build-ports.sh installs them at their pinned digests
# (docs/base-userland-20261012/RECORD.md, "Gate on merge (I1)").
sh "$root/scripts/build-picolibc.sh"
sh "$root/scripts/build-c-kit.sh"
check_c_kit_source
sh "$root/scripts/build-userland.sh"
check_c_kit_source
# The Picolibc receipt against this build's own links: provenance.py binds
# the receipt by hash and does not relink, so a change to any member of the
# kit's libabs.a leaves its per-port map hashes stale with every ELF equal.
python3 -B -I "$root/scripts/check-picolibc-receipt-maps.py" \
    --userland "${ABSD_USERLAND_BUILD:-$campaign_root/userland-build}" \
    --kit "${ABSD_CKIT_BUILD:-$campaign_root/ckit-build}/kit" \
    --posix "${ABSD_CPORTS_BUILD:-$campaign_root/cports-build}/lib/libabsd-posix.a"
# userland/patch: Toybox staging and the host round-trip controls.
sh "$root/scripts/test-userland-patch.sh" "$root/target/userland-patch-host"
# xargs and env against a scripted runtime: the spawn unit's stop rule and
# status mapping in the patched sources (staged by build-userland above).
python3 -B -I "$root/scripts/test-spawn-consumers.py" --work "$root/target/spawn-consumers-host"
# The unit, make, xargs and env against the REAL runtime spawn, wait and
# handle hooks (syscalls, cwd, FSD, image storage and ticks substituted; no
# child executes), compiled with the kit's Picolibc errno numbering: argv[0],
# the read timeout, the bounds and every error class through the one
# translation (outbox 2215, 2330, 2345).
python3 -B -I "$root/scripts/test-spawn-runtime.py" --work "$root/target/spawn-runtime-host" --mutants
# Post-kit, separate from cheap entry checks: use the existing installer's
# output and original context/digest predicates before building Rust ports.
python3 -B -I "$root/scripts/check-post-kit.py" "$root"
"$root/scripts/build-ports.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-cmds-matrix.sh"
# The kit's own gate (clang and gcc builds, the embedded and shell matrices)
# stays in the full profile.
extended env ABSD_KERNEL_RUN="$run" ABSD_SKIP_BUILD=0 ABSD_C_GCC=1 "$root/scripts/run-c-kit.sh"
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-perf-matrix.sh"
operator_reference=$(mktemp -d "${TMPDIR:-/tmp}/absd-operator-reference.XXXXXX")
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 ABSD_OPERATOR_REFERENCE=$operator_reference "$root/scripts/run-operator-matrix.sh"
# The candidate-media builder (scripts/media.py): host tests plus the
# end-to-end refusals, which assemble real images with the pinned image
# tools (no compiler, no QEMU). The S4 classes need the private S4
# candidate; without it the last line lists each skip and its reason, and
# ABSD_REQUIRE_S4=1 turns any skip into a failure. Its operator-disk case and
# absd-try's real-reader cases read the stopped copy of the image the operator
# matrix just built (absd-coord #67): never a protected endurance guest's disk.
ABSD_MEDIA_E2E=1 ABSD_U1B_IMAGE=$operator_reference python3 -I "$root/scripts/test_media.py"
ABSD_TRY_REAL_DISK=$operator_reference/absd-operator.img python3 -I "$root/scripts/test_absd_try.py"
rm -rf "${operator_reference:?}"
operator_reference=
# Session containment (E2) runs under KVM: its churn and race columns are
# hundreds of sessions, and this is the matrices' KVM column.
ABSD_CONTAIN_ACCEL=kvm ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-contain-matrix.sh"
if [ "$ABSD_PROFILE" != full ]; then
    extended "$root/scripts/run-observe-matrix.sh"
    observe_old_kernel=not-run
elif absd_is_checkout "$canonical_kernel"; then
    old_run=$(mktemp -d "$campaign_root/absd-kernel-std-run.XXXXXX")
    absd_kernel_run "$canonical_kernel" "$old_kernel_commit" "$old_run"
    ABSD_KERNEL_RUN=$run ABSD_KERNEL_OLD_RUN=$old_run ABSD_OBSERVE_SKIP_UNAVAILABLE=0 "$root/scripts/run-observe-matrix.sh"
else
    # A snapshot holds one kernel, so the earlier kernel cannot be made:
    # that one case is skipped, by name, and the rest of the matrix runs.
    ABSD_KERNEL_RUN=$run ABSD_OBSERVE_SKIP_UNAVAILABLE=1 "$root/scripts/run-observe-matrix.sh"
    observe_old_kernel=skipped
fi
ABSD_KERNEL_RUN=$run ABSD_SKIP_BUILD=1 "$root/scripts/run-compat-probe.sh"
if [ "$ABSD_PROFILE" = full ]; then
    printf '%s\n' "ABSD RUST STD MATRIX OK programs=$artifact_program_count kernel=$kernel_identity observe_old_kernel=$observe_old_kernel ag_native=$ag_native"
else
    printf '%s\n' "ABSD RUST STD CORE MATRIX OK kernel=$kernel_identity extended=NOT_RUN steps=$(set -- $not_run; echo $#):$(echo $not_run | tr ' ' ,)"
fi
