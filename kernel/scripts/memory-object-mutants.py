#!/usr/bin/env python3
"""Memory-object host-test mutants: each cfg mutant must fail its named tests, not merely fail.

Same verdict rule as scripts/iommu-mutants.py (its `judge` is reused): KILLED only when every test in
EXPECTED[mutant] reports FAILED; a build error or a run with no test verdict is INVALID; other failures
instead are WRONG. The unmodified suite runs first and must pass. The mutants live behind the runtime memory experiment features, so this runner names them; the ordinary build has none of them.

Usage: memory-object-mutants.py [--only MUTANT ...]   (from the kernel root; logs in build/memory-object-mutants/)
"""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
FEATURES = "executable-memory-experiment,frame-admission-core,runtime-memory-smp"
FILTERS = ["memory_object", "memory::shared_tests::", "user_memory::", "handle::", "executable_memory::", "runtime_memory::", "vm::tests::"]
EXPECTED = {
    # The exit rule keyed on the creator for every scope: creator == custodian baked in.
    "absd_mutant_memobj_exit_by_creator": [
        "memory_object::tests::an_object_in_another_custody_survives_its_creator_and_ends_with_its_custodian",
    ],
    # Revocation that selects by object instead of by holder.
    "absd_mutant_memobj_revoke_by_object": [
        "memory_object::tests::revoking_one_holder_leaves_every_other_record_and_the_object_alone",
    ],
    # A protection change that ignores the record's fixed maximum.
    # Rule E1 removed: the kernel's user-memory translation accepts a shared page.
    "absd_mutant_memobj_copy_shared": [
        "memory_object_vm_tests::kernel_copies_and_validation_refuse_shared_and_tombstone_pages",
    ],
    # A handle without grant is copied to a child anyway.
    "absd_mutant_memobj_grant_unchecked": [
        "handle::memory_tests::a_memory_handle_reaches_a_child_only_by_a_granted_stated_subset",
    ],
    # Rule E2's pin removed: a granted child may be placed off the bootstrap CPU.
    "absd_mutant_memobj_no_bsp_pin": [
        "handle::memory_tests::any_memory_handle_pins_its_holder_to_the_bootstrap_cpu",
    ],
    # Rule E2's gate removed: the calls run on any CPU.
    "absd_mutant_memobj_any_cpu": [
        "memory_object_calls::tests::every_call_is_refused_off_the_bootstrap_cpu",
    ],
    # The spike's defect: fixed placement bounded by the whole heap window.
    "absd_mutant_memobj_fixed_unbounded": [
        "memory_object_calls::tests::a_reserved_process_cannot_place_a_mapping_beyond_its_own_heap_bound",
    ],
    # The boot bound removed: the calls work in a boot with application processors.
    "absd_mutant_memobj_smp_boot": [
        "memory_object_calls::tests::every_call_is_refused_in_a_boot_with_any_application_processor",
    ],
    "absd_mutant_memobj_protect_any": [
        "memory_object::tests::a_record_never_exceeds_the_maximum_fixed_when_it_was_made",
    ],
    "absd_mutant_exec_image_requires_grant": [
        "memory_object_calls::tests::transitions::ordinary_executable_image_mapping_needs_no_runtime_grant",
    ],
    "absd_mutant_exec_no_authority": [
        "executable_memory::tests::shared_execution_requires_the_process_grant_and_foreign_traps_stay_closed",
    ],
    "absd_mutant_exec_read_only_writable": [
        "memory_object_calls::tests::transitions::private_read_only_denies_writes",
    ],
    "absd_mutant_exec_skip_none": [
        "memory_object_calls::tests::transitions::private_none_revokes_access_until_a_granted_transition",
    ],
    "absd_mutant_exec_rights": [
        "memory_object_calls::tests::transitions::private_none_revokes_access_until_a_granted_transition",
    ],
    "absd_mutant_exec_rwx": [
        "vm::tests::anonymous_rw_rx_rw_preserves_contents_accounting_and_order",
    ],
    "absd_mutant_exec_no_preflight": [
        "memory_object_calls::tests::transitions::shared_seal_removes_every_writer_before_any_rx_alias",
    ],
    "absd_mutant_exec_no_fence": [
        "memory_object_calls::tests::transitions::shared_seal_removes_every_writer_before_any_rx_alias",
    ],
    "absd_mutant_exec_no_isync": [
        "memory_object_calls::tests::transitions::shared_seal_removes_every_writer_before_any_rx_alias",
    ],
    "absd_mutant_exec_alias": [
        "memory_object_calls::tests::transitions::shared_seal_removes_every_writer_before_any_rx_alias",
    ],
    "absd_mutant_exec_seal_leaves_writer": [
        "memory_object_calls::tests::transitions::shared_seal_removes_every_writer_before_any_rx_alias",
    ],
    "absd_mutant_runtime_drop_ack_wait": [
        "runtime_memory::tests::a_missing_ack_keeps_the_same_request_pending_and_quarantined",
    ],
    "absd_mutant_runtime_stale_ack": [
        "runtime_memory::tests::an_old_or_duplicate_ack_completes_nothing",
    ],
    "absd_mutant_runtime_duplicate_ack": [
        "runtime_memory::tests::an_old_or_duplicate_ack_completes_nothing",
    ],
    "absd_mutant_runtime_skip_return_fence": [
        "runtime_memory::tests::an_inactive_return_fences_before_its_first_user_access",
    ],
    "absd_mutant_runtime_free_before_discharge": [
        "memory_object_calls::tests::smp_end_after_return_fence_can_precede_mapper_fault_and_departure",
    ],
}


def load_judge():
    spec = importlib.util.spec_from_file_location("iommu_mutants", ROOT / "scripts/iommu-mutants.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.judge


def main(argv):
    judge = load_judge()
    names = list(EXPECTED)
    if argv[:1] == ["--only"]:
        names = argv[1:]
        unknown = [name for name in names if name not in EXPECTED]
        if unknown or not names:
            raise SystemExit(f"unknown mutants: {unknown}")
    elif argv:
        raise SystemExit(__doc__)
    out = ROOT / "build/memory-object-mutants"
    out.mkdir(parents=True, exist_ok=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR", str(out / "target"))) / "memory-object-mutants"
    def run(name, flags):
        log = out / f"{name}.log"
        features = (
            "executable-memory-experiment,frame-admission-core"
            if name == "absd_mutant_memobj_no_bsp_pin"
            else FEATURES
        )
        command = ["cargo", "test", "--lib", "--features", features, "--", *FILTERS]
        env = {**os.environ, "CARGO_TARGET_DIR": str(target / name), "RUSTFLAGS": flags}
        with log.open("w") as stream:
            rc = subprocess.run(command, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT).returncode
        return log, rc

    log, rc = run("baseline", "")
    verdict, detail = judge(log.read_text(errors="replace"), rc, [])
    if verdict != "SURVIVED":
        print(f"memory-object-mutants: unmutated baseline {verdict}: {detail} ({log})", file=sys.stderr)
        return 1
    print(f"memory-object-mutants: unmutated baseline passed ({detail})", flush=True)
    for name in names:
        log, rc = run(name, f"--cfg {name}")
        verdict, detail = judge(log.read_text(errors="replace"), rc, EXPECTED[name])
        if verdict != "KILLED":
            print(f"memory-object-mutants: {name} {verdict}: {detail} ({log})", file=sys.stderr)
            return 1
        print(f"memory-object-mutants: {name} killed: {detail}", flush=True)
    print(f"memory-object-mutants: {len(names)}/{len(names)} killed by their named tests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
