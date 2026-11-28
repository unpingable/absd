#!/usr/bin/env python3
"""IOMMU/DMA host-test mutants (#111): each cfg mutant must fail its named tests, not merely fail.

Each mutant disables one refusal (src/ivrs.rs, dma_policy.rs, amdvi*, dma_contain.rs, mcfg.rs, rtl8125_ring.rs;
see the Makefile comment above iommu-mutants). The old Makefile loop counted any `test result: FAILED` as a kill
without naming the test. Now a mutant is KILLED only when every test in EXPECTED[mutant] reports FAILED. A
compile/build error, a log without a test verdict, or a run that executed no test is INVALID, and a run where other tests fail instead is WRONG;
either stops the run. EXPECTED was recorded from the unmodified loop at 8e3e1d69: 70/70 killed, no build errors.

The unmodified suite runs first and must pass with at least one test executed.

Usage: iommu-mutants.py [--only MUTANT ...]   (from the kernel root; logs in build/iommu-mutants/)
       iommu-mutants.py --judge LOG MUTANT RC  (judge one existing log; used by the verdict tests)
"""
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
FILTERS = ["ivrs::", "dma_policy::", "amdvi::", "dma_contain::", "mcfg::", "rtl8125_ring::"]
# Recorded at 8e3e1d69: the tests each mutant failed. A mutant must fail all of them.
EXPECTED = {
    "absd_mutant_ivrs_skip_checksum": ["ivrs::tests::header_refusals"],
    "absd_mutant_ivrs_accept_ivmd": ["ivrs::tests::block_refusals"],
    "absd_mutant_ivrs_unpaired": ["ivrs::tests::entry_type_and_shape_refusals"],
    "absd_mutant_ivrs_alias_overlap": ["ivrs::tests::the_tail_alias_is_the_only_overlap_accepted"],
    "absd_mutant_ivrs_strict_overlap": ["amdvi::tests::a_superseded_blocks_alias_target_is_excluded_too", "amdvi::tests::counter_configuration_is_read_only_after_its_prerequisites", "amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly", "amdvi::tests::the_alias_closure_rule", "ivrs::tests::block_refusals", "ivrs::tests::capability_offset_must_hold_the_whole_block", "ivrs::tests::decision_interface_exposes_only_validated_fields", "ivrs::tests::every_reserved_field_is_a_finding", "ivrs::tests::reserved_and_constraint_rules_in_10h_and_hid_entries", "ivrs::tests::reserved_encodings_of_consumed_and_validated_fields", "ivrs::tests::single_block_tables_are_accepted", "ivrs::tests::synthetic_shape_is_one_unit_whose_tail_alias_is_a_deviation", "ivrs::tests::the_tail_alias_is_the_only_overlap_accepted", "ivrs::tests::unit_refusals"],
    "absd_mutant_ivrs_alias_target": ["ivrs::tests::the_tail_alias_is_the_only_overlap_accepted"],
    "absd_mutant_ivrs_second_unit": ["ivrs::tests::unit_refusals"],
    "absd_mutant_ivrs_any_capability": ["ivrs::tests::capability_offset_must_hold_the_whole_block"],
    "absd_mutant_ivrs_ignore_reserved": ["amdvi::tests::a_superseded_blocks_alias_target_is_excluded_too", "amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly", "amdvi::tests::qemu_10_2_1_is_admitted_only_under_its_quirk_and_live_registers", "amdvi::tests::the_alias_closure_rule", "amdvi::tests::the_observed_qemu_10_2_1_table_matches_the_fixture", "amdvi::tests::the_quirk_covers_exactly_its_deviation", "ivrs::tests::bounded_entry_counts", "ivrs::tests::every_reserved_field_is_a_finding", "ivrs::tests::qemu_10_2_1_model_deviates_only_in_its_superseded_hats", "ivrs::tests::qemu_8_2_2_table_deviates_in_its_reserved_feature_field", "ivrs::tests::reserved_and_constraint_rules_in_10h_and_hid_entries", "ivrs::tests::reserved_encodings_of_consumed_and_validated_fields", "ivrs::tests::synthetic_shape_is_one_unit_whose_tail_alias_is_a_deviation"],
    "absd_mutant_ivrs_skip_constraints": ["ivrs::tests::reserved_and_constraint_rules_in_10h_and_hid_entries", "ivrs::tests::reserved_encodings_of_consumed_and_validated_fields"],
    "absd_mutant_ivrs_broad_alias": ["ivrs::tests::the_tail_alias_is_the_only_overlap_accepted"],
    "absd_mutant_ivrs_plain_overlap": ["ivrs::tests::the_tail_alias_is_the_only_overlap_accepted"],
    "absd_mutant_ivrs_hats_used_only": ["ivrs::tests::reserved_encodings_of_consumed_and_validated_fields", "ivrs::tests::unit_refusals"],
    "absd_mutant_ivrs_silent_alias": ["amdvi::tests::a_superseded_blocks_alias_target_is_excluded_too", "amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly", "amdvi::tests::the_alias_closure_rule", "ivrs::tests::synthetic_shape_is_one_unit_whose_tail_alias_is_a_deviation"],
    "absd_mutant_amdvi_quirk_any": ["amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly", "amdvi::tests::the_quirk_covers_exactly_its_deviation"],
    "absd_mutant_amdvi_ignore_tolerated": ["amdvi::tests::a_superseded_blocks_alias_target_is_excluded_too", "amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly", "amdvi::tests::the_alias_closure_rule"],
    "absd_mutant_amdvi_ignore_closure": ["amdvi::tests::the_alias_closure_rule"],
    "absd_mutant_amdvi_invalidate_target_only": ["amdvi::tests::deny_by_default_invalidates_every_device_id_exactly_once", "amdvi::tests::inherited_masters_are_invalidated_first", "amdvi::tests::the_grant_follows_the_whole_deny_by_default_sweep", "amdvi::tests::two_targets_are_each_granted_in_their_own_domain_after_the_sweep"],
    "absd_mutant_amdvi_blocked_passthrough_form": ["amdvi::tests::device_table_entries_are_bit_exact", "amdvi::tests::every_initial_entry_is_blocked_the_target_included"],
    "absd_mutant_amdvi_grant_first": ["amdvi::tests::inherited_masters_are_invalidated_first", "amdvi::tests::the_grant_follows_the_whole_deny_by_default_sweep", "amdvi::tests::two_targets_are_each_granted_in_their_own_domain_after_the_sweep"],
    "absd_mutant_amdvi_priority_late": ["amdvi::tests::inherited_masters_are_invalidated_first"],
    "absd_mutant_amdvi_ignore_unit_errors": ["amdvi::lifecycle::tests::a_failed_unit_refuses_every_start", "amdvi::lifecycle::tests::unit_errors_fail_the_unit_for_good", "amdvi::tests::the_event_log_observation_keeps_its_invariant"],
    "absd_mutant_amdvi_failed_admits": ["amdvi::lifecycle::tests::a_failed_unit_refuses_every_start", "amdvi::lifecycle::tests::unit_errors_fail_the_unit_for_good", "amdvi::tests::the_event_log_observation_keeps_its_invariant"],
    "absd_mutant_amdvi_ignore_table_errors": ["amdvi::lifecycle::tests::unit_errors_fail_the_unit_for_good"],
    "absd_mutant_amdvi_overflow_forgotten": ["amdvi::lifecycle::tests::overflow_makes_fault_absence_unclaimable_for_good", "amdvi::tests::the_event_log_observation_keeps_its_invariant"],
    "absd_mutant_amdvi_contained_unchecked": ["amdvi::lifecycle::tests::revocation_steps_support_only_their_claims"],
    "absd_mutant_amdvi_settles": ["amdvi::lifecycle::tests::revocation_steps_support_only_their_claims"],
    "absd_mutant_amdvi_regrant_retained": ["amdvi::lifecycle::tests::restarts_use_unused_sets_and_retain_old_ones"],
    "absd_mutant_amdvi_quirk_ppr": ["amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly"],
    "absd_mutant_amdvi_quirk_ncounter": ["amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly"],
    "absd_mutant_amdvi_quirk_banks": ["amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly"],
    "absd_mutant_amdvi_quirk_reserved_count": ["amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly"],
    "absd_mutant_amdvi_quirk_ppr_bits": ["amdvi::tests::firmware_shaped_deviations_are_covered_only_exactly"],
    "absd_mutant_amdvi_tolerated_selected_target": ["amdvi::tests::a_superseded_blocks_alias_target_is_excluded_too"],
    "absd_mutant_amdvi_counter_read": ["amdvi::tests::counter_configuration_is_read_only_after_its_prerequisites"],
    "absd_mutant_amdvi_efr_unsupported": ["amdvi::tests::counter_configuration_is_read_only_after_its_prerequisites"],
    "absd_mutant_dma_enforced_arms": ["dma_policy::tests::a_live_domain_makes_an_unavailable_declaration_contained", "dma_policy::tests::declarations_are_distinct_and_never_contained", "dma_policy::tests::enforced_refuses_everything_but_contained", "dma_policy::tests::rtl8125_arms_only_with_the_vm_envelope_token", "dma_policy::tests::the_contained_rtl8125_declaration_needs_a_domain_and_no_witness"],
    "absd_mutant_dma_witness_ignored": ["dma_policy::tests::rtl8125_arms_only_with_the_vm_envelope_token"],
    "absd_mutant_amdvi_irq_forward": ["amdvi::tests::device_table_entries_are_bit_exact"],
    "absd_mutant_amdvi_irq_pass_bits": ["amdvi::tests::deny_by_default_blocks_every_interrupt_path", "amdvi::tests::device_table_entries_are_bit_exact"],
    "absd_mutant_amdvi_irq_no_invalidate": ["amdvi::tests::the_grant_follows_the_whole_deny_by_default_sweep", "amdvi::tests::two_targets_are_each_granted_in_their_own_domain_after_the_sweep"],
    "absd_mutant_amdvi_tail_unchecked": ["amdvi::tests::event_tail_outside_the_ring_is_refused", "amdvi::tests::the_event_log_observation_keeps_its_invariant"],
    "absd_mutant_amdvi_tail_record_kept": ["amdvi::tests::the_event_log_observation_keeps_its_invariant"],
    "absd_mutant_amdvi_tail_health_kept": ["amdvi::tests::the_event_log_observation_keeps_its_invariant"],
    "absd_mutant_dma_inherited_overflow_ignored": ["dma_policy::tests::the_inherited_record_is_a_union_and_overflow_is_kept"],
    "absd_mutant_pci_raw_bme": ["dma_policy::tests::raw_command_writes_cannot_set_bus_master"],
    "absd_mutant_amdvi_overlap_unchecked": ["amdvi::tests::grants_of_different_devices_must_be_disjoint"],
    "absd_mutant_dma_registry_ignored": ["dma_policy::tests::a_contain_registration_is_bound_to_its_owner", "dma_policy::tests::a_contained_declaration_with_a_live_domain_arms_only_when_enforced", "dma_policy::tests::a_live_domain_makes_an_unavailable_declaration_contained", "dma_policy::tests::the_contained_rtl8125_declaration_needs_a_domain_and_no_witness"],
    "absd_mutant_amdvi_msix_unmasked": ["amdvi::tests::msix_is_enabled_only_with_the_function_mask"],
    "absd_mutant_dma_release_ignored": ["dma_policy::tests::the_live_domain_record_registers_replaces_and_releases"],
    "absd_mutant_contain_conflict_ignored": ["dma_contain::tests::a_conflict_counts_wherever_it_appears", "dma_contain::tests::modes_reaching_other_devices_conflict"],
    "absd_mutant_rtl8125_exhaustion_ignored": ["rtl8125_ring::tests::a_refill_cannot_hide_exhaustion", "rtl8125_ring::tests::descriptor_unavailable_with_no_free_slot_is_terminal", "rtl8125_ring::tests::exhaustion_after_the_acknowledgement_is_terminal", "rtl8125_ring::tests::exhaustion_before_the_acknowledgement_is_not_erased"],
    "absd_mutant_rtl8125_stall_unbounded": ["rtl8125_ring::tests::descriptor_unavailable_with_no_progress_disables_within_a_bound"],
    "absd_mutant_operator_last_fault_only": ["amdvi::tests::operator_policy::every_faulting_target_is_collected"],
    "absd_mutant_operator_overflow_ignored": ["amdvi::tests::operator_policy::overflow_and_unit_failure_are_terminal"],
    "absd_mutant_operator_target_fault_ignored": ["amdvi::tests::operator_policy::a_fault_from_a_target_revokes_only_that_target"],
    "absd_mutant_check_retired_passes": ["amdvi::tests::operator_policy::a_retirement_with_no_submission_or_fault_is_not_a_denial"],
    "absd_mutant_check_ignores_submission": ["amdvi::tests::operator_policy::a_retirement_with_no_submission_or_fault_is_not_a_denial", "amdvi::tests::operator_policy::each_missing_fact_fails_the_check"],
    "absd_mutant_contain_grant_before_clear": ["amdvi::scope::tests::exposure_needs_the_bus_master_clear_first"],
    "absd_mutant_refusal_clears_display_path": ["amdvi::scope::tests::the_refusal_path_keeps_only_the_named_exceptions"],
    "absd_mutant_contain_gate_open": ["dma_policy::tests::a_declared_contained_state_does_not_pass_the_gate_alone", "dma_policy::tests::the_contain_gate_needs_a_registration_and_a_clear_latch"],
    "absd_mutant_contain_latch_ignored": ["dma_policy::tests::the_contain_gate_needs_a_registration_and_a_clear_latch"],
    "absd_mutant_contain_owner_ignored": ["dma_policy::tests::a_contain_registration_is_bound_to_its_owner"],
    "absd_mutant_contain_reregister": ["dma_policy::tests::a_released_target_cannot_be_registered_again", "dma_policy::tests::a_second_registration_of_a_live_target_is_refused", "dma_policy::tests::release_all_empties_the_registry_and_keeps_it_closed"],
    "absd_mutant_mcfg_unreadable_absent": ["mcfg::tests::an_unreadable_space_is_not_absent"],
    "absd_mutant_scope_sibling_any": ["amdvi::scope::tests::a_second_sibling_of_any_kind_is_judged_too", "amdvi::scope::tests::rtl8125_must_be_alone_on_its_device", "amdvi::scope::tests::the_ahci_sibling_must_be_the_quiet_dummy_function"],
    "absd_mutant_scope_path_ignored": ["amdvi::scope::tests::the_path_must_be_one_root_port_covering_only_this_bus"],
    "absd_mutant_scope_peers_ignored": ["amdvi::scope::tests::another_device_on_the_bus_refuses"],
    "absd_mutant_scope_ats_ignored": ["amdvi::scope::tests::translated_traffic_refuses"],
    "absd_mutant_scope_fixture_any": ["amdvi::scope::tests::without_the_fixture_feature_the_qemu_form_refuses"],
}
BUILD_ERROR = re.compile(r"^error\[E\d{4}\]|could not compile `|^error: linking with |^error: aborting due to"
                         r"|^error: failed to run custom build command|^error: no matching package|^error: failed to load",
                         re.M)


def judge(log_text, rc, expected):
    """KILLED, SURVIVED, WRONG or INVALID, with a detail line (see the module docstring)."""
    build = BUILD_ERROR.search(log_text)
    if build:
        return "INVALID", "build error, not a test failure: " + log_text[build.start():].splitlines()[0][:160]
    results = re.findall(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed;", log_text, re.M)
    if not results:
        return "INVALID", f"no `test result:` line (exit {rc})"
    executed = sum(int(passed) + int(failed) for _, passed, failed in results)
    if executed == 0:
        return "INVALID", "no test executed (0 passed, 0 failed): the filters selected nothing"
    results = [verdict for verdict, _, _ in results]
    failed = re.findall(r"^test (\S+) \.\.\. FAILED$", log_text, re.M)
    if "FAILED" not in results:
        return (("SURVIVED", f"every test result ok, {executed} executed") if rc == 0 and not failed
                else ("INVALID", f"exit {rc} with no FAILED result"))
    if rc == 0:
        return "INVALID", "a FAILED test result with exit 0"
    missing = [name for name in expected if name not in failed]
    if not expected or missing:
        return "WRONG", f"expected failure(s) missing: {', '.join(missing) or '(none named)'}; failed: {', '.join(failed[:4])}"
    extra = [name for name in failed if name not in expected]
    return "KILLED", f"{len(expected)} expected test(s) failed" + (f"; also failed: {', '.join(extra[:4])}" if extra else "")


def main(argv):
    if argv[:1] == ["--judge"]:
        if len(argv) != 4 or argv[2] not in EXPECTED:
            raise SystemExit("usage: iommu-mutants.py --judge LOG MUTANT RC")
        verdict, detail = judge(Path(argv[1]).read_text(errors="replace"), int(argv[3]), EXPECTED[argv[2]])
        print(f"VERDICT {verdict} {detail}")
        return 0 if verdict == "KILLED" else 1
    names = list(EXPECTED)
    if argv[:1] == ["--only"]:
        names = argv[1:]
        unknown = [name for name in names if name not in EXPECTED]
        if unknown or not names:
            raise SystemExit(f"unknown mutants: {unknown}")
    elif argv:
        raise SystemExit(__doc__)
    out = ROOT / "build/iommu-mutants"
    out.mkdir(parents=True, exist_ok=True)
    # The unmutated suite first: it must pass and execute tests, or a kill below could be a test that already
    # fails (or a filter that selects nothing).
    log = out / "baseline.log"
    env = {**os.environ, "CARGO_TARGET_DIR": str(out / "target"), "RUSTFLAGS": ""}
    with log.open("w") as stream:
        rc = subprocess.run(["cargo", "test", "--lib", "--", *FILTERS], cwd=ROOT, env=env,
                            stdout=stream, stderr=subprocess.STDOUT).returncode
    verdict, detail = judge(log.read_text(errors="replace"), rc, [])
    if verdict != "SURVIVED":
        print(f"iommu-mutants: unmutated baseline {verdict}: {detail} ({log})", file=sys.stderr)
        return 1
    print(f"iommu-mutants: unmutated baseline passed ({detail})", flush=True)
    for name in names:
        log = out / f"{name}.log"
        env = {**os.environ, "CARGO_TARGET_DIR": str(out / "target"), "RUSTFLAGS": f"--cfg {name}"}
        with log.open("w") as stream:
            rc = subprocess.run(["cargo", "test", "--lib", "--", *FILTERS], cwd=ROOT, env=env,
                                stdout=stream, stderr=subprocess.STDOUT).returncode
        verdict, detail = judge(log.read_text(errors="replace"), rc, EXPECTED[name])
        if verdict != "KILLED":
            print(f"iommu-mutants: {name} {verdict}: {detail} ({log})", file=sys.stderr)
            return 1
        print(f"iommu-mutants: {name} killed: {detail}", flush=True)
    print(f"iommu-mutants: {len(names)}/{len(names)} killed by their named tests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
