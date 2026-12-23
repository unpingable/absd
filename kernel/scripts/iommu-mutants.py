#!/usr/bin/env python3
"""IOMMU/DMA host-test mutants (#111): each cfg mutant must fail its named tests, not merely fail.

Each mutant disables one refusal (src/stop_authority.rs, src/ivrs.rs, dma_policy.rs, amdvi*, dma_contain.rs, mcfg.rs, rtl8125_ring.rs, pci_resources.rs, acpi_s5.rs, acpi.rs, i219*.rs, dmar.rs, vtd*, xhci_quiesce.rs, xhci_grant.rs, xhci_contain.rs, nvme_grant.rs, nvme_contain.rs;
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
import tempfile

ROOT = Path(__file__).resolve().parent.parent
FILTERS = ["stop_authority::", "ivrs::", "dma_policy::", "amdvi::", "dma_contain::", "mcfg::", "rtl8125_ring::", "pci_resources::", "acpi_s5::", "i219::", "i219_pci::", "i219_ring::", "bind_plan::", "bind_admit::", "device_stop::", "rtl8125::", "dmar::", "vtd::",
           "xhci_quiesce::", "xhci_grant::", "xhci_contain::", "xhci_slots::", "nvme_grant::", "nvme_contain::", "ahci_command::", "disk_select::", "xhci_irq::", "virtio_blk::"]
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
    "absd_mutant_sibling_hold_bme": ["amdvi::scope::tests::sibling_hold_clears_command_and_requires_a_valid_deny_all_entry"],
    "absd_mutant_sibling_hold_dte": ["amdvi::scope::tests::sibling_hold_clears_command_and_requires_a_valid_deny_all_entry"],
    "absd_mutant_scope_path_ignored": ["amdvi::scope::tests::the_path_must_be_one_root_port_covering_only_this_bus"],
    "absd_mutant_scope_peers_ignored": ["amdvi::scope::tests::another_device_on_the_bus_refuses"],
    "absd_mutant_scope_ats_ignored": ["amdvi::scope::tests::translated_traffic_refuses"],
    "absd_mutant_scope_fixture_any": ["amdvi::scope::tests::without_the_fixture_feature_the_qemu_form_refuses"],
    "absd_mutant_pcires_overlap_unchecked": ["pci_resources::tests::a_function_with_no_window_is_refused_before_it_is_sized", "pci_resources::tests::every_failure_after_the_first_write_restores_the_function", "pci_resources::tests::memory_map_rows_and_fixed_ranges_bound_the_gap_exactly", "pci_resources::tests::the_first_fit_avoids_every_occupant", "pci_resources::tests::the_survey_prospect_writes_nothing_and_names_the_rule"],
    "absd_mutant_pcires_restore_skipped": ["pci_resources::tests::a_function_that_disappears_is_refused_after_the_restore_writes", "pci_resources::tests::a_restore_that_does_not_read_back_is_reported", "pci_resources::tests::every_failure_after_the_first_write_restores_the_function"],
    "absd_mutant_pcires_decode_on": ["pci_resources::tests::a_function_that_disappears_is_refused_after_the_restore_writes", "pci_resources::tests::a_successful_assignment_is_these_writes_and_changes_only_the_bar", "pci_resources::tests::a_restore_that_does_not_read_back_is_reported", "pci_resources::tests::decode_that_will_not_turn_off_leaves_the_bar_unwritten", "pci_resources::tests::every_failure_after_the_first_write_restores_the_function", "pci_resources::tests::release_puts_back_exactly_what_was_found"],
    "absd_mutant_pcires_assign_assigned": ["pci_resources::tests::an_assigned_or_unsafe_function_is_refused_with_nothing_written", "pci_resources::tests::the_survey_prospect_writes_nothing_and_names_the_rule", "pci_resources::tests::zero_and_undecoded_bars_are_unassigned_and_everything_else_is_assigned"],
    "absd_mutant_pcires_release_unverified": ["pci_resources::tests::a_function_that_disappears_is_refused_after_the_restore_writes", "pci_resources::tests::a_release_whose_decode_will_not_turn_off_writes_no_bar"],
    "absd_mutant_pcires_size_unverified": ["pci_resources::tests::sizing_in_place_refuses_when_decode_will_not_turn_off"],
    "absd_mutant_pcires_command_before_bar": ["pci_resources::tests::a_function_that_disappears_is_refused_after_the_restore_writes", "pci_resources::tests::a_restore_that_does_not_read_back_is_reported", "pci_resources::tests::decode_stays_off_when_the_bar_does_not_restore", "pci_resources::tests::every_failure_after_the_first_write_restores_the_function"],
    "absd_mutant_acpi_s5_method_ignored": ["acpi_s5::tests::a_method_named_s5_anywhere_refuses_every_name", "acpi_s5::tests::definitions_that_would_need_evaluation_refuse_by_name"],
    "absd_mutant_acpi_s5_package_suffix": ["acpi_s5::tests::a_package_must_end_where_its_length_ends"],
    "absd_mutant_acpi_s5_ssdt_method_ignored": ["acpi_s5::tests::a_method_s5_in_an_ssdt_refuses_the_dsdt_name"],
    "absd_mutant_acpi_s5_prefix_forms": ["acpi_s5::tests::every_name_string_form_of_s5_is_decoded"],
    # Intel PCH Ethernet bring-up (docs/hardware/INTEL-PCH-ETHERNET.md), recorded 2026-12-03.
    "absd_mutant_i219_tx_fault_as_collision": ["i219_ring::tests::collisions_at_half_duplex_are_not_faults_and_underruns_always_are", "i219_ring::tests::completion_requires_dd_and_reports_transmission_errors", "i219_ring::tx_tests::an_errored_done_bit_is_counted_then_disables", "i219_ring::tx_tests::an_errored_done_bit_is_done_and_kept_for_the_driver"],
    "absd_mutant_i219_reset_block_cached": ["i219::tests::a_block_that_appears_mid_attempt_holds_back_each_later_site", "i219::tests::a_block_that_lifts_after_the_first_wait_gets_the_full_path"],
    "absd_mutant_i219_toggle_left_low": ["i219::tests::a_clock_failure_while_lanphypc_is_low_still_releases_the_pin"],
    "absd_mutant_i219_diagnostic_read_fatal": ["i219::tests::diagnostic_phy_reads_are_not_fatal_and_skip_ulp_where_there_is_none"],
    "absd_mutant_i219_management_kept": ["i219::tests::management_filters_and_driver_loaded_are_given_back"],
    "absd_mutant_i219_record_printed_late": ["i219::tests::the_record_is_on_the_screen_before_the_first_write_and_failures_are_fenced"],
    "absd_mutant_i219_flash_write_cycle": ["i219::tests::flash_cycles_are_reads_and_the_data_register_is_never_written"],
    "absd_mutant_i219_flush_without_dma_policy": ["i219::tests::a_flush_without_containment_is_refused_with_no_write_and_no_arming"],
    "absd_mutant_i219_fw_mode_ignored": ["i219::tests::running_firmware_adds_only_the_pass_through_writes", "i219::tests::the_firmware_decision_is_the_reference_decision"],
    "absd_mutant_i219_failure_keeps_master": ["i219_pci::tests::the_fence_clears_bus_mastering_and_reports_a_stuck_bit"],
    "absd_mutant_i219_reset_block_read_once": ["i219::tests::a_lasting_reset_block_resets_the_mac_alone_and_writes_no_phy_register", "i219::tests::a_reset_block_that_clears_within_the_bounded_wait_changes_no_write"],
    "absd_mutant_i219_d0_without_delay": ["i219_pci::tests::a_function_reset_by_waking_gets_its_bar_back_before_decode", "i219_pci::tests::a_function_that_will_not_wake_or_a_dead_clock_is_refused", "i219_pci::tests::a_sleeping_function_is_woken_waited_for_and_read_back"],
    "absd_mutant_i219_ulp_withdraw_before_done": ["i219::tests::a_firmware_ulp_exit_that_never_completes_is_bounded_and_noted", "i219::tests::firmware_undoes_ulp_by_request_wait_then_withdrawal"],
    "absd_mutant_i219_toggle_despite_block": ["i219::tests::a_blocked_reset_with_an_unanswering_phy_refuses_without_the_toggle"],
    "absd_mutant_i219_gigabit_values_at_any_speed": ["i219::tests::a_ten_half_link_is_configured_by_exactly_these_writes", "i219::tests::each_negotiated_speed_and_duplex_gets_its_own_reference_values"],
    # Revision 4 (review of 05eb19e2..8fb7fdee), recorded 2026-12-04.
    "absd_mutant_i219_oem_restart_despite_block": ["i219::tests::a_block_that_arrives_during_the_nvm_reads_holds_back_the_restart_and_copper_setup"],
    "absd_mutant_i219_copper_despite_block": ["i219::tests::a_block_that_arrives_during_the_nvm_reads_holds_back_the_restart_and_copper_setup"],
    "absd_mutant_i219_flush_arm_unread": ["i219::tests::a_flush_needs_bus_mastering_read_back_after_the_arming"],
    "absd_mutant_i219_flush_unverified": ["i219::tests::a_flush_that_leaves_the_state_pending_withholds_the_reset"],
    "absd_mutant_i219_rx_gate_left": ["i219::tests::a_failed_standard_frame_restore_still_withdraws_the_receive_gate"],
    "absd_mutant_i219_late_completion_current_duplex": ["i219_ring::tx_tests::a_late_completion_is_judged_by_the_duplex_it_was_posted_at", "i219_ring::tx_tests::the_posted_duplex_is_carried_to_the_next_port"],
    "absd_mutant_i219_flash_bar_not_restored": ["i219_pci::tests::a_lynx_point_function_reset_by_waking_gets_its_flash_bar_back"],
    "absd_mutant_i219_admission_despite_pending_flush": ["i219_pci::tests::a_pending_flush_that_cannot_be_armed_gets_no_admission_write"],
    "absd_mutant_i219_fence_before_idle": ["i219::tests::the_record_is_on_the_screen_before_the_first_write_and_failures_are_fenced"],
    # The binding planner as the source of arming decisions (docs/GENERIC-X86.md, "Migration"); recorded at 9ddd7d39.
    "absd_mutant_bind_arm_despite_refuse": ["bind_admit::tests::a_default_boot_binds_no_physical_storage", "bind_admit::tests::a_migrated_row_arms_exactly_when_the_planner_binds", "bind_admit::tests::the_printed_plan_and_the_arming_decision_agree"],
    "absd_mutant_bind_fallback_uncontained": ["bind_admit::tests::nothing_arms_bare_because_containment_was_unavailable", "bind_plan::tests::nothing_falls_back_to_uncontained_when_containment_is_unavailable"],
    "absd_mutant_bind_selection_without_profile": ["bind_admit::tests::hostile_request_words_refuse_the_boot_by_name", "bind_admit::tests::physical_devices_arm_only_selected_inside_the_profile", "bind_plan::tests::an_uncontained_device_binds_only_with_the_profile_and_its_own_selection"],
    "absd_mutant_bind_dev_counted_contained": ["bind_admit::tests::the_development_profile_binds_the_emulated_devices_host_mediated", "bind_plan::tests::qemu_q35_is_the_development_profile_host_mediated_never_contained"],
    "absd_mutant_bind_bm_clear_skipped": ["bind_admit::tests::an_unconfirmed_stop_never_clears", "bind_admit::tests::firmware_masters_are_cleared_only_after_their_stop_sequence"],
    # Conditional quiesce and the dev-vm profile (owner rulings 2026-12-03); bind-migrate revision 2.
    "absd_mutant_bind_bridge_cleared": ["bind_admit::tests::firmware_masters_are_cleared_only_after_their_stop_sequence", "bind_admit::tests::no_unresolved_function_is_ever_written"],
    # Composition: since H30 the 0C0330h xHCI has a stop sequence; only an
    # older USB controller (the EHCI at 00:1d.0) reaches this mutant.
    "absd_mutant_bind_usb_cleared": ["bind_admit::tests::no_unresolved_function_is_ever_written"],
    "absd_mutant_bind_clear_unresolved": ["bind_admit::tests::no_unresolved_function_is_ever_written"],
    "absd_mutant_bind_hypervisor_alone": ["bind_admit::tests::the_hypervisor_bit_alone_binds_nothing", "bind_plan::tests::the_development_profile_needs_the_word_a_hypervisor_and_an_emulated_identity"],
    "absd_mutant_bind_quiesce_amdvi": ["bind_admit::tests::the_quiesce_never_runs_in_survey_contain_or_amdvi_boots"],
    "absd_mutant_bind_selection_unchecked": ["bind_admit::tests::a_raid_mode_controller_is_refused_by_the_plan", "bind_admit::tests::a_selection_must_describe_the_machine"],
    "absd_mutant_bind_facts_absent_arms": ["bind_admit::tests::physical_devices_arm_only_selected_inside_the_profile"],
    # Independent review R2 (bind-migrate revision 3): the review's dispositions, and the automatic contained binding.
    "absd_mutant_bind_witness_without_profile": ["dma_policy::tests::rtl8125_arms_only_with_the_vm_envelope_token"],
    "absd_mutant_bind_emulated_identity_arms": ["bind_plan::tests::a_contained_path_driver_arms_uncontained_only_by_exact_selection"],
    "absd_mutant_bind_profile_skips_automatic": ["bind_admit::tests::the_automatic_path_contains_what_the_line_starts", "bind_admit::tests::a_selection_is_an_exception_beside_automatic_containment"],
    "absd_mutant_bind_rst_raid_stopped": ["bind_admit::tests::an_rst_raid_controller_presenting_as_ahci_is_never_stopped"],
    "absd_mutant_bind_nvme_no_shutdown": ["device_stop::tests::nvme_shuts_down_then_disables_and_waits_for_ready_to_clear"],
    "absd_mutant_bind_clear_assumed_idle": ["bind_admit::tests::only_a_device_reported_idle_clears_bus_master", "bind_admit::tests::a_master_no_driver_took_is_decided_again"],
    "absd_mutant_bind_rtl8125_oob_ignored": ["rtl8125::tests::the_unbound_stop_checks_chip_and_management_mode_first"],
    "absd_mutant_bind_ahci_one_write": ["device_stop::tests::ahci_clears_fre_only_after_the_engine_stopped"],
    "absd_mutant_bind_contained_unchecked": ["bind_plan::tests::a_parsed_ivrs_alone_contains_nothing"],
    "absd_mutant_bind_contain_word_widens": ["bind_admit::tests::the_contain_word_never_widens_the_plan"],
    "absd_mutant_bind_contained_without_domain": ["bind_admit::tests::nothing_arms_bare_because_containment_was_unavailable"],
    "absd_mutant_bind_auto_fallback_uncontained": ["bind_plan::tests::a_parsed_ivrs_alone_contains_nothing"],
    "absd_mutant_bind_contained_counts_released": ["dma_policy::tests::contained_counts_only_live_domains"],
    "absd_mutant_bind_ambiguous_first": ["bind_admit::tests::two_containable_controllers_are_named_not_guessed"],
    "absd_mutant_bind_auto_unstarted": ["bind_admit::tests::the_automatic_path_contains_what_the_line_starts"],
    "absd_mutant_bind_failed_unit_contained": ["bind_admit::tests::a_failed_unit_hands_the_masters_to_the_conditional_quiesce"],
    "absd_mutant_bind_i219_amt_ignored": ["i219::tests::the_driver_and_the_stop_agree_on_me_ownership", "device_stop::tests::i219_drains_only_when_firmware_does_not_own_it"],
    # VT-d (#117), recorded 2026-12-03 on lane/vtd-117-20261203.
    "absd_mutant_dmar_skip_checksum": ["dmar::tests::header_refusals"],
    "absd_mutant_dmar_scope_overrun": ["dmar::tests::scope_paths_cannot_leave_their_structure"],
    "absd_mutant_dmar_include_all_anywhere": ["dmar::tests::include_all_is_single_last_and_lists_no_pci_scope"],
    "absd_mutant_dmar_overlap_ignored": ["dmar::tests::unit_refusals"],
    "absd_mutant_dmar_duplicate_scope": ["dmar::tests::one_subject_is_named_by_one_unit"],
    "absd_mutant_vtd_include_all_wins": ["vtd::select::tests::an_explicit_scope_wins_over_include_all"],
    "absd_mutant_vtd_graphics_enabled": ["vtd::select::tests::the_client_plan_leaves_graphics_alone_and_keeps_the_usb_region"],
    "absd_mutant_vtd_deviations_ignored": ["vtd::select::tests::a_table_with_deviations_is_not_used"],
    "absd_mutant_vtd_rmrr_target_mapped": ["vtd::select::tests::a_target_with_a_region_or_behind_the_graphics_unit_is_refused"],
    "absd_mutant_vtd_rmrr_any_memory": ["vtd::select::tests::a_kept_region_must_be_reserved_memory_and_name_endpoints"],
    "absd_mutant_vtd_takeover": ["vtd::select::tests::unit_states_and_capabilities_that_refuse"],
    "absd_mutant_vtd_three_level_only": ["vtd::select::tests::the_client_unit_needs_four_levels_and_the_q35_unit_three"],
    "absd_mutant_vtd_backend_both": ["vtd::select::tests::the_backend_follows_the_one_table_present"],
    "absd_mutant_vtd_granularity_unchecked": ["vtd::unit::tests::each_step_that_does_not_complete_refuses_by_name_inside_the_bound"],
    "absd_mutant_vtd_stale_faults_ignored": ["vtd::unit::tests::what_firmware_left_in_the_fault_log_is_cleared_before_translation"],
    "absd_mutant_vtd_enable_before_invalidate": ["vtd::unit::tests::each_step_that_does_not_complete_refuses_by_name_inside_the_bound", "vtd::unit::tests::the_enable_sequence_is_mask_root_invalidate_then_translate"],
    "absd_mutant_vtd_iova_unbounded": ["vtd::unit::tests::mapping_and_attachment_refusals"],
    "absd_mutant_vtd_present_first": ["vtd::unit::tests::the_present_bit_is_the_last_thing_written"],
    # VT-d containment (#117), recorded 2026-12-03 on lane/vtd-contain-20261203: the session over every unit,
    # queued invalidation, the extended driver names and the VT-d target scope.
    "absd_mutant_vtd_queue_fault_ignored": ["vtd::operator::tests::a_failed_step_turns_off_everything_this_boot_turned_on", "vtd::operator::tests::a_unit_that_stops_completing_invalidations_is_lost_and_grants_nothing"],
    "absd_mutant_vtd_wait_unchecked": ["vtd::operator::tests::a_failed_step_turns_off_everything_this_boot_turned_on", "vtd::operator::tests::a_unit_that_stops_completing_invalidations_is_lost_and_grants_nothing"],
    "absd_mutant_vtd_admit_lazily": ["vtd::operator::tests::a_unit_firmware_left_enabled_refuses_the_boot_before_any_write"],
    "absd_mutant_vtd_enable_before_tables": ["vtd::operator::tests::tables_are_complete_before_translation_and_every_other_requester_is_blocked"],
    "absd_mutant_vtd_no_rollback": ["vtd::operator::tests::a_failed_step_turns_off_everything_this_boot_turned_on"],
    "absd_mutant_vtd_grant_device_wide": ["vtd::operator::tests::a_grant_reaches_exactly_its_pages_and_only_from_its_function"],
    "absd_mutant_vtd_revoke_no_invalidate": ["vtd::operator::tests::a_revoked_target_reaches_nothing_even_through_what_the_unit_cached"],
    "absd_mutant_vtd_skip_idle_unit": ["vtd::operator::tests::every_enabled_unit_blocks_its_requesters_whether_or_not_it_has_a_target"],
    "absd_mutant_contain_extended_anywhere": ["dma_contain::tests::extended_names_mean_the_same_on_every_backend"],
    "absd_mutant_vtd_scope_any_identity": ["vtd::scope::tests::each_name_admits_its_kind_of_function_and_no_other"],
    "absd_mutant_vtd_scope_bridge_ignored": ["vtd::scope::tests::below_bus_zero_the_function_must_be_alone_under_a_root_port"],
    # VT-d revision 2 (review 2026-12-03 and the owner's RMRR rule).
    "absd_mutant_vtd_rmrr_dropped": ["vtd::select::tests::no_reserved_region_is_ever_dropped_from_a_plan"],
    "absd_mutant_dmar_scope_reserved_ignored": ["dmar::tests::reserved_fields_and_order_are_deviations_not_silence"],
    "absd_mutant_dmar_include_all_pci_scope": ["dmar::tests::include_all_is_single_last_and_lists_no_pci_scope"],
    "absd_mutant_vtd_uncovered_ignored": ["vtd::select::tests::two_claims_no_claim_and_unwalkable_scopes_refuse", "vtd::select::tests::explicit_scopes_leaving_a_function_uncovered_refuse_it_by_name", "vtd::select::tests::explicit_scopes_covering_every_present_function_plan", "vtd::select::tests::explicit_coverage_fails_closed_on_what_it_cannot_enumerate"],
    "absd_mutant_vtd_graphics_covers_any": ["vtd::select::tests::explicit_scopes_leaving_a_function_uncovered_refuse_it_by_name"],
    "absd_mutant_vtd_hotplug_unchecked": ["vtd::select::tests::explicit_coverage_fails_closed_on_what_it_cannot_enumerate"],
    "absd_mutant_vtd_display_refused": ["vtd::select::tests::a_display_master_behind_an_enabled_unit_is_blocked_not_refused"],
    "absd_mutant_vtd_display_with_target": ["vtd::select::tests::a_display_master_behind_an_enabled_unit_is_blocked_not_refused", "vtd::select::tests::an_inherited_master_behind_an_enabled_unit_is_refused_unless_kept_or_untouched"],
    "absd_mutant_inject_in_production": ["dma_contain::tests::an_injection_is_read_only_in_a_fixture_build"],
    "absd_mutant_vtd_rwbf_admitted": ["vtd::operator::tests::a_unit_needing_write_buffer_flushes_refuses_the_boot_before_any_write", "vtd::select::tests::a_unit_that_needs_its_write_buffer_flushed_is_refused"],
    "absd_mutant_vtd_rmrr_device_memory": ["vtd::select::tests::a_kept_region_over_device_memory_refuses_the_plan"],
    "absd_mutant_vtd_protected_memory_ignored": ["vtd::select::tests::unit_states_and_capabilities_that_refuse"],
    "absd_mutant_vtd_queue_in_caching_mode": ["vtd::operator::tests::a_caching_mode_unit_keeps_the_register_interface_though_it_offers_a_queue"],
    "absd_mutant_vtd_overflow_not_terminal": ["vtd::service::tests::a_one_record_unit_behind_a_noisy_master_cannot_hide_a_target_fault", "vtd::service::tests::any_dropped_fault_record_is_terminal"],
    "absd_mutant_vtd_grant_over_tables": ["vtd::service::tests::a_grant_never_names_a_held_frame_the_canary_or_another_targets_page"],
    "absd_mutant_vtd_detach_high_first": ["vtd::unit::tests::the_present_bit_is_the_last_thing_written"],
    "absd_mutant_vtd_command_carries_one_shot": ["vtd::operator::tests::a_grant_reaches_exactly_its_pages_and_only_from_its_function", "vtd::unit::tests::the_enable_sequence_is_mask_root_invalidate_then_translate"],
    "absd_mutant_vtd_remap_allowed": ["vtd::unit::tests::mapping_and_attachment_refusals"],
    "absd_mutant_vtd_fault_not_cleared": ["vtd::operator::tests::a_fault_is_recorded_attributed_and_cleared", "vtd::unit::tests::fault_records_are_read_cleared_and_overflow_is_kept"],
    "absd_mutant_vtd_context_overwritten": ["vtd::unit::tests::mapping_and_attachment_refusals"],
    "absd_mutant_vtd_root_readback_unchecked": ["vtd::unit::tests::each_step_that_does_not_complete_refuses_by_name_inside_the_bound"],
    "absd_mutant_vtd_queue_fault_unit_kept": ["vtd::operator::tests::a_unit_that_stops_completing_invalidations_is_lost_and_grants_nothing"],
    "absd_mutant_vtd_fault_any_grant": ["vtd::operator::tests::a_fault_is_recorded_attributed_and_cleared"],
    "absd_mutant_vtd_register_range_unchecked": ["vtd::select::tests::unit_states_and_capabilities_that_refuse"],
    "absd_mutant_vtd_found_queue_admitted": ["vtd::operator::tests::a_unit_firmware_left_enabled_refuses_the_boot_before_any_write", "vtd::select::tests::unit_states_and_capabilities_that_refuse"],
    "absd_mutant_vtd_found_remapping_admitted": ["vtd::operator::tests::a_unit_firmware_left_enabled_refuses_the_boot_before_any_write", "vtd::select::tests::unit_states_and_capabilities_that_refuse"],
    "absd_mutant_vtd_closed_rwbf_admitted": ["vtd::tests::unsupported_width_domain_and_register_extents_refuse"],
    "absd_mutant_vtd_both_routed_amd": ["vtd::select::tests::the_route_sends_both_tables_to_the_vtd_refusal_and_the_rest_to_amd_vi"],
    # Codex vtd-117 findings against vtd-contain (2026-12-03).
    "absd_mutant_dmar_other_structure_unchecked": ["dmar::tests::later_structures_are_refused_below_their_fixed_part_or_with_broken_scopes"],
    "absd_mutant_vtd_unknown_structure_planned": ["vtd::select::tests::a_census_plan_refuses_unknown_structures_unwalkable_and_overlapping_scopes"],
    "absd_mutant_vtd_scopes_checked_lazily": ["vtd::select::tests::a_census_plan_refuses_unknown_structures_unwalkable_and_overlapping_scopes"],
    "absd_mutant_vtd_afl_admitted": ["vtd::select::tests::a_unit_with_advanced_fault_logging_on_is_refused"],
    "absd_mutant_dmar_nested_range_unchecked": ["dmar::tests::a_bridge_wider_than_its_parent_or_an_endpoint_at_a_bridge_does_not_resolve", "vtd::select::tests::a_bridge_region_is_refused_whatever_unit_governs_the_bridge"],
    "absd_mutant_dmar_endpoint_bridge_accepted": ["dmar::tests::a_bridge_wider_than_its_parent_or_an_endpoint_at_a_bridge_does_not_resolve", "vtd::select::tests::a_bridge_region_is_refused_whatever_unit_governs_the_bridge"],
    "absd_mutant_vtd_rmrr_alias_ignored": ["vtd::select::tests::an_endpoint_region_behind_a_pci_bridge_is_kept_for_the_identity_the_unit_sees", "vtd::select::tests::no_reserved_region_is_ever_dropped_from_a_plan", "vtd::operator::tests::a_region_behind_a_pci_bridge_reaches_its_device_under_the_bridge_alias"],
    "absd_mutant_vtd_noncoherent_unflushed": ["vtd::operator::tests::a_unit_that_does_not_snoop_finds_every_table_write_in_ram_before_it_looks"],
    "absd_mutant_vtd_unit_beyond_cpu_width": ["vtd::select::tests::a_unit_window_above_the_cpu_address_width_is_refused_before_it_is_mapped"],
    "absd_mutant_vtd_terminal_contexts_kept": ["vtd::operator::tests::a_fault_overflow_withdraws_every_grant_even_where_bus_mastering_stays_on"],
    "absd_mutant_vtd_inherited_master_admitted": ["vtd::select::tests::an_inherited_master_behind_an_enabled_unit_is_refused_unless_kept_or_untouched"],
    # Lane xhci-contain-20261203 (recorded at its WIP over ef1053e3, test host): the quiescence path and the xHCI grant.
    "absd_mutant_quiesce_skip_handoff": ["xhci_quiesce::tests::contradictory_or_stuck_handoffs_are_unresolved_untouched", "xhci_quiesce::tests::firmware_that_never_releases_is_retained_and_untouched", "xhci_quiesce::tests::firmware_that_releases_hands_over_before_any_controller_write", "xhci_quiesce::tests::ownership_lost_before_the_halt_stops_the_sequence", "xhci_quiesce::tests::unbound_clears_bus_mastering_only_after_the_halt_is_read", "xhci_quiesce::tests::unbound_leaves_everything_it_could_not_quiesce"],
    "absd_mutant_quiesce_touch_unresolved": ["xhci_quiesce::tests::a_controller_that_never_halts_is_unresolved_after_one_write", "xhci_quiesce::tests::a_stalled_clock_is_not_a_completed_wait", "xhci_quiesce::tests::unbound_leaves_everything_it_could_not_quiesce"],
    "absd_mutant_quiesce_bme_before_halt": ["xhci_quiesce::tests::unbound_clears_bus_mastering_only_after_the_halt_is_read", "xhci_quiesce::tests::unbound_leaves_everything_it_could_not_quiesce"],
    "absd_mutant_xhci_grant_missing_structure": ["xhci_grant::tests::every_structure_has_the_least_access_its_role_needs", "xhci_grant::tests::the_grant_is_exactly_the_driver_pages_and_the_scratchpads_asked_for", "xhci_grant::tests::the_operator_admits_a_full_xhci_grant_and_nothing_larger"],
    "absd_mutant_xhci_grant_extra_page": ["xhci_grant::tests::the_grant_is_exactly_the_driver_pages_and_the_scratchpads_asked_for"],
    # Lane xhci-contain-20261203 review r1.
    "absd_mutant_xhci_contain_keep_custody": ["amdvi::scope::tests::a_failure_after_the_take_hands_custody_back"],
    "absd_mutant_xhci_quarantine_retires": ["xhci_contain::tests::only_the_drivers_own_quarantine_retires_the_target"],
    "absd_mutant_xhci_quarantine_clears_bme": ["xhci_contain::tests::a_driver_quarantine_blocks_at_the_iommu_and_keeps_bus_mastering"],
    "absd_mutant_xhci_probe_unreachable": ["xhci_contain::tests::a_fault_during_enumeration_reaches_a_halt"],
    "absd_mutant_xhci_probe_stop_cleared_early": ["xhci_contain::tests::a_revocation_while_the_probe_holds_it_halts_once_through_the_saved_handle"],
    "absd_mutant_xhci_probe_ignores_revoked": ["xhci_contain::tests::a_revocation_while_the_probe_holds_it_halts_once_through_the_saved_handle"],
    "absd_mutant_xhci_clear_before_disable": ["xhci_slots::tests::stops_each_endpoint_and_confirms_disable_before_clear_zero_and_reuse"],
    "absd_mutant_xhci_reuse_unconfirmed_slot": ["xhci_slots::tests::stops_each_endpoint_and_confirms_disable_before_clear_zero_and_reuse"],
    "absd_mutant_xhci_route_first_slot": ["xhci_slots::tests::transfer_uses_its_slot_and_configured_endpoint"],
    "absd_mutant_xhci_ignore_slot_generation": ["xhci_slots::tests::stops_each_endpoint_and_confirms_disable_before_clear_zero_and_reuse"],
    "absd_mutant_xhci_omit_last_slot": ["xhci_grant::tests::the_initial_grant_covers_four_slot_page_sets"],
    "absd_mutant_xhci_grant_roles_swapped": ["xhci_grant::tests::the_grant_follows_the_structures_the_driver_actually_allocated"],
    # Lane nvme-contain-20261203: the NVMe grant, its bring-up order, and its planner row.
    "absd_mutant_nvme_grant_missing_structure": ["nvme_grant::tests::the_grant_is_exactly_the_structures_the_driver_hands_the_controller"],
    "absd_mutant_nvme_grant_extra_page": ["nvme_grant::tests::the_grant_is_exactly_the_structures_the_driver_hands_the_controller"],
    "absd_mutant_nvme_contain_bme_before_disable": ["nvme_contain::tests::bus_mastering_never_precedes_the_controller_disable"],
    "absd_mutant_nvme_contain_fallback_uncontained": ["nvme_contain::tests::a_refused_domain_never_falls_back_to_an_uncontained_arm"],
    "absd_mutant_nvme_contain_counts_not_live": ["nvme_contain::tests::only_a_live_domain_is_reported_or_counted_as_contained"],
    "absd_mutant_bind_nvme_bare_beside_backend": ["bind_admit::tests::a_default_boot_binds_the_nvme_contained_under_amd_vi", "bind_plan::tests::an_nvme_binds_contained_by_default_under_amd_vi"],
    "absd_mutant_vtd_graphics_dependence_ignored": ["vtd::select::tests::a_graphics_unit_is_left_untouched_only_when_independent_of_the_enabled_units"],
    # Lane nvme-contain-20261203 revision 2 (Kimi r1a/r1b).
    "absd_mutant_nvme_contain_r4_on_lost_unit": ["nvme_contain::tests::r4_runs_only_on_a_usable_unit_after_a_settled_block", "nvme_contain::tests::every_end_is_one_of_three_reported_outcomes"],
    "absd_mutant_nvme_contain_r4_unsettled": ["nvme_contain::tests::r4_runs_only_on_a_usable_unit_after_a_settled_block", "nvme_contain::tests::every_end_is_one_of_three_reported_outcomes"],
    "absd_mutant_nvme_outcome_unconfirmed_stopped": ["nvme_contain::tests::every_end_is_one_of_three_reported_outcomes"],
    "absd_mutant_bind_nvme_plan_ignores_disk": ["bind_plan::tests::the_plan_leaves_the_nvme_out_beside_another_disk"],
    "absd_mutant_disk_select_ignores_virtio": ["disk_select::tests::each_disk_word_names_its_disk_in_the_block_probes_order", "bind_plan::tests::the_plan_leaves_the_nvme_out_beside_another_disk"],
    "absd_mutant_bind_nvme_auto_unstarted": ["bind_admit::tests::a_default_boot_binds_the_nvme_contained_under_amd_vi"],
    "absd_mutant_bind_contain_boot_unasked": ["bind_admit::tests::a_contain_boot_starts_only_the_drivers_it_contains"],
    "absd_mutant_bind_enable_unlatched": ["amdvi::tests::a_unit_is_enabled_only_when_its_control_reads_back_enabled"],
    "absd_mutant_bind_auto_over_live_master": ["bind_admit::tests::entry_waits_for_every_firmware_master"],
    "absd_mutant_bind_cleanup_clears_refused": ["ahci_command::tests::a_refused_contained_controller_keeps_its_bus_mastering"],
    "absd_mutant_bind_ahci_pending_ignored": ["device_stop::tests::an_ahci_with_commands_outstanding_is_left_as_found"],
    "absd_mutant_bind_announce_without_refusal": ["bind_admit::tests::the_refusal_is_announced_before_the_stop"],
    # Composition generic-contain-compose-20261204: xhci-contain's non-binding as the xhci row's stop (bind-migrate H30).
    "absd_mutant_bind_xhci_stop_unquiesced": ["xhci_quiesce::tests::only_a_quiesced_non_binding_is_a_confirmed_stop"],
    "absd_mutant_bind_contain_claim_any": ["bind_admit::tests::a_contain_boot_claims_only_the_named_function"],
    "absd_mutant_bind_path_ambiguous": ["amdvi::scope::tests::an_ambiguous_or_indirect_upstream_path_refuses", "vtd::scope::tests::below_bus_zero_the_function_must_be_alone_under_a_root_port"],
    "absd_mutant_bind_entry_facts_partial": ["bind_admit::tests::entry_waits_for_every_firmware_master"],
    "absd_mutant_bind_target_left_running": ["bind_admit::tests::the_quiesce_stops_a_contain_target_before_entry"],
    "absd_mutant_bind_rtl8125_fence_first": ["rtl8125::tests::the_attach_fences_only_an_identified_chip_firmware_released"],
    "absd_mutant_bind_nvme_fatal_masked": ["device_stop::tests::nvme_judges_the_whole_status_it_waited_for"],
    "absd_mutant_bind_nvme_bme_first": ["device_stop::tests::a_selected_nvme_keeps_bus_access_until_it_is_shut_down"],
    "absd_mutant_dmar_start_bus_unbounded": ["dmar::tests::a_scope_starting_below_the_root_keeps_its_ancestors_bound"],
    "absd_mutant_vtd_failed_revoke_uncounted": ["vtd::operator::tests::a_revocation_the_unit_did_not_confirm_is_never_reported_withdrawn"],
    "absd_mutant_vtd_writeback_unchecked": ["vtd::operator::tests::a_unit_that_does_not_snoop_is_refused_where_the_processor_cannot_write_back"],
    "absd_mutant_vtd_shared_requester_unchecked": ["vtd::select::tests::a_requester_shared_by_functions_with_different_regions_is_refused"],
    "absd_mutant_vtd_graphics_alias_unchecked": ["vtd::select::tests::a_graphics_unit_is_left_untouched_only_when_independent_of_the_enabled_units"],
    "absd_mutant_vtd_named_inherited_quiesced": ["vtd::select::tests::an_inherited_master_behind_an_enabled_unit_is_refused_unless_kept_or_untouched"],
    "absd_mutant_bind_acs_ignored": ["amdvi::scope::tests::peer_routing_must_be_verified_on_the_root_port"],
    "absd_mutant_bind_acs_unlatched": ["amdvi::scope::tests::peer_routing_must_be_verified_on_the_root_port"],
    "absd_mutant_bind_nvme_final_fatal_masked": ["device_stop::tests::nvme_refuses_a_fatal_sample_at_the_final_wait"],
    "absd_mutant_bind_screen_held": ["bind_admit::tests::the_screen_shows_each_stop_before_its_first_write"],
    "absd_mutant_vtd_failed_grant_uncounted": ["vtd::operator::tests::a_grant_the_unit_did_not_confirm_is_never_reported_withdrawn"],
    "absd_mutant_vtd_phantom_ignored": ["vtd::select::tests::phantom_functions_widen_a_requester_scope_or_the_plan_refuses"],
    # Lane generic-contain-consolidate-20261204: the one stop authority, one mutant per stop path.
    "absd_mutant_stop_ahci_revoke": ["stop_authority::tests::ahci_revoke_needs_settlement"],
    "absd_mutant_stop_ahci_terminal": ["stop_authority::tests::ahci_terminal_needs_settlement"],
    "absd_mutant_stop_ahci_withdraw": ["stop_authority::tests::ahci_withdraw_needs_settlement"],
    "absd_mutant_stop_ahci_retire": ["stop_authority::tests::ahci_retire_needs_settlement"],
    "absd_mutant_stop_ahci_probe_failure": ["stop_authority::tests::ahci_probe_failure_needs_settlement"],
    "absd_mutant_stop_ahci_exit": ["stop_authority::tests::ahci_exit_needs_settlement"],
    "absd_mutant_stop_nvme_revoke": ["stop_authority::tests::nvme_revoke_needs_settlement"],
    "absd_mutant_stop_nvme_terminal": ["stop_authority::tests::nvme_terminal_needs_settlement"],
    "absd_mutant_stop_nvme_abandon": ["stop_authority::tests::nvme_abandon_needs_settlement"],
    "absd_mutant_stop_nvme_exit": ["stop_authority::tests::nvme_exit_needs_settlement"],
    "absd_mutant_stop_rtl8125_revoke": ["stop_authority::tests::rtl8125_revoke_needs_settlement"],
    "absd_mutant_stop_rtl8125_terminal": ["stop_authority::tests::rtl8125_terminal_needs_settlement"],
    "absd_mutant_stop_rtl8125_fault": ["stop_authority::tests::rtl8125_fault_needs_settlement"],
    "absd_mutant_stop_rtl8125_exit": ["stop_authority::tests::rtl8125_exit_needs_settlement"],
    "absd_mutant_stop_xhci_revoke": ["stop_authority::tests::xhci_revoke_needs_settlement"],
    "absd_mutant_stop_xhci_terminal": ["stop_authority::tests::xhci_terminal_needs_settlement"],
    "absd_mutant_stop_xhci_release": ["stop_authority::tests::xhci_release_needs_settlement"],
    "absd_mutant_stop_xhci_quarantine": ["stop_authority::tests::xhci_quarantine_needs_settlement"],
    "absd_mutant_stop_xhci_exit": ["stop_authority::tests::xhci_exit_needs_settlement"],
    "absd_mutant_stop_i219_revoke": ["stop_authority::tests::i219_revoke_needs_settlement"],
    "absd_mutant_stop_i219_terminal": ["stop_authority::tests::i219_terminal_needs_settlement"],
    "absd_mutant_stop_i219_disable": ["stop_authority::tests::i219_disable_needs_settlement"],
    "absd_mutant_stop_i219_exit": ["stop_authority::tests::i219_exit_needs_settlement"],
    "absd_mutant_stop_e1000_disable": ["stop_authority::tests::e1000_disable_needs_settlement"],
    "absd_mutant_stop_e1000_exit": ["stop_authority::tests::e1000_exit_needs_settlement"],
    "absd_mutant_stop_virtio_failure": ["stop_authority::tests::virtio_failure_needs_settlement"],
    "absd_mutant_stop_virtio_exit": ["stop_authority::tests::virtio_exit_needs_settlement"],
    "absd_mutant_stop_xhci_shutdown": ["stop_authority::tests::xhci_shutdown_needs_settlement"],
    "absd_mutant_stop_xhci_qualify": ["stop_authority::tests::xhci_qualify_needs_settlement"],
    "absd_mutant_stop_ata_failure": ["stop_authority::tests::ata_failure_needs_settlement"],
    "absd_mutant_stop_udev_stop": ["stop_authority::tests::udev_stop_needs_settlement"],
    "absd_mutant_stop_sound_stop": ["stop_authority::tests::sound_stop_needs_settlement"],
    "absd_mutant_stop_vtd_oracle": ["stop_authority::tests::vtd_oracle_needs_settlement"],
    "absd_mutant_stop_oracle_revoke": ["stop_authority::tests::oracle_revoke_needs_settlement"],
    "absd_mutant_stop_clear_before_idle": ["stop_authority::tests::bus_mastering_is_cleared_only_after_a_confirmed_stop_under_enforcement"],
    "absd_mutant_stop_takeover_unowned": ["stop_authority::tests::a_takeover_needs_ownership_and_no_grant"],
    "absd_mutant_stop_takeover_clear_before_idle": ["stop_authority::tests::bus_mastering_is_cleared_only_after_a_confirmed_stop_under_enforcement"],
    # Lane generic-contain-consolidate-20261204: the I219 stop confirms its master drain.
    "absd_mutant_i219_stop_without_drain": ["i219::stop_tests::the_stop_confirms_the_master_drain_or_reports_none"],
    # Lane generic-contain-consolidate-20261204, audit #3: a release never lifts a revocation's fence.
    "absd_mutant_xhci_release_lifts_fence": ["xhci_contain::tests::a_release_never_lifts_a_revocations_fence"],
    # Lane generic-contain-consolidate-20261204, audit #5: a lost unit is reported as lost.
    "absd_mutant_contain_lost_reported_held": ["stop_authority::tests::a_lost_unit_is_never_reported_as_holding"],
    # Lane generic-contain-consolidate-20261204, audit #8: one AHCI identity rule.
    "absd_mutant_disk_select_ahci_identity_split": ["disk_select::tests::the_contain_check_and_the_plan_share_one_ahci_identity"],
    # Rebase onto W2 2e6ebada: the installer's disk is disk_select's value.
    "absd_mutant_install_disk_unresolved": ["dma_contain::tests::the_installer_disk_is_the_lines_one_resolved_selection"],
    # The pre-enable veto reads the snapshot's masters live.
    "absd_mutant_bind_veto_as_snapshot": ["bind_admit::tests::only_a_live_master_vetoes_the_unit_enable"],
    # Lane generic-contain-consolidate-20261204: VT-d requires root-port ACS.
    "absd_mutant_vtd_scope_acs_ignored": ["vtd::scope::tests::a_function_below_a_root_port_without_acs_redirect_is_refused"],
    # Lane generic-contain-consolidate-20261204, audit #13: the word before any reset.
    "absd_mutant_contain_target_unconsulted": ["dma_contain::tests::a_contain_boot_resolves_the_named_function_before_any_reset"],
    # Lane generic-contain-consolidate-20261204, audit #6: operator R1 closes the route.
    "absd_mutant_xhci_close_leaves_msix": ["xhci_irq::tests::the_operators_close_disables_msix_in_configuration_space_only"],
    # Lane generic-contain-consolidate-20261204, audit #7: no MMIO to an unanswering port.
    "absd_mutant_i219_writes_unanswering": ["i219::stop_tests::an_unanswering_port_is_not_written"],
    # Lane generic-contain-consolidate-20261204, Codex bind-migrate r3 #3: the attach stops an inherited master first.
    "absd_mutant_rtl8125_attach_unquiesced": ["rtl8125::tests::an_inherited_master_is_fenced_only_after_a_confirmed_stop"],
    # Lane generic-contain-consolidate-20261204, Codex bind-migrate r3 #5: reset before the clear.
    "absd_mutant_virtio_clear_before_reset": ["virtio_blk::tests::an_inherited_queue_is_reset_before_its_bus_mastering_is_cleared"],
    # Lane generic-contain-consolidate-20261204, Codex bind-migrate r3 #2: every function read live at entry.
    "absd_mutant_bind_entry_as_found_only": ["bind_admit::tests::entry_waits_for_every_firmware_master"],
    # Lane generic-contain-consolidate-20261204, Codex vtd-contain r4 #2: an RMRR master behind an enabled unit is refused.
    "absd_mutant_vtd_rmrr_master_admitted": ["vtd::select::tests::an_inherited_master_behind_an_enabled_unit_is_refused_unless_kept_or_untouched"],
    # Lane generic-smoke-fixes-20261204, D1: the xHCI the contain word names is handed over after its stop.
    "absd_mutant_bind_handover_kept": ["bind_admit::tests::the_xhci_the_contain_word_names_is_handed_over_after_its_stop"],
    # D2: a driver without a target is refused by the seam's contain gate, asked before its claim.
    "absd_mutant_bind_contain_seam_unasked": ["bind_admit::tests::a_driver_without_a_target_is_refused_by_the_seams_gate_before_its_claim"],
    # D3: a refused contain word says why containment cannot be had.
    "absd_mutant_bind_word_why_policy": ["bind_admit::tests::a_contain_word_without_a_usable_table_says_it_needs_containment", "bind_admit::tests::a_word_beyond_the_plan_names_the_plans_reason"],
    # D5: the edu ends its lifetime mastering behind its block (no confirmed stop, no clear).
    "absd_mutant_lifetime_wants_bme_clear": ["amdvi::lifecycle::tests::the_edu_ends_its_lifetime_mastering_behind_its_block"],
    # Codex review r1 #1: R3 on terminal, and its record
    "absd_mutant_terminal_r3_skipped": ["stop_authority::tests::the_terminal_transition_still_attempts_r3_on_every_live_grant"],
    "absd_mutant_r3_unconfirmed_recorded_blocked": ["stop_authority::tests::an_unconfirmed_block_is_never_recorded_as_blocked"],
    "absd_mutant_vtd_withdrawal_assumed_confirmed": ["vtd::operator::tests::a_terminal_withdrawal_is_recorded_as_the_unit_confirmed_it"],
    # Codex review r1 #2: AHCI engine stops under the token
    "absd_mutant_ahci_stop_before_token": ["ahci_command::tests::under_enforcement_no_engine_stop_precedes_the_token_and_no_page_is_reused"],
    "absd_mutant_ahci_probe_reuses_pages": ["ahci_command::tests::the_selected_disk_on_the_second_port_is_found_on_its_own_pages", "ahci_command::tests::a_port_with_no_set_left_is_refused_not_given_another_ports_pages"],
    # Codex review r1 #3: xHCI shutdown halt under a held permit
    "absd_mutant_xhci_halt_before_authority": ["xhci_contain::tests::the_runtime_halt_is_written_only_under_a_held_permit"],
    # Codex review r1 #4: the q35 fixture's custody
    "absd_mutant_vtd_fixture_settles_live": ["vtd::tests::the_fixture_never_settles_a_live_context"],
    # Codex review r1 #5: outcome (ii) named in its record
    "absd_mutant_r4_unconfirmed_recorded_confirmed": ["stop_authority::tests::outcome_two_names_the_confirmed_block_and_the_unconfirmed_stop"],
    # Codex review r2 (a) and the steward ruling 2026-12-05 on outcome (iii)
    "absd_mutant_overflow_marks_unit_lost": ["amdvi::tests::operator_policy::an_overflow_loses_records_and_the_unit_still_takes_commands"],
    "absd_mutant_grant_after_unit_loss": ["amdvi::tests::operator_policy::a_lost_unit_takes_no_new_grant"],
    "absd_mutant_quarantine_lifted_on_lost_unit": ["stop_authority::tests::every_page_ever_granted_behind_a_lost_unit_stays_quarantined"],
    # Codex review r2 (c)
    "absd_mutant_stop_token_not_rechecked": ["stop_authority::tests::a_token_whose_unit_was_lost_after_issue_settles_nothing"],
    # Codex review r2 (b)
    "absd_mutant_port_stop_without_custody": ["stop_authority::tests::a_candidate_port_stops_only_under_live_custody_on_its_own_set"],
    "absd_mutant_ahci_acquire_bare_stop": ["ahci_command::tests::under_enforcement_acquire_writes_no_bare_stop"],
    # Codex review r2 (e)
    "absd_mutant_ahci_fence_record_assumed_off": ["ahci_command::tests::records_say_what_the_readback_and_the_stop_showed"],
    "absd_mutant_ahci_release_recorded_unconfirmed": ["ahci_command::tests::records_say_what_the_readback_and_the_stop_showed"],
    # Codex review r2 (d)
    "absd_mutant_vtd_fixture_error_skips_withdrawal": ["vtd::tests::the_fixture_withdraws_a_live_context_before_any_stop"],
    # Codex review r3, condition 2: the device gate removed
    "absd_mutant_device_touch_ungated": ["stop_authority::tests::no_device_is_touched_once_its_unit_is_unusable"],
    # Codex review r3 #1: the check reads again after the loss
    "absd_mutant_check_reads_after_loss": ["amdvi::tests::operator_policy::the_check_reads_nothing_more_once_the_unit_is_unusable"],
    # Codex review r3 #2: the xHCI route closed in the device after the loss
    "absd_mutant_xhci_teardown_after_loss": ["xhci_contain::tests::a_lost_unit_tears_the_interrupt_down_on_the_kernel_side_only"],
    # Codex review r3 #3: the q35 error path
    "absd_mutant_vtd_fixture_reads_after_loss": ["vtd::tests::the_fixture_reads_its_device_only_after_a_confirmed_withdrawal"],
    "absd_mutant_vtd_invalidation_errors_collapsed": ["vtd::tests::an_invalidation_failure_is_recorded_as_the_unit_showed_it"],
    # Codex review r3, (e) wording
    "absd_mutant_ahci_bases_word_assumed": ["ahci_command::tests::a_stop_refused_only_by_custody_says_the_bases_were_restored"],
    # Codex review r3, quarantine note A
    "absd_mutant_xhci_scratchpads_exposed_at_install": ["xhci_grant::tests::a_grant_with_scratchpads_exposes_the_pool_before_any_install"],
    # Codex review r3, quarantine note C
    "absd_mutant_grant_outside_image_admitted": ["amdvi::tests::a_grant_page_outside_the_kernel_image_is_refused"],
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
    with tempfile.TemporaryDirectory(prefix="target-baseline-", dir=out) as target, log.open("w") as stream:
        env = {**os.environ, "CARGO_TARGET_DIR": target, "RUSTFLAGS": ""}
        rc = subprocess.run(["cargo", "test", "--lib", "--", *FILTERS], cwd=ROOT, env=env,
                            stdout=stream, stderr=subprocess.STDOUT).returncode
    verdict, detail = judge(log.read_text(errors="replace"), rc, [])
    if verdict != "SURVIVED":
        print(f"iommu-mutants: unmutated baseline {verdict}: {detail} ({log})", file=sys.stderr)
        return 1
    print(f"iommu-mutants: unmutated baseline passed ({detail})", flush=True)
    for name in names:
        log = out / f"{name}.log"
        with tempfile.TemporaryDirectory(prefix=f"target-{name}-", dir=out) as target, log.open("w") as stream:
            env = {**os.environ, "CARGO_TARGET_DIR": target, "RUSTFLAGS": f"--cfg {name}"}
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
