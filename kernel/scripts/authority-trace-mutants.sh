#!/bin/sh
# Authority-trace incarnation identity and incarnation-end closure (composition
# audit 2026-11-20 D1). Each mutant disables one half; the host suite must
# reject it for every end it reaches. Compilation failures never count.
set -eu
cd "$(dirname "$0")/.."
work=${ABSD_TRACE_MUTANT_DIR:-build/authority-trace-mutants}
mkdir -p "$work"
ends_all='UnclaimBeforeAttach RefusedAfterAttach AbortedStaged Exited Killed Faulted'
ends_drained='AbortedStaged Exited Killed Faulted'
run() {
    mutant=$1 test=$2 ends=$3 needle=$4
    log="$work/$mutant.log"
    if CARGO_TARGET_DIR="$work/target" RUSTFLAGS="--cfg $mutant" \
        cargo test --lib -p absd-kernel authority_trace >"$log" 2>&1; then
        echo "authority-trace-mutants: $mutant survived" >&2; exit 1
    fi
    grep -q '^test result: FAILED' "$log" || { echo "authority-trace-mutants: $mutant did not run" >&2; exit 1; }
    grep -qx "test authority_trace::tests::$test ... FAILED" "$log" ||
        { echo "authority-trace-mutants: $mutant escaped $test" >&2; exit 1; }
    for end in $ends; do
        grep -q "^$end: $needle" "$log" ||
            { echo "authority-trace-mutants: $mutant escaped end $end" >&2; exit 1; }
    done
    echo "AUTHORITY TRACE MUTANT REJECTED $mutant test=$test"
}
run absd_mutant_trace_pid_edges no_edge_links_across_a_pid_reuse_after_any_end "$ends_all" 'edge crossed the PID reuse'
run absd_mutant_trace_pid_query no_edge_links_across_a_pid_reuse_after_any_end "$ends_all" 'successor history'
run absd_mutant_trace_pid_query authorized_query_answers_for_the_current_incarnation_only '' ''
run absd_mutant_trace_keep_edges ending_an_incarnation_closes_its_open_edges "$ends_drained" 'closed 0'
run absd_mutant_trace_reclose ending_an_incarnation_closes_its_open_edges "$ends_drained" 'second end recorded true'
run absd_mutant_trace_reissue_incarnation no_edge_links_across_a_pid_reuse_after_any_end '' ''
run absd_mutant_trace_physical_order wrapped_check_links_the_newest_issue_of_a_repeated_handle '' ''
run absd_mutant_trace_physical_order wrapped_end_closes_the_newer_issue_of_a_repeated_handle '' ''
run absd_mutant_trace_skip_evicted ending_closes_a_traced_handle_whose_issue_was_evicted '' ''
run absd_mutant_trace_skip_evicted closing_a_traced_handle_whose_issue_was_evicted_marks_the_link_unknown '' ''
run absd_mutant_trace_wrap_sequence a_closure_beyond_the_reserve_is_reported_lost_and_never_wraps '' ''
run absd_mutant_trace_refuse_closures exhaustion_latches_ordinary_events_but_keeps_closing_edges '' ''
# Paged per-target answer and the pinned default ring (#161).
run absd_mutant_trace_page_ignored a_paged_answer_is_complete_at_every_boundary_count '' ''
run absd_mutant_trace_page_ignored a_target_that_fills_the_ring_is_answered_to_the_last_page '' ''
run absd_mutant_trace_page_newest_first ring_returns_only_the_last_sixteen_matching_events_in_order '' ''
run absd_mutant_trace_page_newest_first a_paged_answer_is_complete_at_every_boundary_count '' ''
run absd_mutant_trace_page_unbounded query_word_vectors_carry_the_page_above_the_landed_word '' ''
run absd_mutant_trace_page_summary query_word_vectors_carry_the_page_above_the_landed_word '' ''
run absd_mutant_trace_default_capacity the_default_ring_is_16384_entries_and_2490392_bytes '' ''
# The open-edge index answers as the scan (#286).
run absd_mutant_trace_index_keep_evicted the_edge_index_answers_as_the_scan_for_repeated_keys '' ''
run absd_mutant_trace_index_evict_any the_edge_index_answers_as_the_scan_for_repeated_keys '' ''
run absd_mutant_trace_index_keep_older the_edge_index_answers_as_the_scan_for_repeated_keys '' ''
run absd_mutant_trace_index_no_shift the_edge_index_answers_as_the_scan_for_many_keys '' ''
run absd_mutant_trace_index_any_incarnation the_edge_index_answers_as_the_scan_for_repeated_keys '' ''
run absd_mutant_trace_index_skip_revocations the_edge_index_answers_as_the_scan_for_repeated_keys '' ''
run absd_mutant_trace_index_ignore_full a_full_edge_index_falls_back_to_the_scan '' ''
run absd_mutant_trace_index_silent_degrade a_shift_with_no_empty_cell_latches_the_scan_and_says_so '' ''
# The summary's end and answer floor (authpath-child-settlement, authpath-answer-start).
run absd_mutant_trace_ended_never a_summary_reports_ended_only_once_terminal_and_drained '' ''
run absd_mutant_trace_ended_undrained a_summary_reports_ended_only_once_terminal_and_drained '' ''
run absd_mutant_trace_floor_at_query the_answer_floor_is_fixed_at_claim_and_reported_unchanged '' ''
run absd_mutant_trace_floor_unset the_answer_floor_is_fixed_at_claim_and_reported_unchanged '' ''
run absd_mutant_trace_floor_after_exhaustion an_exhausted_ring_reports_no_answer_floor '' ''
grep -q 'a reused PID is a new incarnation' "$work/absd_mutant_trace_reissue_incarnation.log" ||
    { echo 'authority-trace-mutants: reissue mutant failed for another reason' >&2; exit 1; }
echo 'AUTHORITY TRACE MUTANTS OK mutants=27'
