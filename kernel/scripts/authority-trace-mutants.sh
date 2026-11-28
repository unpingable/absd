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
grep -q 'a reused PID is a new incarnation' "$work/absd_mutant_trace_reissue_incarnation.log" ||
    { echo 'authority-trace-mutants: reissue mutant failed for another reason' >&2; exit 1; }
echo 'AUTHORITY TRACE MUTANTS OK mutants=9'
