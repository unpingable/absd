#!/bin/sh
# WORK-PLAN-v5 step 6 mutants for operator-authorized recovery (absd-coord
# #63): each mutant removes one mechanism in a scratch copy of the tree and
# the named case must FAIL there. Nothing in the checkout changes.
#
#   scripts/storage-fence-resume-mutants.sh [--skip-rust]
#
# Mutants (host side):
#   ofd-lock      the OFD range lock removed            -> L1/L2 host correspondence fails
#   f-check       the F check of rows 10/11 removed      -> B5(b1) (row 11) fails
#   row-13        row 13 (stale-intent) removed          -> B8 fails on differs/none/intent-only
#   row-2         row 2's terminal rule removed          -> B7 corrupt-slot + unparsable-active fails
#   mutation      Target.mutation() removed              -> M1 host analog fails
#   reconfigure-lock  release.py reconfigure's Target.mutation() removed -> M1 host analog fails
#   oi-reconfigure-lock  operator_image.py reconfigure's recovery context removed
#                 -> its MANIFEST-target recovery_pending and real-boundary control fail
#   build-refusal build's target_directory refusal gone  -> M3 fails
#   failed-only   the B1 boundary oracle fixed to failed -> B1 with p = not_ready fails (cargo test)
# Prints `STORAGE FENCE RESUME MUTANTS OK mutants=<n>` only when every
# mutant failed its case and the unmutated copy passed the same cases.
#
# Each case selects exact test node ids, and scripts/mutant_verdict.py judges
# the run from pytest's junit report (or the cargo log): a kill needs every
# named test to FAIL. A collection, import or fixture error, a build error, or
# a run that selected no test is INVALID and stops the script. Before this,
# two -k options in one pytest call kept only the last: build-refusal selected
# no test at all (pytest exit 5 counted as a kill) and the control ran 5 of
# the 11 cases.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
skip_rust=0
[ "${1:-}" = "--skip-rust" ] && skip_rust=1
scratch=$(mktemp -d "${TMPDIR:-/tmp}/resume-mutants.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
copy() {
    rm -rf "$scratch/tree"
    mkdir -p "$scratch/tree"
    cp -r "$root/scripts" "$root/fixtures" "$scratch/tree/"
}
# run EXPECT NAME NODEID...: EXPECT is pass (every node passes) or fail (every
# node fails, by a test failure, not an error). The node ids are the selection.
run() {
    expect=$1 name=$2
    shift 2
    rc=0
    (cd "$scratch/tree" && python3 -I -m pytest -q -p no:cacheprovider --junitxml="$scratch/$name.xml" "$@" \
        > "$scratch/$name.log" 2>&1) || rc=$?
    [ "$expect" = pass ] && set --
    vrc=0
    verdict=$(python3 -I "$root/scripts/mutant_verdict.py" pytest --junit "$scratch/$name.xml" --rc "$rc" --expect "$@") || vrc=$?
    judge "$expect" "$name" "$vrc" "$verdict"
}
# judge EXPECT NAME VERDICT-EXIT VERDICT-LINE: pass needs exit 1 and a `VERDICT SURVIVED ...` line, fail needs
# exit 0 and a `VERDICT KILLED ...` line. The exit code alone is not enough: a crashed helper also exits 1.
judge() {
    case "$1:$3:$4" in
        "pass:1:VERDICT SURVIVED "?*|"fail:0:VERDICT KILLED "?*)
            printf '%s\n' "MUTANT $2: $1 as expected ($4)" ;;
        *)
            printf '%s\n' "MUTANT $2: expected $1; got exit $3, verdict [${4:-none}]: INVALID (see $scratch/$2.log)" >&2
            tail -30 "$scratch/$2.log" >&2
            exit 1 ;;
    esac
}
mutate() {
    # mutate FILE PYTHON-EXPR: FILE's text through the expression (s is the text).
    python3 -I - "$scratch/tree/$1" "$2" <<'PYEOF'
import pathlib, sys
path = pathlib.Path(sys.argv[1]); s = path.read_text()
new = eval(sys.argv[2], {"s": s})
if new == s:
    raise SystemExit(f"mutant did not change {path}")
path.write_text(new)
PYEOF
}
n=0
OFD='scripts/test_storage_fence_resume.py::ActAndReader::test_a_second_tool_is_refused_tool_busy_and_a_qemu_lock_image_locked'
FCHECK='scripts/test_storage_fence_resume.py::Records::test_replaced_pathname_after_authorization_is_row_11_and_revoke_names_it'
ROW13='scripts/test_storage_fence_resume.py::Totality::test_every_combination_maps_to_exactly_the_oracle_row'
ROW2='scripts/test_storage_fence_resume.py::Records::test_corrupt_missing_and_half_retired_host_records'
MUTATORS='scripts/test_release_tool.py::ReleaseToolRefusals::test_every_mutator_refuses_recovery_pending_while_a_record_is_on_the_disk'
OI='scripts/test_release_tool.py::ReleaseToolRefusals::test_operator_image_reconfigure_refuses_recovery_pending_on_a_manifest_target'
BOUNDARY='scripts/test_release_tool.py::RealBoundaryPreflight::test_control_the_real_boundary_refuses_first'
BUILD_FENCE='scripts/test_storage_fence_resume.py::Mutators::test_build_refuses_an_operator_directory_by_its_layout_markers'
BUILD_TOOL='scripts/test_release_tool.py::ReleaseToolRefusals::test_build_refuses_an_operator_directory_target'

copy
run pass control-host "$OFD" "$FCHECK" "$ROW13" "$ROW2" "$MUTATORS" "$OI" "$BOUNDARY" "$BUILD_FENCE" "$BUILD_TOOL"

copy
mutate scripts/storage_fence_resume.py 's.replace("""    try:
        fcntl.fcntl(fd, fcntl.F_OFD_SETLK, want)
    except OSError as error:""", """    try:
        return
        fcntl.fcntl(fd, fcntl.F_OFD_SETLK, want)
    except OSError as error:""")'
run fail ofd-lock "$OFD"; n=$((n + 1))

copy
mutate scripts/storage_fence_resume.py 's.replace("""    if kind == "active":
        if f == tuple(record["f"]):
            decision = Decision(10""", """    if kind == "active":
        if True:
            decision = Decision(10""")'
run fail f-check "$FCHECK"; n=$((n + 1))

copy
mutate scripts/storage_fence_resume.py 's.replace("""        decision = Decision(13, ROWS[13], False, "stale_intent", [("stale", record)], transaction=(kind, record))
        archive = {"kind": "stale", "id": record["id"], "time": now(), "path": None, "fields": None}
        return continue_with(decision, dict(probe, records=dict(records, archives=archives + [archive])))""", """        raise RuntimeError("unhandled state: intent-only with another F")""")'
run fail row-13 "$ROW13"; n=$((n + 1))

copy
mutate scripts/storage_fence_resume.py 's.replace("""    if slot[0] == "corrupt":
        return Decision(2, ROWS[2], False, "resume_slot_corrupt", [])""", """    if slot[0] == "corrupt" and not records["unparsable"]:
        return Decision(2, ROWS[2], False, "resume_slot_corrupt", [])""")'
run fail row-2 "$ROW2"; n=$((n + 1))

copy
mutate scripts/release.py 's.replace("""        try:
            with storage_fence_resume.mutation(self.out, self.image, replacing=replacing):
                yield
        except storage_fence_resume.Refused as error:
            raise Failed(str(error)) from None""", """        yield""")'
run fail mutation "$MUTATORS"; n=$((n + 1))

copy
mutate scripts/release.py 's.replace("""        held.enter_context(target.mutation())
""", "")'
run fail reconfigure-lock "$MUTATORS"; n=$((n + 1))

copy
mutate scripts/operator_image.py 's.replace("""        with storage_fence_resume.mutation(out, image):""", """        with __import__("contextlib").nullcontext():""")'
run fail oi-reconfigure-lock "$OI"; n=$((n + 1))
copy
mutate scripts/operator_image.py 's.replace("""        with storage_fence_resume.mutation(out, image):""", """        with __import__("contextlib").nullcontext():""")'
run fail oi-reconfigure-lock-boundary "$BOUNDARY"; n=$((n + 1))

copy
mutate scripts/release.py 's.replace("""    found = [name for name in TARGET_MARKERS if (out / name).exists()]""", """    found = []""")'
run fail build-refusal "$BUILD_FENCE" "$BUILD_TOOL"; n=$((n + 1))

if [ "$skip_rust" = 0 ]; then
    # The oracle fixed to `failed`: every expectation parameterized by p
    # becomes Previous::Failed, so the not_ready history fails. Applied in
    # place (the workspace and its lock are needed) and restored after.
    guard_rs=$root/fsd/src/write_guard.rs
    cp "$guard_rs" "$scratch/write_guard.rs.orig"
    trap 'cp "$scratch/write_guard.rs.orig" "$guard_rs"; rm -rf "$scratch"' EXIT
    python3 -I - "$guard_rs" <<'PYEOF'
import pathlib, sys
path = pathlib.Path(sys.argv[1]); s = path.read_text()
new = s.replace("Err(Refusal::Unfenced(p))", "Err(Refusal::Unfenced(Previous::Failed))")
new = new.replace("assert!(how == p || how == Previous::NotReady,", "assert!(how == Previous::Failed || how == Previous::NotReady,")
if new == s:
    raise SystemExit("mutant did not change write_guard.rs")
path.write_text(new)
PYEOF
    rc=0
    (cd "$root/fsd" && env -u RUSTFLAGS cargo +1.95.0 test --offline --release \
            --target x86_64-unknown-linux-gnu --target-dir "$root/.host-target" -p absd-fsd \
            consumption_and_charge_boundaries > "$scratch/failed-only.log" 2>&1) || rc=$?
    cp "$scratch/write_guard.rs.orig" "$guard_rs"
    # Not grep NotReady: a compile error's source excerpt can contain it too.
    vrc=0
    verdict=$(python3 -I "$root/scripts/mutant_verdict.py" cargo --log "$scratch/failed-only.log" --rc "$rc" \
        --expect write_guard::tests::consumption_and_charge_boundaries_hold_for_both_histories) || vrc=$?
    judge fail failed-only "$vrc" "$verdict"
    n=$((n + 1))
fi
printf '%s\n' "STORAGE FENCE RESUME MUTANTS OK mutants=$n"
