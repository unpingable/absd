# R23 fixed agent-exec consumer

Owner15/D30 applicability permits rehearsing delivered failure behavior; it does
not make arbitrary authority-bearing jobs replayable. Full R23 remains PARTIAL.

The live fixed-case path in scripts/run-agent-exec.sh now establishes the accepted
warm_baseline contract before its measured Runner.run. Only the complete canonical
cases.tsv is admitted. Candidate gating is unchanged; the case file has no gated
case since C12 was removed on 2026-10-29. An alternate case file
with different rows refuses; it is not silently approximated. A source modification
to the canonical case set requires renewed adapter/effect-contract review.

Each group begins with a declared reset prerequisite and runs every applicable
case in original order, including C8 client-drop cancellation, host and guest
refusals, distinct C7 scratch directories and C11 five-request overlap. Rehearsal
receipts are separate from measured receipts. All existing Runner methods and
case timeouts remain unchanged. Cold capacity growth is not judged against a
measured five-page allowance. The literal SSH/FSD fingerprint must plateau after
two or three complete groups. SSH accepted_reclaimed must cover exactly the
observed accepted sessions (including reset and confirmation); both counters must
advance and all images must be reclaimed. Sampling never reuses an older valid
capacity line. Samples are observations, not an atomic global snapshot. sshd
reads the frame count once at its quiescent line, and a reading taken while work
for the session that just ended is still in flight is high for that one line
(seen in the C-kit consumer, docs/R23-CKIT-WARM.md). So each group's sample, and
the measured group's, is two consecutive equal full fingerprints: one second
after the reading one `uname` session, checked like the reset session and counted,
gives the next quiescent line; a difference is recorded as a `transient` evidence
row and the later reading is confirmed in turn; no agreement within five further
readings fails, and so do more than four transients in one run
(`warm_baseline.Confirmed`, the same rule and bound as the C-kit consumer). The
cold reading opens no session. The coverage row carries the run's transient count.
The warm evidence stream (`<receipts>.warm.jsonl` and `AGENT WARM` output)
includes one `confirmation` phase row per checked `uname`, with the ordinary
checked Runner receipt under `receipt`, as for a `reset` row. The receipt carries
the added session count and any failed checks. A failed confirmation records the
receipt before returning failure.

Reset checks whole logical object inventory using existing system_objects log and
recovery-state exclusions. Generation serials are not logical file identities.
It admits only /home/operator/agent and exactly in.txt;
input content must match the canonical uploaded bytes. All original objects must
remain unchanged. Before a reset, the complete previous end-state must still
match. Unknown children, different types/flags, or unrelated effects refuse before
any removal. Existing native rm -r is used only on that fully enumerated tree;
its mount guards remain intact. The reset session uses original route/exit/release
checks, followed by exact whole-state equality to the initial state. This assumes
the isolated qualification guest has no concurrent filesystem writer; inspection
and rm are not an atomic compare-and-delete operation.

The same reset begins the measured group, outside individual case timing; no
final reset hides outputs. Exact final logical content correspondence to the last
rehearsal is required before the unchanged post-warm resource comparison. A failed
reset, semantic check, fresh sample, plateau or correspondence returns failure and
NOT_ESTABLISHED. Original case receipts preserve their own correctness outcome;
AGENT EXEC OK alone is insufficient for R23. Existing custom baseline options
remain the original per-case reporting choice and cannot bypass the added gate.

## Actual job recipe and external consumer

The retained candidate6 recipe specifies readonly-analysis.json and
misbehaving.json. Readonly-analysis still creates persistent
workspace/artifact objects. The second set includes bounded timeout/cancel/output
cap and intended undeclared-write outcomes, all of which remain legitimate
expected behavior. agent-job.py assigns random persistent workspaces and has no
reviewed retirement/reset contract for artifacts or the run-specific external
effect. The driver explicitly prints warm coverage NOT_ESTABLISHED without
changing correctness or outcomes. A future finite recipe-specific adapter would
need exact workspace/effect identities, custody before retirement, whole-state
reset checks and concurrency attribution boundaries. This lane does not modify
the job format, blindly replay jobs, delete their artifacts, or equate refusals
with stopping workloads. Arbitrary jobs require their own repeatability contract.

External harness6061207c agents.py pins BOTH runner files to159d5a52. The current
platform already differs at agent-exec A3 optional capacity parsing, and this
source changes both files. That guard stays intact. Once this source is accepted,
an isolated external-harness successor must pin the exact composed revision and
review its contract/self-tests; no live harness edit or guest qualification is
performed here.

## Evidence and formalization

Host tests run real Runner methods against finite append-only transport fixtures:
complete cold/reset/rehearsal/baseline/measured transitions, unknown
and unrelated effects, input/type mutations, reset failure, stale/new-boot samples,
missing cancellation/refusal evidence, unchanged Runner AST and measured bound
refusal. They do not prove guest convergence, image-reader atomicity or a full
campaign result. Finite state-transition fixtures and
explicit isolation assumptions suffice for this bounded adapter; arbitrary-job
reset premises remain absent. Root owns interpretation and independent acceptance;
separately admitted guest qualification remains required.
