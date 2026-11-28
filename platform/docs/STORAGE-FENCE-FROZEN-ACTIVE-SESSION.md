# Frozen recovery observers: active child and boot identity

The integration steward admitted this narrow successor to the live
survival-recovery observer while evaluating the merge61 candidate. The old
observer took the last newly displayed SSH child PID of any program. A delayed
record from the preceding ledger-read cat could therefore be mistaken for the
new sleep request, triggering the fault before that request had spawned.

The successor waits for exactly one new complete child record for the fixed
`/bin/sshtest sleep 600000` fixture (`spawn_right=false`, `control=false`),
excluding matching PIDs already observed before the request. Unrelated child
records and incomplete records cannot establish it; multiple new matches refuse.
This is scoped to this disposable, sequential fixture: each active-session call
is the sole sleep request in its fresh generation. It is not a general SSH
connection-to-PID correlation protocol. The bound is unchanged at 60 seconds.
Client liveness is checked both before and after the successful observation.
Missing, ambiguous or prematurely ended sessions refuse before fault injection;
the observer terminates/reaps only its owned client on an exception.

The recovery residue/reap predicates are unchanged. Retained
merge61 typed event replay makes the old observer choose the ledger cat PID10;
the successor refuses without a sleep observation. A controlled subsequent
sleep PID 11 proves that the successor waits for the intended program. This is
host observation replay, not native execution or a product recovery pass.
Incremental retained-log replay gives the same first-ready prefix for the old
and new CAPACITY readiness code; it cannot prove all live capture timing.

A second retained merge61 rerun exposed an identity/counter-view mismatch:
`sshd_projection.running_boot()` demanded the newest complete counter sample
although it only needs boot identity. The coherent boot remains known while a
later counter record is in flight. It now uses the existing `boot_identity`
view, as does survival `ready()`, the other identity-only latest-reader caller.
Complete malformed/conflicting records still refuse; no fragment establishes
an identity. Reset segmentation stays intact. Full-counter consumers retain
strict `latest()`; `fsd_capacity.py` is unchanged. Existing receive-setup,
listening, FSD-ready and generation checks remain required.

The new test is called by check-all. Historical frozen fixtures and their
verdicts stay unchanged; only the live observer's exact pin is advanced for
this admitted correction. Existing no-write refusal, reset, census, residue/reap
and cold-retry requirements are preserved. No guest launch, automatic writable
recovery, storage contract change, runtime fix or qualification claim follows.

Exact live observer pin: `28861a3312553925358a24fe00a3e2a3a53c5112` → `fdf8064b9ba69a1b9805985d5eda7fdcfe285f35`.
