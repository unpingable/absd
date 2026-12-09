"""What a PASS of the native C interruption workflow credits, and what it does not.

Steward decision 2026-12-04T16:16Z (survey-20261203/PLAN.md, "W4 interruption claim narrowed").
Every receipt, adjudication and report states these sentences verbatim.
Narrowed 2026-12-05 (Codex r1 on 2627814c, class 1): the owner binding of 2026-11-16 makes a
process's declared label untrusted display metadata, so the claim names only what kernel-observed
fields (ppid, image, state, pid, incarnation) establish, never which executable ran. Codex r2 on the
narrowed text: the child's role is not established either (cc can run rm after a failed stage), and the
samples precede Ctrl-C, so the sentences state the observations in order and claim no role.
"""

CREDITED = ("During the foreground cc build, two process samples taken before Ctrl-C matched the same "
            "live filesystem-image direct child of the primary shell (same pid and incarnation, running, "
            "runnable or waiting in both), and the build scratch listing read in each of the same two requests "
            "held at least one numbered .bc or .o regular file and otherwise only regular files named like a "
            "bitcode staging temporary (N-xxxxxxxx.bc.tmp); the "
            "harness then sent Ctrl-C, the shell returned to its prompt and survived, one later process "
            "sample showed the shell with no non-terminal child, and the prior executable read back byte-identical.")
NOT_CREDITED = ("NOT credited: which process received the interrupt; whether that child, or any child, was "
                "live when Ctrl-C arrived; its state at the interrupt; or the child's role or executable "
                "(a compiler stage such as cc1, llc or lld, or cleanup such as rm): its declared label is "
                "untrusted display metadata and no predicate reads it.")
# Diagnostics recorded with the settled event, never gating: closing_last_claim, settled_newer_rows,
# incarnation_plus_one and closing_members, all read from samples already taken. The post-settlement
# scratch probe (scratch_settled_rc, settled_members, published_since_closing) was removed from the
# timed workflow (Codex r5): no budget predicate can keep it out of the required work's time.
DIAGNOSTICS = ("closing_last_claim", "settled_newer_rows", "incarnation_plus_one", "closing_members")
# Host-side sampling cannot bind the interrupted child or its state to the guest's handling of Ctrl-C.
PHASE_BOUND = False
