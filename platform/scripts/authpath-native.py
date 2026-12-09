#!/usr/bin/env python3
import argparse
import importlib.util
import json
import pathlib
import statistics
import sys
import time

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
import absd_inputs
import ssh_absd

spec = importlib.util.spec_from_file_location("operator_matrix", here / "operator-matrix.py")
om = importlib.util.module_from_spec(spec)
spec.loader.exec_module(om)


# Settlement contract (owner decision 2026-11-18T00:13Z: "COMPLETE only when
# setup, observation and settlement are established"). Row
# `authpath-child-settlement`: the kernel's summary reports when the child's
# incarnation has ended (word 6), the shell reaps the child only after a
# capture that read it, and that capture settles. So `authpath run` is
# COMPLETE again: exit 0 with no UNKNOWN line.
# Written to the receipt and the last line: what a pass of this script shows.
RUN_COMPLETENESS = ("authpath run exits 0: whole window, settled by the kernel-reported end "
                    "(summary word 6), start proven by the answer floor (word 7)")
OVERWRITTEN = b"UNKNOWN: fixture events overwritten"
LOSS_OBSERVATION = ("check --loss exits 2 with: fixture events overwritten "
                    "(the fixture's own first event overwritten)")
# What /bin/echo leaves under `authpath run`: 8 handles transferred at spawn,
# 5 allowed pipe operations, and every transferred handle closed again (one by
# the child, seven at incarnation end, d048240a). 21 events, more than one
# 16-event page.
ECHO_WINDOW = {b"spawn-transfer": 8, b"pipe-read": 3, b"pipe-write": 2, b"close": 8}


def window(out):
    """The rendered events as (sequence, operation, lineage or None), and the
    top-level UNKNOWN lines."""
    events = []
    for line in out.splitlines():
        if line.startswith(b"  event="):
            fields = line.split()
            events.append([int(fields[0].split(b"=", 1)[1]), fields[1].split(b"=", 1)[1], None])
        elif line.startswith(b"  observed-lineage-event=") and events:
            value = line.split(b"=", 1)[1].split()[0]
            events[-1][2] = int(value) if value.isdigit() else value
    return events, [line for line in out.splitlines() if line.startswith(b"UNKNOWN")]


def whole_echo_window(out):
    """The complete window of ECHO_WINDOW, oldest first, each transfer closed
    exactly once by a close that names it."""
    events, _ = window(out)
    sequences = [sequence for sequence, _, _ in events]
    counts = {name: sum(1 for _, operation, _ in events if operation == name) for name in ECHO_WINDOW}
    transfers = sorted(sequence for sequence, operation, _ in events if operation == b"spawn-transfer")
    closed = sorted(lineage for _, operation, lineage in events
                    if operation == b"close" and isinstance(lineage, int))
    return (counts == ECHO_WINDOW and len(events) == sum(ECHO_WINDOW.values())
            and sequences == sorted(set(sequences)) and closed == transfers
            and b"authority event window incomplete" not in out
            and b"authority event query failed" not in out
            and b"authority observation changed during capture" not in out), counts, len(events)


class AuthpathMatrix(om.OperatorMatrix):
    def authpath(self):
        rc, out, err = self.ssh("authpath run -- /bin/echo", timeout=120)
        # The per-target answer is paged (#161): the whole 21-event window must
        # arrive, in order, with every close linked to its transfer. This is
        # the window only; the next check is the observation's completeness.
        whole, counts, events = whole_echo_window(out)
        self.check("an ordinary child's whole event window is read across pages", whole,
                   f"rc={rc} events={events} counts={counts} out={out!r} err={err[-500:]!r}")
        print("AUTHPATH WINDOW events=%d %s" % (events, " ".join(
            "%s=%d" % (name.decode(), count) for name, count in counts.items())))
        # Exit 0 and no UNKNOWN line: complete and settled
        # (`authpath-child-settlement`, contract above).
        self.check("a real ordinary program runs under authpath", rc == 0
                   and window(out)[1] == []
                   and b"Delegation: cross process" in out
                   and b"Authority decision: ALLOWED" in out
                   and b"Component-reported outcome: DONE" in out
                   and b"Independent effect witness: not established" in out,
                   f"rc={rc} out={out!r} err={err[-500:]!r}")
        self.check("spawn lineage is actual cross-process delegation, not same-process attenuation",
                   b"Attenuation: same process" not in out, f"{out!r}")
        rc, out, err = self.ssh("authpath check", timeout=120)
        self.check("the Diagnostics fixture distinguishes allowed, attenuated, denied and stale decisions",
                   rc == 0 and b"Authority decision: ALLOWED" in out
                   and b"Authority decision: DENIED" in out
                   and b"invalid-or-stale-handle" in out
                   and b"Attenuation: same process" in out,
                   f"rc={rc} out={out!r} err={err[-500:]!r}")
        rc, out, err = self.ssh("authpath inspect 1", timeout=120)
        self.check("a foreign target without Process WAIT is redacted", rc == 2
                   and b"UNKNOWN" in out + err and b"event=" not in out + err
                   and b"latest_sequence" not in out + err,
                   f"rc={rc} out={out!r} err={err[-500:]!r}")
        rc, out, err = self.ssh("man authpath")
        self.check("authpath(1) states level 2 and remaining level 3 work", rc == 0
                   and b"Level 2" in out and b"Level 3" in out
                   and b"not claim" in out, f"rc={rc} out={out!r} err={err[-300:]!r}")
        print("AUTHPATH LEVEL 2 remaining=level 3 native object/service/device/generation/revocation seams")

    def loss(self):
        started = time.monotonic()
        rc, out, err = self.ssh("authpath check --loss", timeout=120)
        elapsed = time.monotonic() - started
        # The fixture's verdict, not a capture reason: the ring overwrote the
        # fixture's own first event (`authpath-loss-observation`; an earlier
        # drop-count rise that removed only older events does not count).
        # "fixture overwrite not observed" fails this check.
        self.check("loss is observed and inconclusive, never a complete path", rc == 2
                   and window(out)[1] == [OVERWRITTEN],
                   f"seconds={elapsed:.3f} rc={rc} out={out!r} err={err[-500:]!r}")
        print(f"AUTHPATH LOSS CHECK seconds={elapsed:.3f}")

    def costs(self, samples=7, ordinary_only=False):
        ordinary, traced = [], []
        for _ in range(samples):
            start = time.monotonic()
            rc, out, err = self.ssh("echo measured")
            ordinary.append(time.monotonic() - start)
            self.check("the ordinary timing command succeeds", rc == 0,
                       f"rc={rc} out={out!r} err={err!r}")
            if not ordinary_only:
                start = time.monotonic()
                rc, out, err = self.ssh("authpath run -- /bin/echo")
                traced.append(time.monotonic() - start)
                # Exit 0, no UNKNOWN line, the whole window: complete and
                # settled (`authpath-child-settlement`).
                self.check("the traced timing command is complete with its whole window", rc == 0
                           and window(out)[1] == [] and whole_echo_window(out)[0],
                           f"rc={rc} out={out!r} err={err!r}")
        result = {
            "samples": samples,
            "ordinary_median_seconds": statistics.median(ordinary),
            "ordinary_max_seconds": max(ordinary),
            "scope": "QEMU only; process creation and SSH included; no physical timing claim",
        }
        if not ordinary_only:
            result["traced_median_seconds"] = statistics.median(traced)
            result["traced_max_seconds"] = max(traced)
        print("AUTHPATH COST " + json.dumps(result, sort_keys=True))
        return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--qemu", default=om.oi.QEMU)
    ap.add_argument("--receipt")
    ap.add_argument("--ordinary-only", action="store_true")
    args = ap.parse_args()
    work = pathlib.Path(args.work).resolve()
    if absd_inputs.is_kernel_source(args.kernel):
        raise SystemExit("refusing the canonical kernel checkout")
    matrix = AuthpathMatrix(args, work)
    receipt = {}
    try:
        matrix.build_image()
        matrix.start()
        matrix.serving()
        matrix.host_key()
        if not args.ordinary_only:
            matrix.authpath()
        receipt["cost"] = matrix.costs(ordinary_only=args.ordinary_only)
        if not args.ordinary_only:
            matrix.loss()
        matrix.shutdown()
        receipt["status"] = "ORDINARY ONLY" if args.ordinary_only else "AUTHPATH LEVEL 2"
        if not args.ordinary_only:
            receipt["run_completeness"] = RUN_COMPLETENESS
            receipt["loss_observation"] = LOSS_OBSERVATION
        receipt["remaining"] = "level 3 native object/service/device/generation/revocation seams"
    except om.sm.Failed as error:
        print(f"AUTHPATH NATIVE FAILED: {error}", file=sys.stderr)
        if matrix.boot:
            print(matrix.boot.text()[-3000:], file=sys.stderr)
        raise SystemExit(1)
    finally:
        if matrix.boot:
            matrix.boot.kill()
    if args.receipt:
        pathlib.Path(args.receipt).write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    if not args.ordinary_only:
        print("AUTHPATH RUN COMPLETENESS " + RUN_COMPLETENESS)
        print("AUTHPATH LOSS OBSERVATION " + LOSS_OBSERVATION)
    print(f"AUTHPATH NATIVE OK checks={matrix.checks}"
          + ("" if args.ordinary_only else " run=exit-0-settled loss=fixture-start-overwritten"))


if __name__ == "__main__":
    main()
