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


class AuthpathMatrix(om.OperatorMatrix):
    def authpath(self):
        rc, out, err = self.ssh("authpath run -- /bin/echo", timeout=120)
        self.check("a real ordinary program runs under authpath", rc == 0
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
        self.check("loss is inconclusive, never a complete path", rc == 2
                   and b"UNKNOWN: fixture events overwritten" in out,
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
                self.check("the traced timing command succeeds", rc == 0,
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
    print(f"AUTHPATH NATIVE OK checks={matrix.checks}")


if __name__ == "__main__":
    main()
