"""Every workflow bound keeps the measured headroom rule written next to the constants.

Durations are end_ns - begin_ns from the retained probe records of the K6d/P5f runs:
mode0 native-workflow-m0-r4-fresh-01 and -reuse-02, mode1 c-r4-full-workflow-managed-batch-02/03/04.
Rule: bound >= worst observed duration of the class x the largest mode0-to-mode1 ratio for that class.
"""
import json
import math
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import acquisition
import adjudicate

# label: (worst seconds, where), measured 2026-12-04 from the lane copies of the raw records.
WORST = {
    "same-execute": (4.175, "batch-04 first"),
    "initial-scratch": (3.759, "batch-03 first"),
    "interrupted-old": (2.955, "batch-04 first"),
    "ps-initial": (0.582, "batch-03 first"),
    "ps-settled": (0.568, "batch-04 first"),
    "restore-prior": (103.834, "batch-02 first"),
    "compile-old": (103.601, "batch-02 first"),
    "compile-new": (101.935, "batch-03 first"),
    "compile-invalid": (44.133, "batch-03 first"),
    "fresh-shell": (1381.616, "batch-04 first"),
    "same-shell-build": (1010.111, "batch-04 first"),
    "reboot-rebuild": (871.743, "batch-04 reboot"),
    "calibrate-compile": (849.851, "batch-03 first"),
}
# Largest same-label mode1/mode0 ratio (batch-04 against reuse-02) within each class.
PROBE_RATIO = 3.54      # same-execute 1.18 s -> 4.18 s
BUILD_RATIO = 2.26      # fresh-shell 611.9 s -> 1381.6 s
WORKFLOW_WALL = 5163    # batch-04, workflow start minute 00:46Z to native.status 02:11:03Z
CLOSING_SAMPLE = 201.464335802  # batch-04 r2-receipt, compile_sent to live_after_readback


def bound(label):
    compiler = label not in {"same-execute", "initial-scratch", "interrupted-old", "ps-initial", "ps-settled"}
    return acquisition.command_timeout(label, compiler), BUILD_RATIO if compiler else PROBE_RATIO


class Headroom(unittest.TestCase):
    def test_each_bound_covers_worst_times_class_ratio(self):
        for label, (worst, _) in WORST.items():
            with self.subTest(label=label):
                limit, ratio = bound(label)
                self.assertGreaterEqual(limit, math.ceil(worst * ratio))

    def test_old_bounds_fail_the_rule(self):
        # 5/180/1800 s left 1.2x, 1.73x and 1.30x over the worst observations.
        self.assertLess(5, math.ceil(WORST["same-execute"][0] * PROBE_RATIO))
        self.assertLess(180, math.ceil(WORST["restore-prior"][0] * BUILD_RATIO))
        self.assertLess(1800, math.ceil(WORST["fresh-shell"][0] * BUILD_RATIO))

    def test_workflow_wall_bound(self):
        self.assertGreaterEqual(acquisition.WORKFLOW_WALL_TIMEOUT, math.ceil(WORKFLOW_WALL * BUILD_RATIO))
        self.assertLess(7200, math.ceil(WORKFLOW_WALL * BUILD_RATIO))

    def test_interrupt_window(self):
        receipt = json.loads((HERE / "fixtures/batch-04-r2-receipt.json").read_text())
        ns = {event["kind"]: event["ns"] for event in receipt["events"]}
        self.assertEqual((ns["live_after_readback"] - ns["compile_sent"]) / 1e9, CLOSING_SAMPLE)
        self.assertGreaterEqual(acquisition.INTERRUPT_WINDOW_SECONDS, math.ceil(CLOSING_SAMPLE * BUILD_RATIO))
        self.assertLess(300, math.ceil(CLOSING_SAMPLE * BUILD_RATIO))

    def test_adjudicator_literals_match_the_derived_limits(self):
        self.assertEqual(adjudicate.REQUIRED_WINDOW_SECONDS, acquisition.INTERRUPT_WINDOW_SECONDS)
        self.assertEqual(adjudicate.REQUIRED_ROUTE_TIMEOUT_SECONDS, acquisition.WORKFLOW_WALL_TIMEOUT)

    def test_window_probes_keep_their_reviewed_bounds(self):
        self.assertEqual(acquisition.SCRATCH_TIMEOUTS,
                         {"scratch": 12, "scratch-member": 24, "compound-scratch-bracket": 24})


if __name__ == "__main__":
    unittest.main()
