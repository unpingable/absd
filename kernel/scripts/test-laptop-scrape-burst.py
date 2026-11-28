#!/usr/bin/env python3
"""laptop-boot.py capture() against a simulated burst: no rows may scroll past unseen, and a loss is a failure.

merge73 deck r4 lost rows: the suite boot prints ~2700 rows, and capture() started every burst at 0.02 s slices
(growing back to that during quiet stretches), so one slice could scroll a whole 59-row screen past. This drives
the real capture() with a scripted monitor and a simulated guest whose output is scheduled on its own run clock
(it advances only while the guest runs, between `cont` and `stop`), on a 59-row screen:

  - a boot burst and a later burst after a quiet stretch, both 5000 rows/s, must be captured whole (gaps=0,
    every row once, in order); the old 0.02 s slicing loses rows in both;
  - a burst faster than any slice can follow (60000 rows/s) must be detected (gaps > 0) and reported as a
    capture failure, never a clean transcript.

Usage: test-laptop-scrape-burst.py [--mutants]
"""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
SCRIPT = SCRIPTS / "laptop-boot.py"
OVERRIDE = {}
ROWS = 59


def module():
    path = SCRIPT
    if "text" in OVERRIDE:
        # Same directory, so its sibling loads (font, framebuffer-check) resolve; removed after loading.
        path = SCRIPTS / ".laptop-boot-mutant.py"
        path.write_text(OVERRIDE["text"])
    try:
        spec = importlib.util.spec_from_file_location("laptop_burst", path)
        loaded = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(loaded)
    finally:
        if path != SCRIPT:
            path.unlink()
    return loaded


class Guest:
    """Rows on the guest's own run clock; the screen shows the newest ROWS of what has been printed."""

    def __init__(self, schedule):
        self.schedule = schedule  # [(run_time, row)], ascending
        self.run_time = 0.0
        self.running = True  # the VM runs freely until capture first stops it
        self.wall = 0.0

    def printed(self):
        return [row for when, row in self.schedule if when <= self.run_time]

    def screen(self):
        rows = self.printed()[-ROWS:]
        return rows + [""] * (ROWS - len(rows))  # before the console fills, the tail is blank

    # time module stand-in: sleep runs the guest only while it is resumed
    def sleep(self, seconds):
        self.wall += seconds
        if self.running:
            self.run_time += seconds

    def monotonic(self):
        self.wall += 1e-6
        return self.wall


def schedule(*bursts, halt_after=0.05):
    """bursts: (start, count, rows_per_second, tag). Ends with ABSD HALT code=0."""
    rows = [(0.0, "ABSD KERNEL BOOT")]
    end = 0.0
    for start, count, rate, tag in bursts:
        for n in range(count):
            rows.append((start + n / rate, f"{tag} row {n}"))
        end = max(end, start + count / rate)
    rows.append((end + halt_after, "ABSD HALT code=0"))
    return rows


def run_capture(laptop, guest):
    commands = []

    class Monitor:
        def command(self, text):
            commands.append(text)
            if text == "stop":
                guest.running = False
            elif text == "cont":
                guest.running = True
            elif text == "info status":
                return "VM status: paused\n(qemu) "
            elif text.startswith("screendump "):
                Path(text.split(" ", 1)[1]).write_bytes(b"P6\n")
            return "(qemu) "

    screen = types.SimpleNamespace(rows=ROWS, columns=128, decode=lambda path: list(guest.screen()))
    with tempfile.TemporaryDirectory(prefix="absd-laptop-burst-") as work, \
            patch.object(laptop, "time", types.SimpleNamespace(sleep=guest.sleep, monotonic=guest.monotonic)):
        transcript, code, gaps, _ = laptop.capture(Monitor(), screen, Path(work), deadline=600.0, label="boot")
    return transcript, code, gaps


class Burst(unittest.TestCase):
    def test_bursts_at_boot_and_after_quiet_are_captured_whole(self):
        laptop = module()
        guest = Guest(schedule((0.0005, 400, 5000, "boot"), (1.0, 800, 5000, "late")))
        transcript, code, gaps = run_capture(laptop, guest)
        expected = [row for _, row in guest.schedule]
        self.assertEqual(code, 0)
        self.assertEqual(gaps, 0, "rows scrolled past between screens")
        self.assertEqual(transcript, expected, "the transcript must hold every printed row once, in order")

    def test_burst_beyond_any_slice_is_detected_and_reported(self):
        laptop = module()
        guest = Guest(schedule((0.0005, 200, 5000, "boot"), (0.5, 3000, 60000, "flood")))
        transcript, code, gaps = run_capture(laptop, guest)
        self.assertGreater(gaps, 0, "a loss must be counted, never a clean transcript")
        self.assertLess(len(transcript), len(guest.schedule))
        message = laptop.capture_failure("boot", gaps)
        self.assertIn("LAPTOP CAPTURE FAILED boot", message)
        self.assertIn("no guest verdict", message)

    def test_flood_right_after_start_is_detected(self):
        # The first slice after the banner scrolls more than a screen: counted, even though only the banner
        # had been taken into the transcript (an empty transcript used to hide this loss).
        laptop = module()
        guest = Guest(schedule((0.0001, 3000, 120000, "flood")))
        transcript, code, gaps = run_capture(laptop, guest)
        self.assertGreater(gaps, 0)
        self.assertEqual(transcript[0], "ABSD KERNEL BOOT")

    def test_main_reports_a_gap_as_capture_failure(self):
        source = OVERRIDE.get("text", SCRIPT.read_text())
        verdicts = source[source.index("    ok = True\n    for label, rows, code, gaps in results:"):]
        self.assertIn("print(capture_failure(label, gaps), file=sys.stderr)", verdicts)
        self.assertIn("if code is None or gaps:", verdicts)

    def test_slice_bounds(self):
        laptop = module()
        self.assertAlmostEqual(laptop.next_slice(0.0, ROWS), 29 / laptop.PEAK_FLOOR)  # floor before any rate
        self.assertAlmostEqual(laptop.next_slice(1.0, ROWS), 29 / laptop.PEAK_FLOOR)  # quiet never regrows it
        self.assertAlmostEqual(laptop.next_slice(10000.0, ROWS), 29 / 10000)
        self.assertEqual(laptop.next_slice(1e9, ROWS), laptop.SLICE_MIN)
        self.assertLess(laptop.next_slice(0.0, ROWS) * 2950, ROWS / 2)  # merge73's observed burst fits


MUTANTS = {
    # name: (defect restoring old behaviour, the test that must fail)
    "first-slice-pre-start-pace": (lambda s: s.replace("            pace = run  # the guest runs in sized slices from its first line on\n",
                                                      "", 1), "test_bursts_at_boot_and_after_quiet_are_captured_whole"),
    "quiet-regrows-slice": (lambda s: s.replace("    return min(max(max(rows // 2, 1) / max(peak, PEAK_FLOOR), SLICE_MIN), SLICE_MAX)",
                                               "    return min(max(max(rows // 2, 1) / max(peak, 1.0), SLICE_MIN), SLICE_MAX)", 1),
                            "test_bursts_at_boot_and_after_quiet_are_captured_whole"),
    "start-transcript-empty": (lambda s: s.replace("            transcript = [order[0]]\n            best, k = order, 1\n",
                                                  "            transcript = []\n            best, k = order, 0\n", 1),
                               "test_flood_right_after_start_is_detected"),
    "old-halving-scheme": (lambda s: s.replace(
        "            peak = max(peak, scrolled / pace)\n            run = next_slice(peak, screen.rows)\n",
        "            if scrolled > screen.rows // 4:\n                run = max(run / 2, SLICE_MIN)\n"
        "            elif scrolled < screen.rows // 8:\n                run = min(run * 2, SLICE_MAX)\n", 1).replace(
        "            run = next_slice(peak, screen.rows)\n            pace = run  #", "            run = SLICE_MAX\n            pace = run  #", 1),
        "test_bursts_at_boot_and_after_quiet_are_captured_whole"),
    "gap-not-counted": (lambda s: s.replace("                gaps += 1\n", "", 1),
                        "test_burst_beyond_any_slice_is_detected_and_reported"),
    "gap-not-reported": (lambda s: s.replace("            print(capture_failure(label, gaps), file=sys.stderr)\n",
                                             "            pass\n", 1), "test_main_reports_a_gap_as_capture_failure"),
}


def run_tests(names=None):
    loader = unittest.TestLoader()
    suite = (unittest.TestSuite(loader.loadTestsFromName(f"Burst.{n}", sys.modules[__name__]) for n in names)
             if names else loader.loadTestsFromTestCase(Burst))
    with open(os.devnull, "w") as sink:
        return unittest.TextTestRunner(stream=sink, verbosity=0).run(suite)


def mutants():
    # The unmutated suite first: a mutant "killed" by a test that already fails proves nothing.
    baseline = run_tests()
    print(f"BASELINE: {'GREEN' if baseline.wasSuccessful() else 'FAIL'}")
    if not baseline.wasSuccessful():
        return 1
    original = SCRIPT.read_text()
    failures = 0
    for name, (mutate, pinned) in MUTANTS.items():
        mutated = mutate(original)
        if mutated == original:
            print(f"MUTANT {name}: ERROR (defect did not apply)")
            failures += 1
            continue
        OVERRIDE["text"] = mutated
        try:
            result = run_tests([pinned])
        finally:
            OVERRIDE.pop("text", None)
        if result.errors:
            print(f"MUTANT {name}: ERROR (test raised: {result.errors[0][1].strip().splitlines()[-1]})")
            failures += 1
            continue
        killed = not result.wasSuccessful()
        print(f"MUTANT {name}: {'RED (killed by ' + pinned + ')' if killed else 'SURVIVED'}")
        failures += not killed
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--mutants"]:
        raise SystemExit(mutants())
    if sys.argv[1:]:
        raise SystemExit(__doc__)
    unittest.main(argv=[sys.argv[0]])
