#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "witness", Path(__file__).with_name("native-xhci-witness.py"))
witness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(witness)

ANCHOR = (b"absd$ why sound\r\nsound: foreground graphical lease required; device ready\r\n"
          b"absd$ echo seat-before-tone\r\nseat-before-tone\r\n")
FIRST = ANCHOR + b"absd$ graphical fg-demo a\r\nR4 TONE ACTIVE hz=480 planned_frames=960000\r\n"
FAILURE = b"R4 TONE SUBMIT FAILED error=-116\r\nR4 TONE FAILED status=130\r\n"
BANNER = b"\r\nConsole 1. Press Ctrl-] then ? for console options.\r\n"
RESTORED = b"LOCAL GRAPHICAL INTERRUPT RESTORED\r\n"
FIRST_STATUS = b"absd$ echo tone-a-status=$?\r\ntone-a-status=130\r\n"
SECOND = b"absd$ graphical fg-demo b\r\nR4 TONE ACTIVE hz=800 planned_frames=96000\r\n"
B_FINISH = b"R4 TONE FINISHED hz=800 submitted_frames=96000\r\n"
PREFIX = FIRST + FAILURE + FIRST + FAILURE + BANNER + RESTORED + FIRST_STATUS
BOOT = b"0" * 32


def row(seq, text):
    return b"J1 %s %d 0 6 kernel 1 8 %s\n" % (BOOT, seq, text)


class ReplayTests(unittest.TestCase):
    def test_history_replay_does_not_double_count_or_supply_current_status(self):
        for finish in (b"", B_FINISH):
            with self.subTest(finish=finish):
                second = SECOND + finish
                raw = (PREFIX + second + FIRST + FAILURE + FIRST_STATUS + second
                       + BANNER + b"absd$ ")
                view = witness.console_view(raw, len(FIRST), final=True)
                self.assertEqual(view.count(B_FINISH), bool(finish))
                self.assertEqual(view.count(FIRST_STATUS), 1)
                self.assertEqual(len(view), len(raw))
                self.assertNotIn(b"tone-a-status=130", view[len(PREFIX):])
                self.assertIsNone(witness.distress(raw, [rb"R4 TONE (SUBMIT FAILED|FAILED)"],
                                                   len(FIRST), final=True))

    def test_receiving_the_redraw_in_chunks(self):
        history = FIRST + FAILURE + FIRST_STATUS + SECOND + B_FINISH
        raw = PREFIX + SECOND + B_FINISH + history + BANNER + b"absd$ "
        for end in range(len(PREFIX), len(raw) + 1):
            with self.subTest(end=end):
                view = witness.console_view(raw[:end], len(FIRST))
                self.assertLessEqual(view.count(B_FINISH), 1)
                self.assertNotIn(FAILURE, view)

    def test_same_error_outside_proven_replay_is_distress(self):
        bad_cases = (
            PREFIX + SECOND + FAILURE + BANNER,
            PREFIX + SECOND + FIRST + FAILURE + FIRST_STATUS + SECOND,
        )
        for raw in bad_cases:
            with self.subTest(raw=raw):
                self.assertIsNotNone(witness.distress(raw, [rb"R4 TONE (SUBMIT FAILED|FAILED)"],
                                                      len(FIRST), final=True))

    def test_redraw_with_a_new_completion_cannot_supply_the_missing_step(self):
        raw = PREFIX + SECOND + FIRST + FAILURE + FIRST_STATUS + B_FINISH + BANNER
        with self.assertRaisesRegex(ValueError, "console history disagrees"):
            witness.console_view(raw, len(FIRST), final=True)

    def test_other_distress_is_checked_on_the_raw_transcript(self):
        initial = FIRST + b"ABSD PANIC\r\n" + FAILURE
        raw = initial + initial + BANNER + RESTORED + b"absd$ "
        self.assertEqual(witness.distress(raw, [rb"ABSD PANIC"], len(FIRST), final=True),
                         rb"ABSD PANIC")

    def test_replayed_journal_receipt_cannot_fill_missing_post_unplug_step(self):
        dma = b"XHCI SLOT DMA slot=3 set=0 evidence=DEVICE-REPORTED assumption=DEVICE-TRUST boundary=disable reuse=controller-pool"
        retired = b"XHCI SLOT RETIRED slot=3 port=7 class=mouse"
        old = row(6, retired)
        current = row(11, dma)
        entries = witness.records(old + current + old + current, BOOT)
        self.assertEqual([seq for seq, _, _ in entries], [6, 11])
        self.assertIsNone(witness.mouse_retirement(entries, 10, 3, 7))
        self.assertIsNone(witness.mouse_retirement(
            witness.records(current + row(12, retired.replace(b"port=7", b"port=8")), BOOT), 10, 3, 7))
        self.assertEqual(witness.mouse_retirement(
            witness.records(current + row(12, retired), BOOT), 10, 3, 7), (12, 0))
        with self.assertRaisesRegex(ValueError, "conflicting journal sequence 11"):
            witness.records(current + row(11, retired), BOOT)


    def test_keyboard_reuse_requires_enforcement_or_a_different_set(self):
        fresh = (b"USB KEYBOARD DMA generation=2 stop=device-reported old=retained old-set=0 "
                 b"pool=fresh set=%d remaining=31 reset=1 halted=1 bme-readback=clear")
        reclaim = (b"USB KEYBOARD RECLAIM generation=2 stop=enforced r3=confirmed set=0 "
                   b"reset=1 halted=1 bme-readback=clear")
        for line, expected in ((fresh % 0, False), (fresh % 1, True), (reclaim, True)):
            with self.subTest(line=line):
                self.assertEqual(witness.keyboard_dma(
                    witness.records(row(13, line), BOOT), 12, (14, 2, 1), 0), expected)
        self.assertFalse(witness.keyboard_dma(
            witness.records(row(12, reclaim), BOOT), 12, (14, 2, 1), 0))


if __name__ == "__main__":
    unittest.main()
