"""Host controls for the stage batch framing, checkpoint and retry rules."""
import hashlib
import pathlib
import struct
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import import_batches as batch


class ImportBatches(unittest.TestCase):
    def test_packs_by_wire_bytes_and_gives_oversize_file_its_own_batch(self):
        a, b, c, d = ("/a", b"a"), ("/b", b"b"), ("/c", b"c" * 500), ("/d", b"d")
        plan = batch.plan([a, b, c, d], budget=100)
        self.assertEqual(plan, [[a, b], [c], [d]])
        wire, receipts = batch.encode(plan)
        self.assertEqual(wire[:20], b"ABSDBAT1" + struct.pack("<III", 0, 3, 2))
        self.assertIn(hashlib.sha256(b"a").digest() + b"a", wire)
        self.assertEqual(len(receipts), 3)
        self.assertTrue(receipts[0].startswith("FIXTURE BATCH OK index=1 files=2 sha256="))
        self.assertEqual(batch.plan([]), [])

    def test_retry_after_every_boundary_and_in_the_middle_of_each_batch(self):
        files = [(f"/releases/b/bin/{i}", bytes([i]) * (i + 1)) for i in range(7)]
        batches = batch.plan(files, budget=140)
        self.assertGreater(len(batches), 1)
        self.assertGreater(len(batches[0]), 1)
        original = {"/absd/selected": b"a\n", "/etc/site": b"untouched"}
        # A kill is a prefix of atomic file renames, including a cut before
        # the first rename and after the last rename but before settlement.
        for stop in range(len(files) + 1):
            with self.subTest(stop=stop):
                observed = dict(original, **dict(files[:stop]))
                self.assertEqual(batch.remaining(original, observed, files), files[stop:])
                self.assertEqual(observed, dict(original, **dict(files[:stop])))

    def test_resume_refuses_a_hole_conflicting_bytes_and_effects_outside_the_plan(self):
        files = [("/releases/b/bin/1", b"one"), ("/releases/b/bin/2", b"two")]
        original = {"/absd/selected": b"a\n"}
        for current in (
            dict(original, **{files[1][0]: files[1][1]}),
            dict(original, **{files[0][0]: b"wrong"}),
            dict(original, **{"/var/unexpected": b"extra"}),
            {"/absd/selected": b"b\n"},
        ):
            with self.subTest(current=current), self.assertRaises(ValueError):
                batch.remaining(original, current, files)

    def test_ordered_receipts_and_clean_stop_are_required(self):
        _, receipts = batch.encode([[("/a", b"x")], [("/b", b"y")]])
        lines = ["FS MOUNT OK", *receipts, "FIXTURE IMPORT OK files=2"]
        batch.verify_transcript("3", "\n".join(lines), receipts, 2)
        for status, altered in (
            ("0", lines), ("3", lines[:-1]), ("3", [*lines, receipts[-1]]),
            ("3", [lines[0], *reversed(receipts), lines[-1]]),
            ("3", [*lines, "ABSD PANIC wrong"]), ("3", [*lines, "KERNEL FAULT vector=14"]),
        ):
            with self.subTest(status=status, altered=altered), self.assertRaises(ValueError):
                batch.verify_transcript(status, "\n".join(altered), receipts, 2)


if __name__ == "__main__":
    unittest.main()
