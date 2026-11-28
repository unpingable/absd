#!/usr/bin/env python3
"""Host-only controls for console_join: file-server records that init's console
arbiter split around a worker frame. The fixtures are verbatim serial excerpts
from larry runs on the latest pair (FAULT-231.md, REVERIFY.md)."""
import pathlib
import re
import sys
import unittest
sys.dont_write_bytecode = True
here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
import console_join as cj  # noqa: E402
import warm_baseline as wb  # noqa: E402

CKIT = (here / "fixtures" / "console-split-ckit.serial").read_text()
SURVIVAL = (here / "fixtures" / "console-split-survival.serial").read_text()
CKIT_BOOT = "890553b42ff24c79b72932b4d8327362"
SURVIVAL_BOOT = "550ecf7476219f76446a2354df738068"
OLD_READY = re.compile(r"(?m)^FSD CAPACITY boot=([0-9a-f]{32}) ")


def old_latest_capacity(text, prefix):
    """warm_baseline.latest_capacity before console_join (the 10-13 parser)."""
    lines = [line for line in text.splitlines() if line.startswith(prefix + ' ')]
    if not lines:
        return None
    fields = {}
    for token in lines[-1][len(prefix) + 1:].split():
        parts = token.split('=', 1)
        if len(parts) != 2 or parts[0] in fields:
            return None
        key, value = parts
        fields[key] = int(value) if value.isascii() and value.isdigit() and key != 'boot' else value
    return fields


def capacity(boot, objects=5):
    return (f"FSD CAPACITY boot={boot} settled_releases=0 fs_objects={objects} rotated_logs=0 bound=0 "
            f"opens=0 logger_opens=0 draining=0 heap_pages_peak=16 heap_free_pages=1")


FRAME = "EXTERNAL OUTPUT CHUNK offset=0000000000000000 data=0a"


class NegativeControl(unittest.TestCase):
    """The captured split defeats the old parsers and not the new ones."""

    def test_fixtures_hold_the_split(self):
        self.assertIn(f"FSD CAPACITY boot={CKIT_BOOT} settled_releases=0 fs_objects=163 [console partial]", CKIT)
        self.assertIn("FSD CAPACITY boot=550ecf7476219f7 [console partial]", SURVIVAL)

    def test_old_ckit_parser_fails(self):
        self.assertIsNone(old_latest_capacity(CKIT, "FSD CAPACITY"))
        self.assertIsNone(old_latest_capacity(SURVIVAL, "FSD CAPACITY"))

    def test_old_survival_ready_fails(self):
        self.assertIsNone(OLD_READY.search(SURVIVAL))

    def test_new_ckit_parser_reads_the_record(self):
        fsd = wb.latest_capacity(CKIT, "FSD CAPACITY")
        self.assertEqual(fsd, {"boot": CKIT_BOOT, "settled_releases": 0, "fs_objects": 163, "rotated_logs": 0,
                               "bound": 0, "opens": 0, "logger_opens": 0, "draining": 0,
                               "heap_pages_peak": 16, "heap_free_pages": 1})

    def test_new_survival_ready_reads_the_boot_id(self):
        m = OLD_READY.search(cj.rejoin(SURVIVAL))
        self.assertEqual(m.group(1), SURVIVAL_BOOT)
        self.assertIn("FSD READY channels=20 slots=18 fs_seq=561 formatted=false fs_objects=147\n",
                      cj.rejoin(SURVIVAL))

    def test_other_fragments_are_left_alone(self):
        # logd's and FSD STATS's fragments have no registered grammar here.
        joined = cj.rejoin(SURVIVAL)
        self.assertIn("essed=0 rotations=0 memory_evict [console partial]", joined)
        self.assertIn("FSD STATS phase=ready", joined)
        self.assertNotIn("6446a2354df738068 settled_releases", joined.replace(SURVIVAL_BOOT, ""))


class Join(unittest.TestCase):
    def test_whole_lines_unchanged(self):
        text = "A\n" + capacity("a" * 32) + "\nB\n"
        self.assertEqual(cj.rejoin(text), text)

    def test_cut_inside_the_name(self):
        whole = capacity("b" * 32)
        text = f"FSD CAP [console partial]\n{FRAME}\n{whole[7:]}\n"
        self.assertEqual(cj.records(text, "FSD CAPACITY"), [whole])

    def test_three_pieces_and_a_limit_marker(self):
        whole = capacity("c" * 32)
        text = (f"{whole[:30]} [console partial]\n{FRAME}\n{whole[30:60]} [console limit; continued]\n"
                f"other\n{whole[60:]}\n")
        self.assertEqual(cj.records(text, "FSD CAPACITY"), [whole])

    def test_continuation_not_yet_arrived_is_unavailable_not_older(self):
        old = capacity("d" * 32, 1)
        new = capacity("d" * 32, 2)
        text = f"{old}\n{new[:40]} [console partial]\n{FRAME}\n"
        self.assertEqual(cj.records(text, "FSD CAPACITY"), [old, None])
        self.assertIsNone(wb.latest_capacity(text, "FSD CAPACITY"))
        # Once it arrives the newest record is read.
        self.assertEqual(wb.latest_capacity(text + new[40:] + "\n", "FSD CAPACITY")["fs_objects"], 2)

    def test_cut_name_never_falls_back_to_an_older_line(self):
        old = capacity("e" * 32, 1)
        text = f"{old}\nFSD CAPA [console partial]\n{FRAME}\n"
        self.assertIsNone(wb.latest_capacity(text, "FSD CAPACITY"))

    def test_no_join_across_the_producers_next_record(self):
        first = capacity("f" * 32, 1)
        second = capacity("f" * 32, 2)
        # The first record's tail is missing; the second record must not be
        # used to complete it.
        text = f"{first[:50]} [console partial]\n{second}\n{first[50:]}\n"
        self.assertEqual(cj.records(text, "FSD CAPACITY"), [None, second])

    def test_non_matching_candidate_is_not_joined(self):
        text = f"{capacity('a' * 32)[:50]} [console partial]\n{FRAME}\nnot the rest\n"
        self.assertEqual(cj.records(text, "FSD CAPACITY"), [None])
        self.assertEqual(cj.rejoin(text), text)

    def test_every_cut_position_rejoins_or_is_unavailable(self):
        # Including each cut inside the 13-byte "FSD CAPACITY " name: the
        # gate must never read the older complete line instead.
        old = capacity("1" * 32, 1)
        whole = capacity("2" * 32, 2)
        for cut in range(1, len(whole)):
            text = f"{old}\n{whole[:cut]} [console partial]\n{FRAME}\n"
            with self.subTest(cut=cut):
                self.assertIsNone(wb.latest_capacity(text, "FSD CAPACITY"))
                self.assertIn(f"{whole[:cut]} [console partial]", cj.rejoin(text))
                got = wb.latest_capacity(text + whole[cut:] + "\n", "FSD CAPACITY")
                self.assertEqual(got and got["boot"], "2" * 32)

    def test_cut_in_a_trailing_number_is_ambiguous_and_refused(self):
        whole = capacity("a" * 32)  # ends heap_free_pages=1
        cut = whole + "2"  # heap_free_pages=12, cut between 1 and 2
        for between in ("7",):
            text = f"{cut[:-1]} [console partial]\n{between}\n{FRAME}\n2\n"
            self.assertEqual(cj.records(text, "FSD CAPACITY"), [None], between)
        # Blank presentation lines are not continuations; only the actual
        # nonempty tail can complete this current-emitter record.
        text = f"{cut[:-1]} [console partial]\n\n{FRAME}\n2\n"
        self.assertEqual(cj.records(text, "FSD CAPACITY"), [cut])
        # With no other candidate the single completion is taken.
        text = f"{cut[:-1]} [console partial]\n{FRAME}\n2\n"
        self.assertEqual(cj.records(text, "FSD CAPACITY"), [cut])

    def test_unfinished_last_line_is_never_a_continuation(self):
        whole = capacity("a" * 32)
        # The log ends without a newline after "...heap_free_pages=1": the
        # writer may still be adding digits.
        self.assertEqual(cj.records(f"{whole[:-1]} [console partial]\n{whole[-1]}", "FSD CAPACITY"), [None])
        self.assertEqual(cj.records(f"{whole[:-1]} [console partial]\n", "FSD CAPACITY"), [None])

    def test_unregistered_prefix_keeps_plain_semantics(self):
        text = "SERVED CAPACITY boot=1 slots=0\nSERVED CAPACITY boot=2 [console partial]\n"
        self.assertEqual(cj.records(text, "SERVED CAPACITY"),
                         ["SERVED CAPACITY boot=1 slots=0", "SERVED CAPACITY boot=2 [console partial]"])


if __name__ == "__main__":
    unittest.main()
