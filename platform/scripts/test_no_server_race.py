#!/usr/bin/env python3
"""Host controls for the no_server refusal of a refused served successor:
sshd's VERSION write races the refused file server's exit, so its refusal
is status -5 (the write was taken, then end of file) or -32 (no reader at
the write; kernel ERROR_PIPE). Both pass; every other status fails. The
serial logs are synthetic: parser controls, not guest evidence."""

import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("survival_recovery", HERE / "survival-recovery.py")
sr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sr)
guest = sr.fence_guest


def chunk(text):
    return f"EXTERNAL OUTPUT CHUNK offset=0 data={text.encode().hex()}\n"


def successor(status):
    return ("ABSD KERNEL BOOT\nSTORAGE FENCE fence=none reason=not_declared\n"
            f"{guest.WRITABLE_REFUSED}\n"
            + chunk(f"FSD PROTOCOL REFUSED reason=no_server status={status}\n") +
            "SERVED RECOVERY REFUSED generation_not_ready\ninit: FAILED at served worker\n"
            "DURABLE status=99 block_writes=0 block_flushes=0 block_errors=0 halt=failed\n").encode()


class NoServerRace(unittest.TestCase):
    def test_both_race_outcomes_pass(self):
        for status in ("-5", "-32"):
            with self.subTest(status=status):
                self.assertEqual(guest.require_served_successor_refusal(successor(status), "7"),
                                 guest.WRITABLE_REFUSED)

    def test_other_statuses_fail(self):
        for status in ("-2", "-110", "-3", "-320", "-5 ", "5", "-32x", ""):
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                guest.require_served_successor_refusal(successor(status), "7")

    def test_console_line_alone_does_not_count(self):
        # logd prints its own refusal on the console; only sshd's capture counts.
        raw = successor("-2").replace(b"SERVED RECOVERY REFUSED",
                                      b"FSD PROTOCOL REFUSED reason=no_server status=-32\nSERVED RECOVERY REFUSED")
        with self.assertRaises(RuntimeError):
            guest.require_served_successor_refusal(raw, "7")


if __name__ == "__main__":
    unittest.main()
