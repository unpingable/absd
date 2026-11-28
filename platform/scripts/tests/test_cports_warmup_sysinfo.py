"""Actual CportsMatrix warmup reply/cleanup contract; no guest or SSH."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
from test_c_kit_sysinfo import OUTPUT, DENIED, KNOWN

spec = importlib.util.spec_from_file_location('cports_warmup_consumer', HERE.parent / 'cports-matrix.py')
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


def fixture(result):
    matrix = cp.CportsMatrix.__new__(cp.CportsMatrix)
    matrix.steps, matrix.warmed = 0, False
    reading = dict(images=0, kernel='kernel fixture', objects=[], fsd=10,
                   memory='memory: 4 KiB free, 400 KiB allocated (1 + 100 frames of 4096 bytes)')
    matrix.stable = Mock(return_value=reading)
    matrix.rest_kernel = Mock()
    matrix.rest_opens = Mock()
    matrix.t = types.SimpleNamespace(spawn_count=lambda: 0, await_spawns=lambda *args: None,
                                     all_images=lambda: 0)
    held = types.SimpleNamespace(returncode=0, communicate=Mock(return_value=(b'', b'')))
    matrix.hold = Mock(return_value=held)
    matrix.ssh = Mock(return_value=result)
    def check(label, ok, detail=''):
        if not ok:
            raise cp.sm.Failed(label + ': ' + detail)
    matrix.check = check
    return matrix, held


class WarmupSysinfo(unittest.TestCase):
    def test_complete_replies_reach_after_and_retire_held_session(self):
        # Shared reader intentionally allows forward-compatible extra fields.
        for reply in ((1, OUTPUT, b''), (0, OUTPUT.replace(DENIED, KNOWN), b''),
                      (1, OUTPUT + b'future: ready\n', b'')):
            for rehearsal in (False, True):
                with self.subTest(reply=reply[0], rehearsal=rehearsal):
                    matrix, held = fixture(reply)
                    with contextlib.redirect_stdout(io.StringIO()):
                        matrix.frames_warmup(rehearsal=rehearsal)
                    held.communicate.assert_called_once_with(b'', timeout=120)
                    self.assertEqual(matrix.stable.call_args_list[-1].args, ('frames warmup', 'after'))
                    self.assertTrue(matrix.warmed)
                    self.assertEqual(matrix.steps, 0)

    def test_partial_or_mismatched_reply_never_advances_and_still_retires(self):
        replies = [(0, b'memory: fixture', b''), (0, OUTPUT, b''),
                   (1, OUTPUT.replace(DENIED, KNOWN), b''),
                   (1, OUTPUT, b'unexpected'),
                   (1, OUTPUT.replace(b'refused: -1', b'refused: -22'), b''),
                   (1, OUTPUT.replace(b'memory:', b'memory: corrupt'), b'')]
        replies += [(1, OUTPUT.replace(line, b''), b'') for line in OUTPUT.splitlines(keepends=True)]
        for number, reply in enumerate(replies):
            for rehearsal in (False, True):
                with self.subTest(reply=number, rehearsal=rehearsal):
                    matrix, held = fixture(reply)
                    with self.assertRaisesRegex(cp.sm.Failed, 'sysinfo answers while a second session is held'):
                        matrix.frames_warmup(rehearsal=rehearsal)
                    held.communicate.assert_called_once_with(b'', timeout=120)
                    self.assertEqual(matrix.stable.call_count, 1)
                    self.assertFalse(matrix.warmed)
                    self.assertEqual(matrix.steps, 0)


if __name__ == '__main__':
    unittest.main()
