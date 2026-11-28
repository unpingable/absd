"""Run both real C-kit sysinfo consumers with retained net-fsd output."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('c_kit_sysinfo', ROOT / 'scripts/c-kit-matrix.py')
ck = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ck)
import sysinfo_text
# Exact sysinfo reply retained in the merge58 p-c-kit failure log.
OUTPUT = b'''release: dev (kernel_abi 2, fsd_protocol 3, fs_format 2, app_abi 1)
boot: c337593234304fd8b3eb45fd7c42b25d, up 0 days 00:00:30 (30578 ticks)
memory: 2080980 KiB free, 3504 KiB allocated (520245 + 876 frames of 4096 bytes)
kernel: 5 process slots, 124 handles, 52 pipes, 2 cells
limits: unknown (kernel capacity query refused: -1)
filesystem: absd:5d984a4808598256, 9576 KiB, 7808 KiB used (82%), 1768 KiB free, commit 1047
'''
DENIED = b'limits: unknown (kernel capacity query refused: -1)'
KNOWN = b'limits: 32 processes, 128 handles/process, 64 spawn transfers, 128 pipes, 32 cells'


def consume(result, held):
    matrix = ck.KitMatrix.__new__(ck.KitMatrix)
    matrix.checks, matrix.passed, matrix.connections = 0, [], 0
    matrix.ssh = lambda command: result
    matrix.t = types.SimpleNamespace(all_images=lambda: 0, spawn_count=lambda: 0,
                                     await_spawns=lambda *args: None, live_images=lambda: [1, 2])
    matrix.client = types.SimpleNamespace(base=lambda operator: [])
    matrix.op = None
    memory, kernel = sysinfo_text.measured_lines(1, OUTPUT, b'')
    reading = {'memory': memory, 'kernel': kernel,
               'images': 0, 'objects': []}
    matrix.stable = lambda *args, **kwargs: reading
    process = types.SimpleNamespace(returncode=0, communicate=lambda *args, **kwargs: (b'', b''))
    with contextlib.redirect_stdout(io.StringIO()):
        if held:
            with patch.object(ck.subprocess, 'Popen', return_value=process):
                return matrix.live_frames('fixture', ['reader'])
        return matrix.sysinfo()


class SysinfoTests(unittest.TestCase):
    def test_documented_capacity_refusal(self):
        for held in (False, True):
            with self.subTest(held=held):
                consume((1, OUTPUT, b''), held)

    def test_known_capacity(self):
        for held in (False, True):
            with self.subTest(held=held):
                consume((0, OUTPUT.replace(DENIED, KNOWN), b''), held)

    def test_unknown_extra_line_is_additive(self):
        for held in (False, True):
            with self.subTest(held=held):
                consume((1, OUTPUT + b'extra: unknown\n', b''), held)

    def test_rejects_other_failures(self):
        variants = [
            (0, OUTPUT, b''), (2, OUTPUT, b''), (1, OUTPUT, b'unexpected stderr'),
            (1, OUTPUT.replace(b'refused: -1', b'refused: -22'), b''),
            (0, OUTPUT.replace(DENIED, KNOWN), b'unexpected stderr'),
            (1, OUTPUT.replace(DENIED, KNOWN), b''),
            (1, OUTPUT + b'limits: unknown (kernel capacity query refused: -1)\n', b''),
            (1, OUTPUT.replace(b'filesystem: absd:', b'filesystem: unknown '), b''),
            (1, OUTPUT.replace(b'00:00:30', b'00:99:30'), b''),
            (1, OUTPUT.replace(b'2080980 KiB', b'unknown KiB'), b''),
            (1, OUTPUT.replace(b'124 handles', b'unknown handles'), b''),
            (1, OUTPUT.replace(b'release: dev (', b'release: unknown ('), b''),
            (1, OUTPUT + b'\xff', b''),
        ]
        for line in OUTPUT.splitlines(keepends=True):
            variants.append((1, OUTPUT.replace(line, b''), b''))
        for number, result in enumerate(variants):
            for held in (False, True):
                with self.subTest(variant=number, held=held):
                    with self.assertRaises(ck.sm.Failed):
                        consume(result, held)


if __name__ == '__main__':
    unittest.main()
