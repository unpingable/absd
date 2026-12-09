#!/usr/bin/env python3
"""Shared formatter vector and semantic refusal controls for the real reader."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('observer_reader', ROOT / 'scripts/check-region-observer.py')
reader = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reader)
PREFIX = b'REGIONS OBSERVER '
BOOT = bytes(range(16)).hex()
GOLDEN = (ROOT / 'tests/fixtures/region_observer_v1.serial').read_bytes()


def objects():
    return [json.loads(line[len(PREFIX):]) for line in GOLDEN.splitlines()]


def framed(rows):
    def encoded(row):
        return PREFIX + json.dumps(row, separators=(',', ':')).encode() + b'\n'
    digest = 0x811C9DC5
    for byte in b''.join(encoded(row) for row in rows[1:-1]):
        digest = ((digest ^ byte) * 0x01000193) & 0xFFFFFFFF
    rows[-1]['digest'] = f'{digest:08x}'
    rows[-1]['records'] = len(rows) - 2
    return b''.join(encoded(row) for row in rows)


class Summary(unittest.TestCase):
    def read(self, raw=GOLDEN):
        return reader.read(raw, BOOT)[(1, 1)]

    def refuse(self, raw):
        with self.assertRaises(ValueError):
            self.read(raw)

    def test_shared_vector_preserves_independent_maxima_and_final_identity(self):
        s = self.read()
        self.assertEqual(s['peaks']['total']['value'], 16)
        self.assertEqual(s['peaks']['tables']['value'], 5)
        self.assertEqual(s['coverage']['heap']['checkpoint'], 1)
        self.assertEqual(s['coverage']['leaves']['checkpoint'], 2)
        reader.validate_subject(s, 4, 2, require_published=False)
        with self.assertRaises(ValueError):
            reader.validate_subject(s, 4, 2, require_published=False, simultaneous=True)
        reader.validate_subject(s, 4, 1, require_published=False, simultaneous=True)
        with self.assertRaises(ValueError):
            reader.validate_subject(s, 4, 2, require_published=True)

    def test_truncated_duplicate_reordered_or_wrong_identity_refuse(self):
        lines = GOLDEN.splitlines(keepends=True)
        self.refuse(b''.join(lines[:-1]))
        self.refuse(GOLDEN[:-1])
        self.refuse(b''.join(lines[:3] + [lines[2]] + lines[3:]))
        lines[2], lines[3] = lines[3], lines[2]
        self.refuse(b''.join(lines))
        rows = objects()
        rows[2], rows[3] = rows[3], rows[2]
        self.refuse(framed(rows))
        for key, value in [('inc', 2), ('pid', 2), ('boot', 'ff' * 16)]:
            rows = objects()
            rows[3][key] = value
            self.refuse(framed(rows))

    def test_semantic_failures_refuse_even_with_recomputed_digest(self):
        changes = [
            (5, 'value', 17),        # summed role maxima != simultaneous total
            (7, 'heap_pages', 1),    # wrong heap witness under its peak value
            (8, 'checkpoint', 1),    # different coverage claiming same checkpoint
            (7, 'allocator_event', 9),  # tables/user conflict with this event
            (9, 'allocator_event', 22), # terminal checkpoint not final mutation
            (10, 'user', 1),
            (10, 'present', True),
            (10, 'closed', False),
            (1, 'stack_used', None),
            (1, 'events', True),
            (2, 'value', -1),
            (2, 'event', 25),
            (7, 'low', 550024249345),
            (7, 'leaves', 0),
            (0, 'heap_end', 550829555713),
        ]
        for index, field, value in changes:
            with self.subTest(index=index, field=field):
                rows = objects()
                rows[index][field] = value
                self.refuse(framed(rows))

    def test_held_presence_used_and_high_water_are_separate(self):
        rows = objects()
        # A consistent admission-only held witness has no owned frames.
        rows[6].update(value=9, event=1, present=True, total=9, used=0, held=9)
        # Event1 is not otherwise a stored ownership witness in this vector.
        s = self.read(framed(rows))
        self.assertTrue(s['peaks']['held']['present'])
        with self.assertRaises(ValueError):
            reader.validate_subject(s, 4, 2, require_published=False)
        inconsistent = objects()
        inconsistent[6].update(value=8, event=1, present=True, total=9, used=1, held=8)
        self.refuse(framed(inconsistent))
        rows[6]['held'] = 0
        self.refuse(framed(rows))
        rows = objects()
        rows[6]['present'] = True
        self.refuse(framed(rows))

    def test_unknown_fields_versions_json_types_and_duplicate_keys_refuse(self):
        for index, key, value in [(0, 'v', 2), (0, 'v', True), (3, 'mystery', 1), (2, 'value', 4.0), (10, 'closed', 1)]:
            rows = objects()
            rows[index][key] = value
            self.refuse(framed(rows))
        self.refuse(GOLDEN.replace(b'"pid":1', b'"pid":1,"pid":1', 1))
        self.refuse(GOLDEN.replace(b'"events":24', b'"events":NaN', 1))
        self.refuse(GOLDEN.replace(b'"digest":"', b'"digest":"0', 1))
        rows = objects()
        rows[-1]['digest'] = '00000000'
        self.refuse(b''.join(PREFIX + json.dumps(row, separators=(',', ':')).encode() + b'\n' for row in rows))
        for value in [[], {}, None]:
            rows = objects()
            rows[2]['type'] = value
            self.refuse(framed(rows))

    def test_refusal_or_serial_loss_is_not_hidden_by_a_good_selected_subject(self):
        self.refuse(b'REGIONS OBSERVER REFUSED v=1 pid=99 incarnation=1\n' + GOLDEN)
        self.refuse(b'serial transmit loss bytes=1\n' + GOLDEN)
        self.refuse(b'')
        self.read(b'ordinary boot diagnostics\r\n' + GOLDEN + b'ordinary terminal\n')


if __name__ == '__main__':
    unittest.main()
