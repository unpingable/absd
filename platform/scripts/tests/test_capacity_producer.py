"""Exercise the actual source guard on current producers and owned substitutions."""
import ast
from pathlib import Path
import re
import tempfile
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import served_capacity
source = ROOT / 'scripts/test_capacity_line.py'
functions = [n for n in ast.parse(source.read_text()).body
             if isinstance(n, ast.FunctionDef) and n.name == 'producer_line']
assert len(functions) == 1
namespace = {'re': re}
exec(compile(ast.Module(body=functions, type_ignores=[]), str(source), 'exec'), namespace)
producer_line = namespace['producer_line']
MARKER = 'let heap_free_pages = absd_runtime::heap_free_pooled_pages();'
PRODUCERS = {'SERVED': ('served/src/absd.rs', 'report_quiescent_capacity')}


def invoke(text, prefix):
    values = dict(boot='a' * 32, heap_free_pages=123, accepted_reclaimed=4,
                  slots=0, pool=0, fs_settlement='unobserved', settled_releases=4, rotated_logs=0,
                  bound=0, opens=0, draining=0)
    args = (4, 0, 3, 58, 24, 1, 635, 254, 'down') if prefix == 'SERVED' else (1, 0, 254)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'producer.rs'
        path.write_text(text)
        return producer_line(path, prefix, values, args)


class ProducerScope(unittest.TestCase):
    def test_current_producers_and_unrelated_sampling_are_accepted(self):
        for prefix, (path, _) in PRODUCERS.items():
            text = (ROOT / path).read_text()
            for extra in ('', '\nfn unrelated() {\n    ' + MARKER + '\n}\n'):
                with self.subTest(prefix=prefix, extra=bool(extra)):
                    self.assertEqual(served_capacity.parse(invoke(text + extra, prefix).rstrip('\n'))['heap_free_pages'], 123)

    def test_named_output_fields_can_move(self):
        text = (ROOT / 'served/src/absd.rs').read_text()
        changed = text.replace('SERVED CAPACITY boot={boot} ', 'SERVED CAPACITY ').replace(
            ' heap_free_pages={heap_free_pages}', ' heap_free_pages={heap_free_pages} boot={boot}')
        row = served_capacity.parse(invoke(changed, 'SERVED').rstrip('\n'))
        self.assertEqual(row['boot'], 'a' * 32)
        self.assertEqual(row['heap_free_pages'], 123)

    def test_only_local_preceding_binding_satisfies_guard(self):
        for prefix, (path, name) in PRODUCERS.items():
            text = (ROOT / path).read_text()
            start = text.index('\nfn ' + name + '(') + 1
            end = text.index('\n}', start) + 2
            body = text[start:end]
            self.assertEqual(body.count(MARKER), 1)
            substitutions = {
                'missing': body.replace(MARKER, ''),
                'duplicate': body.replace(MARKER, MARKER + '\n    ' + MARKER),
                'late': body.replace(MARKER, '')[:-1] + '    ' + MARKER + '\n}',
                'wrong-accessor': body.replace('absd_runtime::heap_free_pooled_pages()', '0'),
                'missing-output': body.replace(' heap_free_pages={heap_free_pages}', ''),
            }
            for label, changed in substitutions.items():
                with self.subTest(prefix=prefix, variant=label):
                    with self.assertRaises(AssertionError):
                        invoke(text[:start] + changed + text[end:], prefix)
            # A matching sample in an earlier, unrelated function must not
            # satisfy the named producer's binding (the old global check did).
            outside = 'fn unrelated() {\n    ' + MARKER + '\n}\n' + text.replace(MARKER, '')
            with self.subTest(prefix=prefix, variant='outside-only'):
                with self.assertRaises(AssertionError):
                    invoke(outside, prefix)


if __name__ == '__main__':
    unittest.main()
