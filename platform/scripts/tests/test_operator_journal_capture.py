"""Retain existing operator journal replies before parsing; no extra SSH."""
import ast
import contextlib
import importlib.util
import io
import os
import pathlib
import re
import sys
import tempfile
import time
import unittest
sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
SOURCE = HERE.parent / 'operator-matrix.py'
ORIGINAL = SOURCE.read_text()

def expected(result, parser):
    rc, out, err = result
    if rc != 0:
        return (None, f'logs rc={rc} {err[-400:]!r}')
    try:
        return (parser(out), '')
    except ValueError as error:
        return (None, str(error))

def method(text, work, result):
    tree = ast.parse(text)
    cls = next((n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'OperatorMatrix'))
    fn = next((n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == 'sshd_journal'))
    notice = next((n for n in tree.body if isinstance(n, ast.Assign) and any((isinstance(t, ast.Name) and t.id == 'JOURNAL_NOTICE' for t in n.targets))))
    spec = importlib.util.spec_from_file_location('journal_parser', SOURCE.parent / 'sshd_journal.py')
    parser = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parser)
    ns = dict(re=re, sys=sys, pathlib=pathlib, tempfile=tempfile, time=time, sshd_lines=parser.sshd_lines)
    exec(compile(ast.Module(body=[notice, fn], type_ignores=[]), str(SOURCE), 'exec'), ns)

    class Fixture:
        calls = 0

        def ssh(self, command, **kwargs):
            self.calls += 1
            assert command == 'logs --volatile -u sshd --export' and kwargs == {'timeout': 120}
            return result
    obj = Fixture()
    obj.work = work
    return (obj, lambda: ns['sshd_journal'](obj), ns)

class Capture(unittest.TestCase):

    def test_exact_bytes_before_parse_no_extra_ssh_and_no_overwrite(self):
        with tempfile.TemporaryDirectory(dir=HERE, prefix='capture-fixture-') as d:
            work = pathlib.Path(d)
            for i, result in enumerate([(17, b'\x00\xffbroken\n', b'\x1b[?2004h\xff\x00\n'), (0, b'not J1\xff\n', b''), (0, b'', b''), (0, b'J1 ' + b'0' * 32 + b' 7 8 5 service.sshd 7 0 pid=12 stream=stdout hello\\x0a\n', b'')]):
                obj, call, ns = method(ORIGINAL, work, result)
                wanted = expected(result, ns['sshd_lines'])
                seen = []
                real = ns['sshd_lines']

                def parse(raw):
                    receipts = list((work / 'sshd-journal-observations').glob('observation-*'))
                    self.assertEqual(len(receipts), i + 1)
                    newest = max(receipts, key=lambda p: p.stat().st_mtime_ns)
                    self.assertEqual((newest / 'stdout.bin').read_bytes(), result[1])
                    self.assertEqual((newest / 'stderr.bin').read_bytes(), result[2])
                    seen.append(True)
                    return real(raw)
                ns['sshd_lines'] = parse
                self.assertEqual(call(), wanted)
                self.assertEqual(obj.calls, 1)
                receipts = list((work / 'sshd-journal-observations').glob('observation-*'))
                self.assertEqual(len(receipts), i + 1)
                self.assertEqual(bool(seen), result[0] == 0)
            snapshots = {p: p.read_bytes() for p in work.rglob('*') if p.is_file()}
            obj, call, _ = method(ORIGINAL, work, (0, b'', b''))
            call()
            self.assertEqual(obj.calls, 1)
            for p, data in snapshots.items():
                self.assertEqual(p.read_bytes(), data)
            for p in (work / 'sshd-journal-observations').iterdir():
                self.assertEqual(p.stat().st_mode & 511, 448)
                meta = (p / 'result.txt').read_text()
                self.assertIn('command=logs --volatile -u sshd --export\n', meta)
            self.assertTrue(any(('rc=17\n' in (p / 'result.txt').read_text() for p in (work / 'sshd-journal-observations').iterdir())))

    def test_capture_error_preserves_original_verdict_and_warns(self):
        with tempfile.TemporaryDirectory(dir=HERE, prefix='capture-fixture-') as d:
            work = pathlib.Path(d)
            (work / 'sshd-journal-observations').write_bytes(b'blocked')
            result = (23, b'bad\xff', b'original failure\x00')
            obj, call, namespace = method(ORIGINAL, work, result)
            wanted = expected(result, namespace['sshd_lines'])
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(call(), wanted)
            self.assertEqual(obj.calls, 1)
            self.assertIn('OPERATOR JOURNAL CAPTURE FAILED:', stderr.getvalue())
            self.assertEqual((work / 'sshd-journal-observations').read_bytes(), b'blocked')
if __name__ == '__main__':
    unittest.main()
