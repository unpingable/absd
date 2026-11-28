"""Shared post-failure journal capture through actual matrix consumers."""
import ast, contextlib, io, json, pathlib, subprocess, sys, tempfile, types, unittest
sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
SOURCE = (ROOT / 'ssh-matrix.py').read_text()

def module():
    m = types.ModuleType('offline_sm')
    m.__file__ = str(ROOT / 'ssh-matrix.py')
    exec(compile(SOURCE, m.__file__, 'exec'), m.__dict__)
    return m

def inherited(m, file, name):
    cls = next((n for n in ast.parse((ROOT / file).read_text()).body if isinstance(n, ast.ClassDef) and n.name == name))
    assert not any((isinstance(n, ast.FunctionDef) and n.name == 'check' for n in cls.body))
    cls.body = [n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == 'ssh']
    ns = {'sm': m}
    exec(compile(ast.Module(body=[cls], type_ignores=[]), str(ROOT / file), 'exec'), ns)
    return ns[name]

class Hook(unittest.TestCase):

    def fixture(self, m, work, kind='ssh', result=(0, b'\xff\x00J1\n', b'\x1b[?2004h\x00')):
        cls = m.Matrix if kind == 'ssh' else inherited(m, 'operator-matrix.py' if kind == 'operator' else 'c-kit-matrix.py', 'OperatorMatrix' if kind == 'operator' else 'KitMatrix')
        obj = cls.__new__(cls)
        obj.work = work
        obj.checks = 0
        obj.op = 'owned-fixture-key'
        obj.connections = 0
        obj.calls = []
        obj.events = []

        class Proc:

            def poll(self):
                return None
        if kind == 'operator':
            obj.boot = types.SimpleNamespace(proc=Proc())
        else:
            obj.t = types.SimpleNamespace(proc=Proc())

        def run(key, command, **kw):
            self.assertEqual(key, obj.op)
            self.assertEqual(command, 'logs --volatile -u sshd --export')
            self.assertEqual(kw, {'timeout': 5})
            self.assertIn('FAIL trigger: detail', obj.printed.getvalue())
            obj.calls.append(command)
            if isinstance(result, Exception):
                raise result
            return result
        obj.client = types.SimpleNamespace(run=run)
        obj.printed = io.StringIO()
        return obj

    def assert_primary_failure(self, m, obj):
        with contextlib.redirect_stdout(obj.printed):
            with self.assertRaises(m.Failed) as raised:
                obj.check('trigger', False, 'detail')
        self.assertEqual(str(raised.exception), 'trigger: detail')

    def receipts(self, work):
        return sorted(work.glob('failure-journal/observation-*'))

    def test_all_inherited_exact_bytes_only_failure_once(self):
        m = module()
        for kind in ['ssh', 'operator', 'kit']:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=HERE, prefix='hook-fixture-') as d:
                w = pathlib.Path(d)
                obj = self.fixture(m, w, kind)
                with contextlib.redirect_stdout(obj.printed):
                    obj.check('passing', True)
                self.assertEqual(obj.calls, [])
                self.assertEqual(self.receipts(w), [])
                self.assert_primary_failure(m, obj)
                self.assertEqual(len(obj.calls), 1)
                dirs = self.receipts(w)
                self.assertEqual(len(dirs), 1)
                self.assertEqual((dirs[0] / 'stdout.bin').read_bytes(), b'\xff\x00J1\n')
                self.assertEqual((dirs[0] / 'stderr.bin').read_bytes(), b'\x1b[?2004h\x00')
                self.assertEqual(dirs[0].stat().st_mode & 511, 448)
                self.assertEqual(json.loads((dirs[0] / 'result.json').read_text())['status'], 'captured')
                old = {p: p.read_bytes() for p in dirs[0].iterdir()}
                self.assert_primary_failure(m, obj)
                self.assertEqual(len(obj.calls), 1)
                other = self.fixture(m, w, kind)
                self.assert_primary_failure(m, other)
                self.assertEqual(len(self.receipts(w)), 2)
                for p, data in old.items():
                    self.assertEqual(p.read_bytes(), data)
                if kind == 'kit':
                    self.assertEqual(obj.connections, 1)

    def test_unavailable_linux_stopped_setup_rc_timeout(self):
        m = module()
        for case in ['linux', 'stopped', 'setup', 'rc', 'timeout', 'request_error']:
            with self.subTest(case=case), tempfile.TemporaryDirectory(dir=HERE, prefix='hook-fixture-') as d:
                w = pathlib.Path(d)
                result = (127, b'\x00out', b'no logs\xff') if case == 'rc' else subprocess.TimeoutExpired('fixture', 5, output=b'partial\xff', stderr=b'err\x00') if case == 'timeout' else OSError('owned fixture unavailable') if case == 'request_error' else (0, b'', b'')
                obj = self.fixture(m, w, result=result)
                if case == 'linux':
                    obj.t = m.LinuxTarget.__new__(m.LinuxTarget)
                if case == 'stopped':
                    obj.t.proc = types.SimpleNamespace(poll=lambda: 1)
                if case == 'setup':
                    del obj.client
                self.assert_primary_failure(m, obj)
                dirs = self.receipts(w)
                self.assertEqual(len(dirs), 1)
                meta = json.loads((dirs[0] / 'result.json').read_text())
                self.assertIn(meta['status'], ['unavailable', 'not_applicable'])
                self.assertEqual(len(obj.calls), int(case in ['rc', 'timeout', 'request_error']))
                if case == 'rc':
                    self.assertEqual(meta['rc'], 127)
                    self.assertEqual((dirs[0] / 'stdout.bin').read_bytes(), b'\x00out')
                if case == 'timeout':
                    self.assertEqual((dirs[0] / 'stdout.bin').read_bytes(), b'partial\xff')
                    self.assertEqual((dirs[0] / 'stderr.bin').read_bytes(), b'err\x00')

    def test_capture_write_failure_preserves_primary(self):
        m = module()
        with tempfile.TemporaryDirectory(dir=HERE, prefix='hook-fixture-') as d:
            w = pathlib.Path(d)
            (w / 'failure-journal').write_bytes(b'owned blocker')
            obj = self.fixture(m, w)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assert_primary_failure(m, obj)
            self.assertIn('MATRIX FAILURE JOURNAL CAPTURE FAILED:', err.getvalue())
            self.assertEqual(obj.calls, [])
if __name__ == '__main__':
    unittest.main()
