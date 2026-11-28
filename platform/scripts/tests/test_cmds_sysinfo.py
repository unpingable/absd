"""Actual commands-matrix sysinfo observations and accounting; no guest or SSH."""
from pathlib import Path
import importlib.util
import ast
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
from test_c_kit_sysinfo import OUTPUT, DENIED, KNOWN

spec = importlib.util.spec_from_file_location('cmds_sysinfo_consumer', HERE.parent / 'cmds-matrix.py')
cm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cm)
def check_sysinfo(matrix, shell):
    # Execute the actual current run() statements, preserving accounting checks
    # without restoring the superseded private parser/check_sysinfo method.
    tree = ast.parse((HERE.parent / 'cmds-matrix.py').read_text())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'CmdsMatrix')
    run = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == 'run')
    start = next(i for i,n in enumerate(run.body) if isinstance(n,ast.Assign)
                 and any(isinstance(t,ast.Name) and t.id == 'reading' for t in n.targets)
                 and isinstance(n.value,ast.Call) and getattr(n.value.func,'attr','') == 'expect_sysinfo')
    end = next(i+1 for i,n in enumerate(run.body) if isinstance(n,ast.Expr)
               and isinstance(n.value,ast.Call) and n.value.args
               and isinstance(n.value.args[0],ast.Constant)
               and n.value.args[0].value == 'sysinfo in an exec session too')
    scope = dict(vars(cm),self=matrix,sh=shell)
    exec(compile(ast.Module(body=run.body[start:end],type_ignores=[]),str(HERE.parent/'cmds-matrix.py'),'exec'),scope,scope)
    return scope['release'],scope['boot']

STATUS = b'absd-sh: sysinfo: exit status 1\n'
BOOT = b'c337593234304fd8b3eb45fd7c42b25d'


def fixture(known=False, limit=False):
    body = OUTPUT.replace(DENIED, KNOWN) if known else OUTPUT
    if limit:
        body = body.replace(b"frames of 4096 bytes)", b"frames of 4096 bytes, allocation limit 1024)")
    narrowed = body.splitlines(keepends=True)
    narrowed[0] = b'release: no file server serves this process\n'
    narrowed[-1] = b'filesystem: no file server channel\n'
    replies = {
        'sysinfo': body + (b'' if known else STATUS),
        'uptime': b'up 0 days 00:00:30, boot ' + BOOT + b'\n',
        'release': b'release=dev kernel_abi=2\n',
        'df': b'Filesystem data\nabsd:5d984a4808598256 9576 7808 1768 82% 1047\n',
        'sysinfo -v': b'sysinfo: usage: sysinfo\nabsd-sh: sysinfo: exit status 2\n',
        'nofs sysinfo': b''.join(narrowed) + STATUS,
    }
    matrix = cm.CmdsMatrix.__new__(cm.CmdsMatrix)
    matrix.labels = []
    def check(label, ok, detail=''):
        matrix.labels.append(label)
        if not ok:
            raise cm.sm.Failed(label + ': ' + str(detail))
    matrix.check = check
    matrix.ssh = lambda command: (0 if known else 1, body, b'')
    shell = type('Replies', (), {'run': lambda self, line: replies[line]})()
    return matrix, shell, replies


class CmdsSysinfo(unittest.TestCase):
    def test_complete_profiles_keep_all_accounting_checks(self):
        for known in (False, True):
            for limit in (False, True):
                with self.subTest(known=known, limit=limit):
                    matrix, shell, _ = fixture(known, limit)
                    self.assertEqual(check_sysinfo(matrix,shell), ('dev', BOOT.decode()))
                    for label in ('sysinfo: KiB follow the frames',
                                  'sysinfo: the kernel has a shell, sshd, fsd, init and sysinfo running',
                                  "sysinfo: the boot is uptime's", "sysinfo: the release is release(1)'s",
                                  "sysinfo: the filesystem line is df's", 'sysinfo in an exec session too'):
                        self.assertIn(label, matrix.labels)

    def test_inconsistent_accounting_still_fails_its_own_guard(self):
        variants = [
            ('sysinfo', b'2080980 KiB free', b'2080981 KiB free', 'KiB follow the frames'),
            ('sysinfo', b'5 process slots', b'4 process slots', 'the kernel has'),
            ('sysinfo', b'124 handles', b'0 handles', 'the kernel has'),
            ('uptime', BOOT, b'a' * 32, "boot is uptime's"),
            ('release', b'release=dev', b'release=other', 'release is release'),
            ('df', b'5d984a4808598256', b'0000000000000000', 'filesystem line'),
            ('df', b'7808 1768', b'7816 1760', 'filesystem line'),
            ('df', b'1047', b'1046', 'filesystem line'),
        ]
        for command, old, new, label in variants:
            with self.subTest(command=command, change=new):
                matrix, shell, replies = fixture()
                self.assertIn(old, replies[command])
                replies[command] = replies[command].replace(old, new)
                with self.assertRaisesRegex(cm.sm.Failed, label):
                    check_sysinfo(matrix,shell)

    def test_bad_wire_profiles_and_exec_results_are_refused(self):
        for command in ('sysinfo', 'nofs sysinfo'):
            for label in ('missing-limits', 'wrong-refusal', 'missing-status', 'extra-line', 'bad-kernel'):
                with self.subTest(command=command, variant=label):
                    matrix, shell, replies = fixture()
                    body = replies[command]
                    if label == 'missing-limits': body = body.replace(DENIED + b'\n', b'')
                    if label == 'wrong-refusal': body = body.replace(b'refused: -1', b'refused: -22')
                    if label == 'missing-status': body = body.removesuffix(STATUS)
                    if label == 'extra-line': body = b'sysinfo: warning: unexpected diagnostic\n' + body
                    if label == 'bad-kernel': body = body.replace(b'124 handles', b'unknown handles')
                    replies[command] = body
                    with self.assertRaisesRegex(cm.sm.Failed, 'sysinfo'):
                        check_sysinfo(matrix,shell)
        for result in ((0, OUTPUT, b''), (1, OUTPUT, b'error'), (1, OUTPUT.splitlines()[0] + b'\n', b''),
                       (2, OUTPUT, b''), (1, OUTPUT.replace(DENIED, KNOWN), b'')):
            with self.subTest(exec_result=result[0:1]):
                matrix, shell, _ = fixture()
                matrix.ssh = lambda command: result
                with self.assertRaisesRegex(cm.sm.Failed, 'sysinfo in an exec session too'):
                    check_sysinfo(matrix,shell)


class CmdsNetStatus(unittest.TestCase):
    def test_normal_exec_requires_the_observed_address_routes_and_config_origin(self):
        expected = (
            b"network: retained owner sample (record_for_current_boot)\n"
            b"lifetime: boot:" + BOOT + b"/recovery:7\n"
            b"effective at sample: 10.0.2.15/24 gateway=10.0.2.2\n"
            b"IPv4 routes at sample: connected=10.0.2.0/24 default=10.0.2.2\n"
            b"configuration input: built-in defaults port=22\n"
        )
        matrix, _, _ = fixture()
        matrix.ssh = lambda command: (0, expected, b'') if command == "/bin/net-status" else self.fail(command)
        matrix.expect_net_status(BOOT.decode())
        mutations = (
            (BOOT, b'0' * 32),
            (b'/recovery:7', b'/recovery:0'),
            (b'effective at sample:', b'requested:'),
            (b'gateway=10.0.2.2', b'gateway=none'),
            (b'connected=10.0.2.0/24', b'connected=10.0.3.0/24'),
            (b'configuration input: built-in defaults', b'configuration input: /etc/network.conf'),
        )
        for before, after in mutations:
            with self.subTest(before=before):
                matrix.ssh = lambda command: (0, expected.replace(before, after), b'')
                with self.assertRaisesRegex(cm.sm.Failed, 'effective IPv4 sample'):
                    matrix.expect_net_status(BOOT.decode())


if __name__ == '__main__':
    unittest.main()
