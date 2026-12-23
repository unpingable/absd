#!/usr/bin/env python3
from pathlib import Path
import hashlib
import json
import sys
import subprocess
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_awk_workflow import DATA, SELECT, UNITS, compile_commands, link_command, reject_host_substitutes, require_result, saved_boot


class NativeAwkControls(unittest.TestCase):
    def test_all_nine_units_compile_natively_before_link(self):
        commands = compile_commands('/home/operator/awk')
        self.assertEqual(UNITS, ('awkgram.tab', 'b', 'main', 'parse', 'proctab', 'tran', 'lib', 'run', 'lex'))
        self.assertEqual(len(commands), 10)
        for unit, command in zip(UNITS, commands):
            self.assertEqual(
                command,
                f'/bin/cc -DABSD_AWK -c /home/operator/awk/{unit}.c -o /home/operator/awk/{unit}.o',
            )
        self.assertIn('/home/operator/awk/libabsd-posix.a', commands[-1])

    def test_candidate_wrapper_is_an_explicit_link_override(self):
        command = link_command('/home/operator/awk', '/bin/absd-sh /home/operator/awk/cc')
        self.assertTrue(command.startswith('/bin/absd-sh /home/operator/awk/cc -o /home/operator/awk/awk '))
        self.assertIn('/home/operator/awk/libabsd-posix.a', command)

    def test_errors_are_not_success_and_session_can_continue(self):
        require_result((2, b'', b'syntax error\n'), (2, b'', b'syntax error\n'), 'syntax')
        require_result((2, b'', b'division by zero\n'), (2, b'', b'division by zero\n'), 'division')
        require_result((0, b'5.5\n', b''), (0, b'5.5\n', b''), 'later analysis')
        with self.assertRaises(ValueError):
            require_result((0, b'', b''), (2, b'', b'syntax error\n'), 'false success')

    def test_host_bytes_cannot_be_native_products(self):
        with self.assertRaises(ValueError):
            reject_host_substitutes({'awk': 'abc'}, {'host/awk': 'abc'})
        reject_host_substitutes({'awk': 'abc'}, {'host/awk': 'def'})

    def test_program_file_selects_colon_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            (work / 'select.awk').write_text(SELECT)
            result = subprocess.run(['awk', '-f', 'select.awk'], cwd=work, input=DATA,
                                    capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0)
            self.assertEqual((work / 'output').read_bytes(), b'3.5\n10\n2\n')

    def test_get_creates_a_missing_export_parent(self):
        from native_awk_workflow import Workflow
        workflow = Workflow.__new__(Workflow)
        with tempfile.TemporaryDirectory() as temporary:
            local = Path(temporary) / 'export/first/awk'
            workflow.sftp = lambda text, label: local.write_bytes(b'native awk\n')
            observed = workflow.get('/home/operator/awk/awk', local, 'export-awk')
            self.assertEqual(local.read_bytes(), b'native awk\n')
            self.assertEqual(observed, hashlib.sha256(b'native awk\n').hexdigest())
            with self.assertRaisesRegex(ValueError, 'destination exists'):
                workflow.get('/home/operator/awk/awk', local, 'export-awk-again')

    def test_cleanup_without_ssh_uses_qmp(self):
        from native_awk_workflow import Workflow
        workflow = Workflow.__new__(Workflow)
        workflow.phase_socket = '/tmp/control-qmp'
        workflow.runtime = Path('/tmp')
        workflow.client = None
        workflow.phase_log = mock.Mock()
        process = mock.Mock()
        process.poll.side_effect = [None, 0]
        process.wait.return_value = 0
        workflow.proc = process
        control = mock.Mock()
        served = mock.Mock()
        served.Qmp.return_value = control
        with mock.patch('native_awk_workflow.importlib.import_module', return_value=served):
            workflow.cleanup()
        self.assertEqual(control.execute.call_args, mock.call('system_powerdown'))
        self.assertEqual(control.close.call_args, mock.call())
        process.wait.assert_called_once_with(timeout=180)

    def test_source_pair_and_image_are_named_by_the_caller(self):
        import argparse
        import native_awk_workflow
        for name in ('EXPECTED_PLATFORM', 'EXPECTED_KERNEL', 'SOURCE_IMAGE_SHA256'):
            self.assertFalse(hasattr(native_awk_workflow, name), name)
        with mock.patch.object(sys, 'argv', ['native_awk_workflow.py', '--job', '/j', '--platform', '/p',
                                             '--kernel', '/k', '--prepared', '/r', '--archive', '/a',
                                             '--posix', '/x', '--source-media', '/m', '--port', '2222']), \
                mock.patch.object(sys, 'stderr'), self.assertRaises(SystemExit) as refused:
            native_awk_workflow.main()
        self.assertEqual(refused.exception.code, 2)
        fields = dict(job=Path('/j'), platform=Path('/p'), kernel=Path('/k'), prepared=Path('/r'),
                      archive=Path('/a'), posix=Path('/x'), source_media=Path('/m'), port=2222,
                      expect_platform='a' * 40, expect_kernel='b' * 40, source_image_sha256='c' * 64)
        workflow = native_awk_workflow.Workflow(argparse.Namespace(**fields))
        self.assertEqual((workflow.expect_platform, workflow.expect_kernel, workflow.source_image_sha256),
                         ('a' * 40, 'b' * 40, 'c' * 64))
        for field, value in (('expect_platform', 'a' * 12), ('expect_kernel', 'B' * 40),
                             ('source_image_sha256', 'c' * 40)):
            with self.assertRaises(ValueError):
                native_awk_workflow.Workflow(argparse.Namespace(**{**fields, field: value}))

    def test_prepare_refuses_another_platform_commit(self):
        import argparse
        import native_awk_workflow
        with tempfile.TemporaryDirectory() as temporary:
            job = Path(temporary).resolve()
            fields = dict(job=job, platform=job, kernel=job, prepared=job, archive=job, posix=job,
                          source_media=job, port=2222, expect_platform='a' * 40, expect_kernel='b' * 40,
                          source_image_sha256='c' * 64)
            workflow = native_awk_workflow.Workflow(argparse.Namespace(**fields))
            head = mock.Mock(stdout='d' * 40 + '\n')
            with mock.patch('native_awk_workflow.subprocess.run', return_value=head), \
                    self.assertRaisesRegex(ValueError, 'wrong platform source'):
                workflow.prepare()
            self.assertFalse((job / 'workbench').exists())

    def test_enrollment_boot_comes_from_saved_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'enrollment.stopped.json'
            path.write_text(json.dumps({'phase': 'enrollment', 'boot': 'a' * 32}) + '\n')
            self.assertEqual(saved_boot(path), 'a' * 32)
            path.write_text('{}\n')
            with self.assertRaises(ValueError):
                saved_boot(path)


if __name__ == '__main__':
    unittest.main()
