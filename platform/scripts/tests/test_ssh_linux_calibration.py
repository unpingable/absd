"""Real-host pre-cell calibration and forced bad observer inputs; no SSH cell."""
from pathlib import Path
import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
spec=importlib.util.spec_from_file_location('ssh_calibration_matrix',Path(__file__).resolve().parents[1]/'ssh-matrix.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Calibration(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='ssh-oracle-calibration-test-')
        self.addCleanup(self.temp.cleanup)
        self.work=Path(self.temp.name)

    def test_real_host_known_good(self):
        target=m.LinuxTarget(Path('/not-used-no-sshd-start'))
        result=target.calibrate(self.work)
        self.assertEqual(result['disposition'],'PASS')
        self.assertIn(result['wchan'],('pipe_write','anon_pipe_write'))
        self.assertEqual(result['census'],['baseline','live-child','zombie','reaped'])
        self.assertEqual(list(self.work.iterdir()),[])

    def test_unknown_real_writer_wchan_invalidates(self):
        real=Path.read_text
        def read(path,*args,**kwargs):
            if path.name=='wchan':return 'forced_unknown_write_wait'
            return real(path,*args,**kwargs)
        with patch.object(Path,'read_text',read):
            with self.assertRaises(m.InvalidCalibration):m.LinuxTarget(Path('/unused')).calibrate(self.work)

    def test_bad_census_children_and_memory_cannot_pass(self):
        real=subprocess.run
        for helper in ('census','children','memory'):
            with self.subTest(helper=helper):
                def run(argv,*args,**kwargs):
                    if helper=='census' and argv[0]=='ps':return subprocess.CompletedProcess(argv,0,'malformed census\n','')
                    if helper=='children' and argv[0]=='pgrep':return subprocess.CompletedProcess(argv,0,'not-a-pid\n','')
                    return real(argv,*args,**kwargs)
                real_read=Path.read_text
                def read(path,*args,**kwargs):
                    if helper=='memory' and path.name=='status':return 'VmHWM: malformed\n'
                    return real_read(path,*args,**kwargs)
                with patch.object(subprocess,'run',run),patch.object(Path,'read_text',read):
                    with self.assertRaises(m.InvalidCalibration):m.LinuxTarget(Path('/unused')).calibrate(self.work)

    def test_invalid_calibration_precedes_cell_setup(self):
        target=m.LinuxTarget(Path('/unused'))
        matrix=m.Matrix.__new__(m.Matrix);matrix.t=target;matrix.work=self.work
        with patch.object(target,'calibrate',side_effect=m.InvalidCalibration('forced')),patch.object(target,'setup') as setup,patch.object(target,'start') as start:
            with self.assertRaises(m.InvalidCalibration):matrix.run()
        setup.assert_not_called();start.assert_not_called()

    def test_main_reports_invalid_never_fail_or_pass(self):
        shown=io.StringIO()
        with patch.object(sys,'argv',['ssh-matrix.py','--target','linux','--sshd','/unused','--work',str(self.work)]),patch.object(m,'Matrix') as matrix,contextlib.redirect_stdout(shown),contextlib.redirect_stderr(shown):
            matrix.return_value.run.side_effect=m.InvalidCalibration('forced malformed census')
            with self.assertRaises(SystemExit) as result:m.main()
        self.assertEqual(result.exception.code,2)
        self.assertIn('SSH MATRIX INVALID',shown.getvalue())
        self.assertNotIn('SSH MATRIX FAILED',shown.getvalue())
        self.assertNotIn('SSH MATRIX OK',shown.getvalue())

    def test_real_main_unknown_wait_reports_invalid_before_keys_or_cell(self):
        shown=io.StringIO()
        real=Path.read_text
        def read(path,*args,**kwargs):
            return 'forced_unknown_write_wait' if path.name=='wchan' else real(path,*args,**kwargs)
        # Key generation is a setup boundary, not part of this host observer
        # test. The real Matrix.run and actual calibration fixture still run.
        with patch.object(sys,'argv',['ssh-matrix.py','--target','linux','--sshd','/unused','--work',str(self.work)]),patch.object(m,'keygen',side_effect=lambda path:path),patch.object(Path,'read_text',read),contextlib.redirect_stdout(shown),contextlib.redirect_stderr(shown):
            with self.assertRaises(SystemExit) as result:m.main()
        self.assertEqual(result.exception.code,2)
        self.assertIn('SSH MATRIX INVALID:',shown.getvalue())
        self.assertNotIn('SSH MATRIX FAILED',shown.getvalue())
        self.assertNotIn('SSH MATRIX OK',shown.getvalue())
        self.assertEqual(list(self.work.iterdir()),[])
        artifact=os.environ.get('ABSD_CALIBRATION_INVALID_LOG')
        if artifact:
            Path(artifact).write_text(shown.getvalue())


    def test_cleanup_deadline_kills_and_reaps_the_owned_leader(self):
        import ssh_linux_calibration as calibration
        real_launch=subprocess.Popen;leaders=[];killed=[]
        def launch(*args,**kwargs):
            leader=real_launch(*args,**kwargs);leaders.append(leader)
            original=leader.communicate;kill=leader.kill;calls=[]
            leader._fixture_original_communicate=original
            def communicate(*args,**kwargs):
                calls.append(True)
                if len(calls)==1:raise subprocess.TimeoutExpired(leader.args,8)
                return original(*args,**kwargs)
            def terminate():killed.append(leader.pid);kill()
            leader.communicate=communicate;leader.kill=terminate
            return leader
        try:
            with patch.object(calibration.subprocess,'Popen',side_effect=launch),patch.object(m.LinuxTarget,'session_snapshot',side_effect=ValueError('forced census refusal')):
                with self.assertRaises(m.InvalidCalibration):m.LinuxTarget(Path('/unused')).calibrate(self.work)
            self.assertEqual(killed,[leaders[0].pid])
            self.assertIsNotNone(leaders[0].poll())
        finally:
            # The red control must also retire its real fixture process.
            for leader in leaders:
                if leader.poll() is None:leader.kill()
                leader._fixture_original_communicate(timeout=3)

if __name__=='__main__':unittest.main()
