"""Declared check groups: host-only orchestration, no SSH or guest."""
from pathlib import Path
import importlib.util
import contextlib
import io
import json
import os
import time
import types
from unittest.mock import patch
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
spec=importlib.util.spec_from_file_location('matrix_groups_test',Path(__file__).resolve().parents[1]/'ssh-matrix.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Groups(unittest.TestCase):
    def matrix(self):
        obj=m.Matrix.__new__(m.Matrix);obj.checks=0;obj.passed=[]
        obj.capture_failure_journal=lambda *args:None
        return obj
    def test_failed_root_blocks_dependents_and_later_independent_runs(self):
        obj=self.matrix();events=[];shown=io.StringIO()
        def fail():events.append('first');obj.check('forced early check',False,'host fixture')
        def forbidden():raise AssertionError('blocked call executed')
        def later():events.append('later');obj.check('later independent check',True)
        with contextlib.redirect_stdout(shown):
            result=obj.run_check_groups([
                ('first',(),[fail]),('dependent',('first',),[forbidden]),
                ('transitive',('dependent',),[forbidden]),('later',(),[later])])
        self.assertEqual(events,['first','later'])
        self.assertEqual(result['first']['outcome'],'FAIL')
        self.assertEqual(result['dependent']['outcome'],'BLOCKED')
        self.assertEqual(result['transitive']['blocker'],'forced early check')
        self.assertEqual(result['transitive']['failed_group'],'first')
        self.assertEqual(result['later']['outcome'],'PASS')
        rows=[json.loads(line[len('CHECK GROUP '):]) for line in shown.getvalue().splitlines() if line.startswith('CHECK GROUP ')]
        self.assertEqual([row['outcome'] for row in rows],['FAIL','BLOCKED','BLOCKED','PASS'])
        with self.assertRaises(m.Failed):obj.require_check_groups_passed(result)
    def test_all_pass_and_bad_declarations_refused_before_calls(self):
        obj=self.matrix();called=[]
        with contextlib.redirect_stdout(io.StringIO()):
            result=obj.run_check_groups([('only',(),[lambda:called.append('only')])])
        obj.require_check_groups_passed(result);self.assertEqual(called,['only'])
        self.assertEqual(result['only']['scope'],'fixture')
        for groups in [[],[('bad',('missing',),[lambda:called.append('bad')])],
                       [('same',(),[lambda:None]),('same',(),[lambda:None])],
                       [('empty',(),[])]]:
            with self.assertRaises(ValueError):obj.run_check_groups(groups)
        self.assertEqual(called,['only'])

    def test_apparatus_exception_stops_calls_without_erasing_prior_failure(self):
        obj=self.matrix();shown=io.StringIO();called=[]
        def fail():obj.check('real failed check',False)
        def broken():raise RuntimeError('forced apparatus error')
        with contextlib.redirect_stdout(shown):
            with self.assertRaises(RuntimeError):
                obj.run_check_groups([('first',(),[fail]),('broken',(),[broken]),
                                      ('later',(),[lambda:called.append('later')])])
        self.assertEqual(called,[])
        self.assertEqual(obj.group_outcomes['first']['outcome'],'FAIL')
        self.assertIn('  FAIL real failed check',shown.getvalue())
        self.assertIn('INVALID check group broken',shown.getvalue())
        record_vector('apparatus-after-failure',shown.getvalue())

def record_vector(name, text):
    destination=os.environ.get('ABSD_GROUP_VECTOR_DIR')
    if destination:
        Path(destination).mkdir(parents=True,exist_ok=True)
        (Path(destination)/(name+'.log')).write_text(text)

class HostFixture:
    def prepare(self,obj):
        obj.checks=0;obj.passed=[];obj.capture_failure_journal=lambda *args:None
        obj.op=types.SimpleNamespace(with_suffix=lambda suffix:types.SimpleNamespace(read_text=lambda:'fixture'))
        def ungrouped(*args,**kwargs):raise AssertionError('ungrouped bootstrap executed')
        obj.t=types.SimpleNamespace(sftp=True,setup=ungrouped,
            check_session_control=lambda matrix:None,negative_controls=lambda matrix:None)
        return obj

class Entrypoints(HostFixture, unittest.TestCase):
    def test_ssh_actual_run_continues_reconnect_after_handshake_failure(self):
        obj=self.prepare(m.Matrix.__new__(m.Matrix));actual=obj.run_check_groups
        def route(groups):
            replacements=[]
            for name,needs,calls in groups:
                if name not in ('handshake','reconnect'):
                    calls=[lambda name=name:obj.check(name+' host fixture',True)]
                replacements.append((name,needs,calls))
            return actual(replacements)
        obj.run_check_groups=route
        def ssh(command,*args,**kwargs):
            if command=='echo hi':return 7,b'',b'forced early command refusal'
            if command.startswith('echo round'):return 0,(command[5:]+'\n').encode(),b''
            raise AssertionError(command)
        obj.ssh=ssh;shown=io.StringIO()
        with contextlib.redirect_stdout(shown):
            with self.assertRaises(m.Failed):obj.run()
        result=obj.group_outcomes
        self.assertEqual(result['handshake']['outcome'],'FAIL')
        self.assertEqual(result['handshake']['scope'],'ssh-absd')
        self.assertEqual(result['authentication']['outcome'],'BLOCKED')
        self.assertEqual(result['authentication']['blocker'],'handshake with strict host key checking')
        self.assertEqual(result['reconnect']['outcome'],'PASS')
        self.assertEqual(len(result['reconnect']['checks']),5)
        record_vector('ssh-early-failure',shown.getvalue())
    def test_operator_actual_run_continues_clock_and_reboot_after_transfer_failure(self):
        spec=importlib.util.spec_from_file_location('operator_groups_test',Path(__file__).resolve().parents[1]/'operator-matrix.py')
        op=importlib.util.module_from_spec(spec);spec.loader.exec_module(op)
        obj=self.prepare(op.OperatorMatrix.__new__(op.OperatorMatrix))
        obj.out=Path('/unused-host-fixture-image');generation=[1];ticks=[0]
        def passing(label):return lambda *args,**kwargs:obj.check(label,True)
        for name in ('build_image','start','serving','host_key','etc_config','logs','shutdown','malformed'):
            setattr(obj,name,passing(name+' host fixture'))
        def rotation():obj.check('rotation host fixture',True);return 1
        obj.rotation=rotation
        actual=obj.run_check_groups
        def route(groups):
            return actual([(name,needs,[passing('commands host fixture')] if name=='commands' else calls)
                           for name,needs,calls in groups])
        obj.run_check_groups=route
        def ssh(command,*args,**kwargs):
            if command=='cat /var/log/fsd':return 0,(''.join('fsd: started: boot '+c*32+'\n' for c in ('a','b')[:generation[0]])).encode(),b''
            if command.startswith('cat > '):return 7,b'',b'forced early transfer refusal'
            if command=='reboot':generation[0]=2;return 0,b'',b''
            if command=='date':return 0,time.strftime('%a %b %d %H:%M:%S UTC %Y\n',time.gmtime()).encode(),b''
            if command=='date +%s':return 0,(str(int(time.time()))+'\n').encode(),b''
            if command=='date -s 2000':return 2,b'',b'usage'
            if command=='uptime':
                ticks[0]+=1
                return 0,('up 0 days 00:00:01, '+str(ticks[0])+' ticks since boot, boot '+('a' if generation[0]==1 else 'b')*32+'\n').encode(),b''
            if command=='ls -l /home/operator':return 0,b'- -- 1 4 - fixture\n',b''
            raise AssertionError(command)
        obj.ssh=ssh;shown=io.StringIO()
        tree={'/var/log/sshd':b'', '/var/log/sshd.0':b'', '/var/log/fsd':b''}
        with patch.object(op.oi,'tree',return_value=tree),contextlib.redirect_stdout(shown):
            with self.assertRaises(op.sm.Failed):obj.run()
        result=obj.group_outcomes
        self.assertEqual(result['transfer']['outcome'],'FAIL')
        self.assertEqual(result['transfer']['scope'],'operator')
        self.assertEqual(result['persisted-files']['outcome'],'BLOCKED')
        self.assertEqual(result['persisted-files']['failed_group'],'transfer')
        for name in ('time-before','reboot','time-after','malformed'):
            self.assertEqual(result[name]['outcome'],'PASS',name)
        record_vector('operator-early-failure',shown.getvalue())

class Stream:
    def __init__(self):self.closed=False
    def write(self,data):return len(data)
    def flush(self):pass
    def close(self):self.closed=True

class Client:
    def __init__(self):
        self.stdin=Stream();self.stdout=Stream();self.stderr=Stream();self.returncode=None;self.killed=False;self.waited=False
    def poll(self):return self.returncode
    def kill(self):self.killed=True;self.returncode=-9
    def wait(self,timeout=None):self.waited=True;return self.returncode

class ClientCleanup(HostFixture, unittest.TestCase):
    def test_second_client_is_owned_before_its_first_input_write(self):
        obj=self.prepare(m.Matrix.__new__(m.Matrix));actual=obj.run_check_groups;created=[]
        class BrokenInput(Stream):
            def write(self,data):raise BrokenPipeError('forced second client input failure')
        first,second=Client(),Client();second.stdin=BrokenInput()
        def launch(*args,**kwargs):
            client=(first,second)[len(created)];created.append(client);return client
        obj.client=types.SimpleNamespace(base=lambda key:['host-fixture'])
        obj.t.session_census=lambda:sum(client.poll() is None for client in created)
        obj.t.all_images=obj.t.session_census;obj.t.spawn_count=lambda:0;obj.t.await_spawns=lambda *args:None
        obj.t.sleep_command=lambda n:'sleep fixture';obj.t.shell_sleep_line=lambda n:b'sleep fixture';obj.t.census_detail=lambda:'fixture'
        obj.ssh=lambda *args,**kwargs:(0,b'alive\n',b'')
        def route(groups):
            return actual([(name,needs,calls if name=='reclaim' else [lambda name=name:obj.check(name+' fixture',True)]) for name,needs,calls in groups])
        obj.run_check_groups=route
        with patch.object(m.subprocess,'Popen',side_effect=launch),contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(BrokenPipeError):obj.run()
        self.assertEqual(len(created),2)
        self.assertTrue(all(client.killed and client.waited for client in created))
        self.assertTrue(all(stream.closed for client in created for stream in (client.stdin,client.stdout,client.stderr)))

    def test_reclaim_check_failure_reaps_owned_client_before_continuation(self):
        obj=self.prepare(m.Matrix.__new__(m.Matrix));actual=obj.run_check_groups;client=Client()
        obj.client=types.SimpleNamespace(base=lambda key:['host-fixture'])
        obj.t.session_census=lambda:0;obj.t.all_images=lambda:0;obj.t.spawn_count=lambda:0
        obj.t.await_spawns=lambda *args:None;obj.t.sleep_command=lambda n:'sleep fixture';obj.t.census_detail=lambda:'fixture'
        def route(groups):
            return actual([(name,needs,calls if name=='reclaim' else [lambda name=name:obj.check(name+' fixture',True)]) for name,needs,calls in groups])
        obj.run_check_groups=route
        with patch.object(m.subprocess,'Popen',return_value=client),contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(m.Failed):obj.run()
        self.assertTrue(client.killed and client.waited)
        self.assertTrue(all(stream.closed for stream in (client.stdin,client.stdout,client.stderr)))
        self.assertEqual(obj.group_outcomes['slow-reader']['outcome'],'BLOCKED')
        self.assertEqual(obj.group_outcomes['malformed']['outcome'],'PASS')
    def test_mid_upload_observer_failure_reaps_owned_client(self):
        spec=importlib.util.spec_from_file_location('operator_cleanup_test',Path(__file__).resolve().parents[1]/'operator-matrix.py')
        op=importlib.util.module_from_spec(spec);spec.loader.exec_module(op)
        obj=self.prepare(op.OperatorMatrix.__new__(op.OperatorMatrix));client=Client();files={}
        obj.client=types.SimpleNamespace(base=lambda key:['host-fixture']);obj.sshd_after=lambda:0
        def observer(*args,**kwargs):raise op.sm.Failed('forced upload observation failure')
        obj.await_sshd=observer
        def ssh(command,stdin=b'',**kwargs):
            if command.startswith('cat > /bin/'):return 1,b'',b'read-only'
            if command.startswith('cat > /ssh/'):return 1,b'',b'not found'
            if command.startswith('cat > '):files[command[6:]]=stdin;return 0,b'',b''
            if command.startswith('cat >> '):files[command[7:]]+=stdin;return 0,b'',b''
            if command.startswith('cat '):return 0,files[command[4:]],b''
            if command.startswith('sha256sum '):
                import hashlib
                return 0,(hashlib.sha256(files[command[10:]]).hexdigest()+'  file\n').encode(),b''
            raise AssertionError(command)
        obj.ssh=ssh
        with patch.object(op.subprocess,'Popen',return_value=client),contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(op.sm.Failed):obj.transfer()
        self.assertTrue(client.killed and client.waited)
        self.assertTrue(all(stream.closed for stream in (client.stdin,client.stdout,client.stderr)))


class ReviewRegressions(HostFixture, unittest.TestCase):
    def test_each_prior_session_failure_blocks_delta_based_observations(self):
        roots=('handshake','authentication','commands','session-data','shell','pty','transfer','session-control','reconnect')
        for root in roots:
            with self.subTest(root=root):
                obj=self.prepare(m.Matrix.__new__(m.Matrix));actual=obj.run_check_groups
                def route(groups):
                    def probe(name):obj.check(name+' controlled check',name!=root)
                    return actual([(name,needs,[lambda name=name:probe(name)]) for name,needs,calls in groups])
                obj.run_check_groups=route
                with contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises(m.Failed):obj.run()
                for name in ('reclaim','slow-reader','host-key-persistence'):
                    self.assertEqual(obj.group_outcomes[name]['outcome'],'BLOCKED',(root,name))
                    self.assertEqual(obj.group_outcomes[name]['failed_group'],root)
                self.assertEqual(obj.group_outcomes['malformed']['outcome'],'PASS')

    def test_endpoint_timeout_and_refusal_are_failed_groups_and_continue(self):
        for error in (m.subprocess.TimeoutExpired([m.SSH,'fixture'],.01),ConnectionRefusedError('dead listener'),TimeoutError('endpoint receive deadline')):
            with self.subTest(error=type(error).__name__):
                obj=self.prepare(m.Matrix.__new__(m.Matrix));shown=io.StringIO()
                def endpoint():
                    if isinstance(error,m.subprocess.TimeoutExpired):raise error
                    with m.endpoint_errors():raise error
                with contextlib.redirect_stdout(shown):
                    result=obj.run_check_groups([('endpoint',(),[endpoint]),('dependent',('endpoint',),[lambda:None]),('later',(),[lambda:obj.check('later check',True)])])
                self.assertEqual(result['endpoint']['outcome'],'FAIL')
                self.assertEqual(result['dependent']['outcome'],'BLOCKED')
                self.assertEqual(result['later']['outcome'],'PASS')
                self.assertNotIn('INVALID',shown.getvalue())

    def test_actual_client_timeout_and_socket_refusal_continue_the_run(self):
        for failing in ('handshake','malformed'):
            with self.subTest(group=failing):
                obj=self.prepare(m.Matrix.__new__(m.Matrix));obj.op=Path('/unused-host-fixture-key')
                obj.client=m.Client(Path('/unused-host-fixture'),1);obj.t.port=1
                actual=obj.run_check_groups
                def route(groups):
                    return actual([(name,needs,calls if name==failing else [lambda name=name:obj.check(name+' fixture',True)]) for name,needs,calls in groups])
                obj.run_check_groups=route;shown=io.StringIO()
                def deadline(argv,**kwargs):raise m.subprocess.TimeoutExpired(argv,.01)
                with patch.object(m.subprocess,'run',side_effect=deadline),patch.object(m.socket,'create_connection',side_effect=ConnectionRefusedError('forced dead listener')),contextlib.redirect_stdout(shown):
                    with self.assertRaises(m.Failed):obj.run()
                self.assertEqual(obj.group_outcomes[failing]['outcome'],'FAIL')
                self.assertEqual(obj.group_outcomes['auth-failures']['outcome'],'PASS')
                self.assertNotIn('INVALID',shown.getvalue())
                record_vector('ssh-'+failing+'-endpoint-failure',shown.getvalue())

    def test_later_session_observations_gate_host_key_persistence(self):
        for root in ('slow-reader','malformed','auth-timeout','auth-failures'):
            with self.subTest(root=root):
                obj=self.prepare(m.Matrix.__new__(m.Matrix));actual=obj.run_check_groups
                def route(groups):
                    def probe(name):obj.check(name+' controlled check',name!=root)
                    return actual([(name,needs,[lambda name=name:probe(name)]) for name,needs,calls in groups])
                obj.run_check_groups=route
                with contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises(m.Failed):obj.run()
                self.assertEqual(obj.group_outcomes['host-key-persistence']['outcome'],'BLOCKED')
                self.assertEqual(obj.group_outcomes['host-key-persistence']['failed_group'],root)

    def test_unscoped_timeout_remains_apparatus_invalid(self):
        obj=self.prepare(m.Matrix.__new__(m.Matrix));shown=io.StringIO()
        def apparatus():raise TimeoutError('local apparatus deadline')
        with contextlib.redirect_stdout(shown):
            with self.assertRaises(TimeoutError):obj.run_check_groups([('local',(),[apparatus])])
        self.assertIn('INVALID',shown.getvalue())

    def test_local_tool_timeout_remains_invalid(self):
        obj=self.prepare(m.Matrix.__new__(m.Matrix));shown=io.StringIO()
        def apparatus():raise m.subprocess.TimeoutExpired(['/fixture/build-image'],.01)
        with contextlib.redirect_stdout(shown):
            with self.assertRaises(m.subprocess.TimeoutExpired):obj.run_check_groups([('image',(),[apparatus])])
        self.assertIn('INVALID',shown.getvalue())

    def test_listener_marker_requires_reclaim_and_slow_reader(self):
        for root in ('reclaim','slow-reader'):
            with self.subTest(root=root):
                obj=self.prepare(m.Matrix.__new__(m.Matrix));actual=obj.run_check_groups
                obj.work=Path('/unused-no-files');obj.other=object();obj.client=types.SimpleNamespace(run=lambda *a,**kw:(255,b'',b''));obj.alive=lambda *a:None
                def route(groups):
                    def probe(name):obj.check(name+' controlled check',name!=root)
                    return actual([(name,needs,calls if name=='auth-failures' else [lambda name=name:probe(name)]) for name,needs,calls in groups])
                obj.run_check_groups=route
                with patch.object(m,'keygen',side_effect=lambda path:path),contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises(m.Failed):obj.run()
                self.assertNotIn('SSH LISTENER SURVIVES SESSION OK',obj.passed)

if __name__=='__main__':unittest.main()
