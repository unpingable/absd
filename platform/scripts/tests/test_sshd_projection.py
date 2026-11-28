import importlib.util
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch
import subprocess
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from projection_completion_fixture import completion
S=Path(__file__).resolve().parents[1];sys.path.insert(0,str(S))
spec=importlib.util.spec_from_file_location('projection',S/'sshd_projection.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
BOOT='a'*32
J1=f'J1 {BOOT} 7 0 6 service.sshd 0 0 pid=5 stream=stdout target\\x0a\n'.encode()
CAP=f'FSD CAPACITY boot={BOOT} settled_releases=0 fs_objects=1 rotated_logs=0 bound=0 opens=0 logger_opens=0 draining=0 heap_pages_peak=1 heap_free_pages=0\n'
class Barrier(unittest.TestCase):
 def observe(self,mode):
  with tempfile.TemporaryDirectory() as tmp:
   now=[0.0];state={'polls':0,'console':CAP}
   def ssh(command,timeout):
    self.assertGreater(timeout,0);self.assertLessEqual(timeout,1)
    if '-u logd ' in command:
     through=9 if mode in ('success','split') and state.get('ready') else 6 if mode=='insufficient' else 0
     return 0,completion(BOOT,through=through,split=mode=='split'),b''
    state['polls']+=1
    if mode=='reset':state['console']=CAP.replace(BOOT,'b'*32);return 0,J1,b''
    if mode=='late':now[0]=2;return 0,J1,b''
    if mode=='truncated':return 0,J1.rstrip(b'\n'),b''
    if mode=='hung':now[0]=2;raise subprocess.TimeoutExpired(command,timeout)
    if mode=='malformed':return 0,b'bad\n',b''
    if mode=='empty':return 0,b'',b''
    if mode=='stale':return 0,J1.replace(BOOT.encode(),b'b'*32),b''
    return 0,J1,b''
   def wait(amount):
    now[0]+=max(amount,.1)
    state['ready']=True
    if mode=='success':state['console']=CAP+f'LOGD COLLECTED boot={BOOT} written=9 flushed=9\n'
    elif mode=='insufficient':state['console']=CAP+f'LOGD COLLECTED boot={BOOT} written=6 flushed=6\n'
    elif mode=='unflushed':state['console']=CAP+f'LOGD COLLECTED boot={BOOT} written=9 flushed=6\n'
    elif mode=='split':state['console']=CAP+f'LOGD COLLECTED boot={BOOT} written=9 [console partial]\n flushed=9\n'
    elif mode=='stale-ack':state['console']=CAP+f'LOGD COLLECTED boot={"b"*32} written=9 flushed=9\n'
   matrix=types.SimpleNamespace(work=Path(tmp),ssh=ssh,boot=types.SimpleNamespace(text=lambda:state['console'],proc=types.SimpleNamespace(pid=1,poll=lambda:None)))
   with patch.object(m.time,'monotonic',side_effect=lambda:now[0]),patch.object(m.time,'sleep',side_effect=wait):
    result=m.await_sshd_projection(matrix,BOOT,7,1)
   return result,state
 def test_j1_visible_before_projection_completion_does_not_release(self):
  result,state=self.observe('success');self.assertEqual(result,'covered');self.assertIn('LOGD COLLECTED',state['console'])
 def test_malformed_is_error(self):self.assertEqual(self.observe('malformed')[0],'error')
 def test_stale_boot_is_error(self):self.assertEqual(self.observe('stale')[0],'error')
 def test_no_ack_empty_export_insufficient_stale_ack_timeout(self):
  for mode in ('no-ack','empty','insufficient','stale-ack','hung','late','unflushed'):
   with self.subTest(mode=mode):self.assertEqual(self.observe(mode)[0],'timeout')
 def test_guest_reset_during_poll_refuses_old_console(self):self.assertEqual(self.observe('reset')[0],'error')
 def test_partial_export_refuses(self):self.assertEqual(self.observe('truncated')[0],'error')
 def test_split_retained_completion_rejoins(self):self.assertEqual(self.observe('split')[0],'covered')
if __name__=='__main__':unittest.main()
