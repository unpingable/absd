"""The merge58 console notice is acquisition credit, not target readiness."""
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import sshd_projection as m
BOOT='313df3ea41fb1192e81712ce0988852e'
CAP=f'FSD CAPACITY boot={BOOT} settled_releases=0 fs_objects=1 rotated_logs=0 bound=0 opens=0 logger_opens=0 draining=0 heap_pages_peak=1 heap_free_pages=0\n'
CONSOLE=(Path(__file__).parent/'fixtures/merge58-operator-projection.console').read_text()
J1=f'J1 {BOOT} 20 0 6 service.sshd 0 0 pid=5 stream=stdout target\\x0a\n'.encode()
sys.path.insert(0, str(Path(__file__).resolve().parent))
from projection_completion_fixture import completion
class CompletionBarrier(unittest.TestCase):
 def observe(self,payload,rc=0,late=False,reset=False):
  with tempfile.TemporaryDirectory() as d:
   now=[0.];state={'console':CAP+CONSOLE};calls=[]
   def ssh(command,timeout):
    calls.append(command)
    if '-u sshd ' in command:return 0,J1,b''
    if late:now[0]=2
    if reset:state['console']=CAP.replace(BOOT,'b'*32)
    return rc,payload,b''
   matrix=types.SimpleNamespace(work=Path(d),ssh=ssh,boot=types.SimpleNamespace(text=lambda:state['console'],proc=types.SimpleNamespace(pid=1,poll=lambda:None)))
   with patch.object(m.time,'monotonic',side_effect=lambda:now[0]),patch.object(m.time,'sleep',side_effect=lambda n:now.__setitem__(0,now[0]+max(n,.1))):
    return m.await_sshd_projection(matrix,BOOT,20,1),calls
 def test_real_deck_notice_stays_at_nine_but_completion_covers_later_target(self):
  self.assertIn('written=9 flushed=9',CONSOLE)
  result,calls=self.observe(completion(BOOT,through=20));self.assertEqual(result,'covered')
  self.assertIn(f'/bin/logs -u logd -b {BOOT} --export',calls)
 def test_insufficient_completion_watermark_does_not_release(self):
  for data in [completion(BOOT,through=9),completion(BOOT,through=19)]:
   with self.subTest(data=data):self.assertEqual(self.observe(data)[0],'timeout')
 def test_invalid_completion_refuses(self):
  for data in [b'bad\n',completion(BOOT,through=20).rstrip(b'\n'),completion('b'*32,through=20),completion(BOOT,after=21,through=20),completion(BOOT,after=20,through=22),completion(BOOT,through=20,receipt_pid=99)]:
   with self.subTest(data=data):self.assertEqual(self.observe(data)[0],'error')
 def test_latest_collector_generation_must_cover(self):
  old=completion(BOOT,through=20)
  new=completion(BOOT,after=20,through=22,pid=4,sequence=101)
  self.assertEqual(self.observe(old+new)[0],'error')
 def test_split_logd_records_are_rejoined_for_same_pid(self):
  self.assertEqual(self.observe(completion(BOOT,through=20,split=True))[0],'covered')
 def test_console_credit_alone_never_releases(self):
  self.assertEqual(self.observe(b'')[0],'timeout')
 def test_command_failure_refuses(self):self.assertEqual(self.observe(completion(BOOT,through=20),rc=1)[0],'error')
 def test_late_completion_cannot_release(self):self.assertEqual(self.observe(completion(BOOT,through=20),late=True)[0],'timeout')
 def test_reset_during_completion_cannot_release(self):self.assertEqual(self.observe(completion(BOOT,through=20),reset=True)[0],'error')
if __name__=='__main__':unittest.main()
