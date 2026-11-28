"""Final one-shot observations share the acquisition deadline."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
S=Path(__file__).resolve().parents[1];sys.path.insert(0,str(S))
spec=importlib.util.spec_from_file_location('operator_deadline',S/'operator-matrix.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class FinalRead(unittest.TestCase):
 def exercise(self, mode):
  with tempfile.TemporaryDirectory() as tmp:
   matrix=m.OperatorMatrix.__new__(m.OperatorMatrix);matrix.work=Path(tmp)
   now=[0.0];calls=[]
   def ssh(command,timeout):
    calls.append(timeout)
    if mode=='late':now[0]=2
    return 0,b'valid projection\n',b''
   matrix.ssh=ssh
   with patch.object(m.time,'monotonic',side_effect=lambda:now[0]):
    deadline=.0001 if mode=='floor' else 1
    if mode in ('late','floor'):
     with self.assertRaises(m.sm.Failed):matrix.projection_read('cat /var/log/sshd',deadline)
    else:self.assertEqual(matrix.projection_read('cat /var/log/sshd',deadline),(0,b'valid projection\n',b''))
   self.assertEqual(len(calls),0 if mode=='floor' else 1)
   if calls:self.assertLessEqual(calls[0],1)
 def test_final_read_receives_remaining_budget(self):self.exercise('normal')
 def test_valid_late_response_is_not_judged(self):self.exercise('late')
 def test_exhausted_floor_does_not_launch_read(self):self.exercise('floor')
if __name__=='__main__':unittest.main()
