"""The SSH consumer uses coherent identity, rather than an older counter sample."""
from pathlib import Path
import sys
import types
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import ssh_backpressure
import backpressure_records

class Consumer(unittest.TestCase):
    def test_native_capture_replay_through_current_boot(self):
        text=Path(__file__).with_name('fixtures').joinpath('ssh-current-boot-capacity.log').read_text()
        target=types.SimpleNamespace(serial=lambda:text)
        self.assertEqual(ssh_backpressure.current_boot(target),'7499ea1585fcbc1f0c27da8571a0039d')
    def test_invalid_or_absent_complete_identity_is_unwitnessed(self):
        sample=Path(__file__).with_name('fixtures').joinpath('ssh-current-boot-capacity.log').read_text().splitlines()[0]
        boot='7499ea1585fcbc1f0c27da8571a0039d'
        for text in ('',sample.replace(boot,'malformed')+'\n',sample+'\n'+sample.replace(boot,'b'*32)+'\n'):
            with self.subTest(text=text):
                with self.assertRaises(backpressure_records.Unwitnessed):
                    ssh_backpressure.current_boot(types.SimpleNamespace(serial=lambda:text))

if __name__=='__main__':unittest.main()
