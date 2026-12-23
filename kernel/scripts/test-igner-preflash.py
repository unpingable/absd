#!/usr/bin/env python3
"""Stream boundary and pin checks; does not launch QEMU."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('preflash', Path(__file__).with_name('igner-preflash.py'))
preflash = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflash)


class StreamContract(unittest.TestCase):
    def test_rehearsal_uses_the_supplied_network(self):
        for prefix in ("172.19.3", "192.0.2"):
            self.assertEqual(preflash.rehearsal_network(prefix + ".99/24", prefix + ".1", 2323),
                             f"user,id=n0,net={prefix}.0/24,host={prefix}.1,hostfwd=tcp:127.0.0.1:2323-{prefix}.99:22")
            with self.assertRaises(ValueError):
                preflash.rehearsal_network(prefix + ".99/24", "203.0.113.2", 2323)

    def test_partial_serial_line_never_triggers_early_key_validation(self):
        line = 'sshd: host key 256 SHA256:expected (ED25519)\r\n'
        for length in range(len(line)):
            self.assertFalse(preflash.ready_for_keyscan(line[:length]))
        self.assertTrue(preflash.ready_for_keyscan(line))

    def test_keyscan_requires_exact_algorithm_and_public_key(self):
        public = 'ssh-ed25519 AAAAexpected'
        self.assertTrue(preflash.scan_matches('# banner\n[127.0.0.1]:22708 ' + public + '\n', public))
        self.assertFalse(preflash.scan_matches('[127.0.0.1]:22708 ssh-ed25519 AAAAwrong\n', public))
        self.assertFalse(preflash.scan_matches('# ' + public, public))
        self.assertFalse(preflash.scan_matches('[127.0.0.1]:22708 ssh-rsa AAAAexpected\n', public))


if __name__ == '__main__':
    unittest.main()
