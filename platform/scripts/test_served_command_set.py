#!/usr/bin/env python3
"""The served smoke recipe installs the ordinary operator tools the smoke is meant to exercise; host only.

ssh_absd.AbsdTarget.files() is the served/smoke image's /bin. A smoke that omits
an expected operator tool does not test the environment we ship (owner,
2026-11-10: `logs` was missing). This does not require the full operator
inventory in the smoke image; it pins only SMOKE_REQUIRED.
"""
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
import operator_image as oi
import ssh_absd

# Ordinary operator tools the smoke image must carry so a smoke can exercise
# them. Add a name here when a smoke starts to depend on a tool; this is not
# the operator inventory.
SMOKE_REQUIRED = {'echo', 'pwd', 'ls', 'cat', 'printenv', 'uname', 'mkdir', 'rm', 'mv',
                  'net-status', 'man', 'logs', 'access', 'absd-sh'}


def served_names(extra=None):
    """/bin names ssh_absd.files() installs, from a fake platform tree."""
    with tempfile.TemporaryDirectory(prefix='absd-served-set-') as temp:
        root = pathlib.Path(temp)
        (root / 'commands').mkdir()
        for name in set(ssh_absd.COMMANDS) | set(ssh_absd.EXTRA_COMMANDS) | {ssh_absd.MAN_COMMAND}:
            (root / 'commands' / name).write_bytes(b'x')
        for name in ('sshtest.elf', 'fsd-probe.elf', 'absd-sh'):
            (root / name).write_bytes(b'x')
        target = object.__new__(ssh_absd.AbsdTarget)
        target.root, target.shell = root, root / 'absd-sh'
        with mock.patch.object(ssh_absd, 'manual', return_value=[]):
            files = target.files('key')
    return {name[len('/bin/'):] for name, _ in files if name.startswith('/bin/')}


class ServedCommandSetTests(unittest.TestCase):
    def test_served_recipe_carries_every_smoke_required_tool(self):
        self.assertEqual(SMOKE_REQUIRED - served_names(), set())

    def test_smoke_required_tools_are_operator_tools(self):
        self.assertEqual(SMOKE_REQUIRED - set(oi.command_names()), set())

    def test_dropping_logs_is_detected(self):
        with mock.patch.object(ssh_absd, 'EXTRA_COMMANDS', [c for c in ssh_absd.EXTRA_COMMANDS if c != 'logs']):
            self.assertEqual(SMOKE_REQUIRED - served_names(), {'logs'})


if __name__ == '__main__':
    unittest.main()
