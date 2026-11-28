#!/usr/bin/env python3
"""Guard the three F06 runtime adapters against reintroducing IRQ-only waits.

Behavioral cycle-bound and handoff tests live in tick_wait/xhci_legacy. This
wiring guard keeps those policies on the driver paths they are meant to bound.
An optional source root supports comparison with the unchanged base.
"""
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(sys.argv.pop(1)) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]


class DeviceWaitWiring(unittest.TestCase):
    def test_qualification_prechecks_cannot_halt_at_targeted_sites(self):
        source = (ROOT / 'src/kernel_lock.rs').read_text()
        wrapper = source[source.index('pub fn wait_for_irq('):].split('pub fn poll_for_tick(', 1)[0]
        self.assertIn('WaitSite::Nvme | WaitSite::NicProbe | WaitSite::NicSend', wrapper)
        self.assertIn('assert!(poll_for_tick(site), "device fixture clock stalled")', wrapper)

    def test_nvme_propagates_bounded_poll_failure(self):
        source = (ROOT / 'src/nvme.rs').read_text()
        self.assertNotIn('wait_for_interrupt(', source)
        self.assertEqual(len(re.findall(r'if !crate::block::poll_for_tick\(', source)), 2)
        self.assertIn('self.failed = true;\n                return Err(NvmeError::Timeout("clock stalled"))', source)

    def test_e1000_propagates_bounded_poll_failure(self):
        source = (ROOT / 'src/e1000.rs').read_text()
        self.assertNotIn('kernel_lock::wait_for_irq(', source)
        self.assertIn('crate::kernel_lock::poll_for_tick(site)', source)
        self.assertEqual(len(re.findall(r'if !pause\(crate::kernel_lock::WaitSite::Nic', source)), 2)

    def test_xhci_propagates_tick_failure(self):
        source = (ROOT / 'src/xhci.rs').read_text()
        wait = source[source.index('fn wait_tick()'):source.index('struct Ports')]
        self.assertNotIn('"hlt"', wait)
        self.assertIn('crate::device_wait::tick()', wait)
        self.assertIn('Err(XhciError::Timeout("clock stalled"))', wait)
        self.assertNotIn('wait_tick();', source)
        self.assertIn('self.observed(round)?;', source)
        self.assertIn('if wait_tick().is_err() {\n                return false;', source)


if __name__ == '__main__':
    unittest.main()
