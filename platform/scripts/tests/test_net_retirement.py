"""Force late retirement before the single strict heap/socket census."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location('net_retirement', SCRIPTS / 'net-matrix.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Retirement(unittest.TestCase):
    def sample(self, active=0, sockets=3, heap=9):
        return dict(echo_accepted=4, echo_finished=3, echo_reset=1,
                    active=active, sockets=sockets, heap_pages=heap)

    def observe(self, samples, replace_log=False):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'boot.log'
            log.write_bytes(b'current boot')
            producer = types.SimpleNamespace(pid=123, poll=lambda: None)
            identity = (log.stat().st_dev, log.stat().st_ino)
            values = iter(samples)
            seen = []
            def stats(port, **kw):
                value = next(values)
                seen.append(value)
                if replace_log:
                    log.rename(log.with_suffix('.old'))
                    log.write_bytes(b'stale replay')
                return value
            with patch.object(m, 'stats', side_effect=stats):
                if hasattr(m, 'await_tcp_retirement'):
                    result = m.await_tcp_retirement(99, producer, log, identity,
                                                   accepted=4, finished=3, resets=1,
                                                   listening=2, deadline=m.time.monotonic() + 0.04)
                else:
                    # The original consumer acquires a single instantaneous
                    # snapshot after its fixed sleep, without retirement.
                    result = m.stats(99)
            return result, seen

    def test_delayed_retirement_is_not_premature_census(self):
        final, seen = self.observe([self.sample(active=1, sockets=4), self.sample(sockets=4), self.sample()])
        self.assertEqual(len(seen), 3)
        self.assertEqual(final['sockets'], 3)

    def test_stale_boot_artifact_is_rejected(self):
        with self.assertRaises(SystemExit):
            self.observe([self.sample()], replace_log=True)

    def test_never_retired_is_indeterminate(self):
        with self.assertRaises(SystemExit):
            self.observe([self.sample(active=1)] * 100)

    def test_heap_verdict_is_not_polled_until_it_passes(self):
        final, seen = self.observe([self.sample(heap=99), self.sample(heap=9)])
        self.assertEqual(len(seen), 1)
        self.assertEqual(final['heap_pages'], 99)


if __name__ == '__main__':
    unittest.main()
