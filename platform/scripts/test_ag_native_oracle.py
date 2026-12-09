#!/usr/bin/env python3
"""Host-side check of the AG native matrix's guest-instant oracle (no QEMU)."""
from pathlib import Path
import importlib.util
import unittest

HERE = Path(__file__).resolve().parent


def matrix():
    spec = importlib.util.spec_from_file_location('ag_native_matrix', HERE / 'ag-native-matrix.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CivilInstantOracle(unittest.TestCase):
    BEFORE, AFTER = 1796300427, 1796300428

    def test_fractional_millisecond_instant_passes(self):
        m = matrix()
        # The value from the Kimi finding: legitimate unix_ns / 1_000_000.
        m.require_civil_instant('t', 1796300428461, self.BEFORE, self.AFTER)
        m.require_civil_instant('t', (self.BEFORE - 2) * 1000, self.BEFORE, self.AFTER)
        m.require_civil_instant('t', (self.AFTER + 2) * 1000, self.BEFORE, self.AFTER)

    def test_bad_instants_fail(self):
        m = matrix()
        for bad in (0, -1, -1796300428461, True, 1796300428.461, '1796300428461', None,
                    (self.BEFORE - 2) * 1000 - 1, (self.AFTER + 2) * 1000 + 1,
                    1796300428461 * 1_000_000):
            with self.subTest(bad=bad), self.assertRaises(BaseException):
                m.require_civil_instant('t', bad, self.BEFORE, self.AFTER)


if __name__ == '__main__':
    unittest.main()
