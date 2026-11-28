"""CLI refusal controls before any host fixture compilation."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
ROOT = Path(__file__).resolve().parents[2]

class DependencyDiscovery(unittest.TestCase):
    def test_exactly_one_regular_rlib_required(self):
        for kind in ('conch', 'glob'):
            for count in (0, 2):
                with self.subTest(kind=kind, count=count), tempfile.TemporaryDirectory() as tmp:
                    deps = Path(tmp)
                    for name in ('conch', 'glob'):
                        for i in range(count if name == kind else 1):
                            crate = 'conch_parser' if name == 'conch' else name
                            (deps / f'lib{crate}-{i}.rlib').write_bytes(b'not compiled')
                    p = subprocess.run([sys.executable, '-B', '-I', str(ROOT / 'scripts/test-plain-input-session-composition.py'), '--deps', str(deps)], capture_output=True, text=True)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn(f'composition: expected one matching {kind} rlib', p.stderr)
                    self.assertEqual(sorted(x.name for x in deps.iterdir()), sorted(x.name for x in deps.glob('*.rlib')))

if __name__ == '__main__':
    unittest.main()
