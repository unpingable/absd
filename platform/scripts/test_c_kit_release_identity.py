#!/usr/bin/env python3
"""Execute the canonical kit builder through its actual Cargo boundary.

The compiler substitute records the environment and refuses before compilation;
actual artifact reproducibility is checked by the normal pinned C build.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
UTILS = Path(subprocess.check_output(
    ['/bin/sh', '-ec', 'root=$1; . "$2"; absd_source UTILS', 'sh', str(ROOT), str(ROOT / 'scripts/inputs.sh')],
    text=True).strip())


class CKitReleaseIdentity(unittest.TestCase):
    def test_ambient_release_labels_do_not_reach_c_kit_cargo(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / 'platform'
            (root / 'scripts').mkdir(parents=True)
            for name in ('build-c-kit.sh', 'c_kit_source.py', 'stage-utils.sh', 'stage-smoltcp.sh', 'inputs.sh'):
                shutil.copy2(ROOT / 'scripts' / name, root / 'scripts' / name)
            (root / 'patches').mkdir()
            shutil.copy2(ROOT / 'patches/smoltcp-0.14-absd-isn.patch', root / 'patches')
            (root / 'c/absd-c').mkdir(parents=True)
            (root / '.staged-sysroot/lib/rustlib/src/rust/library').mkdir(parents=True)
            tools = base / 'tools'
            tools.mkdir()
            cargo = tools / 'cargo'
            cargo.write_text('''#!/usr/bin/python3
import json, os, sys
from pathlib import Path
Path(os.environ['CARGO_OBSERVATION']).write_text(json.dumps(dict(
    release=os.environ.get('ABSD_RELEASE_ID'), args=sys.argv[1:],
    target=os.environ.get('CARGO_TARGET_DIR'))))
sys.exit(86)
''')
            cargo.chmod(0o755)
            for label in ('preview-a', 'preview-b'):
                observation = base / (label + '.json')
                env = dict(os.environ, PATH=str(tools) + ':' + os.environ['PATH'],
                           ABSD_RELEASE_ID=label, ABSD_CKIT_BUILD=str(base / 'ckit-build'),
                           ABSD_UTILS_SOURCE=str(UTILS), CARGO_OBSERVATION=str(observation))
                result = subprocess.run(['sh', str(root / 'scripts/build-c-kit.sh')],
                                        env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode, 86, result.stdout + result.stderr)
                record = json.loads(observation.read_text())
                self.assertIsNone(record['release'], 'per-release ID reached canonical C runtime compiler')
                self.assertIn('--offline', record['args'])
                self.assertIn('--locked', record['args'])
                self.assertEqual(record['target'], str(base / 'ckit-build/absd-c'))


if __name__ == '__main__':
    unittest.main()
