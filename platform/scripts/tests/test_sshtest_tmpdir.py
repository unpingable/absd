"""Compile and execute the actual session helper on real host filesystem cases.

FSD visibility is checked by the separate real-dispatcher regression. Host
NotFound fixtures reproduce the helper's error-kind assertion, not native grants.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--work', type=Path, required=True)
args = parser.parse_args()
work = args.work.resolve()
work.mkdir(parents=True, exist_ok=True)  # Use a fresh --work for retained replay records.
binary = work / 'sshtest'
subprocess.run(['rustc', '+1.95.0', '--edition=2024', str(ROOT / 'ssh/src/sshtest.rs'),
                '-o', str(binary)], check=True)
results = []

def run(name, path, mode, expected, marker):
    result = subprocess.run([str(binary), mode], env={**os.environ, 'TMPDIR': str(path)},
                            capture_output=True, timeout=10)
    passed = (result.returncode == expected and marker in result.stdout)
    if expected != 0:
        passed = passed and b'TMPDIR REFUSED OK' not in result.stdout
    results.append(dict(case=name, rc=result.returncode, stdout=result.stdout.decode(),
                        stderr=result.stderr.decode(), passed=passed))

with tempfile.TemporaryDirectory(prefix='session-std-tmpdir-', dir='/tmp') as directory:
    root = Path(directory)
    run('hidden-or-absent-parent', root / 'not-present', 'tmpdir-refused', 0, b'TMPDIR REFUSED OK\n')
    assert not (root / 'not-present').exists()
    run('normal-inherited-directory', root, 'tmpdir', 0, b'TMPDIR OK\n')
    assert not list(root.iterdir()), 'successful atomic create probe must remove its file'
    run('successful-open-must-fail-refusal', root, 'tmpdir-refused', 101, b'')
    created = list(root.iterdir())
    assert len(created) == 1 and created[0].name.startswith('std-tmpdir-')
    created[0].unlink()
    regular = root / 'regular-file'
    regular.write_text('ordinary file')
    run('not-directory-is-not-the-hidden-path-result', regular, 'tmpdir-refused', 101, b'')
    if os.geteuid() != 0:
        denied = root / 'denied'
        denied.mkdir()
        denied.chmod(0)
        try:
            run('permission-denied-is-not-the-hidden-path-result', denied, 'tmpdir-refused', 101, b'')
        finally:
            denied.chmod(0o700)
(work / 'RESULTS.json').write_text(json.dumps(results, indent=2) + '\n')
for result in results:
    print(('PASS' if result['passed'] else 'FAIL'), result['case'])
assert all(result['passed'] for result in results), results
