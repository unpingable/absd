#!/usr/bin/env python3
"""Actual Diagnostics dispatch and encoder; host memory/frame access boundaries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--work', type=Path, required=True)
args = parser.parse_args()
work = args.work.resolve()
work.mkdir(parents=True, exist_ok=False)
build = subprocess.run(['cargo', '+1.95.0', 'build', '--lib', '--offline', '--locked',
                        '--message-format=json'], cwd=ROOT,
                       env=dict(os.environ, CARGO_PROFILE_DEV_PANIC='unwind'),
                       text=True, capture_output=True)
(work / 'build.log').write_text(build.stdout + build.stderr)
if build.returncode:
    raise SystemExit(build.returncode)
artifacts = [json.loads(line) for line in build.stdout.splitlines()]
artifact = next(x for x in artifacts if x.get('reason') == 'compiler-artifact'
                and x.get('target', {}).get('name') == 'absd_kernel')
library = next(Path(x) for x in artifact['filenames'] if x.endswith('.rlib'))
dependency_dirs = sorted({str(Path(filename).parent)
                          for record in artifacts
                          if record.get('reason') == 'compiler-artifact'
                          for filename in record.get('filenames', [])
                          if filename.endswith(('.rmeta', '.rlib'))})
dependency_flags = [flag for directory in dependency_dirs
                    for flag in ('-L', 'dependency=' + directory)]
source = (ROOT / 'src/syscalls/observation.rs').read_text()
original = 'use absd_kernel::user_memory::{check_user_range, copy_to_user};'
assert source.count(original) == 1
source = source.replace(original, 'use crate::host_memory::{check_user_range, copy_to_user};')
fixture = (ROOT / 'tests/fixtures/frame_peak_dispatch.rs.in').read_text()
variants = [('production', source, 0), ('bypassed-authority', source.replace(
    'absd_kernel::kernel_log::authorize_reader_for(&process.handles, handle, allow_console)',
    'Ok::<(), absd_kernel::handle::HandleError>(())'), 101)]
assert variants[0][1] != variants[1][1]
for name, actual, expected in variants:
    path = work / (name + '.rs')
    path.write_text(fixture.replace('// ACTUAL_DISPATCH', actual))
    binary = work / name
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', '-Awarnings', str(path),
                    '--extern', 'absd_kernel=' + str(library), *dependency_flags,
                    '-o', str(binary)], check=True)
    result = subprocess.run([str(binary)], env=dict(os.environ, RUST_MIN_STACK='16777216'),
                            capture_output=True, text=True, timeout=30)
    (work / (name + '.log')).write_text(result.stdout + result.stderr)
    assert result.returncode == expected, (name, result.returncode, result.stdout, result.stderr)
    if expected:
        assert 'assertion' in result.stdout + result.stderr
    print(name + ': ' + ('PASS' if expected == 0 else 'negative control rejected'), flush=True)
inputs = ['src/syscalls/observation.rs', 'src/observation.rs', 'src/kernel_log.rs',
          'src/handle.rs', 'tests/fixtures/frame_peak_dispatch.rs.in', 'scripts/test-frame-peak.py']
(work / 'SOURCE.json').write_text(json.dumps({
    'scope': __doc__ + '; no native execution or physical memory census',
    'sources': {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in inputs},
    'library': str(library), 'library_sha256': hashlib.sha256(library.read_bytes()).hexdigest(),
}, indent=2) + '\n')
