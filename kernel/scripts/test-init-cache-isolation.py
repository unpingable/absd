#!/usr/bin/env python3
"""Build production/test/production in one Cargo target and inspect the real artifacts."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / 'target'))
    command = ['sh', 'scripts/kernel-cargo.sh', 'rustc', '--bin', 'absd-kernel']
    flags = ['--', '-C', 'relocation-model=static', '-C', 'code-model=kernel',
             '-C', 'no-redzone=yes', '-C', 'link-arg=-Tlinker.ld',
             '-C', 'link-arg=-nostdlib', '-C', 'link-arg=-no-pie',
             '-C', 'link-arg=-Wl,--build-id=sha1']
    rows = []
    for phase, features in [('production-before', []), ('test', ['--features', 'test-init']),
                            ('fault-qualification', ['--features', 'fault-qualification']),
                            ('production-after', [])]:
        if phase == 'production-after':
            # Exercise the real override path, not just the checker in isolation.
            wrong = dict(env, ABSD_PORTABILITY_ELF=rows[1]['init'])
            with (work / 'wrong-artifact.log').open('wb') as log:
                refused = subprocess.run(command + flags, cwd=ROOT, env=wrong,
                                         stdout=log, stderr=subprocess.STDOUT)
            refusal = (work / 'wrong-artifact.log').read_text(errors='replace')
            assert refused.returncode != 0, 'production builder accepted test-init override'
            assert 'init artifact does not match selected profile' in refusal, refusal[-65536:]
            print('INIT CACHE WRONG ARTIFACT REFUSED', flush=True)
        with (work / (phase + '.log')).open('wb') as log:
            result = subprocess.run(command + features + flags, cwd=ROOT, env=env,
                                    stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            print((work / (phase + '.log')).read_text(errors='replace')[-65536:], file=sys.stderr)
            raise subprocess.CalledProcessError(result.returncode, command + features + flags)
        kernel = work / (phase + '.elf')
        shutil.copyfile(work / 'target/debug/absd-kernel', kernel)
        data = kernel.read_bytes()
        name = 'test_init.elf' if 'test-init' in features else 'init.elf'
        selected = [p for p in (work / 'target/debug/build').glob(f'absd-kernel-*/out/{name}')
                    if p.read_bytes() in data]
        assert len(selected) == 1, (phase, selected)
        rows.append(dict(phase=phase, kernel=str(kernel), init=str(selected[0]),
                         kernel_sha256=hashlib.sha256(data).hexdigest(),
                         init_bytes=selected[0].stat().st_size))
        print(f'INIT CACHE BUILD OK {phase}', flush=True)
    assert rows[0]['kernel_sha256'] == rows[3]['kernel_sha256'], 'test build contaminated production'
    spec = importlib.util.spec_from_file_location('artifacts', ROOT / 'scripts/check-init-artifacts.py')
    artifacts = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(artifacts)
    artifacts.check(Path(rows[3]['kernel']), Path(rows[1]['kernel']),
                    Path(rows[3]['init']), Path(rows[1]['init']),
                    Path(rows[1]['init']).with_name('fpu_mxcsr.elf'),
                    Path(rows[1]['init']).with_name('rt_probe.elf'),
                    Path(rows[1]['init']).with_name('hostile_probe.elf'),
                    Path(rows[1]['init']).with_name('fuzz.elf'),
                    Path(rows[2]['kernel']))
    (work / 'RESULT.json').write_text(json.dumps(rows, indent=2) + '\n')
    print('INIT CACHE ISOLATION OK production/test/production; contamination refused', flush=True)


if __name__ == '__main__':
    main()
