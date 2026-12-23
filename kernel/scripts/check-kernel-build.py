#!/usr/bin/env python3
"""Link and check the two ordinary x86 kernel feature sets in fresh targets."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from boot_kernel import command, inspect, need


ROOT = Path(__file__).resolve().parents[1]


def check_profile(work, profile, features):
    with tempfile.TemporaryDirectory(prefix=f'{profile}-', dir=work) as scratch:
        target = Path(scratch)
        # Preserve tool and cache locations. Keep ambient Make, Cargo, Rust and
        # ABSD mode overrides out of this ordinary link.
        env = {name: os.environ[name] for name in ('PATH', 'HOME', 'CARGO_HOME', 'RUSTUP_HOME')
               if name in os.environ}
        env.update(LC_ALL='C', TMPDIR=scratch, CARGO_TARGET_DIR=scratch,
                   CARGO_BUILD_BUILD_DIR=scratch, CARGO_BUILD_JOBS='2',
                   CARGO_INCREMENTAL='0', CARGO_NET_OFFLINE='true')
        options = '--locked --message-format=json-render-diagnostics'
        if features:
            options += ' --features ' + profile
        argv = ['make', '--silent', 'build', f'KERNEL_BUILD_ARGS={options}']
        print(f'{profile}: CARGO_TARGET_DIR={shlex.quote(scratch)} {shlex.join(argv)}', flush=True)
        build = subprocess.run(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True)
        if build.returncode:
            print(build.stdout, end='', file=sys.stderr)
            build.check_returncode()

        executable = target / 'debug' / 'absd-kernel'
        records = [json.loads(line) for line in build.stdout.splitlines() if line.strip()]
        need(all(isinstance(record, dict) for record in records), 'invalid Cargo output')
        finished = [record.get('success') for record in records
                    if record.get('reason') == 'build-finished']
        need(len(finished) == 1 and finished[0] is True, 'missing successful Cargo build-finished event')
        artifacts = [record for record in records
                     if record.get('reason') == 'compiler-artifact'
                     and record.get('manifest_path') == str(ROOT / 'Cargo.toml')
                     and record.get('target', {}).get('kind') == ['bin']
                     and record['target'].get('name') == 'absd-kernel']
        need(len(artifacts) == 1, 'missing or ambiguous absd-kernel executable event')
        artifact = artifacts[0]
        need(artifact.get('fresh') is False and artifact.get('executable') == str(executable),
             'Cargo did not link the expected executable in this invocation')
        reported_features = artifact.get('features')
        need(isinstance(reported_features, list) and sorted(reported_features) == features,
             'unexpected kernel feature set')
        need(executable.is_file() and executable.resolve() == executable,
             'expected a regular ELF in the isolated target')

        file_id, elf_id, _ = inspect(executable)
        need(elf_id['elf_header']['Type'] == 'Executable (0x2)', 'expected an executable ELF (ET_EXEC)')
        entry = elf_id['entry']
        need(any(load['flags'] & 1
                 and load['virtual_address'] <= entry < load['virtual_address'] + load['file_bytes']
                 for load in elf_id['loads']), 'ELF entry is outside the executable file-backed loads')
        symbols = command(['nm', '--defined-only', '--demangle', executable])
        data = executable.read_bytes()
        probe_symbol = bool(re.search(rb'\b(?:exhaustion_test|spawn_probe)\b', symbols))
        probe_marker = any(b'SPAWN EXHAUSTION' in data[load['offset']:load['offset'] + load['file_bytes']]
                           for load in elf_id['loads'])
        need(symbols and not (probe_symbol or probe_marker),
             f'{profile}: spawn exhaustion probe exclusion failed '
             f'(symbols available={bool(symbols)}, probe symbol={probe_symbol}, loaded marker={probe_marker})')
        notes = command(['readelf', '--notes', '--wide', executable]).decode()
        build_ids = re.findall(r'\bNT_GNU_BUILD_ID\b[^\n]*\bBuild ID: ([0-9a-f]+)[ \t]*$',
                               notes, re.MULTILINE)
        need(len(build_ids) == 1 and len(build_ids[0]) == 40, 'missing or ambiguous GNU SHA-1 build ID')
        print(f'{profile}: x86 ELF64 Multiboot2, features={",".join(features) or "none"} '
              f'bytes={file_id["bytes"]} build_id={build_ids[0]} sha256={file_id["sha256"]}',
              flush=True)
        return file_id['sha256']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True, help='caller-owned scratch directory')
    work = parser.parse_args().work.resolve(strict=True)
    default = check_profile(work, 'default', [])
    frame = check_profile(work, 'frame-admission-v0', ['frame-admission-core', 'frame-admission-v0'])
    need(default != frame, 'both feature sets produced the same ELF')
    print('kernel build gate: PASS')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(f'kernel build gate: make failed (exit {error.returncode})', file=sys.stderr)
        raise SystemExit(error.returncode if error.returncode > 0 else 128 - error.returncode) from None
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        raise SystemExit(f'kernel build gate: {error}') from None
