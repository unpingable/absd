#!/usr/bin/env python3
"""Host checks for the bounded optional retained network-address reader."""
import argparse
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--toolchain', default='1.95.0')
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    home = work / 'cargo-home'
    registry = home / 'registry'
    registry.mkdir(parents=True, exist_ok=True)
    borrowed = Path(os.environ.get('ABSD_HOST_CARGO_REGISTRY', str(Path.home() / '.cargo/registry')))
    for name in ('index', 'src', 'cache'):
        target = registry / name
        expected = borrowed / name
        if target.is_symlink():
            assert target.resolve() == expected.resolve()
        else:
            assert not target.exists()
            target.symlink_to(expected, target_is_directory=True)
    manifest = work / 'Cargo.toml'
    manifest.write_text('\n'.join([
        '[package]', 'name="network-address-host-tests"', 'version="0.1.0"',
        'edition="2024"', '[workspace]', '[dependencies]',
        'absd-fsd={path=' + repr(str(ROOT / 'fsd')) + '}',
        '[[test]]', 'name="network_address"',
        'path=' + repr(str(ROOT / 'tests/fixtures/network_address.rs')),
        '[[test]]', 'name="net_status_file"',
        'path=' + repr(str(ROOT / 'tests/net-status-file.rs')),
        '[[test]]', 'name="net_status_wiring"',
        'path=' + repr(str(ROOT / 'tests/net-status-wiring.rs')),
        '[profile.dev]', 'debug=0', 'incremental=false',
        '[profile.test]', 'debug=0', 'incremental=false', '',
    ]))
    env = {**os.environ, 'CARGO_HOME': str(home), 'CARGO_TARGET_DIR': str(work / 'target'),
           'CARGO_BUILD_JOBS': os.environ.get('CARGO_BUILD_JOBS', '2'), 'CARGO_INCREMENTAL': '0'}
    subprocess.run(['cargo', '+' + args.toolchain, 'test', '--offline',
                    '--manifest-path', str(manifest), '--target', 'x86_64-unknown-linux-gnu', '--', '--test-threads=1'],
                   env=env, check=True)

if __name__ == '__main__':
    main()
