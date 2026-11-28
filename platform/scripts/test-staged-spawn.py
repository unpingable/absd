#!/usr/bin/env python3
"""Exercise the production bounded stream and owned-file/syscall adapters."""
import argparse
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop('RUSTFLAGS', None)
    env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    tests = [('stream', ROOT / 'tests/staged_image.rs')]
    storage = (ROOT / 'runtime/src/storage.rs').read_text()
    process = (ROOT / 'runtime/src/process.rs').read_text()
    owned_file = storage[storage.index('pub(crate) struct ImageFile {'):
                         storage.index('/// The fixed maintenance-identity record')]
    kernel_adapter = process[process.index("struct KernelStaging<'a> {"):
                             process.index('/// Whether `std::process` goes through')]
    constants = '\n'.join(re.findall(r'^const SYS_SPAWN_(?:BEGIN|LOAD|COMMIT|ABORT|CONSTRUCT|ATTACH): u64 = \d+;$', process, re.M))
    assert len(constants.splitlines()) == 6, 'all actual syscall constants are required'
    fixture = (ROOT / 'tests/fixtures/staged_spawn_adapters.rs').read_text()
    fixture = fixture.replace('// PRODUCTION_MODULE', '#[path = ' + repr(str(ROOT / 'runtime/src/staged_image.rs')).replace("'", '"') + ']\nmod staged_image;')
    fixture = fixture.replace('// PRODUCTION_IMAGE_FILE', owned_file)
    fixture = fixture.replace('// PRODUCTION_KERNEL_ADAPTER', constants + '\n' + kernel_adapter)
    adapter = work / 'adapters.rs'
    adapter.write_text(fixture)
    tests.append(('adapters', adapter))
    for name, source in tests:
        output = work / name
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', str(source), '-o', str(output)], env=env, check=True)
        subprocess.run([str(output), '--test-threads=1'], env=env, check=True)
    print('ABSD STAGED SPAWN HOST TEST OK', flush=True)


if __name__ == '__main__':
    main()
