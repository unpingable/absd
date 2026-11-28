#!/usr/bin/env python3
"""Run the actual CAPACITY emitter against the real file-server host model.

Only the device and runtime heap observations are host boundaries. The emitter
is copied verbatim from the current source, not reimplemented as a format string.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fsd_capacity

ROOT = Path(__file__).resolve().parents[1]


def main():
    source = (ROOT / 'ssh/src/fsd_server.rs').read_text()
    start = source.index('fn report_capacity(')
    brace = source.index('{', start)
    depth = 1
    end = brace + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    emitter = source[start:end]
    # Balanced braces include Rust's format placeholders, which are paired in
    # this function. Compiler validation below is authoritative.
    with tempfile.TemporaryDirectory(prefix='absd-capacity-producer-') as temporary:
        work = Path(temporary)
        manifest = (ROOT / 'tests/Cargo.toml').read_text().split('[[test]]')[0]
        for relative in ('../src/health_observation.rs', '../fs', '../fsd', '../release', '../target/absd-utils-source'):
            manifest = manifest.replace('"' + relative + '"', json.dumps(str((ROOT / 'tests' / relative).resolve())))
        manifest += '\n[[bin]]\nname = "capacity-producer"\npath = "main.rs"\n'
        (work / 'Cargo.toml').write_text(manifest)
        shutil.copyfile(ROOT / 'tests/Cargo.lock', work / 'Cargo.lock')
        rust = '''use absd_fsd::Server;
use absd_fs::Error;
fn sim_enter() {}
fn sim_exit() {}
'''
        rust += '#[path = ' + json.dumps(str(ROOT / 'fsd/tests/common/mod.rs')) + '] mod common;\n'
        rust += '''type RegionDevice = common::Disk;
mod absd_runtime {
    pub fn heap_free_pooled_pages() -> usize { 123 }
    pub fn heap_mapped_pages() -> usize { 254 }
}
fn fatal(message: &str) -> ! { panic!("{message}") }
'''
        rust += emitter + '\nfn main() { let disk = common::image(); let server = common::server(&disk, 6); report_capacity(&server, "abababababababababababababababab"); }\n'
        (work / 'main.rs').write_text(rust)
        env = dict(os.environ, CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0')
        # Campaign callers supply a bounded bulk target. Standalone runs use
        # this invocation's temporary target and retire it on exit.
        env.setdefault('CARGO_TARGET_DIR', str(work / 'target'))
        result = subprocess.run(['cargo', 'run', '--manifest-path', str(work / 'Cargo.toml'),
                                 '--bin', 'capacity-producer', '--target', 'x86_64-unknown-linux-gnu',
                                 '--offline', '--locked', '-j2', '--quiet'], env=env,
                                check=True, capture_output=True, text=True)
        line = result.stdout.rstrip('\n')
        # Compare raw emitted keys, not parse()'s result (which fills absent
        # optional counters). A producer field addition/removal must make the
        # joiner's current-emitter completeness contract change explicitly.
        emitted_fields = {word.partition('=')[0] for word in line.split()[2:]}
        join_fields = {'boot', *fsd_capacity.REQUIRED, *fsd_capacity.OPTIONAL}
        assert emitted_fields == join_fields, (emitted_fields, join_fields)
        row = fsd_capacity.parse(line)
        assert row['boot'] == 'ab'*16 and row['heap_free_pages'] == 123 and row['heap_pages_peak'] == 254, row
        assert row['logger_opens'] == 0 and row['bound'] == 0 and row['draining'] == 0, row
        assert fsd_capacity.latest(line + '\n') == row
        reordered = 'FSD CAPACITY ' + ' '.join(reversed(line.split()[2:]))
        assert fsd_capacity.parse(reordered) == row
        assert fsd_capacity.parse(line + ' future_counter=ready')['future_counter'] == 'ready'
        for bad in (line.replace(' bound=0', ''), line + ' bound=0',
                    line.replace('bound=0', 'bound=bad'), line + ' malformed'):
            assert fsd_capacity.latest(line + '\n' + bad + '\n') is None, bad
        print(line)
        print('JOIN FIELD SET MATCHES REAL EMITTER fields=' + ','.join(sorted(emitted_fields)))
        print('REAL CAPACITY PRODUCER OK emitter_sha256=' + hashlib.sha256(emitter.encode()).hexdigest())


if __name__ == '__main__':
    main()
