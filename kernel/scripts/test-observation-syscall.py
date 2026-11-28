#!/usr/bin/env python3
"""Execute the real observation syscall body against controlled boundaries."""
from pathlib import Path
import subprocess
import argparse
import re
import tempfile

ROOT = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--work', type=Path, help='retain actual source binding and fixture output')
args = parser.parse_args()
with tempfile.TemporaryDirectory(prefix='absd-observation-syscall-') as temporary:
    out = args.work.resolve() if args.work else Path(temporary)
    if args.work: out.mkdir(parents=True, exist_ok=False)
    fixture = (ROOT / 'scripts/fixtures/observation-syscall.rs').read_text()
    wire = (ROOT / 'src/observation.rs').read_text()
    # Bind the actual pure wire/authorization prefix; controlled process and
    # capacity record bodies remain fixture primitives as before.
    begin, end = 'pub const BYTES:', 'pub fn process_record('
    assert wire.count(begin) == wire.count(end) == 1
    prefix = wire[wire.index(begin):wire.index(end)]
    fixture = fixture.replace('// ACTUAL_OBSERVATION_WIRE', prefix)
    page = re.findall(r'(?m)^pub const PAGE_SIZE:[^;]+;', (ROOT/'src/memory.rs').read_text())
    assert len(page) == 1
    fixture = fixture.replace('// ACTUAL_PAGE_SIZE', page[0]).replace('SOURCE_ROOT', str(ROOT))
    source = out / 'fixture.rs'
    source.write_text(fixture)
    subprocess.run(['rustc', '--edition=2024', '--crate-name', 'absd_abi', '--crate-type=rlib',
                    str(ROOT / 'abi/src/lib.rs'), '-o', str(out / 'libabsd_abi.rlib')], check=True)
    subprocess.run(['rustc', '--edition=2024', str(source),
                    '--extern', 'absd_abi=' + str(out / 'libabsd_abi.rlib'), '-o', str(out / 'check')], check=True)
    subprocess.run([str(out / 'check')], check=True, timeout=15)
