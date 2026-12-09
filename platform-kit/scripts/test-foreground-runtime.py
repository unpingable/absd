#!/usr/bin/env python3
"""Exercise the actual foreground runtime with bounded host pipe substitutes."""
from pathlib import Path
import argparse
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--work', type=Path)
args = parser.parse_args()

def run(work):
    work.mkdir(parents=True, exist_ok=True)
    binary = work / 'foreground-runtime-test'
    subprocess.run(['rustc', '--edition=2024', '--test',
                    str(ROOT / 'runtime/foreground-tests.rs'), '-o', str(binary)], check=True)
    subprocess.run([str(binary), '--test-threads=1'], check=True)

if args.work:
    run(args.work)
else:
    with tempfile.TemporaryDirectory(prefix='absd-foreground-runtime-') as temporary:
        run(Path(temporary))
