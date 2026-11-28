#!/usr/bin/env python3
"""Check the actual civil-time codec, renderer, and matrix cold-boot assertion."""
import ast
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent


def check_matrix_status(output):
    # Extract both the real predicate and its date --status pattern without
    # importing the VM/SSH apparatus or maintaining a second expected format.
    source = ROOT / 'scripts/cmds-matrix.py'
    tree = ast.parse(source.read_text(), filename=str(source))
    matrix = next(n for n in tree.body if isinstance(n, ast.ClassDef)
                  and n.name == 'CmdsMatrix')
    method = next(n for n in matrix.body if isinstance(n, ast.FunctionDef)
                  and n.name == 'expect_match')
    calls = [n for n in ast.walk(matrix) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and n.func.attr == 'expect_match'
             and len(n.args) >= 3 and isinstance(n.args[1], ast.Constant)
             and n.args[1].value == 'date --status']
    assert len(calls) == 1, 'expected one matrix cold-boot date --status assertion'
    pattern = ast.literal_eval(calls[0].args[2])
    namespace = {'re': re}
    exec(compile(ast.Module(body=[method], type_ignores=[]), str(source), 'exec'),
         namespace)

    def accepts(text):
        checks = []
        owner = SimpleNamespace(check=lambda name, ok, detail: checks.append(ok))
        shell = SimpleNamespace(run=lambda command: text.encode())
        namespace['expect_match'](owner, shell, 'date --status', pattern)
        assert len(checks) == 1
        return checks[0]

    samples = {}
    for line in output.splitlines():
        if line.startswith('MATRIX_STATUS\t'):
            _, name, text = line.split('\t', 2)
            assert name not in samples
            samples[name] = text + '\n'
    positive = {'cold', 'cold_raw_next_second', 'cold_fractional'}
    negative = {'unknown', 'stale_rtc', 'stale_sntp', 'raw_unavailable',
                'raw_before_floor'}
    assert samples.keys() == positive | negative, samples.keys()
    for name in sorted(positive):
        assert accepts(samples[name]), f'matrix rejected actual {name}: {samples[name]!r}'
    for name in sorted(negative):
        assert not accepts(samples[name]), f'matrix accepted actual {name}'
    malformed = {
        'synchronization': 'invalid',
        'last_success_tick': 'unknown',
        'raw_rtc_seconds': 'unknown',
        'civil_minus_raw_rtc_ns': 'unknown',
        'raw_rtc_error': '-5',
        'rtc_bootstrap_floor_seconds': '0',
        'raw_rtc_bootstrap': 'before-build-floor',
        'rtc_comparison': 'invalid',
    }
    fields = samples['cold'].rstrip('\n').split(' ')
    for key, bad in malformed.items():
        assert sum(field.startswith(key + '=') for field in fields) == 1
        missing = ' '.join(field for field in fields if not field.startswith(key + '=')) + '\n'
        changed = ' '.join(key + '=' + bad if field.startswith(key + '=') else field
                           for field in fields) + '\n'
        assert not accepts(missing), f'matrix accepted missing {key}'
        assert not accepts(changed), f'matrix accepted malformed {key}'
    print('matrix cold-boot status: 3 actual positive, 5 actual negative, '
          '16 missing/malformed controls passed')


with tempfile.TemporaryDirectory(prefix='absd-civil-clock-') as temporary:
    binary = Path(temporary) / 'wire-test'
    subprocess.run(['rustc', '--edition=2024', '--test',
                    str(ROOT / 'tests/civil-clock-wire.rs'), '-o', str(binary)], check=True)
    result = subprocess.run([str(binary), '--nocapture', '--test-threads=1'],
                            check=True, timeout=15, capture_output=True, text=True)
    print(result.stdout, end='')
    check_matrix_status(result.stdout)
