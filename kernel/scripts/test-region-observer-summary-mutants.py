#!/usr/bin/env python3
"""Falsify summary-reader acceptance guards using complete recomputed records."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    source = (ROOT / 'scripts/check-region-observer.py').read_text()
    tests = (ROOT / 'scripts/test-region-observer-summary.py').read_text()
    fixture = (ROOT / 'tests/fixtures/region_observer_v1.serial').read_bytes()
    variants = [
        ('production', None, None),
        ('digest-ignored', """row['digest'] == f'{group["digest"]:08x}'""", 'True'),
        ('order-ignored', "(row['type'], row.get('name')) == ORDER[index]", 'True'),
        ('boolean-is-integer', 'type(value) is int and 0 <= value <= maximum',
         'isinstance(value, int) and 0 <= value <= maximum'),
        ('total-peak-not-witnessed', "row['value'] == metric", 'True'),
        ('coverage-peak-not-witnessed', "row['value'] == expected", 'True'),
        ('same-checkpoint-conflict-ignored', 'old == values', 'True'),
        ('boot-ignored', "row['boot'] == boot", 'True'),
        ('missing-end-accepted', "len(group['rows']) == len(ORDER)", 'True'),
        ('publication-ignored', "not require_published or summary['metadata']['published']", 'True'),
        ('reservation-substitution-accepted', 'if require_unreserved:', 'if False and require_unreserved:'),
        ('mixed-maxima-accepted', 'if simultaneous:', 'if False and simultaneous:'),
        ('explicit-loss-ignored', 'loss is None or int(loss[1]) == 0', 'True'),
        ('unknown-fields-accepted', 'set(row) == COMMON | FIELDS[kind]', 'True'),
        ('zero-total-present-accepted', "row['total'] > 0 and row['used']", "True and row['used']"),
        ('used-not-ownership', "row['used'] == owned(row)", 'True'),
        ('duplicate-json-keys-accepted', 'object_pairs_hook=pairs', 'object_pairs_hook=dict'),
    ]
    results = []
    for name, before, after in variants:
        case = work / name
        (case / 'scripts').mkdir(parents=True)
        (case / 'tests/fixtures').mkdir(parents=True)
        actual = source
        if before:
            assert actual.count(before) == 1, (name, 'mutation anchor changed')
            actual = actual.replace(before, after)
        compile(actual, str(case / 'scripts/check-region-observer.py'), 'exec')
        (case / 'scripts/check-region-observer.py').write_text(actual)
        (case / 'scripts/test-region-observer-summary.py').write_text(tests)
        (case / 'tests/fixtures/region_observer_v1.serial').write_bytes(fixture)
        result = subprocess.run(['python3', '-I', str(case / 'scripts/test-region-observer-summary.py')],
                                capture_output=True, text=True, timeout=30)
        text = result.stdout + result.stderr
        (case / 'run.log').write_text(text)
        expected = 0 if before is None else 1
        assert result.returncode == expected, (name, result.returncode, text)
        if expected:
            # Require an assertion falsified by accepting invalid data, not
            # an import/syntax error masquerading as a rejected mutation.
            assert 'FAIL:' in text and 'AssertionError' in text, (name, text)
        results.append(dict(case=name, source_sha256=hashlib.sha256(actual.encode()).hexdigest(),
                            run_exit=result.returncode, expected_exit=expected))
        print(name + (': PASS' if expected == 0 else ': negative control rejected'), flush=True)
    (work / 'RESULT.json').write_text(json.dumps(dict(
        scope='strict summary reader; structural observations only', cases=results,
        tests_sha256=hashlib.sha256(tests.encode()).hexdigest(),
        vector_sha256=hashlib.sha256(fixture).hexdigest()), indent=2) + '\n')


if __name__ == '__main__':
    main()
