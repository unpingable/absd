"""Exercise the restricted make consumer; never execute a recipe."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

if not __debug__ or (not sys.flags.ignore_environment and os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("pdpmake: optimized Python is refused")


def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())


parser = argparse.ArgumentParser()
parser.add_argument('binary', type=Path)
parser.add_argument('output', type=Path)
args = parser.parse_args()
binary = args.binary.resolve()
args.output.mkdir()  # Each immutable occurrence gets a fresh directory.
results = []

def run(name, makefile, files, options, status, contains, absent=None):
    directory = args.output / name
    directory.mkdir()
    (directory / 'Makefile').write_text(makefile)
    for name, seconds in files.items():
        path = directory / name
        path.write_text('fixture\n')
        os.utime(path, (seconds, seconds))
    before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns)
              for p in directory.iterdir() if p.is_file()}
    env = {k: v for k, v in os.environ.items() if k not in
           ('MAKEFLAGS', 'MAKE', 'PDPMAKE_POSIXLY_CORRECT', 'PDPMAKE_PRAGMAS')}
    process = subprocess.run([str(binary), '-r', '-f', 'Makefile', *options],
                             cwd=directory, env=env, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             timeout=10)
    after = {p.name: (p.read_bytes(), p.stat().st_mtime_ns)
             for p in directory.iterdir() if p.is_file()}
    passed = (process.returncode == status and contains in process.stdout and before == after
              and (absent is None or absent not in process.stdout))
    results.append(dict(case=directory.name, rc=process.returncode,
                        output=process.stdout, unchanged=before == after, passed=passed))

base = 'CC=cc\nall: out\nout: in\n\t$(CC) -c in -o out\n'
for name, source, target, text in [
    ('unknown-input', 0, 200, 'cc -c'), ('equal', 100, 100, 'cc -c'),
    ('older', 100, 200, 'up to date'), ('unknown-target', 100, 0, 'cc -c'),
    ('newer', 201, 200, 'cc -c')]:
    run(name, base, {'in': source, 'out': target}, ['-n', 'out'], 0, text)
run('missing-target', base, {'in': 100}, ['-n', 'out'], 0, 'cc -c')
run('missing-input', base, {'out': 200}, ['-n', 'out'], 2, "don't know how to make in")
run('no-op-without-dryrun', base, {'in': 100, 'out': 200}, ['out'], 0, 'up to date')
run('recipe-refusal', base, {'in': 100}, ['-i', 'out'], 2, 'not started')
run('forced-dryrun', 'all:\n\t+echo no\n', {}, ['-n', 'all'], 2, 'not started')
run('recursive-dryrun', 'all:\n\t$(MAKE) nested\n', {}, ['-n', 'all'], 2, 'not started')
run('eval-refusal', 'X != echo no\nall:\n\techo $(X)\n', {}, ['-n', 'all'], 2,
    'evaluation command unavailable')
run('jobs-refusal', 'all:\n', {}, ['-j', '2', 'all'], 2, 'parallel jobs unsupported')
run('touch-refusal', 'all:\n', {}, ['-t', 'all'], 2, 'touch unsupported')
run('archive-refusal', 'all: lib.a(x.o)\n', {}, ['-n', 'all'], 2, 'archive members unsupported')
run('wildcard-input', 'all: *.c\n', {}, ['-n', 'all'], 2, 'wildcard expansion unsupported')
run('wildcard-target', '*.o: in\n', {'in': 100}, ['-n'], 2, 'wildcard expansion unsupported')
run('escaped-name', 'all: literal\\*\n\techo planned\n', {'literal*': 100},
    ['-n', 'all'], 0, 'echo planned')
run('metadata-error', 'all: in/child\n', {'in': 100}, ['-n', 'all'], 2, 'metadata in/child:')
run('planned-propagation', 'out: intermediate\n\techo outer\nintermediate: in\n\techo inner\n',
    {'in': 200, 'intermediate': 100, 'out': 300}, ['-n', 'out'], 0, 'echo inner\necho outer')
run('double-colon', 'out:: in\n\techo first\nout:: old\n\techo second\n',
    {'in': 200, 'old': 50, 'out': 100}, ['-n', 'out'], 0, 'echo first\n', 'echo second')
run('unknown-among-older', 'out: a b c\n\techo rebuild\n',
    {'out': 200, 'a': 100, 'b': 0, 'c': 199}, ['-n', 'out'], 0, 'echo rebuild')
run('double-colon-empty', 'out::\n\techo first\nout:: old\n\techo second\n',
    {'old': 50, 'out': 100}, ['-n', 'out'], 0, 'echo first', 'echo second')
run('phony-existing', '.PHONY: force\nout: force\n\techo outer\nforce:\n',
    {'force': 100, 'out': 300}, ['-n', 'out'], 0, 'echo outer')
run('ordinary-no-recipe', 'out: intermediate\n\techo outer\nintermediate: in\n',
    {'in': 200, 'intermediate': 100, 'out': 300}, ['-n', 'out'], 0, 'up to date', 'echo outer')
run('syntax-error', 'this is not a rule\n', {}, ['-n'], 2, '')
(args.output / 'RESULTS.json').write_text(json.dumps(results, indent=2) + '\n')
for result in results:
    print(('PASS' if result['passed'] else 'FAIL'), result['case'])
_oracle_require(all(result['passed'] for result in results), lambda: results)
