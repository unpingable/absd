#!/usr/bin/env python3
"""Reject old hashes of changed files in executable callers (no boot).

Run before hand-back with --base set to the lane's integration base. --repo
also permits checking a companion source tree. Scan Python, shell and Make
sources, including code under docs/; non-code historical docs/receipts are
excluded. This checks literal content references, not arbitrary pin expressions.
"""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', required=True)
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    root = args.repo.resolve()

    def git(*argv):
        return subprocess.check_output(['git', '-C', str(root), *argv])

    tracked = git('ls-files', '-z').decode().split('\0')
    changed = git('diff', '--name-only', '-z', args.base).decode().split('\0')
    base_files = git('ls-tree', '-r', '--name-only', '-z', args.base).decode().split('\0')
    old_hashes = {}
    for name in sorted(set(changed) & set(base_files) - {''}):
        path = root / name
        old = git('show', f'{args.base}:{name}')
        if not path.is_file() or old != path.read_bytes():
            old_hashes.setdefault(hashlib.sha256(old).hexdigest(), []).append(name)

    failures = []
    callers = 0
    for name in tracked:
        path = root / name
        if (not name or not path.is_file() or
                not (path.suffix in ('.py', '.sh', '.mk') or path.name == 'Makefile')):
            continue
        callers += 1
        for digest in set(re.findall(rb'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', path.read_bytes())):
            for target in old_hashes.get(digest.decode(), []):
                failures.append(f'STALE: {name}: old hash of {target}')
    for failure in failures:
        print(failure)
    print(f'Stale-pin scan: {callers} callers, {len(old_hashes)} changed hashes, '
          f'{len(failures)} stale references')
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
