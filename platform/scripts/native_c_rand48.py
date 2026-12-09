#!/usr/bin/env python3
"""Remove Picolibc's rand48 family from the native C share and host SDK (#121).

Owner decision 2026-11-12 (#121 rand48, option b): the shipped libc.a carries
none of the ten rand48-family objects, whose Martin Birgmeier text grants
source redistribution only, and the shipped headers declare none of their
functions. The objects reference only each other, so removal is archive-clean;
the relinked tools link none of them (link maps).

  native_c_rand48.py build SHARE_TAR OUT_TAR   write the reduced share
  native_c_rand48.py check SHARE_TAR           refuse a share that declares
                                               a family function its libc.a
                                               does not define, or ships one
Host tools: llvm-ar-18 and llvm-nm-18.
"""
import copy
import io
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

FAMILY = ('drand48', 'erand48', 'jrand48', 'lcong48', 'lrand48', 'mrand48', 'nrand48', 'seed48', 'srand48')
MEMBERS = tuple(f'libc_stdlib_{name}.c.o' for name in FAMILY) + ('libc_stdlib_rand48.c.o',)
LIBC = 'share/absd-clang/lib/libc.a'
STDLIB = 'share/absd-clang/include/stdlib.h'
# A declaration of a family function (or its _r form) at the start of a line.
# A family symbol, including the internal __dorand48 and _rand48.
SYMBOL = re.compile(r'_?(?:%s)(?:_r)?|__dorand48|_rand48' % '|'.join(FAMILY))
DECLARATION = re.compile(r'^[A-Za-z_][\w\s*]*?\b(_?(?:%s)(?:_r)?)\s*\(' % '|'.join(FAMILY))


class Refused(ValueError):
    pass


def declared(text):
    return {m.group(1) for line in text.splitlines() if (m := DECLARATION.match(line))}


def defined(archive_bytes):
    with tempfile.TemporaryDirectory(prefix='absd-rand48-') as directory:
        path = Path(directory) / 'libc.a'
        path.write_bytes(archive_bytes)
        out = subprocess.run(['llvm-nm-18', '--defined-only', '--format=just-symbols', str(path)],
                             check=True, capture_output=True, text=True).stdout
        members = subprocess.run(['llvm-ar-18', 't', str(path)], check=True, capture_output=True, text=True).stdout
    return {line.strip() for line in out.splitlines() if line.strip()}, set(members.split())


def references(archive_bytes):
    """Family functions an archive's members leave undefined (llvm-nm-18 -u)."""
    with tempfile.TemporaryDirectory(prefix='absd-rand48-') as directory:
        path = Path(directory) / 'lib.a'
        path.write_bytes(archive_bytes)
        out = subprocess.run(['llvm-nm-18', '--undefined-only', '--format=just-symbols', str(path)],
                             check=True, capture_output=True, text=True).stdout
    return {s for s in (line.strip() for line in out.splitlines()) if SYMBOL.fullmatch(s)}


def strip_header(text):
    """stdlib.h without the family's declarations and its struct _rand48 tag."""
    kept, removed = [], []
    for line in text.splitlines(keepends=True):
        if DECLARATION.match(line) or line.strip() == 'struct _rand48;':
            removed.append(line)
        else:
            kept.append(line)
    if len(removed) != 2 * len(FAMILY) + 1:
        raise Refused(f'stdlib.h: expected {2 * len(FAMILY) + 1} rand48 lines, found {len(removed)}')
    return ''.join(kept)


def without_members(archive_bytes):
    with tempfile.TemporaryDirectory(prefix='absd-rand48-') as directory:
        path = Path(directory) / 'libc.a'
        path.write_bytes(archive_bytes)
        present = set(subprocess.run(['llvm-ar-18', 't', str(path)], check=True, capture_output=True,
                                     text=True).stdout.split())
        if not set(MEMBERS) <= present:
            raise Refused('libc.a: rand48 members missing before removal: ' + ', '.join(sorted(set(MEMBERS) - present)))
        # llvm-ar is deterministic by default (zero timestamps, uid, gid).
        subprocess.run(['llvm-ar-18', 'd', str(path), *MEMBERS], check=True)
        return path.read_bytes()


def build(source, target):
    with tarfile.open(source) as old, tarfile.open(target, 'w', format=tarfile.USTAR_FORMAT) as new:
        changed = set()
        for member in old:
            entry = copy.copy(member)
            if member.isdir():
                new.addfile(entry)
                continue
            payload = old.extractfile(member).read()
            if member.name == LIBC:
                payload = without_members(payload)
                changed.add(LIBC)
            elif member.name == STDLIB:
                payload = strip_header(payload.decode()).encode()
                changed.add(STDLIB)
            entry.size = len(payload)
            new.addfile(entry, io.BytesIO(payload))
    if changed != {LIBC, STDLIB}:
        raise Refused('share.tar lacks libc.a or stdlib.h')


def check(share_bytes):
    """Problems: family members shipped, or family functions declared by a shipped header but undefined."""
    problems, headers, archive = [], {}, None
    with tarfile.open(fileobj=io.BytesIO(share_bytes)) as tar:
        for member in tar:
            if not member.isfile():
                continue
            if member.name == LIBC:
                archive = tar.extractfile(member).read()
            elif PurePosixPath(member.name).suffix == '.h':
                headers[member.name] = tar.extractfile(member).read().decode('utf-8', 'replace')
    if archive is None:
        return ['share.tar has no ' + LIBC]
    return problems + archive_problems(archive, headers, LIBC)


def archive_problems(archive, headers, name):
    """For one libc.a (bytes, shipped as NAME) and its shipped headers
    ({path: text}): family members it ships, and family functions a header
    declares that it does not define. The host SDK uses this too."""
    problems = []
    symbols, members = defined(archive)
    for member in sorted(set(MEMBERS) & members):
        problems.append(f'{name}: ships rand48-family member {member}')
    for path, text in sorted(headers.items()):
        for function in sorted(declared(text) - symbols):
            problems.append(f'{path}: declares {function}, which {name} does not define')
    return problems


def main(argv):
    if len(argv) == 3 and argv[0] == 'build':
        build(argv[1], argv[2])
        argv = ['check', argv[2]]
    if len(argv) == 2 and argv[0] == 'check':
        problems = check(Path(argv[1]).read_bytes())
        for problem in problems:
            print('REFUSED', problem)
        print('NATIVE C RAND48 ' + ('REFUSED' if problems else 'ABSENT') + f' problems={len(problems)}')
        return 1 if problems else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
