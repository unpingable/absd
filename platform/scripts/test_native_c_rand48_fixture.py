#!/usr/bin/env python3
"""In-repo control for rand48 removal and refusal (#121, W3 review (3)).

Builds a miniature share (a libc.a of tiny llvm-mc-18 objects and a stdlib.h)
and runs scripts/native_c_rand48.py on it with literal expected results:
member detection, header stripping, declaration refusal and build refusal.
No pinned materials; test_native_c_rand48.py remains the release-preparation
check on the real share. Host tools: llvm-mc-18, llvm-ar-18, llvm-nm-18.
"""
import io
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_c_rand48 as r48  # noqa: E402

# Literal, not derived from r48.FAMILY/MEMBERS, so a changed rule list fails here.
FAMILY = ('drand48', 'erand48', 'jrand48', 'lcong48', 'lrand48', 'mrand48', 'nrand48', 'seed48', 'srand48')
KEPT = 'libc_stdlib_abs.c.o'
STDLIB_KEPT = '#ifndef _STDLIB_H\n#define _STDLIB_H\n/* See lrand48(3) for the removed family. */\nint abs(int);\n#endif\n'
STDLIB = (STDLIB_KEPT.replace('int abs(int);\n', 'int abs(int);\nstruct _rand48;\n'
                              + ''.join(f'long {f}(void);\nlong {f}_r(struct _rand48 *);\n' for f in FAMILY)))


def objects(directory):
    """{member: path}: each family member defines its function and _r form."""
    symbols = {f'libc_stdlib_{f}.c.o': [f, f + '_r'] for f in FAMILY}
    symbols['libc_stdlib_rand48.c.o'] = ['__dorand48']
    symbols[KEPT] = ['abs']
    out = {}
    for member, names in symbols.items():
        source = directory / (member + '.s')
        source.write_text(''.join(f'.globl {n}\n{n}:\nret\n' for n in names))
        out[member] = directory / member
        subprocess.run(['llvm-mc-18', '-triple=x86_64-unknown-none', '-filetype=obj', '-o', str(out[member]),
                        str(source)], check=True)
    return out


def archive(directory, members):
    path = directory / 'libc.a'
    path.unlink(missing_ok=True)
    subprocess.run(['llvm-ar-18', 'rcD', str(path), *[str(m) for m in members]], check=True)
    return path.read_bytes()


def share(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return out.getvalue()


def members_of(share_bytes):
    with tarfile.open(fileobj=io.BytesIO(share_bytes)) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}


def refused(source, target):
    try:
        r48.build(source, target)
    except r48.Refused as error:
        return str(error)
    return None


def main():
    with tempfile.TemporaryDirectory(prefix='absd-rand48-fixture-') as tmp:
        tmp = Path(tmp)
        objs = objects(tmp)
        libc = archive(tmp, objs.values())
        full = share({r48.LIBC: libc, r48.STDLIB: STDLIB.encode()})
        expected = [f'{r48.LIBC}: ships rand48-family member {m}'
                    for m in sorted([f'libc_stdlib_{f}.c.o' for f in FAMILY] + ['libc_stdlib_rand48.c.o'])]
        assert r48.check(full) == expected, r48.check(full)
        print('MINI SHARE REFUSED members=10')

        (tmp / 'full.tar').write_bytes(full)
        r48.build(tmp / 'full.tar', tmp / 'reduced.tar')
        reduced = (tmp / 'reduced.tar').read_bytes()
        assert r48.check(reduced) == [], r48.check(reduced)
        files = members_of(reduced)
        assert files[r48.STDLIB].decode() == STDLIB_KEPT, files[r48.STDLIB]
        symbols, members = r48.defined(files[r48.LIBC])
        assert members == {KEPT} and 'abs' in symbols, (symbols, members)
        assert not {s for s in symbols if r48.SYMBOL.fullmatch(s)}, symbols
        print('MINI SHARE REDUCED: libc.a keeps only abs, stdlib.h keeps no family line')

        injected = share({**files, 'share/absd-clang/include/x.h': b'long lrand48(void);\nlong nrand48_r(int);\n'})
        assert r48.check(injected) == [
            'share/absd-clang/include/x.h: declares lrand48, which share/absd-clang/lib/libc.a does not define',
            'share/absd-clang/include/x.h: declares nrand48_r, which share/absd-clang/lib/libc.a does not define',
        ], r48.check(injected)
        print('INJECTED DECLARATIONS REFUSED')

        partial = share({r48.LIBC: archive(tmp, [p for m, p in objs.items() if m != 'libc_stdlib_seed48.c.o']),
                         r48.STDLIB: STDLIB.encode()})
        (tmp / 'partial.tar').write_bytes(partial)
        assert refused(tmp / 'partial.tar', tmp / 'out.tar') == \
            'libc.a: rand48 members missing before removal: libc_stdlib_seed48.c.o'
        short = share({r48.LIBC: libc, r48.STDLIB: STDLIB.replace('long srand48(void);\n', '').encode()})
        (tmp / 'short.tar').write_bytes(short)
        assert refused(tmp / 'short.tar', tmp / 'out.tar') == 'stdlib.h: expected 19 rand48 lines, found 18'
        print('BUILD REFUSED: missing member; unexpected stdlib.h line count')
    print('NATIVE C RAND48 FIXTURE OK checks=4')


if __name__ == '__main__':
    main()
