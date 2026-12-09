#!/usr/bin/env python3
"""The native C share ships no rand48-family object or declaration (#121).

Usage: python3 -I scripts/test_native_c_rand48.py MATERIALS PREVIOUS_SHARE_TAR
MATERIALS is the pinned native C materials directory (guest/share.tar at the
scripts/native_c.py pin); PREVIOUS_SHARE_TAR is the ABI-2 share it was built
from (sha256 b8aac73b...), the negative control. Real archives, llvm-nm-18.
"""
import hashlib
import io
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_c
import native_c_rand48 as r48

PREVIOUS = 'b8aac73b8ea3e86267d9cd2213614e6c40e8428018ca01f51c28ac0493afcf3b'


def with_header(share, name, text):
    """SHARE plus one extra header: a shipped declaration the archive lacks."""
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(share)) as old, tarfile.open(fileobj=out, mode='w',
                                                                       format=tarfile.USTAR_FORMAT) as new:
        for member in old:
            new.addfile(member, old.extractfile(member) if member.isfile() else None)
        entry = tarfile.TarInfo(name)
        entry.size = len(text)
        new.addfile(entry, io.BytesIO(text))
    return out.getvalue()


def main():
    materials, previous = Path(sys.argv[1]), Path(sys.argv[2])
    share = (materials / 'guest/share.tar').read_bytes()
    assert hashlib.sha256(share).hexdigest() == native_c.PINS['guest/share.tar'], 'materials are not the pinned share'
    old = previous.read_bytes()
    assert hashlib.sha256(old).hexdigest() == PREVIOUS
    assert r48.check(share) == [], r48.check(share)
    print('PINNED SHARE: no rand48 member, no undefined family declaration')
    problems = r48.check(old)
    assert len(problems) == len(r48.MEMBERS) and all('ships rand48-family member' in p for p in problems), problems
    print('PREVIOUS SHARE REFUSED members=%d' % len(problems))
    injected = r48.check(with_header(share, 'share/absd-clang/include/x.h', b'long lrand48(void);\n'))
    assert injected == ['share/absd-clang/include/x.h: declares lrand48, which share/absd-clang/lib/libc.a does not define'], injected
    print('INJECTED DECLARATION REFUSED')
    with tempfile.TemporaryDirectory(prefix='absd-rand48-test-') as directory:
        rebuilt = Path(directory) / 'share.tar'
        r48.build(previous, rebuilt)
        assert rebuilt.read_bytes() == share, 'pinned share is not reproducible from the previous share'
    print('PINNED SHARE REPRODUCED from previous share')
    print('NATIVE C RAND48 OK checks=4')


if __name__ == '__main__':
    main()
