"""Private #197 development composition; Picolibc distribution remains on hold."""
from pathlib import Path, PurePosixPath
import hashlib
import io
import tarfile
import tomllib

PINS = {
    'relink/BUILT-FROM': 'cd448e3a135bf5cc8a82b16440f662e6f8e19f559ac3fe7e570d77cd64fcdc91',
    'relink/bin/cc1-fe-o0.stripped': '21dce3b2a3cd4fd8c36a11fd03c73a7e2b31f4c2786bfa72fba3c1dc7f190d0e',
    'relink/bin/llc.stripped': '32c9ce4ffac6f700b95036a64ed20662558639f6dec8109ad9a9c939d4a613b7',
    'relink/bin/lld.stripped': '63309ba5f9fe4f239ec5cd099e9c5ed28d7c9c78f412252d2b76d181a4068016',
    'guest/share.tar': 'ab9ebc3502f87973a2d8d7bd6be2f508adff11374d974f5ab4786d890e4d0925',
}

NOTICE_FILES = {
    'NOTICE': 'operator/native-c.NOTICE',
    **{f'notices/{name}/LICENSE.TXT': f'provenance/linked-notices/native-c-197/{name}/LICENSE.TXT'
       for name in ('llvm', 'clang', 'lld', 'libcxx', 'libcxxabi')},
    'notices/compiler-rt/COPYING.compiler-rt': 'provenance/linked-notices/native-c-197/compiler-rt/COPYING.compiler-rt',
}

class Refused(ValueError):
    pass


def files(root, kit):
    if not kit:
        return []
    root, kit = Path(root), Path(kit)
    data = {}
    for name, digest in PINS.items():
        payload = (kit / name).read_bytes()
        if hashlib.sha256(payload).hexdigest() != digest:
            raise Refused(f'{name}: pinned native C digest mismatch')
        data[name] = payload
    result = [('/bin/cc', (root / 'operator/cc').read_bytes()),
              ('/share/absd-clang/cc1.rsp', (root / 'operator/cc1.rsp').read_bytes()),
              ('/share/absd-clang/BUILT-FROM', data['relink/BUILT-FROM'])]
    result.append(('/share/absd-clang/NOT-FOR-PUBLICATION',
                   b'Private development only. Picolibc #121 distribution HOLD. Do not publish this toolchain or image.\n'))
    result += [('/share/absd-clang/' + name, (root / source).read_bytes())
               for name, source in NOTICE_FILES.items()]
    for name in ('cc1-fe-o0', 'llc', 'lld'):
        result.append(('/share/absd-clang/bin/' + name, data['relink/bin/' + name + '.stripped']))
    # Use the canonical component notice declaration, as the release notice
    # builder does. The aggregate is notice data, never a compiler input.
    config = tomllib.loads((root / 'provenance/config.toml').read_text())
    components = [component for artifact in config.get('artifact', [])
                  if artifact.get('name') == 'operator-image'
                  for component in artifact.get('component', [])
                  if component.get('name') == 'picolibc' and component.get('version') == '1.8.12']
    if len(components) != 1 or not components[0].get('notice_files'):
        raise Refused('missing unique Picolibc 1.8.12 component notice declaration')
    for source in components[0]['notice_files']:
        path = PurePosixPath(source)
        if path.is_absolute() or '..' in path.parts:
            raise Refused('Picolibc notice path must stay within the source tree')
        result.append(('/share/absd-clang/notices/picolibc/' + path.name,
                       (root / source).read_bytes()))
    seen = {name for name, _ in result}
    if len(seen) != len(result):
        raise Refused('duplicate native C notice path')
    with tarfile.open(fileobj=io.BytesIO(data['guest/share.tar']), mode='r:') as archive:
        for entry in archive:
            if entry.isdir():
                continue
            path = PurePosixPath(entry.name)
            if (not entry.isfile() or path.is_absolute() or '..' in path.parts
                    or path.parts[:2] != ('share', 'absd-clang')):
                raise Refused(f'unsupported native C archive member: {entry.name}')
            name = '/' + str(path)
            if name in seen:
                raise Refused(f'duplicate native C path: {name}')
            seen.add(name)
            result.append((name, archive.extractfile(entry).read()))
    return result
