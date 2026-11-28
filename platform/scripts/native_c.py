"""Private #197 development composition; Picolibc distribution remains on hold."""
from pathlib import Path, PurePosixPath
import hashlib
import io
import tarfile
import tomllib

PINS = {
    'relink/BUILT-FROM': '843332b1f3b3a6ff87d0d49017e018619fd0275c52d9caee7cf8e2e43316d4cf',
    'relink/bin/cc1-fe-o0.stripped': 'c1351d1fa33040055b36abf48ab262b26a22eff4f0e16d688a29d5ecce87402c',
    'relink/bin/llc.stripped': 'b19a825b09ac9792b54089acfe2a09d5d03027b37d136d8051e22b1e2dc929f1',
    'relink/bin/lld.stripped': '7823deb45306fe2fa3983d9186207be708edca2b9c1dc4e1608b7fbd02378cdc',
    'guest/share.tar': 'b8aac73b8ea3e86267d9cd2213614e6c40e8428018ca01f51c28ac0493afcf3b',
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
