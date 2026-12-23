"""The #197 native C composition. Private by default (NOT-FOR-PUBLICATION);
release-eligible only for the release provenance/native-c-release-eligible.tsv
names, when every file is on that list (scripts/native_c_release.py)."""
from pathlib import Path, PurePosixPath
import hashlib
import io
import os
import subprocess
import tarfile
import tomllib

PINS = {
    'relink/BUILT-FROM': '843332b1f3b3a6ff87d0d49017e018619fd0275c52d9caee7cf8e2e43316d4cf',
    'relink/bin/cc1-fe-o0.stripped': 'c1351d1fa33040055b36abf48ab262b26a22eff4f0e16d688a29d5ecce87402c',
    'relink/bin/llc.stripped': 'b19a825b09ac9792b54089acfe2a09d5d03027b37d136d8051e22b1e2dc929f1',
    'relink/bin/lld.stripped': '7823deb45306fe2fa3983d9186207be708edca2b9c1dc4e1608b7fbd02378cdc',
    'guest/share.tar': '7fe5985749abaa2a2e26068076051c13e550209b586d951176197112c8b3a185',
}

# Every tracked file under provenance/linked-notices/native-c-197 installs at
# notices/<same relative path>: the LLVM, libc++, compiler-rt, LLVMSupport
# third-party, Rust crate and Picolibc label and source notices
# (operator/native-c.NOTICE names each).
NOTICE_ROOT = 'provenance/linked-notices/native-c-197'
_notices = Path(__file__).resolve().parents[1] / NOTICE_ROOT
NOTICE_FILES = {
    'NOTICE': 'operator/native-c.NOTICE',
    **{f'notices/{rel}': f'{NOTICE_ROOT}/{rel}'
       for rel in sorted(p.relative_to(_notices).as_posix() for p in _notices.rglob('*') if p.is_file())},
}

# The Rust standard library's notice for core and alloc in libabs.a and
# compiler_builtins in libabs_builtins.a: copied at build time from the
# pinned 1.95.0 toolchain (not tracked: it quotes terms of library
# dependencies these archives do not link), refused unless its bytes are
# exactly these.
RUST_LIBRARY_NOTICE = ('share/doc/rust/COPYRIGHT-library.html',
                       '90567e2718bf7fd65a71a3a43c5596488e80e5f51ed02bfea6fec54458b5f3d1')
CURRENT_KIT_RECEIPT = '/share/absd-clang/KIT-BUILT-FROM'
CURRENT_KIT_TOOLS = ('rustc', 'cargo', 'clang', 'ld.lld', 'llvm-ar')
CURRENT_KIT_HASHES = ('picolibc-libc.a', 'picolibc-libm.a', 'lib/libabs.a',
                      'lib/libabs_builtins.a', 'lib/crt0.o', 'lib/libc.a', 'lib/libm.a')
CURRENT_KIT_FIELDS = ('commit', 'dirty', 'source', *CURRENT_KIT_TOOLS, *CURRENT_KIT_HASHES)


class Refused(ValueError):
    pass


def rust_library_notice(env=os.environ):
    """The pinned toolchain's COPYRIGHT-library.html, hash-checked."""
    toolchain = Path(env.get('ABSD_RUST_TOOLCHAIN', str(Path.home() / '.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu')))
    path = toolchain / RUST_LIBRARY_NOTICE[0]
    try:
        payload = path.read_bytes()
    except OSError as error:
        raise Refused(f'Rust library notice unreadable: {path}: {error.strerror}') from None
    if hashlib.sha256(payload).hexdigest() != RUST_LIBRARY_NOTICE[1]:
        raise Refused(f'{path}: Rust library notice digest differs from the pinned 1.95.0 toolchain')
    return payload


def _sibling(name):
    """scripts/NAME.py, beside this file, however this was loaded."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _members_module():
    return _sibling('native_c_members')


def _release_module():
    return _sibling('native_c_release')


def public_receipt(receipt):
    """The installed form of relink/BUILT-FROM: the pinned receipt with the
    value of its one `retained-llvm-kit` line (a local build directory)
    replaced; every other line verbatim. Refuses a receipt with another
    absolute path, so no build-host path reaches an image."""
    lines = receipt.decode().split('\n')
    kit = [i for i, line in enumerate(lines) if line.startswith('retained-llvm-kit ')]
    if len(kit) != 1:
        raise Refused('relink/BUILT-FROM: expected one retained-llvm-kit line')
    lines[kit[0]] = 'retained-llvm-kit (build directory of the retained LLVM kit; local, not recorded)'
    if any(part in line for line in lines for part in ('/data', '/home', '/tmp', '/srv', '/mnt', '/root',
                                                       '.lanes/', '.campaign-local', '/gojira/')):
        raise Refused('relink/BUILT-FROM: an absolute local path remains')
    return '\n'.join(lines).encode()


def current_kit_receipt(root, share, env=os.environ):
    """The current C kit's canonical receipt, bound to source and shipped bytes."""
    if not env.get('ABSD_CKIT_BUILD'):
        return None
    if not (Path(root) / '.git').exists():
        raise Refused('current C kit platform revision is unavailable')
    path = Path(env['ABSD_CKIT_BUILD']) / 'kit/BUILT-FROM'
    lines = path.resolve(strict=True).read_text().splitlines()
    fields = {}
    for line in lines:
        parts = line.split(' ', 1)
        if len(parts) != 2 or not parts[1] or parts[0] not in CURRENT_KIT_FIELDS:
            raise Refused('current C kit receipt has an unknown or malformed field')
        key, value = parts
        if key in fields:
            raise Refused(f'current C kit receipt has duplicate {key}')
        fields[key] = value
    missing = [key for key in CURRENT_KIT_FIELDS if key not in fields]
    if missing:
        raise Refused('current C kit receipt is missing ' + ', '.join(missing))
    try:
        commit = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        raise Refused('current C kit platform revision is unavailable') from None
    if (len(fields['commit']) != 40 or any(c not in '0123456789abcdef' for c in fields['commit'])
            or fields['commit'] != commit or fields['dirty'] != 'no'):
        raise Refused('current C kit source does not match this clean platform revision')
    for key in CURRENT_KIT_TOOLS:
        value = fields[key]
        if any(c in value for c in '/\x7f') or any(ord(c) < 32 for c in value):
            raise Refused(f'current C kit receipt has invalid {key}')
        fields[key] = value.strip()
        if not fields[key]:
            raise Refused(f'current C kit receipt has invalid {key}')
    for key in CURRENT_KIT_HASHES:
        if len(fields[key]) != 64 or any(c not in '0123456789abcdef' for c in fields[key]):
            raise Refused(f'current C kit receipt has invalid {key}')
    shipped = {}
    with tarfile.open(fileobj=io.BytesIO(share), mode='r:') as archive:
        for name in ('lib/libabs.a', 'lib/libabs_builtins.a', 'lib/crt0.o', 'lib/libm.a'):
            shipped[name] = hashlib.sha256(archive.extractfile('share/absd-clang/' + name).read()).hexdigest()
    for name, digest in shipped.items():
        if fields[name] != digest:
            raise Refused(f'current C kit receipt does not match shipped {name}')
    # A list cannot pin the hash of a receipt containing the ID of the
    # commit that adds that list. Check the actual producer commit above.
    # Bind the installed record to the mode, type, object ID and path of
    # every entry in the platform tree except that one generated file.
    listing = subprocess.check_output(
        ['git', '-C', str(root), 'ls-tree', '-rz', commit, '--', '.'])
    excluded = b'provenance/native-c-release-eligible.tsv'
    source = hashlib.sha256()
    for entry in listing.split(b'\0'):
        if entry and entry.split(b'\t', 1)[1] != excluded:
            source.update(entry + b'\0')
    canonical = [('platform-ls-tree-sha256', source.hexdigest())]
    canonical.extend((key, '(current C kit build directory; local, not recorded)' if key == 'source' else fields[key])
                     for key in CURRENT_KIT_FIELDS if key != 'commit')
    return ''.join(f'{key} {value}\n' for key, value in canonical).encode()


def files(root, kit, release=None):
    """The native C files an image adds, with the publication marker:
    RELEASE-ELIGIBLE only when RELEASE is the release the committed list
    names and every other file is on it byte for byte; otherwise
    NOT-FOR-PUBLICATION. RELEASE None or empty is always private."""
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
              ('/share/absd-clang/BUILT-FROM', public_receipt(data['relink/BUILT-FROM']))]
    result += [('/share/absd-clang/' + name, (root / source).read_bytes())
               for name, source in NOTICE_FILES.items()]
    result.append(('/share/absd-clang/notices/rust/COPYRIGHT-library.html', rust_library_notice()))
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
    # The committed member table (owner 2026-12-03, #121): the shipped
    # archives' member set, names and bytes must match it. Its member-to-source
    # correspondence is by name only (scripts/native_c_members.py).
    native_c_members = _members_module()
    shipped = dict(result)
    try:
        native_c_members.check(root, {name: shipped.get(native_c_members.PREFIX + name, b'')
                                      for name in native_c_members.ARCHIVES})
    except native_c_members.Mismatch as error:
        raise Refused(f'Picolibc archives differ from {native_c_members.TABLE}: {error}') from None
    receipt = current_kit_receipt(root, data['guest/share.tar'])
    if receipt is not None:
        result.append((CURRENT_KIT_RECEIPT, receipt))
    shipped = dict(result)
    release_rules = _release_module()
    if release and not release_rules.eligibility(root, shipped, release):
        result.append((release_rules.ELIGIBLE, release_rules.marker(release_rules.list_bytes(root), release)))
    else:
        result.append((release_rules.PRIVATE, release_rules.PRIVATE_TEXT))
    return result
