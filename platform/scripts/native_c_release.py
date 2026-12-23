#!/usr/bin/env python3
"""Release eligibility of the native C toolchain (#121, owner 2026-12-09).

The native C payload (scripts/native_c.files) is private by default: an image
carries /share/absd-clang/NOT-FOR-PUBLICATION. It may carry
/share/absd-clang/RELEASE-ELIGIBLE instead only for the one release that the
committed list provenance/native-c-release-eligible.tsv names, and only when
every native C file the build installs is on that list byte for byte. Each
list row names the source attachments that carry the file's corresponding
source and the shipped notices that cover it. A release's source bundle must
hold every attachment the rows name, as a regular file with its digest
(check_bundle): upstream archives by the sha256 in the list; the release's
own assembled source archive (`release` in the list: it contains the list,
so the list cannot hold its digest) by the digest the release set records.
That digest only names which archive is meant. check_bundle opens it, finds
the platform at the release commit and at the kit commit through its
SOURCE-MANIFEST.toml, and requires each to be exactly that commit's tree as
the assembler curates it (TREE_EXCLUDE): every file, mode and byte, no
extras, and no ambiguity in the archive. The list pins each tree's listing
digest (`tree` lines), and check_bundle re-derives both listings from Git, so
the pins describe the commits. A file may differ only by an edit the
archive's manifest discloses with the commit's blob as its input, and never
on VERBATIM_PREFIXES (installed texts and the sources compiled into the
shipped binaries). Files the commit tracks beyond
the curated tree (check inputs the assembler keeps) may be carried, checked
the same way. `self` marks a notice or record whose shipped
text is its own source.

The list does not certify itself: it is generated from the pinned materials
(scripts/native_c.PINS) and the committed platform tree by the explicit
rules() below, never from a built image, and any change to it is a reviewed
diff. A file no rule names, an untracked or modified input, or a rule naming
a source or notice that does not exist, refuses.

    native_c_release.py generate PLATFORM MATERIALS RELEASE > LIST
    native_c_release.py check-bundle PLATFORM BUNDLE-DIR [--release-source FILE=SHA256 ...]

What this establishes, and what it does not: the corresponding source of every
shipped native C file is distributed with the release, with a documented build
route (cxx/README.md, c/README.md, docs/OPERATOR-RUNBOOK.md). It does not show
that an independent user can rebuild the shipped binaries byte for byte; two
link inputs of the tools, libabs.a and libabsd-posix.a, were copied as built
at the kit commit, not rebuilt, and the Picolibc member table corresponds to
sources by member name only.
"""
import argparse
import hashlib
import os
import stat
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile

LIST = 'provenance/native-c-release-eligible.tsv'
ELIGIBLE = '/share/absd-clang/RELEASE-ELIGIBLE'
PRIVATE = '/share/absd-clang/NOT-FOR-PUBLICATION'
PRIVATE_TEXT = b'Private development only. Picolibc #121 distribution HOLD. Do not publish this toolchain or image.\n'
SHARE = '/share/absd-clang/'
RELEASE_SOURCE = 'absd-release-source'
SELF = 'self'
# Shipped records with no tracked source: the public relink and current-kit
# receipts and the pinned Rust library notice.
SELF_PATHS = frozenset({SHARE + 'BUILT-FROM', SHARE + 'KIT-BUILT-FROM',
                        SHARE + 'notices/rust/COPYRIGHT-library.html'})

# The platform commit for the relink inputs recorded by relink/BUILT-FROM
# `platform-commit`. Its libabs.a remains the link input of those tools; a
# refreshed shipped libabs.a has its own current-kit KIT-BUILT-FROM receipt.
# The release's assembled source archive carries the platform at this commit
# as well as at the release commit (check_bundle reads SOURCE-MANIFEST.toml).
KIT_COMMIT = '0258024f24daaf34dca9aa38596095a4a0ac43c9'
# The platform as the release's assembled source archive carries it: the
# tracked tree less these exclusions (but TREE_KEEP), the same for both
# commits. They mirror the release tools' assembly configuration; a mismatch
# leaves files missing or extra in the archive, which check_bundle refuses.
TREE_EXCLUDE = ('docs/*/*', 'cports/demand/*.log', 'AGENTS.md', 'fixtures/ag-native/reference/i-fresh-ag/ag/secrets/issuer.pk8', 'docs/BUILD-REPRODUCIBILITY-20261017.md', 'docs/C-PORTABILITY-ASSUMPTIONS.md', 'docs/NATIVE-DHCP.md', 'docs/NATIVE-ICMP-ECHO-PROOF.md', 'docs/NATIVE-ICMP-ECHO.md', 'docs/NATIVE-ICMP.md', 'docs/NATIVE-IPV6-DAD-PROOF.md', 'docs/NATIVE-IPV6-ECHO-PROOF.md', 'docs/NATIVE-IPV6-MTU1280-PROOF.md', 'docs/NATIVE-IPV6-ROUTED-TCP.md', 'docs/NATIVE-QUIC-EXPERIMENT.md', 'docs/NATIVE-SNTP-PROOF.md', 'docs/NATIVE-SNTP.md', 'docs/NATIVE-TCP.md', 'docs/NATIVE-TLS-EXPERIMENT.md', 'docs/NATIVE-UDP.md', 'patches/ag-*.patch', 'patches/nq-absd.patch', 'patches/nightshiftd-absd.patch', 'patches/pulse-*.patch', 'ag/*', 'nq/*', 'provenance/upstream-notices/*', 'integration/*', 'durable/*', 'tools/*', 'fixtures/nightshift-pipeline/tools/*', 'tcc/patches/*.patch', 'tcc/build/*')
TREE_KEEP = ('integration/user-linker.ld',)
# Files that must reach the archive verbatim: the texts the image installs
# and the sources compiled into the shipped tools and libraries (the driver,
# the LLVM patches and glue, the kit's C, headers and runtime crates, the POSIX
# adapter, the Picolibc pin and the vendored getrandom backend). Any other
# file may differ only by an edit the archive's manifest discloses with the
# commit's blob as its input (the assembler's reviewed curation).
VERBATIM_PREFIXES = ('operator/cc', 'operator/native-c.NOTICE', 'provenance/linked-notices/native-c-197/',
                     'cxx/', 'c/absd-c/', 'c/include/', 'c/libabs/', 'c/posix/', 'c/picolibc/', 'c/absd-c.ld',
                     'runtime/', 'broker/', 'fs/', 'fsd/', 'release/', 'vendor/getrandom-rdrand/',
                     # The kit's and the tools' build route (review r4: the Rust patch defines source
                     # linked into libabs.a): the staged Rust library inputs, targets and build scripts.
                     'patches/rust-', 'pins/', 'vendor/rustc-literal-escaper/', 'targets/', 'scripts/native_c',
                     'scripts/build-c-kit.sh', 'scripts/build-llvm-kit.sh', 'scripts/build-posix.sh',
                     'scripts/build-picolibc.sh', 'scripts/build-cxx-runtime.sh', 'scripts/stage-library.sh',
                     'scripts/stage-llvm.sh', 'scripts/rustc-staged.sh', 'scripts/verify-inputs.sh',
                     'scripts/c_kit_source.py', 'scripts/llvm-o0-registry.py', 'scripts/check-c-headers.py',
                     'scripts/check-fs-kinds.py')
ROLES = (('kit', KIT_COMMIT), ('release', 'HEAD'))


def editable(path):
    return not path.startswith(VERBATIM_PREFIXES)


# Inputs the payload is computed from in the working tree: generate refuses
# untracked or modified files here (review 2026-12-09: an untracked notice
# became a row).
INPUT_PATHS = ('provenance/linked-notices/native-c-197', 'operator/cc', 'operator/cc1.rsp',
               'operator/native-c.NOTICE', 'provenance/config.toml', 'scripts/native_c.py')

# Upstream source attachments: (id, file, sha256, origin). The digests are
# the platform's own pins (cxx/PIN, c/picolibc/PIN, the rust-src pin in the
# native-c-toolchain inventory) and the Ubuntu source package of the
# compiler-rt builtins (its .dsc Checksums-Sha256; the .dsc digest as fetched
# from the Ubuntu archive pool on 2026-12-09).
UPSTREAM = (
    ('llvm-project', 'llvm-project-18.1.8.src.tar.xz',
     '0b58557a6d32ceee97c8d533a59b9212d87e0fc4d2833924eb6c611247db2f2a',
     'https://github.com/llvm/llvm-project/releases/download/llvmorg-18.1.8/llvm-project-18.1.8.src.tar.xz'),
    ('picolibc', 'picolibc-1.8.12.tar.xz',
     '64e8c412e1c40fa6eb1a72d2b5cdbcbfe6ceca4cbea454edbad54557ffc747fa',
     'https://github.com/picolibc/picolibc/releases/download/1.8.12/picolibc-1.8.12.tar.xz'),
    ('rust-src', 'rust-src-1.95.0.tar.xz',
     '67b09138c8db96afc4bbfc69ea771ac9a091fd777698acb43f6dfd9fb7dea363',
     'https://static.rust-lang.org/dist/rust-src-1.95.0.tar.xz'),
    ('compiler-rt-dsc', 'llvm-toolchain-18_18.1.3-1ubuntu1.dsc',
     '1775aeccdacc7c5c016b1ddbb2e2ebe5ea1fd308b48e6f0511d256922fdf2537',
     'http://archive.ubuntu.com/ubuntu/pool/main/l/llvm-toolchain-18/llvm-toolchain-18_18.1.3-1ubuntu1.dsc'),
    ('compiler-rt-orig', 'llvm-toolchain-18_18.1.3.orig.tar.xz',
     'ddf2448d682adbfb4a57aa7ac45219cc00aef6ae9ce2fabd8598fa1cc97d26c4',
     'http://archive.ubuntu.com/ubuntu/pool/main/l/llvm-toolchain-18/llvm-toolchain-18_18.1.3.orig.tar.xz'),
    ('compiler-rt-debian', 'llvm-toolchain-18_18.1.3-1ubuntu1.debian.tar.xz',
     '7063d88002765b53e8efd42e75d4027f873d78c0c4ec51817b92e17e1c327a08',
     'http://archive.ubuntu.com/ubuntu/pool/main/l/llvm-toolchain-18/llvm-toolchain-18_18.1.3-1ubuntu1.debian.tar.xz'),
)
COMPILER_RT = ('compiler-rt-dsc', 'compiler-rt-orig', 'compiler-rt-debian')
# Source the kit's runtime vendors rather than locks: getrandom 0.4.3's RDRAND
# backend (0258024f vendor/getrandom-rdrand/README.md), compiled into libabs.a.
VENDORED = (('crate:getrandom-0.4.3', 'getrandom-0.4.3.crate',
             '300e883d756b2e4ec94e02791f39b04b522276138852cfc41d9fb7e904106099',
             'https://static.crates.io/crates/getrandom/getrandom-0.4.3.crate'),)
VENDORED_IDS = tuple(v[0] for v in VENDORED)
# libabs.a's registry crates: every package of c/absd-c/Cargo.lock at
# KIT_COMMIT, as .crate files whose sha256 is the lock's checksum.
CRATE_LOCK = 'c/absd-c/Cargo.lock'

N = 'notices/'
LLVM_NOTICES = tuple(N + p for p in ('llvm/LICENSE.TXT', 'clang/LICENSE.TXT', 'lld/LICENSE.TXT',
                                     'libcxx/LICENSE.TXT', 'libcxxabi/LICENSE.TXT',
                                     'llvm-support/NOTICES.txt', 'llvm-support/LICENSE-BLAKE3'))
PICOLIBC_NOTICES = tuple(N + 'picolibc/' + p for p in ('COPYING.picolibc', 'LABELS.txt', 'SOURCE-NOTICES.txt'))
RUST_NOTICES = (N + 'rust/COPYRIGHT-library.html', N + 'rust/INDEX.txt')
GETRANDOM_NOTICES = (N + 'rust/getrandom-0.4.3/LICENSE-MIT', N + 'rust/getrandom-0.4.3/LICENSE-APACHE')


class Refused(ValueError):
    pass


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(root, *args):
    result = subprocess.run(['git', '-C', str(root), *args], capture_output=True)
    if result.returncode:
        raise Refused(f'git {" ".join(args)}: {result.stderr.decode(errors="replace").strip()}')
    return result.stdout


def crates(root, commit=KIT_COMMIT):
    """(id, file, sha256, origin) for every registry package of CRATE_LOCK at COMMIT."""
    import tomllib
    lock = tomllib.loads(git(root, 'show', f'{commit}:{CRATE_LOCK}').decode())
    rows = []
    for package in lock.get('package', []):
        if 'checksum' not in package:
            continue
        name, version = package['name'], package['version']
        rows.append((f'crate:{name}-{version}', f'{name}-{version}.crate', package['checksum'],
                     f'https://static.crates.io/crates/{name}/{name}-{version}.crate'))
    return sorted(rows)


def rules(path, tracked):
    """(component, source ids, notice paths) for PATH of the payload, by
    explicit rule; None when no rule names it. Notice paths are relative to
    /share/absd-clang. TRACKED: the notice files (relative to notices/) that
    are committed under provenance/linked-notices/native-c-197."""
    name = path[len(SHARE):] if path.startswith(SHARE) else path
    crate_ids = ('@crates',)
    if path == '/bin/cc' or name == 'cc1.rsp' or name in ('absd-c.ld', 'lib/crt0.o') or name.startswith('include/absd/'):
        return 'ABSD native C first-party parts', (RELEASE_SOURCE,), ('NOTICE',)
    if name in ('bin/cc1-fe-o0', 'bin/llc', 'bin/lld'):
        # Linked: LLVM with ABSD's patches and glue, libc++/libc++abi, the kit
        # (libabs.a with Rust core/alloc, its crates and the vendored getrandom
        # backend, libabs_builtins.a, libc.a, crt0.o), the POSIX adapter, and
        # compiler-rt builtins members (floattixf, floatuntixf; ABI 2 link maps).
        return ('LLVM, Clang and LLD (relinked cc1-fe-o0, llc, lld)',
                ('llvm-project', RELEASE_SOURCE, 'picolibc', 'rust-src') + crate_ids + VENDORED_IDS + COMPILER_RT,
                ('NOTICE',) + LLVM_NOTICES + PICOLIBC_NOTICES + RUST_NOTICES + GETRANDOM_NOTICES
                + (N + 'compiler-rt/COPYING.compiler-rt',))
    if name.startswith('lib/clang/18/include/'):
        return 'Clang resource headers', ('llvm-project',), ('NOTICE', N + 'clang/LICENSE.TXT')
    if name == 'lib/libclang_rt.builtins-x86_64.a':
        return ('LLVM compiler-rt builtins (Ubuntu libclang-rt-18-dev)', COMPILER_RT,
                ('NOTICE', N + 'compiler-rt/COPYING.compiler-rt', N + 'llvm/LICENSE.TXT'))
    if name == 'lib/libabs.a':
        return ('Rust core and alloc in libabs.a', ('rust-src', RELEASE_SOURCE) + crate_ids + VENDORED_IDS,
                ('NOTICE',) + RUST_NOTICES + GETRANDOM_NOTICES)
    if name == 'lib/libabs_builtins.a':
        return ('compiler_builtins with bundled libm (libabs_builtins.a)', ('rust-src', RELEASE_SOURCE),
                ('NOTICE',) + RUST_NOTICES)
    if name in ('lib/libc.a', 'lib/libm.a') or name.startswith('include/'):
        return 'picolibc (native C share)', ('picolibc', RELEASE_SOURCE), ('NOTICE',) + PICOLIBC_NOTICES
    if name in ('BUILT-FROM', 'KIT-BUILT-FROM', 'notices/rust/COPYRIGHT-library.html'):
        # Records not tracked in the platform: the public receipts and the
        # pinned Rust library notice; each is its own text.
        return 'notice/record', (SELF,), (name,)
    if name == 'NOTICE':
        return 'notice/record', (RELEASE_SOURCE,), (name,)
    if name.startswith(N):
        rel = name[len(N):]
        if rel == 'picolibc/COPYING.picolibc':
            # Picolibc's own COPYING, from the operator-image declaration
            # (provenance/linked-notices/picolibc-1.8.12), not the native-c-197 tree.
            return 'notice/record', ('picolibc',), (name,)
        if rel not in tracked:
            return None
        top = rel.split('/', 1)[0]
        if top == 'rust' and rel.count('/') == 2:
            crate = rel.split('/')[1]
            return 'notice/record', ((f'crate:{crate}',) if not crate.startswith(('compiler_builtins', 'libm'))
                                     else ('rust-src',)), (name,)
        if top == 'compiler-rt':
            return 'notice/record', ('compiler-rt-debian',), (name,)
        if top in ('llvm', 'clang', 'lld', 'libcxx', 'libcxxabi') or rel == 'llvm-support/LICENSE-BLAKE3':
            return 'notice/record', ('llvm-project',), (name,)
        return 'notice/record', (RELEASE_SOURCE,), (name,)
    return None


def tree_listing(root, rev, curated=True):
    """{path: (mode, sha256)} of the platform at REV as the assembled archive
    must carry it (TREE_EXCLUDE, TREE_KEEP), without the list; with CURATED
    false, every tracked file. A symlink is mode 120000 with the sha256 of its
    target."""
    import fnmatch
    out = {}
    for line in filter(None, git(root, 'ls-tree', '-r', '-z', rev).split(b'\0')):
        meta, path = line.split(b'\t', 1)
        path = path.decode()
        if curated and (path == LIST or (path not in TREE_KEEP
                                         and any(fnmatch.fnmatchcase(path, x) for x in TREE_EXCLUDE))):
            continue
        mode, kind, obj = meta.decode().split()
        if kind != 'blob' or mode not in ('100644', '100755', '120000'):
            raise Refused(f'{path}: {kind} {mode} at {rev}')
        out[path] = (mode, sha(git(root, 'cat-file', 'blob', obj)))
    return out


def listing_digest(listing):
    text = ''.join(f'{m}\t{p}\t{h}\n' for p, (m, h) in sorted(listing.items()))
    return len(listing), sha(text.encode())


def generate(root, materials, release):
    """The list text for RELEASE from the pinned materials and the committed tree."""
    import native_c
    root = Path(root)
    built_from = (Path(materials) / 'relink/BUILT-FROM').read_text()
    if f'platform-commit {KIT_COMMIT}\n' not in built_from:
        raise Refused(f'relink/BUILT-FROM does not name platform-commit {KIT_COMMIT}')
    dirty = git(root, 'status', '--porcelain', '--untracked-files=all', '--', *INPUT_PATHS).decode().strip()
    if dirty:
        raise Refused(f'payload inputs are untracked or modified: {dirty.splitlines()[:5]}')
    notice_root = 'provenance/linked-notices/native-c-197/'
    tracked = {p[len(notice_root):] for p in git(root, 'ls-files', '--', notice_root).decode().splitlines()}
    payload = [(p, d) for p, d in native_c.files(root, str(materials), release=None) if p != PRIVATE]
    shipped = {p for p, _ in payload}
    crate_rows = crates(root)
    sources = [(RELEASE_SOURCE, f'{release}-source.tar.gz', 'release',
                "this release's assembled source archive, with the platform at the release commit and at "
                f'{KIT_COMMIT}'),
               (SELF, '-', SELF, 'the shipped text is its own source')]
    sources += list(UPSTREAM) + list(VENDORED) + crate_rows
    ids = {s[0] for s in sources}
    lines = [
        '# Native C files eligible for publication in one release (scripts/native_c_release.py).',
        '# Generated from the pinned materials and the committed platform tree by explicit rules, never',
        '# from an image; a change is a reviewed diff. Source attachments must be in the release source bundle.',
        f'release\t{release}',
        f'kit-commit\t{KIT_COMMIT}',
    ]
    lines += [f'source\t{i}\t{f}\t{h}\t{o}' for i, f, h, o in sources]
    lines.append(f'#tree\trole\tfiles\tsha256 of the listing (mode, path, sha256 per file) of the platform inside '
                 f'{RELEASE_SOURCE}: kit = at kit-commit, release = at the release commit')
    for role, rev in ROLES:
        count, digest = listing_digest(tree_listing(root, rev))
        lines.append(f'tree\t{role}\t{count}\t{digest}')
    lines.append('#path\tsha256\tcomponent\tsources\tnotices')
    for path, data in sorted(payload):
        rule = rules(path, tracked)
        if rule is None:
            raise Refused(f'{path}: no eligibility rule names this file')
        component, srcs, notices = rule
        srcs = [s for x in srcs for s in ([c[0] for c in crate_rows] if x == '@crates' else [x])]
        for s in srcs:
            if s not in ids:
                raise Refused(f'{path}: source {s} is not a declared attachment')
        for n in notices:
            if SHARE + n not in shipped:
                raise Refused(f'{path}: notice {n} is not shipped')
        lines.append('\t'.join((path, sha(data), component, ','.join(srcs), ','.join(notices))))
    return '\n'.join(lines) + '\n'


def parse(text):
    """(release, kit commit, {id: (file, sha256)}, {path: (sha256, component, [ids], [notices])}).
    Tree pins are read by trees()."""
    return _parse(text)[:4]


def trees(text):
    """{role: (files, sha256)} of the list's tree pins."""
    return _parse(text)[4]


def _parse(text):
    release = kit = None
    sources, rows, pins = {}, {}, {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith('#'):
            continue
        field = line.split('\t')
        if field[0] == 'release' and len(field) == 2 and release is None:
            release = field[1]
        elif field[0] == 'kit-commit' and len(field) == 2 and kit is None:
            kit = field[1]
        elif field[0] == 'source' and len(field) == 5 and field[1] not in sources:
            sources[field[1]] = (field[2], field[3])
        elif field[0] == 'tree' and len(field) == 4 and field[1] in dict(ROLES) and field[1] not in pins:
            if not field[2].isdigit() or len(field[3]) != 64 or set(field[3]) - set('0123456789abcdef'):
                raise Refused(f'line {number}: malformed tree pin')
            pins[field[1]] = (int(field[2]), field[3])
        elif field[0].startswith('/') and len(field) == 5 and field[0] not in rows:
            ids, notices = field[3].split(','), field[4].split(',')
            if not all(ids) or not all(notices):
                raise Refused(f'line {number}: a row needs at least one source and one notice')
            rows[field[0]] = (field[1], field[2], ids, notices)
        else:
            raise Refused(f'line {number}: malformed or repeated entry')
    if not release or not kit or not sources or not rows:
        raise Refused('the list needs release, kit-commit, sources and rows')
    if RELEASE_SOURCE in sources and set(pins) != set(dict(ROLES)):
        raise Refused(f'{RELEASE_SOURCE} needs tree pins for both platform commits')
    for path, (_, _, ids, _) in rows.items():
        unknown = [i for i in ids if i not in sources]
        if unknown:
            raise Refused(f'{path}: undeclared source {unknown}')
    for ident, (file, digest) in sources.items():
        if ident == SELF:
            if (file, digest) != ('-', SELF):
                raise Refused('the self source must read: source self - self')
            continue
        if digest == 'release':
            if ident != RELEASE_SOURCE:
                raise Refused(f'only {RELEASE_SOURCE} takes its digest from the release set')
        elif len(digest) != 64 or set(digest) - set('0123456789abcdef'):
            raise Refused(f'malformed source attachment {file} {digest}')
        if '/' in file or file in ('', '.', '..', '-'):
            raise Refused(f'malformed source attachment file name {file!r}')
    for path, (_, component, ids, notices) in rows.items():
        if SELF in ids and (path not in SELF_PATHS or ids != [SELF] or component != 'notice/record'
                            or notices != [path[len(SHARE):]]):
            raise Refused(f'{path}: only {sorted(SELF_PATHS)} may be their own source')
    return release, kit, sources, rows, pins


def list_bytes(root):
    return (Path(root) / LIST).read_bytes()


def marker(list_data, release):
    return (f'Release-eligible native C toolchain for release {release} only.\n'
            f'Every native C file is on {LIST}, sha256 {sha(list_data)},\n'
            'with its corresponding source attachments and notices (#121, owner 2026-12-09).\n').encode()


def selected_digests(root, selection, release_id):
    """Bind the loader's decision to the assembler's own reviewed list."""
    payload = dict(selection)
    installed = payload.pop(ELIGIBLE, None)
    if not release_id or installed is None or PRIVATE in payload:
        return {}
    if '/share/absd-clang/KIT-BUILT-FROM' not in payload:
        return {}
    # An alternate platform root may carry a different list. Neither its
    # marker nor a marker found later on disk can authorize those bytes.
    data = list_bytes(root)
    if installed != marker(data, release_id):
        return {}
    listed, _, _, rows = parse(data.decode())
    if listed != release_id or payload.keys() != rows.keys():
        return {}
    return {path: row[0] for path, row in rows.items()}


def eligibility(root, payload, release):
    """Why PAYLOAD ({path: bytes}, without either marker) is not eligible for
    RELEASE, as a list of reasons; empty when it is."""
    if not release:
        return ['no release id']
    try:
        data = list_bytes(root)
        listed, _, sources, rows = parse(data.decode())
    except (OSError, UnicodeDecodeError, Refused) as error:
        return [f'eligibility list unusable: {error}']
    why = []
    if listed != release:
        why.append(f'the list is for release {listed}, not {release}')
    extra = sorted(set(payload) - set(rows))
    missing = sorted(set(rows) - set(payload))
    differ = sorted(p for p in set(rows) & set(payload) if rows[p][0] != sha(payload[p]))
    if extra:
        why.append(f'not on the list: {extra[:5]}')
    if missing:
        why.append(f'listed but not shipped: {missing[:5]}')
    if differ:
        why.append(f'bytes differ from the list: {differ[:5]}')
    unshipped = sorted({n for _, _, _, notices in rows.values() for n in notices if SHARE + n not in payload})
    if unshipped:
        why.append(f'notices not shipped: {unshipped[:5]}')
    return why


def _file_sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def archive_trees(archive, commits):
    """{commit: ({path: (mode, sha256)}, {path: (input sha256, output sha256)})}
    of the platform components of the assembled source ARCHIVE (a .tar.gz)
    whose commit is in COMMITS, read from the archive bytes, with each
    component's disclosed source edits. Refuses an ambiguous archive: a
    repeated or unsafe member name, a member that is not a file, directory or
    symlink, other than one top directory and one manifest there, a commit
    carried by more than one component, or overlapping component paths."""
    import tomllib
    with tarfile.open(archive, mode='r:gz') as tar:
        entries = tar.getmembers()
        names = {}
        for m in entries:
            name = m.name.rstrip('/')
            parts = PurePosixPath(name).parts
            if not parts or name.startswith('/') or '..' in parts or '.' in parts or name in names:
                raise Refused(f'{archive.name}: unsafe or repeated member {m.name!r}')
            if not (m.isfile() or m.isdir() or m.issym()):
                raise Refused(f'{archive.name}: {m.name} is not a file, directory or symlink')
            names[name] = m
        tops = {PurePosixPath(n).parts[0] for n in names}
        if len(tops) != 1:
            raise Refused(f'{archive.name}: {len(tops)} top-level directories, expected one')
        top = tops.pop()
        manifest_member = names.get(f'{top}/SOURCE-MANIFEST.toml')
        if manifest_member is None or not manifest_member.isfile():
            raise Refused(f'{archive.name}: no regular {top}/SOURCE-MANIFEST.toml')
        manifest = tomllib.loads(tar.extractfile(manifest_member).read().decode())
        dests, chosen = [], {}
        for component in manifest.get('component', []):
            dest = component.get('path')
            if 'dest' in component and component['dest'] != dest:
                raise Refused(f'{archive.name}: component {component.get("name")} path and dest differ')
            if not isinstance(dest, str) or not dest or dest.startswith('/') or '..' in dest.split('/'):
                raise Refused(f'{archive.name}: component {component.get("name")} has path {dest!r}')
            dests.append(PurePosixPath(dest).parts)
            if component.get('commit') in commits:
                if component['commit'] in chosen:
                    raise Refused(f'{archive.name}: more than one component carries {component["commit"]}')
                chosen[component['commit']] = (PurePosixPath(dest).parts, component.get('source_edit', []))
        for i, a in enumerate(dests):
            for b in dests[i + 1:]:
                if a[:len(b)] == b or b[:len(a)] == a:
                    raise Refused(f'{archive.name}: component paths {"/".join(a)} and {"/".join(b)} overlap')
        out = {}
        for commit, (dparts, edits) in chosen.items():
            files = {}
            for name, m in names.items():
                parts = PurePosixPath(name).parts[1:]
                if parts[:len(dparts)] != dparts or len(parts) == len(dparts) or m.isdir():
                    continue
                rel = '/'.join(parts[len(dparts):])
                if m.issym():
                    files[rel] = ('120000', sha(m.linkname.encode()))
                else:
                    files[rel] = ('100755' if m.mode & 0o111 else '100644', sha(tar.extractfile(m).read()))
            disclosed = {}
            for edit in edits:
                if edit.get('path') in disclosed:
                    raise Refused(f'{archive.name}: repeated source edit {edit.get("path")}')
                disclosed[edit.get('path')] = (edit.get('input_sha256'), edit.get('output_sha256'))
            out[commit] = (files, disclosed)
    return out


def release_source_reasons(root, path, pins):
    """Why the assembled archive at PATH does not carry the platform at both
    commits exactly (see the module docstring)."""
    why = []
    head = git(root, 'rev-parse', 'HEAD').decode().strip()
    derived = {}
    for role, rev in ROLES:
        listing = tree_listing(root, rev)
        if listing_digest(listing) != pins[role]:
            why.append(f'the list\'s {role} tree pin does not describe {rev} ({head if rev == "HEAD" else rev})')
        derived[role] = (listing, tree_listing(root, rev, curated=False))
    try:
        found = archive_trees(path, {head, KIT_COMMIT})
    except (OSError, tarfile.TarError, UnicodeDecodeError, ValueError, Refused) as error:
        return why + [f'{path.name} unusable: {error}']
    for role, commit in (('kit', KIT_COMMIT), ('release', head)):
        if commit not in found:
            why.append(f'{path.name} does not carry the {role} platform commit {commit}')
            continue
        files, edits = found[commit]
        want, tracked = derived[role]
        for rel in sorted(set(want) - set(files)):
            why.append(f'{path.name} lacks {role} file {rel}')
        # The assembler keeps some excluded files a check reads; any file the
        # commit tracks may be carried, checked like the rest.
        for rel in sorted(set(files) - set(tracked)):
            why.append(f'{path.name} has {role} file {rel} that the commit does not track')
        want = {rel: tracked[rel] for rel in set(files) & set(tracked)}
        for rel in sorted(want):
            if files[rel] == want[rel]:
                if rel in edits:
                    why.append(f'{path.name} discloses an edit of {role} file {rel} it did not make')
                continue
            ok = (rel in edits and editable(rel) and files[rel][0] == want[rel][0]
                  and edits[rel] == (want[rel][1], files[rel][1]))
            if not ok:
                why.append(f'{path.name} {role} file {rel} differs from the commit'
                           + ('' if editable(rel) else ' (a verbatim path)'))
        for rel in sorted(set(edits) - set(files)):
            why.append(f'{path.name} discloses an edit of {role} file {rel} it does not carry')
    return why


def check_bundle(root, bundle, release_sources=None):
    """Missing or differing source attachments of the list in BUNDLE, as
    reasons. RELEASE_SOURCES: {file: sha256} the reviewed release set pins,
    for the attachment whose list digest is `release`."""
    release_sources = release_sources or {}
    _, _, sources, rows, pins = _parse(list_bytes(root).decode())
    used = {i for _, _, ids, _ in rows.values() for i in ids} - {SELF}
    why = []
    for ident in sorted(used):
        file, digest = sources[ident]
        if digest == 'release':
            digest = release_sources.get(file)
            if not digest:
                why.append(f'{ident}: no digest for {file} from the release set')
                continue
        path = Path(bundle) / file
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            why.append(f'{ident}: {file} missing from the source bundle')
            continue
        if not stat.S_ISREG(mode):
            why.append(f'{ident}: {file} is not a regular file in the source bundle (links are refused)')
            continue
        got = _file_sha(path)
        if got != digest:
            why.append(f'{ident}: {file} sha256 {got} is not {digest}')
            continue
        if ident == RELEASE_SOURCE:
            why += release_source_reasons(root, path, pins)
    return why


def release_source_args(values):
    out = {}
    for value in values or []:
        file, sep, digest = value.partition('=')
        if not sep or not file or file in out:
            raise Refused(f'--release-source {value!r}: expected one FILE=SHA256 per file')
        out[file] = digest
    return out


def main(argv):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    sub = parser.add_subparsers(dest='command', required=True)
    g = sub.add_parser('generate'); g.add_argument('platform'); g.add_argument('materials'); g.add_argument('release')
    b = sub.add_parser('check-bundle'); b.add_argument('platform'); b.add_argument('bundle')
    b.add_argument('--release-source', action='append', metavar='FILE=SHA256')
    args = parser.parse_args(argv[1:])
    try:
        if args.command == 'generate':
            sys.stdout.write(generate(args.platform, args.materials, args.release))
        else:
            why = check_bundle(args.platform, args.bundle, release_source_args(args.release_source))
            for line in why:
                print('MISSING', line)
            print('SOURCE BUNDLE', 'INCOMPLETE' if why else 'COMPLETE')
            return 1 if why else 0
    except Refused as error:
        print(f'native_c_release: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
