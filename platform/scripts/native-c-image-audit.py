#!/usr/bin/env python3
"""Native C image audit (#121), read-only: checks N0-N6 of the payload that
scripts/native_c.files installs and, given the built image's tree, of the
image itself; then the #121 clearance verdict.

    native-c-image-audit.py PLATFORM MATERIALS PICOLIBC_INSTALL LLVM_SRC [IMAGE [--release ID] [--source-bundle DIR [--release-source FILE=SHA256]... --install-manifest STOCK-PLAN.json [--attended-setup]]]

Expected payload = scripts/native_c.files(PLATFORM, MATERIALS) (what
operator_image.system_files adds). With IMAGE, the built disk image itself,
read here with the platform host reader (operator_image.tree) and hashed:
exactly one release is audited, the one /absd/selected names (the release
the image boots; --release, if given, must equal it), and its
share/absd-clang and bin/cc must equal the payload
exactly (N1). The image sha256 and the release id are printed and named in
the verdict. N4f compares every carried Rust crate text with its upstream
copy (CRATE_SRC: registry src directories, colon-separated;
ABSD_RUST_TOOLCHAIN for compiler_builtins and libm) and fails when one has no
upstream copy. Prints CHECK lines; exit 1 on any FAIL, 2 on a usage error.

#121 clearance (owner decision 2026-12-03): the hold on the native C
toolchain clears when N1-N6 all pass on the first native image built after
the userland/PORTS.tsv repin. The last line is the verdict: CONDITIONS MET
only with an image read (N1 ran) and every N1-N6 check passing; whether the
image is the first post-repin one is the caller's record, named in the line.
First carried on the lane native-c-distribution-20261203 (image/native-audit.py).

Publication (owner 2026-12-09): clearance is necessary, not sufficient. The
second verdict line, #121 PUBLICATION, is ELIGIBLE only when the clearance
is met on an image and P1-P5 pass: the committed list
provenance/native-c-release-eligible.tsv names the release the image boots
(P1); the image's native C files are exactly the list's rows, byte for byte
(P2), the kit route's stock plan (--install-manifest STOCK-PLAN.json) names
exactly the files reviewed source authorizes (authorized_files), and the
disk is exactly that plan (P2; TRUST_BOUNDARY states what that covers);
every row's notices ship (P3); the image
carries RELEASE-ELIGIBLE binding that list and no NOT-FOR-PUBLICATION
anywhere (P4); and the source bundle (--source-bundle, the release's source
attachments) holds every source attachment the rows name with its listed
sha256 (P5). The release's own assembled source archive is named by the
sha256 the release set records (--release-source FILE=SHA256); its native
C source files, the platform's at the release commit and at the kit commit,
must each match the list's member pins. A private image (any
other release, or materials off the list) carries NOT-FOR-PUBLICATION and
is NOT ELIGIBLE. Without --source-bundle the P checks do not run and the
verdict is NOT ELIGIBLE (not run); the clearance line is unchanged.
"""
import hashlib, io, json, os, re, subprocess, sys, tarfile, tempfile, tomllib
from pathlib import Path

# Every check whose pass the clearance needs; N1 and N1b need IMAGE_TREE_TSV.
PUBLICATION_CHECKS = ('P1', 'P2', 'P3', 'P4', 'P5')
CLEARANCE_CHECKS = ('N1', 'N1b', 'N2a', 'N2b', 'N2c', 'N2d', 'N2e', 'N2f', 'N3a', 'N3b', 'N3c',
                    'N4a', 'N4b', 'N4c', 'N4d', 'N4e', 'N4f', 'N5a', 'N5b', 'N5c', 'N5d', 'N5e', 'N6')


def clearance(results, identity=None):
    """RESULTS: {check id: passed}; IDENTITY: (image sha256, release id) of
    the image read, or None. The #121 clearance verdict line."""
    missing = [c for c in CLEARANCE_CHECKS if c not in results]
    failed = [c for c in CLEARANCE_CHECKS if c in results and not results[c]]
    if identity is None and 'N1' not in missing:
        missing.append('image identity')
    if missing or failed:
        why = ', '.join(x for x in (failed and 'failed ' + ','.join(failed),
                                    missing and 'not run ' + ','.join(missing)) if x)
        return f'#121 CLEARANCE: NOT MET ({why})'
    return (f'#121 CLEARANCE: CONDITIONS MET (N1-N6 pass on image sha256 {identity[0]}, release {identity[1]}; '
            'owner 2026-12-03: the hold clears if this is the first native image built after the '
            'userland/PORTS.tsv repin)')


def publication(results, identity, list_digest):
    """The #121 publication verdict line: ELIGIBLE only with the clearance
    met on an image and every P check passing."""
    cleared = clearance(results, identity).startswith('#121 CLEARANCE: CONDITIONS MET')
    missing = [c for c in PUBLICATION_CHECKS if c not in results]
    failed = [c for c in PUBLICATION_CHECKS if c in results and not results[c]]
    if not cleared or missing or failed or identity is None:
        why = ', '.join(x for x in (not cleared and 'clearance not met',
                                    failed and 'failed ' + ','.join(failed),
                                    missing and 'not run ' + ','.join(missing)) if x)
        return f'#121 PUBLICATION: NOT ELIGIBLE ({why})'
    return (f'#121 PUBLICATION: ELIGIBLE (release {identity[1]}, image sha256 {identity[0]}, '
            f'list sha256 {list_digest}, every source attachment in the bundle)')


def image_release(tree, release=None):
    """TREE: {path: bytes} of an image. The one release to audit: the one
    /absd/selected names, the release the image boots. --release, if given,
    must be that same release. Returns (release id, {path below the release:
    sha256}, [absd-clang paths outside /releases/]); raises ValueError when
    the image has no selection, it names a release the image lacks, or
    RELEASE differs from it."""
    releases = sorted({m.group(1) for p in tree for m in [re.match(r'^/releases/([^/]+)/', p)] if m})
    if '/absd/selected' not in tree:
        raise ValueError(f'the image has no /absd/selected (releases {releases})')
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import release_record
    try:
        selected = release_record.parse_selected(tree['/absd/selected'])
    except release_record.Malformed as error:
        raise ValueError(f'/absd/selected is malformed ({error}): {tree["/absd/selected"]!r}')
    if selected not in releases:
        raise ValueError(f'/absd/selected names {selected!r}, which is not in the image (releases {releases})')
    if release is not None and release != selected:
        raise ValueError(f'release {release} is not the one the image boots (/absd/selected names {selected})')
    release = selected
    prefix = f'/releases/{release}'
    selected = {p[len(prefix):]: sha(d) for p, d in tree.items()
                if p.startswith(prefix + '/') and re.match(r'^/(share/absd-clang/|bin/cc$)', p[len(prefix):])}
    return release, selected, outside_releases(tree)


TRUST_BOUNDARY = ('Names and native C bytes are authorized by reviewed source at the platform commit and the '
                  'committed eligibility list; the bytes of ordinary /bin programs and manual pages are authorized '
                  'by the gated build from that source, as in every release.')


def authorized_files(plat, release, list_rows, list_data, document='0', *, attended=False):
    """{disk path: sha256, or None where the gated build supplies the bytes}
    of the kit route's blank disk, derived from reviewed source at PLAT and
    the committed list, never from a build output (steward ruling
    2026-12-09): /bin programs command_names declares (https-fetch included,
    the kit route's receipt-bound build), manual pages one per man/ and Utils
    source page (render-man.sh's naming) and the whatis index, the native C
    files and the eligibility marker with their listed bytes, the release
    record and selection of RELEASE, operator/etc, an empty
    /ssh/authorized_keys and the fresh recovery fence. Nothing else."""
    import operator_image as oi, release_record, ssh_absd, storage_fence_state
    root = Path(plat)
    prefix = f'/releases/{release}'
    out = {}
    for name in oi.command_names(document == '1', private_https_fetch=True):
        if name not in oi.SHELL_BUILTINS:
            out[f'{prefix}/bin/{name}'] = None
    pages = sorted(list(root.glob('man/*.[1-9]')) + list(root.glob('target/absd-utils-source/man/*.[1-9]')))
    if not pages:
        raise ValueError('no manual sources under man/')
    for page in pages:
        out[f'{prefix}{ssh_absd.MAN_ROOT}/cat{page.suffix[1:]}/{page.stem}.0'] = None
    out[f'{prefix}{ssh_absd.MAN_ROOT}/whatis'] = None
    import native_c_release as ncr
    for path, (digest, *_rest) in list_rows.items():
        out[prefix + path] = digest
    out[prefix + ncr.ELIGIBLE] = sha(ncr.marker(list_data, release))
    out[f'{prefix}/release'] = sha(release_record.record_text(release).encode())
    out['/absd/selected'] = sha(release_record.selected_bytes(release))
    for path, data in oi.etc_files(root=root):
        out[path] = sha(data)
    out[f'{prefix}/share/ports/awk.LICENSE'] = sha((root / oi.AWK_NOTICE).read_bytes())
    if attended:
        # The reviewer selects this profile. Never infer it from disk or plan.
        import native_installer
        for path, data in native_installer.SETUP_FILES.items():
            out[path] = sha(data)
        out['/etc/net-access.conf'] = sha((root / 'docs/PRIVATE-LAN.conf').read_bytes())
        out['/etc/time.conf'] = sha(b'enabled no\n')
    else:
        out['/ssh/authorized_keys'] = sha(b'')
    for path, data in storage_fence_state.fresh_files():
        out[path] = sha(data)
    return out


def stock_plan(path, release):
    """The files map of the kit route's STOCK-PLAN.json for RELEASE."""
    plan = json.loads(Path(path).read_bytes())
    if plan.get('schema') != 'absd-public-blank-plan/1' or plan.get('release') != release:
        raise ValueError(f'not a stock plan for release {release!r}')
    files = plan.get('files')
    if not isinstance(files, dict) or not files or any(not isinstance(h, str) or len(h) != 64 for h in files.values()):
        raise ValueError('the stock plan has no usable files map')
    return dict(files)


def outside_releases(tree):
    """absd-clang paths of TREE outside /releases/ (N1b); independent of the selection."""
    return sorted(p for p in tree if 'absd-clang' in p and not p.startswith('/releases/'))


def read_image(plat, image):
    """The image's sha256 and its tree, read with the platform host reader."""
    sys.path.insert(0, str(Path(plat) / 'scripts'))
    import operator_image
    digest = hashlib.sha256()
    with open(image, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest(), operator_image.tree(str(image))


# /share/absd-clang/include/stdlib.h: Picolibc's with the rand48 declarations removed.
STDLIB_H_SHA256 = '76cebba2b11cc5a72be2c315042576687e0f33a570762a82267cab126befe848'

FAILS = []
RESULTS = {}
def check(name, ok, detail=''):
    print(f"CHECK {'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())
    RESULTS[name.split()[0]] = RESULTS.get(name.split()[0], True) and bool(ok)
    if not ok:
        FAILS.append(name)
sha = lambda b: hashlib.sha256(b).hexdigest()


def main(argv):
    args = list(argv[1:])
    release = None
    bundle = None
    release_sources = []
    while '--release-source' in args:
        i = args.index('--release-source')
        if i + 1 >= len(args):
            print(__doc__.split('\n\n')[1]); return 2
        release_sources.append(args[i + 1])
        del args[i:i + 2]
    attended = '--attended-setup' in args
    if attended:
        args.remove('--attended-setup')
        print('P2 profile: attended setup with local LAN policy')
    install_manifest = None
    if '--install-manifest' in args:
        i = args.index('--install-manifest')
        if i + 1 >= len(args):
            print(__doc__.split('\n\n')[1]); return 2
        install_manifest = Path(args[i + 1])
        del args[i:i + 2]
    for flag in ('--release', '--source-bundle'):
        if flag in args:
            i = args.index(flag)
            if i + 1 >= len(args):
                print(__doc__.split('\n\n')[1]); return 2
            if flag == '--release':
                release = args[i + 1]
            else:
                bundle = Path(args[i + 1])
            del args[i:i + 2]
    if len(args) not in (4, 5) or ((release is not None or bundle is not None) and len(args) != 5):
        print(__doc__.split('\n\n')[1]); return 2
    plat, mats, pico, llvm = map(Path, args[:4])
    image = Path(args[4]) if len(args) == 5 else None
    identity = None
    sys.path.insert(0, str(plat / 'scripts'))
    import native_c, native_c_rand48 as r48, native_c_release as ncr

    # The payload the build installs for the release the image boots: its
    # publication marker depends on that release (native_c.files).
    img = chosen = selection_error = None
    if image:
        image_sha, img = read_image(plat, image)
        print(f'INFO image {image} sha256 {image_sha}')
        try:
            chosen, norm, other = image_release(img, release)
        except ValueError as error:
            selection_error, norm, other = str(error), {}, outside_releases(img)
    files = native_c.files(plat, str(mats), release=chosen if image else release)
    payload = dict(files)
    check('N0 no duplicate paths', len(payload) == len(files), f'files={len(files)}')
    share = {p: d for p, d in payload.items() if p.startswith('/share/absd-clang/')}
    print(f'INFO payload files={len(payload)} share={len(share)} bytes={sum(map(len, payload.values()))}')

    # --- N1 image equals the expected payload
    if image:
        if selection_error is not None:
            check('N1 image /share/absd-clang + /bin/cc == expected payload', False, selection_error)
        exp = {p: sha(d) for p, d in payload.items()}
        if chosen is not None:
            missing = sorted(set(exp) - set(norm)); extra = sorted(set(norm) - set(exp))
            differ = sorted(p for p in set(exp) & set(norm) if exp[p] != norm[p])
            check(f'N1 image /share/absd-clang + /bin/cc == expected payload', not (missing or extra or differ),
                  f'release={chosen} image={len(norm)} expected={len(exp)} missing={missing[:5]} extra={extra[:5]} '
                  f'differ={differ[:5]}')
            identity = (image_sha, chosen)
        check('N1b no absd-clang file outside /releases/', not other, str(other[:5]))
        print(f'INFO image files total={len(img)}')

    # --- N2 classify every shipped file against the native-c-toolchain inventory
    config = tomllib.loads((plat / 'provenance/config.toml').read_text())
    art = [a for a in config['artifact'] if a['name'] == 'native-c-toolchain'][0]
    comps = {c['name']: c for c in art['component']}
    inv_rows = [l.split('\t') for l in (plat / 'provenance/inventory/native-c-toolchain.tsv').read_text().splitlines()[1:]]
    inv_names = {r[0] for r in inv_rows}
    check('N2a inventory tsv components == config components', inv_names == set(comps),
          f'tsv={len(inv_names)} config={len(comps)} diff={sorted(inv_names ^ set(comps))}')
    unknown_lic = [r[0] for r in inv_rows if 'UNKNOWN' in '\t'.join(r) or not r[4].strip()]
    check('N2b no UNKNOWN or empty licence in the inventory', not unknown_lic, str(unknown_lic))

    res_rows = {}
    for line in (plat / 'provenance/native-c-resource-headers.tsv').read_text().splitlines():
        if line.startswith('#') or not line.strip():
            continue
        parts = line.split('\t')
        res_rows[parts[0]] = parts
    pico_inc = pico / 'include'
    cls = {}
    def classify(p, d):
        n = p[len('/share/absd-clang/'):] if p.startswith('/share/absd-clang/') else p
        if p == '/bin/cc' or n in ('cc1.rsp', 'lib/crt0.o', 'absd-c.ld', 'lib/absd-c.ld') or n.startswith('include/absd/'):
            return 'ABSD native C first-party parts'
        if n in ('BUILT-FROM', 'KIT-BUILT-FROM', 'NOT-FOR-PUBLICATION', 'RELEASE-ELIGIBLE', 'NOTICE') or n.startswith('notices/'):
            return 'notice/record'
        if n in ('bin/cc1-fe-o0', 'bin/llc', 'bin/lld'):
            return 'LLVM, Clang and LLD (relinked cc1-fe-o0, llc, lld)'
        if n == 'lib/libclang_rt.builtins-x86_64.a':
            return 'LLVM compiler-rt builtins (Ubuntu libclang-rt-18-dev)' if sha(d) == '52f850cf79b9cda0b00b78aa2fed86bae6947e596cc7cafb52dba4fd88acb07d' else 'UNKNOWN(compiler-rt hash)'
        if n.startswith('lib/clang/18/include/'):
            return 'Clang resource headers'
        if n == 'lib/libabs.a':
            return 'Rust core and alloc in libabs.a' if sha(d).startswith('2866b969') else 'UNKNOWN(libabs hash)'
        if n == 'lib/libabs_builtins.a':
            return 'compiler_builtins with bundled libm (libabs_builtins.a)' if sha(d).startswith('b68948d2') else 'UNKNOWN(builtins hash)'
        if n in ('lib/libc.a', 'lib/libm.a'):
            want = {'lib/libc.a': 'fddb9552', 'lib/libm.a': 'c2d28c34'}[n]
            return 'picolibc (native C share)' if sha(d).startswith(want) else f'UNKNOWN({n} hash)'
        if n.startswith('include/'):
            h = n[len('include/'):]
            src = pico_inc / h
            if src.is_file():
                # stdlib.h is the one modified header (rand48 declarations
                # removed, scripts/native_c_rand48.py): pinned by its bytes.
                if src.read_bytes() == d or (h == 'stdlib.h' and sha(d) == STDLIB_H_SHA256):
                    return 'picolibc (native C share)'
                return f'UNKNOWN(picolibc header differs: {h})'
        return 'UNKNOWN'
    for p, d in payload.items():
        cls.setdefault(classify(p, d), []).append(p)
    for k in sorted(cls):
        print(f'INFO class {k}: {len(cls[k])}')
    unk = {k: v for k, v in cls.items() if k.startswith('UNKNOWN') or (k not in comps and k != 'notice/record')}
    check('N2c every shipped file maps to an inventory component (zero UNKNOWN)', not unk,
          json.dumps({k: v[:4] for k, v in unk.items()}))
    res_shipped = {p.rsplit('/', 1)[1]: payload[p] for p in cls.get('Clang resource headers', [])}
    check('N2d 26 resource headers, each with a row', len(res_shipped) == 26 and set(res_shipped) <= set(res_rows),
          f'shipped={len(res_shipped)} rows={len(res_rows)} missing={sorted(set(res_shipped) - set(res_rows))}')
    bad_res = [n for n, d in res_shipped.items() if (llvm / 'clang/lib/Headers' / n).read_bytes() != d]
    check('N2e resource headers byte-identical to pinned llvm 18.1.8 clang/lib/Headers', not bad_res, str(bad_res))
    pico_h = [p for p in cls.get('picolibc (native C share)', []) if '/include/' in p]
    check('N2f 137 Picolibc headers', len(pico_h) == 137, f'count={len(pico_h)}')

    # --- N3 rand48
    libc = payload['/share/absd-clang/lib/libc.a']
    defs, members = r48.defined(libc)
    bad_m = sorted(set(r48.MEMBERS) & members)
    bad_s = sorted(s for s in defs if r48.SYMBOL.fullmatch(s))
    check('N3a no rand48 member or symbol in shipped libc.a', not bad_m and not bad_s, f'members={len(members)} bad={bad_m + bad_s}')
    decl = {p: sorted(r48.declared(d.decode(errors='replace'))) for p, d in payload.items() if p.endswith('.h') and r48.declared(d.decode(errors='replace'))}
    anyword = [p for p, d in payload.items() if p.endswith('.h') and re.search(rb'rand48', d)]
    check('N3b no rand48 declaration in shipped headers', not decl, f'decl={decl} files-mentioning-rand48={anyword}')
    # N3c (owner 2026-12-03): the committed member table. What it shows: the
    # archives' member set, names and bytes match the table and its labels are
    # decided; the member-to-source correspondence is by name only.
    import native_c_members
    try:
        count, why = native_c_members.check(plat, {n: payload.get(native_c_members.PREFIX + n, b'')
                                                   for n in native_c_members.ARCHIVES}), ''
    except native_c_members.Mismatch as error:
        count, why = 0, str(error)
    check('N3c libc.a and libm.a member set, names and bytes match provenance/native-c-picolibc-members.tsv '
          '(name-based correspondence to sources, not byte-level source provenance)', not why,
          f'members={count} {why}'.rstrip())

    # --- N4 notices
    nf = {p: d for p, d in share.items() if p.startswith('/share/absd-clang/notices/')}
    print(f'INFO notice files under notices/: {len(nf)} (+ NOTICE)')
    check('N4a NOTICE == operator/native-c.NOTICE', share['/share/absd-clang/NOTICE'] == (plat / 'operator/native-c.NOTICE').read_bytes())
    req = set()
    for c in art['component']:
        for src in c.get('notice_files', []):
            if src == 'LICENSE':
                continue
            if src.endswith('COPYRIGHT-library.html'):
                req.add(('/share/absd-clang/notices/rust/COPYRIGHT-library.html', None)); continue
            if src.startswith('provenance/linked-notices/native-c-197/'):
                req.add(('/share/absd-clang/notices/' + src[len('provenance/linked-notices/native-c-197/'):], src)); continue
            if src.startswith('provenance/linked-notices/picolibc-1.8.12/'):
                req.add(('/share/absd-clang/notices/picolibc/' + src.rsplit('/', 1)[1], src)); continue
            req.add(('UNMAPPED:' + src, src))
    miss = [p for p, s in req if p not in share]
    diff = [p for p, s in req if s and p in share and share[p] != (plat / s).read_bytes()]
    check('N4b every inventory-required notice present, bytes == repo source', not miss and not diff,
          f'required={len(req)} missing={miss} differ={diff}')
    tracked = {'/share/absd-clang/notices/' + str(q.relative_to(plat / 'provenance/linked-notices/native-c-197')) for q in (plat / 'provenance/linked-notices/native-c-197').rglob('*') if q.is_file()}
    check('N4c every tracked native-c-197 notice shipped', tracked <= set(nf), f'tracked={len(tracked)} unshipped={sorted(tracked - set(nf))}')
    rust = share.get('/share/absd-clang/notices/rust/COPYRIGHT-library.html', b'')
    check('N4d Rust std notice sha256 90567e27...', sha(rust) == '90567e2718bf7fd65a71a3a43c5596488e80e5f51ed02bfea6fec54458b5f3d1', sha(rust))
    # ADAPTED 2026-12-03 (native-c-dist image lane): the 11-12 floor of 30 notice files predates the notice
    # consolidation now at the platform head (27 = every tracked native-c-197 file plus the toolchain's Rust
    # COPYRIGHT-library.html plus the operator-image Picolibc component's COPYING.picolibc, as native_c.files adds
    # them). Exact form: notices/ holds exactly that set.
    pico_comp = [c for a in config['artifact'] if a['name'] == 'operator-image' for c in a['component']
                 if c.get('name') == 'picolibc' and c.get('version') == '1.8.12']
    pico_notices = {'/share/absd-clang/notices/picolibc/' + s.rsplit('/', 1)[1] for c in pico_comp for s in c['notice_files']}
    check('N4e notices/ == tracked native-c-197 set + rust/COPYRIGHT-library.html + operator-image Picolibc notice_files',
          set(nf) == tracked | {'/share/absd-clang/notices/rust/COPYRIGHT-library.html'} | pico_notices,
          f'shipped={len(nf)} tracked={len(tracked)} extra={sorted(set(nf) - tracked)}')
    # upstream byte identity of the carried texts
    up = {
     'llvm/LICENSE.TXT': llvm / 'llvm/LICENSE.TXT', 'clang/LICENSE.TXT': llvm / 'clang/LICENSE.TXT',
     'lld/LICENSE.TXT': llvm / 'lld/LICENSE.TXT', 'libcxx/LICENSE.TXT': llvm / 'libcxx/LICENSE.TXT',
     'libcxxabi/LICENSE.TXT': llvm / 'libcxxabi/LICENSE.TXT',
     'llvm-support/LICENSE-BLAKE3': llvm / 'llvm/lib/Support/BLAKE3/LICENSE',
     'compiler-rt/COPYING.compiler-rt': Path('/usr/share/doc/libclang-rt-18-dev/copyright'),
    }
    reg = [Path(p) for p in os.environ.get('CRATE_SRC', '').split(':') if p]
    nocopy = []
    for q in (plat / 'provenance/linked-notices/native-c-197/rust').rglob('*'):
        if q.is_file():
            relq = q.relative_to(plat / 'provenance/linked-notices/native-c-197').as_posix()
            if relq.count('/') < 2:
                # ADAPTED 2026-12-03: the head carries rust/INDEX.txt (first-party index) and one deduplicated
                # rust/LICENSE-APACHE that INDEX.txt says is byte-identical to five crates' LICENSE-APACHE.
                if relq == 'rust/LICENSE-APACHE':
                    for i, crate in enumerate(('block-buffer-0.10.4', 'cpufeatures-0.2.17', 'crypto-common-0.1.7', 'digest-0.10.7', 'sha2-0.10.9')):
                        for r in reg:
                            if (r / crate / 'LICENSE-APACHE').is_file():
                                up[relq if i == 0 else f'{relq}#{crate}'] = r / crate / 'LICENSE-APACHE'
                                break
                        else:
                            nocopy.append(f'{relq}#{crate}')
                else:
                    print(f'INFO first-party index, no upstream: {relq}')
                continue
            crate, fname = relq.split('/')[1], relq.split('/', 2)[2]
            for r in reg:
                if (r / crate / fname).is_file():
                    up[relq] = r / crate / fname; break
                if crate.startswith(('compiler_builtins', 'libm')):
                    pass
            T = Path(os.environ.get('ABSD_RUST_TOOLCHAIN', '')) / 'lib/rustlib/src/rust/library/compiler-builtins'
            if crate.startswith('compiler_builtins') and (T / 'LICENSE.txt').is_file():
                up[relq] = T / 'LICENSE.txt'
            if crate.startswith('libm-') and (T / 'libm/LICENSE.txt').is_file():
                up[relq] = T / 'libm/LICENSE.txt'
            if relq not in up:
                nocopy.append(relq)
    updiff = []
    for relq, src in sorted(up.items()):
        shipped = share.get('/share/absd-clang/notices/' + relq.split('#')[0])
        same = shipped is not None and src.is_file() and src.read_bytes() == shipped
        print(f"INFO upstream {'SAME' if same else 'DIFF'} notices/{relq} <- {src}")
        if not same:
            updiff.append(relq)
    check('N4f every carried upstream text byte-identical to its upstream source', not updiff and not nocopy,
          f'compared={len(up)} differ={updiff} no-upstream-copy={nocopy}')

    # --- N5 NOTICE content
    text = share['/share/absd-clang/NOTICE'].decode()
    flat = ' '.join(text.split())
    # N5a (owner rulings 2026-12-03): the NOTICE records them and no longer calls them open.
    ruled = ('The owner accepted Spencer-94 AND BSD-3-Clause, the bundled Unicode terms and the MD5 text on 2026-12-03',
             'LicenseRef-Unicode-DFS-2015-bundled')
    check('N5a NOTICE records the 2026-12-03 LLVMSupport rulings', all(r in flat for r in ruled)
          and "await the owner's rulings" not in flat)
    check('N5b NOTICE carries BSD3-9 patent caveat', 'BSD3-9) grants no patent rights' in flat)
    # N5c (owner 2026-12-09): exactly one publication marker, and it is the
    # right one: RELEASE-ELIGIBLE only as the committed list binds it for this
    # payload's release, NOT-FOR-PUBLICATION otherwise.
    markers = [m for m in (ncr.ELIGIBLE, ncr.PRIVATE) if m in share]
    eligible_marker = None
    if ncr.ELIGIBLE in share:
        try:
            eligible_marker = ncr.marker(ncr.list_bytes(plat), ncr.parse(ncr.list_bytes(plat).decode())[0])
        except (OSError, UnicodeDecodeError, ncr.Refused):
            pass
    check('N5c exactly one publication marker, consistent with the eligibility list',
          len(markers) == 1 and (share.get(ncr.PRIVATE) == ncr.PRIVATE_TEXT if markers == [ncr.PRIVATE]
                                 else share[ncr.ELIGIBLE] == eligible_marker), f'markers={markers}')
    check('N5e NOTICE describes the member table as name-based', 'provenance/native-c-picolibc-members.tsv' in flat
          and 'by member name, not verified byte-level source provenance' in flat)
    crt_open = 'OPEN: the package .deb was not on the build host' in flat
    print(f"INFO NOTICE still says compiler-rt .deb comparison OPEN: {crt_open}")
    labels = share['/share/absd-clang/notices/picolibc/LABELS.txt'].decode(errors='replace')
    i = labels.find('== LABEL BSD3-9')
    check('N5d LABELS.txt carries BSD3-9 text with its no-patent-licence clause', i >= 0 and "NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS" in ' '.join(labels[i:i+4000].split()))
    # --- N6 (ADDED 2026-12-03): GPL-family text in the shipped payload. strings(1)-style printable runs (>= 6
    # bytes) so that machine-code bytes that happen to spell "GPL" are not counted; every remaining hit is listed.
    # Required: no hit in any non-notice file (tools, libraries, headers, first-party parts); notice-file hits are
    # printed with context for explanation in AUDIT.md.
    GPLPAT = re.compile(rb'GNU General Public|GNU Lesser|GNU Library General|GNU Aff' rb'ero|General Public License|[LA]?GPL', re.I)
    GPLSTRICT = re.compile(rb'GNU (?:General|Lesser|Library General|Affero)|General Public License|(?<![A-Za-z])[LA]?GPL(?:v?[0-9]|(?![A-Za-z]))')
    nonnotice_hits = {}
    for p, d in sorted(payload.items()):
        runs = [m.group(0) for m in re.finditer(rb'[\x20-\x7e\t]{6,}', d) if GPLPAT.search(m.group(0))]
        if not runs:
            continue
        is_notice = p.startswith('/share/absd-clang/notices/') or p == '/share/absd-clang/NOTICE'
        print(f"INFO GPL-scan {'notice' if is_notice else 'PAYLOAD'} {p} runs={len(runs)}")
        for r in runs:
            m = GPLPAT.search(r)
            print('INFO GPL-scan   ' + r[max(0, m.start() - 70):m.end() + 70].decode('ascii', 'replace').replace('\t', ' '))
        strict = [r for r in runs if GPLSTRICT.search(r)]
        if not is_notice:
            print(f'INFO GPL-scan   {p}: {len(runs)} coarse case-insensitive run(s), {len(strict)} as a licence word')
            if strict:
                nonnotice_hits[p] = [r.decode('ascii', 'replace') for r in strict]
    # A licence reference is the phrase, or the token GPL, alone or after L or A (case-sensitive, optionally with a version such as
    # GPLv2) not inside a longer word. The coarse pattern above also matches words like PLUGPLAY or RegPlusOffset;
    # those are listed and explained, not counted.
    check('N6 no GPL-family licence text in any non-notice payload file', not nonnotice_hits, json.dumps(nonnotice_hits))
    # --- P publication eligibility (owner 2026-12-09): run only as a
    # publication audit, with the image and --source-bundle; otherwise the
    # verdict is NOT ELIGIBLE (not run).
    list_digest = None
    if image and chosen is not None and bundle is not None:
        try:
            list_data = ncr.list_bytes(plat)
            list_digest = sha(list_data)
            listed, _, sources, rows = ncr.parse(list_data.decode())
        except (OSError, UnicodeDecodeError, ncr.Refused) as error:
            listed, sources, rows = None, {}, {}
            print(f'INFO eligibility list unusable: {error}')
        check('P1 the eligibility list names the release the image boots', listed == chosen,
              f'list={listed} image={chosen}')
        shipped = {p: h for p, h in norm.items() if p not in (ncr.ELIGIBLE, ncr.PRIVATE)}
        off = sorted(set(shipped) - set(rows)); unshipped = sorted(set(rows) - set(shipped))
        changed = sorted(p for p in set(rows) & set(shipped) if rows[p][0] != shipped[p])
        # Closed, positive form (review r3, steward 2026-12-09): the disk is
        # exactly what the release's install manifest says it is, nothing more,
        # and the manifest's native C subset is exactly the list. Native C
        # outside the canonical paths would have to come from the image
        # composition (operator_image.system_files), which is source review's
        # concern, not a pattern this audit guesses at.
        if install_manifest:
            # Stated so the release records can bind the plan the disk was
            # checked against (steward 2026-12-09: disk == plan == published plan).
            try:
                print(f'INSTALL-MANIFEST {install_manifest.name} sha256 {sha(install_manifest.read_bytes())}')
            except OSError:
                pass
        print(f'TRUST-BOUNDARY {TRUST_BOUNDARY}')
        # Closed and positive (steward rulings 2026-12-09): the plan names
        # exactly the files reviewed source authorizes, with the derived bytes
        # where source defines them; the disk is exactly the plan; the native
        # C files are exactly the list. Nothing is authorized by appearing in
        # the plan.
        problems = []
        try:
            if not install_manifest:
                raise ValueError('no --install-manifest (the kit route\'s STOCK-PLAN.json)')
            plan = stock_plan(install_manifest, chosen)
            allowed = authorized_files(plat, chosen, rows, list_data,
                                       os.environ.get('ABSD_HTTPS_DOCUMENT', '0'), attended=attended)
        except (OSError, ValueError, KeyError, ImportError) as error:
            plan, allowed = None, None
            problems.append(f'unusable: {error}')
        if plan is not None:
            problems += [f'not authorized by source: {p}' for p in sorted(set(plan) - set(allowed))]
            problems += [f'authorized but not planned: {p}' for p in sorted(set(allowed) - set(plan))]
            problems += [f'planned bytes differ from source: {p}' for p in sorted(set(plan) & set(allowed))
                         if allowed[p] is not None and plan[p] != allowed[p]]
            problems += [f'on the disk, not in the plan: {p}' for p in sorted(set(img) - set(plan))]
            problems += [f'in the plan, not on the disk: {p}' for p in sorted(set(plan) - set(img))]
            problems += [f'disk differs from the plan: {p}' for p in sorted(set(img) & set(plan))
                         if sha(img[p]) != plan[p]]
        check('P2 the plan is exactly what reviewed source authorizes, the disk is exactly the plan, '
              'and the native C files are exactly the list, byte for byte',
              bool(rows) and not (off or unshipped or changed or problems),
              f'image={len(shipped)} rows={len(rows)} off-list={off[:5]} unshipped={unshipped[:5]} '
              f'changed={changed[:5]} {problems[:6]}')
        no_notice = sorted({n for _, _, _, ns in rows.values() for n in ns if ncr.SHARE + n not in norm})
        check('P3 every row\'s notices ship in the image', bool(rows) and not no_notice, str(no_notice[:5]))
        want = ncr.marker(list_data, chosen) if list_digest else None
        got = img.get(f'/releases/{chosen}{ncr.ELIGIBLE}')
        private = sorted(p for p in img if p.endswith('/NOT-FOR-PUBLICATION'))
        other_eligible = sorted(p for p in img if p.endswith('/RELEASE-ELIGIBLE') and p != f'/releases/{chosen}{ncr.ELIGIBLE}')
        check('P4 RELEASE-ELIGIBLE binds the list for this release; no NOT-FOR-PUBLICATION anywhere in the image',
              want is not None and got == want and not private and not other_eligible,
              f'eligible={"match" if got == want else ("differs" if got else "absent")} private={private[:5]} '
              f'other-eligible={other_eligible[:5]}')
        try:
            why = ncr.check_bundle(plat, bundle, ncr.release_source_args(release_sources))
        except (OSError, UnicodeDecodeError, ncr.Refused) as error:
            why = [str(error)]
        used = {i for _, _, ids, _ in rows.values() for i in ids} - {ncr.SELF}
        check('P5 every source attachment the rows name is in the source bundle with its sha256',
              bool(used) and not why, f'attachments={len(used)} {why[:5]}')
    print('RESULT', 'FAIL ' + ','.join(FAILS) if FAILS else 'PASS')
    print(clearance(RESULTS, identity))
    print(publication(RESULTS, identity, list_digest))
    return 1 if FAILS else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
