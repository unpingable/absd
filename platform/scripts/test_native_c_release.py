"""Release eligibility of the native C toolchain (scripts/native_c_release.py).

Positive and negative controls (owner 2026-12-09): an image's native C files
are release-eligible only for the release the committed list names and only
when every file is on it byte for byte with its notices shipped; the release
source bundle must hold every named source attachment with its digest. Any
off-list file, changed byte, missing notice, other release or missing or
altered attachment keeps the payload private or the verdict NOT ELIGIBLE.

With ABSD_NATIVE_C_AUDIT_INPUTS (the lane's audit-inputs.txt), also checks
that the committed list is exactly what the generator derives from the pinned
materials and this tree, so the list cannot drift from its rules.
"""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import native_c
import native_c_release as ncr

spec = importlib.util.spec_from_file_location('native_c_image_audit', HERE / 'native-c-image-audit.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

sha = ncr.sha
NOTICE = '/share/absd-clang/NOTICE'


def list_text(release, rows, sources):
    lines = [f'release\t{release}', 'kit-commit\t' + ncr.KIT_COMMIT]
    lines += [f'source\t{i}\t{f}\t{h}\thttps://example.invalid/{f}' for i, (f, h) in sources.items()]
    lines += ['\t'.join((p, h, 'component', ','.join(ids), ','.join(ns))) for p, (h, ids, ns) in rows.items()]
    return '\n'.join(lines) + '\n'


class AttendedSetup(unittest.TestCase):
    def test_authority_is_explicit_and_source_bound(self):
        import native_installer, operator_image
        root = HERE.parent
        release = "example"
        stock = audit.authorized_files(root, release, {}, b"list")
        attended = audit.authorized_files(root, release, {}, b"list", attended=True)
        notice = "/releases/example/share/ports/awk.LICENSE"
        self.assertEqual(stock[notice], sha((root / operator_image.AWK_NOTICE).read_bytes()))
        self.assertEqual(stock["/ssh/authorized_keys"], sha(b""))
        self.assertNotIn("/ssh/local-login", stock)
        expected = dict(stock)
        for path, data in native_installer.SETUP_FILES.items():
            expected[path] = sha(data)
        expected["/etc/net-access.conf"] = sha((root / "docs/PRIVATE-LAN.conf").read_bytes())
        expected["/etc/time.conf"] = sha(b"enabled no\n")
        self.assertEqual(attended, expected)
        for path in ("/ssh/local-login", "/ssh/authorized_keys", "/etc/network.conf",
                     "/etc/hostname", "/etc/net-access.conf", "/etc/time.conf", notice):
            self.assertNotIn(attended[path], (None, sha(b"unexpected")))


class Fixture:
    """A platform root holding a list for PAYLOAD and a bundle holding its sources."""

    def __init__(self, directory, release='absd-preview-4'):
        self.root = Path(directory) / 'platform'
        self.bundle = Path(directory) / 'bundle'
        (self.root / 'provenance').mkdir(parents=True)
        self.bundle.mkdir()
        self.payload = {'/bin/cc': b'driver\n', '/share/absd-clang/bin/llc': b'tool',
                        NOTICE: b'notice text\n'}
        self.attachments = {'upstream': ('upstream-1.0.tar.xz', b'upstream source bytes'),
                            'first': ('first-party-source.tar', b'first-party source bytes')}
        for file, data in self.attachments.values():
            (self.bundle / file).write_bytes(data)
        self.sources = {i: (f, sha(d)) for i, (f, d) in self.attachments.items()}
        self.rows = {'/bin/cc': (sha(b'driver\n'), ['first'], ['NOTICE']),
                     '/share/absd-clang/bin/llc': (sha(b'tool'), ['upstream', 'first'], ['NOTICE']),
                     NOTICE: (sha(b'notice text\n'), ['first'], ['NOTICE'])}
        self.release = release
        self.write()

    def write(self):
        (self.root / ncr.LIST).write_text(list_text(self.release, self.rows, self.sources))


class Parse(unittest.TestCase):
    def test_well_formed_list_parses(self):
        with tempfile.TemporaryDirectory() as d:
            f = Fixture(d)
            release, kit, sources, rows = ncr.parse((f.root / ncr.LIST).read_text())
            self.assertEqual(release, 'absd-preview-4')
            self.assertEqual(kit, ncr.KIT_COMMIT)
            self.assertEqual(set(sources), {'upstream', 'first'})
            self.assertEqual(rows['/share/absd-clang/bin/llc'][2], ['upstream', 'first'])

    def test_malformed_lists_refuse(self):
        good = list_text('r', {'/bin/cc': ('a' * 64, ['s'], ['NOTICE'])}, {'s': ('s.tar', 'b' * 64)})
        for bad in (
            good.replace('release\tr\n', ''),                                   # no release
            good.replace('\ts\tNOTICE', '\tother\tNOTICE'),                     # undeclared source
            good.replace('\ts\tNOTICE', '\t\tNOTICE'),                          # row without a source
            good.replace('\ts\tNOTICE', '\ts\t'),                               # row without a notice
            good + 'release\tagain\n',                                          # repeated release
            good.replace('b' * 64, 'B' * 64),                                   # malformed digest
            good.replace('s.tar', 'dir/s.tar'),                                 # path in a file name
            good + '/bin/cc\t' + 'a' * 64 + '\tc\ts\tNOTICE\n',                 # repeated row
            good + 'stray\n',
            good.replace('b' * 64, 'release'),                                  # release digest, wrong id
            good.replace('\ts\ts.tar\t', '\tself\ts.tar\t').replace('\ts\tNOTICE', '\tself\tNOTICE'),  # self, malformed
        ):
            with self.subTest(bad=bad), self.assertRaises(ncr.Refused):
                ncr.parse(bad)


    def test_self_is_only_for_a_notice_that_is_its_own_notice(self):
        own = '/share/absd-clang/BUILT-FROM'
        base = {'self': ('-', 'self')}
        ok = list_text('r', {own: ('a' * 64, ['self'], ['BUILT-FROM'])}, base)
        ok = ok.replace('\tcomponent\t', '\tnotice/record\t')
        ncr.parse(ok)
        for bad in (ok.replace('\tBUILT-FROM\n', '\tNOTICE\n'),                       # another notice
                    ok.replace('\tnotice/record\t', '\tLLVM\t'),                       # not a notice
                    ok.replace(own, '/share/absd-clang/bin/llc').replace('\tBUILT-FROM\n', '\tbin/llc\n')):
            with self.subTest(bad=bad), self.assertRaises(ncr.Refused):
                ncr.parse(bad)


class Eligibility(unittest.TestCase):
    def test_exact_payload_for_the_listed_release_is_eligible(self):
        with tempfile.TemporaryDirectory() as d:
            f = Fixture(d)
            self.assertEqual(ncr.eligibility(f.root, f.payload, 'absd-preview-4'), [])

    def test_negative_controls_stay_private(self):
        with tempfile.TemporaryDirectory() as d:
            f = Fixture(d)
            cases = {
                'other release': (f.payload, 'dev'),
                'no release': (f.payload, None),
                'off-list file': ({**f.payload, '/share/absd-clang/lib/private.a': b'x'}, 'absd-preview-4'),
                'changed byte': ({**f.payload, '/share/absd-clang/bin/llc': b'tooL'}, 'absd-preview-4'),
                'listed file missing': ({k: v for k, v in f.payload.items() if k != '/bin/cc'}, 'absd-preview-4'),
                'notice not shipped': ({k: v for k, v in f.payload.items() if k != NOTICE}, 'absd-preview-4'),
            }
            for name, (payload, release) in cases.items():
                with self.subTest(name):
                    self.assertTrue(ncr.eligibility(f.root, payload, release))

    def test_missing_or_broken_list_is_private(self):
        with tempfile.TemporaryDirectory() as d:
            f = Fixture(d)
            (f.root / ncr.LIST).write_text('release\tabsd-preview-4\n')
            self.assertTrue(ncr.eligibility(f.root, f.payload, 'absd-preview-4'))
            (f.root / ncr.LIST).unlink()
            self.assertTrue(ncr.eligibility(f.root, f.payload, 'absd-preview-4'))

    def test_marker_binds_the_list_bytes_and_the_release(self):
        a = ncr.marker(b'list one', 'absd-preview-4')
        self.assertNotEqual(a, ncr.marker(b'list two', 'absd-preview-4'))
        self.assertNotEqual(a, ncr.marker(b'list one', 'dev'))
        self.assertIn(sha(b'list one').encode(), a)


class Bundle(unittest.TestCase):
    def test_complete_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            f = Fixture(d)
            self.assertEqual(ncr.check_bundle(f.root, f.bundle), [])

    def test_entry_whose_attachment_is_missing_is_not_met(self):
        # Steward condition 2026-12-09: the negative control.
        with tempfile.TemporaryDirectory() as d:
            f = Fixture(d)
            (f.bundle / 'upstream-1.0.tar.xz').unlink()
            why = ncr.check_bundle(f.root, f.bundle)
            self.assertEqual(len(why), 1)
            self.assertIn('upstream-1.0.tar.xz missing', why[0])

    def test_altered_attachment_is_not_met(self):
        with tempfile.TemporaryDirectory() as d:
            f = Fixture(d)
            (f.bundle / 'first-party-source.tar').write_bytes(b'other bytes')
            self.assertIn('is not', ncr.check_bundle(f.root, f.bundle)[0])

    def test_symlinked_attachment_is_not_met(self):
        # Review 2026-12-09: a link to the same bytes outside the bundle is not a source attachment.
        with tempfile.TemporaryDirectory() as d:
            f = Fixture(d)
            outside = Path(d) / 'outside.tar.xz'
            (f.bundle / 'upstream-1.0.tar.xz').rename(outside)
            (f.bundle / 'upstream-1.0.tar.xz').symlink_to(outside)
            why = ncr.check_bundle(f.root, f.bundle)
            self.assertEqual(len(why), 1)
            self.assertIn('not a regular file', why[0])

    def test_only_attachments_rows_use_are_required(self):
        with tempfile.TemporaryDirectory() as d:
            f = Fixture(d)
            f.sources['unused'] = ('unused.tar', 'c' * 64)
            f.write()
            self.assertEqual(ncr.check_bundle(f.root, f.bundle), [])


class ReleaseSource(unittest.TestCase):
    """The release's assembled source archive. Its file digest comes from the
    release set and only names the archive. It must carry the platform at both
    commits exactly as tree_listing derives them from Git, with the list's tree
    pins describing those commits (steward 2026-12-09, review r3)."""

    def git(self, *args):
        import subprocess
        return subprocess.run(['git', '-C', str(self.f.root), '-c', 'user.name=t', '-c', 'user.email=t@t', *args],
                              capture_output=True, text=True, check=True).stdout.strip()

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        d = self.directory.name
        self.f = f = Fixture(d)
        (f.root / ncr.LIST).unlink()
        self.git('init', '-q')
        for path, data in {'c/absd-c/src/lib.rs': 'kit\n', 'scripts/build-c-kit.sh': 'echo kit\n',
                           'docs/RECORD.md': 'record\n', 'tools/private.txt': 'excluded\n'}.items():
            (f.root / path).parent.mkdir(parents=True, exist_ok=True)
            (f.root / path).write_text(data)
        os.chmod(f.root / 'scripts/build-c-kit.sh', 0o755)
        os.symlink('c/absd-c', f.root / 'kitlink')
        self.git('add', '-A'); self.git('commit', '-qm', 'kit')
        self.kit = self.git('rev-parse', 'HEAD')
        (f.root / 'operator').mkdir()
        (f.root / 'operator/cc').write_text('driver\n')
        (f.root / 'docs/RECORD.md').write_text('record, later\n')
        self.git('add', '-A'); self.git('commit', '-qm', 'release')
        self.patches = [mock.patch.object(ncr, 'KIT_COMMIT', self.kit),
                        mock.patch.object(ncr, 'ROLES', (('kit', self.kit), ('release', 'HEAD'))),
                        mock.patch.object(ncr, 'TREE_EXCLUDE', ('tools/*',))]
        for patch in self.patches:
            patch.start()
        f.sources[ncr.RELEASE_SOURCE] = ('absd-preview-4-source.tar.gz', 'release')
        f.rows['/bin/cc'] = (f.rows['/bin/cc'][0], [ncr.RELEASE_SOURCE], ['NOTICE'])
        f.write()
        pins = [f'tree\t{role}\t%d\t%s' % ncr.listing_digest(ncr.tree_listing(f.root, rev)) for role, rev in ncr.ROLES]
        (f.root / ncr.LIST).write_text((f.root / ncr.LIST).read_text() + '\n'.join(pins) + '\n')
        self.git('add', '-A'); self.git('commit', '-qm', 'list')

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        self.directory.cleanup()

    def archive(self, change=None, drop=None, extra=None, mode=None, duplicate=None, components=None, edits=None):
        """The archive for the fixture's two commits, with one fault injected."""
        head = self.git('rev-parse', 'HEAD')
        trees = {'platform': (head, 'HEAD'), 'platform-kit': (self.kit, self.kit)}
        components = components or [('platform', head, 'platform'), ('platform-kit', self.kit, 'platform-kit')]
        manifest = ''
        for name, commit, dest in components:
            manifest += f'[[component]]\nname = "{name}"\ncommit = "{commit}"\npath = "{dest}"\ndest = "{dest}"\n'
            for path, (i, o) in (edits or {}).get(dest, {}).items():
                manifest += (f'[[component.source_edit]]\npath = "{path}"\ninput_sha256 = "{i}"\n'
                             f'output_sha256 = "{o}"\nreason = "r"\n')
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w:gz') as archive:
            def add(name, data=b'', exe=False, link=None):
                entry = tarfile.TarInfo('absd-preview-4-source/' + name)
                if link is not None:
                    entry.type, entry.linkname = tarfile.SYMTYPE, link
                    archive.addfile(entry)
                    return
                entry.size, entry.mode = len(data), 0o755 if exe else 0o644
                archive.addfile(entry, io.BytesIO(data))
            add('SOURCE-MANIFEST.toml', manifest.encode())
            for name, commit, dest in components:
                rev = trees[name][1] if name in trees else commit
                for path, (m, _) in sorted(ncr.tree_listing(self.f.root, rev).items()):
                    member = f'{dest}/{path}'
                    if member == drop:
                        continue
                    if m == '120000':
                        add(member, link=self.git('cat-file', 'blob', f'{rev}:{path}'))
                        continue
                    data = (self.git('show', f'{rev}:{path}') + '\n').encode()
                    if member == change:
                        data = b'changed\n'
                    add(member, data, exe=(m == '100755') if member != mode else False)
                    if member == duplicate:
                        add(member, b'second copy\n')
            for member, data in (extra or {}).items():
                add(member, data)
        data = stream.getvalue()
        (self.f.bundle / 'absd-preview-4-source.tar.gz').write_bytes(data)
        return {'absd-preview-4-source.tar.gz': sha(data)}

    def check(self, **fault):
        return ncr.check_bundle(self.f.root, self.f.bundle, self.archive(**fault))

    def test_exact_archive_is_complete(self):
        self.assertEqual(self.check(), [])

    def test_changed_file_with_the_right_archive_digest_is_not_met(self):
        # Steward condition (b) 2026-12-09.
        for member in ('platform/operator/cc', 'platform-kit/c/absd-c/src/lib.rs', 'platform/docs/RECORD.md'):
            with self.subTest(member):
                why = self.check(change=member)
                self.assertEqual(len(why), 1, why)
                self.assertIn('differs from the commit', why[0])

    def test_missing_extra_or_mode_changed_file_is_not_met(self):
        # Review r3: closure is the whole curated tree; modes count.
        self.assertIn('lacks kit file scripts/build-c-kit.sh', self.check(drop='platform-kit/scripts/build-c-kit.sh')[0])
        self.assertIn('does not track', self.check(extra={'platform/c/vectors/x.h': b'x'})[0])
        # A tracked file the curation excludes may be carried (the assembler keeps check inputs), verbatim only.
        self.assertEqual(self.check(extra={'platform-kit/tools/private.txt': b'excluded\n'}), [])
        self.assertIn('differs', self.check(extra={'platform-kit/tools/private.txt': b'other\n'})[0])
        self.assertIn('differs', self.check(mode='platform-kit/scripts/build-c-kit.sh')[0])

    def test_ambiguous_archives_are_not_met(self):
        # Review r3: duplicates, a commit in two places, overlapping paths.
        head = self.git('rev-parse', 'HEAD')
        cases = {
            'duplicate member': dict(duplicate='platform/operator/cc'),
            'commit carried twice': dict(components=[('platform', head, 'platform'), ('platform-kit', self.kit, 'platform-kit'),
                                                     ('platform', head, 'platform-again')]),
            'overlapping paths': dict(components=[('platform', head, 'platform'), ('platform-kit', self.kit, 'platform/kit')]),
            'one path for both': dict(components=[('platform', head, 'p'), ('platform-kit', self.kit, 'p')]),
        }
        for name, fault in cases.items():
            with self.subTest(name):
                why = self.check(**fault)
                self.assertTrue(why and 'unusable' in why[0], why)

    def test_disclosed_edits_only_off_verbatim_paths_with_the_commit_input(self):
        record = ncr.tree_listing(self.f.root, 'HEAD')['docs/RECORD.md'][1]
        out = sha(b'changed\n')
        self.assertEqual(self.check(change='platform/docs/RECORD.md',
                                    edits={'platform': {'docs/RECORD.md': (record, out)}}), [])
        self.assertTrue(self.check(change='platform/docs/RECORD.md',
                                   edits={'platform': {'docs/RECORD.md': ('a' * 64, out)}}))
        driver = ncr.tree_listing(self.f.root, 'HEAD')['operator/cc'][1]
        why = self.check(change='platform/operator/cc', edits={'platform': {'operator/cc': (driver, out)}})
        self.assertIn('a verbatim path', why[0])
        self.assertIn('did not make', self.check(edits={'platform': {'docs/RECORD.md': (record, record)}})[0])

    def test_pins_must_describe_the_checked_commits(self):
        # Review r3: a manifest naming the new HEAD with old bytes passed.
        (self.f.root / 'operator/cc').write_text('driver, changed\n')
        self.git('commit', '-qam', 'changed driver')
        why = self.check()
        self.assertTrue(any('does not describe HEAD' in w for w in why), why)

    def test_no_release_digest_wrong_digest_or_missing_commit_is_not_met(self):
        self.archive()
        self.assertIn('no digest', ncr.check_bundle(self.f.root, self.f.bundle)[0])
        self.assertIn('is not', ncr.check_bundle(self.f.root, self.f.bundle,
                                                 {'absd-preview-4-source.tar.gz': 'a' * 64})[0])
        head = self.git('rev-parse', 'HEAD')
        why = self.check(components=[('platform', head, 'platform')])
        self.assertEqual(len(why), 1, why)
        self.assertIn('kit platform commit', why[0])

    def test_release_source_without_tree_pins_refuses(self):
        good = list_text('r', {'/bin/cc': ('a' * 64, [ncr.RELEASE_SOURCE], ['NOTICE'])},
                         {ncr.RELEASE_SOURCE: ('r-source.tar.gz', 'release')})
        with self.assertRaises(ncr.Refused):
            ncr.parse(good)
        ncr.parse(good + f'tree\tkit\t3\t{"a" * 64}\ntree\trelease\t4\t{"b" * 64}\n')
        for bad in (f'tree\tother\t3\t{"a" * 64}\n', f'tree\tkit\tx\t{"a" * 64}\n', 'tree\tkit\t3\tshort\n'):
            with self.subTest(bad=bad), self.assertRaises(ncr.Refused):
                ncr.parse(good + f'tree\trelease\t4\t{"b" * 64}\n' + bad)


class PublicReceipt(unittest.TestCase):
    """The installed BUILT-FROM is made mechanically from the pinned one (steward 2026-12-09)."""

    def test_only_the_local_path_line_changes(self):
        private = b'platform-commit ' + ncr.KIT_COMMIT.encode() + b'\nretained-llvm-kit /data/git/x/.lanes/k\nimage llc ab\n'
        public = native_c.public_receipt(private)
        a, b = private.split(b'\n'), public.split(b'\n')
        self.assertEqual(len(a), len(b))
        self.assertEqual([i for i, (x, y) in enumerate(zip(a, b)) if x != y], [1])
        self.assertNotIn(b'/data', public)

    def test_any_other_local_path_refuses(self):
        for extra in (b'note /data/git/a\n', b'note x/.lanes/a\n', b'note /home/u\n', b'note .campaign-local/x\n',
                      b'note /gojira/x\n'):
            with self.subTest(extra=extra), self.assertRaises(native_c.Refused):
                native_c.public_receipt(b'retained-llvm-kit /data/k\n' + extra)

    @unittest.skipUnless(os.environ.get('ABSD_NATIVE_C_AUDIT_INPUTS'), 'needs the pinned materials')
    def test_pinned_receipt_differs_in_one_line_only(self):
        values = dict(l.split('=', 1) for l in Path(os.environ['ABSD_NATIVE_C_AUDIT_INPUTS']).read_text().splitlines() if '=' in l)
        private = (Path(values['materials']) / 'relink/BUILT-FROM').read_bytes()
        public = native_c.public_receipt(private)
        diff = [(x, y) for x, y in zip(private.split(b'\n'), public.split(b'\n')) if x != y]
        self.assertEqual(len(private.split(b'\n')), len(public.split(b'\n')))
        self.assertEqual(len(diff), 1)
        self.assertTrue(diff[0][0].startswith(b'retained-llvm-kit '))


class Files(unittest.TestCase):
    """native_c.files chooses the marker from the list."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        root = self.root = Path(self.directory.name)
        (root / 'relink/bin').mkdir(parents=True)
        (root / 'guest').mkdir()
        (root / 'operator').mkdir()
        (root / 'operator/cc').write_bytes(b'#!/bin/sh\necho cc\n')
        (root / 'operator/cc1.rsp').write_bytes(b'-O0\n')
        materials = {'relink/BUILT-FROM': b'retained-llvm-kit /data/kit\nreceipt\n'}
        for name in ('cc1-fe-o0', 'llc', 'lld'):
            materials['relink/bin/' + name + '.stripped'] = ('tool-' + name).encode()
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            entry = tarfile.TarInfo('share/absd-clang/include/stdio.h')
            entry.size = 13
            archive.addfile(entry, io.BytesIO(b'header bytes\n'))
        materials['guest/share.tar'] = stream.getvalue()
        self.pins = {name: sha(data) for name, data in materials.items()}
        for name, data in materials.items():
            (root / name).write_bytes(data)
        for source in native_c.NOTICE_FILES.values():
            path = root / source
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'fixture attribution text\n')
        (root / 'provenance/config.toml').write_text(
            '[[artifact]]\nname = "operator-image"\n[[artifact.component]]\n'
            'name = "picolibc"\nversion = "1.8.12"\nnotice_files = ["operator/COPYING.picolibc"]\n')
        (root / 'operator/COPYING.picolibc').write_bytes(b'fixture Picolibc notice\n')
        members = mock.Mock(check=lambda root, archives: 0, Mismatch=ValueError,
                            PREFIX='/share/absd-clang/lib/', ARCHIVES=('libc.a', 'libm.a'), TABLE='table')
        self.patches = [mock.patch.object(native_c, 'PINS', self.pins),
                        mock.patch.object(native_c, '_members_module', lambda: members),
                        mock.patch.object(native_c, 'current_kit_receipt', return_value=b'validated receipt\n')]
        for p in self.patches:
            p.start()
        self.notice = '/share/absd-clang/notices/picolibc/SOURCE-NOTICES.txt'
        source = native_c.NOTICE_FILES[self.notice.removeprefix(ncr.SHARE)]
        self.notice_source = root / source
        self.notice_source.write_bytes((HERE.parent / source).read_bytes())
        private = dict(native_c.files(root, root))
        self.assertEqual(private[ncr.PRIVATE], ncr.PRIVATE_TEXT)
        self.base = {p: d for p, d in private.items() if p != ncr.PRIVATE}
        rows = {p: (sha(d), ['src'], ['NOTICE']) for p, d in self.base.items()}
        (root / ncr.LIST).write_text(list_text('absd-preview-4', rows, {'src': ('src.tar', 'd' * 64)}))

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.directory.cleanup()

    def test_release_eligible_selection_requires_the_current_receipt(self):
        release = 'absd-preview-4'
        payload = {path: data for path, data in self.base.items() if path != native_c.CURRENT_KIT_RECEIPT}
        rows = {path: (sha(data), ['src'], ['NOTICE']) for path, data in payload.items()}
        record = list_text(release, rows, {'src': ('src.tar', 'd' * 64)})
        (self.root / ncr.LIST).write_text(record)
        payload[ncr.ELIGIBLE] = ncr.marker(record.encode(), release)
        self.assertFalse(ncr.selected_digests(self.root, list(payload.items()), release))

    def test_listed_release_gets_the_eligible_marker_and_no_private_marker(self):
        files = dict(native_c.files(self.root, self.root, release='absd-preview-4'))
        self.assertNotIn(ncr.PRIVATE, files)
        self.assertEqual(files[ncr.ELIGIBLE], ncr.marker((self.root / ncr.LIST).read_bytes(), 'absd-preview-4'))
        self.assertEqual({p: d for p, d in files.items() if p != ncr.ELIGIBLE}, self.base)

    def test_every_other_case_is_private(self):
        self.assertIn(ncr.PRIVATE, dict(native_c.files(self.root, self.root, release='dev')))
        self.assertIn(ncr.PRIVATE, dict(native_c.files(self.root, self.root)))
        (self.root / 'operator/cc').write_bytes(b'#!/bin/sh\necho changed\n')
        files = dict(native_c.files(self.root, self.root, release='absd-preview-4'))
        self.assertIn(ncr.PRIVATE, files)
        self.assertNotIn(ncr.ELIGIBLE, files)

    def image(self, release='absd-preview-4', extra=(), enabled=True, **kwargs):
        import operator_image as oi
        policy = oi.optional_packages.base_policy(HERE.parent)
        with mock.patch.object(oi, 'ROOT', self.root), \
                mock.patch.object(oi.optional_packages, 'base_policy', return_value=policy), \
                mock.patch.object(oi.optional_packages, 'declarations', return_value=[]), \
                mock.patch.object(oi, 'command_names', return_value=[]), mock.patch.object(oi, 'PORTS', []), \
                mock.patch.object(oi, 'RUST_PORTS', []), mock.patch.object(oi, 'c_ports_installed', return_value={}), \
                mock.patch.object(oi.ssh_absd, 'manual', return_value=list(extra)), \
                mock.patch.object(oi.manual_coverage, 'check'), \
                mock.patch.object(oi, 'private_kit_digests', return_value={}), \
                mock.patch.object(native_c, 'current_kit_receipt', return_value=b'validated receipt\n'), \
                mock.patch.dict(os.environ, {'ABSD_NATIVE_C_TOOLCHAIN': str(self.root) if enabled else '',
                                             'ABSD_CKIT_BUILD': str(self.root), 'ABSD_HTTPS_DOCUMENT': '0'}):
            return dict(oi.system_files(self.root, release_id=release, **kwargs))

    def test_eligible_picolibc_notice(self):
        files = self.image()
        self.assertEqual(files[self.notice], self.base[self.notice])
        self.assertIn(ncr.ELIGIBLE, files)

    def test_notice_needs_active_release(self):
        import operator_image as oi
        eligible = self.image()
        self.assertIn(ncr.ELIGIBLE, eligible)
        # Copying even the complete payload and marker outside the loader grants nothing.
        with self.assertRaisesRegex(oi.Failed, 'SOURCE-NOTICES.txt: .*BSD-2-Clause-Views'):
            self.image(enabled=False, extra=eligible.items())
        for release in (None, 'dev'):
            with self.subTest(release=release), self.assertRaisesRegex(oi.Failed, 'SOURCE-NOTICES.txt: .*BSD-2-Clause-Views'):
                self.image(release)

    def test_unlisted_native_sibling(self):
        import operator_image as oi
        with self.assertRaisesRegex(oi.Failed, '/share/absd-clang/extra: .*BSD-2-Clause-Views'):
            self.image(extra=[('/share/absd-clang/extra', self.base[self.notice])])

    def test_ordinary_file_still_checked(self):
        import operator_image as oi
        with self.assertRaisesRegex(oi.Failed, '/share/ordinary: .*BSD-2-Clause-Views'):
            self.image(extra=[('/share/ordinary', self.base[self.notice])])

    def test_changed_notice_loses_eligibility(self):
        import operator_image as oi
        self.assertIn(ncr.ELIGIBLE, self.image())
        self.notice_source.write_bytes(self.base[self.notice] + b'changed\n')
        with self.assertRaisesRegex(oi.Failed, 'SOURCE-NOTICES.txt: .*BSD-2-Clause-Views'):
            self.image()

    def test_readback_checks_digest_and_release_path(self):
        import operator_image as oi
        release = 'absd-preview-4'
        readback = {'/previous': 'stale'}
        logical = self.image(release, native_readback=readback)
        self.assertEqual(readback, {oi.release_record.physical(p, release): sha(d) for p, d in self.base.items()})
        expected = oi.release_record.release_layout(logical.items(), release)
        disk = dict(expected)
        path = oi.release_record.physical(self.notice, release)
        with mock.patch.object(oi, 'tree', return_value=disk), mock.patch.object(oi, 'verify_import_paths'):
            def verify():
                return oi.verify(None, expected, base=True, native_digests=readback)
            self.assertEqual(verify(), disk)
            other = oi.release_record.physical(self.notice, 'other')
            disk[other] = disk[path]
            with self.assertRaisesRegex(oi.Failed, other + ': .*BSD-2-Clause-Views'):
                verify()
            del disk[other]
            disk[path] += b'changed\n'
            with self.assertRaisesRegex(oi.Failed, path + ': .*BSD-2-Clause-Views'):
                verify()

    def test_operator_image_uses_the_layout_release_id_not_the_environment(self):
        import operator_image as oi
        seen = []
        def files(root, kit, release=None):
            seen.append(release)
            return []
        with mock.patch.object(oi.native_c, 'files', files), \
                mock.patch.object(oi, 'command_names', return_value=[]), mock.patch.object(oi, 'PORTS', []), \
                mock.patch.object(oi, 'RUST_PORTS', []), mock.patch.object(oi, 'c_ports_installed', return_value={}), \
                mock.patch.object(oi.ssh_absd, 'manual', return_value=[]), \
                mock.patch.object(oi.manual_coverage, 'check', return_value=None), \
                mock.patch.dict('os.environ', {'ABSD_RELEASE_ID': 'absd-preview-4', 'ABSD_HTTPS_DOCUMENT': '0'}):
            try:
                oi.system_files(self.root, release_id='dev')
                oi.system_files(self.root)
            except Exception:
                pass
        self.assertEqual(seen[:2], ['dev', None])


class Rules(unittest.TestCase):
    def test_unknown_files_have_no_rule(self):
        for path in ('/share/absd-clang/lib/libprivate.a', '/share/absd-clang/bin/clang', '/bin/other',
                     '/share/absd-clang/NOT-FOR-PUBLICATION', '/share/absd-clang/RELEASE-ELIGIBLE'):
            with self.subTest(path):
                self.assertIsNone(ncr.rules(path, set()))

    def test_tools_name_every_linked_input(self):
        component, sources, notices = ncr.rules('/share/absd-clang/bin/llc', set())
        for needed in ('llvm-project', ncr.RELEASE_SOURCE, 'picolibc', 'rust-src', '@crates') + ncr.COMPILER_RT:
            self.assertIn(needed, sources)
        self.assertIn('notices/compiler-rt/COPYING.compiler-rt', notices)
        # Review r2: the vendored getrandom RDRAND backend is in libabs.a, linked into the tools.
        for path in ('/share/absd-clang/bin/llc', '/share/absd-clang/lib/libabs.a'):
            for n in ncr.GETRANDOM_NOTICES:
                self.assertIn(n, ncr.rules(path, set())[2])
            self.assertIn('crate:getrandom-0.4.3', ncr.rules(path, set())[1])

    def test_build_route_sources_are_verbatim(self):
        # Review r4: the Rust patch defines source linked into libabs.a.
        for path in ('patches/rust-1.95.0-absd-std.patch', 'pins/library.Cargo.lock', 'scripts/stage-library.sh',
                     'cxx/glue.c', 'operator/cc', 'vendor/getrandom-rdrand/backends/rdrand.rs'):
            with self.subTest(path):
                self.assertFalse(ncr.editable(path))
        for path in ('docs/RECORD.md', 'scripts/run-c-kit.sh', 'scripts/inputs.sh', 'provenance.toml'):
            with self.subTest(path):
                self.assertTrue(ncr.editable(path))

    def test_untracked_notice_has_no_rule(self):
        # Review r2: an untracked file under the notice tree became an eligible row.
        self.assertIsNone(ncr.rules('/share/absd-clang/notices/stray.txt', set()))
        self.assertIsNotNone(ncr.rules('/share/absd-clang/notices/stray.txt', {'stray.txt'}))

    def test_generate_refuses_untracked_or_modified_inputs(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            root, mats = Path(d) / 'p', Path(d) / 'm'
            notes = root / 'provenance/linked-notices/native-c-197'
            notes.mkdir(parents=True)
            (notes / 'a.txt').write_text('a\n')
            subprocess.run(['git', '-C', str(root), 'init', '-q'], check=True)
            subprocess.run(['git', '-C', str(root), 'add', '-A'], check=True)
            subprocess.run(['git', '-C', str(root), '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 't'],
                           check=True)
            (mats / 'relink').mkdir(parents=True)
            (mats / 'relink/BUILT-FROM').write_text(f'platform-commit {ncr.KIT_COMMIT}\n')
            (notes / 'stray.txt').write_text('s\n')
            with self.assertRaisesRegex(ncr.Refused, 'untracked or modified'):
                ncr.generate(root, mats, 'absd-preview-4')
            (notes / 'stray.txt').unlink()
            (notes / 'a.txt').write_text('changed\n')
            with self.assertRaisesRegex(ncr.Refused, 'untracked or modified'):
                ncr.generate(root, mats, 'absd-preview-4')

    def test_every_rule_names_a_source_and_a_notice(self):
        for path in ('/bin/cc', '/share/absd-clang/bin/lld', '/share/absd-clang/lib/libc.a',
                     '/share/absd-clang/lib/clang/18/include/stddef.h', '/share/absd-clang/lib/libabs.a',
                     '/share/absd-clang/lib/libclang_rt.builtins-x86_64.a', '/share/absd-clang/include/stdio.h',
                     '/share/absd-clang/notices/rust/sha2-0.10.9/LICENSE-MIT'):
            with self.subTest(path):
                component, sources, notices = ncr.rules(path, {'rust/sha2-0.10.9/LICENSE-MIT'})
                self.assertTrue(component and sources and notices)


class Verdict(unittest.TestCase):
    identity = ('e' * 64, 'absd-preview-4')

    def results(self, **override):
        results = {c: True for c in audit.CLEARANCE_CHECKS + audit.PUBLICATION_CHECKS}
        results.update(override)
        return results

    def test_eligible_only_when_everything_passes(self):
        line = audit.publication(self.results(), self.identity, 'f' * 64)
        self.assertTrue(line.startswith('#121 PUBLICATION: ELIGIBLE (release absd-preview-4'))

    def test_any_gap_is_not_eligible(self):
        cases = {
            'P5 failed': (self.results(P5=False), self.identity),
            'P2 failed': (self.results(P2=False), self.identity),
            'P not run': ({c: True for c in audit.CLEARANCE_CHECKS}, self.identity),
            'clearance failed': (self.results(N3a=False), self.identity),
            'no image': (self.results(), None),
        }
        for name, (results, identity) in cases.items():
            with self.subTest(name):
                self.assertTrue(audit.publication(results, identity, 'f' * 64)
                                .startswith('#121 PUBLICATION: NOT ELIGIBLE'))


INPUTS = os.environ.get('ABSD_NATIVE_C_AUDIT_INPUTS')


@unittest.skipUnless(INPUTS, 'set ABSD_NATIVE_C_AUDIT_INPUTS to check the committed list against the generator')
class CommittedList(unittest.TestCase):
    def test_changed_inputs_produce_a_new_review_candidate(self):
        values = dict(line.split('=', 1) for line in Path(INPUTS).read_text().splitlines() if '=' in line)
        root = HERE.parent
        committed = (root / ncr.LIST).read_text()
        release = ncr.parse(committed)[0]
        candidate = ncr.generate(root, values['materials'], release)
        self.assertEqual(candidate, committed)
        payload = dict(native_c.files(root, values['materials']))
        del payload[ncr.PRIVATE]
        self.assertEqual(ncr.eligibility(root, payload, release), [])
        payload['/bin/cc'] += b'changed'
        self.assertTrue(ncr.eligibility(root, payload, release))

    def test_release_needs_its_own_record(self):
        root = HERE.parent
        materials = dict(line.split('=', 1) for line in Path(INPUTS).read_text().splitlines()
                         if '=' in line)['materials']
        release = ncr.parse((root / ncr.LIST).read_text())[0]
        p4 = ncr.git(root, 'show', 'c8df1ee5cb27ada86cf8aab36eeeef3a80d4ea94:' + ncr.LIST)
        self.assertEqual(ncr.parse(p4.decode())[0], 'absd-preview-4')
        # Only substitute the record. Exercise the production loader, materials
        # and marker selection in all three cases without rewriting the checkout.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(native_c, '_release_module', return_value=ncr):
            record = Path(tmp) / 'record.tsv'
            with mock.patch.object(ncr, 'LIST', str(record)):
                for case in ('absent', 'preview-4'):
                    with self.subTest(case):
                        if case == 'preview-4':
                            record.write_bytes(p4)
                        files = dict(native_c.files(root, materials, release=release))
                        self.assertNotIn(ncr.ELIGIBLE, files.keys())
                        self.assertEqual(files[ncr.PRIVATE], ncr.PRIVATE_TEXT)
        files = dict(native_c.files(root, materials, release=release))
        self.assertEqual(files[ncr.ELIGIBLE], ncr.marker(ncr.list_bytes(root), release))
        self.assertNotIn(ncr.PRIVATE, files.keys())

    def test_private_development_is_content_bound(self):
        import operator_image as oi
        values = dict(line.split('=', 1) for line in Path(INPUTS).read_text().splitlines() if '=' in line)
        root = HERE.parent
        for release in ('dev', 'c10-c1', 'future-local'):
            files = native_c.files(root, values['materials'], release=release)
            self.assertEqual(ncr.selected_digests(root, files, release), {})
            expected = {path: sha(data) for path, data in files if path != ncr.PRIVATE}
            self.assertEqual(len(expected), 210)
            self.assertEqual(oi.private_kit_digests(files[::-1]), expected)
        payload = dict(files)
        for key, data in [(ncr.PRIVATE, b'other'), (ncr.ELIGIBLE, b''),
                          ('/bin/cc', b'changed'), ('/bin/extra', b'')]:
            self.assertFalse(oi.private_kit_digests(list((payload | {key: data}).items())))
        for key in (ncr.PRIVATE, '/bin/cc', native_c.CURRENT_KIT_RECEIPT):
            self.assertFalse(oi.private_kit_digests([(p, b) for p, b in files if p != key]))
        self.assertFalse(oi.private_kit_digests(files + [files[0]]))

    def test_changed_payload_is_private_for_every_release(self):
        values = dict(line.split('=', 1) for line in Path(INPUTS).read_text().splitlines() if '=' in line)
        root = HERE.parent
        for release in (ncr.parse((root / ncr.LIST).read_text())[0], 'dev'):
            # Omission of the current receipt creates a genuinely changed payload.
            with mock.patch.dict(os.environ, ABSD_CKIT_BUILD=''):
                files = dict(native_c.files(root, values['materials'], release=release))
            self.assertEqual(files[ncr.PRIVATE], ncr.PRIVATE_TEXT)
            self.assertNotIn(ncr.ELIGIBLE, files)


@unittest.skipUnless(INPUTS, 'set ABSD_NATIVE_C_AUDIT_INPUTS to drive the audit on a synthetic image tree')
class PublicationAudit(unittest.TestCase):
    """native-c-image-audit.py main on a blank-disk tree built the way the kit
    route builds it: the files reviewed source authorizes, with the real native
    C payload and filler bytes where the gated build supplies them, and a
    STOCK-PLAN.json of that disk. ELIGIBLE for the listed release with its
    bundle; NOT ELIGIBLE for every gap (steward rulings 2026-12-09)."""

    def disk(self, release):
        """{path: bytes} of an authorized blank disk for RELEASE."""
        import operator_image as oi, release_record, ssh_absd, storage_fence_state
        values = dict(line.split('=', 1) for line in Path(INPUTS).read_text().splitlines() if '=' in line)
        root = HERE.parent
        prefix = f'/releases/{release}'
        out = {prefix + p: d for p, d in native_c.files(root, values['materials'], release=release)}
        rows = ncr.parse(ncr.list_bytes(root).decode())[3]
        for path, digest in audit.authorized_files(root, release, rows, ncr.list_bytes(root)).items():
            if path in out:
                continue
            if digest is None:
                out[path] = f'build output {path}\n'.encode()
        out[f'{prefix}/release'] = release_record.record_text(release).encode()
        out['/absd/selected'] = release_record.selected_bytes(release)
        out[prefix + '/share/ports/awk.LICENSE'] = (root / oi.AWK_NOTICE).read_bytes()
        out.update(oi.etc_files(root=root))
        out['/ssh/authorized_keys'] = b''
        out.update(storage_fence_state.fresh_files())
        return out

    def run_audit(self, release, plan_and_disk=None, disk_only=None, plan_only=None, drop=None, bundle_why=None,
                  bundle=None, manifest=True, plan_release=None):
        import contextlib
        values = dict(line.split('=', 1) for line in Path(INPUTS).read_text().splitlines() if '=' in line)
        root = HERE.parent
        tree = self.disk(release)
        tree.update(plan_and_disk or {})
        for path in drop or ():
            tree.pop(path)
        plan = {p: sha(d) for p, d in tree.items()}
        plan.update({p: sha(d) for p, d in (plan_only or {}).items()})
        tree.update(disk_only or {})
        text = json.dumps({'schema': 'absd-public-blank-plan/1', 'release': plan_release or release, 'files': plan})
        audit.RESULTS.clear()
        audit.FAILS.clear()
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(out), \
                mock.patch.object(audit, 'read_image', return_value=('a' * 64, tree)), \
                mock.patch.object(ncr, 'check_bundle', side_effect=(lambda *a: bundle_why)
                                  if bundle_why is not None else ncr.check_bundle):
            (Path(d) / 'STOCK-PLAN.json').write_text(text)
            audit.main(['audit', str(root), values['materials'], values['picolibc'], values['llvm'],
                        str(Path(d) / 'image.img'), '--source-bundle', bundle or d]
                       + (['--install-manifest', str(Path(d) / 'STOCK-PLAN.json')] if manifest else []))
        return out.getvalue().splitlines()

    def verdict(self, lines):
        return [l for l in lines if l.startswith('#121 PUBLICATION')][0]

    def p2(self, lines):
        return '\n'.join(l for l in lines if l.startswith('CHECK FAIL P2'))

    def setUp(self):
        self.release = ncr.parse(ncr.list_bytes(HERE.parent).decode())[0]

    def test_changed_payload_is_not_eligible_with_a_complete_bundle(self):
        lines = self.run_audit(self.release, bundle_why=[],
                               plan_and_disk={f'/releases/{self.release}/bin/cc': b'changed'})
        self.assertIn('NOT ELIGIBLE', self.verdict(lines), '\n'.join(lines))
        self.assertTrue(any(l.startswith('INSTALL-MANIFEST STOCK-PLAN.json sha256 ') for l in lines))

    def test_private_build_is_not_eligible(self):
        lines = self.run_audit('dev', bundle_why=[])
        self.assertIn('NOT ELIGIBLE', self.verdict(lines))
        self.assertIn('CHECK FAIL P1', '\n'.join(lines))

    def test_steward_negative_controls(self):
        # Ruling 2026-12-09: each is NOT MET though the plan's digest is valid.
        payload = self.disk(self.release)
        llc = payload[f'/releases/{self.release}/share/absd-clang/bin/llc']
        cases = {
            'renamed llc in plan and disk': (dict(plan_and_disk={f'/releases/{self.release}/bin/llvm-tool': llc}),
                                             'not authorized by source'),
            'non-empty authorized_keys': (dict(plan_and_disk={'/ssh/authorized_keys': b'ssh-ed25519 AAAA k\n'}),
                                          'planned bytes differ from source: /ssh/authorized_keys'),
            'local-login present': (dict(plan_and_disk={'/ssh/local-login': b'x'}), 'not authorized by source'),
            'off-list native C file': (dict(plan_and_disk={f'/releases/{self.release}/share/absd-clang/lib/x.a': b'x'}),
                                       'off-list'),
            'file on the disk only': (dict(disk_only={'/home/x': b'x'}), 'on the disk, not in the plan'),
            'file in the plan only': (dict(plan_only={f'/releases/{self.release}/bin/ghost': b'x'}),
                                      'not authorized by source'),
            'authorized file missing': (dict(drop=[f'/releases/{self.release}/bin/absd-sh']),
                                        'authorized but not planned'),
            'another release\'s plan': (dict(plan_release='dev'), 'unusable'),
            'no plan': (dict(manifest=False), 'unusable'),
        }
        for name, (kw, why) in cases.items():
            with self.subTest(name):
                lines = self.run_audit(self.release, bundle_why=[], **kw)
                self.assertIn('NOT ELIGIBLE', self.verdict(lines))
                self.assertIn(why, self.p2(lines))

    def test_missing_source_attachment_is_not_eligible(self):
        lines = self.run_audit(self.release)          # the real check on an empty bundle
        self.assertIn('NOT ELIGIBLE (failed P5)', self.verdict(lines))


if __name__ == '__main__':
    unittest.main()
