"""https-fetch notice selection on the document fixtures; no build."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import provenance as pv
import release_record
import test_document_notices as document

builder, digest = document.builder, document.digest

PAYLOAD = b'\x7fELFlocal fetch fixture'


class FetchNotices(unittest.TestCase):
    def setUp(self):
        # The document test's repository, stage, registry and toolchain, then
        # the same lock built as the fetch application.
        doc = self.doc = document.DocumentNotices('restore_env')
        doc.setUp()
        self.addCleanup(doc.doCleanups)
        r = self.repo = doc.repo
        r.write('tls/Cargo.toml', (r.root/'tls/Cargo.toml').read_text()
                + '[[bin]]\nname="https_fetch"\npath="src/bin/https_fetch.rs"\n')
        r.write('tls/src/bin/https_fetch.rs', 'fn main() {}\n')
        r.write('.gitignore', '.staged-smoltcp/\n.staged-sysroot/\n/https-fetch.elf\n')
        r.commit('fetch fixture inputs')
        self.binary = r.root/'https-fetch.elf'
        self.binary.write_bytes(PAYLOAD)
        self.deps = doc.deps
        old = self.deps/'https_document-0123456789abcdef.d'
        (self.deps/'https_fetch-0123456789abcdef.d').write_text(
            old.read_text().replace('src/bin/https_document.rs', 'src/bin/https_fetch.rs'))
        old.unlink()
        self.build = dict(doc.build)
        self.build.update({
            'outputs': {'https_fetch': {'path': str(self.binary), 'sha256': digest(PAYLOAD), 'bytes': len(PAYLOAD)}},
            'source_revision': r.git('rev-parse', 'HEAD').strip(), 'source_tree': r.git('rev-parse', 'HEAD^{tree}').strip(),
            'application': {'schema': 'absd-https-fetch-build/1', 'fixture_selectors': False},
            'cargo_lock_sha256': digest((r.root/'tls/Cargo.lock').read_bytes()),
            'root_der': None, 'service_selectors': None, 'reused_client_sha256': None})
        self.receipt = Path(doc.temp.name)/'fetch-build.json'
        self.manifest = Path(doc.temp.name)/'MANIFEST'
        self.installed = release_record.physical('/bin/https-fetch', 'fixture-b')
        self.lines = ['platform ' + r.git('rev-parse', 'HEAD').strip(), 'release fixture-b', f'file {digest(PAYLOAD)} {self.installed}',
                      f'file {"0" * 64} /etc/hostname']
        self.bind()

    def bind(self):
        self.build['application']['target_dep_info'] = builder.document_dep_info(self.deps, 'https_fetch')
        self.receipt.write_text(json.dumps(self.build))
        self.manifest.write_text('\n'.join(self.lines) + '\n')

    def records(self):
        rec = pv.Records(self.repo.root)
        rec.config['fetch_application'] = {
            'artifact': 'fetch-image', 'base': 'image', 'binary': 'https-fetch.elf', 'installed': '/bin/https-fetch',
            'unit': {'name': 'https-fetch', 'lock': 'tls/Cargo.lock', 'manifest_dir': 'tls', 'package': 'doc', 'features': []}}
        return rec

    def select(self, rec=None):
        return pv.fetch_artifact(rec or self.records(), self.manifest, self.receipt, self.deps)

    def test_selected_inventory_binds_image_receipt_and_closure_and_keeps_the_default(self):
        rec = self.records()
        base = rec.config['artifact'][0]
        before = pv.render(pv.inventory(rec, base)[0])
        binding = self.select(rec)
        self.assertEqual(binding['schema'], 'absd-fetch-notice-composition/1')
        self.assertEqual((binding['binary'], binding['sha256'], binding['bytes']),
                         (self.installed, digest(PAYLOAD), len(PAYLOAD)))
        self.assertEqual(binding['image_manifest_sha256'], digest(self.manifest.read_bytes()))
        self.assertEqual(binding['target_compiled_registry_packages'], ['liba-1.0.0', 'libinner-1.0.0'])
        self.assertEqual(pv.render(pv.inventory(rec, base)[0]), before)
        out = Path(self.doc.temp.name)/'notices'
        pv.notices(rec, 'fetch-image', out, quiet=True)
        self.assertIn('https-fetch\tfixture-b\tfirst-party', (out/'inventory.tsv').read_text())
        self.assertEqual((out/'licenses/liba-1.0.0/LICENSE-MIT').read_text(),
                         (self.repo.registry/'liba-1.0.0/LICENSE-MIT').read_text())

    def test_image_without_these_bytes_or_with_a_malformed_manifest_refuses(self):
        for lines in (self.lines[:2] + self.lines[3:],
                      ['platform ' + '0' * 40] + self.lines[1:],
                      self.lines[1:],
                      self.lines[:2] + [f'file {"1" * 64} {self.installed}'],
                      self.lines[:1] + ['release other'] + self.lines[2:],
                      self.lines + ['release fixture-b'],
                      self.lines + ['file short']):
            with self.subTest(lines=lines):
                self.manifest.write_text('\n'.join(lines) + '\n')
                with self.assertRaises(pv.Problem):
                    self.select()

    def test_changed_binary_dirty_tree_or_other_receipt_refuses(self):
        self.binary.write_bytes(b'\x7fELFchanged')
        with self.assertRaisesRegex(pv.Problem, 'identity differs'):
            self.select()
        self.binary.write_bytes(PAYLOAD)
        (self.repo.root/'tls/src/lib.rs').write_text('// changed\n')
        with self.assertRaisesRegex(pv.Problem, 'identity differs'):
            self.select()
        self.repo.git('checkout', '--', 'tls/src/lib.rs')
        self.select()
        for key, value in (('cargo_lock_sha256', '0' * 64), ('target_sha256', '0' * 64), ('source_revision', '0' * 40),
                           ('root_der', {}), ('service_selectors', {}), ('tracked_dirty', True),
                           ('application', {'schema': 'absd-https-document-build/1', 'fixture_selectors': False}),
                           ('application', {'schema': 'absd-https-fetch-build/1', 'fixture_selectors': True})):
            with self.subTest(key=key):
                self.receipt.write_text(json.dumps({**self.build, key: value}))
                with self.assertRaises(pv.Problem):
                    self.select()

    def test_document_build_of_the_same_lock_is_not_a_fetch_build(self):
        (self.deps/'https_fetch-0123456789abcdef.d').rename(self.deps/'https_document-0123456789abcdef.d')
        self.build['application']['target_dep_info'] = builder.document_dep_info(self.deps)
        self.receipt.write_text(json.dumps(self.build))
        with self.assertRaisesRegex(pv.Problem, 'no https_fetch binary'):
            self.select()

    def test_changed_ring_stage_or_extra_compiled_crate_refuses(self):
        path = self.deps/'https_fetch-0123456789abcdef.d'
        path.write_text(path.read_text() + ' /cargo/registry/src/registry/extra-1.0/src/lib.rs')
        self.bind()
        with self.assertRaisesRegex(pv.Problem, 'fetch target compiler closure differs'):
            self.select()
        (self.doc.stage/'ring/LICENSE').write_text('changed')
        with self.assertRaisesRegex(pv.Problem, 'fetch patched ring stage'):
            self.select()

    def test_compiler_registry_uses_the_build_cargo_home_with_a_second_copy(self):
        cargo_home = Path(self.doc.temp.name) / 'build-cargo-home'
        registry = cargo_home / 'registry/src/registry'
        registry.mkdir(parents=True)
        source = registry / 'liba-1.0.0'
        shutil.copytree(self.repo.registry / source.name, source)
        self.build['explicit_environment']['CARGO_HOME'] = str(cargo_home)
        dep = self.deps / 'liba-0123456789abcdef.d'
        dep.write_text(f'{dep}: {source / "src/lib.rs"}\n')
        self.bind()
        binding = self.select()
        row = next(row for row in binding['target_compiled_crates'] if row['component'] == 'liba')
        self.assertEqual(row['source'], str(source))
        self.assertEqual(row['dep_info'], [dep.name])

    def test_fetch_requires_the_verified_getrandom_compiler_overlay(self):
        r = self.repo
        version = '0.2.17'
        package = 'getrandom-' + version
        cargo_home = Path(self.doc.temp.name) / 'cargo-home'
        registry = cargo_home / 'registry/src/fixture'
        registry.mkdir(parents=True)
        source = registry / package
        r.crate('getrandom', version, 'MIT')
        shutil.move(r.registry / package, source)
        sys_source = source / 'src/lib.rs'
        sys_source.parent.mkdir()
        sys_source.write_text('if #[cfg(any(target_os = "haiku", target_os = "redox", '
                              'target_os = "nto", target_os = "aix"))] {\n')
        adapter_path = Path(__file__).with_name('rustc-getrandom.py')
        adapter = adapter_path.read_text().replace(
            '50dbe3913bc42b354bfedd773b54540d569215cc4615140f549fd6be7266f24d',
            digest(sys_source.read_bytes()))
        r.write('scripts/rustc-getrandom.py', adapter)
        spec = importlib.util.spec_from_file_location('test_getrandom_adapter',
                                                       r.root / 'scripts/rustc-getrandom.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        selector, selection, bridge = module.adapted(source, version, False)
        overlay = self.deps / '.absd-getrandom' / module.overlay_name(source, version, selection, bridge)
        shutil.copytree(source, overlay)
        (overlay / selector).write_bytes(selection)
        bridge_path = overlay / selector.with_name('absd_entropy.rs')
        bridge_path.write_text(bridge)
        dep = self.deps / 'getrandom-0123456789abcdef.d'
        dep.write_text(f'{dep}: {overlay / selector} {bridge_path}\n')
        manifest = r.root / 'tls/Cargo.toml'
        r.write('tls/Cargo.toml', manifest.read_text().replace('liba="1"', 'liba="1"\ngetrandom="=0.2.17"'))
        r.write('tls/Cargo.lock', document.lock([
            ('doc', '0.1.0', ['liba', 'getrandom'], False), ('liba', '1.0.0', ['libinner'], True),
            ('libinner', '1.0.0', [], True), ('getrandom', version, [], True)]))
        r.commit('fixture with adapted entropy dependency')
        self.build.update(source_revision=r.git('rev-parse', 'HEAD').strip(),
                          source_tree=r.git('rev-parse', 'HEAD^{tree}').strip(),
                          cargo_lock_sha256=digest((r.root / 'tls/Cargo.lock').read_bytes()))
        self.build['explicit_environment']['CARGO_HOME'] = str(cargo_home)
        self.lines[0] = 'platform ' + self.build['source_revision']
        self.bind()
        os.environ['CARGO_HOME'] = str(cargo_home)
        binding = self.select()
        self.assertIn(package, binding['target_compiled_registry_packages'])
        row = next(row for row in binding['target_compiled_crates'] if row['component'] == 'getrandom')
        self.assertEqual(row['dep_info'], [dep.name])

        bridge_path.write_text(bridge + '// tampered\n')
        with self.assertRaisesRegex(pv.Problem, 'edited ABSD getrandom overlay'):
            self.select()
        bridge_path.write_text(bridge)
        misplaced = self.deps.parent / overlay.parent.name / overlay.name
        shutil.copytree(overlay, misplaced)
        dep.write_text(f'{dep}: {misplaced / selector}\n')
        self.bind()
        with self.assertRaisesRegex(pv.Problem, 'getrandom overlay source path differs'):
            self.select()

    def test_proc_macro_declaration_names_the_currently_pinned_staged_std(self):
        # 695d88eef moved the staged std and left this pin behind, which
        # refused every real document or fetch notice run.
        spec = importlib.util.spec_from_file_location('staged_std', Path(__file__).with_name('staged_std.py'))
        staged_std = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(staged_std)
        self.assertEqual(pv.DOCUMENT_PROC_MACRO_DECLARATION['std_sha256'], staged_std.PINNED['sha256'])

    def test_bundle_is_a_superset_of_the_base_image_bundle(self):
        r = self.repo
        (r.root/'provenance.toml').write_text((r.root/'provenance.toml').read_text() + (
            '\n[[files]]\npath = "patches/ring-absd.patch"\nclass = "adapted"\norigin = "ring fixture"\n'
            'upstream-license = "ISC"\nlicense = "ISC"\nin-artifacts = ["image"]\n'
            'binary-actions = ["say that ring was patched"]\n'))
        r.write('NOTICES.txt', 'member notice\n== ACKNOWLEDGEMENTS\nThis product includes a fixture.\n\n')
        r.commit('base image declarations')
        self.build.update(source_revision=r.git('rev-parse', 'HEAD').strip(),
                          source_tree=r.git('rev-parse', 'HEAD^{tree}').strip())
        self.lines[0] = 'platform ' + self.build['source_revision']
        self.bind()
        rec = self.records()
        rec.config.setdefault('licence_policy', {}).setdefault('member_table', []).append(
            {'path': 'members.tsv', 'artifact': 'image', 'name': 'libc', 'version': '1', 'notice': 'NOTICES.txt'})
        self.select(rec)
        tmp = Path(self.doc.temp.name)
        pv.notices(rec, 'image', tmp/'base', quiet=True)
        pv.notices(rec, 'fetch-image', tmp/'fetch', quiet=True)
        base, fetch = (tmp/'base/NOTICES.md').read_text(), (tmp/'fetch/NOTICES.md').read_text()
        for expected in ('say that ring was patched', 'This product includes a fixture.', 'members.tsv'):
            self.assertIn(expected, base)
            self.assertIn(expected, fetch)
        base_files = {p.relative_to(tmp/'base').as_posix() for p in (tmp/'base/licenses').rglob('*') if p.is_file()}
        fetch_files = {p.relative_to(tmp/'fetch').as_posix() for p in (tmp/'fetch/licenses').rglob('*') if p.is_file()}
        self.assertTrue(base_files and base_files <= fetch_files, sorted(base_files - fetch_files))
        components = lambda d: {tuple(line.split('\t')[:2]) for line in (d/'inventory.tsv').read_text().splitlines()[1:]}
        self.assertTrue(components(tmp/'base') <= components(tmp/'fetch'))

    def test_missing_text_of_a_client_crate_refuses_even_when_the_base_lacks_it_too(self):
        text = lambda name: f'{name} (MIT): no licence text found in its source; obtain it from upstream'
        missing = [text('liba 1.0.0'), text('port 2.0.0'), text('fresh 3.0.0')]
        base = [text('liba 1.0.0'), text('port 2.0.0')]
        refused, recorded = pv.fetch_missing_texts(missing, base, [('liba', '1.0.0'), ('doc', '0.1.0')])
        self.assertEqual(refused, [text('liba 1.0.0'), text('fresh 3.0.0')])
        self.assertEqual(recorded, [text('port 2.0.0')])
        # A longer name or another version of a client crate is not that crate.
        other = [text('liba-extra 1.0.0'), text('liba 1.0.1')]
        self.assertEqual(pv.fetch_missing_texts(other, other, [('liba', '1.0.0')]), ([], sorted(other)))

    def test_unused_retired_stage_needs_no_registry_or_patch(self):
        stage = self.repo.root/'.staged-smoltcp/smoltcp/src'
        stage.mkdir(parents=True)
        (stage/'lib.rs').write_text('obsolete')
        self.assertEqual(self.select()['target_compiled_registry_packages'],
                         ['liba-1.0.0', 'libinner-1.0.0'])

    def test_retired_source_in_bound_dep_info_refuses_even_without_stage(self):
        dep = self.deps/'https_fetch-0123456789abcdef.d'
        original = dep.read_text()
        for marker in ('tree/smoltcp', '../tree/smoltcp', '/absd/.staged-smoltcp/smoltcp',
                       '/cargo/registry/src/index/smoltcp-0.14.0'):
            with self.subTest(marker=marker):
                dep.write_text(original + '\napp: ' + marker + '/src/lib.rs\n')
                self.bind()
                with self.assertRaisesRegex(pv.Problem, 'retired smoltcp'):
                    self.select()

    def test_output_path_and_similar_crate_are_not_retired_inputs(self):
        self.assertEqual(pv.document_dep_sources('tree/smoltcp/output: tree/smoltcp_tools/src/lib.rs'),
                         'tree/smoltcp_tools/src/lib.rs')

    def tree_crate(self, name='net'):
        root = self.repo.root
        (root/name).mkdir()
        (root/name/'Cargo.toml').write_text(f'[package]\nname="absd-{name}"\nversion="0.1.0"\n')
        row = {'component': 'absd-' + name, 'version': '0.1.0', 'use': 'linked', 'origin': 'first-party', 'source': name}
        dep = self.deps/f'absd_{name}-1111111111111111.d'
        dep.write_text(f'tree/{name}/src/lib.rs')
        closure = lambda: pv.document_path_closure([row], [dep], root, Path('/absent'), binary='https_fetch')
        return root/name, root/'tls/tree'/name, dep, closure

    def test_tree_link_spelling_names_a_crate_only_through_its_own_link(self):
        source, link, dep, closure = self.tree_crate()
        root = self.repo.root
        # No link: the relative spelling names nothing.
        self.assertIsNone(pv.document_tree_link_marker(root, source))
        with self.assertRaisesRegex(pv.Problem, 'source path differs'):
            closure()
        link.symlink_to('../../net')
        self.assertEqual(pv.document_tree_link_marker(root, source), 'tree/net/')
        self.assertEqual(closure()[0]['dep_info'], [dep.name])
        # A longer path ending in the same spelling is another file.
        dep.write_text('/elsewhere/tree/net/src/lib.rs')
        with self.assertRaisesRegex(pv.Problem, 'source path differs'):
            closure()
        dep.write_text('tree/net/src/lib.rs')
        # Retargeted outside its row: a byte-identical copy, then another crate.
        copy = Path(self.doc.temp.name)/'copy-of-net'
        copy.mkdir()
        (copy/'Cargo.toml').write_bytes((source/'Cargo.toml').read_bytes())
        other = root/'fs'
        other.mkdir()
        (other/'Cargo.toml').write_text('[package]\nname="absd-fs"\nversion="0.1.0"\n')
        for target in (copy, '../../fs'):
            link.unlink()
            link.symlink_to(target)
            self.assertIsNone(pv.document_tree_link_marker(root, source))
            with self.assertRaisesRegex(pv.Problem, 'source path differs'):
                closure()
        # A real directory in place of the link is not the link.
        link.unlink()
        link.mkdir()
        self.assertIsNone(pv.document_tree_link_marker(root, source))
        with self.assertRaisesRegex(pv.Problem, 'source path differs'):
            closure()

    def test_stage_links_resolve_to_this_tree_or_refuse(self):
        spec = importlib.util.spec_from_file_location('tls_stage', Path(__file__).with_name('stage-native-tls-fixture.py'))
        stager = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stager)
        root = (Path(self.doc.temp.name)/'linked').resolve()
        for crate in stager.TREE_CRATES:
            (root/crate).mkdir(parents=True)
            (root/crate/'Cargo.toml').write_text('[package]\n')
        (root/'tls').mkdir()
        stager.link_tree(root)
        for crate in stager.TREE_CRATES:
            self.assertEqual((root/'tls/tree'/crate).resolve(), root/crate)
        # A link with other text is replaced; a correct one is kept.
        (root/'tls/tree/net').unlink()
        (root/'tls/tree/net').symlink_to('../../fs')
        stager.link_tree(root)
        self.assertEqual((root/'tls/tree/net').readlink(), Path('../../net'))
        # A real directory, a crate that is itself a link, a missing crate.
        (root/'tls/tree/net').unlink()
        (root/'tls/tree/net').mkdir()
        with self.assertRaisesRegex(SystemExit, 'not the expected link'):
            stager.link_tree(root)
        (root/'tls/tree/net').rmdir()
        (root/'fs').rename(root/'fs-real')
        (root/'fs').symlink_to('fs-real')
        with self.assertRaisesRegex(SystemExit, 'does not resolve'):
            stager.link_tree(root)
        (root/'fs').unlink()
        with self.assertRaisesRegex(SystemExit, 'does not resolve'):
            stager.link_tree(root)
        (root/'fs-real').rename(root/'fs')
        stager.link_tree(root)
        # tls/tree itself a symlink: the links would be made somewhere else.
        outside = Path(self.doc.temp.name)/'outside'
        outside.mkdir()
        (root/'tls/tree').rename(root/'tls/tree-real')
        (root/'tls/tree').symlink_to(outside)
        with self.assertRaisesRegex(SystemExit, 'tls/tree is a symlink'):
            stager.link_tree(root)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertIsNone(pv.document_tree_link_marker(root, root/'net'))

    def test_command_needs_all_three_fetch_inputs_and_the_fetch_artifact(self):
        for argv in (['notices', 'operator-image-fetch', '--out', 'x'],
                     ['notices', 'operator-image', '--fetch-deps', 'x', '--out', 'x']):
            with self.subTest(argv=argv):
                self.assertEqual(pv.main(argv), 2)



class RootStoreDatasetException(unittest.TestCase):
    """The owner's narrow acceptance (2026-11-29): CDLA-Permissive-2.0 for the
    pinned webpki-roots dataset in https-fetch and for nothing else. Read from
    this repository's own provenance/config.toml and judged by the gate's own
    closure code."""
    ROOT = Path(__file__).resolve().parent.parent
    TERM = 'CDLA-Permissive-2.0'

    class Gate:
        """Records what the closure judge does with each row."""
        def __init__(self):
            self.calls, self.closure = [], {}

        def __getattr__(self, name):
            return lambda *args, **kwargs: self.calls.append((name, args))

    def setUp(self):
        self.rec = pv.Records(self.ROOT)
        self.policy = self.rec.config['licence_policy']
        [self.exception] = [e for e in self.policy['exception'] if e['licence'] == self.TERM]

    def judge(self, name, version, checksum, artifact='operator-image-fetch', licence=None):
        gate = self.Gate()
        exceptions, elections, accepted = pv.pre_identities(self.rec, self.policy, gate)
        self.assertEqual([c for c in gate.calls if c[0] == 'unmet'], [], 'the policy entries name exact identities')
        self.assertIn(self.exception, exceptions)
        row = {'component': name, 'version': version, 'use': 'linked', 'origin': 'registry', 'source': checksum,
               'license': licence or self.TERM, 'elected': licence or self.TERM}
        rec = type('Rec', (), {'config': {'artifact': []}})()
        pv.licence_closure(rec, self.policy, [({'name': artifact, 'component': []}, [row])], {}, exceptions,
                           elections, accepted, gate, {})
        verdicts = [c for c in gate.calls if c[0] in ('ok_entry', 'fail', 'unknown_input')]
        self.assertEqual(len(verdicts), 1, gate.calls)
        return verdicts[0]

    def test_the_term_is_on_no_general_list(self):
        for table in (self.policy['allowed'], self.rec.config['policy']['prefer'],
                      [p['licence'] for p in self.policy.get('pending', [])],
                      [a['licence'] for a in self.policy.get('accepted', [])]):
            self.assertNotIn(self.TERM, table)
        ok, taken, why = pv.judge_licence(self.TERM, self.policy, cargo=True)
        self.assertEqual((ok, taken), (False, None))
        self.assertIn('not on the allowed list', why)
        self.assertEqual({k: v for k, v in self.rec.config['policy']['decisions'].items() if v == self.TERM},
                         {'webpki-roots 1.0.12': self.TERM})

    def test_the_pinned_dataset_passes_in_the_fetch_image_only(self):
        e = self.exception
        verdict, args = self.judge(e['component'], e['version'], e['source'])
        self.assertEqual(verdict, 'ok_entry')
        self.assertIn('exception webpki-roots-ccadb-dataset', args[3])
        self.assertEqual((e['closure'], e['artifacts']), (True, ['operator-image-fetch']))

    def test_any_other_input_under_the_term_is_refused(self):
        e = self.exception
        other = 'f' * 64
        for label, name, version, checksum, artifact in (
                ('a later version of the crate', e['component'], '1.0.13', e['source'], 'operator-image-fetch'),
                ('an earlier version of the crate', e['component'], '1.0.9', e['source'], 'operator-image-fetch'),
                ('the same version from another archive', e['component'], e['version'], other, 'operator-image-fetch'),
                ('the same version with no checksum', e['component'], e['version'], '', 'operator-image-fetch'),
                ('the sibling certificate crate', 'webpki-root-certs', e['version'], e['source'], 'operator-image-fetch'),
                ('another dataset under the same term', 'some-other-dataset', '2.0.0', other, 'operator-image-fetch'),
                ('the dataset in the base image', e['component'], e['version'], e['source'], 'operator-image'),
                ('the dataset in another artifact', e['component'], e['version'], e['source'], 'workload-images')):
            with self.subTest(label):
                verdict, args = self.judge(name, version, checksum, artifact)
                self.assertEqual(verdict, 'fail', label)
                self.assertIn('not on the allowed list: ' + self.TERM, args[3])
        # The exception does not carry a second term with it.
        verdict, args = self.judge(e['component'], e['version'], e['source'], licence=self.TERM + ' AND LicenseRef-some-other-terms')
        self.assertEqual(verdict, 'fail')

    def test_the_identity_is_the_one_the_tree_pins(self):
        e = self.exception
        lock = (self.ROOT/'tls/Cargo.lock').read_text()
        entry = lock.split('name = "webpki-roots"\n', 1)[1].split('[[package]]', 1)[0]
        self.assertIn(f'version = "{e["version"]}"\n', entry)
        self.assertIn(f'checksum = "{e["source"]}"\n', entry)
        self.assertEqual(lock.count('name = "webpki-roots"'), 1)
        [pin] = [p for p in json.loads((self.ROOT/'tls/PIN.json').read_text())['packages'] if p['name'] == 'webpki-roots']
        self.assertEqual((pin['version'], pin['checksum'], pin['license']), (e['version'], e['source'], self.TERM))
        self.assertIn(f'webpki-roots = {{ version = "={e["version"]}"', (self.ROOT/'tls/Cargo.toml').read_text())
        self.assertTrue(e['upstream_archive'].endswith(f'/webpki-roots-{e["version"]}.crate'))
        self.assertRegex(e['upstream_commit'], '^[0-9a-f]{40}$')
        roots = (self.ROOT/'tls/src/roots.rs').read_text()
        self.assertIn(f'pub const COUNT: usize = {e["store_anchors"]};', roots)
        self.assertIn(f'pub const SHA256: &str = "{e["store_sha256"]}";', roots)
        self.assertIn(f'webpki-roots {e["version"]} ', roots)
        text = self.ROOT/e['licence_text']
        self.assertEqual(digest(text.read_bytes()), e['licence_text_sha256'])
        self.assertTrue(text.read_text().startswith('# Community Data License Agreement - Permissive - Version 2.0'))
        self.assertEqual(self.rec.config['fetch_application']['unit']['features'], ['root-store'])


if __name__ == '__main__':
    unittest.main()
