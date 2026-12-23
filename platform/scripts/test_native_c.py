"""Pinned private toolchain bytes enter the ordinary release layout."""
from pathlib import Path
import hashlib
import io
import os
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_c
import operator_image as oi
import release_record


class NativeC(unittest.TestCase):
    def current_kit(self, directory):
        root = Path(directory)
        subprocess.run(['git', 'init', '--quiet', str(root)], check=True)
        subprocess.run(['git', '-C', str(root), '-c', 'user.name=Fixture',
                        '-c', 'user.email=fixture@example.invalid', 'commit', '--quiet', '--allow-empty',
                        '-m', 'kit fixture'], check=True)
        commit = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
        libraries = {name: (name + ' bytes\n').encode() for name in
                     ('lib/libabs.a', 'lib/libabs_builtins.a', 'lib/crt0.o', 'lib/libm.a')}
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w') as archive:
            for name, data in libraries.items():
                entry = tarfile.TarInfo('share/absd-clang/' + name)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
        fields = [
            ('commit', commit), ('dirty', 'no'), ('source', str(root)),
            ('rustc', 'rustc 1.95.0'), ('cargo', 'cargo 1.95.0'),
            ('clang', 'Ubuntu clang version 18.1.3'), ('ld.lld', 'Ubuntu LLD 17.0.6'),
            ('llvm-ar', '18.1.3'), ('picolibc-libc.a', '1' * 64), ('picolibc-libm.a', '2' * 64),
            *[('lib/libabs.a', hashlib.sha256(libraries['lib/libabs.a']).hexdigest()),
              ('lib/libabs_builtins.a', hashlib.sha256(libraries['lib/libabs_builtins.a']).hexdigest()),
              ('lib/crt0.o', hashlib.sha256(libraries['lib/crt0.o']).hexdigest()),
              ('lib/libc.a', '3' * 64),
              ('lib/libm.a', hashlib.sha256(libraries['lib/libm.a']).hexdigest())],
        ]
        return root, stream.getvalue(), fields

    def write_current_receipt(self, root, fields):
        path = root / 'kit/BUILT-FROM'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(''.join(f'{key} {value}\n' for key, value in fields))

    def test_current_kit_receipt_is_canonical_and_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root, share, fields = self.current_kit(directory)
            self.write_current_receipt(root, list(reversed(fields)))
            receipt = native_c.current_kit_receipt(root, share, {'ABSD_CKIT_BUILD': str(root)})
            expected = [(key, '(current C kit build directory; local, not recorded)' if key == 'source' else value)
                        for key, value in fields]
            expected[0] = ('platform-ls-tree-sha256', hashlib.sha256(b'').hexdigest())
            self.assertEqual(receipt, ''.join(f'{key} {value}\n' for key, value in expected).encode())

    def test_current_kit_list_only_commit_preserves_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root, share, fields = self.current_kit(directory)
            def read():
                return native_c.current_kit_receipt(root, share, {'ABSD_CKIT_BUILD': str(root)})
            def commit(name):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('fixture')
                git = ['git', '-C', str(root)]
                subprocess.run([*git, 'add', name], check=True)
                subprocess.run([*git, '-c', 'user.email=fixture@example.invalid', '-c',
                                'user.name=Fixture', 'commit', '-qm', name], check=True)
                with self.assertRaises(native_c.Refused):
                    read()  # An old producer receipt cannot authorize the new build.
                fields[0] = ('commit', subprocess.check_output(
                    [*git, 'rev-parse', 'HEAD'], text=True).strip())
                self.write_current_receipt(root, fields)
            self.write_current_receipt(root, fields)
            before = read()
            commit('provenance/native-c-release-eligible.tsv')
            self.assertEqual(before, read())
            commit('runtime/src/lib.rs')
            self.assertNotEqual(before, read())

    def test_current_kit_receipt_requires_a_usable_git_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(native_c.Refused, 'platform revision'):
                native_c.current_kit_receipt(root, b'', {'ABSD_CKIT_BUILD': str(root)})

    def test_current_kit_receipt_refuses_duplicate_and_unknown_fields(self):
        for label, extra in (('duplicate', ('commit', '0' * 40)), ('unknown', ('surprise', 'value'))):
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                root, share, fields = self.current_kit(directory)
                self.write_current_receipt(root, [extra, *fields] if label == 'duplicate' else [*fields, extra])
                with self.assertRaisesRegex(native_c.Refused, label):
                    native_c.current_kit_receipt(root, share, {'ABSD_CKIT_BUILD': str(root)})

    def test_current_kit_receipt_refuses_residual_tool_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root, share, fields = self.current_kit(directory)
            fields = [(key, '/opt/local/bin/rustc' if key == 'rustc' else value) for key, value in fields]
            self.write_current_receipt(root, fields)
            with self.assertRaisesRegex(native_c.Refused, 'rustc'):
                native_c.current_kit_receipt(root, share, {'ABSD_CKIT_BUILD': str(root)})

    def test_current_kit_receipt_refuses_blank_tool_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root, share, fields = self.current_kit(directory)
            fields = [(key, ' ' if key == 'rustc' else value) for key, value in fields]
            self.write_current_receipt(root, fields)
            with self.assertRaisesRegex(native_c.Refused, 'rustc'):
                native_c.current_kit_receipt(root, share, {'ABSD_CKIT_BUILD': str(root)})

    def test_current_kit_receipt_refuses_control_padded_tool_version(self):
        for value in ('\t1.95.0', '1.95.0\t'):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                root, share, fields = self.current_kit(directory)
                fields = [(key, value if key == 'rustc' else item) for key, item in fields]
                self.write_current_receipt(root, fields)
                with self.assertRaisesRegex(native_c.Refused, 'rustc'):
                    native_c.current_kit_receipt(root, share, {'ABSD_CKIT_BUILD': str(root)})

    def test_private_kit_requires_the_current_receipt(self):
        selection = [('/bin/cc', b'cc'), (oi.native_c_release.PRIVATE, oi.native_c_release.PRIVATE_TEXT)]
        record = oi.json.dumps([['/bin/cc', hashlib.sha256(b'cc').hexdigest()]], separators=(',', ':')).encode()
        pin = hashlib.sha256(record).hexdigest()
        with mock.patch.object(oi, 'PRIVATE_KIT', pin):
            self.assertFalse(oi.private_kit_digests(selection))
            with_receipt = [*selection, ('/share/absd-clang/KIT-BUILT-FROM', b'validated receipt\n')]
            self.assertEqual(oi.private_kit_digests(with_receipt), {
                '/bin/cc': hashlib.sha256(b'cc').hexdigest(),
                '/share/absd-clang/KIT-BUILT-FROM': hashlib.sha256(b'validated receipt\n').hexdigest(),
            })

    def test_multifile_script_on_host_with_literal_paths_and_atomic_install(self):
        # Host tools only: native ELF/authority behaviour belongs to the boot plan.
        script = Path(__file__).resolve().parents[1] / 'operator/cc'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kit = root / 'kit'
            (kit / 'bin').mkdir(parents=True)
            for name in ('cc1-fe-o0', 'llc', 'lld'):
                tool = kit / 'bin' / name
                tool.write_text('''#!/bin/sh
for arg do
    if test "$arg" = "${FAIL_INPUT:-}"; then echo 'fixture error' >&2; exit 7; fi
done
while test "$#" -gt 0; do
    if test "$1" = -o; then shift; echo compiled > "$1"; exit 0; fi
    shift
done
exit 8
''')
                tool.chmod(0o755)
            (root / 'source file.c').write_text('int main(void);')
            (root / 'second.c').write_text('int second(void);')
            (root / 'library.a').write_text('archive fixture')
            env = dict(os.environ, ABSD_CC_ROOT=str(kit))
            def cc(*args):
                return subprocess.run(['/bin/sh', str(script), *args], cwd=root,
                                      env=env, capture_output=True, text=True)
            for args, output in [
                (('-c', 'source file.c'), 'source file.o'),
                (('-c', 'second.c', '-o', 'second.o'), 'second.o'),
                (('source file.o', 'second.o', '-o', 'program'), 'program'),
                (('source file.o', 'second.o', 'library.a', '-o', 'program'), 'program'),
                (('source file.c', 'second.c', '-I', 'include dir',
                  '-D', 'ANSWER=42', '-o', 'program'), 'program'),
                (('source file.c', 'second.c', '-Iinclude dir',
                  '-DANSWER=42', '-DDEBUG', '-o', 'program'), 'program'),
            ]:
                result = cc(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / output).read_text(), 'compiled\n')
            (root / 'program').write_text('previous binary')
            env['FAIL_INPUT'] = './second.c'
            failed = cc('source file.c', 'second.c', '-o', 'program')
            self.assertEqual(failed.returncode, 7, failed.stderr)
            self.assertIn('fixture error', failed.stderr)
            self.assertEqual((root / 'program').read_text(), 'previous binary')
            self.assertEqual(list(root.glob('*.cc-*')), [])
            refused = cc('source file.c', 'second.o', '-o', '././second.o')
            self.assertEqual(refused.returncode, 2, refused.stderr)
            self.assertIn('usage: cc', refused.stderr)
            self.assertEqual((root / 'second.o').read_text(), 'compiled\n')

    def test_real_release_layout_is_opt_in_and_changed_materials_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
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
                payload = b'header bytes\n'
                entry = tarfile.TarInfo('share/absd-clang/include/stdio.h')
                entry.size = len(payload)
                archive.addfile(entry, io.BytesIO(payload))
            materials['guest/share.tar'] = stream.getvalue()
            pins = {name: hashlib.sha256(data).hexdigest() for name, data in materials.items()}
            for name, data in materials.items():
                (root / name).write_bytes(data)
            for source in native_c.NOTICE_FILES.values():
                path = root / source
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'fixture attribution text\n')
            (root / 'provenance/config.toml').write_text(
                '[[artifact]]\nname = "operator-image"\n[[artifact.component]]\n'
                'name = "picolibc"\nversion = "1.8.12"\n'
                'notice_files = ["operator/COPYING.picolibc"]\n')
            (root / 'operator/COPYING.picolibc').write_bytes(b'fixture Picolibc notice\n')
            # The fixture share has no Picolibc archives; the member table
            # check has its own tests (test_native_c_members.py).
            members = mock.Mock(check=lambda root, archives: 0, Mismatch=ValueError,
                                PREFIX='/share/absd-clang/lib/', ARCHIVES=('libc.a', 'libm.a'), TABLE='table')
            with mock.patch.object(native_c, 'PINS', pins), \
                    mock.patch.object(native_c, '_members_module', lambda: members):
                with mock.patch.dict('os.environ', {'ABSD_CKIT_BUILD': ''}):
                    installed = dict(native_c.files(root, root))
                self.assertEqual(installed['/share/absd-clang/include/stdio.h'], b'header bytes\n')
                self.assertEqual(installed['/share/absd-clang/bin/llc'], b'tool-llc')
                self.assertEqual(installed['/bin/cc'], b'#!/bin/sh\necho cc\n')
                self.assertEqual(installed['/share/absd-clang/BUILT-FROM'], b'retained-llvm-kit (build directory of the retained LLVM kit; local, not recorded)\nreceipt\n')
                self.assertIn(b'Picolibc #121 distribution HOLD', installed['/share/absd-clang/NOT-FOR-PUBLICATION'])
                self.assertIn('/share/absd-clang/NOTICE', installed)
                self.assertIn('/share/absd-clang/notices/llvm/LICENSE.TXT', installed)
                self.assertIn('/share/absd-clang/notices/compiler-rt/COPYING.compiler-rt', installed)
                self.assertIn('/share/absd-clang/notices/picolibc/COPYING.picolibc', installed)
                self.assertEqual(hashlib.sha256(installed['/share/absd-clang/notices/rust/COPYRIGHT-library.html']).hexdigest(),
                                 native_c.RUST_LIBRARY_NOTICE[1])
                (root / 'man').mkdir()
                (root / 'man/cc.1').write_text('.Dt CC 1\n.Nd native compiler\n')
                pages = root / 'manpages'
                (pages / 'cat1').mkdir(parents=True)
                (pages / 'cat1/base.0').write_bytes(b'base manual\n')
                (pages / 'whatis').write_bytes(b'base(1) - baseline\n')
                with mock.patch.object(oi, 'command_names', return_value=[]), mock.patch.object(oi, 'PORTS', []), \
                     mock.patch.object(oi, 'RUST_PORTS', []), \
                     mock.patch.object(oi, 'c_ports_installed', return_value={}), \
                     mock.patch.dict('os.environ', {'ABSD_NATIVE_C_TOOLCHAIN': '', 'ABSD_HTTPS_DOCUMENT': '0'}):
                    baseline = dict(release_record.release_layout(oi.system_files(root), 'native-dev'))
                    (pages / 'cat1/cc.0').write_bytes(b'CC(1) native compiler\n')
                    (pages / 'whatis').write_bytes(b'base(1) - baseline\ncc(1) - native compiler\n')
                    disabled = dict(release_record.release_layout(oi.system_files(root), 'native-dev'))
                    self.assertEqual(disabled, baseline, 'rendered optional page changed the default image')
                    def fixture_digests(selection):
                        if not dict(selection).get(native_c.CURRENT_KIT_RECEIPT):
                            return {}
                        return {path: hashlib.sha256(data).hexdigest() for path, data in selection
                                if path != oi.native_c_release.PRIVATE}
                    with mock.patch.dict('os.environ', {'ABSD_NATIVE_C_TOOLCHAIN': str(root), 'ABSD_CKIT_BUILD': str(root)}), \
                         mock.patch.object(native_c, 'current_kit_receipt', return_value=b'validated receipt\n'), \
                         mock.patch.object(oi, 'private_kit_digests', side_effect=fixture_digests):
                        layout = dict(release_record.release_layout(oi.system_files(root), 'native-dev'))
                    with mock.patch.dict('os.environ', {'ABSD_NATIVE_C_TOOLCHAIN': str(root), 'ABSD_CKIT_BUILD': str(root)}), \
                         mock.patch.object(native_c, 'current_kit_receipt', return_value=None), \
                         mock.patch.object(oi, 'private_kit_digests', side_effect=fixture_digests):
                        with self.assertRaisesRegex(oi.Failed, 'current kit provenance'):
                            oi.system_files(root)
                self.assertEqual(layout['/releases/native-dev/bin/cc'], installed['/bin/cc'])
                self.assertEqual(layout['/releases/native-dev/share/absd-clang/bin/lld'], b'tool-lld')
                self.assertIn('/releases/native-dev/share/man/cat1/cc.0', layout)
                self.assertIn(b'cc(1)', layout['/releases/native-dev/share/man/whatis'])
                self.assertEqual(layout['/releases/native-dev/share/absd-clang/KIT-BUILT-FROM'], b'validated receipt\n')
                self.assertEqual(set(layout) - set(disabled),
                                 {'/releases/native-dev' + path for path in installed} |
                                 {'/releases/native-dev/share/man/cat1/cc.0',
                                  '/releases/native-dev/share/absd-clang/KIT-BUILT-FROM'})
                (root / 'relink/bin/llc.stripped').write_bytes(b'changed')
                with self.assertRaisesRegex(native_c.Refused, 'llc.stripped.*digest'):
                    native_c.files(root, root)

    def test_concurrent_invocations_never_touch_each_others_live_workspaces(self):
        # Separate host processes, so each cc has its own pid as on ABSD. Two compiles of the
        # same output hold live workspaces containing only an intermediate (the shape the
        # residue rule reclaims under its own pid); a third compile runs to completion meanwhile.
        script = Path(__file__).resolve().parents[1] / 'operator/cc'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            go = root / 'go'
            for kit_name, gate in (('slow', True), ('fast', False)):
                (root / kit_name / 'bin').mkdir(parents=True)
                for name in ('cc1-fe-o0', 'llc', 'lld'):
                    tool = root / kit_name / 'bin' / name
                    wait = (f'echo partial > "$out"\nwhile test ! -e {go}; do sleep 0.05; done\n'
                            if gate and name == 'cc1-fe-o0' else '')
                    tool.write_text('#!/bin/sh\nout=\nwhile test "$#" -gt 0; do\n'
                                    '    if test "$1" = -o; then shift; out=$1; fi; shift\n'
                                    f'done\n{wait}echo {name} > "$out"\n')
                    tool.chmod(0o755)
            (root / 'a.c').write_text('int a(void);')
            def start(kit):
                return subprocess.Popen(['/bin/sh', str(script), 'a.c', '-o', 'prog'], cwd=root,
                                        env=dict(os.environ, ABSD_CC_ROOT=str(root / kit)),
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            first, second = start('slow'), start('slow')
            live = {}
            for _ in range(400):
                live = {p.name: p for p in root.glob('prog.cc-*') if (p / '1.bc').is_file()}
                if len(live) == 2:
                    break
                time.sleep(0.025)
            self.assertEqual(sorted(live), sorted([f'prog.cc-{first.pid}', f'prog.cc-{second.pid}']))
            third = start('fast')
            out, err = third.communicate(timeout=60)
            self.assertEqual(third.returncode, 0, err)
            self.assertEqual((root / 'prog').read_text(), 'lld\n')
            for name, path in live.items():
                self.assertEqual(sorted(e.name for e in path.iterdir()), ['1.bc'], name)
                self.assertEqual((path / '1.bc').read_text(), 'partial\n', name)
            go.write_text('')
            for proc in (first, second):
                out, err = proc.communicate(timeout=60)
                self.assertEqual(proc.returncode, 0, err)
            self.assertEqual((root / 'prog').read_text(), 'lld\n')
            self.assertEqual(list(root.glob('prog.cc-*')), [])

    def test_a_retried_mkdir_that_succeeds_proceeds_into_the_build(self):
        # The first, silenced mkdir fails without creating anything (not a collision); the
        # reporting retry then succeeds. cc must build, not exit 1 with a stray workspace.
        script = Path(__file__).resolve().parents[1] / 'operator/cc'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'kit/bin').mkdir(parents=True)
            for name in ('cc1-fe-o0', 'llc', 'lld'):
                tool = root / 'kit/bin' / name
                tool.write_text('#!/bin/sh\nout=\nwhile test "$#" -gt 0; do\n'
                                '    if test "$1" = -o; then shift; out=$1; fi; shift\n'
                                f'done\necho {name} > "$out"\n')
                tool.chmod(0o755)
            fake = root / 'fakebin'
            fake.mkdir()
            (fake / 'mkdir').write_text(f'#!/bin/sh\nif test ! -e {root}/failed-once; then\n'
                                        f'    : > {root}/failed-once; echo "mkdir: transient" >&2; exit 1\nfi\n'
                                        'exec /bin/mkdir "$@"\n')
            (fake / 'mkdir').chmod(0o755)
            (root / 'a.c').write_text('int a(void);')
            env = dict(os.environ, ABSD_CC_ROOT=str(root / 'kit'), PATH=f'{fake}:{os.environ["PATH"]}')
            result = subprocess.run(['/bin/sh', str(script), 'a.c', '-o', 'prog'], cwd=root, env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / 'failed-once').exists())
            self.assertEqual((root / 'prog').read_text(), 'lld\n')
            self.assertEqual(list(root.glob('prog.cc-*')), [])

    def test_a_find_that_cannot_read_the_residue_leaves_it_whole(self):
        # The installed sbase find reports an unreadable directory on stderr and still exits 0;
        # a find that fails silently is the other shape. Neither may count as "no dot entries".
        script = Path(__file__).resolve().parents[1] / 'operator/cc'
        for label, body in (('error text, exit 0', 'echo "find: failed to opendir" >&2; exit 0'),
                            ('silent failure', 'exit 1')):
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'kit/bin').mkdir(parents=True)
                for name in ('cc1-fe-o0', 'llc', 'lld'):
                    tool = root / 'kit/bin' / name
                    tool.write_text('#!/bin/sh\nout=\nwhile test "$#" -gt 0; do\n'
                                    '    if test "$1" = -o; then shift; out=$1; fi; shift\n'
                                    f'done\necho {name} > "$out"\n')
                    tool.chmod(0o755)
                fake = root / 'fakebin'
                fake.mkdir()
                (fake / 'find').write_text(f'#!/bin/sh\n{body}\n')
                (fake / 'find').chmod(0o755)
                (root / 'a.c').write_text('int a(void);')
                env = dict(os.environ, ABSD_CC_ROOT=str(root / 'kit'), PATH=f'{fake}:{os.environ["PATH"]}')
                # exec keeps the pid, so the residue sits under the name this cc will try first.
                launch = ('mkdir "prog.cc-$$" && echo stale > "prog.cc-$$/1.o" && echo "$$" > pid && '
                          f'exec /bin/sh {script} a.c -o prog')
                result = subprocess.run(['/bin/sh', '-c', launch], cwd=root, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                pid = (root / 'pid').read_text().strip()
                self.assertEqual((root / f'prog.cc-{pid}/1.o').read_text(), 'stale\n')
                self.assertEqual([p.name for p in root.glob('prog.cc-*')], [f'prog.cc-{pid}'])
                self.assertEqual((root / 'prog').read_text(), 'lld\n')

    def test_notice_names_every_kind_of_change_to_the_llvm_tools(self):
        """Apache-2.0 4(b): the shipped NOTICE states that the tools are
        modified and where every modification lives, including the glue
        files compiled in place of LLVM's own."""
        notice = (Path(__file__).resolve().parents[1] / native_c.NOTICE_FILES['NOTICE']).read_text()
        flat = ' '.join(notice.split())
        self.assertIn('modified, relinked LLVM tools', flat)
        for where in ('cxx/patches/llvm', 'cxx/glue/llvm-support', 'cxx/glue/llvm-images'):
            self.assertIn(where, flat)
            self.assertTrue((Path(__file__).resolve().parents[1] / where).is_dir(), where)

    def test_rust_library_notice_is_copied_only_with_its_pinned_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            toolchain = Path(directory)
            env = {'ABSD_RUST_TOOLCHAIN': str(toolchain)}
            with self.assertRaisesRegex(native_c.Refused, 'unreadable'):
                native_c.rust_library_notice(env)
            path = toolchain / native_c.RUST_LIBRARY_NOTICE[0]
            path.parent.mkdir(parents=True)
            path.write_bytes(b'<html>another toolchain</html>\n')
            with self.assertRaisesRegex(native_c.Refused, 'digest differs'):
                native_c.rust_library_notice(env)

if __name__ == '__main__': unittest.main()
