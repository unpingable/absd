"""Pinned private toolchain bytes enter the ordinary release layout."""
from pathlib import Path
import hashlib
import io
import tarfile
import tempfile
import unittest
from unittest import mock
import native_c
import operator_image as oi
import release_record


class NativeC(unittest.TestCase):
    def test_real_release_layout_is_opt_in_and_changed_materials_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'relink/bin').mkdir(parents=True)
            (root / 'guest').mkdir()
            (root / 'operator').mkdir()
            (root / 'operator/cc').write_bytes(b'#!/bin/sh\necho cc\n')
            (root / 'operator/cc1.rsp').write_bytes(b'-O0\n')
            materials = {'relink/BUILT-FROM': b'receipt\n'}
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
            with mock.patch.object(native_c, 'PINS', pins):
                installed = dict(native_c.files(root, root))
                self.assertEqual(installed['/share/absd-clang/include/stdio.h'], b'header bytes\n')
                self.assertEqual(installed['/share/absd-clang/bin/llc'], b'tool-llc')
                self.assertEqual(installed['/bin/cc'], b'#!/bin/sh\necho cc\n')
                self.assertEqual(installed['/share/absd-clang/BUILT-FROM'], b'receipt\n')
                self.assertIn(b'Picolibc #121 distribution HOLD', installed['/share/absd-clang/NOT-FOR-PUBLICATION'])
                self.assertIn('/share/absd-clang/NOTICE', installed)
                self.assertIn('/share/absd-clang/notices/llvm/LICENSE.TXT', installed)
                self.assertIn('/share/absd-clang/notices/compiler-rt/COPYING.compiler-rt', installed)
                self.assertIn('/share/absd-clang/notices/picolibc/COPYING.picolibc', installed)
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
                    with mock.patch.dict('os.environ', {'ABSD_NATIVE_C_TOOLCHAIN': str(root)}):
                        layout = dict(release_record.release_layout(oi.system_files(root), 'native-dev'))
                self.assertEqual(layout['/releases/native-dev/bin/cc'], installed['/bin/cc'])
                self.assertEqual(layout['/releases/native-dev/share/absd-clang/bin/lld'], b'tool-lld')
                self.assertIn('/releases/native-dev/share/man/cat1/cc.0', layout)
                self.assertIn(b'cc(1)', layout['/releases/native-dev/share/man/whatis'])
                self.assertEqual(set(layout) - set(disabled),
                                 {'/releases/native-dev' + path for path in installed} |
                                 {'/releases/native-dev/share/man/cat1/cc.0'})
                (root / 'relink/bin/llc.stripped').write_bytes(b'changed')
                with self.assertRaisesRegex(native_c.Refused, 'llc.stripped.*digest'):
                    native_c.files(root, root)

if __name__ == '__main__': unittest.main()
