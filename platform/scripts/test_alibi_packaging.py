#!/usr/bin/env python3
"""Actual catalog/composition/manual consumers; only unavailable products substituted."""
import importlib.util
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import operator_image as oi


class AlibiPackaging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([ROOT / 'scripts/stage-utils.sh'], check=True)
        subprocess.run([ROOT / 'scripts/render-man.sh'], check=True)

    def test_isolated_manual_prerequisites(self):
        for name in ('alibi', 'why'):
            with self.subTest(command=name):
                self.assertTrue((ROOT / 'manpages/cat1' / f'{name}.0').is_file())
        self.assertTrue((ROOT / 'target/absd-utils-source/man/authpath.1').is_file())

    def test_actual_catalog_and_composition_enforce_both_alias_bytes(self):
        self.assertIn('alibi', oi.NATIVE)
        self.assertNotIn('why', oi.NATIVE, 'alias must not require another Rust bin')
        self.assertEqual(oi.ALIASES['why'], 'alibi')
        with tempfile.TemporaryDirectory(prefix='absd-alibi-package-') as temp:
            root = Path(temp)
            for name in ('commands', 'ports'):
                (root / name).mkdir()
            shutil.copytree(ROOT / 'man', root / 'man')
            shutil.copytree(ROOT / 'manpages', root / 'manpages')
            shutil.copytree(ROOT / 'target/absd-utils-source', root / 'target/absd-utils-source')
            awk_notice = root / oi.AWK_NOTICE
            awk_notice.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / oi.AWK_NOTICE, awk_notice)
            products = {}
            for name in oi.command_names():
                directory = root / ('ports' if name in oi.PORTS else 'commands')
                data = ('substituted product ' + oi.ALIASES.get(name, name)).encode()
                if name in ('alibi', 'why') and os.environ.get('ABSD_ALIBI_BINARY'):
                    data = Path(os.environ['ABSD_ALIBI_BINARY']).read_bytes()
                (directory / name).write_bytes(data)
                products[name] = data
            cports = {n: products[n] for n in oi.PORTS if n not in oi.RUST_PORTS}
            with mock.patch.object(oi, 'c_ports_installed', return_value=cports), \
                    mock.patch.dict(os.environ, {'ABSD_HTTPS_DOCUMENT': '0'}):
                files = oi.system_files(root)
                installed = dict(files)
                self.assertEqual(len(files), len(installed), 'duplicate composition path')
                self.assertEqual(installed['/bin/alibi'], installed['/bin/why'])
                self.assertIn('/share/man/cat1/alibi.0', installed)
                self.assertIn('/share/man/cat1/why.0', installed)
                (root / 'commands/why').write_bytes(b'different command')
                with self.assertRaisesRegex(oi.Failed, 'why.*byte-identical'):
                    oi.system_files(root)
                (root / 'commands/why').write_bytes(products['why'])
                (root / 'commands/sh').write_bytes(b'different shell')
                with self.assertRaisesRegex(oi.Failed, 'sh.*byte-identical'):
                    oi.system_files(root)

    def test_alias_port_collision_is_refused_by_actual_inventory(self):
        spec = importlib.util.spec_from_file_location('alibi_inventory', ROOT / 'scripts/cmds-matrix.py')
        matrix = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(matrix)
        with tempfile.TemporaryDirectory(prefix='absd-alibi-collision-') as temp:
            root = Path(temp)
            (root / 'userland').mkdir()
            (root / 'sh/src').mkdir(parents=True)
            shutil.copyfile(ROOT / 'sh/src/lib.rs', root / 'sh/src/lib.rs')
            (root / 'userland/PORTS.tsv').write_text('\t'.join(['why'] * 7) + '\n')
            with mock.patch.object(matrix, 'SBASE', ['why']):
                with self.assertRaisesRegex(matrix.HostCheckFailed, 'why: a native command has the name'):
                    matrix.host_check(root)

    def test_build_recipe_installs_canonical_binary_and_copied_alias(self):
        recipe = (ROOT / 'scripts/prepare-and-build.sh').read_text()
        # One list, stripped once for each image selection.
        self.assertIn('for command in $image_commands; do', recipe)
        command_loop = re.search(r'^image_commands="(.+)"$', recipe, re.MULTILINE)
        self.assertIsNotNone(command_loop)
        self.assertIn('alibi', command_loop[1].split())
        # The alias is copied in each selection's command directory.
        self.assertIn('cp "$1/commands/alibi" "$1/commands/why"', recipe)
        spec = importlib.util.spec_from_file_location('alibi_demand', ROOT / 'scripts/userland-demand.py')
        demand = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(demand)
        self.assertEqual(demand.disposition('alibi', True), 'native-present')
        self.assertEqual(demand.disposition('why', True), 'native-present')
        spec = importlib.util.spec_from_file_location('alibi_receipt', ROOT / 'scripts/operator_build_receipt.py')
        receipt = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(receipt)
        self.assertIn('commands/alibi', receipt.required_outputs({}))
        self.assertIn('commands/why', receipt.required_outputs({}))


if __name__ == '__main__':
    unittest.main()
