#!/usr/bin/env python3
"""Module additions must enter the actual-source composition copy."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('composition',Path(__file__).resolve().parents[1]/'test-plain-input-session-composition.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Closure(unittest.TestCase):
    def test_new_transitive_module_and_path_are_copied(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);src=root/'src';src.mkdir()
            (src/'lib.rs').write_text('mod fresh;\n#[path="other.rs"]\nmod alias;\n')
            (src/'fresh.rs').write_text('pub mod child;\n')
            (src/'fresh').mkdir();(src/'fresh/child.rs').write_text('// newly added dependency\n')
            (src/'other.rs').write_text('// path attribute\n')
            old=m.ROOT;m.ROOT=root
            try: hashes=m.copy_sources(root/'copy',['src/lib.rs'])
            finally:m.ROOT=old
            self.assertEqual(set(hashes),{'src/lib.rs','src/fresh.rs','src/fresh/child.rs','src/other.rs'})
            self.assertEqual((root/'copy/src/fresh/child.rs').read_bytes(),(src/'fresh/child.rs').read_bytes())

    def test_missing_declared_module_refuses(self):
        with tempfile.TemporaryDirectory() as work:
            p=Path(work)/'lib.rs';p.write_text('mod absent;\n')
            with self.assertRaisesRegex(ValueError,'unresolved module'):m.declared_modules(p)

if __name__=='__main__':unittest.main()
