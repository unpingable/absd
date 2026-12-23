#!/usr/bin/env python3
"""Host contracts for the independent Doom media recipe."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

SPEC = importlib.util.spec_from_file_location(
    "doom_media", Path(__file__).with_name("doom-media.py"))
recipe = importlib.util.module_from_spec(SPEC) if SPEC.loader is not None else None
SPEC.loader.exec_module(recipe)


class DoomMediaTest(unittest.TestCase):
    def test_freedoom_is_data_and_carries_exact_upstream_notice(self):
        wad = b"IWAD" + bytes(32)
        licence = b"upstream licence text\n"
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "release.zip"
            with zipfile.ZipFile(source, "w") as archive:
                archive.writestr("freedoom-0.13.0/freedoom1.wad", wad)
                archive.writestr("freedoom-0.13.0/COPYING.txt", licence)
                archive.writestr("freedoom-0.13.0/freedoom2.wad", b"outside this package")
            with patch.object(recipe, "FREEDOOM_ZIP", recipe.digest(source)), \
                    patch.object(recipe, "FREEDOOM_WAD", recipe.sha256(wad)):
                files = recipe.freedoom_payload(source)
                self.assertEqual(files, {
                    "share/freedoom/freedoom1.wad": wad,
                    "share/licenses/freedoom/COPYING.txt": licence,
                })
                first = Path(temporary) / "first.tgz"
                second = Path(temporary) / "second.tgz"
                recipe.write_data(first, files)
                recipe.write_data(second, files)
                self.assertEqual(first.read_bytes(), second.read_bytes())

            with self.assertRaisesRegex(ValueError, "Freedoom release SHA-256"):
                recipe.freedoom_payload(source)
            with patch.object(recipe, "FREEDOOM_ZIP", recipe.digest(source)):
                with self.assertRaisesRegex(ValueError, "Freedoom IWAD SHA-256"):
                    recipe.freedoom_payload(source)

    def test_linkage_notice_names_source_and_effective_gpl_version(self):
        text = recipe.linkage_notice("a" * 64, "b" * 64, "c" * 64)
        for required in ("GPL-3.0", "GPL-2.0", "Apache-2.0", "statically linked",
                         "doom-source.tar.gz", "a" * 64, "b" * 64, "c" * 64):
            self.assertIn(required, text)


if __name__ == "__main__":
    unittest.main()
