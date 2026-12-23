#!/usr/bin/env python3
"""Check cross-references in each shipped manual composition."""
from itertools import product
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ssh_absd

ROOT = Path(__file__).resolve().parent.parent
PAGE = re.compile(r'/share/man/cat([1-9])/([^/]+)\.0')
REFERENCE = re.compile(r'([a-zA-Z0-9_.+-]+)\(([1-9])\)')


class ManualReferences(unittest.TestCase):
    def test_reference_targets_are_installed(self):
        for native_c, private_fetch in product((False, True), repeat=2):
            with self.subTest(native_c=native_c, private_https_fetch=private_fetch):
                files = ssh_absd.manual(ROOT, native_c=native_c, private_https_fetch=private_fetch)
                pages = {(m[2], m[1]): data for path, data in files if (m := PAGE.fullmatch(path))}
                references = 0
                missing = []
                for (name, section), page in pages.items():
                    # The renderer's title and footer repeat the uppercased page
                    # name. Everything between them is the page body.
                    for number, line in enumerate(page.decode('ascii').strip().splitlines()[1:-1], 2):
                        for target in REFERENCE.findall(line):
                            references += 1
                            if not pages.get(target, b'').strip():
                                missing.append(f'{name}({section}):{number} -> {target[0]}({target[1]})')
                self.assertGreater(references, 0, 'no manual references found')
                self.assertFalse(missing, '\n' + '\n'.join(missing))


if __name__ == '__main__':
    unittest.main()
