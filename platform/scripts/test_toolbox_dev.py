"""The developer-userland tools must be built by the userland pipeline with
host cases, usage-error cases and manuals, and installed in the operator image
(PORTS.tsv and operator_image PORTS)."""
from pathlib import Path
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('operator_image', ROOT / 'scripts/operator_image.py')
oi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oi)
TRANCHE = ('comm', 'cksum', 'expr', 'split', 'strings')


class DeveloperTranche(unittest.TestCase):
    def test_tranche_is_built_cased_and_documented(self):
        utils = next(line.split()[2:] for line in (ROOT / 'userland/Makefile').read_text().splitlines()
                     if line.startswith('UTILS := '))
        cases = [line.split('\t') for line in (ROOT / 'userland/cases.tsv').read_text().splitlines()
                 if line and not line.startswith('#')]
        for name in TRANCHE:
            with self.subTest(command=name):
                self.assertIn(name, utils)
                self.assertTrue((ROOT / f'man/{name}.1').is_file())
                ids = [row[0] for row in cases if row[1] == name]
                self.assertGreaterEqual(len(ids), 3)
                statuses = []
                for case_id in ids:
                    pin = ROOT / 'userland/expected' / case_id
                    self.assertTrue(pin.is_file(), case_id)
                    statuses.append(pin.read_text(errors='replace').splitlines()[0])
                self.assertIn('status 0', statuses)
                self.assertTrue(any(s != 'status 0' for s in statuses), 'needs an error case')

    def test_patch_is_built_cased_and_staged(self):
        utils = next(line.split()[2:] for line in (ROOT / 'userland/Makefile').read_text().splitlines()
                     if line.startswith('UTILS := '))
        self.assertIn('patch', utils)
        self.assertTrue((ROOT / 'man/patch.1').is_file())
        for name in ('patch.c', 'patch.patch', 'LICENSE', 'SOURCE.json'):
            self.assertTrue((ROOT / 'userland/patch' / name).is_file(), name)
        pins = {cid: (ROOT / 'userland/expected' / cid).read_text(errors='replace')
                for cid in ('patch-traversal', 'patch-absolute', 'patch-delete-mismatch', 'patch-hunk-fails')}
        self.assertTrue(pins['patch-traversal'].startswith('status 2\n') and '--- files' not in pins['patch-traversal'])
        self.assertTrue(pins['patch-absolute'].startswith('status 2\n') and '--- files' not in pins['patch-absolute'])
        self.assertTrue(pins['patch-delete-mismatch'].startswith('status 1\n') and '--- files' not in pins['patch-delete-mismatch'])
        self.assertTrue(pins['patch-hunk-fails'].startswith('status 1\n') and '--- files' not in pins['patch-hunk-fails'])
        # Review round 1: aliases refused before any write; interior context allows an
        # offset; a date is read only within its own line.
        for cid in ('patch-alias-dot', 'patch-alias-slash'):
            pin = (ROOT / 'userland/expected' / cid).read_text()
            self.assertTrue(pin.startswith('status 2\n') and 'patched twice' in pin and '--- files' not in pin, cid)
        for cid in ('patch-interior-context', 'patch-date-next-line'):
            pin = (ROOT / 'userland/expected' / cid).read_text()
            self.assertTrue(pin.startswith('status 0\n') and '--- files' in pin, cid)

    def test_tab_tools_are_built_cased_and_keep_whitespace(self):
        utils = next(line.split()[2:] for line in (ROOT / 'userland/Makefile').read_text().splitlines()
                     if line.startswith('UTILS := '))
        for name in ('expand', 'unexpand'):
            with self.subTest(command=name):
                self.assertIn(name, utils)
                self.assertTrue((ROOT / f'man/{name}.1').is_file())
                self.assertTrue((ROOT / 'userland/expected' / f'{name}-bad-option').is_file())
        # unexpand-last-stop.patch: the tab after "c" survives.
        pin = (ROOT / 'userland/expected/unexpand-past-last-stop').read_text()
        self.assertIn('c\td\n', pin)
        # Review round 1: separate parser, leading-blank mode past the last stop.
        self.assertIn('empty field in tablist', (ROOT / 'userland/expected/unexpand-empty-field').read_text())
        lead = (ROOT / 'userland/expected/unexpand-past-last-stop-leading').read_text()
        self.assertTrue(lead.startswith('status 0\n') and '\t\t\tx\n' in lead, lead)

    def test_tranche_is_installed_in_the_operator_image(self):
        rows = [line.split('\t') for line in (ROOT / 'userland/PORTS.tsv').read_text().splitlines()
                if line and not line.startswith('#')]
        names = {row[0]: row for row in rows}
        for name in TRANCHE:
            with self.subTest(command=name):
                self.assertIn(name, oi.PORTS)
                self.assertEqual(names[name][1:4], ['sbase-0.1', f'{name}.c', f'absd/{name}'])

    def test_tab_tools_are_installed_in_the_operator_image(self):
        rows = {line.split('\t')[0]: line.split('\t') for line in (ROOT / 'userland/PORTS.tsv').read_text().splitlines()
                if line and not line.startswith('#')}
        for name in ('expand', 'unexpand', 'join', 'xargs', 'env'):
            with self.subTest(command=name):
                self.assertIn(name, oi.PORTS)
                self.assertEqual(rows[name][1:4], ['sbase-0.1', f'{name}.c', f'absd/{name}'])

    def test_patch_is_installed_in_the_operator_image(self):
        rows = {line.split('\t')[0]: line.split('\t') for line in (ROOT / 'userland/PORTS.tsv').read_text().splitlines()
                if line and not line.startswith('#')}
        self.assertIn('patch', oi.PORTS)
        self.assertEqual(rows['patch'][1:4], ['toybox-0.8.15', 'toys/posix/patch.c', 'absd/patch'])

    def test_join_is_built_cased_and_pairs_sorted_input(self):
        utils = next(line.split()[2:] for line in (ROOT / 'userland/Makefile').read_text().splitlines()
                     if line.startswith('UTILS := '))
        self.assertIn('join', utils)
        self.assertTrue((ROOT / 'man/join.1').is_file())
        self.assertTrue((ROOT / 'userland/patches/join-merge.patch').is_file())
        pin = lambda cid: (ROOT / 'userland/expected' / cid).read_text()
        self.assertTrue(pin('join-bad-option').startswith('status 1\n'))
        # join-merge.patch: byte order with -t, the tail after a matched group,
        # -o/-e on unpaired lines, no trailing separator.
        self.assertIn('ab0:2:x\n', pin('join-colon-prefix'))
        self.assertIn('lib/libm.a 5555\n', pin('join-unpaired-both'))
        self.assertIn('lib/libm.a 5555\n', pin('join-only-second'))
        self.assertIn('bin/cc 2222 -\nbin/make 3333 9999\nlib/libc.a 4444 4444\nlib/libm.a - 5555\n',
                      pin('join-outlist-missing'))
        self.assertIn('\nbin/cat 1111\nbin/make 3333\n', pin('join-key-only'))

    def test_xargs_and_env_run_commands_through_the_spawn_unit(self):
        utils = next(line.split()[2:] for line in (ROOT / 'userland/Makefile').read_text().splitlines()
                     if line.startswith('UTILS := '))
        pin = lambda cid: (ROOT / 'userland/expected' / cid).read_text()
        for name in ('xargs', 'env'):
            with self.subTest(command=name):
                self.assertIn(name, utils)
                self.assertTrue((ROOT / f'man/{name}.1').is_file())
                patch = (ROOT / f'userland/patches/{name}-spawn.patch').read_text()
                # The patch replaces exec with the unit; no fork, exec or wait remains.
                self.assertIn('+#include "absd_spawn.h"', patch)
                self.assertIn('absd_spawn_program_run(&program, q)', patch)
                added = [line for line in patch.splitlines() if line.startswith('+')]
                self.assertFalse([line for line in added if any(k in line for k in ('fork(', 'execvp(', 'wait('))])
                self.assertTrue(pin(f'{name}-bad-option').startswith('status 1\n'))
                self.assertTrue(pin(f'{name}-not-found').startswith('status 127\n'))
                self.assertIn(': not found\n', pin(f'{name}-not-found'))
                self.assertTrue(pin(f'{name}-not-image').startswith('status 126\n'))
                # A search failure other than not found is not 127: xargs 125, env 126.
                self.assertTrue(pin(f'{name}-name-too-long').startswith(
                    'status %d\n' % {'xargs': 125, 'env': 126}[name]))
                self.assertIn(': File name too long\n', pin(f'{name}-name-too-long'))
        # A batch holds 32 arguments after argv[0] (the runtime's bound; argv[0]
        # is the path, delivered as the program name).
        self.assertIn('echo 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32\n'
                      'echo 33 34 35 36 37 38 39 40\n', pin('xargs-batch-limit'))
        self.assertTrue(pin('xargs-too-long').startswith('status 1\n--- stdout\n--- stderr\n'))
        self.assertTrue(pin('xargs-status-123').startswith('status 123\n'))
        self.assertIn('<c d>\n<e f>\n<g h>\n', pin('xargs-quoting'))
        self.assertEqual(pin('env-replace'), 'status 0\n--- stdout\nA=2\n--- stderr\n')
        self.assertEqual(pin('env-status'), 'status 7\n--- stdout\nstatus-child\n--- stderr\n')
        # The PATH search found a regular file it could not start (126), not nothing (127).
        self.assertTrue(pin('env-path-search').startswith('status 126\n'))

    def test_expr_refuses_overflow(self):
        rows = [line.split('\t') for line in (ROOT / 'userland/cases.tsv').read_text().splitlines()
                if line.startswith('expr-overflow')]
        self.assertTrue(rows)
        for row in rows:
            with self.subTest(case=row[0]):
                pin = (ROOT / 'userland/expected' / row[0]).read_text()
                self.assertTrue(pin.startswith('status 2\n'), pin)
                self.assertIn('overflow', pin)

    def test_expr_literal_range(self):
        # sbase strtonum refuses ERANGE literals; LLONG_MIN itself is accepted.
        for case_id, status in (('expr-literal-too-large', 2), ('expr-literal-too-small', 2), ('expr-literal-min', 0)):
            with self.subTest(case=case_id):
                pin = (ROOT / 'userland/expected' / case_id).read_text()
                self.assertTrue(pin.startswith(f'status {status}\n'), pin)
        self.assertIn('-9223372036854775808\n', (ROOT / 'userland/expected/expr-literal-min').read_text())

    def test_split_names_exhausted_suffixes(self):
        pin = (ROOT / 'userland/expected/split-suffix-exhausted').read_text(errors='replace')
        self.assertTrue(pin.startswith('status 1\n'), pin)
        self.assertIn('too many output files for a 1-letter suffix', pin)
        self.assertNotIn('Success', pin)


if __name__ == '__main__':
    unittest.main()
