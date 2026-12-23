#!/usr/bin/env python3
"""#185: each refusal of check-physical-suite-kernel.sh fires on a real ISO.

The ISOs and ELFs are disposable inspection fixtures (never booted), packaged
by boot_iso.py with bound sidecars; the script under test is the one
physical-iso-gate.sh calls. The shared bound-kernel check and the gates'
case-ISO step are exercised on the same fixtures.
"""
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('profile', ROOT / 'scripts/check-init-profile.py')
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)
fixture_spec = importlib.util.spec_from_file_location('catalog_fixture', ROOT / 'scripts/init_catalog_fixture.py')
catalog_fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(catalog_fixture)
boot_spec = importlib.util.spec_from_file_location('boot_fixture', ROOT / 'scripts/test_boot_kernel.py')
boot_fixture = importlib.util.module_from_spec(boot_spec)
boot_spec.loader.exec_module(boot_fixture)
# Multiboot2 fixture with full DWARF (boot_iso.py refuses anything else); the
# tag strings ride in a loaded .rodata.
LINKER = boot_fixture.LINKER.replace(' .text : { *(.text) } :code', ' .text : { *(.text) } :code\n .rodata : { *(.rodata) } :code')

BANNER = 'BLOCK WRITES DISABLED: read-only build'
TEST_IDENTITIES = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1', 'ABSD_RT_FIXTURE_V1',
                   'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1']
FAMILIES = [profile.FPU_VERDICT, profile.RT_FIXTURE, profile.HOSTILE_VERDICT, profile.SMP_SCENARIO,
            profile.MACHINE_SCENARIO, profile.SUITE_SCENARIO, profile.KERNEL_SUITE_VERDICT, profile.C1_TRIGGERS, profile.U1_FAULTS, profile.CATALOG_SUITE_PROGRAMS, profile.FUZZ_SCENARIO,
            profile.FUZZ_VERDICT, profile.SMP_STOPPED_WAKE_FIXTURE,
            profile.SMP_CREATED_STOP_FIXTURE, profile.SMP_LIFECYCLE_DRAIN_FIXTURE,
            profile.SMP_LIFECYCLE_ASSEMBLY_FIXTURE, profile.SMP_AP_BACKEND_FIXTURE,
            profile.SMP_PRIVATE_VERDICT]
GOOD_TAGS = TEST_IDENTITIES + ['ABSD_TEST_SCENARIOS_V7'] + [tag.decode() for family in FAMILIES for tag in family] + [BANNER]
MENU = ['set timeout=10',
        'menuentry "survey" {', '  multiboot2 /boot/absd-kernel survey halt-on-exit', '}',
        'menuentry "suite" {', '  multiboot2 /boot/absd-suite-kernel suite halt-on-exit', '}',
        'menuentry "fault" {', '  multiboot2 /boot/absd-kernel kernel-fault-test halt-on-exit', '}']


class Fixtures(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def elf(self, name, tags):
        source = self.root / (name + '.s')
        extra = (catalog_fixture.catalog_asm(profile) if 'ABSD_INIT_SCENARIO_TEST_V7' in tags
                 else catalog_fixture.production_asm(profile) if 'ABSD_INIT_PRODUCTION_V1' in tags else '')
        if 'ABSD_TEST_SCENARIOS_V7' in tags:
            tags = [tag for tag in tags if tag != 'ABSD_TEST_SCENARIOS_V7']
            extra = '.section .absd_test_scenarios,"a"\n.asciz "ABSD_TEST_SCENARIOS_V7"\n' + extra
        source.write_text(boot_fixture.ASSEMBLY + '.section .rodata,"a"\n' +
                          ''.join(f'.asciz "{tag}"\n' for tag in tags) + extra)
        (self.root / 'fixture.ld').write_text(LINKER)
        target = self.root / name
        subprocess.run(['as', '--64', '-g', str(source), '-o', str(target) + '.o'], check=True)
        subprocess.run(['ld', '-T', str(self.root / 'fixture.ld'), str(target) + '.o', '-o', str(target)], check=True)
        return target

    def iso(self, name, suite=None, menu=MENU):
        tree = self.root / (name + '-tree')
        (tree / 'boot/grub').mkdir(parents=True)
        (tree / 'boot/grub/grub.cfg').write_text('\n'.join(menu) + '\n')
        (tree / 'boot/absd-kernel').write_bytes(self.elf(name + '-production', [BANNER]).read_bytes())
        if suite is not None:
            (tree / 'boot/absd-suite-kernel').write_bytes(suite.read_bytes())
        image = self.root / (name + '.iso')
        subprocess.run([sys.executable, '-I', str(ROOT / 'scripts/boot_iso.py'), '-o', str(image), str(tree)],
                       check=True, capture_output=True)
        return image

    def gate(self, image, built):
        return subprocess.run(['sh', 'scripts/check-physical-suite-kernel.sh', str(image), str(built)],
                              cwd=ROOT, capture_output=True, text=True)

    def refuses(self, image, built, reason):
        result = self.gate(image, built)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(reason, result.stderr)


class SuiteGate(Fixtures):
    def test_good_iso_accepted(self):
        built = self.elf('suite', GOOD_TAGS)
        result = self.gate(self.iso('good', built), built)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('1 suite entries use it', result.stdout)

    def test_missing_suite_kernel_refused(self):
        built = self.elf('suite', GOOD_TAGS)
        self.refuses(self.iso('missing'), built, 'missing')

    def test_different_bytes_refused(self):
        built = self.elf('suite', GOOD_TAGS)
        other = self.elf('other', GOOD_TAGS + ['different build'])
        self.refuses(self.iso('differs', other), built, 'differs from')

    def test_missing_banner_refused(self):
        plain = self.elf('plain', [t for t in GOOD_TAGS if t != BANNER])
        self.refuses(self.iso('banner', plain), plain, 'read-only banner')

    def test_write_capable_refused_despite_banner(self):
        for index, marker in enumerate(['ATA DMA first-complete write']):
            with self.subTest(marker=marker):
                writable = self.elf(f'writable-{index}', GOOD_TAGS + [marker])
                self.refuses(self.iso(f'writable-{index}', writable), writable, 'write-capable')

    def test_production_profile_refused(self):
        production = self.elf('production', ['ABSD_INIT_PRODUCTION_V1', BANNER])
        self.refuses(self.iso('production', production), production, 'not the test-init profile')

    def test_suite_entry_on_production_kernel_refused(self):
        built = self.elf('suite', GOOD_TAGS)
        menu = [line.replace('/boot/absd-suite-kernel suite', '/boot/absd-kernel suite') for line in MENU]
        menu += ['menuentry "suite2" {', '  multiboot2 /boot/absd-suite-kernel suite halt-on-exit', '}']
        self.refuses(self.iso('wrong-entry', built, menu), built, 'does not use /boot/absd-suite-kernel')

    def test_non_suite_entry_on_suite_kernel_refused(self):
        built = self.elf('suite', GOOD_TAGS)
        menu = MENU + ['menuentry "x" {', '  multiboot2 /boot/absd-suite-kernel survey halt-on-exit', '}']
        self.refuses(self.iso('stray', built, menu), built, 'non-suite entry')

    def test_tab_separated_entries_are_classified(self):
        built = self.elf('suite', GOOD_TAGS)
        cases = [
            ('tab-other-kernel', '  multiboot2 /boot/other-kernel\tsuite halt-on-exit', 'unclassifiable'),
            ('tab-suite-on-production', '\tmultiboot2\t/boot/absd-kernel\tsuite halt-on-exit',
             'does not use /boot/absd-suite-kernel'),
            ('tab-nonsuite-on-suite', 'multiboot2\t/boot/absd-suite-kernel\tsurvey halt-on-exit',
             'non-suite entry'),
            ('tab-production-no-halt', '\tmultiboot2\t/boot/absd-kernel\tsurvey', 'lacks halt-on-exit'),
            ('tab-suite-no-halt', '\tmultiboot2\t/boot/absd-suite-kernel\tsuite', 'lacks halt-on-exit'),
            ('other-loader', '  linux /boot/absd-suite-kernel suite', 'unclassifiable'),
            ('short', '  multiboot2 /boot/absd-kernel', 'unclassifiable'),
        ]
        for name, line, reason in cases:
            with self.subTest(name=name):
                menu = MENU + ['menuentry "x" {', line, '}']
                self.refuses(self.iso(name, built, menu), built, reason)
        good = [line.replace('  multiboot2 /boot/absd-suite-kernel suite halt-on-exit',
                             '\tmultiboot2\t/boot/absd-suite-kernel\tsuite\thalt-on-exit') for line in MENU]
        result = self.gate(self.iso('tab-good', built, good), built)
        self.assertEqual(result.returncode, 0, result.stderr)


class BoundIsoKernel(Fixtures):
    """scripts/check-iso-boot-kernel.sh and the gates' case-ISO build step."""

    def check(self, image, name, built):
        out = self.root / f'{image.name}.{name}.extracted'
        return subprocess.run(['sh', 'scripts/check-iso-boot-kernel.sh', str(image), name, str(built), str(out)],
                              cwd=ROOT, capture_output=True, text=True), out

    def test_bound_iso_verifies_and_mismatched_sidecar_refuses(self):
        built = self.elf('suite', GOOD_TAGS)
        image = self.iso('bound', built)
        result, out = self.check(image, 'absd-suite-kernel', built)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(out.stat().st_size, built.stat().st_size)  # the stripped boot copy
        production = self.root / 'bound-production'
        result, _ = self.check(image, 'absd-kernel', production)
        self.assertEqual(result.returncode, 0, result.stderr)
        # Sidecars of a different build, then a correct full ELF with a foreign record.
        other = self.iso('other', self.elf('other', GOOD_TAGS + ['different build']))
        for suffix, reason in (('.suite-kernel.json', 'boot-artifact record mismatch'),
                               ('.suite-kernel.debug', 'boot kernel refused')):
            with self.subTest(sidecar=suffix):
                saved = Path(str(image) + suffix).read_bytes()
                shutil.copyfile(str(other) + suffix, str(image) + suffix)
                result, _ = self.check(image, 'absd-suite-kernel', built)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('does not match its bound debug artifact', result.stderr)
                self.assertIn(reason, result.stderr)
                Path(str(image) + suffix).write_bytes(saved)
        Path(str(image) + '.suite-kernel.json').unlink()
        result, _ = self.check(image, 'absd-suite-kernel', built)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('lacks bound sidecars', result.stderr)

    def test_bound_debug_must_be_the_built_kernel(self):
        built = self.elf('suite', GOOD_TAGS)
        other = self.elf('other', GOOD_TAGS + ['different build'])
        result, _ = self.check(self.iso('foreign', other), 'absd-suite-kernel', built)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('full debug artifact differs from', result.stderr)

    def case_step(self, script, source, tree, image):
        text = (ROOT / 'scripts' / script).read_text()
        body = text[text.index('build_iso() {'):]
        body = body[:body.index('\n}\n') + 3]
        harness = (f'set -eu\nboot_iso_tool={ROOT / "scripts/boot_iso.py"}\niso=$1\n'
                   'die() { echo "GATE FAILED: $*" >&2; exit 1; }\n'
                   f'{body}build_iso "$2" "$3"\necho REACHED\n')
        return subprocess.run(['sh', '-c', harness, 'sh', str(source), str(image), str(tree)],
                              capture_output=True, text=True)

    def test_case_iso_boots_the_source_iso_kernel_byte_for_byte(self):
        built = self.elf('suite', GOOD_TAGS)
        source = self.iso('source', built)
        result, kernel = self.check(source, 'absd-kernel', self.root / 'source-production')
        self.assertEqual(result.returncode, 0, result.stderr)
        for script in ('physical-iso-gate.sh', 'survey-gate.sh'):
            with self.subTest(script=script):
                tree = self.root / f'{script}-case'
                (tree / 'boot/grub').mkdir(parents=True)
                (tree / 'boot/grub/grub.cfg').write_text('set timeout=0\n')
                shutil.copyfile(kernel, tree / 'boot/absd-kernel')
                image = self.root / f'{script}-case.iso'
                result = self.case_step(script, source, tree, image)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('REACHED', result.stdout)
                again, extracted = self.check(image, 'absd-kernel', self.root / 'source-production')
                self.assertEqual(again.returncode, 0, again.stderr)
                self.assertEqual(extracted.read_bytes(), kernel.read_bytes())
                # A stripped kernel the source ISO's sidecars do not bind: visible refusal.
                subprocess.run(['objcopy', '--strip-debug', str(built), str(tree / 'boot/absd-kernel')], check=True)
                refused = self.root / f'{script}-refused.iso'
                result = self.case_step(script, source, tree, refused)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('REACHED', result.stdout)
                self.assertIn('boot ISO refused', result.stderr)
                self.assertIn('GATE FAILED: boot ISO step failed', result.stderr)


if __name__ == '__main__':
    unittest.main()
