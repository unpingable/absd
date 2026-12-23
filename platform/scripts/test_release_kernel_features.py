#!/usr/bin/env python3
"""Release paths never select the E24 headroom kernel feature.

The owner's E24 decision (2026-11-10) allows e24-headroom in private served
development builds only. Release and production-default builds must keep
today's kernel. Every release path reaches the kernel feature selection in
one of three ways, and each one is exercised here with a real make and a
fake kernel Makefile, never a compiler:

- operator_image.kernel_iso builds the boot image for release.py and the
  operator deployment;
- release_manifest.py records the features that a reconstruction replays;
- release.py itself must build kernels only through operator_image.

The probe runs on a copy of scripts/, so the same check can be pointed at
planted mutants. The
mutant tests are the negative controls: each one must report a violation.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
FEATURE = 'e24-headroom'
# Release-forbidden: the headroom switch and the test-only census.
FORBIDDEN = ('e24-headroom', 'e24-init-census', 'arm64-serial-stall-fixture', 'udev-experiment', 'fault-qualification')

PROBE = r'''
import json, pathlib, subprocess, sys, tempfile
overlay = sys.argv[1]
sys.path.insert(0, overlay)
import served_kernel, operator_image, release_manifest
import packaging_fixture
assert pathlib.Path(served_kernel.__file__).parent == pathlib.Path(overlay)
assert pathlib.Path(operator_image.__file__).parent == pathlib.Path(overlay)
out = {}
with tempfile.TemporaryDirectory() as d:
    d = pathlib.Path(d)
    (d / 'Makefile').write_text(
        'durable-iso:\n\t@printf "%s" "$(EXTERNAL_KERNEL_FEATURES)" > features.out\n'
        + packaging_fixture.stage_durable_isos(d, [(0, "net fsd served")]))
    # The release policy reads every named payload (relative to make -C).
    (d / 'worker.elf').write_bytes(b'\x7fELF fixture worker')
    for smp in (False, True):
        key = f'operator_image.kernel_iso smp={smp}'
        try:
            operator_image.kernel_iso(d, 0, 'worker.elf', options='net fsd served', work=d,
                                      operator_smp=smp, log=lambda *a: None)
            out[key] = (d / 'features.out').read_text()
        except subprocess.CalledProcessError as error:
            out[key] = 'REFUSED ' + error.output.decode(errors='replace').strip()
        (d / 'features.out').unlink(missing_ok=True)
    result = subprocess.run([*served_kernel.kernel_make(), '--no-print-directory', '-C', str(d),
                             'DURABLE_STEP=0', 'DURABLE_OPTIONS=net fsd served', 'durable-iso'],
                            capture_output=True, text=True)
    out['development kernel_make'] = (d / 'features.out').read_text() if result.returncode == 0 else 'REFUSED ' + result.stderr.strip()
out['release_manifest.KERNEL_MAKE'] = release_manifest.KERNEL_MAKE['EXTERNAL_KERNEL_FEATURES']
print(json.dumps(out))
'''


def overlay(directory, edits=None):
    """Copy scripts/ into `directory`, applying exact (file, old, new)
    edits; each old string must occur exactly once."""
    scripts = Path(directory) / 'scripts'
    shutil.copytree(ROOT, scripts, ignore=shutil.ignore_patterns('__pycache__'))
    root = scripts.parent
    (root / 'provenance').mkdir()
    (root / 'provenance/config.toml').write_bytes(
        b'[licence_policy]\noptional_packages = ["compat/dosbox/package.toml"]\n')
    (root / 'compat/dosbox').mkdir(parents=True)
    for name in ('package.toml', 'COPYING', 'SDL-COPYING'):
        shutil.copyfile(ROOT.parent / 'compat/dosbox' / name, root / 'compat/dosbox' / name)
    (root / 'tests/boot-artifacts-v1').mkdir(parents=True)
    shutil.copyfile(ROOT.parent / 'tests/boot-artifacts-v1/kernel.boot',
                    root / 'tests/boot-artifacts-v1/kernel.boot')
    for name, old, new in edits or ():
        path = scripts / name
        source = path.read_text()
        if source.count(old) != 1:
            raise AssertionError(f'mutant anchor not unique in {name}: {old!r}')
        path.write_text(source.replace(old, new))
    return scripts


def probe(directory):
    env = dict(os.environ)
    env.pop('ABSD_SERVED_FAULT_QUALIFICATION', None)
    env.update(ABSD_RELEASE_ID='dev', ABSD_LIFECYCLE_REHEARSAL='1', PROFILE='debug')
    result = subprocess.run([sys.executable, '-I', '-c', PROBE, str(directory)],
                            capture_output=True, text=True, env=env)
    if result.returncode:
        raise AssertionError(f'probe failed: {result.stderr[-2000:]}')
    return json.loads(result.stdout)


def release_py_violations(source):
    """release.py builds kernels only through operator_image.kernel_iso."""
    found = [token for token in ('kernel_make', 'served_kernel', 'EXTERNAL_KERNEL_FEATURES', 'durable-iso')
             if token in source]
    if not re.search(r'\boi\.kernel_iso\(', source):
        found.append('no oi.kernel_iso')
    return [f'release.py: {token}' for token in found]


def violations(directory):
    """Every release path whose effective kernel features include E24."""
    seen = probe(directory)
    bad = [f'{path}: {features}' for path, features in seen.items()
           if path != 'development kernel_make' and set(FORBIDDEN) & set(features.split(','))]
    bad += release_py_violations((Path(directory) / 'release.py').read_text())
    return bad, seen


# The candidate's development set already selects e24; the identity edit keeps
# the mutant lists uniform.
DEVELOPMENT_SELECTS_E24 = ('served_kernel.py', 'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom"\n',
                           'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom"\n')
RELEASE_SELECTS_E24 = ('served_kernel.py', 'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region"\n',
                       'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region,e24-headroom"\n')
RELEASE_SELECTS_CENSUS = ('served_kernel.py', 'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region"\n',
                          'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region,e24-init-census"\n')
RELEASE_SELECTS_STALL = ('served_kernel.py', 'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region"\n',
                         'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region,arm64-serial-stall-fixture"\n')
RELEASE_SELECTS_UDEV = ('served_kernel.py', 'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region"\n',
                        'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region,udev-experiment"\n')


class ReleaseKernelFeatures(unittest.TestCase):
    def test_dev_id_cannot_authorize_a_fixture_image(self):
        for feature in ('lifecycle-qemu-fixture', 'smp-operator-controls', 'contain-qemu-fixture',
                        'fault-qualification', 'test-init', 'host-fixture', 'runtime-memory-smp-test'):
            with self.subTest(feature=feature), tempfile.TemporaryDirectory() as directory:
                edit = ('served_kernel.py', 'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region"\n',
                        f'RELEASE_FEATURES = "frame-admission-v0,smp-operator,low-region,{feature}"\n')
                dev = ('served_kernel.py', 'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom"',
                       f'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom,{feature}"')
                seen = probe(overlay(directory, [edit, dev]))
                for key in ('operator_image.kernel_iso smp=False', 'development kernel_make'):
                    self.assertTrue(seen[key].startswith('REFUSED'), seen)
                    self.assertIn(feature, seen[key])

    def test_release_builds_and_manifest_include_smp_once(self):
        with tempfile.TemporaryDirectory() as directory:
            seen = probe(overlay(directory))
        for key, features in seen.items():
            if key != 'development kernel_make':
                self.assertEqual(features.split(',').count('smp-operator'), 1, key)

    def test_current_release_paths_do_not_select_e24(self):
        with tempfile.TemporaryDirectory() as directory:
            bad, seen = violations(overlay(directory))
        self.assertEqual(bad, [])
        self.assertEqual(len(seen), 4)
        for path, features in seen.items():
            with self.subTest(path=path):
                self.assertFalse(features.startswith('REFUSED'), features)
                self.assertIn('frame-admission-v0', features.split(','))

    def test_development_path_selects_e24(self):
        with tempfile.TemporaryDirectory() as directory:
            _, seen = violations(overlay(directory))
        self.assertIn(FEATURE, seen['development kernel_make'].split(','))

    def test_release_paths_hold_when_development_selects_e24(self):
        # The split itself: a development default with headroom leaves every
        # release path unchanged, and the development path really carries it.
        with tempfile.TemporaryDirectory() as directory:
            bad, seen = violations(overlay(directory, [DEVELOPMENT_SELECTS_E24]))
        self.assertEqual(bad, [])
        self.assertIn(FEATURE, seen['development kernel_make'].split(','))

    def test_negative_controls_are_detected(self):
        mutants = {
            'operator image uses the development set': [
                DEVELOPMENT_SELECTS_E24,
                ('operator_image.py', '*kernel_make(release=True)', '*kernel_make()')],
            'manifest records the development set': [
                DEVELOPMENT_SELECTS_E24,
                ('release_manifest.py', 'import RELEASE_FEATURES as', 'import DEVELOPMENT_FEATURES as')],
            'release set selects e24': [RELEASE_SELECTS_E24],
            'release set selects e24 and the refusal is removed': [
                RELEASE_SELECTS_E24,
                ('served_kernel.py', '("e24-headroom", *POLICY_FORBIDDEN)', 'POLICY_FORBIDDEN')],
            'release set selects the census': [RELEASE_SELECTS_CENSUS],
            'release set selects the ARM stall fixture': [RELEASE_SELECTS_STALL],
            'release set selects the udev experiment': [RELEASE_SELECTS_UDEV],
            **{f'release set selects {name} and both refusals are removed': [
                edit, ('served_kernel.py', f'"{name}",', '')]
               for name, edit in [('e24-init-census', RELEASE_SELECTS_CENSUS),
                                  ('arm64-serial-stall-fixture', RELEASE_SELECTS_STALL),
                                  ('udev-experiment', RELEASE_SELECTS_UDEV)]},
            'release.py builds the kernel itself': [
                ('release.py', 'iso = oi.kernel_iso(kernel, 4,',
                 'kernel_make(release=True); iso = oi.kernel_iso(kernel, 4,')],
        }
        for label, edits in mutants.items():
            with self.subTest(mutant=label), tempfile.TemporaryDirectory() as directory:
                bad, _ = violations(overlay(directory, edits))
                self.assertNotEqual(bad, [], label)

    def test_policy_refuses_the_census_in_either_set(self):
        dev_census = ('served_kernel.py', 'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom"\n',
                      'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom,e24-init-census"\n')
        with tempfile.TemporaryDirectory() as directory:
            _, seen = violations(overlay(directory, [dev_census]))
        self.assertTrue(seen['development kernel_make'].startswith('REFUSED'), seen)
        self.assertIn('e24-init-census', seen['development kernel_make'])
        with tempfile.TemporaryDirectory() as directory:
            _, seen = violations(overlay(directory, [RELEASE_SELECTS_CENSUS]))
        for smp in (False, True):
            self.assertTrue(seen[f'operator_image.kernel_iso smp={smp}'].startswith('REFUSED'), seen)

    def test_policy_refuses_the_arm_stall_fixture_in_either_set(self):
        dev_stall = ('served_kernel.py', 'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom"\n',
                     'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom,arm64-serial-stall-fixture"\n')
        with tempfile.TemporaryDirectory() as directory:
            _, seen = violations(overlay(directory, [dev_stall]))
        self.assertTrue(seen['development kernel_make'].startswith('REFUSED'), seen)
        with tempfile.TemporaryDirectory() as directory:
            _, seen = violations(overlay(directory, [RELEASE_SELECTS_STALL]))
        for smp in (False, True):
            self.assertTrue(seen[f'operator_image.kernel_iso smp={smp}'].startswith('REFUSED'), seen)

    def test_policy_refuses_the_udev_experiment_in_either_set(self):
        dev_udev = ('served_kernel.py', 'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom"\n',
                    'DEVELOPMENT_FEATURES = "frame-admission-v0,e24-headroom,udev-experiment"\n')
        with tempfile.TemporaryDirectory() as directory:
            _, seen = violations(overlay(directory, [dev_udev]))
        self.assertTrue(seen['development kernel_make'].startswith('REFUSED'), seen)
        self.assertIn('udev-experiment', seen['development kernel_make'])
        with tempfile.TemporaryDirectory() as directory:
            _, seen = violations(overlay(directory, [RELEASE_SELECTS_UDEV]))
        for smp in (False, True):
            self.assertTrue(seen[f'operator_image.kernel_iso smp={smp}'].startswith('REFUSED'), seen)

    def test_release_refuses_e24_even_when_named_in_the_set(self):
        # The policy's own refusal: with the release set mutated to include
        # e24, the operator path is refused before make runs.
        with tempfile.TemporaryDirectory() as directory:
            _, seen = violations(overlay(directory, [RELEASE_SELECTS_E24]))
        for smp in (False, True):
            self.assertTrue(seen[f'operator_image.kernel_iso smp={smp}'].startswith('REFUSED'))


if __name__ == '__main__':
    unittest.main()
