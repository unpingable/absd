#!/usr/bin/env python3
"""Landing-gate freshness check against synthetic kernel/platform git trees."""
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'identity', Path(__file__).with_name('check-init-headroom-identity.py'))
identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(identity)
spec = importlib.util.spec_from_file_location(
    'generator', Path(__file__).with_name('generate-init-headroom.py'))
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)

RECORD = 'budgets/served-init-headroom.toml'
CHECKER = Path(__file__).with_name('check-init-headroom-identity.py')
OVERRIDES = ('ABSD_FSD_ACCOUNTED', 'EXTERNAL_KERNEL_FEATURES', 'MAKEFLAGS', 'MFLAGS', 'MAKEOVERRIDES',
             'GNUMAKEFLAGS', 'MAKEFILES', 'SERVED_FLAGS', 'ABSD_SERVED_FAULT_QUALIFICATION', 'MAKELEVEL')
LAB_INTERIM = 'a' * 64
SHELL = '/releases/dev/bin/absd-sh'
ENROLLMENT = {'/ssh/authorized_keys': b'first-key', '/ssh/local-login': b'first-verifier'}
# build.rs's mode fallback, as the kernel writes it.
BUILD_RS = 'let accounted_profile = env::var("ABSD_FSD_ACCOUNTED").unwrap_or_else(|_| "{mode}".into());\n'
# Shaped like the platform's scripts/served_kernel.py: flags and environment
# append features, then it hands them to make (never run by the checker).
POLICY = '''import os, subprocess, sys
RELEASE_FEATURES = "frame-admission-v0"
DEVELOPMENT_FEATURES = RELEASE_FEATURES + ",e24-headroom"
def main(args):
    smp = "--operator-smp" in args
    args = [a for a in args if a != "--operator-smp"]
    selected = os.environ.get("ABSD_SERVED_FAULT_QUALIFICATION", "")
    if selected not in ("", "0", "1"):
        raise ValueError("ABSD_SERVED_FAULT_QUALIFICATION must be 0 or 1")
    features = DEVELOPMENT_FEATURES + (",smp-operator" if smp else "") + (",fault-qualification" if selected == "1" else "")
    return subprocess.call(["make", *args, f"EXTERNAL_KERNEL_FEATURES={features}"], env=dict(os.environ))
if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'''
# Shaped like served_kernel.py from platform 83ff3761 on: it declares the
# served-image default ABSD_FSD_ACCOUNTED=1 (0 for other images) and hands it
# to make; an explicit choice wins.
ACCOUNTED_POLICY = POLICY.replace(
    'return subprocess.call(["make", *args, f"EXTERNAL_KERNEL_FEATURES={features}"], env=dict(os.environ))',
    'options = "".join(a.split("=", 1)[1] for a in args if a.startswith("DURABLE_OPTIONS="))\n'
    '    accounted = os.environ.get("ABSD_FSD_ACCOUNTED", "") or ("1" if "served" in options.split() else "0")\n'
    '    return subprocess.call(["make", *args, f"EXTERNAL_KERNEL_FEATURES={features}", f"ABSD_FSD_ACCOUNTED={accounted}"],'
    ' env=dict(os.environ, ABSD_FSD_ACCOUNTED=accounted))')
assert ACCOUNTED_POLICY != POLICY


def git(tree, *args):
    return subprocess.run(['git', '-C', str(tree), '-c', 'user.name=t', '-c', 'user.email=t@t', *args],
                          check=True, capture_output=True, text=True).stdout.strip()


class Gate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.kernel, self.platform = root/'kernel', root/'platform'
        # The census receipts the entries cite, as under the evidence root.
        self.evidence = root/'evidence'
        (self.kernel/'budgets').mkdir(parents=True)
        (self.kernel/'src.rs').write_text('// kernel\n')
        (self.kernel/'build.rs').write_text(BUILD_RS.format(mode='0'))
        (self.kernel/RECORD).write_text('placeholder\n')
        git(self.kernel, 'init', '-q'); git(self.kernel, 'add', '-A'); git(self.kernel, 'commit', '-q', '-m', 'k')
        (self.platform/'scripts').mkdir(parents=True)
        (self.platform/'scripts/served_kernel.py').write_text(POLICY)
        git(self.platform, 'init', '-q'); git(self.platform, 'add', '-A'); git(self.platform, 'commit', '-q', '-m', 'p')
        self.kernel_elf, self.init_elf = root/'absd-kernel', root/'init.elf'
        self.kernel_elf.write_bytes(b'kernel image')
        self.init_elf.write_bytes(b'init image')
        self.measured_kernel = git(self.kernel, 'rev-parse', 'HEAD')
        self.write_record()
        # The record is committed on top of the measured kernel, as a census lands.
        git(self.kernel, 'commit', '-q', '-am', 'record')

    # Figures the synthetic census captures give (generator extraction) and
    # the entry derived from them.
    MEASURED = dict(admitted_used=65, startup_peak=68, steady_peak=69, life_peak=70)

    @staticmethod
    def capture(prefix=b''):
        """A complete census serial: init admitted at 65, peaks 68 (startup),
        69 (steady), 70 (life)."""
        def row(kind, used, peak):
            return (f'E24 CENSUS {kind} pid=1 total=80 admitted_used=65 used={used} peak={peak} '
                    f'idle_own={80-used} idle_all=80 free=100 allocated=0\n').encode()
        return (prefix + row('ADMIT', 65, 65) + row('PEAK', 68, 68) + b'FSD READY\n' + row('PEAK', 69, 69)
                + b'SERVED SHUTDOWN action=halt\nSERVED SHUTDOWN FINALIZED status=0\n' + row('RETIRE', 0, 70))

    def receipt(self, mode, values):
        """A census as the runner leaves it (two validated captures and the
        runner identity under the receipt's directory) and its receipt, made
        by generate-init-headroom.py's own functions, for an entry with
        identity `values`; returns (reference, receipt sha256, identity sha256)."""
        root = self.evidence/f'census-{mode}'
        (root/'bundle/run').mkdir(parents=True, exist_ok=True)
        (root/'bundle/context').mkdir(parents=True, exist_ok=True)
        measured = dict(kernel=values['measured_kernel'], platform=values['measured_platform'],
                        features=values['measured_features'], accounted_profile=mode,
                        lab_interim_sha256=LAB_INTERIM,
                        census_iso_sha256=values['census_iso_sha256'], kernel_elf_sha256=values['kernel_elf_sha256'],
                        init_elf_sha256=values['init_elf_sha256'])
        measured.update(self.workload_identity(root/'bundle/payload/files.tsv', ENROLLMENT))
        identity_file = root/'bundle/context/identity.json'
        identity_file.write_text(json.dumps(measured, indent=2))
        identity_sha256 = generator.sha(identity_file.read_bytes())
        serials = [root/'bundle/run/censusdev-1.serial', root/'bundle/run/censusdev-2.serial']
        for serial, prefix in zip(serials, (b'', b'second boot\n')):
            serial.write_bytes(self.capture(prefix))
            serial.with_suffix('.driver.log').write_text('argv nice -n 10 qemu-system-x86_64 -m 256M -no-reboot\n')
            serial.with_suffix('.results.json').write_text('{}')
            self.validate(serial, identity_sha256)
        boots = [generator.extract(serial.read_bytes()) for serial in serials]
        raw = generator.receipt_bytes('fixture-owner', measured, identity_sha256, boots)
        reference = f'census-{mode}/RECEIPT.json'
        (self.evidence/reference).write_bytes(raw)
        return reference, hashlib.sha256(raw).hexdigest(), identity_sha256

    @staticmethod
    def validate(serial, identity_sha256):
        inputs = {ext: generator.sha(serial.with_suffix(ext).read_bytes())
                  for ext in ('.serial', '.driver.log', '.results.json')}
        serial.with_suffix('.validation.json').write_text(json.dumps(dict(
                inputs_sha256=inputs,
                disposition='validated-collection', serial_sha256=generator.sha(serial.read_bytes()),
                identity_sha256=identity_sha256)))

    def test_ram_requires_single_explicit_256m(self):
        serial = self.evidence/'census-0/bundle/run/censusdev-1.serial'
        identity = json.loads(serial.with_suffix('.validation.json').read_text())['identity_sha256']
        for args in ('-m 128M', '', '-m 256M -m 128M'):
            with self.subTest(args=args):
                serial.with_suffix('.driver.log').write_text(f'argv nice -n 10 qemu-system-x86_64 {args} -no-reboot\n')
                self.validate(serial, identity)
                self.assertStale('expected -m 256M')

    def test_driver_and_results_are_bound(self):
        serial = self.evidence/'census-0/bundle/run/censusdev-2.serial'
        for ext in ('.driver.log', '.results.json'):
            with self.subTest(ext=ext):
                path = serial.with_suffix(ext)
                orig = path.read_bytes()
                path.write_bytes(orig + b' ')
                self.assertStale('inputs_sha256')
                path.write_bytes(orig)

    def write_record(self, modes=('0',), entry_of=None, figures=None, **change):
        """One entry per mode in `modes`, each for its own table unless
        `entry_of` maps a mode to another table name, each citing a receipt
        of its own measured figures; `change` applies to all entries' strings
        (and their receipts), `figures` to the entries' figures only."""
        text = ''
        for mode in modes:
            values = dict(measured_kernel=self.measured_kernel,
                          measured_platform=git(self.platform, 'rev-parse', 'HEAD'),
                          measured_features='frame-admission-v0,e24-headroom,e24-init-census', fsd_accounted=mode,
                          census_iso_sha256='2'*64,
                          kernel_elf_sha256=hashlib.sha256(self.kernel_elf.read_bytes()).hexdigest(),
                          init_elf_sha256=hashlib.sha256(self.init_elf.read_bytes()).hexdigest())
            values.update(change)
            reference, digest, identity_sha256 = self.receipt(mode, values)
            values.setdefault('identity_sha256', identity_sha256)
            values.update(evidence=reference, evidence_sha256=digest, margin_reason='fixture')
            numbers = dict(ram_mib=256, **self.MEASURED, margin=10, headroom=15)
            numbers.update(figures or {})
            table = (entry_of or {}).get(mode, {'0': 'legacy', '1': 'accounted'}[mode])
            text += (f'[{table}]\n' + ''.join(f'{k} = {v}\n' for k, v in numbers.items())
                     + ''.join(f'{k} = "{v}"\n' for k, v in values.items()))
        (self.kernel/RECORD).write_text(text)

    def gate(self, *extra, env=None):
        # As the Make recipe runs it: a process inheriting the caller's environment.
        # A clean gate environment (the host test itself runs under make).
        environ = {k: v for k, v in os.environ.items() if k not in OVERRIDES}
        environ.update(env or {})
        r = subprocess.run([sys.executable, '-B', '-I', str(CHECKER), '--kernel', str(self.kernel),
                            '--platform', str(self.platform), '--evidence-root', str(self.evidence), *extra],
                           env=environ,
                           capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr

    def assertStale(self, why, *extra, env=None):
        rc, out = self.gate(*extra, env=env)
        self.assertEqual(rc, 1, out)
        self.assertIn(why, out)
        self.assertIn('INIT HEADROOM IDENTITY STALE', out)

    def test_current_pair_and_images(self):
        rc, out = self.gate('--image', f'legacy.kernel={self.kernel_elf}', '--image', f'legacy.init={self.init_elf}')
        self.assertEqual(rc, 0, out)
        self.assertIn('INIT HEADROOM IDENTITY CURRENT (claim: source-default profile; build environment not judged; '
                      'same tracked kernel tree, same Platform census build inputs by exact source or workload replay '
                      '(measured at [legacy] '
                      + self.measured_kernel[:12] + '/', out)
        self.assertIn('ENTRY [legacy] ABSD_FSD_ACCOUNTED=0 CURRENT', out)
        self.assertIn('assumes the pinned dev-env toolchain image', out)
        self.assertIn('not claimed: served-image bytes, caller-supplied init input', out)

    def test_record_only_change_stays_current(self):
        text = (self.kernel/RECORD).read_text()
        (self.kernel/RECORD).write_text('# a comment-only record edit\n' + text)
        git(self.kernel, 'commit', '-q', '-am', 'record edit')
        self.assertEqual(self.gate()[0], 0)

    def test_old_captures_under_a_new_kernel(self):
        (self.kernel/'src.rs').write_text('// later kernel\n')
        git(self.kernel, 'commit', '-q', '-am', 'later')
        self.assertStale('kernel differs from measured')

    def test_uncommitted_kernel_change(self):
        (self.kernel/'src.rs').write_text('// uncommitted\n')
        self.assertStale('kernel differs from measured')

    def test_new_platform(self):
        (self.platform/'x').write_text('later\n')
        git(self.platform, 'add', 'x'); git(self.platform, 'commit', '-q', '-m', 'later')
        self.assertStale('requires a pinned build-only replay')

    def build_images(self, kernel, init):
        # An independent build with a transitive service input. The kernel
        # carries the service bytes, while the small init does not.
        for source, out in (('init.c', init), ('kernel.c', kernel)):
            subprocess.run(['cc', str(self.platform/source), '-o', str(out)],
                           check=True, capture_output=True)

    def measured_build(self):
        for name, contents in {
            'init.c': 'int main(void) { return 0; }\n',
            'kernel.c': '#include "service.h"\nint main(void) { return SERVICE; }\n',
            'service.h': '#define SERVICE 1\n',
            'commands/absd-sh': 'original shell\n',
        }.items():
            (self.platform/name).parent.mkdir(exist_ok=True)
            (self.platform/name).write_text(contents)
        git(self.platform, 'add', '-A')
        git(self.platform, 'commit', '-qm', 'measured build')
        self.build_images(self.kernel_elf, self.init_elf)
        self.write_record()

    def workload_identity(self, manifest, enrollment):
        # The fixture models an importer that puts a file on disk without
        # feeding it to either compiled ELF.
        shell = self.platform/'commands/absd-sh'
        files = {SHELL: shell.read_bytes() if shell.exists() else b'shell fixture', **enrollment}
        manifest.parent.mkdir(parents=True, exist_ok=True)
        data = ''.join(f'{generator.sha(contents)}\t{path}\n' for path, contents in files.items()).encode()
        manifest.write_bytes(data)
        return dict(disk_files_sha256=generator.sha(data), utils='3'*40, console_consumer_sha256='4'*64,
                    validator_sha256='5'*64, census_boot_inputs_sha256='6'*64,
                    enrollment_file_sizes={path: len(contents) for path, contents in enrollment.items()},
                    prebuilt_platform_files={'fixture-import.elf': '7'*64})

    def rebuild(self, **changes):
        head = git(self.platform, 'rev-parse', 'HEAD')
        receipt = json.loads((self.evidence/'census-0/RECEIPT.json').read_text())
        rebuild = self.evidence/'platform-rebuilds'/head/receipt['identity_sha256']
        rebuild.mkdir(parents=True)
        images = {'kernel': rebuild/'absd-kernel', 'init': rebuild/'init.elf'}
        self.build_images(images['kernel'], images['init'])
        replay = dict(receipt['identity'], platform=head)
        replay.update(self.workload_identity(rebuild/'files.tsv',
                                            {'/ssh/authorized_keys': b'other-key', '/ssh/local-login': b'other-verifier'}))
        for role, path in images.items():
            replay[f'{role}_elf_sha256'] = generator.sha(path.read_bytes())
        replay.update(changes)
        (rebuild/'BUILD-COMPLETE.json').write_text(
            json.dumps(dict(disposition='PREPARED_NO_QEMU', identity=replay)))
        return rebuild

    def tests_and_docs_only(self):
        (self.platform/'test-platform.py').write_text('assert True\n')
        (self.platform/'README.md').write_text('Documentation.\n')
        git(self.platform, 'add', '-A')
        git(self.platform, 'commit', '-qm', 'tests and documentation')

    def test_tests_and_docs_only_replay_stays_current(self):
        self.measured_build()
        self.tests_and_docs_only()
        rebuilt = self.rebuild()
        measured = self.evidence/'census-0/bundle/payload/files.tsv'
        self.assertNotEqual(measured.read_bytes(), (rebuilt/'files.tsv').read_bytes())
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)
        self.assertIn('ENTRY [legacy] ABSD_FSD_ACCOUNTED=0 CURRENT', out)
        self.assertIn('pinned workload replay matched', out)

    def test_disk_shell_change_with_same_elfs_goes_stale(self):
        self.measured_build()
        (self.platform/'commands/absd-sh').write_text('changed shell\n')
        git(self.platform, 'commit', '-qam', 'change imported shell')
        rebuilt = self.rebuild()
        self.assertEqual(self.init_elf.read_bytes(), (rebuilt/'init.elf').read_bytes())
        self.assertEqual(self.kernel_elf.read_bytes(), (rebuilt/'absd-kernel').read_bytes())
        self.assertStale(f'replayed disk file differs from the measurement: {SHELL}')

    def test_replay_manifest_substitution_is_stale(self):
        self.measured_build()
        self.tests_and_docs_only()
        rebuilt = self.rebuild()
        (rebuilt/'files.tsv').write_bytes(b'substituted')
        self.assertStale('replay disk manifest differs from its runner identity')

    def test_missing_measured_manifest_disallows_carry_forward(self):
        self.measured_build()
        self.tests_and_docs_only()
        self.rebuild()
        (self.evidence/'census-0/bundle/payload/files.tsv').unlink()
        self.assertStale('files.tsv is missing')

    def test_replay_with_changed_workload_identity_is_stale(self):
        self.measured_build()
        self.tests_and_docs_only()
        rebuilt = self.rebuild()
        path = rebuilt/'BUILD-COMPLETE.json'
        build = json.loads(path.read_bytes())
        for key, value in (('utils', '8'*40), ('console_consumer_sha256', '8'*64),
                           ('validator_sha256', '8'*64), ('census_boot_inputs_sha256', '8'*64)):
            with self.subTest(key=key):
                changed = dict(build, identity=dict(build['identity'], **{key: value}))
                path.write_text(json.dumps(changed))
                self.assertStale(f'replay identity {key} differs')

    def test_transitive_service_change_with_same_init_goes_stale(self):
        self.measured_build()
        (self.platform/'service.h').write_text('#define SERVICE 2\n')
        git(self.platform, 'commit', '-qam', 'change served service')
        rebuilt = self.rebuild()
        self.assertEqual(self.init_elf.read_bytes(), (rebuilt/'init.elf').read_bytes())
        self.assertNotEqual(self.kernel_elf.read_bytes(), (rebuilt/'absd-kernel').read_bytes())
        self.assertStale('replayed kernel ELF differs from the measured ELF')

    def test_replay_of_different_lab_inputs_is_stale_even_if_elfs_match(self):
        self.measured_build()
        self.tests_and_docs_only()
        self.rebuild(lab_interim_sha256='b' * 64)
        self.assertStale('replay identity lab_interim_sha256 differs')

    def test_elf_substitution_with_unchanged_replay_record_is_stale(self):
        self.measured_build()
        self.tests_and_docs_only()
        rebuilt = self.rebuild()
        (rebuilt/'init.elf').write_bytes(b'substituted')
        self.assertStale('replayed init ELF differs from the build record')

    def test_replay_elf_outside_pinned_set_is_stale(self):
        self.measured_build()
        self.tests_and_docs_only()
        rebuilt = self.rebuild()
        (rebuilt/'init.elf').unlink()
        (rebuilt/'init.elf').symlink_to(self.init_elf)
        self.assertStale('init.elf resolves outside the evidence root')

    def test_replay_of_another_platform_is_stale_even_if_elfs_match(self):
        self.measured_build()
        measured_platform = git(self.platform, 'rev-parse', 'HEAD')
        self.tests_and_docs_only()
        self.rebuild(platform=measured_platform)
        self.assertStale('replay identity platform differs')

    def assertNotJudged(self, name, *extra, env=None):
        rc, out = self.gate(*extra, env=env)
        self.assertEqual(rc, 2, out)
        self.assertIn('NOT JUDGED: override channel in play', out)
        self.assertIn('best-effort diagnostic', out)
        self.assertIn(name, out)
        self.assertNotIn('IDENTITY CURRENT', out)

    def test_mode_set_in_environment_not_judged(self):
        # Codex r4's case and an explicit 0 alike: overrides are not judged.
        self.assertNotJudged('ABSD_FSD_ACCOUNTED', env={'ABSD_FSD_ACCOUNTED': '1'})
        self.assertNotJudged('ABSD_FSD_ACCOUNTED', env={'ABSD_FSD_ACCOUNTED': '0'})

    def test_codex_r6_escaped_space_makeflags_not_judged(self):
        self.assertNotJudged('MAKEFLAGS', env={'MAKEFLAGS': r' -- NOTE=ordinary\ ABSD_FSD_ACCOUNTED=0 ABSD_FSD_ACCOUNTED=1'})

    def test_codex_r6_mflags_not_judged(self):
        self.assertNotJudged('MFLAGS', env={'MFLAGS': '-s ABSD_FSD_ACCOUNTED=0'})

    def test_codex_r6_inherited_makeflags_e_not_judged(self):
        self.assertNotJudged('MAKEFLAGS', env={'MAKEFLAGS': 'e'})

    def test_forwarded_served_flags_not_judged(self):
        self.assertNotJudged('SERVED_FLAGS', env={'SERVED_FLAGS': 'ABSD_FSD_ACCOUNTED=1'})

    def test_other_override_channels_not_judged(self):
        for name, value in (('MAKEOVERRIDES', 'ABSD_FSD_ACCOUNTED=1'), ('GNUMAKEFLAGS', 'e'),
                            ('EXTERNAL_KERNEL_FEATURES', ''), ('ABSD_SERVED_FAULT_QUALIFICATION', '1'),
                            ('MAKEFILES', 'extra.mk')):
            with self.subTest(name=name):
                self.assertNotJudged(name, env={name: value})

    def test_set_but_empty_is_set(self):
        for name in ('MAKEFLAGS', 'MFLAGS', 'MAKEOVERRIDES', 'GNUMAKEFLAGS', 'MAKEFILES', 'SERVED_FLAGS',
                     'ABSD_SERVED_FAULT_QUALIFICATION', 'ABSD_FSD_ACCOUNTED'):
            with self.subTest(name=name):
                self.assertNotJudged(name, env={name: ''})

    def test_controlled_environment_current(self):
        # The steward's gate row: env -i PATH=/usr/bin:/bin.
        r = subprocess.run(['env', '-i', 'PATH=/usr/bin:/bin', sys.executable, '-B', '-I', str(CHECKER),
                            '--kernel', str(self.kernel), '--platform', str(self.platform),
                            '--evidence-root', str(self.evidence)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('IDENTITY CURRENT (claim: source-default profile; build environment not judged', r.stdout)

    def test_mode_one_record_not_current_for_default_zero(self):
        self.write_record(modes=('1',))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        self.assertStale('[legacy]: no entry for ABSD_FSD_ACCOUNTED=0')

    def test_entry_naming_another_mode(self):
        self.write_record(fsd_accounted='1')
        git(self.kernel, 'commit', '-q', '-am', 'record')
        self.assertStale("[legacy] fsd_accounted '1' is not this entry's mode 0")

    def test_single_entry_record_without_tables(self):
        text = (self.kernel/RECORD).read_text().replace('[legacy]\n', '')
        (self.kernel/RECORD).write_text(text)
        git(self.kernel, 'commit', '-q', '-am', 'record')
        self.assertStale('outside a [legacy] or [accounted] entry')

    def test_mode_one_record_current_when_build_default_is_one(self):
        (self.kernel/'build.rs').write_text(BUILD_RS.format(mode='1'))
        self.measured_kernel = git(self.kernel, 'commit', '-q', '-am', 'default 1') or git(self.kernel, 'rev-parse', 'HEAD')
        self.write_record(modes=('1',))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)
        self.assertIn('mode ABSD_FSD_ACCOUNTED=1 (build.rs default; platform declares none)', out)

    def accounted_platform(self):
        # A platform that declares the accounted served default; the record
        # is written at it, with build.rs's fallback still 0.
        (self.platform/'scripts/served_kernel.py').write_text(ACCOUNTED_POLICY)
        git(self.platform, 'commit', '-q', '-am', 'accounted served default')

    def test_accounted_platform_mode_zero_record_stale(self):
        self.accounted_platform()
        self.write_record(modes=('0',))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn('[accounted]: no entry for ABSD_FSD_ACCOUNTED=1 (platform served default)', out)
        self.assertIn('mode ABSD_FSD_ACCOUNTED=1 (platform served default)', out)
        self.assertIn('ENTRY [legacy] ABSD_FSD_ACCOUNTED=0 CURRENT', out)

    def test_accounted_platform_mode_one_only_record_stale(self):
        # The W4 defect: an accounted-only record leaves the legacy profile,
        # which non-served durable images build with, without a bound.
        self.accounted_platform()
        self.write_record(modes=('1',))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn('[legacy]: no entry for ABSD_FSD_ACCOUNTED=0 (platform non-served default)', out)
        self.assertIn('ENTRY [accounted] ABSD_FSD_ACCOUNTED=1 CURRENT', out)

    def test_accounted_platform_both_entries_current(self):
        self.accounted_platform()
        self.write_record(modes=('0', '1'))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate('--image', f'accounted.init={self.init_elf}')
        self.assertEqual(rc, 0, out)
        self.assertIn('mode ABSD_FSD_ACCOUNTED=1 (platform served default)', out)
        self.assertIn('mode ABSD_FSD_ACCOUNTED=0 (platform non-served default)', out)
        self.assertIn('ENTRY [legacy] ABSD_FSD_ACCOUNTED=0 CURRENT', out)
        self.assertIn('ENTRY [accounted] ABSD_FSD_ACCOUNTED=1 CURRENT', out)
        self.assertIn('INIT HEADROOM IDENTITY CURRENT', out)

    def test_accounted_platform_one_stale_entry_is_stale(self):
        # Each entry is judged on its own: one measured elsewhere stales the record.
        self.accounted_platform()
        # Give each entry a matching receipt. The accounted measurement is
        # a real commit in this fixture, with a different tracked source.
        source = self.kernel/'src.rs'
        original = source.read_bytes()
        source.write_text('// other kernel\n')
        git(self.kernel, 'commit', '-q', '-am', 'other kernel')
        other = git(self.kernel, 'rev-parse', 'HEAD')
        source.write_bytes(original)
        self.write_record(modes=('1',), measured_kernel=other)
        accounted = (self.kernel/RECORD).read_text()
        self.write_record(modes=('0',))
        with (self.kernel/RECORD).open('a') as record:
            record.write(accounted)
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn(f'[accounted]: kernel differs from measured {other[:12]} in 1 file(s), e.g. src.rs', out)
        self.assertIn('ENTRY [legacy] ABSD_FSD_ACCOUNTED=0 CURRENT', out)
        self.assertIn('ENTRY [accounted] ABSD_FSD_ACCOUNTED=1 STALE', out)

        # Keep the unavailable-commit refusal covered without probing a
        # nonexistent object in a traced build. Only the Git boundary fails.
        entries, _ = identity.record(self.kernel/RECORD)
        with patch.object(identity, 'git', return_value=subprocess.CompletedProcess([], 1)) as lookup:
            stale = identity.check_entry(self.kernel, 'frame-admission-v0,e24-headroom', '1', entries['1'], {})
        lookup.assert_called_once_with(self.kernel, 'cat-file', '-e', other + '^{commit}')
        self.assertEqual(stale, [f'measured kernel {other} is not in the candidate history'])

    def test_accounted_platform_override_still_not_judged(self):
        self.accounted_platform()
        self.write_record(modes=('0', '1'))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        self.assertNotJudged('ABSD_FSD_ACCOUNTED', env={'ABSD_FSD_ACCOUNTED': '0'})

    def test_accounted_platform_controlled_environment(self):
        self.accounted_platform()
        self.write_record(modes=('0', '1'))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        r = subprocess.run(['env', '-i', 'PATH=/usr/bin:/bin', sys.executable, '-B', '-I', str(CHECKER),
                            '--kernel', str(self.kernel), '--platform', str(self.platform),
                            '--evidence-root', str(self.evidence)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_unreadable_default_not_judged(self):
        (self.kernel/'build.rs').write_text('// no fallback\n')
        rc, out = self.gate()
        self.assertEqual(rc, 2, out)
        self.assertIn('cannot read the ABSD_FSD_ACCOUNTED default', out)

    def test_platform_policy_feature_mismatch(self):
        self.write_record(measured_features='frame-admission-v0,e24-init-census')
        git(self.kernel, 'commit', '-q', '-am', 'record')
        self.assertStale('features differ')

    def test_not_a_census_build(self):
        self.write_record(measured_features='frame-admission-v0,e24-headroom')
        git(self.kernel, 'commit', '-q', '-am', 'record')
        self.assertStale('not a census build')

    def test_image_hash_mismatch(self):
        self.init_elf.write_bytes(b'rebuilt init image')
        self.assertStale('[legacy]: init image', '--image', f'legacy.init={self.init_elf}')

    def test_image_for_absent_entry(self):
        self.assertStale('--image accounted.init: the record has no [accounted] entry',
                         '--image', f'accounted.init={self.init_elf}')

    def test_unrecorded_image_hashes(self):
        self.write_record(kernel_elf_sha256='unrecorded')
        git(self.kernel, 'commit', '-q', '-am', 'record')
        self.assertStale('kernel_elf_sha256 not recorded')

    def assertNoEntryCurrent(self, out):
        self.assertNotIn(' CURRENT (measured at', out)
        self.assertNotIn('IDENTITY CURRENT', out)

    # Codex r1 (w4-headroom-modes) counterexamples.
    def test_codex_figures_raised_with_receipt_unchanged(self):
        # The lab bootstrap figures substituted into the measured legacy entry:
        # admitted 65 -> 66, peaks 70 -> 71, headroom (derivation) still 15.
        self.write_record(figures=dict(admitted_used=66, startup_peak=71, steady_peak=71, life_peak=71))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("[legacy]: admitted_used 66 is not the census's 65", out)
        self.assertIn("[legacy]: life_peak 71 is not the census's 70", out)
        self.assertIn('ENTRY [legacy] ABSD_FSD_ACCOUNTED=0 STALE', out)
        self.assertNoEntryCurrent(out)

    def test_codex_heading_with_trailing_comment(self):
        text = (self.kernel/RECORD).read_text()
        (self.kernel/RECORD).write_text(text + '[unknown] # a table\n')
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("record: line", out)
        self.assertIn("unknown or malformed entry heading '[unknown] # a table'", out)
        self.assertNoEntryCurrent(out)

    def test_codex_duplicate_key_matching_the_table(self):
        text = (self.kernel/RECORD).read_text()
        (self.kernel/RECORD).write_text(text + 'fsd_accounted = "0"\n')
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn('[legacy] repeated key fsd_accounted', out)
        self.assertNoEntryCurrent(out)

    def test_codex_bare_unknown_heading_reports_no_entry_current(self):
        text = (self.kernel/RECORD).read_text()
        (self.kernel/RECORD).write_text(text + '[unknown]\n')
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("unknown or malformed entry heading '[unknown]'", out)
        self.assertNoEntryCurrent(out)

    def test_missing_figure_key_is_a_record_fault(self):
        text = (self.kernel/RECORD).read_text().replace('steady_peak = 69\n', '')
        (self.kernel/RECORD).write_text(text)
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn('[legacy] missing steady_peak', out)
        self.assertNoEntryCurrent(out)

    def test_receipt_bytes_not_the_recorded_hash(self):
        receipt = self.evidence/'census-0/RECEIPT.json'
        receipt.write_bytes(receipt.read_bytes() + b' ')
        self.assertStale('is not the recorded evidence_sha256')

    def test_receipt_missing(self):
        (self.evidence/'census-0/RECEIPT.json').unlink()
        self.assertStale('unreadable')

    def test_receipt_of_another_build(self):
        # A receipt whose identity names another init image than the entry.
        self.write_record()
        text = (self.kernel/RECORD).read_text()
        values = dict(measured_kernel=self.measured_kernel, measured_platform=git(self.platform, 'rev-parse', 'HEAD'),
                      measured_features='frame-admission-v0,e24-headroom,e24-init-census',
                      census_iso_sha256='2'*64, kernel_elf_sha256=hashlib.sha256(self.kernel_elf.read_bytes()).hexdigest(),
                      init_elf_sha256='9'*64)
        reference, digest, identity_sha256 = self.receipt('0', values)
        old = re.search(r'evidence_sha256 = "([0-9a-f]{64})"', text)[1]
        old_identity = re.search(r'identity_sha256 = "([0-9a-f]{64})"', text)[1]
        (self.kernel/RECORD).write_text(text.replace(old, digest).replace(old_identity, identity_sha256))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        self.assertStale('receipt identity init_elf_sha256')

    def test_margin_not_the_generators(self):
        self.write_record(figures=dict(margin=11, headroom=16))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        self.assertStale("[legacy]: margin 11 is not the census's 10")


    # Codex r2 (w4-headroom-modes) counterexamples: each returned CURRENT at
    # 263bcf6b's checker, which judged the receipt's boot summaries alone.
    def rewrite_receipt(self, change, figures=None):
        """Edit the legacy receipt's JSON in place (as the generator lays it
        out), point the entry's evidence_sha256 at the new bytes, and give
        the entry `figures`; the captures and identity stay genuine."""
        path = self.evidence/'census-0/RECEIPT.json'
        receipt = json.loads(path.read_bytes())
        change(receipt)
        raw = (json.dumps(receipt, indent=2, sort_keys=True) + '\n').encode()
        old = hashlib.sha256(path.read_bytes()).hexdigest()
        path.write_bytes(raw)
        text = (self.kernel/RECORD).read_text().replace(old, hashlib.sha256(raw).hexdigest())
        for key, value in (figures or {}).items():
            text = re.sub(rf'^{key} = [0-9]+$', f'{key} = {value}', text, count=1, flags=re.M)
        (self.kernel/RECORD).write_text(text)
        git(self.kernel, 'commit', '-q', '-am', 'record')

    def test_codex_r2_summaries_raised_with_genuine_captures(self):
        def raise_summaries(receipt):
            for boot in receipt['boots']:
                boot.update(admitted_used=66, startup_peak=71, steady_peak=71, life_peak=71)
        self.rewrite_receipt(raise_summaries, dict(admitted_used=66, startup_peak=71, steady_peak=71, life_peak=71))
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn('is not what the generator derives from its captures and identity', out)
        self.assertIn("[legacy]: admitted_used 66 is not the census's 65", out)
        self.assertIn("[legacy]: life_peak 71 is not the census's 70", out)
        self.assertNoEntryCurrent(out)

    def test_codex_r2_same_boot_listed_twice(self):
        def twice(receipt):
            receipt['boots'][1] = receipt['boots'][0]
        self.rewrite_receipt(twice)
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn('the generator refuses the cited captures', out)
        self.assertIn('need two distinct captures', out)
        self.assertNoEntryCurrent(out)

    def test_codex_r2_ram_512_in_receipt_and_budget(self):
        def ram(receipt):
            receipt['measurement_profile']['ram_mib'] = 512
        self.rewrite_receipt(ram, dict(ram_mib=512))
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn('is not what the generator derives from its captures and identity', out)
        self.assertIn("[legacy]: ram_mib 512 is not the census's 256", out)
        self.assertNoEntryCurrent(out)

    def test_codex_r2_quoted_admitted_used(self):
        text = (self.kernel/RECORD).read_text()
        (self.kernel/RECORD).write_text(text.replace('admitted_used = 65\n', 'admitted_used = "65"\n'))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("record: [legacy] admitted_used is not a number: '\"65\"'", out)
        self.assertNoEntryCurrent(out)

    def test_unquoted_string_value_is_a_record_fault(self):
        text = (self.kernel/RECORD).read_text()
        (self.kernel/RECORD).write_text(text.replace('fsd_accounted = "0"', 'fsd_accounted = 0'))
        git(self.kernel, 'commit', '-q', '-am', 'record')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertIn('[legacy] fsd_accounted must be a non-empty quoted string', out)
        self.assertNoEntryCurrent(out)

    def test_capture_missing(self):
        (self.evidence/'census-0/bundle/run/censusdev-2.serial').unlink()
        self.assertStale('the receipt names is not under')

    def test_capture_not_validated(self):
        validation = self.evidence/'census-0/bundle/run/censusdev-1.validation.json'
        data = json.loads(validation.read_text())
        validation.write_text(json.dumps(dict(data, disposition='invalid-collection')))
        self.assertStale('is not a validated collection of the receipt')

    def test_capture_altered(self):
        serial = self.evidence/'census-0/bundle/run/censusdev-1.serial'
        serial.write_bytes(serial.read_bytes().replace(b'peak=69', b'peak=68'))
        self.assertStale('the receipt names is not under')

    def test_identity_file_missing(self):
        (self.evidence/'census-0/bundle/context/identity.json').unlink()
        self.assertStale('runner identity')


    # Codex r3 (w4-headroom-modes): evidence outside the pinned set.
    def outside_copy(self):
        """A census as genuine as the fixture's, outside the evidence root."""
        outside = self.evidence.parent/'outside'
        import shutil
        shutil.copytree(self.evidence/'census-0', outside/'census-0')
        return outside

    def point_evidence_at(self, value):
        text = (self.kernel/RECORD).read_text()
        text = re.sub(r'^evidence = ".*"$', f'evidence = "{value}"', text, count=1, flags=re.M)
        (self.kernel/RECORD).write_text(text)
        git(self.kernel, 'commit', '-q', '-am', 'record')

    def test_codex_r3_absolute_evidence_path(self):
        self.point_evidence_at(str(self.outside_copy()/'census-0/RECEIPT.json'))
        self.assertStale('is not a relative path inside the evidence root')

    def test_codex_r3_dotdot_evidence_escape(self):
        self.outside_copy()
        self.point_evidence_at('../outside/census-0/RECEIPT.json')
        self.assertStale('is not a relative path inside the evidence root')

    def test_codex_r3_symlinked_receipt_escape(self):
        outside = self.outside_copy()
        receipt = self.evidence/'census-0/RECEIPT.json'
        receipt.unlink()
        receipt.symlink_to(outside/'census-0/RECEIPT.json')
        self.assertStale('resolves outside the evidence root')

    def test_codex_r3_symlinked_capture_escape(self):
        outside = self.outside_copy()
        serial = self.evidence/'census-0/bundle/run/censusdev-1.serial'
        serial.unlink()
        serial.symlink_to(outside/'census-0/bundle/run/censusdev-1.serial')
        self.assertStale('censusdev-1.serial resolves outside the evidence root')

    def test_codex_r3_symlinked_directory_escape(self):
        outside = self.outside_copy()
        run = self.evidence/'census-0/bundle/run'
        import shutil
        shutil.rmtree(run)
        run.symlink_to(outside/'census-0/bundle/run')
        rc, out = self.gate()
        self.assertEqual(rc, 1, out)
        self.assertTrue('resolves outside the evidence root' in out or 'the receipt names is not under' in out, out)
        self.assertNoEntryCurrent(out)

    def test_codex_r3_symlinked_validation_escape(self):
        outside = self.outside_copy()
        validation = self.evidence/'census-0/bundle/run/censusdev-2.validation.json'
        validation.unlink()
        validation.symlink_to(outside/'census-0/bundle/run/censusdev-2.validation.json')
        self.assertStale('censusdev-2.validation.json resolves outside the evidence root')

    def test_symlink_inside_the_root_is_followed(self):
        # A link that stays inside the pinned set is not an escape.
        receipt = self.evidence/'census-0/RECEIPT.json'
        (self.evidence/'census-0/RECEIPT-real.json').write_bytes(receipt.read_bytes())
        receipt.unlink()
        receipt.symlink_to('RECEIPT-real.json')
        rc, out = self.gate()
        self.assertEqual(rc, 0, out)


if __name__ == '__main__':
    unittest.main()
