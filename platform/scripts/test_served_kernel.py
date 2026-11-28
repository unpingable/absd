#!/usr/bin/env python3
"""Host-only policy gate: audit all durable builders and exercise real make.

Live build sites must use the shared prefix; reconstruction alone replays
recorded features. The sole external-build exception is media.py's standalone
probe; served media delegates to operator_image.kernel_iso. No kernel
compilation or guest execution here.
"""
import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import types
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import served_kernel

ROOT = Path(__file__).resolve().parent
BUILDERS = {
    'ag-native-matrix.py': 2, 'durable-matrix.py': 1, 'exec-matrix.py': 1,
    'net-matrix.py': 1, 'nightshift-matrix.py': 1, 'observe-matrix.py': 1,
    'operator_image.py': 1, 'pipeline-matrix.py': 1, 'pulse-matrix.py': 2,
    'enroll-matrix.py': 1, 'served-matrix.py': 1, 'ssh_absd.py': 1,
    'reconstruct-release.sh': 1, 'run-broker.sh': 1,
    'fixture-import-matrix.py': 1, 'maintenance-native.py': 1,
}

RELEASE_BUILDERS = {'operator_image.py'}
# Development builders whose one durable build takes the set as a parameter:
# served-matrix.py's 128M ram_below_minimum probe boots the release set (the
# configuration users boot); every other step there keeps the default set.
PARAMETER_BUILDERS = {'served-matrix.py': '*kernel_make(release=release)'}
PROBE_RELEASE_CALLS = {'served-matrix.py': ('ram_below_minimum_boot', 't.sshd_iso(release=True)')}


# Classify every current reference file, including receipt vocabulary. This is
# an explicit file inventory, not proof that every possible Python call is known.
EXTERNAL_BUILD_REFERENCES = {
    'native-ipv6-mtu1280-matrix.py': 'Validate the producer command in a build receipt.',
    'native-tls-ipv6-routed-matrix.py': 'Validate the producer command in a build receipt.',
    'media.py': 'Standalone media probe; served media uses operator_image.',
    'native-ipv6-echo-matrix.py': 'Validate the producer command in a build receipt.',
    'native-ipv6-echo-responder.py': 'Validate the producer command in a build receipt.',
    'native-ipv6-route-matrix.py': 'Validate the producer command in a build receipt.',
    'native-ipv6-routed-tcp-matrix.py': 'Validate the producer command in a build receipt.',
    'native-ipv6-echo-matrix-test.py': 'Local build-receipt substitution fixture.',
    'native-ipv6-echo-responder-test.py': 'Local build-receipt substitution fixture.',
    'native-ipv6-route-matrix-test.py': 'Local build-receipt substitution fixture.',
    'native-ipv6-echo-boundary.py': 'Validate the producer command in a build receipt.',
    'native-ipv6-echo-boundary-test.py': 'Local build-receipt substitution fixture.',
    'native-ipv6-tcp-server-matrix.py': 'Validate the producer command in a build receipt.',
    'native-ipv6-tcp-server-matrix-test.py': 'Local build-receipt substitution fixture.',
    'native-tcp-server-matrix.py': 'Validate the producer command in a build receipt.',
    'native-tcp-server-matrix-test.py': 'Local build-receipt substitution fixture.',
    'native-tcp-last-refusal-test.py': 'Local build-receipt substitution fixture.',
    'native-dhcp-refusal-tests.py': 'Local build-receipt substitution fixture.',
    'native-tls-ipv6-matrix.py': 'Validate the producer command in a build receipt.',
}


def classify_external_reference(name, source):
    """Conservative literal trigger, independent of the Python call spelling.

    An unclassified file mentioning the target is refused, even in metadata.
    Classified files require source review when changed: this gate does not
    distinguish a newly added call inside one of those files from its data.
    Computed strings without this literal are outside the lexical check.
    """
    if 'external-build' not in source:
        return None
    if name not in EXTERNAL_BUILD_REFERENCES:
        raise ValueError(f'{name}: unclassified external-build reference')
    return EXTERNAL_BUILD_REFERENCES[name]


def audit(name, source):
    count = 0
    if name.endswith('.py'):
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.List, ast.Tuple)):
                continue
            if not any(isinstance(n, ast.Constant) and n.value == 'durable-iso' for n in node.elts):
                continue
            count += 1
            # Release paths (the operator deployment, which release.py uses)
            # select the release feature set; every other builder the default
            # development set.
            expected = ('*kernel_make(release=True)' if name in RELEASE_BUILDERS
                        else PARAMETER_BUILDERS.get(name, '*kernel_make()'))
            if ast.unparse(node.elts[0]) != expected:
                raise ValueError(f'{name}: durable build bypasses shared feature policy')
        if count and 'from served_kernel import kernel_make' not in source:
            raise ValueError(f'{name}: missing shared import')
        if name in PROBE_RELEASE_CALLS:
            # The release set is selected by exactly one call, in the probe.
            function, call = PROBE_RELEASE_CALLS[name]
            sites = [(owner.name, ast.unparse(node)) for owner in ast.walk(tree)
                     if isinstance(owner, ast.FunctionDef) for node in ast.walk(owner)
                     if isinstance(node, ast.Call) and any(
                         k.arg == 'release' and not (isinstance(k.value, ast.Constant) and k.value.value is False)
                         and not (isinstance(k.value, ast.Name) and k.value.id == 'release')
                         for k in node.keywords)]
            if sites != [(function, call)]:
                raise ValueError(f'{name}: release set must be selected only by {function}: {sites}')
    else:
        for line in source.replace('\\\n', ' ').splitlines():
            if line.lstrip().startswith('#') or not re.search(r'\bdurable-iso\b', line):
                continue
            count += 1
            # Reconstruction replays a recorded recipe, including an explicit
            # empty feature set. It must not substitute today's served policy.
            if name == 'reconstruct-release.sh':
                if (line.startswith('make --no-print-directory ')
                        and 'EXTERNAL_KERNEL_FEATURES="$features"' in line
                        and 'features=$(field build.kernel_image.EXTERNAL_KERNEL_FEATURES' in source):
                    continue
                raise ValueError(f'{name}: reconstruction bypasses recorded kernel features')
            if not line.startswith(('python3 "$root/scripts/served_kernel.py" ',
                                    'python3 -I "$root/scripts/served_kernel.py" ')):
                raise ValueError(f'{name}: durable build bypasses shared feature policy')
    return count


def served_matrix_module(source):
    """served-matrix.py (or a mutant of it) as a module, never run as main."""
    module = types.ModuleType('served_matrix_policy_probe')
    module.__file__ = str(ROOT / 'served-matrix.py')
    exec(compile(source, module.__file__, 'exec'), module.__dict__)
    return module


VALID_REFUSAL = ('ABSD KERNEL BOOT\nSERVED FRAME BOOT REFUSED reason=ram_below_minimum '
                 'usable_bytes=133692416 minimum_bytes=150047744\n')


def effective_selections(source):
    """Run served-matrix's real ServedTarget.iso and sshd_iso, and its real
    ram_below_minimum_boot through them, with make and the boot replaced.
    Returns whether each durable make got --release: ordinary images (iso
    default, sshd_iso default, regenerate) and then the probe's own image."""
    module = served_matrix_module(source)
    makes = []

    def run(argv, **kw):
        if argv[:2] == served_kernel.kernel_make()[:2]:
            makes.append('--release' in argv[2:3])
            return SimpleNamespace(returncode=0, stdout='')
        Path(argv[3]).write_text(VALID_REFUSAL)
        return SimpleNamespace(returncode=0, stdout='7')

    with tempfile.TemporaryDirectory() as tmp, patch.object(module.subprocess, 'run', run), \
            patch.dict(os.environ, {'ABSD_GUEST_RAM': '2G'}):
        target = module.ServedTarget.__new__(module.ServedTarget)
        target.work = target.root = target.kernel = target.image = Path(tmp)
        target.served, target.storage_fence, target.qemu = True, None, 'qemu -m 1G'
        target.iso(1, Path(tmp) / 'worker.elf')
        target.sshd_iso()
        target.sshd_iso(regenerate=True)
        matrix = SimpleNamespace(t=target, check=lambda label, ok, detail: None, mark=lambda text: None)
        module.ServedMatrix.ram_below_minimum_boot(matrix)
    return makes


class ServedKernelTests(unittest.TestCase):
    def test_served_matrix_effective_release_selection(self):
        """Through the real helpers: ordinary images use the development
        set; only the 128M probe's image uses the release set. Helper default
        and forwarding mutants are refused."""
        source = (ROOT / 'served-matrix.py').read_text()
        expected = [False, False, False, True]
        self.assertEqual(effective_selections(source), expected)
        mutants = {
            'sshd_iso default release=True': ('def sshd_iso(self, regenerate=False, release=False):',
                                              'def sshd_iso(self, regenerate=False, release=True):'),
            'sshd_iso forwards release=False': ('options=options, server=server, release=release)',
                                                'options=options, server=server, release=False)'),
            'sshd_iso does not forward': ('options=options, server=server, release=release)',
                                          'options=options, server=server)'),
            'iso default release=True': ('server="", release=False):', 'server="", release=True):'),
            'iso ignores release': ('[*kernel_make(release=release),', '[*kernel_make(),'),
            'probe uses default': ('iso = t.sshd_iso(release=True)', 'iso = t.sshd_iso()'),
        }
        for label, (old, new) in mutants.items():
            with self.subTest(mutant=label):
                self.assertEqual(source.count(old), 1)
                self.assertNotEqual(effective_selections(source.replace(old, new)), expected)

    def test_all_builders_use_policy(self):
        found = {}
        references = set()
        for path in ROOT.iterdir():
            if path.suffix not in ('.py', '.sh') or path.name.startswith('test'):
                continue
            source = path.read_text()
            count = audit(path.name, source)
            if count:
                found[path.name] = count
            if classify_external_reference(path.name, source) is not None:
                references.add(path.name)
        self.assertEqual(found, BUILDERS)
        self.assertEqual(references, set(EXTERNAL_BUILD_REFERENCES))

    def test_unclassified_call_forms_are_refused(self):
        cases = {
            'keyword': 'subprocess.run(args=["make", "external-build"])',
            'concatenation': 'run(["make", "-C", k] + ["external-build"])',
            'variable': 'target = "external-build"; run(["make", target])',
            'starred': 'run(*["make", "external-build"])',
            'attribute': 'self.argv = ["make", "external-build"]; run(self.argv)',
            'direct': 'run(tool("make"), "external-build")',
            'single_quotes': "run(['make', 'external-build'])",
            'bytes': 'run([b"make", b"external-build"])',
            'unused': 'argv = ("make", "external-build")',
            'receipt_data': 'required = {"external-build", "EXTERNAL_INPUT=x"}',
        }
        for label, source in cases.items():
            with self.subTest(form=label), self.assertRaises(ValueError):
                classify_external_reference('unclassified-call.py', source)

    def test_reference_inventory_is_explicit_and_scoped(self):
        self.assertIsNone(classify_external_reference('new.py', 'run(["make", "other"])'))
        for name, reason in EXTERNAL_BUILD_REFERENCES.items():
            with self.subTest(file=name):
                self.assertTrue(reason)
                self.assertEqual(classify_external_reference(name, '"external-build"'), reason)

    def test_every_builder_bypass_is_rejected(self):
        for name in BUILDERS:
            source = (ROOT / name).read_text()
            mutant = source.replace('*kernel_make()', '"make"').replace(
                '*kernel_make(release=True)', '"make"').replace(
                'python3 "$root/scripts/served_kernel.py"', 'make').replace(
                'python3 -I "$root/scripts/served_kernel.py"', 'make')
            if name in PARAMETER_BUILDERS:
                mutant = mutant.replace(PARAMETER_BUILDERS[name], '"make"')
            if name == 'reconstruct-release.sh':
                mutant = mutant.replace('EXTERNAL_KERNEL_FEATURES="$features"', '')
            with self.subTest(builder=name), self.assertRaises(ValueError):
                audit(name, mutant)
        with self.assertRaises(ValueError):
            audit('new.py', 'subprocess.run(["make", "durable-iso"])')
        # The probe that falls back to the development set, or a release
        # selection outside the probe, is a bypass.
        for name, (function, call) in PROBE_RELEASE_CALLS.items():
            source = (ROOT / name).read_text()
            for mutant in (source.replace(call, call.replace('release=True', '')),
                           source.replace(call, call.replace('release=True', 'release=False')),
                           source.replace('self.iso(0, self.root / "sshd.elf", options=options, server=server, release=release)',
                                          'self.iso(0, self.root / "sshd.elf", options=options, server=server, release=True)'),
                           source.replace('subprocess.run([*kernel_make(release=release)',
                                          'subprocess.run([*kernel_make(release=1)'),
                           source.replace(PARAMETER_BUILDERS[name], '*kernel_make(release=True)')):
                self.assertNotEqual(mutant, source)
                with self.subTest(probe=name), self.assertRaises(ValueError):
                    audit(name, mutant)
        # A release builder that falls back to the development set is a bypass.
        for name in RELEASE_BUILDERS:
            mutant = (ROOT / name).read_text().replace('*kernel_make(release=True)', '*kernel_make()')
            with self.subTest(release_builder=name), self.assertRaises(ValueError):
                audit(name, mutant)

    def test_effective_make_features_and_failure_status(self):
        with tempfile.TemporaryDirectory() as directory:
            makefile = Path(directory) / 'Makefile'
            makefile.write_text('durable-iso:\n\t@echo "$(EXTERNAL_KERNEL_FEATURES)"\n'
                                'fail:\n\t@exit 1\n')
            for inherited in ('', 'frame-reservation-experiment',
                              'frame-reservation-qualification'):
                env = dict(os.environ, EXTERNAL_KERNEL_FEATURES=inherited)
                result = subprocess.run([*served_kernel.kernel_make(), '-e', '--no-print-directory',
                                         '-C', directory, 'durable-iso'],
                                        env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), served_kernel.DEVELOPMENT_FEATURES)
            result = subprocess.run([*served_kernel.kernel_make(), '-C', directory, 'fail'],
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)

    def test_isolated_builder_imports(self):
        for name in BUILDERS:
            if name.endswith('.py'):
                with self.subTest(builder=name):
                    result = subprocess.run(
                        [sys.executable, '-I', '-c',
                         'import runpy, sys; runpy.run_path(sys.argv[1])', str(ROOT / name)],
                        capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_fault_qualification_is_selected_only_by_the_policy(self):
        # Kernel #188 slice 3: the flag or the policy's own variable adds exactly
        # the fault-qualification feature; any other variable value is refused.
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'Makefile').write_text('durable-iso:\n\t@echo "$(EXTERNAL_KERNEL_FEATURES)"\n')
            base = dict(os.environ)
            base.pop('ABSD_SERVED_FAULT_QUALIFICATION', None)
            dev = served_kernel.DEVELOPMENT_FEATURES
            cases = [([], {}, dev),
                     (['--fault-qualification'], {}, dev + ',fault-qualification'),
                     (['--operator-smp', '--fault-qualification'], {},
                      dev + ',smp-operator,fault-qualification'),
                     ([], {'ABSD_SERVED_FAULT_QUALIFICATION': '1'}, dev + ',fault-qualification'),
                     ([], {'ABSD_SERVED_FAULT_QUALIFICATION': '0'}, dev),
                     ([], {'EXTERNAL_KERNEL_FEATURES': 'fault-qualification'}, dev)]
            for flags, extra, expected in cases:
                with self.subTest(flags=flags, extra=extra):
                    result = subprocess.run([*served_kernel.kernel_make(), *flags, '-e', '--no-print-directory',
                                             '-C', directory, 'durable-iso'],
                                            env={**base, **extra}, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), expected)
            result = subprocess.run([*served_kernel.kernel_make(), '-C', directory, 'durable-iso'],
                                    env={**base, 'ABSD_SERVED_FAULT_QUALIFICATION': 'yes'},
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('must be 0 or 1', result.stderr)

    def test_containment_fixture_selection_preserves_supported_abi(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'Makefile').write_text('durable-iso:\n\t@echo "$(EXTERNAL_KERNEL_FEATURES)"\n')
            env = dict(os.environ, EXTERNAL_KERNEL_FEATURES='frame-reservation-experiment')
            env.pop('ABSD_SERVED_FAULT_QUALIFICATION', None)
            result = subprocess.run([*served_kernel.kernel_make(), '--contain-qemu-fixture',
                                     '-e', '--no-print-directory', '-C', directory, 'durable-iso'],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), served_kernel.DEVELOPMENT_FEATURES + ',contain-qemu-fixture')

    def test_release_and_development_sets(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'Makefile').write_text('durable-iso:\n\t@echo "$(EXTERNAL_KERNEL_FEATURES)"\n')
            env = dict(os.environ)
            env.pop('ABSD_SERVED_FAULT_QUALIFICATION', None)
            for release, expected in ((False, served_kernel.DEVELOPMENT_FEATURES),
                                      (True, served_kernel.RELEASE_FEATURES)):
                for flags, suffix in (([], ''), (['--operator-smp'], ',smp-operator')):
                    with self.subTest(release=release, flags=flags):
                        result = subprocess.run([*served_kernel.kernel_make(release=release), *flags,
                                                 '--no-print-directory', '-C', directory, 'durable-iso'],
                                                env=env, capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout.strip(), expected + suffix)

    def test_callers_cannot_override_features(self):
        for value in ('', 'frame-reservation-experiment', 'frame-admission-v0,frame-reservation-experiment'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                served_kernel.main(['durable-iso', f'EXTERNAL_KERNEL_FEATURES={value}'])


if __name__ == '__main__':
    unittest.main()
