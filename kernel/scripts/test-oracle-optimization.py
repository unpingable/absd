#!/usr/bin/env python3
"""Oracles must refuse optimized execution before trusting deficient evidence."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ORACLES = (
    'docs/mwm-formal-159/check.py',
    'docs/smp-serialization-lifecycle/pipe_evidence_model.py',
    'docs/smp-serialization-lifecycle/stop_model.py',
    'docs/smp-up-prep/handoff_model.py',
    'scripts/ahci-image-check.py',
    'scripts/amdvi-oracle-smoke.py',
    'scripts/amdvi-preenable-smoke.py',
    'scripts/arm64-followon-run.py',
    'scripts/check-fpu.py',
    'scripts/check-init-artifacts.py',
    'scripts/check-modern-smp.py',
    'scripts/check-nvme-probe-order.py',
    'scripts/check-rt-class.py',
    'scripts/check-rt.py',
    'scripts/check-smp-common.py',
    'scripts/check-smp-transfer-model.py',
    'scripts/check-smp-user.py',
    'scripts/evidence-digest.py',
    'scripts/fault-equivalence.py',
    'scripts/font-8x13.py',
    'scripts/frame-reservation-experiment.py',
    'scripts/gpt-partition-test.py',
    'scripts/i219-peer.py',
    'scripts/models/arm64-weak-memory.py',
    'scripts/models/rt-fixture.py',
    'scripts/models/smp-cpu-binding.py',
    'scripts/models/smp-lifetime.py',
    'scripts/models/usb-recovery.py',
    'scripts/mwm-successor-mutants.py',
    'scripts/semantic-differential.py',
    'scripts/smp-user-qemu.py',
    'scripts/usb-large-descriptor.py',
    'scripts/xhci-observe.py',
    'tests/borrower_lifecycle_model.py',
)
LOG_ORACLES = (
    'scripts/check-fpu.py',
    'scripts/check-modern-smp.py',
    'scripts/check-rt-class.py',
    'scripts/check-rt.py',
    'scripts/check-smp-common.py',
    'scripts/check-smp-user.py',
)
EMBEDDED_ORACLES = (
    'scripts/capability-mutants.sh',
    'scripts/cpu-identity-controls.sh',
    'scripts/smp-app-pressure-run.sh',
    'scripts/smp-app-scale-run.sh',
    'scripts/smp-bench-run.sh',
    'scripts/smp-nway-startup-run.sh',
    'scripts/smp-scale-run.sh',
    'scripts/smp-serialized-control.sh',
    'scripts/smp-user-regression.sh',
)


def embedded_sources(path):
    """Read the actual Python heredocs without executing their shell runners."""
    lines = path.read_text().splitlines(keepends=True)
    for index, line in enumerate(lines):
        match = re.search(r"\bpython3\b.*<<\s*['\"]?([A-Z_]+)['\"]?", line)
        if match:
            end = next(stop for stop in range(index + 1, len(lines))
                       if lines[stop].strip() == match[1])
            yield index + 2, ''.join(lines[index + 1:end])


class OracleOptimizationTests(unittest.TestCase):
    def invoke(self, path, *args, flags=(), env=None):
        return subprocess.run(
            [sys.executable, *flags, str(ROOT / path), *map(str, args)],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=30,
        )

    def require_refusal(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stderr.strip(), 'optimized Python refused')

    def test_optimized_deficient_logs_are_refused(self):
        with tempfile.TemporaryDirectory(prefix='oracle-optimization-') as temporary:
            log = Path(temporary) / 'deficient.log'
            log.write_text('ABSD BOOT OK\n')
            for path in LOG_ORACLES:
                with self.subTest(oracle=path):
                    self.require_refusal(self.invoke(path, log, flags=('-O',)))

    def test_all_assertion_oracle_entrypoints_refuse_optimization(self):
        for path in ORACLES:
            with self.subTest(oracle=path):
                if path == 'scripts/mwm-successor-mutants.py':
                    # Import this compile-only runner so a broken guard cannot
                    # start its rustc producers during this regression.
                    result = subprocess.run(
                        [sys.executable, '-O', '-c',
                         'import runpy, sys; runpy.run_path(sys.argv[1])',
                         str(ROOT / path)],
                        cwd=ROOT, capture_output=True, text=True, timeout=30,
                    )
                elif path == 'scripts/smp-user-qemu.py':
                    # This runner consumes a positional output directory
                    # directly, so omit it to stop before any producer.
                    result = self.invoke(path, flags=('-O',))
                else:
                    # --help prevents runners with required arguments from
                    # starting a guest even when their guard is absent.
                    result = self.invoke(path, '--help', flags=('-O',))
                self.require_refusal(result)

    def test_double_optimization_and_environment_are_refused(self):
        for flags, variables in ((('-OO',), {}), ((), {'PYTHONOPTIMIZE': '1'})):
            with self.subTest(flags=flags, variables=variables):
                env = dict(os.environ, **variables)
                self.require_refusal(self.invoke('scripts/check-rt.py', '--help',
                                                flags=flags, env=env))

    def test_isolation_ignores_inherited_optimization(self):
        env = dict(os.environ, PYTHONOPTIMIZE='1')
        result = self.invoke('scripts/ahci-image-check.py', '--self-test',
                             flags=('-I',), env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('AHCI IMAGE ORACLE OK', result.stdout)
        self.assertNotIn('optimized Python refused', result.stderr)

    def test_optimized_predicates_still_reject_without_startup_guard(self):
        # Exercise the verdict independently of the unsupported-interpreter
        # guard: a guard alone would hide checks still deleted by optimization.
        harness = '''
import ast
from pathlib import Path
import sys
path = Path(sys.argv[1])
tree = ast.parse(path.read_text())
tree.body = [node for node in tree.body if not (
    isinstance(node, ast.If) and any(
        isinstance(part, ast.Name) and part.id == '__debug__'
        for part in ast.walk(node.test)))]
scope = {'__file__': str(path), '__name__': 'oracle_predicate_regression'}
exec(compile(tree, str(path), 'exec', optimize=2), scope)
if path.name == 'check-smp-common.py':
    scope['check'](Path(sys.argv[2]).read_text().splitlines(), 2)
else:
    scope['check'](sys.argv[2])
'''
        with tempfile.TemporaryDirectory(prefix='oracle-predicates-') as temporary:
            log = Path(temporary) / 'deficient.log'
            log.write_text('ABSD BOOT OK\nFAILED\n')
            for path in LOG_ORACLES:
                with self.subTest(oracle=path):
                    result = subprocess.run(
                        [sys.executable, '-O', '-c', harness, str(ROOT / path), str(log)],
                        cwd=ROOT, capture_output=True, text=True, timeout=30,
                    )
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn('AssertionError:', result.stderr)
                    self.assertNotIn('optimized Python refused', result.stderr)

    def embedded_result(self, path, block, source, directory, remove_guard=False):
        temporary = Path(directory)
        log = temporary / 'serial.log'
        log.write_text('ABSD BOOT OK\n')
        (temporary / 'identity-refusal.log').write_bytes(b'')
        placement = temporary / 'vcpu-placement.json'
        placement.write_text('{"kvm":{"enabled":false,"present":true},'
                             '"host_topology":"shared","guest_topology":{},"vcpus":[]}')
        args = [str(log)]
        if path.endswith('cpu-identity-controls.sh'):
            args = [str(temporary)]
        elif path.endswith('capability-mutants.sh'):
            args += [str(temporary / 'captured.txt')]
        elif path.endswith('smp-bench-run.sh'):
            args = [str(temporary), '2']
        elif path.endswith('smp-app-pressure-run.sh'):
            args = [str(placement), '2'] if block == 0 else [str(log), '1']
        elif path.endswith('smp-app-scale-run.sh'):
            args += ['typed panic', 'outside', '4']
        elif path.endswith('smp-nway-startup-run.sh'):
            args += ['outside-gate', '4']
        elif path.endswith('smp-scale-run.sh'):
            log.write_text('SMP SCALE START phase=2 cpus=4\nABSD PANIC: typed panic\n')
            args += ['typed panic', 'wrong', '4', str(temporary)]
        elif path.endswith('smp-user-regression.sh') and block in (1, 2):
            args += ['ata']
        harness = '''
import ast
import sys
source = sys.stdin.read()
tree = ast.parse(source)
if sys.argv.pop(1) == 'strip-guard':
    tree.body = [node for node in tree.body if not (
        isinstance(node, ast.If) and any(
            isinstance(part, ast.Name) and part.id == '__debug__'
            for part in ast.walk(node.test)))]
exec(compile(tree, '<embedded-oracle>', 'exec', optimize=2), globals())
'''
        return subprocess.run(
            [sys.executable, '-O', '-c', harness,
             'strip-guard' if remove_guard else 'keep-guard', *args],
            input=source, cwd=ROOT, capture_output=True, text=True, timeout=30,
        )

    def test_embedded_oracles_refuse_optimization(self):
        blocks = 0
        for path in EMBEDDED_ORACLES:
            for block, (line, source) in enumerate(embedded_sources(ROOT / path)):
                blocks += 1
                with self.subTest(oracle=path, line=line), tempfile.TemporaryDirectory() as temporary:
                    self.require_refusal(self.embedded_result(path, block, source, temporary))
        self.assertEqual(blocks, 13)

    def test_embedded_optimized_predicates_reject_without_guard(self):
        for path in EMBEDDED_ORACLES:
            for block, (line, source) in enumerate(embedded_sources(ROOT / path)):
                with self.subTest(oracle=path, line=line), tempfile.TemporaryDirectory() as temporary:
                    result = self.embedded_result(path, block, source, temporary, remove_guard=True)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn('AssertionError:', result.stderr)
                    self.assertNotIn('optimized Python refused', result.stderr)


if __name__ == '__main__':
    unittest.main()
