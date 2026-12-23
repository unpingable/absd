#!/usr/bin/env python3
"""Actual runner admission and recipe selection, without launching a guest."""
import importlib.util
import json
import os
from pathlib import Path
import re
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


class Callers(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def kernel(self, name, tags):
        # Linked ELF fixture for the composition guard, not a runnable kernel.
        if 'ABSD_INIT_SCENARIO_TEST_V7' in tags:
            tags = tags + ['ABSD_TEST_SCENARIOS_V7', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'FUZZ status=', 'FUZZ FAILED', 'SPAWN HANDLE FUZZ OK', 'RIGHTS CHAIN FUZZ OK', 'FPU status=', 'FPU FAILED', 'peer_preempts=',
                           'SMP LIFECYCLE PHASE ', 'Created stop returned to spawner',
                           'MACHINE RECOVER TEST handing recover-only handle',
                           'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES', 'BSP REFUSAL FIXTURE', 'HANDOFF NEGATIVE FIXTURE', 'SMP AP USER RETURN WAS NOT REFUSED', 'XHCI FAULT INJECTED short-read', 'XHCI FAULT INJECTED command-timeout', 'XHCI FAULT INJECTED early-reclaim', 'XHCI FIRMWARE MODEL behaviour=', 'source=device next=substituted']
        if 'ABSD_INIT_SCENARIO_TEST_V7' in tags:
            tags = tags + ['pending RT fixture slot reused', 'stale pending fixture PID', 'RT fixture clock exhausted', 'HOSTILE status=', 'HOSTILE FAILED', 'HOSTILE OK']
        source = self.root / (name + '.s')
        extra = (catalog_fixture.catalog_asm(profile) if 'ABSD_INIT_SCENARIO_TEST_V7' in tags
                 else catalog_fixture.production_asm(profile) if 'ABSD_INIT_PRODUCTION_V1' in tags else '')
        if 'ABSD_TEST_SCENARIOS_V7' in tags:
            tags = [tag for tag in tags if tag != 'ABSD_TEST_SCENARIOS_V7']
            extra = '.section .absd_test_scenarios,"a"\n.asciz "ABSD_TEST_SCENARIOS_V7"\n' + extra
        source.write_text('.global _start\n.text\n_start: ret\n.section .rodata\n' +
                          ''.join(f'.asciz "{tag}"\n' for tag in tags) + extra)
        target = self.root / name
        subprocess.run(['cc', '-nostdlib', '-no-pie', str(source), '-o', str(target)], check=True)
        return target

    def test_actual_regression_refuses_wrong_profile_before_kvm(self):
        ordinary = self.kernel('ordinary', ['ABSD_INIT_PRODUCTION_V1'])
        test = self.kernel('test', ['ABSD_INIT_SCENARIO_TEST_V7',
                                  'ABSD_FPU_FIXTURE_V1', 'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1'])
        for kernel, mode in [(ordinary, 'rt-test'), (ordinary, 'rt-class'), (ordinary, 'default'), (test, 'guards')]:
            with self.subTest(mode=mode):
                result = subprocess.run(['sh', 'scripts/smp-user-regression.sh', str(kernel),
                                         str(self.root / ('out-' + mode)), mode], cwd=ROOT,
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('kernel profile refused', result.stderr)
                self.assertNotIn('/dev/kvm', result.stderr)

    def test_kernel_guard_requires_all_fixtures_and_refuses_mixed_or_old(self):
        ordinary = self.kernel('ordinary', ['ABSD_INIT_PRODUCTION_V1'])
        tags = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1', 'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1']
        test = self.kernel('test', tags)
        profile.check_kernel('production', ordinary)
        profile.check_kernel('test', test)
        for tags in [tags[:-1], tags[:2] + tags[3:], tags[:3] + tags[4:], tags + ['ABSD_INIT_PRODUCTION_V1'],
                     ['ABSD_INIT_SCENARIO_TEST_V2', *tags[1:]],
                     ['ABSD_INIT_FPU_TEST_V1', 'ABSD_FPU_FIXTURE_V1']]:
            with self.assertRaises(ValueError):
                profile.check_kernel('test', self.kernel('bad', tags))
        profile.check_kernel('production', ordinary)

    def test_campaign_routes_rt_to_test_and_other_cases_to_production(self):
        ordinary = self.kernel('ordinary', ['ABSD_INIT_PRODUCTION_V1'])
        test = self.kernel('test', ['ABSD_INIT_SCENARIO_TEST_V7',
                                  'ABSD_FPU_FIXTURE_V1', 'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1'])
        shim = self.root / 'sh'
        log = self.root / 'dispatch.jsonl'
        shim.write_text('#!/usr/bin/python3\nimport json, os, sys\n'
                        'with open(os.environ["DISPATCH_LOG"], "a") as f: '
                        'f.write(json.dumps(sys.argv[1:]) + "\\n")\n'
                        'sys.exit(7 if sys.argv[-1] == "block-ata" else 0)\n')
        shim.chmod(0o755)
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ['PATH'],
                   DISPATCH_LOG=str(log))
        result = subprocess.run(['/bin/sh', 'scripts/smp-user-campaign.sh', str(ordinary),
                                 str(self.root / 'campaign'), '0', str(test)], cwd=ROOT,
                                env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 7, result.stderr)
        rows = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertEqual([(r[1], r[-1]) for r in rows],
                         [(str(test), 'rt-test'), (str(test), 'rt-class'),
                          (str(ordinary), 'block-ata')])

    def test_extracted_make_recipes_select_explicit_test_build(self):
        for target in ['rt-iso', 'rt-class-iso', 'hostile-iso', 'machine-recover-iso', 'fuzz-iso']:
            result = subprocess.run(['make', '-n', target], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('--features test-init', result.stdout)
            build = 'machine-recover' if target == 'machine-recover-iso' else 'fpu'
            self.assertIn(f'cp build/{build}/target/debug/absd-kernel', result.stdout)

    def test_test_recipes_refuse_ordinary_kernel_before_iso_creation(self):
        ordinary = self.kernel('ordinary', ['ABSD_INIT_PRODUCTION_V1'])
        for build in ('fpu', 'machine-recover'):
            selected = self.root / f'build/{build}/target/debug/absd-kernel'
            selected.parent.mkdir(parents=True)
            shutil.copyfile(ordinary, selected)
        (self.root / 'scripts').symlink_to(ROOT / 'scripts', target_is_directory=True)
        for target, directory in [('hostile-iso', 'hostile-iso'),
                                  ('machine-recover-iso', 'machine-recover-iso'), ('fuzz-iso', 'fuzz-iso')]:
            with self.subTest(target=target):
                result = subprocess.run(['make', '-f', str(ROOT / 'Makefile'),
                                         # Skip compilation, retain the real profile guard.
                                         '-o', 'fpu-build', 'KERNEL_CARGO=true', target], cwd=self.root,
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('kernel profile refused', result.stderr)
                self.assertFalse((self.root / 'build' / directory).exists())

    def test_smp_controls_require_explicit_test_kernel_before_effects(self):
        ordinary = self.kernel('smp-ordinary', ['ABSD_INIT_PRODUCTION_V1'])
        test = self.kernel('smp-test', ['ABSD_INIT_SCENARIO_TEST_V7',
                            'ABSD_FPU_FIXTURE_V1', 'ABSD_RT_FIXTURE_V1',
                            'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1'])
        for script in ['smp-user-controls.sh', 'smp-preempt-controls.sh']:
            for arguments in [[], [str(ordinary)], [str(test)]]:
                with self.subTest(script=script, arguments=arguments):
                    out = self.root / (script + '-refused-' + str(len(arguments)) +
                                       ('-test' if arguments == [str(test)] else '-ordinary'))
                    # Missing/wrong test artifact, then wrong production artifact.
                    prod = test if arguments == [str(test)] else ordinary
                    args = [str(ordinary), str(prod), str(out)] + arguments
                    result = subprocess.run(['sh', 'scripts/' + script, *args],
                        cwd=ROOT, capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    if arguments:
                        self.assertIn('kernel profile refused', result.stderr)
                    else:
                        self.assertIn('test-init', result.stderr)
                    self.assertFalse(out.exists())

    def test_preempt_wrapper_forwards_explicit_test_kernel(self):
        shim = self.root / 'sh'
        log = self.root / 'wrapper.json'
        shim.write_text('#!/usr/bin/python3\nimport json, os, sys\n'
                        'open(os.environ["DISPATCH_LOG"], "w").write(json.dumps(sys.argv[1:]))\n'
                        'sys.exit(23)\n')
        shim.chmod(0o755)
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ['PATH'],
                   DISPATCH_LOG=str(log))
        args = ['prototype', 'production', str(self.root / 'wrapper-out'), 'explicit-test']
        result = subprocess.run(['/bin/sh', 'scripts/smp-preempt-controls.sh', *args],
                                cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertEqual(json.loads(log.read_text()), ['scripts/smp-user-controls.sh', *args])

    def test_smp_controls_route_cases_with_offline_guest_substitution(self):
        ordinary = self.kernel('route-production', ['ABSD_INIT_PRODUCTION_V1'])
        test = self.kernel('route-test', ['ABSD_INIT_SCENARIO_TEST_V7',
                           'ABSD_FPU_FIXTURE_V1', 'ABSD_RT_FIXTURE_V1',
                           'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1'])
        prototype = self.kernel('route-prototype', ['ABSD_INIT_PRODUCTION_V1'])
        source = (ROOT / 'scripts/smp-user-controls.sh').read_text()
        start = source.index('one() {')
        end = source.index('\n}\n', start) + 3
        # Only guest/ISO execution and the KVM device probe are substituted.
        # The actual argument admission, case selection and wrapper stay in use.
        replacement = r'''one() {
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$DISPATCH_LOG"
    mkdir -p "$out/$1"
    printf '%s\n' 'SMP STOP REPEAT phase=departed-before-drain' > "$out/$1/serial.log"
}
'''
        source = source[:start] + replacement + source[end:]
        probe = 'test -c /dev/kvm && test -r /dev/kvm && test -w /dev/kvm'
        self.assertEqual(source.count(probe), 1)
        source = source.replace(probe, ': # offline guest substitution')
        script = self.root / 'controls-substitution.sh'
        script.write_text(source)
        shim = self.root / 'sh'
        shim.write_text('#!/bin/sh\nexit 0\n')
        shim.chmod(0o755)
        log = self.root / 'routes.tsv'
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ['PATH'],
                   DISPATCH_LOG=str(log))
        result = subprocess.run(['/bin/sh', str(script), str(prototype), str(ordinary),
                    str(self.root / 'route-out'), str(test)], cwd=ROOT, env=env,
                    capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        routes = [line.split('\t') for line in log.read_text().splitlines()]
        self.assertEqual(routes, [
            ['suite-ordinary', str(test), 'suite'],
            ['suite-kernel-only', str(test), 'suite smp-kernel-only'],
            ['production-suite-refused', str(ordinary), 'suite'],
            ['lifecycle', str(test), 'smp-lifecycle'],
            ['created', str(test), 'smp-created-stop'],
            ['build-gate', str(ordinary), 'smp-user-test'],
            ['mode-gate', str(prototype), 'smp-user-double-claim'],
            ['conflicting', str(prototype), 'smp-user-test smp-created-stop'],
            ['production-ap-refuse', str(ordinary), 'smp-ap-user-refuse']])


    def test_exec_memory_grant_reaches_both_worker_spawn_vectors(self):
        # Source-order guard for the freestanding init vector; the native matrix
        # exercises its runtime consumer. Process-rights records follow the
        # console in both branches, so every startup handle position is stable.
        source = (ROOT / 'user/src/bin/init.rs').read_text()
        external = source[source.index('fn run_external_with('):]
        external = external[:external.index('\nfn ', 1)]
        worker = source[source.index('fn spawn_worker_brokered('):]
        worker = worker[:worker.index('\nfn ', 1)]
        self.assertIn('let execute_memory = selected == program::EXTERNAL_WORKLOAD && input_bytes == b"exec-memory\\n";', external)
        self.assertIn('local_writer,\n            graphics,\n            execute_memory,', external)
        self.assertIn('execute_memory: bool,', worker)
        for body in (external, worker):
            console = body.index('SpawnHandleCopy::console(output_writer, RIGHT_WRITE);')
            grant = body.index('copies[count] = SpawnHandleCopy::execute_memory();')
            self.assertLess(console, grant)
            self.assertIn('if execute_memory {', body)


    def test_fault_word_refusals_precede_every_device_access(self):
        # #188 (Codex U1b and slice 3 findings): a source-order guard only; the
        # native list boots each word on production. One entry-time function
        # refuses every fault word the build lacks before PCI, storage, NIC
        # or xHCI access.
        source = (ROOT / 'src/main.rs').read_text()
        call = source.index('refuse_unavailable_fixture_words(multiboot_info')
        body = source[source.index('fn refuse_unavailable_fixture_words('):]
        body = body[:body.index('\n}\n')]
        for word in ('b"nic-ring-fault"', 'b"nic-tx-hold"', 'b"nic-tx-hold-stuck"', 'b"usb-keyboard-test"',
                     'b"usb-keyboard-recovery-test="', 'b"usb-keyboard-fault="', 'b"xhci-fault="',
                     'b"xhci-firmware="', 'b"xhci-scratchpads="', 'b"xhci-pagesize="'):
            self.assertIn(word, body)
        # rustfmt can wrap the NIC arguments. Check the first probe, so a
        # later call with the expected argument cannot mask an early one.
        nic = re.search(r'\bprobe_nic\s*\(', source)
        self.assertIsNotNone(nic)
        self.assertLess(call, nic.start(), 'probe_nic')
        self.assertRegex(source[nic.end():], r'^\s*ring_fault\s*,')
        for entry in ('dma::snapshot_inherited()', 'block::probe(',
                      'xhci::qualify(', 'xhci::initialize_keyboard('):
            self.assertLess(call, source.index(entry), entry)


class DeadlinePropagation(unittest.TestCase):
    def test_workload_and_fixture_deadlines(self):
        subprocess.run([sys.executable, '-I', 'scripts/init-deadline-propagation.py'],
                       cwd=ROOT, check=True, timeout=120)


if __name__ == '__main__':
    unittest.main()
