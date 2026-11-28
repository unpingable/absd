#!/usr/bin/env python3
"""Exercise artifact selection with real linked ELF inputs, including contamination."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('init_profile', ROOT / 'scripts/check-init-profile.py')
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)
fixture_spec = importlib.util.spec_from_file_location('catalog_fixture', ROOT / 'scripts/init_catalog_fixture.py')
catalog_fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(catalog_fixture)


KEPT = profile.PRODUCTION_CATALOG


class Selection(unittest.TestCase):
    # Every other family's tags a complete test kernel carries.
    COMMON = ['ABSD_FPU_FIXTURE_V1', 'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1'] + [
        tag.decode() for tag in (profile.FPU_VERDICT + profile.RT_FIXTURE + profile.HOSTILE_VERDICT +
        profile.SMP_SCENARIO + profile.MACHINE_SCENARIO + profile.SUITE_SCENARIO +
        profile.KERNEL_SUITE_VERDICT + profile.C1_TRIGGERS + profile.U1_FAULTS + profile.FUZZ_SCENARIO +
        profile.FUZZ_VERDICT + profile.SMP_STOPPED_WAKE_FIXTURE + profile.SMP_CREATED_STOP_FIXTURE +
        profile.SMP_LIFECYCLE_DRAIN_FIXTURE + profile.SMP_LIFECYCLE_ASSEMBLY_FIXTURE +
        profile.SMP_AP_BACKEND_FIXTURE + profile.SMP_PRIVATE_VERDICT)]

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def elf(self, name, tags, catalog=True, asm=''):
        # A complete test-init kernel carries the suite catalog (#188 slice
        # 4): every catalog row with its image. catalog=False omits the table;
        # a dict is passed to catalog_asm to build a variant (reserved rows,
        # bare images). Init ELFs (a single tag) never carry one.
        extra = ''
        if catalog is not False and len(tags) > 1 and 'ABSD_INIT_SCENARIO_TEST_V7' in tags:
            extra = catalog_fixture.catalog_asm(profile, **(catalog if isinstance(catalog, dict) else {}))
        elif catalog is not False and 'ABSD_INIT_PRODUCTION_V1' in tags:
            # An ordinary production kernel carries the production catalog.
            extra = catalog_fixture.production_asm(profile)
        source = self.root / (name + '.s')
        source.write_text('.global _start\n.text\n_start: ret\n'
                          '.section .absd_init_profile,"a"\n'
                          + ''.join(f'.asciz "{tag}"\n' for tag in tags) + extra + asm)
        target = self.root / name
        subprocess.run(['cc', '-nostdlib', '-no-pie', str(source), '-o', str(target)], check=True)
        return target

    def test_wrong_profile_refuses_then_clean_selection_recovers(self):
        production = self.elf('init', ['ABSD_INIT_PRODUCTION_V1'])
        qualification = self.elf('test_init', ['ABSD_INIT_SCENARIO_TEST_V7'])
        fixture = self.elf('fpu_mxcsr', ['ABSD_FPU_FIXTURE_V1'])
        profile.check('production', production, None)
        rt = self.elf('rt_probe', ['ABSD_RT_FIXTURE_V1'])
        hostile = self.elf('hostile', ['ABSD_HOSTILE_FIXTURE_V1'])
        profile.check('test', qualification, fixture, rt, hostile, fuzz_fixture=self.elf('fuzz-required', ['ABSD_FUZZ_FIXTURE_V1']))
        portable = self.elf('portability', ['ABSD_INIT_PORTABILITY_V1'])
        profile.check('portability', portable, None)
        with self.assertRaises(ValueError):
            profile.check('portability', qualification, None)
        for mode, init, child in [('production', qualification, None),
                                  ('test', production, fixture),
                                  ('test', qualification, None),
                                  ('production', production, fixture)]:
            with self.subTest(mode=mode, init=init.name, child=child):
                with self.assertRaises(ValueError):
                    profile.check(mode, init, child)
        profile.check('production', production, None)

    def test_rt_fixture_is_required_and_old_fpu_only_identity_refuses(self):
        init = self.elf('multi', ['ABSD_INIT_SCENARIO_TEST_V7'])
        old = self.elf('old', ['ABSD_INIT_FPU_TEST_V1'])
        fpu = self.elf('fpu', ['ABSD_FPU_FIXTURE_V1'])
        rt = self.elf('rt', ['ABSD_RT_FIXTURE_V1'])
        hostile = self.elf('hostile', ['ABSD_HOSTILE_FIXTURE_V1'])
        profile.check('test', init, fpu, rt, hostile, fuzz_fixture=self.elf('fuzz-required', ['ABSD_FUZZ_FIXTURE_V1']))
        for selected, first, second in [(old, fpu, rt), (init, fpu, None),
                                        (init, rt, fpu), (init, None, rt)]:
            with self.subTest(init=selected, fpu=first, rt=second):
                with self.assertRaises(ValueError):
                    profile.check('test', selected, first, second, hostile, fuzz_fixture=self.elf('fuzz-required', ['ABSD_FUZZ_FIXTURE_V1']))
        production = self.elf('ordinary', ['ABSD_INIT_PRODUCTION_V1'])
        with self.assertRaises(ValueError):
            profile.check('production', production, None, rt)
        profile.check('production', production, None)

    def test_hostile_fixture_and_v5_identity_required(self):
        init = self.elf('v5', ['ABSD_INIT_SCENARIO_TEST_V7'])
        old = self.elf('v2', ['ABSD_INIT_SCENARIO_TEST_V2'])
        fpu = self.elf('fpu', ['ABSD_FPU_FIXTURE_V1'])
        rt = self.elf('rt', ['ABSD_RT_FIXTURE_V1'])
        hostile = self.elf('hostile', ['ABSD_HOSTILE_FIXTURE_V1'])
        profile.check('test', init, fpu, rt, hostile, fuzz_fixture=self.elf('fuzz-required', ['ABSD_FUZZ_FIXTURE_V1']))
        for selected, first, second, third in [(old, fpu, rt, hostile),
                (init, fpu, rt, None), (init, hostile, rt, fpu),
                (init, fpu, hostile, rt)]:
            with self.subTest(selected=selected, fixtures=(first, second, third)):
                with self.assertRaises(ValueError):
                    profile.check('test', selected, first, second, third, fuzz_fixture=self.elf('fuzz-required', ['ABSD_FUZZ_FIXTURE_V1']))
        production = self.elf('ordinary', ['ABSD_INIT_PRODUCTION_V1'])
        with self.assertRaises(ValueError):
            profile.check('production', production, None, None, hostile)
        profile.check('production', production, None)

    def test_deliberately_contaminated_production_artifact_refuses(self):
        contaminated = self.elf('mixed', ['ABSD_INIT_PRODUCTION_V1', 'ABSD_INIT_SCENARIO_TEST_V7'])
        with self.assertRaises(ValueError):
            profile.check('production', contaminated, None)

    def test_missing_or_unknown_artifact_identity_refuses(self):
        for tag in ['', 'ABSD_UNKNOWN_V1']:
            with self.subTest(tag=tag):
                with self.assertRaises(ValueError):
                    profile.check('production', self.elf('unknown', [tag]), None)

    def test_kernel_fpu_verdict_contamination_refuses(self):
        clean = self.elf('kernel-clean', ['ABSD_INIT_PRODUCTION_V1'])
        profile.check_kernel('production', clean)
        for index, tag in enumerate(['FPU status=', 'FPU FAILED', 'peer_preempts=',
                         'SMP LIFECYCLE PHASE ', 'Created stop returned to spawner',
                         'MACHINE RECOVER TEST handing recover-only handle',
                         'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES']):
            with self.subTest(tag=tag):
                contaminated = self.elf(f'kernel-mixed-{index}',
                                        ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaises(ValueError):
                    profile.check_kernel('production', contaminated)
        profile.check_kernel('production', clean)

    def test_kernel_test_profile_requires_real_fpu_verdict(self):
        identities = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                      'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1', 'SPAWN HANDLE FUZZ OK', 'RIGHTS CHAIN FUZZ OK', 'FUZZ status=', 'FUZZ FAILED', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        identities += ['pending RT fixture slot reused', 'stale pending fixture PID', 'RT fixture clock exhausted', 'HOSTILE status=', 'HOSTILE FAILED', 'HOSTILE OK']
        identities += ['SMP LIFECYCLE PHASE ', 'Created stop returned to spawner', 'MACHINE RECOVER TEST handing recover-only handle', 'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES', 'BSP REFUSAL FIXTURE', 'HANDOFF NEGATIVE FIXTURE', 'SMP AP USER RETURN WAS NOT REFUSED', 'XHCI FAULT INJECTED short-read', 'XHCI FAULT INJECTED command-timeout', 'XHCI FAULT INJECTED early-reclaim', 'XHCI FIRMWARE MODEL behaviour=', 'source=device next=substituted']
        missing = self.elf('kernel-missing-verdict', identities)
        with self.assertRaises(ValueError):
            profile.check_kernel('test', missing)
        good = self.elf('kernel-test', identities +
                        ['FPU status=', 'FPU FAILED', 'peer_preempts=',
                         'SMP LIFECYCLE PHASE ', 'Created stop returned to spawner',
                         'MACHINE RECOVER TEST handing recover-only handle',
                         'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES', 'BSP REFUSAL FIXTURE', 'HANDOFF NEGATIVE FIXTURE', 'SMP AP USER RETURN WAS NOT REFUSED', 'XHCI FAULT INJECTED short-read', 'XHCI FAULT INJECTED command-timeout', 'XHCI FAULT INJECTED early-reclaim', 'XHCI FIRMWARE MODEL behaviour=', 'source=device next=substituted'])
        profile.check_kernel('test', good)

    def test_debug_only_verdict_is_not_loaded_code(self):
        clean = self.elf('debug-clean', ['ABSD_INIT_PRODUCTION_V1'])
        debug = self.root / 'debug-bytes'
        debug.write_bytes(b'FPU status=\0FPU FAILED\0peer_preempts=\0'
                          b'pending RT fixture slot reused\0stale pending fixture PID\0'
                          b'RT fixture clock exhausted\0HOSTILE status=\0HOSTILE FAILED\0HOSTILE OK\0')
        with_debug = self.root / 'debug-kernel'
        subprocess.run(['objcopy', '--add-section', f'.debug_test={debug}',
                        str(clean), str(with_debug)], check=True, capture_output=True)
        profile.check_kernel('production', with_debug)

    def test_stale_v3_refuses_in_init_and_both_kernel_profiles(self):
        old = self.elf('stale-v3', ['ABSD_INIT_SCENARIO_TEST_V3'])
        fpu = self.elf('fpu-v3', ['ABSD_FPU_FIXTURE_V1'])
        rt = self.elf('rt-v3', ['ABSD_RT_FIXTURE_V1'])
        hostile = self.elf('hostile-v3', ['ABSD_HOSTILE_FIXTURE_V1'])
        with self.assertRaises(ValueError):
            profile.check('test', old, fpu, rt, hostile, fuzz_fixture=self.elf('fuzz-required', ['ABSD_FUZZ_FIXTURE_V1']))
        for selected in ['production', 'test']:
            with self.assertRaises(ValueError):
                profile.check_kernel(selected, self.elf('stale-kernel-' + selected,
                    ['ABSD_INIT_PRODUCTION_V1', 'ABSD_INIT_SCENARIO_TEST_V3']))

    def test_smp_scenario_contamination_refuses_and_debug_is_ignored(self):
        for tag in ['SMP LIFECYCLE PHASE ', 'Created stop returned to spawner']:
            with self.subTest(tag=tag):
                clean = self.elf('smp-clean', ['ABSD_INIT_PRODUCTION_V1'])
                bad = self.elf('smp-bad', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaises(ValueError):
                    profile.check_kernel('production', bad)
                data = self.root / 'debug-smp-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'debug-smp-kernel'
                subprocess.run(['objcopy', '--add-section', f'.debug_smp={data}',
                                str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)

    def test_test_kernel_requires_each_smp_scenario(self):
        base = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1',
                'FPU status=', 'FPU FAILED', 'peer_preempts=',
                'MACHINE RECOVER TEST handing recover-only handle',
                'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES', 'BSP REFUSAL FIXTURE', 'HANDOFF NEGATIVE FIXTURE', 'SMP AP USER RETURN WAS NOT REFUSED', 'XHCI FAULT INJECTED short-read', 'XHCI FAULT INJECTED command-timeout', 'XHCI FAULT INJECTED early-reclaim', 'XHCI FIRMWARE MODEL behaviour=', 'source=device next=substituted', 'ABSD_FUZZ_FIXTURE_V1', 'SPAWN HANDLE FUZZ OK', 'RIGHTS CHAIN FUZZ OK', 'FUZZ status=', 'FUZZ FAILED', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        base += ['pending RT fixture slot reused', 'stale pending fixture PID', 'RT fixture clock exhausted', 'HOSTILE status=', 'HOSTILE FAILED', 'HOSTILE OK']
        tags = ['SMP LIFECYCLE PHASE ', 'Created stop returned to spawner']
        for missing in tags:
            with self.subTest(missing=missing):
                with self.assertRaises(ValueError):
                    profile.check_kernel('test', self.elf('missing-smp', base +
                                         [tag for tag in tags if tag != missing]))
        profile.check_kernel('test', self.elf('complete-smp', base + tags))

    def test_v4_is_stale_in_init_and_mixed_current_kernels(self):
        old = self.elf('stale-v4', ['ABSD_INIT_SCENARIO_TEST_V4'])
        children = [self.elf(name, [tag]) for name, tag in [
            ('fpu-v4', 'ABSD_FPU_FIXTURE_V1'), ('rt-v4', 'ABSD_RT_FIXTURE_V1'),
            ('hostile-v4', 'ABSD_HOSTILE_FIXTURE_V1')]]
        with self.assertRaises(ValueError):
            profile.check('test', old, *children, fuzz_fixture=self.elf('fuzz-required', ['ABSD_FUZZ_FIXTURE_V1']))
        identities = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_INIT_SCENARIO_TEST_V4',
                      'ABSD_FPU_FIXTURE_V1', 'ABSD_RT_FIXTURE_V1',
                      'ABSD_HOSTILE_FIXTURE_V1', 'FPU status=', 'FPU FAILED',
                      'peer_preempts=', 'SMP LIFECYCLE PHASE ',
                      'Created stop returned to spawner',
                      'MACHINE RECOVER TEST handing recover-only handle',
                      'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES', 'BSP REFUSAL FIXTURE', 'HANDOFF NEGATIVE FIXTURE', 'SMP AP USER RETURN WAS NOT REFUSED', 'XHCI FAULT INJECTED short-read', 'XHCI FAULT INJECTED command-timeout', 'XHCI FAULT INJECTED early-reclaim', 'XHCI FIRMWARE MODEL behaviour=', 'source=device next=substituted', 'ABSD_FUZZ_FIXTURE_V1', 'SPAWN HANDLE FUZZ OK', 'RIGHTS CHAIN FUZZ OK', 'FUZZ status=', 'FUZZ FAILED', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        identities += ['pending RT fixture slot reused', 'stale pending fixture PID', 'RT fixture clock exhausted', 'HOSTILE status=', 'HOSTILE FAILED', 'HOSTILE OK']
        with self.assertRaises(ValueError):
            profile.check_kernel('test', self.elf('mixed-v4-v5', identities))

    def test_machine_scenario_loaded_contamination_and_debug(self):
        for tag in ['MACHINE RECOVER TEST handing recover-only handle',
                    'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES']:
            with self.subTest(tag=tag):
                clean = self.elf('machine-clean', ['ABSD_INIT_PRODUCTION_V1'])
                with self.assertRaises(ValueError):
                    profile.check_kernel('production', self.elf('machine-bad',
                                         ['ABSD_INIT_PRODUCTION_V1', tag]))
                data = self.root / 'machine-debug-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'machine-debug-kernel'
                subprocess.run(['objcopy', '--add-section', f'.debug_machine={data}',
                                str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)

    def test_test_profile_requires_each_machine_scenario_signature(self):
        base = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1',
                'FPU status=', 'FPU FAILED', 'peer_preempts=',
                'SMP LIFECYCLE PHASE ', 'Created stop returned to spawner', 'ABSD_FUZZ_FIXTURE_V1', 'SPAWN HANDLE FUZZ OK', 'RIGHTS CHAIN FUZZ OK', 'FUZZ status=', 'FUZZ FAILED', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        base += ['pending RT fixture slot reused', 'stale pending fixture PID', 'RT fixture clock exhausted', 'HOSTILE status=', 'HOSTILE FAILED', 'HOSTILE OK']
        tags = ['MACHINE RECOVER TEST handing recover-only handle',
                'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES', 'BSP REFUSAL FIXTURE', 'HANDOFF NEGATIVE FIXTURE', 'SMP AP USER RETURN WAS NOT REFUSED', 'XHCI FAULT INJECTED short-read', 'XHCI FAULT INJECTED command-timeout', 'XHCI FAULT INJECTED early-reclaim', 'XHCI FIRMWARE MODEL behaviour=', 'source=device next=substituted']
        for missing in tags:
            with self.subTest(missing=missing):
                with self.assertRaises(ValueError):
                    profile.check_kernel('test', self.elf('machine-missing', base +
                                         [tag for tag in tags if tag != missing]))
        profile.check_kernel('test', self.elf('machine-complete', base + tags))

    def test_production_kernel_with_suite_scenario_refuses(self):
        # #185: the mode-0 suite is test-init only.
        for index, tag in enumerate(profile.SUITE_SCENARIO):
            with self.subTest(tag=tag):
                mixed = self.elf(f'suite-mixed-{index}', ['ABSD_INIT_PRODUCTION_V1', tag.decode()])
                with self.assertRaisesRegex(ValueError, 'suite test scenario'):
                    profile.check_kernel('production', mixed)
        profile.check_kernel('production', self.elf('suite-clean', ['ABSD_INIT_PRODUCTION_V1']))

    def test_production_kernel_with_kernel_suite_verdict_refuses(self):
        # #188 slice 0: the kernel's mode-0 suite verdict is test-init only.
        for index, tag in enumerate(profile.KERNEL_SUITE_VERDICT):
            with self.subTest(tag=tag):
                mixed = self.elf(f'ksuite-mixed-{index}', ['ABSD_INIT_PRODUCTION_V1', tag.decode()])
                with self.assertRaisesRegex(ValueError, 'kernel suite verdict'):
                    profile.check_kernel('production', mixed)

    def test_core_negative_triggers_only_in_qualification_builds(self):
        # #188 C1: only a positively declared prototype may carry triggers
        # with the production init identity. Missing refusal text is no grant.
        gate = profile.PROTOTYPE_GATE.decode()
        marker = 'ABSD_SMP_USER_TEST_PROTOTYPE_V1'
        for index, tag in enumerate(profile.C1_TRIGGERS):
            with self.subTest(tag=tag):
                for refusal in ([], [gate]):
                    with self.subTest(refusal=refusal):
                        mixed = self.elf(f'c1-mixed-{index}',
                            ['ABSD_INIT_PRODUCTION_V1', tag.decode()] + refusal)
                        with self.assertRaisesRegex(ValueError, 'core negative trigger'):
                            profile.check_kernel('production', mixed)
                prototype = self.elf(f'c1-proto-{index}',
                    ['ABSD_INIT_PRODUCTION_V1', marker, tag.decode()])
                profile.check_kernel('production', prototype)
                debug = self.elf(f'c1-debug-{index}',
                    ['ABSD_INIT_PRODUCTION_V1', tag.decode()],
                    asm=f'.section .debug_prototype,""\n.asciz "{marker}"\n')
                with self.assertRaisesRegex(ValueError, 'core negative trigger'):
                    profile.check_kernel('production', debug)
                # A prototype marker cannot relax test mode's completeness.
                common = ['ABSD_INIT_SCENARIO_TEST_V7', marker] + self.COMMON
                profile.check_kernel('test', self.elf(f'c1-test-{index}', common))
                with self.assertRaisesRegex(ValueError, 'missing core negative trigger'):
                    profile.check_kernel('test', self.elf(f'c1-test-missing-{index}',
                        [entry for entry in common if entry != tag.decode()]))
        profile.check_kernel('production', self.elf('c1-clean', ['ABSD_INIT_PRODUCTION_V1', gate]))

    def test_production_kernel_with_xhci_fault_injection_refuses(self):
        # #188 U1: injected xHCI controller faults are test-init only.
        for index, tag in enumerate(profile.U1_FAULTS):
            with self.subTest(tag=tag):
                mixed = self.elf(f'u1-mixed-{index}', ['ABSD_INIT_PRODUCTION_V1', tag.decode()])
                with self.assertRaisesRegex(ValueError, 'xHCI fault injection'):
                    profile.check_kernel('production', mixed)

    def test_fault_qualification_profile_hooks(self):
        # #188 slice 3: ordinary production refuses any hook; the
        # fault-qualification build needs every hook and stays production.
        gate = profile.PROTOTYPE_GATE.decode()
        hooks = [tag.decode() for tag in profile.FAULT_HOOKS]
        usb = [tag.decode() for tag in profile.USB_CONSOLE_TEST]
        for index, tag in enumerate(hooks):
            with self.subTest(tag=tag):
                mixed = self.elf(f's3-mixed-{index}', ['ABSD_INIT_PRODUCTION_V1', gate, tag])
                with self.assertRaisesRegex(ValueError, 'fault hook'):
                    profile.check_kernel('production', mixed)
                partial = self.elf(f's3-partial-{index}', ['ABSD_INIT_PRODUCTION_V1', gate] + usb + [h for h in hooks if h != tag])
                with self.assertRaisesRegex(ValueError, 'missing a fault hook'):
                    profile.check_kernel('fault-qualification', partial)
        profile.check_kernel('fault-qualification', self.elf('s3-full', ['ABSD_INIT_PRODUCTION_V1', gate] + hooks + usb))
        with self.assertRaises(ValueError):
            profile.check_kernel('fault-qualification', self.elf('s3-test', ['ABSD_INIT_SCENARIO_TEST_V7'] + hooks + usb))

    def test_production_kernel_refuses_each_removed_suite_program(self):
        # #188 slice 4: the ordinary catalog embeds only the four
        # demonstrations; any removed suite program's marker anywhere is
        # refused, and so is any available suite row (even without a marker).
        for index, tag in enumerate(profile.CATALOG_SUITE_PROGRAMS):
            with self.subTest(tag=tag):
                mixed = self.elf(f's4-mixed-{index}', ['ABSD_INIT_PRODUCTION_V1', tag.decode()])
                with self.assertRaisesRegex(ValueError, 'suite catalog program'):
                    profile.check_kernel('production', mixed)
                qualified = self.elf(f's4-fq-mixed-{index}', ['ABSD_INIT_PRODUCTION_V1', profile.PROTOTYPE_GATE.decode(), tag.decode()] +
                                     [t.decode() for t in profile.FAULT_HOOKS + profile.USB_CONSOLE_TEST])
                with self.assertRaisesRegex(ValueError, 'suite catalog program'):
                    profile.check_kernel('fault-qualification', qualified)
        profile.check_kernel('production', self.elf('s4-clean', ['ABSD_INIT_PRODUCTION_V1']))
        everything = [name for name in profile.abi_names() if name not in KEPT]
        for name in profile.SUITE_PROGRAMS:
            with self.subTest(row=name):
                reserved = [other for other in everything if other != name]
                production = self.elf(f's4-row-{name}', ['ABSD_INIT_PRODUCTION_V1'], catalog=False,
                                      asm=catalog_fixture.catalog_asm(profile, reserved=reserved, markers=False))
                with self.assertRaisesRegex(ValueError, 'production kernel contains suite catalog program'):
                    profile.check_kernel('production', production)
        allreserved = self.elf('s4-reserved', ['ABSD_INIT_PRODUCTION_V1'], catalog=False,
                               asm=catalog_fixture.catalog_asm(profile, reserved=everything))
        profile.check_kernel('production', allreserved)

    def test_test_kernel_binds_each_suite_program_to_its_own_catalog_image(self):
        # A marker found anywhere else in the kernel (test init prints some
        # of them) must not stand in for the program's own image: for every
        # suite program, a test kernel whose own row is reserved, empty of
        # its marker, or missing still carries the marker elsewhere and must
        # be refused. Each case removes only that program's evidence.
        profile.check_kernel('test', self.elf('s4-test-full', ['ABSD_INIT_SCENARIO_TEST_V7'] + self.COMMON))
        for name in profile.SUITE_PROGRAMS:
            marker = profile.SUITE_PROGRAM_MARKERS[name]
            elsewhere = [marker.decode()] if marker else []
            variants = [('reserved', dict(reserved=[name]))]
            if marker:
                variants.append(('bare', dict(bare=[name])))
            for label, catalog in variants:
                with self.subTest(program=name, variant=label):
                    kernel = self.elf(f's4-test-{label}-{name}',
                                      ['ABSD_INIT_SCENARIO_TEST_V7'] + self.COMMON + elsewhere, catalog=catalog)
                    with self.assertRaisesRegex(ValueError, 'missing suite catalog program'):
                        profile.check_kernel('test', kernel)
        with self.assertRaisesRegex(ValueError, 'catalog not found'):
            profile.check_kernel('test', self.elf('s4-test-nocatalog',
                                 ['ABSD_INIT_SCENARIO_TEST_V7'] + self.COMMON, catalog=False))

    def test_declared_image_must_cover_the_elf_header(self):
        # The ELF identification must lie inside the row's declared image:
        # a one-byte declared length cannot borrow the following bytes.
        for name in profile.SUITE_PROGRAMS:
            with self.subTest(program=name):
                kernel = self.elf(f's4-short-{name}', ['ABSD_INIT_SCENARIO_TEST_V7'] + self.COMMON,
                                  catalog=dict(short=[name]))
                with self.assertRaisesRegex(ValueError, 'catalog not found|missing suite catalog program'):
                    profile.check_kernel('test', kernel)

    def test_production_kernel_must_have_a_locatable_catalog(self):
        # Losing the catalog must never disable the production rules.
        with self.assertRaisesRegex(ValueError, 'production kernel catalog not found'):
            profile.check_kernel('production', self.elf('s4-prod-nocatalog', ['ABSD_INIT_PRODUCTION_V1'], catalog=False))
        with self.assertRaisesRegex(ValueError, 'production kernel catalog not found'):
            profile.check_kernel('fault-qualification', self.elf(
                's4-fq-nocatalog', ['ABSD_INIT_PRODUCTION_V1', profile.PROTOTYPE_GATE.decode()] +
                [t.decode() for t in profile.FAULT_HOOKS + profile.USB_CONSOLE_TEST], catalog=False))
        # An available suite row that also breaks the table (as a renamed
        # shared "reserved" string would) cannot hide: the table is not found.
        asm = catalog_fixture.production_asm(profile).replace('.ascii "reserved"', '.ascii "reservex"', 1)
        with self.assertRaisesRegex(ValueError, 'production kernel catalog not found'):
            profile.check_kernel('production', self.elf('s4-prod-damaged', ['ABSD_INIT_PRODUCTION_V1'], catalog=False, asm=asm))
        # A required production program may not be reserved, and the four
        # earlier reserved slots must stay reserved.
        for name in ('shell', 'init', 'file-server', 'logd', 'hello-b'):
            reserved = [n for n in profile.abi_names() if n not in KEPT or n == name]
            kernel = self.elf(f's4-prod-req-{name}', ['ABSD_INIT_PRODUCTION_V1'], catalog=False,
                              asm=catalog_fixture.catalog_asm(profile, reserved=reserved, markers=False))
            with self.assertRaisesRegex(ValueError, 'catalog not found|lacks a required program'):
                profile.check_kernel('production', kernel)
        for name in ('fuzz', 'hostile-probe', 'rt-probe', 'fpu-mxcsr'):
            reserved = [n for n in profile.abi_names() if n not in KEPT and n != name]
            kernel = self.elf(f's4-prod-avail-{name}', ['ABSD_INIT_PRODUCTION_V1'], catalog=False,
                              asm=catalog_fixture.catalog_asm(profile, reserved=reserved, markers=False))
            with self.assertRaisesRegex(ValueError, 'contains suite catalog program'):
                profile.check_kernel('production', kernel)

    def test_shell_usb_console_test_mode_only_in_fault_qualification(self):
        # #188 slice 4: the shell's USB console mode is a user feature passed
        # only by the fault-qualification build.
        gate = profile.PROTOTYPE_GATE.decode()
        hooks = [tag.decode() for tag in profile.FAULT_HOOKS]
        usb = [tag.decode() for tag in profile.USB_CONSOLE_TEST]
        for index, tag in enumerate(usb):
            with self.subTest(tag=tag):
                mixed = self.elf(f's4-usb-mixed-{index}', ['ABSD_INIT_PRODUCTION_V1', gate, tag])
                with self.assertRaisesRegex(ValueError, 'shell USB console test mode'):
                    profile.check_kernel('production', mixed)
                partial = self.elf(f's4-usb-partial-{index}',
                                   ['ABSD_INIT_PRODUCTION_V1', gate] + hooks + [t for t in usb if t != tag])
                with self.assertRaisesRegex(ValueError, 'missing shell USB console test mode'):
                    profile.check_kernel('fault-qualification', partial)

    def test_kernel_rt_fixture_contamination_refuses(self):
        for index, tag in enumerate(['pending RT fixture slot reused',
                                    'stale pending fixture PID', 'RT fixture clock exhausted']):
            with self.subTest(tag=tag):
                mixed = self.elf(f'rt-mixed-{index}', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaises(ValueError):
                    profile.check_kernel('production', mixed)


    def test_kernel_hostile_verdict_contamination_refuses(self):
        for index, tag in enumerate(['HOSTILE status=', 'HOSTILE FAILED', 'HOSTILE OK']):
            with self.subTest(tag=tag):
                mixed = self.elf(f'hostile-mixed-{index}', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaises(ValueError):
                    profile.check_kernel('production', mixed)


    def test_kernel_test_profile_requires_both_sibling_families(self):
        identities = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                      'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1', 'SPAWN HANDLE FUZZ OK', 'RIGHTS CHAIN FUZZ OK', 'FUZZ status=', 'FUZZ FAILED', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        identities += ['SMP LIFECYCLE PHASE ', 'Created stop returned to spawner', 'MACHINE RECOVER TEST handing recover-only handle', 'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES', 'BSP REFUSAL FIXTURE', 'HANDOFF NEGATIVE FIXTURE', 'SMP AP USER RETURN WAS NOT REFUSED', 'XHCI FAULT INJECTED short-read', 'XHCI FAULT INJECTED command-timeout', 'XHCI FAULT INJECTED early-reclaim', 'XHCI FIRMWARE MODEL behaviour=', 'source=device next=substituted']
        fpu = ['FPU status=', 'FPU FAILED', 'peer_preempts=']
        rt = ['pending RT fixture slot reused', 'stale pending fixture PID', 'RT fixture clock exhausted']
        hostile = ['HOSTILE status=', 'HOSTILE FAILED', 'HOSTILE OK']
        profile.check_kernel('test', self.elf('all-families', identities + fpu + rt + hostile))
        for name, tags in [('missing-rt', identities + fpu + hostile),
                           ('missing-hostile', identities + fpu + rt)]:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    profile.check_kernel('test', self.elf(name, tags))

    def test_current_v7_init_and_kernel_are_current(self):
        init = self.elf('v6-current', ['ABSD_INIT_SCENARIO_TEST_V7'])
        children = [self.elf(name, [tag]) for name, tag in [
            ('v6-fpu', 'ABSD_FPU_FIXTURE_V1'), ('v6-rt', 'ABSD_RT_FIXTURE_V1'),
            ('v6-hostile', 'ABSD_HOSTILE_FIXTURE_V1')]]
        profile.check('test', init, *children, fuzz_fixture=self.elf('fuzz-required', ['ABSD_FUZZ_FIXTURE_V1']))
        tags = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1',
                'FPU status=', 'FPU FAILED', 'peer_preempts=',
                'pending RT fixture slot reused', 'stale pending fixture PID',
                'RT fixture clock exhausted', 'HOSTILE status=', 'HOSTILE FAILED',
                'HOSTILE OK', 'SMP LIFECYCLE PHASE ', 'Created stop returned to spawner',
                'MACHINE RECOVER TEST handing recover-only handle',
                'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES', 'BSP REFUSAL FIXTURE', 'HANDOFF NEGATIVE FIXTURE', 'SMP AP USER RETURN WAS NOT REFUSED', 'XHCI FAULT INJECTED short-read', 'XHCI FAULT INJECTED command-timeout', 'XHCI FAULT INJECTED early-reclaim', 'XHCI FIRMWARE MODEL behaviour=', 'source=device next=substituted', 'ABSD_FUZZ_FIXTURE_V1', 'SPAWN HANDLE FUZZ OK', 'RIGHTS CHAIN FUZZ OK', 'FUZZ status=', 'FUZZ FAILED', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        profile.check_kernel('test', self.elf('v6-all-families', tags))

    def test_reconciled_identity_refuses_every_prior_init(self):
        children = [self.elf(name, [tag]) for name, tag in [
            ('old-fpu', 'ABSD_FPU_FIXTURE_V1'), ('old-rt', 'ABSD_RT_FIXTURE_V1'),
            ('old-hostile', 'ABSD_HOSTILE_FIXTURE_V1')]]
        old = ['ABSD_INIT_FPU_TEST_V1'] + [
            f'ABSD_INIT_SCENARIO_TEST_V{version}' for version in range(2, 7)]
        for index, tag in enumerate(old):
            with self.subTest(tag=tag):
                with self.assertRaises(ValueError):
                    profile.check('test', self.elf('old-init-' + str(index), [tag]), *children, fuzz_fixture=self.elf('fuzz-required', ['ABSD_FUZZ_FIXTURE_V1']))

        # Keep all other families valid so each stale marker is the sole defect.
        current = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                   'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1',
                   'FPU status=', 'FPU FAILED', 'peer_preempts=',
                   'pending RT fixture slot reused', 'stale pending fixture PID',
                   'RT fixture clock exhausted', 'HOSTILE status=', 'HOSTILE FAILED',
                   'HOSTILE OK', 'SMP LIFECYCLE PHASE ', 'Created stop returned to spawner',
                   'MACHINE RECOVER TEST handing recover-only handle',
                   'machine recover through a recover-only handle returned', 'init: spawning demonstration programs', 'machine handle took a right outside its kind', 'USER PROCESS SUITE FAILED', 'SUITE PREDICATES', 'BSP REFUSAL FIXTURE', 'HANDOFF NEGATIVE FIXTURE', 'SMP AP USER RETURN WAS NOT REFUSED', 'XHCI FAULT INJECTED short-read', 'XHCI FAULT INJECTED command-timeout', 'XHCI FAULT INJECTED early-reclaim', 'XHCI FIRMWARE MODEL behaviour=', 'source=device next=substituted', 'ABSD_FUZZ_FIXTURE_V1', 'SPAWN HANDLE FUZZ OK', 'RIGHTS CHAIN FUZZ OK', 'FUZZ status=', 'FUZZ FAILED', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        for index, tag in enumerate(old):
            with self.subTest(kernel_stale=tag):
                with self.assertRaises(ValueError):
                    profile.check_kernel('test', self.elf('old-kernel-' + str(index),
                                                        current + [tag]))
                with self.assertRaises(ValueError):
                    profile.check_kernel('production', self.elf('old-prod-' + str(index),
                                          ['ABSD_INIT_PRODUCTION_V1', tag]))

    def test_fuzz_fixture_is_required_and_swapped_artifacts_refuse(self):
        init = self.elf('fuzz-init', ['ABSD_INIT_SCENARIO_TEST_V7'])
        children = [self.elf(name, [tag]) for name, tag in [
            ('fpu', 'ABSD_FPU_FIXTURE_V1'), ('rt', 'ABSD_RT_FIXTURE_V1'),
            ('hostile', 'ABSD_HOSTILE_FIXTURE_V1'), ('fuzz', 'ABSD_FUZZ_FIXTURE_V1')]]
        profile.check('test', init, *children)
        with self.assertRaisesRegex(ValueError, 'Fuzz fixture'):
            profile.check('test', init, *children[:3])
        for index in range(3):
            wrong = children.copy()
            wrong[index], wrong[3] = wrong[3], wrong[index]
            with self.subTest(index=index), self.assertRaises(ValueError):
                profile.check('test', init, *wrong)
        production = self.elf('fuzz-production', ['ABSD_INIT_PRODUCTION_V1'])
        with self.assertRaises(ValueError):
            profile.check('production', production, None, None, None, children[3])
        profile.check('production', production, None)

    def test_each_fuzz_signature_required_and_loaded_contamination_refuses(self):
        tags = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1',
                *[x.decode() for x in profile.FPU_VERDICT + profile.RT_FIXTURE +
                  profile.HOSTILE_VERDICT + profile.SMP_SCENARIO + profile.MACHINE_SCENARIO + profile.SUITE_SCENARIO + profile.KERNEL_SUITE_VERDICT + profile.C1_TRIGGERS + profile.U1_FAULTS], 'FUZZ status=', 'FUZZ FAILED', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        fuzz = ['SPAWN HANDLE FUZZ OK', 'RIGHTS CHAIN FUZZ OK']
        profile.check_kernel('test', self.elf('fuzz-complete', tags + fuzz))
        for tag in fuzz:
            with self.subTest(tag=tag):
                with self.assertRaisesRegex(ValueError, 'missing Fuzz scenario'):
                    profile.check_kernel('test', self.elf('fuzz-missing', tags + [x for x in fuzz if x != tag]))
                with self.assertRaisesRegex(ValueError, 'Fuzz test scenario'):
                    profile.check_kernel('production', self.elf('fuzz-contaminated', ['ABSD_INIT_PRODUCTION_V1', tag]))
                clean = self.elf('fuzz-clean', ['ABSD_INIT_PRODUCTION_V1'])
                data = self.root / 'fuzz-debug-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'fuzz-debug-kernel'
                subprocess.run(['objcopy', '--add-section', f'.debug_fuzz={data}', str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)


    def test_kernel_fuzz_verdict_contamination_refuses_and_debug_is_ignored(self):
        for tag in ['FUZZ status=', 'FUZZ FAILED']:
            with self.subTest(tag=tag):
                mixed = self.elf('kernel-fuzz-mixed', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaisesRegex(ValueError, 'Fuzz test verdict'):
                    profile.check_kernel('production', mixed)
                clean = self.elf('kernel-fuzz-clean', ['ABSD_INIT_PRODUCTION_V1'])
                data = self.root / 'kernel-fuzz-debug-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'kernel-fuzz-debug'
                subprocess.run(['objcopy', '--add-section', f'.debug_fuzz_verdict={data}',
                                str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)

    def test_test_kernel_requires_each_fuzz_verdict_with_other_families_complete(self):
        common = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                  'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1', 'stopped-wake fixture spawn failed', 'fixture user stack not mapped', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        common += [tag.decode() for tag in (profile.FPU_VERDICT + profile.RT_FIXTURE +
                    profile.HOSTILE_VERDICT + profile.SMP_SCENARIO +
                    profile.MACHINE_SCENARIO + profile.SUITE_SCENARIO + profile.KERNEL_SUITE_VERDICT + profile.C1_TRIGGERS + profile.U1_FAULTS + profile.FUZZ_SCENARIO)]
        verdict = ['FUZZ status=', 'FUZZ FAILED']
        profile.check_kernel('test', self.elf('kernel-fuzz-complete', common + verdict))
        for missing in verdict:
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(ValueError, 'missing Fuzz verdict'):
                    profile.check_kernel('test', self.elf('kernel-fuzz-missing',
                        common + [tag for tag in verdict if tag != missing]))


    def test_stopped_wake_fixture_contamination_refuses_and_debug_is_ignored(self):
        for tag in ['stopped-wake fixture spawn failed', 'fixture user stack not mapped']:
            with self.subTest(tag=tag):
                mixed = self.elf('stopped-wake-mixed', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaisesRegex(ValueError, 'stopped-wake fixture'):
                    profile.check_kernel('production', mixed)
                clean = self.elf('stopped-wake-clean', ['ABSD_INIT_PRODUCTION_V1'])
                data = self.root / 'stopped-wake-debug-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'stopped-wake-debug'
                subprocess.run(['objcopy', '--add-section', f'.debug_stopped_wake={data}',
                                str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)

    def test_test_kernel_requires_each_stopped_wake_fixture_tag(self):
        common = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                  'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1', 'Created spawner not CPU-owned', 'Created spawner stop was not committed', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        common += [tag.decode() for tag in (profile.FPU_VERDICT + profile.RT_FIXTURE +
                    profile.HOSTILE_VERDICT + profile.SMP_SCENARIO + profile.MACHINE_SCENARIO + profile.SUITE_SCENARIO + profile.KERNEL_SUITE_VERDICT + profile.C1_TRIGGERS + profile.U1_FAULTS +
                    profile.FUZZ_SCENARIO + profile.FUZZ_VERDICT)]
        tags = ['stopped-wake fixture spawn failed', 'fixture user stack not mapped']
        profile.check_kernel('test', self.elf('stopped-wake-complete', common + tags))
        for missing in tags:
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(ValueError, 'missing stopped-wake fixture'):
                    profile.check_kernel('test', self.elf('stopped-wake-missing',
                        common + [tag for tag in tags if tag != missing]))

    def test_created_stop_fixture_contamination_refuses_and_debug_is_ignored(self):
        for tag in ['Created spawner not CPU-owned', 'Created spawner stop was not committed']:
            with self.subTest(tag=tag):
                mixed = self.elf('created-stop-mixed', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaisesRegex(ValueError, 'Created-stop fixture'):
                    profile.check_kernel('production', mixed)
                clean = self.elf('created-stop-clean', ['ABSD_INIT_PRODUCTION_V1'])
                data = self.root / 'created-stop-debug-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'created-stop-debug'
                subprocess.run(['objcopy', '--add-section', f'.debug_created_stop={data}',
                                str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)

    def test_test_kernel_requires_each_created_stop_fixture_tag(self):
        common = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                  'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1', 'AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        common += [tag.decode() for tag in (profile.FPU_VERDICT + profile.RT_FIXTURE +
                    profile.HOSTILE_VERDICT + profile.SMP_SCENARIO + profile.MACHINE_SCENARIO + profile.SUITE_SCENARIO + profile.KERNEL_SUITE_VERDICT + profile.C1_TRIGGERS + profile.U1_FAULTS +
                    profile.FUZZ_SCENARIO + profile.FUZZ_VERDICT + profile.SMP_STOPPED_WAKE_FIXTURE)]
        tags = ['Created spawner not CPU-owned', 'Created spawner stop was not committed']
        profile.check_kernel('test', self.elf('created-stop-complete', common + tags))
        for missing in tags:
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(ValueError, 'missing Created-stop fixture'):
                    profile.check_kernel('test', self.elf('created-stop-missing',
                        common + [tag for tag in tags if tag != missing]))

    def test_lifecycle_drain_fixture_contamination_refuses_and_debug_is_ignored(self):
        for tag in ['AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once']:
            with self.subTest(tag=tag):
                mixed = self.elf('lifecycle-drain-mixed', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaisesRegex(ValueError, 'lifecycle-drain fixture'):
                    profile.check_kernel('production', mixed)
                clean = self.elf('lifecycle-drain-clean', ['ABSD_INIT_PRODUCTION_V1'])
                data = self.root / 'lifecycle-drain-debug-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'lifecycle-drain-debug'
                subprocess.run(['objcopy', '--add-section', f'.debug_lifecycle_drain={data}',
                                str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)

    def test_test_kernel_requires_each_lifecycle_drain_fixture_tag(self):
        common = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                  'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1', 'SMP STOP phase=request pid=', 'unexpected lifecycle child publication', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        common += [tag.decode() for tag in (profile.FPU_VERDICT + profile.RT_FIXTURE +
                    profile.HOSTILE_VERDICT + profile.SMP_SCENARIO + profile.MACHINE_SCENARIO + profile.SUITE_SCENARIO + profile.KERNEL_SUITE_VERDICT + profile.C1_TRIGGERS + profile.U1_FAULTS +
                    profile.FUZZ_SCENARIO + profile.FUZZ_VERDICT + profile.SMP_STOPPED_WAKE_FIXTURE + profile.SMP_CREATED_STOP_FIXTURE)]
        tags = ['AP stop was not observed exactly once', 'AP departure was not acknowledged exactly once']
        profile.check_kernel('test', self.elf('lifecycle-drain-complete', common + tags))
        for missing in tags:
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(ValueError, 'missing lifecycle-drain fixture'):
                    profile.check_kernel('test', self.elf('lifecycle-drain-missing',
                        common + [tag for tag in tags if tag != missing]))

    def test_lifecycle_assembly_fixture_contamination_refuses_and_debug_is_ignored(self):
        for tag in ['SMP STOP phase=request pid=', 'unexpected lifecycle child publication']:
            with self.subTest(tag=tag):
                mixed = self.elf('lifecycle assembly-mixed', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaisesRegex(ValueError, 'lifecycle assembly fixture'):
                    profile.check_kernel('production', mixed)
                clean = self.elf('lifecycle assembly-clean', ['ABSD_INIT_PRODUCTION_V1'])
                data = self.root / 'lifecycle assembly-debug-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'lifecycle assembly-debug'
                subprocess.run(['objcopy', '--add-section', f'.debug_lifecycle_assembly={data}',
                                str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)

    def test_test_kernel_requires_each_lifecycle_assembly_fixture_tag(self):
        common = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                  'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1', 'AP claim callback missing', 'AP BSP-stop callback missing', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        common += [tag.decode() for tag in (profile.FPU_VERDICT + profile.RT_FIXTURE +
                    profile.HOSTILE_VERDICT + profile.SMP_SCENARIO + profile.MACHINE_SCENARIO + profile.SUITE_SCENARIO + profile.KERNEL_SUITE_VERDICT + profile.C1_TRIGGERS + profile.U1_FAULTS +
                    profile.FUZZ_SCENARIO + profile.FUZZ_VERDICT + profile.SMP_STOPPED_WAKE_FIXTURE + profile.SMP_CREATED_STOP_FIXTURE + profile.SMP_LIFECYCLE_DRAIN_FIXTURE)]
        tags = ['SMP STOP phase=request pid=', 'unexpected lifecycle child publication']
        profile.check_kernel('test', self.elf('lifecycle assembly-complete', common + tags))
        for missing in tags:
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(ValueError, 'missing lifecycle assembly fixture'):
                    profile.check_kernel('test', self.elf('lifecycle assembly-missing',
                        common + [tag for tag in tags if tag != missing]))


    def test_ap_backend_fixture_contamination_refuses_and_debug_is_ignored(self):
        for tag in ['AP claim callback missing', 'AP BSP-stop callback missing']:
            with self.subTest(tag=tag):
                mixed = self.elf('ap-backend-mixed', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaisesRegex(ValueError, 'AP backend fixture'):
                    profile.check_kernel('production', mixed)
                clean = self.elf('ap-backend-clean', ['ABSD_INIT_PRODUCTION_V1'])
                data = self.root / 'ap-backend-debug-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'ap-backend-debug'
                subprocess.run(['objcopy', '--add-section', f'.debug_ap_backend={data}',
                                str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)

    def test_test_kernel_requires_each_ap_backend_fixture_tag(self):
        common = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                  'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1', 'SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        common += [tag.decode() for tag in (profile.FPU_VERDICT + profile.RT_FIXTURE +
                    profile.HOSTILE_VERDICT + profile.SMP_SCENARIO + profile.MACHINE_SCENARIO + profile.SUITE_SCENARIO + profile.KERNEL_SUITE_VERDICT + profile.C1_TRIGGERS + profile.U1_FAULTS +
                    profile.FUZZ_SCENARIO + profile.FUZZ_VERDICT + profile.SMP_STOPPED_WAKE_FIXTURE +
                    profile.SMP_CREATED_STOP_FIXTURE + profile.SMP_LIFECYCLE_DRAIN_FIXTURE +
                    profile.SMP_LIFECYCLE_ASSEMBLY_FIXTURE)]
        tags = ['AP claim callback missing', 'AP BSP-stop callback missing']
        profile.check_kernel('test', self.elf('ap-backend-complete', common + tags))
        for missing in tags:
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(ValueError, 'missing AP backend fixture'):
                    profile.check_kernel('test', self.elf('ap-backend-missing',
                        common + [tag for tag in tags if tag != missing]))


    def test_private_smp_verdict_contamination_refuses_and_debug_is_ignored(self):
        for tag in ['SMP-LIFECYCLE', 'SMP-CREATED-STOP']:
            with self.subTest(tag=tag):
                mixed = self.elf('smp-verdict-mixed', ['ABSD_INIT_PRODUCTION_V1', tag])
                with self.assertRaisesRegex(ValueError, 'private SMP verdict'):
                    profile.check_kernel('production', mixed)
                clean = self.elf('smp-verdict-clean', ['ABSD_INIT_PRODUCTION_V1'])
                data = self.root / 'smp-verdict-debug-data'
                data.write_bytes(tag.encode())
                debug = self.root / 'smp-verdict-debug'
                subprocess.run(['objcopy', '--add-section', f'.debug_smp_verdict={data}',
                                str(clean), str(debug)], check=True, capture_output=True)
                profile.check_kernel('production', debug)

    def test_test_kernel_requires_each_private_smp_verdict(self):
        common = ['ABSD_INIT_SCENARIO_TEST_V7', 'ABSD_FPU_FIXTURE_V1',
                  'ABSD_RT_FIXTURE_V1', 'ABSD_HOSTILE_FIXTURE_V1', 'ABSD_FUZZ_FIXTURE_V1']
        common += [tag.decode() for tag in (profile.FPU_VERDICT + profile.RT_FIXTURE +
                    profile.HOSTILE_VERDICT + profile.SMP_SCENARIO + profile.MACHINE_SCENARIO + profile.SUITE_SCENARIO + profile.KERNEL_SUITE_VERDICT + profile.C1_TRIGGERS + profile.U1_FAULTS +
                    profile.FUZZ_SCENARIO + profile.FUZZ_VERDICT + profile.SMP_STOPPED_WAKE_FIXTURE +
                    profile.SMP_CREATED_STOP_FIXTURE + profile.SMP_LIFECYCLE_DRAIN_FIXTURE +
                    profile.SMP_LIFECYCLE_ASSEMBLY_FIXTURE + profile.SMP_AP_BACKEND_FIXTURE)]
        tags = ['SMP-LIFECYCLE', 'SMP-CREATED-STOP']
        profile.check_kernel('test', self.elf('smp-verdict-complete', common + tags))
        for missing in tags:
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(ValueError, 'missing private SMP verdict'):
                    profile.check_kernel('test', self.elf('smp-verdict-missing',
                        common + [tag for tag in tags if tag != missing]))


if __name__ == '__main__':
    unittest.main()
