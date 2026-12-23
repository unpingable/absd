#!/usr/bin/env python3
"""Inspect real production/test kernel artifacts; no guest or source-grep oracle."""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (
    not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")
):
    raise SystemExit("optimized Python refused")


def _require(condition, message):
    """Keep verdict predicates active and preserve negative-control exceptions."""
    if not condition:
        raise AssertionError(message)

import argparse
import importlib.util
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('profile', ROOT / 'scripts/check-init-profile.py')
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


def check(production, qualification, production_init, test_init, fixture, rt_fixture, hostile_fixture, fuzz_fixture, fault_qualification=None):
    transport = profile.identity(production_init, '.absd_ssh_profile') == profile.SSH_TRANSPORT_PROFILE
    profile.check_kernel('production', production, transport=transport)
    profile.check_kernel('test', qualification, transport=transport)
    profile.check('production', production_init, None, transport=transport)
    profile.check('test', test_init, fixture, rt_fixture, hostile_fixture, fuzz_fixture)
    children = [fixture, rt_fixture, hostile_fixture, fuzz_fixture]
    for index in range(4):
        missing = children.copy()
        missing[index] = None
        try:
            profile.check('test', test_init, *missing)
        except ValueError:
            pass
        else:
            raise AssertionError(f'missing fixture {index} accepted')
    for index in range(3):
        swapped = children.copy()
        swapped[index], swapped[3] = swapped[3], swapped[index]
        try:
            profile.check('test', test_init, *swapped)
        except ValueError:
            pass
        else:
            raise AssertionError(f'swapped Fuzz fixture {index} accepted')
    ordinary = production.read_bytes()
    test = qualification.read_bytes()
    for tag in (b'ABSD_INIT_SCENARIO_TEST_V7\0', b'ABSD_FPU_FIXTURE_V1\0',
                b'FPU MXCSR ISOLATION OK', b'ABSD_RT_FIXTURE_V1\0',
                b'RT SCENARIO mode=1', b'RT CLASS CASES OK',
                b'ABSD_HOSTILE_FIXTURE_V1\0', b'HOSTILE SYS ABUSE OK',
                *profile.SMP_SCENARIO, *profile.MACHINE_SCENARIO, *profile.SUITE_SCENARIO, *profile.CATALOG_SUITE_PROGRAMS, *profile.KERNEL_SUITE_VERDICT, *profile.C1_TRIGGERS, *profile.U1_FAULTS, *profile.FUZZ_VERDICT, *profile.SMP_STOPPED_WAKE_FIXTURE, *profile.SMP_CREATED_STOP_FIXTURE, *profile.SMP_LIFECYCLE_DRAIN_FIXTURE, *profile.SMP_LIFECYCLE_ASSEMBLY_FIXTURE, *profile.SMP_AP_BACKEND_FIXTURE, *profile.SMP_PRIVATE_VERDICT,
                b'ABSD_FUZZ_FIXTURE_V1\0', *profile.FUZZ_SCENARIO):
        _require((tag not in ordinary), (f'production contains extracted test data: {tag!r}'))
    # #188 slice 4: removed suite programs are in the test catalog only; the
    # four kept demonstrations are in both; the shell's USB console test mode
    # is in neither (only the fault-qualification build carries it).
    for tag in profile.CATALOG_DEMOS:
        _require((tag in ordinary), (f'production catalog lost a kept demonstration: {tag!r}'))
        _require((tag in test), (f'qualification catalog lost a kept demonstration: {tag!r}'))
    for tag in profile.USB_CONSOLE_TEST:
        _require((tag not in ordinary), (f'production contains shell USB console test mode: {tag!r}'))
        _require((tag not in test), (f'test-init contains shell USB console test mode: {tag!r}'))
    if fault_qualification is not None:
        profile.check_kernel('fault-qualification', fault_qualification, transport=transport)
        faulted = fault_qualification.read_bytes()
        for tag in profile.USB_CONSOLE_TEST:
            _require((tag in faulted), (f'fault-qualification missing shell USB console test mode: {tag!r}'))
        for tag in profile.CATALOG_SUITE_PROGRAMS:
            _require((tag not in faulted), (f'fault-qualification contains suite catalog program: {tag!r}'))
        for tag in profile.CATALOG_DEMOS:
            _require((tag in faulted), (f'fault-qualification lost a kept demonstration: {tag!r}'))
    # The catalog itself: removed suite programs are reserved and empty in
    # production, and each has its own non-empty ELF row in the test kernel.
    production_rows = profile.catalog_rows(ordinary)
    test_rows = profile.catalog_rows(test)
    _require((production_rows is not None and test_rows is not None), ('program catalog not located'))
    for name, offset, length, _ in production_rows:
        optional = name == 'ssh-transport' and not transport
        _require(((offset is None) == (name in profile.SUITE_PROGRAMS or name in ('fuzz', 'hostile-probe', 'rt-probe', 'fpu-mxcsr') or optional)), (f'production catalog row {name}'))
    for name, offset, length, _ in test_rows:
        if name == 'ssh-transport' and not transport:
            _require((offset is None), (f'test catalog row {name} unexpectedly populated'))
        else:
            _require((offset is not None and length > 0), (f'test catalog row {name} is empty'))
    _require((production_init.read_bytes() in ordinary), ('scripts/check-init-artifacts.py: production_init.read_bytes() in ordinary'))
    _require((test_init.read_bytes() in test and fixture.read_bytes() in test), ('scripts/check-init-artifacts.py: test_init.read_bytes() in test and fixture.read_bytes() in test'))
    _require((test_init.read_bytes() not in ordinary and fixture.read_bytes() not in ordinary), ('scripts/check-init-artifacts.py: test_init.read_bytes() not in ordinary and fixture.read_bytes() not in ordinary'))
    _require((rt_fixture.read_bytes() in test and rt_fixture.read_bytes() not in ordinary), ('scripts/check-init-artifacts.py: rt_fixture.read_bytes() in test and rt_fixture.read_bytes() not in ordinary'))
    _require((hostile_fixture.read_bytes() in test and hostile_fixture.read_bytes() not in ordinary), ('scripts/check-init-artifacts.py: hostile_fixture.read_bytes() in test and hostile_fixture.read_bytes() not in ordinary'))
    _require((fuzz_fixture.read_bytes() in test and fuzz_fixture.read_bytes() not in ordinary), ('scripts/check-init-artifacts.py: fuzz_fixture.read_bytes() in test and fuzz_fixture.read_bytes() not in ordinary'))
    _require((b'HOSTILE SYS ABUSE OK' not in production_init.read_bytes()), ("scripts/check-init-artifacts.py: b'HOSTILE SYS ABUSE OK' not in production_init.read_bytes()"))
    # A production kernel whose catalog cannot be located, or that makes a
    # suite slot available, is refused on the real artifact.
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        hidden = bytearray(ordinary)
        _, _, _, entry = production_rows[0]
        hidden[entry:entry + 8] = bytes(8)
        (scratch / 'hidden.elf').write_bytes(hidden)
        try:
            profile.check_kernel('production', scratch / 'hidden.elf', transport=transport)
        except ValueError as error:
            _require(('catalog not found' in str(error)), (error))
        else:
            raise AssertionError('production kernel without a locatable catalog accepted')
    # Deliberately contaminate a real ordinary ELF, not just a synthetic fixture.
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        tags = temp / 'tags'
        tags.write_bytes(profile.identity(production_init) + profile.identity(test_init))
        mixed = temp / 'mixed.elf'
        subprocess.run(['objcopy', '--update-section', f'.absd_init_profile={tags}',
                        str(production_init), str(mixed)], check=True, capture_output=True)
        try:
            profile.check('production', mixed, None, transport=transport)
        except ValueError as error:
            _require(('init artifact does not match selected profile' in str(error)), (error))
        else:
            raise AssertionError('contaminated production ELF accepted')
        # A valid init identity alone cannot authorize scenario code.
        for label, tag, diagnostic in [
                ('fpu', b'FPU status=', 'FPU test verdict'),
                ('rt', b'pending RT fixture slot reused', 'RT fixture'),
                ('hostile', b'HOSTILE status=', 'resource/lifecycle test verdict'),
                ('smp-lifecycle', profile.SMP_SCENARIO[0], 'SMP test scenario'),
                ('smp-created', profile.SMP_SCENARIO[1], 'SMP test scenario'),
                ('machine-transfer', profile.MACHINE_SCENARIO[0], 'machine test scenario'),
                ('machine-returned', profile.MACHINE_SCENARIO[1], 'machine test scenario'),
                ('suite-spawn', profile.SUITE_SCENARIO[0], 'suite test scenario'),
                ('suite-machine-right', profile.SUITE_SCENARIO[1], 'suite test scenario'),
                ('kernel-suite-failed', profile.KERNEL_SUITE_VERDICT[0], 'kernel suite verdict'),
                ('kernel-suite-predicates', profile.KERNEL_SUITE_VERDICT[1], 'kernel suite verdict'),
                ('c1-bsp', profile.C1_TRIGGERS[0], 'core negative trigger'),
                ('c1-handoff', profile.C1_TRIGGERS[1], 'core negative trigger'),
                ('c1-ap-return', profile.C1_TRIGGERS[2], 'core negative trigger'),
                ('u1-short-read', profile.U1_FAULTS[0], 'xHCI fault injection'),
                ('s3-ring-fault', profile.FAULT_HOOKS[0], 'NIC or USB-keyboard fault hook'),
                ('s3-tx-hold', profile.FAULT_HOOKS[1], 'NIC or USB-keyboard fault hook'),
                ('s3-keyboard-recovery', profile.FAULT_HOOKS[2], 'NIC or USB-keyboard fault hook'),
                ('s3-console-race', profile.FAULT_HOOKS[3], 'NIC or USB-keyboard fault hook'),
                ('u1-command-timeout', profile.U1_FAULTS[1], 'xHCI fault injection'),
                ('u1-early-reclaim', profile.U1_FAULTS[2], 'xHCI fault injection'),
                ('u1-firmware-model', profile.U1_FAULTS[3], 'xHCI fault injection'),
                ('u1-capability-splice', profile.U1_FAULTS[4], 'xHCI fault injection'),
                ('fuzz-spawn', profile.FUZZ_SCENARIO[0], 'Fuzz test scenario'),
                ('fuzz-rights', profile.FUZZ_SCENARIO[1], 'Fuzz test scenario'),
                ('kernel-fuzz-status', profile.FUZZ_VERDICT[0], 'Fuzz test verdict'),
                ('kernel-fuzz-failed', profile.FUZZ_VERDICT[1], 'Fuzz test verdict'),
                ('stopped-wake-spawn', profile.SMP_STOPPED_WAKE_FIXTURE[0], 'stopped-wake fixture'),
                ('stopped-wake-stack', profile.SMP_STOPPED_WAKE_FIXTURE[1], 'stopped-wake fixture'),
                ('created-stop-owner', profile.SMP_CREATED_STOP_FIXTURE[0], 'Created-stop fixture'),
                ('created-stop-commit', profile.SMP_CREATED_STOP_FIXTURE[1], 'Created-stop fixture'),
                ('lifecycle-drain-observed', profile.SMP_LIFECYCLE_DRAIN_FIXTURE[0], 'lifecycle-drain fixture'),
                ('lifecycle-drain-ack', profile.SMP_LIFECYCLE_DRAIN_FIXTURE[1], 'lifecycle-drain fixture'),
                ('lifecycle-request', profile.SMP_LIFECYCLE_ASSEMBLY_FIXTURE[0], 'lifecycle assembly fixture'),
                ('lifecycle-publication', profile.SMP_LIFECYCLE_ASSEMBLY_FIXTURE[1], 'lifecycle assembly fixture'),
                ('ap-backend-claim', profile.SMP_AP_BACKEND_FIXTURE[0], 'AP backend fixture'),
                ('ap-backend-bsp-stop', profile.SMP_AP_BACKEND_FIXTURE[1], 'AP backend fixture'),
                ('smp-verdict-lifecycle', profile.SMP_PRIVATE_VERDICT[0], 'private SMP verdict'),
                ('smp-verdict-created', profile.SMP_PRIVATE_VERDICT[1], 'private SMP verdict'),
                *[(f'catalog-suite-{index}', tag, 'suite catalog program')
                  for index, tag in enumerate(profile.CATALOG_SUITE_PROGRAMS)],
                *[(f'shell-usb-console-{index}', tag, 'shell USB console test mode')
                  for index, tag in enumerate(profile.USB_CONSOLE_TEST)]]:
            verdict = temp / label
            verdict.write_bytes(tag + b'\0')
            mixed_kernel = temp / (label + '.elf')
            subprocess.run(['objcopy', '--add-section', f'.test_contamination={verdict}',
                            '--set-section-flags', '.test_contamination=alloc,load,readonly,data,contents',
                            str(production), str(mixed_kernel)], check=True, capture_output=True)
            try:
                profile.check_kernel('production', mixed_kernel, transport=transport)
            except ValueError as error:
                _require((diagnostic in str(error)), (error))
            else:
                raise AssertionError(f'{label} contamination accepted')
        # Erase only one program's catalog image in an otherwise real test
        # kernel: a marker that also occurs elsewhere (test init prints some)
        # must not keep the check passing.
        for name, offset, length, entry in test_rows:
            if name not in profile.SUITE_PROGRAMS:
                continue
            erased = temp / 'erased-image.elf'
            changed = bytearray(test)
            changed[offset:offset + length] = bytes(length)
            erased.write_bytes(changed)
            try:
                profile.check_kernel('test', erased, transport=transport)
            except ValueError as error:
                # An erased image no longer parses as a catalog row at all.
                _require(('missing suite catalog program' in str(error) or 'catalog not found' in str(error)), (error))
            else:
                raise AssertionError(f'erased {name} image accepted')
            # A declared length of one byte must not borrow the ELF header
            # that follows the row's image.
            short = bytearray(test)
            short[entry + 24:entry + 32] = (1).to_bytes(8, 'little')
            erased.write_bytes(short)
            try:
                profile.check_kernel('test', erased, transport=transport)
            except ValueError as error:
                _require(('missing suite catalog program' in str(error) or 'catalog not found' in str(error)), (error))
            else:
                raise AssertionError(f'{name} one-byte declared image accepted')
            # The same erasure but keeping the ELF magic still lacks the marker.
            marker = profile.SUITE_PROGRAM_MARKERS[name]
            if marker:
                stripped = bytearray(test)
                image = bytes(test[offset:offset + length])
                stripped[offset:offset + length] = image.replace(marker, b'@' * len(marker))
                erased.write_bytes(stripped)
                try:
                    profile.check_kernel('test', erased, transport=transport)
                except ValueError as error:
                    _require(('missing suite catalog program' in str(error)), (error))
                else:
                    raise AssertionError(f'{name} image without its marker accepted')
        # Linked identities, not optimized output literals, select the scenario
        # and transport profiles. Malformed and opposite selections are refused.
        for label, option, payload in [
                ('missing', '--remove-section', None),
                ('wrong', '--update-section', b'ABSD_TEST_SCENARIOS_V6\0'),
                ('duplicated', '--update-section', profile.TEST_SCENARIO_PROFILE * 2)]:
            changed = temp / f'{label}-scenario.elf'
            if payload is None:
                section = temp / 'empty-scenario'
                section.write_bytes(b'')
                arguments = [option, '.absd_test_scenarios']
            else:
                section = temp / f'{label}-scenario-tag'
                section.write_bytes(payload)
                arguments = [option, f'.absd_test_scenarios={section}']
            subprocess.run(['objcopy', *arguments, str(qualification), str(changed)],
                           check=True, capture_output=True)
            try:
                profile.check_kernel('test', changed, transport=transport)
            except ValueError as error:
                _require(('test scenario profile' in str(error)), (error))
            else:
                raise AssertionError(f'{label} test scenario identity accepted')
        scenario = temp / 'scenario-tag'
        scenario.write_bytes(profile.TEST_SCENARIO_PROFILE)
        contaminated = temp / 'production-scenario.elf'
        subprocess.run(['objcopy', '--add-section', f'.absd_test_scenarios={scenario}',
                        '--set-section-flags', '.absd_test_scenarios=alloc,load,readonly,data,contents',
                        str(production), str(contaminated)], check=True, capture_output=True)
        try:
            profile.check_kernel('production', contaminated, transport=transport)
        except ValueError as error:
            _require(('test scenario profile' in str(error)), (error))
        else:
            raise AssertionError('production test scenario identity accepted')
        unexpected = temp / 'unexpected-ssh.elf'
        if transport:
            subprocess.run(['objcopy', '--remove-section', '.absd_ssh_profile',
                            str(production_init), str(unexpected)], check=True, capture_output=True)
            diagnostic = 'init is missing SSH supervision'
        else:
            ssh = temp / 'ssh-tag'
            ssh.write_bytes(profile.SSH_TRANSPORT_PROFILE)
            headers = subprocess.check_output(['objdump', '-h', str(production_init)], text=True)
            address = next(line.split()[3] for line in headers.splitlines()
                           if '.absd_init_profile' in line.split())
            subprocess.run(['objcopy', '--add-section', f'.absd_ssh_profile={ssh}',
                            '--set-section-flags', '.absd_ssh_profile=alloc,load,readonly,data,contents',
                            '--change-section-address', f'.absd_ssh_profile=0x{address}',
                            str(production_init), str(unexpected)], check=True, capture_output=True)
            diagnostic = 'SSH-absent init contains SSH supervision'
        try:
            profile.check('production', unexpected, None, transport=transport)
        except ValueError as error:
            _require((diagnostic in str(error)), (error))
        else:
            raise AssertionError('unexpected SSH identity accepted')
        # Same-length substitutions retain ELF structure and all other families.
        # These disposable inputs are inspected only, never booted.
        for tags, diagnostic in [(profile.CATALOG_SUITE_PROGRAMS, 'missing suite catalog program')]:
            for tag in tags:
                _require((tag in test), ('scripts/check-init-artifacts.py: tag in test'))
                missing = temp / 'missing-scenario.elf'
                changed = test.replace(tag, b'@' * len(tag))
                _require((len(changed) == len(test)), ('scripts/check-init-artifacts.py: len(changed) == len(test)'))
                missing.write_bytes(changed)
                try:
                    profile.check_kernel('test', missing, transport=transport)
                except ValueError as error:
                    _require((diagnostic in str(error)), (error))
                else:
                    raise AssertionError(f'missing scenario accepted: {tag!r}')
        for tag in (*profile.FUZZ_VERDICT, *profile.SMP_STOPPED_WAKE_FIXTURE,
                    *profile.SMP_CREATED_STOP_FIXTURE, *profile.SMP_LIFECYCLE_DRAIN_FIXTURE, *profile.SMP_LIFECYCLE_ASSEMBLY_FIXTURE, *profile.SMP_AP_BACKEND_FIXTURE, *profile.SMP_PRIVATE_VERDICT):
            debug_bytes = temp / 'fuzz-debug-data'
            debug_bytes.write_bytes(tag)
            debug_kernel = temp / 'fuzz-debug.elf'
            subprocess.run(['objcopy', '--add-section', f'.debug_fuzz_verdict={debug_bytes}',
                            str(production), str(debug_kernel)], check=True, capture_output=True)
            profile.check_kernel('production', debug_kernel, transport=transport)
    profile.check('production', production_init, None, transport=transport)
    profile.check_kernel('production', production, transport=transport)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('production', 'qualification', 'production-init', 'test-init', 'fixture', 'rt-fixture', 'hostile-fixture', 'fuzz-fixture'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--fault-qualification', type=Path)
    args = parser.parse_args()
    check(args.production, args.qualification, args.production_init, args.test_init, args.fixture, args.rt_fixture, args.hostile_fixture, args.fuzz_fixture, args.fault_qualification)
    print('INIT ARTIFACT SEPARATION OK (real contamination refused, clean selection recovered)')
