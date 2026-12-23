#!/usr/bin/env python3
"""Refuse mismatched init, fixture, scenario and transport ELF identities.

Production contamination checks cover the legacy scenario families. Binutils
owns ELF decoding. Each dedicated, allocated read-only identity section is
retained by the linker and must contain exactly one expected identity.
"""
from pathlib import Path
import os
import re
import struct
import subprocess
import sys
import tempfile


def identity(path, section='.absd_init_profile'):
    path = Path(path)
    headers = subprocess.run(['objdump', '-h', str(path)], capture_output=True, text=True)
    if headers.returncode:
        raise ValueError('cannot inspect init ELF')
    lines = headers.stdout.splitlines()
    sections = [i for i, line in enumerate(lines) if section in line.split()]
    if not sections:
        return None
    if len(sections) != 1 or sections[0] + 1 >= len(lines):
        raise ValueError('missing or duplicate init profile section')
    flags = {x.strip() for x in lines[sections[0] + 1].split(',')}
    if not {'CONTENTS', 'ALLOC', 'LOAD', 'READONLY', 'DATA'} <= flags:
        raise ValueError('init profile must be allocated read-only data')
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp) / 'profile'
        result = subprocess.run(['objcopy', '--dump-section',
                                 f'{section}={output}', str(path), str(Path(temp) / 'copy')],
                                capture_output=True)
        if result.returncode or not output.exists():
            raise ValueError('cannot read init profile')
        return output.read_bytes()


SSH_FAULT_HOOK = b'SSH TRANSPORT INJECTION '
SSH_TRANSPORT_PROFILE = b'ABSD_SSH_TRANSPORT_V1\0'


def check(mode, init, fixture, rt_fixture=None, hostile_fixture=None, fuzz_fixture=None, transport=None):
    expected = {'portability': b'ABSD_INIT_PORTABILITY_V1\0',
                'production': b'ABSD_INIT_PRODUCTION_V1\0',
                'test': b'ABSD_INIT_SCENARIO_TEST_V7\0'}
    if mode not in expected or identity(init) != expected[mode]:
        raise ValueError('init artifact does not match selected profile')
    if mode == 'production':
        # Check the linked supervisor independently of the page budget.
        # The absent stub still implements "svc status sshd".
        linked = identity(init, '.absd_ssh_profile')
        image = loaded_bytes(init)
        selected = (os.environ.get('ABSD_TRANSPORT_PRESENT') == '1'
                    if transport is None else transport)
        if selected:
            if linked != SSH_TRANSPORT_PROFILE:
                raise ValueError('init is missing SSH supervision')
        elif linked is not None:
            raise ValueError('SSH-absent init contains SSH supervision')
        expects_fault = selected and os.environ.get('ABSD_USER_FAULT_QUAL') == '1'
        if (SSH_FAULT_HOOK in image) != expects_fault:
            raise ValueError('init SSH transport fault hook does not match build selection')
    if mode in ('production', 'portability'):
        if any(x is not None for x in (fixture, rt_fixture, hostile_fixture, fuzz_fixture)):
            raise ValueError('production profile cannot embed test fixtures')
    elif fixture is None or identity(fixture) != b'ABSD_FPU_FIXTURE_V1\0':
        raise ValueError('test profile needs the FPU fixture')
    elif rt_fixture is None or identity(rt_fixture) != b'ABSD_RT_FIXTURE_V1\0':
        raise ValueError('test profile needs the RT fixture')
    elif hostile_fixture is None or identity(hostile_fixture) != b'ABSD_HOSTILE_FIXTURE_V1\0':
        raise ValueError('test profile needs the hostile fixture')
    elif fuzz_fixture is None or identity(fuzz_fixture) != b'ABSD_FUZZ_FIXTURE_V1\0':
        raise ValueError('test profile needs the Fuzz fixture')


def loaded_bytes(kernel):
    """Binutils selects loadable contents; debug strings are not runtime code.

    The kernel linker places its allocated sections contiguously from 1 MiB.
    This reader is for build artifacts, not arbitrary imported ELF inputs.
    """
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp) / 'loaded.bin'
        result = subprocess.run(['objcopy', '-O', 'binary', str(kernel), str(output)],
                                capture_output=True)
        if result.returncode:
            raise ValueError('cannot inspect loaded kernel contents')
        return output.read_bytes()


TEST_SCENARIO_PROFILE = b'ABSD_TEST_SCENARIOS_V7\0'
FPU_VERDICT = (b'FPU status=', b'FPU FAILED', b'peer_preempts=')
RT_FIXTURE = (b'pending RT fixture slot reused', b'stale pending fixture PID',
              b'RT fixture clock exhausted')
HOSTILE_VERDICT = (b'HOSTILE status=', b'HOSTILE FAILED', b'HOSTILE OK')
SMP_SCENARIO = (b'SMP LIFECYCLE PHASE ', b'Created stop returned to spawner')
MACHINE_SCENARIO = (b'MACHINE RECOVER TEST handing recover-only handle',
                    b'machine recover through a recover-only handle returned')


FUZZ_SCENARIO = (b'SPAWN HANDLE FUZZ OK', b'RIGHTS CHAIN FUZZ OK')
# #188 slice 0: the kernel's mode-0 suite verdict is test-init only.
KERNEL_SUITE_VERDICT = (b'USER PROCESS SUITE FAILED', b'SUITE PREDICATES')
# #188 C1: core/AP negative triggers exist only in qualification builds:
# test-init, and positively marked smp-user-test prototypes, which never ship.
C1_TRIGGERS = (b'BSP REFUSAL FIXTURE', b'HANDOFF NEGATIVE FIXTURE',
               b'SMP AP USER RETURN WAS NOT REFUSED')
PROTOTYPE_GATE = b'SMP USER TEST REQUIRES smp-user-test BUILD'
PROTOTYPE_MARKER = b'ABSD_SMP_USER_TEST_PROTOTYPE_V1\0'
# #188 slice 3: NIC and USB-keyboard fault hooks exist only in the
# fault-qualification build (production init identity plus these hooks).
FAULT_HOOKS = (b'NIC RING FAULT INJECTED rdh=', b'NIC TX HOLD FIXTURE ARMED',
               b'USB KEYBOARD RECOVERY FIXTURE', b'USB KEYBOARD TEST RACE HELD deadline=')
# #188 slice 4: the ordinary catalog embeds only the four demonstrations and
# the production consumers. Every other suite program is embedded only in the
# test-init catalog, so the test kernel's catalog row for each must hold a real
# ELF image (and, where the program prints a string literal of its own, that
# marker inside that image: a marker elsewhere in the kernel, for example in
# test init's expected output, proves nothing). orphaner, isolation and
# stack-jump print nothing: their row must hold a non-empty ELF image. Markers
# are verified against real builds.
SUITE_PROGRAM_MARKERS = {
    'hello-a': b'user-A: hello from ELF userspace',
    'fault': b'user-fault: requesting isolated fault',
    'fpu': b'user-fpu: xmm state preserved',
    'privileged': b'user-privileged: executing hlt',
    'heap': b'user-heap: map/unmap verified',
    'unmapped': b'user-unmapped: touching an unmapped page',
    'overflow': b'user-overflow: descending into stack guard',
    'cell': b'user-cell: conditional transitions verified',
    'shared': b'user-shared: no cell or id handed over',
    'readonly': b'user-readonly: write right correctly withheld',
    'watcher': b'user-watcher: observed the cell reach its stop mark',
    'piper': b'piper: line 000',
    'multi-handle': b'user-multi-handle: full 64-entry read-only vector verified',
    'stack-grow': b'USER STACK GROW OK',
    'stack-jump': None,
    'orphaner': None,
    'supervised-worker': b'WORKER START generation=',
    'recovery-worker': b'SERVICE START service=test generation=',
    'service-client': b'SERVICE CLIENT COMPLETE pid=',
    'client-service-worker': b'CLIENT SERVICE START generation=',
    'alloc-probe': b'USER HEAP ALLOC OK',
    'isolation': None,
    'input-stream': b'stream-input: bytes=',
}
SUITE_PROGRAMS = tuple(SUITE_PROGRAM_MARKERS)
# Whole-kernel absence in production (any copy anywhere is contamination).
CATALOG_SUITE_PROGRAMS = tuple(tag for tag in SUITE_PROGRAM_MARKERS.values() if tag)
# The four kept demonstrations; the real-artifact check requires them in
# the production catalog (no synthetic-fixture rule).
CATALOG_DEMOS = (b'user-B: hello from ELF userspace', b'user-exit7: exiting nonzero',
                 b'user-sleeper: slept for the requested ticks',
                 b'user-trap: executing ud2')
# #188 slice 4: the shell's USB console qualification mode (user feature
# fault-qualification) exists only in the fault-qualification build.
USB_CONSOLE_TEST = (b'USB CONSOLE READY', b'USB CONSOLE QUEUE READY',
                    b'USB CONSOLE RIGHTS OK', b'USB CONSOLE RACE ARMED',
                    b'USB CONSOLE RACE OK')
# masked-vector has no unique record of its own; its selection is covered by
# the build-time predicate and the native refusal, not by a marker.
# #188 U1: injected xHCI controller faults (U1a) and the firmware-ownership
# model (U1b) are test-init only.
U1_FAULTS = (b'XHCI FAULT INJECTED short-read', b'XHCI FAULT INJECTED command-timeout',
             b'XHCI FAULT INJECTED early-reclaim', b'XHCI FIRMWARE MODEL behaviour=',
             b'source=device next=substituted')
# #185: the mode-0 userspace suite is test-init only.
SUITE_SCENARIO = (b'init: spawning demonstration programs',
                  b'machine handle took a right outside its kind')
# These identify the kernel verdict; the child also contains the FUZZ OK suffix.
FUZZ_VERDICT = (b'FUZZ status=', b'FUZZ FAILED')
SMP_STOPPED_WAKE_FIXTURE = (b'stopped-wake fixture spawn failed',
                            b'fixture user stack not mapped')
SMP_CREATED_STOP_FIXTURE = (b'Created spawner not CPU-owned',
                            b'Created spawner stop was not committed')
SMP_LIFECYCLE_DRAIN_FIXTURE = (b'AP stop was not observed exactly once',
                                b'AP departure was not acknowledged exactly once')
SMP_LIFECYCLE_ASSEMBLY_FIXTURE = (b'SMP STOP phase=request pid=',
                                   b'unexpected lifecycle child publication')


SMP_AP_BACKEND_FIXTURE = (b'AP claim callback missing',
                          b'AP BSP-stop callback missing')


SMP_PRIVATE_VERDICT = (b'SMP-LIFECYCLE', b'SMP-CREATED-STOP')


def abi_names():
    """The ABI catalog order, read from the shared ABI source."""
    text = (Path(__file__).resolve().parents[1] / 'abi/src/program.rs').read_text()
    body = re.search(r'pub const NAMES: \[&str; \d+\] = \[(.*?)\];', text, re.S).group(1)
    return re.findall(r'"([^"]+)"', body)


def catalog_rows(data):
    """Locate the kernel's embedded program catalog and return its rows.

    Each row is (name, file_offset, length, entry_offset): length 0 for a slot
    named "reserved"; entry_offset is the row's own place in the table. The table is the unique full-length run of (name, image) pointer
    pairs in ABI order, found through the pointer to the "init" name; images
    must be ELF64. Returns None when no complete catalog is found."""
    names = abi_names()
    if len(data) < 64 or data[:4] != b'\x7fELF' or data[4] != 2:
        return None
    phoff, = struct.unpack_from('<Q', data, 32)
    entsize, count = struct.unpack_from('<HH', data, 54)
    loads = []
    for index in range(count):
        kind, _, offset, address, _, filesz, _, _ = struct.unpack_from('<IIQQQQQQ', data, phoff + index * entsize)
        if kind == 1 and filesz:
            loads.append((offset, address, filesz))

    def slice_at(address, length):
        hits = [(offset + address - va) for offset, va, size in loads
                if va <= address and address + length <= va + size]
        return hits[0] if len(hits) == 1 else None

    found = set()
    for offset, va, size in loads:
        at = data.find(b'init', offset, offset + size)
        while at >= 0:
            pointer = struct.pack('<QQ', va + at - offset, 4)
            for t_offset, _, t_size in loads:
                pos = data.find(pointer, t_offset, t_offset + t_size)
                while pos >= 0:
                    if pos % 8 == 0 and pos + 32 * len(names) <= t_offset + t_size:
                        found.add(pos)
                    pos = data.find(pointer, pos + 1, t_offset + t_size)
            at = data.find(b'init', at + 1, offset + size)
    tables = []
    for pos in found:
        rows = []
        for index, name in enumerate(names):
            name_ptr, name_len, image_ptr, image_len = struct.unpack_from('<QQQQ', data, pos + index * 32)
            where = slice_at(name_ptr, name_len)
            if where is None:
                break
            shown = data[where:where + name_len]
            if shown == b'reserved' and image_len == 0:
                rows.append((name, None, 0, pos + index * 32))
                continue
            image = slice_at(image_ptr, image_len) if image_len else None
            # The whole ELF64 header must lie inside the declared image.
            if shown != name.encode() or image is None or image_len < 64 or data[image:image + 5] != b'\x7fELF\x02':
                break
            rows.append((name, image, image_len, pos + index * 32))
        else:
            tables.append(rows)
    return tables[0] if len(tables) == 1 else None


# Production requires these consumers and permits only one additional
# service slot. All suite-only slots remain reserved.
OPTIONAL_PRODUCTION = ('ssh-transport',)
PRODUCTION_CATALOG = ('init', 'hello-b', 'exit7', 'trap', 'sleeper', 'shell', 'external-workload',
                      'block-probe', 'external-reader', 'owner-1', 'owner-2', 'owner-3', 'owner-4',
                      'nic-probe', 'file-server', 'machine-probe', 'smp-user', 'logd',
                      # #63 slice 1: init's private inspector of the maintenance target, a
                      # production consumer like the file server and logd (slot 45).
                      'maintenance-inspector')


def suite_catalog_problem(data, mode, transport=None):
    """The first suite-catalog fault of a kernel image, or None.

    Both profiles need the catalog located uniquely: a kernel whose catalog
    cannot be located is refused, never passed unchecked."""
    rows = catalog_rows(data)
    if rows is None:
        return f'{mode} kernel catalog not found'
    if mode == 'test':
        images = {name: (data[offset:offset + length] if offset is not None else b'')
                  for name, offset, length, _ in rows}
        for name in SUITE_PROGRAMS:
            image = images[name]
            marker = SUITE_PROGRAM_MARKERS[name]
            if not image or (marker and marker not in image):
                return 'test kernel is missing suite catalog program'
        for name, offset, _, _ in rows:
            if name == 'ssh-transport' and transport is True and offset is None:
                return 'test kernel catalog lacks selected SSH transport'
            if name == 'ssh-transport' and transport is False and offset is not None:
                return 'test kernel contains unselected SSH transport'
    else:
        if transport is None:
            allowed = PRODUCTION_CATALOG + OPTIONAL_PRODUCTION
            required = PRODUCTION_CATALOG
        elif transport:
            allowed = required = PRODUCTION_CATALOG + OPTIONAL_PRODUCTION
        else:
            allowed = required = PRODUCTION_CATALOG
        for name, offset, _, _ in rows:
            if name not in allowed and offset is not None:
                return 'production kernel contains suite catalog program'
            if name in required and offset is None:
                return 'production kernel catalog lacks a required program'
    return None


def check_kernel(mode, kernel, transport=None):
    """Guard runner composition by linked identities; not binary authenticity."""
    # The fault-qualification build is the production profile plus the
    # slice-3 hooks: every production rule applies, and the hooks are required.
    fault_qualification = mode == 'fault-qualification'
    if fault_qualification:
        mode = 'production'
    result = subprocess.run(['objdump', '-h', str(kernel)], capture_output=True)
    if result.returncode:
        raise ValueError('cannot inspect kernel ELF')
    data = Path(kernel).read_bytes()
    production = b'ABSD_INIT_PRODUCTION_V1\0'
    test = b'ABSD_INIT_SCENARIO_TEST_V7\0'
    fpu = b'ABSD_FPU_FIXTURE_V1\0'
    rt = b'ABSD_RT_FIXTURE_V1\0'
    hostile = b'ABSD_HOSTILE_FIXTURE_V1\0'
    fuzz = b'ABSD_FUZZ_FIXTURE_V1\0'
    v6 = b'ABSD_INIT_SCENARIO_TEST_V6\0'
    old = b'ABSD_INIT_FPU_TEST_V1\0'
    v2 = b'ABSD_INIT_SCENARIO_TEST_V2\0'
    v3 = b'ABSD_INIT_SCENARIO_TEST_V3\0'
    v4 = b'ABSD_INIT_SCENARIO_TEST_V4\0'
    v5 = b'ABSD_INIT_SCENARIO_TEST_V5\0'
    if mode == 'production':
        valid = data.count(production) == 1 and not any(x in data for x in (test, fpu, rt, hostile, fuzz, old, v2, v3, v4, v5, v6))
    elif mode == 'test':
        valid = all(data.count(x) == 1 for x in (test, fpu, rt, hostile, fuzz)) and not any(x in data for x in (production, old, v2, v3, v4, v5, v6))
    else:
        valid = False
    if not valid:
        raise ValueError('kernel does not match selected init profile')
    loaded = loaded_bytes(kernel)
    scenarios = identity(kernel, '.absd_test_scenarios')
    if mode == 'production' and scenarios is not None:
        raise ValueError('production kernel contains test scenario profile')
    if mode == 'test' and scenarios != TEST_SCENARIO_PROFILE:
        raise ValueError('test kernel is missing test scenario profile')
    for label, tags in [('FPU test verdict', FPU_VERDICT),
                        ('RT fixture', RT_FIXTURE),
                        ('Fuzz test verdict', FUZZ_VERDICT),
                        ('stopped-wake fixture', SMP_STOPPED_WAKE_FIXTURE),
                        ('Created-stop fixture', SMP_CREATED_STOP_FIXTURE),
                        ('lifecycle-drain fixture', SMP_LIFECYCLE_DRAIN_FIXTURE),
                        ('lifecycle assembly fixture', SMP_LIFECYCLE_ASSEMBLY_FIXTURE),
                        ('AP backend fixture', SMP_AP_BACKEND_FIXTURE),
                        ('private SMP verdict', SMP_PRIVATE_VERDICT),
                        ('kernel suite verdict', KERNEL_SUITE_VERDICT),
                        ('resource/lifecycle test verdict', HOSTILE_VERDICT)]:
        if mode == 'production' and any(tag in loaded for tag in tags):
            raise ValueError(f'production kernel contains {label}')
    if mode == 'production' and any(tag in loaded for tag in SMP_SCENARIO):
        raise ValueError('production kernel contains SMP test scenario')
    if mode == 'production' and any(tag in loaded for tag in FUZZ_SCENARIO):
        raise ValueError('production kernel contains Fuzz test scenario')
    if mode == 'production' and any(tag in loaded for tag in MACHINE_SCENARIO):
        raise ValueError('production kernel contains machine test scenario')
    if (mode == 'production' and PROTOTYPE_MARKER not in loaded
            and any(tag in loaded for tag in C1_TRIGGERS)):
        raise ValueError('production kernel contains core negative trigger')
    if mode == 'production' and not fault_qualification and any(tag in loaded for tag in FAULT_HOOKS):
        raise ValueError('production kernel contains NIC or USB-keyboard fault hook')
    if fault_qualification and not all(tag in loaded for tag in FAULT_HOOKS):
        raise ValueError('fault-qualification kernel is missing a fault hook')
    if not fault_qualification and SSH_FAULT_HOOK in loaded:
        raise ValueError('ordinary kernel contains SSH transport fault hook')
    if mode == 'production' and any(tag in loaded for tag in CATALOG_SUITE_PROGRAMS):
        raise ValueError('production kernel contains suite catalog program')
    if transport is None and 'ABSD_TRANSPORT_PRESENT' in os.environ:
        transport = os.environ['ABSD_TRANSPORT_PRESENT'] == '1'
    problem = suite_catalog_problem(data, mode, transport)
    if problem:
        raise ValueError(problem)
    if mode == 'production' and not fault_qualification and any(tag in loaded for tag in USB_CONSOLE_TEST):
        raise ValueError('production kernel contains shell USB console test mode')
    if fault_qualification and not all(tag in loaded for tag in USB_CONSOLE_TEST):
        raise ValueError('fault-qualification kernel is missing shell USB console test mode')
    if mode == 'production' and any(tag in loaded for tag in U1_FAULTS):
        raise ValueError('production kernel contains xHCI fault injection')
    if mode == 'production' and any(tag in loaded for tag in SUITE_SCENARIO):
        raise ValueError('production kernel contains suite test scenario')


if __name__ == '__main__':
    try:
        if len(sys.argv) == 4 and sys.argv[1] == '--kernel':
            try:
                check_kernel(sys.argv[2], sys.argv[3])
            except (ValueError, OSError) as error:
                sys.exit(f'kernel profile refused: {error}')
            print(f'KERNEL INIT PROFILE OK {sys.argv[2]}')
            sys.exit(0)
        if len(sys.argv) not in (3, 7):
            raise ValueError('usage: check-init-profile.py production|test|portability INIT [FPU_FIXTURE RT_FIXTURE HOSTILE_FIXTURE FUZZ_FIXTURE]')
        check(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) == 7 else None,
              sys.argv[4] if len(sys.argv) == 7 else None,
              sys.argv[5] if len(sys.argv) == 7 else None,
              sys.argv[6] if len(sys.argv) == 7 else None)
    except (ValueError, OSError) as error:
        sys.exit(f'init profile refused: {error}')
    print(f'INIT PROFILE OK {sys.argv[1]}')
