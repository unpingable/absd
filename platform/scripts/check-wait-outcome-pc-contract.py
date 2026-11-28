#!/usr/bin/env python3
"""Check the paired wait_outcome_pc and crash-record constants (#231), and
compile the C header's.

The platform hand-copies the kernel's syscall table: the number and record
length in runtime/src/outcome_pc.rs and c/include/absd/syscall.h must equal
the kernel's abi/src/syscall.rs, the hook prototype in c/include/absd/runtime.h
must take the five-word record, and the std patch must call that hook.
"""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def constant(path, name, expected):
    text = path.read_text()
    values = re.findall(r'^(?:pub )?const ' + name + r': (?:u64|u32|usize) = ([^;]+);$', text, re.M)
    if values != [expected]:
        raise SystemExit(f'{path}: {name} expected {expected}, found {values}')


def define(path, name, expected):
    values = re.findall(r'^#define ' + name + r' (\S+)$', path.read_text(), re.M)
    if values != [expected]:
        raise SystemExit(f'{path}: {name} expected {expected}, found {values}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    root, kernel = args.root.resolve(), args.kernel.resolve()
    for path, name, value in [
        (kernel / 'abi/src/syscall.rs', 'SYS_WAIT_OUTCOME_PC', '0x7faa'),
        (root / 'runtime/src/outcome_pc.rs', 'SYS_WAIT_OUTCOME_PC', '0x7faa'),
        (kernel / 'abi/src/syscall.rs', 'OUTCOME_PC_BYTES', '40'),
        (root / 'runtime/src/outcome_pc.rs', 'OUTCOME_PC_BYTES', '40'),
        (kernel / 'abi/src/syscall.rs', 'OUTCOME_BYTES', '32'),
        (kernel / 'abi/src/syscall.rs', 'SYS_WAIT_CRASH_RECORD', '0x7fab'),
        (root / 'runtime/src/crash_record.rs', 'SYS_WAIT_CRASH_RECORD', '0x7fab'),
        (kernel / 'abi/src/syscall.rs', 'SPAWN_CRASH_RECORD', '1 << 38'),
        (root / 'runtime/src/crash_record.rs', 'SPAWN_CRASH_RECORD', '1 << 38'),
        (kernel / 'abi/src/syscall.rs', 'SPAWN_CRASH_RECORD_PROBE', '0x4352_5348'),
        (root / 'runtime/src/crash_record.rs', 'PROBE', '0x4352_5348'),
        (kernel / 'abi/src/syscall.rs', 'SPAWN_CRASH_RECORD_INHERIT', '1 << 39'),
        (root / 'runtime/src/crash_record.rs', 'SPAWN_CRASH_RECORD_INHERIT', '1 << 39'),
        (kernel / 'abi/src/syscall.rs', 'SPAWN_CRASH_RECORD_INHERIT_PROBE', '0x4352_5349'),
        (root / 'runtime/src/crash_record.rs', 'INHERIT_PROBE', '0x4352_5349'),
        (root / 'runtime/src/crash_record.rs', 'RECORD_BYTES', '320'),
        (root / 'runtime/src/crash_record.rs', 'ARCH_X86_64', '1'),
        (root / 'runtime/src/crash_record.rs', 'ARCH_AARCH64', '2'),
        (kernel / 'abi/src/syscall.rs', 'CRASH_ARCH_X86_64', '1'),
        (kernel / 'abi/src/syscall.rs', 'CRASH_ARCH_AARCH64', '2'),
    ]:
        constant(path, name, value)
    # The kernel derives CRASH_RECORD_BYTES; pin its derivation and the V1 answers.
    abi = (kernel / 'abi/src/syscall.rs').read_text()
    if 'pub const CRASH_RECORD_BYTES: usize = OUTCOME_PC_BYTES + 8 + CRASH_REGS_MAX_WORDS * 8;' not in abi \
            or 'pub const CRASH_REGS_MAX_WORDS: usize = 34;' not in abi:
        raise SystemExit('kernel CRASH_RECORD_BYTES is no longer 40 + 8 + 34 * 8')
    for path, name in [(kernel / 'abi/src/syscall.rs', 'SPAWN_CRASH_RECORD_V1'),
                       (root / 'runtime/src/crash_record.rs', 'V1')]:
        if re.findall(r'^pub const ' + name + r': i64 = ([^;]+);$', path.read_text(), re.M) != ['0x4352_5348_0001']:
            raise SystemExit(f'{path}: {name} is not 0x4352_5348_0001')
    for path, name in [(kernel / 'abi/src/syscall.rs', 'SPAWN_CRASH_RECORD_INHERIT_V1'),
                       (root / 'runtime/src/crash_record.rs', 'INHERIT_V1')]:
        if re.findall(r'^pub const ' + name + r': i64 = ([^;]+);$', path.read_text(), re.M) != ['0x4352_5349_0001']:
            raise SystemExit(f'{path}: {name} is not 0x4352_5349_0001')
    # Opt-in is the developer shell's alone: sshd and service spawners never
    # enable capture (owner decision, #231 term 3).
    callers = sorted(str(path.relative_to(root)) for path in root.rglob('*.rs')
                     if 'crash_record_children(' in path.read_text(errors='replace')
                     and not any(part.startswith(('.', 'target')) or part in ('vendor', 'tests') for part in path.relative_to(root).parts))
    if callers != ['runtime/src/process.rs', 'src/bin/absd_sh.rs']:
        raise SystemExit(f'crash_record_children called outside absd-sh: {callers}')
    # INHERIT has no Rust caller; the runtime defines it for the C spawn unit.
    callers = sorted(str(path.relative_to(root)) for path in root.rglob('*.rs')
                     if 'crash_record_inherit_next_child(' in path.read_text(errors='replace')
                     and not any(part.startswith(('.', 'target')) or part in ('vendor', 'tests') for part in path.relative_to(root).parts))
    if callers != ['runtime/src/process.rs']:
        raise SystemExit(f'crash_record_inherit_next_child called outside the runtime: {callers}')
    # Term 3 in C: only the shared spawn unit may request capture, and only
    # through INHERIT. Any other C crash-record request (a hook, or the
    # kernel bits named directly) needs a listed caller; none is listed.
    c_inherit = {'c/include/absd/runtime.h', 'cports/spawn/absd_spawn.c'}
    c_explicit = set()
    c_inherit_mocks = {'cports/spawn/tests/unit.c', 'cports/spawn/tests/consumer-mock.c',
                       'cports/pdpmake/tests/process.c', 'cports/pdpmake/tests/process-trace.c'}
    inherit_hook = '__absd_std_process_crash_record_inherit_next_child'
    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root)
        if path.suffix not in ('.c', '.h') or not path.is_file() \
                or any(part.startswith(('.', 'target')) or part in ('vendor', 'build') for part in relative.parts):
            continue
        text = path.read_text(errors='replace')
        if str(relative) in c_inherit_mocks:
            # A host mock of the hook for the unit's own tests: it may define
            # the hook, once, and must never call it.
            if text.count(inherit_hook) != 1 or f'int64_t {inherit_hook}(void)\n{{' not in text:
                raise SystemExit(f'C crash-record INHERIT mock does more than define the hook: {relative}')
            text = text.replace(inherit_hook, '')
        if inherit_hook in text and str(relative) not in c_inherit:
            raise SystemExit(f'C crash-record INHERIT requested outside the spawn unit: {relative}')
        other = re.findall(r'__absd_std_process_crash_record\w*|SPAWN_CRASH_RECORD\w*', text.replace(inherit_hook, ''))
        if other and str(relative) not in c_explicit:
            raise SystemExit(f'C crash-record request without a listed caller: {relative}: {sorted(set(other))}')
    # The C kit matrix's stack-overflow PC check uses the kernel's image window.
    layout = (kernel / 'abi/src/layout.rs').read_text()
    region = int(re.search(r'^pub const USER_REGION_BASE: u64 = (0x[0-9a-f_]+);$', layout, re.M)
                 .group(1).replace('_', ''), 16)
    window = tuple(region + int(re.search(r'^pub const USER_IMAGE_' + bound
                                          + r': u64 = USER_REGION_BASE \+ (0x[0-9a-f_]+);$', layout, re.M)
                                .group(1).replace('_', ''), 16) for bound in ('MIN', 'MAX'))
    matrix = re.search(r'^IMAGE_WINDOW = \((0x[0-9a-f_]+), (0x[0-9a-f_]+)\)$',
                       (root / 'scripts/c-kit-matrix.py').read_text(), re.M)
    if matrix is None or tuple(int(v.replace('_', ''), 16) for v in matrix.groups()) != window:
        raise SystemExit(f'scripts/c-kit-matrix.py IMAGE_WINDOW is not the kernel layout window {window}')
    header = root / 'c/include/absd/syscall.h'
    define(header, 'ABSD_SYS_WAIT_OUTCOME_PC', '0x7faa')
    define(header, 'ABSD_OUTCOME_PC_BYTES', '40')
    hook = '__absd_std_process_wait_outcome_pc'
    runtime_h = (root / 'c/include/absd/runtime.h').read_text()
    if not re.search(hook + r'\([^)]*uint64_t \(\*record\)\[5\]\);', runtime_h):
        raise SystemExit(f'c/include/absd/runtime.h: {hook} must take uint64_t (*record)[5]')
    patch = (root / 'patches/rust-1.95.0-absd-std.patch').read_text()
    if f'fn {hook}(slot: u64, nonblocking: u64, value: *mut i64, record: *mut [u64; 5]) -> i64;' not in patch:
        raise SystemExit(f'std patch does not declare {hook} with the five-word record')
    if '__absd_std_process_wait_outcome(' in patch:
        raise SystemExit('std patch still waits through the four-word hook: no PC reaches std')
    with tempfile.TemporaryDirectory(prefix='absd-outcome-pc-contract-') as directory:
        work = Path(directory)
        consumer = work / 'consumer.c'
        consumer.write_text('''#include <absd/syscall.h>
#include <absd/runtime.h>
_Static_assert(ABSD_SYS_WAIT_OUTCOME_PC == 0x7faa, "number");
_Static_assert(ABSD_OUTCOME_PC_BYTES == 40, "record");
_Static_assert(sizeof(uint64_t[5]) == ABSD_OUTCOME_PC_BYTES, "five words");
int64_t probe(uint64_t slot, uint64_t (*record)[5]) {
    int64_t value;
    return __absd_std_process_wait_outcome_pc(slot, 0, &value, record);
}
''')
        resource = subprocess.check_output(['clang', '-print-resource-dir'], text=True).strip()
        subprocess.run(['clang', '--target=x86_64-unknown-none-elf', '-ffreestanding',
                        '-nostdinc', '-isystem', str(header.parent.parent),
                        '-isystem', resource + '/include', '-Wall', '-Wextra', '-Werror',
                        '-O2', '-c', str(consumer), '-o', str(work / 'consumer.o')], check=True)
    print('WAIT OUTCOME PC CONTRACT OK number=0x7faa record=40 hook=five-words std=five-words'
          ' crash=0x7fab/320 flag=1<<38 inherit=1<<39 opt-in=absd-sh c=inherit-only')


if __name__ == '__main__':
    main()
