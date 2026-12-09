#!/usr/bin/env python3
"""Check the matched keyboard source, real wrappers and shared wire literals.

This compiles tiny controls only. C control probes are disassembled, never run;
only C wire checks and the Rust production-module transport fixture execute.
Installed C kit/SDK and native readiness are not established by this check.
"""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--kernel-revision', help='read exact committed kernel files with git show')
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--work-dir', type=Path, help='parent for temporary controls (removed on exit)')
    parser.add_argument('--toolchain', default='1.98.0', help='installed rustc toolchain; no fetch')
    args = parser.parse_args()
    root, kernel = args.root.resolve(), args.kernel.resolve()

    def kernel_bytes(path):
        if args.kernel_revision:
            return subprocess.check_output(['git', '-C', str(kernel), 'show', f'{args.kernel_revision}:{path}'])
        return (kernel / path).read_bytes()

    def constant(source, name):
        values = re.findall(r'^(?:pub )?const ' + re.escape(name) + r': (?:u16|u32|u64|usize) = ([^;]+);$', source, re.M)
        if len(values) != 1:
            raise SystemExit(f'missing or ambiguous {name}: {values}')
        return int(values[0], 0)

    runtime = (root / 'runtime/src/lib.rs').read_text()
    binding = (root / 'runtime/src/keyboard.rs').read_text()
    syscalls = kernel_bytes('abi/src/syscall.rs').decode()
    header = (root / 'c/include/absd/syscall.h').read_text()
    # The operation set itself is part of the paired source contract. Matching
    # only surviving values would silently retain a removed platform operation.
    operation_pattern = r'^pub const (KEYBOARD_\w+): u64 = ([^;]+);$'
    kernel_operations = dict(re.findall(operation_pattern, syscalls, re.M))
    binding_operations = dict(re.findall(operation_pattern, binding, re.M))
    if not kernel_operations or binding_operations != kernel_operations:
        raise SystemExit(f'kernel/platform operation set mismatch: {kernel_operations} / {binding_operations}')
    for name in ['SYS_KEYBOARD_CONTROL', 'SYS_READ', *kernel_operations]:
        source = runtime if name.startswith('SYS_') else binding
        if constant(syscalls, name) != constant(source, name):
            raise SystemExit(f'kernel/platform mismatch: {name}')
    for source in [kernel_bytes('abi/src/lib.rs').decode(), (root / 'release/src/lib.rs').read_text()]:
        if constant(source, 'KERNEL_ABI') != 2:
            raise SystemExit('staged runtime requires ABI generation 2')
    wire = kernel_bytes('abi/src/keyboard.rs').decode()
    for name in ['RECORD_BYTES', 'VERSION', 'BASELINE_VALID']:
        if constant(wire, name) != constant(binding, name):
            raise SystemExit(f'kernel/platform wire mismatch: {name}')
    # Compare every published Rust wire/operation constant with the C source
    # header; executable consumers below check their meaning against literals.
    expected_c_constants = {}
    for name, value in re.findall(r'^pub const (\w+): (?:u16|u32|u64|usize) = (\d+);$', binding, re.M):
        c_name = 'ABSD_' + (name if name.startswith('KEYBOARD_') else 'KEYBOARD_' + name)
        expected_c_constants[c_name] = value
        found = re.findall(r'^#define ' + c_name + r' (\d+)$', header, re.M)
        if found != [value]:
            raise SystemExit(f'Rust/C mismatch: {name} / {c_name}: {found}')
    if dict(re.findall(r'^#define (ABSD_KEYBOARD_\w+) (\d+)$', header, re.M)) != expected_c_constants:
        raise SystemExit('Rust/C keyboard constant set mismatch')
    vectors = root / 'tests/fixtures/keyboard-v1.vectors'
    if vectors.read_bytes() != kernel_bytes('abi/keyboard-v1.vectors'):
        raise SystemExit('shared literal wire vectors differ from kernel')

    with tempfile.TemporaryDirectory(prefix='keyboard-contract-', dir=args.work_dir) as temporary:
        work = Path(temporary)
        run('rustc', '+' + args.toolchain, '--edition=2024', '--test', '-Dwarnings',
            str(root / 'tests/fixtures/keyboard_binding.rs'), '-o', str(work / 'rust'))
        run(str(work / 'rust'))
        fixture = str(root / 'tests/fixtures/keyboard_binding.c')
        include = str(root / 'c/include')
        common = ['clang', '-Wall', '-Wextra', '-Werror', '-O2', '-I', include]
        run(*common, fixture, '-o', str(work / 'wire'))
        run(str(work / 'wire'), str(vectors))
        resource = subprocess.check_output(['clang', '-print-resource-dir'], text=True).strip()
        run(*common, '--target=x86_64-unknown-none-elf', '-ffreestanding', '-nostdinc',
            '-isystem', resource + '/include', '-DABSD_KEYBOARD_CONTROL_PROBES',
            '-c', fixture, '-o', str(work / 'control.o'))
        assembly = subprocess.check_output(['objdump', '-d', str(work / 'control.o')], text=True)
        for probe in ['raw', 'unused', 'open', 'self', 'claim', 'revoke']:
            block = re.search(r'<probe_' + probe + r'>:\n(.*?)(?=\n[0-9a-f]+ <|\Z)', assembly, re.S)
            if not block or not re.search(r'\bint\s+\$0x80', block[1]) or '$0x7fa9,%eax' not in block[1]:
                raise SystemExit(f'compiled C {probe} lacks expected keyboard syscall')
        print(assembly)
    identity = args.kernel_revision or 'working-source (not a frozen pair)'
    print(f'KEYBOARD CONTRACT OK kernel={identity} ABI=2 number=0x7fa9 vectors=5 '
          'installed_kit=not_checked native=not_exercised')


if __name__ == '__main__':
    main()
