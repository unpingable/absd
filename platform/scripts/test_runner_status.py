#!/usr/bin/env python3
"""Execute production shell gate sections with successful-looking failed tools."""
from pathlib import Path
import os
import subprocess
import tempfile
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


def section(name, start, end):
    source = (ROOT / name).read_text()
    offset = source.index(start)
    return source[offset:source.index(end, offset)]


class RunnerStatus(unittest.TestCase):
    def run_gate(self, source, output, fail_tool=''):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'run').mkdir()
            (work / 'bin').mkdir()
            (work / 'obj/absd').mkdir(parents=True)
            (work / 'lib/rustlib/src/rust').mkdir(parents=True)
            (work / 'manpages').mkdir()
            for tool in ('python3', 'cargo', 'llvm-nm-18', 'llvm-ar-18', 'llvm-readelf-18', 'llvm-size-18', 'llvm-objdump-18', 'readelf', 'sha256sum', 'find', 'xargs', 'rustc', 'nm', 'git', 'ps'):
                path = work / tool
                path.write_text('#!/bin/sh\nprintf "%s\\n" "$FAKE_OUTPUT"\nstatus=$PRODUCER_STATUS\nif [ -n "$FAIL_TOOL" ] && [ "${0##*/}" != "$FAIL_TOOL" ]; then status=0; fi\nexit "$status"\n')
                path.chmod(0o755)
                (work / 'bin' / tool).symlink_to(path)
            for status in (0, 23):
                with self.subTest(status=status):
                    result = subprocess.run(['sh', '-c', 'set -eu\n' + source + '\necho GATE_ACCEPTED\n'],
                        cwd=work, env=dict(os.environ, PATH=f'{work}:' + os.environ['PATH'],
                        root=str(work), stage=str(work), toolchain=str(work), source_root=str(work), producer_work=str(work), kernel=str(work), work=str(work / 'run'), qemu='unused', campaign_root=str(work), lane=str(work),
                        out=str(work), defs=str(work / 'defs'), kitb=str(work), pico=str(work), kit=str(work), tmp=str(work), self=str(work), dir=str(work), ports=str(work), build='probe', a='lib.a', program='probe', name='probe', p='probe', objs='probe.o', resolvers='lib.a',
                        PRODUCER_STATUS=str(status), FAIL_TOOL=fail_tool, FAKE_OUTPUT=output), capture_output=True, text=True)
                    if status:
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertNotIn('GATE_ACCEPTED', result.stdout)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn('GATE_ACCEPTED', result.stdout)

    def test_observe_host_tests(self):
        self.run_gate(section('scripts/run-observe-matrix.sh', '(cd "$stage" && env -u RUSTFLAGS cargo test', '(cd "$stage" && env -u RUSTFLAGS cargo build'),
                      'test result: ok. 3 passed; 0 failed')

    def test_operator_matrix(self):
        source = (ROOT / 'scripts/run-operator-matrix.sh').read_text()
        start = source.index('"$root/scripts/operator-matrix.py" --work')
        start = source.rfind('\n', 0, start) + 1
        self.run_gate(source[start:source.index('# A stopped', start)], '\n'.join([
            'OPERATOR IMAGE OK', 'HOST KEY FINGERPRINT OK', 'ETC CONFIG OK', 'ETC CONFIG MALFORMED REFUSED OK',
            'LOGS OK', 'FILE TRANSFER OK', 'DATE UPTIME OK', 'OPERATOR MATRIX OK']))

    def test_cmds_matrix(self):
        source = (ROOT / 'scripts/run-cmds-matrix.sh').read_text()
        start = source.index('"$root/scripts/cmds-matrix.py" --work')
        start = source.rfind('\n', 0, start) + 1
        self.run_gate(source[start:source.index('rm -rf', start)], 'MAN PAGES OK pages=1\nCOMMAND SET OK names=1\nSHELL LISTS OK')

    def test_kernel_copy_conditional_status(self):
        function = section('scripts/inputs.sh', 'absd_kernel_run() {', '\n# absd_rust_remap:')
        prelude = 'absd_is_checkout() { return 1; }\nabsd_kernel_identity() { echo modified-allowed; }\n'
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            source, dest = work / 'source', work / 'dest'
            source.mkdir()
            dest.mkdir()
            (source / 'Makefile').touch()
            for tool in ('cp', 'rm'):
                fake = work / tool
                fake.write_text('#!/bin/sh\n/bin/' + tool + ' "$@" || exit $?\nif [ "${0##*/}" = "$FAIL_TOOL" ]; then exit "$PRODUCER_STATUS"; fi\n')
                fake.chmod(0o755)
            for tool in ('cp', 'rm'):
                for status in (0, 23):
                    with self.subTest(tool=tool, status=status):
                        result = subprocess.run(['bash', '-c', prelude + function + '\nif absd_kernel_run "$SOURCE" commit "$DEST"; then echo GATE_ACCEPTED; else exit 1; fi'],
                            env=dict(os.environ, PATH=f'{work}:' + os.environ['PATH'], SOURCE=str(source), DEST=str(dest), FAIL_TOOL=tool, PRODUCER_STATUS=str(status)), capture_output=True, text=True)
                        self.assertEqual(result.returncode == 0, status == 0, result.stdout + result.stderr)

    def test_process_absence_producer_status(self):
        for name in ('check-all.sh', 'run-contain-matrix.sh', 'run-fsd-release-load.sh', 'run-link-matrix.sh'):
            with self.subTest(script=name):
                source = (ROOT / 'scripts' / name).read_text()
                start = source.index('processes=$(ps -eo args=)')
                end = source.index('\nfi' if name == 'run-link-matrix.sh' else '\n    fi', start)
                body = source[start:end] + '\nfi\n'
                self.run_gate('status=0\n' + body, '')

    def test_input_resolution_refusal_is_not_hidden_by_printf(self):
        code = 'import runpy; m=runpy.run_path(' + repr(str(ROOT / 'scripts/absd_inputs.py')) + '); m["_resolved"]()'
        result = subprocess.run([sys.executable, '-I', '-c', code],
            env=dict(os.environ, ABSD_PROFILE='invalid'), capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_boot_endpoint_status(self):
        source = section('scripts/boot-operator.sh', '    endpoint=$(', '    guest=$1')
        self.run_gate(source, '10.0.2.15 22')

    def test_manual_reproducibility_upstream_status(self):
        source = next(line for line in (ROOT / 'scripts/check-all.sh').read_text().splitlines() if line.startswith('first_manual='))
        helper = section('scripts/check-all.sh', 'manual_hashes() (', 'artifact_hashes() {')
        self.run_gate(helper + source, 'abc  probe', fail_tool='find')

    def test_direct_elf_metadata_runners(self):
        for name in ('run-fs-matrix.sh', 'run-pulse-journal.sh'):
            with self.subTest(script=name, tool='readelf'):
                self.run_gate(section('scripts/' + name, 'elf_header=$(', '\nelf_undefined='), 'Type: EXEC')
            with self.subTest(script=name, tool='nm'):
                self.run_gate(section('scripts/' + name, 'elf_undefined=$(', '\nrm -rf'), '')

    def test_snapshot_conditional_subshell(self):
        source = section('scripts/inputs.sh', 'absd_snapshot() (', '\n# The Git tree identity')
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'find').write_text('#!/bin/sh\nexit 0\n')
            (work / 'git').write_text('#!/bin/sh\ncase " $* " in *" write-tree "*) echo passing-tree; exit 0;; *" add "*) exit "$PRODUCER_STATUS";; esac\nexit 0\n')
            for name in ('find', 'git'):
                (work / name).chmod(0o755)
            for status in (0, 23):
                with self.subTest(status=status):
                    result = subprocess.run(['bash', '-c', source + '\nif tree=$(absd_snapshot "$ROOT"); then echo "$tree"; else exit 1; fi'],
                        env=dict(os.environ, PATH=f'{work}:' + os.environ['PATH'], ROOT=str(work), PRODUCER_STATUS=str(status)), capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, status == 0, result.stdout + result.stderr)

    def test_input_hash_producers(self):
        cases = [
            ('scripts/verify-inputs.sh', '    actual=$(', '    test "$actual"'),
            ('scripts/verify-inputs.sh', 'compiler_identity=$(', 'test "$compiler_identity"'),
            ('scripts/verify-inputs.sh', 'cargo_identity=$(', 'test "$cargo_identity"'),
            ('scripts/verify-inputs.sh', 'library_hash=$(', 'library_files='),
            ('scripts/verify-inputs.sh', 'target_spec=$(', 'test "$target_spec"'),
            ('scripts/verify-inputs.sh', 'target_cfg=$(', 'test "$target_cfg"'),
            ('scripts/stage-library.sh', 'staged_hash=$(', 'staged_files='),
            ('scripts/build-picolibc.sh', '    got=$(sha256sum', '    [ "$got"'),
            ('scripts/stage-llvm.sh', '    got=$(sha256sum', '    [ "$got"'),
            ('scripts/stage-userland.sh', '        got=$(sha256sum', '        [ "$got"'),
            ('scripts/install-userland-ports.sh', '    got=$(sha256sum', '    [ "$got"'),
            ('scripts/build-c-kit.sh', '    got=$(sha256sum', '    if [ "$got"'),
            ('cxx/bin/absd-c++', 'got=$(sha256sum', '[ "$want"'),
        ]
        for name, start, end in cases:
            with self.subTest(script=name, command=start):
                source = 'path=probe; url=probe; file=probe; archive=lib.a\nset -- probe\ndie() { exit 1; }\nfail() { exit 1; }\n' + section(name, start, end)
                self.run_gate(source, 'abc  probe')

    def test_binary_tool_gates(self):
        cases = [
            ('scripts/build-llvm-kit.sh', '    llvm-nm-18 --defined-only', '    echo "LLVM SUPPORT OK', '000 T allowed'),
            ('scripts/build-cxx-runtime.sh', '    llvm-readelf-18 -SW', '\ndone', 'there are no dependency sections'),
            ('scripts/install-userland-ports.sh', '    readelf -lW', '    python3', ' LOAD 0x0'),
            ('scripts/run-c-kit.sh', '        llvm-nm-18 -u', '        python3', ' U allowed'),
            ('scripts/build-posix.sh', 'defined=$(', '# Picolibc', '000 T access'),
            ('scripts/build-posix.sh', 'undefined=$(', 'allowed=', ' U malloc'),
            ('scripts/build-cports.sh', 'llvm-nm-18 --defined-only --extern-only $resolvers', ': > "$out/sizes.txt"', '000 T access'),
            ('scripts/build-cports.sh', '    llvm-nm-18 -u $objs', '    comm -23', ' U malloc'),
            ('scripts/build-c-kit.sh', 'malloc_symbols=$(', 'rm -f "$kit/lib/libabs.a"', ' U memset'),
            ('scripts/build-c-kit.sh', 'cb=$(', 'mkdir -p "$out/cb"', 'compiler_builtins-probe.o'),
            ('cxx/tests/check-cxx0.sh', 'undef=$(', 'cp "$tmp/a/cxx0"', 'w stdin'),
            ('cxx/tests/check-cxx0.sh', 'loads=$(', 'echo "CXX0 HOST OK', ' LOAD 1\n1 2 3'),
            ('scripts/run-c-kit.sh', '    llvm-nm-18 -u "$self/$p"', '    python3', ' w stdout'),
            ('scripts/run-c-kit.sh', 'llvm-objdump-18 -d "$self/frame.o"', 'echo "C KIT SELF-CHECKS OK"', 'sub $0x1000,%rsp'),
        ]
        for name, start, end, output in cases:
            with self.subTest(script=name, command=start):
                source = 'mkdir -p "$out/obj/absd"\ndie() { echo "$*" >&2; exit 1; }\nfail() { die "$@"; }\n' + section(name, start, end)
                self.run_gate(source, output)

    def test_c_host_programs(self):
        for name in ('check-posix-host.sh', 'check-c-kit-host.sh'):
            with self.subTest(script=name):
                source = section('scripts/' + name, '    "$out/$name"', '    count=' if name == 'check-posix-host.sh' else '\ndone')
                source = 'out=$root\nname=test_probe\ncp "$root/cargo" "$out/$name"\n' + source
                self.run_gate(source, 'test_probe OK')


if __name__ == '__main__':
    unittest.main()
