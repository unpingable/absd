#!/usr/bin/env python3
"""Actual allocator/observer host controls with bounded source mutations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    built = subprocess.run(['cargo', '+1.95.0', 'build', '--lib', '--offline',
                            '--locked', '--features', 'regions-measurement,host-fixture',
                            '--message-format=json'], cwd=ROOT,
                           env=dict(os.environ, CARGO_PROFILE_DEV_PANIC='unwind'),
                           capture_output=True, text=True)
    (work / 'build.log').write_text(built.stdout + built.stderr)
    if built.returncode:
        raise SystemExit(built.returncode)
    records = [json.loads(line) for line in built.stdout.splitlines()]
    library = next(Path(name) for r in records
                   if r.get('reason') == 'compiler-artifact'
                   and r.get('target', {}).get('name') == 'absd_kernel'
                   for name in r['filenames'] if name.endswith('.rlib'))
    dependency_dirs = sorted({str(Path(name).parent) for r in records
                              if r.get('reason') == 'compiler-artifact'
                              for name in r.get('filenames', [])
                              if name.endswith(('.rlib', '.rmeta'))})
    dependency_flags = [flag for directory in dependency_dirs
                        for flag in ('-L', f'dependency={directory}')]
    original = {name: (ROOT / 'src' / name).read_text() for name in
                ['memory.rs', 'memory_reservation_tests.rs', 'region_observer.rs', 'region_observer_wire.rs',
                 'region_observer_allocator_tests.rs', 'region_observer_lifecycle_tests.rs',
                 'region_observer_wire_tests.rs']}
    variants = [
        ('production', None, None, None),
        ('missing-allocation', 'memory.rs',
         'self.observer.allocated(owner, count, reservation);', 'let _ = (owner, count, reservation);'),
        ('missing-free', 'memory.rs',
         'self.observer.freed(owner, reservation);', 'let _ = (owner, reservation);'),
        ('double-allocation', 'memory.rs',
         'self.observer.allocated(owner, count, reservation);',
         'self.observer.allocated(owner, count, reservation); self.observer.allocated(owner, count, reservation);'),
        ('admission-without-held-event', 'memory.rs',
         'self.idle_reserved += idle;\n        #[cfg(feature = "regions-measurement")]\n        self.observe_reservation_event(pid);',
         'self.idle_reserved += idle;'),
        ('wrong-role', 'region_observer.rs',
         'FrameOwner::UserPage(_) => &mut state.user,', 'FrameOwner::UserPage(_) => &mut state.tables,'),
        ('pid-only-identity', 'region_observer.rs',
         'r.identity == identity && r.identity.pid != 0', 'r.identity.pid == identity.pid && r.identity.pid != 0'),
        ('summed-role-maxima', 'region_observer.rs',
         'self.total.consider(state.owned(), state, false);',
         'self.total.consider(self.user.value + self.tables.value + self.stack.value, state, false);'),
        ('held-is-owned', 'region_observer.rs',
         'self.held.consider(state.held(), state, true);', 'self.held.consider(state.owned(), state, true);'),
        ('missing-alternating-peaks', 'region_observer.rs',
         'r.peaks.include(state);', 'if state.event.is_multiple_of(2) { r.peaks.include(state); }'),
        ('premature-close', 'region_observer.rs',
         'if r.current.owned() != 0 || r.current.reservation.is_some() {', 'if false {'),
        ('bypassed-independent-scan', 'memory.rs',
         'let mut user = 0;', 'return Ok(()); let mut user = 0;'),
        ('lost-zero-held-presence', 'region_observer.rs',
         '&& self.at.reservation.is_none()', '&& false && self.at.reservation.is_none()'),
        ('heap-witness-overwritten', 'region_observer.rs',
         'r.coverage.heap.include(coverage.heap_pages, checkpoint);',
         'r.coverage.heap.include(coverage.heap_pages, checkpoint); r.coverage.heap.at = checkpoint;'),
        ('leaf-witness-borrows-heap', 'region_observer.rs',
         'r.coverage.leaves.include(coverage.leaves, checkpoint);',
         'r.coverage.leaves.include(coverage.leaves, checkpoint); r.coverage.leaves.at = r.coverage.heap.at;'),
        ('allocator-tables-are-coherent-leaves', 'region_observer.rs',
         'r.coverage.leaves.include(coverage.leaves, checkpoint);',
         'r.coverage.leaves.include(r.peaks.tables.value, checkpoint);'),
        ('coherent-shape-unchecked', 'region_observer.rs', '!coverage.valid()', 'false'),
        ('transient-table-mismatch-unchecked', 'region_observer.rs',
         'coverage.tables != r.current.tables', 'false'),
        ('claim-after-binding', 'memory.rs',
         '|| process.region_owner.is_some()', '|| false'),
        ('terminal-before-cpu-departure', 'memory.rs',
         'if process.cpu_owner.is_some()', 'if false && process.cpu_owner.is_some()'),
        ('terminal-wrong-region-incarnation', 'memory.rs',
         '.is_some_and(|owner| owner != process.identity())', '.is_some_and(|_| false)'),
        ('wire-validation-omitted', 'region_observer_wire.rs',
         'validate(context, s, metadata)?;', 'let _ = (context, s, metadata);'),
        ('wire-held-borrows-total', 'region_observer_wire.rs',
         '("held", &s.peaks.held)', '("held", &s.peaks.total)'),
        ('wire-heap-borrows-leaf-checkpoint', 'region_observer_wire.rs',
         '("heap", s.coverage.heap.value, s.coverage.heap.at)',
         '("heap", s.coverage.heap.value, s.coverage.leaves.at)'),
        ('wire-digest-omits-newlines', 'region_observer_wire.rs',
         'for byte in &line.bytes[..line.len]', 'for byte in &line.bytes[..line.len - 1]'),
        ('wire-wrong-record-count', 'region_observer_wire.rs',
         '(out.records, out.digest)', '(out.records + 1, out.digest)'),
        ('wire-wrong-incarnation', 'region_observer_wire.rs',
         'self.context.identity.incarnation', 'self.context.identity.incarnation.wrapping_add(1)'),
        ('wire-absent-instead-of-present', 'region_observer_wire.rs', '{present}', 'false'),
        ('wire-null-canary-becomes-zero', 'region_observer_wire.rs',
         'None => f.write_str("null")', 'None => f.write_str("0")'),
    ]
    results = []
    for name, source, before, after in variants:
        case = work / name
        case.mkdir()
        files = dict(original)
        if source:
            assert files[source].count(before) == 1, (name, 'mutation anchor changed')
            files[source] = files[source].replace(before, after)
        hashes = {}
        for filename, text in files.items():
            if filename == 'region_observer_wire_tests.rs':
                before = 'include_str!("../tests/fixtures/region_observer_v1.serial")'
                assert text.count(before) == 1
                text = text.replace(before, 'include_str!(' + json.dumps(str(ROOT / 'tests/fixtures/region_observer_v1.serial')) + ')')
            (case / filename).write_text(text)
            hashes[filename] = hashlib.sha256(text.encode()).hexdigest()
        fixture = '\n'.join([
            '#![allow(dead_code, unused_variables, unused_mut, unused_imports, unreachable_code)]',
            'extern crate absd_kernel;',
            'mod process { pub use absd_kernel::process::*; }',
            'mod syscall { pub use absd_kernel::syscall::*; }',
            'mod layout { pub use absd_kernel::layout::*; }',
            'mod frame_geometry { pub use absd_kernel::frame_geometry::*; }',
            'mod regions { pub use absd_kernel::regions::*; }',
            'mod program { pub use absd_kernel::program::*; }',
            'mod serial_tx { pub use absd_kernel::serial_tx::*; }',
            f'#[path={json.dumps(str(case / "memory.rs"))}] mod memory;',
            f'#[path={json.dumps(str(case / "region_observer.rs"))}] mod region_observer;',
            f'#[path={json.dumps(str(case / "region_observer_allocator_tests.rs"))}] mod region_observer_allocator_tests;',
            f'#[path={json.dumps(str(case / "region_observer_lifecycle_tests.rs"))}] mod region_observer_lifecycle_tests;',
            f'#[path={json.dumps(str(case / "region_observer_wire_tests.rs"))}] mod region_observer_wire_tests;',
        ])
        (case / 'fixture.rs').write_text(fixture + '\n')
        command = ['rustc', '+1.95.0', '--edition=2024', '--test', '-O',
                   '--cfg', 'feature="frame-admission-core"',
                   '--cfg', 'feature="regions-measurement"',
                   '--extern', f'absd_kernel={library}',
                   *dependency_flags,
                   str(case / 'fixture.rs'), '-o', str(case / 'fixture')]
        compile_result = subprocess.run(command, capture_output=True, text=True)
        (case / 'compile.log').write_text(compile_result.stdout + compile_result.stderr)
        assert compile_result.returncode == 0, (name, 'did not compile; not a rejected mutation')
        result = subprocess.run([str(case / 'fixture'), 'observer'],
                                env=dict(os.environ, RUST_MIN_STACK='16777216'),
                                capture_output=True, text=True, timeout=30)
        text = result.stdout + result.stderr
        (case / 'run.log').write_text(text)
        expected = 0 if name == 'production' else 101
        assert result.returncode == expected, (name, result.returncode, text)
        assert ('22 passed' in text) if expected == 0 else ('FAILED' in text and 'panicked' in text)
        results.append(dict(case=name, sources=hashes, compile_exit=0,
                            phase='allocator', run_exit=result.returncode, expected_exit=expected))
        print(f'{name}: {"PASS" if expected == 0 else "negative control rejected"}', flush=True)
    vm_source = (ROOT / 'src/vm.rs').read_text()
    vm_fixture = (ROOT / 'examples/region_observer_vm.rs').read_text()
    vm_variants = [
        ('vm-production', None, None),
        ('vm-duplicate-leaf', 'seen[..*used].contains(&address)', 'false'),
        ('vm-wrong-table-role',
         'frames.state(Frame(address)) != FrameState::Allocated(FrameOwner::PageTable(owner))', 'false'),
        ('vm-permission-check', '!plan.allows(', 'false && !plan.allows('),
        ('vm-span-is-heap-count', 'coverage.heap_pages += 1;',
         'coverage.heap_pages = (virtual_address + PAGE_SIZE - coverage.heap_low) / PAGE_SIZE;'),
        ('vm-stale-incarnation', 'frames.observe_snapshot(identity)?;', 'let _ = identity;'),
        ('vm-metadata-is-leaf-count', 'coverage.leaves += 1;', 'coverage.leaves = space.tables as u64;'),
    ]
    for name, before, after in vm_variants:
        case = work / name
        case.mkdir()
        source = vm_source
        if before:
            assert source.count(before) == 1, (name, 'mutation anchor changed')
            source = source.replace(before, after)
        (case / 'vm.rs').write_text(source)
        assert vm_fixture.count('#[path = "../src/vm.rs"]') == 1
        fixture = vm_fixture.replace('#[path = "../src/vm.rs"]',
                                     f'#[path = {json.dumps(str(case / "vm.rs"))}]')
        (case / 'fixture.rs').write_text(fixture)
        compiled = subprocess.run(['rustc', '+1.95.0', '--edition=2024', '-O',
                                   '--cfg', 'feature="frame-admission-core"',
                                   '--cfg', 'feature="regions-measurement"',
                                   '--extern', f'absd_kernel={library}', *dependency_flags,
                                   str(case / 'fixture.rs'), '-o', str(case / 'fixture')],
                                  capture_output=True, text=True)
        (case / 'compile.log').write_text(compiled.stdout + compiled.stderr)
        assert compiled.returncode == 0, (name, 'did not compile')
        result = subprocess.run([str(case / 'fixture')], capture_output=True, text=True, timeout=60)
        text = result.stdout + result.stderr
        (case / 'run.log').write_text(text)
        expected = 0 if before is None else 101
        assert result.returncode == expected, (name, result.returncode, text)
        assert ('OBSERVER INCOHERENT REFUSAL OK' in text) if expected == 0 else ('panicked' in text)
        results.append(dict(case=name, phase='actual-vm', compile_exit=0,
                            source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                            fixture_sha256=hashlib.sha256(fixture.encode()).hexdigest(),
                            run_exit=result.returncode, expected_exit=expected))
        print(f'{name}: {"PASS" if expected == 0 else "negative control rejected"}', flush=True)

    native = {name: (ROOT / 'src' / name).read_text() for name in ['sched.rs', 'syscalls.rs']}
    wiring = (ROOT / 'scripts/test-region-observer-wiring.py').read_text()
    for name in ['wiring-production', 'wiring-claim', 'wiring-admission-close',
                 'wiring-final-close', 'wiring-pre-reclaim', 'wiring-publish',
                 'wiring-map', 'wiring-unmap']:
        case = work / name
        (case / 'src').mkdir(parents=True)
        (case / 'scripts').mkdir()
        files = dict(native)
        if name != 'wiring-production':
            file = 'syscalls.rs' if name in ['wiring-map', 'wiring-unmap'] else 'sched.rs'
            source = files[file]
            targets = {
                'wiring-claim': 'crate::region_measurement::claim(frames, index, process);',
                'wiring-admission-close': 'crate::region_measurement::close(frames, process, None);',
                'wiring-final-close': 'crate::region_measurement::close(frames, process, observed_stack_used);',
                'wiring-pre-reclaim': 'crate::region_measurement::before_reclaim(frames, process);',
                'wiring-publish': 'crate::region_measurement::checkpoint(unsafe { vm::frames() }, process);',
                'wiring-map': 'crate::region_measurement::checkpoint(frames, process);',
                'wiring-unmap': 'crate::region_measurement::checkpoint(frames, process);',
            }
            target = targets[name]
            if name == 'wiring-final-close':
                at = source.rindex(target)
            elif name == 'wiring-map':
                at = source.rindex(target, source.index('unsafe fn syscall_map('),
                                   source.index('unsafe fn syscall_unmap('))
            elif name == 'wiring-unmap':
                at = source.index(target, source.index('unsafe fn syscall_unmap('))
            else:
                at = source.index(target)
            files[file] = source[:at] + 'core::hint::black_box(());' + source[at + len(target):]
        hashes = {}
        for filename, source in files.items():
            (case / 'src' / filename).write_text(source)
            hashes[filename] = hashlib.sha256(source.encode()).hexdigest()
        (case / 'scripts/test-region-observer-wiring.py').write_text(wiring)
        result = subprocess.run(['python3', '-I', str(case / 'scripts/test-region-observer-wiring.py')],
                                capture_output=True, text=True)
        (case / 'run.log').write_text(result.stdout + result.stderr)
        expected = 0 if name == 'wiring-production' else 1
        assert result.returncode == expected, (name, result.stdout, result.stderr)
        results.append(dict(case=name, phase='native-source-correspondence-not-execution',
                            sources=hashes, run_exit=result.returncode, expected_exit=expected))
        print(f'{name}: {"PASS" if expected == 0 else "source omission rejected"}', flush=True)
    (work / 'RESULT.json').write_text(json.dumps(dict(
        scope='actual allocator/VM/lifecycle and native source correspondence; no native execution',
        library=str(library), library_sha256=hashlib.file_digest(library.open('rb'), 'sha256').hexdigest(),
        cases=results), indent=2) + '\n')


if __name__ == '__main__':
    main()
