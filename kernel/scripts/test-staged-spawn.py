#!/usr/bin/env python3
"""Run production staged spawn code with host VM boundaries and refusal mutants.

Obligation: exercise syscall validation, unpublished ownership, scatter and
rollback together. Mutants prove that removing a required behavior fails an
assertion, deciding whether this host fixture can support lane hand-back.
A conservative source anchor requires role fencing then staging discard before physical drain;
physical frame destruction still requires native validation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FILES = {
    'TERMINATE': ROOT / 'src/sched.rs',
    'SYSCALL': ROOT / 'abi/src/syscall.rs',
    'ELF': ROOT / 'src/elf.rs',
    'LAYOUT': ROOT / 'abi/src/layout.rs',
    'GEOMETRY': ROOT / 'src/frame_geometry.rs',
    'STATE': ROOT / 'src/staged_spawn.rs',
    'SCHED': ROOT / 'src/sched_staged.rs',
    'HANDLER': ROOT / 'src/syscalls/staged_spawn.rs',
}


def replace(source, pattern, replacement):
    changed, count = re.subn(pattern, replacement, source, count=1)
    if count != 1:
        raise RuntimeError(f'mutant no longer matches production: {pattern}')
    return changed


MUTANTS = [
    ('legacy-bypasses-accounted-policy', 'SCHED', r'if construction\.is_none\(\)\s*&&\s*!unsafe', r'if false && construction.is_none() && !unsafe'),
    ('legacy-commit-after-enrollment', 'SCHED', r'if child\.construction\.is_none\(\)\s*&&\s*!unsafe', r'if false && child.construction.is_none() && !unsafe'),
    ('missing-child-load-panic', 'SCHED', r'\.ok_or\(staged_spawn::Error::Invalid\)\?;', '.expect("staged child absent");'),
    ('missing-child-commit-panic', 'SCHED', r'\.slot_of\(child\.pid\)\s*\.ok_or\(ERROR_INVALID\)\?;', '.slot_of(child.pid).expect("staged child absent");'),
    ('syscall-error-cleanup', 'HANDLER', r'unsafe\s*\{\s*staged::discard\(current\)\s*\}\s*;', ''),
    ('spawn-authority', 'HANDLER', r'op != SYS_SPAWN_ABORT && !unsafe', r'false && op != SYS_SPAWN_ABORT && !unsafe'),
    ('reserved-word', 'HANDLER', r'if arg2 != 0', r'if false && arg2 != 0'),
    ('unknown-flags', 'HANDLER', r'let binding = SpawnBinding::from_flags\(arg1\)\?;', r'let binding = SpawnBinding::Inherit;'),
    ('unpublished-drop', 'SCHED', r'if self\.pid != 0', r'if false && self.pid != 0'),
    ('pid-as-token', 'SCHED', r'let mut resource = Unpublished\s*\{\s*pid,\s*image,\s*flags,\s*construction: None,\s*crash,?\s*\};', r'let token = pid; let mut resource = Unpublished { pid, image, flags, construction: None, crash };'),
    ('token-identity', 'STATE', r'if stage\.token != token', r'if false && stage.token != token'),
    ('chunk-order', 'STATE', r'offset != self\.next\s*\|\|', ''),
    ('complete-before-publish', 'STATE', r'if !self\.is_complete\(\)', r'if false && !self.is_complete()'),
    # #231 INHERIT: resolved only at begin (before an adoption clear), or
    # granted whatever the caller's live flag says.
    ('inherit-resolved-at-begin', 'SCHED', r'table\.entries\[index\]\.crash_record = self\.crash\.resolve\(caller_live\);', ''),
    ('inherit-ignores-live-flag', 'SYSCALL', r'Self::Inherit => caller_live,', 'Self::Inherit => true,'),
]


def check_terminate(source):
    # Obligation: fence publication, then discard staging before physical
    # destruction, table access, assertions or early exits.
    # This is a wiring guard, not a physical-frame reclamation test.
    prefix = r'^unsafe fn drain_process_resources\(current: usize\) -> \(u64, u64\) \{\s*unsafe \{\s*crate::syscalls::fence_fsd_process\(current\);\s*staged::discard\(current\);'
    assert len(re.findall(prefix, source, re.MULTILINE)) == 1, \
        'physical drain must fence roles then unconditionally discard staging first'


def run_case(work, name, mutation=None):
    case = work / name
    case.mkdir()
    paths = dict(FILES)
    if mutation:
        key, pattern, replacement = mutation
        changed = case / paths[key].name
        mutant_source = replace(paths[key].read_text(), pattern, replacement)
        if name in ('missing-child-load-panic', 'missing-child-commit-panic'):
            # Both boundaries now refuse an absent child. This compound
            # negative bypasses the earlier publication guard so the unsafe
            # lookup is reachable; changing only the lookup is redundant.
            mutant_source = mutant_source.replace(
                'if !unsafe { table() }.can_publish(child.pid)',
                'if false && !unsafe { table() }.can_publish(child.pid)')
        changed.write_text(mutant_source)
        paths[key] = changed
    # This fixture's VM/table substitution exercises legacy BEGIN/LOAD/COMMIT.
    # Issuer target/escrow publication uses real tables in test-fsd-end-fence.py;
    # importing that unused tail here would pretend the legacy VM models it.
    scheduler = paths['SCHED'].read_text()
    boundary = '/// Authenticated issuer adapters may inspect a fully loaded target'
    assert scheduler.count(boundary) == 1
    legacy = scheduler[:scheduler.index(boundary)]
    retained = case / 'legacy-staged.rs'
    retained.write_text(legacy)
    (case / 'scheduler-scope.json').write_text(json.dumps({
        'source_sha256': hashlib.sha256(scheduler.encode()).hexdigest(),
        'retained_sha256': hashlib.sha256(legacy.encode()).hexdigest(),
        'scope': 'Unchanged legacy staging functions through attach; issuer-only tail covered by test-fsd-end-fence.py with real tables',
    }, indent=2) + '\n')
    paths['SCHED'] = retained
    check_terminate(paths['TERMINATE'].read_text())
    fixture = (ROOT / 'tests/staged-spawn-host.rs.in').read_text()
    for key, path in paths.items():
        fixture = fixture.replace(f'@{key}@', str(path))
    source = case / 'fixture.rs'
    source.write_text(fixture)
    compile_result = subprocess.run(
        ['rustc', '--edition=2024', str(source), '-o', str(case / 'fixture')],
        text=True, capture_output=True)
    (case / 'compile.log').write_text(compile_result.stdout + compile_result.stderr)
    if compile_result.returncode:
        raise RuntimeError(f'{name}: fixture did not compile; see {case / "compile.log"}')
    result = subprocess.run([str(case / 'fixture')], text=True, capture_output=True)
    (case / 'run.log').write_text(result.stdout + result.stderr)
    if mutation:
        if result.returncode != 101 or 'panicked at' not in result.stderr:
            raise RuntimeError(f'{name}: mutant did not fail an assertion (exit {result.returncode}); see {case / "run.log"}')
        print(f'RED {name}: assertion rejected mutant', flush=True)
    elif result.returncode or 'STAGED SPAWN HOST OK' not in result.stdout:
        raise RuntimeError(f'{name}: production failed (exit {result.returncode}); see {case / "run.log"}')
    else:
        passes = sum(line.startswith('PASS ') for line in result.stdout.splitlines())
        print(f'GREEN production: {passes} host scenarios', flush=True)



def run_construct_dispatch(work):
    """Actual new dispatcher; scheduler adapters do not claim native mapping."""
    environment = dict(os.environ, CARGO_PROFILE_DEV_PANIC='unwind')
    build = subprocess.run(['cargo', 'build', '--lib', '--offline', '--message-format=json'],
                           cwd=ROOT, env=environment, text=True, capture_output=True)
    (work / 'dispatch-library-build.log').write_text(build.stdout + build.stderr)
    if build.returncode:
        raise RuntimeError('construction library build failed')
    libraries = []
    dependencies = []
    for line in build.stdout.splitlines():
        record = json.loads(line)
        if record.get('reason') == 'compiler-artifact' and record.get('target', {}).get('name') == 'absd_kernel':
            libraries.extend(path for path in record['filenames'] if path.endswith('.rlib'))
            dependencies.extend(Path(path).parent for path in record['filenames'] if path.endswith('.rmeta'))
    if len(libraries) != 1:
        raise RuntimeError(f'expected exact kernel library artifact, got {libraries}')
    library = Path(libraries[0])
    dependency = dependencies[0] if len(dependencies) == 1 else library.parent / 'deps'
    for mutant in (False, True):
        case = work / ('construct-discard-mutant' if mutant else 'construct-production')
        case.mkdir()
        handler = FILES['HANDLER']
        if mutant:
            source = handler.read_text()
            old = 'Err(code) => code,'
            if source.count(old) != 1:
                raise RuntimeError('new-dispatch discard mutant anchor changed')
            handler = case / 'staged_spawn.rs'
            handler.write_text(source.replace(old, 'Err(code) => { unsafe { staged::discard(current) }; code },', 1))
        fixture = (ROOT / 'tests/staged-construct-dispatch.rs.in').read_text().replace('@HANDLER@', str(handler))
        source = case / 'fixture.rs'; source.write_text(fixture)
        compiled = subprocess.run(['rustc', '--edition=2024', '--test', str(source),
                                  '--extern', f'absd_kernel={library}', '-L', f'dependency={dependency}',
                                  '-o', str(case / 'fixture')], text=True, capture_output=True)
        (case / 'compile.log').write_text(compiled.stdout + compiled.stderr)
        if compiled.returncode:
            raise RuntimeError(f'construction fixture compile failed: {case}')
        # The tests share the fixture's static tables: run them one at a time.
        result = subprocess.run([str(case / 'fixture'), '--nocapture', '--test-threads=1'], text=True, capture_output=True)
        (case / 'run.log').write_text(result.stdout + result.stderr)
        if mutant:
            if result.returncode != 101 or 'panicked at' not in result.stderr:
                raise RuntimeError('new-dispatch generic-discard mutant was not rejected')
            print('RED construction generic-discard: actual dispatcher assertion rejected mutant', flush=True)
        elif result.returncode:
            raise RuntimeError(f'construction dispatcher failed: {case}')
        else:
            print('GREEN construction: actual dispatcher preserves successor on stale/foreign refusal', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path)
    args = parser.parse_args()
    work = args.work or Path(tempfile.mkdtemp(prefix='absd-staged-spawn-host-'))
    if args.work:
        work.mkdir(exist_ok=False, parents=True)
    print(f'host evidence: {work}', flush=True)
    run_construct_dispatch(work)
    run_case(work, 'production')
    source = FILES['TERMINATE'].read_text()
    mutant = replace(source, r'(unsafe fn drain_process_resources\(current: usize\) -> \(u64, u64\) \{\s*unsafe \{\s*crate::syscalls::fence_fsd_process\(current\);\s*)staged::discard\(current\);', r'\1')
    (work / 'terminate-no-discard.rs').write_text(mutant)
    try:
        check_terminate(mutant)
    except AssertionError as error:
        (work / 'terminate-no-discard.log').write_text(str(error) + '\n')
        print(f'RED terminate-no-discard: {error}', flush=True)
    else:
        raise RuntimeError('terminate-no-discard: mutant passed the wiring guard')
    for name, key, pattern, replacement in MUTANTS:
        run_case(work, name, (key, pattern, replacement))
    print(f'STAGED SPAWN HOST AND {len(MUTANTS) + 1} MUTANTS OK', flush=True)


if __name__ == '__main__':
    main()
