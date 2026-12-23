#!/usr/bin/env python3
"""#231 SPAWN ABORTED: exactly one end record per never-published child.

Obligation: a `Created` child retired by the bound-end continuation gets one
`SPAWN ABORTED reason=bound-end` and never `BOUND END TERMINAL`; the abort
path (`discard_unpublished` -> `abort_spawn`) writes one record with a
spawner-derived reason and stays out of a child bound retirement owns; each
construction refusal in spawn_from_budget reaches the same writer, either
immediately or after the scheduler retries memory teardown. A bound end can
take over a deferred abort and then owns its only record. A pending attempt
writes nothing. Completion writes after handles and frames are gone and before
release of the slot. The host tests exercise the real shared transitions in
both feature configurations, and the fsd-end-fence fixture runs the scheduler's
synchronous abort effect. Source checks tie the refusal and retry paths to
those transitions and to the sole serial writer. Serial execution and actual
CPU acknowledgement are native observations.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LIB = ['cargo', 'test', '--lib', '--offline', '-q', '--', 'session_retirement',
       'a_construction_refusal_records_once', 'a_published_process_is_never_refused',
       'spawn_transition']
FENCE = [sys.executable, '-I', 'scripts/test-fsd-end-fence.py', '--work']

REFUSAL = ('table.refuse_construction(index, |child| write_spawn_aborted('
           'child, frames.frames_owned_by(pid as u32), SpawnAbort::Abandoned));')
DEFERRED_REFUSAL = 'absd_kernel::spawn_transition::refuse(&mut KernelAbort(SpawnAbort::Abandoned), pid);'

MUTANTS = [
    # Drop or double the bound-end record, or also publish a terminal for it.
    ('bound-end-drops-record', 'src/session_retirement.rs',
     r'effects\.spawn_aborted\(slot, pid\);\n', '', 'lib'),
    ('bound-end-records-twice', 'src/session_retirement.rs',
     r'effects\.spawn_aborted\(slot, pid\);', 'effects.spawn_aborted(slot, pid); effects.spawn_aborted(slot, pid);', 'lib'),
    ('bound-end-also-terminal', 'src/session_retirement.rs',
     r'effects\.spawn_aborted\(slot, pid\);', 'effects.spawn_aborted(slot, pid); effects.terminal_ready(slot, pid, outcome);', 'lib'),
    # The abort path aborting (and recording) a child bound retirement owns.
    ('abort-path-ignores-bound-retirement', 'src/process/session.rs',
     r'if self\.unpublished_retired_or_closing\(pid\) \{\s*return None;\s*\}', '', 'lib'),
    ('abort-reason-ignores-spawner', 'src/process/session.rs',
     r'Some\(if spawner_live \{', 'Some(if true || spawner_live {', 'lib'),
    # The real abort_spawn not writing its record, or writing it before the
    # child's handles are returned.
    ('abort-path-drops-record', 'src/sched.rs',
     r'unsafe \{ record_spawn_aborted\(index, self\.0\) \};\n', 'let _ = index;\n', 'fence'),
    ('abort-path-records-before-release', 'src/sched.rs',
     [(r'unsafe \{ record_spawn_aborted\(index, self\.0\) \};\n', 'let _ = index;\n'),
      (r'(unsafe \{ crate::syscalls::fence_fsd_process\(index\) \};\n)',
       r'\1            unsafe { record_spawn_aborted(index, self.0) };\n')],
     None, 'fence'),
    # A construction refusal with no record or a record before its handles
    # are gone.
    ('refusal-drops-record', 'src/process.rs',
     r'        record\(&self\.entries\[index\]\);\n', '', 'lib'),
    ('refusal-records-before-release', 'src/process.rs',
     [(r'        record\(&self\.entries\[index\]\);\n', ''),
      (r'(        while self\.entries\[index\]\.handles\.take_any\(\)\.is_some\(\) \{\}\n)',
       r'        record(&self.entries[index]);\n\1')],
     None, 'lib'),
    # Drop a refusal's route to shared cleanup, or put its immediate record
    # ahead of resource release in the shared transition.
    ('refusal-load-error-skips-release', 'src/sched.rs',
     r'(    if let Err\(error\) = unsafe \{ load_process[^\n]+\n)\s*' + re.escape(DEFERRED_REFUSAL),
     r'\1', 'structure'),
    ('refusal-nohandles-skips-release', 'src/sched.rs',
     r'(?m)^(        )(' + re.escape(DEFERRED_REFUSAL) + r')(?=\n        return Err\(SpawnError::NoHandles\);)',
     r'\1// \2', 'structure'),
    ('refusal-vector-copy-skips-release', 'src/sched.rs',
     re.escape(DEFERRED_REFUSAL) + r'\n(            return Err\(SpawnError::BadImage\);)',
     r'\n\1', 'structure'),
    ('refusal-releases-after-record', 'src/spawn_transition.rs',
     r'(?ms)^(pub fn refuse\([^\n]+\n    let index = [^\n]+\n)'
     r'(    if effects\.release_resources\(index\) \{\n.*?^    \}\n)(    effects\.refuse_construction\(index\);\n)',
     r'\1\3\2', 'structure'),
    # Failures of deferred completion itself, and loss of the scheduler
    # bridge that reaches it outside the host library tests.
    ('deferred-abort-skips-record', 'src/spawn_transition.rs',
     r'(?m)^        effects\.spawn_aborted\(index\);\n', '', 'runtime'),
    ('deferred-abort-records-twice', 'src/spawn_transition.rs',
     r'(?m)^(        effects\.spawn_aborted\(index\);\n)', r'\1\1', 'runtime'),
    ('deferred-abort-never-completes', 'src/spawn_transition.rs',
     r'(?m)^        if effects\.release_resources\(index\) \{',
     '        if effects.release_resources(index) || true {', 'runtime'),
    ('deferred-construction-keeps-unretained-handles', 'src/spawn_transition.rs',
     r'            while child\.handles\.take_any\(\)\.is_some\(\) \{\}\n', '', 'runtime'),
    ('scheduler-skips-deferred-abort-retry', 'src/sched.rs',
     r'                    retry_deferred_spawn_abort\(current\);\n', '', 'structure'),
    ('refusal-admission-after-load', 'src/sched.rs',
     r'(    #\[cfg\(feature = "frame-admission-core"\)\]\n    if let Some\(total\) = budget\n'
     r'[\s\S]*?return Err\(SpawnError::NoMemory\);\n    \}\n)([\s\S]*?return Err\(error\);\n    \}\n)',
     r'\2\1', 'structure'),
    # binding-observe: the one writer follows each SPAWN ABORTED with that
    # child's SPAWN BINDING (its incarnation, since its pid may be reused).
    ('abort-record-without-binding', 'src/sched.rs',
     r'(        serial::write\(record\.as_str\(\)\);\n    \}\n)    serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\([^;]*;\n',
     r'\1', 'structure'),
    ('abort-binding-from-another-entry', 'src/sched.rs',
     r'(        serial::write\(record\.as_str\(\)\);\n    \}\n    serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\()process\.identity\(\)',
     r'\1unsafe { table() }.entries[0].identity()', 'structure'),
    ('refusal-site-bypasses-record', 'src/sched.rs',
     r'table\.refuse_construction\(index, \|child\| write_spawn_aborted\(child, frames\.frames_owned_by\(pid as u32\), SpawnAbort::Abandoned\)\);',
     'table.unclaim(index);', 'structure'),
]


def copy_tree(dest):
    files = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, check=True,
                           capture_output=True).stdout.split(b'\0')
    for name in filter(None, files):
        source = ROOT / os.fsdecode(name)
        if source.is_file():
            target = dest / os.fsdecode(name)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
    for name in ('scripts/test-spawn-aborted.py',):
        shutil.copy2(ROOT / name, dest / name)
    # test-fsd-end-fence.py records the tree's revision; give the copy one.
    git = ['git', '-C', str(dest), '-c', 'user.name=mutant', '-c', 'user.email=mutant@invalid']
    subprocess.run(git[:3] + ['init', '-q'], check=True)
    subprocess.run(git + ['add', '-A'], check=True)
    subprocess.run(git + ['commit', '-q', '--no-gpg-sign', '-m', 'copy'], check=True)


def run(tree, kind, work, label, target=None):
    own_target = work / f'{label}-target'
    env = dict(os.environ, CARGO_TARGET_DIR=target or str(own_target))
    if kind == 'structure':
        try:
            structure(tree)
        except (AssertionError, ValueError) as error:
            (work / f'{label}.log').write_text(f'structure: {error}\n')
            return 1
        (work / f'{label}.log').write_text('structure: ok\n')
        return 0
    if kind == 'lib':
        command = LIB
    elif kind == 'runtime':
        command = LIB[:2] + ['--features', 'memory-object-experiment'] + LIB[2:]
    else:
        command = FENCE + [str(work / f'fence-{label}')]
    result = subprocess.run(command, cwd=tree, env=env, capture_output=True, text=True)
    (work / f'{label}.log').write_text(result.stdout + result.stderr)
    if target is None:
        shutil.rmtree(own_target, ignore_errors=True)
    return result.returncode


def branch_before(body, call):
    """The text of the branch holding `call`, up to the call: from the nearest
    earlier line ending in `{` one indentation level shallower."""
    line_start = body.rindex('\n', 0, call) + 1
    indent = call - line_start
    position = line_start
    while position > 0:
        position = body.rindex('\n', 0, position - 1) + 1
        line = body[position:body.index('\n', position)]
        if line.rstrip().endswith('{') and len(line) - len(line.lstrip(' ')) == indent - 4:
            if line.strip() == '{':
                # A multiline if places its opening brace on a separate line.
                last_condition = body.rindex('\n', 0, position - 1) + 1
                position = body.rindex('\n', 0, last_condition - 1) + 1
            return body[position:call]
    return ''


def item(source, marker):
    start = source.index(marker)
    return source[start:source.index('\n}\n', start) + 2]


def structure(tree):
    """`SPAWN ABORTED` has one writer; the bound-end effect and all four
    construction refusals in spawn_from_budget reach it."""
    # The line is formatted only in kernel_record.rs (record contract), and
    # sched.rs's write_spawn_aborted is the only caller of that formatter.
    formatters = [path.relative_to(tree) for path in (tree / 'src').rglob('*.rs')
                  if not path.name.endswith('_tests.rs')  # host tests parse records
                  and '"SPAWN ABORTED pid="' in path.read_text()]
    assert formatters == [Path('src/kernel_record.rs')], formatters
    callers = [path.relative_to(tree) for path in (tree / 'src').rglob('*.rs')
               if not path.name.endswith('_tests.rs')  # the host mock journals records too
               and 'kernel_record::spawn_aborted(' in path.read_text()]
    assert callers == [Path('src/sched.rs')], callers
    sched = (tree / 'src/sched.rs').read_text()
    assert sched.count('kernel_record::spawn_aborted(') == 1
    writer = item(sched, 'fn write_spawn_aborted(')
    assert re.search(r'let record = absd_kernel::kernel_record::spawn_aborted\([^;]*;\n'
                     r'    if PROBING_QUOTA\.load\(core::sync::atomic::Ordering::Relaxed\) \{\n'
                     r'        serial::record_only\(\|\| serial::write\(record\.as_str\(\)\)\);\n'
                     r'    \} else \{\n        serial::write\(record\.as_str\(\)\);\n    \}\n    '
                     r'serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\('
                     r'process\.identity\(\), process\.bound_root\(\)\)\s*\.as_str\(\),?\s*\);\n\}$', writer), \
        'SPAWN ABORTED is not followed at once by its own SPAWN BINDING'
    session = (tree / 'src/sched_session.rs').read_text()
    assert re.search(r'fn spawn_aborted\(&mut self, slot: usize, pid: u64\) \{[^}]*'
                     r'record_spawn_aborted\(slot, absd_kernel::process::SpawnAbort::BoundEnd\)', session)
    # Inventory errors after claim: errors before claim have no child to
    # journal. Associate each return with its guard and cleanup route.
    construction = item(sched, 'unsafe fn spawn_from_budget<')
    claimed = construction[construction.index('let process = &mut table.entries[index];'):]
    expected = {
        'SpawnError::NoMemory': ('frames.admit(', REFUSAL),
        'error': ('load_process(', DEFERRED_REFUSAL),
        'SpawnError::NoHandles': ('spawn_startup::install(', DEFERRED_REFUSAL),
        'SpawnError::BadImage': ('copy_to_user(', DEFERRED_REFUSAL),
    }
    exits = list(re.finditer(r'(?m)^ +(return Err\(([^;\n]+)\);)', claimed))
    assert sorted(refusal.group(2) for refusal in exits) == sorted(expected), \
        'the post-claim construction refusal paths changed'
    routes = re.compile(f'{re.escape(REFUSAL)}|{re.escape(DEFERRED_REFUSAL)}')
    for refusal in exits:
        guard, route = expected[refusal.group(2)]
        branch = branch_before(claimed, refusal.start(1))
        indent = ' ' * (refusal.start(1) - refusal.start())
        route_line = re.escape(indent + route)
        assert guard in branch and routes.findall(branch) == [route] \
            and re.search(rf'(?m)^{route_line}$', branch), \
            f'{refusal.group(2)} refusal loses its guarded SPAWN ABORTED route'
    assert 'table.unclaim(index)' not in claimed, 'a construction refusal gives its claim back unrecorded'
    assert claimed.index(REFUSAL) < claimed.index('load_process(frames, process'), \
        'frame-admission refusal is no longer before the load'

    effects = item(sched, 'impl absd_kernel::spawn_transition::AbortEffects for KernelAbort')
    assert 'release_resources(vm::frames(), table(), index)' in effects \
        and re.search(r'table\.refuse_construction\(index, \|child\| \{\s*'
                      r'write_spawn_aborted\(child, frames\.frames_owned_by\(pid as u32\), reason\)', effects) \
        and 'unsafe { record_spawn_aborted(index, self.0) };' in effects, \
        'the abort effects do not release the child and use the shared writer'
    assert 'write_spawn_aborted(process, owned, reason);' in item(sched, 'unsafe fn record_spawn_aborted('), \
        'the abort effect no longer reaches the shared writer'
    shared = (tree / 'src/spawn_transition.rs').read_text()
    refuse = item(shared, 'pub fn refuse(')
    assert re.search(r'if effects\.release_resources\(index\) \{[\s\S]*?'
                     r'\n        return;\n    \}\n    effects\.refuse_construction\(index\);\n\}$', refuse) \
        and refuse.index('effects.release_resources(index)') < refuse.index('effects.refuse_construction(index)'), \
        'shared construction refusal must release resources before recording or defer'

    # The shared transition is exercised by the feature-enabled host tests.
    # Bind it to the scheduler scan and require pending_end to retain priority.
    assert re.search(r'for current in 0\.\.MAX_PROCESSES \{\s*'
                     r'if table\(\)\.entries\[current\]\.runtime_exit_pending\s*'
                     r'&& table\(\)\.entries\[current\]\.pending_end\.is_none\(\)\s*\{\s*'
                     r'terminate\(current\);', item(sched, 'unsafe fn prepare_runnable(')), \
        'scheduler no longer revisits the pending abort slot'
    assert re.search(r'if table\(\)\.entries\[current\]\.runtime_exit_pending \{\s*'
                     r'if table\(\)\.entries\[current\]\.pending_end\.is_some\(\) \{\s*'
                     r'progress_bound_ends\(\);\s*\} else if '
                     r'table\(\)\.entries\[current\]\.runtime_abort\.is_some\(\) \{\s*'
                     r'retry_deferred_spawn_abort\(current\);', item(sched, 'unsafe fn terminate(')), \
        'scheduler no longer routes a pending abort to retry after checking bound ownership'
    retry = item(sched, 'unsafe fn retry_deferred_spawn_abort(')
    assert re.search(r'let pid = table\.entries\[current\]\.pid;\s*'
                     r'let reason = table\.entries\[current\]\s*\.runtime_abort\s*\.expect\([^;]+;\s*'
                     r'absd_kernel::spawn_transition::retry_deferred_abort\(&mut KernelAbort\(reason\), pid\);',
                     retry), 'scheduler retry lost the pending child or its saved reason'


def run_in_place(kind, work, label):
    """`run` against this tree, keeping the caller's CARGO_TARGET_DIR if set."""
    return run(ROOT, kind, work, label, target=os.environ.get('CARGO_TARGET_DIR'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--base-only', action='store_true',
                        help='check this tree in place (no copy, no mutants), for lane handoff')
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    if args.base_only:
        # The tree itself, with the caller's own CARGO_TARGET_DIR when set
        # (a warm cache); the mutants, which need copies, are skipped.
        for kind in ('structure', 'lib', 'runtime', 'fence'):
            if run_in_place(kind, work, f'base-{kind}'):
                raise SystemExit(f'base {kind} run failed; see {work}/base-{kind}.log')
        print('PASS base-only: abort paths, default and memory-object host tests, fsd-end-fence fixture', flush=True)
        return
    base = work / 'base'
    copy_tree(base)
    for kind in ('structure', 'lib', 'runtime', 'fence'):
        if run(base, kind, work, f'base-{kind}'):
            raise SystemExit(f'base {kind} run failed; see {work}/base-{kind}.log')
    print('PASS base: abort paths, default and memory-object host tests, fsd-end-fence fixture', flush=True)
    for name, path, pattern, replacement, kind in MUTANTS:
        tree = work / name
        copy_tree(tree)
        source = (tree / path).read_text()
        edits = pattern if isinstance(pattern, list) else [(pattern, replacement)]
        for old, new in edits:
            found = list(re.finditer(old, source))
            if len(found) != 1:
                raise SystemExit(f'mutant {name} matches {len(found)} times in {path}: {old}')
            match = found[0]
            source = source[:match.start()] + match.expand(new) + source[match.end():]
        (tree / path).write_text(source)
        if run(tree, kind, work, name) == 0:
            raise SystemExit(f'mutant survived: {name}')
        log = work / f'{name}.log'
        output = log.read_text()
        signal = {'structure': 'structure: ', 'lib': 'test result: FAILED.',
                  'runtime': 'test result: FAILED.', 'fence': 'panicked at'}[kind]
        if signal not in output:
            raise SystemExit(f'mutant {name} did not reach its check; see {log}')
        print(f'RED {name}: {next(line for line in output.splitlines() if signal in line)}', flush=True)
        shutil.rmtree(tree)
    print(f'SPAWN ABORTED EXCLUSIVITY AND {len(MUTANTS)} MUTANTS OK', flush=True)


if __name__ == '__main__':
    main()
