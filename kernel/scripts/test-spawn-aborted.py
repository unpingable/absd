#!/usr/bin/env python3
"""#231 SPAWN ABORTED: exactly one end record per never-published child.

Obligation: a `Created` child retired by the bound-end continuation gets one
`SPAWN ABORTED reason=bound-end` and never `BOUND END TERMINAL`; the abort
path (`discard_unpublished` -> `abort_spawn`) writes one record with a
spawner-derived reason and stays out of a child bound retirement owns; each
construction refusal in spawn_from_budget writes one `reason=abandoned` through
`ProcessTable::refuse_construction` after the child's handles are gone. Every
record is written only after the child's handles and frames are returned.
The base run is the real host tests (session_retirement, refuse_construction),
the fsd-end-fence fixture, which runs the real abort_spawn, and a source
check that the four refusal sites route through refuse_construction. Each mutant runs on a copy of the
tree and must turn one of them RED. The serial bytes themselves are a native
observation (larry interrupted-build witness), not established here.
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
       'a_construction_refusal_records_once', 'a_published_process_is_never_refused']
FENCE = [sys.executable, '-I', 'scripts/test-fsd-end-fence.py', '--work']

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
    # A construction refusal: no record, a record before its handles are
    # gone, or a refusal site giving the claim back without one.
    ('refusal-drops-record', 'src/process.rs',
     r'        record\(&self\.entries\[index\]\);\n', '', 'lib'),
    ('refusal-records-before-release', 'src/process.rs',
     [(r'        record\(&self\.entries\[index\]\);\n', ''),
      (r'(        while self\.entries\[index\]\.handles\.take_any\(\)\.is_some\(\) \{\}\n)',
       r'        record(&self.entries[index]);\n\1')],
     None, 'lib'),
    # Each resource-holding refusal site without its release, or releasing
    # after the record: the structure check must fail (no fixture builds
    # spawn_from_budget; natively the writer's frame assertion would panic).
    ('refusal-load-error-skips-release', 'src/sched.rs', [(r"(?m)^[ ]*unsafe \{ release_resources\(frames, process, &mut table\.keyboard\) \};\n", '', 1)], None, 'structure'),
    ('refusal-nohandles-skips-release', 'src/sched.rs', [(r"(?m)^[ ]*unsafe \{ release_resources\(frames, process, &mut table\.keyboard\) \};\n", '', 2)], None, 'structure'),
    ('refusal-vector-copy-skips-release', 'src/sched.rs', [(r"(?m)^[ ]*unsafe \{ release_resources\(frames, process, &mut table\.keyboard\) \};\n", '', 3)], None, 'structure'),
    ('refusal-nohandles-releases-after-record', 'src/sched.rs',
     [(r"(        unsafe \{ release_resources\(frames, process, &mut table\.keyboard\) \};\n)(        table\.refuse_construction\(index, [^\n]*\n)(        return Err\(SpawnError::NoHandles\);)",
       r"\2\1\3", 1)], None, 'structure'),
    ('refusal-admission-after-load', 'src/sched.rs',
     [(r"(    #\[cfg\(feature = \"frame-admission-core\"\)\]\n    if let Some\(total\) = budget\n[\s\S]*?return Err\(SpawnError::NoMemory\);\n    \}\n)([\s\S]*?return Err\(error\);\n    \}\n)",
       r"\2\1", 1)], None, 'structure'),
    # binding-observe: the one writer follows each SPAWN ABORTED with that
    # child's SPAWN BINDING (its incarnation, since its pid may be reused).
    ('abort-record-without-binding', 'src/sched.rs',
     r'(            reason,\n        \)\n        \.as_str\(\),\n    \);\n)    serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\([^;]*;\n',
     r'\1', 'structure'),
    ('abort-binding-from-another-entry', 'src/sched.rs',
     r'(            reason,\n        \)\n        \.as_str\(\),\n    \);\n    serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\()process\.identity\(\)',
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
    env = dict(os.environ, CARGO_TARGET_DIR=target or str(work / 'target'))
    if kind == 'structure':
        try:
            structure(tree)
        except AssertionError as error:
            (work / f'{label}.log').write_text(f'structure: {error}\n')
            return 1
        (work / f'{label}.log').write_text('structure: ok\n')
        return 0
    if kind == 'lib':
        command = LIB
    else:
        command = FENCE + [str(work / f'fence-{label}')]
    result = subprocess.run(command, cwd=tree, env=env, capture_output=True, text=True)
    (work / f'{label}.log').write_text(result.stdout + result.stderr)
    return result.returncode


REFUSAL = 'table.refuse_construction(index, |child| write_spawn_aborted('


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
            return body[position:call]
    return ''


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
    writer = sched[sched.index('fn write_spawn_aborted('):]
    writer = writer[:writer.index('\n}\n')]
    assert re.search(r'kernel_record::spawn_aborted\([^;]*;\n    serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\('
                     r'process\.identity\(\), process\.bound_root\(\)\)\s*\.as_str\(\),?\s*\);$', writer), \
        'SPAWN ABORTED is not followed at once by its own SPAWN BINDING'
    session = (tree / 'src/sched_session.rs').read_text()
    assert re.search(r'fn spawn_aborted\(&mut self, slot: usize, pid: u64\) \{[^}]*'
                     r'record_spawn_aborted\(slot, absd_kernel::process::SpawnAbort::BoundEnd\)', session)
    start = sched.index('unsafe fn spawn_from_budget<')
    body = sched[start:sched.index('\n}\n', start)]
    refusals = body.count('table.refuse_construction(index, |child| write_spawn_aborted(')
    assert refusals == 4, f'{refusals} construction refusals record SPAWN ABORTED, want 4'
    assert 'table.unclaim(index)' not in body, 'a construction refusal gives its claim back unrecorded'
    # Kimi (range 8e3c2e70): each refusal that holds resources returns them in
    # its own branch before the record; the frame-admission refusal precedes
    # any load, so it holds none.
    calls = [m.start() for m in re.finditer(re.escape(REFUSAL), body)]
    release = 'unsafe { release_resources(frames, process, &mut table.keyboard) };'
    first_load = body.index('load_process(frames, process')
    assert calls[0] < first_load, 'frame-admission refusal is no longer before the load'
    for site, call in zip(('load_process error', 'NoHandles', 'vector-copy error'), calls[1:]):
        assert release in branch_before(body, call), f'{site} refusal records before returning its resources'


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
        for kind in ('structure', 'lib', 'fence'):
            if run_in_place(kind, work, f'base-{kind}'):
                raise SystemExit(f'base {kind} run failed; see {work}/base-{kind}.log')
        print('PASS base-only: refusal-site structure, host tests and fsd-end-fence fixture', flush=True)
        return
    base = work / 'base'
    copy_tree(base)
    for kind in ('structure', 'lib', 'fence'):
        if run(base, kind, work, f'base-{kind}'):
            raise SystemExit(f'base {kind} run failed; see {work}/base-{kind}.log')
    print('PASS base: refusal-site structure, host tests and fsd-end-fence fixture', flush=True)
    for name, path, pattern, replacement, kind in MUTANTS:
        tree = work / name
        copy_tree(tree)
        source = (tree / path).read_text()
        edits = pattern if isinstance(pattern, list) else [(pattern, replacement)]
        for edit in edits:
            old, new, nth = (*edit, 1) if len(edit) == 2 else edit
            found = list(re.finditer(old, source))
            if len(found) < nth:
                raise SystemExit(f'mutant {name} no longer matches {path}: {old}')
            match = found[nth - 1]
            source = source[:match.start()] + match.expand(new) + source[match.end():]
        (tree / path).write_text(source)
        if run(tree, kind, work, name) == 0:
            raise SystemExit(f'mutant survived: {name}')
        print(f'RED {name}', flush=True)
        shutil.rmtree(tree)
    print(f'SPAWN ABORTED EXCLUSIVITY AND {len(MUTANTS)} MUTANTS OK', flush=True)


if __name__ == '__main__':
    main()
