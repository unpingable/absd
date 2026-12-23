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
    'REGIONS': ROOT / 'src/regions.rs',
    'STATE': ROOT / 'src/staged_spawn.rs',
    'SCHED': ROOT / 'src/sched_staged.rs',
    'HANDLER': ROOT / 'src/syscalls/staged_spawn.rs',
}
CONSTRUCT = ROOT / 'src/sched.rs'
AUTHORITY = 'declaration .reservation(unsafe { crate::syscalls::frame_reservation_authority(current) }) .map_err(|_| absd_kernel::syscall::ERROR_NOT_ADMITTED)?;'
# The SMP drain checks the live BSP authority before any teardown effect.
# Permit exactly that precondition. No other action can precede the fence.
DRAIN_AFTER_FENCE = (
    r'^unsafe fn drain_process_resources\(current: usize\) -> Option<\(u64, u64\)>'
    r' \{\s*unsafe \{\s*(?://[^\n]*\n\s*)*'
    r'assert!\(\s*cpu::is_bootstrap_processor\(\) \|\| '
    r'!table\(\)\.entries\[current\]\.handles\.has_bsp_authority\(\),'
    r'\s*"AP drain with BSP authority"\s*\);\s*'
    r'crate::syscalls::fence_fsd_process\(current\);\s*'
)



def replace(source, pattern, replacement):
    changed, count = re.subn(pattern, replacement, source, count=1)
    if count != 1:
        raise RuntimeError(f'mutant no longer matches production: {pattern}')
    return changed


MUTANTS = [
    # Legacy BEGIN: the creation right is the legacy decision (begin(), not the cfg'd declared BEGIN).
    ('legacy-bypasses-accounted-policy', 'SCHED', r'(// Legacy staging: the creation right is the legacy-spawn decision\.\s*let right = unsafe \{ )crate::syscalls::fsd_legacy_creation\(current\)', r'\1crate::syscalls::fsd_legacy_creation_unchecked(current)'),
    ('legacy-commit-after-enrollment', 'SCHED', r'None => unsafe \{ SpawnAccounting::Legacy\.admit\(current\) \}\?,', r'None => {},'),
    # The one publication gate: an unaccounted copy by an accounted caller.
    ('publication-gate-admits-accounted-caller', 'SCHED', r'Self::Legacy if !unsafe', r'Self::Legacy if false && !unsafe'),
    ('publication-gate-misclassifies-legacy', 'SCHED', r'None => SpawnAccounting::Legacy,', r'None => SpawnAccounting::UnaccountedConstruction(self.flags),'),
    ('missing-child-load-panic', 'SCHED', r'(?s)(pub\(crate\) unsafe fn load\(.*?)(\.ok_or\(staged_spawn::Error::Invalid\)\?;)', r'\1.expect("staged child absent");'),
    ('missing-child-commit-panic', 'SCHED', r'\.slot_of\(child\.pid\)\s*\.ok_or\(ERROR_INVALID\)\?;', '.slot_of(child.pid).expect("staged child absent");'),
    ('syscall-error-cleanup', 'HANDLER', r'unsafe\s*\{\s*staged::discard\(current\)\s*\}\s*;', ''),
    ('spawn-authority', 'HANDLER', r'op != SYS_SPAWN_ABORT && !unsafe', r'false && op != SYS_SPAWN_ABORT && !unsafe'),
    ('reserved-word', 'HANDLER', r'if arg2 != 0', r'if false && arg2 != 0'),
    ('commit-reserved-before-right', 'HANDLER',
     r'(    // Abort remains available even if authority was withdrawn during staging\.)',
     r'    if op == SYS_SPAWN_COMMIT && arg1 != 0 { return Err(ERROR_INVALID); }\n\1'),
    ('unknown-flags', 'HANDLER', r'let binding = SpawnBinding::from_flags\(arg1\)\?;', r'let binding = SpawnBinding::Inherit;'),
    ('unpublished-drop', 'SCHED', r'if self\.pid != 0', r'if false && self.pid != 0'),
    ('pid-as-token', 'SCHED', r'let mut resource = Unpublished\s*\{\s*pid,\s*identity,\s*image: Image::Native\(image\),\s*flags,\s*construction: None,\s*crash,?\s*\};', r'let token = pid; let mut resource = Unpublished { pid, identity, image: Image::Native(image), flags, construction: None, crash };'),
    ('token-identity', 'STATE', r'(pub fn get\(&self, token: u64\)[\s\S]*?)\.filter\(\|stage\| stage.token == token\)', r'\1'),
    ('chunk-order', 'STATE', r'offset != self\.next\s*\|\|', ''),
    ('complete-before-publish', 'STATE', r'if !self\.is_complete\(\)', r'if false && !self.is_complete()'),
    # #231 INHERIT: resolved only at begin (before an adoption clear), or
    # granted whatever the caller's live flag says.
    ('inherit-resolved-at-begin', 'SCHED', r'table\.entries\[index\]\.crash_record = self\.crash\.resolve\(caller_live\);', ''),
    ('inherit-ignores-live-flag', 'SYSCALL', r'Self::Inherit => caller_live,', 'Self::Inherit => true,'),
]


def check_terminate(source):
    # Obligation: fence publication, then discard staging before physical
    # destruction, any further table access, assertions or early exits.
    # This is a wiring guard, not a physical-frame reclamation test.
    prefix = DRAIN_AFTER_FENCE + r'staged::discard\(current\);'
    assert len(re.findall(prefix, source, re.MULTILINE)) == 1, \
        'physical drain must fence roles then unconditionally discard staging first'


def body(source, anchor):
    """One brace-balanced item, from its anchor to its closing brace."""
    assert source.count(anchor) == 1, f'anchor changed: {anchor}'
    start = source.index(anchor)
    end = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


GATE = 'None => unsafe { SpawnAccounting::Legacy.admit(current) }?,'
# Declared BEGIN claims with the legacy creation right, the same rule's decision.
BEGIN_RIGHT = ('let right = unsafe { crate::syscalls::fsd_legacy_creation(current) }\n'
               '        .ok_or(absd_kernel::syscall::ERROR_RIGHTS)?;')
LEGACY_DECLARED_RIGHT = '    // Keep the historical wire entry legacy-only.\n    ' + BEGIN_RIGHT
PUBLICATION_MUTANTS = [
    # (name, file key, exact production text, replacement)
    ('publication-skips-accounting', 'DISPATCH',
     'if let Err(code) = unsafe { accounting.admit(current) } {\n        unsafe { discard_unpublished(child) };', 'if let Err(code) = Ok::<(), i64>(()) {\n        unsafe { discard_unpublished(child) };'),
    ('declared-begin-skips-accounting', 'SCHED',
     LEGACY_DECLARED_RIGHT,
     LEGACY_DECLARED_RIGHT.replace('fsd_legacy_creation(current)', 'fsd_legacy_creation_unchecked(current)')),
    ('declared-begin-claims-without-the-right', 'SCHED',
     'construct_declared(right, &declaration, reservation, foreign)',
     'construct_declared(unsafe { crate::syscalls::fsd_legacy_creation_unchecked(current) }.unwrap(), &declaration, reservation, foreign)'),
    ('accounted-declared-with-legacy-right', 'SCHED',
     '    let right = unsafe { crate::syscalls::fsd_construction_preflight(current, flags) }?;\n    let reservation = declaration',
     '    let right = unsafe { crate::syscalls::fsd_legacy_creation(current) }.unwrap();\n    let reservation = declaration'),
    ('accounted-declared-loses-target', 'SCHED',
     'unsafe { resource.bind_construction(current, token, 0) }?;', ''),
    ('second-activation-route', 'DISPATCH',
     'unsafe fn discard_unpublished_child(', 'unsafe fn bypass(child: u64) { unsafe { activate_spawn(child) } }\nunsafe fn discard_unpublished_child('),
    ('forged-construction', 'HANDLER',
     'let (child, accounting) = child.publish(current);\n            let result = unsafe { publish_child(current, child, true, accounting) };',
     'let (child, _) = child.publish(current);\n            let result = unsafe { publish_child(current, child, true, staged::SpawnAccounting::Constructed(staged::Constructed { target: unreachable!() })) };'),
    # A declared BEGIN reserves frames only on the caller's admission authority.
    ('declared-begin-reserves-for-anyone', 'SCHED',
     '.reservation(unsafe { crate::syscalls::frame_reservation_authority(current) })', '.reservation(true)'),
    ('unauthorized-begin-is-not-refused', 'SCHED',
     '.map_err(|_| absd_kernel::syscall::ERROR_NOT_ADMITTED)?;', '.unwrap();'),
    ('reservation-authority-without-admission', 'DISPATCH',
     '        let _ = current;\n        false\n    }\n}\n#[cfg(feature = "frame-admission-v0")]\nunsafe fn supported_admit_self(',
     '        let _ = current;\n        true\n    }\n}\n#[cfg(feature = "frame-admission-v0")]\nunsafe fn supported_admit_self('),
    ('declared-construction-admits-the-raw-budget', 'CONSTRUCT',
     'if reservation.admit(frames, pid as u32).is_err() {',
     'if frames.admit(pid as u32, declaration.begin().frame_budget as usize).is_err() {'),
]


def check_publication(sources):
    """Wiring guard for the routes the host VM substitution cannot run.

    Obligation: ordinary publication routes reach publish_child, which applies
    the FSD accounting gate before the parent handle or activation. COMMIT_R
    has its own reservation checks. The declared route also refuses at BEGIN
    and COMMIT so an accounted caller cannot hold an unaccounted stage. Only staged::publish
    can name accounted construction. Native validation remains the proof that
    the refusal is observed by a real accounted constructor.
    """
    dispatch, staged, handler = sources['DISPATCH'], sources['SCHED'], sources['HANDLER']
    publish = body(dispatch, 'unsafe fn publish_child_inner(')
    gate = 'if let Err(code) = unsafe { accounting.admit(current) } {\n        unsafe { discard_unpublished(child) };\n        return code;\n    }'
    assert publish.count(gate) == 1, 'publication does not apply the accounting gate'
    assert publish.index(gate) < publish.index('.insert(Object::Process(child)'), \
        'accounting gate must precede the parent handle'
    assert publish.count('activate_spawn(child)') == 1 and publish.index(gate) < publish.index('activate_spawn(child)'), \
        'accounting gate must precede activation'
    assert len(re.findall(r'\bactivate_spawn\(', dispatch)) == 1, \
        'a syscall activates a child outside publish_child'
    begin = body(staged, 'pub(crate) unsafe fn begin_declared(')
    image = body(staged, 'unsafe fn begin_declared_image(')
    accounted = body(staged, 'pub(crate) unsafe fn begin_construct_declared(')
    assert begin.count(BEGIN_RIGHT) == 1 and begin.index(BEGIN_RIGHT) < begin.index('begin_declared_image(') \
        and image.count('construct_declared(right, &declaration, reservation, foreign)') == 1, \
        'legacy declared BEGIN must obtain its own creation right before mapping'
    assert 'fsd_construction_preflight(current, flags)' in accounted \
        and 'declaration.accounted_reservation()' in re.sub(r'\s+', '', accounted) \
        and 'fsd_legacy_creation' not in accounted, \
        'accounted declared BEGIN must get the accounted creation right and exact reservation'
    assert GATE in body(staged, 'pub(crate) unsafe fn complete('), \
        'common COMMIT must apply legacy publication policy to legacy stages'
    assert not re.search(r'\bpub(?:\([^)]*\))?\s+target:', body(staged, 'pub(crate) struct Constructed {')), \
        'construction proof must keep its target private'
    assert 'unsafe { resource.bind_construction(current, token, 0) }?' in image, \
        'declared owner must hold the common account reservation before retaining the stage'
    constructors = sum(len(re.findall(r'\bConstructed\s*\{', text)) for text in (dispatch, staged, handler))
    assert constructors == 2 and body(staged, 'pub(crate) fn publish(').count('SpawnAccounting::Constructed(Constructed {') == 1, \
        'accounted construction is named outside staged::publish'
    # The declared budget is the caller's own number: it becomes a frame
    # reservation only through the caller's supported admission authority.
    assert ' '.join(begin.split()).count(' '.join(AUTHORITY.split())) == 1, \
        'declared BEGIN must derive its reservation from the caller\'s admission authority'
    authority = body(dispatch, 'pub(crate) unsafe fn frame_reservation_authority(')
    assert re.sub(r'\s+', ' ', authority).endswith(
        '-> bool { #[cfg(feature = "frame-admission-v0")] { unsafe { frame_admission_allowed(current) } } '
        '#[cfg(not(feature = "frame-admission-v0"))] { let _ = current; false } }'), \
        'reservation authority exists only under supported frame admission'
    construct = body(sources['CONSTRUCT'], 'pub(crate) unsafe fn construct_declared(')
    assert 'reservation.admit(frames, pid as u32)' in construct and 'frames.admit(' not in construct, \
        'declared construction must admit only the authorized reservation'


def run_publication_guard(work):
    sources = {'DISPATCH': (ROOT / 'src/syscalls.rs').read_text(),
               'SCHED': FILES['SCHED'].read_text(), 'HANDLER': FILES['HANDLER'].read_text(),
               'CONSTRUCT': CONSTRUCT.read_text()}
    check_publication(sources)
    for name, key, old, new in PUBLICATION_MUTANTS:
        if sources[key].count(old) != 1:
            raise RuntimeError(f'mutant no longer matches production: {name}')
        try:
            check_publication(dict(sources, **{key: sources[key].replace(old, new)}))
        except AssertionError as error:
            (work / f'{name}.log').write_text(str(error) + '\n')
            print(f'RED {name}: {error}', flush=True)
        else:
            raise RuntimeError(f'{name}: mutant passed the publication wiring guard')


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
            mutant_source = mutant_source.replace('if !child.identity.valid', 'if false && !child.identity.valid').replace('|| !stage.resource.identity.valid', '|| false && !stage.resource.identity.valid')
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
        ['rustc', '--edition=2024', '--cfg', 'absd_host_fixture', str(source), '-o', str(case / 'fixture')],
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
        compiled = subprocess.run(['rustc', '--edition=2024', '--test', '--cfg', 'absd_host_fixture', str(source),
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
    mutant = replace(source, '(?m)(' + DRAIN_AFTER_FENCE + r')staged::discard\(current\);', r'\1')
    (work / 'terminate-no-discard.rs').write_text(mutant)
    try:
        check_terminate(mutant)
    except AssertionError as error:
        (work / 'terminate-no-discard.log').write_text(str(error) + '\n')
        print(f'RED terminate-no-discard: {error}', flush=True)
    else:
        raise RuntimeError('terminate-no-discard: mutant passed the wiring guard')
    run_publication_guard(work)
    for name, key, pattern, replacement in MUTANTS:
        run_case(work, name, (key, pattern, replacement))
    print(f'STAGED SPAWN HOST AND {len(MUTANTS) + 1 + len(PUBLICATION_MUTANTS)} MUTANTS OK', flush=True)


if __name__ == '__main__':
    main()
