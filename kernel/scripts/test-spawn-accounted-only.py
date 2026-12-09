#!/usr/bin/env python3
"""SPAWN_ACCOUNTED_ONLY (B2 review F3): host tests, source structure and
kernel builds, with mutants.

Obligation: a process its parent spawned with SPAWN_ACCOUNTED_ONLY has no
legacy spawn and no unaccounted construction, enrolled or not, in either
profile and in every kernel build; accounted root construction stays the
registered constructor's alone. Enforcement is at the creation boundary:
the kernel's one process claim (ProcessTable::claim_created, called only
from sched::spawn_from_budget) consumes a CreationRight, which the kernel
binary cannot construct and gets for a user caller only from
fsd_enrollment::legacy_creation (the legacy-spawn decision) or
accounted_creation (the construction decision); kernel_root is minted only
at the kernel's own boot and fixture sites, and bare-parent claims exist
only for host tests and fixtures. As defence in depth, an entry gate
(fsd_enrollment::spawn_gate) refuses legacy numbers before routing, and
every process-creating number in the ABI, the dispatcher and the private
experiment must be in its table with a policy matching its route. The bar is
set only on the Created child the parent's own spawn call just created,
before publication, and never cleared (only a fresh claim of the slot
starts without it); every spawn decoder but spawn_many_copy and
spawn_reserved_copy refuses the bit; and init sets it on exactly the
worker it enrolls (fsd && FSD_ACCOUNTED).

The base run is the named kernel host tests (each must be reported ok by
name), the source checks, three kernel-binary builds (default,
frame-admission-v0, and the frame-reservation qualification build), and a
refused host-fixture build of each kernel binary (absd-kernel, absd-arm64).
Lib mutants run the test binary directly; only its own completed exit
(0 or 101), one summary and unique result lines count, and a classifier
self-test (including a SIGKILLed runner) runs first. Each
mutant, on a copy of the tree, has one outcome:

  KILLED    it builds (structure mutants: kernel `check` with the features
            that activate the changed code) and its designated check fails:
            a named host test, in one completed suite whose summary agrees
            with the test lines and exit code, with no failure outside its
            declared set; or a named structure assertion;
  SURVIVED  it builds and its designated check passes;
  INVALID   it does not build, a test outside its declared set fails, a
            required test is absent or ignored, the runner did not complete
            or disagrees with itself, or the apparatus failed.

The run passes only when every mutant is KILLED. The kernel's refusal of a
real withheld sshd, and of a narrowed child at the syscall boundary, are
native observations (scripts/frame-reservation-experiment.py carries the
second) and are not established here.
"""
import argparse
import json
import sys
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FILTERS = ['fsd_enrollment::tests', 'spawn_transition::tests', 'frame_admission::refusal_tests']
# The test binary is built by cargo and then run directly, so its own
# termination status (a signal included) is what the classifier sees.
LIB_BUILD = ['cargo', 'test', '--lib', '--offline', '--features', 'frame-admission-v0', '--no-run',
             '--message-format=json']
KERNEL_FLAGS = ['-C', 'relocation-model=static', '-C', 'code-model=kernel', '-C', 'no-redzone=yes',
                '-C', 'link-arg=-Tlinker.ld', '-C', 'link-arg=-nostdlib', '-C', 'link-arg=-no-pie']
BUILDS = [('default', []), ('frame-admission-v0', ['--features', 'frame-admission-v0']),
          ('frame-reservation', ['--features', 'frame-admission-qualification,spawn-image-rollback-test'])]

E = 'fsd_enrollment::tests::'
T = 'spawn_transition::tests::'
WORKER = E + 'accounted_only_worker_spawns_only_as_the_enrolled_constructor'
WITHHELD = E + 'withheld_accounted_only_worker_has_no_spawn_path'
CREATED = E + 'accounted_only_is_set_only_while_created_and_never_cleared'
DECODERS = E + 'accounted_only_flag_is_refused_by_every_other_spawn_decoder'
GATE = E + 'spawn_gate_refuses_every_legacy_entry_to_a_barred_caller'
FIRST = T + 'accounted_only_child_is_barred_at_its_first_dispatch'
REFUSED = T + 'refused_narrowing_leaves_no_runnable_child_and_no_parent_handle'
REUSE = T + 'torn_down_accounted_only_slot_is_reused_unflagged'
FRAME = 'frame_admission::refusal_tests::authority_precedes_bad_memory_and_reserved_words'
RIGHT = E + 'creation_right_is_issued_only_by_the_spawn_decision'
REQUIRED = [WORKER, WITHHELD, CREATED, DECODERS, GATE, FIRST, REFUSED, REUSE, FRAME, RIGHT]
QUALIFICATION = ['--features', 'frame-admission-qualification,spawn-image-rollback-test']

# (name, file, pattern, replacement, kind, designated)
# lib: designated = (tests that may fail, at least one must); structure:
# designated = the assertion label that must fire.
MUTANTS = [
    ('legacy-creation-ignores-bar', 'src/fsd_enrollment.rs',
     r'legacy_spawn_allowed\(table, escrow, current, profile_active\)\.then\(',
     'true.then(', 'lib', {RIGHT}),
    ('route-mints-kernel-right', 'src/syscalls.rs',
     r'(unsafe fn syscall_spawn\(current: usize, program: u64, handle: u64, arg: u64\) -> i64 \{\n[\s\S]*?)'
     r'let Some\(right\) = \(unsafe \{ fsd_legacy_creation\(current\) \}\)',
     r'\1let Some(right) = absd_kernel::process::KernelCreator::take().map(|c| c.child_right())',
     'structure', 'kernel creator taken outside the kernel entry'),
    ('new-route-to-creation-primitive', 'src/syscalls.rs',
     r'(                SYS_SPAWN => syscall_spawn\(current, arg0, arg1, arg2\),\n)',
     '                0x7ff6 => match absd_kernel::process::KernelCreator::take() {\n'
     '                    Some(creator) => unsafe {\n'
     '                        crate::sched::spawn_with_arg(\n'
     '                            arg0 as usize,\n'
     '                            creator.child_right(),\n'
     '                            0,\n'
     '                            RootGrants::Withheld,\n'
     '                        )\n'
     '                    }\n'
     '                    .map_or(ERROR_INVALID, |pid| pid as i64),\n'
     '                    None => ERROR_RIGHTS,\n'
     '                },\n\\1',
     'structure', 'kernel creator taken outside the kernel entry'),
    ('kernel-right-public', 'src/process.rs',
     r'(    pub const fn parent\(&self\) -> u64 \{)',
     '    pub const fn kernel_root() -> Self {\n        Self::kernel()\n    }\n\\1', 'structure',
     'creation right constructor is crate-private'),
    ('arm64-admits-host-fixture', 'src/arch/aarch64/kernel.rs',
     r'#\[cfg\(feature = "host-fixture"\)\]\ncompile_error!\("host-fixture \(bare-parent process claims\) is for host fixtures only"\);\n',
     '', 'structure', 'every kernel binary refuses host-fixture'),
    ('right-ignores-incarnation', 'src/process/session.rs',
     r'entry\.incarnation == right\.incarnation\(\)\n\s*&& ', '', 'lib', {RIGHT}),
    # The bare claim made available to the kernel, minting a Legacy right
    # (the Fixture kind itself exists only under the host cfg).
    ('raw-claim-in-kernel', 'src/process.rs',
     r'    #\[cfg\(any\(test, feature = "host-fixture"\)\)\]\n(    pub fn claim_with_binding\([\s\S]*?kind: CreationKind::)Fixture,',
     r'\1Legacy,', 'structure', 'bare-parent claims are host-only'),
    ('deferred-number-to-legacy-body', 'src/syscalls.rs',
     r'                absd_kernel::syscall::SYS_SPAWN_CONSTRUCT\n\s*\| absd_kernel::syscall::SYS_SPAWN_ATTACH => \{\n',
     '                absd_kernel::syscall::SYS_SPAWN_CONSTRUCT => syscall_spawn(current, arg0, arg1, arg2),\n'
     '                absd_kernel::syscall::SYS_SPAWN_ATTACH => {\n',
     'structure', 'dispatcher arm policy mismatch'),
    ('legacy-path-ignores-bar', 'src/fsd_enrollment.rs',
     r'\n\s*&& !caller\.accounted_spawn_only', '', 'lib', {WORKER, WITHHELD, GATE, FIRST, RIGHT}),
    ('unaccounted-construction-ignores-bar', 'src/fsd_enrollment.rs',
     r'profile_active \|\| caller\.accounted_spawn_only \|\| ', 'profile_active || ', 'lib',
     {WORKER, WITHHELD, RIGHT}),
    ('bar-never-set', 'src/process.rs',
     r'        self\.accounted_spawn_only = true;\n', '', 'lib',
     {WORKER, WITHHELD, CREATED, GATE, FIRST, REUSE, RIGHT}),
    ('bar-set-after-start', 'src/process.rs',
     r'if self\.state != ProcessState::Created \{\n\s*return false;\n\s*\}\n\s*self\.accounted_spawn_only = true;',
     'self.accounted_spawn_only = true;', 'lib', {CREATED, REFUSED}),
    ('narrowing-ignores-pid', 'src/process.rs',
     r'self\.slot_of\(pid\)\n\s*\.is_some_and\(\|index\| self\.entries\[index\]\.restrict_to_accounted_spawn\(\)\)',
     'self.entries.iter_mut().any(|entry| entry.restrict_to_accounted_spawn())', 'lib', {REFUSED}),
    ('decoder-accepts-bit', 'src/process/session.rs',
     r'if flags & !\(SPAWN_CONSOLE \| SPAWN_NO_SPAWN \| SPAWN_PARENT_BOUND_V1\) != 0',
     'if flags & !(SPAWN_CONSOLE | SPAWN_NO_SPAWN | SPAWN_PARENT_BOUND_V1 | (1 << 41)) != 0', 'lib',
     {DECODERS}),
    ('frame-admission-refuses-bit', 'src/frame_admission.rs',
     r'!\(SPAWN_NO_SPAWN \| SPAWN_ACCOUNTED_ONLY\)', '!SPAWN_NO_SPAWN', 'lib', {FRAME}),
    ('gate-allows-barred', 'src/fsd_enrollment.rs',
     r'=>\n\s*\{\n\s*Err\(crate::syscall::ERROR_RIGHTS\)\n\s*\}', '=> Ok(()),', 'lib', {GATE, FIRST}),
    ('experimental-spawn-not-gated', 'src/fsd_enrollment.rs',
     r'\(0x7ff1, Legacy\)', '(0x7ff1, Deferred)', 'lib', {GATE, FIRST}),
    ('gate-skipped', 'src/syscalls.rs',
     r'let gated = fsd_escrow::spawn_gate\(current, number\)\.err\(\);',
     'let gated: Option<i64> = None;', 'structure', 'entry gate'),
    ('dispatcher-arm-unlisted', 'src/syscalls.rs',
     r'(                #\[cfg\(feature = "frame-reservation-experiment"\)\]\n                0x7ff1 => )',
     '\\1experimental_spawn(current, arg0, arg1, arg2),\n'
     '                #[cfg(feature = "frame-reservation-experiment")]\n                0x7ff6 => ',
     'structure', 'dispatcher spawn arm unlisted'),
    ('abi-number-unlisted', 'abi/src/syscall.rs',
     r'(pub const SYS_SPAWN_COMMIT_R: u64 = 63;\n)', '\\1pub const SYS_SPAWN_FUTURE: u64 = 99;\n',
     'structure', 'abi spawn number unlisted'),
    ('legacy-call-strips-bit', 'src/syscalls.rs',
     r'CrashRequest::split\(program & !SPAWN_PROGRAM_MASK\)',
     'CrashRequest::split(program & !SPAWN_PROGRAM_MASK & !absd_kernel::syscall::SPAWN_ACCOUNTED_ONLY)',
     'structure', 'only spawn_many_copy names the flag'),
    ('narrowing-site-skipped', 'src/syscalls.rs',
     r'    if accounted_only \{\n', '    if false && accounted_only {\n', 'structure', 'narrowing site'),
    ('narrowing-wrong-pid', 'src/syscalls.rs',
     r'restrict_created_child\(child\)', 'restrict_created_child(current as u64)', 'structure',
     'narrowing site'),
    ('narrowing-after-publication', 'src/syscalls.rs',
     r'(    // The child is still Created: narrowed before it can run, or not at all\.\n    if accounted_only \{\n[\s\S]*?\n    \}\n)(    let result = unsafe \{ publish_child\(current, child, no_spawn, SpawnAccounting::Legacy\) \};\n)',
     r'\2\1', 'structure', 'narrowing before publication'),
    ('narrowing-refusal-publishes', 'src/syscalls.rs',
     r'        if !narrowed \{\n\s*unsafe \{ discard_unpublished\(child\) \};\n\s*return ERROR_INVALID;\n\s*\}\n', '',
     'structure', 'a refused narrowing discards the child'),
    ('init-drops-flag', 'user/src/bin/init.rs',
     r'flags \| absd_abi::syscall::SPAWN_ACCOUNTED_ONLY', 'flags', 'structure', 'init names the flag once'),
    ('init-flags-every-worker', 'user/src/bin/init.rs',
     r'let flags = if fsd && FSD_ACCOUNTED \{', 'let flags = if true {', 'structure',
     'init flags exactly the enrolled worker'),
    ('second-writer', 'src/sched.rs',
     r'(    process\.may_spawn = true;\n)', r'\1    process.accounted_spawn_only = false;\n', 'structure',
     'bar writers'),
]


# Structure mutants are compiled (kernel `check`) with the features that
# activate the code they change.
STRUCTURE_FEATURES = {'dispatcher-arm-unlisted': QUALIFICATION}
# Structure mutants of the arm64 binary are compiled as that target, with the
# configuration that activates the change (the guard removed, host-fixture on).
ARM64_STRUCTURE = {'arm64-admits-host-fixture': ['arm64,host-fixture']}


class Check(AssertionError):
    """A structure assertion; its label names the check."""


def require(condition, label, detail=''):
    if not condition:
        raise Check(label + (f': {detail}' if detail else ''))


def body(text, signature):
    start = text.index(signature)
    depth = 0
    for at in range(text.index('{', start), len(text)):
        if text[at] == '{':
            depth += 1
        elif text[at] == '}':
            depth -= 1
            if depth == 0:
                return text[start:at + 1]
    raise ValueError(f'unterminated {signature}')


def constants(text):
    return {name: int(value, 0) for name, value in
            re.findall(r'pub const (\w+): u64 = (0x[0-9a-fA-F]+|\d+);', text)}


def gate_table(enrollment, abi):
    block = body(enrollment, 'pub const SPAWN_ENTRIES:')
    entries = {}
    for token, kind in re.findall(r'\((SYS_\w+|0x[0-9a-f]+), (Legacy|Deferred|StageControl)\)', block):
        entries[int(token, 16) if token.startswith('0x') else abi[token]] = kind
    return entries


def structure(tree):
    sources = {p.relative_to(tree / 'src').as_posix(): p.read_text()
               for p in (tree / 'src').rglob('*.rs')}
    production = {name: text for name, text in sources.items() if not name.endswith('_tests.rs')}
    # One writer of the bar, true, in the Created-only method; no false
    # writer anywhere but the EMPTY template.
    writes = [(name, m.group(0)) for name, text in sources.items()
              for m in re.finditer(r'accounted_spawn_only\s*=[^=][^;]*;', text)]
    require(writes == [('process.rs', 'accounted_spawn_only = true;')], 'bar writers', writes)
    templates = [name for name, text in sources.items()
                 if re.search(r'accounted_spawn_only:\s*(true|false)', text)]
    require(templates == ['process.rs'], 'bar initialisers', templates)
    require(sources['process.rs'].count('accounted_spawn_only: false,') == 1, 'EMPTY initialiser')
    method = body(sources['process.rs'], 'pub fn restrict_to_accounted_spawn(')
    require('self.state != ProcessState::Created' in method, 'Created guard')
    narrowers = [name for name, text in production.items() if 'restrict_to_accounted_spawn()' in text
                 and name != 'fsd_enrollment.rs']
    require(narrowers == ['process.rs'], 'narrowing callers', narrowers)
    sites = [name for name, text in production.items() if 'restrict_created_child(' in text
             and name != 'process.rs']
    require(sites == ['syscalls.rs'], 'narrowing sites', sites)

    # The creation boundary (primary enforcement). The kernel's one claim,
    # ProcessTable::claim_created, consumes a CreationRight; the binary
    # cannot construct one (crate-private constructor), gets a user caller's
    # only from fsd_enrollment::legacy_creation / accounted_creation, and
    # mints kernel_root only at the kernel's own boot and fixture sites.
    process = sources['process.rs']
    impl = body(process, 'impl CreationRight {')
    public = re.findall(r'\n    pub (?:const )?fn (\w+)\(', impl)
    require(public == ['parent', 'incarnation', 'kind'], 'creation right constructor is crate-private', public)
    require(re.search(r'pub struct CreationRight \{\n    parent: u64,\n    incarnation: u64,\n    kind: CreationKind,\n\}',
                      process) is not None, 'creation right constructor is crate-private', 'private fields')
    require(not any(re.search(r'CreationRight\s*\{', text) for name, text in production.items()
                    if name not in ('process.rs',)), 'creation right constructor is crate-private', 'struct literal')
    require('pub struct KernelCreator(());' in process
            and body(process, 'impl KernelCreator {').count('KERNEL_CREATOR_TAKEN.swap(true') == 1,
            'kernel creator taken outside the kernel entry', 'one-shot creator')
    for name in ('claim', 'claim_with_max_pid', 'claim_with_binding'):
        found = re.search(r'(    #\[cfg\(any\(test, feature = "host-fixture"\)\)\]\n)?    pub fn ' + name + r'\(', process)
        require(found is not None and found.group(1) is not None, 'bare-parent claims are host-only', name)
    # Every kernel binary target refuses host-fixture and takes the creator
    # exactly once, in its own entry; nothing else takes it.
    cargo = (tree / 'Cargo.toml').read_text()
    roots = re.findall(r'\[\[bin\]\]\nname = "([^"]+)"\npath = "src/([^"]+)"', cargo)
    require(sorted(name for name, _ in roots) == ['absd-arm64', 'absd-kernel'],
            'every kernel binary refuses host-fixture', roots)
    guard = '#[cfg(feature = "host-fixture")]\ncompile_error!("host-fixture (bare-parent process claims) is for host fixtures only");'
    for name, root in roots:
        require(guard in sources[root], 'every kernel binary refuses host-fixture', name)
    takers = sorted(name for name, text in production.items() if 'KernelCreator::take()' in text)
    require(takers == sorted(root for _, root in roots), 'kernel creator taken outside the kernel entry', takers)
    require(body(sources['main.rs'], 'pub extern "C" fn kernel_main(').count('KernelCreator::take()') == 1
            and body(sources['arch/aarch64/kernel.rs'], 'unsafe fn finish_boot(').count('KernelCreator::take()') == 1,
            'kernel creator taken outside the kernel entry', 'entry functions')
    claimers = sorted(name for name, text in production.items() if 'claim_created(' in text
                      and name not in ('process.rs', 'process/session.rs', 'fsd_enrollment.rs'))
    require(claimers == ['sched.rs'], 'one creation primitive', claimers)
    # Two primitives consume the right: spawn_from_budget, and (linux-l1) the
    # declared constructor, whose right begin_declared takes as below.
    require(sources['sched.rs'].count('claim_created(') == 2
            and 'claim_created(right,' in body(sources['sched.rs'], 'unsafe fn spawn_from_budget<')
            and body(sources['sched.rs'], 'pub(crate) unsafe fn construct_declared(').count(
                'table.claim_created(\n        right,') == 1,
            'creation primitives', 'spawn_from_budget and construct_declared')
    claim = body(sources['process/session.rs'], 'pub fn claim_created(')
    require('entry.incarnation == right.incarnation()' in claim and 'CreationKind::Kernel =>' in claim,
            'claim checks the right', 'incarnation and kind')
    staged = sources['sched_staged.rs']
    for text, signature, needle in [
            (sources['syscalls.rs'], 'unsafe fn syscall_spawn(', 'fsd_legacy_creation(current)'),
            (sources['syscalls.rs'], 'unsafe fn experimental_spawn(', 'fsd_legacy_creation(current)'),
            (sources['syscalls.rs'], 'unsafe fn syscall_spawn_many_copy_inner(', 'fsd_legacy_creation(current)'),
            (sources['syscalls.rs'], 'unsafe fn syscall_spawn_image_inner(', 'fsd_legacy_creation(current)'),
            (staged, 'pub(crate) unsafe fn begin(', 'fsd_legacy_creation(current)'),
            (staged, 'pub(crate) unsafe fn begin_declared(', 'fsd_legacy_creation(current)'),
            (staged, 'pub(crate) unsafe fn begin_construct(', 'let right = unsafe { crate::syscalls::fsd_construction_preflight(current, flags) }?;')]:
        require(body(text, signature).count(needle) == 1, 'legacy bodies take the legacy right', signature)

    # The entry gate runs before every route, including frame admission's.
    dispatch = body(sources['syscalls.rs'], 'pub extern "C" fn user_syscall_dispatch(')
    gate = 'let gated = fsd_escrow::spawn_gate(current, number).err();'
    require(dispatch.count(gate) == 1, 'entry gate', 'dispatcher does not run spawn_gate once')
    require(dispatch.index(gate) < dispatch.index('absd_kernel::frame_admission::dispatch(')
            < dispatch.index('match number {'), 'entry gate', 'gate after routing')
    require('let supported = gated.or_else(' in dispatch and 'let supported: Option<i64> = gated;' in dispatch,
            'entry gate', 'gate result not used')
    wrapper = body(sources['syscalls/fsd_escrow.rs'], 'pub(super) unsafe fn spawn_gate(')
    require('absd_kernel::fsd_enrollment::spawn_gate(' in wrapper, 'entry gate', 'wrapper')

    # Every process-creating number is in the gate's table: the ABI's, the
    # private experiment's, and every dispatcher arm that routes to a spawn.
    abi = constants((tree / 'abi/src/syscall.rs').read_text())
    table = gate_table(sources['fsd_enrollment.rs'], abi)
    not_creating = {'SYS_FSD_CONSTRUCTOR_ENROLL', 'SYS_CONSTRUCTION_PIPE'}
    for name, number in abi.items():
        if re.fullmatch(r'SYS_\w*(SPAWN|CONSTRUCT)\w*', name) and name not in not_creating:
            require(number in table, 'abi spawn number unlisted', name)
    fixture = constants((tree / 'user/src/reservation_fixture.rs').read_text())
    for name in ('SPAWN', 'SPAWN_IMAGE', 'ABORT_IMAGE'):
        require(table.get(fixture[name]) == 'Legacy', 'abi spawn number unlisted', f'fixture {name}')
    arms = re.findall(r'((?:[A-Za-z0-9_:]+\s*\|\s*)*[A-Za-z0-9_:]+)\s*=>\s*\{?\s*((?:[a-z_]+::)*[a-z_]+)\(',
                      dispatch)
    legacy_bodies = {'syscall_spawn', 'syscall_spawn_many_copy', 'syscall_spawn_image',
                     'syscall_spawn_image_inner', 'experimental_spawn'}
    deferred_bodies = {'staged_spawn::call', 'staged_spawn::construct_call', 'fsd_escrow::commit_r',
                       'staged_spawn::declared_call'}
    routed = 0
    for pattern, function in arms:
        if 'spawn' not in function and not function.endswith('commit_r'):
            continue
        for token in re.split(r'\s*\|\s*', pattern.strip()):
            name = token.split('::')[-1]
            number = int(name, 16) if name.startswith('0x') else abi.get(name)
            require(number in table, 'dispatcher spawn arm unlisted', f'{token} => {function}')
            if function in legacy_bodies:
                require(table[number] == 'Legacy', 'dispatcher arm policy mismatch', f'{token} => {function}')
            elif function in deferred_bodies:
                require(table[number] != 'Legacy', 'dispatcher arm policy mismatch', f'{token} => {function}')
            else:
                require(False, 'dispatcher arm policy mismatch', f'unknown spawn route {token} => {function}')
            routed += 1
    require(routed >= 12, 'dispatcher spawn arm unlisted', f'only {routed} spawn arms parsed')
    require(abi['SYS_SPAWN_RESERVED_COPY'] in table, 'abi spawn number unlisted', 'spawn_reserved_copy')

    # The narrowing: the child this call created, while Created, before
    # publication; a refusal discards it.
    spawn = body(sources['syscalls.rs'], 'unsafe fn syscall_spawn_many_copy_inner(')
    site = re.search(r'    if accounted_only \{\n\s*let narrowed = unsafe \{ self::table\(\) \}'
                     r'\.restrict_created_child\(child\);\n', spawn)
    require(site is not None and spawn.count('restrict_created_child(') == 1, 'narrowing site')
    publish = spawn.find('let result = unsafe { publish_child(current, child, no_spawn, SpawnAccounting::Legacy) };')
    require(0 <= site.start() < publish, 'narrowing before publication')
    require(re.search(r'if !narrowed \{\s*unsafe \{ discard_unpublished\(child\) \};\s*return ERROR_INVALID;',
                      spawn[site.start():publish]) is not None, 'a refused narrowing discards the child')
    # No other kernel entry strips or reads the bit before its decoder.
    for name, text in production.items():
        if name in ('syscalls.rs',) or name.startswith(('syscalls/', 'sched')):
            outside = text.replace(spawn, '') if name == 'syscalls.rs' else text
            require('SPAWN_ACCOUNTED_ONLY' not in outside, 'only spawn_many_copy names the flag', name)

    init = (tree / 'user/src/bin/init.rs').read_text()
    require(init.count('SPAWN_ACCOUNTED_ONLY') == 1, 'init names the flag once')
    worker = body(init, 'fn spawn_worker_brokered(')
    require(re.search(r'let flags = if fsd && FSD_ACCOUNTED \{\n\s*flags \| absd_abi::syscall::SPAWN_ACCOUNTED_ONLY'
                      r'\n\s*\} else \{\n\s*flags\n\s*\};', worker) is not None,
            'init flags exactly the enrolled worker')
    require(worker.index('SPAWN_ACCOUNTED_ONLY') < worker.index('selected | flags'), 'flag reaches the spawn')
    require(worker.count('selected | flags') == 2, 'both worker spawn calls carry the flags')


def copy_tree(dest):
    files = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, check=True,
                           capture_output=True).stdout.split(b'\0')
    for name in filter(None, files):
        source = ROOT / os.fsdecode(name)
        if source.is_file():
            target = dest / os.fsdecode(name)
            target.parent.mkdir(parents=True, exist_ok=True)
            # Fresh mtimes: cargo must not take a copy for an earlier build.
            shutil.copy(source, target)


def cargo_env(target):
    return dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_NET_OFFLINE='true')


def build_failed(text):
    return re.search(r'^error\[E\d+\]|^error: (could not compile|aborting)', text, re.M) is not None


def suite(text, code):
    """(statuses, problem): problem is None only when the test binary ran to
    completion (exit 0 with an ok summary, or exit 101 with a FAILED one),
    printed exactly one summary, no test line twice, and the summary counts
    agree with the test lines. A signal (negative code) is never complete."""
    lines = re.findall(r'^test (\S+) \.\.\. (ok|FAILED|ignored)$', text, re.M)
    statuses = dict(lines)
    if len(statuses) != len(lines):
        return statuses, 'duplicate test result lines'
    summaries = re.findall(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;', text, re.M)
    if len(summaries) != 1:
        return statuses, f'{len(summaries)} test summaries (runner did not complete)'
    verdict, passed, failed, ignored = summaries[0]
    counts = [list(statuses.values()).count(state) for state in ('ok', 'FAILED', 'ignored')]
    if counts != [int(passed), int(failed), int(ignored)]:
        return statuses, f'summary {summaries[0]} disagrees with test lines {counts}'
    if (verdict == 'ok') != (int(failed) == 0):
        return statuses, f'summary {verdict} disagrees with its failure count'
    if code != {'ok': 0, 'FAILED': 101}[verdict]:
        return statuses, f'test binary ended with status {code}, not a completed {verdict} run'
    return statuses, None


def classify_lib(text, code, designated):
    """The lib mutant outcome for one test-binary run."""
    results, problem = suite(text, code)
    if problem:
        return 'INVALID', problem
    missing = [test for test in REQUIRED if results.get(test) not in ('ok', 'FAILED')]
    if missing:
        return 'INVALID', f'required tests did not run (absent or ignored): {missing}'
    failed = {test for test, state in results.items() if state == 'FAILED'}
    if not failed:
        return 'SURVIVED', 'all host tests passed'
    unrelated = failed - designated
    if unrelated:
        return 'INVALID', f'unrelated failures {sorted(unrelated)}'
    return 'KILLED', ' '.join(sorted(test.split('::')[-1] for test in failed))


def classifier_self_test():
    """The classifier against runs it must not count as kills, including a
    real process killed by SIGKILL after printing a complete-looking run."""
    ok = ''.join(f'test {name} ... ok\n' for name in REQUIRED)
    one = REQUIRED[0]
    failed = ok.replace(f'test {one} ... ok', f'test {one} ... FAILED')
    n = len(REQUIRED)
    good = ok + f'test result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n'
    bad = failed + f'test result: FAILED. {n - 1} passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n'
    cases = [
        (good, 0, 'SURVIVED'), (bad, 101, 'KILLED'),
        (bad, -9, 'INVALID'), (bad, 0, 'INVALID'), (bad, 1, 'INVALID'), (good, -11, 'INVALID'),
        (bad + bad.splitlines(True)[-1], 101, 'INVALID'),
        (bad.replace(f'test {REQUIRED[1]} ... ok\n', f'test {REQUIRED[1]} ... ok\ntest {REQUIRED[1]} ... ok\n'), 101, 'INVALID'),
        (bad.replace(f'test {REQUIRED[1]} ... ok', f'test {REQUIRED[1]} ... ignored').replace('0 ignored', '1 ignored')
             .replace(f'{n - 1} passed', f'{n - 2} passed'), 101, 'INVALID'),
        (failed, 101, 'INVALID'),
    ]
    for text, code, expected in cases:
        outcome, reason = classify_lib(text, code, {one})
        if outcome != expected:
            raise SystemExit(f'FAIL classifier self-test: status {code} gave {outcome} ({reason}), want {expected}')
    script = ('import os, signal, sys\nsys.stdout.write(sys.argv[1])\nsys.stdout.flush()\n'
              'os.kill(os.getpid(), signal.SIGKILL)\n')
    killed = subprocess.run([sys.executable, '-I', '-c', script, bad], capture_output=True, text=True)
    outcome, reason = classify_lib(killed.stdout, killed.returncode, {one})
    if killed.returncode != -9 or outcome != 'INVALID':
        raise SystemExit(f'FAIL classifier self-test: SIGKILLed runner gave {killed.returncode} {outcome}')
    print(f'PASS classifier self-test: {len(cases)} synthetic runs and a SIGKILLed runner ({reason})', flush=True)


def run_structure(tree):
    """('pass', None), ('fail', label) or ('error', detail)."""
    try:
        structure(tree)
    except Check as check:
        return 'fail', str(check)
    except (ValueError, KeyError, AttributeError, TypeError) as error:
        return 'error', f'{type(error).__name__}: {error}'
    return 'pass', None


def run_lib(tree, target, log):
    """(code, text): code is the test binary's own status (negative for a
    signal), or None when cargo could not build it."""
    env = cargo_env(target / ('lib-inplace' if tree == ROOT else 'lib'))
    build = subprocess.run(LIB_BUILD, cwd=tree, env=env, capture_output=True, text=True)
    executables = [record['executable'] for record in map(json.loads, filter(None, build.stdout.splitlines()))
                   if record.get('reason') == 'compiler-artifact' and record.get('executable')
                   and record.get('target', {}).get('name') == 'absd_kernel' and record.get('profile', {}).get('test')]
    if build.returncode or len(executables) != 1:
        log.write_text(build.stdout + build.stderr)
        return None, build.stderr
    run = subprocess.run([executables[0], *FILTERS], cwd=tree, capture_output=True, text=True)
    text = run.stdout + run.stderr
    log.write_text(f'$ {executables[0]} {" ".join(FILTERS)}\nstatus {run.returncode}\n' + text)
    return run.returncode, text


def kernel_build(tree, target, log, features, command='rustc'):
    cmd = ['sh', 'scripts/kernel-cargo.sh', command, '--bin', 'absd-kernel', *features]
    if command == 'rustc':
        cmd += ['--', *KERNEL_FLAGS]
    kind = 'kernel-inplace' if tree == ROOT else 'kernel'
    result = subprocess.run(cmd, cwd=tree, env=cargo_env(target / kind), capture_output=True, text=True)
    log.write_text(' '.join(cmd) + '\n' + result.stdout + result.stderr)
    return result.returncode


def arm64_check(tree, target, log, features):
    """`cargo check` of absd-arm64 for aarch64-unknown-none-softfloat."""
    kind = 'kernel-inplace' if tree == ROOT else 'kernel'
    dummy = tree / 'Cargo.toml'
    env = dict(cargo_env(target / (kind + '-arm64')), ABSD_ARM_INIT_ELF=str(dummy),
               ABSD_ARM_EXIT7_ELF=str(dummy), ABSD_ARM_FAULT_ELF=str(dummy))
    cmd = ['cargo', 'check', '--target', 'aarch64-unknown-none-softfloat', '--bin', 'absd-arm64',
           '--features', features]
    result = subprocess.run(cmd, cwd=tree, env=env, capture_output=True, text=True)
    log.write_text(' '.join(cmd) + '\n' + result.stdout + result.stderr)
    return result.returncode


HOST_FIXTURE_REFUSAL = 'host-fixture (bare-parent process claims) is for host fixtures only'


def host_fixture_refused(tree, target, work):
    """Each kernel binary target must fail to build with host-fixture, by its
    own guard (the bare-parent claims never reach a kernel)."""
    kind = 'kernel-inplace' if tree == ROOT else 'kernel'
    dummy = tree / 'Cargo.toml'
    arm_env = dict(cargo_env(target / (kind + '-arm64')), ABSD_ARM_INIT_ELF=str(dummy),
                   ABSD_ARM_EXIT7_ELF=str(dummy), ABSD_ARM_FAULT_ELF=str(dummy))
    for name, cmd, env in [
            ('absd-kernel', ['sh', 'scripts/kernel-cargo.sh', 'check', '--bin', 'absd-kernel',
                             '--features', 'host-fixture'], cargo_env(target / kind)),
            ('absd-arm64', ['cargo', 'check', '--target', 'aarch64-unknown-none-softfloat', '--bin', 'absd-arm64',
                            '--features', 'arm64,host-fixture'], arm_env)]:
        result = subprocess.run(cmd, cwd=tree, env=env, capture_output=True, text=True)
        log = work / f'base-host-fixture-{name}.log'
        log.write_text(' '.join(cmd) + '\n' + result.stdout + result.stderr)
        if result.returncode == 0 or f'error: {HOST_FIXTURE_REFUSAL}' not in result.stderr:
            raise SystemExit(f'FAIL {name} admits host-fixture (or failed otherwise); see {log}')
        print(f'PASS {name} refuses host-fixture', flush=True)


def base(tree, work, target, builds):
    outcome, detail = run_structure(tree)
    (work / 'base-structure.log').write_text(f'{outcome} {detail or ""}\n')
    if outcome != 'pass':
        raise SystemExit(f'FAIL base structure: {outcome} {detail}')
    code, text = run_lib(tree, target, work / 'base-lib.log')
    results, problem = suite(text, code)
    missing = [name for name in REQUIRED if results.get(name) != 'ok']
    failed = [name for name, state in results.items() if state != 'ok']
    if code != 0 or problem or missing or failed:
        raise SystemExit(f'FAIL base host tests: rc={code} not ok={missing} failed={failed}; '
                         f'see {work}/base-lib.log')
    print(f'PASS base structure; host tests {len(results)} ok, required {len(REQUIRED)} ok by name',
          flush=True)
    if builds:
        for label, features in BUILDS:
            log = work / f'base-build-{label}.log'
            if kernel_build(tree, target, log, features):
                raise SystemExit(f'FAIL kernel build {label}; see {log}')
            print(f'PASS kernel build {label}', flush=True)
        host_fixture_refused(tree, target, work)


def mutant(tree, work, target, name, kind, designated):
    """KILLED, SURVIVED or INVALID, with the reason."""
    log = work / f'{name}.log'
    if kind == 'structure':
        # The mutated tree must still compile, so a structure kill is not
        # standing in for a broken build.
        for features in ARM64_STRUCTURE.get(name, []):
            if arm64_check(tree, target, work / f'{name}-arm64-check.log', features):
                return 'INVALID', f'absd-arm64 check ({features}) failed; see {name}-arm64-check.log'
        if kernel_build(tree, target, work / f'{name}-check.log', STRUCTURE_FEATURES.get(name, []),
                        command='check'):
            return 'INVALID', f'kernel check failed; see {name}-check.log'
        outcome, detail = run_structure(tree)
        log.write_text(f'{outcome} {detail or ""}\n')
        if outcome == 'pass':
            return 'SURVIVED', 'structure passed'
        if outcome == 'error':
            return 'INVALID', f'structure apparatus: {detail}'
        if detail.split(':')[0] != designated:
            return 'INVALID', f'wrong check fired: {detail} (designated {designated})'
        return 'KILLED', detail
    code, text = run_lib(tree, target, log)
    if code is None:
        return 'INVALID', 'host tests did not build'
    return classify_lib(text, code, designated)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--base-only', action='store_true',
                        help='check this tree in place (no copy, no mutants)')
    parser.add_argument('--no-kernel-build', action='store_true',
                        help='skip the three kernel-binary builds in the base run')
    args = parser.parse_args()
    classifier_self_test()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    target = Path(os.environ.get('CARGO_TARGET_DIR') or work / 'target').resolve()
    if args.base_only:
        base(ROOT, work, target, not args.no_kernel_build)
        print('PASS base-only' + ('' if not args.no_kernel_build else
              ' REDUCED (omitted: kernel builds, host-fixture refusals)'), flush=True)
        return
    tree = work / 'base'
    copy_tree(tree)
    base(tree, work, target, not args.no_kernel_build)
    for name, path, pattern, _replacement, _kind, _designated in MUTANTS:
        count = len(re.findall(pattern, (ROOT / path).read_text()))
        if count != 1:
            raise SystemExit(f'FAIL mutant target: {name} matches {count} times in {path}; expected one')
    outcomes = {}
    for name, path, pattern, replacement, kind, designated in MUTANTS:
        tree = work / name
        copy_tree(tree)
        changed, count = re.subn(pattern, replacement, (tree / path).read_text(), count=1)
        if count != 1:
            raise SystemExit(f'FAIL mutant {name} no longer matches {path}')
        (tree / path).write_text(changed)
        outcome, reason = mutant(tree, work, target, name, kind, designated)
        outcomes[name] = outcome
        print(f'{outcome} {name}: {reason}', flush=True)
        shutil.rmtree(tree)
    tally = {state: sum(1 for o in outcomes.values() if o == state) for state in ('KILLED', 'SURVIVED', 'INVALID')}
    summary = ' '.join(f'{state.lower()}={count}' for state, count in tally.items())
    if tally['KILLED'] != len(MUTANTS):
        raise SystemExit(f'FAIL mutants {summary}')
    if args.no_kernel_build:
        # A reduced run never prints the full-suite marker.
        print(f'SPAWN ACCOUNTED-ONLY REDUCED (omitted: kernel builds, host-fixture refusals): '
              f'{len(MUTANTS)} mutants, {summary}', flush=True)
        return
    print(f'SPAWN ACCOUNTED-ONLY OK: {len(MUTANTS)} mutants, {summary}', flush=True)


if __name__ == '__main__':
    main()
