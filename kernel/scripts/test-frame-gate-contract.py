"""Source contract for the frame-admission wiring in the kernel binary
(src/syscalls.rs, src/sched.rs, src/syscalls/fsd_escrow.rs): the request,
recheck and publication gates of the transport replacement rule, grant
consumption, the exact-reap hook, and the bootstrap-only uses that must stay
closed. The library rule has host tests; this wiring has none.
The exact source shapes and caller counts are deliberately brittle so that
wiring changes require a review of the matching assertions.

usage: test-frame-gate-contract.py [--mutants]
"""
import re
import sys
from pathlib import Path


def body(source, anchor):
    assert source.count(anchor) == 1, f'anchor changed: {anchor}'
    start = source.index(anchor)
    end = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


def flat(text):
    return re.sub(r'\s+', '', re.sub(r'//[^\n]*', '', text))


def before(text, first, second, why):
    a, b = flat(text), (flat(first), flat(second))
    assert a.count(b[0]) == 1, f'{why}: missing or repeated {first!r}'
    assert b[1] in a, f'{why}: missing {second!r}'
    assert a.index(b[0]) < a.index(b[1]), why


def check(sources):
    sc, sched = sources['SYSCALLS'], sources['SCHED']
    escrow = sources['ESCROW']

    # 1. Request gate: may_request before any read, exact rule before construction.
    req = body(sc, 'unsafe fn supported_spawn_reserved(')
    before(req, 'let allowed = unsafe { frame_spawn_request_allowed(current) };',
           'read_request(allowed,', 'request gate must precede the read')
    before(req, 'if !unsafe { frame_spawn_allowed(current, request.program_and_flags & SPAWN_PROGRAM_MASK, request.total_frames,) } { return ERROR_RIGHTS; }',
           'syscall_spawn_many_copy_inner(', 'exact rule must refuse before construction')

    # 2. Post-construction recheck, then publication, then record (consumes grant).
    inner = body(sc, 'unsafe fn syscall_spawn_many_copy_inner(')
    recheck = 'if let Some(total) = reservation && !unsafe { frame_spawn_allowed(current, program, total as u64) } { unsafe { discard_unpublished(child) }; return ERROR_RIGHTS; }'
    before(inner, recheck, 'publish_child(current, child, no_spawn, SpawnAccounting::Legacy)',
           'post-construction recheck must precede publication')
    record = 'if result > 0 && let Some(total) = reservation { unsafe { (*core::ptr::addr_of_mut!(FRAME_BOOTSTRAP)).constructed( parent, child, program, total as u64, ) }; }'
    before(inner, 'publish_child(current, child, no_spawn, SpawnAccounting::Legacy)', record,
           'every published reservation must be recorded (grant consumption)')
    assert flat('let program = program & SPAWN_PROGRAM_MASK;') in flat(inner), 'program must be unflagged'

    # 3. Publication gate: same rule, after the last serialization gap, before activation.
    pub = body(sc, 'unsafe fn publish_child_inner(')
    gate = 'if !unsafe { frame_publish_allowed(current, child, accounting.owns_declared_reservation()) } { unsafe { discard_unpublished_child(current, child, handle) }; return ERROR_RIGHTS; }'
    before(pub, 'crate::smp_user::created_gap();', gate, 'publication gate must follow the gap')
    before(pub, gate, 'activate_spawn(child)', 'publication gate must precede activation')
    fpa = flat(body(sc, 'unsafe fn frame_publish_allowed('))
    assert flat('.map_or(u64::MAX, |slot| table.entries[slot].program as u64)') in fpa, \
        'publication must use the child\'s own program'
    assert flat('vm::frames() }.reservation(child as u32).map(|(total, _)| total as u64)') in fpa, \
        'publication must use the child\'s actual reservation'
    assert flat('.publish_allowed(p.pid, p.may_admit_frames, declared, program, reserved,)') in fpa

    # 4. Settled reap: only a retired reservation, in the exact wait, before release.
    reap = flat(body(sc, 'pub(crate) unsafe fn served_child_reaped('))
    assert flat('let released = unsafe { vm::frames() }.reservation(child as u32).is_none();') in reap, \
        'released must be the kernel\'s own reservation state'
    out = body(sched, 'pub(crate) unsafe fn deliver_outcome(')
    before(out, 'crate::syscalls::served_child_reaped(table.entries[parent].pid, child_pid)',
           'table.release(child);', 'reap hook must run in the exact wait before release')
    assert len(re.findall(r'served_child_reaped\(', sched)) == 1
    term = flat(sched)
    assert flat('.retire_reservation(owner).expect(') in term, 'terminal reclaim retires the reservation'
    assert flat('crate::syscalls::retire_frame_bootstrap(process.pid)') in term, 'init exit retires the holder'

    # 5. Bootstrap-only uses stay bootstrap-only; replacement mutators have one caller each.
    uses = len(re.findall(r'\bframe_admission_allowed\(current\)', sc))
    assert uses == 2, f'bootstrap-only rule in syscalls.rs used {uses} times (expected admit_self + linux-l1 authority)'
    assert flat('unsafe { frame_admission_allowed(current) }') in flat(body(sc, 'pub(crate) unsafe fn frame_reservation_authority('))
    assert flat('let allowed = unsafe { frame_admission_allowed(current) };') in flat(body(sc, 'unsafe fn supported_admit_self('))
    assert len(re.findall(r'super::frame_admission_allowed\(current\)', escrow)) == 1
    for name in ('constructed', 'reaped'):
        n = len(re.findall(r'FRAME_BOOTSTRAP\)\)\.' + name + r'\(', sc))
        assert n == 1, f'FRAME_BOOTSTRAP.{name} has {n} callers'
    assert len(re.findall(r'\bframe_spawn_allowed\(', sc)) == 3  # def + 2 gates
    assert len(re.findall(r'\bframe_publish_allowed\(', sc)) == 2  # def + gate


MUTANTS = [
    ('B1-no-request-precheck', 'SYSCALLS', '    // After bootstrap, only the granted transport replacement passes.\n    if !unsafe {',
     '    // After bootstrap, only the granted transport replacement passes.\n    if false && !unsafe {'),
    ('B2-request-reads-under-bootstrap-rule', 'SYSCALLS', 'let allowed = unsafe { frame_spawn_request_allowed(current) };',
     'let allowed = true;'),
    ('B3-recheck-disabled', 'SYSCALLS', '&& !unsafe { frame_spawn_allowed(current, program, total as u64) }',
     '&& false'),
    ('B4-publish-gate-old-bootstrap-rule', 'SYSCALLS',
     'frame_publish_allowed(current, child, accounting.owns_declared_reservation())',
     'frame_admission_allowed(current)'),
    ('B5-publish-gate-disabled', 'SYSCALLS',
     '            if !unsafe {\n                frame_publish_allowed(', '            if false && !unsafe {\n                frame_publish_allowed('),
    ('B6-grant-never-consumed', 'SYSCALLS', '    if result > 0\n        && let Some(total) = reservation\n    {',
     '    if false\n        && let Some(total) = reservation\n    {'),
    ('B7-released-forged', 'SYSCALLS', '.reservation(child as u32).is_none();', '.reservation(child as u32).is_none() || true;'),
    ('B8-reap-hook-removed', 'SCHED', 'crate::syscalls::served_child_reaped(table.entries[parent].pid, child_pid)',
     'let _ = (parent, child_pid)'),
    ('B9-publish-program-forged', 'SYSCALLS', '.map_or(u64::MAX, |slot| table.entries[slot].program as u64)',
     '.map_or(absd_kernel::program::SSH_TRANSPORT, |_| absd_kernel::program::SSH_TRANSPORT)'),
    ('B10-admit-self-reopened', 'SYSCALLS', 'let allowed = unsafe { frame_admission_allowed(current) };\n    let pid',
     'let allowed = unsafe { frame_spawn_request_allowed(current) };\n    let pid'),
    ('B11-linux-l1-reopened', 'SYSCALLS', '    {\n        unsafe { frame_admission_allowed(current) }\n    }',
     '    {\n        unsafe { frame_spawn_request_allowed(current) }\n    }'),
    ('B12-recheck-uses-flagged-program', 'SYSCALLS', '    let program = program & SPAWN_PROGRAM_MASK;\n    let count = count as usize;',
     '    let count = count as usize;'),
]


def main():
    root = Path(__file__).resolve().parent.parent
    sources = {'SYSCALLS': (root / 'src/syscalls.rs').read_text(),
               'SCHED': (root / 'src/sched.rs').read_text(),
               'ESCROW': (root / 'src/syscalls/fsd_escrow.rs').read_text()}
    check(sources)
    print('production: contract holds')
    if '--mutants' in sys.argv:
        bad = 0
        for name, key, old, new in MUTANTS:
            assert sources[key].count(old) == 1, f'{name}: mutant does not match production'
            try:
                check(dict(sources, **{key: sources[key].replace(old, new)}))
            except AssertionError as e:
                print(f'RED {name}: {e}')
            else:
                print(f'SURVIVED {name}')
                bad += 1
        sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
