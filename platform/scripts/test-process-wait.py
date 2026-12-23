#!/usr/bin/env python3
"""Execute actual runtime wait and its owned-reap notification boundary."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'runtime/src/process.rs').read_text()
start = source.index('/// `wait` for an image child:')
end = source.index('/// `Child::kill`', start)
production = source[start:end]
entry = source[source.index('pub unsafe extern "C" fn __absd_std_process_spawn_image'):source.index('unsafe fn spawn(')]
def forwards_child_flags(entry):
    call = 'net.as_mut(), (display, diagnostics), flags)'
    return entry.index('let flags = take_child_flags();') < entry.index('let request =') and entry.count(call) == 1


assert forwards_child_flags(entry)
assert not forwards_child_flags(entry.replace('(display, diagnostics), flags)', '(display, diagnostics), 0)'))
assert 'let flags = CHILD_FLAGS.load' not in source

needle = 'crate::fsd::child_reaped(handle);'
# One owned-reap notification each in wait, wait_pc's crash-record wait and
# its PC wait (#231).
assert production.count(needle) == 3
first = production.index(needle)
second = production.index(needle, first + 1)
third = production.index(needle, second + 1)
# #263: a nonblocking wait on a running child is a poll where the process
# asked for that (the served worker does, once, before it serves), and only there.
poll = 'if nonblocking && still_running(handle) { return 0; }'
assert production.count(poll) == 2
poll_pc = production.index(poll, production.index(poll) + 1)
opted = 'if !POLLED_WAITS.load(Ordering::Relaxed) { return false; }'
assert production.count(opted) == 1
assert (ROOT / 'served/src/main.rs').read_text().count('absd_runtime::process::poll_nonblocking_waits(true);') == 1
outcome_pc = (ROOT / 'runtime/src/outcome_pc.rs').read_text()
crash_record = (ROOT / 'runtime/src/crash_record.rs').read_text()
keep = 'crate::crash_record::LAST.keep(pid as u64, &full);'
assert production.count(keep) == 1
gate = '''let on = enable
        && crate::crash_record::SUPPORT.get('''
assert source.count(gate) == 1
policy = source[source.index("/// The kernel's `SPAWN_NO_SPAWN`"):source.index('/// Whether children with piped stdout')]
# #231 INHERIT one-shot: wait for the probe, consume it, never both bits.
inherit_gate = 'let on = crate::crash_record::INHERIT_SUPPORT'
inherit_take = 'crate::crash_record::NEXT_INHERIT.swap(false, Ordering::Relaxed)'
explicit_wins = '''    if crate::crash_record::CHILDREN.load(Ordering::Relaxed) {
        crate::crash_record::SPAWN_CRASH_RECORD
    } else if inherit {'''
for anchor in (inherit_gate, inherit_take, explicit_wins):
    assert policy.count(anchor) == 1, anchor
policy_mutants = {
    'flag-sent-without-probe': policy.replace(gate, 'let on = enable || crate::crash_record::SUPPORT.get(', 1),
    'inherit-without-probe': policy.replace(inherit_gate + '\n        .get(', 'let on = true || crate::crash_record::INHERIT_SUPPORT\n        .get(', 1),
    'inherit-not-one-shot': policy.replace(inherit_take, 'crate::crash_record::NEXT_INHERIT.load(Ordering::Relaxed)', 1),
    'inherit-with-explicit-bit': policy.replace(explicit_wins, '''    if crate::crash_record::CHILDREN.load(Ordering::Relaxed) {
        crate::crash_record::SPAWN_CRASH_RECORD | if inherit { crate::crash_record::SPAWN_CRASH_RECORD_INHERIT } else { 0 }
    } else if inherit {''', 1),
}
for name, text in policy_mutants.items():
    assert text != policy, name
fixture_raw = (ROOT / 'tests/fixtures/process_wait.rs.in').read_text()
fixture = fixture_raw.replace('// PRODUCTION_CHILD_FLAGS', policy)
fixture = fixture.replace('// PRODUCTION_OUTCOME_PC', outcome_pc)
fixture = fixture.replace('// PRODUCTION_CRASH_RECORD', crash_record)
with tempfile.TemporaryDirectory(prefix='absd-process-wait-') as temporary:
    work = Path(temporary)
    for name, code, expected in [('production', production, 0),
                                 ('missing-owned-reap', production[:first] + production[first + len(needle):], 101),
                                 ('missing-crash-owned-reap', production[:second] + production[second + len(needle):], 101),
                                 ('missing-pc-owned-reap', production[:third] + production[third + len(needle):], 101),
                                 ('crash-record-not-kept', production.replace(keep, ''), 101),
                                 ('timed-wait-on-running-child', production.replace(poll, '', 1), 101),
                                 ('timed-pc-wait-on-running-child', production[:poll_pc] + production[poll_pc + len(poll):], 101),
                                 ('polled-without-asking', production.replace(opted, ''), 101),
                                 *((name, None, 101) for name in policy_mutants)]:
        rust = work / (name + '.rs')
        binary = work / name
        if code is None:
            text = fixture_raw.replace('// PRODUCTION_CHILD_FLAGS', policy_mutants[name])
            text = text.replace('// PRODUCTION_OUTCOME_PC', outcome_pc).replace('// PRODUCTION_CRASH_RECORD', crash_record)
            rust.write_text(text.replace('// PRODUCTION_WAIT', production))
        else:
            rust.write_text(fixture.replace('// PRODUCTION_WAIT', code))
        subprocess.run(['rustc', '--edition=2024', '--test', str(rust), '-o', str(binary)], check=True)
        # One thread: the tests share the stub's REAPED/CALLS and the fallback latch.
        result = subprocess.run([str(binary), '--test-threads=1'], text=True, capture_output=True)
        print(name + ':\n' + result.stdout + result.stderr, flush=True)
        assert result.returncode == expected, (name, result.returncode, expected)
        if expected:
            assert 'assertion' in result.stdout + result.stderr
