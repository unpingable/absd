#!/usr/bin/env python3
"""binding-observe: incarnations, binding and bound end causes, with mutants.

Obligation: every claim gets an incarnation no claim had before, even when a
never-published pid is handed back; a root's binding names itself and every
member its root (not its parent); an unbound process names none; a bound end
records its actual cause (its own end, the kill by its parent, or the end of
the ancestor whose subtree it was in), fixed with the first latched end; the
process row carries the incarnation and bound root (words 20..=22); the
record parser accepts the two added forms and nothing looser. The base run
and the copy machinery are test-record-contract.py's (host tests and source
structure); only the mutant list differs. These are kept out of that suite
so its gate stays inside its time budget. Native records and rows are not
established here.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('record_contract', HERE / 'test-record-contract.py')
record_contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(record_contract)

record_contract.MUTANTS = [
    # binding-observe: incarnations. Issued at every claim, never handed back
    # with a pid, never the pid itself.
    ('incarnation-rewound-with-pid', 'src/process.rs',
     r'(            self\.next_pid -= 1;\n)', r'\1            self.next_incarnation -= 1;\n', 'lib'),
    ('incarnation-not-issued', 'src/process.rs', r'        entry\.incarnation = incarnation;\n', '', 'lib'),
    ('incarnation-is-the-pid', 'src/process.rs', r'entry\.incarnation = incarnation;', 'entry.incarnation = pid;', 'lib'),
    # The binding: a root names itself, a member its root (not its parent).
    ('member-binds-to-parent-not-root', 'src/process/session.rs',
     r'\.map_or\(0, \|index\| self\.entries\[index\]\.bound_incarnation\);',
     '.map_or(0, |index| self.entries[index].incarnation);', 'lib'),
    ('root-binding-not-itself', 'src/process/session.rs', r'            entry\.bound_incarnation = entry\.incarnation;\n', '', 'lib'),
    ('binding-says-unbound', 'src/process.rs', r'if self\.bound_account == 0 \{\n(\s*)None', r'if true {\n\1None', 'lib'),
    # The cause: the actual one, first end wins, in the right place.
    ('subtree-cause-recorded-as-target', 'src/process/session.rs',
     r'                EndCause::Subtree\(origin\)\n', '                target_cause\n', 'lib'),
    ('later-end-replaces-cause', 'src/process/session.rs',
     r'if entry\.is_terminal\(\) \|\| entry\.pending_end\.is_some\(\) \{\n(\s*)continue;',
     r'if entry.is_terminal() || entry.pending_end.is_some() {\n\1entry.end_cause = Some(EndCause::Subtree(origin));\n\1continue;', 'lib'),
    ('kill-cause-names-the-target', 'src/process/session.rs',
     r'EndCause::Kill\(self\.identity_of\(entry\.parent\)\)', 'EndCause::Kill(entry.identity())', 'lib'),
    ('kill-cause-recorded-as-self', 'src/process/session.rs',
     r'Outcome::Killed => EndCause::Kill\(self\.identity_of\(entry\.parent\)\),', 'Outcome::Killed => EndCause::Own,', 'lib'),
    ('cause-record-dropped', 'src/kernel_record.rs', r'        Some\(cause\),\n', '        cause.as_str().is_empty().then_some(cause),\n', 'lib'),
    # The observation words.
    ('row-omits-incarnation', 'src/observation.rs', r'        process\.incarnation,\n', '        0,\n', 'lib'),
    ('row-root-pid-for-root-incarnation', 'src/observation.rs',
     r'root\.map_or\(0, \|root\| root\.incarnation\)', 'root.map_or(0, |root| root.pid)', 'lib'),
    # U5: the two forms are closed too.
    ('cause-parser-accepts-any-word', 'src/kernel_record.rs',
     r'if rest == "self" \|\| rest == "unknown" \{', 'if !rest.contains(\' \') {', 'lib'),
    ('binding-parser-accepts-a-tail', 'src/kernel_record.rs', r'if rest == "none" \{', 'if rest.starts_with("none") {', 'lib'),
    ('cause-written-after-terminal', 'src/kernel_record.rs',
     r'(        Some\(cause\),\n)(        Some\(bound_end_terminal\(pid, outcome\)\),\n)', r'\2\1', 'lib'),
    ('binding-vectors-stale', 'tests/fixtures/record-binding-vectors.txt',
     r'BOUND END CAUSE pid=3 incarnation=3 cause=subtree origin=2 origin_incarnation=2\n', '', 'lib'),
    # N1 review: FAULT1's grammar is closed, and no unlisted line opens with
    # a record word (the host namespace scan).
    ('fault1-parser-accepts-any-kind', 'src/kernel_record.rs',
     r'if !kinds\.contains\(&kind\) \|\| ', 'if ', 'lib'),
    ('unlisted-namespace-line', 'src/sched.rs',
     r'(                serial::write\("USER PREEMPT pid="\);\n)', r'\1                serial::write("USER WOKEN pid=");\n', 'lib'),
    # Owner ruling: the holder's own exit still gets its USER END CAUSE.
    ('unbound-holder-exit-without-cause', 'src/process.rs',
     r'let unbound = due && entry\.bound_account == 0;', 'let unbound = due && entry.pending_end.is_none();', 'lib'),
    # Kimi rec-2: the scan covers the builders; the doc list is the allowlist;
    # the cause check is keyed by incarnation.
    ('unlisted-builder', 'src/kernel_record.rs',
     r'(pub fn user_fault_pc\(pid: u64, pc: u64\) -> Line \{)',
     r'pub fn user_woken(pid: u64) -> Line {\n    Line::new().text("USER WOKEN pid=").decimal(pid).end()\n}\n\n\1', 'lib'),
    ('doc-list-drifts', 'docs/OPERATOR-OBSERVATIONS.md',
     r'   - `USER SCHEDULER OK` \(self-test\)\n', '', 'lib'),
    ('cause-check-keyed-by-first-incarnation', 'src/session_retirement_tests.rs',
     r'current\.insert\(field\(line, "pid="\), field\(line, " incarnation="\)\);',
     'current.entry(field(line, "pid=")).or_insert(field(line, " incarnation="));', 'lib'),
    # #134: unbound end causes.
    ('unbound-exit-cause-dropped', 'src/process.rs',
     r'let unbound = due && entry\.bound_account == 0;', 'let unbound = false && due;', 'lib'),
    ('bound-exit-also-user-cause', 'src/process.rs',
     r'let unbound = due && entry\.bound_account == 0;', 'let unbound = due;', 'lib'),
    ('unbound-fault-cause-dropped', 'src/process.rs',
     r'let unbound = recorded && entry\.bound_account == 0;', 'let unbound = false && recorded;', 'lib'),
    ('unbound-kill-cause-names-the-victim', 'src/kernel_record.rs',
     r'sink\(user_end_cause\(victim, EndCause::Kill\(by\)\)\.as_str\(\)\);',
     'sink(user_end_cause(victim, EndCause::Kill(victim)).as_str());', 'lib'),
    ('user-cause-parser-accepts-subtree', 'src/kernel_record.rs',
     r'(        let rest = digits\(rest\)\?\.strip_prefix\(" cause="\)\?;\n)        if rest == "self" \{\n            return Some\("USER END CAUSE"\);',
     r'\1        if rest == "self" || rest.starts_with("subtree ") {\n            return Some("USER END CAUSE");', 'lib'),
]
_copy = record_contract.copy_tree


def copy_tree(dest):
    _copy(dest)
    (dest / 'scripts').mkdir(parents=True, exist_ok=True)
    (dest / 'scripts/test-binding-observe.py').write_bytes((HERE / 'test-binding-observe.py').read_bytes())


record_contract.copy_tree = copy_tree
record_contract.__doc__ = __doc__

if __name__ == '__main__':
    record_contract.main()
