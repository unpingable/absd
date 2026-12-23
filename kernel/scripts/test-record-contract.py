#!/usr/bin/env python3
"""Record contract (docs/OPERATOR-OBSERVATIONS.md): outcomes, with mutants.

Obligation: (1) one end outcome per process, fixed by the first latched end;
USER EXIT only for an `exited` outcome; (2) each SPAWN/USER/BOUND record is
one whole line in each process's own order; (3) a child's spawn record
follows its parent's SPAWN OK, and a root's terminal record follows every
bound descendant's terminal or abort record. Also K1 (a kernel-log sequence
is assigned at commit, consecutively), K2 (PROCESS RECORDS READY precedes every
spawn after the self-tests), H21 (the kernel's own children after that line)
and K3 (no CPU runs a process before its SPAWN OK). The base run is the host
tests (kernel_record, session_retirement, spawn_transition, the K1 kernel_log tests) plus a
source check that every record line is formatted only in src/kernel_record.rs.
The returning exit helper applies the table's exit and writes its records.
Only exit_current (used by SYS_EXIT and Linux exit) and the foreign v3 End
path call the helper. Each mutant, on a copy of the tree,
must turn one of them RED. Serial interleaving on real CPUs is a native
observation and is not established here.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LIB = ['cargo', 'test', '--lib', '--offline', '-q', '--', 'kernel_record', 'session_retirement',
       'sequence_is_assigned_at_commit', 'a_lost_byte_takes_no_sequence', 'observation::tests',
       'spawn_transition']
RECORDS = ('"SPAWN OK pid="', '"SPAWN ABORTED pid="', '"USER EXIT pid="', '"USER KILLED pid="',
           '"USER FAULT pid="', '"USER FAULT PC pid="', '"BOUND END TERMINAL pid="',
           '"SPAWN BINDING pid="', '"BOUND END CAUSE pid="', '"USER END CAUSE pid="', '"FAULT1 pid="')

MUTANTS = [
    # Contract 1: a later end replaces the first, or USER EXIT ignores it.
    ('bound-latch-overwrites-first-end', 'src/process/session.rs',
     r'if entry\.is_terminal\(\) \|\| entry\.pending_end\.is_some\(\) \{\n(\s*)continue;',
     r'if entry.is_terminal() {\n\1continue;', 'lib'),
    ('unbound-exit-replaces-first-end', 'src/process.rs',
     r'if entry\.end_outcome\(\)\.is_some\(\) \{\s*return false;\s*\}', '', 'lib'),
    ('exit-recorded-ignores-outcome', 'src/process.rs',
     r'self\.end_outcome\(\) == Some\(Outcome::Exited\(status\)\)', 'true', 'lib'),
    ('exit-arm-writes-unconditionally', 'src/syscalls.rs',
     r'if let Some\(line\) = exit\.record \{',
     'serial::write(absd_kernel::kernel_record::user_exit(pid, status).as_str());\n                    if let Some(line) = exit.record {', 'structure'),
    # Kimi REJECT on bf103e5d: the unbound exit effect must really latch.
    ('exit-effect-skips-latch', 'src/process.rs',
     r'if fixed \{\n(\s*)entry\.exit_status = status;\n\s*entry\.state = ProcessState::Exited;\n\s*\}', '', 'lib'),
    # Contract 2: a record that is not one whole line, or written in parts.
    ('record-loses-its-line-end', 'src/kernel_record.rs',
     r"line\.bytes\[line\.len\] = b'\\n';", "line.bytes[line.len] = b' ';", 'lib'),
    ('record-written-in-parts', 'src/sched.rs',
     r'serial::write\(\n(\s*)absd_kernel::kernel_record::spawn_ok\(',
     r'serial::write("SPAWN OK pid=");\n    serial::write(\n\1absd_kernel::kernel_record::spawn_ok(', 'structure'),
    # Contract 2 (Kimi REJECT): a killed member's terminal written before its kill.
    ('kill-written-after-terminal', 'src/kernel_record.rs',
     r'(        \(outcome == Outcome::Killed\)\.then\(\|\| user_killed\(pid, parent\)\),\n)(        Some\(cause\),\n)(        Some\(bound_end_terminal\(pid, outcome\)\),\n)',
     r'\2\3\1', 'lib'),
    # Kimi r2: the production emission loop reversed, at the KernelEffects call
    # site or inside the writer it calls.
    ('kernel-effects-reverses-emission', 'src/sched_session.rs',
     r'absd_kernel::kernel_record::write_bound_end\(entry, outcome, serial::write\);',
     'for line in absd_kernel::kernel_record::bound_end_records(pid, entry.parent, outcome, absd_kernel::kernel_record::bound_end_cause(entry.identity(), entry.end_cause)).into_iter().rev().flatten() { serial::write(line.as_str()); }',
     'structure'),
    ('bound-end-writer-reverses', 'src/kernel_record.rs',
     r'for line in bound_end_records\(pid, parent, outcome, cause\)\s*\.into_iter\(\)\s*\.flatten\(\)',
     'for line in bound_end_records(pid, parent, outcome, cause).into_iter().rev().flatten()', 'lib'),
    # U3: a fault after a latched kill recorded, or an unbound fault unlatched.
    ('unbound-fault-not-latched', 'src/process.rs',
     r'(if fixed \{\n\s*)entry\.state = ProcessState::Faulted;', r'\1', 'lib'),
    ('fault-path-writes-unconditionally', 'src/sched.rs',
     r'if fault_record\.recorded \{(\s*// Record contract: FAULT1[^\n]*\n\s*serial::write\(absd_kernel::kernel_record::user_fault_kind\()', r'if true {\1', 'structure'),
    # U6: PC before its fault, or outside the builder profile.
    ('pc-written-before-fault', 'src/kernel_record.rs',
     r'(    sink\(user_fault\(pid, vector, address, error\)\.as_str\(\)\);\n)(    if let Some\(pc\) = pc \{\n        sink\(user_fault_pc\(pid, pc\)\.as_str\(\)\);\n    \}\n)',
     r'\2\1', 'lib'),
    ('pc-outside-builder-profile', 'src/sched.rs',
     r'cfg!\(feature = "builder-profile"\)\.then_some\(rip\)', 'Some(rip)', 'structure'),
    # U2: a published pid handed back.
    ('published-pid-rewound', 'src/process.rs',
     r'if self\.entries\[index\]\.state == ProcessState::Created \{\s*self\.release\(index\);\s*self\.rewind_newest_pid\(pid\);',
     'if true { self.release(index); self.rewind_newest_pid(pid);', 'lib'),
    ('pid-rewound-outside-self-test', 'src/syscalls.rs',
     r'    unsafe \{ terminate\(index\) \};\n    WaitOutcome::Done\(0\)',
     '    unsafe { terminate(index) };\n    unsafe { table() }.rewind_newest_pid(pid);\n    WaitOutcome::Done(0)', 'structure'),
    # Exported vectors: the shared file no longer what the tests produce.
    ('vectors-file-stale', 'tests/fixtures/record-contract-vectors.txt',
     r'USER FAULT PC pid=2 pc=0x0000000000401000\n', '', 'lib'),
    # r3: the end evidence decided from anything but the table's current
    # outcome, written before that check, or written twice.
    ('fault-decides-without-current-outcome', 'src/process.rs',
     r'let recorded = !entry\.end_recorded && entry\.end_outcome\(\) == Some\(outcome\);',
     'let recorded = !entry.end_recorded;', 'lib'),
    ('fault-fields-before-check', 'src/process.rs',
     r'(        let recorded = !entry\.end_recorded)',
     r'        entry.fault_vector = vector;\n        entry.fault_address = address;\n        entry.fault_error = error;\n\1', 'lib'),
    ('later-fault-rerecorded', 'src/process.rs',
     r'let recorded = !entry\.end_recorded && ', 'let recorded = ', 'lib'),
    ('exit-decides-without-current-outcome', 'src/process.rs',
     r'let due = !entry\.end_recorded && entry\.end_outcome\(\) == Some\(Outcome::Exited\(status\)\);',
     'let due = !entry.end_recorded;', 'lib'),
    ('exit-status-before-check', 'src/process.rs',
     r'(        let fixed = entry\.end_outcome\(\)\.is_none\(\);\n        if fixed \{\n            entry\.exit_status = status;)',
     r'        entry.exit_status = status;\n\1', 'lib'),
    ('later-exit-rerecorded', 'src/process.rs',
     r'let due = !entry\.end_recorded && ', 'let due = ', 'lib'),
    # r3: service forgery with the exact record text.
    ('identity-ignores-inferred', 'src/kernel_record.rs',
     r'flags & LOG_INFERRED == 0 \|\| ', '', 'lib'),
    ('identity-ignores-source', 'src/kernel_record.rs',
     r'\(source == kind\.split\(\' \'\)\.next\(\)\?\.as_bytes\(\)\)\.then_some\(kind\)', 'Some(kind)', 'lib'),
    ('later-fault-replaces-pc', 'src/sched.rs',
     r'if fault_record\.recorded \{\n(\s*)process\.fault_pc = rip;\n', r'process.fault_pc = rip;\n        if fault_record.recorded {\n', 'structure'),
    # U5: kernel-log identity (source = first word) of a record entry.
    ('kernel-log-source-shortened', 'src/kernel_log.rs',
     r'\.take\(16\)\n(\s*)\.take_while', r'.take(3)\n\1.take_while', 'lib'),
    # U2: an smp_startup rewind outside finish/finish_multicore.
    ('startup-rewind-elsewhere', 'src/smp_startup.rs',
     r'(fn wait_for_departure\(\) \{\n)', r'\1    let _ = unsafe { crate::sched::table() }.rewind_newest_pid(0);\n', 'structure'),
    # A program name that could split or overrun its record.
    ('program-field-unsanitized', 'src/kernel_record.rs',
     r"if byte\.is_ascii_graphic\(\) \{ byte \} else \{ b'\?' \}", 'byte', 'lib'),
    # Contract 3, abort half: an abort recorded before the parent's SPAWN OK.
    ('bound-end-aborts-before-parent', 'src/session_retirement.rs',
     r'assert!\(\s*effects\.table\(\)\.parent_published\(slot\),\s*"SPAWN ABORTED before its parent\'s SPAWN OK"\s*\);', '', 'lib'),
    ('refusal-aborts-before-parent', 'src/process.rs',
     r'assert!\(\s*self\.parent_published\(index\),\s*"SPAWN ABORTED before its parent\'s SPAWN OK"\s*\);', '', 'lib'),
    # Contract 3: a root ends before a descendant, or a child before its parent.
    ('root-ends-before-descendants', 'src/process/session.rs',
     r'\|\| self\.bound_child_record\(pid\)\.is_some\(\)\n(\s*)\|\| \(entry\.bound_limit',
     r'|| (entry.bound_limit', 'lib'),
    ('child-publishes-before-parent', 'src/process/session.rs',
     r'if !self\.parent_published\(index\) \{\s*return false;\s*\}', '', 'lib'),
    # K1: sequences with gaps, or a streamed line's sequence taken at its
    # first byte rather than at its commit.
    ('sequence-gaps', 'src/kernel_log.rs', r'self\.end \+= 1;', 'self.end += 2;', 'lib'),
    ('sequence-reserved-at-first-byte', 'src/kernel_log.rs',
     [(r'if ring\.partial\.len == 0 \{\n(\s*)ring\.partial\.ticks = ticks;',
       r'if ring.partial.len == 0 {\n\1ring.partial.ticks = ticks;\n\1ring.partial.sequence = ring.end;\n\1ring.end += 1;'),
      (r'r\.sequence = self\.end;\n(\s*)self\.records\[\(\(self\.end - 1\) % CAPACITY as u64\) as usize\] = r;\n\s*self\.end \+= 1;',
       r'if r.sequence == 0 {\n\1    r.sequence = self.end;\n\1    self.end += 1;\n\1}\n\1self.records[((r.sequence - 1) % CAPACITY as u64) as usize] = r;')],
     None, 'lib'),
    # K2: the anchor line written after init's spawn.
    ('record-boundary-after-init', 'src/main.rs',
     [(r'        serial_write\("PROCESS RECORDS READY\\n"\);\n', ''),
      (r'(        serial_write\("PROCESS MODEL OK\\n"\);\n)',
       lambda m: '        serial_write("PROCESS RECORDS READY\\n");\n' + m.group(1))],
     None, 'structure'),
    # H21: a further kernel-parented child after the anchor.
    ('extra-kernel-child', 'src/main.rs',
     r'(        sched::activate_spawn\(init_pid\);\n)',
     r'\1        let _ = sched::spawn_with_arg(absd_kernel::program::SLEEPER as usize, kernel_creator.child_right(), 0, absd_kernel::init_entry::RootGrants::Withheld);\n',
     'structure'),
    # K3: the child made runnable before its SPAWN OK, or a lock release
    # inside the publication.
    ('runnable-before-spawn-ok', 'src/spawn_transition.rs',
     r'(    effects\.spawn_ok\(index\);\n)(    effects\.table\(\)\.entries\[index\]\.state = ProcessState::Runnable;\n)',
     r'\2\1', 'lib'),
    # The shared publish/abort sequences sched.rs runs: a dropped step.
    ('publish-skips-runnable', 'src/spawn_transition.rs',
     r'    effects\.table\(\)\.entries\[index\]\.state = ProcessState::Runnable;\n', '', 'lib'),
    # Match the immediate abort's whole line, excluding the indented retry.
    ('abort-skips-unclaim', 'src/spawn_transition.rs',
     r'(?m)^    effects\.table\(\)\.unclaim\(index\);\n', '', 'lib'),
    ('abort-records-before-release', 'src/spawn_transition.rs',
     r'(?ms)^(    if effects\.release_resources\(index\) \{\n.*?^    \}\n)(    effects\.spawn_aborted\(index\);\n)',
     r'\2\1', 'lib'),
    # A PID an abort hands back is told apart from its next process only by
    # the incarnation (observation word 20): handing that back too must fail.
    ('reused-pid-reuses-incarnation', 'src/process.rs',
     r'(            self\.next_pid -= 1;\n)', r'\1            self.next_incarnation -= 1;\n', 'lib'),
    ('spawn-ok-after-lock-release', 'src/sched.rs',
     r'(    serial::write\(\n\s*absd_kernel::kernel_record::spawn_ok\()',
     r'    crate::kernel_lock::release(crate::cpu::id());\n\1', 'structure'),
    # binding-observe: structure cases here; its lib mutants are in
    # scripts/test-binding-observe.py, so this suite's build count is unchanged.
    # The kernel's writers: a binding right after each spawn record, before
    # the child can run; the kill attributed to the parent only because
    # syscall_kill accepts the caller's own child alone.
    ('activate-spawn-skips-binding', 'src/sched.rs',
     r'(fn spawn_ok\(&mut self, index: usize\) \{[\s\S]*?absd_kernel::kernel_record::spawn_ok\([^;]*;\n)\s*serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\([^;]*;\n',
     r'\1', 'structure'),
    # The binding moved out of the publish effect to after the Runnable move.
    ('binding-after-runnable', 'src/sched.rs',
     [(r'(absd_kernel::kernel_record::spawn_ok\([^;]*;\n)\s*serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\([^;]*;\n',
       r'\1'),
      (r'(spawn_transition::publish\(&mut KernelSpawn, pid\);\n    let table = unsafe \{ table\(\) \};\n    let process = &mut table\.entries\[index\];\n)',
       r'\1    serial::log_only(absd_kernel::kernel_record::spawn_binding(process.identity(), process.bound_root()).as_str());\n')],
     None, 'structure'),
    ('abort-skips-binding', 'src/sched.rs',
     r'(        serial::write\(record\.as_str\(\)\);\n    \}\n)    serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\([^;]*;\n',
     r'\1', 'structure'),
    # #145 follow-up: SPAWN BINDING back on the default console at either
    # writer, the kernel-log-only writer also reaching the console, or not
    # reaching the kernel log at all.
    ('binding-on-console-at-spawn', 'src/sched.rs',
     r'(fn spawn_ok\(&mut self, index: usize\) \{[\s\S]*?)serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\(',
     r'\1serial::write(absd_kernel::kernel_record::spawn_binding(', 'structure'),
    ('binding-on-console-at-abort', 'src/sched.rs',
     r'(fn write_spawn_aborted\([\s\S]*?)serial::log_only\(\n(\s*)absd_kernel::kernel_record::spawn_binding\(',
     r'\1serial::write(\n\2absd_kernel::kernel_record::spawn_binding(', 'structure'),
    ('log-only-reaches-console', 'src/serial.rs',
     r'(pub fn log_only\(s: &str\) \{\n    for byte in s\.bytes\(\) \{\n)', r'\1        display_byte_out(byte, Output::User);\n', 'structure'),
    ('arm-log-only-reaches-console', 'src/arch/aarch64/serial.rs',
     r'(pub fn log_only\(s: &str\) \{\n    for byte in s\.bytes\(\) \{\n)', r'\1        display_byte_out(byte, Output::User);\n', 'structure'),
    ('log-only-skips-kernel-log', 'src/serial.rs',
     r'(pub fn log_only\(s: &str\) \{\n    for byte in s\.bytes\(\) \{\n)        absd_kernel::kernel_log::LOG\.byte\(\n[^;]*;\n',
     r'\1        let _ = byte;\n', 'structure'),
    # #134: an unbound end's cause record, written by the kernel paths.
    ('exit-arm-drops-cause', 'src/syscalls.rs',
     r' +if let Some\(line\) = exit\.cause \{\n\s*serial::write\(line\.as_str\(\)\);\n\s*\}\n', '', 'structure'),
    ('fault-path-drops-cause', 'src/sched.rs',
     r'            if let Some\(line\) = &fault_record\.cause \{\n\s*serial::write\(line\.as_str\(\)\);\n\s*\}\n', '', 'structure'),
    ('kill-writes-without-cause', 'src/syscalls.rs',
     r'(let killer = unsafe \{ table\(\) \}\.identity_of\(caller\);\n    )'
     r'absd_kernel::kernel_record::write_unbound_kill\(victim, killer, serial::write\);',
     r'\1serial::write(absd_kernel::kernel_record::user_killed(victim.pid, killer.pid).as_str());', 'structure'),
    # Record contract L1 review F1-F3: syscall exit arms route via exit_current.
    ('linux-exit-own-table-exit', 'src/syscalls/foreign.rs',
     r'60 \| 231 => super::exit_current\(current, args\[0\] as i32\),',
     '60 | 231 => unsafe {\n                let status = args[0] as i32;\n                let exit = table().exit(current, status);\n'
     '                if let Some(line) = exit.record {\n                    serial::write(line.as_str());\n'
     '                }\n                super::enter_kernel_context_and_reap()\n            }', 'structure'),
    ('linux-exit-skips-exit-current', 'src/syscalls/foreign.rs',
     r'super::exit_current\(current, args\[0\] as i32\)', 'super::enter_kernel_context_and_reap()', 'structure'),
    # F2: the arm re-inlined correctly while exit_current, still called from
    # foreign.rs, writes an empty cause line.
    ('exit-arm-inline-beside-exit-current', 'src/syscalls.rs',
     [(r'(exit\.cause \{\n\s*serial::write\()line\.as_str\(\)\);', r'\1"");'),
      (r'SYS_EXIT => exit_current\(current, arg0 as i32\),',
       'SYS_EXIT => {\n                    let status = arg0 as i32;\n                    let exit = table().exit(current, status);\n'
       '                    if let Some(line) = exit.record {\n                        serial::write(line.as_str());\n'
       '                    }\n                    if let Some(line) = exit.cause {\n                        serial::write(line.as_str());\n'
       '                    }\n                    enter_kernel_context_and_reap()\n                }')],
     None, 'structure'),
    ('exit-arm-decoy-comment', 'src/syscalls.rs',
     r'(\n[ \t]*)SYS_EXIT => exit_current\(current, arg0 as i32\),',
     r'\1// SYS_EXIT => exit_current(current, arg0 as i32),\1SYS_EXIT | 0xffff_ffff => enter_kernel_context_and_reap(),',
     'structure'),
    # Both exit continuations share one table operation and its record writer.
    ('exit-helper-third-caller', 'src/syscalls.rs',
     r'(let killer = table\(\)\.identity_of\(parent\);\n)',
     r'\1        apply_process_exit(index, 0);\n', 'structure'),
    ('exit-helper-table-bypass', 'src/sched.rs',
     r'(pub\(crate\) unsafe fn terminate\(current: usize\) \{\n    unsafe \{\n)',
     r'\1        let _ = table().exit(current, 0);\n', 'structure'),
    ('exit-helper-skips-record', 'src/syscalls.rs',
     r'(if let Some\(line\) = exit\.record \{\n\s*)serial::write\(line\.as_str\(\)\);',
     r'\1let _ = line;', 'structure'),
    ('exit-current-reads-first-end', 'src/syscalls.rs',
     r'(pub\(crate\) fn exit_current\(current: usize, status: i32\) -> ! \{\n    unsafe \{\n)',
     r'\1        let first_end = table().entries[current].end_outcome();\n'
     '        let status = match first_end {\n'
     '            Some(absd_kernel::syscall::Outcome::Exited(code)) => code,\n'
     '            _ => status,\n'
     '        };\n', 'structure'),
    # Source attribution: no process writes the ring itself; only root init
    # appends service entries, never as kernel (inferred) entries.
    ('console-write-enters-the-log', 'src/syscalls.rs',
     r'serial::console_write\(&bytes\[\.\.length\], diagnostic\)', 'serial::byte_out(&bytes[..length])', 'structure'),
    ('service-append-without-root-init', 'src/syscalls.rs',
     r'(unsafe fn syscall_service_append[^\n]*\n[^\n]*\n[^\n]*\n)    if !root_init_role\(process\.pid, process\.parent, process\.program\) \{',
     r'\1    if false {', 'structure'),
    ('service-append-marked-inferred', 'src/syscalls.rs',
     r'(&record\.message\[\.\.record\.len\],\n\s*)0,', r'\1absd_kernel::kernel_log::INFERRED,', 'structure'),
    # N1 review: FAULT1 is one whole record line, right before USER FAULT.
    ('fault1-written-in-parts', 'src/sched.rs',
     r'            serial::write\(absd_kernel::kernel_record::user_fault_kind\(process\.pid, fault\)\.as_str\(\)\);\n',
     '            serial::write("FAULT1 pid=");\n            serial::decimal(process.pid);\n            serial::write("\\n");\n', 'structure'),
    ('fault1-after-user-fault', 'src/sched.rs',
     r'(            serial::write\(absd_kernel::kernel_record::user_fault_kind\(process\.pid, fault\)\.as_str\(\)\);\n)([\s\S]*?serial::write,\n            \);\n)',
     r'\2\1', 'structure'),
    # Owner ruling 2026-11-19: the old emission restored (an unbound parent
    # of a bound root written as a bound end with a terminal).
    ('unbound-holder-gets-bound-terminal', 'src/kernel_record.rs',
     r'    if process\.bound_account == 0 \{', '    if false && process.bound_account == 0 {', 'lib'),
    ('kill-accepts-a-non-child', 'src/syscalls.rs',
     r'if !table\.has_child\(caller, pid\) \{', 'if false && !table.has_child(caller, pid) {', 'structure'),
]


# These pins inspect the active source text and retain its line boundaries.
EXIT_ARM = re.compile(r'^[^\n]*\bSYS_EXIT\b[^\n]*=>', re.M)
EXIT_CALL = re.compile(r'^[ \t]*SYS_EXIT => exit_current\(current, arg0 as i32\),[ \t]*$', re.M)
EXIT_FN = 'pub(crate) fn exit_current(current: usize, status: i32) -> ! {'
FOREIGN_END_FN = 'pub(super) unsafe fn end_foreign_exit(index: usize, status: i32) {'
EXIT_HELPER_FN = 'unsafe fn apply_process_exit(index: usize, status: i32) {'
EXIT_HELPER = r'\bapply_process_exit\b'
EXIT_HELPER_BODY = '''
    unsafe {
        let exit = table().exit(index, status);
        if exit.fixed {
            stats().exits += 1;
        }
        if let Some(line) = exit.record {
            serial::write(line.as_str());
        }
        if let Some(line) = exit.cause {
            serial::write(line.as_str());
        }
    }
'''
LINUX_EXIT = re.compile(r'^[ \t]*60 \| 231 => super::exit_current\(current, args\[0\] as i32\),[ \t]*$', re.M)
TABLE_EXIT = r'\btable\s*\(\s*\)\s*(?:\}\s*)?\.\s*exit\s*\('
RUST_NON_CODE = re.compile(
    r'(?P<comment>//[^\n]*|/\*)'
    r'|\b(?:br|cr|r)(?P<hashes>#{0,255})"[\s\S]*?"(?P=hashes)'
    r'|"(?:\\[\s\S]|[^"\\])*"'
    r"|'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^'\\\n])'"
)
RUST_BLOCK_MARK = re.compile(r'/\*|\*/')


def exit_code(text):
    """Mask comments and literals for the textual exit-path pins."""
    parts = []
    pos = 0
    while match := RUST_NON_CODE.search(text, pos):
        parts.append(text[pos:match.start()])
        pos = match.end()
        if match.group() == '/*':
            depth = 1
            while depth:
                mark = RUST_BLOCK_MARK.search(text, pos)
                assert mark is not None, 'unterminated Rust block comment in exit-path source'
                depth += 1 if mark.group() == '/*' else -1
                pos = mark.end()
        # Comments separate tokens. Literals are tokens themselves, so keep
        # a non-whitespace placeholder to avoid joining surrounding code.
        fill = ' ' if match.group('comment') else 'X'
        parts.append(re.sub(r'[^\n]', fill, text[match.start():pos]))
    parts.append(text[pos:])
    return ''.join(parts)


def check_exit_path(tree):
    """Pin the shared exit effect and its two kernel callers in active source."""
    sources = {
        str(source.relative_to(tree)): exit_code(source.read_text())
        for source in sorted((tree / 'src').rglob('*.rs'))
    }
    calls = sources['src/syscalls.rs']
    arms = EXIT_ARM.findall(calls)
    assert len(arms) == 1 and len(EXIT_CALL.findall(calls)) == 1, \
        f'the SYS_EXIT arm is not exactly one whole-line call of exit_current: {arms}'
    assert len(re.findall(r'\bfn exit_current\b', calls)) == 1 and calls.count(EXIT_FN) == 1, \
        'not exactly one exit_current function'
    assert len(LINUX_EXIT.findall(sources['src/syscalls/foreign.rs'])) == 1, \
        'the Linux exit arm does not route through exit_current'
    assert calls.count(EXIT_HELPER_FN) == 1, 'missing or duplicate returning apply_process_exit helper'
    assert calls.count(FOREIGN_END_FN) == 1, 'missing or duplicate end_foreign_exit function'

    def function_body(signature):
        start = calls.index(signature) + len(signature)
        return calls[start:calls.index('\n}\n', start)]

    helper = function_body(EXIT_HELPER_FN)
    sites = {name: len(matches) for name, code in sources.items() if (matches := re.findall(TABLE_EXIT, code))}
    assert sum(sites.values()) == 1 and len(re.findall(TABLE_EXIT, helper)) == 1, \
        f'Expected one ProcessTable::exit in apply_process_exit, found {sites}'
    assert helper.split() == EXIT_HELPER_BODY.split(), \
        'apply_process_exit must count fixed exits and write USER EXIT then USER END CAUSE when due'
    assert 'first_end' not in function_body(EXIT_FN), 'exit_current reads first_end'
    assert 'first_end' not in function_body(FOREIGN_END_FN), 'end_foreign_exit reads first_end'
    assert re.search(r'\n\s*apply_process_exit\(current, status\);\s*enter_kernel_context_and_reap\(\)\s*\}\s*$',
                     function_body(EXIT_FN)), 'exit_current does not apply the shared exit before reaping'
    assert re.search(r'\n\s*apply_process_exit\(index, status\);\s*terminate\(index\);\s*\}\s*$',
                     function_body(FOREIGN_END_FN)), 'end_foreign_exit does not apply the shared exit before termination'
    references = {name: len(matches) for name, code in sources.items() if (matches := re.findall(EXIT_HELPER, code))}
    assert sum(references.values()) == 3, \
        f'apply_process_exit has references beyond its definition and two callers: {references}'


def structure(tree):
    """Record lines are formatted only in kernel_record.rs; USER EXIT is
    written only behind the outcome check."""
    for path in (tree / 'src').rglob('*.rs'):
        if path.name == 'kernel_record.rs' or path.name.endswith('_tests.rs'):
            continue  # the formatter itself, and host tests that parse records
        text = path.read_text()
        for record in RECORDS:
            assert record not in text, f'{path.relative_to(tree)} writes {record} outside kernel_record.rs'
    calls = (tree / 'src/syscalls.rs').read_text()
    check_exit_path(tree)
    assert 'user_exit(' not in calls, 'USER EXIT is written outside ProcessTable::exit'
    # The exit path is also entered from the syscalls/ submodules.
    for path in sorted((tree / 'src/syscalls').rglob('*.rs')):
        assert 'user_exit(' not in path.read_text(), \
            f'{path.relative_to(tree)} writes USER EXIT outside ProcessTable::exit'
    # Kimi r2: the production emission is pinned to the host-tested writer, so
    # the terminal continuation cannot reorder or filter the lines itself.
    session = (tree / 'src/sched_session.rs').read_text()
    assert session.count('kernel_record::') == 1 and session.count(
        'absd_kernel::kernel_record::write_bound_end(entry, outcome, serial::write);') == 1, \
        'KernelEffects does not write bound end records through write_bound_end'
    fault1 = r'serial::write\(absd_kernel::kernel_record::user_fault_kind\(process\.pid, fault\)\.as_str\(\)\);'
    # U3/U6: the fault path writes FAULT1 and its records only when
    # ProcessTable::fault finds the fault is the outcome, PC only in the
    # builder profile, through the one fault writer.
    sched = (tree / 'src/sched.rs').read_text()
    fault_path = sched[sched.index('pub extern "C" fn user_exception('):]
    fault_path = fault_path[:fault_path.index('reap_current_and_schedule()')]
    assert 'let fault_record = table.fault(current, vector, address, error);' in fault_path, \
        'the fault path does not apply ProcessTable::fault'
    assert re.search(r'if fault_record\.recorded \{\s*// Record contract: FAULT1[^\n]*\n\s*' + fault1, fault_path), \
        'fault records are not behind the fault outcome'
    # r3: the decision is the table operation's alone; no caller pre-read.
    assert 'first_end' not in fault_path, \
        'a caller-side first-end read decides the outcome'
    guard = fault_path[fault_path.index('if fault_record.recorded {'):]
    guard = guard[:guard.index('}')]
    assert 'process.fault_pc = rip;' in guard and 'crash_capture.record(process, regs)' in guard \
        and fault_path.count('fault_pc = ') == 1, 'a later fault can replace the PC or crash record'
    records = re.search(r'if fault_record\.recorded \{\s*// Record contract: FAULT1[^\n]*\n\s*' + fault1, fault_path)
    guarded = fault_path[records.start():]
    assert 'kernel_record::write_user_fault(' in guarded and fault_path.count('kernel_record::user_fault_kind(') == 1 \
        and guarded.index('kernel_record::user_fault_kind(') < guarded.index('kernel_record::write_user_fault('), \
        'fault records are not all behind the fault outcome'
    assert fault_path.count('cfg!(feature = "builder-profile").then_some(rip)') == 1, \
        'USER FAULT PC is not limited to the builder profile'
    writers = [path.relative_to(tree) for path in (tree / 'src').rglob('*.rs')
               if not path.name.endswith('_tests.rs') and path.name != 'kernel_record.rs'
               and re.search(r'kernel_record::(user_fault|user_fault_pc|write_user_fault)\(', path.read_text())]
    assert writers == [Path('src/sched.rs')] and sched.count('kernel_record::write_user_fault(') == 1 \
        and not re.search(r'kernel_record::user_fault(_pc)?\(', sched), 'a fault record is written outside write_user_fault'
    # U2: the pid counter moves back only through unclaim of a never-published
    # entry and the two smp-user-startup self-test paths.
    rewinders = sorted(path.relative_to(tree) for path in (tree / 'src').rglob('*.rs')
                       if not path.name.endswith('_tests.rs')
                       and re.search(r'\.rewind_newest_pid\(', path.read_text()))
    assert rewinders == [Path('src/process.rs'), Path('src/sched.rs'), Path('src/smp_startup.rs')], rewinders
    startup = (tree / 'src/smp_startup.rs').read_text()
    def body(text, signature):
        start = text.index(signature)
        return text[start:text.index('\n}\n', start)]
    finish = body(startup, 'pub fn finish(pid: u64')
    multicore = body(startup, 'fn finish_multicore(pid: u64) -> ! {')
    assert startup.count('.rewind_newest_pid(') == finish.count('.rewind_newest_pid(') \
        + multicore.count('.rewind_newest_pid(') == 2 and 'exit_qemu(' in multicore, \
        'smp_startup rewinds a pid outside finish/finish_multicore, or finish_multicore returns'
    probe = sched[sched.index('pub unsafe fn exhaustion_test('):]
    probe = probe[:probe.index('\n}\n')]
    assert sched.count('.rewind_newest_pid(') == probe.count('.rewind_newest_pid(') == 1, \
        'sched.rs rewinds a pid outside the startup probe'
    # Both pid-rewinding paths finish before kernel_main writes the anchor
    # line the U2 promise starts at.
    main = (tree / 'src/main.rs').read_text()
    kernel_main = main[main.index('pub extern "C" fn kernel_main('):]
    anchor = kernel_main.index('serial_write("PROCESS RECORDS READY\\n");')
    assert main.count('PROCESS RECORDS READY') == 1
    for call in ('exhaustion_test(', 'smp_startup::finish('):
        sites = [m.start() for m in re.finditer(re.escape(call), main)]
        assert sites and all(main.index('pub extern "C" fn kernel_main(') < site
                             < main.index('pub extern "C" fn kernel_main(') + anchor for site in sites), \
            f'{call} can run after PROCESS RECORDS READY'
    # K2: no other spawn in kernel_main before the anchor.
    spawn_call = re.compile(r'\b(spawn_with|spawn_with_arg|activate_spawn|stopped_pipe_wake_control)\(')
    assert not spawn_call.search(kernel_main[:anchor]), 'kernel_main spawns before PROCESS RECORDS READY'
    # H21: every kernel-parented spawn site on x86_64, each where the contract
    # says it is.
    parented = re.compile(r'\bspawn_with(?:_arg)?\(\s*[^,;]+,\s*'
                          r'(?:kernel_)?creator\.child_right\(\),')
    sites = {str(path.relative_to(tree)): len(parented.findall(path.read_text()))
             for path in (tree / 'src').rglob('*.rs')
             if 'aarch64' not in path.parts and not path.name.endswith('_tests.rs')}
    sites = {path: count for path, count in sites.items() if count}
    assert sites == {'src/main.rs': 4, 'src/sched.rs': 2, 'src/smp_stopped_wake_fixture.rs': 1}, sites
    after = kernel_main[anchor:]
    assert len(parented.findall(kernel_main[:anchor])) == 0
    init = after.index('let init_result = sched::spawn_with(')
    assert re.match(r'let init_result = sched::spawn_with\(\s*if user_test \{\s*absd_kernel::program::SMP_USER as usize\s*\}'
                    r'\s*else \{\s*INIT_PROGRAM\s*\},\s*kernel_creator\.child_right\(\),', after[init:]), \
        'the kernel child is not init, or smp-user only under smp-user-test'
    assert 'const INIT_PROGRAM: usize = 0;' in main \
        and 'pub const INIT: u64 = 0;' in (tree / 'abi/src/program.rs').read_text() \
        and re.search(r'PROGRAMS[^\n]*\n(?:[^\n]*\n){0,8}?\s*name: "init",', (tree / 'src/user_program.rs').read_text()), \
        'program 0 is not the catalog\'s init'
    assert parented.search(after).start() == init + len('let init_result = sched::'), \
        'init is not the first kernel child'
    pressure = after[after.index('        if user_pressure {'):after.index('ap::start_user_scheduler();')]
    assert len(parented.findall(after)) == 4 and len(parented.findall(pressure)) == 3, \
        'a kernel-parented spawn outside init and the smp-user-pressure fixtures'
    assert re.search(r'#\[cfg\(feature = "test-init"\)\]\n\s*if sched::boot_mode\(\) == sched::BootMode::SmpLifecycle \{'
                     r'\n\s*smp_fixture::stopped_pipe_wake_control\(&kernel_creator\);', after), \
        'the stopped-wake fixture is not limited to test-init smp-lifecycle boots'
    fixture = (tree / 'src/smp_stopped_wake_fixture.rs').read_text()
    control = body(fixture, 'pub(crate) unsafe fn stopped_pipe_wake_control(creator: &absd_kernel::process::KernelCreator) {')
    assert len(parented.findall(control)) == 1, 'a kernel-parented spawn outside the stopped-wake fixture'
    probe_fn = body(sched, 'unsafe fn spawn_probe(creator: &KernelCreator, program: usize)')
    actor_fn = body(sched, 'pub(crate) unsafe fn spawn_startup_actor_role(creator: &KernelCreator, role: u64) -> u64 {')
    assert len(parented.findall(probe_fn)) == len(parented.findall(actor_fn)) == 1 \
        and 'assert!(crate::smp_startup::active());' in actor_fn \
        and sched.count('spawn_probe(') == 2 and 'spawn_probe(creator, program)' in probe, \
        'a kernel-parented sched.rs spawn outside the probe and the startup actors'
    # K3 (regression guard): activate_spawn runs the host-tested shared
    # sequence (spawn_transition::publish commits SPAWN OK before the
    # Created -> Runnable move), and its SPAWN OK effect is the one writer.
    activate = body(sched, 'pub unsafe fn activate_spawn(pid: u64) {')
    effects = sched[sched.index('impl absd_kernel::spawn_transition::PublishEffects for KernelSpawn {'):]
    effects = effects[:effects.index('\n}\n')]
    assert 'kernel_lock' not in activate and 'kernel_lock' not in effects, \
        'activate_spawn or its publish effects touch the kernel lock'
    assert activate.count('absd_kernel::spawn_transition::publish(&mut KernelSpawn, pid);') == 1 \
        and 'ProcessState::Runnable' not in activate and 'spawn_ok(' not in activate, 'activate_spawn shape changed'
    assert sched.count('kernel_record::spawn_ok(') == effects.count('kernel_record::spawn_ok(') == 1, \
        'SPAWN OK is written outside the publish effect'
    shared = (tree / 'src/spawn_transition.rs').read_text()
    assert shared.count('ProcessState::Runnable;') == 1, 'a second Runnable move in spawn_transition'
    abort_fn = body(sched, 'pub unsafe fn abort_spawn(pid: u64, reason: absd_kernel::process::SpawnAbort) {')
    assert 'absd_kernel::spawn_transition::abort(&mut KernelAbort(reason), pid);' in abort_fn \
        and '.unclaim(' not in abort_fn, 'abort_spawn does not run the shared abort sequence'
    # #145 follow-up: SPAWN BINDING's evidence channel is the kernel log; the
    # default console (COM1, the screen, the console digest) does not carry
    # it. Both writes go through serial::log_only, which feeds only the
    # kernel log's byte path (the same inferred entry serial::write makes).
    # scripts/test-serial-tx.py (case record-log-only) runs the real writer.
    quiet = sorted(set(re.findall(r'serial::(\w+)\(\s*absd_kernel::kernel_record::spawn_binding\(', sched)))
    assert quiet == ['log_only'] and len(re.findall(
        r'serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\(', sched)) == 2, \
        f'SPAWN BINDING is written to the console at boot (writers {quiet})'
    # sched.rs is built for aarch64 too, against src/arch/aarch64/serial.rs.
    for writer in ('src/serial.rs', 'src/arch/aarch64/serial.rs'):
        log_only = body((tree / writer).read_text(), 'pub fn log_only(s: &str) {')[len('pub fn log_only(s: &str) {'):]
        assert re.fullmatch(r'\s*for byte in s\.bytes\(\) \{\s*absd_kernel::kernel_log::LOG\.byte\(\s*byte,\s*'
                            r'absd_kernel::kernel_log::timestamp\(crate::sched::now\(\)\),?\s*\);\s*\}\s*', log_only), \
            f'{writer} log_only does more than feed the kernel log (console) or less (no kernel log entry)'
    # binding-observe: SPAWN BINDING right after each spawn record, from the
    # entry itself, before the child can run; nowhere else.
    binding = (r'serial::log_only\(\s*absd_kernel::kernel_record::spawn_binding\(process\.identity\(\), '
               r'process\.bound_root\(\)\)\s*\.as_str\(\),?\s*\);')
    assert re.search(r'kernel_record::spawn_ok\([^;]*;\n\s*' + binding + r'\n    \}$', effects) \
        and 'spawn_binding(' not in activate, \
        'the publish effect does not write SPAWN BINDING right after SPAWN OK, before the child can run'
    aborted = body(sched, 'fn write_spawn_aborted(')
    assert re.search(r'let record = absd_kernel::kernel_record::spawn_aborted\([^;]*;\n'
                     r'    if PROBING_QUOTA\.load\(core::sync::atomic::Ordering::Relaxed\) \{\n'
                     r'        serial::record_only\(\|\| serial::write\(record\.as_str\(\)\)\);\n'
                     r'    \} else \{\n        serial::write\(record\.as_str\(\)\);\n    \}\n    ' + binding + r'$', aborted), \
        'write_spawn_aborted does not write SPAWN BINDING right after SPAWN ABORTED'
    binders = sorted(str(path.relative_to(tree)) for path in (tree / 'src').rglob('*.rs')
                     if not path.name.endswith('_tests.rs') and path.name != 'kernel_record.rs'
                     and 'kernel_record::spawn_binding(' in path.read_text())
    assert binders == ['src/sched.rs'] and sched.count('kernel_record::spawn_binding(') == 2, binders
    # #134: fault and unbound kill also follow their end records with cause.
    assert re.search(r'serial::write,\s*\);\s*if let Some\(line\) = &fault_record\.cause \{\s*serial::write\(line\.as_str\(\)\);',
                     guarded), 'the fault path does not write its USER END CAUSE after its fault records'
    kill_fn = body(calls, 'unsafe fn syscall_kill(')
    assert kill_fn.count('absd_kernel::kernel_record::write_unbound_kill(victim, killer, serial::write);') == 1 \
        and 'user_killed(' not in kill_fn, 'the unbound kill is not written through write_unbound_kill'
    # Source attribution: a process's console bytes go to the display only,
    # never into the kernel log; only root init appends (service) entries,
    # with flags 0, so no process can make an inferred (kernel) entry.
    console = body(calls, 'unsafe fn console_write(')
    assert console.count('serial::console_write(&bytes[..length], diagnostic)') == 1 \
        and 'byte_out(' not in console.replace('display_byte_out(', '') and 'LOG' not in console, \
        'console_write reaches the kernel log'
    append = body(calls, 'unsafe fn syscall_service_append(')
    assert append.index('if !root_init_role(process.pid, process.parent, process.program) {') < append.index('LOG.emit(') \
        and re.search(r'&record\.message\[\.\.record\.len\],\s*0,\s*\)', append), \
        'service entries are appended by someone other than root init, or flagged as kernel entries'
    # The cause names the target's parent as its killer: syscall_kill accepts
    # only the caller's own child, checked before either bound-end call.
    kill = body(calls, 'unsafe fn syscall_kill(')
    check = kill.find('if !table.has_child(caller, pid) {')
    assert check != -1 and all(check < at.start() for at in re.finditer(r'begin_bound_end\(', kill)), \
        'syscall_kill can begin a bound kill of a process that is not the caller\'s child'


def copy_tree(dest):
    files = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, check=True,
                           capture_output=True).stdout.split(b'\0')
    for name in filter(None, files):
        source = ROOT / os.fsdecode(name)
        if source.is_file():
            target = dest / os.fsdecode(name)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
    for name in ('scripts/test-record-contract.py', 'src/kernel_record.rs', 'src/kernel_record_tests.rs',
                 'tests/fixtures/record-contract-vectors.txt', 'tests/fixtures/record-binding-vectors.txt',
                 'tests/fixtures/observation-process-v1-binding.hex'):
        if (ROOT / name).exists():
            (dest / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, dest / name)


def run(tree, kind, work, label, target=None):
    if kind == 'structure':
        try:
            structure(tree)
        except (AssertionError, ValueError) as error:  # ValueError: a pinned anchor is gone
            (work / f'{label}.log').write_text(f'structure: {error}\n')
            return 1
        (work / f'{label}.log').write_text('structure: ok\n')
        return 0
    # Each copy builds in its own target: copies keep the original mtimes, so
    # a shared target can let cargo reuse another copy's build as fresh.
    own = work / f'{label}-target'
    env = dict(os.environ, CARGO_TARGET_DIR=target or str(own))
    result = subprocess.run(LIB, cwd=tree, env=env, capture_output=True, text=True)
    (work / f'{label}.log').write_text(result.stdout + result.stderr)
    if target is None:
        shutil.rmtree(own, ignore_errors=True)
    return result.returncode


def why(log):
    """The first failing check or assertion in a RED run's log, one line."""
    lines = log.read_text(errors='replace').splitlines()
    for at, line in enumerate(lines):
        if line.startswith('structure: '):
            return line
        if ' panicked at ' in line:
            detail = next((x.strip() for x in lines[at + 1:at + 4] if x.strip()), '')
            return f'{line.split(" panicked at ")[0].split("thread ")[-1]} at {line.split(" panicked at ")[1]} {detail}'
        if 'did not panic as expected' in line:  # a should_panic test
            failed = next((x for x in lines if x.endswith(' --- FAILED')), '').replace(' --- FAILED', '')
            return f'{failed}: {line.strip()}'
        if line.startswith('error[') or line.startswith('error: could not compile'):
            return f'BUILD {line}'
    return 'no failure line found'


def run_in_place(kind, work, label):
    """`run` against this tree, keeping the caller's CARGO_TARGET_DIR if set."""
    return run(ROOT, kind, work, label, target=os.environ.get('CARGO_TARGET_DIR'))


def check_mutant_targets(tree):
    spans = {}
    for name, path, pattern, _replacement, _kind in MUTANTS:
        text = (tree / path).read_text()
        patterns = pattern if isinstance(pattern, list) else [(pattern, None)]
        for index, (one, _replacement_one) in enumerate(patterns):
            label = f'{name}[{index}]'
            matches = list(re.finditer(one, text))
            if len(matches) != 1:
                raise SystemExit(f'mutant target check: {label} matches {len(matches)} times in {path}; expected exactly one')
            start, end = matches[0].span()
            selected = (path, start, end)
            if selected in spans:
                raise SystemExit(f'mutant target check: {spans[selected]} and {label} select the same span in {path}: {start}:{end}')
            spans[selected] = label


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
        for kind in ('structure', 'lib'):
            if run_in_place(kind, work, f'base-{kind}'):
                raise SystemExit(f'base {kind} run failed; see {work}/base-{kind}.log')
        print(f'PASS base-only: record source structure and host tests ' + ' '.join(LIB[LIB.index('--') + 1:]), flush=True)
        return
    base = work / 'base'
    copy_tree(base)
    for kind in ('structure', 'lib'):
        if run(base, kind, work, f'base-{kind}'):
            raise SystemExit(f'base {kind} run failed; see {work}/base-{kind}.log')
    print(f'PASS base: record source structure and host tests ' + ' '.join(LIB[LIB.index('--') + 1:]), flush=True)
    check_mutant_targets(ROOT)
    print('PASS mutant targets: every pattern matches exactly once and all selected spans are unique', flush=True)
    for name, path, pattern, replacement, kind in MUTANTS:
        tree = work / name
        copy_tree(tree)
        changed = (tree / path).read_text()
        for one, replacement_one in (pattern if isinstance(pattern, list) else [(pattern, replacement)]):
            changed, count = re.subn(one, replacement_one, changed, count=1)
            if count != 1:
                raise SystemExit(f'mutant {name} no longer matches {path}')
        (tree / path).write_text(changed)
        if run(tree, kind, work, name) == 0:
            raise SystemExit(f'mutant survived: {name}')
        log = work / f'{name}.log'
        if kind == 'lib' and 'test result: FAILED.' not in log.read_text():
            raise SystemExit(f'mutant {name} did not reach the test assertions; see {log}')
        print(f'RED {name}: {why(log)}', flush=True)
        shutil.rmtree(tree)
    print(f'RECORD CONTRACT AND {len(MUTANTS)} MUTANTS OK', flush=True)


if __name__ == '__main__':
    main()
