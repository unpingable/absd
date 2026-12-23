#!/usr/bin/env python3
"""Typed bytes dropped while terminal input is cancelled are reported.

After Ctrl-C, or after a paste recovery's "input recovered", the line
discipline keeps input cancelled until the shell pauses and rearms its prompt.
Bytes typed in that window are dropped and counted. When input resumes the
terminal shows "terminal: discarded N bytes typed while input was cancelled;
enter them again" once, ahead of the prompt. A count still pending when the
session ends is shown before the session's end (and logged); a connection
that ends without an orderly end logs it.

Always: a source-structure check that every cancellation lift goes through
lift_cancellation, every cancelled-drop branch counts, and every caller that
can lift a cancellation, replace a terminal or end a session reports the
count. Then the terminal, sshd connection and local-console tests for the
notice. With --mutants: each mutant on a private copy must fail the structure
check or a test. Host only; never launches a VM.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TTY = 'ssh/terminal/src/tty.rs'
CONN = 'ssh/src/conn.rs'
LOCAL = 'served-core/src/local_console.rs'
CARGO = ['cargo', '+1.95.0', 'test', '--offline', '--locked', '--release',
         '--target', 'x86_64-unknown-linux-gnu']
TERMINAL_FILTER = 'cancellation_notice_tests'
CONN_FILTERS = ['controlled_shell_rearm_reports_input_dropped_while_cancelled_ahead_of_the_prompt',
                'uncontrolled_shell_resume_reports_the_same_batch_tail_it_dropped',
                'a_count_pending_at_session_end_is_shown_before_eof_and_only_once',
                'cancellation_notice_follows_pending_stdout_and_precedes_the_prompt']
LOCAL_FILTERS = ['local_rearm_shows_the_dropped_typeahead_once_after_output_and_before_the_prompt',
                'local_source_refusal_replacement_carries_and_shows_the_count',
                'local_rearm_replacement_carries_and_shows_the_count',
                'local_session_end_reports_a_pending_count_before_the_end_notice']

MUTANTS = [
    ('dropped-uncounted', TTY,
     '                    if self.cancelled { self.ignored = self.ignored.saturating_add(1); }\n', ''),
    ('lift-forgets-count', TTY,
     '        self.ignored_notice = self.ignored_notice.saturating_add(core::mem::take(&mut self.ignored));\n',
     '        self.ignored = 0;\n'),
    ('resume-bypasses-lift', TTY,
     '        if self.refused { return; }\n        self.lift_cancellation();\n',
     '        if self.refused { return; }\n        self.cancelled = false;\n        self.cancel_paused = false;\n'),
    ('refusal-recounts', TTY,
     '        self.discarded = core::mem::take(&mut self.ignored);\n', '        self.discarded = 0;\n'),
    ('no-input-fallback', TTY,
     '        // anything this batch echoes.\n        self.cancellation_notice(echo);\n',
     '        // anything this batch echoes.\n'),
    ('shown-twice', TTY,
     '        let count = core::mem::take(&mut self.ignored_notice);\n', '        let count = self.ignored_notice;\n'),
    ('replacement-loses-latched', TTY,
     '        core::mem::take(&mut self.ignored).saturating_add(core::mem::take(&mut self.ignored_notice))\n',
     '        core::mem::take(&mut self.ignored_notice)\n'),
    ('conn-rearm-silent', CONN,
     '                    tty.cancellation_notice(&mut s.echo);\n', ''),
    ('conn-resume-silent', CONN,
     # merge74: #234's pending-start cancel now follows the notice; the mutation (drop the notice) is unchanged.
     '        tty.cancellation_notice(&mut self.echo);\n        if event.interrupt && self.exit.is_none() && self.child.is_none() && self.pending.is_some() {',
     '        if event.interrupt && self.exit.is_none() && self.child.is_none() && self.pending.is_some() {'),
    ('decoded-refusal-uncounted', TTY,
     '                if self.refused { self.discarded = self.discarded.saturating_add(1); }\n', '                if self.refused {}\n'),
    ('session-end-silent', TTY,
     '        let count = self.take_cancellation_count();\n        if count != 0 {\n            echo.extend_from_slice(format!(\n                "terminal: discarded {count} byte{} typed while input was cancelled; the session ended',
     '        let count = self.take_cancellation_count();\n        if count == u64::MAX {\n            echo.extend_from_slice(format!(\n                "terminal: discarded {count} byte{} typed while input was cancelled; the session ended'),
    ('conn-end-not-called', CONN, '        s.end_cancellation_notice(&self.log_prefix);\n', ''),
    ('conn-drop-not-logged', CONN, '            let count = tty.take_cancellation_count();\n', '            let count = 0u64; let _ = &tty;\n'),
    ('local-rearm-silent', LOCAL, '                        session.terminal.cancellation_notice(&mut foreground_echo);\n', ''),
    # reset_plain_lines now carries the count for both callers. Discard it
    # after the reset to exercise each recovery path independently.
    ('local-mode4-carry-lost', LOCAL,
     '                            session.wake_pending = false;\n'
     '                            session.terminal.reset_plain_lines();\n',
     '                            session.wake_pending = false;\n'
     '                            session.terminal.reset_plain_lines();\n'
     '                            let _ = session.terminal.take_cancellation_count();\n'),
    ('local-rearm-carry-lost', LOCAL,
     '                                session.terminal.reset_plain_lines();\n'
     '                            }\n',
     '                                session.terminal.reset_plain_lines();\n'
     '                                let _ = session.terminal.take_cancellation_count();\n'
     '                            }\n'),
    ('local-end-silent', LOCAL, '            if cancelled != 0 {\n                self.emit(b"\\r\\n");', '            if cancelled == u64::MAX {\n                self.emit(b"\\r\\n");'),
]


def block(text, start):
    """The brace-balanced block opened by the first '{' at or after start."""
    at = text.index('{', start) + 1
    depth = 1
    while depth:
        depth += (text[at] == '{') - (text[at] == '}')
        at += 1
    return text[start:at]


def production(text):
    # Test modules follow production code in these files.
    cut = text.find('\n#[cfg(test)]\nmod ')
    return text if cut < 0 else text[:cut]


def structure(root):
    """Every lift and drop path counts; every owner reports. Exits on failure."""
    problems = []
    tty = production((root / TTY).read_text())
    lift = block(tty, tty.index('fn lift_cancellation('))
    if tty.count('self.cancelled = false') != 1 or 'self.cancelled = false' not in lift:
        problems.append('a cancellation is lifted outside lift_cancellation')
    if 'core::mem::take(&mut self.ignored)' not in lift:
        problems.append('lift_cancellation does not move the count to the notice')
    body = block(tty, tty.index('    pub fn input(&mut self, data: &[u8]'))
    for m in re.finditer(r'\n\s*if [^\n{]*self\.cancelled[^\n{]*\{', body):
        branch = block(body, m.start() + 1)
        if 'self.ignored = self.ignored.saturating_add(1)' not in branch:
            problems.append('an input() branch drops cancelled bytes uncounted: ' + m.group(0).strip())
    if not re.search(r'if self\.refused \|\| self\.cancelled \|\| self\.discard_partial \{\s*let ev = self\.input\(&data\[at\.\.\]',
                     block(tty, tty.index('    pub fn key_input<'))):
        problems.append('key_input drops cancelled bytes without input() counting them')
    for owner in (CONN, LOCAL):
        text = production((root / owner).read_text())
        lines = text.splitlines()
        for i, line in enumerate(lines):
            if 'set_prompt_mode(' in line and 'set_prompt_mode(0)' not in line and 'fn set_prompt_mode' not in line:
                if not any('cancellation_notice(' in l for l in lines[i + 1:i + 4]):
                    problems.append(f'{owner}:{i + 1}: a rearm without the notice')
            if re.search(r'terminal = LineDiscipline::', line) and 'fn clear_input' not in ''.join(lines[max(0, i - 8):i]):
                if not ('take_cancellation_count' in lines[i - 1] and 'restore_cancellation_count' in lines[i + 1]):
                    problems.append(f'{owner}:{i + 1}: a terminal replacement drops its count')
    conn = production((root / CONN).read_text())
    terminal_input = block(conn, conn.index('    fn terminal_input('))
    notice = terminal_input.find('tty.cancellation_notice(&mut self.echo);')
    if notice < 0 or terminal_input.count('resume_application_input()') != conn.count('resume_application_input()') \
            or terminal_input.rfind('resume_application_input()') > notice:
        problems.append('conn.rs: a resume_application_input caller does not show the notice')
    end = conn.find('s.end_cancellation_notice(&self.log_prefix);')
    if end < 0 or end > conn.find('// End of session: EOF, exit-status, close'):
        problems.append('conn.rs: the orderly end does not report a pending count before EOF')
    if 'take_cancellation_count' not in block(conn, conn.index('impl<C: SessionChild> Drop for Connection<C>')):
        problems.append('conn.rs: a connection dropped without an orderly end loses its count')
    local = production((root / LOCAL).read_text())
    ending = block(local, local.index('    fn end_session('))
    if not (0 <= ending.find('session_end_notice(') < ending.find('s.clear_input();')):
        problems.append('local_console.rs: end_session clears input before reporting the count')
    if problems:
        sys.exit('STRUCTURE: ' + '; '.join(problems))


def cargo(cwd, target, filters, log):
    env = {k: v for k, v in os.environ.items() if k != 'RUSTFLAGS'}
    env['CARGO_TARGET_DIR'] = str(target)
    ok = True
    for name in filters:
        r = subprocess.run(CARGO + [name], cwd=cwd, env=env, capture_output=True, text=True, timeout=1800)
        log.append(r.stdout + r.stderr)
        # A filter that matches no test must not pass vacuously.
        passed = sum(int(n) for n in re.findall(r'test result: \w+\. (\d+) passed', r.stdout))
        if r.returncode == 0 and passed == 0:
            sys.exit(f'NO TEST RAN for {name} in {cwd}')
        ok &= r.returncode == 0 and passed > 0
        if r.returncode != 0 and 'panicked' not in r.stdout and 'test result: FAILED' not in r.stdout:
            # A build failure proves nothing about the mutant.
            sys.exit(f'BUILD FAILED, not a test failure ({name}):\n' + (r.stdout + r.stderr)[-3000:])
    return ok


def shadow(root, temp):
    """Keep all mutation targets private, including the shared local console."""
    for name in ('ssh', 'served-core'):
        shutil.copytree(root / name, temp / name, symlinks=True,
                        ignore=shutil.ignore_patterns('target', 'tree'))
    (temp / 'tree').mkdir()
    for entry in (root / 'tree').iterdir():
        # Both workspaces must compile the private terminal, including mutants.
        target = temp / 'ssh/terminal' if entry.name == 'terminal' else entry.resolve(strict=True)
        (temp / 'tree' / entry.name).symlink_to(target)
    for entry in root.iterdir():
        if entry.name not in ('ssh', 'served-core', 'tree', '.git'):
            (temp / entry.name).symlink_to(entry)



def run(root, target_base):
    structure(root)
    log = []
    ok = cargo(root / 'ssh/terminal', target_base / 'terminal', [TERMINAL_FILTER], log)
    ok &= cargo(root / 'ssh', target_base / 'ssh', CONN_FILTERS, log)
    ok &= cargo(root / 'served-core', target_base / 'served-core', LOCAL_FILTERS, log)
    return ok, log


def mutants(target_base, behaviour_only=False, only=None):
    target_base.mkdir(parents=True, exist_ok=True)
    if not (ROOT / 'tree/sunset').exists():
        sys.exit('stage served first (scripts/stage-served.sh and scripts/stage-utils.sh)')
    with tempfile.TemporaryDirectory(prefix='absd-cancel-notice-') as t, tempfile.TemporaryDirectory(dir=target_base.resolve()) as build:
        shadow(ROOT, Path(t))
        ok, log = run(Path(t), Path(build))
        if not ok:
            sys.exit('BASELINE FAILED in the shadow copy:\n' + '\n'.join(log)[-3000:])
    print('BASELINE ok in the shadow copy', flush=True)
    failed = False
    for name, path, old, new in MUTANTS:
        if only and name not in only:
            continue
        with tempfile.TemporaryDirectory(prefix='absd-cancel-notice-') as t, tempfile.TemporaryDirectory(dir=target_base.resolve()) as build:
            temp = Path(t)
            shadow(ROOT, temp)
            text = (temp / path).read_text()
            assert text.count(old) == 1, (name, text.count(old))
            (temp / path).write_text(text.replace(old, new))
            log = []
            r = subprocess.run([sys.executable, '-I', __file__, '--structure-only', str(temp)],
                               capture_output=True, text=True)
            if r.returncode != 0 and not behaviour_only:
                ok = False
                log.append(r.stdout + r.stderr)
            elif path == TTY:
                ok = cargo(temp / 'ssh/terminal', Path(build), [TERMINAL_FILTER], log)
            elif path == LOCAL:
                ok = cargo(temp / 'served-core', Path(build), LOCAL_FILTERS, log)
            else:
                ok = cargo(temp / 'ssh', Path(build), CONN_FILTERS, log)
            failed |= ok
            lines = '\n'.join(log).splitlines()
            reason = next((l.strip() for l in lines if 'panicked at' in l or l.startswith('STRUCTURE')), '')
            print(('SURVIVED ' if ok else 'RED ') + name + (': ' + reason[:160] if reason and not ok else ''), flush=True)
    print('CANCELLATION NOTICE MUTANTS ' + ('FAILED' if failed else 'OK'))
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mutants', action='store_true')
    parser.add_argument('--target-dir', type=Path, default=ROOT / 'target/cancellation-notice')
    parser.add_argument('--structure-only', type=Path, metavar='ROOT')
    parser.add_argument('--behaviour-only', action='store_true',
                        help='with --mutants: judge each mutant by the tests alone')
    parser.add_argument('--only', action='append', help='with --mutants: run just this mutant')
    args = parser.parse_args()
    if args.structure_only:
        structure(args.structure_only)
        return
    if args.mutants:
        sys.exit(mutants(args.target_dir, args.behaviour_only, args.only))
    ok, log = run(ROOT, args.target_dir)
    if not ok:
        print('\n'.join(log)[-4000:])
        sys.exit('CANCELLATION NOTICE FAILED')
    print('PASS dropped typeahead is counted and shown once when cancellation lifts')


if __name__ == '__main__':
    main()
