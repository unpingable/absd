#!/usr/bin/env python3
"""Host self-test of paste-discard-native.py (#179) against paste-discard-ssh-stub.py: no network, no QEMU.

The fixed cell must PASS all 16 checks against the stub. Four mutants must each be caught:
  m1 no prompt wait after `input recovered` (the merge72 send-before-re-arm failure),
  m2 the exec lists its own cwd (/) instead of the absolute marker directory,
  m3 a failed listing is read as an empty set (caught only by the listing rc check),
  m4 the run-1 output patterns, which require a newline before the output (the merge73 run-1 failure).
Echo-only control: with a PTY that echoes `echo p179-pty-ok` but writes no output, the fixed cell must FAIL
pty-fresh-command-ran, and mutant m5 (the merge72 pattern, without the `(?<!echo )` lookbehind) must wrongly
pass it, which shows the lookbehind is what rejects the echo.
Line waits must also match complete lines only, and prompt waits an unterminated prompt."""
import concurrent.futures
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
CELL = HERE / 'paste-discard-native.py'
STUB = HERE / 'paste-discard-ssh-stub.py'
spec = importlib.util.spec_from_file_location('paste_discard_native', CELL)
cell = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cell)

MUTANTS = {
    'm1-no-prompt-wait': (r"pr = wait_for(proc.stdout, out, rb'absd\$ ', 60, rec.end(), prompt=True) if rec else None", 'pr = rec'),
    'm2-relative-listing': ("r = exec_cmd(a, 'ls ' + H)", "r = exec_cmd(a, 'ls')"),
    'm3-listing-rc-ignored': ('if r.returncode != 0:', 'if False:'),
    'm4-newline-before-output': ("rb'(?<!echo )p179-pty-ok", r"rb'\np179-pty-ok"),
    'm5-echo-matches': ("rb'(?<!echo )p179-pty-ok", "rb'p179-pty-ok"),
}


def fresh_root(work, home=True):
    root = Path(tempfile.mkdtemp(dir=work, prefix='root.'))
    for d in ('bin', 'etc', 'tmp', 'var', 'share', 'home/operator' if home else 'home'):
        (root / d).mkdir(parents=True)
    return root


def run_cell(script, root, echo_only=False):
    env = dict(os.environ, P179_STUB_ROOT=str(root), P179_STUB_PTY_ECHO_ONLY='1' if echo_only else '0')
    argv = [sys.executable, '-B', '-I', str(script), '--port', '1', '--key', os.devnull,
            '--known-hosts', os.devnull, '--ssh', str(STUB)]
    r = subprocess.run(argv, env=env, capture_output=True, timeout=600)
    return r.returncode, r.stdout.decode(errors='replace').splitlines()


def stub_exec_starts_at_root(work):
    """The stub's own model: an exec starts at / (ssh/src/main.rs Config::initial_cwd)."""
    root = fresh_root(work)
    r = subprocess.run([str(STUB), '-T', 'operator@stub', 'ls'], env=dict(os.environ, P179_STUB_ROOT=str(root)),
                       capture_output=True, timeout=60)
    assert r.returncode == 0 and r.stdout.split() == [b'bin/', b'etc/', b'home/', b'share/', b'tmp/', b'var/'], r


def wait_complete_lines():
    def feed(parts):
        r, w = os.pipe()

        def go():
            for p in parts:
                os.write(w, p)
                time.sleep(0.4)
            os.close(w)
        threading.Thread(target=go, daemon=True).start()
        return os.fdopen(r, 'rb')
    buf = bytearray()
    m = cell.wait_for(feed([b'tick=25', b'4\n']), buf, rb'tick=(\d+)', 5)
    assert m and m.group(1) == b'254', 'a line wait must not read a value split across writes early: %r' % m
    buf = bytearray()
    m = cell.wait_for(feed([b'recovered\r\n\x1b[?2004habsd$ ']), buf, rb'absd\$ ', 5, prompt=True)
    assert m, 'a prompt wait must match an unterminated prompt'
    buf = bytearray(b'absd$ old\r\n')
    m = cell.wait_for(feed([b'x\r\n']), buf, rb'absd\$ ', 2, start=11, prompt=True)
    assert m is None, 'the start offset must exclude an earlier prompt'


def main():
    failures = []

    def expect(name, ok, detail=''):
        print('SELFTEST %s %s' % (name, 'ok' if ok else 'FAIL ' + str(detail)), flush=True)
        if not ok:
            failures.append(name)

    with tempfile.TemporaryDirectory(prefix='paste-discard-native.') as work:
        work = Path(work)
        source = CELL.read_text()
        scripts = {}
        for name, (old, new) in MUTANTS.items():
            assert source.count(old) == 1, 'mutation site not unique: %r' % old
            scripts[name] = work / (name + '.py')
            scripts[name].write_text(source.replace(old, new))
        jobs = {
            'fixed': (CELL, fresh_root(work)),
            'fixed-no-home': (CELL, fresh_root(work, home=False)),
            'm1-no-prompt-wait': (scripts['m1-no-prompt-wait'], fresh_root(work)),
            'm2-relative-listing': (scripts['m2-relative-listing'], fresh_root(work)),
            'm3-listing-rc-ignored': (scripts['m3-listing-rc-ignored'], fresh_root(work, home=False)),
            'm4-newline-before-output': (scripts['m4-newline-before-output'], fresh_root(work)),
            'fixed-echo-only': (CELL, fresh_root(work), True),
            'm5-echo-matches': (scripts['m5-echo-matches'], fresh_root(work), True),
        }
        with concurrent.futures.ThreadPoolExecutor(len(jobs)) as pool:
            futures = {name: pool.submit(run_cell, *job) for name, job in jobs.items()}
            stub_exec_starts_at_root(work)
            expect('stub-exec-at-root', True)
            wait_complete_lines()
            expect('wait-complete-lines', True)
            done = {name: f.result() for name, f in futures.items()}

    rc, lines = done['fixed']
    want = ['P179 pty-fresh-prompt ok', 'P179 pty-fresh-command-ran ok', 'P179 nonpty-ok-marker ok',
            'P179 markers-removed ok', 'P179 NATIVE CELL PASS']
    ok_lines = [x for x in lines if x.endswith(' ok')]
    expect('fixed', rc == 0 and all(w in lines for w in want) and len(ok_lines) == 16, (rc, lines))

    rc, lines = done['fixed-no-home']
    expect('fixed-no-home', rc == 1 and any(x.startswith('P179 clean-start-listing FAIL') for x in lines), (rc, lines))

    rc, lines = done['m1-no-prompt-wait']
    expect('m1-no-prompt-wait', rc == 1 and 'P179 NATIVE CELL FAIL pty-fresh-command-ran' in lines, (rc, lines))

    rc, lines = done['m2-relative-listing']
    expect('m2-relative-listing', rc == 1 and
           "P179 nonpty-ok-marker FAIL ['bin/', 'etc/', 'home/', 'share/', 'tmp/', 'var/']" in lines, (rc, lines))

    # The mutant passes clean-start vacuously where the fixed cell reports the failed listing.
    rc, lines = done['m3-listing-rc-ignored']
    expect('m3-listing-rc-ignored', 'P179 clean-start ok' in lines and
           not any('-listing FAIL' in x for x in lines), (rc, lines))

    rc, lines = done['m4-newline-before-output']
    expect('m4-newline-before-output', rc == 1 and 'P179 NATIVE CELL FAIL pty-fresh-command-ran' in lines, (rc, lines))

    # Echo-only PTY: the echoed command alone must not count as the command having run.
    rc, lines = done['fixed-echo-only']
    expect('fixed-echo-only', rc == 1 and 'P179 NATIVE CELL FAIL pty-fresh-command-ran' in lines, (rc, lines))

    # The merge72 pattern matches the echo and passes the same case: the lookbehind is what rejects it.
    rc, lines = done['m5-echo-matches']
    expect('m5-echo-matches', rc == 0 and 'P179 pty-fresh-command-ran ok' in lines, (rc, lines))

    print('SELFTEST %s' % ('ALL OK' if not failures else 'FAILED ' + ','.join(failures)), flush=True)
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
