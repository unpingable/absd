#!/usr/bin/env python3
"""#179 served-image cell: non-PTY discard/recovery and PTY unchanged, over real SSH.

Run on build-host (never development-host) against a served operator image built from the lane head:
  python3 -B -I scripts/paste-discard-native.py --port 2222 --key KEY --known-hosts known_hosts [--host 127.0.0.1] [--user operator]
Prints one literal line per check; the last line is `P179 NATIVE CELL PASS` or `P179 NATIVE CELL FAIL <reason>`.
Exit 0 only on PASS. The local-console check is manual (NATIVE-CHECK-PLAN.md step 4).

Apparatus rules (merge72 diagnosis, merge72-20261122/p179-native/DIAGNOSIS.md):
- sshd starts a shell in /home/operator and an exec at / (ssh/src/main.rs Config::initial_cwd), so every
  marker is an absolute path under --home, both where a session writes it and where an exec lists it, and a
  listing that fails is a FAIL, never an empty set.
- After `input recovered` the terminal keeps input cancelled until the shell re-arms the prompt
  (ssh/terminal/src/tty.rs recover/set_prompt_mode), so the PTY fresh command is sent only after a new
  `absd$ ` that follows the recovery line.
- Line waits match complete lines only (text up to the last newline); prompt waits, which have no newline,
  match the whole buffer (the diag-231 guest-wait rule). Command output is matched with a lookbehind that
  excludes the echoed command, never a leading newline: the non-PTY shell prints `absd$ ` on stdout and the
  PTY writes ESC[?2004l before output."""
import argparse, os, re, select, subprocess, sys, time

MIB = 1 << 20
NAMES = ['p179-refused', 'p179-suffix', 'p179-stale', 'p179-delim', 'p179-wrong', 'p179-ok', 'p179-pty-suffix']


def ssh_base(a, tty):
    return [a.ssh, '-tt' if tty else '-T', '-p', str(a.port), '-i', a.key, '-o', 'UserKnownHostsFile=' + a.known_hosts,
            '-o', 'StrictHostKeyChecking=yes', '-o', 'BatchMode=yes', '-o', 'ServerAliveInterval=0', a.user + '@' + a.host]


def exec_cmd(a, words):
    return subprocess.run(ssh_base(a, False) + [words], capture_output=True, timeout=60)


def wait_for(stream, buf, pattern, seconds, start=0, prompt=False):
    """Read `stream` into buf until `pattern` matches at or after `start`; returns the match or None.
    A line wait (prompt=False) searches only complete lines: buf[:last newline + 1]."""
    rx = re.compile(pattern)
    fd = stream.fileno()
    end = time.monotonic() + seconds

    def search():
        data = bytes(buf)
        if not prompt:
            data = data[:data.rfind(b'\n') + 1]
        return rx.search(data, start)
    while time.monotonic() < end:
        m = search()
        if m:
            return m
        r, _, _ = select.select([fd], [], [], 0.5)
        if r:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf.extend(chunk)
    return search()


def send(proc, data):
    proc.stdin.write(data)
    proc.stdin.flush()


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--port', type=int, default=2222)
    p.add_argument('--key', required=True)
    p.add_argument('--known-hosts', required=True)
    p.add_argument('--host', default='127.0.0.1')
    p.add_argument('--user', default='operator')
    p.add_argument('--home', default='/home/operator', help="absolute directory for every marker (the shell's start dir)")
    p.add_argument('--ssh', default='ssh', help='ssh client (the host self-test passes a stub)')
    a = p.parse_args()
    if not a.home.startswith('/'):
        p.error('--home must be absolute')
    H = a.home.rstrip('/') + '/'
    mk = {n: (H + n).encode() for n in NAMES}
    fails = []

    def check(name, ok, detail=''):
        print(('P179 %s ok' % name) if ok else ('P179 %s FAIL %s' % (name, detail)), flush=True)
        if not ok:
            fails.append(name)

    def listing(what):
        """Names in H by an exec (which starts at /); None if the listing failed."""
        r = exec_cmd(a, 'ls ' + H)
        if r.returncode != 0:
            check(what + '-listing', False, 'ls %s rc=%s %r' % (H, r.returncode, r.stderr[-200:]))
            return None
        return set(r.stdout.decode(errors='replace').split())

    names = listing('clean-start')
    left = None if names is None else names & set(NAMES)
    check('clean-start', left == set(), 'markers present before the cell: %s' % (sorted(left) if left else left))

    # 1. Non-PTY: oversized command, dangerous suffix, stale code-shaped line and a heredoc delimiter in one batch.
    proc = subprocess.Popen(ssh_base(a, False), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = bytearray(), bytearray()
    batch = b"echo '" + b'x' * (MIB + 64) + b"' > " + mk['p179-refused'] + b"\n" + b"echo bad > " + mk['p179-suffix'] + b"\n" + \
        b"0123456789abcdef\necho bad > " + mk['p179-stale'] + b"\ncat <<EOF\nEOF\necho bad > " + mk['p179-delim'] + b"\n"
    send(proc, batch)
    m = wait_for(proc.stderr, err, rb'containing only ([0-9a-f]{16})\r?\n', 180)
    check('nonpty-refusal-shown', b'absd-sh: input exceeds 1 MiB' in err and m is not None, bytes(err[-400:]))
    if m is None:
        proc.kill()
        print('P179 NATIVE CELL FAIL no recovery code shown', flush=True)
        return 1
    code = m.group(1)
    check('nonpty-code-fresh', code != b'0123456789abcdef', code)
    # 2. Wrong and decorated code lines plus a command: all must stay discarded.
    wrong = code[:15] + (b'1' if code[15:] == b'0' else b'0')
    send(proc, wrong + b'\nx' + code + b'\n' + code + b'x\n ' + code + b'\necho bad > ' + mk['p179-wrong'] + b'\n')
    time.sleep(3)
    wait_for(proc.stderr, err, rb'input recovered', 1, m.end())
    check('nonpty-no-recovery-before-code', b'input recovered' not in err[m.end():], bytes(err[-400:]))
    # 3. The correct code, then a harmless command.
    send(proc, code + b'\necho p179-fresh-ok\necho ok > ' + mk['p179-ok'] + b'\nexit 0\n')
    rec = wait_for(proc.stderr, err, rb'input recovered\r?\n', 60, m.end())
    check('nonpty-recovered', rec is not None, bytes(err[-400:]))
    fresh = wait_for(proc.stdout, out, rb'(?<!echo )p179-fresh-ok\r?\n', 60)
    check('nonpty-fresh-command-ran', fresh is not None, bytes(out[-400:]))
    try:
        status = proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        status = 'timeout'
    check('nonpty-session-exit-0', status == 0, status)
    names = listing('nonpty')
    escaped = None if names is None else sorted(names & {'p179-refused', 'p179-suffix', 'p179-stale', 'p179-delim', 'p179-wrong'})
    check('nonpty-no-suffix-effects', escaped == [], escaped)
    check('nonpty-ok-marker', names is not None and 'p179-ok' in names, sorted(names) if names is not None else None)

    # 4. PTY unchanged: an over-long terminal line still uses the terminal's own recovery code.
    proc = subprocess.Popen(ssh_base(a, True), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = bytearray()
    check('pty-prompt', wait_for(proc.stdout, out, rb'absd\$ ', 60, prompt=True) is not None, bytes(out[-200:]))
    send(proc, b'echo ' + b'y' * 70000 + b'\recho bad > ' + mk['p179-pty-suffix'] + b'\r')
    m = wait_for(proc.stdout, out, rb'terminal: type ([0-9a-f]{16}) then Enter', 120)
    check('pty-terminal-recovery-code', m is not None and b'absd-sh: command discarded' not in out, bytes(out[-400:]))
    if m:
        send(proc, m.group(1) + b'\r')
        rec = wait_for(proc.stdout, out, rb'input recovered\r?\n', 60, m.end())
        check('pty-recovered', rec is not None, bytes(out[-300:]))
        pr = wait_for(proc.stdout, out, rb'absd\$ ', 60, rec.end(), prompt=True) if rec else None
        check('pty-fresh-prompt', pr is not None, bytes(out[-300:]))
        if pr:
            send(proc, b'echo p179-pty-ok\r')
        # The lookbehind keeps the echoed command line `echo p179-pty-ok` from matching; the output itself
        # follows ESC[?2004l, not a newline (seen natively on merge73, r1).
        ran = wait_for(proc.stdout, out, rb'(?<!echo )p179-pty-ok\r?\n', 60, pr.end()) if pr else None
        check('pty-fresh-command-ran', ran is not None, bytes(out[-300:]))
    send(proc, b'exit\r')
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
    names = listing('pty')
    check('pty-no-suffix-effect', names is not None and 'p179-pty-suffix' not in names, sorted(names) if names is not None else None)

    r = exec_cmd(a, 'rm -f ' + ' '.join(H + n for n in NAMES))
    names = listing('cleanup')
    check('markers-removed', r.returncode == 0 and names is not None and not (names & set(NAMES)),
          'rm rc=%s left=%s' % (r.returncode, sorted(names & set(NAMES)) if names is not None else None))
    print('P179 NATIVE CELL PASS' if not fails else 'P179 NATIVE CELL FAIL ' + ','.join(fails), flush=True)
    return 0 if not fails else 1


if __name__ == '__main__':
    sys.exit(main())
