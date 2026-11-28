#!/usr/bin/env python3
"""Host-only stand-in for `ssh` to the served image, for paste-discard-native.py's self-test (test-paste-discard-native.py). No network, no guest.

It models only what the cell depends on, from the platform sources:
- cwd: a shell (no command) starts in /home/operator, an exec at / (ssh/src/main.rs Config::initial_cwd).
- non-PTY absd-sh #179: a line over 1 MiB is refused with a fresh 16-hex code on stderr; every later line is
  discarded until a line equal to the code, then `absd-sh: discarded N further bytes; input recovered`
  (sh/src/lib.rs). Exit status from `exit N`.
- PTY: prompt `absd$ `; a line over 65536 bytes gets the terminal's own code; after the code line the
  terminal prints `input recovered` and drops (no echo) every byte until the shell re-arms the prompt
  (ssh/terminal/src/tty.rs recover / set_prompt_mode). The re-arm is delayed by P179_STUB_REARM seconds.
- Output framing seen natively on merge73: the non-PTY shell prints `absd$ ` on stdout; the PTY writes
  ESC[?2004l right before command output and ESC[?2004h before each prompt.
- It writes the recovery lines in two pieces with a pause, so a wait that matches partial lines can be seen.
- P179_STUB_PTY_ECHO_ONLY=1: the PTY still echoes each typed line but runs no command and writes no output
  (an echo-only terminal), so a pattern that matches the echoed command is seen to pass wrongly.
The fake guest root is $P179_STUB_ROOT. Supported shell words: echo [> path], exit N, cat <<EOF ... EOF.
Supported exec words: ls [dir], rm -f paths."""
import os, re, secrets, sys, time

ROOT = os.environ['P179_STUB_ROOT']
REARM = float(os.environ.get('P179_STUB_REARM', '1.0'))
ECHO_ONLY = os.environ.get('P179_STUB_PTY_ECHO_ONLY') == '1'
HOME = '/home/operator'


def host(path, cwd):
    full = os.path.normpath(os.path.join(cwd, path))
    return ROOT + full


def run_line(line, cwd, out):
    words = line.strip()
    m = re.fullmatch(r'echo (.*?)(?: > (\S+))?', words)
    if m:
        text = m.group(1).strip("'") + '\n'
        if m.group(2):
            with open(host(m.group(2), cwd), 'w') as f:
                f.write(text)
        else:
            out(text.encode())
        return None
    m = re.fullmatch(r'exit (\d+)', words)
    if m:
        return int(m.group(1))
    return None


def slow(fd, data):
    """Write in two pieces with a pause, splitting inside the line."""
    k = max(1, len(data) // 2)
    os.write(fd, data[:k])
    time.sleep(0.3)
    os.write(fd, data[k:])


def do_exec(cmd):
    cwd = '/'
    w = cmd.split()
    if w[0] == 'ls':
        d = host(w[1] if len(w) > 1 else '.', cwd)
        try:
            names = sorted(os.listdir(d))
        except OSError as e:
            sys.stderr.write('ls: %s\n' % e)
            return 1
        sys.stdout.write(''.join(n + ('/' if os.path.isdir(os.path.join(d, n)) else '') + '\n' for n in names))
        return 0
    if w[:2] == ['rm', '-f']:
        for pth in w[2:]:
            try:
                os.unlink(host(pth, cwd))
            except FileNotFoundError:
                pass
        return 0
    sys.stderr.write('stub: unsupported exec %r\n' % cmd)
    return 127


def nonpty_shell():
    cwd = HOME
    rd = sys.stdin.buffer
    out = lambda b: (sys.stdout.buffer.write(b), sys.stdout.buffer.flush())
    code, discarded, heredoc = None, 0, None
    for raw in rd:
        line = raw.rstrip(b'\n')
        if code is not None:
            if line == code:
                slow(2, b'absd-sh: discarded %d further bytes; input recovered\n' % discarded)
                code, discarded = None, 0
            else:
                discarded += len(raw)
            continue
        if len(raw) > (1 << 20):
            code = secrets.token_hex(8).encode()
            os.write(2, b'absd-sh: input exceeds 1 MiB\n')
            slow(2, b'absd-sh: command discarded; later input is discarded until you send a line containing only ' + code + b'\n')
            continue
        text = line.decode(errors='replace')
        if heredoc is not None:
            if text == heredoc:
                heredoc = None
            continue
        m = re.fullmatch(r'cat <<(\w+)', text)
        if m:
            heredoc = m.group(1)
            continue
        out(b'absd$ ')  # the non-PTY shell writes its prompt to stdout, no newline (seen natively 11-21)
        st = run_line(text, cwd, out)
        if st is not None:
            return st
    return 2 if code is not None else 0


def pty_shell():
    import select
    fd_in, fd_out = 0, 1
    os.write(fd_out, b'\x1b[?2004habsd$ ')
    state, line, code, rearm_at = 'normal', bytearray(), None, 0.0
    while True:
        if state == 'cancelled' and time.monotonic() >= rearm_at:
            os.write(fd_out, b'\x1b[?2004h\x1b[?2004l\x1b[?2004habsd$ ')
            state = 'normal'
        r, _, _ = select.select([fd_in], [], [], 0.05)
        if not r:
            continue
        data = os.read(fd_in, 65536)
        if not data:
            return 0
        for b in data:
            if state == 'cancelled':
                continue  # dropped without echo until the prompt re-arms
            if state == 'stale':
                if b == 13:
                    if bytes(line) == code:
                        slow(fd_out, b'\x1b[?2004l\r\nterminal: discarded at least 4513 terminal bytes; input recovered\r\n')
                        state, rearm_at = 'cancelled', time.monotonic() + REARM
                    line = bytearray()
                else:
                    line.append(b)
                continue
            if b == 13:
                os.write(fd_out, b'\r\n\x1b[?2004l')  # bracketed paste off, then output (seen natively 11-21)
                text = line.decode(errors='replace')
                line = bytearray()
                if text.strip() == 'exit':
                    return 0
                if not ECHO_ONLY:
                    run_line(text, HOME, lambda t: os.write(fd_out, t.replace(b'\n', b'\r\n')))
                os.write(fd_out, b'\x1b[?2004habsd$ ')
                continue
            line.append(b)
            os.write(fd_out, bytes([b]))
            if len(line) > 65536:
                code = secrets.token_hex(8).encode()
                os.write(fd_out, b'\r\nterminal: input line exceeds 65536 bytes; input discarded; recovery required\r\n')
                slow(fd_out, b'terminal: type ' + code + b' then Enter to discard stale input and recover\r\n')
                state, line = 'stale', bytearray()


def main():
    a = sys.argv[1:]
    tty = '-tt' in a
    i = 0
    rest = []
    while i < len(a):
        if a[i] in ('-p', '-i', '-o'):
            i += 2
            continue
        if a[i] in ('-T', '-tt'):
            i += 1
            continue
        rest = a[i:]
        break
    cmd = ' '.join(rest[1:])
    if cmd:
        return do_exec(cmd)
    return pty_shell() if tty else nonpty_shell()


if __name__ == '__main__':
    sys.exit(main())
