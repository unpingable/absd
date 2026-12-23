#!/usr/bin/env python3
"""Bounded host controls for userland/patch; never compiles or runs an ABSD
artifact. Builds patch.c and the adapted userland/diff/diff.c with sanitizers
and checks what the fixture cases in userland/cases.tsv cannot express:
seeded diff -> patch round trips (forward and -R, with and without final
newlines), a symlink target, a multi-file patch where one file fails, the
input size bound, --dry-run leaving the tree unchanged, and that no
.patch-XXXXXX temporary survives success or failure."""
import argparse, os, pathlib, random, shutil, stat, subprocess, tempfile

p = argparse.ArgumentParser()
p.add_argument('--out', required=True)
p.add_argument('--seed', type=int, default=20261116)
p.add_argument('--rounds', type=int, default=300)
a = p.parse_args()
out = pathlib.Path(a.out).resolve()
if out.exists() and any(out.iterdir()):
    raise SystemExit('patch test: --out must be absent or empty')
out.mkdir(parents=True, exist_ok=True)
here = pathlib.Path(__file__).resolve().parent
checks = 0
# LeakSanitizer requires ptrace; the controls exercise ASan and UBSan.
sanitizer_env = {'ASAN_OPTIONS': 'detect_leaks=0', 'PATH': os.environ.get('PATH', '/usr/bin:/bin')}


def compile(name, source):
    exe = out / name
    subprocess.run(['gcc', '-std=c11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                    '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                    str(source), '-o', str(exe)], check=True, timeout=60)
    return exe


PATCH = compile('patch', here / 'patch.c')
DIFF = compile('diff', here.parent / 'diff' / 'diff.c')


def run(args, cwd, stdin=b'', stage=None):
    global checks
    env = sanitizer_env.copy()
    if stage is not None:
        env['ABSD_PATCH_STAGE'] = os.fspath(stage)
    r = subprocess.run([str(PATCH), *args], cwd=cwd, input=stdin, capture_output=True, timeout=20, env=env)
    assert b'runtime error' not in r.stderr and b'AddressSanitizer' not in r.stderr, r.stderr
    checks += 1
    return r


def snapshot(d):
    return {str(f.relative_to(d)): (f.is_symlink(), f.read_bytes() if f.is_file() and not f.is_symlink() else os.readlink(f) if f.is_symlink() else None)
            for f in sorted(d.rglob('*'))}


def fresh(name):
    d = out / name
    d.mkdir()
    return d


def make_diff(d, old, new):
    (d / 'old').mkdir(exist_ok=True)
    (d / 'new').mkdir(exist_ok=True)
    (d / 'old' / 'f.txt').write_bytes(old)
    (d / 'new' / 'f.txt').write_bytes(new)
    r = subprocess.run([str(DIFF), '-u', 'old/f.txt', 'new/f.txt'], cwd=d, capture_output=True, timeout=20, env=sanitizer_env)
    assert not r.stderr, r
    assert r.returncode in (0, 1), r
    return r.returncode, r.stdout


def random_text(rng, words):
    n = rng.randint(0, 30)
    body = b''.join(rng.choice(words) + b'\n' for _ in range(n))
    if body and rng.random() < 0.25:
        body = body[:-1]          # no final newline
    return body


def mutate(rng, text, words):
    lines = text.split(b'\n')
    for _ in range(rng.randint(1, 4)):
        op = rng.random()
        i = rng.randint(0, len(lines))
        if op < 0.4:
            lines.insert(i, rng.choice(words))
        elif op < 0.7 and lines:
            del lines[min(i, len(lines) - 1)]
        elif lines:
            lines[min(i, len(lines) - 1)] = rng.choice(words)
    return b'\n'.join(lines)


# 1. Round trips with our own diff.
rng = random.Random(a.seed)
words = [b'int x;', b'}', b'{', b'return 0;', b'', b'/* c */', b'a', b'b', b'c', b'x = y;']
trips = 0
for k in range(a.rounds):
    old = random_text(rng, words)
    new = mutate(rng, old, words)
    if b'\x00' in old + new:
        continue
    d = fresh(f'trip{k}')
    status, patch = make_diff(d, old, new)
    if status == 0:
        continue
    (d / 'f.txt').write_bytes(old)
    (d / 'p.diff').write_bytes(patch)
    r = run(['-s', '-i', 'p.diff'], d)
    assert r.returncode == 0, (old, new, patch, r)
    assert (d / 'f.txt').read_bytes() == new, (old, new, patch)
    r = run(['-s', '-R', '-i', 'p.diff'], d)
    assert r.returncode == 0 and (d / 'f.txt').read_bytes() == old, (old, new, patch, r)
    assert not list(d.glob('.patch-*'))
    shutil.rmtree(d)
    trips += 1
assert trips > a.rounds // 2, trips

# 2. A symlink target is refused and neither the link nor its target changes.
d = fresh('symlink')
(d / 'real.txt').write_bytes(b'a\n')
(d / 'link.txt').symlink_to('real.txt')
(d / 'p.diff').write_bytes(b'--- a/link.txt\n+++ b/link.txt\n@@ -1 +1 @@\n-a\n+b\n')
before = snapshot(d)
r = run(['-p1', '-i', 'p.diff'], d)
assert r.returncode == 2 and b'not a regular file' in r.stderr, r
assert snapshot(d) == before

# 3. Multi-file: the failing file is untouched, the other applies; status 1.
d = fresh('multi')
(d / 'one.txt').write_bytes(b'a\nb\nc\n')
(d / 'two.txt').write_bytes(b'x\ny\nz\n')
(d / 'p.diff').write_bytes(b'--- a/one.txt\n+++ b/one.txt\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n'
                           b'--- a/two.txt\n+++ b/two.txt\n@@ -1,3 +1,3 @@\n x\n-NOPE\n+Y\n z\n')
r = run(['-p1', '-i', 'p.diff'], d)
assert r.returncode == 1, r
assert (d / 'one.txt').read_bytes() == b'a\nB\nc\n' and (d / 'two.txt').read_bytes() == b'x\ny\nz\n'
assert not list(d.glob('.patch-*'))

# 4. A malformed later file stops everything before the first write.
d = fresh('malformed-late')
(d / 'one.txt').write_bytes(b'a\nb\nc\n')
(d / 'p.diff').write_bytes(b'--- a/one.txt\n+++ b/one.txt\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n'
                           b'--- a/two.txt\n+++ b/../two.txt\n@@ -1 +1 @@\n-x\n+y\n')
before = snapshot(d)
r = run(['-p1', '-i', 'p.diff'], d)
assert r.returncode == 2 and snapshot(d) == before, r

# 5. Size bound on the patch input.
d = fresh('size')
(d / 'big.diff').write_bytes(b'x' * ((4 << 20) + 1))
r = run(['-i', 'big.diff'], d)
assert r.returncode == 2 and b'larger than' in r.stderr, r

# 6. --dry-run changes nothing for create, delete and modify together.
d = fresh('dry')
(d / 'mod.txt').write_bytes(b'a\nb\n')
(d / 'del.txt').write_bytes(b'q\n')
(d / 'p.diff').write_bytes(b'--- a/mod.txt\n+++ b/mod.txt\n@@ -1,2 +1,2 @@\n a\n-b\n+B\n'
                           b'--- a/del.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-q\n'
                           b'--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+n\n')
before = snapshot(d)
r = run(['-p1', '--dry-run', '-i', 'p.diff'], d)
assert r.returncode == 0 and snapshot(d) == before, r
r = run(['-p1', '-i', 'p.diff'], d)
assert r.returncode == 0, r
assert (d / 'mod.txt').read_bytes() == b'a\nB\n' and not (d / 'del.txt').exists() and (d / 'new.txt').read_bytes() == b'n\n'

# 7. Hunks out of order fail (single forward pass), file untouched.
d = fresh('order')
(d / 'f.txt').write_bytes(b''.join(b'%d\n' % i for i in range(1, 21)))
(d / 'p.diff').write_bytes(b'--- a/f.txt\n+++ b/f.txt\n'
                           b'@@ -15,3 +15,3 @@\n 14\n-15\n+X\n 16\n'
                           b'@@ -2,3 +2,3 @@\n 1\n-2\n+Y\n 3\n')
before = snapshot(d)
r = run(['-p1', '-i', 'p.diff'], d)
assert r.returncode == 1 and snapshot(d) == before, r

# 8. A no-newline marker on a line that is not last in the result is refused.
d = fresh('noeol-interior')
(d / 'f.txt').write_bytes(b'a\nb\nc\n')
(d / 'p.diff').write_bytes(b'--- a/f.txt\n+++ b/f.txt\n@@ -1,2 +1,2 @@\n a\n-b\n+B\n\\ No newline at end of file\n')
before = snapshot(d)
r = run(['-p1', '-i', 'p.diff'], d)
assert r.returncode == 1 and snapshot(d) == before, r

# 9. Two names for one file (a hard link) are refused before any write.
d = fresh('hardlink')
(d / 'f.txt').write_bytes(b'a\nb\n')
os.link(d / 'f.txt', d / 'g.txt')
(d / 'p.diff').write_bytes(b'--- f.txt\n+++ f.txt\n@@ -1 +1 @@\n-a\n+A\n'
                           b'--- g.txt\n+++ g.txt\n@@ -2 +2 @@\n-b\n+B\n')
before = snapshot(d)
r = run(['-p0', '-i', 'p.diff'], d)
assert r.returncode == 2 and b'same file' in r.stderr and snapshot(d) == before, r

# 10. An explicit stage is absolute and private, and validation precedes writes.
d = fresh('private-stage')
target = d / 'f.txt'
target.write_bytes(b'a\n')
target.chmod(0o640)
stage = fresh('scratch')
stage.chmod(0o700)
link = d / 'link'
link.symlink_to(stage, target_is_directory=True)
patch = b'--- f.txt\n+++ f.txt\n@@ -1 +1 @@\n-a\n+b\n'
before = snapshot(d)
shared = fresh('shared')
shared.chmod(0o755)
for invalid in ('', '.', d / 'absent', link, str(link) + '/', target, shared, '/' + 's' * 4096):
    r = run(['-d', str(d)], out, patch, stage=invalid)
    assert r.returncode == 2 and b'ABSD_PATCH_STAGE' in r.stderr, (invalid, r)
    assert snapshot(d) == before and not list(stage.iterdir()) and not list(shared.iterdir()), invalid

r = run(['-d', str(d)], out, patch, stage=stage)
assert r.returncode == 0 and target.read_bytes() == b'b\n', r
assert stat.S_IMODE(target.stat().st_mode) == 0o640
assert not list(stage.iterdir()) and not list(d.glob('.patch-*'))

# A stage on a different device must cause the real rename to fail, with no
# fallback in the target directory and no leftover in the stage.
for other in (pathlib.Path('/dev/shm'), pathlib.Path('/tmp')):
    if other.is_dir() and os.access(other, os.W_OK | os.X_OK) and other.stat().st_dev != d.stat().st_dev:
        with tempfile.TemporaryDirectory(prefix='patch-test-', dir=other) as foreign:
            before = snapshot(d)
            r = run(['-R'], d, patch, stage=foreign)
            assert r.returncode == 2 and b'cannot replace' in r.stderr, r
            assert snapshot(d) == before and not list(pathlib.Path(foreign).iterdir())
        break
else:
    print('PATCH HOST CONTROL SKIP cross-device stage: no second writable filesystem')

# A target lookup that fails for any reason but absence is reported as that
# error, never as "cannot find" and never as a creation.
d = fresh('lookup-error')
(d / 'plain').write_bytes(b'not a directory\n')
for body in (b'--- a/plain/x\n+++ b/plain/x\n@@ -1 +1 @@\n-a\n+b\n',
             b'--- /dev/null\n+++ b/plain/x\n@@ -0,0 +1 @@\n+b\n'):
    before = snapshot(d)
    r = run(['-p1'], d, body)
    assert r.returncode == 2 and b'plain/x: Not a directory' in r.stderr and b'cannot find' not in r.stderr, r
    assert snapshot(d) == before, r
# The same error on a later target refuses the whole patch in preflight: the
# first target, which would apply, is not written.
d = fresh('lookup-error-preflight')
(d / 'plain').write_bytes(b'not a directory\n')
(d / 'ok').write_bytes(b'a\n')
before = snapshot(d)
r = run(['-p1'], d, b'--- a/ok\n+++ b/ok\n@@ -1 +1 @@\n-a\n+b\n--- a/plain/x\n+++ b/plain/x\n@@ -1 +1 @@\n-a\n+b\n')
assert r.returncode == 2 and b'plain/x: Not a directory' in r.stderr and not r.stdout, r
assert snapshot(d) == before, r
d = fresh('lookup-missing')
r = run([], d, b'--- a/gone\n+++ b/gone\n@@ -1 +1 @@\n-a\n+b\n')
assert r.returncode == 1 and b'cannot find "gone"' in r.stderr, r

print(f'PATCH HOST CONTROLS OK checks={checks} round_trips={trips} seed={a.seed}')
