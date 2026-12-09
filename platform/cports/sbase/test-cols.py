"""Exercise the sbase cols reference through the collection recipe."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def check(argv, data=b'', *, output=b'', status=0, diagnostic=None, width=None):
    env = os.environ.copy()
    env.pop('COLUMNS', None)
    if width is not None:
        env['COLUMNS'] = width
    result = subprocess.run([sys.argv[1], *argv], input=data, capture_output=True, env=env, timeout=2)
    assert result.returncode == status, result
    assert result.stdout == output, result
    if diagnostic is None:
        assert not result.stderr, result
    else:
        assert diagnostic in result.stderr, result


with tempfile.TemporaryDirectory(prefix='cols-reference-') as directory:
    root = Path(directory)
    first = root / 'first'
    other = root / 'other'
    first.write_bytes(b'a\nbb\n')
    other.write_bytes(b'c\ndd')
    lines = first.read_bytes() + other.read_bytes()
    check(['-c', '5'], lines, output=b'a  c\nbb dd\n')
    check(['-c', '5', str(first), str(other)], output=b'a  c\nbb dd\n')
    check(['-c', '5'], b'a\nb\nc\nd\n', output=b'a c\nb d\n')
    check(['-c', '5'], b'a\nb\nc\nd\ne\n', output=b'a c e\nb d\n')
    check([str(first), '-'], other.read_bytes(), output=b'a  bb c  dd\n', width='11')
    check(['-c', '2'], 'é\nλ\n'.encode(), output='é\nλ\n'.encode(), width='99')
    check(['-c', '1'], b'wide\nx\n', output=b'wide\nx\n')
    check([], b'a\nbb\n', width='14', output=b'a  bb\n')
    check(['-c', '5'], b'', output=b'')
    check(['-c', '0'], status=1, diagnostic=b'0')
    check(['-c'], status=1, diagnostic=b'usage')
    check([], status=1, diagnostic=b'0', width='0')
    check(['-c', '5', str(root / 'missing'), str(first)], output=b'a  bb\n', status=1, diagnostic=b'missing')
    check(['-c', '9223372036854775807'], b'\n\n', output=b' \n')
print('cols: 14 cases passed')
