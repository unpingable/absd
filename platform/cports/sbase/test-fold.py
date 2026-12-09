"""Exercise the pinned folder's output and forward progress at narrow widths."""
from pathlib import Path
import subprocess
import sys
import tempfile


program = Path(sys.argv[1]).resolve(strict=True)


def run(args, data):
    # A non-progressing upstream build emits unbounded output. Keep that output
    # out of memory and cap the runtime even in the regression control.
    with tempfile.TemporaryFile() as output:
        result = subprocess.run([program, *args], input=data, stdout=output,
                                stderr=subprocess.PIPE, timeout=1)
        output.seek(0)
        return result.returncode, output.read(256), result.stderr


cases = (
    (['-w', '8'], b'\tX\n', b'\t\nX\n'),
    (['-w', '8'], b'a\tX\n', b'a\t\nX\n'),
    (['-w', '4'], b'a\tX\n', b'a\n\t\nX\n'),
    (['-b', '-w', '1'], 'éx\n'.encode(), 'é\nx\n'.encode()),
    (['-b', '-w', '2'], 'aéx\n'.encode(), 'a\né\nx\n'.encode()),
    (['-w', '2'], 'aéx\n'.encode(), 'aé\nx\n'.encode()),
    (['-s', '-w', '6'], b'abc defg\n', b'abc \ndefg\n'),
    (['-w', '3'], b'abcdef', b'abc\ndef'),
    (['-b', '-w', '2'], 'aé'.encode(), 'a\né'.encode()),
    (['-b', '-s', '-w', '2'], 'aé'.encode(), 'a\né'.encode()),
    (['-b', '-s', '-w', '4'], 'ab éz\n'.encode(), 'ab \néz\n'.encode()),
    (['-s', '-w', '4'], b'a b\tz\n', b'a \nb\n\t\nz\n'),
    (['-s', '-w', '4'], b'a b\t', b'a \nb\n\t'),
    (['-w', '2'], b'ab\bcd\n', b'ab\bc\nd\n'),
    (['-w', '2'], b'ab\rcdE\n', b'ab\rcd\nE\n'),
)

wrong = []
for args, data, expected in cases:
    actual = run(args, data)
    if actual != (0, expected, b''):
        wrong.append((args, data, expected, actual))
assert not wrong, wrong

with tempfile.TemporaryDirectory(prefix='sbase-fold-') as directory:
    source = Path(directory) / 'text'
    source.write_bytes(b'abcde\n')
    assert run(['-w', '3', source], b'ignored') == (0, b'abc\nde\n', b'')

status, output, error = run(['-w', '0'], b'abc\n')
assert status != 0 and not output and error
print('SBASE FOLD HOST OK: narrow tabs, complete UTF-8, word folds, files and invalid width')
