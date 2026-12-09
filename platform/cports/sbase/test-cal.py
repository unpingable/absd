"""Run the staged calendar against fixed calendar properties and option controls."""
from pathlib import Path
import subprocess
import sys


program = Path(sys.argv[1]).resolve(strict=True)


def calendar(*arguments):
    result = subprocess.run([program, *arguments], capture_output=True, timeout=5)
    assert result.returncode == 0 and not result.stderr, result
    return result.stdout.splitlines()


def days(rows):
    return [int(word) for row in rows[2:] for word in row.split()]


leap = calendar("2", "2000")
assert leap[0].strip() == b"February 2000"
assert leap[1].split() == [b"Su", b"Mo", b"Tu", b"We", b"Th", b"Fr", b"Sa"]
assert days(leap) == list(range(1, 30))
assert days(calendar("2", "1900")) == list(range(1, 29))
assert days(calendar("9", "1752")) == [1, 2, *range(14, 31)]
assert calendar("-m", "2", "2000")[1].split() == [b"Mo", b"Tu", b"We", b"Th", b"Fr", b"Sa", b"Su"]
year_boundary = calendar("-n", "2", "-c", "1", "12", "2000")
assert len(year_boundary) == 16
assert year_boundary[0].strip() == b"December 2000" and year_boundary[8].strip() == b"January 2001"

for arguments in (("-c", "0", "2", "2000"), ("13", "2000")):
    result = subprocess.run([program, *arguments], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=2)
    assert result.returncode == 1 and result.stderr, result

print("SBASE CAL HOST OK: leap years, historical cutover, weekday order, year boundary and option refusals")
