"""Exercise the maintained sbase mktemp against actual host files."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


program = Path(sys.argv[1]).resolve(strict=True)
env = {key: value for key, value in os.environ.items() if key != "TMPDIR"}


def run(*arguments, environment=env):
    return subprocess.run([program, *arguments], env=environment, capture_output=True, timeout=10)


with tempfile.TemporaryDirectory(prefix="sbase-mktemp-") as directory:
    private = Path(directory)
    template = "build.XXXXXXXXXX"
    first = run("-p", private, template)
    second = run("-p", private, template)
    for result in (first, second):
        assert result.returncode == 0 and not result.stderr, result
    files = [Path(os.fsdecode(result.stdout.rstrip(b"\n"))) for result in (first, second)]
    assert files[0] != files[1]
    for file in files:
        assert file.parent == private and file.name.startswith("build.")
        assert file.is_file() and stat.S_IMODE(file.stat().st_mode) == 0o600
        assert file.read_bytes() == b""

    result = run("-d", "-p", private, template)
    assert result.returncode == 0 and not result.stderr, result
    created = Path(os.fsdecode(result.stdout.rstrip(b"\n")))
    assert created.parent == private and created.name.startswith("build.")
    assert created.is_dir() and stat.S_IMODE(created.stat().st_mode) == 0o700
    assert not list(created.iterdir())

    before = sorted(private.iterdir())
    failed = run("-p", private / "missing", template)
    assert failed.returncode == 1 and not failed.stdout and failed.stderr, failed
    assert sorted(private.iterdir()) == before
    for options in ("-u", "-du"):
        dry = run(options, "-p", private, template)
        assert dry.returncode == 0 and not dry.stderr, dry
        candidate = Path(os.fsdecode(dry.stdout.rstrip(b"\n")))
        assert candidate.parent == private and candidate.name.startswith("build.")
        assert not candidate.exists() and sorted(private.iterdir()) == before

    refusal = private / "cleanup-refusal.so"
    subprocess.run(["gcc", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-x", "c", "-", "-o", refusal],
                   input=b"""#include <errno.h>
int rmdir(const char *path) { (void)path; errno = EACCES; return -1; }
int unlink(const char *path) { (void)path; errno = EACCES; return -1; }
""", check=True, timeout=15)
    failed_cleanup = private / "failed-cleanup"
    failed_cleanup.mkdir()
    fault_environment = dict(env, LD_PRELOAD=str(refusal), LC_ALL="C")
    for option, operation in (("-u", b"unlink"), ("-du", b"rmdir")):
        loud = run(option, "-p", failed_cleanup, template, environment=fault_environment)
        assert loud.returncode == 1 and not loud.stdout, loud
        assert b": " + operation + b" " in loud.stderr and loud.stderr.rstrip().endswith(b"Permission denied"), loud
        quiet = run("-q", option, "-p", failed_cleanup, template, environment=fault_environment)
        assert quiet.returncode == 1 and not quiet.stdout and not quiet.stderr, quiet
    leftovers = list(failed_cleanup.iterdir())
    assert len(leftovers) == 4 and sum(path.is_dir() for path in leftovers) == 2

print("SBASE MKTEMP HOST OK: files, directory, missing parent, dry cleanup, quiet and nonquiet cleanup refusals")
