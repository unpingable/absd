"""Offline rehearsal of a clean A-only installation. Never publish the clone."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


def digest(file):
    file.seek(0)
    return hashlib.file_digest(file, 'sha256').hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def exercise(args, root, clone, publish, releases):
    """The trusted operator-supplied adapter owns VM isolation and shutdown."""
    source, target = releases
    for action, release in [('stage', source), ('activate', target), ('rollback', source)]:
        step = argparse.Namespace(**vars(args))
        step.disk, step.action = clone, action
        print(f'Rehearsal: {action} on disposable copy', flush=True)
        publish(step)
        step.action = 'check'
        require(publish(step).startswith(f'verified {release} '), 'unexpected selection')
        if action == 'stage':
            continue
        directory = root/action
        directory.mkdir(mode=0o700)
        receipt = directory/'result.json'
        before = clone.lstat()
        subprocess.run([args.boot_check.resolve(), clone, release, receipt],
                       cwd=directory, check=True)
        after = clone.lstat()
        require(os.path.samestat(before, after) and after.st_nlink == 1
                and before.st_size == after.st_size, 'clone identity changed during boot')
        require(receipt.is_file() and not receipt.is_symlink() and
                receipt.stat().st_size <= 4096, 'missing or invalid boot result')
        observed = json.loads(receipt.read_text())
        require(isinstance(observed, dict) and observed.get('release') == release,
                'running release mismatch')
        for item in ('isolated', 'configuration', 'authority', 'application', 'data', 'shutdown'):
            require(observed.get(item) is True, f'{release}: {item} not established')
        require(publish(step).startswith(f'verified {release} '), 'selection changed at boot')
        print(f'{release}: isolated boot, configuration, authority, application, data and shutdown passed')


def rehearse(args, publish, releases):
    path = args.disk.absolute()
    original = path.lstat()
    require(stat.S_ISREG(original.st_mode) and original.st_nlink == 1 and
            original.st_uid == os.getuid(), 'need an owned standalone raw file')
    with path.open('r+b') as disk:
        fcntl.flock(disk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.lockf(disk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(original, os.fstat(disk.fileno())), 'source changed on open')
        pin = digest(disk)
        try:
            with tempfile.TemporaryDirectory(dir=path.parent, prefix='.absd-rehearse-') as tmp:
                root = Path(tmp)
                clone = root/'trial.raw'
                subprocess.run(['cp', '--reflink=auto', '--sparse=always', '--', path, clone],
                               check=True)
                clone.chmod(0o600)
                with clone.open('rb') as copied:
                    require(digest(copied) == pin, 'copy mismatch')
                exercise(args, root, clone, publish, releases)
        finally:
            same = digest(disk) == pin
            now = path.lstat()
            require(same and os.path.samestat(original, now)
                    and original.st_ctime_ns == now.st_ctime_ns,
                    'original changed during rehearsal, result invalid')
            print(f'Original installation unchanged SHA-256 {pin}')
    print('Update and rollback passed on the disposable copy only.')
