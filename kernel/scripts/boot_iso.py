#!/usr/bin/env python3
"""Ordinary GRUB ISO creation with bound boot and full-debug kernel artifacts."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from boot_kernel import Refused, inspect, need, prepare, sha, verify


def sidecars(iso, name='absd-kernel'):
    label = 'kernel' if name == 'absd-kernel' else name.removeprefix('absd-')
    return Path(str(iso) + f'.{label}.debug'), Path(str(iso) + f'.{label}.json')


def stage(tree, staged):
    """Private copy of the input tree; the caller's staging is never mutated."""
    def link_or_copy(source, target):
        try:
            os.link(source, target)  # read-only grafts; the kernel is replaced, not written
        except OSError:
            shutil.copy2(source, target)
    shutil.copytree(tree, staged, symlinks=True, copy_function=link_or_copy)


def build(tree, iso):
    tree, iso = Path(tree), Path(iso)
    need(tree.is_dir() and not tree.is_symlink(), 'missing or symlink ISO tree')
    need(not iso.resolve().is_relative_to(tree.resolve()), 'ISO output is inside its own input tree')
    iso.parent.mkdir(parents=True, exist_ok=True)
    kernels = [tree / 'boot' / name for name in ('absd-kernel', 'absd-suite-kernel')
               if (tree / 'boot' / name).exists()]
    need(bool(kernels), 'ISO has no canonical kernel')
    for boot in kernels:
        need(not boot.is_symlink(), 'boot ELF symlink refused')
    with tempfile.TemporaryDirectory(prefix='.absd-iso-', dir=iso.parent) as temp:
        staged = Path(temp) / 'tree'
        stage(tree, staged)
        for boot in kernels:
            target = staged / 'boot' / boot.name
            debug, manifest = sidecars(iso, boot.name)
            if manifest.is_file() and debug.is_file():
                record = json.loads(manifest.read_text())
                if record.get('boot', {}).get('sha256') == sha(boot.read_bytes()):
                    verify(debug, boot, manifest)
                    continue
            # Every ordinary recipe copies the original compiler output into staging.
            # An already stripped/unbound input is not a replacement debug artifact.
            _, _, sections = inspect(boot)
            names = {section['name'] for section in sections}
            need('.debug_info' in names and '.symtab' in names,
                 'staged kernel lacks full DWARF/symbols and has no matching bound debug artifact')
            original = Path(temp) / f'{boot.name}.original.elf'
            shutil.copy2(boot, original)
            prepare(original, target, debug, manifest)
        subprocess.run(['grub-mkrescue', '-o', str(iso), str(staged)], check=True)
    return {boot.name: tuple(map(str, sidecars(iso, boot.name))) for boot in kernels}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-o', '--output', type=Path, required=True)
    parser.add_argument('tree', type=Path)
    args = parser.parse_args()
    artifacts = build(args.tree, args.output)
    print('BOOT ISO OK ' + json.dumps(artifacts, sort_keys=True))


if __name__ == '__main__':
    try: main()
    except (Refused, OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit('boot ISO refused: ' + str(error)) from None
