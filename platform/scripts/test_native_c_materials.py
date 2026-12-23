#!/usr/bin/env python3
"""Exercise real native-C pins without mocks or a guest.

Usage: python3 -I scripts/test_native_c_materials.py SUCCESSOR RETIRED_ABI1
Large toolchain artifacts stay in lane custody, outside the source repository.
"""
import argparse
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_c


def refused(root, materials, member):
    try:
        native_c.files(root, materials)
    except native_c.Refused as error:
        expected = f'{member}: pinned native C digest mismatch'
        assert str(error) == expected, (expected, str(error))
    else:
        raise AssertionError(f'retired ABI-1 materials admitted: {member}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('successor', type=Path)
    parser.add_argument('retired_abi1', type=Path)
    parser.add_argument('--kit', type=Path, help='current C kit whose libabs.a must reach the image')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    successor = args.successor.resolve(strict=True)
    retired = args.retired_abi1.resolve(strict=True)
    assert successor != retired
    # This fails against the former PINS: the real ABI-1 set was admitted.
    refused(root, retired, 'relink/BUILT-FROM')
    print('RETIRED ABI-1 SET REFUSED')
    installed = dict(native_c.files(root, successor))
    assert installed['/share/absd-clang/BUILT-FROM'] == native_c.public_receipt((successor / 'relink/BUILT-FROM').read_bytes())
    for tool in ('cc1-fe-o0', 'llc', 'lld'):
        assert installed['/share/absd-clang/bin/' + tool] == (successor / f'relink/bin/{tool}.stripped').read_bytes()
    print(f'ABI-2 MATERIALS ADMITTED files={len(installed)}')
    if args.kit is not None:
        current = (args.kit / 'lib/libabs.a').resolve(strict=True).read_bytes()
        assert installed['/share/absd-clang/lib/libabs.a'] == current, \
            'installed native C libabs.a differs from the current C kit'
        receipt = (args.kit / 'BUILT-FROM').resolve(strict=True).read_text()
        fields = dict(line.split(' ', 1) for line in receipt.splitlines() if ' ' in line)
        installed_receipt = installed['/share/absd-clang/KIT-BUILT-FROM'].decode()
        import hashlib, subprocess
        assert fields['commit'] == subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        listing = subprocess.check_output(['git', 'ls-tree', '-r', '-z', 'HEAD'], cwd=root)
        data = b''.join(entry + b'\0' for entry in listing.split(b'\0') if entry
                        and entry.partition(b'\t')[2] != b'provenance/native-c-release-eligible.tsv')
        assert f"platform-ls-tree-sha256 {hashlib.sha256(data).hexdigest()}\n" in installed_receipt
        assert 'dirty no\n' in installed_receipt
        assert f"lib/libabs.a {fields['lib/libabs.a']}\n" in installed_receipt
        assert '/data/' not in installed_receipt
        print('CURRENT C KIT LIBABS AND RECEIPT ADMITTED')
    with tempfile.TemporaryDirectory(prefix='absd-native-c-materials-') as directory:
        mixed = Path(directory)
        for member in native_c.PINS:
            dest = mixed / member
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.symlink_to(successor / member)
        # Keep the other four members current: each stale member independently
        # fails the production loader, including stale in-guest link libraries.
        for member in native_c.PINS:
            dest = mixed / member
            dest.unlink()
            dest.symlink_to(retired / member)
            refused(root, mixed, member)
            print(f'RETIRED MEMBER REFUSED {member}')
            dest.unlink()
            dest.symlink_to(successor / member)
    print('NATIVE C REAL MATERIALS OK checks=7')


if __name__ == '__main__':
    main()
