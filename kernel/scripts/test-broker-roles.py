#!/usr/bin/env python3
"""Every brokered startup role number names exactly one role.

Init writes the roles in user/src/broker.rs (ROLE_*); the platform's runtime
reads them by the names in broker/src/lib.rs (`pub mod role`). merge74 found
two lanes that had each taken roles 28 and 29 (operator service control and
the fsd standby control pair), and nothing failed until a cherry-pick
conflicted. This check refuses:

  * two kernel ROLE_* constants with one number;
  * with --platform, two platform `role::` constants with one number, a
    kernel role the platform does not name, and a kernel role whose number
    differs from the platform's role of the same name (which is also how a
    kernel number held by a different platform role shows up).

--mutants replays the merge74 collision and its neighbours on the real
sources and requires each to be refused. --gate is the composed-tree release
gate: it refuses to report OK unless --platform names the composed platform
tree, so a gate row can never pass on kernel-only uniqueness.
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KERNEL_ROLE = re.compile(r'^pub const ROLE_([A-Z0-9_]+): u8 = (0x[0-9a-fA-F]+|\d+);', re.M)
PLATFORM_ROLE = re.compile(r'^\s*pub const ([A-Z0-9_]+): u8 = (0x[0-9a-fA-F]+|\d+);', re.M)


def kernel_roles(text):
    return [(name, int(value, 0)) for name, value in KERNEL_ROLE.findall(text)]


def platform_roles(text):
    start = text.index('pub mod role {')
    end = text.index('\n}\n', start)
    return [(name, int(value, 0)) for name, value in PLATFORM_ROLE.findall(text[start:end])]


def duplicates(where, roles):
    seen, errors = {}, []
    for name, number in roles:
        if number in seen:
            errors.append(f'{where}: role {number} is both {seen[number]} and {name}')
        else:
            seen[number] = name
    return errors


def check(kernel_text, platform_text=None):
    kernel = kernel_roles(kernel_text)
    if len(kernel) < 20:
        return [f'kernel: parsed only {len(kernel)} ROLE_ constants']
    errors = duplicates('kernel', kernel)
    if platform_text is None:
        return errors
    platform = platform_roles(platform_text)
    errors += duplicates('platform', platform)
    named = dict(platform)
    for name, number in kernel:
        if name not in named:
            errors.append(f'parity: kernel ROLE_{name} has no platform role::{name}')
        elif named[name] != number:
            errors.append(f'parity: kernel ROLE_{name}={number}, platform role::{name}={named[name]}')
    return errors


def replace_once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--platform', type=Path, help='paired platform worktree')
    parser.add_argument('--mutants', action='store_true')
    parser.add_argument('--gate', action='store_true', help='composed-tree gate: --platform is required')
    args = parser.parse_args()
    if args.gate and not args.platform:
        print('FAIL gate: no --platform; kernel/platform parity was not checked')
        return 2
    kernel_text = (ROOT / 'user/src/broker.rs').read_text()
    platform_text = (args.platform / 'broker/src/lib.rs').read_text() if args.platform else None
    errors = check(kernel_text, platform_text)
    for error in errors:
        print('FAIL ' + error)
    if errors:
        return 1
    count = len(kernel_roles(kernel_text))
    print(f'BROKER ROLES OK kernel={count}' + (f' platform={len(platform_roles(platform_text))} parity' if platform_text else ''))
    if not args.mutants:
        return 0
    k_standby = 'pub const ROLE_FS_STANDBY_REQUEST: u8 = 30;'
    mutants = [
        ('kernel-standby-takes-28', replace_once(kernel_text, k_standby, k_standby.replace('30', '28')), platform_text,
         'kernel: role 28 is both SERVICE_REQUESTS and FS_STANDBY_REQUEST'),
        ('kernel-liveness-takes-12', replace_once(kernel_text, 'pub const ROLE_LIVENESS: u8 = 18;', 'pub const ROLE_LIVENESS: u8 = 12;'),
         platform_text, 'kernel: role 12 is both NIC and LIVENESS'),
    ]
    if platform_text:
        p_standby = 'pub const FS_STANDBY_REPLY: u8 = 31;'
        mutants += [
            ('platform-standby-takes-29', kernel_text, replace_once(platform_text, p_standby, p_standby.replace('31', '29')),
             'platform: role 29 is both SERVICE_REPLIES and FS_STANDBY_REPLY'),
            ('platform-net-takes-30', kernel_text,
             replace_once(platform_text, 'pub const NET_REQUESTS: u8 = 26;', 'pub const NET_REQUESTS: u8 = 30;'),
             'platform: role 30 is both NET_REQUESTS and FS_STANDBY_REQUEST'),
            ('kernel-standby-drifts', replace_once(kernel_text, k_standby, k_standby.replace('30', '32')), platform_text,
             'parity: kernel ROLE_FS_STANDBY_REQUEST=32, platform role::FS_STANDBY_REQUEST=30'),
            ('kernel-only-role', kernel_text + '\npub const ROLE_UNNAMED: u8 = 40;\n', platform_text,
             'parity: kernel ROLE_UNNAMED has no platform role::UNNAMED'),
            # Each side unique on its own, but the two disagree on the wire.
            ('platform-standby-drifts', kernel_text,
             replace_once(platform_text, 'pub const FS_STANDBY_REQUEST: u8 = 30;', 'pub const FS_STANDBY_REQUEST: u8 = 32;'),
             'parity: kernel ROLE_FS_STANDBY_REQUEST=30, platform role::FS_STANDBY_REQUEST=32'),
        ]
    for name, kernel, platform, expected in mutants:
        found = check(kernel, platform)
        if expected not in found:
            print(f'FAIL mutant {name} not refused as expected ({expected!r}): {found}')
            return 1
        print(f'RED {name}: {expected}')
    print(f'BROKER ROLES MUTANTS OK {len(mutants)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
