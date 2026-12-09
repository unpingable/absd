#!/usr/bin/env python3
"""The kernel fixture admits the crash-record roles the user fixture spawns.

The #231 crash actors (user/src/bin/smp_user.rs, CRASH_ROLES) were added
above every mode's max_role, and the kernel's role bound refused them: the
plain smp-user-test boot panicked after case 4, and the preemptive mode's
fault count omitted their six faults. Source check: both sides name the
same roles, both kernel role gates go through known_role, the fault
count includes them, and each pair runs one actor per CPU in every mode.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def check(user, kernel):
    u = re.search(r'const CRASH_ROLES: core::ops::Range<u64> = (\d+)\.\.(\d+);', user)
    k = re.search(r'const CRASH_ROLES: core::ops::RangeInclusive<u64> = (\d+)\.\.=(\d+);', kernel)
    if not u or not k:
        return 'CRASH_ROLES not found'
    if (int(u[1]), int(u[2]) - 1) != (int(k[1]), int(k[2])):
        return 'user and kernel crash roles differ'
    if 'role <= max_role() || (crate::smp_bench::mode() == 0 && CRASH_ROLES.contains(&role))' not in kernel:
        return 'known_role does not admit the crash roles'
    if 'assert!(known_role(role), "unknown AP fixture placement");' not in kernel:
        return 'placement gate bypasses known_role'
    if '!known_role(fixture(slot).role)' not in kernel:
        return 'test-call gate bypasses known_role'
    if 'stats() }.faults, 49 + crash);' not in kernel:
        return 'preemptive fault count omits the crash actors'
    crash = kernel.find('} else if CRASH_ROLES.contains(&role) {')
    modern = kernel.find('} else if (crate::modern_smp::enabled() && role >= 56)')
    if crash < 0 or modern < 0 or crash > modern:
        return 'crash roles are not placed by parity before the scheduler-mode rule'
    if 'require(cpu() == start.arg & 1, "crash actor placement")?;\n        crash_sentinel::run(' not in user:
        return 'a crash actor does not check its CPU before the fault'
    if re.search(r'role\s*(<=|>)\s*max_role\(\)', kernel.replace('role <= max_role() || (crate', '')):
        return 'a role gate compares against max_role alone'
    return None


def main():
    user = (ROOT / 'user/src/bin/smp_user.rs').read_text()
    kernel = (ROOT / 'src/smp_user.rs').read_text()
    error = check(user, kernel)
    if error:
        sys.exit(f'test-smp-user-roles: {error}')
    if '--mutants' in sys.argv:
        mutants = [
            (user, kernel.replace('230..=235', '230..=233')),
            (user.replace('230..236', '230..238'), kernel),
            (user, kernel.replace('assert!(known_role(role)', 'assert!(role <= max_role()')),
            (user, kernel.replace('!known_role(fixture(slot).role)', 'fixture(slot).role > max_role()')),
            (user, kernel.replace('.faults, 49 + crash);', '.faults, 49);')),
            (user, kernel.replace('} else if CRASH_ROLES.contains(&role) {', '} else if false {')),
            (user.replace('require(cpu() == start.arg & 1, "crash actor placement")?;', ''), kernel),
            (user, kernel.replace(' || (crate::smp_bench::mode() == 0 && CRASH_ROLES.contains(&role))', '')),
        ]
        for index, (u, k) in enumerate(mutants):
            assert (u, k) != (user, kernel), index
            if check(u, k) is None:
                sys.exit(f'test-smp-user-roles: mutant {index} survived')
        print(f'SMP USER ROLES MUTANTS OK killed={len(mutants)}/{len(mutants)}')
    print('SMP USER ROLES OK')


main()
