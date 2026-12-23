#!/usr/bin/env python3
"""Replay FSD's startup admission and release binding on a real filesystem."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests/fixtures/fsd_release_entry.rs.in'
TEST = 'mismatched_release_preserves_clean_image_for_matching_boot'


def startup(source, late=False):
    guard_start = (source.index('fn storage_entry_failed(')
                   if 'fn storage_entry_failed(' in source
                   else source.index('fn refuse_unfenced_recovery('))
    main_start = source.index('\nfn main() {', guard_start)
    guard = source[guard_start:main_start]
    main = source[main_start:]
    entry = main[:main.index('    let fsd_generation = ledger.seq;')]
    call = re.search(r'(?m)^    let (admission|\(admission, release\)) = refuse_unfenced_recovery\(', entry)
    if call is None:
        raise ValueError('missing FSD admission call')
    entry = entry[call.start():]
    if call[1] == '(admission, release)':
        # This fixture boots through the served entry, without local recovery.
        entry = '    let local = false;\n' + entry
    binding = '    server.bind_release(&release);'
    before_bind = main[main.index('    let fsd_generation = ledger.seq;'):main.index(binding)]
    select_start = re.compile(r'(?m)^    let release =\s*absd_fsd::release::select\(')
    select_end = '    });\n'
    if late:
        start = select_start.search(guard).start()
        end = guard.index(select_end, start) + len(select_end)
        assert not select_start.search(before_bind)
        before_bind = guard[start:end].replace('&mut fs,', '&mut server.fs,', 1)
        guard = (guard[:start] + guard[end:]).replace(
            '-> (write_guard::Admission, Vec<u8>)', '-> write_guard::Admission'
        ).replace('    (admission, release)\n', '    admission\n')
        entry = entry.replace('let (admission, release) =', 'let admission =')
    selection = select_start.search(before_bind)
    late_select = ''
    if selection:
        start = selection.start()
        late_select = before_bind[start:before_bind.index(select_end, start) + len(select_end)]
    # Exit in the guest, unwind only in this fixture so the same disk can
    # be inspected and booted again. Preserve the production exit status.
    def adapt(text):
        return text.replace('std::process::exit(', 'refuse(')

    statuses = '\n'.join(line for line in source.splitlines() if line.startswith('const ENTRY_'))
    return statuses + '\n' + adapt(guard), adapt(entry), adapt(late_select) + binding


def run(work, name, source, late=False):
    case = work / name
    (case / 'src').mkdir(parents=True)
    guard, entry, bind = startup(source, late)
    fixture = FIXTURE.read_text().replace('@GUARD@', guard).replace('@ENTRY@', entry).replace('@BIND@', bind)
    fixture = fixture.replace('@COMMON@', str(ROOT / 'fsd/tests/common/mod.rs'))
    (case / 'src/lib.rs').write_text(fixture)
    deps = ''.join(f'absd-{name}={{path={json.dumps(str(ROOT / name))}}}\n'
                   for name in ('fs', 'fsd', 'release'))
    manifest = case / 'Cargo.toml'
    manifest.write_text('[package]\nname="fsd-release-entry-test"\nversion="0.1.0"\nedition="2024"\n'
                        '[workspace]\n[dependencies]\n' + deps + '[profile.dev]\ndebug=0\n')
    # The checked-in workspace lock pins the dependencies shared by every variant.
    (case / 'Cargo.lock').write_bytes((ROOT / 'Cargo.lock').read_bytes())
    command = ['cargo', '+1.95.0', 'test', '--offline', '--manifest-path', str(manifest),
               '--target', 'x86_64-unknown-linux-gnu', '--', '--nocapture']
    target = Path(os.environ.get('CARGO_TARGET_DIR', work / 'target')).resolve() / name
    result = subprocess.run(command, env=dict(os.environ, CARGO_TARGET_DIR=str(target), ABSD_RELEASE_ID='a4-test'),
                            text=True, capture_output=True)
    print(result.stderr, end='', flush=True)
    print(result.stdout, end='', flush=True)
    return result


def old_order_refused(result):
    output = result.stdout + result.stderr
    return (result.returncode == 101 and 'test ' + TEST in result.stdout
            and 'test result: FAILED. 0 passed; 1 failed' in result.stdout
            and 'mismatched release changed the guard or ledger' in output
            and re.search(r'left: \(Clean, History .*seq: 1,', output)
            and re.search(r'right: \(Dirty, History .*seq: 2,', output)
            and 'RELEASE REFUSED reason=release_mismatch' in result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--baseline', type=Path, help='exercise an original fsd_server.rs and require the known failure')
    mode.add_argument('--mutants', action='store_true')
    args = parser.parse_args()
    work = args.work.resolve()
    if args.baseline:
        if not old_order_refused(run(work, 'baseline', args.baseline.read_text())):
            raise SystemExit('baseline did not reproduce the refusal with a dirty guard and charged ledger')
        print('BASELINE: release refused, guard Clean -> Dirty, ledger seq 1 -> 2')
        return
    source = (ROOT / 'ssh/src/fsd_server.rs').read_text()
    actual = run(work, 'production', source)
    if (actual.returncode or 'test result: ok. 1 passed' not in actual.stdout
            or 'RELEASE REFUSED reason=release_mismatch' not in actual.stdout):
        raise SystemExit('production release preflight failed')
    if args.mutants:
        if not old_order_refused(run(work, 'late-selection', source, late=True)):
            raise SystemExit('late selection was not rejected for changing the guard and ledger')
        print('MUTANT: release refused, guard Clean -> Dirty, ledger seq 1 -> 2')


if __name__ == '__main__':
    main()
