#!/usr/bin/env python3
"""Actual runtime cwd/plan code and FSD dispatcher, with finite host transport."""
import argparse
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def item(source, marker):
    start = source.index(marker)
    at = source.index('{', start)
    depth, end = 1, at + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


# Counterfactuals: each restores a wrong ordering or channel use, and the
# fixture must then fail. (name, file, anchor, replacement); a list of pairs
# applies several. "process" is runtime/src/process.rs, "fsd" runtime/src/fsd.rs.
COUNTERFACTUALS = [
    # The child's cwd judged by the parent's local view, not the child's.
    ('parent', 'process', [(
        '    let kind = match accounted_plan {\n'
        '        Some(plan) => crate::fsd::child_cwd_kind(plan, directory),\n'
        '        None => crate::fsd::planned_child_cwd_kind(directory),\n'
        '    }\n',
        '    let kind = None::<Result<absd_fs::Kind, i64>>\n')]),
    # A refused spawn leaves the one-shot policy armed for a later spawn.
    ('stale-policy', 'process', [('    crate::fsd::cancel_next_child();\n', '')]),
    # 9e4dae24: the cwd checked only after the plan derived its channel.
    ('late-cwd', 'process', [
        ('validate_child_cwd(accounted_plan.as_ref(), &child_cwd, request.cwd_length != 0 &&',
         'validate_child_cwd(accounted_plan.as_ref(), &child_cwd, false &&'),
        ('    let plan = match accounted_plan{Some(plan)=>plan,None=>crate::fsd::plan_child()?};\n',
         '    let plan = match accounted_plan{Some(plan)=>plan,None=>crate::fsd::plan_child()?};\n'
         '    if let Err(code) = validate_child_cwd(Some(&plan), &child_cwd, request.cwd_length != 0 && !matches!(plan, crate::fsd::Plan::Escrow(_))) {\n'
         '        crate::fsd::child_failed(&plan);\n'
         '        return Err(code);\n'
         '    }\n')]),
    # 39a1ac47: the own-channel STAT on the short child budget.
    ('short-own-budget', 'fsd', [(
        'stat_kind_from(call(Frame::request(op::STAT).bytes(path)))',
        'stat_kind_on(state.own.unwrap(), path)')]),
    # 39a1ac47's budget fixed, but the own channel asked although lent.
    ('unguarded-lent-own', 'fsd', [(
        'stat_kind_from(call(Frame::request(op::STAT).bytes(path)))',
        'stat_kind_from(exchange_within(state.own.unwrap(), Frame::request(op::STAT).bytes(path).into(), None))')]),
]


def fixture_for(process, fsd_path):
    server = (ROOT / 'ssh/src/fsd_server.rs').read_text()
    storage = (ROOT / 'runtime/src/storage.rs').read_text()
    ssh = (ROOT / 'served/src/absd.rs').read_text()
    host = (ROOT / 'src/sh_host.rs').read_text()
    command_begin = host.find('            let narrowed_mounts =')
    if command_begin < 0:
        command_begin = host.index('            let mut command = Command::new(&stage.program);')
    command_end = host.index('            if let Some(size) = absd_runtime::terminal::size()', command_begin)
    # The /bin/rg stdin marker (W3) follows env_clear inside this span; it is not cwd code.
    rg = host.find('            if stage.program == "/bin/rg" {', command_begin, command_end)
    if rg >= 0:
        command_end = rg
    check = process.index('    validate_child_cwd(accounted_plan.as_ref(),')
    check_end = process.index('\n', check) + 1
    begin = process.index('    let plan = match accounted_plan')
    end = process.index('    let channel_ends = plan.ends();', begin)
    cwd_begin = process.index('let child_cwd =')
    staged_spawn = process.index('crate::staged_image::spawn(&mut image,&mut staging)', begin)
    # The explicit cwd is checked before the plan derives a channel.
    assert cwd_begin < check < begin < staged_spawn
    assert 'stat_kind' not in process[cwd_begin:begin]
    # 7737b8c91 appends the enrollment file only while enrollment is pending.
    # This fixture exercises the ordinary, already enrolled control mounts.
    control_begin = server.index('    let mut control = vec![')
    control_end = server.index('    if write_guard::enrollment_pending', control_begin)
    fixture = (ROOT / 'scripts/fixtures/spawn-cwd.rs').read_text()
    fixture = fixture.replace('#[path = "@ROOT@/runtime/src/fsd.rs"]', f'#[path = "{fsd_path}"]')
    replacements = {
        '@ROOT@': str(ROOT),
        # The wrapper's start-pipe wait (F3) names these constants.
        '@NOTDIR@': '\n'.join(re.search(rf'(?:pub )?const {name}[^;]+;', process)[0] for name in
                              ('SPAWN_NOT_A_DIRECTORY', 'SPAWN_SESSION_START_BUSY', 'START_RETRY_TICKS', 'START_RETRY_LIMIT')),
        '@CONTROL@': server[control_begin:control_end].replace('#[cfg(feature="ssh")]', ''),
        '@SESSION@': item(ssh, 'fn session_mounts('),
        '@STAT@': item(storage, 'pub(crate) fn stat_kind('),
        '@ERRNO@': item(storage, 'fn errno('),
        '@VALIDATE@': item(process, 'fn validate_child_cwd('),
        '@WRAPPER@': item(process, 'pub unsafe extern "C" fn __absd_std_process_spawn_image('),
        '@DIAGNOSTICS@': re.search(r'^static OMIT_DIAGNOSTICS_NEXT[^;]+;', process, re.M)[0]
        + '\n' + item(process, 'pub(crate) fn take_diagnostics_for_child('),
        '@CWDCHECK@': process[check:check_end],
        '@PREPARE@': process[begin:end],
        '@SH_COMMAND@': host[command_begin:command_end],
    }
    for key, value in replacements.items():
        fixture = fixture.replace(key, value)
    return fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--counterfactual', choices=[c[0] for c in COUNTERFACTUALS],
                        help='run only this counterfactual (expected to fail)')
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    production = {'process': (ROOT / 'runtime/src/process.rs').read_text(),
                  'fsd': (ROOT / 'runtime/src/fsd.rs').read_text()}

    # Reuse the existing host dependency set/lock. Only our fixture and target
    # directory are mutable; there is no network or product staging.
    manifest = (ROOT / 'tests/Cargo.toml').read_text()
    manifest = manifest[:manifest.index('[[test]]')]
    manifest = manifest.replace('path = "../src/health_observation.rs"',
                                f'path = "{ROOT}/src/health_observation.rs"')
    manifest = manifest.replace('path = "../target/absd-utils-source"',
                                f'path = "{ROOT}/target/absd-utils-source"')
    for name in ['fs', 'fsd', 'release']:
        manifest = manifest.replace(f'path = "../{name}"', f'path = "{ROOT}/{name}"')
    manifest += '\n[[bin]]\nname="spawn-cwd"\npath="main.rs"\n'
    (work / 'Cargo.toml').write_text(manifest)
    (work / 'Cargo.lock').write_bytes((ROOT / 'tests/Cargo.lock').read_bytes())
    env = {**os.environ, 'CARGO_TARGET_DIR': str(work / 'target'),
           'CARGO_PROFILE_DEV_DEBUG': '0', 'CARGO_INCREMENTAL': '0'}
    for key in ['RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER',
                'RUSTC_WORKSPACE_WRAPPER']:
        env.pop(key, None)

    def run(sources, log=None):
        fsd_path = ROOT / 'runtime/src/fsd.rs'
        if sources['fsd'] != production['fsd']:
            fsd_path = work / 'counterfactual-fsd.rs'
            # Its sibling modules stay where they are.
            fsd_path.write_text(re.sub(r'#\[path = "([^"/]+\.rs)"\]',
                                       lambda m: f'#[path = "{ROOT}/runtime/src/{m[1]}"]', sources['fsd']))
        (work / 'main.rs').write_text(fixture_for(sources['process'], fsd_path))
        command = ['cargo', '+1.95.0', 'run', '--manifest-path', str(work / 'Cargo.toml'),
                   '--target', 'x86_64-unknown-linux-gnu', '--offline', '--locked', '-j2',
                   '--bin', 'spawn-cwd']
        if log is None:
            return subprocess.run(command, cwd=ROOT, env=env).returncode, ''
        result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
        log.write_text(result.stdout + result.stderr)
        return result.returncode, result.stdout + result.stderr

    selected = [c for c in COUNTERFACTUALS if args.counterfactual in (None, c[0])]
    if args.counterfactual is None:
        code, _ = run(production)
        if code:
            raise SystemExit(code)
        print('SPAWN CWD PRODUCTION/FSD HOST CONTROLS PASS')
    for name, file, pairs in selected:
        sources = dict(production)
        for anchor, replacement in pairs:
            assert sources[file].count(anchor) == 1, f'counterfactual {name}: anchor not found exactly once'
            sources[file] = sources[file].replace(anchor, replacement, 1)
        code, output = run(sources, work / f'counterfactual-{name}.log')
        if code == 0 or 'panicked at' not in output:
            raise SystemExit(f'SPAWN CWD FAIL: counterfactual {name} was not rejected')
        print(f'RED counterfactual {name}: the fixture rejects it', flush=True)
    print(f'SPAWN CWD COUNTERFACTUALS OK {len(selected)}/{len(COUNTERFACTUALS)} rejected')


if __name__ == '__main__':
    main()
