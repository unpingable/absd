"""Generate trace bytes using unchanged Connection/TTY producer source."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def verified_utils(destination):
    destination.mkdir()
    result = subprocess.check_output([
        '/bin/sh', '-ec',
        '. "$1"; found=$(absd_snapshot "$2" "$3"); '
        'test "$found" = "$ABSD_UTILS_TREE"; '
        'printf "%s\\n%s\\n" "$ABSD_UTILS_COMMIT" "$ABSD_UTILS_TREE"',
        'sh', str(ROOT/'scripts/inputs.sh'), str(ROOT/'target/absd-utils-source'),
        str(destination),
    ], text=True).splitlines()
    return {'ABSD_UTILS_COMMIT': result[0], 'ABSD_UTILS_TREE': result[1],
            'utils_snapshot_verified': True}


def generate(work):
    utils = verified_utils(work/'utils')
    if not (ROOT/'tree/sunset/Cargo.toml').is_file():
        subprocess.run(['sh', str(ROOT/'scripts/stage-served.sh')], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    stage = work/'source'
    ssh = stage/'ssh'
    tracked = subprocess.check_output(['git', 'ls-files', '-z', '--', 'ssh'], cwd=ROOT).split(b'\0')
    for entry in filter(None, tracked):
        relative = Path(os.fsdecode(entry))
        original, target = ROOT/relative, stage/relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if original.is_symlink():
            target.symlink_to(os.readlink(original))
        else:
            shutil.copyfile(original, target)
    for target, original in [(ssh/'tree', ROOT/'ssh/tree'), (stage/'tree', ROOT/'tree'),
                              *[(stage/name, ROOT/name) for name in
                                ['src', 'scripts', 'sh', 'runtime', 'fs', 'fsd', 'broker', 'release', 'net', 'vendor', 'operator', 'served-core']],
                             (stage/'target/absd-utils-source', work/'utils')]:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(original, target_is_directory=True)
    # sshd's service-request tests read the shared svc golden frames (ssh/src/service_request.rs).
    golden = stage/'tests/fixtures/service-control-v1.hex'
    golden.parent.mkdir(parents=True, exist_ok=True)
    golden.symlink_to(ROOT/'tests/fixtures/service-control-v1.hex')
    original = (ROOT/'ssh/src/conn.rs').read_text()
    fixture = (ROOT/'ssh/tests/fixtures/controlled_interrupt_trace.rs').read_text()
    marker = '\nmod proposed_typeahead_control_tests {'
    assert original.count(marker) == 1
    # Rust items need not precede their uses. Insert at the known module hook,
    # preserving every production byte without parsing braces/comments.
    begin = original.index(marker) + len(marker)
    generated = original[:begin] + '\n' + fixture + original[begin:]
    assert generated.replace('\n' + fixture, '', 1) == original
    (ssh/'src/conn.rs').write_text(generated)
    output = work/'trace'
    output.mkdir()
    target = Path(os.environ.get('ABSD_INTERRUPT_TRACE_TARGET', ROOT/'target/ssh-interrupt-trace-host'))
    # 51ef7ac3e builds the SSH worker from main.rs. The library now
    # loads frontend/conn.rs (44cf2e91d), outside the instrumented copy.
    argv = ['cargo', '+1.95.0', 'test', '--manifest-path', str(ssh/'Cargo.toml'),
            '--offline', '--locked', '--release', '--target', 'x86_64-unknown-linux-gnu',
            '--target-dir', str(target), '-j1', '--bin', 'sshd',
            'observer_contract_controlled_foreground_trace', '--', '--nocapture']
    with (work/'producer.log').open('wb') as log:
        result = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT,
                                env=dict(os.environ, ABSD_INTERRUPT_TRACE_OUT=str(output), CARGO_NET_OFFLINE='true'))
    producer_log = (work/'producer.log').read_bytes()
    assert result.returncode == 0, producer_log.decode(errors='replace')[-5000:]
    assert b'1 passed; 0 failed;' in producer_log, 'producer test did not execute'
    traces = [(output/f'case-{number}.bin').read_bytes() for number in range(4)]
    inputs = ['ssh/src/conn.rs', 'ssh/terminal/src/tty.rs', 'ssh/terminal/src/paste.rs',
              'sh/Cargo.toml', 'sh/src/lib.rs', 'target/absd-utils-source/Cargo.toml',
              'ssh/tests/fixtures/controlled_interrupt_trace.rs']
    (work/'SOURCE.json').write_text(json.dumps({
        'source_sha256': {name: hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in inputs},
        'only_generated_change': 'append fixture within existing test module; all producer branches unchanged',
        'scope': 'actual Connection control dispatcher/TTY and real shell prompt constant; Child primitive is existing test double; no foreground endpoint, native scheduler or SSH transport',
        'argv': argv, 'trace_sha256': [hashlib.sha256(value).hexdigest() for value in traces],
        **utils,
    }, indent=2) + '\n')
    return traces
