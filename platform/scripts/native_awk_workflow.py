#!/usr/bin/env python3
"""Build and use One True Awk natively, then continue after a clean reboot.

The caller names the exact source pair and clean source image under test
(--expect-platform, --expect-kernel, --source-image-sha256); the run refuses
any other and records all three. Boots use QEMU: run it on a qualification
host, not a build host.
"""
import argparse
import difflib
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

UNITS = ('awkgram.tab', 'b', 'main', 'parse', 'proctab', 'tran', 'lib', 'run', 'lex')
GENERATED = {'awkgram.tab.c', 'awkgram.tab.h', 'proctab.c'}
QEMU = '/usr/bin/qemu-system-x86_64 -accel tcg -bios /usr/share/seabios/bios-256k.bin'
MEDIA_FILES = ('absd-operator.img', 'absd-operator.iso', 'absd-operator.iso.kernel.debug',
               'absd-operator.iso.kernel.json', 'MANIFEST')
REPORT = r'''/^CC / { units++; bytes += $3 }
/^LINK / { linked=1 }
END { printf "compiled_units=%d source_bytes=%d linked=%s\n", units, bytes, linked ? "yes" : "no" }'''
CONTINUED_REPORT = r'''/^CC / { units++; bytes += $3 }
/^LINK / { linked=1 }
END { printf "compiled_units=%d source_bytes=%d linked=%s\n", units, bytes, linked ? "yes" : "no"; printf "mean_source_bytes=%.2f\n", bytes/units }'''
SELECT = 'BEGIN { FS=":" } {print $2 > "output"}\n'
DATA = b'a:3.5\nbar:10\nabc:2\n'
AGGREGATE = "'$1 ~ /^a/ {sum += $2} END {printf \"%.1f\\n\", sum}'"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(value, length, name):
    require(re.fullmatch(r'[0-9a-f]{%d}' % length, value) is not None,
            f'{name} is not {length} lowercase hex digits')
    return value


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def regular(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(path.stat().st_mode),
            f'noncanonical regular file: {path}')
    return path


def retain(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def record(path, value):
    retain(path, (json.dumps(value, sort_keys=True, indent=2) + '\n').encode())


def link_command(root, compiler='/bin/cc'):
    objects = ' '.join(f'{root}/{unit}.o' for unit in UNITS)
    return f'{compiler} -o {root}/awk {objects} {root}/libabsd-posix.a'


def compile_commands(root):
    commands = [f'/bin/cc -DABSD_AWK -c {root}/{unit}.c -o {root}/{unit}.o' for unit in UNITS]
    commands.append(link_command(root))
    return commands


def require_result(observed, expected, label):
    if observed != expected:
        raise ValueError(f'{label}: expected {expected!r}, observed {observed!r}')


def reject_host_substitutes(native_hashes, host_hashes):
    collisions = sorted(set(native_hashes.values()) & set(host_hashes.values()))
    if collisions:
        raise ValueError(f'native products match host-built substitutes: {collisions}')


def sftp_arg(value):
    return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"') + '"'


def saved_boot(path):
    value = json.loads(regular(path).read_bytes())
    boot = value.get('boot')
    require(isinstance(boot, str) and re.fullmatch(r'[0-9a-f]{32}', boot) is not None,
            'invalid saved boot identity')
    return boot


def boot_identity(raw):
    rows = raw.decode(errors='replace').splitlines()
    matches = [re.fullmatch(r'[^ \t]+ fsd: started: boot ([0-9a-f]{32}), uptime [0-9]+ ms', row)
               for row in rows]
    found = [match[1] for match in matches if match]
    require(found, 'no complete FSD boot identity')
    return found[-1]


class Workflow:
    def __init__(self, args):
        self.job = args.job
        self.platform = args.platform
        self.kernel = args.kernel
        self.prepared = args.prepared
        self.archive = args.archive
        self.posix = args.posix
        self.source_media = args.source_media
        self.port = args.port
        self.expect_platform = pin(args.expect_platform, 40, 'expected platform commit')
        self.expect_kernel = pin(args.expect_kernel, 40, 'expected kernel commit')
        self.source_image_sha256 = pin(args.source_image_sha256, 64, 'source image digest')
        self.workbench = self.job / 'workbench'
        self.runtime = self.job / 'runtime'
        self.export = self.job / 'export'
        self.root = '/home/operator/awk'
        self.proc = None
        self.client = None
        self.phase = None
        self.host_public = None
        self.sequence = 0

    def prepare(self):
        require(os.getuid() != 0 and 1024 <= self.port <= 65535, 'invalid user or port')
        for path in (self.workbench, self.runtime, self.export):
            require(not os.path.lexists(path), f'output already exists: {path}')
        require(subprocess.run(['git', '-C', str(self.platform), 'rev-parse', 'HEAD'],
                               capture_output=True, text=True, check=True).stdout.strip() == self.expect_platform,
                'wrong platform source')
        require(subprocess.run(['git', '-C', str(self.kernel), 'rev-parse', 'HEAD'],
                               capture_output=True, text=True, check=True).stdout.strip() == self.expect_kernel,
                'wrong kernel source')
        original = regular(self.source_media / 'absd-operator.img')
        require(digest(original) == self.source_image_sha256, 'wrong clean source image')
        storage = importlib.import_module('storage_fence_resume')
        before = storage.read_disk(original)
        previous = storage.recovery_state(before['files'], before['guard'])
        require(before['guard'] == 'clean' and previous['previous'] == 'ended', 'source is not clean-ended')
        self.workbench.mkdir(mode=0o700)
        self.runtime.mkdir(mode=0o700)
        self.export.mkdir(mode=0o700)
        for name in MEDIA_FILES:
            source = regular(self.source_media / name)
            shutil.copyfile(source, self.workbench / name)
            (self.workbench / name).chmod(0o600)
        require(digest(self.workbench / 'absd-operator.img') == self.source_image_sha256, 'workbench copy differs')
        key = self.workbench / 'operator'
        subprocess.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '',
                        '-C', 'absd-native-awk-occurrence', '-f', str(key)], check=True, stdin=subprocess.DEVNULL)
        empty = self.workbench / 'empty-etc'
        empty.mkdir(mode=0o700)
        image = importlib.import_module('operator_image')
        with (self.runtime / 'enrollment.log').open('xb') as log:
            writer = lambda text: (log.write((str(text) + '\n').encode()), log.flush())
            image.reconfigure(self.kernel, self.workbench, empty, key.with_suffix('.pub'), QEMU,
                              root=self.platform, log=writer)
        require(digest(original) == self.source_image_sha256, 'clean source changed during enrollment')
        self.stopped_guard('enrollment')
        record(self.runtime / 'enrollment.json', {
            'source_image_sha256': self.source_image_sha256,
            'workbench_image_sha256': digest(self.workbench / 'absd-operator.img'),
            'public_key_sha256': digest(key.with_suffix('.pub')),
            'platform': self.expect_platform, 'kernel': self.expect_kernel,
        })

    def sftp(self, text, label):
        args = self.client.transfer_argv('sftp', self.workbench / 'operator', '-o', 'IdentityAgent=none',
                                        '-b', '-', 'operator@127.0.0.1')
        result = subprocess.run(args, input=(text + '\n').encode(), capture_output=True, timeout=180)
        retain(self.phase / (label + '.stdout'), result.stdout)
        retain(self.phase / (label + '.stderr'), result.stderr)
        require(result.returncode == 0, f'SFTP failed: {label}: {result.stderr!r}')

    def put(self, local, remote, label):
        self.sftp(f'put {sftp_arg(local)} {sftp_arg(remote)}', label)

    def get(self, remote, local, label):
        require(not os.path.lexists(local), f'readback destination exists: {local}')
        local.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.sftp(f'get {sftp_arg(remote)} {sftp_arg(local)}', label)
        return digest(local)

    def command(self, label, command, timeout=120):
        self.sequence += 1
        stem = f'{self.sequence:03d}-{label}'
        begin = time.monotonic_ns()
        result = self.client.run(self.workbench / 'operator', command,
                                 extra=('-l', 'operator', '-o', 'IdentityAgent=none'), timeout=timeout)
        end = time.monotonic_ns()
        retain(self.phase / (stem + '.stdout'), result[1])
        retain(self.phase / (stem + '.stderr'), result[2])
        record(self.phase / (stem + '.json'), {'command': command, 'rc': result[0],
               'begin_ns': begin, 'end_ns': end, 'timeout_seconds': timeout})
        return result

    def checked(self, label, command, timeout=120):
        result = self.command(label, command, timeout)
        require_result(result, (0, result[1], b''), label)
        return result[1]

    def ready(self, serial):
        deadline = time.monotonic() + 600
        backend = importlib.import_module('ssh_absd')
        rx = importlib.import_module('e1000_rx')
        while time.monotonic() < deadline:
            require(self.proc.poll() is None, 'guest exited before SSH readiness')
            if serial.is_file():
                raw = serial.read_bytes()
                if 'SSH LISTENING ' in backend.captured(raw):
                    rx.wait_rx_setup(serial.read_bytes, lambda: self.proc.poll() is None, deadline)
                    raw = serial.read_bytes()
                    keys = re.findall(r'(?m)^SSH HOST KEY (?:GENERATED|LOADED) (ssh-ed25519 \S+) SHA256:\S+',
                                      backend.captured(raw))
                    require(len(keys) == 1 and raw.count(b'ABSD KERNEL BOOT\n') == 1,
                            'ambiguous SSH host identity')
                    return keys[0]
            time.sleep(0.25)
        raise ValueError('SSH readiness timed out')

    def boot(self, phase):
        self.phase = self.runtime / phase
        self.phase.mkdir(mode=0o700)
        serial = self.workbench / 'console.log'
        with tempfile.TemporaryDirectory(prefix='absd-awk-', dir='/tmp') as temporary:
            socket = str(Path(temporary) / 'qmp')
            self.phase_socket = socket
            environment = dict(os.environ, ABSD_QEMU=f'{QEMU} -qmp unix:{socket},server=on,wait=off',
                               ABSD_GUEST_RAM='2G', ABSD_OPERATOR_CPUS='1', ABSD_BLOCK_ATTACH='ata')
            with (self.phase / 'boot.log').open('xb') as log:
                self.phase_log = log
                self.proc = subprocess.Popen([str(self.platform / 'scripts/boot-operator.sh'),
                                              str(self.workbench), str(self.port)], stdin=subprocess.DEVNULL,
                                             stdout=log, stderr=subprocess.STDOUT, env=environment)
                public = self.ready(serial)
                if self.host_public is None:
                    self.host_public = public
                require(public == self.host_public, 'SSH host identity changed')
                self.client = importlib.import_module('ssh-matrix').Client(self.phase, self.port)
                self.client.trust(public)
                self.boot_id = boot_identity(self.checked('boot-identity', '/bin/cat /var/log/fsd'))
                retain(self.phase / 'ready.serial', serial.read_bytes())
                record(self.phase / 'ready.json', {'boot': self.boot_id, 'host_public': public})

    def stop(self):
        self.command('shutdown', 'shutdown', timeout=30)
        require(self.proc.wait(timeout=180) == 0, 'boot supervisor failed')
        self.phase_log.close()
        require((self.phase / 'boot.log').read_bytes().splitlines().count(
            b'boot-operator: the machine powered off (ACPI S5)') == 1, 'missing exact ACPI S5 closure')
        shutil.copyfile(self.workbench / 'console.log', self.phase / 'serial.log')
        stopped = self.stopped_guard(self.phase.name)
        require(stopped['boot'] == self.boot_id, 'stopped guard boot differs')
        self.proc = self.client = None
        return stopped

    def stopped_guard(self, phase):
        storage = importlib.import_module('storage_fence_resume')
        disk = storage.read_disk(self.workbench / 'absd-operator.img')
        previous = storage.recovery_state(disk['files'], disk['guard'])
        require(disk['guard'] == 'clean' and previous['previous'] == 'ended', f'{phase} is not clean-ended')
        result = {'phase': phase, 'image_sha256': digest(self.workbench / 'absd-operator.img'),
                  'boot': previous['ledger']['boot']}
        record(self.runtime / f'{phase}.stopped.json', result)
        return result

    def cleanup(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                if self.client is not None:
                    self.command('cleanup-shutdown', 'shutdown', timeout=30)
                else:
                    control = importlib.import_module('served-matrix').Qmp(self.phase_socket, time.monotonic() + 15)
                    try:
                        control.execute('system_powerdown')
                    finally:
                        control.close()
                require(self.proc.wait(timeout=180) == 0, 'cleanup shutdown failed')
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                record(self.runtime / 'cleanup-failure.json', {'reason': str(error)})
                if self.proc.poll() is None:
                    self.proc.terminate()
                    self.proc.wait(timeout=30)
            finally:
                self.phase_log.close()
                self.proc = self.client = None

    def upload_source(self):
        self.checked('workspace', f'mkdir {self.root}')
        source = self.prepared / 'awk-20260426'
        files = sorted(path for path in source.rglob('*') if path.is_file())
        directories = sorted({path.parent.relative_to(source) for path in files if path.parent != source})
        for directory in directories:
            self.sftp(f'mkdir {sftp_arg(self.root + "/" + directory.as_posix())}', 'mkdir-' + directory.as_posix().replace('/', '-'))
        for index, path in enumerate(files):
            remote = self.root + '/' + path.relative_to(source).as_posix()
            self.put(path, remote, f'source-{index:03d}')
        self.put(self.posix, self.root + '/libabsd-posix.a', 'posix-archive')
        self.put(Path(__file__).resolve().parents[1] / 'operator/cc', self.root + '/cc', 'candidate-cc-wrapper')
        inputs = self.runtime / 'inputs'
        retain(inputs / 'select.awk', SELECT.encode())
        retain(inputs / 'report.awk', (REPORT + '\n').encode())
        retain(inputs / 'data.csv', DATA)
        for name in ('select.awk', 'report.awk', 'data.csv'):
            self.put(inputs / name, self.root + '/' + name, 'input-' + name)
        self.checked('build-log', f': > {self.root}/build.log')

    def native_build(self):
        for unit, command in zip(UNITS, compile_commands(self.root)):
            self.checked('compile-' + unit, command + f' && echo CC {unit} $(/bin/wc -c < {self.root}/{unit}.c) >> {self.root}/build.log', 1800)
        link = link_command(self.root, f'/bin/absd-sh {self.root}/cc')
        self.checked('link', link + f' && echo LINK awk >> {self.root}/build.log', 1800)

    def native_use(self):
        awk = self.root + '/awk'
        program = f'{awk} -F: {AGGREGATE} {self.root}/data.csv'
        host = subprocess.run([str(self.prepared / 'host/awk'), '-F:', '$1 ~ /^a/ {sum += $2} END {printf "%.1f\\n", sum}'],
                              input=DATA, capture_output=True, timeout=30)
        require_result((host.returncode, host.stdout, host.stderr), (0, b'5.5\n', b''), 'host aggregation')
        require_result(self.command('aggregation', program), (0, b'5.5\n', b''), 'native aggregation')
        require_result(self.command('program-file', f'cd {self.root} && {awk} -f select.awk < data.csv'),
                       (0, b'', b''), 'program file')
        require_result(self.command('redirection', f'/bin/cat {self.root}/output'),
                       (0, b'3.5\n10\n2\n', b''), 'redirection')
        syntax = self.command('syntax-error', f"{awk} '{{ if ( }}'")
        require(syntax[0] != 0 and not syntax[1] and b'syntax' in syntax[2].lower(), 'syntax error was not visible')
        division = self.command('division-error', f"{awk} 'BEGIN {{print 1/0}}'")
        require(division[0] != 0 and not division[1] and b'zero' in division[2].lower(), 'division error was not visible')
        require_result(self.command('analysis-after-errors', program), (0, b'5.5\n', b''), 'analysis after errors')
        require_result(self.command('build-report', f'cd {self.root} && {awk} -f report.awk < build.log > report.txt'),
                       (0, b'', b''), 'build report')
        report = self.checked('read-report', f'/bin/cat {self.root}/report.txt')
        expected_bytes = sum((self.prepared / 'awk-20260426' / f'{unit}.c').stat().st_size for unit in UNITS)
        require_result((0, report, b''), (0, f'compiled_units=9 source_bytes={expected_bytes} linked=yes\n'.encode(), b''),
                       'report contents')

    def export_first(self):
        names = ['awk', *(unit + '.o' for unit in UNITS), 'build.log', 'report.txt', 'report.awk',
                 'select.awk', 'output', 'main.c', 'LICENSE', 'cc']
        native = {}
        for name in names:
            native[name] = self.get(f'{self.root}/{name}', self.export / 'first' / name, 'export-' + name)
        host_paths = [*(self.prepared / 'host').glob('*.o'), self.prepared / 'host/awk',
                      *(self.prepared / 'target').glob('*.o'), self.prepared / 'target/awk', self.prepared / 'bin/awk']
        host_hashes = {str(path.relative_to(self.prepared)): digest(path) for path in host_paths}
        reject_host_substitutes(native, host_hashes)
        with tarfile.open(self.archive, 'r:gz') as archive:
            original = archive.extractfile('awk-20260426/main.c').read().decode().splitlines(keepends=True)
        changed = (self.export / 'first/main.c').read_text().splitlines(keepends=True)
        delta = ''.join(difflib.unified_diff(original, changed, fromfile='a/main.c', tofile='b/main.c'))
        require(delta and 'ABSD_AWK' in delta, 'missing real source delta')
        retain(self.export / 'first/source.diff', delta.encode())
        source = self.prepared / 'awk-20260426'
        native_inputs = {path.relative_to(source).as_posix(): digest(path)
                         for path in sorted(source.rglob('*')) if path.is_file()}
        record(self.export / 'first/hashes.json', {'native': native, 'host_controls': host_hashes,
               'native_inputs': native_inputs,
               'archive_sha256': digest(self.archive), 'posix_sha256': digest(self.posix),
               'generated': sorted(GENERATED)})
        return native

    def continue_after_reboot(self, native):
        for name, expected in native.items():
            observed = self.get(f'{self.root}/{name}', self.runtime / 'reboot/persisted' / name,
                                'persisted-' + name)
            require(observed == expected, f'persistence mismatch: {name}')
        program = f'{self.root}/awk -F: {AGGREGATE} {self.root}/data.csv'
        require_result(self.command('reboot-aggregation', program), (0, b'5.5\n', b''), 'reboot aggregation')
        argv = self.client.base(self.workbench / 'operator', ('-l', 'operator', '-o', 'IdentityAgent=none')) + [f'ed {self.root}/report.awk']
        replacement = CONTINUED_REPORT.splitlines()[-1]
        script = f'3c\n{replacement}\n.\nw\nq\n'.encode()
        result = subprocess.run(argv, input=script, capture_output=True, timeout=60)
        retain(self.phase / 'edit.input', script)
        retain(self.phase / 'edit.stdout', result.stdout)
        retain(self.phase / 'edit.stderr', result.stderr)
        require(result.returncode == 0, 'native ed failed')
        require_result(self.command('continued-report', f'cd {self.root} && {self.root}/awk -f report.awk < build.log > report-continued.txt'),
                       (0, b'', b''), 'continued report')
        report = self.checked('read-continued-report', f'/bin/cat {self.root}/report-continued.txt')
        expected_bytes = sum((self.prepared / 'awk-20260426' / f'{unit}.c').stat().st_size for unit in UNITS)
        expected = (f'compiled_units=9 source_bytes={expected_bytes} linked=yes\n'
                    f'mean_source_bytes={expected_bytes / 9:.2f}\n').encode()
        require_result((0, report, b''), (0, expected, b''), 'continued report contents')
        self.get(f'{self.root}/report.awk', self.export / 'reboot/report-continued.awk', 'export-continued-program')
        self.get(f'{self.root}/report-continued.txt', self.export / 'reboot/report-continued.txt', 'export-continued-report')

    def run(self):
        self.prepare()
        first = saved_boot(self.runtime / 'enrollment.stopped.json')
        self.boot('first')
        require(self.boot_id != first, 'first development boot reused source identity')
        self.upload_source()
        self.native_build()
        self.native_use()
        native = self.export_first()
        first_stopped = self.stop()
        self.boot('reboot')
        require(self.boot_id != first_stopped['boot'], 'reboot identity did not change')
        self.continue_after_reboot(native)
        second_stopped = self.stop()
        key = self.workbench / 'operator'
        public_hash = digest(key.with_suffix('.pub'))
        key.unlink()
        record(self.runtime / 'key-retirement.json', {'private_key_retired': True, 'public_key_sha256': public_hash})
        manifest = {'disposition': 'COMPLETE', 'first': first_stopped, 'reboot': second_stopped,
                    'host_public': self.host_public, 'native_products': native,
                    'source_image_sha256': self.source_image_sha256}
        record(self.runtime / 'workflow.json', manifest)
        members = []
        for root in (self.runtime, self.export):
            for path in sorted(root.rglob('*')):
                require(not path.is_symlink(), f'linked evidence: {path}')
                if path.is_file():
                    members.append(f'{digest(path)}  {path.relative_to(self.job)}\n')
        retain(self.runtime / 'WORKFLOW-RAW.sha256', ''.join(members).encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--job', type=Path, required=True)
    parser.add_argument('--platform', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--prepared', type=Path, required=True)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--posix', type=Path, required=True)
    parser.add_argument('--source-media', type=Path, required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--expect-platform', required=True, metavar='COMMIT',
                        help='full commit the --platform tree must be at')
    parser.add_argument('--expect-kernel', required=True, metavar='COMMIT',
                        help='full commit the --kernel tree must be at')
    parser.add_argument('--source-image-sha256', required=True, metavar='SHA256',
                        help='digest of the clean absd-operator.img built from that pair')
    args = parser.parse_args()
    for name in ('job', 'platform', 'kernel', 'prepared', 'archive', 'posix', 'source_media'):
        value = getattr(args, name)
        require(value.is_absolute() and value.resolve(strict=True) == value, f'noncanonical input: {name}')
        setattr(args, name, value)
    require(digest(args.archive) == '7ae5b9fc6a8149bc45ea0ba3ba434a69a16d1460d19f6d01b6f04cc885b8e02b',
            'wrong Awk archive')
    sys.path.insert(0, str(args.platform / 'scripts'))
    workflow = Workflow(args)
    try:
        workflow.run()
    except (Exception, KeyboardInterrupt, SystemExit) as error:
        record(workflow.runtime / 'failure.json', {'kind': type(error).__name__, 'reason': str(error)})
        workflow.cleanup()
        raise


if __name__ == '__main__':
    main()
