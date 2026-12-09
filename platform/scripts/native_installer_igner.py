#!/usr/bin/env python3
"""The Igner rehearsal sequence of scripts/native-installer-e2e.py (Igner
install plan S5, kernel docs/hardware/IGNER-CONTAINMENT.md).

Input is a served, rehearsal-variant artifact of scripts/native_installer.py:
the installer and installed kernel are the served kernel, the installer line
is the physical one without its device word, and the payload fills the state
partition with a 2g operator image. The route's QEMU 8.2.2 AMD-Vi model has no
IVRS EFRSup, so the kernel refuses the unit (EfrSupMismatch) and no contained
write can be rehearsed under it: the install boots write QEMU's emulated disk
uncontained, which needs QEMU's own model string.

Boots, one QEMU at a time, each judged from serial output and host reads:

1. words-*: the containment boot word set with the *installed* (production,
   production) kernel and the payload module. Every refusal happens before
   any device is touched; the physical inspect line is admitted and, with no
   controller at 05:00.1 under QEMU, refuses `unsupported-target` and halts.
2. inspect: the shipped installer ISO's default entry (the disk carrying the
   plan's serial, model and geometry and the old Igner install's layout).
   shipped-commit: the shipped commit entry unedited (TYPETOKEN) is refused. The printed token must equal the host's own
   computation over the disk file.
3. wrong-token, stale: a token that is not the disk's, and the inspect token
   against a copy of the disk changed after inspection. Both refuse unchanged.
4. commit: the token typed into the commit line. Installed; then GPT, payload
   records, ESP files, the state partition against the operator image, both
   install regions exactly zeros plus payload records, the unallocated span
   unchanged, erase progress printed, three FLUSH CACHE EXT in the ATA trace.
5. served-first, served-second: the installed disk cold-booted from its own
   ESP (rehearsal line, QEMU's emulated disk model, e1000 user network).
   sshd listens; files are written over SFTP, synced and checked; `shutdown`
   finalizes the file server; the second boot loads the same host key and
   reads the same bytes; the host reader agrees after each boot.
   (The served boot's stdout is the worker's hex-framed EXTERNAL OUTPUT.)

Halting boots (halt-on-exit, no debug-exit device) are ended by this runner
after their final line, by PID: only its own QEMU child.
"""
import hashlib
import json
import mmap
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import time
import zlib

import install_disk as layout
import native_installer as builder
import media
import absd_image
import absd_fs
import storage_fence_state
from served_ram import served_qemu

# The disk the old 2026-11-05 Igner install left (igner-disk.sh): ESP at
# 2048+262144, ABSD partition 264192+262144 with this GUID.
OLD_PARTITION_GUID = '8c1f7a52-6d3e-4b19-a0f4-2e9d5b7c1a30'
OLD_SECTORS = 262144
SEED_PATH = '/ssh/host_ed25519_seed'
FINAL = re.compile(rb'^(DMA CONTAIN WORD REFUSED reason=\S+|INSTALL (?:INSTALLED|REFUSED|INCOMPLETE) \S+)', re.M)
TOKEN = re.compile(rb'^INSTALL TOKEN ([0-9a-f]{8}) ', re.M)
HOST_KEY = re.compile(rb'SSH HOST KEY (GENERATED|LOADED) (ssh-ed25519 \S+) (SHA256:\S+)')


class Failed(layout.Refused):
    pass


def old_install(image, serial):
    """The old Igner install's layout on a fresh sparse file, plus bytes in
    every region the overwrite must erase or keep: the old ESP and partition,
    the unallocated span (kept), and sectors between the token regions."""
    env = media.clean_env(builder.EPOCH)
    target = layout.Target(image, writable=True)
    try:
        target.run(media.tool('sgdisk'), '--clear', f'--new=1:2048:+{OLD_SECTORS}', '--typecode=1:EF00',
                   '--change-name=1:ABSDESP', f'--new=2:{2048 + OLD_SECTORS}:+{OLD_SECTORS}',
                   f'--typecode=2:{layout.ABSD_TYPE}', f'--partition-guid=2:{OLD_PARTITION_GUID}',
                   layout.TARGET, env=env)
        size = target.size
        marks = {2048: b'OLD-ESP', 2048 + OLD_SECTORS: b'OLD-ABSD', 2048 + 2 * OLD_SECTORS - 1: b'OLD-ABSD-END',
                 layout.ABSD_FIRST + 4096: b'OLD-STATE-SPAN', layout.ABSD_END - 1: b'OLD-LAST-STATE',
                 layout.ABSD_END + 8: b'UNALLOCATED-KEEP', size // 512 - 40: b'UNALLOCATED-TAIL-KEEP'}
        for lba, text in marks.items():
            os.pwrite(target.fd, (text * (512 // len(text) + 1))[:512], lba * 512)
        os.fsync(target.fd)
    finally:
        target.close()
    return marks


def span_digest(image, start, end):
    target = layout.Target(image, writable=False)
    try:
        return layout.content_digest(target.fd, [(start * 512, end * 512)])
    finally:
        target.close()


def whole_digest(image):
    target = layout.Target(image, writable=False)
    try:
        return layout.content_digest(target.fd, [(0, target.size)])
    finally:
        target.close()


def state_files(image):
    """path -> bytes for every file of the installed state partition, by the
    host's independent reader."""
    with open(image, 'rb') as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        start = layout.ABSD_FIRST * 512
        regions = absd_image.parse_layout_sector(data[start:start + 512], layout.ABSD_SECTORS)
        if regions is None:
            raise Failed('installed state has no layout')
        span = absd_image.region_of_kind(regions, absd_image.KIND_FS)
        region = absd_fs.Region.of_bytes(data, layout.ABSD_FIRST + span.first, span.sectors)
        state = absd_fs.select(region)
        if state is None:
            raise Failed('installed filesystem is unformatted')
        files = {}
        for path, record in absd_fs.tree(region, state).items():
            if path.endswith('/'):
                continue
            try:
                files[path] = absd_fs.content(region, state, record)
            except Exception:
                continue
        return files


def host_public(seed):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if seed is None or len(seed) != 32:
        raise Failed('installed state holds no 32-byte host key seed')
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def word_iso(kernel, payload, line, work, name):
    """A one-entry GRUB ISO: `kernel` with `line` and the payload module."""
    tree = work / f'{name}-tree'
    (tree / 'boot/grub').mkdir(parents=True)
    shutil.copyfile(kernel, tree / 'boot/k.elf')
    shutil.copyfile(payload, tree / 'boot/payload.bin')
    (tree / 'boot/grub/grub.cfg').write_text(
        f"set timeout=0\nmenuentry 'word set {name}' {{\n    multiboot2 /boot/k.elf {line}\n"
        f"    module2 /boot/payload.bin {builder.PAYLOAD_MODULE}\n    boot\n}}\n")
    iso = work / f'{name}.iso'
    builder.media_operator.build_iso(tree, iso, builder.EPOCH, {'iso': {'locales': '', 'efi_serial_prefix': '1430'}},
                                     '0' * 40, '0' * 40, work / f'{name}-normalize')
    shutil.rmtree(tree)
    return iso


def machine(qemu, code, vars_file, log, ram, contained, trace=None):
    """Contained boots (the word set) need AMD-Vi emulation, so q35 without
    its built-in SATA controller. Uncontained boots use the pilot's i440FX
    machine, where the ICH9 is the one AHCI controller and the CD sits on
    PIIX IDE (exactly one occupied AHCI port, as the installer requires)."""
    kind = 'q35,sata=off,accel=kvm' if contained else 'pc,accel=kvm'
    argv = served_qemu([qemu, '-machine', kind, '-cpu', 'max,vendor=GenuineIntel,+rdrand',
                        '-smp', '1', '-display', 'none', '-monitor', 'none', '-no-reboot',
                        '-serial', 'file:' + str(log),
                        '-drive', f'if=pflash,format=raw,readonly=on,file={code}',
                        '-drive', f'if=pflash,format=raw,file={vars_file}'], memory=ram)
    if contained:
        argv += ['-device', 'amd-iommu']
    if trace is not None:
        argv += ['-trace', 'ide_bus_exec_cmd', '-trace', 'serial_write', '-D', str(trace)]
    return argv


def disk(image, serial, model=None, boot=False):
    spec = f'ide-hd,drive=target,bus=sata.0,serial={serial}' + (f',model={model}' if model else '')
    return ['-device', 'ich9-ahci,id=sata,addr=0x7',
            '-drive', f'if=none,id=target,format=raw,file={image}',
            '-device', spec + (',bootindex=1' if boot else '')]


def cdrom(iso, contained):
    if contained:
        return ['-device', 'virtio-scsi-pci,id=scsi',
                '-drive', f'if=none,id=media,media=cdrom,format=raw,readonly=on,file={iso}',
                '-device', 'scsi-cd,drive=media,bus=scsi.0,bootindex=0']
    return ['-drive', f'if=none,id=media,media=cdrom,format=raw,readonly=on,file={iso}',
            '-device', 'ide-cd,drive=media,bus=ide.0,bootindex=0']


class Boot:
    """One QEMU child, ended by PID only. Parent death kills it too."""

    def __init__(self, argv, work, name, run_qemu):
        self.log = work / f'{name}.serial.log'
        self.out = (work / f'{name}.qemu.log').open('xb')
        self.argv = argv
        self.proc = run_qemu(argv, self.out)

    def text(self):
        """Serial output with the durable worker's hex-framed stdout
        (EXTERNAL OUTPUT CHUNK) decoded and appended: sshd's lines live
        there."""
        try:
            raw = self.log.read_bytes()
        except FileNotFoundError:
            return b''
        return raw + b'\n' + worker_output(raw)

    def wait(self, pattern, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            found = pattern.search(self.text())
            if found:
                return found
            if self.proc.poll() is not None:
                raise Failed(f'{self.log.name}: QEMU ended ({self.proc.returncode}) before {pattern.pattern!r}')
            time.sleep(0.5)
        raise Failed(f'{self.log.name}: timed out waiting for {pattern.pattern!r}')

    def settle(self, quiet=3.0, timeout=60):
        """Serial output stopped growing for `quiet` seconds (the halt)."""
        size, since, deadline = -1, time.monotonic(), time.monotonic() + timeout
        while time.monotonic() < deadline and self.proc.poll() is None:
            now = len(self.text())
            if now != size:
                size, since = now, time.monotonic()
            elif time.monotonic() - since >= quiet:
                return
            time.sleep(0.5)

    def stop(self):
        if self.proc.poll() is None:
            os.kill(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.kill(self.proc.pid, signal.SIGKILL)
                self.proc.wait()
        self.out.close()
        return self.proc.returncode


CHUNK = re.compile(rb'EXTERNAL OUTPUT CHUNK offset=([0-9a-f]{16}) data=([0-9a-f]*)')


def worker_output(raw):
    """The worker's stdout so far, from its chunks in offset order; a gap
    or malformed chunk ends it (this reads a live log, so the stream may be
    incomplete; the strict decoder is the e2e runner's external_output)."""
    out = bytearray()
    for match in CHUNK.finditer(raw):
        if int(match[1], 16) != len(out) or len(match[2]) % 2:
            break
        out.extend(bytes.fromhex(match[2].decode('ascii')))
    return bytes(out)


def start_child(argv, log):
    """Popen with the parent-death signal (as run_qemu), not waited on."""
    import ctypes
    parent = os.getpid()

    def child_setup():
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), 'PR_SET_PDEATHSIG')
        if os.getppid() != parent:
            os.kill(os.getpid(), signal.SIGKILL)
    return subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, preexec_fn=child_setup)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Ssh:
    """OpenSSH client against the guest, strict host key from a pinned line."""

    def __init__(self, work, key, port, public):
        self.work, self.key, self.port = work, key, port
        self.known = work / f'known_hosts-{port}'
        self.known.write_text(f'[127.0.0.1]:{port} {public}\n')

    def options(self):
        return ['-i', str(self.key), '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
                '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={self.known}',
                '-o', 'ConnectTimeout=20']

    def run(self, command, timeout=120):
        result = subprocess.run(['ssh', *self.options(), '-p', str(self.port), 'operator@127.0.0.1', command],
                                capture_output=True, timeout=timeout)
        return result.returncode, result.stdout, result.stderr

    def put(self, local, remote, timeout=300):
        batch = self.work / f'sftp-{self.port}.batch'
        batch.write_text(f'put {local} {remote}\n')
        result = subprocess.run(['sftp', *self.options(), '-P', str(self.port), '-b', str(batch),
                                 'operator@127.0.0.1'], capture_output=True, timeout=timeout)
        if result.returncode:
            raise Failed(f'sftp put {remote} failed: {result.stderr[-500:]!r}')


def run(args, artifact, plan, work, code, vars_source, version):
    run_qemu = start_child
    if plan['model'] != builder.MODEL:
        raise Failed('the rehearsal writes uncontained, so the artifact must carry QEMU\'s model')
    serial, model, sectors = plan['serial'], plan['model'], plan['sectors']
    payload = (artifact / 'payload.bin').read_bytes()
    key = pathlib.Path(args.operator_key).resolve() if getattr(args, 'operator_key', None) else None
    if not args.execute:
        (work / 'COMMANDS.json').write_text(json.dumps({
            'sequence': 'igner', 'word_set': [{'case': n, 'line': l, 'expected': e} for n, l, e in words_cases(serial, plan['payload_crc32'])],
            'then': ['inspect (shipped installer.iso, default entry)', 'wrong-token', 'stale', 'commit',
                     'served-first', 'served-second']}, indent=2) + '\n')
        print('PREPARED ONLY; no QEMU executed: ' + str(work / 'COMMANDS.json'))
        return
    target = work / 'target.img'
    with target.open('xb') as handle:
        handle.truncate(sectors * 512)
    marks = old_install(target, serial)
    unallocated = (layout.ABSD_END, sectors - 33)
    words_kernel = artifact / 'installed.elf'
    words = words_cases(serial, plan['payload_crc32'])
    ram = '3G'
    receipt = {'schema': 'absd-native-installer-igner-receipt/1', 'status': 'RUNNING',
               'plan_sha256': args.expected_plan_sha256, 'qemu_version': version,
               'disk': {'serial': serial, 'model': model, 'sectors': sectors, 'old_layout_marks': {str(k): v.decode() for k, v in marks.items()}},
               'cases': []}

    def save():
        pending = work / 'RECEIPT.json.pending'
        pending.write_text(json.dumps(receipt, indent=2) + '\n')
        pending.replace(work / 'RECEIPT.json')

    def case(name):
        entry = {'case': name, 'status': 'RUNNING', 'checks': {}}
        receipt['cases'].append(entry)
        save()
        return entry

    def vars_copy(name):
        path = work / f'{name}.vars.fd'
        shutil.copyfile(vars_source, path)
        return path

    def installer_boot(name, iso, image, expected, contained=False, timeout=1800, trace=False):
        entry = case(name)
        before = whole_digest(image)
        argv = machine(args.qemu, code, vars_copy(name), work / f'{name}.serial.log', ram, contained,
                       work / f'{name}.trace' if trace else None)
        argv += disk(image, serial, boot=True) + cdrom(iso, contained)
        boot = Boot(argv, work, name, run_qemu)
        try:
            found = boot.wait(FINAL, timeout)
            boot.settle()
        finally:
            entry['qemu_exit'] = boot.stop()
        text = boot.text()
        entry['verdict'] = found.group(1).decode()
        if b'PANIC' in text or b'KERNEL FAULT' in text:
            raise Failed(f'{name}: kernel fault')
        if not entry['verdict'].startswith(expected):
            raise Failed(f'{name}: expected {expected!r}, got {entry["verdict"]!r}')
        entry['halted'] = 'ABSD BOOT OK' not in text.decode(errors='replace')
        if not expected.startswith('INSTALL INSTALLED'):
            after = whole_digest(image)
            entry['checks']['target_unchanged'] = {'before': before, 'after': after}
            if before != after:
                raise Failed(f'{name}: refused boot changed the disk')
        entry['status'] = 'PASS'
        save()
        return text, entry

    try:
        # 1. The containment boot word set, production kernel.
        for name, line, expected in words:
            iso = word_iso(words_kernel, artifact / 'payload.bin', line, work, name)
            installer_boot(name, iso, target, expected, contained=True, timeout=600)
        # 2. Inspect from the shipped media (default entry, graphics console).
        text, entry = installer_boot('inspect', artifact / 'installer.iso', target, 'INSTALL REFUSED consent', timeout=900)
        printed = TOKEN.search(text)
        if not printed:
            raise Failed('inspect printed no token')
        token = int(printed.group(1), 16)
        host = builder.image_token(target, serial, model, payload)
        entry['checks']['token'] = {'printed': f'{token:08x}', 'host': f'{host:08x}'}
        if token != host:
            raise Failed(f'inspect token {token:08x} differs from the host computation {host:08x}')
        save()
        # The shipped commit entry, unedited (TYPETOKEN placeholder): the same
        # menu text with that entry as default.
        shipped = work / 'shipped-commit.iso'
        builder.iso(artifact / 'installer.elf', shipped, builder.served_config('rehearsal', serial, plan, default=1),
                    work / 'shipped-media', plan, artifact / 'payload.bin')
        installer_boot('shipped-commit', shipped, target, 'INSTALL REFUSED token-word')
        # 3. Wrong and stale tokens.
        wrong = work / 'wrong-token.iso'
        builder.iso(artifact / 'installer.elf', wrong, builder.commit_config('rehearsal', serial, token ^ 1, plan['payload_crc32']),
                    work / 'wrong-media', plan, artifact / 'payload.bin')
        installer_boot('wrong-token', wrong, target, 'INSTALL REFUSED token')
        commit = work / 'commit.iso'
        builder.iso(artifact / 'installer.elf', commit, builder.commit_config('rehearsal', serial, token, plan['payload_crc32']),
                    work / 'commit-media', plan, artifact / 'payload.bin')
        stale = work / 'stale.img'
        subprocess.run(['cp', '--sparse=always', str(target), str(stale)], check=True)
        with stale.open('r+b') as handle:
            handle.seek(1500 * 512)
            handle.write(b'CHANGED-AFTER-INSPECT')
        installer_boot('stale', commit, stale, 'INSTALL REFUSED token')
        stale.unlink()
        # 4. The overwrite.
        keep_before = span_digest(target, *unallocated)
        text, entry = installer_boot('commit', commit, target, 'INSTALL INSTALLED', timeout=3000, trace=True)
        checks = entry['checks']
        checks['flushes'] = flushes(work / 'commit.trace')
        total = layout.ABSD_END + 33
        if f'INSTALL ERASE {total // 2048}/{total // 2048} MiB'.encode() not in text:
            raise Failed('commit printed no final erase progress line')
        (work / 'commit.trace').unlink()  # large; its count is recorded
        keep_after = span_digest(target, *unallocated)
        checks['unallocated_unchanged'] = {'range': list(unallocated), 'before': keep_before, 'after': keep_after}
        if keep_before != keep_after:
            raise Failed('the overwrite changed the unallocated span')
        checks['installed'] = installed(target, plan, artifact)
        save()
        # 5. Served cold boots.
        if key is None:
            raise Failed('--operator-key (the private key of the image\'s authorized_keys) is required')
        first = served(args, code, vars_copy, work, target, serial, key, 'served-first', run_qemu, case, save, None)
        served(args, code, vars_copy, work, target, serial, key, 'served-second', run_qemu, case, save, first)
    except Exception as error:
        if receipt['cases'] and receipt['cases'][-1]['status'] == 'RUNNING':
            receipt['cases'][-1].update(status='FAIL', error=str(error))
        receipt['status'] = 'FAIL'
        save()
        raise
    receipt['status'] = 'PASS'
    save()
    (work / 'PASS.json').write_text(json.dumps({
        'status': 'PASS', 'cases': [c['case'] for c in receipt['cases']], 'plan_sha256': media.sha(artifact / 'PLAN.json'),
        'limits': 'QEMU only. Install and served boots are uncontained on QEMU\'s emulated disk model (QEMU 8.2.2 AMD-Vi '
                  'lacks IVRS EFRSup); containment is exercised by the word set only; '
                  'physical Igner, RTL8125 and the physical boot line are unexercised'}, indent=2) + '\n')
    print('INSTALLER IGNER E2E PASS ' + str(work))


def words_cases(serial, crc):
    return [
        ('words-target', f'native-install dma-contain=ahci@00:07.0 ahci-write={serial} halt-on-exit',
         'DMA CONTAIN WORD REFUSED reason=install-target'),
        ('words-disk', f'native-install dma-contain=ahci@05:00.1 ahci-write={serial} ahci-write={serial} halt-on-exit',
         'DMA CONTAIN WORD REFUSED reason=install-disk'),
        ('words-served', f'native-install dma-contain=ahci@05:00.1 ahci-write={serial} fsd halt-on-exit',
         'DMA CONTAIN WORD REFUSED reason=install-word'),
        ('words-module', f'native-install dma-contain=ahci@05:00.1 ahci-write={serial} block-module halt-on-exit',
         'DMA CONTAIN WORD REFUSED reason=install-word'),
        ('words-consent', f'native-install dma-contain=ahci@05:00.1 ahci-write={serial} install-consent=00000000 halt-on-exit',
         'DMA CONTAIN WORD REFUSED reason=conflict'),
        ('words-mode', f'block-probe native-install dma-contain=ahci@05:00.1 ahci-write={serial} halt-on-exit',
         'DMA CONTAIN WORD REFUSED reason=install-word'),
        ('words-physical', f'native-install dma-contain=ahci@05:00.1 ahci-write={serial} halt-on-exit install-payload={crc}',
         'INSTALL REFUSED unsupported-target'),
        ('words-serial', f'native-install dma-contain=ahci@05:00.1 ahci-write=NOT{serial[:16]} halt-on-exit install-payload={crc}',
         'INSTALL REFUSED install-serial'),
        ('words-payload', f'native-install dma-contain=ahci@05:00.1 ahci-write={serial} halt-on-exit install-payload={int(crc, 16) ^ 1:08x}',
         'INSTALL REFUSED payload-crc'),
        ('words-no-payload', f'native-install dma-contain=ahci@05:00.1 ahci-write={serial} halt-on-exit',
         'INSTALL REFUSED payload-word'),
    ]



def flushes(trace):
    """FLUSH CACHE EXT commands after INSTALL PLAN: the erase barrier and the
    two commit barriers, from QEMU's own trace."""
    positions, text, commands = [], bytearray(), []
    with trace.open() as handle:
        for index, line in enumerate(handle):
            match = re.fullmatch(r'serial_write write addr 0x00 val 0x([0-9a-f]+)\n?', line)
            if match:
                positions.append(index)
                text.append(int(match[1], 16))
                continue
            match = re.fullmatch(r'ide_bus_exec_cmd .* cmd 0x([0-9a-f]+)\n?', line)
            if match and int(match[1], 16) in (0xe7, 0xea):
                commands.append((index, int(match[1], 16)))
    at = text.find(b'INSTALL PLAN ')
    if at < 0:
        raise Failed('commit trace lacks the INSTALL PLAN boundary')
    seen = [op for index, op in commands if index >= positions[at]]
    if seen != [0xea, 0xea, 0xea]:
        raise Failed(f'expected three FLUSH CACHE EXT after INSTALL PLAN, observed {seen}')
    return len(seen)


def installed(image, plan, artifact):
    target = layout.Target(image, writable=False)
    try:
        layout.read_back(target.fd, target.size, plan['guids'])
        for lba, data in builder.records((artifact / 'payload.bin').read_bytes()):
            if layout.pread_exact(target.fd, lba * 512, len(data)) != data:
                raise Failed(f'installed payload differs at LBA {lba}')
        state = layout.region_sha256(target.fd, layout.ABSD_FIRST * 512, layout.ABSD_END * 512)
        erased = erased_regions_exact(target.fd, target.size // 512, (artifact / 'payload.bin').read_bytes())
    finally:
        target.close()
    if state != plan['operator_image']['sha256']:
        raise Failed('installed state partition differs from the operator image')
    files = {}
    for name, expected in plan['esp_files'].items():
        data = subprocess.run(['mtype', '-i', f'{image}@@{layout.ESP_FIRST * 512}', '::/' + name],
                              capture_output=True, check=True).stdout
        files[name] = hashlib.sha256(data).hexdigest()
        if files[name] != expected['sha256']:
            raise Failed('installed ESP file differs: ' + name)
    return {'gpt': plan['guids'], 'payload_sha256': plan['payload_sha256'], 'state_sha256': state,
            'erased_regions': erased, 'esp_files': files}


def erased_regions_exact(fd, sectors, payload):
    """Both install regions read exactly zeros overlaid with the payload
    records: no old byte survives outside a record (stale FAT clusters, the
    old partitions' marks, LBA 34..2047)."""
    records = list(builder.records(payload))
    chunk = 1 << 20
    checked = 0
    for start, end in ((0, layout.ABSD_END * 512), ((sectors - 33) * 512, sectors * 512)):
        at, index = start, 0
        while at < end:
            size = min(chunk, end - at)
            want = bytearray(size)
            while index < len(records) and (records[index][0] * 512 + len(records[index][1])) <= at:
                index += 1
            k = index
            while k < len(records) and records[k][0] * 512 < at + size:
                lba, data = records[k]
                lo = max(lba * 512, at)
                hi = min(lba * 512 + len(data), at + size)
                want[lo - at:hi - at] = data[lo - lba * 512:hi - lba * 512]
                k += 1
            if layout.pread_exact(fd, at, size) != want:
                raise Failed(f'install region differs from zeros plus payload near byte {at}')
            at += size
            checked += size
    return {'bytes': checked}


def served(args, code, vars_copy, work, image, serial, key, name, run_qemu, case, save, first):
    """One cold boot of the installed disk: its ESP, its GRUB.CFG (rehearsal
    line), the served kernel; sshd; the round trip; orderly shutdown."""
    entry = case(name)
    port = free_port()
    argv = machine(args.qemu, code, vars_copy(name), work / f'{name}.serial.log', '1G', False)
    argv += disk(image, serial, boot=True)
    argv += ['-netdev', f'user,id=n0,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{port}-:22', '-device', 'e1000,netdev=n0']
    boot = Boot(argv, work, name, run_qemu)
    try:
        boot.wait(re.compile(rb'SSH LISTENING'), 600)
        found = boot.wait(HOST_KEY, 60)
        kind, public = found.group(1).decode(), found.group(2).decode()
        entry['host_key'] = {'line': kind, 'public': public, 'fingerprint': found.group(3).decode()}
        # sshd loads the key the file server made (first boot) or found.
        server = re.search(rb'FSD HOST KEY (GENERATED|PRESENT) ', boot.text())
        entry['host_key']['file_server'] = server.group(1).decode() if server else None
        if first is None and (server is None or server.group(1) != b'GENERATED'):
            raise Failed('first served boot did not generate a host key')
        if first is not None and (server is None or server.group(1) != b'PRESENT' or public != first['public']):
            raise Failed('second served boot did not keep the same host key')
        ssh = Ssh(work, key, port, public)
        transcript = entry['ssh'] = {}

        def call(command, want=0):
            rc, out, err = ssh.run(command)
            transcript[command] = {'rc': rc, 'stdout': out.decode(errors='replace')[-2000:],
                                   'stderr': err.decode(errors='replace')[-500:]}
            save()
            if rc != want:
                raise Failed(f'{name}: `{command}` exited {rc}: {err[-300:]!r}')
            return out
        call('release')
        call('logs --list-boots')
        if first is None:
            blob = work / 'roundtrip.bin'
            blob.write_bytes(os.urandom(1 << 20))
            text = work / 'roundtrip.txt'
            text.write_text('ABSD Igner rehearsal persistence round trip v1\n')
            files = {'/home/operator/roundtrip.bin': hashlib.sha256(blob.read_bytes()).hexdigest(),
                     '/home/operator/roundtrip.txt': hashlib.sha256(text.read_bytes()).hexdigest()}
            ssh.put(blob, '/home/operator/roundtrip.bin')
            ssh.put(text, '/home/operator/roundtrip.txt')
            call('sync')
        else:
            files = first['files']
        for path, digest in files.items():
            out = call(f'sha256sum {path}')
            if not out.decode(errors='replace').startswith(digest):
                raise Failed(f'{name}: {path} reads back as {out[:80]!r}, want {digest}')
        entry['files'] = files
        rc, _, _ = ssh.run('shutdown', timeout=60)
        transcript['shutdown'] = {'rc': rc}
        boot.wait(re.compile(rb'^SERVED SHUTDOWN FINALIZED status=0', re.M), 300)
        boot.wait(re.compile(rb'^DURABLE WORKLOAD OK', re.M), 120)
        boot.settle(quiet=5.0)
    finally:
        entry['qemu_exit'] = boot.stop()
    text = boot.text()
    if b'PANIC' in text or b'KERNEL FAULT' in text or b'WORKLOAD FAILED' in text:
        raise Failed(f'{name}: fault in the served boot')
    tree = state_files(image)
    for path, digest in files.items():
        if hashlib.sha256(tree.get(path, b'')).hexdigest() != digest:
            raise Failed(f'{name}: host reader does not find {path} with its bytes')
    if host_public(tree.get(SEED_PATH)) != public:
        raise Failed(f'{name}: the state partition\'s seed is not the key sshd presented')
    fence = storage_fence_state.parse(tree.get(storage_fence_state.PATH, b''))
    entry['checks'] = {'host_reader_files': True, 'host_key_from_seed': True, 'storage_fence': fence}
    if fence != 'clean':
        raise Failed(f'{name}: orderly shutdown left the storage fence {fence!r}')
    entry['status'] = 'PASS'
    save()
    return {'public': public, 'files': files}
