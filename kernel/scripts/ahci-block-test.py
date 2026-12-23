#!/usr/bin/env python3
"""QEMU qualification of the AHCI block backend (absd-coord #45, #123 step 3).

Every boot attaches QEMU's `ich9-ahci` with two `ide-hd` disks on
disposable images under build/: port 0 serial `other` (never selected; its
image must stay zero in every case) and port 1 serial `absd`. The cases,
in order:

  none          no ahci- option: the AHCI backend is never probed
  write         ahci-write=absd: patterns, eight-sector run, flush, bounds
  verify        ahci-disk=absd on the same image: fresh-boot re-read, writes
                and flushes refused without a command
  other         ahci-write=not-absd: no disk selected, nothing written (the
                taken-over controller's engines stay stopped)
  device-error  blkdebug fails one read (LBA 100): recover, keep serving
  timeout       fixture: a completed command judged timed out: retire,
                BME reads clear, buffers retained
  stuck-stop    fixture: that, and the stop judged failed: buffers retired,
                unclean halt 3 and power-off refused
  first-read    blkdebug fails every read: the proving read fails, the port
                is withdrawn, no backend, no fallback
  not-emulated  ahci-write=absd naming a disk whose model is not QEMU's: the
                writable selection is refused
  pending       fixture: port 1 judged not idle (a command issued): the
                controller is refused before any controller-wide write (PCI
                command as found, zero counted configuration and AHCI register
                writes, no engine stopped, no IDENTIFY)
  decode-off    fixture: memory decoding judged off: refused before any register
                access, with zero counted writes (enabling decode would be one)
  bare-write    ahci-write=absd with the CPUID hypervisor bit cleared: the
                bind planner refuses the driver (no dev-vm profile without the
                bit, docs/GENERIC-X86.md), the firmware-left bus mastering is
                quiesced by the stop sequence alone, and the driver never takes
                the controller (Refused(Binding))
  bare-read     ahci-disk=absd likewise: no takeover outside a VM in either
                access mode

After each boot the host checks both images (scripts/ahci-image-check.py).
`--self-test` runs the log judge against synthetic logs and their negative
controls without QEMU.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import re
import shlex
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ahci_image_check", HERE / "ahci-image-check.py")
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)

SECTORS = 4096
PCI = r"[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]"
OTHER = (rf'AHCI DISK pci={PCI} port=0 serial="other" model="QEMU HARDDISK" selected=no',
         'AHCI DISK pci=00:04.0 port=0 serial="other" model="QEMU HARDDISK" selected=no')
SELECTED = (rf'AHCI DISK pci={PCI} port=1 serial="absd" model="QEMU HARDDISK" selected=yes',
            'AHCI DISK pci=00:04.0 port=1 serial="absd" model="QEMU HARDDISK" selected=yes')
UNSELECTED = (rf'AHCI DISK pci={PCI} port=1 serial="absd" model="QEMU HARDDISK" selected=no',
              'AHCI DISK pci=00:04.0 port=1 serial="absd" model="QEMU HARDDISK" selected=no')
CONTROLLER = (rf'AHCI CONTROLLER pci={PCI} vendor=8086 device=2922 port=1 serial=absd model=QEMU HARDDISK',
              'AHCI CONTROLLER pci=00:04.0 vendor=8086 device=2922 port=1 serial=absd model=QEMU HARDDISK')
READ_OK = (r'AHCI READ OK lba=0 fnv1a=0x[0-9a-f]{16}', 'AHCI READ OK lba=0 fnv1a=0x7da144b97d054b25')


def disk(access):
    line = f'AHCI DISK lba_bytes=512 sectors={SECTORS} access={access}'
    return (re.escape(line), line)


def literal(line):
    return (re.escape(line), line)


RW = disk('read-write (selected by ahci-write)')
RO = disk('read-only')
FENCE_RW = literal('STORAGE FENCE fence=none reason=not_declared')
FENCE_RO = literal('STORAGE FENCE fence=none reason=read_only')
NO_DEVICE = literal('block: no device')
NO_BACKEND = literal('AHCI QUALIFY FAILED no ahci backend lba=0')
# Admission before bus mastering: SeaBIOS leaves both ports' engines running
# idle, and they are stopped before any IDENTIFY.
# SeaBIOS also leaves bus mastering on; the takeover turns it off, then stops
# both ports' idle engines, before any IDENTIFY.
BME_OFF = (rf'AHCI CONTROLLER pci={PCI} TAKEOVER inherited-bme=on bme-clear=requested bme-readback=clear',
           'AHCI CONTROLLER pci=00:04.0 TAKEOVER inherited-bme=on bme-clear=requested bme-readback=clear')
ADMITTED = [BME_OFF] + [literal(f'AHCI PORT {n} TAKEOVER stop=requested engines=device-reported-stopped inherited-cmd=0000c017') for n in (0, 1)]
NOT_EMULATED_DISK = (rf'AHCI DISK pci={PCI} port=1 serial="absd" model="Samsung SSD 870 EVO 1TB" selected=yes',
                     'AHCI DISK pci=00:04.0 port=1 serial="absd" model="Samsung SSD 870 EVO 1TB" selected=yes')
SERVING = ADMITTED + [OTHER, SELECTED, CONTROLLER]
EXIT_STOP = (rf'DMA STOP pci={PCI} path=ahci-exit outcome=stopped-device-reported bme=clear r4=confirmed',
             'DMA STOP pci=00:04.0 path=ahci-exit outcome=stopped-device-reported bme=clear r4=confirmed')
EXIT_WITHDRAWAL = literal('AHCI PORT WITHDRAWN reason=exit outcome=stopped-device-reported buffers=retained bme-readback=clear')
EXIT = [EXIT_STOP, EXIT_WITHDRAWAL]
UNCLEAN = literal('ABSD UNCLEAN device-stop unconfirmed. Power-off refused.')
NO_CLEAN_END = ['DEVICE END', 'safe to switch off', 'ACPI S5 POWEROFF']
# A failed probe already exits nonzero. Its stop does not override that
# status. A passing retirement fixture instead gets downgraded to halt 3.
PROBE_STOP = (rf'DMA STOP pci={PCI} path=ahci-probe-failure outcome=stop-unconfirmed bme=clear r4=attempted-unconfirmed step=device-stop',
              'DMA STOP pci=00:04.0 path=ahci-probe-failure outcome=stop-unconfirmed bme=clear r4=attempted-unconfirmed step=device-stop')
# Outside a VM (hypervisor bit clear) the C7 bind planner refuses AHCI before
# the driver runs: no dev-vm profile without the bit, and no experimental
# selection (docs/GENERIC-X86.md, owner ruling 2026-12-04). The firmware-left
# bus mastering is stopped by the stop sequence (src/device_stop.rs) and read
# back clear; the driver itself then reports the binding refusal.
BARE = [(r'BIND FACTS fns=\d+ planned=\d+ hv-bit=no dev-vm=off\(no-hv-bit\) exp=off sel=0',
         'BIND FACTS fns=7 planned=7 hv-bit=no dev-vm=off(no-hv-bit) exp=off sel=0'),
        (rf'RECORD DMA QUIESCE pci={PCI} class=010601 cleared seq=ahci-port-stop idle=confirmed bus_master=0 read-back',
         'RECORD DMA QUIESCE pci=00:04.0 class=010601 cleared seq=ahci-port-stop idle=confirmed bus_master=0 read-back'),
        (rf'DMA BIND HINT append dma-experimental dma-uncontained=ahci@{PCI}',
         'DMA BIND HINT append dma-experimental dma-uncontained=ahci@00:04.0'),
        literal('AHCI UNAVAILABLE Refused(Binding)'), NO_DEVICE, NO_BACKEND]

# name: (ISO, blkdebug rule or None, image, exit, required lines in order,
#        forbidden substrings, patterned LBAs of the absd image afterwards)
CASES = {
    'none': ('verify-none', None, 'fresh', 7, [NO_DEVICE, NO_BACKEND],
             ['AHCI DISK', 'AHCI CONTROLLER', 'AHCI UNAVAILABLE', 'BLOCK BACKEND'], ''),
    'write': ('write', None, 'fresh', 3,
              SERVING + [RW, READ_OK, literal('BLOCK BACKEND ahci access=read-write'), FENCE_RW,
                         literal(f'AHCI BLOCK OK lbas=13 sectors={SECTORS}'),
                         literal('AHCI FLUSH OK flush_commands=1'),
                         (r'AHCI BOUNDS OK kernel=OutOfRange device_tfd=0x[0-9a-f]{8} recovered=1',
                          'AHCI BOUNDS OK kernel=OutOfRange device_tfd=0x00000441 recovered=1')] + EXIT,
              ['RETIRED', 'AHCI QUALIFY FAILED'], oracle.WRITE_BOOT),
    'verify': ('verify', None, 'same', 3,
               SERVING + [RO, READ_OK, literal('BLOCK BACKEND ahci access=read-only'), FENCE_RO,
                          literal('AHCI REINIT OK lbas=13'), literal('AHCI READ ONLY OK')] + EXIT,
               ['RETIRED', 'AHCI QUALIFY FAILED'], oracle.WRITE_BOOT),
    'other': ('other', None, 'same', 7,
              ADMITTED + [OTHER, UNSELECTED, literal('AHCI UNAVAILABLE Refused(NotFound)'), NO_DEVICE, NO_BACKEND],
              ['AHCI CONTROLLER pci=00:04.0 vendor', 'BLOCK BACKEND', 'AHCI READ'], oracle.WRITE_BOOT),
    'not-emulated': ('write', None, 'fresh', 7,
                     ADMITTED + [OTHER, NOT_EMULATED_DISK, PROBE_STOP,
                                 literal('AHCI UNAVAILABLE Refused(WriteNotEmulated)'), NO_DEVICE, NO_BACKEND, UNCLEAN],
                     [' vendor=', 'BLOCK BACKEND', 'AHCI READ'] + NO_CLEAN_END, ''),
    'device-error': ('device-error', '[inject-error]\nevent = "read_aio"\nerrno = "5"\nsector = "100"\nonce = "on"\n',
                     'fresh', 3,
                     SERVING + [RW, READ_OK, literal('BLOCK BACKEND ahci access=read-write'),
                                (r'AHCI DEVICE ERROR OK tfd=0x[0-9a-f]{8} recovered=1 then=read,write,flush',
                                 'AHCI DEVICE ERROR OK tfd=0x00000441 recovered=1 then=read,write,flush')] + EXIT,
                     ['RETIRED', 'AHCI QUALIFY FAILED'], '5'),
    'timeout': ('timeout', None, 'fresh', 3,
                SERVING + [RW, READ_OK, literal('BLOCK BACKEND ahci access=read-write'),
                           (rf'DMA STOP pci={PCI} path=ahci-retire outcome=stopped-device-reported bme=clear r4=confirmed',
                            'DMA STOP pci=00:04.0 path=ahci-retire outcome=stopped-device-reported bme=clear r4=confirmed'),
                           (r'AHCI PORT 1 RETIRED after=timeout tfd=[0-9a-f]{8} stop=device-reported buffers=retained command=outcome-unknown bme-readback=clear',
                            'AHCI PORT 1 RETIRED after=timeout tfd=00000050 stop=device-reported buffers=retained command=outcome-unknown bme-readback=clear'),
                           literal('AHCI TIMEOUT OK retired=yes buffers=retained bme-readback=clear later=refused reprobe=refused')],
                ['bme-readback=on', 'stop=unconfirmed', 'buffers=reusable', 'stopped-settled', 'AHCI QUALIFY FAILED'], ''),
    'stuck-stop': ('stuck-stop', None, 'fresh', 15,
                   SERVING + [RW, READ_OK, literal('BLOCK BACKEND ahci access=read-write'),
                              (rf'DMA STOP pci={PCI} path=ahci-retire outcome=stop-unconfirmed bme=clear r4=attempted-unconfirmed step=device-stop',
                               'DMA STOP pci=00:04.0 path=ahci-retire outcome=stop-unconfirmed bme=clear r4=attempted-unconfirmed step=device-stop'),
                              (r'AHCI PORT 1 RETIRED after=timeout tfd=[0-9a-f]{8} stop=unconfirmed buffers=retained command=outcome-unknown bme-readback=clear',
                               'AHCI PORT 1 RETIRED after=timeout tfd=00000050 stop=unconfirmed buffers=retained command=outcome-unknown bme-readback=clear'),
                              literal('AHCI STUCK STOP OK retired=yes buffers=retained bme-readback=clear later=refused reprobe=refused'), UNCLEAN],
                   ['bme-readback=on', 'stop=device-reported', 'buffers=reusable', 'blocked-unresolved', 'stopped-settled',
                    'AHCI QUALIFY FAILED'] + NO_CLEAN_END, ''),
    'first-read': ('verify', '[inject-error]\nevent = "read_aio"\nerrno = "5"\n', 'fresh', 7,
                   SERVING + [RO,
                              (r'AHCI READ FAILED lba=0 Command\(TaskFile \{ tfd: [1-9][0-9]* \}\)',
                               'AHCI READ FAILED lba=0 Command(TaskFile { tfd: 1105 })'),
                              literal('AHCI PORT WITHDRAWN reason=first-read outcome=stopped-device-reported buffers=retained bme-readback=clear'),
                              literal('BLOCK DEVICE FAILED: Device')],
                   ['AHCI READ OK', 'BLOCK BACKEND', 'BLOCK DEVICE OK', 'ABSD BOOT OK', 'RETIRED', 'NVME'], ''),
    'pending': ('pending', None, 'fresh', 7,
                [literal('AHCI PORT 1 PENDING ci=00000000 sact=00000000 fixture=pretend-pending'),
                 # Nothing written before the refusal: the PCI command as found
                 # (DMA INHERITED reported 0x0107), and the counted configuration
                 # and AHCI register writes since the checks began are zero.
                 (rf'AHCI CONTROLLER pci={PCI} REFUSED a port is not idle: no exclusive takeover command=0107 pci_config_writes=0 ahci_register_writes=0 \(left as found\)',
                  'AHCI CONTROLLER pci=00:04.0 REFUSED a port is not idle: no exclusive takeover command=0107 pci_config_writes=0 ahci_register_writes=0 (left as found)'),
                 literal('AHCI UNAVAILABLE Refused(NoController)'), NO_DEVICE, NO_BACKEND],
                ['TAKEOVER', 'AHCI DISK', 'BLOCK BACKEND', 'AHCI PORT 0 PENDING'], ''),
    'decode-off': ('decode-off', None, 'fresh', 7,
                   [(rf'AHCI CONTROLLER pci={PCI} REFUSED memory decoding off: enabling it would write before eligibility command=0107 pci_config_writes=0 ahci_register_writes=0 \(left as found\)',
                     'AHCI CONTROLLER pci=00:04.0 REFUSED memory decoding off: enabling it would write before eligibility command=0107 pci_config_writes=0 ahci_register_writes=0 (left as found)'),
                    literal('AHCI UNAVAILABLE Refused(NoController)'), NO_DEVICE, NO_BACKEND],
                   ['STOPPED', 'bus mastering found on', 'TAKEOVER', 'AHCI DISK', 'BLOCK BACKEND', 'PENDING'], ''),
    'bare-write': ('write', None, 'fresh', 7, BARE,
                   ['AHCI DISK', 'AHCI PORT', 'AHCI CONTROLLER', 'BLOCK BACKEND', 'Refused(OutsideVm)'], ''),
    'bare-read': ('verify', None, 'fresh', 7, BARE,
                  ['AHCI DISK', 'AHCI PORT', 'AHCI CONTROLLER', 'BLOCK BACKEND', 'Refused(OutsideVm)'], ''),
}
# The selected disk's model per case (QEMU's default otherwise).
MODEL = {'not-emulated': 'Samsung SSD 870 EVO 1TB'}
# Extra QEMU words per case: the bare cases hide the hypervisor bit.
EXTRA = {'bare-write': ['-cpu', 'qemu64,-hypervisor'], 'bare-read': ['-cpu', 'qemu64,-hypervisor']}
ALWAYS_FORBIDDEN = ['PANIC', 'KERNEL FAULT', 'SHUTDOWN INCOMPLETE']


def bare_device(lines):
    """The bare refusal names one controller in the producer's order: the
    planner's refusal, its port stop and cleared record, the driver's refusal,
    then its grant hint and the driver's Binding refusal (src/ahci_block.rs)."""
    refused = re.compile(rf'DMA BIND REFUSED driver=ahci pci=({PCI}) reason=(\S+)')
    found = [(i, m) for i, line in enumerate(lines) if (m := refused.fullmatch(line))]
    if sum(line.startswith('DMA BIND REFUSED driver=ahci') for line in lines) != len(found):
        return 'malformed AHCI refusal'
    if len(found) != 2 or any(m.group(2) != 'not-selected' for _, m in found):
        return 'not exactly two AHCI not-selected refusals'
    (first, a), (second, b) = found
    pci = a.group(1)
    if b.group(1) != pci:
        return 'the two AHCI refusals name different controllers'
    stop = f'DMA QUIESCE stopping pci={pci} seq=ahci-port-stop'
    record = f'RECORD DMA QUIESCE pci={pci} class=010601 cleared seq=ahci-port-stop idle=confirmed bus_master=0 read-back'
    stops = [line for line in lines if line.startswith(f"DMA QUIESCE stopping pci={pci} ")]
    if stops != [stop] or lines.count(record) != 1 or not first < lines.index(stop) < lines.index(record) < second:
        return 'the port stop and its record are not once between the refusals for that controller'
    hint = f'DMA BIND HINT append dma-experimental dma-uncontained=ahci@{pci}'
    if lines[second + 1:second + 3] != [hint, 'AHCI UNAVAILABLE Refused(Binding)']:
        return 'the driver refusal is not followed by its hint and Refused(Binding)'
    return None


# Cases whose required lines also bind to one device (bare_device).
SAME_DEVICE = ('bare-write', 'bare-read')
BARE_SAMPLE = [
    'BIND FACTS fns=7 planned=7 hv-bit=no dev-vm=off(no-hv-bit) exp=off sel=0',
    'DMA BIND REFUSED driver=ahci pci=00:04.0 reason=not-selected',
    'DMA QUIESCE stopping pci=00:04.0 seq=ahci-port-stop',
    'RECORD DMA QUIESCE pci=00:04.0 class=010601 cleared seq=ahci-port-stop idle=confirmed bus_master=0 read-back',
    'DMA BIND REFUSED driver=ahci pci=00:04.0 reason=not-selected',
    'DMA BIND HINT append dma-experimental dma-uncontained=ahci@00:04.0',
    'AHCI UNAVAILABLE Refused(Binding)',
]


def judge(name, log, status):
    _, _, _, want, required, forbidden, _ = CASES[name]
    if status != want:
        raise ValueError(f'{name}: exit {status}, expected {want}')
    lines = log.splitlines()
    exits = required[-1] == EXIT_WITHDRAWAL
    positions = []
    for pattern, _ in required:
        found = [index for index, line in enumerate(lines) if re.fullmatch(pattern, line)]
        if len(found) != 1:
            raise ValueError(f'{name}: expected exactly one line matching {pattern!r}, found {len(found)}')
        positions.append(found[0])
    if positions != sorted(positions):
        raise ValueError(f'{name}: required lines out of order')
    # The first-read failure has its own required withdrawal before refusal.
    # Only serving cases retain a live port through the end of qualification.
    if log.count('WITHDRAWN') != int(exits or name == 'first-read'):
        raise ValueError(f'{name}: unexpected withdrawal count')
    if log.count('path=ahci-exit') != int(exits):
        raise ValueError(f'{name}: unexpected exit stop count')
    # Exactly one stop must explain each unclean halt. The probe refusal
    # never reaches a serving CONTROLLER line, so bind to takeover there.
    unclean = required[-1] == UNCLEAN
    if log.count('ABSD UNCLEAN') != int(unclean):
        raise ValueError(f'{name}: unexpected unclean halt count')
    if unclean and (log.count('DMA STOP') != 1 or log.count('RETIRED') != int(name == 'stuck-stop')):
        raise ValueError(f'{name}: ambiguous retirement')
    if exits or unclean:
        stop = next(i for i, pos in enumerate(positions) if lines[pos].startswith('DMA STOP '))
        if positions[stop:] != list(range(positions[stop], len(lines))):
            raise ValueError(f'{name}: stop outside terminal sequence')
        pci = lines[positions[stop]].split()[2]
        for record in (BME_OFF, CONTROLLER, NOT_EMULATED_DISK, SELECTED):
            if record in required and lines[positions[required.index(record)]].split()[2] != pci:
                raise ValueError(f'{name}: stopped another controller')
    for token in forbidden + ALWAYS_FORBIDDEN:
        if token in log:
            raise ValueError(f'{name}: unexpected {token!r}')
    if name in SAME_DEVICE and (reason := bare_device(lines)):
        raise ValueError(f'{name}: {reason}')


def sample(name):
    if name in SAME_DEVICE:
        lines = BARE_SAMPLE + [example for _, example in CASES[name][4][4:]]
        return '\n'.join(['ABSD KERNEL BOOT'] + lines + [''])
    lines = [example for _, example in CASES[name][4]]
    return '\n'.join(['ABSD KERNEL BOOT'] + lines + [''])


def controls(name, log, status):
    """Negative controls on a passing log: each must be rejected."""
    _, _, _, _, required, forbidden, _ = CASES[name]
    negatives = {'wrong exit': (log, status ^ 4),
                 'extra withdrawal': ('WITHDRAWN\n' + log, status),
                 'unrelated failure': ('ABSD UNCLEAN other\n' + log, status)}
    if required[-1] == UNCLEAN:
        stop = next(line for line in log.splitlines() if line.startswith('DMA STOP '))
        negatives['wrong halt'] = (log, 3 if name == 'stuck-stop' else 15)
        negatives['second stop'] = (stop.replace('stop-unconfirmed', 'stopped-device-reported') + '\n' + log, status)
        negatives['second retirement'] = ('AHCI PORT 0 RETIRED\n' + log, status)
        negatives['intervening activity'] = (log.replace(stop, stop + '\nextra activity'), status)
    if required[-1] == EXIT_WITHDRAWAL:
        stop, withdrawal = log.splitlines()[-2:]
        negatives['early exit'] = (stop + '\n' + withdrawal + '\n' + '\n'.join(log.splitlines()[:-2]), status)
        negatives['unconfirmed stop'] = (log.replace('r4=confirmed', 'r4=attempted-unconfirmed'), status)
        negatives['bad withdrawal'] = (log.replace('reason=exit', 'reason=first-read'), status)
    if required[-1] in (EXIT_WITHDRAWAL, UNCLEAN):
        negatives['late activity'] = (log + 'AHCI READ OK\n', status)
        pci = stop.split()[2]
        other = 'pci=00:05.0' if pci != 'pci=00:05.0' else 'pci=00:06.0'
        negatives['wrong controller'] = (log.replace(stop, stop.replace(pci, other)), status)
    for pattern, _ in required:
        line = next(line for line in log.splitlines() if re.fullmatch(pattern, line))
        negatives['missing ' + line] = (log.replace(line + '\n', '', 1), status)
        negatives['repeated ' + line] = (log + line + '\n', status)
    lines = log.splitlines()
    first = next(line for line in lines if re.fullmatch(required[0][0], line))
    last = next(line for line in lines if re.fullmatch(required[-1][0], line))
    if first != last:
        swapped = log.replace(first, '\0').replace(last, first).replace('\0', last)
        negatives['order'] = (swapped, status)
    for token in forbidden + ALWAYS_FORBIDDEN:
        negatives['forbidden ' + token] = (log + token + '\n', status)
    if name in SAME_DEVICE:
        refusal = 'DMA BIND REFUSED driver=ahci pci=00:04.0 reason=not-selected'
        negatives['old stop'] = (log.replace(BARE_SAMPLE[2], BARE_SAMPLE[2] + ' (dma-quiesce=off skips)'), status)
        negatives['both refusals missing'] = (log.replace(refusal + '\n', ''), status)
        negatives['first refusal missing'] = (log.replace(refusal + '\n', '', 1), status)
        negatives['wrong reason'] = (log.replace(refusal, refusal.replace('not-selected', 'vm-only'), 1), status)
        negatives['contradictory refusal'] = (log + refusal.replace('not-selected', 'not-containable') + '\n', status)
        for line in BARE_SAMPLE[1:6]:
            negatives['other controller in ' + line] = (log.replace(line, line.replace('00:04.0', '00:05.0'), 1), status)
        head, _, tail = log.rpartition(refusal)
        negatives['driver refusal other controller'] = (head + refusal.replace('00:04.0', '00:05.0') + tail, status)
        negatives['hint not after the refusal'] = (log.replace(BARE_SAMPLE[5] + '\n', '').replace(
            'AHCI UNAVAILABLE Refused(Binding)\n', 'AHCI UNAVAILABLE Refused(Binding)\n' + BARE_SAMPLE[5] + '\n'), status)
    for label, (negative, code) in negatives.items():
        try:
            judge(name, negative, code)
        except ValueError:
            continue
        raise ValueError(f'{name}: negative survived: {label}')
    return len(negatives)


def self_test():
    total = 0
    for name in CASES:
        log = sample(name)
        judge(name, log, CASES[name][3])
        total += controls(name, log, CASES[name][3])
    print(f'AHCI BLOCK ORACLE OK cases={len(CASES)} controls={total}')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    parser.add_argument('--cases', default=','.join(CASES))
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    names = args.cases.split(',')
    unknown = [name for name in names if name not in CASES]
    if unknown:
        parser.error(f'unknown cases {unknown}')
    root = HERE.parent
    build = root / 'build'
    records = []
    with tempfile.TemporaryDirectory(prefix='ahci-block-', dir=build) as temporary:
        scratch = Path(temporary)
        image = scratch / 'absd.img'
        other = scratch / 'other.img'
        other.write_bytes(bytes(SECTORS * 512))
        zero = sha(other)
        for name in names:
            iso_name, blkdebug, start, _, _, _, written = CASES[name]
            iso = build / f'absd-ahci-{iso_name}.iso'
            if not iso.is_file():
                raise SystemExit(f'missing {iso}: make ahci-iso')
            if start == 'fresh' or not image.exists():
                image.write_bytes(bytes(SECTORS * 512))
            before = sha(image)
            backing = str(image)
            if blkdebug:
                config = scratch / f'{name}.blkdebug'
                config.write_text(blkdebug)
                backing = f'blkdebug:{config}:{image}'
            serial = build / f'ahci-{name}.serial.log'
            serial.unlink(missing_ok=True)
            command = shlex.split(args.qemu) + [
                '-cdrom', str(iso), '-boot', 'd',
                '-device', 'ich9-ahci,id=ahci',
                '-drive', f'if=none,id=other,file={other},format=raw',
                '-device', 'ide-hd,drive=other,bus=ahci.0,serial=other',
                '-drive', f'if=none,id=disk,file={backing},format=raw',
                '-device', 'ide-hd,drive=disk,bus=ahci.1,serial=absd'
                + (f',model={MODEL[name]}' if name in MODEL else ''),
                '-display', 'none', '-serial', 'file:' + str(serial), '-no-reboot',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04'] + EXTRA.get(name, [])
            with (build / f'ahci-{name}.qemu.log').open('w') as out:
                done = subprocess.run(command, stdout=out, stderr=subprocess.STDOUT, timeout=180)
            log = serial.read_text(errors='replace')
            judge(name, log, done.returncode)
            count = controls(name, log, done.returncode)
            patterned = oracle.check(image.read_bytes(), written)
            if sha(other) != zero:
                raise ValueError(f'{name}: the unselected disk changed')
            if start == 'same' and sha(image) != before:
                raise ValueError(f'{name}: the selected image changed on a boot that must not write')
            records.append({'case': name, 'iso': str(iso), 'iso_sha256': sha(iso),
                            'exit': done.returncode, 'controls': count,
                            'serial_sha256': sha(serial), 'image_sha256_before': before,
                            'image_sha256_after': sha(image), 'patterned': patterned,
                            'other_image_zero': True, 'command': command,
                            'blkdebug_configuration': blkdebug})
            print(f'AHCI CASE OK case={name} exit={done.returncode} controls={count} patterned={len(patterned)}')
    (build / 'ahci-block-result.json').write_text(json.dumps(records, indent=2) + '\n')
    print(f'AHCI BLOCK TEST OK cases={len(records)} unselected=unchanged')


if __name__ == '__main__':
    main()
