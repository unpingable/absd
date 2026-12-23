#!/usr/bin/env python3
"""Actual QMP removal/rebind -> native Console, one bounded guest per case."""
from functools import partial
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import sys
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
base = runpy.run_path(str(ROOT / 'scripts/usb-keyboard-test.py'))
require, Guest, console_bytes = (base[x] for x in ['require', 'Guest', 'console_bytes'])
CASES = ['cycles', 'empty', 'unsupported', 'during-recovery', 'stall', 'babble', 'short', 'transaction',
         'large-header', 'bad-prefix', 'bad-device', 'swap', 'late-entry', 'reset-timeout', 'budget', 'swap-enumerating']
IRQ_SAMPLE = re.compile(rb'USB KEYBOARD IRQ (running|quiet|final) generation=(\d+) delivered=(\d+) late=(\d+)\n')


HALTED = b'USB KEYBOARD HALTED stop=device-reported bme-readback=clear\n'
# 080c3678 checks the full restart window before the boot DMA balance.
# The aged-window DMA refusal has its own test in xhci-recovery-clock.rs.
WINDOW_FULL = b'USB KEYBOARD RECOVERY REFUSED budget=32 statics=reserved'
BURST_RESULT = rb'USB KEYBOARD (REBOUND generation=\d+ port=\d+ slot=1|' + re.escape(WINDOW_FULL.removeprefix(b'USB KEYBOARD ')) + rb')$'
OBSERVATIONS = rb' reset=1 halted=1 bme-readback=clear$'
FRESH = re.compile(rb'^USB KEYBOARD DMA generation=(\d+) stop=device-reported old=retained old-set=(\d+) pool=fresh set=(\d+) remaining=(\d+)' + OBSERVATIONS, re.M)
RECLAIM = re.compile(rb'^USB KEYBOARD RECLAIM generation=(\d+) stop=enforced r3=confirmed set=(\d+)' + OBSERVATIONS, re.M)
QUARANTINED = b'USB KEYBOARD QUARANTINED statics=reserved stop=unconfirmed bme-readback=unobserved'
# A quarantined controller was never confirmed stopped, so the orderly end
# withholds power-off and the switch-off advice: halt(1), debug-exit 7
# (docs/PROCESS-STARTUP.md, "Halt and restart"; src/main.rs orderly_end).
INCOMPLETE_STATUS = 7
INCOMPLETE_END = (b'\nABSD BOOT OK\nShutting down.\n'
                  b'USB stop or event drain unconfirmed. Controller memory retained.\n'
                  b'SHUTDOWN INCOMPLETE. Check the disk before resuming work.\n')
END_RECORD = re.compile(rb'^(?:ABSD BOOT OK|Shutting down\.|.*(?:unconfirmed\. |could not be confirmed|SHUTDOWN INCOMPLETE|ABSD UNCLEAN|DEVICE END |safe to switch off).*)\n', re.M)


def check_kvm_irq(serial, quiet, enqueues):
    # The in-kernel LAPIC has no QEMU userspace delivery trace. Require
    # vector-handler progress between running and quiet in each generation
    # that enqueued input, followed by an unchanged terminal snapshot.
    start = None
    accounted = 0
    stops = []
    finals = []
    for sample in IRQ_SAMPLE.finditer(serial):
        stage = sample[1]
        values = tuple(map(int, sample.groups()[1:]))
        if stage == b'running':
            start = (sample.end(), values)
        elif stage == b'quiet':
            require(serial[sample.end():].startswith(b'USB KEYBOARD QUIET '), 'IRQ sample outside quiet boundary')
            stops.append((sample.end(), values))
            if start is not None:
                offset, previous = start
                count = serial.count(b'USB KEYBOARD ENQUEUED ', offset, sample.start())
                if count:
                    require(values[0] == previous[0] and values[1] > previous[1],
                            'no BSP USB interrupt progress during input')
                    accounted += count
            start = None
        else:
            finals.append((sample.start(), values))
    require(accounted == enqueues, 'missing BSP USB interrupt witness for input')
    require(stops and stops[-1][0] == quiet, 'missing final quiet IRQ snapshot')
    require(len(finals) == 1 and quiet < finals[0][0] < serial.index(b'SHELL SESSION OK\n'),
            'missing terminal IRQ snapshot')
    require(stops[-1][1] == finals[0][1], 'interrupt after final quiet')


def check(data, minimum, fault=False, quarantine=False, expected_fault=None, quarantine_after_reset=False, *, enforced=False, burst=False, accel='tcg'):
    require(accel in {'tcg', 'kvm'}, 'unsupported acceleration')
    serial = console_bytes(data)
    require(b'SHELL SESSION OK\n' in serial and b'ABSD BOOT OK\n' in serial, 'native session did not finish')
    require(not re.search(rb'PANIC|KERNEL FAULT', serial), 'driver failed')
    if not enforced:
        require(not re.search(rb'\bRECLAIM(?:ED)?\b|\bstate=free\b', serial, re.M),
                'unenforced recovery claimed reclamation')
    if base['ROUTE'] == 'msi':
        # Re-arms reprogram the same transport; the mode is stated once, at the first claim.
        base['check_route'](data, 'msi')
    require((b'USB KEYBOARD QUARANTINED ' in serial) == quarantine, 'unexpected quarantine disposition')
    if quarantine:
        require(serial.endswith(INCOMPLETE_END) and len(END_RECORD.findall(serial)) == 4,
                'quarantine did not end as one incomplete shutdown')
        terminal = serial.rfind(b'USB KEYBOARD QUARANTINED ')
        require(serial.startswith(QUARANTINED + b'\n', terminal), 'missing quarantine observations')
        require(not re.search(rb'USB KEYBOARD (?:SUCCESSOR|DMA|RECLAIM|REBOUND|ENQUEUED|STATE (?:Running|Fenced|Halting|Draining|Clean|Recovering|Watching))\b', serial[terminal:]), 'quarantined generation progressed')
        # The session outlives its keyboard: a program run after the
        # quarantine finishes and the shell then ends in good order.
        shell = base['shell_bytes'](data)
        at = shell.rfind(QUARANTINED + b'\n')
        for marker in (b'shell: hello-b exited 0\n', b'shell: bye\n', b'SHELL SESSION OK\n'):
            at = shell.find(marker, at)
            require(at >= 0, f'shell unusable after quarantine: missing {marker!r}')
    else:
        require(not re.search(rb'SHUTDOWN INCOMPLETE|drain unconfirmed|ABSD UNCLEAN', serial),
                'clean stop reported as incomplete')
    failures = re.findall(rb'USB KEYBOARD FAILED ([^\n]+)', serial)
    require(len(failures) == (int(fault) if expected_fault is None else expected_fault[0]), 'unexpected runtime fault count')
    if failures:
        require(all(f.startswith(b'Keyboard(Completion' if expected_fault is None else expected_fault[1]) for f in failures), 'wrong fixture fault')
    if expected_fault and expected_fault[0] == 1 and expected_fault[1].startswith(b'Keyboard(CompletionCode(') and not burst:
        failure = b'USB KEYBOARD FAILED ' + expected_fault[1]
        require(expected_fault[1] in {f'Keyboard(CompletionCode({n}))'.encode() for n in (3, 4, 6, 13)},
                'unexpected completion was treated as recoverable')
        after = serial.split(failure, 1)[1]
        for marker in (b'USB KEYBOARD REBOUND ', b'USB KEYBOARD ENQUEUED bytes=1 ',
                       b'shell: hello-b exited 0', b'USB KEYBOARD FENCED reason=processes finished',
                       b'SHELL SESSION OK', b'ABSD BOOT OK'):
            require(marker in after, f'missing post-fault evidence {marker!r}')
            after = after.split(marker, 1)[1]
    fenced = False
    for line in serial.splitlines():
        if b'USB KEYBOARD FENCED ' in line or b'USB KEYBOARD STATE Fenced' in line:
            fenced = True
        if b'USB KEYBOARD REBOUND ' in line:
            fenced = False
        require(not (fenced and b'USB KEYBOARD ENQUEUED ' in line), 'input between fence and successor commit')
    successors = [(int(a), int(b)) for a, b in re.findall(rb'USB KEYBOARD SUCCESSOR retired=(\d+) generation=(\d+)', serial)]
    require(len(successors) >= minimum, 'missing successor construction')
    require(all(b == a + 1 for a, b in successors), 'generation revived or skipped')
    require(all(a[1] == b[0] for a, b in zip(successors, successors[1:])), 'generation history diverged')
    markers = list(re.finditer(rb'^USB KEYBOARD SUCCESSOR retired=(\d+) generation=(\d+) attempt=\d+$', serial, re.M))
    require(len(markers) == len(successors), 'incomplete successor record')
    if enforced:
        require(re.search(rb'^XHCI CONTAINED pages=\d+ scratchpads=\d+ vector=d0$', serial, re.M),
                'missing initial xHCI grant')
    previous_set = 0
    remaining = 32
    for index, (marker, (_, generation)) in enumerate(zip(markers, successors)):
        start = marker.start()
        previous = markers[index - 1].end() if index else 0
        prior = serial[previous:start]
        require(0 <= prior.rfind(HALTED) < prior.rfind(b'USB KEYBOARD QUIET '),
                'successor before halted readback and quiet')
        end = markers[index + 1].start() if index + 1 < len(markers) else len(serial)
        attempt = serial[start:end]
        records = list((RECLAIM if enforced else FRESH).finditer(attempt))
        claims = re.findall(rb'^USB KEYBOARD (?:DMA|RECLAIM) generation=', attempt, re.M)
        rebound = attempt.find(f'USB KEYBOARD REBOUND generation={generation} '.encode())
        watching = attempt.find(b'USB KEYBOARD STATE Watching\n')
        running = min((at for at in (rebound, watching) if at >= 0), default=-1)
        require(len(records) == len(claims) <= 1, 'invalid memory disposition')
        if running >= 0:
            require(records and records[0].end() < running, 'controller started before DMA set selection')
        if enforced:
            require(not records or records[0].groups() == (str(generation).encode(), str(previous_set).encode()),
                    'wrong enforced generation or set')
            if records:
                require(re.search(rb'^AMDVI COMPLETION step=xhci-block .* result=ok$', prior, re.M),
                        'missing confirmed block for this successor')
            if running >= 0:
                require(re.search(rb'^AMDVI COMPLETION step=xhci-resume .* result=ok$',
                                  attempt[records[0].end():running], re.M),
                        'missing confirmed grant before controller restart')
        elif records:
            current, old, new, available = map(int, records[0].groups())
            require((current, old, new, available) == (generation, previous_set, previous_set + 1, remaining - 1),
                    'fresh DMA set or budget diverged')
            previous_set, remaining = new, available
    if burst:
        # A window refusal alone says nothing about the DMA sets. Demand
        # every fresh selection and the terminal stop on the final set.
        require(len(markers) == serial.count(b'USB KEYBOARD SUCCESSOR ') == 32 and remaining == 0,
                'wrong exhaustion boundary')
        require(serial.count(b'USB KEYBOARD RECOVERY REFUSED') == 1, 'missing or repeated burst refusal')
        terminal = serial.rfind(b'\n' + WINDOW_FULL + b'\n')
        last = serial.rfind(b'USB KEYBOARD REBOUND generation=33 ')
        require(markers[-1].end() < last < serial.rfind(HALTED) < serial.rfind(b'USB KEYBOARD QUIET ') < terminal,
                'burst did not stop cleanly before window refusal')
        require(not re.search(rb'USB KEYBOARD (?:SUCCESSOR|DMA|REBOUND|ENQUEUED|STATE)\b', serial[terminal:]),
                'restart after window refusal')
    progress = re.findall(rb'USB KEYBOARD (?:RECOVERY )?PROGRESS tick=(\d+) events=(\d+) acknowledged=(\d+)', serial)
    require(all(0 < int(n) <= 8 for _, n, _ in progress), 'event bound exceeded')
    require(len({t for t, _, _ in progress}) == len(progress), 'multiple event pumps in one tick')
    require(all(int(a[2]) < int(b[2]) for a, b in zip(progress, progress[1:])), 'event acknowledgement regressed')
    require(len(base['VECTOR'].findall(data)) == len(base['DELIVERY'].findall(data)), 'wrong interrupt route')
    enqueues = serial.count(b'USB KEYBOARD ENQUEUED ')
    require(base['normal_reports'](data) >= enqueues, 'missing actual normal-IN completions')
    quiet = serial.rfind(b'USB KEYBOARD QUIET ')
    require(quiet >= 0, 'no final clean stop or clean predecessor to quarantine')
    if accel == 'tcg':
        require(not enqueues or base['DELIVERY'].search(data), 'no actual BSP USB delivery')
    elif not quarantine:
        check_kvm_irq(serial, quiet, enqueues)
    else:
        # Current quarantine fixtures exercise the refusal through serial.
        require(not enqueues, 'unexpected keyboard input before quarantine')
    if quarantine_after_reset:
        require(quarantine, 'reset quarantine boundary requires quarantine')
        quiet = serial.rfind(b'USB KEYBOARD QUARANTINED ')
        require(quiet >= 0, 'missing terminal quarantine boundary')
    after = data[base['raw_position'](data, quiet):]
    require(not base['VECTOR'].search(after), 'interrupt after final quiet')
    require(not re.search(rb'usb_xhci_(oper_write|runtime_write|port_write|doorbell_write)\b|msix_write_config ', after), 'device write after final quiet')
    require(b'USB KEYBOARD ENQUEUED ' not in serial[quiet:], 'input after final stop')


def run_case(name, qemu, work, *, accel='tcg'):
    fault = name in {'stall', 'babble', 'short', 'transaction'}
    empty = name in {'empty', 'large-header', 'bad-prefix', 'bad-device', 'swap', 'late-entry', 'reset-timeout', 'budget', 'swap-enumerating'} or fault
    variant = 'recover-late-entry' if name == 'late-entry' else 'recover-reset-timeout' if name in {'reset-timeout', 'during-recovery'} else 'recover-enumeration-hold' if name == 'swap-enumerating' else 'recover'
    g = Guest('recover-' + name, qemu, work, serial=True, variant=variant, keyboard=not empty, accel=accel)
    judge = partial(check, accel=accel)
    minimum = 1
    try:
        g.wait(rb'^> ', prompt=True)
        if name == 'late-entry':
            g.wait(re.escape(QUARANTINED) + rb'$')
            require(b'USB KEYBOARD RECOVERY FIXTURE late-entry source=software-entry' in g.console(), 'missing explicit late-entry fixture')
            g.write_serial('hello-b\n')
            g.wait(rb'shell: hello-b exited 0', shell=True)
            g.write_serial('quit\n')
            judge(g.finish(INCOMPLETE_STATUS), 1, quarantine=True, expected_fault=(1, b'Keyboard(RetirementUncertain)'))
            return
        if name == 'reset-timeout':
            g.wait(rb'USB KEYBOARD FAILED Keyboard\(ResetTimeout\)')
            g.wait(re.escape(QUARANTINED) + rb'$')
            require(g.console().count(b'USB KEYBOARD SUCCESSOR ') == 1, 'reset timeout retried')
            g.write_serial('hello-b\n')
            g.wait(rb'shell: hello-b exited 0', shell=True)
            g.write_serial('quit\n')
            judge(g.finish(INCOMPLETE_STATUS), 1, quarantine=True, expected_fault=(1, b'Keyboard(ResetTimeout)'), quarantine_after_reset=True)
            return
        if name == 'swap-enumerating':
            g.wait(rb'USB KEYBOARD STATE Watching$')
            before = len(g.data())
            g.qmp.execute('stop')
            for port in [1, 2]:
                g.qmp.execute('device_add', driver='usb-mouse', id=f'mouse{port}', bus='xhci.0', port=str(port))
            g.qmp.execute('cont')
            g.wait(rb'USB KEYBOARD RECOVERY FIXTURE enumeration-held port=5 source=completion-defer$', before)
            before = len(g.data())
            g.qmp.execute('stop')
            g.qmp.execute('device_del', id='mouse1')
            g.qmp.execute('device_add', driver='usb-kbd', id='kbd', bus='xhci.0', port='1')
            g.qmp.execute('cont')
            g.wait(rb'USB KEYBOARD ENUMERATION CHANGE port=5 scanned_through=[56]$', before)
            g.wait(rb'USB KEYBOARD REBOUND generation=\d+ port=5 slot=1$', before)
            g.type('hello-b\n')
            g.wait(rb'shell: hello-b exited 0', shell=True)
            g.type('quit\n', final=True)
            judge(g.finish(), 3)
            return
        if name in {'large-header', 'bad-prefix', 'bad-device'}:
            g.wait(rb'USB KEYBOARD STATE Watching$')
            module = runpy.run_path(str(ROOT / 'scripts/usb-large-descriptor.py'))
            path = Path(g.scratch.name) / 'lower'
            g.fixture = module['LargeDescriptor'](path, work / (name + '-device.json'),
                descriptor_fault='prefix' if name == 'bad-prefix' else 'device' if name == 'bad-device' else None)
            g.qmp.execute('chardev-add', id='fixture', backend={'type': 'socket', 'data': {'server': False, 'addr': {'type': 'unix', 'data': {'path': str(path)}}}})
            before = len(g.data())
            g.qmp.execute('device_add', driver='usb-redir', id='fixture', chardev='fixture', bus='xhci.0', port='1')
            g.wait(rb'USB KEYBOARD UNSUPPORTED port=5$', before)
            g.wait(rb'USB KEYBOARD STATE Watching$', before)
            before = len(g.data())
            g.qmp.execute('device_add', driver='usb-kbd', id='kbd', bus='xhci.0', port='2')
            g.wait(rb'USB KEYBOARD REBOUND generation=\d+ port=6 slot=1$', before)
            if name == 'large-header':
                configs = [r for r in g.fixture.records if r.get('descriptor') == 2]
                require(configs and all(r['requested'] == 9 for r in configs), 'runtime fetched oversized configuration')
            require(g.fixture.error is None, f'descriptor fixture failed: {g.fixture.error}')
            g.type('quit\n', final=True)
            judge(g.finish(), 3)
            return
        if name == 'swap':
            g.wait(rb'USB KEYBOARD STATE Watching$')
            before = len(g.data())
            g.qmp.execute('device_add', driver='usb-mouse', id='mouse', bus='xhci.0', port='1')
            g.wait(rb'USB KEYBOARD UNSUPPORTED port=5$', before)
            g.wait(rb'USB KEYBOARD STATE Watching$', before)
            before = len(g.data())
            g.qmp.execute('stop')
            g.qmp.execute('device_del', id='mouse')
            g.qmp.execute('device_add', driver='usb-kbd', id='kbd', bus='xhci.0', port='1')
            g.qmp.execute('cont')
            g.wait(rb'USB KEYBOARD REBOUND generation=\d+ port=5 slot=1$', before)
            g.type('quit\n', final=True)
            judge(g.finish(), 3)
            return
        if fault or name == 'budget':
            g.wait(rb'USB KEYBOARD STATE Watching$')
            module = runpy.run_path(str(ROOT / 'scripts/usb-large-descriptor.py'))
            path = Path(g.scratch.name) / 'keyboard'
            g.fixture = module['LargeDescriptor'](path, work / (name + '-device.json'), keyboard=True)
            g.qmp.execute('chardev-add', id='fixture', backend={'type': 'socket', 'data': {'server': False, 'addr': {'type': 'unix', 'data': {'path': str(path)}}}})
            before = len(g.data())
            g.qmp.execute('device_add', driver='usb-redir', id='fixture', chardev='fixture', bus='xhci.0', port='1')
            require(g.fixture.connected.wait(timeout=5), 'keyboard fixture did not connect')
            g.wait(rb'USB KEYBOARD REBOUND generation=\d+ port=\d+ slot=1$', before)
            if name == 'budget':
                # The production delay caps at 60 s of guest ticks.
                # Bound the burst as a whole and each reconstruction.
                burst_deadline = time.monotonic() + 2100
                faults = 0
                for _ in range(33):
                    g.deadline = min(burst_deadline, time.monotonic() + 90)
                    before = len(g.data())
                    g.fixture.input(bytes(8), status=4)
                    g.wait(rb'USB KEYBOARD FAILED Keyboard\(CompletionCode\(6\)\)', before)
                    faults += 1
                    result = g.wait(BURST_RESULT, before)
                    if result[1].startswith(b'RECOVERY REFUSED'):
                        break
                else:
                    require(False, 'successor budget did not terminate recovery')
                g.write_serial('hello-b\n')
                g.wait(rb'shell: hello-b exited 0', shell=True)
                g.write_serial('quit\n')
                judge(g.finish(), 32, expected_fault=(faults, b'Keyboard(CompletionCode(6))'), burst=True)
                return
            before = len(g.data())
            status = {'stall': 4, 'babble': 6, 'short': 0, 'transaction': 5}[name]
            g.fixture.input(bytes(7 if name == 'short' else 8), status=status)
            expected = {'stall': 6, 'babble': 3, 'short': 13, 'transaction': 4}[name]
            g.wait(rb'USB KEYBOARD FAILED Keyboard\(CompletionCode\(' + str(expected).encode() + rb'\)\)', before)
            g.wait(rb'USB KEYBOARD REBOUND generation=\d+ port=\d+ slot=1$', before)
            for letter in 'hello-b\n':
                usage = 0x28 if letter == '\n' else 0x2d if letter == '-' else ord(letter) - ord('a') + 4
                before = len(g.data())
                g.fixture.input(bytes([0, 0, usage, 0, 0, 0, 0, 0]))
                g.wait(rb'USB KEYBOARD ENQUEUED bytes=1 ', before)
                before = len(g.data())
                g.fixture.input(bytes(8))
                g.wait(rb'USB KEYBOARD PROGRESS ', before)
            g.wait(rb'shell: hello-b exited 0', shell=True)
            require(g.fixture.error is None, f'keyboard fixture failed: {g.fixture.error}')
            g.write_serial('quit\n')
            judge(g.finish(), 3, expected_fault=(1, f'Keyboard(CompletionCode({expected}))'.encode()))
            return
        elif name == 'empty':
            g.wait(rb'USB KEYBOARD STATE Watching$')
            before = len(g.data())
            g.write_serial('hello-b\n')
            g.wait(rb'shell: hello-b exited 0', before, shell=True)
            before = len(g.data())
            g.qmp.execute('device_add', driver='usb-kbd', id='kbd', bus='xhci.0', port='1')
            g.wait(rb'USB KEYBOARD REBOUND generation=\d+ port=\d+ slot=1$', before)
            minimum = 2
            g.type('quit\n', final=True)
        else:
            g.type('hello-b\n')
            g.wait(rb'shell: hello-b exited 0', shell=True)
            for cycle in range(3 if name == 'cycles' else 1):
                before = len(g.data())
                g.qmp.execute('device_del', id='kbd')
                g.wait(rb'USB KEYBOARD SUCCESSOR ', before)
                if name == 'during-recovery':
                    g.wait(rb'USB KEYBOARD RECOVERY FIXTURE reset-pending source=observation-substitution', before)
                    # Actual process exit during an explicitly held reset
                    # observation; no claim QEMU's synchronous HCRST is slow.
                    g.write_serial('quit\n')
                    data = g.finish()
                    serial = console_bytes(data)
                    require(b'interrupted=ResetWait' in serial, 'wrong interrupted phase')
                    require(b'USB KEYBOARD RECOVERY STOP RESET WAIT source=observation-substitution' in serial, 'stop did not exercise reset-pending wait')
                    # The retiring successor need not have reached reconstruction.
                    check(data, 1)
                    return
                g.wait(rb'USB KEYBOARD STATE Watching$', before)
                start = len(g.data())
                g.write_serial('hello-b\n')
                g.wait(rb'shell: hello-b exited 0', start, shell=True)
                if name == 'unsupported':
                    start = len(g.data())
                    g.qmp.execute('device_add', driver='usb-mouse', id='mouse', bus='xhci.0', port='1')
                    g.wait(rb'USB KEYBOARD UNSUPPORTED port=5$', start)
                    g.wait(rb'USB KEYBOARD STATE Watching$', start)
                    start = len(g.data())
                    g.qmp.execute('device_add', driver='usb-kbd', id='kbd', bus='xhci.0', port='2')
                else:
                    start = len(g.data())
                    g.qmp.execute('device_add', driver='usb-kbd', id='kbd', bus='xhci.0', port='1')
                g.wait(rb'USB KEYBOARD REBOUND generation=\d+ port=\d+ slot=1$', start)
                start = len(g.data())
                g.type('hello-b\n')
                g.wait(rb'shell: hello-b exited 0', start, shell=True)
            minimum = 6 if name == 'cycles' else 3 if name == 'unsupported' else 2
            g.type('quit\n', final=True)
        judge(g.finish(), minimum)
    finally:
        g.close()


def self_test():
    good = (b'USB KEYBOARD READY\n'
            b'usb_xhci_xfer_start 0x123: slotid 1, epid 3, streamid 0\n'
            b'usb_xhci_xfer_success 0x123: len 8\n'
            b'apic_deliver_irq dest 0 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0\n'
            b'USB KEYBOARD ENQUEUED bytes=1 total=1 dropped=0\n'
            b'USB KEYBOARD FENCED reason=disconnected\n'
            b'USB KEYBOARD HALTED stop=device-reported bme-readback=clear\nUSB KEYBOARD QUIET late=0\n'
            b'USB KEYBOARD SUCCESSOR retired=1 generation=2 attempt=1\n'
            b'USB KEYBOARD DMA generation=2 stop=device-reported old=retained old-set=0 pool=fresh set=1 remaining=31 reset=1 halted=1 bme-readback=clear\n'
            b'USB KEYBOARD REBOUND generation=2 port=5 slot=1\n'
            b'USB KEYBOARD PROGRESS tick=20 events=1 acknowledged=10\n'
            b'USB KEYBOARD FENCED reason=processes finished\n'
            b'USB KEYBOARD HALTED stop=device-reported bme-readback=clear\nUSB KEYBOARD QUIET late=0\n'
            b'SHELL SESSION OK\nABSD BOOT OK\n')
    check(good, 1)
    for code in (3, 4, 6, 13, 5):
        marker = f'Keyboard(CompletionCode({code}))'.encode()
        failed = good.replace(b'USB KEYBOARD FENCED reason=disconnected', b'USB KEYBOARD FAILED '+marker+b'\nUSB KEYBOARD FENCED reason=runtime fault')
        try:
            check(failed, 1, expected_fault=(1, marker))
        except RuntimeError:
            pass
        else:
            raise RuntimeError('accepted fault without subsequent keyboard use')
        used = failed.replace(b'USB KEYBOARD ENQUEUED bytes=1 total=1 dropped=0\n', b'').replace(b'USB KEYBOARD PROGRESS tick=20', b'USB KEYBOARD ENQUEUED bytes=1 total=2 dropped=0\nshell: hello-b exited 0\nUSB KEYBOARD PROGRESS tick=20')
        if code != 5:
            check(used, 1, expected_fault=(1, marker))
        else:
            try:
                check(used, 1, expected_fault=(1, marker))
            except RuntimeError:
                pass
            else:
                raise RuntimeError('accepted recovery from disallowed completion')
    burst = bytearray()
    for attempt in range(1, 33):
        burst.extend(HALTED + b'USB KEYBOARD QUIET late=0\n' +
                     f'USB KEYBOARD SUCCESSOR retired={attempt} generation={attempt+1} attempt={attempt}\n'
                     f'USB KEYBOARD DMA generation={attempt+1} stop=device-reported old=retained old-set={attempt-1} pool=fresh set={attempt} remaining={32-attempt} reset=1 halted=1 bme-readback=clear\n'
                     f'USB KEYBOARD REBOUND generation={attempt+1} port=5 slot=1\n'.encode())
    refused = b'USB KEYBOARD RECOVERY REFUSED budget=32 statics=reserved'
    require(re.fullmatch(BURST_RESULT, refused), 'burst wait missed full restart window')
    tail = good[good.index(b'USB KEYBOARD FENCED reason=processes finished'):]
    complete = bytes(burst) + tail.replace(b'SHELL SESSION OK', refused + b'\nSHELL SESSION OK')
    check(complete, 32, burst=True)
    for bad in (complete.replace(refused, b'USB KEYBOARD RECOVERY REFUSED budget=31 statics=reserved'),
                complete.replace(refused, b'USB KEYBOARD RECOVERY REFUSED reason=dma-retained-budget-exhausted remaining=0 statics=retained'),
                complete.replace(b'set=32 remaining=0', b'set=32 remaining=1'),
                complete.replace(b'REBOUND generation=33 ', b'REBOUND generation=32 '),
                complete.replace(refused, refused + b'\n' + refused),
                complete.replace(refused, refused + b'\nUSB KEYBOARD REBOUND generation=34 port=5 slot=1')):
        try:
            check(bad, 32, burst=True)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('accepted a false burst boundary')
    watching = good.replace(b'USB KEYBOARD REBOUND generation=2 port=5 slot=1',
                            b'USB KEYBOARD STATE Watching')
    check(watching, 1)
    try:
        check(watching.replace(FRESH.search(watching)[0] + b'\n', b''), 1)
    except RuntimeError:
        pass
    else:
        raise RuntimeError('watching accepted without selecting a fresh set')
    block = b'AMDVI COMPLETION step=xhci-block expected=0x1 observed=0x1 result=ok\n'
    resume = b'AMDVI COMPLETION step=xhci-resume expected=0x2 observed=0x2 result=ok\n'
    enforced = (b'XHCI CONTAINED pages=10 scratchpads=0 vector=d0\n' + good
        .replace(b'USB KEYBOARD SUCCESSOR', block + b'USB KEYBOARD SUCCESSOR')
        .replace(FRESH.search(good)[0] + b'\n',
                 b'USB KEYBOARD RECLAIM generation=2 stop=enforced r3=confirmed set=0 reset=1 halted=1 bme-readback=clear\n' + resume))
    check(enforced, 1, enforced=True)
    for missing in (block, resume):
        try:
            check(enforced.replace(missing, b''), 1, enforced=True)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('enforced recovery accepted without confirmed translation')
    session = b'shell: hello-b exited 0\n> shell: bye\n'
    reset_quarantine = (good[:good.index(b'USB KEYBOARD DMA generation=2')]
        + b'usb_xhci_oper_write off 0x00, val 0x00000002\n'
        + b'USB KEYBOARD FAILED Keyboard(ResetTimeout)\nUSB KEYBOARD STATE Quarantined\n'
        + b'USB KEYBOARD QUARANTINED statics=reserved stop=unconfirmed bme-readback=unobserved\n> ' + session + b'SHELL SESSION OK' + INCOMPLETE_END)
    check(reset_quarantine, 1, quarantine=True, expected_fault=(1, b'Keyboard(ResetTimeout)'), quarantine_after_reset=True)
    try:
        check(reset_quarantine.replace(QUARANTINED, b'USB KEYBOARD QUARANTINED statics=reserved'),
              1, quarantine=True, expected_fault=(1, b'Keyboard(ResetTimeout)'), quarantine_after_reset=True)
    except RuntimeError:
        pass
    else:
        raise RuntimeError('quarantine accepted without custody observations')
    for suffix in [b'usb_xhci_oper_write off 0x00, val 0x00000001\n',
                   b'USB KEYBOARD SUCCESSOR retired=2 generation=3 attempt=2\n']:
        try:
            check(reset_quarantine.replace(INCOMPLETE_END, b'\n' + suffix + INCOMPLETE_END[1:]), 1, quarantine=True,
                  expected_fault=(1, b'Keyboard(ResetTimeout)'), quarantine_after_reset=True)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('reset quarantine accepted terminal progress')
    failed = b'USB KEYBOARD FAILED Keyboard(ResetTimeout)\n'
    for unusable in (reset_quarantine.replace(session, b''), reset_quarantine.replace(b'shell: bye\n', b''),
                     reset_quarantine.replace(session, b'').replace(failed, session + failed)):
        try:
            check(unusable, 1, quarantine=True, expected_fault=(1, b'Keyboard(ResetTimeout)'), quarantine_after_reset=True)
        except RuntimeError as error:
            require('shell unusable after quarantine' in str(error), f'wrong rejection reason: {error}')
        else:
            raise RuntimeError('quarantine accepted without a usable shell')
    clean_end = b'DEVICE END storage=drained input=quiesced network=stopped (where present)\nIt is now safe to switch off the computer.\n'
    drain, incomplete = INCOMPLETE_END.splitlines(True)[-2:]
    ends = [INCOMPLETE_END.replace(drain + incomplete, clean_end), INCOMPLETE_END.replace(drain, b''),
            INCOMPLETE_END.replace(incomplete, b''), INCOMPLETE_END.replace(drain + incomplete, incomplete + drain),
            INCOMPLETE_END + incomplete, INCOMPLETE_END + clean_end, drain + INCOMPLETE_END,
            INCOMPLETE_END.replace(drain, drain + b'Device stop or memory protection could not be confirmed.\n'),
            INCOMPLETE_END + b'ABSD UNCLEAN device-stop unconfirmed. Power-off refused.\n']
    for end in ends:
        try:
            check(reset_quarantine.replace(INCOMPLETE_END, b'\n' + end.removeprefix(b'\n')), 1, quarantine=True,
                  expected_fault=(1, b'Keyboard(ResetTimeout)'), quarantine_after_reset=True)
        except RuntimeError as error:
            require('incomplete shutdown' in str(error), f'wrong rejection reason: {error}')
        else:
            raise RuntimeError(f'quarantine accepted another ending: {end!r}')
    try:
        check(good + incomplete, 1)
    except RuntimeError as error:
        require('reported as incomplete' in str(error), f'wrong rejection reason: {error}')
    else:
        raise RuntimeError('clean recovery accepted an incomplete shutdown')
    for status, expected in ((3, INCOMPLETE_STATUS), (15, INCOMPLETE_STATUS), (INCOMPLETE_STATUS, 3)):
        ended = SimpleNamespace(process=SimpleNamespace(wait=lambda timeout: status), deadline=0, data=bytes)
        Guest.finish(ended, status)
        try:
            Guest.finish(ended, expected)
        except RuntimeError as error:
            require(str(error) == f'QEMU exit {status}, expected {expected}', f'wrong rejection reason: {error}')
        else:
            raise RuntimeError(f'exit {status} accepted as {expected}')
    fence = b'USB KEYBOARD FENCED reason=disconnected\n'
    quiet = good.rfind(b'USB KEYBOARD QUIET ')
    negatives = [good.replace(fence, fence + b'USB KEYBOARD ENQUEUED bytes=1\n'),
        good.replace(HALTED, HALTED.replace(b'bme-readback=clear', b'bme-readback=on'), 1),
        good.replace(b'remaining=31 reset=1', b'remaining=31 reset=0'),
        good.replace(b'old=retained', b'old=reusable'),
        good.replace(b'pool=fresh set=1', b'pool=fresh set=0'),
        good.replace(b'remaining=31', b'remaining=32'),
        good.replace(FRESH.search(good)[0] + b'\n', b''),
        good.replace(FRESH.search(good)[0], b'USB KEYBOARD RECLAIM generation=2 reset=1 halted=1 bme-readback=clear'),
        good + b'USB KEYBOARD RECLAIM generation=2 stop=enforced r3=confirmed set=0 reset=1 halted=1 bme-readback=clear\n',
        good + b'XHCI SCRATCHPAD RELEASED state=free installs=1\n',
        good.replace(b'retired=1 generation=2', b'retired=1 generation=1'),
        good + b'USB KEYBOARD ENQUEUED bytes=1\n',
        good[:quiet] + b'USB KEYBOARD QUARANTINED statics=reserved stop=unconfirmed bme-readback=unobserved\n' + good[quiet:],
        good + b'usb_xhci_oper_write off 0x00, val 0x00000001\n',
        good + b'apic_deliver_irq dest 0 dest_mode 0 delivery_mode 0 vector 208 trigger_mode 0\n',
        good.replace(b'events=1 acknowledged=10', b'events=9 acknowledged=10'),
        good.replace(b'USB KEYBOARD PROGRESS tick=20 events=1 acknowledged=10\n',
            b'USB KEYBOARD PROGRESS tick=20 events=1 acknowledged=10\nUSB KEYBOARD PROGRESS tick=20 events=1 acknowledged=11\n'),
        good.replace(b'usb_xhci_xfer_success 0x123: len 8\n', b''),
        good.replace(b'ABSD BOOT OK\n', b''),
        good.replace(b'vector 208 trigger_mode 0', b'vector 208 trigger_mode 1')]
    for data in negatives:
        try:
            check(data, 1)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('recovery oracle accepted a negative control')
    kvm = re.sub(rb'apic_deliver_irq [^\n]+\n', b'', good)
    running = b'USB KEYBOARD IRQ running generation=1 delivered=5 late=0\n'
    stop = b'USB KEYBOARD IRQ quiet generation=1 delivered=6 late=0\n'
    final = b'USB KEYBOARD IRQ final generation=2 delivered=7 late=0\n'
    kvm = kvm.replace(b'USB KEYBOARD READY\n', running + b'USB KEYBOARD READY\n')
    quiet = b'USB KEYBOARD QUIET late=0\n'
    first, rest = kvm.split(quiet, 1)
    kvm = first + stop + quiet + rest.replace(
        quiet, b'USB KEYBOARD IRQ quiet generation=2 delivered=7 late=0\n' + quiet + final)
    check(kvm, 1, accel='kvm')
    kvm_negatives = [
        (kvm.replace(running, b''), 'missing BSP USB interrupt witness'),
        (kvm.replace(stop, stop.replace(b'delivered=6', b'delivered=5')), 'no BSP USB interrupt progress'),
        (kvm.replace(stop, stop.replace(b'generation=1', b'generation=2')), 'no BSP USB interrupt progress'),
        (kvm.replace(final, final.replace(b'late=0', b'late=1')), 'interrupt after final quiet'),
        (kvm.replace(final, b''), 'missing terminal IRQ snapshot'),
    ]
    for data, reason in kvm_negatives:
        try:
            check(data, 1, accel='kvm')
        except RuntimeError as error:
            require(reason in str(error), f'wrong rejection reason: {error}')
        else:
            raise RuntimeError(f'KVM recovery oracle accepted a negative control: {reason}')
    print(f'usb-keyboard-recovery: oracle passed 5 positive and {len(negatives) + 5 + len(ends) + 7 + len(kvm_negatives)} negative controls')


def main():
    if sys.argv[1:] == ['--self-test']:
        self_test()
        return
    selected = os.environ.get('USB_RECOVERY_CASES', '').split() or CASES
    require(not set(selected) - set(CASES), 'unknown recovery case')
    work = ROOT / 'build/usb-keyboard-recovery'
    work.mkdir(parents=True, exist_ok=True)
    qemu = shlex.split(sys.argv[1] if len(sys.argv) > 1 else 'qemu-system-x86_64')
    results = []
    for name in selected:
        run_case(name, qemu, work, accel=base["ACCEL"])
        print(f'usb-keyboard-recovery: {name} PASS', flush=True)
        results.append({'case': name, 'disposition': 'PASS'})
    (work / 'RESULT.json').write_text(json.dumps(results, indent=2) + '\n')


if __name__ == '__main__':
    main()
