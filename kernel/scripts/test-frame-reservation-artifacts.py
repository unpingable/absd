#!/usr/bin/env python3
"""Actual guest adapter evidence and refusal controls; no emulator is launched."""
from pathlib import Path
import json
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
namespace = runpy.run_path(str(root / 'scripts/frame-reservation-experiment.py'))
guest = namespace['guest']
environment = guest.__globals__
checked = []
environment['check'] = lambda *args: checked.append(args)

with tempfile.TemporaryDirectory() as temporary:
    base = Path(temporary)
    for label, result in [('success', 3), ('failure', 2), ('timeout', None)]:
        out = base / label
        elf = out / 'protected/iso/boot/absd-kernel'
        elf.parent.mkdir(parents=True)
        elf.write_bytes(b'owned non-executable metadata fixture')
        (out / 'protected.iso').write_bytes(b'owned non-bootable metadata fixture')
        def execute(command, **keywords):
            assert (out / 'protected.artifacts.json').is_file(), 'media identity missing before launch'
            keywords['stdout'].write(b'actual output retained before terminal result')
            (out / 'protected.serial.log').write_bytes(b'partial guest serial')
            if result is None:
                raise subprocess.TimeoutExpired(command, 120)
            return subprocess.CompletedProcess(command, result)
        environment['subprocess'].run = execute
        try:
            guest(out, 'protected', 'kvm', 32)
        except (AssertionError, subprocess.TimeoutExpired):
            assert result != 3
        else:
            assert result == 3
        event = json.loads((out / 'protected.guest.json').read_text())
        assert event['returncode'] == result
        assert event['timed_out'] == (result is None)
        assert (out / 'protected.qemu.txt').read_bytes() == b'actual output retained before terminal result'
    assert len(checked) == 1, 'failed producer must not enter success oracle'
    # A changed frozen image must refuse before any producer starts.
    calls = []
    environment['subprocess'].run = lambda *args, **kwargs: calls.append(args)
    (base / 'success/protected.iso').write_bytes(b'changed image')
    try:
        guest(base / 'success', 'protected', 'kvm', 32)
    except AssertionError:
        pass
    else:
        raise AssertionError('changed media accepted')
    assert not calls
print('actual reservation adapter: prelaunch identities, output and timeout receipts preserved; changed media refuses')
