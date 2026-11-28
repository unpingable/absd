#!/usr/bin/env python3
"""Real binutils/ELF consumers; strip only debug and reject loaded-state changes."""
from pathlib import Path
import hashlib
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
api = runpy.run_path(str(root / 'scripts/frame-reservation-experiment.py'))
with tempfile.TemporaryDirectory() as temporary:
    work = Path(temporary)
    asm = work / 'fixture.S'
    asm.write_text('.file 1 "fixture.S"\n.section .text\n.global _start\n_start:\n.loc 1 1 0\nnop\nret\n.section .data\n.long 0x12345678\n.section .bss\n.skip 64\n')
    layout = work / 'fixture.ld'
    layout.write_text('ENTRY(_start)\nPHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }\nSECTIONS { . = 0x100000; .text : { *(.text) } :code . = 0x200000; .data : { *(.data) } :data .bss : { *(.bss) } :data }\n')
    subprocess.run(['as', '--64', '-g', str(asm), '-o', str(work / 'fixture.o')], check=True)
    full, boot, proof = work / 'full.elf', work / 'boot.elf', work / 'proof.json'
    subprocess.run(['ld', '-T', str(layout), str(work / 'fixture.o'), '-o', str(full)], check=True)
    before = hashlib.sha256(full.read_bytes()).hexdigest()
    api['prepare_boot_kernel'](full, boot, proof)
    assert hashlib.sha256(full.read_bytes()).hexdigest() == before
    assert boot.stat().st_size < full.stat().st_size
    original = boot.read_bytes()
    # Real program headers locate the loaded byte; do not assume kernel offsets.
    identity = api['elf_load_identity'](boot)
    offset = identity['loads'][0]['offset']
    for label, at, byte in [('loaded-byte', offset, original[offset] ^ 1),
                            ('entry', 24, original[24] ^ 1)]:
        changed = bytearray(original)
        changed[at] = byte
        boot.write_bytes(changed)
        try:
            api['verify_boot_kernel'](full, boot)
        except AssertionError:
            pass
        else:
            raise AssertionError(label + ' substitution accepted')
    boot.write_bytes(original)
    api['verify_boot_kernel'](full, boot)
print('real ELF boot copy preserves full product and loaded state; debug removed; entry/loaded-byte changes refuse')
