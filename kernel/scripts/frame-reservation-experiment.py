#!/usr/bin/env python3
"""Isolated foreground build/guest fixture. Guest use requires a steward slot."""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (
    not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")
):
    raise SystemExit("optimized Python refused")


def _require(condition, message):
    """Keep verdict predicates active and preserve negative-control exceptions."""
    if not condition:
        raise AssertionError(message)

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
# Isolated Python omits this script directory from imports.
import sys
sys.path.insert(0, str(ROOT / 'scripts'))
from kernel_capacities import MAX_PROCESS_SLOTS

def run(cmd, **kw):
    print('+', *map(str,cmd), flush=True)
    subprocess.run(list(map(str,cmd)), cwd=ROOT, check=True, **kw)

def record_artifacts(out, mode):
    """Freeze actual media identities without rebuilding existing products."""
    paths = {'kernel_elf': out/mode/'iso/boot/absd-kernel', 'iso': out/(mode+'.iso')}
    linked = out/mode/'kernel.full.elf'
    proof = out/mode/'boot-equivalence.json'
    if linked.exists():
        _require(proof.is_file(), 'boot copy lacks equivalence evidence')
        paths.update(linked_kernel=linked, boot_equivalence=proof)
    identities = {name: {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                         'bytes': path.stat().st_size} for name, path in paths.items()}
    receipt = out/(mode+'.artifacts.json')
    record = {'schema_version': 1, 'mode': mode, 'identities': identities}
    if receipt.exists():
        _require(json.loads(receipt.read_text()) == record, 'frozen reservation media changed')
    else:
        with receipt.open('x') as stream:
            stream.write(json.dumps(record, indent=2)+'\n')
    return record

def elf_load_identity(path):
    """Read the owning binutils program-header output for this x86 kernel."""
    headers = subprocess.check_output(['readelf', '-lW', str(path)],
                                      env=dict(os.environ, LC_ALL='C'), text=True)
    entry = re.search(r'^Entry point (0x[0-9a-f]+)$', headers, re.M)
    _require(entry is not None, 'missing kernel entry')
    data = path.read_bytes()
    loads = []
    for line in headers.splitlines():
        fields = line.split()
        if not fields or fields[0] != 'LOAD':
            continue
        offset, virtual, physical, files, memory = [int(value, 16) for value in fields[1:6]]
        _require(files <= memory and offset + files <= len(data), 'invalid load extent')
        loads.append(dict(offset=offset, virtual=virtual, physical=physical,
                          file_bytes=files, memory_bytes=memory,
                          flags=''.join(fields[6:-1]), alignment=int(fields[-1], 16),
                          contents_sha256=hashlib.sha256(data[offset:offset+files]).hexdigest()))
    _require(bool(loads), 'kernel has no load segments')
    return dict(entry=int(entry.group(1), 16), loads=loads)

def verify_boot_kernel(full, boot):
    before, after = elf_load_identity(full), elf_load_identity(boot)
    _require(before == after, 'boot copy changed entry or loaded state')
    return dict(schema_version=1, full_sha256=hashlib.sha256(full.read_bytes()).hexdigest(),
                boot_sha256=hashlib.sha256(boot.read_bytes()).hexdigest(), identity=before)

def prepare_boot_kernel(full, boot, proof):
    """Private experiment media only; retain the fully linked product ELF."""
    _require(full.resolve() != boot.resolve(), 'boot copy would replace full product')
    original = hashlib.sha256(full.read_bytes()).hexdigest()
    run(['objcopy', '--strip-debug', full, boot])
    _require(hashlib.sha256(full.read_bytes()).hexdigest() == original, 'full product changed')
    evidence = verify_boot_kernel(full, boot)
    proof.write_text(json.dumps(evidence, indent=2)+'\n')

def build(out):
    users = out / 'users'
    env = dict(os.environ, CARGO_BUILD_JOBS='1')
    env['RUSTFLAGS'] = ('-C relocation-model=static -C code-model=large -C link-arg=-nostdlib '
        '-C link-arg=-static -C link-arg=-no-pie -C link-arg=-Wl,-T,' + str(ROOT/'user/linker.ld'))
    common=['cargo','build','--release','--manifest-path',ROOT/'user/Cargo.toml',
            '--features','reservation-fixture','--target','x86_64-unknown-linux-gnu','--target-dir',users]
    run(common+['--bin','reservation_actor'],env=env)
    env['ABSD_RESERVATION_ACTOR_EMBED']=str(users/'x86_64-unknown-linux-gnu/release/reservation_actor')
    run(common+['--bin','reservation_supervisor'],env=env)
    env.pop('RUSTFLAGS')
    bad=out/'bad.elf'
    bad.write_bytes(b'\x7fELF\x02'+bytes(59))
    env['ABSD_OWNER_2_ELF']=str(bad)
    env.update(ABSD_EXTERNAL_USER_ELF=str(users/'x86_64-unknown-linux-gnu/release/reservation_supervisor'),
               ABSD_OWNER_1_ELF=str(users/'x86_64-unknown-linux-gnu/release/reservation_actor'))
    for mode in ['baseline','protected']:
        target = out/'target'
        env['CARGO_TARGET_DIR'] = str(target)
        cmd=['cargo','rustc','--bin','absd-kernel']
        if mode == 'protected': cmd += ['--features','frame-admission-qualification,spawn-image-rollback-test']
        run(cmd+['--','-C','relocation-model=static','-C','code-model=kernel','-C','no-redzone=yes',
                 '-C','link-arg=-Tlinker.ld','-C','link-arg=-nostdlib','-C','link-arg=-no-pie'],env=env)
        iso=out/mode/'iso/boot'
        (iso/'grub').mkdir(parents=True,exist_ok=True)
        full = out/mode/'kernel.full.elf'
        full.write_bytes((target/'debug/absd-kernel').read_bytes())
        prepare_boot_kernel(full, iso/'absd-kernel', out/mode/'boot-equivalence.json')
        (iso/'grub/grub.cfg').write_text('set timeout=0\nmenuentry "frame experiment" {\n multiboot2 /boot/absd-kernel external dev-vm\n boot\n}\n')
        run(['grub-mkrescue','-o',out/(mode+'.iso'),iso.parent])
        record_artifacts(out, mode)

def check(log, mode):
    raw=log.read_bytes()
    chunks=re.findall(rb'^EXTERNAL OUTPUT CHUNK offset=([0-9a-f]{16}) data=([0-9a-f]*)$',raw,re.M)
    output=bytearray()
    for offset,data in chunks:
        _require((int(offset,16)==len(output)), ('output offset'))
        output.extend(bytes.fromhex(data.decode()))
    decoded=log.with_suffix('.decoded.txt')
    decoded.write_bytes(output)
    # Reuse the existing byte-count/digest oracle for the complete captured stream.
    run(['python3','scripts/check-external-output.py',log,decoded])
    for marker in [b'EXTERNAL status=0 frames=0 processes=0 cells=0 pipes=0',b'EXTERNAL WORKLOAD OK',b'ABSD BOOT OK']:
        _require((marker in raw), (marker))
    _require((not re.search(rb'PANIC|KERNEL FAULT|EXTERNAL WORKLOAD FAILED',raw)), ("scripts/frame-reservation-experiment.py: not re.search(b'PANIC|KERNEL FAULT|EXTERNAL WORKLOAD FAILED', raw)"))
    occupancy = re.findall(rb'^SLOT PRESSURE OK occupied=([0-9]+) fillers=([0-9]+) refusal=-11 existing_commitments_preconstructed=true$', output, re.M)
    _require(len(occupancy) == 1 and int(occupancy[0][0]) == MAX_PROCESS_SLOTS
             and 0 < int(occupancy[0][1]) < MAX_PROCESS_SLOTS, 'exact source process capacity')
    for marker in [b'B EXHAUSTED', b'B REEXHAUSTED', b'refusal=-12 retries=3',b'exact_return=true']:
        _require((marker in output), ((marker,output)))
    # SPAWN_ACCOUNTED_ONLY at the syscall boundary: the narrowed probe child
    # gets ERROR_RIGHTS from every legacy spawn, experimental_spawn included;
    # the unnarrowed control gets each call's own refusal of bit 41.
    gate = re.findall(rb'^SPAWN GATE control experimental=(-?[0-9]+) spawn=(-?[0-9]+) spawn_image=(-?[0-9]+) '
                      rb'accounted_only experimental=(-?[0-9]+) spawn=(-?[0-9]+) spawn_image=(-?[0-9]+)$', output, re.M)
    _require(len(gate) == 1, 'spawn gate probe line')
    gate = [int(value) for value in gate[0]]
    _require(gate[3:] == [-1, -1, -1], ('narrowed child spawn results', gate))
    _require(gate[:3] == [-22 if mode == 'protected' else -38, -22, -22], ('control spawn results', gate))
    admission = re.findall(rb'^B EXHAUSTED pages=[0-9]+ refusal=-12 retries=3 competing_admit=(-?[0-9]+)$', output, re.M)
    _require((admission == [b'-12' if mode == 'protected' else b'-38']), (('B admission result', admission)))
    if mode=='protected':
        _require((b'FRAME RESERVATION TERMINAL idle=0' in raw), ("scripts/frame-reservation-experiment.py: b'FRAME RESERVATION TERMINAL idle=0' in raw"))
        for marker in [b'MODE protected=true',b'INITIALIZATION REFUSALS OK',b'LIFECYCLE OK cycles=64',
                       b'IMAGE ABORT OK cycles=64',b'borrowed_image=true',b'NEGATIVE OK',b'PRESSURE OK',b'A CAPACITY OK total=640 used=640',b'SUPERVISOR HEADROOM OK',b'RESERVATION RESULT protected=true']:
            _require((marker in output), ((marker,output)))
        _require((b'A REFUSED' not in output), ("scripts/frame-reservation-experiment.py: b'A REFUSED' not in output"))
    else:
        _require((b'A REFUSED -12' in output and b'RESERVATION RESULT protected=false' in output), ("scripts/frame-reservation-experiment.py: b'A REFUSED -12' in output and b'RESERVATION RESULT protected=false' in output"))
    print(output.decode(),end='')

def guest(out, mode, accel, memory):
    identities = record_artifacts(out, mode)
    log=out/(mode+'.serial.log')
    cmd=['nice','-n','10','taskset','-c','2-5,8-11','qemu-system-x86_64','-accel',accel,'-m',str(memory),'-smp','1',
         '-cdrom',str(out/(mode+'.iso')),'-display','none','-serial','file:'+str(log),
         '-no-reboot','-no-shutdown','-nic','none','-device','isa-debug-exit,iobase=0xf4,iosize=0x04']
    event = {'schema_version': 1, 'mode': mode, 'command': cmd,
             'artifacts': identities, 'apparatus_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
             'timed_out': False, 'returncode': None}
    # Write directly: a timeout must retain output before failure propagates.
    with (out/(mode+'.qemu.txt')).open('wb') as output:
        try:
            result=subprocess.run(cmd,cwd=ROOT,timeout=120,stdout=output,stderr=subprocess.STDOUT)
            event['returncode'] = result.returncode
        except subprocess.TimeoutExpired:
            event['timed_out'] = True
            raise
        finally:
            (out/(mode+'.guest.json')).write_text(json.dumps(event, indent=2)+'\n')
    _require((result.returncode==3), (('qemu status', result.returncode,(out/(mode+'.qemu.txt')).read_bytes())))
    check(log,mode)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['build','guest','check'])
    p.add_argument('--out',type=Path,default=ROOT/'build/frame-experiment')
    p.add_argument('--mode',choices=['baseline','protected'],default='protected')
    p.add_argument('--accel',choices=['kvm','tcg'],default='kvm')
    p.add_argument('--memory',type=int,default=32)
    a=p.parse_args(); out=a.out.resolve(); out.mkdir(parents=True,exist_ok=True)
    if a.action=='build': build(out)
    elif a.action=='guest': guest(out,a.mode,a.accel,a.memory)
    else: check(out/(a.mode+'.serial.log'),a.mode)
