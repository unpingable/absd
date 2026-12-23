#!/usr/bin/env python3
"""One Q35 EDU observation over existing QMP/UART sockets; never launches QEMU.

UART only identifies bounded observation barriers. RAM and MMIO checks decide
the observer result. The parent separately checks the exact QEMU exit/identity.
"""
import argparse
import json
from pathlib import Path
import re
import runpy
import socket
import time

HERE = Path(__file__).resolve().parent
PCI_FUNCTIONS = runpy.run_path(str(HERE / 'xhci-observe.py'))['pci_functions']
REACH = 1 << 28  # This closed profile uses EDU's default 28-bit DMA reach.
MAX_WIRE = 1 << 20


class Failed(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Failed(message)


class Channel:
    """Bounded line transport for one owned UNIX socket, no reconnect/replay."""
    def __init__(self, path, deadline):
        self.deadline, self.buffer, self.raw = deadline, b'', bytearray()
        self.socket = socket.socket(socket.AF_UNIX)
        try:
            while True:
                self.remaining()
                try:
                    self.socket.connect(str(path)); break
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(min(.01, self.remaining()))
        except BaseException:
            self.socket.close(); raise

    def remaining(self):
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError('observer transport deadline')
        self.socket.settimeout(seconds)
        return seconds

    def line(self):
        while True:
            self.remaining()
            if b'\n' in self.buffer:
                line, self.buffer = self.buffer.split(b'\n', 1)
                require(len(line) <= 65536, 'oversized wire line')
                return line.removesuffix(b'\r')
            require(len(self.buffer) <= 65536, 'oversized wire line')
            data = self.socket.recv(4096)
            require(data, 'socket EOF before complete observation')
            self.raw.extend(data)
            require(len(self.raw) <= MAX_WIRE, 'wire capture budget exceeded')
            self.buffer += data

    def send(self, data):
        self.remaining(); self.socket.sendall(data)

    def close(self):
        self.socket.close()


class Qmp:
    """Synchronous QMP only: greeting, IDs, events, errors and one deadline."""
    def __init__(self, path, deadline):
        self.channel = Channel(path, deadline)
        self.identity = 0
        self.requests = []
        try:
            greeting = self.receive()
            require(isinstance(greeting.get('QMP'), dict), 'invalid QMP greeting')
            self.execute('qmp_capabilities')
        except BaseException:
            self.close(); raise

    def receive(self):
        try:
            value = json.loads(self.channel.line())
        except (ValueError, UnicodeError) as error:
            raise Failed('malformed QMP JSON') from error
        require(isinstance(value, dict), 'QMP response is not an object')
        return value

    def execute(self, command, **arguments):
        self.identity += 1
        request = {'execute': command, 'id': self.identity}
        if arguments:
            request['arguments'] = arguments
        self.requests.append(request)
        self.channel.send(json.dumps(request).encode() + b'\n')
        for _ in range(256):
            answer = self.receive()
            if 'event' in answer:
                require('id' not in answer and 'return' not in answer and 'error' not in answer,
                        'mixed QMP event/response')
                continue
            require(answer.get('id') == self.identity, 'mismatched QMP reply ID')
            require('error' not in answer, f'QMP command failed: {answer}')
            require('return' in answer, 'QMP reply has no result')
            return answer['return']
        raise Failed('QMP event budget exceeded')

    def close(self):
        self.channel.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def record(line, prefix, numeric, literals):
    require(line.startswith(prefix + ' '), 'wrong UART record kind')
    fields = {}
    for item in line[len(prefix)+1:].split(' '):
        key, sep, value = item.partition('=')
        require(sep and key not in fields, 'malformed or duplicate UART field')
        fields[key] = value
    require(set(fields) == set(numeric) | set(literals), 'unexpected UART field set')
    for key, expected in literals.items():
        require(fields[key] == expected, f'wrong UART {key}')
    for key in numeric:
        value = fields[key]
        require(re.fullmatch(r'0x[0-9a-f]+|[0-9]+', value), f'bad UART integer {key}')
        fields[key] = int(value, 16 if value.startswith('0x') else 10)
        require(fields[key] < 1 << 64, 'UART integer overflow')
    return fields


# Codex review r2 (d): BME is read by QEMU, from the EDU's configuration
# space through q35's ECAM window (SeaBIOS places MMCONFIG at 0xb0000000;
# the vendor/device read below refuses any other placement).
ECAM = 0xb0000000
EDU_CONFIG = ECAM + (5 << 15)
BME_EXPECTED = {'initial': False, 'denied': True, 'withdrawn': True, 'final': False}
COMMON = ['source', 'target', 'canary', 'edu-bar', 'iommu', 'root', 'context', 'fault-offset']


def read_mmio(qmp, address, count, width, observations):
    require(width in (4, 8) and 0 < count <= 512, 'MMIO read bound')
    text = qmp.execute('human-monitor-command', **{'command-line': f'xp /{count}{"g" if width == 8 else "w"}x {address:#x}'})
    require(isinstance(text, str), 'HMP returned non-text')
    values = []
    for line in text.splitlines():
        match = re.fullmatch(r'(?:0x)?([0-9a-fA-F]+):\s*(.*)', line.strip())
        require(match is not None, 'malformed HMP physical read')
        require(int(match[1],16) == address + len(values)*width, 'wrong HMP address')
        words = match[2].split()
        require(words and all(re.fullmatch(r'0x[0-9a-fA-F]+', word) for word in words), 'malformed HMP words')
        values.extend(int(word,16) for word in words)
    require(len(values) == count and all(v < 1 << (8*width) for v in values), 'short/oversized HMP read')
    observations.append({'address':address,'width':width,'text':text,'values':values})
    return values


def ram(qmp, out, phase, label, address, size):
    require(0 < address < REACH and 0 < size <= 4096 and address+size <= REACH, 'RAM read outside closed profile')
    path = out / f'{phase}-{label}.bin'
    require(not path.exists(), 'RAM capture path already exists')
    qmp.execute('pmemsave', val=address, size=size, filename=str(path))
    data = path.read_bytes()
    require(len(data) == size, 'short physical RAM capture')
    return data


def table_state(qmp, out, phase, p):
    def pair(address, label):
        b = ram(qmp,out,phase,label,address,16)
        return [int.from_bytes(b[n:n+8],'little') for n in (0,8)]
    root = pair(p['root'],'root-entry')
    context = pair(p['context']+0x280,'context-entry')
    require(root == [p['context'] | 1,0], 'root/context address mismatch')
    if phase in ('withdrawn', 'final'):
        require(context == [0,0], f'{phase} context not withdrawn')
        return {'root':root,'context':context}
    require(context[0] & 4095 == 1 and context[1] & 255 == 1
            and 0 < context[1] >> 8 <= 65535, 'not the admitted legacy 39-bit context')
    def walk(iova, label):
        page = context[0] & ~4095
        seen = set()
        for level, shift in enumerate((30,21,12)):
            require(page not in seen and page & 4095 == 0, 'cyclic/unaligned translation table')
            seen.add(page)
            b = ram(qmp,out,phase,f'{label}-level{level}',page+((iova>>shift)&511)*8,8)
            entry = int.from_bytes(b,'little')
            if entry & 3 == 0:
                return None
            require(entry & ~((REACH-1) & ~4095 | 3) == 0, 'unsupported table bits/reach')
            if shift == 12:
                return [entry & ~4095,entry & 3]
            require(entry & 3 == 3, 'unexpected intermediate permissions')
            page = entry & ~4095
        raise Failed('translation depth')
    leaves = {name:walk(p[name],name) for name in ('source','target','canary')}
    require(leaves == {'source':[p['source'],1],'target':[p['target'],2],'canary':None}, 'source/target/canary mapping mismatch')
    return {'root':root,'context':context,'leaves':leaves}


def snapshot(qmp, out, phase, p, uart):
    qmp.execute('stop')
    require(qmp.execute('query-status').get('running') is False, 'QEMU did not pause')
    observations = []
    devices = [d for d in PCI_FUNCTIONS(qmp.execute('query-pci')) if d.get('id', {}).get('vendor') == 0x1234 and d.get('id', {}).get('device') == 0x11e8]
    require(len(devices) == 1, 'expected exactly one EDU')
    device = devices[0]
    require((device.get('bus'),device.get('slot'),device.get('function')) == (0,5,0), 'EDU requester mismatch')
    bars = [b for b in device.get('regions',[]) if b.get('bar') == 0]
    require(len(bars)==1 and bars[0].get('type')=='memory' and bars[0].get('address')==p['edu-bar'], 'EDU BAR mismatch')
    require(p['iommu']==0xfed90000, 'not the closed Q35 IOMMU address')
    get = lambda address,count=1,width=8: read_mmio(qmp,address,count,width,observations)
    require(get(EDU_CONFIG,width=4)[0] == 0x11e81234, 'EDU not found through the q35 ECAM window')
    bme = bool(get(EDU_CONFIG+4,width=4)[0] & 4)
    require(bme == BME_EXPECTED[phase], f'BME {"on" if bme else "off"} at the {phase} barrier (QEMU config read)')
    edu = get(p['edu-bar']+0x80,4)  # Native 64-bit accesses, NOT split 32-bit reads.
    require(edu[3]&1==0, 'EDU DMA still running at barrier')
    cap = get(p['iommu']+8)[0]
    count = ((cap>>40)&255)+1; offset=((cap>>24)&1023)*16
    require(count == p['fault-records'] and offset == p['fault-offset'] and 0x100<=offset and offset+count*16<=4096, 'fault register geometry mismatch')
    require(get(p['iommu']+0x20)[0] == p['root'], 'actual RTADDR mismatch/unsupported mode')
    require(get(p['iommu']+0x1c,width=4)[0] & 0x80000000, 'translation not enabled')
    fsts = get(p['iommu']+0x34,width=4)[0]
    faults = get(p['iommu']+offset,2*count)
    valid = [(offset+i*16,faults[i*2],faults[i*2+1]) for i in range(count) if faults[i*2+1]>>63]
    if phase == 'denied':
        require(fsts==2 and len(valid)==1, 'missing/additional/overflow fault')
        at,low,high = valid[0]
        require(at==uart['fault-offset'] and low==uart['fault-low'] and high==uart['fault-high'], 'UART and actual fault disagree')
        require(high&65535==0x28 and high&(1<<62)==0 and (high>>32)&255==5 and low&~4095==p['canary'], 'not attributable EDU canary write-permission fault')
        require(edu == [0x40000,p['canary'],64,2] and uart['edu-command']==edu[3]
                and (uart['denied-src'],uart['denied-dst'],uart['denied-count'],uart['denied-command'])==(0x40000,p['canary'],64,3), 'actual denied DMA registers mismatch')
    else:
        require(fsts==0 and not valid, 'preexisting or uncleared fault')
        if phase in ('withdrawn','final'): require(edu == [0x40000,p['target'],64,2], 'final permitted DMA registers mismatch')
    payload = bytes((3*i+7)&255 for i in range(64)) if phase in ('initial','denied') else bytes(i^0xa5 for i in range(64))
    source=ram(qmp,out,phase,'source',p['source'],64)
    target=ram(qmp,out,phase,'target',p['target'],64)
    canary=ram(qmp,out,phase,'canary',p['canary'],64)
    require(source==payload and target==(bytes(64) if phase=='initial' else payload), 'permitted/liveness RAM payload mismatch')
    require(canary==bytes([0xcc]*64), 'canary changed')
    return {'phase':phase,'edu':edu,'fault_status':fsts,'valid_faults':valid,'mmio':observations,
            'source':source.hex(),'target':target.hex(),'canary':canary.hex(),
            'tables':table_state(qmp,out,phase,p),'bme':('on' if bme else 'off')+' (QEMU configuration read through ECAM)'}


def run(qmp_path, serial_path, out, timeout=90):
    out = Path(out).resolve(); out.mkdir(exist_ok=False)
    deadline = time.monotonic()+timeout
    qmp = uart = None
    result = {'ok':False,'snapshots':[],'limitations':[
        'Host RAM/MMIO snapshots; BME is read from the EDU configuration space through q35 ECAM at each barrier.',
        'The BME clear is ordered after the withdrawal only at barrier granularity (withdrawn: context zero, BME on; final: BME off).',
        'Sampled mappings do not alone prove never-granted history or DMA settlement.',
        'Parent must bind exact kernel/QEMU identity and terminal QEMU exit.',
        'Synthetic socket tests do not establish real-emulator command validation.']}
    try:
        qmp=Qmp(qmp_path,deadline); uart=Channel(serial_path,deadline)
        require(qmp.execute('query-status').get('running') is False, 'connect observer before QEMU first cont')
        qmp.execute('cont')
        def wait(prefix):
            while True:
                line=uart.line().decode('ascii')
                if line.startswith(prefix): return line
                require(not line.startswith(('VTD READY','VTD SNAPSHOT','VTD WITHDRAWN','VTD LIVENESS','VTD RESULT')), 'unexpected/premature VT-d stage')
        ready=record(wait('VTD READY '),'VTD READY',COMMON+['fault-records'],{'bme':'off','wait':'vtd-start'})
        for name in ('source','target','canary','root','context'):
            require(0<ready[name]<REACH and ready[name]&4095==0,'invalid RAM page identity')
        require(len({ready[k] for k in ('source','target','canary','root','context')})==5,'aliased RAM pages')
        initial=snapshot(qmp,out,'initial',ready,ready); result['snapshots'].append(initial)
        qmp.execute('cont');uart.send(b'vtd-start\n')
        denied=record(wait('VTD SNAPSHOT '),'VTD SNAPSHOT',COMMON+['fault-low','fault-high','denied-src','denied-dst','denied-count','denied-command','edu-command'],{'bme':'on','canary-state':'unchanged','wait':'vtd-continue'})
        for key in COMMON:
            if key!='fault-offset': require(denied[key]==ready[key], 'phase address identity changed')
        observed=snapshot(qmp,out,'denied',ready,denied)
        require(observed['canary']==initial['canary'] and observed['tables']==initial['tables'], 'canary or retained grant changed at barrier')
        result['snapshots'].append(observed)
        qmp.execute('cont');uart.send(b'vtd-continue\n')
        require(wait('VTD WITHDRAWN ')=='VTD WITHDRAWN context=withdrawn invalidation=complete bme=on wait=vtd-withdrawn','wrong withdrawal barrier record')
        withdrawn=snapshot(qmp,out,'withdrawn',ready,{})
        result['snapshots'].append(withdrawn)
        qmp.execute('cont');uart.send(b'vtd-withdrawn\n')
        require(wait('VTD LIVENESS ')== 'VTD LIVENESS bytes=64 payload=ok canary=unchanged; CLOSE context=withdrawn invalidation=complete bme=off stop=authority pages=retained settlement=unproved wait=vtd-finish','wrong final barrier record')
        final=snapshot(qmp,out,'final',ready,{})
        require(final['canary']==initial['canary'],'final canary differs from initial capture')
        result['snapshots'].append(final)
        qmp.execute('cont');uart.send(b'vtd-finish\n')
        require(re.match(r'^VTD RESULT status=PASS(?: |$)',wait('VTD RESULT ')), 'kernel terminal refusal')
        result['ok']=True
    except (Failed,OSError,TimeoutError,ValueError,TypeError,KeyError) as error:
        result['error']=f'{type(error).__name__}: {error}'
    finally:
        if uart:
            (out/'serial.raw').write_bytes(uart.raw);uart.close()
        if qmp:
            (out/'qmp.raw').write_bytes(qmp.channel.raw)
            (out/'qmp-requests.json').write_text(json.dumps(qmp.requests,indent=2)+'\n');qmp.close()
        (out/'observations.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('qmp','serial','out'): parser.add_argument('--'+name,required=True,type=Path)
    args=parser.parse_args()
    result=run(args.qmp,args.serial,args.out)
    print('VTD OBSERVER '+('PASS' if result['ok'] else 'FAIL')+' (RAM/MMIO observation; parent checks QEMU exit)')
    return 0 if result['ok'] else 1


if __name__=='__main__': raise SystemExit(main())
