#!/usr/bin/env python3
"""Offline UNIX QMP/UART transport fixtures, not QEMU or hardware evidence."""
import importlib.util
import json
from pathlib import Path
import re
import socket
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('vtd_observe', ROOT / 'vtd-observe.py')


class Server:
    """One owned socket peer; never starts an emulator."""
    def __init__(self, path, handler):
        self.error = None
        self.listener = socket.socket(socket.AF_UNIX)
        try:
            self.listener.bind(str(path)); self.listener.listen(1)
        except BaseException:
            self.listener.close(); raise
        self.listener.settimeout(2)
        self.thread = threading.Thread(target=self.serve, args=(handler,))
        self.thread.start()

    def serve(self, handler):
        try:
            with self.listener.accept()[0] as connection:
                connection.settimeout(2)
                handler(connection)
        except BaseException as error:
            self.error = error
        finally:
            self.listener.close()

    def close(self):
        self.thread.join(3)
        if self.thread.is_alive():
            raise AssertionError('owned fixture thread did not end')


def wire(connection, value):
    connection.sendall(json.dumps(value).encode() + b'\r\n')


class Transport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if SPEC.origin and Path(SPEC.origin).exists():
            cls.obs = importlib.util.module_from_spec(SPEC)
            SPEC.loader.exec_module(cls.obs)
        else:
            cls.obs = None

    def setUp(self):
        self.assertIsNotNone(self.obs, 'bounded VT-d observer is not implemented')
        # A short root: AF_UNIX paths are bounded (about 108 bytes), and a
        # long TMPDIR (the test host container's) overruns it.
        short = '/tmp' if Path('/tmp').is_dir() else None
        self.temp = tempfile.TemporaryDirectory(prefix='vtd-observer-', dir=short)
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'qmp'

    def test_qmp_matches_ids_and_skips_events_on_real_socket(self):
        seen = []
        def handler(c):
            wire(c, {'QMP': {'version': {}, 'capabilities': []}})
            f = c.makefile('rb')
            for n in range(2):
                request = json.loads(f.readline()); seen.append(request)
                wire(c, {'event': 'STOP', 'data': {}})
                wire(c, {'return': {} if n == 0 else {'running': False}, 'id': request['id']})
            f.close()
        server = Server(self.path, handler)
        try:
            with self.obs.Qmp(self.path, time.monotonic() + 1) as q:
                self.assertEqual(q.execute('query-status'), {'running': False})
        finally:
            server.close()
        self.assertIsNone(server.error)
        self.assertEqual([x['execute'] for x in seen], ['qmp_capabilities', 'query-status'])
        self.assertEqual([x['id'] for x in seen], [1, 2])

    def test_wrong_id_error_eof_and_greeting_timeout_fail_closed(self):
        for kind in ['wrong-id', 'error', 'eof', 'timeout', 'malformed']:
            with self.subTest(kind=kind):
                path = Path(self.temp.name) / kind
                def handler(c):
                    if kind == 'timeout':
                        time.sleep(.2); return
                    if kind == 'malformed':
                        c.sendall(b'not-json\n'); return
                    wire(c, {'QMP': {}})
                    f = c.makefile('rb'); request = json.loads(f.readline())
                    if kind == 'wrong-id': wire(c, {'return': {}, 'id': request['id'] + 1})
                    elif kind == 'error': wire(c, {'error': {'class': 'GenericError', 'desc': 'fixture'}, 'id': request['id']})
                    f.close()
                server = Server(path, handler)
                try:
                    with self.assertRaises((self.obs.Failed, TimeoutError, OSError)):
                        with self.obs.Qmp(path, time.monotonic() + .1): pass
                finally:
                    server.close()

    def test_oversized_complete_line_is_rejected_on_real_socket(self):
        def handler(c):
            # A newline in the same recv must not bypass the per-line bound.
            c.sendall(b'x' * 65537 + b'\n')
        server = Server(self.path, handler)
        try:
            channel = self.obs.Channel(self.path, time.monotonic() + 1)
            try:
                with self.assertRaisesRegex(self.obs.Failed, 'oversized wire line'):
                    channel.line()
            finally:
                channel.close()
        finally:
            server.close()


class Observation(Transport):
    def fixture(self, mutation=''):
        # Separate literal transport data, matching the narrow Q35 runtime contract.
        p = {'source': 0x100000, 'target': 0x101000, 'canary': 0x102000,
             'edu-bar': 0xfea00000, 'iommu': 0xfed90000, 'root': 0x200000,
             'context': 0x201000, 'fault-offset': 0x220, 'fault-records': 1}
        h = lambda n: f'{n:#x}'
        ready = 'VTD READY ' + ' '.join(f'{k}={h(v) if k != "fault-records" else v}' for k, v in p.items()) + ' bme=off wait=vtd-start\n'
        high = (1 << 63) | (5 << 32) | 0x28
        if mutation == 'wrong-requester': high ^= 8
        if mutation == 'read-fault': high |= 1 << 62
        if mutation == 'wrong-reason': high ^= 1 << 32
        snapshot = ('VTD SNAPSHOT ' + ' '.join(f'{k}={h(p[k])}' for k in ['source','target','canary','edu-bar','iommu','root','context','fault-offset'])
            + f' fault-low=0x102000 fault-high={high:#x} denied-src=0x40000 denied-dst=0x102000 denied-count=64 denied-command=3 edu-command=2 bme=on canary-state=unchanged wait=vtd-continue\n')
        withdrawn = 'VTD WITHDRAWN context=withdrawn invalidation=complete bme=on wait=vtd-withdrawn\n'
        final = 'VTD LIVENESS bytes=64 payload=ok canary=unchanged; CLOSE context=withdrawn invalidation=complete bme=off stop=authority pages=retained settlement=unproved wait=vtd-finish\n'
        phase = {'n': 0}; serial_acks = []
        first = bytes.fromhex('070a0d101316191c1f2225282b2e3134373a3d404346494c4f5255585b5e6164676a6d707376797c7f8285888b8e9194979a9da0a3a6a9acafb2b5b8bbbec1c4')
        last = bytes.fromhex('a5a4a7a6a1a0a3a2adacafaea9a8abaa b5b4b7b6b1b0b3b2bdbcbfbeb9b8bbba 85848786818083828d8c8f8e89888b8a 95949796919093929d9c9f9e99989b9a')
        def memory(address, size):
            n = phase['n']
            pages = {p['source']: first if n < 2 else last,
                     p['target']: bytes(64) if n == 0 else (first if n == 1 or mutation == 'no-liveness' else last),
                     p['canary']: bytes([0xcc] * 64)}
            if mutation == 'canary-written' and n > 0: pages[p['canary']] = first
            raw = bytearray(size)
            for base, data in pages.items():
                if address == base: raw[:min(size,len(data))] = data[:size]; return bytes(raw)
            entries = {p['root']: p['context'] | 1,
                       p['context'] + 0x280: (0 if n >= 2 else 0x202001),
                       p['context'] + 0x288: (0 if n >= 2 else 0x101),
                       0x202000: 0x203003, 0x203000: 0x204003,
                       0x204800: p['source'] | 1, 0x204808: p['target'] | 2}
            if mutation == 'canary-mapped': entries[0x204810] = p['canary'] | 2
            for pos in range(0, size, 8): raw[pos:pos+8] = entries.get(address+pos,0).to_bytes(8,'little')[:size-pos]
            return bytes(raw)
        def registers(address, count, width):
            n = phase['n']; cmd = 0 if n == 0 else 2
            bme = n in (1, 2)
            if mutation == 'bme-cleared-before-withdrawal' and n == 2: bme = False
            if mutation == 'bme-left-on' and n == 3: bme = True
            regs = {0xb0028000: 0x11e81234, 0xb0028004: 0x2 | (4 if bme else 0),
                    p['edu-bar']+0x80: 0 if n == 0 else 0x40000,
                    p['edu-bar']+0x88: 0 if n == 0 else p['canary'] if n == 1 else p['target'],
                    p['edu-bar']+0x90: 0 if n == 0 else 64, p['edu-bar']+0x98: cmd,
                    p['iommu']+8: (0x22 << 24) | (1 << 9) | (38 << 16),
                    p['iommu']+0x1c: 0xc0000000, p['iommu']+0x20: p['root'],
                    p['iommu']+0x34: 2 if n == 1 else 0,
                    p['iommu']+0x220: p['canary'] if n == 1 else 0,
                    p['iommu']+0x228: high if n == 1 else 0}
            if mutation == 'translation-disabled': regs[p['iommu']+0x1c] = 0x40000000
            if n == 1:
                if mutation == 'missing-fault': regs[p['iommu']+0x228] = 0
                if mutation == 'wrong-dma-dst': regs[p['edu-bar']+0x88] = p['target']
            return [regs.get(address+i*width,0) for i in range(count)]
        serial_ready = threading.Event()
        def uart(c):
            serial_ready.set()
            for index, (record, ack) in enumerate([(ready,b'vtd-start\n'),(snapshot,b'vtd-continue\n'),(withdrawn,b'vtd-withdrawn\n'),(final,b'vtd-finish\n')]):
                if mutation == 'serial-only': record = 'VTD RESULT status=PASS\n'
                c.sendall(record.encode())
                f = c.makefile('rb'); got=f.readline(); f.close(); serial_acks.append(got)
                if got != ack: return
                phase['n'] = index + 1
            if mutation == 'terminal-absent':
                c.sendall(b'Observation claims complete; terminal record absent\n')
            else:
                c.sendall(b'VTD RESULT status=PASS\n')
        def qmp(c):
            wire(c,{'QMP':{}}); f=c.makefile('rb')
            while line:=f.readline():
                req=json.loads(line); command=req['execute']; args=req.get('arguments',{}); value={}
                if command=='query-status': value={'running':False}
                elif command=='cont': self.assertTrue(serial_ready.wait(1))
                elif command=='query-pci':
                    value=[{'bus':0,'devices':[{'bus':0,'slot':5,'function':0,'id':{'vendor':0x1234,'device':0x11e8,'subsystem':0x1100,'subsystem-vendor':0x1af4},'regions':[{'bar':0,'type':'memory','address':p['edu-bar'] if mutation!='wrong-bar' else p['edu-bar']+0x100000,'size':1048576}]}]}]
                elif command=='human-monitor-command':
                    match=re.fullmatch(r'xp /(\d+)([wg])x (0x[0-9a-f]+)',args['command-line']); assert match
                    count=int(match[1]); width=8 if match[2]=='g' else 4; address=int(match[3],16)
                    if p['edu-bar']+0x80 <= address < p['edu-bar']+0xa0: assert width==8
                    vals=registers(address,count,width)
                    value='\n'.join(f'{address+i*width:016x}: 0x{v:0{width*2}x}' for i,v in enumerate(vals))+'\n'
                elif command=='pmemsave': Path(args['filename']).write_bytes(memory(args['val'],args['size']))
                elif command not in ['qmp_capabilities','stop']: raise AssertionError(command)
                wire(c,{'event':'STOP'});wire(c,{'return':value,'id':req['id']})
            f.close()
        return qmp, uart, serial_acks

    def exercise(self, mutation=''):
        qmp,uart,acks=self.fixture(mutation)
        qp=Path(self.temp.name)/'qmp2';sp=Path(self.temp.name)/'serial'
        qs=Server(qp,qmp);ss=Server(sp,uart)
        try:
            result=self.obs.run(qp,sp,Path(self.temp.name)/'evidence',timeout=.5)
        finally:
            qs.close();ss.close()
        return result,acks

    def test_three_real_socket_barriers_require_independent_memory_and_registers(self):
        result,acks=self.exercise()
        self.assertTrue(result['ok'],result)
        self.assertEqual(acks,[b'vtd-start\n',b'vtd-continue\n',b'vtd-withdrawn\n',b'vtd-finish\n'])

    def test_translation_enable_is_required_despite_other_observations(self):
        result,acks=self.exercise('translation-disabled')
        self.assertFalse(result['ok'],result)
        self.assertIn('translation not enabled',result.get('error',''),result)
        self.assertNotIn(b'vtd-start\n',acks)

    def test_terminal_result_is_required_after_every_valid_snapshot(self):
        result,acks=self.exercise('terminal-absent')
        self.assertFalse(result['ok'],result)
        self.assertIn('socket EOF before complete observation',result.get('error',''),result)
        self.assertEqual(len(result['snapshots']),4)
        self.assertEqual(acks,[b'vtd-start\n',b'vtd-continue\n',b'vtd-withdrawn\n',b'vtd-finish\n'])

    def test_negative_observations_never_pass_from_serial_claims(self):
        expected = {
            'serial-only': 'unexpected/premature VT-d stage',
            'canary-written': 'canary changed',
            'canary-mapped': 'source/target/canary mapping mismatch',
            'no-liveness': 'permitted/liveness RAM payload mismatch',
            'missing-fault': 'missing/additional/overflow fault',
            'wrong-requester': 'not attributable EDU canary write-permission fault',
            'read-fault': 'not attributable EDU canary write-permission fault',
            'wrong-reason': 'not attributable EDU canary write-permission fault',
            'wrong-dma-dst': 'actual denied DMA registers mismatch',
            'wrong-bar': 'EDU BAR mismatch',
            # Codex review r2 (d): BME is QEMU's, not the UART's.
            'bme-cleared-before-withdrawal': 'BME off at the withdrawn barrier',
            'bme-left-on': 'BME on at the final barrier',
        }
        for mutation, error in expected.items():
            with self.subTest(mutation=mutation):
                # Each attempt gets its own output/socket root, never reused evidence.
                with tempfile.TemporaryDirectory(dir=self.temp.name) as d:
                    old=self.temp.name;self.temp.name=d
                    try: result,_=self.exercise(mutation)
                    finally:self.temp.name=old
                self.assertFalse(result['ok'],mutation)
                self.assertIn(error,result.get('error',''),result)


if __name__ == '__main__': unittest.main()
