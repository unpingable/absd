#!/usr/bin/env python3
"""Replay unchanged broker guards; synthetic outcome shapes are not native passes."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--work',type=Path)
args=parser.parse_args()
script=(ROOT/'scripts/broker-test.sh').read_text()
a=script.index('test "$status" -eq 7',script.index('status=$(boot 7)'))
b=script.index('\n# A requester that stops reading',a)
case7=script[a:b]
a=script.index('clean() {');b=script.index('\n}\n',a)+3
clean=script[a:b]+'\nclean 1\n'
results=[]
with tempfile.TemporaryDirectory(prefix='broker-case7-guard-') as temporary:
    work=Path(temporary)
    def run(name,body,log,status,expected,file='7.log'):
        (work/file).write_text(log)
        process=subprocess.run(['sh','-e','-c','work=$1; status=$2\n'+body,'guard',str(work),str(status)],
                               capture_output=True,text=True,timeout=5)
        passed=(process.returncode==0)==expected
        results.append(dict(case=name,rc=process.returncode,expected_pass=expected,passed=passed))
    fixtures=ROOT/'scripts/fixtures/broker-case7'
    for name in ('baseline32','candidate64'):
        historical=(fixtures/f'{name}.log').read_text()
        run(name+'-historical-deadline',case7,historical,7,False)
        # Only a guard-shape positive, never substitute for a native occurrence.
        expected=historical.replace('init: FAILED at external workload deadline',
                                    'init: FAILED at external workload outcome')
        run(name+'-synthetic-outcome-shape',case7,expected,7,True)
        for status in (0,1,3): run(name+f'-wrong-status-{status}',case7,expected,status,False)
        run(name+'-missing-reclaim',case7,'\n'.join(l for l in expected.splitlines() if not l.startswith('BROKER RECLAIMED')),7,False)
        run(name+'-live-process',case7,expected.replace('DURABLE status=99 frames=0 processes=0','DURABLE status=99 frames=0 processes=1'),7,False)
        run(name+'-broker-busy',case7,expected.replace('idle=true','idle=false'),7,False)
        run(name+'-different-failure',case7,expected.replace('external workload outcome','external output read'),7,False)
    ordinary='DURABLE status=0 frames=0 processes=0 cells=0 pipes=0 block_reads=0\nBROKER SUMMARY generation=1 requests=0 idle=true\n'
    run('ordinary-clean',clean,ordinary,3,True,'1.log')
    for line in ('init: FAILED at external workload deadline','ABSD PANIC','KERNEL FAULT vector=14'):
        run('ordinary-'+line,clean,ordinary+line+'\n',3,False,'1.log')
for row in results:print(('PASS' if row['passed'] else 'FAIL'),row['case'])
if args.work:
    args.work.mkdir(parents=True,exist_ok=True)
    (args.work/'RESULTS.json').write_text(json.dumps(results,indent=2)+'\n')
assert all(row['passed'] for row in results),results
