#!/usr/bin/env python3
"""Actual Alibi command host checks and receipt validation; no VM or probes."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
ROOT=Path(__file__).resolve().parents[1]

def validate(raw):
    if len(raw)>16384: raise ValueError('receipt exceeds limit')
    value=json.loads(raw)
    if value['schema']!='absd.alibi.v1':raise ValueError('wrong schema')
    if value['kernel_revision'] is not None or value['platform_revision'] is not None:raise ValueError('invented revision')
    found=value['findings']
    if not 1<=len(found)<=2 or len({r['question'] for r in found})!=len(found):raise ValueError('question domain')
    for row in found:
        if row['question'] not in ('selected-interface-unavailable','reported-data-block-exhaustion','attributed-sshd-process-unavailable'):raise ValueError('unknown question')
        if row['verdict'] not in ('CLEAR','DEGRADED','UNKNOWN'):raise ValueError('unknown verdict')
        if row['question']=='attributed-sshd-process-unavailable':
            evidence=row['evidence']
            if evidence['ssh_reachability']!='UNKNOWN' or evidence['ssh_cause']!='UNKNOWN':raise ValueError('invented SSH cause or reachability')
            if not isinstance(evidence['latest_generation_complete'],bool):raise ValueError('missing generation status')
        source=row['required_source']
        if not isinstance(row.get('would_change_verdict'),str) or not row['would_change_verdict']:raise ValueError('missing counterevidence')
        if row['verdict']!='UNKNOWN' and not (isinstance(row.get('decision_offset_ticks'),int) and 0<=row['decision_offset_ticks']<=1000):raise ValueError('decision outside admitted window')
        if row['verdict']=='CLEAR' and (source['status']!='ok' or source['completeness']!='complete' or value['boot_id'] is None):raise ValueError('unsupported CLEAR')
    expected=1 if any(r['verdict']=='DEGRADED' for r in found) else 2 if any(r['verdict']=='UNKNOWN' for r in found) else 0
    if value['exit_status']!=expected:raise ValueError('exit/verdict mismatch')
    return value

STUB=r'''
mod absd_runtime {
    use std::sync::atomic::{AtomicU64,Ordering};
    static CLOCK:AtomicU64=AtomicU64::new(100);
    fn mode()->String {std::env::var("ALIBI_CASE").unwrap()}
    pub fn link_anchor() {}
    pub fn ticks()->u64 {if mode()=="explain" {panic!("explanation collected");} let now=CLOCK.fetch_add(1,Ordering::Relaxed); if (mode()=="late-up"||mode()=="late-down")&&now>=106 {now+995} else {now}}
    pub fn boot_id()->Result<[u8;16],i64> {if mode()=="boot-failed" {Err(-5)} else {Ok([7;16])}}
    pub mod observation {
        pub struct Capacity {pub processes:usize,pub handles_per_process:usize,pub spawn_handles:usize,pub pipes:usize,pub cells:usize}
        pub fn capacity()->Result<Capacity,i64> {if super::mode()=="sshd-capacity-denied" {Err(-13)} else {Ok(Capacity{processes:32,handles_per_process:128,spawn_handles:64,pipes:128,cells:32})}}
        pub fn read(query:u64)->Result<[u8;256],i64> {
            let mode=super::mode();
            if query!=256 {
                let state:u64=if mode=="sshd-terminal"{5}else{3};let pid:u64=if mode=="sshd-missing"{99}else{42};
                let slot:u64=if query==17&&mode=="sshd-malformed"{18}else{query};let mut b=[0;256];
                for (n,v) in [(0,1),(1,1),(2,200),(3,slot),(4,if query==17{pid}else{0}),(7,if query==17{state}else{0})] {b[n*8..n*8+8].copy_from_slice(&v.to_le_bytes());}return Ok(b)
            }
            if mode=="denied"||mode=="mixed" {return Err(-13);}
            if let Ok(file)=std::env::var("ALIBI_NIC_FRAME") {return Ok(std::fs::read(file).unwrap().try_into().unwrap());}
            let now=super::CLOCK.load(super::Ordering::Relaxed);let mut b=[0;256];
            let mut put=|n:usize,v:u64|b[n*8..n*8+8].copy_from_slice(&v.to_le_bytes());
            for (n,v) in [(0,1),(1,2),(2,now),(3,1),(4,1),(5,if mode=="quarantine"{1}else{0}),(6,if mode=="down"||mode=="late-down"||mode=="sshd-down"{0}else if mode=="quarantine"{u64::MAX}else{1}),(8,24),(9,now)] {put(n,v);}Ok(b)
        }
    }
    pub mod kernel_log {
        pub struct Cursor(pub u64);
        impl Cursor {pub fn at(sequence:u64)->Self{Self(sequence)} pub fn next(&self)->u64{self.0}}
        pub struct Record {pub sequence:u64,pub ticks:Option<u64>,pub severity:u8,pub flags:u32,pub source:[u8;16],pub source_len:usize,pub message:[u8;480],pub len:usize}
        pub struct Read {pub record:Option<Record>,pub next:u64,pub oldest:u64,pub end:u64,pub lost:u64,pub producer_dropped:u64}
        fn record(sequence:u64,pid:u64)->Record {let body=format!("pid={pid} stream=lifecycle started");let mut r=Record{sequence,ticks:Some(50),severity:5,flags:0,source:[0;16],source_len:12,message:[0;480],len:body.len()};r.source[..12].copy_from_slice(b"service.sshd");r.message[..body.len()].copy_from_slice(body.as_bytes());r}
        pub fn read(cursor:&mut Cursor)->Result<Read,i64> {
            let mode=super::mode();if mode=="sshd-log-denied" {return Err(-13);}
            let restart=mode=="sshd-restart";let oldest=if mode=="sshd-incomplete"{2}else{1};
            let read=match cursor.0 {
                0=>Read{record:Some(record(1,42)),next:1,oldest,end:2,lost:0,producer_dropped:0},
                1 if restart=>Read{record:Some(record(2,43)),next:2,oldest,end:3,lost:0,producer_dropped:0},
                1=>Read{record:None,next:2,oldest,end:2,lost:0,producer_dropped:0},
                _ if restart=>Read{record:None,next:3,oldest,end:3,lost:0,producer_dropped:0},
                _=>Read{record:None,next:2,oldest,end:2,lost:0,producer_dropped:0},
            };cursor.0=read.next;Ok(read)
        }
    }
    pub mod fsd {
        pub type Space=crate::model::Space;
        pub fn active()->bool {super::mode()!="no-fs"}
        pub fn space_within(budget:u64)->Result<Space,i64> {
            assert!((1..=1000).contains(&budget));
            match super::mode().as_str() {"timeout"=>Err(-110),"bad-space"=>Err(-22),mode=>Ok(Space{block_bytes:4096,data_blocks:10,free_blocks:if mode=="full"||mode=="mixed"||mode=="late-down"{0}else{1},filesystem_id:7,commit:2})}
        }
    }
}
'''

def producer_frames(kernel,work):
    source=(kernel/'src/nic_device.rs').read_text()
    start=source.index('pub fn observation() ->')
    body=source[start:source.index('/// Read-only PCI Ethernet census',start)]
    records=(kernel/'src/observation.rs').read_text()
    start=records.index('pub fn nic_record(')
    record=records[start:records.index('pub fn candidate_record(',start)]
    fixture=r'''
extern crate self as absd_kernel;
mod observation {pub const BYTES:usize=256;pub fn put(b:&mut[u8;256],n:usize,v:u64){b[n*8..n*8+8].copy_from_slice(&v.to_le_bytes());} NIC_RECORD }
mod kernel_lock {pub fn assert_bsp_device_access(){}}
mod sched {pub fn now()->u64 {102}}
mod nic {pub type NicInfo=super::NicInfo;pub const NIC_FLAG_DISABLED:u64=2;pub const NIC_FLAG_LINK_UP:u64=1;}
#[derive(Clone,Copy)] struct Pci {bus:u8,device:u8,function:u8}
#[derive(Clone,Copy)] struct Identity {pci:Pci,mac:[u8;6]}
static mut IDENTITY:Option<Identity>=Some(Identity{pci:Pci{bus:0,device:3,function:0},mac:[1;6]});
enum Backend {Legacy,I219,Rtl8125}
fn backend()->Backend {Backend::Legacy}
fn mode()->String {std::env::args().nth(1).unwrap()}
fn present()->bool {mode()!="absent"}
struct NicInfo {flags:u64,rx_frames:u64,rx_refused:u64,rx_missed:u64,tx_frames:u64,tx_refused:u64,tx_errors:u64}
fn info()->Option<NicInfo> {if mode()=="absent" {None} else {Some(NicInfo{flags:match mode().as_str(){"down"=>0,"quarantine"=>2,_=>1},rx_frames:0,rx_refused:0,rx_missed:0,tx_frames:0,tx_refused:0,tx_errors:0})}}
PRODUCER
fn main(){use std::io::Write;std::io::stdout().write_all(&observation()).unwrap();}
'''.replace('PRODUCER',body).replace('NIC_RECORD',record)
    path=work/'producer.rs';path.write_text(fixture);binary=work/'producer'
    subprocess.run(['rustc','+1.95.0','--edition=2024','-Adead_code',str(path),'-o',str(binary)],check=True)
    result={}
    for mode in ('up','down','quarantine','absent'):
        path=work/(mode+'.frame');path.write_bytes(subprocess.check_output([str(binary),mode]));assert path.stat().st_size==256;result[mode]=path
    return result

def refusal_controls(work, deps, serde):
    """Counterfactual regressions must fail against the actual pure consumers."""
    with tempfile.TemporaryDirectory(prefix='absd-alibi-refusal-') as temp:
        t=Path(temp)
        space=(ROOT/'runtime/src/space_wire.rs').read_text()
        model=(ROOT/'src/alibi.rs').read_text()
        test=(ROOT/'tests/alibi.rs').read_text()
        cases=[('ignored-reserved',space.replace('reserved != 0','false'),model,
                'space_wire_strict_is_shared_but_legacy_contract_is_preserved'),
               ('failed-source-clear',space,model.replace('verdict: Verdict::Unknown,','verdict: Verdict::Clear,'),
                'unavailable_sources_and_context_never_clear')]
        for name,wire,source,test_name in cases:
            (t/'space.rs').write_text(wire)
            source=re.sub(r'#\[path\s*=\s*"../runtime/src/space_wire.rs"\]',f'#[path="{t}/space.rs"]',source)
            (t/'model.rs').write_text(source)
            harness=re.sub(r'#\[path\s*=\s*"../src/alibi.rs"\]',f'#[path="{t}/model.rs"]',test)
            harness=re.sub(r'#\[path\s*=\s*"../src/alibi_collect.rs"\]',f'#[path="{ROOT}/src/alibi_collect.rs"]',harness)
            (t/'test.rs').write_text(harness)
            binary=t/'refusal'
            subprocess.run(['rustc','+1.95.0','--edition=2024','--test','-Adead_code',str(t/'test.rs'),
                            '--extern',f'serde_json={serde}','-L',f'dependency={deps}','-o',str(binary)],check=True)
            result=subprocess.run([str(binary),test_name,'--exact'],capture_output=True)
            (work/(name+'.red.log')).write_bytes(result.stdout+result.stderr)
            assert result.returncode!=0 and b'1 failed' in result.stdout,(name,result.stdout,result.stderr)
            print('ALIBI EXPECTED REFUSAL regression='+name)

def host(work,kernel):
    target=work/'target';env={**os.environ,'CARGO_PROFILE_TEST_DEBUG':'0','CARGO_PROFILE_TEST_INCREMENTAL':'false','CARGO_TARGET_DIR':str(target)}
    subprocess.run(['cargo','+1.95.0','test','--manifest-path',str(ROOT/'tests/Cargo.toml'),'--target','x86_64-unknown-linux-gnu','--offline','--locked','-j2','--test','alibi','--test','alibi_transport'],check=True,env=env,cwd=ROOT)
    deps=target/'x86_64-unknown-linux-gnu/debug/deps';serde=list(deps.glob('libserde_json-*.rlib'));assert len(serde)==1
    refusal_controls(work,deps,serde[0])
    with tempfile.TemporaryDirectory(prefix='absd-alibi-command-') as temp:
        t=Path(temp);source=(ROOT/'src/bin/alibi.rs').read_text().replace('#![feature(restricted_std)]','')
        source=re.sub(r'#\[path\s*=\s*"../(alibi(?:_collect|_worker_collect)?.rs)"\]', lambda m:f'#[path="{ROOT}/src/{m[1]}"]', source)
        # Module docs must precede the fixture module declaration.
        source='\n'.join(line for line in source.splitlines() if not line.startswith('//!'))
        (t/'command.rs').write_text(STUB+source);binary=t/'alibi'
        subprocess.run(['rustc','+1.95.0','--edition=2024','-Adead_code',str(t/'command.rs'),'--extern',f'serde_json={serde[0]}','-L',f'dependency={deps}','-o',str(binary)],check=True)
        alias=t/'why';shutil.copyfile(binary,alias);alias.chmod(0o700);assert hashlib.sha256(alias.read_bytes()).digest()==hashlib.sha256(binary.read_bytes()).digest()
        outputs=[]
        cases=[('up',[],0),('down',['interface'],1),('quarantine',['interface'],1),('denied',['interface'],2),('full',['filesystem'],1),('no-fs',['filesystem'],2),('timeout',['filesystem'],2),('bad-space',['filesystem'],2),('boot-failed',[],2),('mixed',[],1),('late-up',[],2),('late-down',[],2),('sshd-live',['sshd'],0),('sshd-terminal',['sshd'],1),('sshd-missing',['sshd'],2),('sshd-incomplete',['sshd'],0),('sshd-restart',['sshd'],0),('sshd-capacity-denied',['sshd'],2),('sshd-log-denied',['sshd'],2),('sshd-malformed',['sshd'],2),('sshd-down',['sshd'],0)]
        for mode,args,expected in cases:
            e={**os.environ,'ALIBI_CASE':mode};result=subprocess.run([str(binary),*args,'--json'],env=e,capture_output=True)
            assert result.returncode==expected,(mode,result.returncode,result.stdout,result.stderr)
            value=validate(result.stdout);assert value['exit_status']==expected
            human=subprocess.run([str(binary),*args],env=e,capture_output=True);assert human.returncode==expected
            detail=subprocess.run([str(binary),*args,'--verbose'],env=e,capture_output=True);assert detail.returncode==expected
            combined=subprocess.run([str(binary),*args,'--verbose','--json'],env=e,capture_output=True);assert combined.returncode==expected and combined.stdout==result.stdout
            for row in value['findings']:
                for field in ('question','verdict','reason','scope','would_change_verdict'):assert row[field].encode() in detail.stdout
                subject='Selected NIC' if row['question']=='selected-interface-unavailable' else 'Data blocks' if row['question']=='reported-data-block-exhaustion' else 'SSH process'
                assert f'{subject}: {row["verdict"]}'.encode() in human.stdout
                assert row['required_source']['status'].encode() in human.stdout
                if row['question']=='attributed-sshd-process-unavailable':
                    assert b'SSH reachability/cause: UNKNOWN' in human.stdout
                    assert isinstance(row['evidence']['latest_generation_complete'],bool)
            assert b'evidence={' not in human.stdout and b'ticks=' not in human.stdout
            assert b'No whole-host health or SSH cause' in human.stdout
            assert b'evidence=' in detail.stdout and b'decision_offset_ticks=' in detail.stdout
            (work/(mode+'.human.txt')).write_bytes(human.stdout)
            if mode in ('up','late-up','denied'):(work/(mode+'.verbose.txt')).write_bytes(detail.stdout)
            if mode.startswith('late-'):
                for row in value['findings']:
                    assert row['reason']=='decision_evidence_stale'
                    assert row['required_source']['status']=='stale'
                    assert row['decision_offset_ticks']>1000 and row['evidence'] is not None
            outputs.append(result.stdout)
        # Frozen by the unmodified4030310 command with these exact twelve inputs.
        assert b''.join(outputs[:12])==(ROOT/'tests/fixtures/alibi-command-json-v1.jsonl').read_bytes(), 'machine receipt bytes changed'
        for topic,question in [('network','selected-interface-unavailable'),('storage','reported-data-block-exhaustion'),('sshd','attributed-sshd-process-unavailable')]:
            result=subprocess.run([str(alias),topic,'--json'],env={**os.environ,'ALIBI_CASE':'up'},capture_output=True);assert result.returncode==0;assert validate(result.stdout)['findings'][0]['question']==question
        for mode in ('network','storage','sshd'):
            result=subprocess.run([str(binary),'explain',mode,'--json'],env={**os.environ,'ALIBI_CASE':'explain'},capture_output=True);assert result.returncode==0
            explanation=json.loads(result.stdout);assert explanation['collection']=='not performed'
            human=subprocess.run([str(binary),'explain',mode],env={**os.environ,'ALIBI_CASE':'explain'},capture_output=True);assert human.returncode==0
            checked=subprocess.run([str(binary),mode,'--json'],env={**os.environ,'ALIBI_CASE':'up'},capture_output=True)
            row=validate(checked.stdout)['findings'][0]
            assert explanation['questions'][0]['would_change_verdict']==row['would_change_verdict']
            assert row['would_change_verdict'].encode() in human.stdout
        result=subprocess.run([str(binary),'ssh'],env={**os.environ,'ALIBI_CASE':'explain'},capture_output=True);assert result.returncode==64 and not result.stdout
        for flags in ([], ['--verbose'], ['--json']):
            with open('/dev/full','wb') as full:
                result=subprocess.run([str(binary),*flags],env={**os.environ,'ALIBI_CASE':'up'},stdout=full,stderr=subprocess.PIPE);assert result.returncode==74 and b'panicked' not in result.stderr
        if kernel:
            for mode,path in producer_frames(kernel,t).items():
                result=subprocess.run([str(binary),'interface','--json'],env={**os.environ,'ALIBI_CASE':'up','ALIBI_NIC_FRAME':str(path)},capture_output=True)
                assert result.returncode==(0 if mode=='up' else 1),(mode,result.stderr);outputs.append(result.stdout);validate(result.stdout)
            (work/'nic-producer-fixture.rs').write_bytes((t/'producer.rs').read_bytes())
            print('ALIBI KERNEL SOURCE FUNCTIONS CHECKED WITH HOST ADAPTERS up/down/quarantine/absent nic_source_sha256='+hashlib.sha256((kernel/'src/nic_device.rs').read_bytes()).hexdigest()+' record_source_sha256='+hashlib.sha256((kernel/'src/observation.rs').read_bytes()).hexdigest())
        else:print('ALIBI KERNEL PRODUCER CONTROL NOT RUN: supply --kernel-source for the exact paired source')
        (work/'receipts.jsonl').write_bytes(b''.join(outputs))
    print('ALIBI HOST COMMAND OK: typed failures, scopes, alias, receipts, output failure and bounded transport')

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--host',action='store_true');ap.add_argument('--work',type=Path,default=ROOT/'.host-target/alibi');ap.add_argument('--kernel-source',type=Path);ap.add_argument('--receipt',type=Path);args=ap.parse_args()
    if args.receipt:print('ALIBI RECEIPT OK exit_status='+str(validate(args.receipt.read_bytes())['exit_status']))
    if args.host:args.work.mkdir(parents=True,exist_ok=True);host(args.work.resolve(),args.kernel_source)
    if not(args.host or args.receipt):ap.error('choose --host or --receipt')
if __name__=='__main__':main()
