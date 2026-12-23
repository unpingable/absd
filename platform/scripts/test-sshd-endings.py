#!/usr/bin/env python3
"""Actual SSH ender ordering/ownership with explicit child/status/pipe boundaries."""
import argparse,hashlib,json,resource,subprocess
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True);p.add_argument('--mutants',action='store_true');a=p.parse_args();a.work.mkdir(parents=True,exist_ok=True)
# 51ef7ac3e packages the sshd binary for SSH, including its sealed permits.
path=ROOT/'ssh/src/absd.rs';source=path.read_text();start=source.index('enum EndingChild');end=source.index('/// How often an idle control channel',start);production=source[start:end];fixture=ROOT/'tests/fixtures/sshd_endings.rs.in'
(a.work/'SOURCE.json').write_text(json.dumps({'scope':__doc__,'compiler':subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),'source_sha256':{str(f):hashlib.sha256(f.read_bytes()).hexdigest()for f in[path,fixture,Path(__file__)]},'extracted_sha256':hashlib.sha256(production.encode()).hexdigest()},indent=2)+'\n')
variants=[None]
if a.mutants:variants += [
 ('reaps-before-intent','if !self.intent{return false;}','if false && !self.intent{return false;}','direct_step_before_batch_intent'),
 ('drops-owner-on-outcome-error','Ok(None)=>false,Err(error)=>{self.note_error(error);false},','Ok(None)=>false,Err(error)=>{self.note_error(error);true},','failed_outcome_query_keeps_original_owner'),
 ('marks-refused-intent-accepted','Err(error)=>{ending.note_error(error);refused=true;}','Err(error)=>{ending.intent=true;ending.note_error(error);refused=true;}','refused_intent_retains_every_child'),
 ('reaps-after-partial-intent-pass','if refused{return !list.is_empty();}','if false && refused{return !list.is_empty();}','refused_intent_retains_every_child'),
]
for variant in variants:
 name=variant[0]if variant else'production';code=production
 if variant:
  assert code.count(variant[1])==1,name;code=code.replace(variant[1],variant[2],1)
 rust=a.work/(name+'.rs');rust.write_text(fixture.read_text().replace('@ENDING_CODE@',code));binary=a.work/(name+'-test')
 compiled=subprocess.run(['rustc','+1.95.0','--edition=2024','--test',str(rust),'-o',str(binary)],capture_output=True,text=True);(a.work/(name+'.compile.log')).write_text(compiled.stdout+compiled.stderr)
 if compiled.returncode:raise RuntimeError(name+' did not compile')
 run=subprocess.run([str(binary),'--test-threads=1']+([variant[3]]if variant else[]),capture_output=True,text=True,timeout=20);(a.work/(name+'.run.log')).write_text(run.stdout+run.stderr)
 if variant:
  if run.returncode!=101 or'panicked at'not in run.stdout+run.stderr:raise RuntimeError(name+' was not assertion-rejected')
  print('RED '+name+': actual SSH cleanup ownership rejects altered transition',flush=True)
 else:
  if run.returncode:raise RuntimeError('actual SSH ender schedules failed')
  print('PASS actual SSH normal/failed-start end-intent and reap schedules',flush=True)
