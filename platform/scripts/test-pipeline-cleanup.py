#!/usr/bin/env python3
"""Actual shell cleanup control flow and runtime custody with bounded kernel shims."""
from pathlib import Path
import argparse,hashlib,json,subprocess
ROOT=Path(__file__).resolve().parents[1]
def item(source,marker):
 start=source.index(marker);end=source.index('{',start)+1;depth=1
 while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True);p.add_argument('--mutants',action='store_true');a=p.parse_args();a.work.mkdir(parents=True,exist_ok=True)
host=ROOT/'src/sh_host.rs';source=host.read_text();fixture=ROOT/'tests/fixtures/pipeline_cleanup.rs.in'
code=fixture.read_text().replace('@CONSTRUCTION@',str(ROOT/'runtime/src/construction.rs'))
authority=ROOT/'runtime/src/authority_trace.rs';code=code.replace('@AUTHORITY_BODY@',authority.read_text().replace('../../target/absd-utils-source/src/authpath.rs',str(ROOT/'target/absd-utils-source/src/authpath.rs')))
methods='\n'.join(item(source,marker)for marker in ['fn append_cleanup_error(','fn submit_end_children(','fn reap_ended_children(','fn strict_end_children(','fn capture_child(','fn awaiting_end(','fn capture_until_end('])
code=code.replace('@METHODS@',methods)
code=code.replace('@RUN_TRACED@',item(source,'fn run_traced('))
code=code.replace('const END_OBSERVATION_TICKS:u64=5000;',next(line for line in source.splitlines()if line.startswith('const END_OBSERVATION_TICKS:')))
(a.work/'SOURCE.json').write_text(json.dumps({'scope':'Actual shell cleanup helper, production Capture and actual runtime one-failed-start custody; Child/kernel hooks controlled, no ELF mapping, actual CPU stop or full shell construction execution claim','sha256':{str(path):hashlib.sha256(path.read_bytes()).hexdigest()for path in [host,ROOT/'runtime/src/construction.rs',authority,ROOT/'target/absd-utils-source/src/authpath.rs',fixture,Path(__file__)]}},indent=2)+'\n')
cases=[('production',code,0)]
if a.mutants:
 anchor='let mut failures = Vec::with_capacity(children.len() + 1);';assert code.count(anchor)==1
 cases += [('reap-before-intents',code.replace(anchor,'let _ = children.iter_mut().flatten().next().unwrap().try_reap(); '+anchor,1),101),('sync-kill-fallback',code.replace('if let Err(error) = child.request_end()','if let Err(error) = child.kill()',1),101),('observation-budget-ignored',code.replace('if absd_runtime::ticks() >= deadline {','if false && absd_runtime::ticks() >= deadline {',1),101),('default-complete',code.replace('self.observation.complete = self.settled && self.observed_complete;','self.observation.complete = true;',1),101)]
 for name,old,new in [('strict-reap-before-end','if awaiting_end(captures, index) { pending = true; continue; }',''),('until-end-one-capture','    while awaiting_end(captures, index) {','    while false && awaiting_end(captures, index) {')]:
  assert code.count(old)==1,name;cases.append((name,code.replace(old,new,1),101))
for name,content,expected in cases:
 rust=a.work/(name+'.rs');binary=a.work/name;rust.write_text(content)
 result=subprocess.run(['rustc','--edition=2024','--test',str(rust),'-o',str(binary)],capture_output=True,text=True);(a.work/(name+'.compile.log')).write_text(result.stdout+result.stderr)
 if result.returncode:raise RuntimeError(name+' did not compile')
 result=subprocess.run([str(binary),'--test-threads=1'],capture_output=True,text=True,timeout=20);(a.work/(name+'.log')).write_text(result.stdout+result.stderr)
 if result.returncode!=expected:raise RuntimeError(name+' unexpected exit '+str(result.returncode))
 if expected and 'panicked at'not in result.stdout+result.stderr:raise RuntimeError(name+' not assertion rejected')
 print(('RED 'if expected else 'GREEN ')+name,flush=True)
